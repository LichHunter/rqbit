#![cfg(all(target_os = "linux", feature = "protocol-linux-tests"))]
#![allow(clippy::needless_return)]

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use futures::StreamExt;
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, ListenerMode, ListenerOptions, Session,
    SessionOptions,
};
use librqbit_core::Id20;
use librqbit_dualstack_sockets::BindDevice;
use librqbit_lsd::{LocalServiceDiscovery, LocalServiceDiscoveryOptions};
use librqbit_protocol_test_support::fixtures::TorrentFixture;
use socket2::{Domain, Protocol, Socket, Type};
use tempfile::TempDir;
use tokio::{net::UdpSocket, process::Command, time::timeout};
use tokio_util::sync::CancellationToken;

const CHILD_ENV: &str = "RQBIT_PHASE4_LSD_NAMESPACE_CHILD";
const GROUP: Ipv4Addr = Ipv4Addr::new(239, 192, 152, 143);
const GROUP_PORT: u16 = 6771;
const COOKIE: u32 = 3141592653;

fn packet(hashes: &[Id20], cookie: &str, port: &str, host: &str) -> Vec<u8> {
    let mut message = format!("BT-SEARCH * HTTP/1.1\r\nHost: {host}\r\nPort: {port}\r\n");
    for hash in hashes {
        message.push_str(&format!("Infohash: {}\r\n", hash.as_string()));
    }
    message.push_str(&format!("cookie: {cookie}\r\n\r\n\r\n"));
    return message.into_bytes();
}

fn observer() -> Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, GROUP_PORT)).into())?;
    socket.join_multicast_v4(&GROUP, &Ipv4Addr::LOCALHOST)?;
    socket.set_multicast_if_v4(&Ipv4Addr::LOCALHOST)?;
    socket.set_multicast_loop_v4(true)?;
    socket.set_nonblocking(true)?;
    return UdpSocket::from_std(socket.into()).context("create namespace LSD observer");
}

async fn observe_minute_budget(observer: &UdpSocket, own_cookie: &[u8]) -> Result<()> {
    let mut buffer = [0; 2048];
    let local_port = b"Port: 49000\r\n";
    loop {
        let (size, _) = observer.recv_from(&mut buffer).await?;
        let received = &buffer[..size];
        let self_cookie = received
            .windows(own_cookie.len())
            .any(|window| window == own_cookie);
        let self_port = received
            .windows(local_port.len())
            .any(|window| window == local_port);
        ensure!(
            !(self_cookie && self_port),
            "LSD reply bypassed session-wide minute budget"
        );
    }
}

async fn lsd_session(root: &Path) -> Result<Arc<Session>> {
    let reservation = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let address = reservation.local_addr()?;
    drop(reservation);
    let session = Session::new_with_opts(
        root.to_owned(),
        SessionOptions {
            dht: None,
            dht_nodes: None,
            persistence: None,
            disable_trackers: true,
            disable_local_service_discovery: false,
            bind_device_name: Some("lo".to_owned()),
            ipv4_only: true,
            listen: Some(ListenerOptions {
                mode: ListenerMode::TcpOnly,
                listen_addr: address,
                announce_port: Some(address.port()),
                ipv4_only: true,
                enable_upnp_port_forwarding: false,
                ..Default::default()
            }),
            connect: Some(ConnectionOptions {
                enable_tcp: true,
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .await?;
    ensure!(session.listen_addr() == Some(address));
    ensure!(session.announce_port() == Some(address.port()));
    ensure!(
        session.get_dht_nodes().is_empty(),
        "LSD-only transfer enabled DHT"
    );
    return Ok(session);
}

async fn wait_for_session_announce(observer: &UdpSocket, hash: Id20, port: u16) -> Result<()> {
    let expected_hash = format!("Infohash: {}\r\n", hash.as_string());
    let expected_port = format!("Port: {port}\r\n");
    let mut buffer = [0; 2048];
    loop {
        let (size, source) = observer.recv_from(&mut buffer).await?;
        let message = std::str::from_utf8(&buffer[..size])?;
        if message.contains(&expected_hash) && message.contains(&expected_port) {
            ensure!(source.ip() == Ipv4Addr::LOCALHOST && source.port() == GROUP_PORT);
            ensure!(size <= 1400);
            return Ok(());
        }
    }
}

async fn session_lsd_only_magnet_transfer(observer: &UdpSocket) -> Result<()> {
    let fixture = TorrentFixture::single_file("lsd-only.bin", 14, 96 * 1024 + 31, 16 * 1024)?;
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    fixture.write_seed(seed_root.path())?;
    let downloader = lsd_session(download_root.path()).await?;
    let _download_guard = downloader.cancellation_token().clone().drop_guard();
    let hash = Id20::new(fixture.info_hash);
    let addition = downloader.add_torrent(
        AddTorrent::from_url(format!("magnet:?xt=urn:btih:{}", hash.as_string())),
        Some(AddTorrentOptions {
            disable_trackers: true,
            ..Default::default()
        }),
    );
    tokio::pin!(addition);
    let initial = timeout(
        Duration::from_secs(3),
        wait_for_session_announce(
            observer,
            hash,
            downloader
                .announce_port()
                .context("downloader LSD announce port missing")?,
        ),
    );
    tokio::pin!(initial);
    tokio::select! {
        result = &mut addition => anyhow::bail!("LSD-only magnet resolved before any seed registration: {:?}", result.map(|_| ())),
        result = &mut initial => result.context("downloader did not register and multicast before seed construction")??,
    }
    let seeder = lsd_session(seed_root.path()).await?;
    let _seed_guard = seeder.cancellation_token().clone().drop_guard();
    let seed = seeder
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                overwrite: true,
                disable_trackers: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("LSD seed returned no handle")?;
    timeout(Duration::from_secs(3), seed.wait_until_completed())
        .await
        .context("LSD seed disk verification timed out")??;
    timeout(
        Duration::from_secs(3),
        wait_for_session_announce(
            observer,
            hash,
            seeder
                .announce_port()
                .context("seed LSD announce port missing")?,
        ),
    )
    .await
    .context("seed initial LSD multicast missing")??;
    let handle = timeout(Duration::from_secs(5), &mut addition)
        .await
        .context("LSD-only magnet metadata acquisition timed out")??
        .into_handle()
        .context("LSD-only magnet returned no handle")?;
    timeout(Duration::from_secs(5), handle.wait_until_completed())
        .await
        .context("LSD-only byte transfer timed out")??;
    fixture.verify(&tokio::fs::read(download_root.path().join(&fixture.name)).await?)?;
    ensure!(handle.info_hash().0 == fixture.info_hash);
    ensure!(seed.info_hash() == handle.info_hash());
    timeout(Duration::from_secs(2), downloader.stop())
        .await
        .context("LSD downloader shutdown timed out")?;
    timeout(Duration::from_secs(2), seeder.stop())
        .await
        .context("LSD seed shutdown timed out")?;
    return Ok(());
}

async fn namespace_case() -> Result<()> {
    let interfaces = tokio::fs::read_to_string("/proc/net/dev").await?;
    let names: Vec<_> = interfaces
        .lines()
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
        .collect();
    ensure!(
        names == ["lo"],
        "LSD test must run in an isolated loopback-only namespace: {names:?}"
    );
    let observer = observer()?;
    let device = BindDevice::new_from_name("lo")?;
    let cancel_token = CancellationToken::new();
    let discovery = LocalServiceDiscovery::new(LocalServiceDiscoveryOptions {
        cancel_token: cancel_token.clone(),
        cookie: Some(COOKIE),
        bind_device: Some(&device),
    })
    .await?;
    let first_hash = Id20::new([0x14; 20]);
    let second_hash = Id20::new([0x24; 20]);
    let mut first = Box::pin(discovery.announce(first_hash, Some(49000)));
    let mut second = Box::pin(discovery.announce(second_hash, Some(49000)));
    let mut buffer = [0; 2048];
    let (size, source) = timeout(Duration::from_secs(3), observer.recv_from(&mut buffer))
        .await
        .context("missing initial LSD multicast")??;
    ensure!(
        source.ip() == Ipv4Addr::LOCALHOST && source.port() == GROUP_PORT,
        "LSD escaped bound loopback device: {source}"
    );
    let initial = std::str::from_utf8(&buffer[..size])?;
    ensure!(size <= 1400 && initial.starts_with("BT-SEARCH * HTTP/1.1\r\n"));
    ensure!(initial.contains("Host: 239.192.152.143:6771\r\n"));
    ensure!(initial.contains("Port: 49000\r\n"));
    ensure!(
        initial.contains(&format!(
            "Infohash: {}\r\nInfohash: {}\r\n",
            first_hash.as_string(),
            second_hash.as_string()
        )),
        "initial multicast did not batch both hashes: {initial:?}"
    );
    ensure!(initial.contains(&format!("cookie: {COOKIE}\r\n")));
    ensure!(
        timeout(Duration::from_millis(100), first.next())
            .await
            .is_err(),
        "multicast self-cookie was delivered"
    );
    ensure!(
        timeout(Duration::from_millis(100), second.next())
            .await
            .is_err(),
        "multicast self-cookie was delivered"
    );

    let hashes = [first_hash, second_hash];
    let target = SocketAddr::from((GROUP, GROUP_PORT));
    let own_cookie = COOKIE.to_string();
    for malformed in [
        packet(&hashes, &own_cookie, "49001", "239.192.152.143:6771"),
        packet(
            &hashes,
            "opaque-cookie",
            "49001junk",
            "239.192.152.143:6771",
        ),
        packet(&hashes, "opaque-cookie", "0", "239.192.152.143:6771"),
        packet(&hashes, "opaque-cookie", "49001", "239.192.152.144:6771"),
        b"BT-SEARCH * HTTP/1.1\r\nHost: 239.192.152.143:6771\r\n".to_vec(),
    ] {
        observer.send_to(&malformed, target).await?;
    }
    ensure!(
        timeout(Duration::from_millis(100), first.next())
            .await
            .is_err(),
        "malformed or self LSD delivered a peer"
    );
    ensure!(
        timeout(Duration::from_millis(100), second.next())
            .await
            .is_err(),
        "malformed or self LSD delivered a peer"
    );

    let incoming = packet(
        &hashes,
        "opaque-client/non-numeric",
        "49001",
        "239.192.152.143:6771",
    );
    observer.send_to(&incoming, target).await?;
    let expected = SocketAddr::from((Ipv4Addr::LOCALHOST, 49001));
    ensure!(
        timeout(Duration::from_secs(2), first.next())
            .await
            .context("first hash peer delivery timed out")?
            == Some(expected)
    );
    ensure!(
        timeout(Duration::from_secs(2), second.next())
            .await
            .context("second hash peer delivery timed out")?
            == Some(expected)
    );
    for _ in 0..3 {
        observer.send_to(&incoming, target).await?;
    }
    ensure!(
        timeout(Duration::from_millis(100), first.next())
            .await
            .is_err(),
        "duplicate LSD peer was delivered"
    );
    ensure!(
        timeout(Duration::from_millis(100), second.next())
            .await
            .is_err(),
        "duplicate LSD peer was delivered"
    );

    match timeout(
        Duration::from_millis(250),
        observe_minute_budget(&observer, own_cookie.as_bytes()),
    )
    .await
    {
        Err(_) => {}
        Ok(result) => {
            result?;
            anyhow::bail!("LSD observation ended before its deadline");
        }
    }

    drop(first);
    cancel_token.cancel();
    ensure!(
        timeout(Duration::from_secs(2), second.next())
            .await
            .context("canceled LSD stream did not close")?
            .is_none()
    );
    let mut after_cancel = Box::pin(discovery.announce(first_hash, Some(49000)));
    ensure!(
        timeout(Duration::from_secs(2), after_cancel.next())
            .await?
            .is_none()
    );
    session_lsd_only_magnet_transfer(&observer).await?;
    return Ok(());
}

/// Run the test `name` again in an isolated loopback-only network namespace, with
/// [`CHILD_ENV`] set.
async fn run_in_namespace(name: &str) -> Result<()> {
    let probe = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "true"])
        .stdin(Stdio::null())
        .output()
        .await;
    match probe {
        Ok(output) if output.status.success() => {}
        Ok(output) => {
            anyhow::bail!(
                "LSD namespace integration unavailable: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            anyhow::bail!("LSD namespace integration unavailable: unshare not installed");
        }
        Err(error) => return Err(error).context("probe unprivileged network namespace"),
    }
    let mut child = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "sh", "-c"])
        .arg("ip link set lo up multicast on && ip route add 239.0.0.0/8 dev lo && exec \"$@\"")
        .arg("rqbit-phase4-lsd")
        .arg(std::env::current_exe()?)
        .args(["--exact", name, "--nocapture"])
        .env(CHILD_ENV, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .context("start isolated LSD test")?;
    let status = timeout(Duration::from_secs(15), child.wait())
        .await
        .context("isolated LSD test timed out")??;
    ensure!(status.success(), "isolated LSD test failed: {status}");
    return Ok(());
}

#[tokio::test]
async fn lsd_multicast_batches_and_filters_in_unprivileged_namespace() -> Result<()> {
    if std::env::var_os(CHILD_ENV).is_some() {
        return namespace_case().await;
    }
    return run_in_namespace("lsd_multicast_batches_and_filters_in_unprivileged_namespace").await;
}

/// Wait until the multicast announces of the session, `port` in them, have carried every hash in
/// `hashes` (a hybrid's two ids may share a packet, or not).
async fn wait_for_session_announces(
    observer: &UdpSocket,
    mut hashes: Vec<Id20>,
    port: u16,
) -> Result<()> {
    let expected_port = format!("Port: {port}\r\n");
    let mut buffer = [0; 2048];
    while !hashes.is_empty() {
        let (size, _) = observer.recv_from(&mut buffer).await?;
        let message = std::str::from_utf8(&buffer[..size])?;
        if message.contains(&expected_port) {
            hashes.retain(|hash| !message.contains(&format!("Infohash: {}\r\n", hash.as_string())));
        }
    }
    return Ok(());
}

/// BEP 52: a hybrid torrent is announced over LSD under both of its ids, the v1 hash and the
/// truncated v2 hash.
async fn hybrid_announce_case() -> Result<()> {
    let observer = observer()?;
    let data = TempDir::new()?;
    let dir = data.path().join("hybrid");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("a.bin"), vec![7u8; 40_000])?;
    std::fs::write(dir.join("b.bin"), vec![9u8; 20_000])?;
    let created = librqbit::create_torrent(
        &dir,
        librqbit::CreateTorrentOptions {
            name: Some("hybrid"),
            piece_length: Some(32768),
            version: librqbit_core::info_hash::TorrentVersion::Hybrid,
            ..Default::default()
        },
        &librqbit::spawn_utils::BlockingSpawner::new(1),
    )
    .await?;
    let hashes = created.info_hashes();
    let (v1, v2) = (
        hashes.v1().context("no v1 hash")?,
        hashes.v2_truncated().context("no v2 hash")?,
    );
    ensure!(v1 != v2);
    let session = lsd_session(data.path()).await?;
    let _guard = session.cancellation_token().clone().drop_guard();
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(created.as_bytes()?),
            Some(AddTorrentOptions {
                overwrite: true,
                disable_trackers: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("no handle")?;
    ensure!(handle.info_hash() == v1);
    timeout(
        Duration::from_secs(3),
        wait_for_session_announces(
            &observer,
            vec![v1, v2],
            session.announce_port().context("no announce port")?,
        ),
    )
    .await
    .context("a hybrid's ids were not both announced over LSD")??;
    timeout(Duration::from_secs(2), session.stop())
        .await
        .context("LSD session shutdown timed out")?;
    return Ok(());
}

#[tokio::test]
async fn lsd_announces_both_ids_of_a_hybrid_in_unprivileged_namespace() -> Result<()> {
    if std::env::var_os(CHILD_ENV).is_some() {
        return hybrid_announce_case().await;
    }
    return run_in_namespace("lsd_announces_both_ids_of_a_hybrid_in_unprivileged_namespace").await;
}
