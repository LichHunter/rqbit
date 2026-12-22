#![cfg(target_os = "linux")]
#![allow(clippy::needless_return)]

mod common;

use std::{
    net::{Ipv4Addr, SocketAddr},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use common::{LocalSession, completed};
use dht::{DhtBuilder, DhtConfig, Id20};
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, DhtSessionConfig, ListenerMode,
    ListenerOptions, Session, SessionOptions,
};
use librqbit_protocol_test_support::{
    fixtures::TorrentFixture,
    tracker::{AnnounceEvent, HttpTracker},
};
use socket2::{Domain, Protocol, Socket, Type};
use tempfile::TempDir;
use tokio::{
    io::unix::AsyncFd,
    net::{TcpListener, UdpSocket},
    process::Command,
    sync::{oneshot, watch},
    time::{Instant, sleep, sleep_until, timeout},
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn isolated_namespace_transfer() -> Result<()> {
    if std::env::var_os("RQBIT_PROTOCOL_NAMESPACE_CHILD").is_some() {
        let interfaces = tokio::fs::read_to_string("/proc/net/dev").await?;
        let names: Vec<_> = interfaces
            .lines()
            .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
            .collect();
        ensure!(
            names == ["lo"],
            "namespace has unexpected interfaces: {names:?}"
        );
        let fixture = TorrentFixture::single_file("isolated.bin", 6, 32769, 16384)?;
        let seed_root = TempDir::new()?;
        let download_root = TempDir::new()?;
        fixture.write_seed(seed_root.path())?;
        let seeder = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
        let seed = seeder.seed(&fixture).await?;
        let address = seeder.listen_addr().context("missing namespace listener")?;
        ensure!(address.ip().is_loopback());
        let downloader =
            LocalSession::new(download_root.path(), ListenerMode::TcpOnly, false).await?;
        let handle = downloader
            .add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    initial_peers: Some(vec![address]),
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .context("namespace download returned no handle")?;
        completed(&handle).await?;
        fixture.verify(&tokio::fs::read(download_root.path().join(&fixture.name)).await?)?;
        ensure!(seed.info_hash() == handle.info_hash());
        downloader.shutdown().await?;
        seeder.shutdown().await?;
        return Ok(());
    }
    let mut child = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "sh", "-c"])
        .arg("ip link set lo up && exec \"$@\"")
        .arg("rqbit-protocol-namespace")
        .arg(std::env::current_exe()?)
        .args(["--exact", "isolated_namespace_transfer", "--nocapture"])
        .env("RQBIT_PROTOCOL_NAMESPACE_CHILD", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .context("namespace acceptance requires unshare and iproute2")?;
    let status = timeout(Duration::from_secs(45), child.wait())
        .await
        .context("namespace acceptance timed out")??;
    ensure!(status.success(), "namespace acceptance failed: {status}");
    return Ok(());
}

const DISCOVERY_DEADLINE: Duration = Duration::from_secs(10);
const PRIVATE_OBSERVATION: Duration = Duration::from_secs(1);
const LSD_GROUP: Ipv4Addr = Ipv4Addr::new(239, 192, 152, 143);
const LSD_PORT: u16 = 6771;

#[derive(serde::Deserialize)]
struct DhtQueryArguments {
    info_hash: Option<Id20>,
}

#[derive(serde::Deserialize)]
struct DhtQuery {
    q: Option<bencode::ByteBufOwned>,
    a: Option<DhtQueryArguments>,
}

#[derive(Debug, Default)]
struct DiscoveryObservations {
    public_get_peers: usize,
    public_announce_peer: usize,
    public_bt_search: usize,
    private_get_peers: usize,
    private_announce_peer: usize,
    private_bt_search: usize,
    packets: usize,
}

impl DiscoveryObservations {
    fn public_seen(&self) -> bool {
        return self.public_get_peers > 0
            && self.public_announce_peer > 0
            && self.public_bt_search > 0;
    }

    fn record_dht(
        &mut self,
        packet: &[u8],
        downloader_port: u16,
        public_node: SocketAddr,
        public_hash: Id20,
        private_hash: Id20,
    ) -> Result<()> {
        if packet.len() < 20 || packet[0] >> 4 != 4 || packet[9] != 17 {
            return Ok(());
        }
        let header_length = usize::from(packet[0] & 0x0f) * 4;
        ensure!(header_length >= 20, "invalid captured IPv4 header");
        ensure!(packet.len() >= header_length + 8, "truncated UDP packet");
        let udp = &packet[header_length..];
        let source_port = u16::from_be_bytes([udp[0], udp[1]]);
        if source_port != downloader_port {
            return Ok(());
        }
        ensure!(
            u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff == 0,
            "fragmented DHT packet cannot be inspected"
        );
        let udp_length = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
        ensure!(
            udp_length >= 8 && udp_length <= udp.len(),
            "invalid UDP length"
        );
        let query: DhtQuery = bencode::from_bytes(&udp[8..udp_length])
            .map_err(|error| anyhow::anyhow!("invalid captured DHT message: {error}"))?;
        let Some(method) = query.q else {
            return Ok(());
        };
        if !matches!(method.as_ref(), b"get_peers" | b"announce_peer") {
            return Ok(());
        }
        let hash = query
            .a
            .and_then(|arguments| arguments.info_hash)
            .context("DHT peer query omitted info_hash")?;
        let destination = SocketAddr::from((
            Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
            u16::from_be_bytes([udp[2], udp[3]]),
        ));
        if hash == public_hash && destination == public_node {
            match method.as_ref() {
                b"get_peers" => self.public_get_peers += 1,
                b"announce_peer" => self.public_announce_peer += 1,
                _ => unreachable!(),
            }
        }
        if hash == private_hash {
            match method.as_ref() {
                b"get_peers" => self.private_get_peers += 1,
                b"announce_peer" => self.private_announce_peer += 1,
                _ => unreachable!(),
            }
        }
        return Ok(());
    }

    fn record_lsd(
        &mut self,
        packet: &[u8],
        source: SocketAddr,
        announce_port: u16,
        public_hash: Id20,
        private_hash: Id20,
    ) -> Result<()> {
        if !packet.starts_with(b"BT-SEARCH ") {
            return Ok(());
        }
        ensure!(source.ip().is_loopback(), "nonlocal LSD source: {source}");
        let message = std::str::from_utf8(packet)?.to_ascii_lowercase();
        if message.contains(&public_hash.as_string()) {
            ensure!(
                message.lines().any(|line| {
                    return line.split_once(':').is_some_and(|(name, value)| {
                        return name == "port" && value.trim() == announce_port.to_string();
                    });
                }),
                "public LSD control did not announce the downloader listener"
            );
            self.public_bt_search += 1;
        }
        if message.contains(&private_hash.as_string()) {
            self.private_bt_search += 1;
        }
        return Ok(());
    }
}

struct DiscoveryCapture {
    dht: AsyncFd<Socket>,
    lsd: UdpSocket,
}

struct DiscoveryTarget {
    dht_port: u16,
    announce_port: u16,
    public_node: SocketAddr,
    public_hash: Id20,
    private_hash: Id20,
}

impl DiscoveryCapture {
    fn bind() -> Result<Self> {
        let packet = Socket::new(
            Domain::from(17),
            Type::DGRAM,
            Some(Protocol::from(i32::from(0x0800_u16.to_be()))),
        )
        .context("AF_PACKET capture requires CAP_NET_RAW inside the user/network namespace")?;
        packet.set_recv_buffer_size(1024 * 1024)?;
        packet.set_nonblocking(true)?;
        let lsd = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        lsd.set_reuse_address(true)?;
        lsd.set_recv_buffer_size(1024 * 1024)?;
        lsd.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, LSD_PORT)).into())?;
        lsd.join_multicast_v4(&LSD_GROUP, &Ipv4Addr::LOCALHOST)?;
        lsd.set_multicast_if_v4(&Ipv4Addr::LOCALHOST)?;
        lsd.set_multicast_loop_v4(true)?;
        lsd.set_nonblocking(true)?;
        return Ok(Self {
            dht: AsyncFd::new(packet)?,
            lsd: UdpSocket::from_std(lsd.into())?,
        });
    }

    async fn record(
        self,
        target: DiscoveryTarget,
        public_seen: watch::Sender<bool>,
        mut finished: oneshot::Receiver<()>,
    ) -> Result<DiscoveryObservations> {
        let started = Instant::now();
        let mut observations = DiscoveryObservations::default();
        let mut dht_packet = [0u8; 65536];
        let mut lsd_packet = [0u8; 4096];
        let mut stopping = false;
        let mut stop_at = Instant::now();
        loop {
            tokio::select! {
                packet = receive_packet(&self.dht, &mut dht_packet) => {
                    let length = packet?;
                    observations.record_dht(
                        &dht_packet[..length], target.dht_port, target.public_node,
                        target.public_hash, target.private_hash,
                    )?;
                }
                packet = self.lsd.recv_from(&mut lsd_packet) => {
                    let (length, source) = packet?;
                    observations.record_lsd(
                        &lsd_packet[..length], source, target.announce_port,
                        target.public_hash, target.private_hash,
                    )?;
                }
                result = &mut finished, if !stopping => {
                    result.context("discovery scenario exited without finishing")?;
                    stopping = true;
                    stop_at = Instant::now() + Duration::from_millis(100);
                    continue;
                }
                _ = sleep_until(stop_at), if stopping => break,
            }
            observations.packets += 1;
            ensure!(
                observations.packets <= 4096,
                "discovery capture packet limit exceeded"
            );
            if observations.public_seen() {
                public_seen.send_replace(true);
            }
        }
        ensure!(
            started.elapsed() >= PRIVATE_OBSERVATION,
            "capture ended too early"
        );
        ensure!(
            observations.public_seen(),
            "missing positive control: {observations:?}"
        );
        ensure!(
            observations.private_get_peers == 0,
            "private DHT get_peers leaked: {observations:?}"
        );
        ensure!(
            observations.private_announce_peer == 0,
            "private DHT announce_peer leaked: {observations:?}"
        );
        ensure!(
            observations.private_bt_search == 0,
            "private LSD BT-SEARCH leaked: {observations:?}"
        );
        return Ok(observations);
    }
}

async fn receive_packet(socket: &AsyncFd<Socket>, buffer: &mut [u8]) -> Result<usize> {
    loop {
        let mut readiness = socket.readable().await?;
        let received = readiness.try_io(|descriptor| {
            let mut reader = descriptor.get_ref();
            return std::io::Read::read(&mut reader, buffer);
        });
        if let Ok(received) = received {
            return Ok(received?);
        }
    }
}

async fn private_discovery_scenario() -> Result<()> {
    let interfaces = tokio::fs::read_to_string("/proc/net/dev").await?;
    let names: Vec<_> = interfaces
        .lines()
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
        .collect();
    ensure!(
        names == ["lo"],
        "namespace has unexpected interfaces: {names:?}"
    );
    let capture = DiscoveryCapture::bind()?;
    let public = TorrentFixture::single_file("public-control.bin", 71, 32769, 16384)?;
    let private =
        TorrentFixture::single_file("private-discovery.bin", 72, 98317, 16384)?.with_private(true);
    let node_reservation = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let public_node = node_reservation.local_addr()?;
    drop(node_reservation);
    let node = DhtBuilder::with_config(DhtConfig {
        peer_id: Some(Id20::new(public.info_hash)),
        bootstrap_addrs: Some(vec![public_node.to_string()]),
        listen_addr: Some(public_node),
        ..Default::default()
    })
    .await?;
    let _node_guard = node.cancellation_token().clone().drop_guard();
    ensure!(node.listen_addr() == public_node);
    ensure!(public_node.ip().is_loopback());
    let bootstrap_id = Id20::new([0x73; 20]);
    let bootstrap_template = DhtBuilder::with_config(DhtConfig {
        peer_id: Some(bootstrap_id),
        bootstrap_addrs: Some(vec![public_node.to_string()]),
        listen_addr: Some((Ipv4Addr::LOCALHOST, 0).into()),
        ..Default::default()
    })
    .await?;
    let mut bootstrap_table = bootstrap_template.with_routing_tables(|table, _| table.clone());
    bootstrap_template.cancellation_token().cancel();
    bootstrap_table.add_node(Id20::new(public.info_hash), public_node);
    let bootstrap_node = DhtBuilder::with_config(DhtConfig {
        peer_id: Some(bootstrap_id),
        bootstrap_addrs: Some(vec![public_node.to_string()]),
        listen_addr: Some((Ipv4Addr::LOCALHOST, 0).into()),
        routing_table: Some(bootstrap_table),
        ..Default::default()
    })
    .await?;
    let _bootstrap_guard = bootstrap_node.cancellation_token().clone().drop_guard();
    let bootstrap = bootstrap_node.listen_addr();
    ensure!(bootstrap.ip().is_loopback());
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    private.write_seed(seed_root.path())?;
    let seeder = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
    let seed = seeder.seed(&private).await?;
    let tracker = HttpTracker::bind(vec![
        seeder
            .listen_addr()
            .context("missing private seed listener")?,
    ])?;
    tracker.expect_info_hash(private.info_hash)?;
    let private = private.with_announce(&tracker.url());
    let global_tracker = HttpTracker::bind(Vec::new())?;
    let initial_peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let listener_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let downloader_address = listener_reservation.local_addr()?;
    drop(listener_reservation);
    let downloader = Session::new_with_opts(
        download_root.path().to_owned(),
        SessionOptions {
            dht: Some(DhtSessionConfig {
                bootstrap_addrs: Some(vec![bootstrap.to_string()]),
                port: Some(0),
                persistence: None,
            }),
            bind_device_name: Some("lo".to_owned()),
            persistence: None,
            disable_trackers: false,
            disable_local_service_discovery: false,
            ipv4_only: true,
            trackers: [global_tracker.url().parse()?].into_iter().collect(),
            listen: Some(ListenerOptions {
                mode: ListenerMode::TcpOnly,
                listen_addr: downloader_address,
                announce_port: Some(downloader_address.port()),
                ipv4_only: true,
                enable_upnp_port_forwarding: false,
                ..Default::default()
            }),
            connect: Some(ConnectionOptions::default()),
            ..Default::default()
        },
    )
    .await?;
    let _downloader_guard = downloader.cancellation_token().clone().drop_guard();
    let downloader_dht = downloader.get_dht().context("downloader DHT is disabled")?;
    let dht_port = downloader_dht.listen_addr().port();
    let announce_port = downloader
        .announce_port()
        .context("missing downloader announce port")?;
    ensure!(announce_port == downloader_address.port());
    ensure!(downloader.listen_addr() == Some(downloader_address));
    let (public_seen, mut public_ready) = watch::channel(false);
    let (finished, recording_done) = oneshot::channel();
    let transfer = async {
        timeout(DISCOVERY_DEADLINE, async {
            while downloader_dht.stats().routing_table_size == 0 {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .context("downloader did not bootstrap against the local DHT node")?;
        let _public_handle = downloader
            .add_torrent(
                AddTorrent::from_bytes(public.metainfo.clone()),
                Some(AddTorrentOptions {
                    disable_trackers: true,
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .context("public control returned no handle")?;
        timeout(DISCOVERY_DEADLINE, async {
            while !*public_ready.borrow_and_update() {
                public_ready.changed().await?;
            }
            return Ok::<_, anyhow::Error>(());
        })
        .await
        .context(
            "public control did not produce DHT get_peers/announce_peer and LSD BT-SEARCH",
        )??;
        let private_started = Instant::now();
        let handle = downloader
            .add_torrent(
                AddTorrent::from_bytes(private.metainfo.clone()),
                Some(AddTorrentOptions {
                    initial_peers: Some(vec![initial_peer.local_addr()?]),
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .context("private transfer returned no handle")?;
        completed(&handle).await?;
        private.verify(&tokio::fs::read(download_root.path().join(&private.name)).await?)?;
        ensure!(handle.info_hash() == seed.info_hash());
        let announces = tracker.wait_for_announces(2, DISCOVERY_DEADLINE).await?;
        ensure!(announces.iter().all(|announce| {
            return announce.info_hash == private.info_hash
                && announce.source.ip().is_loopback()
                && announce.port == announce_port;
        }));
        ensure!(
            announces
                .iter()
                .any(|announce| announce.event == AnnounceEvent::Started)
        );
        ensure!(announces.iter().any(|announce| {
            return announce.event == AnnounceEvent::Completed && announce.left == 0;
        }));
        sleep(PRIVATE_OBSERVATION).await;
        ensure!(private_started.elapsed() >= PRIVATE_OBSERVATION);
        timeout(Duration::from_secs(5), downloader.stop())
            .await
            .context("private discovery downloader shutdown timed out")?;
        seeder.shutdown().await?;
        ensure!(
            global_tracker.announces().is_empty(),
            "private torrent contacted the session-global tracker"
        );
        ensure!(
            timeout(Duration::from_millis(100), initial_peer.accept())
                .await
                .is_err(),
            "private torrent contacted an initial peer outside its tracker"
        );
        finished
            .send(())
            .map_err(|_| anyhow::anyhow!("capture stopped before transfer finished"))?;
        return Ok::<_, anyhow::Error>(());
    };
    let (observations, ()) = tokio::try_join!(
        capture.record(
            DiscoveryTarget {
                dht_port,
                announce_port,
                public_node,
                public_hash: Id20::new(public.info_hash),
                private_hash: Id20::new(private.info_hash),
            },
            public_seen,
            recording_done,
        ),
        transfer,
    )?;
    eprintln!("isolated private discovery capture: {observations:?}");
    tracker.shutdown().await?;
    global_tracker.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_dht_and_lsd_are_suppressed_in_isolated_namespace() -> Result<()> {
    if std::env::var_os("RQBIT_PROTOCOL_NAMESPACE_CHILD").is_some() {
        return timeout(Duration::from_secs(50), private_discovery_scenario())
            .await
            .context("private discovery namespace scenario timed out")?;
    }
    let mut child = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "sh", "-c"])
        .arg("ip link set lo up multicast on && ip route add 239.0.0.0/8 dev lo && exec \"$@\"")
        .arg("rqbit-private-discovery-namespace")
        .arg(std::env::current_exe()?)
        .args([
            "--exact",
            "private_dht_and_lsd_are_suppressed_in_isolated_namespace",
            "--nocapture",
        ])
        .env("RQBIT_PROTOCOL_NAMESPACE_CHILD", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .context("private discovery acceptance requires unshare and iproute2")?;
    let status = timeout(Duration::from_secs(55), child.wait())
        .await
        .context("private discovery namespace acceptance timed out")??;
    ensure!(
        status.success(),
        "private discovery namespace acceptance failed: {status}"
    );
    return Ok(());
}
