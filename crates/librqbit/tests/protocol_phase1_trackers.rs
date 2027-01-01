#![allow(clippy::needless_return)]

mod common;

use std::{io::ErrorKind, ops::Deref, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, LocalSession, completed};
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, ListenerMode, ManagedTorrent,
    PeerConnectionOptions, Session, SessionOptions,
};
use librqbit_protocol_test_support::{
    fixtures::TorrentFixture,
    peer::{handshake, wire_message},
    tracker::{AnnounceEvent, HttpTracker, RecordedAnnounce, TrackerRecording, UdpTracker},
};
use peer_binary_protocol::{Handshake, extended::handshake::ExtendedHandshake};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Instant, sleep, timeout, timeout_at},
};

const FAST_INTERVAL: Duration = Duration::from_millis(100);
const STOP_DEADLINE: Duration = Duration::from_secs(5);

enum LocalTracker {
    Http(HttpTracker),
    Udp(UdpTracker),
}

impl LocalTracker {
    fn bind(udp: bool, peers: Vec<std::net::SocketAddr>) -> Result<Self> {
        return if udp {
            Ok(Self::Udp(UdpTracker::bind(peers)?))
        } else {
            Ok(Self::Http(HttpTracker::bind(peers)?))
        };
    }

    fn url(&self) -> String {
        return match self {
            Self::Http(tracker) => tracker.url(),
            Self::Udp(tracker) => tracker.url(),
        };
    }

    fn expect_info_hash(&self, info_hash: [u8; 20]) -> Result<()> {
        return match self {
            Self::Http(tracker) => tracker.expect_info_hash(info_hash),
            Self::Udp(tracker) => tracker.expect_info_hash(info_hash),
        };
    }

    async fn announces(&self, count: usize) -> Result<Vec<RecordedAnnounce>> {
        return match self {
            Self::Http(tracker) => tracker.wait_for_announces(count, DEADLINE).await,
            Self::Udp(tracker) => tracker.wait_for_announces(count, DEADLINE).await,
        };
    }

    async fn wait_event(&self, event: AnnounceEvent) -> Result<Vec<RecordedAnnounce>> {
        return timeout(DEADLINE, async {
            loop {
                let announces = self.announces(0).await?;
                if announces.iter().any(|announce| announce.event == event) {
                    return Ok(announces);
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .with_context(|| format!("waiting for tracker event {event:?}"))?;
    }

    async fn shutdown(self) -> Result<()> {
        return match self {
            Self::Http(tracker) => tracker.shutdown().await,
            Self::Udp(tracker) => tracker.shutdown().await,
        };
    }
}

async fn add(
    session: &Arc<Session>,
    fixture: &TorrentFixture,
    options: AddTorrentOptions,
) -> Result<Arc<ManagedTorrent>> {
    return timeout(
        DEADLINE,
        session.add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(options),
        ),
    )
    .await
    .context("adding tracker test torrent timed out")??
    .into_handle()
    .context("tracker test torrent returned no handle");
}

fn lifecycle(announces: &[RecordedAnnounce], expected: &[AnnounceEvent]) -> Result<()> {
    let events: Vec<_> = announces
        .iter()
        .filter_map(|announce| (announce.event != AnnounceEvent::None).then_some(announce.event))
        .collect();
    ensure!(events == expected, "unexpected lifecycle: {announces:?}");
    ensure!(
        announces
            .iter()
            .all(|announce| announce.source.ip().is_loopback())
    );
    let started = announces.first().context("missing started announce")?;
    ensure!(announces.iter().all(|announce| {
        announce.info_hash == started.info_hash && announce.peer_id == started.peer_id
    }));
    return Ok(());
}

async fn transfer_lifecycle(udp: bool) -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let fixture = TorrentFixture::single_file("lifecycle.bin", 41, 96 * 1024 + 13, 16 * 1024)?;
    fixture.write_seed(seed_root.path())?;
    let seeder = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
    let seed = seeder.seed(&fixture).await?;
    let tracker = LocalTracker::bind(udp, vec![seeder.listen_addr().context("seed listener")?])?;
    tracker.expect_info_hash(fixture.info_hash)?;
    let fixture = fixture.with_announce(&tracker.url());
    let downloader = LocalSession::new(download_root.path(), ListenerMode::TcpOnly, true).await?;
    let download = add(&downloader, &fixture, AddTorrentOptions::default()).await?;
    completed(&download).await?;
    ensure!(
        downloader.unpause(&download).await.is_err(),
        "unpausing a live torrent replaced its tracker controller"
    );
    fixture.verify(&tokio::fs::read(download_root.path().join(&fixture.name)).await?)?;
    ensure!(seed.info_hash() == download.info_hash());
    let announces = tracker.wait_event(AnnounceEvent::Completed).await?;
    ensure!(announces[0].left == fixture.content.len() as u64);
    ensure!(
        announces
            .iter()
            .any(|announce| { announce.event == AnnounceEvent::Completed && announce.left == 0 })
    );
    timeout(STOP_DEADLINE, downloader.stop())
        .await
        .context("Session.stop exceeded 5s")?;
    timeout(STOP_DEADLINE, downloader.stop())
        .await
        .context("repeated Session.stop exceeded 5s")?;
    lifecycle(
        &tracker.announces(0).await?,
        &[
            AnnounceEvent::Started,
            AnnounceEvent::Completed,
            AnnounceEvent::Stopped,
        ],
    )?;
    seeder.shutdown().await?;
    tracker.shutdown().await?;
    return Ok(());
}

async fn initial_seed_lifecycle(udp: bool) -> Result<()> {
    let root = TempDir::new()?;
    let tracker = LocalTracker::bind(udp, Vec::new())?;
    let fixture = TorrentFixture::single_file("initial-seed.bin", 42, 32 * 1024 + 7, 16 * 1024)?
        .with_announce(&tracker.url());
    tracker.expect_info_hash(fixture.info_hash)?;
    fixture.write_seed(root.path())?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, true).await?;
    let seed = add(
        &session,
        &fixture,
        AddTorrentOptions {
            overwrite: true,
            force_tracker_interval: Some(FAST_INTERVAL),
            ..Default::default()
        },
    )
    .await?;
    completed(&seed).await?;
    let announces = tracker.announces(3).await?;
    ensure!(announces.iter().all(|announce| announce.left == 0));
    timeout(STOP_DEADLINE, session.stop())
        .await
        .context("seed Session.stop exceeded 5s")?;
    lifecycle(
        &tracker.announces(0).await?,
        &[AnnounceEvent::Started, AnnounceEvent::Stopped],
    )?;
    tracker.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_transfer_announces_started_completed_and_stopped_once() -> Result<()> {
    return transfer_lifecycle(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_transfer_announces_started_completed_and_stopped_once() -> Result<()> {
    return transfer_lifecycle(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_initial_seed_never_announces_completed() -> Result<()> {
    return initial_seed_lifecycle(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_initial_seed_never_announces_completed() -> Result<()> {
    return initial_seed_lifecycle(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn announce_list_overrides_announce_and_falls_back_to_lower_tier() -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let fixture = TorrentFixture::single_file("tier-fallback.bin", 43, 64 * 1024 + 3, 16 * 1024)?;
    fixture.write_seed(seed_root.path())?;
    let seeder = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
    let _seed = seeder.seed(&fixture).await?;
    let higher = HttpTracker::bind(Vec::new())?;
    let lower = HttpTracker::bind(vec![seeder.listen_addr().context("seed listener")?])?;
    let ignored = HttpTracker::bind(Vec::new())?;
    higher.set_failing(true);
    let recording = TrackerRecording::default();
    higher.record_to(&recording)?;
    lower.record_to(&recording)?;
    for tracker in [&higher, &lower, &ignored] {
        tracker.expect_info_hash(fixture.info_hash)?;
    }
    let fixture = fixture
        .with_announce_tiers([[higher.url()], [lower.url()]])
        .with_announce(&ignored.url());
    let downloader = LocalSession::new(download_root.path(), ListenerMode::TcpOnly, true).await?;
    let download = add(&downloader, &fixture, AddTorrentOptions::default()).await?;
    completed(&download).await?;
    fixture.verify(&tokio::fs::read(download_root.path().join(&fixture.name)).await?)?;
    let order = recording.announces();
    ensure!(order.len() >= 2, "missing fallback announces: {order:?}");
    ensure!(order[0].tracker_url == higher.url() && order[1].tracker_url == lower.url());
    downloader.shutdown().await?;
    ensure!(
        ignored.announces().is_empty(),
        "announce URL used despite announce-list"
    );
    seeder.shutdown().await?;
    higher.shutdown().await?;
    lower.shutdown().await?;
    ignored.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovered_higher_tier_precedes_lower_tier_without_random_order_assumptions() -> Result<()>
{
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let fixture = TorrentFixture::single_file("tier-recovery.bin", 44, 64 * 1024 + 5, 16 * 1024)?;
    fixture.write_seed(seed_root.path())?;
    let seeder = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
    let _seed = seeder.seed(&fixture).await?;
    let higher = HttpTracker::bind(Vec::new())?;
    let lower = HttpTracker::bind(Vec::new())?;
    higher.set_failure_script([true, false, true, false])?;
    let recording = TrackerRecording::default();
    for tracker in [&higher, &lower] {
        tracker.record_to(&recording)?;
        tracker.expect_info_hash(fixture.info_hash)?;
    }
    let fixture = fixture.with_announce_tiers([[higher.url()], [lower.url()]]);
    let downloader = LocalSession::new(download_root.path(), ListenerMode::TcpOnly, true).await?;
    let download = add(
        &downloader,
        &fixture,
        AddTorrentOptions {
            force_tracker_interval: Some(FAST_INTERVAL),
            ..Default::default()
        },
    )
    .await?;
    higher.wait_for_announces(4, DEADLINE).await?;
    let order: Vec<_> = recording
        .announces()
        .into_iter()
        .map(|entry| entry.tracker_url)
        .collect();
    let expected = [
        higher.url(),
        lower.url(),
        higher.url(),
        higher.url(),
        lower.url(),
        higher.url(),
    ];
    ensure!(
        order.starts_with(&expected),
        "unexpected recovered tier order: {order:?}"
    );
    ensure!(
        lower.announces().len() == 2,
        "lower tier used after successful higher tier"
    );
    higher.set_peers(vec![seeder.listen_addr().context("seed listener")?])?;
    completed(&download).await?;
    fixture.verify(&tokio::fs::read(download_root.path().join(&fixture.name)).await?)?;
    downloader.shutdown().await?;
    ensure!(
        lower
            .announces()
            .iter()
            .filter(|announce| announce.event == AnnounceEvent::Started)
            .count()
            == 1
    );
    seeder.shutdown().await?;
    higher.shutdown().await?;
    lower.shutdown().await?;
    return Ok(());
}

struct GlobalTrackerSession(Arc<Session>);

impl Deref for GlobalTrackerSession {
    type Target = Arc<Session>;

    fn deref(&self) -> &Self::Target {
        return &self.0;
    }
}

impl Drop for GlobalTrackerSession {
    fn drop(&mut self) {
        self.0.cancellation_token().cancel();
    }
}

async fn read_frame(stream: &mut TcpStream, buffered: &mut Vec<u8>) -> Result<Option<Vec<u8>>> {
    loop {
        if buffered.len() >= 4 {
            let length = u32::from_be_bytes(buffered[..4].try_into()?) as usize;
            ensure!(length <= 64 * 1024, "oversized private peer frame");
            if buffered.len() >= length + 4 {
                return Ok(Some(buffered.drain(..length + 4).skip(4).collect()));
            }
        }
        match stream.read_buf(buffered).await {
            Ok(0) => {
                ensure!(buffered.is_empty(), "private peer closed mid-frame");
                return Ok(None);
            }
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::ConnectionReset => {
                ensure!(buffered.is_empty(), "private peer reset mid-frame");
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn check_private_frame(frame: &[u8]) -> Result<bool> {
    if frame.first() != Some(&20) {
        return Ok(false);
    }
    ensure!(frame.len() >= 2, "truncated extended peer message");
    ensure!(
        frame[1] != 7,
        "private torrent sent negotiated ut_pex traffic"
    );
    if frame[1] == 0 {
        let handshake: ExtendedHandshake<buffers::ByteBuf<'_>> =
            bencode::from_bytes(&frame[2..]).map_err(|error| anyhow::anyhow!("{error}"))?;
        ensure!(
            handshake.m.ut_pex.is_none(),
            "private handshake advertised ut_pex"
        );
        return Ok(true);
    }
    return Ok(false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_tracker_fallback_retires_peers_and_forbids_external_discovery_and_pex()
-> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let old_listener = TcpListener::bind("127.0.0.1:0").await?;
    let companion_listener = TcpListener::bind("127.0.0.1:0").await?;
    let forbidden_initial = TcpListener::bind("127.0.0.1:0").await?;
    let forbidden_pex = TcpListener::bind("127.0.0.1:0").await?;
    let primary = HttpTracker::bind(vec![
        old_listener.local_addr()?,
        companion_listener.local_addr()?,
    ])?;
    let backup = HttpTracker::bind(Vec::new())?;
    let global = HttpTracker::bind(vec![forbidden_initial.local_addr()?])?;
    let fixture = TorrentFixture::single_file("private.bin", 45, 96 * 1024 + 11, 16 * 1024)?
        .with_private(true)
        .with_announce_tiers([[primary.url()], [backup.url()]]);
    for tracker in [&primary, &backup, &global] {
        tracker.expect_info_hash(fixture.info_hash)?;
    }
    fixture.write_seed(seed_root.path())?;
    let seeder = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
    let _seed = seeder.seed(&fixture).await?;
    backup.set_peers(vec![seeder.listen_addr().context("private seed listener")?])?;
    let downloader = GlobalTrackerSession(
        timeout(
            DEADLINE,
            Session::new_with_opts(
                download_root.path().to_owned(),
                SessionOptions {
                    dht: None,
                    persistence: None,
                    disable_local_service_discovery: true,
                    ipv4_only: true,
                    connect: Some(ConnectionOptions {
                        enable_tcp: true,
                        // The peers are scripted: no MSE key exchange before their handshake.
                        peer_opts: Some(common::plain_peer_opts()),
                        ..Default::default()
                    }),
                    trackers: [global.url().parse()?].into_iter().collect(),
                    ..Default::default()
                },
            ),
        )
        .await
        .context("private session initialization timed out")??,
    );
    let download = add(
        &downloader,
        &fixture,
        AddTorrentOptions {
            force_tracker_interval: Some(FAST_INTERVAL),
            initial_peers: Some(vec![forbidden_initial.local_addr()?]),
            peer_opts: Some(PeerConnectionOptions {
                read_write_timeout: Some(DEADLINE),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .await?;
    let (mut old_peer, _) = timeout(DEADLINE, old_listener.accept()).await??;
    let mut received_handshake = [0u8; 68];
    timeout(STOP_DEADLINE, old_peer.read_exact(&mut received_handshake)).await??;
    let (received, _) = Handshake::deserialize(&received_handshake)?;
    ensure!(received.info_hash.0 == fixture.info_hash);
    let mut reserved = [0u8; 8];
    reserved[5] = 0x10;
    old_peer
        .write_all(&handshake(fixture.info_hash, [73; 20], reserved))
        .await?;
    old_peer
        .write_all(&wire_message(20, b"\0d1:md6:ut_pexi7eee"))
        .await?;
    let (mut companion_peer, _) = timeout(DEADLINE, companion_listener.accept()).await??;
    timeout(
        STOP_DEADLINE,
        companion_peer.read_exact(&mut received_handshake),
    )
    .await??;
    let (received, _) = Handshake::deserialize(&received_handshake)?;
    ensure!(received.info_hash.0 == fixture.info_hash);
    companion_peer
        .write_all(&handshake(fixture.info_hash, [74; 20], [0; 8]))
        .await?;
    let mut pex = b"\x01d5:added6:".to_vec();
    pex.extend_from_slice(&[127, 0, 0, 1]);
    pex.extend_from_slice(&forbidden_pex.local_addr()?.port().to_be_bytes());
    pex.extend_from_slice(b"e");
    old_peer.write_all(&wire_message(20, &pex)).await?;
    let mut buffered = Vec::new();
    let mut saw_extended_handshake = false;
    let observe_until = Instant::now() + Duration::from_secs(11);
    while let Ok(frame) = timeout_at(observe_until, read_frame(&mut old_peer, &mut buffered)).await
    {
        let frame = frame?.context("old private peer disconnected before tracker failure")?;
        saw_extended_handshake |= check_private_frame(&frame)?;
    }
    ensure!(
        saw_extended_handshake,
        "private peer received no extended handshake"
    );
    ensure!(
        backup.announces().is_empty(),
        "private scheduler did not stay on working tracker"
    );
    primary.set_failing(true);
    backup.wait_for_announces(1, STOP_DEADLINE).await?;
    timeout(STOP_DEADLINE, async {
        while let Some(frame) = read_frame(&mut old_peer, &mut buffered).await? {
            check_private_frame(&frame)?;
        }
        let mut companion_buffer = Vec::new();
        while let Some(frame) = read_frame(&mut companion_peer, &mut companion_buffer).await? {
            check_private_frame(&frame)?;
        }
        return Ok::<_, anyhow::Error>(());
    })
    .await
    .context("old private peer was not disconnected on tracker switch")??;
    completed(&download).await?;
    fixture.verify(&tokio::fs::read(download_root.path().join(&fixture.name)).await?)?;
    timeout(STOP_DEADLINE, downloader.stop())
        .await
        .context("private Session.stop exceeded 5s")?;
    ensure!(
        global.announces().is_empty(),
        "private torrent announced to global tracker"
    );
    ensure!(
        timeout(FAST_INTERVAL, forbidden_initial.accept())
            .await
            .is_err(),
        "private initial/global peer contacted"
    );
    ensure!(
        timeout(FAST_INTERVAL, forbidden_pex.accept())
            .await
            .is_err(),
        "private inbound PEX peer contacted"
    );
    ensure!(
        timeout(FAST_INTERVAL, old_listener.accept()).await.is_err(),
        "retired private tracker peer reconnected"
    );
    ensure!(
        timeout(FAST_INTERVAL, companion_listener.accept())
            .await
            .is_err(),
        "retired private companion peer reconnected"
    );
    seeder.shutdown().await?;
    primary.shutdown().await?;
    backup.shutdown().await?;
    global.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_failover_reconnects_a_contact_readvertised_by_the_new_tracker() -> Result<()> {
    let root = TempDir::new()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let primary = HttpTracker::bind(vec![listener.local_addr()?])?;
    let backup = HttpTracker::bind(vec![listener.local_addr()?])?;
    let fixture = TorrentFixture::single_file("shared-contact.bin", 46, 32769, 16384)?
        .with_private(true)
        .with_announce_tiers([[primary.url()], [backup.url()]]);
    primary.expect_info_hash(fixture.info_hash)?;
    backup.expect_info_hash(fixture.info_hash)?;
    let downloader = LocalSession::new(root.path(), ListenerMode::TcpOnly, true).await?;
    let handle = add(
        &downloader,
        &fixture,
        AddTorrentOptions {
            force_tracker_interval: Some(Duration::from_secs(1)),
            ..Default::default()
        },
    )
    .await?;
    let (mut original, _) = timeout(DEADLINE, listener.accept()).await??;
    let mut greeting = [0; 68];
    timeout(STOP_DEADLINE, original.read_exact(&mut greeting)).await??;
    original
        .write_all(&handshake(fixture.info_hash, [75; 20], [0; 8]))
        .await?;
    primary.set_failing(true);
    backup.wait_for_announces(1, STOP_DEADLINE).await?;
    timeout(STOP_DEADLINE, async {
        let mut buffered = Vec::new();
        while read_frame(&mut original, &mut buffered).await?.is_some() {}
        return Ok::<_, anyhow::Error>(());
    })
    .await
    .context("shared tracker contact was not retired")??;
    let (mut replacement, _) = timeout(STOP_DEADLINE, listener.accept())
        .await
        .context("new tracker contact was lost during old-connection retirement")??;
    ensure!(
        backup.announces().len() == 1,
        "reconnection waited for a repeated tracker advertisement"
    );
    timeout(STOP_DEADLINE, replacement.read_exact(&mut greeting)).await??;
    let (received, _) = Handshake::deserialize(&greeting)?;
    ensure!(received.info_hash.0 == fixture.info_hash);
    replacement
        .write_all(&handshake(fixture.info_hash, [76; 20], [0; 8]))
        .await?;
    let piece_count = fixture.content.len().div_ceil(fixture.piece_length);
    let mut bitfield = vec![0; piece_count.div_ceil(8)];
    for piece in 0..piece_count {
        bitfield[piece / 8] |= 1 << (7 - piece % 8);
    }
    replacement.write_all(&wire_message(5, &bitfield)).await?;
    replacement.write_all(&wire_message(1, &[])).await?;
    let serve = async {
        let mut buffered = Vec::new();
        while let Some(frame) = read_frame(&mut replacement, &mut buffered).await? {
            if frame.first() != Some(&6) {
                continue;
            }
            ensure!(frame.len() == 13, "invalid request frame");
            let piece = u32::from_be_bytes(frame[1..5].try_into()?) as usize;
            let begin = u32::from_be_bytes(frame[5..9].try_into()?) as usize;
            let length = u32::from_be_bytes(frame[9..13].try_into()?) as usize;
            let offset = piece
                .checked_mul(fixture.piece_length)
                .and_then(|offset| offset.checked_add(begin))
                .context("request overflow")?;
            let end = offset.checked_add(length).context("request overflow")?;
            let content = fixture
                .content
                .get(offset..end)
                .context("request outside content")?;
            let mut payload = frame[1..9].to_vec();
            payload.extend_from_slice(content);
            replacement.write_all(&wire_message(7, &payload)).await?;
        }
        anyhow::bail!("replacement peer disconnected before completing transfer");
    };
    tokio::select! {
        result = serve => result?,
        result = completed(&handle) => result?,
    }
    fixture.verify(&tokio::fs::read(root.path().join(&fixture.name)).await?)?;
    downloader.shutdown().await?;
    primary.shutdown().await?;
    backup.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_stop_is_bounded_when_tracker_never_replies() -> Result<()> {
    let root = TempDir::new()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let fixture = TorrentFixture::single_file("stalled.bin", 47, 32769, 16384)?
        .with_announce(&format!("http://{}/announce", listener.local_addr()?));
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, true).await?;
    let _handle = add(&session, &fixture, AddTorrentOptions::default()).await?;
    let (mut stalled, _) = timeout(DEADLINE, listener.accept()).await??;
    let mut request = Vec::new();
    timeout(STOP_DEADLINE, async {
        while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
            ensure!(request.len() <= 16 * 1024, "oversized tracker request");
            ensure!(
                stalled.read_buf(&mut request).await? != 0,
                "tracker request closed early"
            );
        }
        return Ok::<_, anyhow::Error>(());
    })
    .await
    .context("tracker never received started request")??;
    ensure!(String::from_utf8_lossy(&request).contains("event=started"));
    timeout(Duration::from_secs(3), session.stop())
        .await
        .context("Session.stop waited for an unresponsive tracker")?;
    timeout(Duration::from_secs(1), session.stop())
        .await
        .context("repeated Session.stop waited for an unresponsive tracker")?;
    return Ok(());
}
