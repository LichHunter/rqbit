#![allow(clippy::needless_return)]

#[allow(dead_code)]
mod common;

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, ensure};
use buffers::ByteBuf;
use common::{DEADLINE, LocalSession, completed};
use librqbit::{AddTorrent, AddTorrentOptions, ListenerMode, ManagedTorrent};
use librqbit_protocol_test_support::{
    fixtures::TorrentFixture,
    peer::{handshake, wire_message},
};
use peer_binary_protocol::extended::{
    MY_EXTENDED_LT_DONTHAVE, PeerExtendedMessageIds, handshake::ExtendedHandshake,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, tcp::OwnedWriteHalf},
    sync::{Notify, mpsc, oneshot},
    task::JoinHandle,
    time::{sleep, timeout},
};

const PIECE_LENGTH: usize = 16 * 1024;
const OBSERVATION: Duration = Duration::from_millis(350);
const RECOVERY_DEADLINE: Duration = Duration::from_secs(5);

async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let length = reader
        .read_u32()
        .await
        .context("reading peer frame length")?;
    ensure!(length <= 64 * 1024, "oversized peer frame: {length}");
    let mut frame = vec![0; usize::try_from(length)?];
    reader
        .read_exact(&mut frame)
        .await
        .context("reading peer frame body")?;
    return Ok(frame);
}

struct RawSeed {
    writer: OwnedWriteHalf,
    incoming: mpsc::Receiver<Result<Vec<u8>>>,
    reader: JoinHandle<()>,
    local_message_ids: PeerExtendedMessageIds,
    local_mapping_seen: bool,
    requests_forbidden: bool,
}

impl RawSeed {
    async fn accept(
        listener: &TcpListener,
        fixture: &TorrentFixture,
        enable_fast: bool,
    ) -> Result<Self> {
        let (mut stream, address) = listener.accept().await?;
        ensure!(address.ip().is_loopback(), "non-loopback downloader");
        let mut greeting = [0; 68];
        stream.read_exact(&mut greeting).await?;
        ensure!(greeting[0] == 19 && &greeting[1..20] == b"BitTorrent protocol");
        ensure!(greeting[28..48] == fixture.info_hash);
        ensure!(
            greeting[25] & 0x10 != 0,
            "extension protocol not advertised"
        );
        ensure!(
            greeting[27] & 0x04 == if enable_fast { 0x04 } else { 0 },
            "unexpected local Fast reserved bit"
        );

        let mut reserved = [0; 8];
        reserved[5] = 0x10;
        reserved[7] = if enable_fast { 0x04 } else { 0 };
        stream
            .write_all(&handshake(fixture.info_hash, [0xa4; 20], reserved))
            .await?;
        let (mut reader, writer) = stream.into_split();
        let (sender, incoming) = mpsc::channel(64);
        let reader = tokio::spawn(async move {
            loop {
                let frame = read_frame(&mut reader).await;
                let failed = frame.is_err();
                if sender.send(frame).await.is_err() || failed {
                    return;
                }
            }
        });
        return Ok(Self {
            writer,
            incoming,
            reader,
            local_message_ids: PeerExtendedMessageIds::default(),
            local_mapping_seen: false,
            requests_forbidden: false,
        });
    }

    async fn send(&mut self, message: &[u8]) -> Result<()> {
        self.writer
            .write_all(message)
            .await
            .context("sending raw seed frame")?;
        return Ok(());
    }

    async fn receive(&mut self) -> Result<Vec<u8>> {
        let frame = self
            .incoming
            .recv()
            .await
            .context("raw seed reader stopped")??;
        if frame.starts_with(&[20, 0]) {
            let handshake: ExtendedHandshake<ByteBuf<'_>> = bencode::from_bytes(&frame[2..])
                .map_err(|error| anyhow!("invalid local extended handshake: {error}"))?;
            self.local_message_ids.apply_update(handshake.m);
            ensure!(
                self.local_message_ids.lt_donthave == Some(MY_EXTENDED_LT_DONTHAVE),
                "local lt_donthave ID was not advertised"
            );
            self.local_mapping_seen = true;
        }
        ensure!(
            !self.requests_forbidden || frame.first() != Some(&6),
            "peer A received a new request after withdrawing its only piece: {frame:?}"
        );
        return Ok(frame);
    }

    async fn receive_id(&mut self, message_id: u8) -> Result<Vec<u8>> {
        loop {
            let frame = self.receive().await?;
            if frame.first() == Some(&message_id) {
                return Ok(frame);
            }
        }
    }

    async fn observe_connected(&mut self) -> Result<()> {
        let observation = sleep(OBSERVATION);
        tokio::pin!(observation);
        loop {
            tokio::select! {
                _ = &mut observation => return Ok(()),
                frame = self.receive() => {
                    frame.context("peer A disconnected during bounded observation")?;
                }
            }
        }
    }
}

impl Drop for RawSeed {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

#[derive(Default, Debug)]
struct BridgeEvidence {
    seed_bitfield: bool,
    seed_unchoked: bool,
    downloader_interested: bool,
    seed_fast: Option<bool>,
    requests: Vec<Vec<u8>>,
    delivered_bytes: usize,
}

struct SeedBridge {
    address: SocketAddr,
    admission: Option<oneshot::Sender<()>>,
    evidence: Arc<Mutex<BridgeEvidence>>,
    changed: Arc<Notify>,
    task: JoinHandle<Result<()>>,
}

impl SeedBridge {
    async fn new(seed_address: SocketAddr) -> Result<Self> {
        ensure!(seed_address.ip().is_loopback());
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let (admission, admitted) = oneshot::channel();
        let evidence = Arc::new(Mutex::new(BridgeEvidence::default()));
        let changed = Arc::new(Notify::new());
        let task_evidence = Arc::clone(&evidence);
        let task_changed = Arc::clone(&changed);
        let task = tokio::spawn(async move {
            let (downloader, remote) = listener.accept().await?;
            ensure!(remote.ip().is_loopback());
            admitted.await.context("seed B admission gate closed")?;
            let seed = TcpStream::connect(seed_address).await?;
            let (downloader_reader, downloader_writer) = downloader.into_split();
            let (seed_reader, seed_writer) = seed.into_split();
            tokio::try_join!(
                forward(
                    downloader_reader,
                    seed_writer,
                    true,
                    Arc::clone(&task_evidence),
                    Arc::clone(&task_changed),
                ),
                forward(
                    seed_reader,
                    downloader_writer,
                    false,
                    task_evidence,
                    task_changed
                ),
            )?;
            return Ok(());
        });
        return Ok(Self {
            address,
            admission: Some(admission),
            evidence,
            changed,
            task,
        });
    }

    fn admit(&mut self) -> Result<()> {
        self.admission
            .take()
            .context("seed B was already admitted")?
            .send(())
            .map_err(|_| anyhow!("seed B gate task stopped"))?;
        return Ok(());
    }

    async fn available(&self) -> Result<()> {
        return timeout(RECOVERY_DEADLINE, async {
            loop {
                let changed = self.changed.notified();
                {
                    let evidence = self.evidence.lock().unwrap();
                    if evidence.seed_bitfield
                        && evidence.seed_unchoked
                        && evidence.downloader_interested
                    {
                        ensure!(
                            evidence.seed_fast == Some(false),
                            "seed B unexpectedly enabled Fast"
                        );
                        return Ok(());
                    }
                }
                ensure!(
                    !self.task.is_finished(),
                    "seed B bridge stopped before becoming available"
                );
                changed.await;
            }
        })
        .await
        .context("seed B never advertised availability and received Interested")?;
    }
}

impl Drop for SeedBridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn forward(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    toward_seed: bool,
    evidence: Arc<Mutex<BridgeEvidence>>,
    changed: Arc<Notify>,
) -> Result<()> {
    let mut greeting = [0; 68];
    reader.read_exact(&mut greeting).await?;
    if !toward_seed {
        evidence.lock().unwrap().seed_fast = Some(greeting[27] & 0x04 != 0);
    }
    writer.write_all(&greeting).await?;
    loop {
        let frame = read_frame(&mut reader).await?;
        {
            let mut evidence = evidence.lock().unwrap();
            match (toward_seed, frame.first()) {
                (true, Some(2)) => evidence.downloader_interested = true,
                (true, Some(6)) => evidence.requests.push(frame.clone()),
                (false, Some(1)) => evidence.seed_unchoked = true,
                (false, Some(5)) => {
                    evidence.seed_bitfield = frame.get(1).is_some_and(|bits| bits & 0x80 != 0);
                }
                (false, Some(7)) => evidence.delivered_bytes += frame.len().saturating_sub(9),
                _ => {}
            }
        }
        writer
            .write_all(&(frame.len() as u32).to_be_bytes())
            .await?;
        writer.write_all(&frame).await?;
        changed.notify_waiters();
    }
}

fn assert_original_peer_live(handle: &Arc<ManagedTorrent>, address: SocketAddr) -> Result<()> {
    let live = handle.live().context("downloader torrent is not live")?;
    let snapshot = live.per_peer_stats_snapshot(Default::default());
    let peer = snapshot
        .peers
        .get(&address.to_string())
        .context("peer A is no longer live")?;
    ensure!(peer.state == "live");
    ensure!(peer.counters.connections == 1, "peer A reconnected");
    ensure!(
        peer.counters.errors == 0,
        "peer A recorded a protocol failure"
    );
    ensure!(
        peer.counters.fetched_bytes == 0,
        "peer A supplied unexpected payload"
    );
    return Ok(());
}

async fn donthave_releases_to_alternate_seed(enable_fast: bool) -> Result<()> {
    let fixture = TorrentFixture::single_file("donthave.bin", 5403, PIECE_LENGTH, PIECE_LENGTH)?;
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    fixture.write_seed(seed_root.path())?;
    let seed_session = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
    let seed_handle = seed_session.seed(&fixture).await?;
    let seed_address = seed_session
        .listen_addr()
        .context("seed B has no listener")?;
    let mut bridge = SeedBridge::new(seed_address).await?;
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let original_address = listener.local_addr()?;
    let downloader = LocalSession::new(download_root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = downloader
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                overwrite: true,
                disable_trackers: true,
                initial_peers: Some(vec![original_address, bridge.address]),
                enable_fast,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("downloader did not return a handle")?;
    let mut original = RawSeed::accept(&listener, &fixture, enable_fast).await?;
    original.send(&wire_message(5, &[0x80])).await?;
    original.send(&wire_message(20, b"\x00d1:mdee")).await?;
    original.send(&wire_message(1, &[])).await?;
    original
        .receive_id(2)
        .await
        .context("peer A never received Interested")?;
    let request = original
        .receive_id(6)
        .await
        .context("peer A never received a real request")?;
    let mut expected_request = vec![6];
    expected_request.extend_from_slice(&0u32.to_be_bytes());
    expected_request.extend_from_slice(&0u32.to_be_bytes());
    expected_request.extend_from_slice(&(PIECE_LENGTH as u32).to_be_bytes());
    ensure!(
        request == expected_request,
        "unexpected pending chunk: {request:?}"
    );
    ensure!(
        original.local_mapping_seen,
        "local extended handshake was not observed"
    );
    ensure!(bridge.evidence.lock().unwrap().requests.is_empty());

    let mut withdrawal = vec![MY_EXTENDED_LT_DONTHAVE];
    withdrawal.extend_from_slice(&0u32.to_be_bytes());
    original.requests_forbidden = true;
    original.send(&wire_message(20, &withdrawal)).await?;
    original
        .receive_id(3)
        .await
        .context("lt_donthave did not transition to NotInterested")?;
    assert_original_peer_live(&handle, original_address)?;
    bridge.admit()?;
    bridge.available().await?;

    if enable_fast {
        original.observe_connected().await?;
        {
            let evidence = bridge.evidence.lock().unwrap();
            ensure!(
                evidence.requests.is_empty(),
                "Fast request reservation was released before RejectRequest: {evidence:?}"
            );
            ensure!(evidence.delivered_bytes == 0);
        }
        let live = handle.live().context("downloader torrent is not live")?;
        ensure!(live.stats_snapshot().downloaded_and_checked_bytes == 0);
        assert_original_peer_live(&handle, original_address)?;
        original.send(&wire_message(16, &request[1..])).await?;
    }

    timeout(RECOVERY_DEADLINE, completed(&handle))
        .await
        .context("withdrawn piece was not promptly recovered from seed B")??;
    fixture.verify(&tokio::fs::read(download_root.path().join(&fixture.name)).await?)?;
    {
        let evidence = bridge.evidence.lock().unwrap();
        ensure!(
            evidence.requests == vec![request],
            "unexpected alternate requests: {evidence:?}"
        );
        ensure!(evidence.delivered_bytes == fixture.content.len());
    }
    ensure!(
        seed_handle
            .live()
            .context("seed B is no longer live")?
            .get_uploaded_bytes()
            == fixture.content.len() as u64
    );
    original.send(&[0; 4]).await?;
    original.observe_connected().await?;
    assert_original_peer_live(&handle, original_address)?;
    downloader.shutdown().await?;
    seed_session.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_donthave_discards_inflight_and_recovers_without_disconnect() -> Result<()> {
    return timeout(DEADLINE, donthave_releases_to_alternate_seed(false))
        .await
        .context("legacy lt_donthave scenario timed out")?;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fast_donthave_retains_inflight_until_exact_reject_then_recovers() -> Result<()> {
    return timeout(DEADLINE, donthave_releases_to_alternate_seed(true))
        .await
        .context("Fast lt_donthave scenario timed out")?;
}
