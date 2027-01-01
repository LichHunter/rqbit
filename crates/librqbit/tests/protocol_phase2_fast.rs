#![allow(clippy::needless_return)]

#[allow(dead_code)]
mod common;

use std::{
    collections::HashSet, io::ErrorKind, net::SocketAddr, num::NonZeroU32, path::Path, sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, ListenerMode, ListenerOptions,
    ManagedTorrent, Session, SessionOptions, limits::LimitsConfig,
};
use librqbit_core::hash_id::Id20;
use librqbit_protocol_test_support::{
    fixtures::TorrentFixture,
    peer::{Direction, PeerStep, ScriptedPeer, TranscriptEntry, handshake, wire_message},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::yield_now,
    time::{Instant, timeout, timeout_at},
};

const DEADLINE: Duration = Duration::from_secs(45);
const OBSERVATION: Duration = Duration::from_millis(250);
const DISCONNECT_DEADLINE: Duration = Duration::from_secs(5);
const PIECE_LENGTH: usize = 16384;
const LOCAL_ID: [u8; 20] = *b"-P2FAST-000000000000";
const REMOTE_ID: [u8; 20] = *b"-P2PEER-000000000000";

type Block = (u32, u32, u32);

struct FastSession(Arc<Session>);

impl FastSession {
    async fn new(root: &Path, upload_bps: Option<NonZeroU32>) -> Result<Self> {
        return Ok(Self(
            Session::new_with_opts(
                root.to_owned(),
                SessionOptions {
                    dht: None,
                    persistence: None,
                    disable_trackers: true,
                    disable_local_service_discovery: true,
                    ipv4_only: true,
                    peer_id: Some(Id20::new(LOCAL_ID)),
                    runtime_worker_threads: Some(1),
                    listen: Some(ListenerOptions {
                        mode: ListenerMode::TcpOnly,
                        listen_addr: ([127, 0, 0, 1], 0).into(),
                        ipv4_only: true,
                        enable_upnp_port_forwarding: false,
                        ..Default::default()
                    }),
                    // The peers are scripted: no MSE key exchange in front of their handshake.
                    connect: Some(ConnectionOptions {
                        peer_opts: Some(common::plain_peer_opts()),
                        ..Default::default()
                    }),
                    ratelimits: LimitsConfig {
                        upload_bps,
                        download_bps: None,
                    },
                    ..Default::default()
                },
            )
            .await?,
        ));
    }

    async fn add(
        &self,
        fixture: &TorrentFixture,
        mut options: AddTorrentOptions,
    ) -> Result<Arc<ManagedTorrent>> {
        options.overwrite = true;
        options.disable_trackers = true;
        let handle = self
            .0
            .add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(options),
            )
            .await?
            .into_handle()
            .context("missing Fast test torrent handle")?;
        timeout(DEADLINE, async {
            while handle.live().is_none() {
                yield_now().await;
            }
        })
        .await
        .context("Fast test torrent never became live")?;
        return Ok(handle);
    }

    fn address(&self) -> Result<SocketAddr> {
        let address = self.0.listen_addr().context("missing TCP listener")?;
        ensure!(address.ip().is_loopback() && address.is_ipv4());
        return Ok(address);
    }

    async fn shutdown(&self) -> Result<()> {
        timeout(Duration::from_secs(5), self.0.stop())
            .await
            .context("Fast test session shutdown timed out")?;
        return Ok(());
    }
}

impl Drop for FastSession {
    fn drop(&mut self) {
        self.0.cancellation_token().cancel();
    }
}

struct RawPeer {
    stream: TcpStream,
    buffered: Vec<u8>,
    transcript: Vec<TranscriptEntry>,
}

impl RawPeer {
    async fn connect(
        session: &FastSession,
        fixture: &TorrentFixture,
        local_fast: bool,
        remote_fast: bool,
        peer_id: [u8; 20],
        initial: Option<Vec<u8>>,
    ) -> Result<Self> {
        let mut peer = Self {
            stream: TcpStream::connect(session.address()?).await?,
            buffered: Vec::new(),
            transcript: Vec::new(),
        };
        peer.stream.set_nodelay(true)?;
        let mut remote_reserved = [0; 8];
        remote_reserved[7] = if remote_fast { 0x04 } else { 0 };
        peer.send(handshake(fixture.info_hash, peer_id, remote_reserved))
            .await?;
        let mut response = vec![0; 68];
        peer.stream.read_exact(&mut response).await?;
        let mut local_reserved = [0; 8];
        local_reserved[5] = 0x10;
        local_reserved[7] = if local_fast { 0x04 } else { 0 };
        ensure!(
            response == handshake(fixture.info_hash, LOCAL_ID, local_reserved),
            "unexpected handshake: {response:?}"
        );
        peer.transcript.push(TranscriptEntry {
            direction: Direction::Received,
            bytes: response,
        });
        if let Some(expected) = initial {
            let first = peer.required_frame().await?;
            ensure!(
                first == expected,
                "unexpected initial availability: {first:?}"
            );
        }
        // Peers start choked: until this peer shows interest there is no Unchoke, only
        // the AllowedFast set (Fast-to-Fast).
        let deadline = Instant::now() + OBSERVATION;
        loop {
            let frame = match timeout_at(deadline, peer.read_frame()).await {
                Err(_) => break,
                Ok(frame) => frame?.with_context(|| {
                    format!("peer disconnected; transcript: {:?}", peer.transcript)
                })?,
            };
            match frame_id(&frame) {
                Some(17) if local_fast && remote_fast => {
                    ensure!(frame.len() == 9, "malformed AllowedFast: {frame:?}");
                }
                _ => bail!("unexpected frame before interest: {frame:?}"),
            }
        }
        return Ok(peer);
    }

    async fn send(&mut self, bytes: Vec<u8>) -> Result<()> {
        return self.send_batch(vec![bytes]).await;
    }

    async fn send_batch(&mut self, frames: Vec<Vec<u8>>) -> Result<()> {
        let bytes: Vec<u8> = frames.iter().flatten().copied().collect();
        self.stream.write_all(&bytes).await?;
        self.transcript
            .extend(frames.into_iter().map(|bytes| TranscriptEntry {
                direction: Direction::Sent,
                bytes,
            }));
        return Ok(());
    }

    async fn read_frame(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            if self.buffered.len() >= 4 {
                let length = word(&self.buffered, 0) as usize;
                ensure!(length <= 64 * 1024, "oversized frame: {length}");
                if self.buffered.len() >= 4 + length {
                    let frame: Vec<u8> = self.buffered.drain(..4 + length).collect();
                    self.transcript.push(TranscriptEntry {
                        direction: Direction::Received,
                        bytes: frame.clone(),
                    });
                    return Ok(Some(frame));
                }
            }
            match self.stream.read_buf(&mut self.buffered).await {
                Ok(0) => {
                    ensure!(self.buffered.is_empty(), "peer truncated a frame");
                    return Ok(None);
                }
                Ok(_) => {}
                Err(error) if error.kind() == ErrorKind::ConnectionReset => {
                    ensure!(self.buffered.is_empty(), "peer reset during a frame");
                    return Ok(None);
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    async fn required_frame(&mut self) -> Result<Vec<u8>> {
        let frame = timeout(DISCONNECT_DEADLINE, self.read_frame())
            .await
            .with_context(|| format!("frame timed out; transcript: {:?}", self.transcript))??;
        return frame
            .with_context(|| format!("unexpected disconnect; transcript: {:?}", self.transcript));
    }

    async fn wait_for_id(&mut self, expected: u8) -> Result<Vec<u8>> {
        loop {
            let frame = self.required_frame().await?;
            if frame_id(&frame) == Some(expected) {
                return Ok(frame);
            }
        }
    }

    async fn observe(&mut self, duration: Duration) -> Result<()> {
        let deadline = Instant::now() + duration;
        loop {
            match timeout_at(deadline, self.read_frame()).await {
                Err(_) => return Ok(()),
                Ok(Ok(Some(_))) => {}
                Ok(Ok(None)) => bail!("peer disconnected; transcript: {:?}", self.transcript),
                Ok(Err(error)) => return Err(error),
            }
        }
    }

    async fn expect_disconnect(&mut self) -> Result<()> {
        return timeout(DISCONNECT_DEADLINE, async {
            while self.read_frame().await?.is_some() {}
            return Ok(());
        })
        .await
        .with_context(|| format!("peer stayed connected; transcript: {:?}", self.transcript))?;
    }

    fn frames(&self, message_id: u8) -> impl Iterator<Item = &[u8]> {
        return self
            .transcript
            .iter()
            .filter(move |entry| {
                entry.direction == Direction::Received && frame_id(&entry.bytes) == Some(message_id)
            })
            .map(|entry| entry.bytes.as_slice());
    }

    fn assert_initial_count(&self, expected: usize) {
        let count = [5, 14, 15]
            .into_iter()
            .map(|message_id| self.frames(message_id).count())
            .sum::<usize>();
        assert_eq!(count, expected, "transcript: {:?}", self.transcript);
    }

    fn assert_no_requests(&self) {
        assert_eq!(
            self.frames(6).count(),
            0,
            "unexpected Request; transcript: {:?}",
            self.transcript
        );
    }
}

fn frame_id(frame: &[u8]) -> Option<u8> {
    return frame.get(4).copied();
}

fn word(bytes: &[u8], offset: usize) -> u32 {
    return u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap());
}

fn request(message_id: u8, block: Block) -> Vec<u8> {
    let mut payload = Vec::with_capacity(12);
    payload.extend_from_slice(&block.0.to_be_bytes());
    payload.extend_from_slice(&block.1.to_be_bytes());
    payload.extend_from_slice(&block.2.to_be_bytes());
    return wire_message(message_id, &payload);
}

fn decode_request(frame: &[u8]) -> Result<Block> {
    ensure!(frame.len() == 17 && frame_id(frame) == Some(6));
    return Ok((word(frame, 5), word(frame, 9), word(frame, 13)));
}

fn piece(block: Block, content: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(8 + content.len());
    payload.extend_from_slice(&block.0.to_be_bytes());
    payload.extend_from_slice(&block.1.to_be_bytes());
    payload.extend_from_slice(content);
    return wire_message(7, &payload);
}

fn block_content(fixture: &TorrentFixture, block: Block) -> Result<&[u8]> {
    let start = usize::try_from(block.0)?
        .checked_mul(fixture.piece_length)
        .and_then(|offset| offset.checked_add(block.1 as usize))
        .context("block offset overflow")?;
    let end = start
        .checked_add(block.2 as usize)
        .context("block end overflow")?;
    ensure!(block.2 > 0 && block.2 as usize <= PIECE_LENGTH);
    ensure!(block.1 as usize + block.2 as usize <= fixture.piece_length);
    return fixture
        .content
        .get(start..end)
        .context("out-of-range Request");
}

async fn completed_and_verified(
    handle: &Arc<ManagedTorrent>,
    fixture: &TorrentFixture,
    root: &Path,
) -> Result<()> {
    handle.wait_until_completed().await?;
    fixture.verify(&tokio::fs::read(root.join(&fixture.name)).await?)?;
    return Ok(());
}

async fn serve_download(
    peer: &mut RawPeer,
    handle: &Arc<ManagedTorrent>,
    fixture: &TorrentFixture,
) -> Result<Vec<Block>> {
    let mut served = Vec::new();
    let mut unique = HashSet::new();
    loop {
        tokio::select! {
            result = handle.wait_until_completed() => {
                result?;
                return Ok(served);
            }
            frame = peer.read_frame() => {
                let Some(frame) = frame? else {
                    ensure!(handle.stats().finished, "peer disconnected before completion");
                    return Ok(served);
                };
                if frame_id(&frame) == Some(6) {
                    let block = decode_request(&frame)?;
                    ensure!(unique.insert(block), "duplicate Request: {block:?}");
                    peer.send(piece(block, block_content(fixture, block)?)).await?;
                    served.push(block);
                }
            }
        }
    }
}

async fn upload_response(peer: &mut RawPeer, fixture: &TorrentFixture, block: Block) -> Result<u8> {
    loop {
        let frame = peer.required_frame().await?;
        match frame_id(&frame) {
            Some(7) => {
                ensure!(frame == piece(block, block_content(fixture, block)?));
                return Ok(7);
            }
            Some(16) => {
                ensure!(frame == request(16, block));
                return Ok(16);
            }
            _ => {}
        }
    }
}

fn outcome_count(peer: &RawPeer, block: Block) -> usize {
    return peer
        .frames(7)
        .chain(peer.frames(16))
        .filter(|frame| frame.len() >= 13 && word(frame, 5) == block.0 && word(frame, 9) == block.1)
        .count();
}

fn expected_transcript(script: &[PeerStep]) -> Vec<TranscriptEntry> {
    return script
        .iter()
        .filter_map(|step| match step {
            PeerStep::Send(bytes) => Some(TranscriptEntry {
                direction: Direction::Sent,
                bytes: bytes.clone(),
            }),
            PeerStep::Expect(bytes) => Some(TranscriptEntry {
                direction: Direction::Received,
                bytes: bytes.clone(),
            }),
            _ => None,
        })
        .collect();
}

async fn scripted_legacy_download(enable_fast: Option<bool>) -> Result<()> {
    let fixture = TorrentFixture::single_file("legacy-fast.bin", 201, PIECE_LENGTH, PIECE_LENGTH)?;
    let root = TempDir::new()?;
    let session = FastSession::new(root.path(), None).await?;
    let mut reserved = [0; 8];
    reserved[5] = 0x10;
    reserved[7] = if enable_fast == Some(true) { 0x04 } else { 0 };
    let block = (0, 0, PIECE_LENGTH as u32);
    let script = vec![
        PeerStep::Expect(handshake(fixture.info_hash, LOCAL_ID, reserved)),
        PeerStep::Send(handshake(fixture.info_hash, REMOTE_ID, [0; 8])),
        PeerStep::Send(wire_message(5, &[0x80])),
        PeerStep::Expect(wire_message(2, &[])),
        PeerStep::Send(wire_message(1, &[])),
        PeerStep::Expect(request(6, block)),
        PeerStep::Send(piece(block, &fixture.content)),
        PeerStep::Expect(wire_message(3, &[])),
        PeerStep::Barrier("verified".into()),
    ];
    let expected = expected_transcript(&script);
    let peer = ScriptedPeer::bind(script, DEADLINE)?;
    let mut options = AddTorrentOptions {
        initial_peers: Some(vec![peer.address()]),
        ..Default::default()
    };
    ensure!(!options.enable_fast, "ordinary defaults enabled Fast");
    if let Some(enabled) = enable_fast {
        options.enable_fast = enabled;
    }
    let handle = session.add(&fixture, options).await?;
    completed_and_verified(&handle, &fixture, root.path()).await?;
    peer.release("verified").await?;
    assert_eq!(peer.finish().await?, expected);
    session.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ordinary_defaults_preserve_exact_legacy_download_transcript() -> Result<()> {
    return timeout(DEADLINE, scripted_legacy_download(None))
        .await
        .context("default legacy download timed out")?;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_opt_in_with_legacy_peer_preserves_legacy_download() -> Result<()> {
    return timeout(DEADLINE, scripted_legacy_download(Some(true)))
        .await
        .context("Fast-to-legacy fallback download timed out")?;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_initial_availability_is_exclusive_and_transfers_real_bytes() -> Result<()> {
    return timeout(DEADLINE, async {
        for present_pieces in 0usize..=2 {
            let fixture = TorrentFixture::single_file(
                "fast-initial.bin",
                211 + present_pieces as u64,
                2 * PIECE_LENGTH,
                PIECE_LENGTH,
            )?;
            let root = TempDir::new()?;
            if present_pieces > 0 {
                let mut content = fixture.content.clone();
                content[present_pieces * PIECE_LENGTH..].fill(0);
                tokio::fs::write(root.path().join(&fixture.name), content).await?;
            }
            let session = FastSession::new(root.path(), None).await?;
            let handle = session
                .add(
                    &fixture,
                    AddTorrentOptions {
                        enable_fast: true,
                        ..Default::default()
                    },
                )
                .await?;
            let initial = match present_pieces {
                0 => wire_message(15, &[]),
                1 => wire_message(5, &[0x80]),
                _ => wire_message(14, &[]),
            };
            let mut peer =
                RawPeer::connect(&session, &fixture, true, true, REMOTE_ID, Some(initial)).await?;
            peer.assert_initial_count(1);
            if present_pieces == 2 {
                peer.send_batch(vec![wire_message(15, &[]), wire_message(2, &[])])
                    .await?;
                let mut received = Vec::new();
                for index in 0..2 {
                    let block = (index, 0, PIECE_LENGTH as u32);
                    peer.send(request(6, block)).await?;
                    ensure!(upload_response(&mut peer, &fixture, block).await? == 7);
                    let frame = peer.frames(7).last().context("missing uploaded Piece")?;
                    received.extend_from_slice(&frame[13..]);
                }
                fixture.verify(&received)?;
            } else {
                let availability = if present_pieces == 0 {
                    wire_message(14, &[])
                } else {
                    wire_message(5, &[0xc0])
                };
                peer.send_batch(vec![availability, wire_message(1, &[])])
                    .await?;
                let served = serve_download(&mut peer, &handle, &fixture).await?;
                let expected: HashSet<Block> = (present_pieces as u32..2)
                    .map(|index| (index, 0, PIECE_LENGTH as u32))
                    .collect();
                assert_eq!(served.into_iter().collect::<HashSet<_>>(), expected);
                completed_and_verified(&handle, &fixture, root.path()).await?;
            }
            peer.assert_initial_count(1);
            session.shutdown().await?;
        }
        return Ok(());
    })
    .await
    .context("Fast initial availability transfer matrix timed out")?;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_messages_without_mutual_capability_disconnect() -> Result<()> {
    return timeout(DEADLINE, async {
        for (local_fast, remote_fast) in [(false, false), (false, true), (true, false)] {
            for forbidden in [
                wire_message(13, &0u32.to_be_bytes()),
                wire_message(14, &[]),
                wire_message(15, &[]),
                request(16, (0, 0, PIECE_LENGTH as u32)),
                wire_message(17, &0u32.to_be_bytes()),
            ] {
                let fixture =
                    TorrentFixture::single_file("no-fast.bin", 223, PIECE_LENGTH, PIECE_LENGTH)?;
                let root = TempDir::new()?;
                let session = FastSession::new(root.path(), None).await?;
                session
                    .add(
                        &fixture,
                        AddTorrentOptions {
                            enable_fast: local_fast,
                            ..Default::default()
                        },
                    )
                    .await?;
                let mut peer =
                    RawPeer::connect(&session, &fixture, local_fast, remote_fast, REMOTE_ID, None)
                        .await?;
                peer.assert_initial_count(0);
                peer.send(forbidden.clone()).await?;
                peer.expect_disconnect().await.with_context(|| {
                    format!(
                        "local_fast={local_fast}, remote_fast={remote_fast}, frame={forbidden:?}"
                    )
                })?;
                for message_id in 13..=17 {
                    assert_eq!(peer.frames(message_id).count(), 0);
                }
                session.shutdown().await?;
            }
        }
        return Ok(());
    })
    .await
    .context("unnegotiated Fast message matrix timed out")?;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_or_conflicting_fast_initial_availability_disconnects() -> Result<()> {
    return timeout(DEADLINE, async {
        for first in [
            wire_message(14, &[]),
            wire_message(15, &[]),
            wire_message(5, &[0xc0]),
        ] {
            for second in [
                wire_message(14, &[]),
                wire_message(15, &[]),
                wire_message(5, &[0xc0]),
            ] {
                let fixture = TorrentFixture::single_file(
                    "duplicate-fast-initial.bin",
                    227,
                    2 * PIECE_LENGTH,
                    PIECE_LENGTH,
                )?;
                let root = TempDir::new()?;
                let session = FastSession::new(root.path(), None).await?;
                session
                    .add(
                        &fixture,
                        AddTorrentOptions {
                            enable_fast: true,
                            ..Default::default()
                        },
                    )
                    .await?;
                let mut peer = RawPeer::connect(
                    &session,
                    &fixture,
                    true,
                    true,
                    REMOTE_ID,
                    Some(wire_message(15, &[])),
                )
                .await?;
                peer.send_batch(vec![first.clone(), second.clone()]).await?;
                peer.expect_disconnect()
                    .await
                    .with_context(|| format!("first={first:?}, second={second:?}"))?;
                peer.assert_initial_count(1);
                session.shutdown().await?;
            }
        }
        return Ok(());
    })
    .await
    .context("duplicate Fast initial availability matrix timed out")?;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allowed_fast_while_choked_requires_both_offer_and_real_availability() -> Result<()> {
    return timeout(DEADLINE, async {
        let fixture =
            TorrentFixture::single_file("allowed-fast.bin", 229, 2 * PIECE_LENGTH, PIECE_LENGTH)?;
        let root = TempDir::new()?;
        let session = FastSession::new(root.path(), None).await?;
        let handle = session
            .add(
                &fixture,
                AddTorrentOptions {
                    enable_fast: true,
                    ..Default::default()
                },
            )
            .await?;
        let mut peer = RawPeer::connect(
            &session,
            &fixture,
            true,
            true,
            REMOTE_ID,
            Some(wire_message(15, &[])),
        )
        .await?;
        peer.send_batch(vec![
            wire_message(15, &[]),
            wire_message(13, &0u32.to_be_bytes()),
            wire_message(17, &0u32.to_be_bytes()),
        ])
        .await?;
        peer.observe(OBSERVATION).await?;
        peer.assert_no_requests();
        peer.send(wire_message(4, &1u32.to_be_bytes())).await?;
        peer.wait_for_id(2).await?;
        peer.observe(OBSERVATION).await?;
        peer.assert_no_requests();
        peer.send(wire_message(4, &0u32.to_be_bytes())).await?;
        let allowed = decode_request(&peer.wait_for_id(6).await?)?;
        assert_eq!(allowed, (0, 0, PIECE_LENGTH as u32));
        peer.send(piece(allowed, block_content(&fixture, allowed)?))
            .await?;
        peer.observe(OBSERVATION).await?;
        assert_eq!(
            peer.frames(6).count(),
            1,
            "transcript: {:?}",
            peer.transcript
        );
        ensure!(
            !handle.stats().finished,
            "unoffered piece was downloaded while choked"
        );
        peer.send(wire_message(1, &[])).await?;
        let served = serve_download(&mut peer, &handle, &fixture).await?;
        assert_eq!(served, [(1, 0, PIECE_LENGTH as u32)]);
        completed_and_verified(&handle, &fixture, root.path()).await?;
        peer.assert_initial_count(1);
        session.shutdown().await?;
        return Ok(());
    })
    .await
    .context("choked AllowedFast availability scenario timed out")?;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reject_request_releases_reservation_for_another_peer() -> Result<()> {
    return timeout(DEADLINE, async {
        let fixture =
            TorrentFixture::single_file("reject-fast.bin", 233, PIECE_LENGTH, PIECE_LENGTH)?;
        let root = TempDir::new()?;
        let session = FastSession::new(root.path(), None).await?;
        let handle = session
            .add(
                &fixture,
                AddTorrentOptions {
                    enable_fast: true,
                    ..Default::default()
                },
            )
            .await?;
        let mut rejecting = RawPeer::connect(
            &session,
            &fixture,
            true,
            true,
            REMOTE_ID,
            Some(wire_message(15, &[])),
        )
        .await?;
        rejecting
            .send_batch(vec![
                wire_message(14, &[]),
                wire_message(17, &0u32.to_be_bytes()),
            ])
            .await?;
        let rejected = decode_request(&rejecting.wait_for_id(6).await?)?;
        assert_eq!(rejected, (0, 0, PIECE_LENGTH as u32));
        rejecting.send(request(16, rejected)).await?;
        let mut recovery = RawPeer::connect(
            &session,
            &fixture,
            true,
            true,
            [0x72; 20],
            Some(wire_message(15, &[])),
        )
        .await?;
        recovery
            .send_batch(vec![wire_message(14, &[]), wire_message(1, &[])])
            .await?;
        assert_eq!(
            serve_download(&mut recovery, &handle, &fixture).await?,
            [rejected]
        );
        completed_and_verified(&handle, &fixture, root.path()).await?;
        rejecting.assert_initial_count(1);
        recovery.assert_initial_count(1);
        session.shutdown().await?;
        return Ok(());
    })
    .await
    .context("Fast RejectRequest recovery timed out")?;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_choke_retains_pending_request_and_accepts_its_piece() -> Result<()> {
    return timeout(DEADLINE, async {
        let fixture =
            TorrentFixture::single_file("choke-fast.bin", 239, PIECE_LENGTH, PIECE_LENGTH)?;
        let root = TempDir::new()?;
        let session = FastSession::new(root.path(), None).await?;
        let handle = session
            .add(
                &fixture,
                AddTorrentOptions {
                    enable_fast: true,
                    ..Default::default()
                },
            )
            .await?;
        let mut pending = RawPeer::connect(
            &session,
            &fixture,
            true,
            true,
            REMOTE_ID,
            Some(wire_message(15, &[])),
        )
        .await?;
        pending
            .send_batch(vec![wire_message(14, &[]), wire_message(1, &[])])
            .await?;
        let outstanding = decode_request(&pending.wait_for_id(6).await?)?;
        assert_eq!(outstanding, (0, 0, PIECE_LENGTH as u32));
        pending.send(wire_message(0, &[])).await?;
        pending.observe(OBSERVATION).await?;
        ensure!(
            pending.frames(8).next().is_none(),
            "Choke canceled a Fast request"
        );
        let mut contender = RawPeer::connect(
            &session,
            &fixture,
            true,
            true,
            [0x73; 20],
            Some(wire_message(15, &[])),
        )
        .await?;
        contender
            .send_batch(vec![wire_message(14, &[]), wire_message(1, &[])])
            .await?;
        contender.wait_for_id(2).await?;
        contender.observe(OBSERVATION).await?;
        contender.assert_no_requests();
        pending
            .send(piece(outstanding, block_content(&fixture, outstanding)?))
            .await?;
        completed_and_verified(&handle, &fixture, root.path()).await?;
        assert_eq!(pending.frames(6).count(), 1);
        ensure!(pending.frames(8).next().is_none());
        contender.assert_no_requests();
        pending.assert_initial_count(1);
        contender.assert_initial_count(1);
        session.shutdown().await?;
        return Ok(());
    })
    .await
    .context("Fast Choke pending-request preservation timed out")?;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn canceled_fast_upload_has_exactly_one_outcome_and_can_be_requested_again() -> Result<()> {
    return timeout(DEADLINE, async {
        let fixture =
            TorrentFixture::single_file("cancel-fast.bin", 241, 2 * PIECE_LENGTH, PIECE_LENGTH)?;
        let root = TempDir::new()?;
        fixture.write_seed(root.path())?;
        let session = FastSession::new(root.path(), NonZeroU32::new(PIECE_LENGTH as u32)).await?;
        let handle = session
            .add(
                &fixture,
                AddTorrentOptions {
                    enable_fast: true,
                    ..Default::default()
                },
            )
            .await?;
        handle.wait_until_completed().await?;
        let mut peer = RawPeer::connect(
            &session,
            &fixture,
            true,
            true,
            REMOTE_ID,
            Some(wire_message(14, &[])),
        )
        .await?;
        peer.send_batch(vec![wire_message(15, &[]), wire_message(2, &[])])
            .await?;
        let first = (0, 0, PIECE_LENGTH as u32);
        peer.send(request(6, first)).await?;
        ensure!(upload_response(&mut peer, &fixture, first).await? == 7);
        let mut downloaded = peer.frames(7).last().context("missing first Piece")?[13..].to_vec();
        let canceled = (1, 0, PIECE_LENGTH as u32);
        peer.send_batch(vec![request(6, canceled), request(8, canceled)])
            .await?;
        let outcome = upload_response(&mut peer, &fixture, canceled).await?;
        ensure!(matches!(outcome, 7 | 16));
        peer.observe(Duration::from_millis(1250)).await?;
        assert_eq!(outcome_count(&peer, first), 1);
        assert_eq!(
            outcome_count(&peer, canceled),
            1,
            "transcript: {:?}",
            peer.transcript
        );
        peer.send(request(6, canceled)).await?;
        ensure!(upload_response(&mut peer, &fixture, canceled).await? == 7);
        downloaded.extend_from_slice(
            &peer
                .frames(7)
                .last()
                .context("missing re-requested Piece")?[13..],
        );
        fixture.verify(&downloaded)?;
        peer.observe(OBSERVATION).await?;
        assert_eq!(
            outcome_count(&peer, canceled),
            2,
            "transcript: {:?}",
            peer.transcript
        );
        peer.assert_initial_count(1);
        session.shutdown().await?;
        return Ok(());
    })
    .await
    .context("Fast canceled upload outcome scenario timed out")?;
}
