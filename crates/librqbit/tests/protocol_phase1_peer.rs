#![allow(clippy::needless_return)]

#[allow(dead_code)]
mod common;

use std::{collections::HashSet, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, ListenerMode, ListenerOptions,
    ManagedTorrent, Session, SessionOptions,
};
use librqbit_core::hash_id::Id20;
use librqbit_protocol_test_support::{
    fixtures::TorrentFixture,
    peer::{Direction, PeerStep, ScriptedPeer, TranscriptEntry, handshake, wire_message},
};
use tempfile::TempDir;
use tokio::{task::yield_now, time::timeout};

const DEADLINE: Duration = Duration::from_secs(30);
const LOCAL_ID: [u8; 20] = *b"-P1TEST-000000000000";
const REMOTE_ID: [u8; 20] = *b"-P1PEER-000000000000";
const PIECE_LENGTH: usize = 16384;

struct LocalSession(Arc<Session>);

impl LocalSession {
    async fn new(root: &Path) -> Result<Self> {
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
                    ..Default::default()
                },
            )
            .await?,
        ));
    }

    async fn add(
        &self,
        fixture: &TorrentFixture,
        peer: &ScriptedPeer,
    ) -> Result<Arc<ManagedTorrent>> {
        let handle = self
            .0
            .add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    overwrite: true,
                    disable_trackers: true,
                    initial_peers: Some(vec![peer.address()]),
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .context("missing torrent handle")?;
        timeout(DEADLINE, async {
            while handle.live().is_none() {
                yield_now().await;
            }
        })
        .await
        .context("torrent did not become live")?;
        return Ok(handle);
    }
}

impl Drop for LocalSession {
    fn drop(&mut self) {
        self.0.cancellation_token().cancel();
    }
}

fn request(id: u8, index: u32, begin: u32, length: u32) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&index.to_be_bytes());
    payload.extend_from_slice(&begin.to_be_bytes());
    payload.extend_from_slice(&length.to_be_bytes());
    return wire_message(id, &payload);
}

fn piece(index: u32, content: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&index.to_be_bytes());
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(content);
    return wire_message(7, &payload);
}

fn introduction(fixture: &TorrentFixture) -> Vec<PeerStep> {
    let mut reserved = [0; 8];
    reserved[5] = 0x10;
    return vec![
        PeerStep::Expect(handshake(fixture.info_hash, LOCAL_ID, reserved)),
        PeerStep::Barrier("handshake".into()),
        PeerStep::Send(handshake(fixture.info_hash, REMOTE_ID, [0; 8])),
    ];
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
            PeerStep::Barrier(_)
            | PeerStep::ExpectHandshake { .. }
            | PeerStep::ExpectSilence(_) => None,
        })
        .collect();
}

async fn received(peer: &ScriptedPeer, message: &[u8], occurrence: usize) -> Result<()> {
    timeout(DEADLINE, async {
        loop {
            let count = peer
                .transcript()
                .iter()
                .filter(|entry| entry.direction == Direction::Received && entry.bytes == message)
                .count();
            if count >= occurrence {
                return;
            }
            yield_now().await;
        }
    })
    .await
    .with_context(|| {
        format!(
            "missing message {message:?}; transcript {:?}",
            peer.transcript()
        )
    })?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interest_tracks_availability_selection_streaming_and_completion() -> Result<()> {
    return timeout(DEADLINE, async {
        let fixture =
            TorrentFixture::single_file("interest.bin", 31, 2 * PIECE_LENGTH, PIECE_LENGTH)?;
        let root = TempDir::new()?;
        let session = LocalSession::new(root.path()).await?;
        let mut script = introduction(&fixture);
        script.extend([
            PeerStep::Send(wire_message(5, &[0x80])),
            PeerStep::Expect(wire_message(2, &[])),
            PeerStep::Barrier("selection_off".into()),
            PeerStep::Expect(wire_message(3, &[])),
            PeerStep::Barrier("stream_on".into()),
            PeerStep::Expect(wire_message(2, &[])),
            PeerStep::Barrier("stream_off".into()),
            PeerStep::Expect(wire_message(3, &[])),
            PeerStep::Barrier("selection_on".into()),
            PeerStep::Expect(wire_message(2, &[])),
            PeerStep::Send(wire_message(1, &[])),
            PeerStep::Expect(request(6, 0, 0, PIECE_LENGTH as u32)),
            PeerStep::Send(piece(0, &fixture.content[..PIECE_LENGTH])),
            PeerStep::Expect(wire_message(3, &[])),
            PeerStep::Send(wire_message(4, &1u32.to_be_bytes())),
            PeerStep::Expect(wire_message(2, &[])),
            PeerStep::Expect(request(6, 1, 0, PIECE_LENGTH as u32)),
            // Peers start choked: interest earns an unchoke and losing it gives the slot back.
            PeerStep::Send(wire_message(2, &[])),
            PeerStep::Expect(wire_message(1, &[])),
            PeerStep::Send(wire_message(3, &[])),
            PeerStep::Expect(wire_message(0, &[])),
            PeerStep::Send(piece(1, &fixture.content[PIECE_LENGTH..])),
            PeerStep::Expect(wire_message(3, &[])),
        ]);
        let expected = expected_transcript(&script);
        let peer = ScriptedPeer::bind(script, DEADLINE)?;
        let handle = session.add(&fixture, &peer).await?;
        peer.release("handshake").await?;
        received(&peer, &wire_message(2, &[]), 1).await?;
        session
            .0
            .update_only_files(&handle, &HashSet::new())
            .await?;
        peer.release("selection_off").await?;
        received(&peer, &wire_message(3, &[]), 1).await?;
        let stream = handle.clone().stream(0).await?;
        peer.release("stream_on").await?;
        received(&peer, &wire_message(2, &[]), 2).await?;
        drop(stream);
        peer.release("stream_off").await?;
        received(&peer, &wire_message(3, &[]), 2).await?;
        session
            .0
            .update_only_files(&handle, &HashSet::from([0]))
            .await?;
        peer.release("selection_on").await?;
        assert_eq!(peer.finish().await?, expected);
        handle.wait_until_completed().await?;
        fixture.verify(&tokio::fs::read(root.path().join(&fixture.name)).await?)?;
        session.0.stop().await;
        return Ok(());
    })
    .await
    .context("interest scenario timed out")?;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_retracts_duplicate_pending_uploads_and_allows_identical_rerequests() -> Result<()> {
    return timeout(DEADLINE, async {
        let fixture =
            TorrentFixture::single_file("cancel.bin", 42, 2 * PIECE_LENGTH, PIECE_LENGTH)?;
        let root = TempDir::new()?;
        let mut partial = fixture.content.clone();
        partial[PIECE_LENGTH..].fill(0);
        tokio::fs::write(root.path().join(&fixture.name), partial).await?;
        let session = LocalSession::new(root.path()).await?;
        let mut script = introduction(&fixture);
        script.extend([
            PeerStep::Expect(wire_message(5, &[0x80])),
            PeerStep::Send(wire_message(5, &[0x80])),
            // Peers start choked: requests are only served after the peer showed interest.
            PeerStep::Send(wire_message(2, &[])),
            PeerStep::Expect(wire_message(1, &[])),
            PeerStep::Send(request(8, 0, 0, PIECE_LENGTH as u32)),
            PeerStep::Send(request(6, 0, 0, PIECE_LENGTH as u32)),
            PeerStep::Send(request(6, 0, 0, PIECE_LENGTH as u32)),
            PeerStep::Send(request(8, 1, 0, PIECE_LENGTH as u32)),
            PeerStep::Send(request(8, 0, 1, PIECE_LENGTH as u32)),
            PeerStep::Send(request(8, 0, 0, PIECE_LENGTH as u32 - 1)),
            PeerStep::Send(request(8, 0, 0, PIECE_LENGTH as u32)),
            PeerStep::Send(wire_message(4, &1u32.to_be_bytes())),
            PeerStep::Expect(wire_message(2, &[])),
            PeerStep::Barrier("rerequest".into()),
            PeerStep::Send(request(6, 0, 0, PIECE_LENGTH as u32)),
            PeerStep::Expect(piece(0, &fixture.content[..PIECE_LENGTH])),
            PeerStep::Send(request(8, 0, 0, PIECE_LENGTH as u32)),
            PeerStep::Send(request(6, 0, 0, PIECE_LENGTH as u32)),
            PeerStep::Expect(piece(0, &fixture.content[..PIECE_LENGTH])),
            PeerStep::Barrier("done".into()),
        ]);
        let expected = expected_transcript(&script);
        let peer = ScriptedPeer::bind(script, DEADLINE)?;
        let handle = session.add(&fixture, &peer).await?;
        let live = handle.live().context("torrent is not live")?;
        ensure!(live.get_approx_have_bytes() == PIECE_LENGTH as u64);
        let upload_gate = handle.clone().stream(0).await?;
        peer.release("handshake").await?;
        received(&peer, &wire_message(2, &[]), 1).await?;
        ensure!(live.get_uploaded_bytes() == 0);
        drop(upload_gate);
        peer.release("rerequest").await?;
        received(&peer, &piece(0, &fixture.content[..PIECE_LENGTH]), 2).await?;
        while live.get_uploaded_bytes() < (2 * PIECE_LENGTH) as u64 {
            yield_now().await;
        }
        ensure!(live.get_uploaded_bytes() == (2 * PIECE_LENGTH) as u64);
        peer.release("done").await?;
        assert_eq!(peer.finish().await?, expected);
        session.0.stop().await;
        return Ok(());
    })
    .await
    .context("cancel scenario timed out")?;
}
