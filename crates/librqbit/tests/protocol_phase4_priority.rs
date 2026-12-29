#![allow(clippy::needless_return)]

#[allow(dead_code)]
mod common;

use std::{io::ErrorKind, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, LocalSession, completed};
use librqbit::{AddTorrent, AddTorrentOptions, ListenerMode, ManagedTorrent};
use librqbit_core::peer_priority::canonical_priority;
use librqbit_protocol_test_support::{
    fixtures::TorrentFixture,
    peer::{handshake, wire_message},
    tracker::HttpTracker,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
    sync::oneshot,
    time::timeout,
};

const CONTROL_DEADLINE: Duration = Duration::from_secs(5);
const NEGATIVE_WINDOW: Duration = Duration::from_millis(200);
const PIECE_LENGTH: usize = 16 * 1024;

async fn add(session: &LocalSession, fixture: &TorrentFixture) -> Result<Arc<ManagedTorrent>> {
    return session
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                peer_limit: Some(1),
                overwrite: true,
                force_tracker_interval: Some(Duration::from_millis(100)),
                enable_fast: false,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("priority torrent handle missing");
}

fn assert_slot_bound(handle: &Arc<ManagedTorrent>) -> Result<()> {
    let stats = handle
        .live()
        .context("priority torrent is not live")?
        .stats_snapshot();
    ensure!(
        stats.peer_stats.live + stats.peer_stats.connecting <= 1,
        "peer limit exceeded: {:?}",
        stats.peer_stats
    );
    ensure!(stats.peer_stats.queued <= 1, "pending peer limit exceeded");
    return Ok(());
}

async fn read_handshake(stream: &mut TcpStream, fixture: &TorrentFixture) -> Result<()> {
    let mut received = [0; 68];
    stream.read_exact(&mut received).await?;
    ensure!(
        &received[..20] == b"\x13BitTorrent protocol",
        "invalid handshake prefix"
    );
    ensure!(
        received[28..48] == fixture.info_hash,
        "handshake infohash mismatch"
    );
    return Ok(());
}

async fn read_frame(stream: &mut TcpStream) -> Result<Vec<u8>> {
    loop {
        let length = stream.read_u32().await? as usize;
        ensure!(
            length <= PIECE_LENGTH + 64,
            "oversized peer frame: {length}"
        );
        if length == 0 {
            continue;
        }
        let mut frame = vec![0; length];
        stream.read_exact(&mut frame).await?;
        return Ok(frame);
    }
}

async fn wait_unchoke(stream: &mut TcpStream) -> Result<()> {
    loop {
        if read_frame(stream).await? == [1] {
            return Ok(());
        }
    }
}

async fn wait_closed(stream: &mut TcpStream) -> Result<()> {
    let mut buffer = [0; 4096];
    loop {
        match stream.read(&mut buffer).await {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::ConnectionReset => return Ok(()),
            Err(error) => return Err(error.into()),
        }
    }
}

async fn connect_empty(
    socket: TcpSocket,
    destination: SocketAddr,
    fixture: &TorrentFixture,
    identity: u8,
) -> Result<TcpStream> {
    let mut stream = socket.connect(destination).await?;
    stream
        .write_all(&handshake(fixture.info_hash, [identity; 20], [0; 8]))
        .await?;
    stream.write_all(&wire_message(5, &[0])).await?;
    stream.write_all(&wire_message(2, &[])).await?;
    return Ok(stream);
}

fn ranked_sockets(local: SocketAddr) -> Result<Vec<(u32, TcpSocket)>> {
    let mut sockets = Vec::new();
    for _ in 0..32 {
        let socket = TcpSocket::new_v4()?;
        socket.bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let priority = canonical_priority(local, socket.local_addr()?)
            .context("loopback canonical priority missing")?;
        sockets.push((priority, socket));
    }
    sockets.sort_by_key(|(priority, _)| *priority);
    sockets.dedup_by_key(|(priority, _)| *priority);
    ensure!(
        sockets.len() >= 3,
        "not enough distinct canonical priorities"
    );
    return Ok(sockets);
}

async fn download_from_seed(stream: &mut TcpStream, fixture: &TorrentFixture) -> Result<()> {
    let mut content = Vec::new();
    for (piece_index, piece) in fixture.content.chunks(PIECE_LENGTH).enumerate() {
        let mut request = Vec::new();
        request.extend_from_slice(&(piece_index as u32).to_be_bytes());
        request.extend_from_slice(&0u32.to_be_bytes());
        request.extend_from_slice(&(piece.len() as u32).to_be_bytes());
        stream.write_all(&wire_message(6, &request)).await?;
        loop {
            let frame = read_frame(stream).await?;
            if frame[0] != 7 {
                continue;
            }
            ensure!(
                frame.len() == 9 + piece.len(),
                "unexpected piece payload length"
            );
            ensure!(
                frame[1..5] == (piece_index as u32).to_be_bytes(),
                "wrong piece index"
            );
            ensure!(frame[5..9] == 0u32.to_be_bytes(), "wrong piece offset");
            content.extend_from_slice(&frame[9..]);
            break;
        }
    }
    fixture.verify(&content)?;
    return Ok(());
}

/// Drives a full incoming-priority swarm against a session listening on
/// `listen`, with remotes connecting to `connect_ip` on the session's port.
async fn incoming_priority_scenario(
    listen: SocketAddr,
    connect_ip: [u8; 4],
    name: &str,
    seed: u64,
) -> Result<()> {
    let root = TempDir::new()?;
    let fixture = TorrentFixture::single_file(name, seed, 3 * PIECE_LENGTH, PIECE_LENGTH)?;
    fixture.write_seed(root.path())?;
    let session =
        LocalSession::new_listening_on(root.path(), ListenerMode::TcpOnly, false, listen).await?;
    let handle = add(&session, &fixture).await?;
    completed(&handle).await?;
    let bound = session.listen_addr().context("session listener missing")?;
    ensure!(
        bound.ip() == listen.ip(),
        "unexpected bound address {bound}"
    );
    // The remotes see the session at `connect_ip`, whatever it is bound to.
    let address = SocketAddr::from((connect_ip, bound.port()));
    let mut ranked = ranked_sockets(address)?;
    let (winner_priority, winner_socket) = ranked.pop().unwrap();
    let (lower_priority, lower_socket) = ranked.remove(0);
    let (incumbent_priority, incumbent_socket) = ranked.remove(ranked.len() / 2);
    ensure!(lower_priority < incumbent_priority && incumbent_priority < winner_priority);
    let mut incumbent = connect_empty(incumbent_socket, address, &fixture, 41).await?;
    read_handshake(&mut incumbent, &fixture).await?;
    wait_unchoke(&mut incumbent).await?;
    assert_slot_bound(&handle)?;

    let mut lower = connect_empty(lower_socket, address, &fixture, 42).await?;
    ensure!(
        timeout(NEGATIVE_WINDOW, read_handshake(&mut lower, &fixture))
            .await
            .is_err(),
        "inferior peer occupied the full active slot"
    );
    assert_slot_bound(&handle)?;

    let mut winner = connect_empty(winner_socket, address, &fixture, 43).await?;
    timeout(CONTROL_DEADLINE, wait_closed(&mut incumbent))
        .await
        .context("incumbent was not retired")??;
    timeout(CONTROL_DEADLINE, wait_closed(&mut lower))
        .await
        .context("displaced pending peer remained open")??;
    read_handshake(&mut winner, &fixture).await?;
    wait_unchoke(&mut winner).await?;
    assert_slot_bound(&handle)?;
    download_from_seed(&mut winner, &fixture).await?;
    assert_slot_bound(&handle)?;
    session.shutdown().await?;
    return Ok(());
}

#[tokio::test]
async fn higher_priority_incoming_peer_retires_incumbent_and_receives_real_bytes() -> Result<()> {
    return timeout(
        DEADLINE,
        incoming_priority_scenario(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            [127, 0, 0, 1],
            "priority-upload.bin",
            4001,
        ),
    )
    .await
    .context("incoming priority swarm timed out")?;
}

#[tokio::test]
async fn priority_is_computed_when_session_listens_on_unspecified_address() -> Result<()> {
    return timeout(
        DEADLINE,
        incoming_priority_scenario(
            SocketAddr::from(([0, 0, 0, 0], 0)),
            [127, 0, 0, 1],
            "priority-unspecified.bin",
            4003,
        ),
    )
    .await
    .context("unspecified-listener priority swarm timed out")?;
}

async fn serve_seed(
    listener: TcpListener,
    fixture: TorrentFixture,
    ready: oneshot::Sender<()>,
    transfer_start: oneshot::Receiver<()>,
) -> Result<()> {
    let (mut stream, _) = listener.accept().await?;
    read_handshake(&mut stream, &fixture).await?;
    stream
        .write_all(&handshake(fixture.info_hash, [53; 20], [0; 8]))
        .await?;
    stream.write_all(&wire_message(5, &[0xe0])).await?;
    stream.write_all(&wire_message(1, &[])).await?;
    let _ = ready.send(());
    transfer_start
        .await
        .context("winner transfer gate closed")?;
    let mut served = [false; 3];
    loop {
        let frame = read_frame(&mut stream).await?;
        if frame[0] != 6 {
            continue;
        }
        ensure!(frame.len() == 13, "malformed chunk request");
        let piece_index = u32::from_be_bytes(frame[1..5].try_into()?) as usize;
        let offset = u32::from_be_bytes(frame[5..9].try_into()?) as usize;
        let length = u32::from_be_bytes(frame[9..13].try_into()?) as usize;
        ensure!(
            offset + length <= PIECE_LENGTH && length > 0,
            "invalid chunk bounds"
        );
        let start = piece_index
            .checked_mul(PIECE_LENGTH)
            .and_then(|start| start.checked_add(offset))
            .context("chunk address overflow")?;
        let bytes = fixture
            .content
            .get(start..start + length)
            .context("chunk outside fixture")?;
        let mut payload = frame[1..9].to_vec();
        payload.extend_from_slice(bytes);
        stream.write_all(&wire_message(7, &payload)).await?;
        ensure!(
            offset == 0 && length == PIECE_LENGTH,
            "unexpected fixture chunk layout"
        );
        served[piece_index] = true;
        if served.iter().all(|served| *served) {
            return Ok(());
        }
    }
}

#[tokio::test]
async fn tracker_priority_replacement_downloads_real_bytes_without_connecting_lower_peer()
-> Result<()> {
    return timeout(DEADLINE, async {
        let root = TempDir::new()?;
        let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, true).await?;
        let address = session.listen_addr().context("session listener missing")?;
        let mut listeners = Vec::new();
        for _ in 0..32 {
            let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
            let priority = canonical_priority(address, listener.local_addr()?)
                .context("loopback canonical priority missing")?;
            listeners.push((priority, listener));
        }
        listeners.sort_by_key(|(priority, _)| *priority);
        listeners.dedup_by_key(|(priority, _)| *priority);
        ensure!(
            listeners.len() >= 3,
            "not enough distinct canonical priorities"
        );
        let (winner_priority, winner) = listeners.pop().unwrap();
        let (lower_priority, lower) = listeners.remove(0);
        let (incumbent_priority, incumbent) = listeners.remove(listeners.len() / 2);
        ensure!(lower_priority < incumbent_priority && incumbent_priority < winner_priority);
        let tracker = HttpTracker::bind(vec![incumbent.local_addr()?])?;
        let fixture = TorrentFixture::single_file(
            "priority-download.bin",
            4002,
            3 * PIECE_LENGTH,
            PIECE_LENGTH,
        )?
        .with_announce(&tracker.url());
        let handle = add(&session, &fixture).await?;
        let (mut incumbent_stream, _) = incumbent.accept().await?;
        read_handshake(&mut incumbent_stream, &fixture).await?;
        incumbent_stream
            .write_all(&handshake(fixture.info_hash, [51; 20], [0; 8]))
            .await?;
        incumbent_stream.write_all(&wire_message(5, &[0])).await?;
        // Peers start choked; the session unchokes the incumbent once it is interested.
        incumbent_stream.write_all(&wire_message(2, &[])).await?;
        wait_unchoke(&mut incumbent_stream).await?;
        assert_slot_bound(&handle)?;

        tracker.set_peers(vec![lower.local_addr()?])?;
        let announce_count = tracker.announces().len();
        tracker
            .wait_for_announces(announce_count + 2, CONTROL_DEADLINE)
            .await
            .context("waiting for announces after lower peer")?;
        ensure!(
            timeout(NEGATIVE_WINDOW, lower.accept()).await.is_err(),
            "inferior outgoing peer connected"
        );
        assert_slot_bound(&handle)?;

        let winner_address = winner.local_addr()?;
        let (ready_tx, ready_rx) = oneshot::channel();
        let (transfer_start_tx, transfer_start_rx) = oneshot::channel();
        let serving_fixture = fixture.clone();
        let server = tokio::spawn(async move {
            return serve_seed(winner, serving_fixture, ready_tx, transfer_start_rx).await;
        });
        tracker.set_peers(vec![winner_address])?;
        timeout(CONTROL_DEADLINE, wait_closed(&mut incumbent_stream))
            .await
            .context("outgoing incumbent was not retired")??;
        timeout(CONTROL_DEADLINE, ready_rx)
            .await
            .context("winner did not connect")??;
        assert_slot_bound(&handle)?;
        ensure!(
            timeout(NEGATIVE_WINDOW, lower.accept()).await.is_err(),
            "inferior outgoing peer connected while winner occupied the slot"
        );
        transfer_start_tx
            .send(())
            .map_err(|_| anyhow::anyhow!("winner transfer gate disappeared"))?;
        completed(&handle).await?;
        fixture.verify(&tokio::fs::read(root.path().join(&fixture.name)).await?)?;
        assert_slot_bound(&handle)?;
        timeout(CONTROL_DEADLINE, server)
            .await
            .context("winner task did not stop")???;
        session.shutdown().await?;
        tracker.shutdown().await.context("tracker shutdown")?;
        return Ok(());
    })
    .await
    .context("tracker priority swarm timed out")?;
}
