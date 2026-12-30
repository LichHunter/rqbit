#![allow(clippy::needless_return)]

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, ListenerMode, ListenerOptions, Session,
    SessionOptions,
};
use librqbit_core::Id20;
use librqbit_protocol_test_support::{fixtures::TorrentFixture, peer::handshake};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::yield_now,
    time::timeout,
};

const OUR_ID: u8 = 0x50;
const WINDOW: Duration = Duration::from_secs(2);

async fn session(root: &TempDir) -> Result<Arc<Session>> {
    return timeout(
        Duration::from_secs(30),
        Session::new_with_opts(
            root.path().to_owned(),
            SessionOptions {
                peer_id: Some(Id20::new([OUR_ID; 20])),
                dht: None,
                persistence: None,
                disable_trackers: true,
                disable_local_service_discovery: true,
                ipv4_only: true,
                listen: Some(ListenerOptions {
                    mode: ListenerMode::TcpOnly,
                    listen_addr: ([127, 0, 0, 1], 0).into(),
                    ipv4_only: true,
                    enable_upnp_port_forwarding: false,
                    ..Default::default()
                }),
                connect: Some(ConnectionOptions::default()),
                ..Default::default()
            },
        ),
    )
    .await
    .context("session initialization timed out")?;
}

/// Reads until the other end closes the connection. `false` if it stays open for `WINDOW`.
async fn closed_by_peer(stream: &mut TcpStream) -> bool {
    let mut buffer = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + WINDOW;
    loop {
        match tokio::time::timeout_at(deadline, stream.read(&mut buffer)).await {
            Err(_) => return false,
            Ok(Ok(0) | Err(_)) => return true,
            Ok(Ok(_)) => continue,
        }
    }
}

async fn read_handshake(stream: &mut TcpStream, info_hash: [u8; 20]) -> Result<()> {
    let mut received = [0u8; 68];
    timeout(Duration::from_secs(5), stream.read_exact(&mut received))
        .await
        .context("handshake timed out")??;
    ensure!(received[28..48] == info_hash, "unexpected info hash");
    return Ok(());
}

/// One remote peer with `remote_id` that we dial (it accepts) and that also dials us, so we
/// hold two connections to the same peer ID, one per direction. Returns which of the two
/// sockets, in `(our dial, its dial)` order, we closed, and how many live peers we report.
async fn crossing_connections(remote_id: u8) -> Result<((bool, bool), usize)> {
    let fixture = TorrentFixture::single_file("dup.bin", 41, 16 * 16384, 16384)?;
    let root = TempDir::new()?;
    let session = session(&root).await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let remote_listen: SocketAddr = listener.local_addr()?;
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                disable_trackers: true,
                initial_peers: Some(vec![remote_listen]),
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("missing torrent handle")?;
    let reserved = [0u8; 8];
    let greeting = handshake(fixture.info_hash, [remote_id; 20], reserved);

    // Our dial to the remote: it accepts and answers.
    let (mut ours, _) = timeout(Duration::from_secs(10), listener.accept())
        .await
        .context("we never dialled the remote")??;
    read_handshake(&mut ours, fixture.info_hash).await?;
    ours.write_all(&greeting).await?;

    // The remote's dial to us.
    let our_address = session.listen_addr().context("missing listener")?;
    let mut theirs = TcpStream::connect(our_address).await?;
    theirs.write_all(&greeting).await?;
    read_handshake(&mut theirs, fixture.info_hash).await?;

    let (ours_closed, theirs_closed) =
        tokio::join!(closed_by_peer(&mut ours), closed_by_peer(&mut theirs));

    timeout(Duration::from_secs(5), async {
        while handle.live().is_none() {
            yield_now().await;
        }
    })
    .await
    .context("torrent never became live")?;
    let peers = handle
        .live()
        .context("torrent stopped")?
        .per_peer_stats_snapshot(serde_json::from_value(serde_json::json!({"state": "all"}))?);
    let live = peers
        .peers
        .values()
        .filter(|peer| peer.state == "live")
        .count();
    session.stop().await;
    return Ok(((ours_closed, theirs_closed), live));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_connection_opened_by_the_greater_peer_id_survives_when_we_are_lower() -> Result<()> {
    // The remote's id is greater: its connection to us survives, our dial to it is dropped.
    let (closed, live) = crossing_connections(OUR_ID + 0x10).await?;
    ensure!(
        closed == (true, false),
        "closed (our dial, its dial): {closed:?}"
    );
    ensure!(live == 1, "{live} live peers");
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_connection_opened_by_the_greater_peer_id_survives_when_we_are_greater() -> Result<()> {
    // The remote's id is lower: our dial to it survives, its connection to us is dropped.
    let (closed, live) = crossing_connections(OUR_ID - 0x10).await?;
    ensure!(
        closed == (false, true),
        "closed (our dial, its dial): {closed:?}"
    );
    ensure!(live == 1, "{live} live peers");
    return Ok(());
}
