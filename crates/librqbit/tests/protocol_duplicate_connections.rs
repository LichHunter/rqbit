#![allow(clippy::needless_return)]

#[allow(dead_code)]
mod common;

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
    net::{TcpListener, TcpSocket, TcpStream},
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
                // The peers are scripted: no MSE key exchange in front of their handshake.
                connect: Some(ConnectionOptions {
                    peer_opts: Some(common::plain_peer_opts()),
                    ..Default::default()
                }),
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

/// A session with one torrent and a remote peer `remote_id` that it dialled: the remote
/// accepted and answered, so we hold one outgoing connection to it.
struct Dialled {
    fixture: TorrentFixture,
    _root: TempDir,
    session: Arc<Session>,
    handle: Arc<librqbit::ManagedTorrent>,
    /// The remote's end of our dial.
    ours: TcpStream,
    /// The handshake any connection claiming to be the remote sends.
    greeting: Vec<u8>,
}

impl Dialled {
    async fn start(remote_id: u8) -> Result<Self> {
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

        let (mut ours, _) = timeout(Duration::from_secs(10), listener.accept())
            .await
            .context("we never dialled the remote")??;
        read_handshake(&mut ours, fixture.info_hash).await?;
        ours.write_all(&greeting).await?;
        return Ok(Self {
            fixture,
            _root: root,
            session,
            handle,
            ours,
            greeting,
        });
    }

    /// A connection to our listener from `source`, claiming to be the remote.
    async fn connect_from(&self, source: &str) -> Result<TcpStream> {
        let our_address = self.session.listen_addr().context("missing listener")?;
        let socket = TcpSocket::new_v4()?;
        socket.bind(format!("{source}:0").parse()?)?;
        let mut stream = socket.connect(our_address).await?;
        stream.write_all(&self.greeting).await?;
        read_handshake(&mut stream, self.fixture.info_hash).await?;
        return Ok(stream);
    }

    async fn live_peers(&self) -> Result<usize> {
        timeout(Duration::from_secs(5), async {
            while self.handle.live().is_none() {
                yield_now().await;
            }
        })
        .await
        .context("torrent never became live")?;
        let peers = self
            .handle
            .live()
            .context("torrent stopped")?
            .per_peer_stats_snapshot(serde_json::from_value(serde_json::json!({"state": "all"}))?);
        return Ok(peers
            .peers
            .values()
            .filter(|peer| peer.state == "live")
            .count());
    }
}

/// One remote peer with `remote_id` that we dial (it accepts) and that also dials us, so we
/// hold two connections to the same peer ID, one per direction. Returns which of the two
/// sockets, in `(our dial, its dial)` order, we closed, and how many live peers we report.
async fn crossing_connections(remote_id: u8) -> Result<((bool, bool), usize)> {
    let mut dialled = Dialled::start(remote_id).await?;
    // The remote's dial to us, from the same address as its listener.
    let mut theirs = dialled.connect_from("127.0.0.1").await?;
    let (ours_closed, theirs_closed) = tokio::join!(
        closed_by_peer(&mut dialled.ours),
        closed_by_peer(&mut theirs)
    );
    let live = dialled.live_peers().await?;
    dialled.session.stop().await;
    return Ok(((ours_closed, theirs_closed), live));
}

/// The peer ID is not authenticated: a stranger on another address that claims the ID of a
/// peer we are connected to must not take that peer's connection away. The stranger's ID is
/// the greater one, so under a rule that looks at IDs alone its connection would win.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_claiming_a_peers_id_does_not_evict_it() -> Result<()> {
    let mut dialled = Dialled::start(OUR_ID + 0x10).await?;
    let mut stranger = dialled.connect_from("127.0.0.2").await?;
    let (peer_closed, stranger_closed) = tokio::join!(
        closed_by_peer(&mut dialled.ours),
        closed_by_peer(&mut stranger)
    );
    let live = dialled.live_peers().await?;
    dialled.session.stop().await;
    ensure!(!peer_closed, "the real peer's connection was dropped");
    ensure!(!stranger_closed, "the stranger's connection was dropped");
    ensure!(live == 2, "{live} live peers");
    return Ok(());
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
