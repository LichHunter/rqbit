#![allow(clippy::needless_return)]

//! BEP 55 holepunch acceptance on loopback.
//!
//! Raw wire peers act as initiators, targets and relays against real sessions.
//! They encode every holepunch, PEX and handshake frame independently of the
//! engine's codecs. Real sessions exchange real bytes over uTP. Loopback
//! cannot block a direct connection, so NAT traversal itself is out of scope
//! here: the initiator scenario makes the direct dial fail by leaving the target
//! port closed until the rendezvous.

#[allow(dead_code)]
mod common;

use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::Path,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, ensure};
use buffers::ByteBuf;
use common::{DEADLINE, completed};
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, HolepunchStats, ListenerMode,
    ListenerOptions, ManagedTorrent, PeerConnectionOptions, Session, SessionOptions,
};
use librqbit_core::hash_id::Id20;
use librqbit_protocol_test_support::{
    fixtures::TorrentFixture,
    peer::{handshake, wire_message},
};
use peer_binary_protocol::extended::{
    MY_EXTENDED_UT_HOLEPUNCH, PeerExtendedMessageIds, handshake::ExtendedHandshake,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, tcp::OwnedWriteHalf},
    sync::{Mutex, mpsc},
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};

const PIECE_LENGTH: usize = 16 * 1024;
/// The raw peers' own `ut_holepunch` ID; deliberately not the engine's.
const RAW_HOLEPUNCH_ID: u8 = 7;
const SILENCE: Duration = Duration::from_millis(600);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

const RENDEZVOUS: u8 = 0;
const CONNECT: u8 = 1;
const ERROR: u8 = 2;
const NO_SUCH_PEER: u32 = 1;
const NOT_CONNECTED: u32 = 2;
const NO_SUPPORT: u32 = 3;
const NO_SELF: u32 = 4;

fn loopback(port: u16) -> SocketAddr {
    return SocketAddr::from((Ipv4Addr::LOCALHOST, port));
}

/// Independent encoding of a BEP 55 payload, always with `err_code`.
fn holepunch_payload(msg_type: u8, endpoint: SocketAddr, code: u32) -> Vec<u8> {
    let mut payload = vec![msg_type];
    match endpoint {
        SocketAddr::V4(endpoint) => {
            payload.push(0);
            payload.extend_from_slice(&endpoint.ip().octets());
        }
        SocketAddr::V6(endpoint) => {
            payload.push(1);
            payload.extend_from_slice(&endpoint.ip().octets());
        }
    }
    payload.extend_from_slice(&endpoint.port().to_be_bytes());
    payload.extend_from_slice(&code.to_be_bytes());
    return payload;
}

struct Node {
    session: Arc<Session>,
}

impl Node {
    async fn new(root: &Path, mode: ListenerMode, port: u16, peer_id: Option<u8>) -> Result<Self> {
        let session = timeout(
            DEADLINE,
            Session::new_with_opts(
                root.to_owned(),
                SessionOptions {
                    dht: None,
                    persistence: None,
                    disable_trackers: true,
                    disable_local_service_discovery: true,
                    ipv4_only: true,
                    peer_id: peer_id.map(|byte| {
                        let mut id = [byte; 20];
                        id[..8].copy_from_slice(b"-HP0001-");
                        Id20::new(id)
                    }),
                    listen: Some(ListenerOptions {
                        mode,
                        listen_addr: loopback(port),
                        ipv4_only: true,
                        enable_upnp_port_forwarding: false,
                        ..Default::default()
                    }),
                    connect: Some(ConnectionOptions {
                        enable_tcp: mode.tcp_enabled(),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ),
        )
        .await
        .context("session initialization timed out")??;
        return Ok(Self { session });
    }

    fn address(&self) -> Result<SocketAddr> {
        return self
            .session
            .listen_addr()
            .context("session has no listener");
    }

    async fn add(
        &self,
        fixture: &TorrentFixture,
        enable_holepunch: bool,
    ) -> Result<Arc<ManagedTorrent>> {
        return self
            .session
            .add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    overwrite: true,
                    disable_trackers: true,
                    enable_holepunch,
                    peer_opts: Some(PeerConnectionOptions {
                        connect_timeout: Some(CONNECT_TIMEOUT),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .context("no torrent handle");
    }

    async fn seed(
        &self,
        fixture: &TorrentFixture,
        root: &Path,
        enable_holepunch: bool,
    ) -> Result<Arc<ManagedTorrent>> {
        fixture.write_seed(root)?;
        let handle = self.add(fixture, enable_holepunch).await?;
        completed(&handle).await?;
        return Ok(handle);
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.session.cancellation_token().cancel();
    }
}

fn stats(handle: &Arc<ManagedTorrent>) -> Result<HolepunchStats> {
    return Ok(handle
        .live()
        .context("torrent is not live")?
        .holepunch_stats());
}

/// Live peers of `handle` other than `excluded`, as (address, connection kind).
fn live_peers(
    handle: &Arc<ManagedTorrent>,
    excluded: &[SocketAddr],
) -> Result<Vec<(String, String)>> {
    let snapshot = handle
        .live()
        .context("torrent is not live")?
        .per_peer_stats_snapshot(Default::default());
    let excluded: Vec<String> = excluded.iter().map(ToString::to_string).collect();
    let mut peers: Vec<(String, String)> = snapshot
        .peers
        .into_iter()
        .filter(|(address, peer)| peer.state == "live" && !excluded.contains(address))
        .map(|(address, peer)| {
            let kind = peer
                .conn_kind
                .map(|kind| kind.to_string())
                .unwrap_or_default();
            (address, kind)
        })
        .collect();
    peers.sort();
    return Ok(peers);
}

/// Peers of `handle` (any state) that supplied payload, as (address, bytes).
fn suppliers(handle: &Arc<ManagedTorrent>) -> Result<Vec<(String, u64)>> {
    let all = serde_json::from_str(r#"{"state":"all"}"#)?;
    let snapshot = handle
        .live()
        .context("torrent is not live")?
        .per_peer_stats_snapshot(all);
    let mut peers: Vec<(String, u64)> = snapshot
        .peers
        .into_iter()
        .filter(|(_, peer)| peer.counters.fetched_bytes > 0)
        .map(|(address, peer)| (address, peer.counters.fetched_bytes))
        .collect();
    peers.sort();
    return Ok(peers);
}

/// Outgoing IPv4 connection results of a session: (tcp attempts, tcp
/// successes, utp attempts, utp successes).
fn dials(node: &Node) -> (u64, u64, u64, u64) {
    let connections = node.session.stats_snapshot().connections;
    return (
        connections.tcp.v4.attempts,
        connections.tcp.v4.successes,
        connections.utp.v4.attempts,
        connections.utp.v4.successes,
    );
}

async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let length = reader.read_u32().await.context("reading frame length")?;
    ensure!(length <= 64 * 1024, "oversized peer frame: {length}");
    let mut frame = vec![0; usize::try_from(length)?];
    reader
        .read_exact(&mut frame)
        .await
        .context("reading frame body")?;
    return Ok(frame);
}

/// A raw peer wire client connected to a session's listener.
struct RawPeer {
    writer: Arc<Mutex<OwnedWriteHalf>>,
    incoming: mpsc::Receiver<Result<Vec<u8>>>,
    tasks: Vec<JoinHandle<()>>,
    remote_ids: PeerExtendedMessageIds,
    /// The listen port the session advertised (BEP 10 `p`).
    remote_port: Option<u16>,
    /// The endpoint the session knows this peer by (advertised listen port).
    endpoint: SocketAddr,
    /// The TCP source address of this connection.
    local: SocketAddr,
}

impl RawPeer {
    async fn connect(
        target: SocketAddr,
        fixture: &TorrentFixture,
        peer_id: u8,
        holepunch: bool,
    ) -> Result<Self> {
        let mut stream = timeout(DEADLINE, TcpStream::connect(target))
            .await
            .context("raw peer connect timed out")??;
        let local = stream.local_addr()?;
        let mut reserved = [0; 8];
        reserved[5] = 0x10;
        stream
            .write_all(&handshake(fixture.info_hash, [peer_id; 20], reserved))
            .await?;
        let mut greeting = [0; 68];
        timeout(DEADLINE, stream.read_exact(&mut greeting))
            .await
            .context("session handshake timed out")??;
        ensure!(greeting[0] == 19 && &greeting[1..20] == b"BitTorrent protocol");
        ensure!(greeting[28..48] == fixture.info_hash, "wrong info hash");
        ensure!(
            greeting[25] & 0x10 != 0,
            "extension protocol not advertised"
        );

        // Advertise our ephemeral TCP port as listen port: it is unique and is
        // never the session's own listener port.
        let port = local.port();
        let mapping = if holepunch {
            format!("d12:ut_holepunchi{RAW_HOLEPUNCH_ID}ee")
        } else {
            "de".to_owned()
        };
        let mut payload = vec![0];
        payload.extend_from_slice(format!("d1:m{mapping}1:pi{port}ee").as_bytes());
        stream.write_all(&wire_message(20, &payload)).await?;

        let (mut reader, writer) = stream.into_split();
        let writer = Arc::new(Mutex::new(writer));
        let (sender, incoming) = mpsc::channel(256);
        let reader_task = tokio::spawn(async move {
            loop {
                let frame = read_frame(&mut reader).await;
                let failed = frame.is_err();
                if sender.send(frame).await.is_err() || failed {
                    return;
                }
            }
        });
        let keepalive_writer = writer.clone();
        let keepalive_task = tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(2)).await;
                if keepalive_writer
                    .lock()
                    .await
                    .write_all(&[0; 4])
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });
        let mut peer = Self {
            writer,
            incoming,
            tasks: vec![reader_task, keepalive_task],
            remote_ids: PeerExtendedMessageIds::default(),
            remote_port: None,
            endpoint: loopback(port),
            local,
        };
        let deadline = Instant::now() + DEADLINE;
        while !peer.handshake_seen() {
            peer.receive_until(deadline)
                .await?
                .context("no extended handshake")?;
        }
        return Ok(peer);
    }

    fn handshake_seen(&self) -> bool {
        return self.remote_ids.ut_metadata.is_some() || self.remote_ids.ut_pex.is_some();
    }

    async fn send(&self, frame: &[u8]) -> Result<()> {
        self.writer
            .lock()
            .await
            .write_all(frame)
            .await
            .context("raw peer send")?;
        return Ok(());
    }

    async fn send_holepunch(&self, payload: &[u8]) -> Result<()> {
        // Use the session's advertised ID, or the engine's constant when it
        // advertised none (to test that such messages are ignored).
        let id = self
            .remote_ids
            .ut_holepunch
            .unwrap_or(MY_EXTENDED_UT_HOLEPUNCH);
        let mut message = vec![id];
        message.extend_from_slice(payload);
        return self.send(&wire_message(20, &message)).await;
    }

    async fn send_pex(&self, contacts: &[(SocketAddrV4, u8)]) -> Result<()> {
        let id = self
            .remote_ids
            .ut_pex
            .context("session did not advertise ut_pex")?;
        let mut addresses = Vec::new();
        let mut flags = Vec::new();
        for (address, flag) in contacts {
            addresses.extend_from_slice(&address.ip().octets());
            addresses.extend_from_slice(&address.port().to_be_bytes());
            flags.push(*flag);
        }
        let mut message = vec![id];
        message.extend_from_slice(format!("d5:added{}:", addresses.len()).as_bytes());
        message.extend_from_slice(&addresses);
        message.extend_from_slice(format!("7:added.f{}:", flags.len()).as_bytes());
        message.extend_from_slice(&flags);
        message.push(b'e');
        return self.send(&wire_message(20, &message)).await;
    }

    /// The next frame before `deadline`, or None at the deadline.
    async fn receive_until(&mut self, deadline: Instant) -> Result<Option<Vec<u8>>> {
        let frame = match tokio::time::timeout_at(deadline, self.incoming.recv()).await {
            Err(_) => return Ok(None),
            Ok(frame) => frame.context("raw peer reader stopped")??,
        };
        if frame.starts_with(&[20, 0]) {
            let update: ExtendedHandshake<ByteBuf<'_>> = bencode::from_bytes(&frame[2..])
                .map_err(|error| anyhow!("invalid extended handshake: {error}"))?;
            self.remote_ids.apply_update(update.m);
            self.remote_port = update.port().or(self.remote_port);
        }
        return Ok(Some(frame));
    }

    /// The next holepunch payload addressed to our ID before `within` elapses.
    async fn next_holepunch(&mut self, within: Duration) -> Result<Option<Vec<u8>>> {
        let deadline = Instant::now() + within;
        loop {
            let Some(frame) = self.receive_until(deadline).await? else {
                return Ok(None);
            };
            if frame.starts_with(&[20, RAW_HOLEPUNCH_ID]) {
                return Ok(Some(frame[2..].to_vec()));
            }
        }
    }

    async fn expect_holepunch(&mut self, expected: &[u8]) -> Result<()> {
        let received = self
            .next_holepunch(DEADLINE)
            .await?
            .context("no holepunch message received")?;
        ensure!(
            received == expected,
            "unexpected holepunch payload {received:02x?}, expected {expected:02x?}"
        );
        return Ok(());
    }

    async fn expect_no_holepunch(&mut self, within: Duration) -> Result<()> {
        if let Some(payload) = self.next_holepunch(within).await? {
            return Err(anyhow!("unexpected holepunch payload {payload:02x?}"));
        }
        return Ok(());
    }
}

impl Drop for RawPeer {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

fn fixture(name: &str, seed: u64) -> Result<TorrentFixture> {
    return TorrentFixture::single_file(name, seed, 4 * PIECE_LENGTH + 123, PIECE_LENGTH);
}

/// A loopback port with nothing listening on it (TCP refuses, UDP is closed).
fn closed_port() -> Result<u16> {
    let tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = tcp.local_addr()?.port();
    drop(tcp);
    return Ok(port);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn advertisement_requires_opt_in_utp_listener_and_public_torrent() -> Result<()> {
    let public = fixture("advert.bin", 5501)?;
    let private = fixture("advert-private.bin", 5502)?.with_private(true);
    for (case, torrent, mode, enable, expected) in [
        (
            "enabled",
            &public,
            ListenerMode::TcpAndUtp,
            true,
            Some(MY_EXTENDED_UT_HOLEPUNCH),
        ),
        (
            "not opted in",
            &public,
            ListenerMode::TcpAndUtp,
            false,
            None,
        ),
        (
            "no uTP listener",
            &public,
            ListenerMode::TcpOnly,
            true,
            None,
        ),
        (
            "private torrent",
            &private,
            ListenerMode::TcpAndUtp,
            true,
            None,
        ),
    ] {
        let root = TempDir::new()?;
        let node = Node::new(root.path(), mode, 0, None).await?;
        let handle = node.seed(torrent, root.path(), enable).await?;
        let peer = RawPeer::connect(node.address()?, torrent, 0x61, true)
            .await
            .with_context(|| format!("case {case}"))?;
        ensure!(
            peer.remote_ids.ut_holepunch == expected,
            "case {case}: advertised {:?}, expected {expected:?}",
            peer.remote_ids.ut_holepunch
        );
        ensure!(stats(&handle)? == HolepunchStats::default(), "case {case}");
        // BEP 10 `p` is advertised regardless of holepunching: relays need it
        // to know the listen endpoint of peers that connected to them.
        ensure!(
            peer.remote_port == Some(node.address()?.port()),
            "case {case}: advertised listen port {:?}",
            peer.remote_port
        );
    }
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_sends_connect_to_both_peers_with_their_endpoints() -> Result<()> {
    let torrent = fixture("relay.bin", 5503)?;
    let root = TempDir::new()?;
    let relay = Node::new(root.path(), ListenerMode::TcpAndUtp, 0, None).await?;
    let handle = relay.seed(&torrent, root.path(), true).await?;
    let mut initiator = RawPeer::connect(relay.address()?, &torrent, 0x62, true).await?;
    let mut target = RawPeer::connect(relay.address()?, &torrent, 0x63, true).await?;
    ensure!(initiator.remote_ids.ut_holepunch == Some(MY_EXTENDED_UT_HOLEPUNCH));

    initiator
        .send_holepunch(&holepunch_payload(RENDEZVOUS, target.endpoint, 0))
        .await?;
    // Each side receives the other's endpoint, under its own message ID.
    target
        .expect_holepunch(&holepunch_payload(CONNECT, initiator.endpoint, 0))
        .await?;
    initiator
        .expect_holepunch(&holepunch_payload(CONNECT, target.endpoint, 0))
        .await?;
    let stats = stats(&handle)?;
    ensure!(stats.rendezvous_relayed == 1, "{stats:?}");
    ensure!(stats.errors_sent == 0, "{stats:?}");
    ensure!(initiator.local != target.local);
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_errors_echo_the_rendezvous_endpoint() -> Result<()> {
    let torrent = fixture("errors.bin", 5504)?;
    let root = TempDir::new()?;
    let relay = Node::new(root.path(), ListenerMode::TcpAndUtp, 0, None).await?;
    let handle = relay.seed(&torrent, root.path(), true).await?;
    let mut initiator = RawPeer::connect(relay.address()?, &torrent, 0x64, true).await?;
    let unsupported = RawPeer::connect(relay.address()?, &torrent, 0x65, false).await?;

    let cases = [
        ("not connected", loopback(closed_port()?), NOT_CONNECTED),
        (
            "not connected, IPv6 echo",
            "[::1]:6881".parse::<SocketAddr>()?,
            NOT_CONNECTED,
        ),
        ("relay itself", relay.address()?, NO_SELF),
        ("invalid port", loopback(0), NO_SUCH_PEER),
        ("unspecified address", "0.0.0.0:6881".parse()?, NO_SUCH_PEER),
        ("initiator itself", initiator.endpoint, NO_SUCH_PEER),
        ("no extension support", unsupported.endpoint, NO_SUPPORT),
    ];
    for (case, endpoint, code) in cases {
        initiator
            .send_holepunch(&holepunch_payload(RENDEZVOUS, endpoint, 0))
            .await?;
        initiator
            .expect_holepunch(&holepunch_payload(ERROR, endpoint, code))
            .await
            .with_context(|| format!("case {case}"))?;
    }

    // Unknown message types are ignored without a reply.
    initiator
        .send_holepunch(&holepunch_payload(9, unsupported.endpoint, 0))
        .await?;
    initiator.expect_no_holepunch(SILENCE).await?;
    let stats = stats(&handle)?;
    ensure!(stats.errors_sent == cases.len() as u64, "{stats:?}");
    ensure!(stats.rendezvous_relayed == 0, "{stats:?}");
    ensure!(stats.messages_ignored == 1, "{stats:?}");
    return Ok(());
}

/// Rendezvous per initiator and window the relay acts upon before refusing.
const RELAYED_PER_INITIATOR: usize = 8;
/// `NotConnected` replies a refused initiator gets per window; further
/// rendezvous are ignored silently.
const REFUSAL_REPLIES_PER_INITIATOR: usize = 1;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rate_limited_rendezvous_get_a_bounded_number_of_errors_echoing_the_target() -> Result<()> {
    let torrent = fixture("flood.bin", 5520)?;
    let root = TempDir::new()?;
    let relay = Node::new(root.path(), ListenerMode::TcpAndUtp, 0, None).await?;
    let handle = relay.seed(&torrent, root.path(), true).await?;
    let mut flooder = RawPeer::connect(relay.address()?, &torrent, 0x6e, true).await?;
    let mut bystander = RawPeer::connect(relay.address()?, &torrent, 0x6f, true).await?;

    // Every target is unconnected, so each rendezvous within the limit is
    // answered with NotConnected. The last two are IPv6 (one v4-mapped), to
    // check that refused rendezvous echo the received bytes exactly.
    let flood = RELAYED_PER_INITIATOR + 6;
    let mut targets = Vec::new();
    for _ in 0..flood - 2 {
        targets.push(loopback(closed_port()?));
    }
    targets.push("[::ffff:127.0.0.1]:6881".parse::<SocketAddr>()?);
    targets.push("[2001:db8::7]:6881".parse::<SocketAddr>()?);
    for target in &targets {
        flooder
            .send_holepunch(&holepunch_payload(RENDEZVOUS, *target, 0))
            .await?;
    }
    let answered = RELAYED_PER_INITIATOR + REFUSAL_REPLIES_PER_INITIATOR;
    for target in &targets[..answered] {
        flooder
            .expect_holepunch(&holepunch_payload(ERROR, *target, NOT_CONNECTED))
            .await
            .with_context(|| format!("error for {target}"))?;
    }
    // The rest of the burst is dropped without any reply.
    flooder.expect_no_holepunch(SILENCE).await?;
    let counted = stats(&handle)?;
    ensure!(counted.errors_sent == answered as u64, "{counted:?}");
    ensure!(
        counted.messages_ignored == (flood - answered) as u64,
        "{counted:?}"
    );
    ensure!(counted.rendezvous_relayed == 0, "{counted:?}");

    // Another initiator is not affected by the flooder's exhausted budget.
    let target = bystander.endpoint;
    let other = loopback(closed_port()?);
    bystander
        .send_holepunch(&holepunch_payload(RENDEZVOUS, other, 0))
        .await?;
    bystander
        .expect_holepunch(&holepunch_payload(ERROR, other, NOT_CONNECTED))
        .await?;
    ensure!(target != other);
    ensure!(stats(&handle)?.errors_sent == answered as u64 + 1);
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn messages_from_a_peer_without_the_extension_are_ignored() -> Result<()> {
    let torrent = fixture("ignored.bin", 5505)?;
    let root = TempDir::new()?;
    let relay = Node::new(root.path(), ListenerMode::TcpAndUtp, 0, None).await?;
    let handle = relay.seed(&torrent, root.path(), true).await?;
    let mut silent = RawPeer::connect(relay.address()?, &torrent, 0x66, false).await?;
    let mut target = RawPeer::connect(relay.address()?, &torrent, 0x67, true).await?;

    // The engine's ID is known from its handshake, but we never advertised ours.
    silent
        .send_holepunch(&holepunch_payload(RENDEZVOUS, target.endpoint, 0))
        .await?;
    silent
        .send_holepunch(&holepunch_payload(RENDEZVOUS, loopback(closed_port()?), 0))
        .await?;
    // No error to the initiator (it would have no ID to receive it) and no
    // connect to the target.
    target.expect_no_holepunch(SILENCE).await?;
    let deadline = Instant::now() + SILENCE;
    while let Some(frame) = silent.receive_until(deadline).await? {
        ensure!(
            !frame.starts_with(&[20, RAW_HOLEPUNCH_ID]),
            "reply to silent peer"
        );
    }
    let stats = stats(&handle)?;
    ensure!(stats.messages_ignored == 2, "{stats:?}");
    ensure!(
        stats.rendezvous_relayed == 0 && stats.errors_sent == 0,
        "{stats:?}"
    );
    let peers = live_peers(&handle, &[])?;
    ensure!(
        peers
            .iter()
            .any(|(address, _)| *address == silent.local.to_string()),
        "ignored peer was disconnected: {peers:?}"
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn target_dials_connect_endpoint_over_utp_and_ignores_duplicates() -> Result<()> {
    let torrent = fixture("connect.bin", 5506)?;
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let seed = Node::new(seed_root.path(), ListenerMode::TcpAndUtp, 0, None).await?;
    seed.seed(&torrent, seed_root.path(), false).await?;
    let downloader = Node::new(download_root.path(), ListenerMode::TcpAndUtp, 0, None).await?;
    let handle = downloader.add(&torrent, true).await?;
    let relay = RawPeer::connect(downloader.address()?, &torrent, 0x68, true).await?;

    // Silently ignored: an endpoint we are already connected to (the relay's
    // advertised listen address), an invalid endpoint and our own endpoint.
    for endpoint in [relay.endpoint, loopback(0), downloader.address()?] {
        relay
            .send_holepunch(&holepunch_payload(CONNECT, endpoint, 0))
            .await?;
    }
    sleep(SILENCE).await;
    let ignored = stats(&handle)?;
    ensure!(ignored.connects_ignored == 3, "{ignored:?}");
    ensure!(
        ignored.connects_accepted == 0 && ignored.dials_started == 0,
        "{ignored:?}"
    );
    ensure!(
        dials(&downloader) == (0, 0, 0, 0),
        "an ignored connect was dialed"
    );

    // Unsolicited connect: the downloader is the target and has no other peers.
    relay
        .send_holepunch(&holepunch_payload(CONNECT, seed.address()?, 0))
        .await?;
    completed(&handle).await?;
    torrent.verify(&std::fs::read(download_root.path().join(&torrent.name))?)?;
    let total = torrent.content.len() as u64;
    let supplied = suppliers(&handle)?;
    ensure!(
        supplied == vec![(seed.address()?.to_string(), total)],
        "all payload must come from the seed: {supplied:?}"
    );
    // The only outgoing dial was the holepunch dial: uTP, never TCP.
    ensure!(
        dials(&downloader) == (0, 0, 1, 1),
        "dials: {:?}",
        dials(&downloader)
    );
    let stats = stats(&handle)?;
    ensure!(
        stats.connects_accepted == 1 && stats.dials_started == 1,
        "{stats:?}"
    );
    ensure!(stats.connects_ignored == 3, "{stats:?}");
    ensure!(
        stats.rendezvous_sent == 0 && stats.errors_sent == 0,
        "{stats:?}"
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn initiator_sends_rendezvous_to_introducer_after_failed_dial() -> Result<()> {
    let torrent = fixture("initiator.bin", 5507)?;
    let download_root = TempDir::new()?;
    let downloader = Node::new(download_root.path(), ListenerMode::TcpAndUtp, 0, None).await?;
    let handle = downloader.add(&torrent, true).await?;
    let mut relay = RawPeer::connect(downloader.address()?, &torrent, 0x69, true).await?;

    // Two unreachable contacts; only the first carries the PEX holepunch flag.
    let flagged = SocketAddrV4::new(Ipv4Addr::LOCALHOST, closed_port()?);
    let unflagged = SocketAddrV4::new(Ipv4Addr::LOCALHOST, closed_port()?);
    relay
        .send_pex(&[(flagged, 0x08 | 0x04), (unflagged, 0x04)])
        .await?;

    relay
        .expect_holepunch(&holepunch_payload(RENDEZVOUS, SocketAddr::V4(flagged), 0))
        .await?;
    // Both dials fail within the connect timeout; only one rendezvous is sent.
    relay.expect_no_holepunch(CONNECT_TIMEOUT + SILENCE).await?;
    ensure!(stats(&handle)?.rendezvous_sent == 1);

    // The target becomes reachable only now, so a direct retry did not reach it.
    let seed_root = TempDir::new()?;
    let seed = Node::new(
        seed_root.path(),
        ListenerMode::TcpAndUtp,
        flagged.port(),
        None,
    )
    .await?;
    seed.seed(&torrent, seed_root.path(), false).await?;
    relay
        .send_holepunch(&holepunch_payload(CONNECT, SocketAddr::V4(flagged), 0))
        .await?;
    completed(&handle).await?;
    torrent.verify(&std::fs::read(download_root.path().join(&torrent.name))?)?;
    let supplied = suppliers(&handle)?;
    ensure!(
        supplied == vec![(flagged.to_string(), torrent.content.len() as u64)],
        "all payload must come from the holepunched target: {supplied:?}"
    );
    // Direct dials to both contacts failed over TCP; the only successful dial
    // is the holepunch dial over uTP.
    let (tcp_attempts, tcp_successes, _, utp_successes) = dials(&downloader);
    ensure!(
        tcp_attempts >= 2 && tcp_successes == 0 && utp_successes == 1,
        "dials: {:?}",
        dials(&downloader)
    );
    let stats = stats(&handle)?;
    ensure!(
        stats.connects_accepted == 1 && stats.dials_started == 1,
        "{stats:?}"
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn initiator_stops_on_relay_error_and_needs_a_negotiating_introducer() -> Result<()> {
    let torrent = fixture("initiator-error.bin", 5508)?;
    let download_root = TempDir::new()?;
    let downloader = Node::new(download_root.path(), ListenerMode::TcpAndUtp, 0, None).await?;
    let handle = downloader.add(&torrent, true).await?;
    let mut relay = RawPeer::connect(downloader.address()?, &torrent, 0x6a, true).await?;
    let mut legacy = RawPeer::connect(downloader.address()?, &torrent, 0x6b, false).await?;

    let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, closed_port()?);
    let legacy_target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, closed_port()?);
    relay.send_pex(&[(target, 0x08)]).await?;
    // An introducer that did not negotiate ut_holepunch is never asked.
    legacy.send_pex(&[(legacy_target, 0x08)]).await?;

    relay
        .expect_holepunch(&holepunch_payload(RENDEZVOUS, SocketAddr::V4(target), 0))
        .await?;
    relay
        .send_holepunch(&holepunch_payload(
            ERROR,
            SocketAddr::V4(target),
            NOT_CONNECTED,
        ))
        .await?;
    // A late connect for the failed rendezvous counts as unsolicited; the
    // error itself must not produce any dial.
    legacy
        .expect_no_holepunch(CONNECT_TIMEOUT + SILENCE)
        .await?;
    relay.expect_no_holepunch(SILENCE).await?;
    let stats = stats(&handle)?;
    ensure!(stats.rendezvous_sent == 1, "{stats:?}");
    ensure!(stats.errors_received == 1, "{stats:?}");
    ensure!(
        stats.dials_started == 0 && stats.connects_accepted == 0,
        "{stats:?}"
    );
    return Ok(());
}

/// Both sides receive `connect` at once and dial each other over uTP.
async fn simultaneous_open(seed_id: u8, downloader_id: u8) -> Result<HolepunchStats> {
    if std::env::var_os("RQBIT_HOLEPUNCH_TRACE").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(std::io::stderr)
            .try_init();
    }
    let torrent = fixture("simultaneous.bin", 5509 + u64::from(seed_id))?;
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let seed = Node::new(seed_root.path(), ListenerMode::TcpAndUtp, 0, Some(seed_id)).await?;
    let seed_handle = seed.seed(&torrent, seed_root.path(), true).await?;
    let downloader = Node::new(
        download_root.path(),
        ListenerMode::TcpAndUtp,
        0,
        Some(downloader_id),
    )
    .await?;
    let handle = downloader.add(&torrent, true).await?;
    let to_seed = RawPeer::connect(seed.address()?, &torrent, 0x6c, true).await?;
    let to_downloader = RawPeer::connect(downloader.address()?, &torrent, 0x6d, true).await?;

    let to_seed_message = holepunch_payload(CONNECT, downloader.address()?, 0);
    let to_downloader_message = holepunch_payload(CONNECT, seed.address()?, 0);
    let (first, second) = tokio::join!(
        to_seed.send_holepunch(&to_seed_message),
        to_downloader.send_holepunch(&to_downloader_message),
    );
    first?;
    second?;
    completed(&handle).await?;
    torrent.verify(&std::fs::read(download_root.path().join(&torrent.name))?)?;
    let supplied = suppliers(&handle)?;
    let seed_stats = stats(&seed_handle)?;
    let downloader_stats = stats(&handle)?;
    // Everything needed to explain a failure below: dial counts and holepunch stats of both
    // sides, and who supplied the payload.
    let state = format!(
        "seed {seed_id:#x} dials {:?} {seed_stats:?}; downloader {downloader_id:#x} dials {:?} \
         {downloader_stats:?}; suppliers {supplied:?}",
        dials(&seed),
        dials(&downloader),
    );
    ensure!(
        supplied == vec![(seed.address()?.to_string(), torrent.content.len() as u64)],
        "all payload must come from the seed: {state}"
    );
    // Neither side made a TCP dial: every connection between them is uTP.
    ensure!(
        dials(&seed).0 == 0 && dials(&downloader).0 == 0,
        "TCP dial made: {state}"
    );
    // A connect that arrives after the other side's dial already connected
    // is ignored as a duplicate, so at least one side dialed.
    let accepted = seed_stats.connects_accepted + downloader_stats.connects_accepted;
    ensure!((1..=2).contains(&accepted), "{state}");
    // The side with the smaller peer ID is the only one that may give up its dial.
    let (larger, smaller) = if seed_id > downloader_id {
        (seed_stats, downloader_stats)
    } else {
        (downloader_stats, seed_stats)
    };
    ensure!(
        larger.dials_preempted == 0,
        "larger ID gave up its dial: {state}"
    );
    return Ok(smaller);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_open_keeps_one_connection_for_both_peer_id_orders() -> Result<()> {
    let mut preempted = 0;
    for round in 0..3u8 {
        for (seed_id, downloader_id) in [(0x30 + round, 0x20), (0x20, 0x30 + round)] {
            let smaller = simultaneous_open(seed_id, downloader_id)
                .await
                .with_context(|| format!("seed {seed_id:#x}, downloader {downloader_id:#x}"))?;
            preempted += smaller.dials_preempted;
        }
    }
    // Recorded for evidence; loopback timing decides whether dials crossed.
    eprintln!("simultaneous open: {preempted} preempted dials over 6 runs");
    return Ok(());
}
