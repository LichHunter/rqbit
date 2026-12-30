#![allow(clippy::needless_return)]

//! BEP 55 holepunching with v2-only and hybrid torrents (BEP 52 slice 9a).
//!
//! The setup is the one of `protocol_phase5_holepunch`: raw wire peers act as initiators, targets
//! and relays against real sessions, and every holepunch, PEX and handshake frame is encoded
//! independently of the engine. Real sessions exchange real bytes over uTP. Loopback cannot
//! block a direct connection, so the initiator scenario makes the direct dial fail by leaving
//! the target port closed until the rendezvous.
//!
//! What is new here is the torrent identity:
//!
//! - A relay of a hybrid torrent sees peers that dialled it with the v1 hash, with the v1 hash
//!   and the v2 bit (the upgrade) and with the truncated v2 hash. They are one swarm: the
//!   rendezvous works for every pair of them.
//! - A holepunched connection between sessions of a hybrid or v2-only torrent negotiates v2,
//!   whatever the connection to the relay negotiated, and transfers the torrent byte-identical.
//! - A peer that is connected to the relay for another torrent is not connected for this one.

#[allow(dead_code)]
mod common;

use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    num::NonZeroU32,
    path::Path,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, ensure};
use buffers::ByteBuf;
use common::{DEADLINE, completed};
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, CreateTorrentOptions, HolepunchStats,
    ListenerMode, ListenerOptions, ManagedTorrent, PeerConnectionOptions, Session, SessionOptions,
    create_torrent, limits::LimitsConfig, spawn_utils::BlockingSpawner,
};
use librqbit_core::info_hash::{InfoHashes, TorrentVersion};
use librqbit_protocol_test_support::peer::{handshake, wire_message};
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

const PIECE_LENGTH: u32 = 32768;
const NAME: &str = "holepunchset";
/// (path, length, seed). `big.bin` has 5 pieces, so the v2 torrents have a piece layer for it.
const FILES: [(&str, usize, u32); 2] = [("big.bin", 4 * 32768 + 123, 3), ("sub/small.bin", 777, 5)];

/// The raw peers' own `ut_holepunch` ID; deliberately not the engine's.
const RAW_HOLEPUNCH_ID: u8 = 7;
const SILENCE: Duration = Duration::from_millis(600);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

const RENDEZVOUS: u8 = 0;
const CONNECT: u8 = 1;
const ERROR: u8 = 2;
const NOT_CONNECTED: u32 = 2;
const NO_SUPPORT: u32 = 3;

/// The extension bit.
const EXTENDED_BIT: u8 = 0x10;
/// The v2 bit of the handshake: `0x10` of the last reserved byte.
const V2_BIT: u8 = 0x10;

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

// -------------------------------------------------------------------------------------------
// Torrents
// -------------------------------------------------------------------------------------------

struct Created {
    torrent: bytes::Bytes,
    info_hashes: InfoHashes,
}

impl Created {
    fn v1(&self) -> Result<[u8; 20]> {
        return Ok(self.info_hashes.v1().context("no v1 hash")?.0);
    }

    fn v2_id(&self) -> Result<[u8; 20]> {
        return Ok(self.info_hashes.v2_truncated().context("no v2 hash")?.0);
    }
}

/// Creates a torrent of the dataset that it writes to `root`, which is where it is seeded from.
async fn create(root: &Path, version: TorrentVersion) -> Result<Created> {
    let dir = root.join(NAME);
    std::fs::create_dir_all(dir.join("sub"))?;
    for (name, len, seed) in FILES {
        std::fs::write(dir.join(name), content(len, seed))?;
    }
    let created = create_torrent(
        &dir,
        CreateTorrentOptions {
            name: Some(NAME),
            piece_length: Some(PIECE_LENGTH),
            version,
            ..Default::default()
        },
        &BlockingSpawner::new(1),
    )
    .await?;
    ensure!(created.version() == version);
    return Ok(Created {
        torrent: created.as_bytes()?,
        info_hashes: created.info_hashes(),
    });
}

fn content(len: usize, seed: u32) -> Vec<u8> {
    return (0..len as u32)
        .map(|i| (i.wrapping_mul(7).wrapping_add(seed) % 251) as u8)
        .collect();
}

fn verify_dataset(root: &Path) -> Result<()> {
    let dir = root.join(NAME);
    for (name, len, seed) in FILES {
        let bytes = std::fs::read(dir.join(name)).with_context(|| format!("reading {name}"))?;
        ensure!(bytes == content(len, seed), "wrong content in {name}");
    }
    return Ok(());
}

/// How a raw peer dials a session, and what that settles on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dial {
    /// The v1 hash, without the v2 bit: a v1 connection.
    V1,
    /// The v1 hash with the v2 bit: the offer to upgrade a hybrid, answered with the v2 hash.
    V1Upgrade,
    /// The truncated v2 hash, with the v2 bit.
    V2,
}

const DIALS: [Dial; 3] = [Dial::V1, Dial::V1Upgrade, Dial::V2];

impl Dial {
    fn hash(self, created: &Created) -> Result<[u8; 20]> {
        return match self {
            Dial::V1 | Dial::V1Upgrade => created.v1(),
            Dial::V2 => created.v2_id(),
        };
    }

    /// The id the session answers with.
    fn reply(self, created: &Created) -> Result<[u8; 20]> {
        return match self {
            Dial::V1 => created.v1(),
            Dial::V1Upgrade | Dial::V2 => created.v2_id(),
        };
    }

    fn reserved(self) -> [u8; 8] {
        let mut reserved = [0; 8];
        reserved[5] = EXTENDED_BIT;
        if self != Dial::V1 {
            reserved[7] = V2_BIT;
        }
        return reserved;
    }

    /// Whether the connection settles on the v2 hash.
    fn protocol_v2(self) -> bool {
        return self != Dial::V1;
    }
}

// -------------------------------------------------------------------------------------------
// Sessions
// -------------------------------------------------------------------------------------------

struct Node {
    session: Arc<Session>,
}

impl Node {
    async fn new(root: &Path, mode: ListenerMode, port: u16) -> Result<Self> {
        return Self::throttled(root, mode, port, None).await;
    }

    /// A session that uploads at most `upload_bps` bytes a second, so that a transfer lasts long
    /// enough to look at its live connections.
    async fn throttled(
        root: &Path,
        mode: ListenerMode,
        port: u16,
        upload_bps: Option<u32>,
    ) -> Result<Self> {
        let session = timeout(
            DEADLINE,
            Session::new_with_opts(
                root.to_owned(),
                SessionOptions {
                    dht: None,
                    persistence: None,
                    ratelimits: LimitsConfig {
                        upload_bps: upload_bps.and_then(NonZeroU32::new),
                        ..Default::default()
                    },
                    disable_trackers: true,
                    disable_local_service_discovery: true,
                    ipv4_only: true,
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

    async fn add(&self, created: &Created, enable_holepunch: bool) -> Result<Arc<ManagedTorrent>> {
        return self
            .session
            .add_torrent(
                AddTorrent::from_bytes(created.torrent.clone()),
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

    /// Seeds `created`, whose dataset is in `root`.
    async fn seed(&self, created: &Created, enable_holepunch: bool) -> Result<Arc<ManagedTorrent>> {
        let handle = self.add(created, enable_holepunch).await?;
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

/// `protocol_v2` of the live peer at `address`, once it is known.
fn protocol_v2_of(handle: &Arc<ManagedTorrent>, address: SocketAddr) -> Option<bool> {
    let live = handle.live()?;
    let snapshot = live.per_peer_stats_snapshot(Default::default());
    let peer = snapshot.peers.get(&address.to_string())?;
    if peer.state != "live" {
        return None;
    }
    return peer.protocol_v2;
}

/// A live peer exists a moment before its handshake is processed, and shows `protocol_v2 =
/// false` until then, so a `false` is only believed after it stays.
async fn expect_protocol_v2(
    handle: &Arc<ManagedTorrent>,
    address: SocketAddr,
    expected: bool,
) -> Result<()> {
    let seen = timeout(DEADLINE, async {
        loop {
            match protocol_v2_of(handle, address) {
                Some(true) => return true,
                Some(false) => {
                    sleep(Duration::from_millis(300)).await;
                    if protocol_v2_of(handle, address) == Some(false) {
                        return false;
                    }
                }
                None => sleep(Duration::from_millis(20)).await,
            }
        }
    })
    .await
    .with_context(|| format!("no live peer {address}"))?;
    ensure!(
        seen == expected,
        "peer {address}: protocol_v2 is {seen}, expected {expected}"
    );
    return Ok(());
}

/// All the payload of `handle` came from the peer at `address`. The peer's byte count also has
/// the piece layer hashes of a v2 torrent, so it is at least the size of the dataset.
fn expect_only_supplier(handle: &Arc<ManagedTorrent>, address: SocketAddr) -> Result<()> {
    let total: u64 = FILES.iter().map(|(_, len, _)| *len as u64).sum();
    let supplied = suppliers(handle)?;
    ensure!(
        supplied.len() == 1 && supplied[0].0 == address.to_string() && supplied[0].1 >= total,
        "all payload must come from {address}: {supplied:?}"
    );
    return Ok(());
}

/// The upload rate of the seeds that a holepunched transfer is looked at in.
const SLOW_UPLOAD_BPS: u32 = 40_000;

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

/// Outgoing IPv4 connection results of a session: (tcp attempts, tcp successes, utp attempts,
/// utp successes).
fn dials(node: &Node) -> (u64, u64, u64, u64) {
    let connections = node.session.stats_snapshot().connections;
    return (
        connections.tcp.v4.attempts,
        connections.tcp.v4.successes,
        connections.utp.v4.attempts,
        connections.utp.v4.successes,
    );
}

/// A loopback port with nothing listening on it (TCP refuses, UDP is closed).
fn closed_port() -> Result<u16> {
    let tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = tcp.local_addr()?.port();
    drop(tcp);
    return Ok(port);
}

// -------------------------------------------------------------------------------------------
// Raw wire peer
// -------------------------------------------------------------------------------------------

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
    /// The endpoint the session knows this peer by (advertised listen port).
    endpoint: SocketAddr,
    /// The TCP source address of this connection.
    local: SocketAddr,
}

impl RawPeer {
    async fn connect(
        target: SocketAddr,
        created: &Created,
        dial: Dial,
        peer_id: u8,
        holepunch: bool,
    ) -> Result<Self> {
        let mut stream = timeout(DEADLINE, TcpStream::connect(target))
            .await
            .context("raw peer connect timed out")??;
        let local = stream.local_addr()?;
        stream
            .write_all(&handshake(
                dial.hash(created)?,
                [peer_id; 20],
                dial.reserved(),
            ))
            .await?;
        let mut greeting = [0; 68];
        timeout(DEADLINE, stream.read_exact(&mut greeting))
            .await
            .context("session handshake timed out")??;
        ensure!(greeting[0] == 19 && &greeting[1..20] == b"BitTorrent protocol");
        ensure!(
            greeting[28..48] == dial.reply(created)?,
            "{dial:?}: the session answered with the wrong info hash"
        );
        ensure!(
            greeting[25] & EXTENDED_BIT != 0,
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
        // advertised none.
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

// -------------------------------------------------------------------------------------------
// The relay of a hybrid or v2-only torrent
// -------------------------------------------------------------------------------------------

/// Initiator and target dial the relay of `created` with `initiator_dial` and `target_dial`.
/// The relay answers the rendezvous with a `connect` to both, each with the endpoint of the other.
async fn bridge(
    relay: &Node,
    handle: &Arc<ManagedTorrent>,
    created: &Created,
    initiator_dial: Dial,
    target_dial: Dial,
    peer_id: u8,
) -> Result<()> {
    let context = format!("initiator {initiator_dial:?}, target {target_dial:?}");
    let before = stats(handle)?;
    let mut initiator =
        RawPeer::connect(relay.address()?, created, initiator_dial, peer_id, true).await?;
    let mut target =
        RawPeer::connect(relay.address()?, created, target_dial, peer_id + 1, true).await?;
    // The relay recorded what each connection settled on.
    expect_protocol_v2(handle, initiator.local, initiator_dial.protocol_v2())
        .await
        .with_context(|| context.clone())?;
    expect_protocol_v2(handle, target.local, target_dial.protocol_v2())
        .await
        .with_context(|| context.clone())?;

    initiator
        .send_holepunch(&holepunch_payload(RENDEZVOUS, target.endpoint, 0))
        .await?;
    target
        .expect_holepunch(&holepunch_payload(CONNECT, initiator.endpoint, 0))
        .await
        .with_context(|| context.clone())?;
    initiator
        .expect_holepunch(&holepunch_payload(CONNECT, target.endpoint, 0))
        .await
        .with_context(|| context.clone())?;
    let after = stats(handle)?;
    ensure!(
        after.rendezvous_relayed == before.rendezvous_relayed + 1
            && after.errors_sent == before.errors_sent,
        "{context}: {before:?} -> {after:?}"
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hybrid_relay_bridges_every_pair_of_connection_kinds() -> Result<()> {
    let root = TempDir::new()?;
    let created = create(root.path(), TorrentVersion::Hybrid).await?;
    let relay = Node::new(root.path(), ListenerMode::TcpAndUtp, 0).await?;
    let handle = relay.seed(&created, true).await?;
    let mut round = 0u8;
    for initiator in DIALS {
        for target in DIALS {
            bridge(
                &relay,
                &handle,
                &created,
                initiator,
                target,
                0x40 + 2 * round,
            )
            .await?;
            round += 1;
        }
    }
    ensure!(stats(&handle)?.rendezvous_relayed == 9);
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v2_only_relay_bridges_v2_peers() -> Result<()> {
    let root = TempDir::new()?;
    let created = create(root.path(), TorrentVersion::V2).await?;
    let relay = Node::new(root.path(), ListenerMode::TcpAndUtp, 0).await?;
    let handle = relay.seed(&created, true).await?;
    bridge(&relay, &handle, &created, Dial::V2, Dial::V2, 0x50).await?;
    ensure!(stats(&handle)?.rendezvous_relayed == 1);
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_errors_hold_for_hybrid_and_v2_connections() -> Result<()> {
    let root = TempDir::new()?;
    let hybrid = create(root.path(), TorrentVersion::Hybrid).await?;
    // The same dataset, so the second torrent of the session is seeded from the same files.
    let v2_only = create(root.path(), TorrentVersion::V2).await?;
    let relay = Node::new(root.path(), ListenerMode::TcpAndUtp, 0).await?;
    let hybrid_handle = relay.seed(&hybrid, true).await?;
    let v2_handle = relay.seed(&v2_only, true).await?;

    let mut initiator = RawPeer::connect(relay.address()?, &hybrid, Dial::V2, 0x60, true).await?;
    // Connected to the relay for the hybrid torrent, but without the extension.
    let silent = RawPeer::connect(relay.address()?, &hybrid, Dial::V1Upgrade, 0x61, false).await?;
    // Connected to the relay, but for the other torrent only.
    let elsewhere = RawPeer::connect(relay.address()?, &v2_only, Dial::V2, 0x62, true).await?;
    // Never connected.
    let never = loopback(closed_port()?);

    for (case, endpoint, code) in [
        ("other torrent only", elsewhere.endpoint, NOT_CONNECTED),
        ("never connected", never, NOT_CONNECTED),
        ("no extension, v2 upgrade", silent.endpoint, NO_SUPPORT),
    ] {
        initiator
            .send_holepunch(&holepunch_payload(RENDEZVOUS, endpoint, 0))
            .await?;
        initiator
            .expect_holepunch(&holepunch_payload(ERROR, endpoint, code))
            .await
            .with_context(|| format!("case {case}"))?;
    }
    let counted = stats(&hybrid_handle)?;
    ensure!(
        counted.errors_sent == 3 && counted.rendezvous_relayed == 0,
        "{counted:?}"
    );
    // The other torrent saw none of it.
    ensure!(stats(&v2_handle)? == HolepunchStats::default());
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Holepunched connections between real sessions
// -------------------------------------------------------------------------------------------

/// The raw relay introduces a real downloader (the target) to a real seed with an unsolicited
/// `connect`. The downloader dials over uTP, and the connection is a v2 one.
async fn punch_to_real_target(version: TorrentVersion, relay_dial: Dial) -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let created = create(seed_root.path(), version).await?;
    let seed = Node::throttled(
        seed_root.path(),
        ListenerMode::TcpAndUtp,
        0,
        Some(SLOW_UPLOAD_BPS),
    )
    .await?;
    let seed_handle = seed.seed(&created, true).await?;
    let downloader = Node::new(download_root.path(), ListenerMode::TcpAndUtp, 0).await?;
    let handle = downloader.add(&created, true).await?;
    let relay = RawPeer::connect(downloader.address()?, &created, relay_dial, 0x68, true).await?;
    expect_protocol_v2(&handle, relay.local, relay_dial.protocol_v2()).await?;

    relay
        .send_holepunch(&holepunch_payload(CONNECT, seed.address()?, 0))
        .await?;
    // Both ends of the holepunched connection settled on v2, whatever the relay did.
    expect_protocol_v2(&handle, seed.address()?, true).await?;
    expect_protocol_v2(&seed_handle, downloader.address()?, true).await?;
    completed(&handle).await?;
    verify_dataset(download_root.path())?;
    expect_only_supplier(&handle, seed.address()?)?;
    // The only outgoing dial was the holepunch dial: uTP, never TCP.
    ensure!(
        dials(&downloader) == (0, 0, 1, 1),
        "dials: {:?}",
        dials(&downloader)
    );
    let counted = stats(&handle)?;
    ensure!(
        counted.connects_accepted == 1 && counted.dials_started == 1,
        "{counted:?}"
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hybrid_target_dials_connect_endpoint_and_upgrades_to_v2() -> Result<()> {
    for relay_dial in DIALS {
        punch_to_real_target(TorrentVersion::Hybrid, relay_dial)
            .await
            .with_context(|| format!("relay {relay_dial:?}"))?;
    }
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v2_only_target_dials_connect_endpoint() -> Result<()> {
    return punch_to_real_target(TorrentVersion::V2, Dial::V2).await;
}

/// A real downloader (the initiator) cannot dial a contact that its raw relay introduced with the
/// holepunch flag, asks the relay for a rendezvous, and dials the target over uTP when the
/// relay answers with `connect`. The target is a real seed that only comes up after the failed
/// direct dials.
async fn punch_from_real_initiator(version: TorrentVersion, relay_dial: Dial) -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let created = create(seed_root.path(), version).await?;
    let downloader = Node::new(download_root.path(), ListenerMode::TcpAndUtp, 0).await?;
    let handle = downloader.add(&created, true).await?;
    let mut relay =
        RawPeer::connect(downloader.address()?, &created, relay_dial, 0x69, true).await?;
    expect_protocol_v2(&handle, relay.local, relay_dial.protocol_v2()).await?;

    let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, closed_port()?);
    relay.send_pex(&[(target, 0x08 | 0x04)]).await?;
    relay
        .expect_holepunch(&holepunch_payload(RENDEZVOUS, SocketAddr::V4(target), 0))
        .await?;
    relay.expect_no_holepunch(CONNECT_TIMEOUT + SILENCE).await?;
    ensure!(stats(&handle)?.rendezvous_sent == 1);

    // The target becomes reachable only now, so a direct retry did not reach it.
    let seed = Node::throttled(
        seed_root.path(),
        ListenerMode::TcpAndUtp,
        target.port(),
        Some(SLOW_UPLOAD_BPS),
    )
    .await?;
    let seed_handle = seed.seed(&created, true).await?;
    relay
        .send_holepunch(&holepunch_payload(CONNECT, SocketAddr::V4(target), 0))
        .await?;
    expect_protocol_v2(&handle, SocketAddr::V4(target), true).await?;
    expect_protocol_v2(&seed_handle, downloader.address()?, true).await?;
    completed(&handle).await?;
    verify_dataset(download_root.path())?;
    expect_only_supplier(&handle, SocketAddr::V4(target))?;
    let (tcp_attempts, tcp_successes, _, utp_successes) = dials(&downloader);
    ensure!(
        tcp_attempts >= 1 && tcp_successes == 0 && utp_successes == 1,
        "dials: {:?}",
        dials(&downloader)
    );
    let counted = stats(&handle)?;
    ensure!(
        counted.connects_accepted == 1 && counted.dials_started == 1,
        "{counted:?}"
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hybrid_initiator_punches_after_failed_dial_and_upgrades_to_v2() -> Result<()> {
    for relay_dial in DIALS {
        punch_from_real_initiator(TorrentVersion::Hybrid, relay_dial)
            .await
            .with_context(|| format!("relay {relay_dial:?}"))?;
    }
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v2_only_initiator_punches_after_failed_dial() -> Result<()> {
    return punch_from_real_initiator(TorrentVersion::V2, Dial::V2).await;
}
