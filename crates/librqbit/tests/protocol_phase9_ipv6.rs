#![allow(clippy::needless_return)]

//! BEP 52 slice 9b: IPv6 (BEP 7, BEP 32, BEP 6) with v2-only and hybrid torrents, rqbit against
//! rqbit on the IPv6 loopback `[::1]`.
//!
//! - Transfers: v2-only and hybrid, the connection is v2 and the peers are IPv6 addresses.
//! - Trackers: HTTP and UDP trackers on `[::1]` see the whole lifecycle under every id (the
//!   truncated v2 hash alone for a v2-only torrent, both ids for a hybrid), from an IPv6 source,
//!   and give peers (`peers6`) of either swarm.
//! - DHT: a DHT node on `[::1]` is searched and announced to under every id, and serves IPv6
//!   peers (18-byte `values`) back.
//! - BEP 6: the allowed-fast set is IPv4-only, so over IPv6 rqbit sends none, as a seeder and as
//!   a dialler, while Fast is negotiated. IPv4 peers of the same torrent get theirs.

#[allow(dead_code)]
mod common;

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, LocalSession, completed, dht_root::RecordingDhtRoot};
use dht::{Dht, DhtBuilder, DhtConfig};
use futures::StreamExt;
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, CreateTorrentOptions, DhtNodeConfig,
    ListenerMode, ListenerOptions, ManagedTorrent, Session, SessionOptions, create_torrent,
    spawn_utils::BlockingSpawner,
};
use librqbit_core::{
    hash_id::Id20,
    info_hash::{InfoHashes, TorrentVersion},
};
use librqbit_protocol_test_support::{
    peer::{handshake, wire_message},
    tracker_phase3::{AnnounceEvent, AnnounceObservation, Phase3HttpTracker, Phase3UdpTracker},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::{sleep, timeout},
};

const PIECE_LENGTH: u32 = 32768;
const NAME: &str = "ipv6set";
const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

const ID_HAVE_ALL: u8 = 14;
const ID_HAVE_NONE: u8 = 15;
const ID_ALLOWED_FAST: u8 = 17;

const V2_BIT: u8 = 0x10;
const FAST_BIT: u8 = 0x04;
const EXTENDED_BIT: [u8; 8] = [0, 0, 0, 0, 0, 0x10, 0, 0];

/// (path, length, seed). Pieces of 32 KiB: `multi.bin` has 5 pieces and `inner.bin` 2, so
/// those two have piece layers.
const FILES: [(&str, usize, u32); 5] = [
    ("a.bin", 1000, 1),
    ("exact.bin", 32768, 2),
    ("multi.bin", 151072, 3),
    ("sub/inner.bin", 40000, 5),
    ("tail.bin", 777, 6),
];

fn content(len: usize, seed: u32) -> Vec<u8> {
    return (0..len as u32)
        .map(|i| (i.wrapping_mul(7).wrapping_add(seed) % 251) as u8)
        .collect();
}

fn write_dataset(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir.join("sub"))?;
    for (name, len, seed) in FILES {
        std::fs::write(dir.join(name), content(len, seed))?;
    }
    return Ok(());
}

fn verify_dataset(root: &Path) -> Result<()> {
    let dir = root.join(NAME);
    for (name, len, seed) in FILES {
        let bytes = std::fs::read(dir.join(name)).with_context(|| format!("reading {name}"))?;
        ensure!(bytes == content(len, seed), "wrong content in {name}");
    }
    return Ok(());
}

struct Created {
    torrent: bytes::Bytes,
    info_hashes: InfoHashes,
}

impl Created {
    /// The ids the torrent is announced and searched under: the truncated v2 hash for a v2-only
    /// torrent, the v1 hash and the truncated v2 hash for a hybrid.
    fn ids(&self) -> BTreeSet<[u8; 20]> {
        return self
            .info_hashes
            .protocol_ids()
            .into_iter()
            .map(|id| id.0)
            .collect();
    }

    fn v1(&self) -> Option<[u8; 20]> {
        return self.info_hashes.v1().map(|id| id.0);
    }

    fn v2_id(&self) -> [u8; 20] {
        return self.info_hashes.v2_truncated().expect("no v2 hash").0;
    }

    fn btih_magnet(&self) -> String {
        return format!(
            "magnet:?xt=urn:btih:{}",
            self.info_hashes.v1().expect("no v1 hash").as_string()
        );
    }

    fn btmh_magnet(&self) -> String {
        return format!(
            "magnet:?xt=urn:btmh:1220{}",
            self.info_hashes.v2().expect("no v2 hash").as_string()
        );
    }
}

async fn create(root: &Path, version: TorrentVersion, trackers: Vec<String>) -> Result<Created> {
    let dir = root.join(NAME);
    write_dataset(&dir)?;
    let created = create_torrent(
        &dir,
        CreateTorrentOptions {
            name: Some(NAME),
            piece_length: Some(PIECE_LENGTH),
            version,
            trackers,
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

async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) -> Result<()> {
    return timeout(DEADLINE, async {
        while !condition() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .with_context(|| format!("timed out waiting for {what}"));
}

// -------------------------------------------------------------------------------------------
// Sessions on the IPv6 loopback
// -------------------------------------------------------------------------------------------

/// A session that listens on `[::1]`, with local discovery off and no DHT or trackers unless
/// asked for.
struct V6Session(Arc<Session>);

impl std::ops::Deref for V6Session {
    type Target = Arc<Session>;

    fn deref(&self) -> &Self::Target {
        return &self.0;
    }
}

impl Drop for V6Session {
    fn drop(&mut self) {
        self.0.cancellation_token().cancel();
    }
}

#[derive(Default)]
struct V6Options {
    trackers: bool,
    /// The DHT node of the session bootstraps from this node.
    dht_root: Option<SocketAddr>,
}

impl V6Session {
    async fn new(root: &Path, options: V6Options) -> Result<Self> {
        // The port is reserved by binding and releasing it, so another process may take it in
        // between: try again a few times.
        let mut attempt = 1;
        loop {
            match Self::try_new(root, &options).await {
                Err(error) if attempt < 5 => {
                    eprintln!("session, attempt {attempt}: {error:#}");
                    attempt += 1;
                }
                other => return other,
            }
        }
    }

    async fn try_new(root: &Path, options: &V6Options) -> Result<Self> {
        let reservation = std::net::TcpListener::bind(SocketAddr::new(V6, 0))?;
        let listen_addr = reservation.local_addr()?;
        drop(reservation);
        let session = timeout(
            DEADLINE,
            Session::new_with_opts(
                root.to_owned(),
                SessionOptions {
                    dht: None,
                    dht_nodes: options.dht_root.map(|root| {
                        vec![DhtNodeConfig {
                            listen_addr: SocketAddr::new(V6, 0),
                            bootstrap_addrs: vec![root.to_string()],
                            read_only: false,
                            node_id: None,
                        }]
                    }),
                    persistence: None,
                    disable_trackers: !options.trackers,
                    disable_local_service_discovery: true,
                    ipv4_only: false,
                    tracker_bind_addresses: if options.trackers {
                        vec![V6]
                    } else {
                        Vec::new()
                    },
                    listen: Some(ListenerOptions {
                        mode: ListenerMode::TcpOnly,
                        listen_addr,
                        announce_port: Some(listen_addr.port()),
                        ipv4_only: false,
                        enable_upnp_port_forwarding: false,
                        ..Default::default()
                    }),
                    connect: Some(ConnectionOptions {
                        enable_tcp: true,
                        // The peers are scripted: no MSE key exchange before their handshake.
                        peer_opts: Some(common::plain_peer_opts()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ),
        )
        .await
        .context("session initialization timed out")??;
        return Ok(Self(session));
    }

    async fn shutdown(&self) -> Result<()> {
        timeout(Duration::from_secs(5), self.0.stop())
            .await
            .context("session shutdown timed out")?;
        return Ok(());
    }

    fn address(&self) -> Result<SocketAddr> {
        let address = self.listen_addr().context("no listener")?;
        ensure!(address.ip() == V6, "listening on {address}");
        return Ok(address);
    }
}

async fn add(
    session: &Arc<Session>,
    torrent: AddTorrent<'static>,
    peers: Vec<SocketAddr>,
    overwrite: bool,
    trackers: bool,
    fast: bool,
) -> Result<Arc<ManagedTorrent>> {
    return timeout(
        DEADLINE,
        session.add_torrent(
            torrent,
            Some(AddTorrentOptions {
                overwrite,
                enable_fast: fast,
                disable_trackers: !trackers,
                initial_peers: Some(peers),
                ..Default::default()
            }),
        ),
    )
    .await
    .context("adding the torrent timed out")??
    .into_handle()
    .context("no handle");
}

/// A seeder of `created` on `[::1]`, with the content from `root`.
async fn seed_v6(
    root: &Path,
    created: &Created,
    options: V6Options,
) -> Result<(V6Session, Arc<ManagedTorrent>)> {
    let trackers = options.trackers;
    let seeder = V6Session::new(root, options).await?;
    let handle = add(
        &seeder,
        AddTorrent::from_bytes(created.torrent.clone()),
        Vec::new(),
        true,
        trackers,
        true,
    )
    .await?;
    completed(&handle).await?;
    return Ok((seeder, handle));
}

/// What a torrent's peers looked like while a transfer ran: the last `protocol_v2` of each.
#[derive(Default, Debug)]
struct Peers {
    last: BTreeMap<SocketAddr, Option<bool>>,
}

impl Peers {
    /// At least one peer; all of them on IPv6 and settled on a v2 connection.
    fn assert_v2_over_ipv6(&self) -> Result<()> {
        ensure!(!self.last.is_empty(), "no peer was seen");
        for (address, protocol_v2) in &self.last {
            ensure!(address.is_ipv6(), "peer {address} is not IPv6");
            ensure!(
                *protocol_v2 == Some(true),
                "peer {address} is not a v2 connection: {self:?}"
            );
        }
        return Ok(());
    }
}

struct PeerWatch {
    seen: Arc<Mutex<Peers>>,
    task: JoinHandle<()>,
}

impl PeerWatch {
    fn start(handle: Arc<ManagedTorrent>) -> Self {
        let seen = Arc::new(Mutex::new(Peers::default()));
        let task = tokio::spawn({
            let seen = seen.clone();
            async move {
                loop {
                    if let Some(live) = handle.live() {
                        let snapshot = live.per_peer_stats_snapshot(Default::default());
                        let mut seen = seen.lock().unwrap();
                        for (address, peer) in &snapshot.peers {
                            // A live peer shows no version until its handshake is processed.
                            if let (Ok(address), Some(protocol_v2)) =
                                (address.to_string().parse(), peer.protocol_v2)
                            {
                                seen.last.insert(address, Some(protocol_v2));
                            }
                        }
                    }
                    sleep(Duration::from_millis(1)).await;
                }
            }
        });
        return Self { seen, task };
    }

    fn peers(&self) -> Peers {
        return Peers {
            last: self.seen.lock().unwrap().last.clone(),
        };
    }
}

impl Drop for PeerWatch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// -------------------------------------------------------------------------------------------
// Transfers
// -------------------------------------------------------------------------------------------

/// Two rqbits over `[::1]`: the downloader dials the seeder, and the transfer goes over v2.
async fn transfer(version: TorrentVersion, fast: bool) -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let created = create(seed_root.path(), version, Vec::new()).await?;
    let (seeder, seed) = seed_v6(seed_root.path(), &created, V6Options::default()).await?;
    let seeder_watch = PeerWatch::start(seed);
    let downloader = V6Session::new(download_root.path(), V6Options::default()).await?;
    let handle = add(
        &downloader,
        AddTorrent::from_bytes(created.torrent.clone()),
        vec![seeder.address()?],
        false,
        false,
        fast,
    )
    .await?;
    let watch = PeerWatch::start(handle.clone());
    completed(&handle).await?;
    verify_dataset(download_root.path())?;
    ensure!(handle.info_hashes() == created.info_hashes);
    ensure!(handle.stats().v2_verified == Some(true));
    // Both sides saw each other as an IPv6 peer on a v2 connection.
    watch.peers().assert_v2_over_ipv6()?;
    wait_until("the seeder's view of its peer", || {
        return !seeder_watch.peers().last.is_empty();
    })
    .await?;
    seeder_watch.peers().assert_v2_over_ipv6()?;
    downloader.shutdown().await?;
    seeder.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_only_torrent_transfers_over_ipv6() -> Result<()> {
    return transfer(TorrentVersion::V2, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_torrent_transfers_over_ipv6_on_an_upgraded_connection() -> Result<()> {
    return transfer(TorrentVersion::Hybrid, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_only_torrent_transfers_over_ipv6_with_fast() -> Result<()> {
    return transfer(TorrentVersion::V2, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_torrent_transfers_over_ipv6_with_fast() -> Result<()> {
    return transfer(TorrentVersion::Hybrid, true).await;
}

// -------------------------------------------------------------------------------------------
// BEP 6: no allowed-fast set over IPv6
// -------------------------------------------------------------------------------------------

/// The ids of the messages a peer sends in `within`, after its handshake.
async fn frames_after(stream: &mut TcpStream, within: Duration) -> Vec<(u8, Vec<u8>)> {
    let mut frames = Vec::new();
    let _ = timeout(within, async {
        loop {
            let mut length = [0u8; 4];
            stream.read_exact(&mut length).await?;
            let length = u32::from_be_bytes(length) as usize;
            if length == 0 {
                continue;
            }
            let mut frame = vec![0u8; length];
            stream.read_exact(&mut frame).await?;
            frames.push((frame[0], frame[1..].to_vec()));
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    })
    .await;
    return frames;
}

/// Dial `address` as a Fast-capable peer with `hash`, offering the v2 bit if `bit`. Returns the
/// hash and reserved bytes it answers with and the messages it sends in the next second.
async fn dial_fast(
    address: SocketAddr,
    hash: [u8; 20],
    bit: bool,
) -> Result<([u8; 20], [u8; 8], Vec<(u8, Vec<u8>)>)> {
    let mut stream = TcpStream::connect(address).await?;
    let mut reserved = EXTENDED_BIT;
    reserved[7] |= FAST_BIT;
    if bit {
        reserved[7] |= V2_BIT;
    }
    stream
        .write_all(&handshake(hash, [7; 20], reserved))
        .await?;
    stream.write_all(&wire_message(ID_HAVE_NONE, &[])).await?;
    let mut reply = [0u8; 68];
    timeout(DEADLINE, stream.read_exact(&mut reply)).await??;
    let frames = frames_after(&mut stream, Duration::from_secs(1)).await;
    return Ok((reply[28..48].try_into()?, reply[20..28].try_into()?, frames));
}

fn allowed_fast_pieces(frames: &[(u8, Vec<u8>)]) -> Result<Vec<u32>> {
    return frames
        .iter()
        .filter(|(id, _)| *id == ID_ALLOWED_FAST)
        .map(|(_, payload)| return Ok(u32::from_be_bytes(payload.as_slice().try_into()?)))
        .collect();
}

/// A seeding rqbit dialled over IPv6 negotiates Fast (it says `HaveAll`) and sends no
/// allowed-fast set, on every id of its torrent. The same seeder dialled over IPv4 (a second
/// session with the same content) sends its ten pieces, so the check can tell.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_seeder_sends_no_allowed_fast_set_to_an_ipv6_peer() -> Result<()> {
    for version in [TorrentVersion::V2, TorrentVersion::Hybrid] {
        let root = TempDir::new()?;
        let created = create(root.path(), version, Vec::new()).await?;
        let (seeder, handle) = seed_v6(root.path(), &created, V6Options::default()).await?;
        let address = seeder.address()?;
        let ids: Vec<([u8; 20], bool)> = if version == TorrentVersion::V2 {
            vec![(created.v2_id(), false), (created.v2_id(), true)]
        } else {
            let v1 = created.v1().context("no v1 id")?;
            vec![(v1, false), (v1, true), (created.v2_id(), false)]
        };
        for (hash, bit) in ids {
            let (answer, reserved, frames) = dial_fast(address, hash, bit).await?;
            let context = format!("{version:?}, hash {hash:?}, bit {bit}");
            ensure!(
                reserved[7] & FAST_BIT != 0,
                "{context}: the seeder did not offer Fast"
            );
            ensure!(
                frames.iter().any(|(id, _)| *id == ID_HAVE_ALL),
                "{context}: Fast was not in use, the frames were {:?}",
                frames.iter().map(|(id, _)| id).collect::<Vec<_>>()
            );
            ensure!(
                allowed_fast_pieces(&frames)?.is_empty(),
                "{context}: an allowed-fast set over IPv6 (answered {answer:?})"
            );
        }

        // The control: the same content over IPv4.
        let control = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
        let handle_v4 = add(
            &control,
            AddTorrent::from_bytes(created.torrent.clone()),
            Vec::new(),
            true,
            false,
            true,
        )
        .await?;
        completed(&handle_v4).await?;
        let (_, _, frames) = dial_fast(
            control.listen_addr().context("no IPv4 listener")?,
            created.v2_id(),
            false,
        )
        .await?;
        ensure!(
            allowed_fast_pieces(&frames)?.len() == 10,
            "the IPv4 control got {:?}",
            allowed_fast_pieces(&frames)
        );
        drop(handle);
    }
    return Ok(());
}

/// A raw peer that accepts what rqbit dials, answers with Fast and the same hash, and records
/// the messages rqbit sends it.
struct Listener {
    address: SocketAddr,
    messages: Arc<Mutex<Vec<u8>>>,
    reserved: Arc<Mutex<Vec<[u8; 8]>>>,
    task: JoinHandle<()>,
}

impl Listener {
    async fn start(ip: IpAddr) -> Result<Self> {
        let listener = TcpListener::bind(SocketAddr::new(ip, 0)).await?;
        let address = listener.local_addr()?;
        let messages = Arc::new(Mutex::new(Vec::new()));
        let reserved = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn({
            let (messages, reserved) = (messages.clone(), reserved.clone());
            async move {
                loop {
                    let Ok((mut socket, _)) = listener.accept().await else {
                        return;
                    };
                    let (messages, reserved) = (messages.clone(), reserved.clone());
                    tokio::spawn(async move {
                        let _: Result<()> = async {
                            let mut greeting = [0u8; 68];
                            socket.read_exact(&mut greeting).await?;
                            reserved.lock().unwrap().push(greeting[20..28].try_into()?);
                            let hash: [u8; 20] = greeting[28..48].try_into()?;
                            let mut answer = EXTENDED_BIT;
                            answer[7] |= FAST_BIT;
                            socket.write_all(&handshake(hash, [9; 20], answer)).await?;
                            socket.write_all(&wire_message(ID_HAVE_NONE, &[])).await?;
                            loop {
                                let mut length = [0u8; 4];
                                socket.read_exact(&mut length).await?;
                                let length = u32::from_be_bytes(length) as usize;
                                if length == 0 {
                                    continue;
                                }
                                let mut frame = vec![0u8; length];
                                socket.read_exact(&mut frame).await?;
                                messages.lock().unwrap().push(frame[0]);
                            }
                        }
                        .await;
                    });
                }
            }
        });
        return Ok(Self {
            address,
            messages,
            reserved,
            task,
        });
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A downloading rqbit that dials a Fast peer over IPv6 sends no allowed-fast set either; the
/// IPv4 control of the same torrent does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dialler_sends_no_allowed_fast_set_to_an_ipv6_peer() -> Result<()> {
    for version in [TorrentVersion::V2, TorrentVersion::Hybrid] {
        let root = TempDir::new()?;
        let created = create(root.path(), version, Vec::new()).await?;
        let mut sent_by_family = Vec::new();
        for ip in [V6, V4] {
            let listener = Listener::start(ip).await?;
            let download_root = TempDir::new()?;
            let downloader = V6Session::new(download_root.path(), V6Options::default()).await?;
            let _handle = add(
                &downloader,
                AddTorrent::from_bytes(created.torrent.clone()),
                vec![listener.address],
                false,
                false,
                true,
            )
            .await?;
            wait_until("rqbit to dial the raw peer", || {
                return !listener.reserved.lock().unwrap().is_empty();
            })
            .await?;
            // Give the messages time to arrive.
            sleep(Duration::from_secs(1)).await;
            let reserved = listener.reserved.lock().unwrap()[0];
            ensure!(reserved[7] & FAST_BIT != 0, "rqbit dialled without Fast");
            let messages = listener.messages.lock().unwrap().clone();
            let allowed = messages.iter().filter(|id| **id == ID_ALLOWED_FAST).count();
            // Fast was in use: rqbit has nothing to offer and says `HaveNone`.
            ensure!(
                messages.contains(&ID_HAVE_NONE),
                "{version:?} over {ip}: Fast was not in use, the messages were {messages:?}"
            );
            sent_by_family.push((ip, allowed));
        }
        ensure!(
            sent_by_family == [(V6, 0), (V4, 10)],
            "{version:?}: allowed-fast messages per family: {sent_by_family:?}"
        );
    }
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Trackers (BEP 7): HTTP and UDP on [::1]
// -------------------------------------------------------------------------------------------

enum Tracker {
    Http(Phase3HttpTracker),
    Udp(Phase3UdpTracker),
}

impl Tracker {
    async fn bind(udp: bool) -> Result<Self> {
        return if udp {
            Ok(Self::Udp(Phase3UdpTracker::bind(V6, Vec::new()).await?))
        } else {
            Ok(Self::Http(Phase3HttpTracker::bind(V6, Vec::new()).await?))
        };
    }

    fn url(&self) -> String {
        return match self {
            Self::Http(tracker) => tracker.url(),
            Self::Udp(tracker) => tracker.url(),
        };
    }

    fn announces(&self) -> Vec<AnnounceObservation> {
        return match self {
            Self::Http(tracker) => tracker.announces(),
            Self::Udp(tracker) => tracker.announces(),
        };
    }

    fn set_interval(&self, seconds: u32) -> Result<()> {
        return match self {
            Self::Http(tracker) => tracker.set_interval(seconds),
            Self::Udp(tracker) => tracker.set_interval(seconds),
        };
    }

    fn set_peers_for_hash(&self, hash: [u8; 20], peers: Vec<SocketAddr>) -> Result<()> {
        return match self {
            Self::Http(tracker) => tracker.set_peers_for_hash(hash, peers),
            Self::Udp(tracker) => tracker.set_peers_for_hash(hash, peers),
        };
    }

    fn announces_for(&self, hash: [u8; 20]) -> Vec<AnnounceObservation> {
        return self
            .announces()
            .into_iter()
            .filter(|announce| announce.info_hash == hash)
            .collect();
    }

    fn events_for(&self, hash: [u8; 20]) -> Vec<AnnounceEvent> {
        return self
            .announces_for(hash)
            .into_iter()
            .map(|announce| announce.event)
            .collect();
    }

    async fn shutdown(self) -> Result<()> {
        return match self {
            Self::Http(tracker) => tracker.shutdown().await,
            Self::Udp(tracker) => tracker.shutdown().await,
        };
    }
}

/// Which swarm of the torrent the tracker puts the seeder in.
#[derive(Clone, Copy, Debug)]
enum Swarm {
    /// Every id of the torrent.
    All,
    /// The v1 swarm only (a hybrid).
    V1,
    /// The v2 swarm only.
    V2,
}

/// A seeder and a downloader through a tracker on `[::1]`, over IPv6, with `peers6` for the
/// swarm(s) of `swarm`: the downloader announces the whole lifecycle under every id from its
/// IPv6 source, nothing under any other id, and downloads on a v2 connection.
async fn tracker_lifecycle(version: TorrentVersion, udp: bool, swarm: Swarm) -> Result<()> {
    let context = format!("{version:?}, udp={udp}, {swarm:?}");
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let tracker = Tracker::bind(udp).await?;
    tracker.set_interval(1)?;
    let created = create(seed_root.path(), version, vec![tracker.url()]).await?;
    let ids = created.ids();
    ensure!(ids.len() == if version == TorrentVersion::V2 { 1 } else { 2 });
    let (seeder, _seed) = seed_v6(seed_root.path(), &created, V6Options::default()).await?;
    let address = seeder.address()?;
    let served: Vec<[u8; 20]> = match swarm {
        Swarm::All => ids.iter().copied().collect(),
        Swarm::V1 => vec![created.v1().context("no v1 id")?],
        Swarm::V2 => vec![created.v2_id()],
    };
    for id in &served {
        tracker.set_peers_for_hash(*id, vec![address])?;
    }

    let downloader = V6Session::new(
        download_root.path(),
        V6Options {
            trackers: true,
            ..Default::default()
        },
    )
    .await?;
    let handle = add(
        &downloader,
        AddTorrent::from_bytes(created.torrent.clone()),
        Vec::new(),
        false,
        true,
        true,
    )
    .await?;
    let watch = PeerWatch::start(handle.clone());
    completed(&handle).await?;
    verify_dataset(download_root.path())?;
    ensure!(handle.stats().v2_verified == Some(true), "{context}");
    watch
        .peers()
        .assert_v2_over_ipv6()
        .with_context(|| context.clone())?;
    wait_until("completed and periodic announces under every id", || {
        return ids.iter().all(|id| {
            let events = tracker.events_for(*id);
            return events.contains(&AnnounceEvent::Completed)
                && events.contains(&AnnounceEvent::None);
        });
    })
    .await
    .with_context(|| {
        format!(
            "{context}: {:?}",
            ids.iter()
                .map(|id| tracker.events_for(*id))
                .collect::<Vec<_>>()
        )
    })?;
    downloader.shutdown().await?;
    wait_until("`stopped` under every id", || {
        return ids
            .iter()
            .all(|id| tracker.events_for(*id).contains(&AnnounceEvent::Stopped));
    })
    .await
    .with_context(|| context.clone())?;

    let port = downloader.address()?.port();
    let mut completed_stats = Vec::new();
    for id in &ids {
        let announces: Vec<_> = tracker
            .announces_for(*id)
            .into_iter()
            .filter(|announce| announce.port == port)
            .collect();
        let events: Vec<AnnounceEvent> = announces.iter().map(|a| a.event).collect();
        let count = |event| events.iter().filter(|e| **e == event).count();
        ensure!(
            events.first() == Some(&AnnounceEvent::Started),
            "{context}: {events:?}"
        );
        ensure!(
            events.last() == Some(&AnnounceEvent::Stopped),
            "{context}: {events:?}"
        );
        ensure!(count(AnnounceEvent::Started) == 1, "{context}: {events:?}");
        ensure!(
            count(AnnounceEvent::Completed) == 1,
            "{context}: {events:?}"
        );
        ensure!(count(AnnounceEvent::Stopped) == 1, "{context}: {events:?}");
        // Every announce came from the IPv6 source, over the tracker's IPv6 address.
        for announce in &announces {
            ensure!(
                announce.source.ip() == V6,
                "{context}: announce from {}",
                announce.source
            );
        }
        let done = announces
            .iter()
            .find(|announce| announce.event == AnnounceEvent::Completed)
            .context("no completed announce")?;
        completed_stats.push((done.left, done.downloaded));
    }
    // The same stats under every id.
    ensure!(
        completed_stats
            .iter()
            .all(|stats| *stats == completed_stats[0]),
        "{context}: {completed_stats:?}"
    );
    ensure!(
        completed_stats[0].0 == 0 && completed_stats[0].1 > 0,
        "{context}"
    );
    // Nothing is announced under any other id, by anybody.
    ensure!(
        tracker
            .announces()
            .iter()
            .all(|announce| ids.contains(&announce.info_hash)),
        "{context}: an announce under another id"
    );
    tracker.shutdown().await?;
    return Ok(());
}

macro_rules! tracker_tests {
    ($($name:ident: $version:ident, $udp:expr, $swarm:ident;)*) => {
        $(
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn $name() -> Result<()> {
                return tracker_lifecycle(TorrentVersion::$version, $udp, Swarm::$swarm).await;
            }
        )*
    };
}

tracker_tests! {
    ipv6_http_tracker_v2_only_torrent_is_announced_under_its_v2_id: V2, false, All;
    ipv6_udp_tracker_v2_only_torrent_is_announced_under_its_v2_id: V2, true, All;
    ipv6_http_tracker_hybrid_is_announced_under_both_ids: Hybrid, false, All;
    ipv6_udp_tracker_hybrid_is_announced_under_both_ids: Hybrid, true, All;
    ipv6_http_tracker_hybrid_finds_a_peer_in_the_v1_swarm_only: Hybrid, false, V1;
    ipv6_udp_tracker_hybrid_finds_a_peer_in_the_v1_swarm_only: Hybrid, true, V1;
    ipv6_http_tracker_hybrid_finds_a_peer_in_the_v2_swarm_only: Hybrid, false, V2;
    ipv6_udp_tracker_hybrid_finds_a_peer_in_the_v2_swarm_only: Hybrid, true, V2;
}

// -------------------------------------------------------------------------------------------
// DHT (BEP 32): a node on [::1]
// -------------------------------------------------------------------------------------------

/// A real rqbit DHT node on `[::1]`.
struct RealRoot(Dht);

impl RealRoot {
    async fn new() -> Result<Self> {
        let node = timeout(
            DEADLINE,
            DhtBuilder::with_config(DhtConfig {
                listen_addr: Some(SocketAddr::new(V6, 0)),
                bootstrap_addrs: Some(Vec::new()),
                ..Default::default()
            }),
        )
        .await
        .context("local DHT construction timed out")??;
        ensure!(node.listen_addr().ip() == V6);
        return Ok(Self(node));
    }
}

impl Drop for RealRoot {
    fn drop(&mut self) {
        self.0.cancellation_token().cancel();
    }
}

/// Whether a `get_peers` lookup of `hash` on the real node finds `peer`, within `within`.
async fn dht_finds(root: &RealRoot, hash: [u8; 20], peer: SocketAddr, within: Duration) -> bool {
    let Ok(probe) = DhtBuilder::with_config(DhtConfig {
        listen_addr: Some(SocketAddr::new(V6, 0)),
        bootstrap_addrs: Some(vec![root.0.listen_addr().to_string()]),
        ..Default::default()
    })
    .await
    else {
        return false;
    };
    let found = timeout(within, async {
        loop {
            let mut peers = probe.get_peers(Id20::new(hash), None);
            let round = timeout(Duration::from_millis(200), async {
                while let Some(found) = peers.next().await {
                    if found == peer {
                        return true;
                    }
                }
                return false;
            })
            .await;
            if round == Ok(true) {
                return;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok();
    probe.cancellation_token().cancel();
    return found;
}

/// A seeder announces to a DHT node on `[::1]` under every id of its torrent, with its IPv6
/// address. A real DHT lookup finds it under each id.
async fn dht_announces(version: TorrentVersion) -> Result<()> {
    let seed_root = TempDir::new()?;
    let root = RealRoot::new().await?;
    let created = create(seed_root.path(), version, Vec::new()).await?;
    let (seeder, _seed) = seed_v6(
        seed_root.path(),
        &created,
        V6Options {
            dht_root: Some(root.0.listen_addr()),
            ..Default::default()
        },
    )
    .await?;
    let address = seeder.address()?;
    for id in created.ids() {
        ensure!(
            dht_finds(&root, id, address, DEADLINE).await,
            "{version:?}: the seeder is not announced under {id:?}"
        );
    }
    // And under no other id.
    ensure!(
        !dht_finds(&root, [0x77; 20], address, Duration::from_secs(1)).await,
        "the seeder is announced under an unrelated id"
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_dht_announces_a_v2_only_torrent_under_its_v2_id() -> Result<()> {
    return dht_announces(TorrentVersion::V2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_dht_announces_a_hybrid_under_both_ids() -> Result<()> {
    return dht_announces(TorrentVersion::Hybrid).await;
}

/// A magnet needs only the DHT: the downloader looks the id of the magnet up on a DHT node on
/// `[::1]` (the truncated v2 hash of a `btmh` magnet, the v1 hash of a `btih` one), finds the
/// seeder's IPv6 address, gets the metadata and (for v2) the layers from it and downloads.
async fn dht_magnet(version: TorrentVersion, btih: bool) -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let root = RealRoot::new().await?;
    let created = create(seed_root.path(), version, Vec::new()).await?;
    let dht_root = Some(root.0.listen_addr());
    let (seeder, _seed) = seed_v6(
        seed_root.path(),
        &created,
        V6Options {
            dht_root,
            ..Default::default()
        },
    )
    .await?;
    let searched = if btih {
        created.v1().context("no v1 id")?
    } else {
        created.v2_id()
    };
    ensure!(
        dht_finds(&root, searched, seeder.address()?, DEADLINE).await,
        "{version:?}: the seeder is not announced under {searched:?}"
    );
    let downloader = V6Session::new(
        download_root.path(),
        V6Options {
            dht_root,
            ..Default::default()
        },
    )
    .await?;
    let handle = timeout(
        DEADLINE,
        downloader.add_torrent(
            AddTorrent::from_url(if btih {
                created.btih_magnet()
            } else {
                created.btmh_magnet()
            }),
            Some(AddTorrentOptions {
                disable_trackers: true,
                ..Default::default()
            }),
        ),
    )
    .await
    .context("the btmh magnet was not resolved")??
    .into_handle()
    .context("no handle")?;
    let watch = PeerWatch::start(handle.clone());
    ensure!(handle.info_hashes() == created.info_hashes);
    completed(&handle).await?;
    verify_dataset(download_root.path())?;
    ensure!(handle.stats().v2_verified == Some(true));
    watch.peers().assert_v2_over_ipv6()?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_dht_btmh_magnet_downloads_a_v2_only_torrent() -> Result<()> {
    return dht_magnet(TorrentVersion::V2, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_dht_btmh_magnet_downloads_a_hybrid_torrent() -> Result<()> {
    return dht_magnet(TorrentVersion::Hybrid, false).await;
}

/// The v1 magnet of a hybrid: the metadata comes from the v1 swarm, the piece layers later over
/// the upgraded IPv6 connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_dht_btih_magnet_downloads_a_hybrid_torrent_and_fetches_its_layers() -> Result<()> {
    return dht_magnet(TorrentVersion::Hybrid, true).await;
}

/// A recording node on `[::1]` says which ids a session searched for and announced: a seeder
/// announces every id of the torrent, and a downloader with the `.torrent` (no magnet, no
/// tracker) searches every id and gets the IPv6 seeder from the node.
async fn dht_lifecycle(version: TorrentVersion) -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let root = RecordingDhtRoot::start_on(V6).await?;
    let created = create(seed_root.path(), version, Vec::new()).await?;
    let ids = created.ids();
    let (seeder, _seed) = seed_v6(
        seed_root.path(),
        &created,
        V6Options {
            dht_root: Some(root.address()),
            ..Default::default()
        },
    )
    .await?;
    let address = seeder.address()?;
    root.wait_for("every id to be announced", DEADLINE, |root| {
        return root.announced(Some(address.port())) == ids;
    })
    .await?;
    for id in &ids {
        ensure!(
            root.peers_of(*id).contains(&address),
            "{version:?}: the node does not hold the IPv6 seeder under {id:?}: {:?}",
            root.peers_of(*id)
        );
    }

    let downloader = V6Session::new(
        download_root.path(),
        V6Options {
            dht_root: Some(root.address()),
            ..Default::default()
        },
    )
    .await?;
    let handle = add(
        &downloader,
        AddTorrent::from_bytes(created.torrent.clone()),
        Vec::new(),
        false,
        false,
        true,
    )
    .await?;
    let watch = PeerWatch::start(handle.clone());
    completed(&handle).await?;
    verify_dataset(download_root.path())?;
    watch.peers().assert_v2_over_ipv6()?;
    let node = downloader
        .get_dht_nodes()
        .first()
        .context("no DHT node")?
        .listen_addr();
    ensure!(node.is_ipv6());
    root.wait_for(
        "every id to be searched by the downloader",
        DEADLINE,
        |root| {
            return ids.is_subset(&root.searched(Some(node)));
        },
    )
    .await?;
    // Only the ids of the torrent were touched.
    ensure!(
        root.touched().is_subset(&ids),
        "{version:?}: the node saw other ids: {:?}",
        root.touched()
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_dht_v2_only_torrent_is_announced_and_searched_under_its_v2_id() -> Result<()> {
    return dht_lifecycle(TorrentVersion::V2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_dht_hybrid_is_announced_and_searched_under_both_ids() -> Result<()> {
    return dht_lifecycle(TorrentVersion::Hybrid).await;
}
