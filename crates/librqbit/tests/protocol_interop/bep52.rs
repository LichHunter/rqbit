//! BEP 52 interoperability with the pinned libtorrent 2.1.2 oracle (slice 7b).
//!
//! v2-only and hybrid torrents, over TCP, in both directions, with torrents made by rqbit and by
//! libtorrent. Every transfer goes through a recording proxy on the loopback, so the handshakes
//! (which info hash, the v2 bit) and the hash messages (request, hashes, reject) are evidence on
//! the wire rather than assumptions. rqbit's own view comes from its API: the identity of the
//! torrent, `v2_verified`, the piece layers and the `protocol_v2` of each peer.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use librqbit::{
    AddTorrent, AddTorrentOptions, CreateTorrentOptions, ListenerMode, ListenerOptions,
    ManagedTorrent, Session, SessionOptions, SessionPersistenceConfig, create_torrent,
    spawn_utils::BlockingSpawner,
};
use librqbit_core::info_hash::{InfoHashes, TorrentVersion};
use librqbit_protocol_test_support::tracker_phase3::{AnnounceObservation, Phase3HttpTracker};
use serde_json::Value;
use tempfile::TempDir;
use tokio::{
    net::{TcpListener, TcpStream},
    process::Command,
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};

use super::{
    Oracle, OracleOptions, RecordedDirection, RecordedWire, WireSource, assert_empty_or_absent,
    common::{DEADLINE, LocalSession, completed},
    record_direction,
    utp_proxy::UtpProxy,
};

pub(super) const NAME: &str = "bep52set";
const PIECE_LENGTH: u32 = 32768;
const LOCALHOST: Ipv4Addr = Ipv4Addr::LOCALHOST;

const ID_ALLOWED_FAST: u8 = 17;
const ID_HASH_REQUEST: u8 = 21;
const ID_HASHES: u8 = 22;

/// (path, length, seed). `multi.bin` has 5 pieces and `sub/inner.bin` 2, so those two have piece
/// layers. The others fit in a piece. The single-piece files have no layer.
pub(super) const FILES: [(&str, usize, u32); 5] = [
    ("a.bin", 1000, 1),
    ("exact.bin", 32768, 2),
    ("multi.bin", 151072, 3),
    ("sub/inner.bin", 40000, 5),
    ("tail.bin", 777, 6),
];

pub(super) fn content(len: usize, seed: u32) -> Vec<u8> {
    return (0..len as u32)
        .map(|i| (i.wrapping_mul(7).wrapping_add(seed) % 251) as u8)
        .collect();
}

fn write_dataset(root: &Path) -> Result<()> {
    let dir = root.join(NAME);
    std::fs::create_dir_all(dir.join("sub"))?;
    for (name, len, seed) in FILES {
        std::fs::write(dir.join(name), content(len, seed))?;
    }
    return Ok(());
}

/// Every file of the dataset (or only `selected` ones) is byte-identical to what was written.
pub(super) fn verify_dataset(root: &Path, selected: Option<&[&str]>) -> Result<()> {
    for (name, len, seed) in FILES {
        if selected.is_some_and(|selected| !selected.contains(&name)) {
            continue;
        }
        let path = root.join(NAME).join(name);
        let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        ensure!(bytes == content(len, seed), "wrong content in {name}");
    }
    return Ok(());
}

async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) -> Result<()> {
    return timeout(DEADLINE, async {
        while !condition() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .with_context(|| format!("timed out waiting for {what}"));
}

// -------------------------------------------------------------------------------------------
// Identity
// -------------------------------------------------------------------------------------------

pub(super) type Hex = (Option<String>, Option<String>);

fn hex_of(hashes: &InfoHashes) -> Hex {
    return (
        hashes.v1().map(|hash| hash.as_string()),
        hashes.v2().map(|hash| hash.as_string()),
    );
}

fn v1_id(hashes: &InfoHashes) -> Result<[u8; 20]> {
    return Ok(hashes.v1().context("no v1 hash")?.0);
}

fn v2_id(hashes: &InfoHashes) -> Result<[u8; 20]> {
    return Ok(hashes.v2_truncated().context("no v2 hash")?.0);
}

// -------------------------------------------------------------------------------------------
// Making torrents
// -------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub(super) enum Maker {
    Rqbit,
    Libtorrent,
}

pub(super) struct Made {
    pub(super) bytes: bytes::Bytes,
    pub(super) file: std::path::PathBuf,
    /// The identity as the maker reports it (libtorrent) or as rqbit computed it.
    pub(super) hex: Hex,
    /// libtorrent's own list of files, padding entries included (for libtorrent-made torrents).
    lt_files: Vec<Value>,
}

/// `lt.create_torrent` through the oracle.
async fn oracle_make(
    content: &Path,
    output: &Path,
    version: TorrentVersion,
    piece_length: u32,
) -> Result<Value> {
    let python = std::env::var_os("RQBIT_ORACLE_PYTHON")
        .context("set RQBIT_ORACLE_PYTHON to the pinned protocol-oracle.nix interpreter")?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/protocol_oracle.py");
    let version = match version {
        TorrentVersion::V2 => "v2",
        TorrentVersion::Hybrid => "hybrid",
        other => anyhow::bail!("libtorrent cannot make {other:?} here"),
    };
    let output = timeout(
        DEADLINE,
        Command::new(python)
            .arg(script)
            .arg("--root")
            .arg(content)
            .arg("--make-torrent")
            .arg(output)
            .args(["--torrent-version", version])
            .args([
                "--piece-length",
                &piece_length.to_string(),
                "--timeout",
                "20",
            ])
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .context("oracle torrent creation timed out")??;
    ensure!(
        output.status.success(),
        "oracle failed to make a torrent: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout)?;
    let mut lines = stdout.lines();
    let made: Value = serde_json::from_str(lines.next().context("no made-torrent message")?)?;
    ensure!(lines.next().is_none(), "unexpected extra oracle output");
    ensure!(made["made"] == true, "{made}");
    return Ok(made);
}

pub(super) async fn make(
    root: &Path,
    version: TorrentVersion,
    maker: Maker,
    trackers: Vec<String>,
) -> Result<Made> {
    write_dataset(root)?;
    let dir = root.join(NAME);
    let file = root.join(format!("{NAME}.torrent"));
    match maker {
        Maker::Rqbit => {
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
            let bytes = created.as_bytes()?;
            tokio::fs::write(&file, &bytes).await?;
            return Ok(Made {
                bytes,
                file,
                hex: hex_of(&created.info_hashes()),
                lt_files: Vec::new(),
            });
        }
        Maker::Libtorrent => {
            ensure!(
                trackers.is_empty(),
                "libtorrent-made torrents have no trackers"
            );
            let made = oracle_make(&dir, &file, version, PIECE_LENGTH).await?;
            let hex_field = |key: &str| made[key].as_str().map(str::to_owned);
            let bytes = bytes::Bytes::from(tokio::fs::read(&file).await?);
            return Ok(Made {
                bytes,
                file,
                hex: (hex_field("info_hash_v1"), hex_field("info_hash_v2")),
                lt_files: made["files"].as_array().context("no file list")?.clone(),
            });
        }
    }
}

// -------------------------------------------------------------------------------------------
// rqbit helpers
// -------------------------------------------------------------------------------------------

async fn add(
    session: &Arc<Session>,
    torrent: AddTorrent<'static>,
    options: AddTorrentOptions,
) -> Result<Arc<ManagedTorrent>> {
    return timeout(DEADLINE, session.add_torrent(torrent, Some(options)))
        .await
        .context("adding the torrent timed out")??
        .into_handle()
        .context("no handle");
}

fn missing_layers(handle: &ManagedTorrent) -> Option<usize> {
    return handle
        .with_metadata(|m| m.piece_layers().map(|layers| layers.missing()))
        .ok()
        .flatten();
}

fn total_pieces(handle: &ManagedTorrent) -> Result<u32> {
    return handle.with_metadata(|m| m.lengths.total_pieces());
}

/// What rqbit says about a finished torrent: its identity, and that it checks the v2 hashes.
fn assert_rqbit_view(handle: &ManagedTorrent, made: &Made, version: TorrentVersion) -> Result<()> {
    ensure!(
        handle.version() == version,
        "rqbit sees {:?}",
        handle.version()
    );
    ensure!(
        hex_of(&handle.info_hashes()) == made.hex,
        "rqbit and the maker disagree on the identity: {:?} against {:?}",
        hex_of(&handle.info_hashes()),
        made.hex
    );
    let stats = handle.stats();
    ensure!(stats.finished, "{stats:?}");
    if version == TorrentVersion::V1 {
        ensure!(stats.v2_verified.is_none(), "{stats:?}");
        return Ok(());
    }
    ensure!(stats.v2_verified == Some(true), "{stats:?}");
    ensure!(
        missing_layers(handle) == Some(0),
        "layers missing: {:?}",
        missing_layers(handle)
    );
    return Ok(());
}

/// What the peer snapshots of rqbit showed for each peer while a transfer ran.
///
/// A live peer exists a moment before its handshake is processed, and shows `protocol_v2 =
/// false` until then. So what counts is the state a peer settles in: its last snapshot, and
/// that it never goes from v2 back to not v2.
#[derive(Default, Clone, Debug)]
struct PeerView {
    /// The last `(supports_v2, protocol_v2)` of each peer.
    last: BTreeMap<String, (Option<bool>, Option<bool>)>,
    /// Some peer was seen as v2 and then as not v2.
    regressed: bool,
}

impl PeerView {
    fn observe(&mut self, peer: String, state: (Option<bool>, Option<bool>)) {
        if state.1.is_none() {
            return;
        }
        if let Some(previous) = self.last.insert(peer, state)
            && previous.1 == Some(true)
            && state.1 != Some(true)
        {
            self.regressed = true;
        }
    }

    /// At least one peer, all of them settled on a v2 connection.
    fn all_v2(&self) -> bool {
        return !self.regressed
            && !self.last.is_empty()
            && self.last.values().all(|state| return state.1 == Some(true));
    }
}

struct PeerWatch {
    seen: Arc<Mutex<PeerView>>,
    task: JoinHandle<()>,
}

impl PeerWatch {
    fn start(handle: Arc<ManagedTorrent>) -> Self {
        let seen = Arc::new(Mutex::new(PeerView::default()));
        let task = tokio::spawn({
            let seen = seen.clone();
            async move {
                loop {
                    if let Some(live) = handle.live() {
                        let snapshot = live.per_peer_stats_snapshot(Default::default());
                        let mut seen = seen.lock().unwrap();
                        for (address, peer) in &snapshot.peers {
                            seen.observe(address.to_string(), (peer.supports_v2, peer.protocol_v2));
                        }
                    }
                    sleep(Duration::from_millis(1)).await;
                }
            }
        });
        return Self { seen, task };
    }

    fn seen(&self) -> PeerView {
        return self.seen.lock().unwrap().clone();
    }
}

impl Drop for PeerWatch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A loopback session like `LocalSession`, with Json persistence and a listener. `peer_opts` is
/// [`super::peer_opts_for`] the version it downloads.
async fn persistent_session(
    root: &Path,
    persistence: &Path,
    peer_opts: Option<librqbit::PeerConnectionOptions>,
) -> Result<Arc<Session>> {
    return timeout(
        DEADLINE,
        Session::new_with_opts(
            root.to_owned(),
            SessionOptions {
                dht: None,
                persistence: Some(SessionPersistenceConfig::Json {
                    folder: Some(persistence.to_owned()),
                }),
                disable_trackers: true,
                disable_local_service_discovery: true,
                ipv4_only: true,
                listen: Some(ListenerOptions {
                    mode: ListenerMode::TcpOnly,
                    listen_addr: (LOCALHOST, 0).into(),
                    ipv4_only: true,
                    enable_upnp_port_forwarding: false,
                    ..Default::default()
                }),
                connect: Some(librqbit::ConnectionOptions {
                    enable_tcp: true,
                    peer_opts,
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
    )
    .await
    .context("session initialization timed out")?;
}

// -------------------------------------------------------------------------------------------
// The recording proxy: many links, each one recorded
// -------------------------------------------------------------------------------------------

/// Relays every connection to `target`, recording each one with the same recorder the v1 tests
/// use. The connection is dialled by `client`.
struct LinkProxy {
    address: SocketAddr,
    links: Arc<Mutex<Vec<Arc<Mutex<RecordedWire>>>>>,
    task: JoinHandle<()>,
}

impl LinkProxy {
    async fn start(target: SocketAddr, client: WireSource) -> Result<Self> {
        ensure!(target.ip().is_loopback());
        // The relay is on the loopback of the target's family.
        let listener = TcpListener::bind((target.ip(), 0)).await?;
        let address = listener.local_addr()?;
        let links: Arc<Mutex<Vec<Arc<Mutex<RecordedWire>>>>> = Arc::default();
        let started = Instant::now();
        let task = tokio::spawn({
            let links = links.clone();
            async move {
                // Dropping the set (when the task is aborted) aborts every relay.
                let mut relays = JoinSet::new();
                loop {
                    let Ok((incoming, remote)) = listener.accept().await else {
                        return;
                    };
                    if !remote.ip().is_loopback() || links.lock().unwrap().len() >= 8 {
                        continue;
                    }
                    let recording = Arc::new(Mutex::new(RecordedWire::default()));
                    links.lock().unwrap().push(recording.clone());
                    relays.spawn(async move {
                        let relay = timeout(DEADLINE + Duration::from_secs(5), async move {
                            let outgoing = TcpStream::connect(target).await?;
                            incoming.set_nodelay(true)?;
                            outgoing.set_nodelay(true)?;
                            let (rqbit, oracle) = match client {
                                WireSource::Rqbit => (incoming, outgoing),
                                WireSource::Oracle => (outgoing, incoming),
                            };
                            let (rqbit_reader, rqbit_writer) = rqbit.into_split();
                            let (oracle_reader, oracle_writer) = oracle.into_split();
                            tokio::try_join!(
                                record_direction(
                                    rqbit_reader,
                                    oracle_writer,
                                    recording.clone(),
                                    WireSource::Rqbit,
                                    started,
                                ),
                                record_direction(
                                    oracle_reader,
                                    rqbit_writer,
                                    recording,
                                    WireSource::Oracle,
                                    started,
                                ),
                            )?;
                            return anyhow::Ok(());
                        })
                        .await;
                        // Peers close their connections once done; that is not a failure.
                        match relay {
                            Ok(Ok(())) => {}
                            Ok(Err(error)) => eprintln!("link proxy relay ended: {error:#}"),
                            Err(_) => eprintln!("link proxy relay hit its lifetime"),
                        }
                    });
                }
            }
        });
        return Ok(Self {
            address,
            links,
            task,
        });
    }

    fn links(&self) -> Vec<RecordedWire> {
        return self
            .links
            .lock()
            .unwrap()
            .iter()
            .map(|link| return link.lock().unwrap().clone())
            .collect();
    }
}

impl Drop for LinkProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn count(direction: &RecordedDirection, id: u8) -> usize {
    return direction
        .frames
        .iter()
        .filter(|frame| frame.first() == Some(&id))
        .count();
}

/// How many frames with `id` the links carried, from rqbit and from the oracle.
fn counts(links: &[RecordedWire], id: u8) -> (usize, usize) {
    return (
        links.iter().map(|link| count(&link.rqbit, id)).sum(),
        links.iter().map(|link| count(&link.oracle, id)).sum(),
    );
}

fn summary(links: &[RecordedWire]) -> String {
    let mut out = Vec::new();
    for (index, link) in links.iter().enumerate() {
        let describe = |direction: &RecordedDirection| {
            let mut ids = BTreeMap::new();
            for frame in &direction.frames {
                if let Some(id) = frame.first() {
                    *ids.entry(*id).or_insert(0usize) += 1;
                }
            }
            return format!(
                "hash={} reserved={} ids={ids:?}",
                direction
                    .handshake
                    .map(|h| return hex::encode(&h[28..48]))
                    .unwrap_or_default(),
                direction
                    .handshake
                    .map(|h| return hex::encode(&h[20..28]))
                    .unwrap_or_default(),
            );
        };
        out.push(format!(
            "link{index}: rqbit[{}] oracle[{}]",
            describe(&link.rqbit),
            describe(&link.oracle)
        ));
    }
    return out.join("; ");
}

fn handshake_of(direction: &RecordedDirection) -> Result<([u8; 20], [u8; 8])> {
    let greeting = direction.handshake.context("missing handshake")?;
    return Ok((greeting[28..48].try_into()?, greeting[20..28].try_into()?));
}

/// The v2 bit of the handshake.
fn has_v2_bit(reserved: [u8; 8]) -> bool {
    return reserved[7] & 0x10 != 0;
}

/// Whether the link ran on the truncated v2 hash: that is what libtorrent calls a v2 connection.
fn link_is_v2(link: &RecordedWire, v2: [u8; 20]) -> Result<bool> {
    let (rqbit, _) = handshake_of(&link.rqbit)?;
    let (oracle, _) = handshake_of(&link.oracle)?;
    return Ok(rqbit == v2 && oracle == v2);
}

/// Whether the link is a v2 connection of a hybrid: the answer to a v1 hash with the v2 bit was
/// the truncated v2 hash (an upgrade), or both sides used it from the start.
fn link_answered_v2(link: &RecordedWire, v2: [u8; 20]) -> Result<bool> {
    let (rqbit, _) = handshake_of(&link.rqbit)?;
    let (oracle, _) = handshake_of(&link.oracle)?;
    return Ok(rqbit == v2 || oracle == v2);
}

// -------------------------------------------------------------------------------------------
// Scenario 1 and 3: transfers from a .torrent, hybrid upgrade
// -------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transport {
    Tcp,
    Utp,
    /// TCP over the IPv6 loopback `[::1]` (slice 9b): rqbit, the relay and libtorrent all use it.
    TcpV6,
}

impl Transport {
    fn mode(self) -> ListenerMode {
        return match self {
            Self::Tcp | Self::TcpV6 => ListenerMode::TcpOnly,
            Self::Utp => ListenerMode::UtpOnly,
        };
    }

    fn ipv6(self) -> bool {
        return self == Self::TcpV6;
    }

    /// Where an rqbit session of this transport listens.
    fn listen_addr(self) -> SocketAddr {
        return if self.ipv6() {
            (std::net::Ipv6Addr::LOCALHOST, 0).into()
        } else {
            (LOCALHOST, 0).into()
        };
    }

    /// An rqbit session of this transport.
    async fn session(self, root: &Path, trackers: bool) -> Result<LocalSession> {
        return LocalSession::new_listening_on(root, self.mode(), trackers, self.listen_addr())
            .await;
    }

    fn oracle_name(self) -> &'static str {
        return match self {
            Self::Tcp | Self::TcpV6 => "tcp",
            Self::Utp => "utp",
        };
    }
}

/// A recording relay in front of a peer, on either transport.
enum Proxy {
    Tcp(LinkProxy),
    Utp(UtpProxy),
}

impl Proxy {
    async fn start(transport: Transport, target: SocketAddr, client: WireSource) -> Result<Self> {
        return Ok(match transport {
            Transport::Tcp | Transport::TcpV6 => Self::Tcp(LinkProxy::start(target, client).await?),
            Transport::Utp => Self::Utp(UtpProxy::start(target, client).await?),
        });
    }

    fn address(&self) -> SocketAddr {
        return match self {
            Self::Tcp(proxy) => proxy.address,
            Self::Utp(proxy) => proxy.address(),
        };
    }

    fn links(&self) -> Result<Vec<RecordedWire>> {
        return match self {
            Self::Tcp(proxy) => Ok(proxy.links()),
            Self::Utp(proxy) => proxy.links(),
        };
    }
}

#[derive(Clone, Copy, Debug)]
struct Case {
    version: TorrentVersion,
    maker: Maker,
    rqbit_downloads: bool,
    rqbit_dials: bool,
    fast: bool,
    transport: Transport,
}

struct Outcome {
    links: Vec<RecordedWire>,
    watch: PeerView,
    made: Made,
    pieces: u32,
    /// The transfer was too short for the peer snapshots to catch a settled peer: then the links
    /// on the wire are the evidence, and a peer that was seen still has to be v2.
    peers_may_be_unseen: bool,
}

/// Seeds with one implementation and downloads with the other, through a recording proxy.
async fn transfer(case: Case) -> Result<Outcome> {
    let root = TempDir::new()?;
    let seed_root = root.path().join("seed");
    let download_root = root.path().join("download");
    tokio::fs::create_dir_all(&download_root).await?;
    let made = make(&seed_root, case.version, case.maker, Vec::new()).await?;
    let (rqbit_root, oracle_root) = if case.rqbit_downloads {
        (&download_root, &seed_root)
    } else {
        (&seed_root, &download_root)
    };
    let oracle_mode = if case.rqbit_downloads {
        "seed"
    } else {
        "download"
    };
    let session = case.transport.session(rqbit_root, false).await?;
    let torrent = || return AddTorrent::from_bytes(made.bytes.clone());
    let options = |peers: Option<Vec<SocketAddr>>| {
        return AddTorrentOptions {
            overwrite: !case.rqbit_downloads,
            enable_fast: case.fast,
            disable_trackers: true,
            initial_peers: peers,
            ..Default::default()
        };
    };
    let rqbit_listener = session.listen_addr().context("no rqbit listener")?;
    let oracle_options = || {
        return OracleOptions {
            plaintext: true,
            ipv6: case.transport.ipv6(),
            ..Default::default()
        };
    };

    let (mut oracle, proxy, handle, watch) = if case.rqbit_dials {
        // The oracle listens first (a seed after its check, a downloader at once).
        let oracle = Oracle::start_with_options(
            &made.file,
            oracle_root,
            oracle_mode,
            case.transport.oracle_name(),
            None,
            oracle_options(),
        )
        .await?;
        let proxy = Proxy::start(case.transport, oracle.address, WireSource::Rqbit).await?;
        let handle = add(&session, torrent(), options(Some(vec![proxy.address()]))).await?;
        let watch = PeerWatch::start(handle.clone());
        (oracle, proxy, handle, watch)
    } else {
        let handle = add(&session, torrent(), options(None)).await?;
        // Watching has to start before the other side connects.
        let watch = PeerWatch::start(handle.clone());
        let proxy = Proxy::start(case.transport, rqbit_listener, WireSource::Oracle).await?;
        let oracle = Oracle::start_with_options(
            &made.file,
            oracle_root,
            oracle_mode,
            case.transport.oracle_name(),
            Some(proxy.address()),
            oracle_options(),
        )
        .await?;
        (oracle, proxy, handle, watch)
    };
    ensure!(
        oracle.info_hashes == made.hex,
        "libtorrent and the maker disagree on the identity: {:?} against {:?}",
        oracle.info_hashes,
        made.hex
    );
    if case.rqbit_downloads {
        completed(&handle).await?;
    } else {
        completed(&handle).await?;
        let result = oracle.message().await?;
        ensure!(result["completed"] == true, "libtorrent failed: {result}");
        ensure!(
            (&result["info_hash_v1"], &result["info_hash_v2"])
                == (
                    &made.hex.0.clone().map_or(Value::Null, Value::String),
                    &made.hex.1.clone().map_or(Value::Null, Value::String)
                ),
            "libtorrent reports another identity at completion: {result}"
        );
    }
    verify_dataset(&download_root, None)?;
    assert_rqbit_view(&handle, &made, case.version)?;
    let pieces = total_pieces(&handle)?;
    // Let the last messages cross, then stop.
    sleep(Duration::from_millis(100)).await;
    let outcome = Outcome {
        links: proxy.links()?,
        watch: watch.seen(),
        made,
        pieces,
        peers_may_be_unseen: false,
    };
    oracle.shutdown().await?;
    session.shutdown().await?;
    return Ok(outcome);
}

impl Outcome {
    fn peers_are_v2(&self) -> bool {
        return self.watch.all_v2()
            || (self.peers_may_be_unseen && self.watch.last.is_empty() && !self.watch.regressed);
    }

    /// Handshake and connection evidence common to every transfer of `version`.
    fn assert_connection(&self, case: Case) -> Result<()> {
        let describe = summary(&self.links);
        ensure!(!self.links.is_empty(), "no link was recorded");
        // These transfers start from a `.torrent` with its piece layers: nobody has to ask.
        ensure!(
            counts(&self.links, ID_HASH_REQUEST) == (0, 0)
                && counts(&self.links, ID_HASHES) == (0, 0),
            "hash messages crossed although both sides had the piece layers: {describe}"
        );
        let hashes = hashes_of(&self.made)?;
        let v2 = v2_id(&hashes)?;
        let v1 = hashes.v1().map(|hash| return hash.0);
        match case.version {
            TorrentVersion::V2 => {
                for link in &self.links {
                    ensure!(
                        link_is_v2(link, v2)?,
                        "a v2-only link not on the v2 hash: {describe}"
                    );
                }
                ensure!(
                    self.peers_are_v2(),
                    "rqbit saw a connection that was not v2: {:?}; {describe}",
                    self.watch
                );
            }
            TorrentVersion::Hybrid => {
                let v1 = v1.context("no v1 hash")?;
                for link in &self.links {
                    let (rqbit_hash, rqbit_reserved) = handshake_of(&link.rqbit)?;
                    let (oracle_hash, oracle_reserved) = handshake_of(&link.oracle)?;
                    let (dialer_hash, dialer_reserved, answer_hash) = if case.rqbit_dials {
                        (rqbit_hash, rqbit_reserved, oracle_hash)
                    } else {
                        (oracle_hash, oracle_reserved, rqbit_hash)
                    };
                    ensure!(
                        dialer_hash == v1 || dialer_hash == v2,
                        "unknown dialer hash: {describe}"
                    );
                    if dialer_hash == v1 {
                        ensure!(
                            has_v2_bit(dialer_reserved),
                            "the dialer offered no upgrade on a v1 hash: {describe}"
                        );
                    }
                    ensure!(
                        answer_hash == v2,
                        "the answer was not an upgrade to the v2 hash: {describe}"
                    );
                }
                ensure!(
                    self.peers_are_v2(),
                    "rqbit's peers were not all v2 connections: {:?}; {describe}",
                    self.watch
                );
            }
            other => anyhow::bail!("unexpected version {other:?}"),
        }
        return Ok(());
    }
}

fn hashes_of(made: &Made) -> Result<InfoHashes> {
    let v1 = made
        .hex
        .0
        .as_deref()
        .map(|hex| return hex.parse::<librqbit_core::hash_id::Id20>())
        .transpose()?;
    let v2 = made
        .hex
        .1
        .as_deref()
        .map(|hex| return hex.parse::<librqbit_core::hash_id::Id32>())
        .transpose()?;
    return InfoHashes::new(v1, v2).context("no hashes");
}

macro_rules! transfer_tests {
    ($($name:ident: $version:ident, $maker:ident, $down:expr, $dial:expr, $fast:expr;)*) => {
        $(
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn $name() -> Result<()> {
                let case = Case {
                    version: TorrentVersion::$version,
                    maker: Maker::$maker,
                    rqbit_downloads: $down,
                    rqbit_dials: $dial,
                    fast: $fast,
                    transport: Transport::Tcp,
                };
                let outcome = transfer(case).await?;
                eprintln!("{case:?}: {}; watch={:?}", summary(&outcome.links), outcome.watch);
                outcome.assert_connection(case)?;
                return Ok(());
            }
        )*
    };
}

transfer_tests! {
    v2_rqbit_torrent_rqbit_downloads_from_libtorrent: V2, Rqbit, true, true, false;
    v2_rqbit_torrent_libtorrent_downloads_from_rqbit: V2, Rqbit, false, false, false;
    v2_libtorrent_torrent_rqbit_downloads_from_libtorrent: V2, Libtorrent, true, true, false;
    v2_libtorrent_torrent_libtorrent_downloads_from_rqbit: V2, Libtorrent, false, false, false;
    v2_libtorrent_dials_rqbit_downloader: V2, Libtorrent, true, false, false;
    v2_rqbit_dials_libtorrent_downloader: V2, Libtorrent, false, true, false;
    hybrid_rqbit_torrent_rqbit_downloads_from_libtorrent: Hybrid, Rqbit, true, true, false;
    hybrid_rqbit_torrent_libtorrent_downloads_from_rqbit: Hybrid, Rqbit, false, false, false;
    hybrid_libtorrent_torrent_rqbit_downloads_from_libtorrent: Hybrid, Libtorrent, true, true, false;
    hybrid_libtorrent_torrent_libtorrent_downloads_from_rqbit: Hybrid, Libtorrent, false, false, false;
    hybrid_libtorrent_dials_rqbit_downloader: Hybrid, Libtorrent, true, false, false;
    hybrid_rqbit_dials_libtorrent_downloader: Hybrid, Libtorrent, false, true, false;
}

// -------------------------------------------------------------------------------------------
// Scenario 7: Fast on upgraded connections, and the allowed-fast set
// -------------------------------------------------------------------------------------------

/// The pieces a side sent as AllowedFast, per link.
fn allowed_fast_sent(direction: &RecordedDirection) -> Result<Vec<u32>> {
    return direction
        .frames
        .iter()
        .filter(|frame| frame.first() == Some(&ID_ALLOWED_FAST))
        .map(|frame| {
            ensure!(frame.len() == 5, "malformed AllowedFast");
            return Ok(u32::from_be_bytes(frame[1..5].try_into()?));
        })
        .collect();
}

/// libtorrent 2.1.2's allowed-fast set: SHA-1 over the four bytes of the peer's IPv4 address and
/// the info hash of the connection, then BEP 6's loop over its 32-bit words. Found on the wire:
/// it does not apply BEP 6's `0xffffff00` mask, so for the loopback peers here it hashes
/// 127.0.0.1. The order libtorrent sends the set in is not the order of generation, so only the
/// set matters.
fn libtorrent_allowed_fast_set(id: [u8; 20], pieces: u32, size: usize) -> BTreeSet<u32> {
    use sha1w::{ISha1, Sha1};
    let mut digest = Sha1::new();
    digest.update(&LOCALHOST.octets());
    digest.update(&id);
    let mut hash = digest.finish();
    let mut set = BTreeSet::new();
    let target = size.min(pieces as usize);
    while set.len() < target {
        for word in hash.as_chunks::<4>().0 {
            if set.len() < target {
                set.insert(u32::from_be_bytes(*word) % pieces);
            }
        }
        let mut digest = Sha1::new();
        digest.update(&hash);
        hash = digest.finish();
    }
    return set;
}

impl Outcome {
    /// Fast was negotiated on every link. Both sides made their allowed-fast sets from the info
    /// hash of the connection: the v1 hash on a v1 connection, the truncated v2 hash on a v2 one
    /// (so also on an upgraded one).
    fn assert_fast(&self, case: Case) -> Result<()> {
        let hashes = hashes_of(&self.made)?;
        let v1 = hashes.v1().map(|id| return id.0);
        let v2 = hashes.v2_truncated().map(|id| return id.0);
        let describe = summary(&self.links);
        let mut libtorrent_sent = 0;
        for link in &self.links {
            for (who, direction) in [("rqbit", &link.rqbit), ("libtorrent", &link.oracle)] {
                let (_, reserved) = handshake_of(direction)?;
                ensure!(
                    reserved[7] & 4 != 0,
                    "{who} did not advertise Fast: {describe}"
                );
            }
            let on_v2 = match v2 {
                Some(v2) => link_answered_v2(link, v2)?,
                None => false,
            };
            let connection_id = if on_v2 {
                v2.context("no v2 id")?
            } else {
                v1.context("no v1 id")?
            };
            let rqbit_sent = allowed_fast_sent(&link.rqbit)?;
            ensure!(
                rqbit_sent
                    == peer_binary_protocol::allowed_fast_set(
                        librqbit_core::hash_id::Id20::new(connection_id),
                        LOCALHOST.into(),
                        self.pieces,
                        10
                    ),
                "rqbit's allowed-fast set ({rqbit_sent:?}) is not the one of the connection's hash (v2={on_v2}): {describe}"
            );
            let sent = allowed_fast_sent(&link.oracle)?;
            libtorrent_sent += sent.len();
            if sent.is_empty() {
                continue;
            }
            let sent_set: BTreeSet<u32> = sent.iter().copied().collect();
            ensure!(sent_set.len() == sent.len(), "repeated pieces in {sent:?}");
            let expected = libtorrent_allowed_fast_set(connection_id, self.pieces, sent.len());
            ensure!(
                sent_set == expected,
                "libtorrent's allowed-fast set {sent:?} is not the one of the connection's hash (v2={on_v2}), which gives {expected:?}; v1 would give {:?}, v2 {:?}; {describe}",
                v1.map(|id| return libtorrent_allowed_fast_set(id, self.pieces, sent.len())),
                v2.map(|id| return libtorrent_allowed_fast_set(id, self.pieces, sent.len())),
            );
        }
        // libtorrent offers a set when it seeds, and has nothing to offer as a downloader.
        ensure!(
            (libtorrent_sent > 0) == case.rqbit_downloads,
            "libtorrent sent {libtorrent_sent} allowed-fast pieces: {describe}"
        );
        return Ok(());
    }
}

macro_rules! fast_tests {
    ($($name:ident: $version:ident, $down:expr, $dial:expr;)*) => {
        $(
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn $name() -> Result<()> {
                let case = Case {
                    version: TorrentVersion::$version,
                    maker: Maker::Rqbit,
                    rqbit_downloads: $down,
                    rqbit_dials: $dial,
                    fast: true,
                    transport: Transport::Tcp,
                };
                let outcome = transfer(case).await?;
                outcome.assert_connection(case)?;
                outcome.assert_fast(case)?;
                return Ok(());
            }
        )*
    };
}

fast_tests! {
    v2_fast_rqbit_downloads_from_libtorrent: V2, true, true;
    v2_fast_libtorrent_downloads_from_rqbit: V2, false, false;
    hybrid_fast_rqbit_dials_and_downloads: Hybrid, true, true;
    hybrid_fast_libtorrent_dials_and_rqbit_downloads: Hybrid, true, false;
    hybrid_fast_libtorrent_dials_and_downloads: Hybrid, false, false;
    hybrid_fast_rqbit_dials_and_uploads: Hybrid, false, true;
}

// -------------------------------------------------------------------------------------------
// Scenario 2: metadata and piece layers from peers
// -------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum Magnet {
    /// `urn:btmh`, the v2 hash alone.
    Btmh,
    /// `urn:btih`, the v1 hash alone: for a hybrid, the layers come later.
    Btih,
}

/// rqbit adds a magnet and gets the metadata, and for v2 the piece layers, from libtorrent.
async fn rqbit_resolves_from_libtorrent(
    version: TorrentVersion,
    magnet: Magnet,
    transport: Transport,
) -> Result<()> {
    let root = TempDir::new()?;
    let seed_root = root.path().join("seed");
    let download_root = root.path().join("download");
    tokio::fs::create_dir_all(&download_root).await?;
    let made = make(&seed_root, version, Maker::Libtorrent, Vec::new()).await?;
    let oracle = Oracle::start_with_options(
        &made.file,
        &seed_root,
        "seed",
        transport.oracle_name(),
        None,
        OracleOptions {
            plaintext: true,
            ipv6: transport.ipv6(),
            ..Default::default()
        },
    )
    .await?;
    ensure!(oracle.info_hashes == made.hex);
    let link = Proxy::start(transport, oracle.address, WireSource::Rqbit).await?;
    let hashes = hashes_of(&made)?;
    let uri = match magnet {
        Magnet::Btmh => format!(
            "magnet:?xt=urn:btmh:1220{}",
            hashes.v2().context("no v2 hash")?.as_string()
        ),
        Magnet::Btih => format!(
            "magnet:?xt=urn:btih:{}",
            hashes.v1().context("no v1 hash")?.as_string()
        ),
    };
    let session = transport.session(&download_root, false).await?;
    let handle = add(
        &session,
        AddTorrent::from_url(uri),
        AddTorrentOptions {
            disable_trackers: true,
            initial_peers: Some(vec![link.address()]),
            ..Default::default()
        },
    )
    .await?;
    let watch = PeerWatch::start(handle.clone());
    completed(&handle).await?;
    assert_rqbit_view(&handle, &made, version)?;
    verify_dataset(&download_root, None)?;
    sleep(Duration::from_millis(100)).await;
    let links = link.links()?;
    let describe = summary(&links);
    eprintln!(
        "{version:?} {magnet:?} magnet over {transport:?}: {describe}; watch={:?}",
        watch.seen()
    );
    // The piece layers came from libtorrent in hash requests and answers, on v2 connections.
    let (requests, _) = counts(&links, ID_HASH_REQUEST);
    let (_, hashes_sent) = counts(&links, ID_HASHES);
    ensure!(requests > 0, "rqbit asked for no hashes: {describe}");
    ensure!(hashes_sent > 0, "libtorrent sent no hashes: {describe}");
    ensure!(watch.seen().all_v2(), "{:?}; {describe}", watch.seen());
    let v2 = v2_id(&hashes)?;
    let requesting: Vec<_> = links
        .iter()
        .filter(|link| return count(&link.rqbit, ID_HASH_REQUEST) > 0)
        .collect();
    for link in requesting {
        ensure!(
            link_answered_v2(link, v2)?,
            "hash requests off a v2 connection: {describe}"
        );
    }
    oracle.shutdown().await?;
    session.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_rqbit_resolves_a_btmh_magnet_from_libtorrent() -> Result<()> {
    return rqbit_resolves_from_libtorrent(TorrentVersion::V2, Magnet::Btmh, Transport::Tcp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_rqbit_resolves_a_btmh_magnet_from_libtorrent() -> Result<()> {
    return rqbit_resolves_from_libtorrent(TorrentVersion::Hybrid, Magnet::Btmh, Transport::Tcp)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_rqbit_resolves_a_v1_magnet_then_gets_layers_over_an_upgraded_connection()
-> Result<()> {
    return rqbit_resolves_from_libtorrent(TorrentVersion::Hybrid, Magnet::Btih, Transport::Tcp)
        .await;
}

#[derive(Clone, Copy, Debug)]
enum Hashes {
    Both,
    V1Only,
    V2Only,
}

/// libtorrent is given info hashes only. It gets the metadata, and for v2 the piece layers, from
/// rqbit.
async fn libtorrent_resolves_from_rqbit(
    version: TorrentVersion,
    given: Hashes,
    transport: Transport,
) -> Result<()> {
    let root = TempDir::new()?;
    let seed_root = root.path().join("seed");
    let download_root = root.path().join("download");
    let made = make(&seed_root, version, Maker::Rqbit, Vec::new()).await?;
    let session = transport.session(&seed_root, false).await?;
    let seeded = add(
        &session,
        AddTorrent::from_bytes(made.bytes.clone()),
        AddTorrentOptions {
            overwrite: true,
            disable_trackers: true,
            ..Default::default()
        },
    )
    .await?;
    completed(&seeded).await?;
    assert_rqbit_view(&seeded, &made, version)?;
    let link = Proxy::start(
        transport,
        session.listen_addr().context("no listener")?,
        WireSource::Oracle,
    )
    .await?;
    let (v1, v2) = made.hex.clone();
    let (v1, v2) = match given {
        Hashes::Both => (v1, v2),
        Hashes::V1Only => (v1, None),
        Hashes::V2Only => (None, v2),
    };
    let mut oracle = Oracle::start_by_hashes_on(
        &download_root,
        transport.oracle_name(),
        link.address(),
        OracleOptions {
            plaintext: true,
            ipv6: transport.ipv6(),
            info_hash_v1: v1.clone(),
            info_hash_v2: v2.clone(),
            ..Default::default()
        },
    )
    .await?;
    ensure!(oracle.info_hashes == (v1, v2), "{:?}", oracle.info_hashes);
    ensure!(oracle.ready["metadata_from_peers"] == true && oracle.ready["files"].is_null());
    let metadata = oracle.message().await?;
    ensure!(metadata["metadata"] == true, "{metadata}");
    let identity = |message: &Value| {
        let field = |key: &str| message[key].as_str().map(str::to_owned);
        return (field("info_hash_v1"), field("info_hash_v2"));
    };
    ensure!(
        identity(&metadata) == made.hex,
        "libtorrent derived another identity from the metadata it got: {metadata}"
    );
    let files = metadata["files"].as_array().context("no file list")?;
    ensure!(
        FILES.iter().all(|(name, _, _)| files
            .iter()
            .any(|file| file["path"] == format!("{NAME}/{name}"))),
        "the metadata libtorrent got lacks files: {metadata}"
    );
    let result = oracle.message().await?;
    ensure!(result["completed"] == true, "{result}");
    ensure!(identity(&result) == made.hex, "{result}");
    verify_dataset(&download_root, None)?;
    sleep(Duration::from_millis(100)).await;
    let links = link.links()?;
    let describe = summary(&links);
    eprintln!("libtorrent by {given:?} hashes of a {version:?} over {transport:?}: {describe}");
    let (rqbit_hashes, _) = counts(&links, ID_HASHES);
    let (_, oracle_requests) = counts(&links, ID_HASH_REQUEST);
    // Piece layers are outside the metadata: libtorrent has to ask for them if it has no v1.
    if matches!(version, TorrentVersion::V2) || matches!(given, Hashes::V2Only) {
        ensure!(
            oracle_requests > 0,
            "libtorrent asked for no hashes: {describe}"
        );
        ensure!(rqbit_hashes > 0, "rqbit sent no hashes: {describe}");
    }
    oracle.shutdown().await?;
    session.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_libtorrent_resolves_from_rqbit_by_its_v2_hash() -> Result<()> {
    return libtorrent_resolves_from_rqbit(TorrentVersion::V2, Hashes::V2Only, Transport::Tcp)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_libtorrent_resolves_from_rqbit_by_both_hashes() -> Result<()> {
    return libtorrent_resolves_from_rqbit(TorrentVersion::Hybrid, Hashes::Both, Transport::Tcp)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_libtorrent_resolves_from_rqbit_by_its_v2_hash() -> Result<()> {
    return libtorrent_resolves_from_rqbit(TorrentVersion::Hybrid, Hashes::V2Only, Transport::Tcp)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_libtorrent_resolves_from_rqbit_by_its_v1_hash() -> Result<()> {
    return libtorrent_resolves_from_rqbit(TorrentVersion::Hybrid, Hashes::V1Only, Transport::Tcp)
        .await;
}

// -------------------------------------------------------------------------------------------
// Scenario 4: selection
// -------------------------------------------------------------------------------------------

const SELECTED: [&str; 2] = ["multi.bin", "sub/inner.bin"];

async fn selection(version: TorrentVersion, rqbit_downloads: bool) -> Result<()> {
    let root = TempDir::new()?;
    let seed_root = root.path().join("seed");
    let download_root = root.path().join("download");
    tokio::fs::create_dir_all(&download_root).await?;
    // Made by libtorrent, so its own file indexes are known.
    let made = make(&seed_root, version, Maker::Libtorrent, Vec::new()).await?;
    let lt_indexes: Vec<usize> = made
        .lt_files
        .iter()
        .filter(|file| {
            return SELECTED
                .iter()
                .any(|name| file["path"] == format!("{NAME}/{name}"));
        })
        .map(|file| return file["index"].as_u64().unwrap() as usize)
        .collect();
    ensure!(lt_indexes.len() == SELECTED.len(), "{:?}", made.lt_files);
    let selected_len: u64 = FILES
        .iter()
        .filter(|(name, _, _)| SELECTED.contains(name))
        .map(|(_, len, _)| return *len as u64)
        .sum();
    let session_root = if rqbit_downloads {
        &download_root
    } else {
        &seed_root
    };
    let session = LocalSession::new(session_root, ListenerMode::TcpOnly, false).await?;
    // rqbit's own indexes of the selected files.
    let listed = timeout(
        DEADLINE,
        session.add_torrent(
            AddTorrent::from_bytes(made.bytes.clone()),
            Some(AddTorrentOptions {
                list_only: true,
                ..Default::default()
            }),
        ),
    )
    .await??;
    let librqbit::AddTorrentResponse::ListOnly(listed) = listed else {
        anyhow::bail!("expected a listing");
    };
    let rqbit_indexes: Vec<usize> = listed
        .metadata
        .file_infos
        .iter()
        .enumerate()
        .filter(|(_, info)| {
            return SELECTED.iter().any(|name| {
                return info.relative_filename == Path::new(NAME).join(name)
                    || info.relative_filename == Path::new(name);
            }) && !info.attrs.padding;
        })
        .map(|(index, _)| return index)
        .collect();
    ensure!(
        rqbit_indexes.len() == SELECTED.len(),
        "rqbit indexes: {rqbit_indexes:?}"
    );
    ensure!(hex_of(&listed.info_hashes) == made.hex);

    let unselected: Vec<&str> = FILES
        .iter()
        .map(|(name, _, _)| return *name)
        .filter(|name| !SELECTED.contains(name))
        .collect();
    if rqbit_downloads {
        let oracle = Oracle::start(&made.file, &seed_root, "seed", "tcp", None).await?;
        let handle = add(
            &session,
            AddTorrent::from_bytes(made.bytes.clone()),
            AddTorrentOptions {
                only_files: Some(rqbit_indexes.clone()),
                disable_trackers: true,
                initial_peers: Some(vec![oracle.address]),
                ..Default::default()
            },
        )
        .await?;
        completed(&handle).await?;
        ensure!(handle.only_files() == Some(rqbit_indexes));
        ensure!(hex_of(&handle.info_hashes()) == made.hex);
        verify_dataset(&download_root, Some(&SELECTED))?;
        for name in unselected {
            assert_empty_or_absent(&download_root.join(NAME).join(name)).await?;
        }
        let stats = handle.stats();
        ensure!(stats.finished, "{stats:?}");
        // Progress counts the piece space: whole pieces, with the padding of each file.
        let piece_space: u64 = FILES
            .iter()
            .filter(|(name, _, _)| SELECTED.contains(name))
            .map(|(_, len, _)| {
                return (*len as u64).div_ceil(PIECE_LENGTH as u64) * PIECE_LENGTH as u64;
            })
            .sum();
        ensure!(
            stats.progress_bytes == piece_space,
            "downloaded {} bytes, wanted {piece_space} ({selected_len} of files)",
            stats.progress_bytes
        );
        oracle.shutdown().await?;
    } else {
        let handle = add(
            &session,
            AddTorrent::from_bytes(made.bytes.clone()),
            AddTorrentOptions {
                overwrite: true,
                disable_trackers: true,
                ..Default::default()
            },
        )
        .await?;
        completed(&handle).await?;
        let mut oracle = Oracle::start_with_options(
            &made.file,
            &download_root,
            "download",
            "tcp",
            Some(session.listen_addr().context("no listener")?),
            OracleOptions {
                only_files: Some(lt_indexes.clone()),
                ..Default::default()
            },
        )
        .await?;
        ensure!(oracle.info_hashes == made.hex);
        let result = oracle.message().await?;
        ensure!(
            result["completed"] == true && result["finished"] == true,
            "{result}"
        );
        ensure!(
            result["seeding"] == false,
            "libtorrent became a seed of a partial download: {result}"
        );
        ensure!(
            result["only_files"] == serde_json::json!(lt_indexes),
            "{result}"
        );
        ensure!(result["total_wanted"] == selected_len, "{result}");
        ensure!(result["total_wanted_done"] == selected_len, "{result}");
        verify_dataset(&download_root, Some(&SELECTED))?;
        for name in unselected {
            assert_empty_or_absent(&download_root.join(NAME).join(name)).await?;
        }
        oracle.shutdown().await?;
    }
    session.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_rqbit_downloads_selected_files_from_libtorrent() -> Result<()> {
    return selection(TorrentVersion::V2, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_libtorrent_downloads_selected_files_from_rqbit() -> Result<()> {
    return selection(TorrentVersion::V2, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_rqbit_downloads_selected_files_from_libtorrent() -> Result<()> {
    return selection(TorrentVersion::Hybrid, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_libtorrent_downloads_selected_files_from_rqbit() -> Result<()> {
    return selection(TorrentVersion::Hybrid, false).await;
}

// -------------------------------------------------------------------------------------------
// Scenario 5: restart from persistence
// -------------------------------------------------------------------------------------------

/// Every file in `folder` with its size, and the text of `session.json`, for failure messages.
fn describe_folder(folder: &Path) -> String {
    let mut files: Vec<String> = std::fs::read_dir(folder)
        .map(|entries| {
            return entries
                .flatten()
                .map(|entry| {
                    let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    return format!("{} ({size} bytes)", entry.file_name().to_string_lossy());
                })
                .collect();
        })
        .unwrap_or_default();
    files.sort();
    let session = std::fs::read_to_string(folder.join("session.json"))
        .unwrap_or_else(|error| format!("<unreadable: {error}>"));
    return format!("{files:?}; session.json: {session}");
}

/// rqbit resolves a `btmh` magnet from libtorrent, restarts with libtorrent gone, rechecks what
/// it has (the piece layers are persisted, not refetched), and then serves a fresh libtorrent
/// that knows only the hashes.
async fn restart_from_persistence(version: TorrentVersion) -> Result<()> {
    let root = TempDir::new()?;
    let seed_root = root.path().join("seed");
    let download_root = root.path().join("download");
    let fresh_root = root.path().join("fresh");
    let persistence = TempDir::new()?;
    let made = make(&seed_root, version, Maker::Libtorrent, Vec::new()).await?;
    let hashes = hashes_of(&made)?;
    let seed = Oracle::start(&made.file, &seed_root, "seed", "tcp", None).await?;

    {
        let session = persistent_session(
            &download_root,
            persistence.path(),
            super::peer_opts_for(version),
        )
        .await?;
        let handle = add(
            &session,
            AddTorrent::from_url(format!(
                "magnet:?xt=urn:btmh:1220{}",
                hashes.v2().context("no v2 hash")?.as_string()
            )),
            AddTorrentOptions {
                disable_trackers: true,
                initial_peers: Some(vec![seed.address]),
                ..Default::default()
            },
        )
        .await?;
        completed(&handle).await?;
        assert_rqbit_view(&handle, &made, version)?;
        verify_dataset(&download_root, None)?;
        // `stop` returns once the session has written everything it was writing, the torrent
        // file with the piece layers included: nothing else to wait for.
        session.stop().await;
    }
    seed.shutdown().await?;

    // libtorrent is gone: whatever completes now completes from disk and the saved metadata.
    let session = persistent_session(
        &download_root,
        persistence.path(),
        super::peer_opts_for(version),
    )
    .await?;
    // The session restores its torrents before it is returned.
    let handle = session
        .with_torrents(|t| t.map(|(_, t)| t.clone()).next())
        .with_context(|| {
            format!(
                "the torrent was not restored; persistence folder: {}",
                describe_folder(persistence.path())
            )
        })?;
    completed(&handle).await?;
    assert_rqbit_view(&handle, &made, version)?;
    verify_dataset(&download_root, None)?;
    let live = handle.live().context("no live torrent")?;
    ensure!(
        live.per_peer_stats_snapshot(Default::default())
            .peers
            .is_empty(),
        "the restored torrent had peers to refetch layers from"
    );

    // A fresh libtorrent that knows the hashes only gets everything from the restarted rqbit.
    let link = LinkProxy::start(
        session.listen_addr().context("no listener")?,
        WireSource::Oracle,
    )
    .await?;
    let (v1, v2) = made.hex.clone();
    let mut oracle = Oracle::start_by_hashes(
        &fresh_root,
        link.address,
        OracleOptions {
            plaintext: true,
            info_hash_v1: v1,
            info_hash_v2: v2,
            ..Default::default()
        },
    )
    .await?;
    let metadata = oracle.message().await?;
    ensure!(metadata["metadata"] == true, "{metadata}");
    let result = oracle.message().await?;
    ensure!(result["completed"] == true, "{result}");
    verify_dataset(&fresh_root, None)?;
    let links = link.links();
    let (hashes_sent, _) = counts(&links, ID_HASHES);
    ensure!(
        hashes_sent > 0 && counts(&links, ID_HASH_REQUEST).1 > 0,
        "libtorrent did not get piece layers from the restarted rqbit: {}",
        summary(&links)
    );
    oracle.shutdown().await?;
    session.stop().await;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_restart_keeps_the_piece_layers_and_serves_libtorrent() -> Result<()> {
    return restart_from_persistence(TorrentVersion::V2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_restart_keeps_the_piece_layers_and_serves_libtorrent() -> Result<()> {
    return restart_from_persistence(TorrentVersion::Hybrid).await;
}

/// What rqbit says after it has downloaded a hybrid torrent from a libtorrent seed, from a
/// `btmh` magnet, with `peer_opts`: the MSE handshakes it completed as the dialer, the MSE
/// attempts that fell back to plain, and `v2_verified`.
///
/// (The connection is not read: libtorrent closes it when the download is done, as both sides
/// are seeds then.) The torrent has 10 pieces and is on loopback: a connection that was
/// upgraded has the layers, and so `v2_verified`, by the time the last piece is, the way the
/// restart test above relies on.
async fn hybrid_download_seen_by_rqbit(
    peer_opts: Option<librqbit::PeerConnectionOptions>,
) -> Result<(u64, u64, Option<bool>)> {
    let root = TempDir::new()?;
    let seed_root = root.path().join("seed");
    let download_root = root.path().join("download");
    let persistence = TempDir::new()?;
    let made = make(
        &seed_root,
        TorrentVersion::Hybrid,
        Maker::Libtorrent,
        Vec::new(),
    )
    .await?;
    let hashes = hashes_of(&made)?;
    let seed = Oracle::start(&made.file, &seed_root, "seed", "tcp", None).await?;
    let session = persistent_session(&download_root, persistence.path(), peer_opts).await?;
    let handle = add(
        &session,
        AddTorrent::from_url(format!(
            "magnet:?xt=urn:btmh:1220{}",
            hashes.v2().context("no v2 hash")?.as_string()
        )),
        AddTorrentOptions {
            disable_trackers: true,
            initial_peers: Some(vec![seed.address]),
            ..Default::default()
        },
    )
    .await?;
    completed(&handle).await?;
    verify_dataset(&download_root, None)?;
    let connections = session.stats_snapshot().connections.mse;
    let seen = (
        connections.outgoing,
        connections.fallbacks,
        handle.stats().v2_verified,
    );
    session.stop().await;
    seed.shutdown().await?;
    return Ok(seen);
}

/// rqbit dials a hybrid torrent with its v1 hash and the v2 bit, and libtorrent upgrades a plain
/// connection by answering with the truncated v2 hash. The same dial inside an MSE handshake
/// (libtorrent then picks plain data for the stream) is answered with the v1 hash: the
/// connection is not upgraded, no hash is ever requested and the v2 hashes are not verified. The
/// download itself is complete and verified with the v1 hashes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_over_mse_is_not_upgraded_by_libtorrent() -> Result<()> {
    let (mse, fallbacks, v2_verified) = hybrid_download_seen_by_rqbit(None).await?;
    // The metadata fetch and the torrent's own connection both go through MSE.
    ensure!(
        mse >= 1 && fallbacks == 0,
        "MSE {mse}, fallbacks {fallbacks}"
    );
    ensure!(v2_verified == Some(false), "v2_verified {v2_verified:?}");
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_over_a_plain_connection_is_upgraded_by_libtorrent() -> Result<()> {
    let (mse, fallbacks, v2_verified) =
        hybrid_download_seen_by_rqbit(super::peer_opts_for(TorrentVersion::Hybrid)).await?;
    ensure!(
        mse == 0 && fallbacks == 0,
        "MSE {mse}, fallbacks {fallbacks}"
    );
    ensure!(v2_verified == Some(true), "v2_verified {v2_verified:?}");
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Scenario 6: the two swarms of a hybrid
// -------------------------------------------------------------------------------------------

/// The v1 and v2 ids a tracker saw `port` announce.
fn announced_ids(tracker: &Phase3HttpTracker, port: u16) -> BTreeSet<[u8; 20]> {
    return tracker
        .announces()
        .iter()
        .filter(|announce: &&AnnounceObservation| return announce.port == port)
        .map(|announce| return announce.info_hash)
        .collect();
}

async fn dual_swarm(rqbit_downloads: bool) -> Result<()> {
    let root = TempDir::new()?;
    let seed_root = root.path().join("seed");
    let download_root = root.path().join("download");
    tokio::fs::create_dir_all(&download_root).await?;
    let tracker = Phase3HttpTracker::bind(LOCALHOST.into(), Vec::new()).await?;
    tracker.set_interval(1)?;
    let made = make(
        &seed_root,
        TorrentVersion::Hybrid,
        Maker::Rqbit,
        vec![tracker.url()],
    )
    .await?;
    let hashes = hashes_of(&made)?;
    let both: BTreeSet<[u8; 20]> = BTreeSet::from([v1_id(&hashes)?, v2_id(&hashes)?]);
    let session_root = if rqbit_downloads {
        &download_root
    } else {
        &seed_root
    };
    let session = LocalSession::new(session_root, ListenerMode::TcpOnly, true).await?;
    let rqbit_port = session.listen_addr().context("no listener")?.port();
    let options = AddTorrentOptions {
        overwrite: !rqbit_downloads,
        ..Default::default()
    };

    // The watch has to run before the other side connects, or a short transfer is over before it
    // has seen a peer.
    let (mut oracle, handle, watch) = if rqbit_downloads {
        // libtorrent seeds and announces first; the tracker then hands it to rqbit.
        let oracle =
            Oracle::start_with_trackers(&made.file, &seed_root, "seed", "tcp", None, true).await?;
        ensure!(oracle.trackers == vec![tracker.url()]);
        let port = oracle.address.port();
        wait_until("libtorrent to announce", || {
            return !announced_ids(&tracker, port).is_empty();
        })
        .await
        .with_context(|| {
            return format!(
                "tracker saw {:?}",
                tracker
                    .requests()
                    .iter()
                    .map(|r| return (
                        r.error.clone(),
                        String::from_utf8_lossy(&r.raw_request).into_owned()
                    ))
                    .collect::<Vec<_>>()
            );
        })?;
        tracker.set_peers(vec![oracle.address])?;
        let handle = add(
            &session,
            AddTorrent::from_bytes(made.bytes.clone()),
            options,
        )
        .await?;
        let watch = PeerWatch::start(handle.clone());
        (oracle, handle, watch)
    } else {
        // rqbit seeds and announces first; the tracker then hands it to libtorrent.
        let handle = add(
            &session,
            AddTorrent::from_bytes(made.bytes.clone()),
            options,
        )
        .await?;
        completed(&handle).await?;
        let watch = PeerWatch::start(handle.clone());
        wait_until("rqbit to announce under both ids", || {
            return announced_ids(&tracker, rqbit_port) == both;
        })
        .await?;
        tracker.set_peers(vec![session.listen_addr().context("no listener")?])?;
        let oracle =
            Oracle::start_with_trackers(&made.file, &download_root, "download", "tcp", None, true)
                .await?;
        (oracle, handle, watch)
    };
    ensure!(oracle.info_hashes == made.hex);
    if rqbit_downloads {
        completed(&handle).await?;
    } else {
        let result = oracle.message().await?;
        ensure!(result["completed"] == true, "{result}");
    }
    verify_dataset(&download_root, None)?;
    assert_rqbit_view(&handle, &made, TorrentVersion::Hybrid)?;
    // The tracker saw rqbit in both swarms, and libtorrent too.
    wait_until("rqbit's announces under both ids", || {
        return announced_ids(&tracker, rqbit_port) == both;
    })
    .await?;
    let oracle_port = oracle.address.port();
    wait_until("libtorrent's announces under both ids", || {
        return announced_ids(&tracker, oracle_port) == both;
    })
    .await?;
    ensure!(
        watch.seen().all_v2(),
        "a connection found through the trackers was not v2: {:?}",
        watch.seen()
    );
    oracle.shutdown().await?;
    session.shutdown().await?;
    tracker.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_dual_swarm_rqbit_downloads_from_libtorrent_via_tracker() -> Result<()> {
    return dual_swarm(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_dual_swarm_libtorrent_downloads_from_rqbit_via_tracker() -> Result<()> {
    return dual_swarm(false).await;
}

/// Control: on a plain v1 torrent, what libtorrent sends is what BEP 6 computes from the v1 hash.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v1_fast_control_allowed_fast_set_of_libtorrent() -> Result<()> {
    let case = Case {
        version: TorrentVersion::V1,
        maker: Maker::Rqbit,
        rqbit_downloads: true,
        rqbit_dials: true,
        fast: true,
        transport: Transport::Tcp,
    };
    let outcome = transfer(case).await?;
    outcome.assert_fast(case)?;
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// The oracle's own argument validation for the new modes
// -------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oracle_v2_modes_reject_unsafe_and_incompatible_arguments() -> Result<()> {
    let python = std::env::var_os("RQBIT_ORACLE_PYTHON")
        .context("set RQBIT_ORACLE_PYTHON to the pinned protocol-oracle.nix interpreter")?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/protocol_oracle.py");
    let root = TempDir::new()?;
    let made = make(
        root.path(),
        TorrentVersion::Hybrid,
        Maker::Libtorrent,
        Vec::new(),
    )
    .await?;
    let content = root.path().join(NAME);
    let existing = made.file.to_string_lossy().into_owned();
    let output = root
        .path()
        .join("new.torrent")
        .to_string_lossy()
        .into_owned();
    let content_arg = content.to_string_lossy().into_owned();
    let canary = TcpListener::bind((LOCALHOST, 0)).await?;
    let peer = canary.local_addr()?.to_string();
    let v1 = "a".repeat(40);
    let v2 = "b".repeat(64);
    let upper = "A".repeat(40);

    // (arguments, a phrase the error has to contain)
    let make_base = [
        "--root",
        content_arg.as_str(),
        "--make-torrent",
        output.as_str(),
    ];
    let hashes_base = [
        "--root",
        content_arg.as_str(),
        "--mode",
        "download",
        "--peer",
        peer.as_str(),
    ];
    let cases: Vec<(Vec<&str>, &str)> = vec![
        // --make-torrent needs its version and piece length, and nothing else.
        (make_base.to_vec(), "--make-torrent requires"),
        (
            [&make_base[..], &["--torrent-version", "hybrid"]].concat(),
            "--make-torrent requires",
        ),
        (
            [
                &make_base[..],
                &["--torrent-version", "v1", "--piece-length", "32768"],
            ]
            .concat(),
            "invalid choice",
        ),
        (
            [
                &make_base[..],
                &["--torrent-version", "v2", "--piece-length", "30000"],
            ]
            .concat(),
            "power of two",
        ),
        (
            [
                &make_base[..],
                &["--torrent-version", "v2", "--piece-length", "8192"],
            ]
            .concat(),
            "power of two",
        ),
        (
            [
                &make_base[..],
                &[
                    "--torrent-version",
                    "v2",
                    "--piece-length",
                    "32768",
                    "--mode",
                    "seed",
                ],
            ]
            .concat(),
            "--make-torrent requires",
        ),
        (
            [
                &make_base[..],
                &[
                    "--torrent-version",
                    "v2",
                    "--piece-length",
                    "32768",
                    "--peer",
                    peer.as_str(),
                ],
            ]
            .concat(),
            "--make-torrent requires",
        ),
        (
            [
                &make_base[..],
                &[
                    "--torrent-version",
                    "v2",
                    "--piece-length",
                    "32768",
                    "--torrent",
                    existing.as_str(),
                ],
            ]
            .concat(),
            "--make-torrent requires",
        ),
        (
            [
                &make_base[..],
                &[
                    "--torrent-version",
                    "v2",
                    "--piece-length",
                    "32768",
                    "--plaintext",
                ],
            ]
            .concat(),
            "--make-torrent requires",
        ),
        // The output must be a new file.
        (
            vec![
                "--root",
                content_arg.as_str(),
                "--make-torrent",
                existing.as_str(),
                "--torrent-version",
                "v2",
                "--piece-length",
                "32768",
            ],
            "must be a new file",
        ),
        // The options of --make-torrent need it.
        (
            vec![
                "--torrent",
                existing.as_str(),
                "--root",
                content_arg.as_str(),
                "--mode",
                "seed",
                "--piece-length",
                "32768",
            ],
            "require --make-torrent",
        ),
        // Info hashes: well formed, with explicit peers, and nothing else.
        (
            [&hashes_base[..], &["--info-hash-v1", "ABCDEF"]].concat(),
            "40 lowercase",
        ),
        (
            [&hashes_base[..], &["--info-hash-v2", v1.as_str()]].concat(),
            "64 lowercase",
        ),
        (
            [&hashes_base[..], &["--info-hash-v1", upper.as_str()]].concat(),
            "40 lowercase",
        ),
        (
            [
                &hashes_base[..],
                &[
                    "--info-hash-v1",
                    v1.as_str(),
                    "--torrent",
                    existing.as_str(),
                ],
            ]
            .concat(),
            "cannot be combined with --torrent",
        ),
        (
            vec![
                "--root",
                content_arg.as_str(),
                "--mode",
                "download",
                "--info-hash-v2",
                v2.as_str(),
            ],
            "--info-hash-v1/--info-hash-v2 require",
        ),
        (
            vec![
                "--root",
                content_arg.as_str(),
                "--mode",
                "seed",
                "--peer",
                peer.as_str(),
                "--info-hash-v2",
                v2.as_str(),
            ],
            "--info-hash-v1/--info-hash-v2 require",
        ),
        (
            [
                &hashes_base[..],
                &["--info-hash-v2", v2.as_str(), "--only-files", "0"],
            ]
            .concat(),
            "--info-hash-v1/--info-hash-v2 require",
        ),
        (
            [
                &hashes_base[..],
                &["--info-hash-v2", v2.as_str(), "--superseed-leecher"],
            ]
            .concat(),
            "--info-hash-v1/--info-hash-v2 require",
        ),
        (
            [
                &hashes_base[..],
                &["--info-hash-v2", v2.as_str(), "--allow-local-trackers"],
            ]
            .concat(),
            "--info-hash-v1/--info-hash-v2 require",
        ),
        (
            [
                &hashes_base[..],
                &["--info-hash-v2", v2.as_str(), "--scrape-only"],
            ]
            .concat(),
            "--info-hash-v1/--info-hash-v2 require",
        ),
        (
            [
                &hashes_base[..],
                &[
                    "--info-hash-v2",
                    v2.as_str(),
                    "--dht-bootstrap",
                    "127.0.0.1:9",
                ],
            ]
            .concat(),
            "--info-hash-v1/--info-hash-v2 require",
        ),
        (
            [
                &hashes_base[..],
                &["--info-hash-v2", v2.as_str(), "--defer-completion-recheck"],
            ]
            .concat(),
            "--info-hash-v1/--info-hash-v2 require",
        ),
        // Without a source of the torrent at all.
        (
            vec!["--root", content_arg.as_str(), "--mode", "download"],
            "--torrent is required",
        ),
    ];
    for (arguments, phrase) in cases {
        let result = timeout(
            DEADLINE,
            Command::new(&python)
                .arg(&script)
                .args(["--timeout", "5"])
                .args(&arguments)
                .stdin(Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .context("oracle argument validation timed out")??;
        let error = String::from_utf8_lossy(&result.stderr);
        ensure!(
            !result.status.success() && result.stdout.is_empty(),
            "oracle accepted {arguments:?}: {}",
            String::from_utf8_lossy(&result.stdout)
        );
        ensure!(
            error.contains(phrase),
            "{arguments:?} failed for another reason than {phrase:?}: {error}"
        );
    }
    ensure!(
        !std::path::Path::new(&output).exists(),
        "a rejected --make-torrent wrote its output"
    );
    ensure!(
        timeout(Duration::from_millis(100), canary.accept())
            .await
            .is_err(),
        "oracle contacted a peer before rejecting incompatible arguments"
    );
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Slice 8a: transports and discovery the first interop slice left out
// -------------------------------------------------------------------------------------------

#[path = "bep52_allowed_fast.rs"]
mod allowed_fast;
#[path = "bep52_dht.rs"]
mod dht;
#[path = "bep52_ipv6.rs"]
mod ipv6;
#[path = "bep52_trackers.rs"]
mod trackers;
#[path = "bep52_utp.rs"]
mod utp;
