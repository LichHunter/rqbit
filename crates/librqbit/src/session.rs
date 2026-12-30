#![allow(clippy::needless_return)]
// Lint baseline: nesting predates the limit; remove when refactored.
#![expect(clippy::excessive_nesting)]

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    io::Read,
    net::{IpAddr, SocketAddr},
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use crate::{
    ApiError, CreateTorrentOptions, FileInfos, ManagedTorrent, ManagedTorrentShared,
    api::TorrentIdOrHash,
    api_error::WithStatus,
    bitv_factory::{BitVFactory, NonPersistentBitVFactory},
    create_torrent,
    create_torrent_file::CreateTorrentResult,
    dht_utils::{ReadMetainfoResult, read_metainfo_from_peer_receiver},
    file_info::FileInfo,
    ip_ranges::IpRanges,
    limits::{Limits, LimitsConfig},
    listen::{Accept, ListenerOptions},
    local_address::{LocalAddressSources, LocalAddressTracker},
    merge_streams::merge_streams,
    peer_connection::PeerConnectionOptions,
    read_buf::ReadBuf,
    session_persistence::{SessionPersistenceStore, json::JsonSessionPersistenceStore},
    session_stats::SessionStats,
    spawn_utils::BlockingSpawner,
    storage::{
        BoxStorageFactory, StorageFactoryExt, TorrentStorage, filesystem::FilesystemStorageFactory,
    },
    stream_connect::{
        ConnectionKind, ConnectionOptions, SocksProxyConfig, StreamConnector, StreamConnectorArgs,
    },
    torrent_state::{
        ManagedTorrentHandle, ManagedTorrentLocked, ManagedTorrentOptions, ManagedTorrentState,
        TorrentMetadata, TorrentStateLive, initializing::TorrentStateInitializing,
        live::choker::ChokeConfig,
    },
    type_aliases::{BoxAsyncReadVectored, BoxAsyncWrite, PeerStream, SwarmPeer},
};
use anyhow::{Context, bail};
use arc_swap::ArcSwapOption;
use bencode::bencode_serialize_to_writer;
use buffers::{ByteBuf, ByteBufOwned};
use bytes::Bytes;
use clone_to_owned::CloneToOwned;
use dht::{
    Dht, DhtBuilder, DhtConfig, DhtCoordinator, DhtNodeConfig, DhtPersistenceConfig, Id20,
    PersistentDht, dht_listen_addr,
};
use futures::{
    FutureExt, Stream, StreamExt, TryFutureExt,
    future::BoxFuture,
    stream::{BoxStream, FuturesUnordered},
};
use http::StatusCode;
use itertools::Itertools;
use librqbit_core::{
    crate_version,
    directories::get_configuration_directory,
    info_hash::{InfoHashes, META_VERSION_V2},
    magnet::{Magnet, MagnetPeer},
    peer_id::generate_azereus_style,
    spawn_utils::spawn_with_cancel,
    torrent_metainfo::{TorrentMetaV1, TorrentMetaV1Info, TorrentTopLevel},
    torrent_metainfo_v2::{
        MetaV2Error, ValidatedTorrentMetaV2Info, split_torrent_file, trim_trailing_whitespace,
        validate_hybrid_info, validate_torrent_file as validate_v2_torrent_file, validate_v2_info,
    },
};
use librqbit_lsd::{LocalServiceDiscovery, LocalServiceDiscoveryOptions};
use librqbit_utp::BindDevice;
use parking_lot::RwLock;
use peer_binary_protocol::Handshake;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::{Instrument, debug, debug_span, error, info, trace, warn};
use tracker_comms::{
    ScrapeResponse, TrackerClient, TrackerComms, TrackerControl, TrackerDnsResolver,
    TrackerExternalAddress, TrackerMessage, TrackerPolicy, TrackerRoute, TrackerSet,
    UdpTrackerClient,
};

pub const SUPPORTED_SCHEMES: [&str; 3] = ["http:", "https:", "magnet:"];

pub type TorrentId = usize;

pub(crate) struct ParsedTorrentFile {
    /// The top-level fields that don't depend on the info dict.
    top: TorrentTopLevel<ByteBufOwned>,
    /// The (not yet validated) v1 info: v1 and hybrid torrents.
    v1: Option<TorrentMetaV1Info<ByteBufOwned>>,
    /// The validated v2 info: v2 and hybrid torrents.
    v2: Option<ValidatedTorrentMetaV2Info>,
    info_hashes: InfoHashes,
    info_bytes: Bytes,
    torrent_bytes: Bytes,
}

impl ParsedTorrentFile {
    fn private(&self) -> bool {
        return self.v1.as_ref().is_some_and(|info| info.private)
            || self.v2.as_ref().is_some_and(|v2| v2.private);
    }

    pub(crate) fn into_metadata(self) -> anyhow::Result<(TorrentMetadata, InfoHashes)> {
        let v1 = self.v1.map(|info| info.validate()).transpose()?;
        let metadata = TorrentMetadata::new(v1, self.v2, self.torrent_bytes, self.info_bytes)?;
        return Ok((metadata, self.info_hashes));
    }
}

/// The bytes that precede a `meta version` entry of an info dict. Only a file that has them
/// can be a BEP 52 torrent, anything else skips the v2 checks entirely.
const META_VERSION_MARKER: &[u8] = b"12:meta versioni";

/// A `.torrent` whose v2 half is valid.
struct V2Half {
    v2: ValidatedTorrentMetaV2Info,
    /// The torrent also has the v1 fields (and they agree with the v2 half).
    hybrid: bool,
}

/// Validate the v2 half of a `.torrent` that declares `meta version` 2, before the v1 half is
/// even read: a broken v2 part is reported as what it is.
///
/// `Ok(None)` means the file doesn't declare `meta version` 2 (it has no `meta version`, or
/// one the v1 path deals with), so it is not a v2 torrent as far as this check goes.
fn validate_v2_half(bytes: &[u8]) -> anyhow::Result<Option<V2Half>> {
    if !bytes
        .windows(META_VERSION_MARKER.len())
        .any(|window| window == META_VERSION_MARKER)
    {
        return Ok(None);
    }
    match validate_v2_torrent_file(bytes) {
        Ok(validated) => {
            // The piece layers are optional in a `.torrent`: the ones that are missing are
            // fetched from peers (BEP 52 `hash request`). A v2-only torrent can't check the
            // pieces of a file before it has that file's layer, a hybrid goes by v1 meanwhile.
            Ok(Some(V2Half {
                v2: validated.v2,
                hybrid: validated.hybrid,
            }))
        }
        Err(MetaV2Error::MissingMetaVersion | MetaV2Error::UnsupportedMetaVersion(_)) => Ok(None),
        Err(e) => Err(anyhow::Error::new(e).context("invalid BitTorrent v2 metadata")),
    }
}

pub(crate) fn torrent_from_bytes(bytes: Bytes) -> anyhow::Result<ParsedTorrentFile> {
    trace!(
        "all fields in torrent: {:#?}",
        bencode::dyn_from_bytes::<ByteBuf>(&bytes)
    );
    // A BEP 52 file may have trailing whitespace after the final `e`, which tools add and
    // other clients accept. Plain v1 files are read exactly as before.
    let mut bytes = bytes;
    if bytes
        .windows(META_VERSION_MARKER.len())
        .any(|window| window == META_VERSION_MARKER)
    {
        let trimmed_len = trim_trailing_whitespace(&bytes).len();
        bytes.truncate(trimmed_len);
    }
    let v2_half = validate_v2_half(&bytes)?;

    // A v2-only torrent has no v1 info to parse, and none is made up for it.
    if let Some(V2Half { v2, hybrid: false }) = v2_half {
        let info_bytes = Bytes::copy_from_slice(split_torrent_file(&bytes)?.info_bytes);
        let borrowed = bencode::from_bytes::<TorrentTopLevel<ByteBuf<'_>>>(&bytes)
            .map_err(|e| e.into_kind())
            .context("error reading the top-level fields of the torrent")?;
        let top = TorrentTopLevel {
            announce: borrowed.announce.map(|b| ByteBufOwned::from(b.as_ref())),
            announce_list: borrowed
                .announce_list
                .into_iter()
                .map(|tier| {
                    tier.into_iter()
                        .map(|b| ByteBufOwned::from(b.as_ref()))
                        .collect()
                })
                .collect(),
            nodes: borrowed
                .nodes
                .into_iter()
                .map(|(host, port)| (ByteBufOwned::from(host.as_ref()), port))
                .collect(),
        };
        let info_hashes = InfoHashes::from_info_bytes(&info_bytes, false, Some(META_VERSION_V2))?;
        return Ok(ParsedTorrentFile {
            top,
            v1: None,
            v2: Some(v2),
            info_hashes,
            info_bytes,
            torrent_bytes: bytes,
        });
    }
    let v2 = v2_half.map(|half| half.v2);

    // BEP 52: check `meta version` first, so a torrent from a newer revision of the spec is
    // reported as such and not as a generic parse error.
    let unsupported_meta_version = librqbit_core::torrent_metainfo::info_meta_version(&bytes)
        .filter(|v| *v != librqbit_core::info_hash::META_VERSION_V2);
    let parsed = match librqbit_core::torrent_metainfo::torrent_from_bytes(&bytes) {
        Ok(parsed) => parsed,
        Err(e) if unsupported_meta_version.is_some() => {
            let v = unsupported_meta_version.unwrap_or_default();
            return Err(anyhow::Error::new(e).context(format!(
                "torrent has meta version {v}, which this client does not support (supported: {})",
                librqbit_core::info_hash::META_VERSION_V2
            )));
        }
        Err(e) => return Err(e.into()),
    };
    if let Some(v) = unsupported_meta_version {
        // The v1 fields still describe the content, so the torrent works as plain v1.
        warn!(
            meta_version = v,
            "torrent declares an unsupported meta version, using only its v1 (BEP 3) part"
        );
    }
    // The v1 fields are mandatory to get here, `meta version` makes it a hybrid.
    let info_hashes = InfoHashes::from_info_bytes(
        parsed.info.raw_bytes.as_ref(),
        true,
        parsed.info.data.meta_version,
    )?;
    let TorrentMetaV1 {
        announce,
        announce_list,
        nodes,
        info,
        ..
    } = parsed.clone_to_owned(Some(&bytes));
    Ok(ParsedTorrentFile {
        top: TorrentTopLevel {
            announce,
            announce_list,
            nodes,
        },
        v1: Some(info.data),
        v2,
        info_hashes,
        info_bytes: info.raw_bytes.0,
        torrent_bytes: bytes,
    })
}

#[derive(Default)]
pub struct SessionDatabase {
    torrents: HashMap<TorrentId, ManagedTorrentHandle>,
}

impl SessionDatabase {
    fn add_torrent(&mut self, torrent: ManagedTorrentHandle, id: TorrentId) {
        self.torrents.insert(id, torrent);
    }
}

pub struct Session {
    // Core state and services
    pub(crate) db: RwLock<SessionDatabase>,
    next_id: AtomicUsize,
    torrent_add_locks: RwLock<HashMap<Id20, std::sync::Weak<tokio::sync::Mutex<()>>>>,
    tracker_tiers: RwLock<HashMap<Id20, Vec<Vec<url::Url>>>>,
    private_tracker_peers: RwLock<HashMap<Id20, HashSet<SocketAddr>>>,
    /// The announcers of a torrent, by its session key: one per protocol id (two for a hybrid,
    /// BEP 52).
    tracker_controls: RwLock<HashMap<Id20, Vec<TrackerControl>>>,
    disabled_torrent_trackers: RwLock<HashSet<Id20>>,
    pub(crate) bitv_factory: Arc<dyn BitVFactory>,
    spawner: BlockingSpawner,

    // Network
    peer_id: Id20,
    announce_port: Option<u16>,
    listen_addr: Option<SocketAddr>,
    dht: Option<Dht>,
    dht_coordinator: Option<Arc<DhtCoordinator>>,
    pub(crate) connector: Arc<StreamConnector>,
    // Resolver for hostnames in magnet `x.pe`; None means the OS resolver (no bind device).
    peer_dns_resolver: Option<TrackerDnsResolver>,
    reqwest_client: reqwest::Client,
    tracker_client: TrackerClient,
    tracker_external_addresses: RwLock<Vec<TrackerExternalAddress>>,
    local_addresses: LocalAddressTracker,
    disable_trackers: bool,

    // Lifecycle management
    cancellation_token: CancellationToken,
    _cancellation_token_drop_guard: DropGuard,

    // Runtime settings
    output_folder: PathBuf,
    peer_opts: PeerConnectionOptions,
    default_storage_factory: Option<BoxStorageFactory>,
    persistence: Option<Arc<dyn SessionPersistenceStore>>,
    trackers: HashSet<url::Url>,

    lsd: Option<LocalServiceDiscovery>,

    // Limits and throttling
    pub(crate) concurrent_initialize_semaphore: Arc<tokio::sync::Semaphore>,
    pub ratelimits: Limits,

    pub blocklist: IpRanges,
    pub allowlist: Option<IpRanges>,

    // Monitoring / tracing / logging
    pub(crate) stats: Arc<SessionStats>,
    root_span: Option<tracing::Span>,

    // Feature flags
    #[cfg(feature = "disable-upload")]
    _disable_upload: bool,
    pub ipv4_only: bool,

    pub peer_limit: Option<usize>,
    pub choke: ChokeConfig,
    client_name_and_version: String,
}

async fn torrent_from_url(
    reqwest_client: &reqwest::Client,
    url: &str,
) -> anyhow::Result<ParsedTorrentFile> {
    let response = reqwest_client
        .get(url)
        .send()
        .await
        .context("error downloading torrent metadata")?;
    if !response.status().is_success() {
        bail!("GET {} returned {}", url, response.status())
    }
    let b = response
        .bytes()
        .await
        .with_context(|| format!("error reading response body from {url}"))?;
    torrent_from_bytes(b).context("error decoding torrent")
}

fn compute_only_files_regex(
    file_infos: &[FileInfo],
    filename_re: &str,
) -> anyhow::Result<Vec<usize>> {
    let filename_re = regex::Regex::new(filename_re).context("filename regex is incorrect")?;
    let mut only_files = Vec::new();
    for (idx, fi) in file_infos.iter().enumerate() {
        if filename_re.is_match(fi.relative_filename.to_str().unwrap()) {
            only_files.push(idx);
        }
    }
    if only_files.is_empty() {
        bail!("none of the filenames match the given regex")
    }
    Ok(only_files)
}

fn compute_only_files(
    file_infos: &[FileInfo],
    only_files: Option<Vec<usize>>,
    only_files_regex: Option<String>,
    list_only: bool,
) -> anyhow::Result<Option<Vec<usize>>> {
    match (only_files, only_files_regex) {
        (Some(_), Some(_)) => {
            bail!("only_files and only_files_regex are mutually exclusive");
        }
        (Some(mut only_files), None) => {
            let total_files = file_infos.len();
            for id in only_files.iter().copied() {
                if id >= total_files {
                    bail!("file id {} is out of range", id);
                }
            }
            only_files.sort_unstable();
            only_files.dedup();
            Ok(Some(only_files))
        }
        (None, Some(filename_re)) => {
            let only_files = compute_only_files_regex(file_infos, &filename_re)?;
            for (idx, fi) in file_infos.iter().enumerate() {
                if !only_files.contains(&idx) {
                    continue;
                }
                if !list_only {
                    info!(filename=?fi.relative_filename, "will download");
                }
            }
            Ok(Some(only_files))
        }
        (None, None) => Ok(None),
    }
}

fn union_file_selection(
    current: Option<Vec<usize>>,
    additional: Option<Vec<usize>>,
    total_files: usize,
) -> Option<HashSet<usize>> {
    let mut selected: HashSet<usize> = current?.into_iter().collect();
    selected.extend(additional.unwrap_or_else(|| (0..total_files).collect()));
    return Some(selected);
}

fn merge_two_optional_streams<T>(
    s1: Option<impl Stream<Item = T> + Unpin + Send + 'static>,
    s2: Option<impl Stream<Item = T> + Unpin + Send + 'static>,
) -> Option<BoxStream<'static, T>> {
    match (s1, s2) {
        (Some(s1), None) => Some(Box::pin(s1)),
        (None, Some(s2)) => Some(Box::pin(s2)),
        (Some(s1), Some(s2)) => Some(Box::pin(merge_streams(s1, s2))),
        (None, None) => None,
    }
}

/// Options for adding new torrents to the session.
//
// Serialize/deserialize is for Tauri.
#[derive(Default, Serialize, Deserialize)]
pub struct AddTorrentOptions {
    #[serde(default)]
    pub enable_fast: bool,
    /// Negotiate BEP 55 `ut_holepunch`: relay rendezvous requests and dial
    /// introduced peers over uTP. Only effective with a uTP listener, without a
    /// SOCKS proxy, and never for private torrents.
    #[serde(default)]
    pub enable_holepunch: bool,
    #[serde(default)]
    pub super_seeding: bool,
    /// Upload slot / choking configuration. If not set, the session's default is used.
    pub choke: Option<ChokeConfig>,
    /// Start in paused state.
    #[serde(default)]
    pub paused: bool,
    /// A regex to only download files matching it.
    pub only_files_regex: Option<String>,
    /// An explicit list of file IDs to download.
    /// To see the file indices, run with "list_only".
    pub only_files: Option<Vec<usize>>,
    /// Allow writing on top of existing files, including when resuming a torrent.
    /// You probably want to set it, however for safety it's not default.
    ///
    /// Even when all the torrent pieces have been written, `overwrite` needs to
    /// be enabled in order to resume/seed the torrent.
    #[serde(default)]
    pub overwrite: bool,
    /// Only list the files in the torrent without starting it.
    #[serde(default)]
    pub list_only: bool,
    /// The output folder for the torrent. If not set, the session's default one will be used.
    pub output_folder: Option<String>,
    /// Sub-folder within session's default output folder. Will error if "output_folder" if also set.
    /// By default, multi-torrent files are downloaded to a sub-folder.
    pub sub_folder: Option<String>,
    /// Peer connection options, timeouts etc. If not set, session's defaults will be used.
    pub peer_opts: Option<PeerConnectionOptions>,

    /// Force a refresh interval for polling trackers.
    pub force_tracker_interval: Option<Duration>,

    #[serde(default)]
    pub disable_trackers: bool,

    #[serde(default)]
    pub ratelimits: LimitsConfig,

    /// Initial peers to start of with.
    pub initial_peers: Option<Vec<SocketAddr>>,

    /// Max concurrent connected peers.
    pub peer_limit: Option<usize>,

    /// This is used to restore the session from serialized state.
    pub preferred_id: Option<usize>,

    #[serde(skip)]
    pub storage_factory: Option<BoxStorageFactory>,

    // Custom trackers
    pub trackers: Option<Vec<String>>,
}

pub struct ListOnlyResponse {
    /// The primary 20-byte info hash, see [`InfoHashes::primary`].
    pub info_hash: Id20,
    pub info_hashes: InfoHashes,
    /// The metadata of the torrent: its files, name, torrent bytes, and its v1 and v2 info.
    pub metadata: Arc<TorrentMetadata>,
    pub only_files: Option<Vec<usize>>,
    pub output_folder: PathBuf,
    pub seen_peers: Vec<SocketAddr>,
}

#[allow(clippy::large_enum_variant)]
pub enum AddTorrentResponse {
    AlreadyManaged(TorrentId, ManagedTorrentHandle),
    ListOnly(ListOnlyResponse),
    Added(TorrentId, ManagedTorrentHandle),
}

impl AddTorrentResponse {
    pub fn into_handle(self) -> Option<ManagedTorrentHandle> {
        match self {
            Self::AlreadyManaged(_, handle) => Some(handle),
            Self::ListOnly(_) => None,
            Self::Added(_, handle) => Some(handle),
        }
    }
}

pub fn read_local_file_including_stdin(filename: &str) -> anyhow::Result<Vec<u8>> {
    let mut buf = Vec::new();
    if filename == "-" {
        std::io::stdin()
            .read_to_end(&mut buf)
            .context("error reading stdin")?;
    } else {
        std::fs::File::open(filename)
            .context("error opening")?
            .read_to_end(&mut buf)
            .context("error reading")?;
    }
    Ok(buf)
}

pub enum AddTorrent<'a> {
    Url(Cow<'a, str>),
    TorrentFileBytes(Bytes),
}

impl<'a> AddTorrent<'a> {
    // Don't call this from HTTP API.
    #[inline(never)]
    pub fn from_cli_argument(path: &'a str) -> anyhow::Result<Self> {
        if SUPPORTED_SCHEMES.iter().any(|s| path.starts_with(s)) {
            return Ok(Self::Url(Cow::Borrowed(path)));
        }
        if path.len() == 40 && !Path::new(path).exists() && Magnet::parse(path).is_ok() {
            return Ok(Self::Url(Cow::Borrowed(path)));
        }
        Self::from_local_filename(path)
    }

    pub fn from_url(url: impl Into<Cow<'a, str>>) -> Self {
        Self::Url(url.into())
    }

    pub fn from_bytes(bytes: impl Into<Bytes>) -> Self {
        Self::TorrentFileBytes(bytes.into())
    }

    // Don't call this from HTTP API.
    #[inline(never)]
    pub fn from_local_filename(filename: &str) -> anyhow::Result<Self> {
        let file = read_local_file_including_stdin(filename)
            .with_context(|| format!("error reading local file {filename:?}"))?;
        Ok(Self::TorrentFileBytes(file.into()))
    }

    pub fn into_bytes(self) -> Bytes {
        match self {
            Self::Url(s) => s.into_owned().into_bytes().into(),
            Self::TorrentFileBytes(b) => b,
        }
    }
}

pub enum SessionPersistenceConfig {
    /// The filename for persistence. By default uses an OS-specific folder.
    Json { folder: Option<PathBuf> },
    #[cfg(feature = "postgres")]
    Postgres { connection_string: String },
}

impl SessionPersistenceConfig {
    pub fn default_json_persistence_folder() -> anyhow::Result<PathBuf> {
        let dir = get_configuration_directory("session")?;
        Ok(dir.data_dir().to_owned())
    }
}

/// Configuration for the DHT subsystem.
/// Set to `None` in `SessionOptions::dht` to disable DHT entirely.
pub struct DhtSessionConfig {
    /// Bootstrap nodes (host:port or ip:port). Uses built-in defaults if None.
    pub bootstrap_addrs: Option<Vec<String>>,
    /// The DHT listen port. Priority: this explicit port -> persisted port
    /// (when persistence is enabled) -> random. The bind IP is derived from
    /// `SessionOptions::ipv4_only` (`0.0.0.0` if true, `[::]` otherwise).
    /// Use `SessionOptions::bind_device_name` to scope the bind to a specific
    /// network interface.
    pub port: Option<u16>,
    /// Persistence behavior. If None, persistence is disabled.
    pub persistence: Option<DhtPersistenceConfig>,
}

impl Default for DhtSessionConfig {
    fn default() -> Self {
        Self {
            bootstrap_addrs: None,
            port: None,
            persistence: Some(DhtPersistenceConfig::default()),
        }
    }
}

pub struct SessionOptions {
    /// DHT configuration. Set to None to disable DHT entirely.
    /// Defaults to DHT enabled with persistence.
    pub dht: Option<DhtSessionConfig>,
    pub dht_nodes: Option<Vec<DhtNodeConfig>>,

    /// What network device to bind to for DHT, BT-UDP, BT-TCP, trackers and LSD.
    /// On OSX will use IP(V6)_BOUND_IF, on Linux will use SO_BINDTODEVICE.
    pub bind_device_name: Option<String>,

    /// Disable tracker communication
    pub disable_trackers: bool,

    /// Enable fastresume, to restore state quickly after restart.
    pub fastresume: bool,

    /// Turn on to dump session contents into a file periodically, so that on next start
    /// all remembered torrents will continue where they left off.
    pub persistence: Option<SessionPersistenceConfig>,

    /// The peer ID to use. If not specified, a random one will be generated.
    pub peer_id: Option<Id20>,

    /// Options for listening on TCP and/or uTP for incoming connections.
    pub listen: Option<ListenerOptions>,
    /// Options for connecting to peers (for outgiong connections).
    pub connect: Option<ConnectionOptions>,

    pub default_storage_factory: Option<BoxStorageFactory>,

    pub cancellation_token: Option<CancellationToken>,

    /// how many concurrent torrent initializations can happen
    pub concurrent_init_limit: Option<usize>,

    /// How many blocking threads does the tokio runtime have.
    /// Will limit blocking work to that number to avoid starving the runtime.
    pub runtime_worker_threads: Option<usize>,

    /// the root span to use. If not set will be None.
    pub root_span: Option<tracing::Span>,

    pub ratelimits: LimitsConfig,

    pub blocklist_url: Option<String>,
    pub allowlist_url: Option<String>,

    // The list of tracker URLs to always use for each torrent.
    pub trackers: HashSet<url::Url>,

    /// Default peer limit per torrent.
    pub peer_limit: Option<usize>,

    /// Default upload slot / choking configuration per torrent.
    pub choke: ChokeConfig,

    #[cfg(feature = "disable-upload")]
    pub disable_upload: bool,

    /// Disable LSD multicast
    pub disable_local_service_discovery: bool,

    /// Force IPv4 only.
    pub ipv4_only: bool,

    pub tracker_bind_addresses: Vec<IpAddr>,
    pub tracker_dns_resolver: Option<TrackerDnsResolver>,

    /// Override the client name and version used in User-Agent headers and
    /// peer extended handshakes. Defaults to "rqbit X.Y.Z".
    pub client_name_and_version: Option<String>,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            dht: Some(DhtSessionConfig::default()),
            dht_nodes: None,
            bind_device_name: None,
            disable_trackers: false,
            fastresume: false,
            persistence: None,
            peer_id: None,
            listen: None,
            connect: None,
            default_storage_factory: None,
            cancellation_token: None,
            concurrent_init_limit: None,
            runtime_worker_threads: None,
            root_span: None,
            ratelimits: LimitsConfig::default(),
            blocklist_url: None,
            allowlist_url: None,
            trackers: HashSet::new(),
            peer_limit: None,
            choke: ChokeConfig::default(),
            #[cfg(feature = "disable-upload")]
            disable_upload: false,
            disable_local_service_discovery: false,
            ipv4_only: false,
            tracker_bind_addresses: Vec::new(),
            tracker_dns_resolver: None,
            client_name_and_version: None,
        }
    }
}

fn torrent_file_from_info_bytes(info_bytes: &[u8], trackers: &[url::Url]) -> anyhow::Result<Bytes> {
    #[derive(Serialize)]
    struct Tmp<'a> {
        announce: &'a str,
        #[serde(rename = "announce-list")]
        announce_list: &'a [&'a [url::Url]],
        info: bencode::raw_value::RawValue<&'a [u8]>,
    }

    let mut w = Vec::new();
    let v = Tmp {
        info: bencode::raw_value::RawValue(info_bytes),
        announce: trackers.first().map(|s| s.as_str()).unwrap_or(""),
        announce_list: &[trackers],
    };
    bencode_serialize_to_writer(&v, &mut w)?;
    Ok(w.into())
}

pub(crate) struct CheckedIncomingConnection {
    pub kind: ConnectionKind,
    pub addr: SocketAddr,
    pub reader: BoxAsyncReadVectored,
    pub writer: BoxAsyncWrite,
    pub read_buf: ReadBuf,
    pub handshake: Handshake,
}

struct InternalAddResult {
    info_hashes: InfoHashes,
    metadata: Option<TorrentMetadata>,
    trackers: Vec<url::Url>,
    tracker_tiers: Vec<Vec<url::Url>>,
    name: Option<String>,
    /// `opts.only_files` came from the magnet link's `so` (BEP 53), see
    /// [`magnet_select_only_to_file_indices`].
    only_files_from_magnet_so: bool,
}

/// The `so` (BEP 53, select only) indices of a magnet link, as indices into
/// `metadata.file_infos`.
///
/// For v1 and hybrid torrents the two are the same: the indices are those of the `.torrent`'s
/// `files` list, BEP 47 padding files included.
///
/// A v2-only torrent has no padding files in its `file tree`, but `file_infos` has the gaps of
/// its piece-aligned layout as virtual padding files. A `so` index is a position in the
/// `file tree` (like it is for every other client), so it counts only the real files, in tree
/// order, and is mapped to where that file is in `file_infos`. Everything else that takes file
/// indices (the API, `only_files`) uses `file_infos` as is.
fn magnet_select_only_to_file_indices(
    metadata: &TorrentMetadata,
    so: Vec<usize>,
) -> anyhow::Result<Vec<usize>> {
    if metadata.v1.is_some() {
        return Ok(so);
    }
    let data_files = metadata
        .file_infos
        .iter()
        .enumerate()
        .filter(|(_, file)| !(file.attrs.padding && file.relative_filename.starts_with(".pad")))
        .map(|(index, _)| index)
        .collect_vec();
    return so
        .into_iter()
        .map(|index| {
            data_files.get(index).copied().with_context(|| {
                format!(
                    "magnet `so` file index {index} is out of range, the torrent has {} files",
                    data_files.len()
                )
            })
        })
        .collect();
}

impl Session {
    /// Create a new session with default options.
    /// The passed in folder will be used as a default unless overridden per torrent.
    /// It will run a DHT server/client, a TCP listener and .
    #[inline(never)]
    pub fn new(default_output_folder: PathBuf) -> BoxFuture<'static, anyhow::Result<Arc<Self>>> {
        Self::new_with_opts(default_output_folder, SessionOptions::default())
    }

    pub fn cancellation_token(&self) -> &CancellationToken {
        &self.cancellation_token
    }

    pub fn client_name_and_version(&self) -> &str {
        &self.client_name_and_version
    }

    /// Create a new session with options.
    #[inline(never)]
    #[expect(clippy::too_many_lines)]
    pub fn new_with_opts(
        default_output_folder: PathBuf,
        mut opts: SessionOptions,
    ) -> BoxFuture<'static, anyhow::Result<Arc<Self>>> {
        async move {
            let peer_id = opts
                .peer_id
                .unwrap_or_else(|| generate_azereus_style(*b"rQ", crate_version!()));
            let token = opts.cancellation_token.take().unwrap_or_default();

            #[cfg(feature = "disable-upload")]
            if opts.disable_upload {
                warn!("uploading disabled");
            }

            let bind_device = match opts.bind_device_name.as_ref() {
                Some(name) => Some(
                    BindDevice::new_from_name(name)
                        .with_context(|| format!("error creating bind device {name}"))?,
                ),
                None => None,
            };

            let listen_result = if let Some(listen_opts) = opts.listen.take() {
                Some(
                    listen_opts
                        .start(
                            opts.root_span.as_ref().and_then(|s| s.id()),
                            token.child_token(),
                            bind_device.as_ref(),
                        )
                        .await
                        .context("error starting listeners")?,
                )
            } else {
                None
            };

            let dht_coordinator = match opts.dht_nodes.take() {
                Some(nodes) => {
                    if opts.ipv4_only && nodes.iter().any(|node| node.listen_addr.is_ipv6()) {
                        bail!("IPv6 DHT sources are disabled by IPv4-only policy");
                    }
                    Some(
                        DhtCoordinator::new(nodes, bind_device.clone(), token.child_token())
                            .await?,
                    )
                }
                None => None,
            };
            let dht = if dht_coordinator.is_some() {
                None
            } else if let Some(dht_config) = opts.dht.take() {
                let dht = if let Some(persistence_config) = dht_config.persistence {
                    PersistentDht::create(
                        persistence_config,
                        dht_config.port,
                        opts.ipv4_only,
                        dht_config.bootstrap_addrs,
                        Some(token.clone()),
                        bind_device.as_ref(),
                    )
                    .await
                    .context("error initializing persistent DHT")?
                } else {
                    let listen_addr = dht_listen_addr(dht_config.port, None, opts.ipv4_only);
                    DhtBuilder::with_config(DhtConfig {
                        bootstrap_addrs: dht_config.bootstrap_addrs,
                        cancellation_token: Some(token.child_token()),
                        bind_device: bind_device.as_ref(),
                        listen_addr: Some(listen_addr),
                        ..Default::default()
                    })
                    .await
                    .context("error initializing DHT")?
                };

                Some(dht)
            } else {
                None
            };
            let peer_opts = opts
                .connect
                .as_ref()
                .and_then(|p| p.peer_opts)
                .unwrap_or_default();

            async fn persistence_factory(
                opts: &SessionOptions,
                spawner: BlockingSpawner,
            ) -> anyhow::Result<(
                Option<Arc<dyn SessionPersistenceStore>>,
                Arc<dyn BitVFactory>,
            )> {
                macro_rules! make_result {
                    ($store:expr) => {
                        if opts.fastresume {
                            Ok((Some($store.clone()), $store))
                        } else {
                            Ok((Some($store), Arc::new(NonPersistentBitVFactory {})))
                        }
                    };
                }

                match &opts.persistence {
                    Some(SessionPersistenceConfig::Json { folder }) => {
                        let folder = match folder.as_ref() {
                            Some(f) => f.clone(),
                            None => SessionPersistenceConfig::default_json_persistence_folder()?,
                        };

                        let s = Arc::new(
                            JsonSessionPersistenceStore::new(folder, spawner)
                                .await
                                .context("error initializing JsonSessionPersistenceStore")?,
                        );

                        make_result!(s)
                    }
                    #[cfg(feature = "postgres")]
                    Some(SessionPersistenceConfig::Postgres { connection_string }) => {
                        use crate::session_persistence::postgres::PostgresSessionStorage;
                        let p = Arc::new(PostgresSessionStorage::new(connection_string).await?);
                        make_result!(p)
                    }
                    None => Ok((None, Arc::new(NonPersistentBitVFactory {}))),
                }
            }

            const DEFAULT_BLOCKING_THREADS_IF_NOT_SET: usize = 8;
            let spawner = BlockingSpawner::new(
                opts.runtime_worker_threads
                    .unwrap_or(DEFAULT_BLOCKING_THREADS_IF_NOT_SET),
            );

            let (persistence, bitv_factory) = persistence_factory(&opts, spawner.clone())
                .await
                .context("error initializing session persistence store")?;

            let proxy_url = opts.connect.as_ref().and_then(|s| s.proxy_url.as_ref());
            let proxy_config = match proxy_url {
                Some(pu) => Some(
                    SocksProxyConfig::parse(pu)
                        .with_context(|| format!("error parsing proxy url {pu}"))?,
                ),
                None => None,
            };

            let client_name_and_version = opts
                .client_name_and_version
                .unwrap_or_else(|| crate::client_name_and_version().to_owned());

            let tracker_resolver = match opts.tracker_dns_resolver.clone() {
                Some(resolver) => resolver,
                None => TrackerDnsResolver::system(bind_device.clone(), opts.ipv4_only)?,
            };
            // A configured resolver always wins; a bind device also forces ours so lookups
            // stay on the VPN device rather than going through the OS resolver.
            let peer_dns_resolver = (opts.tracker_dns_resolver.is_some() || bind_device.is_some())
                .then(|| tracker_resolver.clone());
            let build_http_client = |source: Option<IpAddr>| -> anyhow::Result<reqwest::Client> {
                #[allow(unused_mut)]
                let mut builder = if let Some(proxy_url) = proxy_url {
                    let proxy = reqwest::Proxy::all(proxy_url)
                        .context("error creating socks5 proxy for HTTP")?;
                    reqwest::Client::builder().proxy(proxy)
                } else {
                    reqwest::Client::builder()
                };
                #[cfg(not(windows))]
                if let Some(device) = opts.bind_device_name.as_ref() {
                    builder = builder.interface(device);
                }

                let builder = builder.dns_resolver(Arc::new(tracker_resolver.clone()));
                let builder = if let Some(source) = source {
                    builder.local_address(source)
                } else {
                    builder
                };
                return builder
                    .user_agent(&client_name_and_version)
                    .build()
                    .context("error building HTTP(S) client");
            };
            let reqwest_client = build_http_client(None)?;

            let stream_connector = Arc::new(
                StreamConnector::new(StreamConnectorArgs {
                    enable_tcp: opts.connect.as_ref().map(|c| c.enable_tcp).unwrap_or(true),
                    socks_proxy_config: proxy_config,
                    utp_socket: listen_result.as_ref().and_then(|l| l.utp_socket.clone()),
                    bind_device: bind_device.clone(),
                    ipv4_only: opts.ipv4_only,
                })
                .await
                .context("error creating stream connector")?,
            );

            let blocklist = if let Some(blocklist_url) = opts.blocklist_url {
                info!(url = blocklist_url, "loading p2p blocklist");
                let bl = IpRanges::load_from_url(&blocklist_url)
                    .await
                    .with_context(|| format!("error reading blocklist from {blocklist_url}"))?;
                info!(len = bl.len(), "loaded blocklist");
                bl
            } else {
                IpRanges::default()
            };

            let allowlist = if let Some(allowlist_url) = opts.allowlist_url {
                info!(url = allowlist_url, "loading p2p allowlist");
                let al = IpRanges::load_from_url(&allowlist_url)
                    .await
                    .with_context(|| format!("error reading allowlist from {allowlist_url}"))?;
                info!(len = al.len(), "loaded allowlist");
                Some(al)
            } else {
                None
            };

            let udp_tracker_client = UdpTrackerClient::new(token.clone(), bind_device.as_ref())
                .await
                .context("error creating UDP tracker client")?;

            let mut tracker_routes = Vec::new();
            let tracker_sources = if opts.tracker_bind_addresses.is_empty() {
                listen_result
                    .as_ref()
                    .map(|listener| listener.addr.ip())
                    .filter(|source| !source.is_unspecified())
                    .into_iter()
                    .collect()
            } else {
                opts.tracker_bind_addresses.clone()
            };
            for source in tracker_sources {
                anyhow::ensure!(
                    !source.is_unspecified()
                        && !source.is_multicast()
                        && !matches!(source, IpAddr::V4(address) if address.is_broadcast()),
                    "invalid tracker source address"
                );
                anyhow::ensure!(
                    !opts.ipv4_only || source.is_ipv4(),
                    "IPv6 tracker source excluded by IPv4-only policy"
                );
                if tracker_routes
                    .iter()
                    .any(|route: &TrackerRoute| route.source == Some(source))
                {
                    continue;
                }
                tracker_routes.push(TrackerRoute {
                    source: Some(source),
                    http: build_http_client(Some(source))?,
                    udp: UdpTrackerClient::new_bound(token.clone(), bind_device.as_ref(), source)
                        .await?,
                });
            }
            let tracker_client = TrackerClient::new(reqwest_client.clone(), udp_tracker_client)
                .with_routes(tracker_routes)
                .with_resolver(tracker_resolver)
                .with_ipv4_only(opts.ipv4_only);

            let lsd = {
                if opts.disable_local_service_discovery {
                    None
                } else {
                    LocalServiceDiscovery::new(LocalServiceDiscoveryOptions {
                        cancel_token: token.clone(),
                        bind_device: bind_device.as_ref(),
                        ..Default::default()
                    })
                    .await
                    .inspect_err(|e| warn!("error starting local service discovery: {e:#}"))
                    .ok()
                }
            };

            let session = Arc::new(Self {
                persistence,
                bitv_factory,
                peer_id,
                dht,
                dht_coordinator,
                peer_opts,
                spawner: spawner.clone(),
                output_folder: default_output_folder,
                next_id: AtomicUsize::new(0),
                torrent_add_locks: RwLock::new(HashMap::new()),
                tracker_tiers: RwLock::new(HashMap::new()),
                private_tracker_peers: RwLock::new(HashMap::new()),
                tracker_controls: RwLock::new(HashMap::new()),
                disabled_torrent_trackers: RwLock::new(HashSet::new()),
                db: RwLock::new(Default::default()),
                _cancellation_token_drop_guard: token.clone().drop_guard(),
                cancellation_token: token,
                announce_port: listen_result.as_ref().and_then(|l| l.announce_port),
                listen_addr: listen_result.as_ref().map(|l| l.addr),
                default_storage_factory: opts.default_storage_factory,
                reqwest_client,
                connector: stream_connector,
                peer_dns_resolver,
                root_span: opts.root_span,
                stats: Arc::new(SessionStats::new()),
                concurrent_initialize_semaphore: Arc::new(tokio::sync::Semaphore::new(
                    opts.concurrent_init_limit.unwrap_or(3),
                )),
                tracker_client,
                tracker_external_addresses: RwLock::new(Vec::new()),
                local_addresses: LocalAddressTracker::default(),
                ratelimits: Limits::new(opts.ratelimits),
                ipv4_only: opts.ipv4_only,
                trackers: opts.trackers,
                disable_trackers: opts.disable_trackers,
                peer_limit: opts.peer_limit,
                choke: opts.choke,
                client_name_and_version,

                #[cfg(feature = "disable-upload")]
                _disable_upload: opts.disable_upload,
                blocklist,
                allowlist,
                lsd,
            });

            if let Some(mut listen) = listen_result {
                if let Some(tcp) = listen.tcp_socket.take() {
                    let max_pending_incoming_handshake_checks =
                        listen.max_pending_incoming_handshake_checks;
                    session.spawn(
                        debug_span!(parent: session.rs(), "tcp_listen", addr = ?listen.addr),
                        "tcp_listen",
                        {
                            let this = session.clone();
                            async move {
                                this.task_listener(tcp, max_pending_incoming_handshake_checks)
                                    .await
                            }
                        },
                    );
                }
                let forward_udp = listen.utp_socket.is_some();
                if let Some(utp) = listen.utp_socket.take() {
                    let max_pending_incoming_handshake_checks =
                        listen.max_pending_incoming_handshake_checks;
                    session.spawn(
                        debug_span!(parent: session.rs(), "utp_listen", addr = ?listen.addr),
                        "utp_listen",
                        {
                            let this = session.clone();
                            async move {
                                this.task_listener(utp, max_pending_incoming_handshake_checks)
                                    .await
                            }
                        },
                    );
                }
                if listen.enable_upnp_port_forwarding
                    && let Some(announce_port) = listen.announce_port
                {
                    info!(
                        port = announce_port,
                        forward_udp, "starting UPnP port forwarder"
                    );
                    let bind_device = bind_device.clone();
                    session.spawn(
                        debug_span!(parent: session.rs(), "upnp_forward", port = announce_port),
                        "upnp_forward",
                        Self::task_upnp_port_forwarder(announce_port, bind_device, forward_udp),
                    );
                }
            }

            if let Some(persistence) = session.persistence.as_ref() {
                info!("will use {persistence:?} for session persistence");

                let mut ps = persistence.stream_all().await?;
                let mut added_all = false;
                let mut futs = FuturesUnordered::new();

                while !added_all || !futs.is_empty() {
                    // NOTE: this closure exists purely to workaround rustfmt screwing up when inlining it.
                    let add_torrent_span = |info_hash: &Id20| -> tracing::Span {
                        debug_span!(parent: session.rs(), "add_torrent", info_hash=?info_hash)
                    };
                    tokio::select! {
                        Some(res) = futs.next(), if !futs.is_empty() => {
                            if let Err(e) = res {
                                error!("error adding torrent to session: {e:#}");
                            }
                        }
                        st = ps.next(), if !added_all => {
                            match st {
                                Some(st) => {
                                    let (id, st) = st?;
                                    let span = add_torrent_span(st.info_hash());
                                    let (add_torrent, mut opts) = st.into_add_torrent()?;
                                    opts.preferred_id = Some(id);
                                    let fut = session.add_torrent(add_torrent, Some(opts));
                                    let fut = fut.instrument(span);
                                    futs.push(fut);
                                },
                                None => added_all = true
                            };
                        }
                    };
                }
            }

            session.start_speed_estimator_updater();

            Ok(session)
        }
        .boxed()
    }

    async fn check_incoming_connection(
        self: Arc<Self>,
        addr: SocketAddr,
        kind: ConnectionKind,
        mut reader: BoxAsyncReadVectored,
        writer: BoxAsyncWrite,
    ) -> anyhow::Result<(Arc<TorrentStateLive>, CheckedIncomingConnection)> {
        let rwtimeout = self
            .peer_opts
            .read_write_timeout
            .unwrap_or_else(|| Duration::from_secs(10));

        let incoming_ip = addr.ip();
        if self.blocklist.has(incoming_ip) {
            self.stats
                .counters
                .blocked_incoming
                .fetch_add(1, Ordering::Relaxed);
            bail!("Incoming ip {incoming_ip} is in blocklist");
        }
        if self.allowlist.as_ref().is_some_and(|l| !l.has(incoming_ip)) {
            self.stats
                .counters
                .blocked_incoming
                .fetch_add(1, Ordering::Relaxed);
            bail!("Incoming ip {incoming_ip} is not in allowlist");
        }

        let mut read_buf = ReadBuf::new();
        let h = read_buf
            .read_handshake(&mut reader, rwtimeout)
            .await
            .context("error reading handshake")?;
        trace!("received handshake from {addr}: {:?}", h);

        if h.peer_id == self.peer_id {
            bail!("seems like we are connecting to ourselves, ignoring");
        }

        let (id, torrent) = self
            .db
            .read()
            .torrents
            .iter()
            // Any of the torrent's protocol ids: the v1 hash or the truncated v2 hash. The
            // connection answers with the id the peer used.
            .find(|(_, t)| t.info_hashes().matches(h.info_hash))
            .map(|(id, t)| (*id, t.clone()))
            .with_context(|| format!("didn't find a matching torrent {:?}", h.info_hash))?;

        let live = torrent
            .live_wait_initializing(Duration::from_secs(5))
            .await
            .with_context(|| format!("torrent {id} is not live, ignoring connection"))?;

        Ok((
            live,
            CheckedIncomingConnection {
                addr,
                reader,
                writer,
                kind,
                handshake: h,
                read_buf,
            },
        ))
    }

    async fn task_listener<A: Accept>(
        self: Arc<Self>,
        l: A,
        max_pending_incoming_handshake_checks: usize,
    ) -> anyhow::Result<()> {
        let mut futs = FuturesUnordered::new();
        let session = Arc::downgrade(&self);
        drop(self);

        loop {
            tokio::select! {
                r = l.accept(), if futs.len() < max_pending_incoming_handshake_checks => {
                    match r {
                        Ok((addr, (read, write))) => {
                            trace!("accepted connection from {addr}");
                            let session = session.upgrade().context("session is dead")?;
                            let span = debug_span!(parent: session.rs(), "incoming", addr=%addr);
                            futs.push(
                                session.check_incoming_connection(addr, A::KIND, Box::new(read), Box::new(write))
                                    .map_err(|e| {
                                        debug!("error checking incoming connection: {e:#}");
                                        e
                                    })
                                    .instrument(span)
                            );
                        }
                        Err(e) => {
                            warn!("error accepting: {e:#}");
                            // Whatever is the reason, ensure we are not stuck trying to
                            // accept indefinitely.
                            tokio::time::sleep(Duration::from_secs(10)).await;
                            continue
                        }
                    }
                },
                Some(result) = futs.next(), if !futs.is_empty() => {
                    if let Ok((live, checked)) = result {
                        let (addr, kind) = (checked.addr, checked.kind);
                        if let Err(e) = live.add_incoming_peer(checked) {
                            warn!(?addr, ?kind, "error handing over incoming connection: {e:#}");
                        }
                    }
                },
            }
        }
    }

    async fn task_upnp_port_forwarder(
        port: u16,
        bind_device: Option<BindDevice>,
        forward_udp: bool,
    ) -> anyhow::Result<()> {
        use librqbit_upnp::PortProtocol;
        // A TCP mapping does not make the uTP socket reachable: map UDP too
        // whenever the listener accepts uTP on the same port.
        let protocols = if forward_udp {
            vec![PortProtocol::Tcp, PortProtocol::Udp]
        } else {
            vec![PortProtocol::Tcp]
        };
        let pf = librqbit_upnp::UpnpPortForwarder::new(vec![port], None, bind_device)?
            .with_protocols(protocols)?;
        pf.run_forever().await
    }

    pub fn get_dht(&self) -> Option<&Dht> {
        self.dht.as_ref()
    }

    pub fn get_dht_nodes(&self) -> Vec<Dht> {
        return self
            .dht_coordinator
            .as_ref()
            .map(|coordinator| coordinator.nodes())
            .unwrap_or_else(|| self.dht.iter().cloned().collect());
    }

    pub async fn add_dht_node(&self, config: DhtNodeConfig) -> anyhow::Result<SocketAddr> {
        if self.ipv4_only && config.listen_addr.is_ipv6() {
            bail!("IPv6 DHT sources are disabled by IPv4-only policy");
        }
        return self
            .dht_coordinator
            .as_ref()
            .context("multi-address DHT is not configured")?
            .add_node(config)
            .await;
    }

    pub fn remove_dht_node(&self, address: SocketAddr) -> bool {
        return self
            .dht_coordinator
            .as_ref()
            .is_some_and(|coordinator| coordinator.remove_node(address));
    }

    pub(crate) fn dht_port_for(&self, address: std::net::IpAddr) -> Option<u16> {
        return self
            .get_dht_nodes()
            .iter()
            .find(|node| {
                let source = node.listen_addr();
                !node.is_read_only()
                    && (source.ip().is_unspecified() || source.is_ipv4() == address.is_ipv4())
            })
            .map(|node| node.listen_addr().port());
    }

    pub(crate) async fn bootstrap_dht_candidate(&self, address: SocketAddr) -> anyhow::Result<()> {
        if self.ipv4_only && address.is_ipv6() {
            bail!("IPv6 DHT destinations are disabled by IPv4-only policy");
        }
        let mut requests = FuturesUnordered::new();
        for node in self.get_dht_nodes() {
            if node.listen_addr().ip().is_unspecified()
                || node.listen_addr().is_ipv4() == address.is_ipv4()
            {
                requests.push(async move { node.add_bootstrap_node(address).await });
            }
        }
        while let Some(result) = requests.next().await {
            if result.is_ok() {
                return Ok(());
            }
        }
        bail!("no configured DHT node reached the candidate");
    }

    fn merge_peer_opts(&self, other: Option<PeerConnectionOptions>) -> PeerConnectionOptions {
        let other = match other {
            Some(o) => o,
            None => self.peer_opts,
        };
        PeerConnectionOptions {
            connect_timeout: other.connect_timeout.or(self.peer_opts.connect_timeout),
            read_write_timeout: other
                .read_write_timeout
                .or(self.peer_opts.read_write_timeout),
            keep_alive_interval: other
                .keep_alive_interval
                .or(self.peer_opts.keep_alive_interval),
            idle_timeout: other.idle_timeout.or(self.peer_opts.idle_timeout),
        }
    }

    /// Spawn a task in the context of the session.
    #[track_caller]
    pub fn spawn(
        &self,
        span: tracing::Span,
        name: impl Into<Cow<'static, str>>,
        fut: impl std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
    ) {
        spawn_with_cancel(span, name, self.cancellation_token.clone(), fut);
    }

    pub(crate) fn rs(&self) -> Option<tracing::Id> {
        self.root_span.as_ref().and_then(|s| s.id())
    }

    /// Stop the session and all managed tasks.
    pub async fn stop(&self) {
        let controls: Vec<_> = self
            .tracker_controls
            .write()
            .drain()
            .flat_map(|(_, controls)| controls)
            .collect();
        futures::future::join_all(controls.iter().map(TrackerControl::stop)).await;
        let torrents = self
            .db
            .read()
            .torrents
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for torrent in torrents {
            if let Err(e) = torrent.pause() {
                debug!("error pausing torrent: {e:#}");
            }
        }
        self.cancellation_token.cancel();
    }

    /// Run a callback given the currently managed torrents.
    pub fn with_torrents<R>(
        &self,
        callback: impl Fn(&mut dyn Iterator<Item = (TorrentId, &ManagedTorrentHandle)>) -> R,
    ) -> R {
        callback(&mut self.db.read().torrents.iter().map(|(id, t)| (*id, t)))
    }

    /// Add a torrent to the session.
    #[inline(never)]
    #[expect(clippy::too_many_lines)]
    pub fn add_torrent<'a>(
        self: &'a Arc<Self>,
        add: AddTorrent<'a>,
        opts: Option<AddTorrentOptions>,
    ) -> BoxFuture<'a, anyhow::Result<AddTorrentResponse>> {
        async move {
            let mut opts = opts.unwrap_or_default();
            let add_res = match add {
                AddTorrent::Url(magnet)
                    if magnet.starts_with("magnet:")
                        || magnet.len() == 40
                        || magnet.len() == 64 =>
                {
                    let magnet = Magnet::parse(&magnet)
                        .context("provided path is not a valid magnet URL")?;
                    let info_hashes = InfoHashes::from_magnet(&magnet)
                        .context("magnet link didn't contain an infohash")?;
                    let mut only_files_from_magnet_so = false;
                    if let Some(so) = magnet.get_select_only() {
                        // Only overwrite opts.only_files if user didn't specify
                        if opts.only_files.is_none() {
                            opts.only_files = Some(so);
                            only_files_from_magnet_so = true;
                        }
                    }

                    // BEP 9 `x.pe`: direct peers for fetching metadata. They are treated exactly
                    // like explicit `initial_peers`: used to resolve the magnet, and dropped by
                    // `make_peer_rx` once the metadata turns out to be private.
                    let magnet_peers =
                        resolve_magnet_peers(magnet.peers, self.peer_dns_resolver.as_ref()).await;
                    if !magnet_peers.is_empty() {
                        let initial_peers = opts.initial_peers.get_or_insert_with(Vec::new);
                        for peer in magnet_peers {
                            if !initial_peers.contains(&peer) {
                                initial_peers.push(peer);
                            }
                        }
                    }

                    let trackers: Vec<url::Url> = magnet
                        .trackers
                        .into_iter()
                        .filter_map(|tracker| url::Url::parse(&tracker).ok())
                        .collect();
                    InternalAddResult {
                        info_hashes,
                        tracker_tiers: vec![trackers.clone()],
                        trackers,
                        metadata: None,
                        name: magnet.name,
                        only_files_from_magnet_so,
                    }
                }
                other => {
                    let torrent = match other {
                        AddTorrent::Url(url)
                            if url.starts_with("http://") || url.starts_with("https://") =>
                        {
                            torrent_from_url(&self.reqwest_client, &url).await?
                        }
                        AddTorrent::Url(url) => {
                            bail!(
                                "unsupported URL {:?}. Supporting magnet:, http:, and https",
                                url
                            )
                        }
                        AddTorrent::TorrentFileBytes(bytes) => {
                            torrent_from_bytes(bytes).context("error decoding torrent")?
                        }
                    };

                    if !opts.list_only && !torrent.private() && !self.get_dht_nodes().is_empty() {
                        let nodes = torrent
                            .top
                            .nodes
                            .iter()
                            .map(|(host, port)| {
                                (String::from_utf8_lossy(host.as_ref()).into_owned(), *port)
                            })
                            .collect::<Vec<_>>();
                        let session = self.clone();
                        self.spawn(
                            debug_span!("metainfo_dht_bootstrap"),
                            "metainfo_dht_bootstrap",
                            async move {
                                let mut requests = FuturesUnordered::new();
                                for (host, port) in nodes {
                                    let session = session.clone();
                                    requests.push(async move {
                                        if let Ok(addresses) =
                                            tokio::net::lookup_host((host.as_str(), port)).await
                                        {
                                            for address in addresses.take(16) {
                                                let _ =
                                                    session.bootstrap_dht_candidate(address).await;
                                            }
                                        }
                                    });
                                }
                                while requests.next().await.is_some() {}
                                Ok(())
                            },
                        );
                    }

                    let parse_tracker = |tracker: &[u8]| {
                        return std::str::from_utf8(tracker)
                            .ok()
                            .and_then(|tracker| url::Url::parse(tracker).ok());
                    };
                    let mut tracker_tiers: Vec<Vec<url::Url>> =
                        if torrent.top.announce_list.iter().flatten().next().is_some() {
                            torrent
                                .top
                                .announce_list
                                .iter()
                                .map(|tier| {
                                    return tier
                                        .iter()
                                        .filter_map(|tracker| parse_tracker(tracker.as_ref()))
                                        .unique()
                                        .collect();
                                })
                                .filter(|tier: &Vec<url::Url>| !tier.is_empty())
                                .collect()
                        } else {
                            torrent
                                .top
                                .announce
                                .as_ref()
                                .and_then(|tracker| parse_tracker(tracker.as_ref()))
                                .map(|tracker| vec![vec![tracker]])
                                .unwrap_or_default()
                        };
                    if let Some(custom_trackers) = opts.trackers.clone() {
                        tracker_tiers.push(
                            custom_trackers
                                .iter()
                                .filter_map(|tracker| url::Url::parse(tracker).ok())
                                .collect(),
                        );
                    }
                    let trackers = tracker_tiers.iter().flatten().cloned().unique().collect();

                    let (metadata, info_hashes) = torrent.into_metadata()?;
                    InternalAddResult {
                        info_hashes,
                        metadata: Some(metadata),
                        trackers,
                        tracker_tiers,
                        name: None,
                        only_files_from_magnet_so: false,
                    }
                }
            };

            self.add_torrent_internal(add_res, opts).await
        }
        .instrument(debug_span!(parent: self.rs(), "add_torrent"))
        .boxed()
    }

    fn get_default_subfolder_for_torrent(
        &self,
        metadata: &TorrentMetadata,
        magnet_name: Option<&str>,
    ) -> anyhow::Result<Option<PathBuf>> {
        let files = metadata
            .file_infos
            .iter()
            .map(|fi| (fi.relative_filename.clone(), fi.len))
            .collect::<Vec<(PathBuf, u64)>>();
        if files.len() < 2 {
            return Ok(None);
        }

        fn check_valid(pb: &Path) -> anyhow::Result<()> {
            if pb.components().any(|x| !matches!(x, Component::Normal(_))) {
                bail!("path traversal in torrent name detected")
            }
            Ok(())
        }

        if let Some(name) = metadata.name.as_deref()
            && !name.is_empty()
        {
            let pb = PathBuf::from(name);
            check_valid(&pb)?;
            return Ok(Some(pb));
        };
        if let Some(name) = magnet_name {
            let pb = PathBuf::from(name);
            check_valid(&pb)?;
            return Ok(Some(pb));
        }
        // Let the subfolder name be the longest filename
        let longest = files
            .iter()
            .max_by_key(|(_, l)| l)
            .unwrap()
            .0
            .file_stem()
            .context("can't determine longest filename")?;
        Ok::<_, anyhow::Error>(Some(PathBuf::from(longest)))
    }

    #[expect(clippy::too_many_lines)]
    async fn add_torrent_internal(
        self: &Arc<Self>,
        add_res: InternalAddResult,
        mut opts: AddTorrentOptions,
    ) -> anyhow::Result<AddTorrentResponse> {
        let InternalAddResult {
            mut info_hashes,
            metadata,
            trackers,
            tracker_tiers,
            name,
            only_files_from_magnet_so,
        } = add_res;
        // The session key of the torrent. It changes (once) if a magnet with only a `btmh`
        // resolves to a hybrid torrent: then the v1 hash becomes the key, see below.
        let mut info_hash = info_hashes.primary();

        let add_lock = {
            let mut locks = self.torrent_add_locks.write();
            locks.retain(|_, lock| lock.strong_count() != 0);
            if let Some(lock) = locks.get(&info_hash).and_then(std::sync::Weak::upgrade) {
                lock
            } else {
                let lock = Arc::new(tokio::sync::Mutex::new(()));
                locks.insert(info_hash, Arc::downgrade(&lock));
                lock
            }
        };
        let _add_guard = add_lock.lock().await;
        if !opts.list_only
            && let Some(handle) = self.find_by_info_hashes(&info_hashes)
        {
            return self
                .already_managed_response(
                    handle,
                    opts.only_files,
                    opts.only_files_regex,
                    only_files_from_magnet_so,
                )
                .await;
        }

        let private = metadata.as_ref().is_some_and(|m| m.private);
        self.tracker_tiers.write().insert(
            info_hash,
            if opts.disable_trackers {
                Vec::new()
            } else {
                tracker_tiers
            },
        );
        if opts.disable_trackers {
            self.disabled_torrent_trackers.write().insert(info_hash);
        } else {
            self.disabled_torrent_trackers.write().remove(&info_hash);
        }
        if private {
            self.private_tracker_peers
                .write()
                .insert(info_hash, HashSet::new());
        }

        let make_peer_rx = || {
            self.make_peer_rx(
                info_hash,
                info_hashes,
                trackers.clone(),
                !opts.paused && !opts.list_only,
                opts.force_tracker_interval,
                opts.initial_peers.clone().unwrap_or_default(),
                private,
            )
        };

        let mut seen_peers = Vec::new();
        // Peers found while resolving a magnet, for a peer stream that has to be made again.
        let mut resolved_peers: Vec<SwarmPeer> = Vec::new();
        let magnet_hashes = info_hashes;

        let (metadata, peer_rx) = {
            match metadata {
                Some(metadata) => (metadata, None),
                None => {
                    let peer_rx = make_peer_rx().context(
                        "no known way to resolve peers (no DHT, no trackers, no initial_peers)",
                    )?;
                    let resolved_magnet = self
                        .resolve_magnet(&info_hashes, peer_rx, &trackers, opts.peer_opts)
                        .await?;
                    info_hashes = resolved_magnet.info_hashes;

                    // Add back seen_peers into the peer stream, as we consumed some peers
                    // while resolving the magnet.
                    seen_peers = resolved_magnet.seen_peers.iter().map(|p| p.addr).collect();
                    let resolved_info_hash = info_hashes.primary();
                    let rekeyed = resolved_info_hash != info_hash;
                    if rekeyed {
                        // A `btmh`-only magnet was resolving under the truncated v2 hash, and
                        // the metadata is a hybrid: the torrent is now keyed by its v1 hash,
                        // same as when its `.torrent` is added. What was keyed by the old hash
                        // moves, and the old swarm's tracker, DHT and LSD streams are dropped:
                        // new ones are started under the new key. The peers seen are kept.
                        debug!(
                            old = ?info_hash,
                            new = ?resolved_info_hash,
                            "magnet resolved to a hybrid torrent, switching to its v1 hash"
                        );
                        self.rekey_unmanaged_torrent(info_hash, resolved_info_hash)
                            .await;
                        info_hash = resolved_info_hash;
                    }
                    // The magnet searched the swarms of the ids it had. If the metadata has
                    // another one (a `btih` magnet of a hybrid torrent: it has the v2 swarm
                    // too), the peer sources are made again for all of them.
                    let new_swarms = info_hashes.protocol_ids() != magnet_hashes.protocol_ids();
                    let peer_rx = if resolved_magnet.metadata.private {
                        drop(resolved_magnet.peer_rx);
                        self.stop_tracker_controls(&info_hash).await;
                        self.private_tracker_peers
                            .write()
                            .insert(info_hash, HashSet::new());
                        None
                    } else if rekeyed || new_swarms {
                        // `make_peer_rx_managed_torrent` starts the new streams.
                        drop(resolved_magnet.peer_rx);
                        self.stop_tracker_controls(&info_hash).await;
                        resolved_peers = resolved_magnet.seen_peers;
                        None
                    } else {
                        Some(
                            merge_streams(
                                resolved_magnet.peer_rx,
                                futures::stream::iter(resolved_magnet.seen_peers),
                            )
                            .boxed(),
                        )
                    };
                    (resolved_magnet.metadata, peer_rx)
                }
            }
        };

        trace!(
            name = ?metadata.name,
            version = ?info_hashes.version(),
            files = metadata.file_infos.len(),
            "Torrent metadata"
        );

        let only_files = match opts.only_files {
            Some(so) if only_files_from_magnet_so => {
                Some(magnet_select_only_to_file_indices(&metadata, so)?)
            }
            other => other,
        };
        let only_files = compute_only_files(
            &metadata.file_infos,
            only_files,
            opts.only_files_regex,
            opts.list_only,
        )?;

        let output_folder = match (opts.output_folder, opts.sub_folder) {
            (None, None) => self.output_folder.join(
                self.get_default_subfolder_for_torrent(&metadata, name.as_deref())?
                    .unwrap_or_default(),
            ),
            (Some(o), None) => PathBuf::from(o),
            (Some(_), Some(_)) => {
                bail!("you can't provide both output_folder and sub_folder")
            }
            (None, Some(s)) => self.output_folder.join(s),
        };

        if opts.list_only {
            return Ok(AddTorrentResponse::ListOnly(ListOnlyResponse {
                info_hash,
                info_hashes,
                metadata: Arc::new(metadata),
                only_files,
                output_folder,
                seen_peers,
            }));
        }

        let storage_factory = opts
            .storage_factory
            .take()
            .or_else(|| self.default_storage_factory.as_ref().map(|f| f.clone_box()))
            .unwrap_or_else(|| FilesystemStorageFactory::default().boxed());

        let id = if let Some(id) = opts.preferred_id {
            id
        } else if let Some(p) = self.persistence.as_ref() {
            p.next_id().await?
        } else {
            self.next_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        };

        let _permit = self.spawner.semaphore().acquire_owned().await?;

        let (managed_torrent, metadata) = {
            let mut g = self.db.write();
            if let Some((id, handle)) = g.torrents.iter().find_map(|(eid, t)| {
                if t.info_hashes().overlaps(&info_hashes) || *eid == id {
                    Some((*eid, t.clone()))
                } else {
                    None
                }
            }) {
                return Ok(AddTorrentResponse::AlreadyManaged(id, handle));
            }

            let span = debug_span!(parent: self.rs(), "torrent", id);
            let peer_opts = self.merge_peer_opts(opts.peer_opts);
            let metadata = Arc::new(metadata);
            let minfo = Arc::new(ManagedTorrentShared {
                id,
                span,
                info_hash,
                info_hashes,
                trackers: trackers.into_iter().collect(),
                spawner: self.spawner.clone(),
                peer_id: self.peer_id,
                storage_factory,
                options: ManagedTorrentOptions {
                    enable_fast: opts.enable_fast,
                    enable_holepunch: opts.enable_holepunch,
                    super_seeding: opts.super_seeding,
                    choke: opts.choke.unwrap_or(self.choke),
                    force_tracker_interval: opts.force_tracker_interval,
                    peer_connect_timeout: peer_opts.connect_timeout,
                    peer_read_write_timeout: peer_opts.read_write_timeout,
                    peer_keep_alive_interval: peer_opts.keep_alive_interval,
                    peer_idle_timeout: peer_opts.idle_timeout,
                    allow_overwrite: opts.overwrite,
                    output_folder,
                    ratelimits: opts.ratelimits,
                    initial_peers: opts.initial_peers.clone().unwrap_or_default(),
                    peer_limit: opts.peer_limit.or(self.peer_limit),
                    #[cfg(feature = "disable-upload")]
                    _disable_upload: self._disable_upload,
                },
                connector: self.connector.clone(),
                session: Arc::downgrade(self),
                magnet_name: name,
                client_name_and_version: self.client_name_and_version.clone(),
            });

            let initializing = Arc::new(TorrentStateInitializing::new(
                minfo.clone(),
                metadata.clone(),
                only_files.clone(),
                self.spawner
                    .block_in_place(|| minfo.storage_factory.create_and_init(&minfo, &metadata))?,
                false,
            ));
            let handle = Arc::new(ManagedTorrent {
                locked: RwLock::new(ManagedTorrentLocked {
                    paused: opts.paused,
                    state: ManagedTorrentState::Initializing(initializing),
                    only_files,
                }),
                state_change_notify: Notify::new(),
                pending_start: Default::default(),
                shared: minfo,
                metadata: ArcSwapOption::new(Some(metadata.clone())),
            });

            g.add_torrent(handle.clone(), id);
            (handle, metadata)
        };

        if let Some(p) = self.persistence.as_ref()
            && let Err(e) = p.store(id, &managed_torrent).await
        {
            self.db.write().torrents.remove(&id);
            return Err(e);
        }

        let _e = managed_torrent.shared.span.clone().entered();

        let peer_rx = peer_rx.or_else(|| {
            return if !opts.paused {
                self.make_peer_rx_managed_torrent(&managed_torrent, true)
            } else {
                None
            };
        });
        let peer_rx = if resolved_peers.is_empty() {
            peer_rx
        } else {
            merge_two_optional_streams(peer_rx, Some(futures::stream::iter(resolved_peers).boxed()))
        };
        managed_torrent
            .start(peer_rx, opts.paused)
            .context("error starting torrent")?;

        if let Some(name) = &metadata.name {
            info!(?name, "added torrent");
        }

        Ok(AddTorrentResponse::Added(id, managed_torrent))
    }

    /// Look a torrent up by its id or by an info hash.
    ///
    /// A 20-byte [`TorrentIdOrHash::Hash`] matches any of the torrent's protocol ids (its v1 hash
    /// or its truncated v2 hash), a [`TorrentIdOrHash::HashV2`] matches the full v2 hash.
    pub fn get(&self, id: TorrentIdOrHash) -> Option<ManagedTorrentHandle> {
        match id {
            TorrentIdOrHash::Id(id) => self.db.read().torrents.get(&id).cloned(),
            TorrentIdOrHash::Hash(id) => self
                .db
                .read()
                .torrents
                .values()
                .find(|t| t.info_hashes().matches(id))
                .cloned(),
            TorrentIdOrHash::HashV2(id) => self
                .db
                .read()
                .torrents
                .values()
                .find(|t| t.info_hashes().matches_v2(id))
                .cloned(),
        }
    }

    /// Find the managed torrent that shares any protocol id with `info_hashes`.
    fn find_by_info_hashes(&self, info_hashes: &InfoHashes) -> Option<ManagedTorrentHandle> {
        return self
            .db
            .read()
            .torrents
            .values()
            .find(|t| t.info_hashes().overlaps(info_hashes))
            .cloned();
    }

    /// The response for adding a torrent that is already in the session: only the file
    /// selection is merged.
    async fn already_managed_response(
        self: &Arc<Self>,
        handle: ManagedTorrentHandle,
        only_files: Option<Vec<usize>>,
        only_files_regex: Option<String>,
        only_files_from_magnet_so: bool,
    ) -> anyhow::Result<AddTorrentResponse> {
        let metadata = handle
            .metadata
            .load_full()
            .context("missing managed metadata")?;
        let only_files = match only_files {
            Some(so) if only_files_from_magnet_so => {
                Some(magnet_select_only_to_file_indices(&metadata, so)?)
            }
            other => other,
        };
        let additional =
            compute_only_files(&metadata.file_infos, only_files, only_files_regex, false)?;
        if let Some(selected) =
            union_file_selection(handle.only_files(), additional, metadata.file_infos.len())
        {
            handle.wait_until_initialized().await?;
            self.update_only_files(&handle, &selected).await?;
        }
        return Ok(AddTorrentResponse::AlreadyManaged(handle.id(), handle));
    }

    pub async fn delete(&self, id: TorrentIdOrHash, delete_files: bool) -> anyhow::Result<()> {
        if let Some(handle) = self.get(id) {
            self.stop_tracker_controls(&handle.info_hash()).await;
        }
        let id = match id {
            TorrentIdOrHash::Id(id) => id,
            hash => self
                .get(hash)
                .map(|handle| handle.id())
                .context("no such torrent in db")?,
        };
        let removed = self
            .db
            .write()
            .torrents
            .remove(&id)
            .with_context(|| format!("torrent with id {id} did not exist"))?;
        self.tracker_tiers.write().remove(&removed.info_hash());
        self.private_tracker_peers
            .write()
            .remove(&removed.info_hash());
        self.disabled_torrent_trackers
            .write()
            .remove(&removed.info_hash());

        if let Err(e) = removed.pause() {
            debug!("error pausing torrent before deletion: {e:#}")
        }

        let metadata = removed.metadata.load_full().expect("TODO");

        let storage = removed
            .with_state_mut(|s| match s.take() {
                ManagedTorrentState::Initializing(p) => p.files.take().ok(),
                ManagedTorrentState::Paused(p) => Some(p.files),
                ManagedTorrentState::Live(l) => l
                    .pause()
                    // inspect_err not available in 1.75
                    .map_err(|e| {
                        warn!(?id, "error pausing torrent: {e:#}");
                        e
                    })
                    .ok()
                    .map(|p| p.files),
                _ => None,
            })
            .map(Ok)
            .unwrap_or_else(|| {
                removed
                    .shared
                    .storage_factory
                    .create(removed.shared(), &metadata)
            });

        if let Some(p) = self.persistence.as_ref() {
            if let Err(e) = p.delete(id).await {
                error!(
                    ?id,
                    "error deleting torrent from persistence database: {e:#}"
                );
            } else {
                debug!(?id, "deleted torrent from persistence database")
            }
        }

        match (storage, delete_files) {
            (Err(e), true) => return Err(e).context("torrent deleted, but could not delete files"),
            (Ok(storage), true) => {
                debug!("will delete files");
                remove_files_and_dirs(&metadata.file_infos, &storage);
                if removed.shared().options.output_folder != self.output_folder
                    && let Err(e) = storage.remove_directory_if_empty(Path::new(""))
                {
                    warn!(
                        ?id,
                        "error removing {:?}: {e:#}",
                        removed.shared().options.output_folder
                    )
                }
            }
            (_, false) => {
                debug!("not deleting files")
            }
        };

        info!(id, "deleted torrent");
        Ok(())
    }

    pub fn make_peer_rx_managed_torrent(
        self: &Arc<Self>,
        t: &Arc<ManagedTorrent>,
        announce: bool,
    ) -> Option<PeerStream> {
        let is_private = t.with_metadata(|m| m.private).unwrap_or(false);
        self.make_peer_rx(
            t.info_hash(),
            t.info_hashes(),
            t.shared().trackers.iter().cloned().collect(),
            announce,
            t.shared().options.force_tracker_interval,
            t.shared().options.initial_peers.clone(),
            is_private,
        )
    }

    // Get a peer stream from DHT, LSD and trackers.
    //
    // `key` is the session key of the torrent (its primary id). Every protocol id of
    // `info_hashes` is a swarm of its own (BEP 52: a hybrid has two), with its own announcers
    // and lookups. Each peer is tagged with the id it was found under. Private torrents use
    // trackers only (BEP 27), under each of their ids.
    #[allow(clippy::too_many_arguments)]
    fn make_peer_rx(
        self: &Arc<Self>,
        key: Id20,
        info_hashes: InfoHashes,
        trackers: Vec<url::Url>,
        announce: bool,
        force_tracker_interval: Option<Duration>,
        initial_peers: Vec<SocketAddr>,
        is_private: bool,
    ) -> Option<PeerStream> {
        let mut tiers = self
            .tracker_tiers
            .read()
            .get(&key)
            .cloned()
            .unwrap_or_else(|| vec![trackers]);
        if self.disable_trackers || self.disabled_torrent_trackers.read().contains(&key) {
            tiers.clear();
        } else if !is_private {
            tiers.push(self.trackers.iter().cloned().collect());
        }

        let mut peer_rx: Option<PeerStream> = None;
        let mut controls = Vec::new();
        for swarm in info_hashes.protocol_ids() {
            let tag = move |addr: SocketAddr| SwarmPeer { addr, swarm };
            let dht_rx: Option<PeerStream> = if is_private {
                None
            } else if let Some(coordinator) = &self.dht_coordinator {
                Some(
                    coordinator
                        .get_peers(swarm, if announce { self.announce_port } else { None })
                        .map(tag)
                        .boxed(),
                )
            } else {
                self.dht.as_ref().map(|dht| {
                    dht.get_peers(swarm, if announce { self.announce_port } else { None })
                        .map(tag)
                        .boxed()
                })
            };

            let lsd_rx: Option<PeerStream> = if is_private {
                None
            } else {
                self.lsd.as_ref().map(|lsd| {
                    lsd.announce(swarm, if announce { self.announce_port } else { None })
                        .map(tag)
                        .boxed()
                })
            };

            let tracker_rx = self
                .make_tracker_rx(
                    key,
                    swarm,
                    tiers.clone(),
                    force_tracker_interval,
                    is_private,
                )
                .map(|(rx, control)| {
                    controls.push(control);
                    return rx;
                });

            peer_rx = merge_two_optional_streams(
                merge_two_optional_streams(peer_rx, merge_two_optional_streams(dht_rx, tracker_rx)),
                lsd_rx,
            );
        }
        if !controls.is_empty() {
            self.tracker_controls.write().insert(key, controls);
        }

        let initial_peers_rx: Option<PeerStream> = if is_private || initial_peers.is_empty() {
            None
        } else {
            // Peers we were given are not from a swarm: they are dialled like the peers of the
            // primary id (a hybrid offers its upgrade to them).
            Some(
                futures::stream::iter(initial_peers)
                    .map(move |addr| SwarmPeer { addr, swarm: key })
                    .boxed(),
            )
        };
        return merge_two_optional_streams(peer_rx, initial_peers_rx);
    }

    /// The announcer of the torrent `key` under the protocol id `swarm`, and its peers.
    fn make_tracker_rx(
        self: &Arc<Self>,
        key: Id20,
        swarm: Id20,
        tiers: Vec<Vec<url::Url>>,
        force_tracker_interval: Option<Duration>,
        is_private: bool,
    ) -> Option<(PeerStream, TrackerControl)> {
        // The stats are the torrent's, the same under every id.
        let tracker_rx_stats = PeerRxTorrentInfo {
            info_hash: key,
            session: Arc::downgrade(self),
        };
        let (messages, control) = TrackerComms::start_managed_with_client(
            swarm,
            self.peer_id,
            TrackerSet::new(
                tiers,
                if is_private {
                    TrackerPolicy::Private
                } else {
                    TrackerPolicy::Public
                },
            ),
            Box::new(tracker_rx_stats),
            force_tracker_interval,
            self.announce_port()
                .or_else(|| self.listen_addr.map(|address| address.port()))
                .unwrap_or(4240),
            self.tracker_client.clone(),
        )?;
        let session = Arc::downgrade(self);
        let peers = messages
            .filter_map(move |message| {
                let session = session.clone();
                async move {
                    let session = session.upgrade()?;
                    match message {
                        TrackerMessage::ExternalIp(observation) => {
                            let mut observations = session.tracker_external_addresses.write();
                            observations.retain(|previous| {
                                previous.info_hash != observation.info_hash
                                    || previous.tracker != observation.tracker
                                    || previous.source != observation.source
                            });
                            if observations.len() >= 1024 {
                                observations.remove(0);
                            }
                            observations.push(observation);
                            drop(observations);
                            session.local_addresses.invalidate();
                            return None;
                        }
                        TrackerMessage::TrackerChanged(_) => {
                            if is_private {
                                // A hybrid's two announcers are independent: one switching
                                // trackers also drops what the other found, which it finds
                                // again on its next announce.
                                session
                                    .private_tracker_peers
                                    .write()
                                    .insert(key, HashSet::new());
                                if let Some(handle) = session.get(TorrentIdOrHash::Hash(key))
                                    && let Some(live) = handle.live()
                                {
                                    live.retire_private_tracker_peers();
                                }
                            }
                            return None;
                        }
                        TrackerMessage::Peer(peer) => {
                            if is_private {
                                session
                                    .private_tracker_peers
                                    .write()
                                    .entry(key)
                                    .or_default()
                                    .insert(peer);
                            }
                            return Some(SwarmPeer { addr: peer, swarm });
                        }
                    }
                }
            })
            .boxed();
        return Some((peers, control));
    }

    async fn try_update_persistence_metadata(&self, handle: &ManagedTorrentHandle) {
        if let Some(p) = self.persistence.as_ref()
            && let Err(e) = p.update_metadata(handle.id(), handle).await
        {
            warn!(storage=?p, error=?e, "error updating metadata")
        }
    }

    /// The torrent's `.torrent` bytes changed (it fetched its missing piece layers): persist
    /// them, so that a restart does not need to fetch them again. Storing a torrent again
    /// replaces its bytes.
    pub(crate) async fn persist_updated_torrent_bytes(&self, handle: &ManagedTorrentHandle) {
        if let Some(p) = self.persistence.as_ref()
            && let Err(e) = p.store(handle.id(), handle).await
        {
            warn!(storage=?p, error=?e, "error updating the torrent file");
        }
    }

    pub async fn pause(&self, handle: &ManagedTorrentHandle) -> anyhow::Result<()> {
        self.stop_tracker_controls(&handle.info_hash()).await;
        handle.pause()?;
        self.try_update_persistence_metadata(handle).await;
        Ok(())
    }

    pub async fn unpause(self: &Arc<Self>, handle: &ManagedTorrentHandle) -> anyhow::Result<()> {
        if handle.live().is_some() {
            bail!("torrent is already live");
        }
        let peer_rx = self.make_peer_rx_managed_torrent(handle, true);
        handle.start(peer_rx, false)?;
        self.try_update_persistence_metadata(handle).await;
        Ok(())
    }

    pub async fn update_only_files(
        self: &Arc<Self>,
        handle: &ManagedTorrentHandle,
        only_files: &HashSet<usize>,
    ) -> anyhow::Result<()> {
        handle.update_only_files(only_files)?;
        self.try_update_persistence_metadata(handle).await;
        Ok(())
    }

    pub fn listen_addr(&self) -> Option<SocketAddr> {
        self.listen_addr
    }

    pub async fn scrape_tracker(
        &self,
        tracker: &url::Url,
        hashes: &[Id20],
    ) -> anyhow::Result<ScrapeResponse> {
        anyhow::ensure!(!self.disable_trackers, "tracker communication disabled");
        return self.tracker_client.scrape(tracker, hashes).await;
    }

    /// Records the address `reporter` claims to see us as (BEP 10 `yourip`).
    pub(crate) fn record_yourip(&self, reporter: IpAddr, reported: IpAddr) {
        self.local_addresses
            .record_yourip(reporter, reported, Instant::now());
    }

    /// The local address a peer at `remote` sees us as, for BEP 40 priority.
    /// See `local_address` for the precedence. Cached briefly per family and
    /// remote scope.
    pub(crate) fn local_address_seen_by(&self, remote: IpAddr) -> Option<IpAddr> {
        return self
            .local_addresses
            .resolve(remote, Instant::now(), || LocalAddressSources {
                routed: self.connector.routed_local_ip(remote),
                tracker: self
                    .tracker_external_addresses
                    .read()
                    .iter()
                    .map(|observation| observation.address)
                    .collect(),
                dht: self
                    .get_dht_nodes()
                    .iter()
                    .filter_map(|node| node.observed_external_address())
                    .collect(),
                listen: self.listen_addr.map(|address| address.ip()),
            });
    }

    pub fn tracker_external_addresses(&self) -> Vec<TrackerExternalAddress> {
        return self.tracker_external_addresses.read().clone();
    }

    pub fn announce_port(&self) -> Option<u16> {
        self.announce_port
    }

    pub(crate) fn private_peer_allowed(&self, info_hash: Id20, peer: SocketAddr) -> bool {
        return self
            .private_tracker_peers
            .read()
            .get(&info_hash)
            .is_none_or(|peers| peers.contains(&peer));
    }

    /// Move the per-torrent state a magnet being resolved has under `old` to `new`, and stop
    /// its tracker announcer (the next one is made for `new`).
    async fn rekey_unmanaged_torrent(&self, old: Id20, new: Id20) {
        let tiers = self.tracker_tiers.write().remove(&old);
        if let Some(tiers) = tiers {
            self.tracker_tiers.write().insert(new, tiers);
        }
        let trackers_disabled = self.disabled_torrent_trackers.write().remove(&old);
        if trackers_disabled {
            self.disabled_torrent_trackers.write().insert(new);
        }
        self.private_tracker_peers.write().remove(&old);
        self.stop_tracker_controls(&old).await;
    }

    /// Stop the announcers of the torrent with the session key `key`, with the `stopped` event
    /// on each (a hybrid announces under both of its ids), and wait for them.
    async fn stop_tracker_controls(&self, key: &Id20) {
        let controls = self.tracker_controls.write().remove(key);
        if let Some(controls) = controls {
            futures::future::join_all(controls.iter().map(TrackerControl::stop)).await;
        }
    }

    async fn resolve_magnet(
        self: &Arc<Self>,
        expected: &InfoHashes,
        peer_rx: PeerStream,
        trackers: &[url::Url],
        peer_opts: Option<PeerConnectionOptions>,
    ) -> anyhow::Result<ResolveMagnetResult> {
        // Metadata is fetched by the primary id of the magnet, and checked against every hash
        // it has: the v1 hash (btih) and/or the v2 one (btmh).
        match read_metainfo_from_peer_receiver(
            self.peer_id,
            *expected,
            Default::default(),
            peer_rx,
            Some(self.merge_peer_opts(peer_opts)),
            self.connector.clone(),
            self.client_name_and_version.clone(),
        )
        .await
        {
            ReadMetainfoResult::Found {
                info_bytes,
                info_hashes,
                rx,
                seen,
            } => {
                trace!(?info_hashes, "received metadata");
                let metadata = metadata_from_info_bytes(&info_bytes, &info_hashes, trackers)?;
                Ok(ResolveMagnetResult {
                    info_hashes,
                    metadata,
                    peer_rx: rx,
                    seen_peers: {
                        let seen = seen
                            .into_iter()
                            .map(|(addr, swarm)| SwarmPeer { addr, swarm })
                            .collect_vec();
                        for peer in &seen {
                            trace!(?peer, "seen")
                        }
                        seen
                    },
                })
            }
            ReadMetainfoResult::ChannelClosed { .. } => {
                bail!("input address stream exhausted, no way to discover torrent metainfo")
            }
        }
    }

    pub async fn create_and_serve_torrent(
        self: &Arc<Self>,
        path: &Path,
        opts: CreateTorrentOptions<'_>,
    ) -> Result<(CreateTorrentResult, ManagedTorrentHandle), ApiError> {
        if !path.exists() {
            return Err(ApiError::from((
                StatusCode::BAD_REQUEST,
                "path doesn't exist",
            )));
        }

        let torrent = create_torrent(path, opts, &self.spawner)
            .await
            .with_status(StatusCode::BAD_REQUEST)?;

        let bytes = torrent.as_bytes()?;

        let handle = self
            .add_torrent(
                AddTorrent::TorrentFileBytes(bytes.clone()),
                Some(AddTorrentOptions {
                    paused: false,
                    overwrite: true,
                    output_folder: Some(
                        torrent
                            .output_folder
                            .to_str()
                            .context("invalid utf-8")?
                            .to_owned(),
                    ),
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .context("error adding to session")?;

        Ok((torrent, handle))
    }
}

/// The metadata of a torrent that was fetched for a magnet link (BEP 9): just the info dict,
/// already verified against the magnet. The info dict decides what the torrent is (`info_hashes`
/// is the identity it has):
///
/// - v1 fields only: a v1 torrent.
/// - v1 fields and `meta version` 2: a hybrid. Its v2 half has to hold up as well, and agree
///   with the v1 half.
/// - `meta version` 2 only: a v2-only torrent.
///
/// The piece layers of the v2 kinds are not in the info dict, they are fetched from peers (BEP 52
/// hash requests).
fn metadata_from_info_bytes(
    info_bytes: &ByteBufOwned,
    info_hashes: &InfoHashes,
    trackers: &[url::Url],
) -> anyhow::Result<TorrentMetadata> {
    let torrent_bytes = torrent_file_from_info_bytes(info_bytes.as_ref(), trackers)?;
    let (v1, v2) = match (info_hashes.v1(), info_hashes.v2()) {
        (Some(_), v2) => {
            let borrowed =
                bencode::from_bytes::<TorrentMetaV1Info<ByteBuf<'_>>>(info_bytes.as_ref())
                    .map_err(|e| e.into_kind())
                    .context("error deserializing the fetched info dict")?;
            let info: TorrentMetaV1Info<ByteBufOwned> =
                borrowed.clone_to_owned(Some(&info_bytes.0));
            let v2 = if v2.is_some() {
                Some(
                    validate_hybrid_info(info_bytes.as_ref(), &info)
                        .map_err(anyhow::Error::new)
                        .context("fetched metadata is an invalid BitTorrent v2 hybrid")?,
                )
            } else {
                None
            };
            (Some(info.validate()?), v2)
        }
        (None, Some(_)) => {
            let v2 = validate_v2_info(info_bytes.as_ref(), None)
                .map_err(anyhow::Error::new)
                .context("fetched metadata is an invalid BitTorrent v2 info dict")?;
            (None, Some(v2))
        }
        (None, None) => bail!("fetched metadata has no identity"),
    };
    return TorrentMetadata::new(v1, v2, torrent_bytes, info_bytes.0.clone());
}

pub(crate) struct ResolveMagnetResult {
    pub info_hashes: InfoHashes,
    pub metadata: TorrentMetadata,
    pub peer_rx: PeerStream,
    pub seen_peers: Vec<SwarmPeer>,
}

/// Overall budget for resolving the hostnames of a magnet's `x.pe` peers.
const MAGNET_PEER_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
/// Addresses kept per resolved `x.pe` hostname.
const MAGNET_PEER_ADDRS_PER_HOST: usize = 4;

/// Turn `x.pe` peers into socket addresses: IP literals as is, hostnames through the
/// resolver (or the OS resolver when None), all hostnames concurrently within
/// [`MAGNET_PEER_RESOLVE_TIMEOUT`]. Failures and timeouts drop the peer.
async fn resolve_magnet_peers(
    peers: Vec<MagnetPeer>,
    resolver: Option<&TrackerDnsResolver>,
) -> Vec<SocketAddr> {
    let deadline = tokio::time::Instant::now() + MAGNET_PEER_RESOLVE_TIMEOUT;
    let mut addrs = Vec::new();
    let mut lookups = Vec::new();
    for peer in peers {
        match peer {
            MagnetPeer::Addr(addr) => addrs.push(addr),
            MagnetPeer::Host(host, port) => lookups.push(async move {
                let lookup = async {
                    let result: anyhow::Result<Vec<SocketAddr>> = match resolver {
                        Some(resolver) => resolver.resolve(&host, port).await,
                        None => tokio::net::lookup_host((host.as_str(), port))
                            .await
                            .map(|addrs| addrs.collect())
                            .map_err(Into::into),
                    };
                    return result;
                };
                return match tokio::time::timeout_at(deadline, lookup).await {
                    Ok(Ok(resolved)) => resolved,
                    Ok(Err(e)) => {
                        debug!(host, "error resolving magnet x.pe peer: {e:#}");
                        Vec::new()
                    }
                    Err(_) => {
                        debug!(host, "timed out resolving magnet x.pe peer");
                        Vec::new()
                    }
                };
            }),
        }
    }
    if lookups.is_empty() {
        return addrs;
    }
    for host_addrs in futures::future::join_all(lookups).await {
        for addr in host_addrs.into_iter().take(MAGNET_PEER_ADDRS_PER_HOST) {
            if !addrs.contains(&addr) {
                addrs.push(addr);
            }
        }
    }
    return addrs;
}

fn remove_files_and_dirs(infos: &FileInfos, files: &dyn TorrentStorage) {
    let mut all_dirs = HashSet::new();
    for (id, fi) in infos.iter().enumerate() {
        if fi.attrs.padding {
            continue;
        }
        let mut fname = &*fi.relative_filename;
        if fi.attrs.symlink {
            // Remove the link itself, never its target (BEP 47).
            if let Err(e) = files.remove_symlink(id, fname) {
                warn!(?fi.relative_filename, error=?e, "could not delete symlink");
            } else {
                debug!(?fi.relative_filename, "deleted the symlink")
            }
        } else if let Err(e) = files.remove_file(id, fname) {
            warn!(?fi.relative_filename, error=?e, "could not delete file");
        } else {
            debug!(?fi.relative_filename, "deleted the file")
        }
        while let Some(parent) = fname.parent() {
            if parent != Path::new("") {
                all_dirs.insert(parent);
            }
            fname = parent;
        }
    }

    let all_dirs = {
        let mut v = all_dirs.into_iter().collect::<Vec<_>>();
        v.sort_unstable_by_key(|p| std::cmp::Reverse(p.as_os_str().len()));
        v
    };
    for dir in all_dirs {
        if let Err(e) = files.remove_directory_if_empty(dir) {
            warn!("error removing {dir:?}: {e:#}");
        } else {
            debug!("removed {dir:?}")
        }
    }
}

// Ad adapter for converting stats into the format that tracker_comms accepts.
struct PeerRxTorrentInfo {
    info_hash: Id20,
    session: std::sync::Weak<Session>,
}

impl tracker_comms::TorrentStatsProvider for PeerRxTorrentInfo {
    fn is_partial_seed(&self) -> bool {
        return self
            .session
            .upgrade()
            .and_then(|session| session.get(TorrentIdOrHash::Hash(self.info_hash)))
            .and_then(|handle| handle.live())
            .is_some_and(|live| live.is_partial_seed());
    }

    fn downloaded_in_session(&self) -> bool {
        return self
            .session
            .upgrade()
            .and_then(|session| session.get(TorrentIdOrHash::Hash(self.info_hash)))
            .and_then(|handle| handle.stats().live)
            .is_some_and(|live| live.snapshot.downloaded_and_checked_bytes > 0);
    }

    fn get(&self) -> tracker_comms::TrackerCommsStats {
        let Some(session) = self.session.upgrade() else {
            return Default::default();
        };
        let mt = session.with_torrents(|torrents| {
            for (_, mt) in torrents {
                if mt.info_hash() == self.info_hash {
                    return Some(mt.clone());
                }
            }
            None
        });
        let mt = match mt {
            Some(mt) => mt,
            None => {
                trace!(info_hash=?self.info_hash, "can't find torrent in the session, using default stats");
                return Default::default();
            }
        };
        let stats = mt.stats();

        use crate::torrent_state::stats::TorrentStatsState as TS;
        use tracker_comms::TrackerCommsStatsState as S;

        let total_bytes = mt
            .metadata
            .load()
            .as_ref()
            .map(|metadata| metadata.lengths().total_length())
            .unwrap_or(stats.total_bytes);
        let downloaded_bytes = mt
            .with_chunk_tracker(|chunks| chunks.get_hns().have_bytes)
            .unwrap_or(stats.progress_bytes);
        tracker_comms::TrackerCommsStats {
            downloaded_bytes,
            total_bytes,
            uploaded_bytes: stats.uploaded_bytes,
            torrent_state: match stats.state {
                TS::Initializing => S::Initializing,
                TS::Live => S::Live,
                TS::Paused => S::Paused,
                TS::Error => S::None,
            },
        }
    }
}

#[cfg(test)]
mod listener_tests;

#[cfg(test)]
mod tests {
    use buffers::ByteBuf;
    use itertools::Itertools;
    use librqbit_core::torrent_metainfo::{TorrentMetaV1, torrent_from_bytes};

    use super::torrent_file_from_info_bytes;

    #[test]
    fn duplicate_file_selection_is_a_union() {
        let actual = super::union_file_selection(Some(vec![2, 0]), Some(vec![1, 2]), 4).unwrap();
        assert_eq!(actual, [0, 1, 2].into_iter().collect());
        let empty = super::union_file_selection(Some(Vec::new()), Some(Vec::new()), 4).unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn whole_torrent_selection_never_shrinks() {
        assert!(super::union_file_selection(None, Some(vec![2]), 4).is_none());
        let actual = super::union_file_selection(Some(vec![2]), None, 4).unwrap();
        assert_eq!(actual, [0, 1, 2, 3].into_iter().collect());
    }

    #[test]
    fn test_torrent_file_from_info_and_bytes() {
        fn get_trackers(info: &TorrentMetaV1<ByteBuf>) -> Vec<url::Url> {
            info.iter_announce()
                .filter_map(|t| std::str::from_utf8(t.as_ref()).ok().map(|t| t.to_owned()))
                .filter_map(|t| t.parse().ok())
                .collect_vec()
        }

        let orig_full_torrent =
            include_bytes!("../resources/ubuntu-21.04-desktop-amd64.iso.torrent");
        let parsed = torrent_from_bytes(&orig_full_torrent[..]).unwrap();
        let parsed_trackers = get_trackers(&parsed);

        let generated_torrent =
            torrent_file_from_info_bytes(parsed.info.raw_bytes.as_ref(), &parsed_trackers).unwrap();
        let generated_parsed = torrent_from_bytes(generated_torrent.as_ref()).unwrap();
        assert_eq!(parsed.info_hash, generated_parsed.info_hash);
        assert_eq!(parsed.info, generated_parsed.info);
        assert_eq!(parsed_trackers, get_trackers(&generated_parsed));
    }
}
