#![allow(clippy::needless_return)]

mod add;
mod construct;
pub(crate) mod delete;
mod dht_nodes;
mod listener;
mod magnet;
mod options;
mod peers;
mod register;
pub(crate) mod torrent_file;
pub(crate) mod web_seed_http;

#[cfg(test)]
mod listener_tests;
#[cfg(test)]
mod policy_tests;
#[cfg(test)]
mod torrent_download_tests;

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, atomic::AtomicUsize},
};

use crate::{
    api::TorrentIdOrHash,
    bitv_factory::BitVFactory,
    ip_ranges::IpRanges,
    limits::Limits,
    local_address::LocalAddressTracker,
    peer_connection::PeerConnectionOptions,
    session_persistence::SessionPersistenceStore,
    session_stats::SessionStats,
    spawn_utils::BlockingSpawner,
    storage::BoxStorageFactory,
    stream_connect::StreamConnector,
    torrent_state::{ManagedTorrentHandle, live::choker::ChokeConfig},
};
use anyhow::bail;
use dht::{Dht, DhtCoordinator, Id20};
use futures::future::BoxFuture;
use librqbit_core::spawn_utils::spawn_with_cancel;
use librqbit_lsd::LocalServiceDiscovery;
use parking_lot::RwLock;
use tokio_util::{
    sync::{CancellationToken, DropGuard},
    task::TaskTracker,
};
use tracing::{Instrument, debug};
use tracker_comms::{
    ScrapeResponse, TrackerClient, TrackerControl, TrackerDnsResolver, TrackerExternalAddress,
};

pub(crate) use listener::CheckedIncomingConnection;
pub use options::{
    AddTorrent, AddTorrentOptions, AddTorrentResponse, DhtSessionConfig, ListOnlyResponse,
    SUPPORTED_SCHEMES, SessionOptions, SessionPersistenceConfig,
};
#[cfg(test)]
pub(crate) use torrent_file::torrent_from_bytes;
pub(crate) use web_seed_http::WebSeedHttp;

pub type TorrentId = usize;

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
    /// Fetches `.torrent` files that a URL names, under the address policy of `for_fetch`.
    torrent_http: crate::policy_http::PolicyHttp,
    web_seed_http: WebSeedHttp,
    web_seed_options: crate::WebSeedOptions,
    tracker_client: TrackerClient,
    tracker_external_addresses: RwLock<Vec<TrackerExternalAddress>>,
    local_addresses: LocalAddressTracker,
    disable_trackers: bool,

    // Lifecycle management
    cancellation_token: CancellationToken,
    _cancellation_token_drop_guard: DropGuard,
    /// Work that must run to the end even when the session is stopped, such as writing
    /// persistent state: unlike the tasks `spawn` starts, the cancellation token does not drop
    /// it, and `stop` waits for it.
    must_finish: TaskTracker,
    /// The persisted torrents that are being restored from a magnet link, which waits for peers
    /// to send the metadata: that takes as long as it takes, and does not hold up the start.
    /// Dropped when the session stops.
    restoring: TaskTracker,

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
            encryption: other.encryption.or(self.peer_opts.encryption),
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

    /// Spawn a task that the session's cancellation does not drop: `stop` waits for it.
    ///
    /// For work that would leave things half done if it were cut short, like saving state.
    #[track_caller]
    pub(crate) fn spawn_must_finish(
        &self,
        span: tracing::Span,
        name: impl Into<Cow<'static, str>>,
        fut: impl std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
    ) {
        let name = name.into();
        self.must_finish.spawn(
            async move {
                if let Err(e) = fut.await {
                    tracing::error!("{name} finished with error: {e:#}");
                }
            }
            .instrument(span),
        );
    }

    /// The HTTP client for web seeds, which checks every URL it goes to against the address
    /// policy ([`SessionOptions::allow_local_web_seeds`]): see `WebSeedHttp::send_range`.
    pub(crate) fn web_seed_http(&self) -> &WebSeedHttp {
        &self.web_seed_http
    }

    /// The timeouts, backoff and limits for web seeds.
    pub(crate) fn web_seed_options(&self) -> &crate::WebSeedOptions {
        &self.web_seed_options
    }

    pub(crate) fn rs(&self) -> Option<tracing::Id> {
        self.root_span.as_ref().and_then(|s| s.id())
    }

    /// Stop the session and all managed tasks.
    ///
    /// Returns once the work that must not be cut short, such as writing persistent state, has
    /// finished.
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
        // The torrents stop running, and what is stored about them stays what the user asked for:
        // a writer of the persistence store that is still running sees them paused.
        for torrent in torrents {
            if let Err(e) = torrent.pause_for_shutdown() {
                debug!("error pausing torrent: {e:#}");
            }
        }
        self.cancellation_token.cancel();
        self.must_finish.close();
        self.must_finish.wait().await;
    }

    /// Waits until every persisted torrent that was restored from a magnet link has been added
    /// or, if that failed, listed in the error state.
    ///
    /// The session starts without waiting for them: a magnet is added once its metadata is
    /// found, which may take long, or never. Returns at once if there are none.
    pub async fn wait_for_restore(&self) {
        self.restoring.wait().await;
    }

    /// Run a callback given the currently managed torrents.
    pub fn with_torrents<R>(
        &self,
        callback: impl Fn(&mut dyn Iterator<Item = (TorrentId, &ManagedTorrentHandle)>) -> R,
    ) -> R {
        callback(&mut self.db.read().torrents.iter().map(|(id, t)| (*id, t)))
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

    async fn try_update_persistence_metadata(&self, handle: &ManagedTorrentHandle) {
        if let Some(p) = self.persistence.as_ref()
            && let Err(e) = p.update_metadata(handle.id(), handle).await
        {
            tracing::warn!(storage=?p, error=?e, "error updating metadata")
        }
    }

    /// The web seeds of the torrent changed: store the list that it has now.
    pub(crate) async fn try_update_persistence_web_seeds(&self, handle: &ManagedTorrentHandle) {
        if let Some(p) = self.persistence.as_ref()
            && let Err(e) = p.update_web_seeds(handle.id(), handle).await
        {
            tracing::warn!(storage=?p, error=?e, "error updating the web seeds")
        }
    }

    /// The torrent's `.torrent` bytes changed (it fetched its missing piece layers): persist
    /// them, so that a restart does not need to fetch them again. Storing a torrent again
    /// replaces its bytes.
    pub(crate) async fn persist_updated_torrent_bytes(&self, handle: &ManagedTorrentHandle) {
        if let Some(p) = self.persistence.as_ref()
            && let Err(e) = p.store(handle.id(), handle).await
        {
            tracing::warn!(storage=?p, error=?e, "error updating the torrent file");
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

    pub fn announce_port(&self) -> Option<u16> {
        self.announce_port
    }
}
