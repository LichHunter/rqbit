use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, atomic::AtomicUsize},
};

use anyhow::{Context, bail};
use dht::{Dht, DhtBuilder, DhtConfig, DhtCoordinator, PersistentDht, dht_listen_addr};
use futures::{FutureExt, StreamExt, future::BoxFuture, stream::FuturesUnordered};
use librqbit_core::{crate_version, peer_id::generate_azereus_style};
use librqbit_lsd::{LocalServiceDiscovery, LocalServiceDiscoveryOptions};
use librqbit_utp::BindDevice;
use parking_lot::RwLock;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tracing::{Instrument, debug_span, error, info, warn};
use tracker_comms::{TrackerClient, TrackerDnsResolver, TrackerRoute, UdpTrackerClient};

use super::web_seed_http::{WebSeedHttp, proxy_hosts};
use super::{Session, SessionOptions, SessionPersistenceConfig, TorrentId};
use crate::{
    bitv_factory::{BitVFactory, NonPersistentBitVFactory},
    ip_ranges::IpRanges,
    limits::Limits,
    listen::ListenResult,
    local_address::LocalAddressTracker,
    policy_http::PolicyHttp,
    session_persistence::{
        SerializedTorrent, SessionPersistenceStore, json::JsonSessionPersistenceStore,
    },
    session_stats::SessionStats,
    spawn_utils::BlockingSpawner,
    stream_connect::{SocksProxyConfig, StreamConnector, StreamConnectorArgs},
    tracker_gate::{TrackerGate, udp_address_filter},
    url_policy::AddressPolicy,
};

const DEFAULT_BLOCKING_THREADS_IF_NOT_SET: usize = 8;

/// The sockets and DHT instances the session runs on.
struct Network {
    bind_device: Option<BindDevice>,
    listen: Option<ListenResult>,
    dht_coordinator: Option<Arc<DhtCoordinator>>,
    dht: Option<Dht>,
}

async fn start_network(
    opts: &mut SessionOptions,
    token: &CancellationToken,
) -> anyhow::Result<Network> {
    let bind_device = match opts.bind_device_name.as_ref() {
        Some(name) => Some(
            BindDevice::new_from_name(name)
                .with_context(|| format!("error creating bind device {name}"))?,
        ),
        None => None,
    };
    let listen = start_listeners(opts, token, bind_device.as_ref()).await?;
    let dht_coordinator = start_dht_coordinator(opts, token, bind_device.as_ref()).await?;
    let dht = if dht_coordinator.is_some() {
        None
    } else {
        start_dht(opts, token, bind_device.as_ref()).await?
    };
    Ok(Network {
        bind_device,
        listen,
        dht_coordinator,
        dht,
    })
}

async fn start_listeners(
    opts: &mut SessionOptions,
    token: &CancellationToken,
    bind_device: Option<&BindDevice>,
) -> anyhow::Result<Option<ListenResult>> {
    let Some(listen_opts) = opts.listen.take() else {
        return Ok(None);
    };
    let listen_result = listen_opts
        .start(
            opts.root_span.as_ref().and_then(|s| s.id()),
            token.child_token(),
            bind_device,
        )
        .await
        .context("error starting listeners")?;
    Ok(Some(listen_result))
}

async fn start_dht_coordinator(
    opts: &mut SessionOptions,
    token: &CancellationToken,
    bind_device: Option<&BindDevice>,
) -> anyhow::Result<Option<Arc<DhtCoordinator>>> {
    let Some(nodes) = opts.dht_nodes.take() else {
        return Ok(None);
    };
    if opts.ipv4_only && nodes.iter().any(|node| node.listen_addr.is_ipv6()) {
        bail!("IPv6 DHT sources are disabled by IPv4-only policy");
    }
    let coordinator = DhtCoordinator::new(nodes, bind_device.cloned(), token.child_token()).await?;
    Ok(Some(coordinator))
}

async fn start_dht(
    opts: &mut SessionOptions,
    token: &CancellationToken,
    bind_device: Option<&BindDevice>,
) -> anyhow::Result<Option<Dht>> {
    let Some(dht_config) = opts.dht.take() else {
        return Ok(None);
    };
    let dht = if let Some(persistence_config) = dht_config.persistence {
        PersistentDht::create(
            persistence_config,
            dht_config.port,
            opts.ipv4_only,
            dht_config.bootstrap_addrs,
            Some(token.clone()),
            bind_device,
        )
        .await
        .context("error initializing persistent DHT")?
    } else {
        let listen_addr = dht_listen_addr(dht_config.port, None, opts.ipv4_only);
        DhtBuilder::with_config(DhtConfig {
            bootstrap_addrs: dht_config.bootstrap_addrs,
            cancellation_token: Some(token.child_token()),
            bind_device,
            listen_addr: Some(listen_addr),
            ..Default::default()
        })
        .await
        .context("error initializing DHT")?
    };
    Ok(Some(dht))
}

/// Replaces the persistence store of a session with one built from it (a test's).
pub(crate) type StoreWrapper =
    Box<dyn FnOnce(Arc<dyn SessionPersistenceStore>) -> Arc<dyn SessionPersistenceStore> + Send>;

async fn persistence_factory(
    opts: &SessionOptions,
    spawner: BlockingSpawner,
    must_finish: TaskTracker,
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
                JsonSessionPersistenceStore::new(folder, spawner, must_finish)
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

fn parse_proxy_config(proxy_url: Option<&String>) -> anyhow::Result<Option<SocksProxyConfig>> {
    match proxy_url {
        Some(pu) => {
            Ok(Some(SocksProxyConfig::parse(pu).with_context(|| {
                format!("error parsing proxy url {pu}")
            })?))
        }
        None => Ok(None),
    }
}

/// Builds the HTTP clients that talk to trackers: the default one, and one per source address.
struct HttpClientFactory {
    proxy_url: Option<String>,
    #[cfg(not(windows))]
    bind_device_name: Option<String>,
    resolver: TrackerDnsResolver,
    user_agent: String,
    allow_local_web_seeds: bool,
}

impl HttpClientFactory {
    fn new(
        opts: &SessionOptions,
        bind_device: Option<&BindDevice>,
        user_agent: &str,
    ) -> anyhow::Result<Self> {
        let resolver = match opts.tracker_dns_resolver.clone() {
            Some(resolver) => resolver,
            None => TrackerDnsResolver::system(bind_device.cloned(), opts.ipv4_only)?,
        };
        Ok(Self {
            proxy_url: opts.connect.as_ref().and_then(|s| s.proxy_url.clone()),
            #[cfg(not(windows))]
            bind_device_name: opts.bind_device_name.clone(),
            resolver,
            user_agent: user_agent.to_owned(),
            allow_local_web_seeds: opts.allow_local_web_seeds,
        })
    }

    /// The resolver for hostnames in magnet `x.pe`. A configured resolver always wins; a bind
    /// device also forces ours so lookups stay on the VPN device rather than going through the
    /// OS resolver.
    fn peer_dns_resolver(
        &self,
        opts: &SessionOptions,
        bind_device: Option<&BindDevice>,
    ) -> Option<TrackerDnsResolver> {
        (opts.tracker_dns_resolver.is_some() || bind_device.is_some())
            .then(|| self.resolver.clone())
    }

    fn build(&self, source: Option<IpAddr>) -> anyhow::Result<reqwest::Client> {
        self.builder(source)?
            .build()
            .context("error building HTTP(S) client")
    }

    /// The client for web seeds (BEP 19): the same proxy, device and resolver as the others,
    /// under the address policy (`allow_local_web_seeds`) and the redirect rules of
    /// [`crate::url_policy`].
    fn build_web_seed_http(&self) -> anyhow::Result<WebSeedHttp> {
        WebSeedHttp::build(
            || self.builder_without_resolver(None),
            Arc::new(self.resolver.clone()),
            proxy_hosts(self.proxy_url.as_deref(), |name| std::env::var(name).ok()),
            AddressPolicy::new(self.allow_local_web_seeds),
        )
        .context("error building the web seed HTTP(S) client")
    }

    /// A client under `policy` (trackers, `.torrent` URLs), bound to `source` if given: the
    /// same proxy, device and resolver as the others.
    fn build_policy_http(
        &self,
        source: Option<IpAddr>,
        policy: AddressPolicy,
    ) -> anyhow::Result<PolicyHttp> {
        PolicyHttp::build(
            &mut || self.builder_without_resolver(source),
            Arc::new(self.resolver.clone()),
            proxy_hosts(self.proxy_url.as_deref(), |name| std::env::var(name).ok()),
            policy,
        )
        .context("error building the HTTP(S) client")
    }

    fn builder(&self, source: Option<IpAddr>) -> anyhow::Result<reqwest::ClientBuilder> {
        Ok(self
            .builder_without_resolver(source)?
            .dns_resolver(Arc::new(self.resolver.clone())))
    }

    fn builder_without_resolver(
        &self,
        source: Option<IpAddr>,
    ) -> anyhow::Result<reqwest::ClientBuilder> {
        let builder = if let Some(proxy_url) = self.proxy_url.as_ref() {
            let proxy =
                reqwest::Proxy::all(proxy_url).context("error creating socks5 proxy for HTTP")?;
            reqwest::Client::builder().proxy(proxy)
        } else {
            reqwest::Client::builder()
        };
        #[cfg(not(windows))]
        let builder = if let Some(device) = self.bind_device_name.as_ref() {
            builder.interface(device)
        } else {
            builder
        };

        let builder = if let Some(source) = source {
            builder.local_address(source)
        } else {
            builder
        };
        return Ok(builder.user_agent(&self.user_agent));
    }
}

async fn create_stream_connector(
    opts: &SessionOptions,
    network: &Network,
    socks_proxy_config: Option<SocksProxyConfig>,
) -> anyhow::Result<Arc<StreamConnector>> {
    let connector = StreamConnector::new(StreamConnectorArgs {
        enable_tcp: opts.connect.as_ref().map(|c| c.enable_tcp).unwrap_or(true),
        socks_proxy_config,
        utp_socket: network.listen.as_ref().and_then(|l| l.utp_socket.clone()),
        bind_device: network.bind_device.clone(),
        ipv4_only: opts.ipv4_only,
    })
    .await
    .context("error creating stream connector")?;
    Ok(Arc::new(connector))
}

async fn load_blocklist(url: Option<String>) -> anyhow::Result<IpRanges> {
    let Some(blocklist_url) = url else {
        return Ok(IpRanges::default());
    };
    info!(url = blocklist_url, "loading p2p blocklist");
    let bl = IpRanges::load_from_url(&blocklist_url)
        .await
        .with_context(|| format!("error reading blocklist from {blocklist_url}"))?;
    info!(len = bl.len(), "loaded blocklist");
    Ok(bl)
}

async fn load_allowlist(url: Option<String>) -> anyhow::Result<Option<IpRanges>> {
    let Some(allowlist_url) = url else {
        return Ok(None);
    };
    info!(url = allowlist_url, "loading p2p allowlist");
    let al = IpRanges::load_from_url(&allowlist_url)
        .await
        .with_context(|| format!("error reading allowlist from {allowlist_url}"))?;
    info!(len = al.len(), "loaded allowlist");
    Ok(Some(al))
}

fn tracker_source_addresses(opts: &SessionOptions, listen: Option<&ListenResult>) -> Vec<IpAddr> {
    if opts.tracker_bind_addresses.is_empty() {
        listen
            .map(|listener| listener.addr.ip())
            .filter(|source| !source.is_unspecified())
            .into_iter()
            .collect()
    } else {
        opts.tracker_bind_addresses.clone()
    }
}

fn validate_tracker_source(source: IpAddr, ipv4_only: bool) -> anyhow::Result<()> {
    anyhow::ensure!(
        !source.is_unspecified()
            && !source.is_multicast()
            && !matches!(source, IpAddr::V4(address) if address.is_broadcast()),
        "invalid tracker source address"
    );
    anyhow::ensure!(
        !ipv4_only || source.is_ipv4(),
        "IPv6 tracker source excluded by IPv4-only policy"
    );
    Ok(())
}

async fn build_tracker_client(
    opts: &SessionOptions,
    token: &CancellationToken,
    network: &Network,
    http: &HttpClientFactory,
    reqwest_client: reqwest::Client,
) -> anyhow::Result<TrackerClient> {
    let bind_device = network.bind_device.as_ref();
    let udp_tracker_client = UdpTrackerClient::new(token.clone(), bind_device)
        .await
        .context("error creating UDP tracker client")?;

    let mut tracker_routes = Vec::new();
    // The requests of the routes are made by these, under the address policy of trackers.
    let mut gated = HashMap::from([(
        None,
        http.build_policy_http(None, AddressPolicy::tracker())?,
    )]);
    for source in tracker_source_addresses(opts, network.listen.as_ref()) {
        validate_tracker_source(source, opts.ipv4_only)?;
        if tracker_routes
            .iter()
            .any(|route: &TrackerRoute| route.source == Some(source))
        {
            continue;
        }
        gated.insert(
            Some(source),
            http.build_policy_http(Some(source), AddressPolicy::tracker())?,
        );
        tracker_routes.push(TrackerRoute {
            source: Some(source),
            http: http.build(Some(source))?,
            udp: UdpTrackerClient::new_bound(token.clone(), bind_device, source).await?,
        });
    }
    Ok(TrackerClient::new(reqwest_client, udp_tracker_client)
        .with_routes(tracker_routes)
        .with_http_gate(Arc::new(TrackerGate::new(gated)))
        .with_address_filter(udp_address_filter(AddressPolicy::tracker()))
        .with_resolver(http.resolver.clone())
        .with_ipv4_only(opts.ipv4_only))
}

async fn start_local_service_discovery(
    opts: &SessionOptions,
    token: &CancellationToken,
    bind_device: Option<&BindDevice>,
) -> Option<LocalServiceDiscovery> {
    if opts.disable_local_service_discovery {
        return None;
    }
    LocalServiceDiscovery::new(LocalServiceDiscoveryOptions {
        cancel_token: token.clone(),
        bind_device,
        ..Default::default()
    })
    .await
    .inspect_err(|e| warn!("error starting local service discovery: {e:#}"))
    .ok()
}

impl Session {
    /// Create a new session with options.
    #[inline(never)]
    pub fn new_with_opts(
        default_output_folder: PathBuf,
        opts: SessionOptions,
    ) -> BoxFuture<'static, anyhow::Result<Arc<Self>>> {
        Self::build(default_output_folder, opts, None).boxed()
    }

    /// Like [`Session::new_with_opts`], with the persistence store (if any) put through `wrap`:
    /// a test sees, and can hold, every write the session makes.
    #[cfg(test)]
    pub(crate) fn new_with_wrapped_persistence(
        default_output_folder: PathBuf,
        opts: SessionOptions,
        wrap: StoreWrapper,
    ) -> BoxFuture<'static, anyhow::Result<Arc<Self>>> {
        Self::build(default_output_folder, opts, Some(wrap)).boxed()
    }

    #[allow(clippy::too_many_lines)]
    async fn build(
        default_output_folder: PathBuf,
        mut opts: SessionOptions,
        wrap_store: Option<StoreWrapper>,
    ) -> anyhow::Result<Arc<Self>> {
        let peer_id = opts
            .peer_id
            .unwrap_or_else(|| generate_azereus_style(*b"rQ", crate_version!()));
        let token = opts.cancellation_token.take().unwrap_or_default();

        #[cfg(feature = "disable-upload")]
        if opts.disable_upload {
            warn!("uploading disabled");
        }

        let network = start_network(&mut opts, &token).await?;
        let peer_opts = opts
            .connect
            .as_ref()
            .and_then(|p| p.peer_opts)
            .unwrap_or_default();

        let spawner = BlockingSpawner::new(
            opts.runtime_worker_threads
                .unwrap_or(DEFAULT_BLOCKING_THREADS_IF_NOT_SET),
        );
        let must_finish = TaskTracker::new();
        let (persistence, bitv_factory) =
            persistence_factory(&opts, spawner.clone(), must_finish.clone())
                .await
                .context("error initializing session persistence store")?;
        let persistence = wrap_store
            .into_iter()
            .fold(persistence, |store, wrap| store.map(wrap));

        let proxy_config =
            parse_proxy_config(opts.connect.as_ref().and_then(|s| s.proxy_url.as_ref()))?;
        let client_name_and_version = opts
            .client_name_and_version
            .take()
            .unwrap_or_else(|| crate::client_name_and_version().to_owned());
        let http = HttpClientFactory::new(
            &opts,
            network.bind_device.as_ref(),
            &client_name_and_version,
        )?;
        let peer_dns_resolver = http.peer_dns_resolver(&opts, network.bind_device.as_ref());
        let reqwest_client = http.build(None)?;

        let stream_connector = create_stream_connector(&opts, &network, proxy_config).await?;

        let blocklist = load_blocklist(opts.blocklist_url.take()).await?;
        let allowlist = load_allowlist(opts.allowlist_url.take()).await?;
        let tracker_client =
            build_tracker_client(&opts, &token, &network, &http, reqwest_client.clone()).await?;
        let lsd = start_local_service_discovery(&opts, &token, network.bind_device.as_ref()).await;

        let session = Arc::new(Self {
            persistence,
            bitv_factory,
            peer_id,
            dht: network.dht,
            dht_coordinator: network.dht_coordinator,
            peer_opts,
            spawner,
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
            must_finish,
            restoring: TaskTracker::new(),
            announce_port: network.listen.as_ref().and_then(|l| l.announce_port),
            listen_addr: network.listen.as_ref().map(|l| l.addr),
            default_storage_factory: opts.default_storage_factory,
            torrent_http: http.build_policy_http(None, AddressPolicy::for_fetch())?,
            web_seed_http: http.build_web_seed_http()?,
            web_seed_options: opts.web_seed,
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

        if let Some(listen) = network.listen {
            session.spawn_listeners(listen, network.bind_device.as_ref());
        }
        session.restore_persisted_torrents().await?;
        session.start_speed_estimator_updater();

        Ok(session)
    }

    async fn restore_persisted_torrents(self: &Arc<Self>) -> anyhow::Result<()> {
        let Some(persistence) = self.persistence.as_ref() else {
            return Ok(());
        };
        info!("will use {persistence:?} for session persistence");

        let mut ps = persistence.stream_all().await?;
        let mut added_all = false;
        let mut futs = FuturesUnordered::new();

        while !added_all || !futs.is_empty() {
            tokio::select! {
                Some(()) = futs.next(), if !futs.is_empty() => {}
                st = ps.next(), if !added_all => {
                    match st {
                        Some(Ok(st)) if st.1.has_torrent_bytes() => futs.push(self.restore_torrent(st)),
                        // A magnet waits for peers to send the metadata: not for the start to.
                        Some(Ok(st)) => {
                            let restoring = self.restore_torrent(st);
                            let cancelled = self.cancellation_token.clone();
                            self.restoring.spawn(async move {
                                cancelled.run_until_cancelled(restoring).await;
                            });
                        }
                        // One entry that cannot be read must not stop the others.
                        Some(Err(e)) => error!("error reading a persisted torrent, skipping it: {e:#}"),
                        None => added_all = true,
                    }
                }
            };
        }
        // No more are coming: lets `wait_for_restore` finish.
        self.restoring.close();
        Ok(())
    }

    /// Adds one persisted torrent back. If that fails, the torrent is listed in the error
    /// state with the reason, instead of disappearing with a line in the log.
    fn restore_torrent(
        self: &Arc<Self>,
        (id, st): (TorrentId, SerializedTorrent),
    ) -> tracing::instrument::Instrumented<BoxFuture<'static, ()>> {
        let span = debug_span!(parent: self.rs(), "add_torrent", info_hash = ?st.info_hash());
        let this = self.clone();
        async move {
            let this = &this;
            let added = match st.clone().into_add_torrent() {
                Ok((add_torrent, mut opts)) => {
                    opts.preferred_id = Some(id);
                    this.add_torrent(add_torrent, Some(opts)).await.map(drop)
                }
                Err(e) => Err(e),
            };
            let Err(error) = added else {
                return;
            };
            let error = match st.torrent_file_problem() {
                Some(problem) => anyhow::anyhow!(
                    "the saved torrent file cannot be used ({problem}), and restoring from the magnet link failed: {error:#}"
                ),
                None => error.context("could not restore the torrent"),
            };
            error!(id, info_hash = ?st.info_hash(), "{error:#}; listing it with the error");
            this.insert_failed_restore(id, &st, error);
        }
        .boxed()
        .instrument(span)
    }
}
