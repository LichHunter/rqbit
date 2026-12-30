#![allow(clippy::needless_return)]
// Lint baseline: nesting predates the limit; remove when refactored.
#![expect(clippy::excessive_nesting)]

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::Context;
use futures::{StreamExt, future::join_all};
use librqbit_core::hash_id::Id20;
use parking_lot::Mutex;
use tokio::time::{Instant, timeout};
use url::Url;

use crate::{
    ScrapeResponse, TrackerDnsResolver, TrackerExternalAddress, TrackerFailure, TrackerRetry,
    UdpTrackerClient,
    tracker_comms_http::{self, TrackerRequest, TrackerRequestEvent},
    tracker_comms_udp::AnnounceFields,
};

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_RETRY_ENDPOINTS: usize = 256;
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const SCRAPE_TIMEOUT: Duration = Duration::from_secs(7680);

/// Bounds for resolving hostnames found in dictionary-model peer lists
/// (BEP 3 allows a DNS name as the peer `ip`). They keep a slow or hostile
/// DNS server from stalling announces.
#[derive(Clone, Copy, Debug)]
struct PeerHostLimits {
    /// Distinct `(host, port)` pairs resolved per response; extras are skipped.
    max_hosts: usize,
    /// Lookups in flight at once.
    concurrency: usize,
    /// Budget for a single lookup.
    lookup_timeout: Duration,
    /// Budget for all lookups of one response.
    deadline: Duration,
}

impl Default for PeerHostLimits {
    fn default() -> Self {
        return Self {
            max_hosts: 50,
            concurrency: 8,
            lookup_timeout: Duration::from_secs(3),
            deadline: Duration::from_secs(5),
        };
    }
}

#[derive(Clone)]
pub struct TrackerRoute {
    pub source: Option<IpAddr>,
    pub http: reqwest::Client,
    pub udp: UdpTrackerClient,
}

#[derive(Clone)]
pub struct TrackerClient {
    routes: Arc<Vec<TrackerRoute>>,
    resolver: Option<TrackerDnsResolver>,
    ipv4_only: bool,
    peer_host_limits: PeerHostLimits,
    retries: Arc<Mutex<HashMap<Url, RetryEntry>>>,
}

#[derive(Clone, Copy, Debug)]
enum RetryDeadline {
    Until(Instant),
    Never,
}

impl RetryDeadline {
    fn remaining(self, now: Instant) -> Option<TrackerRetry> {
        return match self {
            Self::Until(deadline) if deadline > now => {
                Some(TrackerRetry::After(deadline.duration_since(now)))
            }
            Self::Until(_) => None,
            Self::Never => Some(TrackerRetry::Never),
        };
    }

    fn merge(self, other: Self) -> Self {
        return match (self, other) {
            (Self::Until(first), Self::Until(second)) => Self::Until(first.max(second)),
            _ => Self::Never,
        };
    }
}

#[derive(Default)]
struct RetryEntry {
    active: usize,
    deadline: Option<RetryDeadline>,
}

struct RetryPermit {
    retries: Arc<Mutex<HashMap<Url, RetryEntry>>>,
    endpoint: Url,
}

fn endpoint_key(url: &Url) -> Url {
    let mut endpoint = url.clone();
    endpoint.set_fragment(None);
    return endpoint;
}

fn suppressed(entry: &RetryEntry, now: Instant) -> Option<TrackerFailure> {
    return entry
        .deadline
        .and_then(|deadline| deadline.remaining(now))
        .map(|retry| TrackerFailure {
            reason: "endpoint request suppressed by tracker retry hint".to_owned(),
            retry: Some(retry),
        });
}

impl RetryPermit {
    fn acquire(
        retries: &Arc<Mutex<HashMap<Url, RetryEntry>>>,
        url: &Url,
        now: Instant,
    ) -> anyhow::Result<Self> {
        let endpoint = endpoint_key(url);
        let mut entries = retries.lock();
        entries.retain(|_, entry| {
            entry.active != 0
                || entry
                    .deadline
                    .is_some_and(|deadline| deadline.remaining(now).is_some())
        });
        if let Some(failure) = entries
            .get(&endpoint)
            .and_then(|entry| suppressed(entry, now))
        {
            return Err(failure.into());
        }
        anyhow::ensure!(
            entries.contains_key(&endpoint) || entries.len() < MAX_RETRY_ENDPOINTS,
            "tracker retry guard capacity reached"
        );
        let entry = entries.entry(endpoint.clone()).or_default();
        entry.active = entry
            .active
            .checked_add(1)
            .context("too many active tracker requests")?;
        return Ok(Self {
            retries: retries.clone(),
            endpoint,
        });
    }

    fn observe(&self, error: &anyhow::Error) {
        let Some(failure) = error.downcast_ref::<TrackerFailure>() else {
            return;
        };
        let deadline = match failure.retry {
            Some(TrackerRetry::After(delay)) if !delay.is_zero() => {
                match Instant::now().checked_add(delay) {
                    Some(deadline) => RetryDeadline::Until(deadline),
                    None => RetryDeadline::Never,
                }
            }
            Some(TrackerRetry::Never) => RetryDeadline::Never,
            _ => return,
        };
        if let Some(entry) = self.retries.lock().get_mut(&self.endpoint) {
            entry.deadline = Some(
                entry
                    .deadline
                    .map_or(deadline, |current| current.merge(deadline)),
            );
        }
    }
}

impl Drop for RetryPermit {
    fn drop(&mut self) {
        let mut entries = self.retries.lock();
        if let Some(entry) = entries.get_mut(&self.endpoint) {
            entry.active -= 1;
            if entry.active == 0 && suppressed(entry, Instant::now()).is_none() {
                entries.remove(&self.endpoint);
            }
        }
    }
}

pub(crate) struct TrackerAnnounce {
    pub info_hash: Id20,
    pub peer_id: Id20,
    pub port: u16,
    pub uploaded: u64,
    pub downloaded: u64,
    pub left: u64,
    pub key: u32,
    pub http_event: Option<TrackerRequestEvent>,
    pub udp_event: u32,
}

pub(crate) struct TrackerAnnounceResponse {
    pub interval: Duration,
    pub peers: Vec<SocketAddr>,
    pub external_addresses: Vec<TrackerExternalAddress>,
}

impl reqwest::dns::Resolve for TrackerDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let resolver = self.clone();
        return Box::pin(async move {
            let addresses = resolver
                .resolve(name.as_str(), 0)
                .await
                .map_err(|error| -> Box<dyn std::error::Error + Send + Sync> { error.into() })?;
            return Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs);
        });
    }
}

pub(crate) fn safe_tracker(url: &Url) -> String {
    return format!(
        "{}://{}:{}",
        url.scheme(),
        url.host_str().unwrap_or("<missing>"),
        url.port_or_known_default().unwrap_or(0)
    );
}

async fn response_bytes(mut response: reqwest::Response) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        response.content_length().unwrap_or(0) <= MAX_RESPONSE_BYTES as u64,
        "tracker response exceeds limit"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        anyhow::ensure!(
            bytes.len().saturating_add(chunk.len()) <= MAX_RESPONSE_BYTES,
            "tracker response exceeds limit"
        );
        bytes.extend_from_slice(&chunk);
    }
    return Ok(bytes);
}

fn normalize_ip(address: IpAddr) -> IpAddr {
    if let IpAddr::V6(ipv6) = address
        && let Some(ipv4) = ipv6.to_ipv4_mapped()
    {
        return IpAddr::V4(ipv4);
    }
    return address;
}

fn usable_external(address: IpAddr) -> bool {
    let address = normalize_ip(address);
    return !address.is_unspecified()
        && !address.is_multicast()
        && !matches!(address, IpAddr::V4(address) if address.is_broadcast());
}

fn compatible(source: Option<IpAddr>, address: SocketAddr, ipv4_only: bool) -> bool {
    return (!ipv4_only || address.is_ipv4())
        && source.is_none_or(|source| {
            usable_external(source)
                && (!ipv4_only || source.is_ipv4())
                && source.is_ipv4() == address.is_ipv4()
        });
}

fn remember_failure(current: &mut Option<anyhow::Error>, error: anyhow::Error) {
    if let Some(previous) = current
        .as_ref()
        .and_then(|error| error.downcast_ref::<TrackerFailure>())
    {
        let Some(next) = error.downcast_ref::<TrackerFailure>() else {
            return;
        };
        if previous.retry.is_some() || next.retry.is_none() {
            return;
        }
    }
    *current = Some(error);
}

impl TrackerClient {
    pub fn new(http: reqwest::Client, udp: UdpTrackerClient) -> Self {
        return Self {
            routes: Arc::new(vec![TrackerRoute {
                source: None,
                http,
                udp,
            }]),
            resolver: None,
            ipv4_only: false,
            peer_host_limits: PeerHostLimits::default(),
            retries: Arc::new(Mutex::new(HashMap::new())),
        };
    }

    pub fn with_routes(mut self, routes: Vec<TrackerRoute>) -> Self {
        if !routes.is_empty() {
            self.routes = Arc::new(routes);
        }
        return self;
    }

    pub fn with_resolver(mut self, resolver: TrackerDnsResolver) -> Self {
        self.resolver = Some(resolver);
        return self;
    }

    pub fn with_ipv4_only(mut self, ipv4_only: bool) -> Self {
        self.ipv4_only = ipv4_only;
        return self;
    }

    #[cfg(test)]
    fn with_peer_host_limits(mut self, limits: PeerHostLimits) -> Self {
        self.peer_host_limits = limits;
        return self;
    }

    fn check_retry(&self, url: &Url) -> anyhow::Result<()> {
        if let Some(failure) = self
            .retries
            .lock()
            .get(&endpoint_key(url))
            .and_then(|entry| suppressed(entry, Instant::now()))
        {
            return Err(failure.into());
        }
        return Ok(());
    }

    async fn urls(&self, url: &Url) -> anyhow::Result<Vec<Url>> {
        return match &self.resolver {
            Some(resolver) => resolver.tracker_urls(url).await,
            None => Ok(vec![url.clone()]),
        };
    }

    /// Single name resolution entry point: the configured (route-bound)
    /// `TrackerDnsResolver` when present, the system resolver otherwise.
    async fn lookup(&self, host: &str, port: u16) -> anyhow::Result<Vec<SocketAddr>> {
        return match &self.resolver {
            Some(resolver) => resolver.resolve(host, port).await,
            None => Ok(tokio::net::lookup_host((host, port)).await?.collect()),
        };
    }

    async fn lookup_indexed(
        &self,
        index: usize,
        host: String,
        port: u16,
    ) -> (
        usize,
        Result<anyhow::Result<Vec<SocketAddr>>, tokio::time::error::Elapsed>,
    ) {
        let result = timeout(
            self.peer_host_limits.lookup_timeout,
            self.lookup(&host, port),
        )
        .await;
        return (index, result);
    }

    /// Resolve hostname peers from a dictionary-model peer list through the
    /// same resolver as tracker hosts, then apply the address filters used for
    /// tracker addresses and announce peers. Failures are dropped.
    async fn resolve_peer_hosts(
        &self,
        route: &TrackerRoute,
        tracker: &Url,
        hosts: Vec<(String, u16)>,
    ) -> Vec<SocketAddr> {
        let limits = self.peer_host_limits;
        let mut seen = HashSet::new();
        let unique: Vec<_> = hosts
            .into_iter()
            .filter(|host| seen.insert(host.clone()))
            .collect();
        let skipped = unique.len().saturating_sub(limits.max_hosts);
        let unique: Vec<_> = unique.into_iter().take(limits.max_hosts).collect();
        if unique.is_empty() {
            return Vec::new();
        }
        let deadline = Instant::now() + limits.deadline;
        let mut lookups = futures::stream::iter(
            unique
                .iter()
                .cloned()
                .enumerate()
                .map(|(index, (host, port))| self.lookup_indexed(index, host, port)),
        )
        .buffer_unordered(limits.concurrency.max(1));
        let mut resolved = Vec::new();
        let mut failed = 0usize;
        let mut timed_out = false;
        loop {
            match tokio::time::timeout_at(deadline, lookups.next()).await {
                Ok(Some((index, Ok(Ok(addresses))))) => resolved.push((index, addresses)),
                Ok(Some(_)) => failed += 1,
                Ok(None) => break,
                Err(_) => {
                    timed_out = true;
                    break;
                }
            }
        }
        drop(lookups);
        // Deterministic order regardless of lookup completion order.
        resolved.sort_by_key(|(index, _)| *index);
        let mut peers = Vec::new();
        for (_, addresses) in resolved {
            for mut address in addresses {
                if let IpAddr::V4(ipv4) = normalize_ip(address.ip()) {
                    address = SocketAddr::new(ipv4.into(), address.port());
                }
                if compatible(route.source, address, self.ipv4_only) && !peers.contains(&address) {
                    peers.push(address);
                }
            }
        }
        tracing::debug!(
            tracker = %safe_tracker(tracker),
            requested = unique.len(),
            skipped_over_cap = skipped,
            failed,
            deadline_hit = timed_out,
            resolved = peers.len(),
            "resolved hostname peers from tracker response"
        );
        return peers;
    }

    async fn addresses(&self, url: &Url) -> anyhow::Result<Vec<SocketAddr>> {
        let host = url
            .host_str()
            .context("tracker host missing")?
            .trim_start_matches('[')
            .trim_end_matches(']');
        let port = url
            .port_or_known_default()
            .context("tracker port missing")?;
        let addresses = self.lookup(host, port).await?;
        let mut filtered = Vec::new();
        for mut address in addresses {
            if let IpAddr::V4(ipv4) = normalize_ip(address.ip()) {
                address = SocketAddr::new(ipv4.into(), address.port());
            }
            if (!self.ipv4_only || address.is_ipv4()) && !filtered.contains(&address) {
                filtered.push(address);
            }
        }
        anyhow::ensure!(!filtered.is_empty(), "tracker has no usable address");
        return Ok(filtered);
    }

    pub async fn scrape(&self, tracker: &Url, hashes: &[Id20]) -> anyhow::Result<ScrapeResponse> {
        anyhow::ensure!(
            !hashes.is_empty() && hashes.len() <= 64,
            "scrape requires 1 through 64 hashes"
        );
        anyhow::ensure!(
            hashes.iter().collect::<HashSet<_>>().len() == hashes.len(),
            "duplicate scrape hash"
        );
        return timeout(SCRAPE_TIMEOUT, self.scrape_inner(tracker, hashes))
            .await
            .context("tracker scrape exceeded request budget")?;
    }

    async fn scrape_inner(&self, tracker: &Url, hashes: &[Id20]) -> anyhow::Result<ScrapeResponse> {
        let urls = self.urls(tracker).await?;
        anyhow::ensure!(!urls.is_empty(), "tracker denied by DNS policy");
        let mut failure = None;
        for url in urls {
            if let Err(error) = self.check_retry(&url) {
                remember_failure(&mut failure, error);
                continue;
            }
            let addresses = match self.addresses(&url).await {
                Ok(addresses) => addresses,
                Err(error) => {
                    remember_failure(&mut failure, error);
                    continue;
                }
            };
            for route in self.routes.iter().filter(|route| {
                addresses
                    .iter()
                    .any(|address| compatible(route.source, *address, self.ipv4_only))
            }) {
                match self.scrape_route(route, &url, &addresses, hashes).await {
                    Ok(response) => return Ok(response),
                    Err(error) => remember_failure(&mut failure, error),
                }
            }
        }
        return Err(failure.unwrap_or_else(|| anyhow::anyhow!("no compatible tracker route")));
    }

    async fn scrape_route(
        &self,
        route: &TrackerRoute,
        url: &Url,
        addresses: &[SocketAddr],
        hashes: &[Id20],
    ) -> anyhow::Result<ScrapeResponse> {
        let permit = RetryPermit::acquire(&self.retries, url, Instant::now())?;
        let result = async {
            match url.scheme() {
                "http" | "https" => {
                    let request = tracker_comms_http::scrape_query(
                        &tracker_comms_http::scrape_url(url)?,
                        hashes,
                    )?;
                    let response = route
                        .http
                        .get(request)
                        .timeout(HTTP_TIMEOUT)
                        .send()
                        .await
                        .map_err(reqwest::Error::without_url)?;
                    let status = response.status();
                    let bytes = response_bytes(response).await?;
                    if let Some(failure) = tracker_comms_http::parse_failure(&bytes) {
                        return Err(failure.into());
                    }
                    anyhow::ensure!(status.is_success(), "tracker HTTP scrape failed ({status})");
                    return tracker_comms_http::parse_scrape(&bytes, hashes);
                }
                "udp" => {
                    let mut failure = None;
                    for address in addresses
                        .iter()
                        .filter(|address| compatible(route.source, **address, self.ipv4_only))
                    {
                        self.check_retry(url)?;
                        match route.udp.scrape(*address, hashes).await {
                            Ok(stats) => {
                                return Ok(ScrapeResponse {
                                    files: hashes.iter().copied().zip(stats).collect(),
                                    missing: Default::default(),
                                    min_request_interval: None,
                                });
                            }
                            Err(error) => {
                                if error
                                    .downcast_ref::<TrackerFailure>()
                                    .is_some_and(|failure| failure.retry.is_some())
                                {
                                    return Err(error);
                                }
                                remember_failure(&mut failure, error);
                            }
                        }
                    }
                    return Err(
                        failure.unwrap_or_else(|| anyhow::anyhow!("no compatible tracker address"))
                    );
                }
                _ => anyhow::bail!("unsupported tracker scheme"),
            }
        }
        .await;
        if let Err(error) = &result {
            permit.observe(error);
        }
        return result;
    }

    pub(crate) async fn announce(
        &self,
        tracker: &Url,
        request: &TrackerAnnounce,
    ) -> anyhow::Result<TrackerAnnounceResponse> {
        let urls = self.urls(tracker).await?;
        anyhow::ensure!(!urls.is_empty(), "tracker denied by DNS policy");
        let mut failure = None;
        for url in urls {
            if let Err(error) = self.check_retry(&url) {
                remember_failure(&mut failure, error);
                continue;
            }
            let addresses = match self.addresses(&url).await {
                Ok(addresses) => addresses,
                Err(error) => {
                    remember_failure(&mut failure, error);
                    continue;
                }
            };
            let requests = self
                .routes
                .iter()
                .filter(|route| {
                    addresses
                        .iter()
                        .any(|address| compatible(route.source, *address, self.ipv4_only))
                })
                .map(|route| self.announce_route(route, &url, &addresses, request));
            let mut responses = Vec::new();
            for result in join_all(requests).await {
                match result {
                    Ok(response) => responses.push(response),
                    Err(error) => remember_failure(&mut failure, error),
                }
            }
            if !responses.is_empty() {
                return Ok(TrackerAnnounceResponse {
                    interval: responses
                        .iter()
                        .map(|response| response.interval)
                        .max()
                        .unwrap(),
                    peers: responses
                        .iter_mut()
                        .flat_map(|response| response.peers.drain(..))
                        .collect(),
                    external_addresses: responses
                        .iter_mut()
                        .flat_map(|response| response.external_addresses.drain(..))
                        .collect(),
                });
            }
        }
        return Err(failure.unwrap_or_else(|| anyhow::anyhow!("no compatible tracker route")));
    }

    async fn announce_route(
        &self,
        route: &TrackerRoute,
        url: &Url,
        addresses: &[SocketAddr],
        request: &TrackerAnnounce,
    ) -> anyhow::Result<TrackerAnnounceResponse> {
        let permit = RetryPermit::acquire(&self.retries, url, Instant::now())?;
        let result = self
            .announce_route_inner(route, url, addresses, request)
            .await;
        if let Err(error) = &result {
            permit.observe(error);
        }
        return result;
    }

    #[expect(clippy::too_many_lines)]
    async fn announce_route_inner(
        &self,
        route: &TrackerRoute,
        url: &Url,
        addresses: &[SocketAddr],
        request: &TrackerAnnounce,
    ) -> anyhow::Result<TrackerAnnounceResponse> {
        if matches!(url.scheme(), "http" | "https") {
            let fields = TrackerRequest {
                info_hash: &request.info_hash,
                peer_id: &request.peer_id,
                port: request.port,
                uploaded: request.uploaded,
                downloaded: request.downloaded,
                left: request.left,
                compact: true,
                no_peer_id: false,
                event: request.http_event,
                ip: None,
                numwant: None,
                key: Some(request.key),
                trackerid: None,
            };
            let mut target = url.clone();
            let mut query = fields.as_querystring();
            if let Some(existing) = url.query() {
                query.push('&');
                query.push_str(existing);
            }
            target.set_query(Some(&query));
            target.set_fragment(None);
            let response = route
                .http
                .get(target)
                .timeout(HTTP_TIMEOUT)
                .send()
                .await
                .map_err(reqwest::Error::without_url)?;
            let status = response.status();
            let bytes = response_bytes(response).await?;
            if let Some(failure) = tracker_comms_http::parse_failure(&bytes) {
                return Err(failure.into());
            }
            anyhow::ensure!(
                status.is_success(),
                "tracker HTTP announce failed ({status})"
            );
            let (interval, mut peers, hosts, external_ip) = {
                let response: tracker_comms_http::TrackerResponse<'_> =
                    bencode::from_bytes(&bytes).map_err(|error| error.into_kind())?;
                (
                    Duration::from_secs(response.interval.max(response.min_interval.unwrap_or(0))),
                    response
                        .iter_peers()
                        .filter(|address| !self.ipv4_only || address.is_ipv4())
                        .collect::<Vec<_>>(),
                    response
                        .pending_hosts()
                        .map(|(host, port)| (host.to_owned(), port))
                        .collect::<Vec<_>>(),
                    response.external_ip,
                )
            };
            let external_addresses = external_ip
                .map(normalize_ip)
                .filter(|address| usable_external(*address))
                .map(|address| TrackerExternalAddress {
                    info_hash: request.info_hash,
                    tracker: url.clone(),
                    source: route.source,
                    address,
                })
                .into_iter()
                .collect();
            // Delivery choice: resolve inside the announce path, bounded by
            // `PeerHostLimits::deadline`, so IP and resolved peers reach the
            // scheduler in one response without touching it.
            if !hosts.is_empty() {
                for address in self.resolve_peer_hosts(route, url, hosts).await {
                    if !peers.contains(&address) {
                        peers.push(address);
                    }
                }
            }
            return Ok(TrackerAnnounceResponse {
                interval,
                peers,
                external_addresses,
            });
        }
        anyhow::ensure!(url.scheme() == "udp", "unsupported tracker scheme");
        let mut peers = Vec::new();
        let mut interval = None;
        let mut failure = None;
        for address in addresses
            .iter()
            .filter(|address| compatible(route.source, **address, self.ipv4_only))
        {
            self.check_retry(url)?;
            let fields = AnnounceFields {
                info_hash: request.info_hash,
                peer_id: request.peer_id,
                port: request.port,
                uploaded: request.uploaded,
                downloaded: request.downloaded,
                left: request.left,
                event: request.udp_event,
                key: request.key,
            };
            match route.udp.announce_url(*address, fields, url).await {
                Ok(response) => {
                    interval = Some(interval.unwrap_or(0).max(response.interval));
                    peers.extend(
                        response
                            .addrs
                            .into_iter()
                            .filter(|address| !self.ipv4_only || address.is_ipv4()),
                    );
                }
                Err(error) => {
                    if error
                        .downcast_ref::<TrackerFailure>()
                        .is_some_and(|failure| failure.retry.is_some())
                    {
                        return Err(error);
                    }
                    remember_failure(&mut failure, error);
                }
            }
        }
        return match interval {
            Some(interval) => Ok(TrackerAnnounceResponse {
                interval: Duration::from_secs(u64::from(interval)),
                peers,
                external_addresses: Vec::new(),
            }),
            None => {
                Err(failure.unwrap_or_else(|| anyhow::anyhow!("no compatible tracker address")))
            }
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::{Message, MessageType, OpCode},
        rr::{
            RData, Record, RecordType,
            rdata::{A, AAAA, TXT},
        },
    };
    use std::{
        collections::VecDeque,
        net::{Ipv4Addr, Ipv6Addr},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        task::JoinHandle,
    };
    use tokio_util::sync::CancellationToken;

    fn retry_error(retry: Option<TrackerRetry>) -> anyhow::Error {
        return anyhow::Error::new(TrackerFailure {
            reason: "fixture failure".to_owned(),
            retry,
        })
        .context("safe outer context");
    }

    fn announce_request() -> TrackerAnnounce {
        return TrackerAnnounce {
            info_hash: Id20::new([1; 20]),
            peer_id: Id20::new([2; 20]),
            port: 6881,
            uploaded: 0,
            downloaded: 0,
            left: 42,
            key: 7,
            http_event: Some(TrackerRequestEvent::Started),
            udp_event: 2,
        };
    }

    fn failure_body(hint: &str) -> Vec<u8> {
        return format!("d14:failure reason12:fixture fail8:retry in{hint}e").into_bytes();
    }

    fn scrape_body() -> Vec<u8> {
        let mut body = b"d5:filesd20:".to_vec();
        body.extend_from_slice(&[1; 20]);
        body.extend_from_slice(b"d8:completei1e10:downloadedi2e10:incompletei3eeee");
        return body;
    }

    fn announce_body(external: Option<IpAddr>) -> Vec<u8> {
        let mut body = b"d".to_vec();
        if let Some(address) = external {
            let packed = match address {
                IpAddr::V4(address) => address.octets().to_vec(),
                IpAddr::V6(address) => address.octets().to_vec(),
            };
            body.extend_from_slice(format!("11:external ip{}:", packed.len()).as_bytes());
            body.extend_from_slice(&packed);
        }
        body.extend_from_slice(b"8:intervali60e5:peers0:e");
        return body;
    }

    struct HttpFixture {
        address: SocketAddr,
        requests: Arc<Mutex<Vec<String>>>,
        sources: Arc<Mutex<Vec<SocketAddr>>>,
        stop: CancellationToken,
        task: JoinHandle<anyhow::Result<()>>,
    }

    impl HttpFixture {
        async fn new(bodies: Vec<Vec<u8>>) -> Self {
            return Self::bind("127.0.0.1:0".parse().unwrap(), bodies).await;
        }

        async fn bind(address: SocketAddr, bodies: Vec<Vec<u8>>) -> Self {
            let listener = TcpListener::bind(address).await.unwrap();
            let address = listener.local_addr().unwrap();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let sources = Arc::new(Mutex::new(Vec::new()));
            let stop = CancellationToken::new();
            let task = tokio::spawn({
                let stop = stop.clone();
                let requests = requests.clone();
                let sources = sources.clone();
                async move {
                    let mut bodies: VecDeque<_> = bodies.into();
                    loop {
                        let (mut socket, source) = tokio::select! {
                            _ = stop.cancelled() => return Ok(()),
                            connection = listener.accept() => connection?,
                        };
                        let mut request = Vec::new();
                        timeout(Duration::from_secs(2), async {
                            loop {
                                let mut chunk = [0u8; 1024];
                                let length = socket.read(&mut chunk).await?;
                                anyhow::ensure!(length != 0, "fixture request ended early");
                                request.extend_from_slice(&chunk[..length]);
                                anyhow::ensure!(
                                    request.len() <= 8192,
                                    "fixture request exceeds bound"
                                );
                                if request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                                    return anyhow::Ok(());
                                }
                            }
                        })
                        .await??;
                        requests.lock().push(String::from_utf8(request)?);
                        sources.lock().push(source);
                        let body = bodies
                            .pop_front()
                            .unwrap_or_else(|| b"unexpected request".to_vec());
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        socket.write_all(header.as_bytes()).await?;
                        socket.write_all(&body).await?;
                        socket.shutdown().await?;
                    }
                }
            });
            return Self {
                address,
                requests,
                sources,
                stop,
                task,
            };
        }

        fn url(&self) -> Url {
            return Url::parse(&format!(
                "http://{}/announce?passkey=fixture-secret",
                self.address
            ))
            .unwrap();
        }

        async fn finish(self) {
            self.stop.cancel();
            timeout(Duration::from_secs(2), self.task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }

    struct DnsFixture {
        address: SocketAddr,
        /// "<name> <type>" of every question received, in arrival order.
        queries: Arc<Mutex<Vec<String>>>,
        stop: CancellationToken,
        task: JoinHandle<anyhow::Result<()>>,
    }

    impl DnsFixture {
        async fn new(preferences: Option<String>) -> Self {
            return Self::start(preferences, false).await;
        }

        /// Receives and records questions but never answers.
        async fn silent() -> Self {
            return Self::start(None, true).await;
        }

        async fn start(preferences: Option<String>, silent: bool) -> Self {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = socket.local_addr().unwrap();
            let queries = Arc::new(Mutex::new(Vec::new()));
            let stop = CancellationToken::new();
            let task = tokio::spawn({
                let stop = stop.clone();
                let queries = queries.clone();
                async move {
                    let mut packet = [0u8; 4096];
                    loop {
                        let (length, target) = tokio::select! {
                            _ = stop.cancelled() => return Ok(()),
                            received = socket.recv_from(&mut packet) => received?,
                        };
                        let request = Message::from_vec(&packet[..length])?;
                        anyhow::ensure!(
                            request.queries().len() == 1,
                            "fixture requires one question"
                        );
                        let query = &request.queries()[0];
                        queries
                            .lock()
                            .push(format!("{} {}", query.name(), query.query_type()));
                        if silent {
                            continue;
                        }
                        let mut response = Message::new();
                        response
                            .set_id(request.id())
                            .set_message_type(MessageType::Response)
                            .set_op_code(OpCode::Query)
                            .add_query(query.clone());
                        let data = match query.query_type() {
                            RecordType::A => Some(RData::A(A(Ipv4Addr::LOCALHOST))),
                            RecordType::AAAA => Some(RData::AAAA(AAAA(Ipv6Addr::LOCALHOST))),
                            RecordType::TXT => preferences
                                .as_ref()
                                .map(|value| RData::TXT(TXT::new(vec![value.clone()]))),
                            _ => anyhow::bail!("unexpected fixture question"),
                        };
                        if let Some(data) = data {
                            response.add_answer(Record::from_rdata(query.name().clone(), 60, data));
                        }
                        socket.send_to(&response.to_vec()?, target).await?;
                    }
                }
            });
            return Self {
                address,
                queries,
                stop,
                task,
            };
        }

        fn queried_names(&self, kind: &str) -> Vec<String> {
            return self
                .queries
                .lock()
                .iter()
                .filter_map(|query| query.strip_suffix(&format!(" {kind}")))
                .map(str::to_owned)
                .collect();
        }

        fn resolver(&self, ipv4_only: bool) -> TrackerDnsResolver {
            return TrackerDnsResolver::with_name_servers(vec![self.address], None, ipv4_only)
                .unwrap();
        }

        async fn finish(self) {
            self.stop.cancel();
            timeout(Duration::from_secs(2), self.task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }

    async fn client_with_dns(
        dns: &DnsFixture,
        ipv4_only: bool,
    ) -> (TrackerClient, CancellationToken) {
        let resolver = dns.resolver(ipv4_only);
        let stop = CancellationToken::new();
        let udp = UdpTrackerClient::new(stop.clone(), None).await.unwrap();
        let http = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(resolver.clone()))
            .build()
            .unwrap();
        return (
            TrackerClient::new(http, udp)
                .with_resolver(resolver)
                .with_ipv4_only(ipv4_only),
            stop,
        );
    }

    async fn client() -> (TrackerClient, CancellationToken) {
        let stop = CancellationToken::new();
        let udp = UdpTrackerClient::new(stop.clone(), None).await.unwrap();
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        return (TrackerClient::new(http, udp), stop);
    }

    #[test]
    fn retry_cache_keeps_never_and_positive_deadlines() {
        let cache = Arc::new(Mutex::new(HashMap::new()));
        let endpoint = Url::parse("http://tracker.example/announce?key=secret#one").unwrap();
        let permit = RetryPermit::acquire(&cache, &endpoint, Instant::now()).unwrap();
        permit.observe(&retry_error(Some(TrackerRetry::After(
            Duration::from_secs(60),
        ))));
        drop(permit);
        let deadline = match cache
            .lock()
            .get(&endpoint_key(&endpoint))
            .unwrap()
            .deadline
            .unwrap()
        {
            RetryDeadline::Until(deadline) => deadline,
            RetryDeadline::Never => panic!("positive delay should have a deadline"),
        };
        let mut fragment = endpoint.clone();
        fragment.set_fragment(Some("two"));
        let failure = RetryPermit::acquire(&cache, &fragment, deadline - Duration::from_secs(1))
            .err()
            .unwrap();
        assert_eq!(
            failure.downcast_ref::<TrackerFailure>().unwrap().retry,
            Some(TrackerRetry::After(Duration::from_secs(1)))
        );
        let permit = RetryPermit::acquire(&cache, &endpoint, deadline).unwrap();
        permit.observe(&retry_error(Some(TrackerRetry::Never)));
        drop(permit);
        let error =
            RetryPermit::acquire(&cache, &endpoint, deadline + Duration::from_secs(1_000_000))
                .err()
                .unwrap();
        assert_eq!(
            error.downcast_ref::<TrackerFailure>().unwrap().retry,
            Some(TrackerRetry::Never)
        );
    }

    #[test]
    fn retry_cache_merges_concurrent_failures_without_shortening() {
        let cache = Arc::new(Mutex::new(HashMap::new()));
        let endpoint = Url::parse("http://tracker.example/announce").unwrap();
        let first = RetryPermit::acquire(&cache, &endpoint, Instant::now()).unwrap();
        let second = RetryPermit::acquire(&cache, &endpoint, Instant::now()).unwrap();
        first.observe(&retry_error(Some(TrackerRetry::After(
            Duration::from_secs(60),
        ))));
        let before = cache.lock().get(&endpoint).unwrap().deadline.unwrap();
        second.observe(&retry_error(Some(TrackerRetry::After(
            Duration::from_secs(1),
        ))));
        let after = cache.lock().get(&endpoint).unwrap().deadline.unwrap();
        assert!(
            matches!((before, after), (RetryDeadline::Until(first), RetryDeadline::Until(second)) if first == second)
        );
        second.observe(&retry_error(Some(TrackerRetry::Never)));
        first.observe(&retry_error(Some(TrackerRetry::After(
            Duration::from_secs(120),
        ))));
        drop(first);
        drop(second);
        assert!(matches!(
            cache.lock().get(&endpoint).unwrap().deadline,
            Some(RetryDeadline::Never)
        ));
    }

    #[test]
    fn retry_cache_releases_success_cancel_zero_and_unhinted_errors() {
        let cache = Arc::new(Mutex::new(HashMap::new()));
        let endpoint = Url::parse("http://tracker.example/announce").unwrap();
        for failure in [
            anyhow::anyhow!("transport failure"),
            retry_error(None),
            retry_error(Some(TrackerRetry::After(Duration::ZERO))),
        ] {
            let permit = RetryPermit::acquire(&cache, &endpoint, Instant::now()).unwrap();
            permit.observe(&failure);
            drop(permit);
            assert!(cache.lock().is_empty());
        }
        drop(RetryPermit::acquire(&cache, &endpoint, Instant::now()).unwrap());
        assert!(cache.lock().is_empty());
        let permit = RetryPermit::acquire(&cache, &endpoint, Instant::now()).unwrap();
        permit.observe(&retry_error(Some(TrackerRetry::After(Duration::MAX))));
        drop(permit);
        assert!(matches!(
            cache.lock().get(&endpoint).unwrap().deadline,
            Some(RetryDeadline::Never)
        ));
    }

    #[test]
    fn retry_cache_is_bounded_without_evicting_hints_or_active_guards() {
        let cache = Arc::new(Mutex::new(HashMap::new()));
        let mut permits = Vec::new();
        for index in 0..MAX_RETRY_ENDPOINTS {
            let endpoint = Url::parse(&format!("http://tracker.example/{index}/announce")).unwrap();
            permits.push(RetryPermit::acquire(&cache, &endpoint, Instant::now()).unwrap());
        }
        let overflow = Url::parse("http://tracker.example/overflow/announce").unwrap();
        assert!(RetryPermit::acquire(&cache, &overflow, Instant::now()).is_err());
        for permit in &permits {
            permit.observe(&retry_error(Some(TrackerRetry::Never)));
        }
        permits.clear();
        assert_eq!(cache.lock().len(), MAX_RETRY_ENDPOINTS);
        assert!(RetryPermit::acquire(&cache, &overflow, Instant::now()).is_err());
        let retained = Url::parse("http://tracker.example/0/announce").unwrap();
        assert_eq!(
            RetryPermit::acquire(&cache, &retained, Instant::now())
                .err()
                .unwrap()
                .downcast_ref::<TrackerFailure>()
                .unwrap()
                .retry,
            Some(TrackerRetry::Never)
        );
    }

    #[test]
    fn external_ip_filter_and_family_selection_are_conservative() {
        for address in [
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "::ffff:0.0.0.0",
            "::ffff:224.0.0.1",
            "::ffff:255.255.255.255",
        ] {
            assert!(
                !usable_external(address.parse().unwrap()),
                "accepted {address}"
            );
        }
        for address in [
            "127.0.0.1",
            "192.0.2.3",
            "::1",
            "2001:db8::1",
            "::ffff:192.0.2.3",
        ] {
            assert!(
                usable_external(address.parse().unwrap()),
                "rejected {address}"
            );
        }
        let ipv4: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let ipv6: SocketAddr = "[::1]:80".parse().unwrap();
        for (source, target, only_ipv4, expected) in [
            (None, ipv4, false, true),
            (None, ipv6, false, true),
            (None, ipv6, true, false),
            (Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), ipv4, true, true),
            (Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), ipv6, false, false),
            (Some(IpAddr::V6(Ipv6Addr::LOCALHOST)), ipv4, false, false),
            (Some(IpAddr::V6(Ipv6Addr::LOCALHOST)), ipv6, false, true),
            (Some(IpAddr::V6(Ipv6Addr::LOCALHOST)), ipv6, true, false),
        ] {
            assert_eq!(compatible(source, target, only_ipv4), expected);
        }
    }

    #[test]
    fn safe_endpoint_and_typed_error_chains_do_not_expose_credentials() {
        for raw in [
            "https://username:password@tracker.example:8443/passkey/announce?token=secret",
            "http://username:password@[::1]:8080/passkey/announce?token=secret",
        ] {
            let endpoint = Url::parse(raw).unwrap();
            let rendered = safe_tracker(&endpoint);
            for secret in ["username", "password", "passkey", "token", "secret"] {
                assert!(!rendered.contains(secret));
            }
            assert!(rendered.contains(endpoint.host_str().unwrap()));
        }
        let mut error = Some(retry_error(Some(TrackerRetry::Never)));
        remember_failure(&mut error, anyhow::anyhow!("fallback failed"));
        let error = error.unwrap();
        assert_eq!(
            error.downcast_ref::<TrackerFailure>().unwrap().retry,
            Some(TrackerRetry::Never)
        );
        assert!(!format!("{error:?}").contains("fixture failure"));
        assert_eq!(HTTP_TIMEOUT, Duration::from_secs(15));
        assert!(SCRAPE_TIMEOUT <= Duration::from_secs(7680));
    }

    #[tokio::test]
    async fn scrape_failure_suppresses_cloned_scrape_and_announce() {
        for hint in ["5:never", "i1e"] {
            let server = HttpFixture::new(vec![failure_body(hint)]).await;
            let (client, stop) = client().await;
            let url = server.url();
            let error = client
                .scrape(&url, &[Id20::new([1; 20])])
                .await
                .err()
                .unwrap();
            assert!(
                error
                    .downcast_ref::<TrackerFailure>()
                    .unwrap()
                    .retry
                    .is_some()
            );
            let cloned = client.clone();
            let errors = [
                cloned
                    .scrape(&url, &[Id20::new([1; 20])])
                    .await
                    .err()
                    .unwrap(),
                cloned
                    .announce(&url, &announce_request())
                    .await
                    .err()
                    .unwrap(),
            ];
            for error in errors {
                let retry = error
                    .downcast_ref::<TrackerFailure>()
                    .unwrap()
                    .retry
                    .unwrap();
                if hint == "5:never" {
                    assert_eq!(retry, TrackerRetry::Never);
                } else {
                    assert!(
                        matches!(retry, TrackerRetry::After(delay) if !delay.is_zero() && delay <= Duration::from_secs(60))
                    );
                }
            }
            assert_eq!(server.requests.lock().len(), 1);
            stop.cancel();
            server.finish().await;
        }
    }

    #[tokio::test]
    async fn announce_failure_suppresses_scrape_but_not_other_endpoints() {
        let server = HttpFixture::new(vec![failure_body("5:never"), scrape_body()]).await;
        let (client, stop) = client().await;
        let url = server.url();
        let error = client
            .announce(&url, &announce_request())
            .await
            .err()
            .unwrap();
        assert_eq!(
            error.downcast_ref::<TrackerFailure>().unwrap().retry,
            Some(TrackerRetry::Never)
        );
        assert!(client.scrape(&url, &[Id20::new([1; 20])]).await.is_err());
        let mut other = url;
        other.set_path("/other/announce");
        let response = client.scrape(&other, &[Id20::new([1; 20])]).await.unwrap();
        assert_eq!(response.files[&Id20::new([1; 20])].downloaded, 2);
        assert_eq!(server.requests.lock().len(), 2);
        stop.cancel();
        server.finish().await;
    }

    #[tokio::test]
    async fn expired_hint_allows_scrape_and_retains_no_success_entry() {
        let server = HttpFixture::new(vec![failure_body("i1e"), scrape_body()]).await;
        let (client, stop) = client().await;
        let url = server.url();
        assert!(client.scrape(&url, &[Id20::new([1; 20])]).await.is_err());
        client
            .retries
            .lock()
            .get_mut(&endpoint_key(&url))
            .unwrap()
            .deadline = Some(RetryDeadline::Until(
            Instant::now() - Duration::from_secs(1),
        ));
        assert!(client.scrape(&url, &[Id20::new([1; 20])]).await.is_ok());
        assert!(client.retries.lock().is_empty());
        assert_eq!(server.requests.lock().len(), 2);
        stop.cancel();
        server.finish().await;
    }

    #[tokio::test]
    async fn connection_errors_redact_url_and_ipv4_policy_rejects_literal_ipv6() {
        let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = reservation.local_addr().unwrap();
        drop(reservation);
        let (client, stop) = client().await;
        let url = Url::parse(&format!(
            "http://username:password@{address}/private-key/announce?token=secret"
        ))
        .unwrap();
        let error = client
            .scrape(&url, &[Id20::new([1; 20])])
            .await
            .err()
            .unwrap();
        assert!(error.downcast_ref::<reqwest::Error>().is_some());
        let rendered = format!("{error:?}");
        for secret in ["username", "password", "private-key", "token=", "secret"] {
            assert!(!rendered.contains(secret));
        }
        let ipv4 = client.with_ipv4_only(true);
        assert!(
            ipv4.addresses(&Url::parse("http://[::1]:8080/announce").unwrap())
                .await
                .is_err()
        );
        assert!(ipv4.retries.lock().is_empty());
        stop.cancel();
    }

    #[tokio::test]
    async fn external_observations_are_informational_despite_ipv4_routing_policy() {
        let server = HttpFixture::new(vec![
            announce_body(Some("::1".parse().unwrap())),
            announce_body(Some("192.0.2.1".parse().unwrap())),
            announce_body(Some("0.0.0.0".parse().unwrap())),
        ])
        .await;
        let (client, stop) = client().await;
        let client = client.with_ipv4_only(true);
        let url = server.url();
        let response = client.announce(&url, &announce_request()).await.unwrap();
        assert_eq!(response.external_addresses.len(), 1);
        assert_eq!(
            response.external_addresses[0].address,
            "::1".parse::<IpAddr>().unwrap()
        );
        let response = client.announce(&url, &announce_request()).await.unwrap();
        assert_eq!(response.external_addresses.len(), 1);
        assert_eq!(
            response.external_addresses[0].address,
            "192.0.2.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(response.external_addresses[0].source, None);
        assert!(
            client
                .announce(&url, &announce_request())
                .await
                .unwrap()
                .external_addresses
                .is_empty()
        );
        stop.cancel();
        server.finish().await;
    }

    #[tokio::test]
    async fn dns_preference_fallback_keeps_order_and_skips_suppressed_endpoint() {
        let primary = HttpFixture::new(vec![failure_body("5:never")]).await;
        let backup = HttpFixture::new(vec![scrape_body(), scrape_body()]).await;
        let dns = DnsFixture::new(Some(format!(
            "BITTORRENT TCP:{} TCP:{}",
            primary.address.port(),
            backup.address.port()
        )))
        .await;
        let (client, stop) = client_with_dns(&dns, true).await;
        let url = Url::parse("http://tracker.example/announce?passkey=fixture-secret").unwrap();
        for _ in 0..2 {
            let response = client.scrape(&url, &[Id20::new([1; 20])]).await.unwrap();
            assert_eq!(response.files[&Id20::new([1; 20])].complete, 1);
        }
        assert_eq!(primary.requests.lock().len(), 1);
        assert_eq!(backup.requests.lock().len(), 2);
        for server in [&primary, &backup] {
            for request in server.requests.lock().iter() {
                assert!(request.starts_with("GET /scrape?passkey=fixture-secret&info_hash="));
            }
        }
        stop.cancel();
        primary.finish().await;
        backup.finish().await;
        dns.finish().await;
    }

    #[tokio::test]
    async fn dns_fallback_parse_error_keeps_original_typed_retry_failure() {
        let primary = HttpFixture::new(vec![failure_body("5:never")]).await;
        let backup = HttpFixture::new(vec![b"invalid bencode".to_vec()]).await;
        let dns = DnsFixture::new(Some(format!(
            "BITTORRENT TCP:{} TCP:{}",
            primary.address.port(),
            backup.address.port()
        )))
        .await;
        let (client, stop) = client_with_dns(&dns, true).await;
        let url = Url::parse("http://tracker.example/announce?passkey=fixture-secret").unwrap();
        let error = client
            .scrape(&url, &[Id20::new([1; 20])])
            .await
            .err()
            .unwrap();
        assert_eq!(
            error.downcast_ref::<TrackerFailure>().unwrap().retry,
            Some(TrackerRetry::Never)
        );
        assert!(!format!("{error:?}").contains("fixture-secret"));
        assert_eq!(primary.requests.lock().len(), 1);
        assert_eq!(backup.requests.lock().len(), 1);
        stop.cancel();
        primary.finish().await;
        backup.finish().await;
        dns.finish().await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn bound_http_routes_resolve_both_families_and_respect_ipv4_only() {
        let ipv4_address: IpAddr = Ipv4Addr::LOCALHOST.into();
        let ipv6_address: IpAddr = Ipv6Addr::LOCALHOST.into();
        let ipv4 = HttpFixture::new(vec![
            announce_body(Some("2001:db8::2".parse().unwrap())),
            announce_body(Some("2001:db8::2".parse().unwrap())),
        ])
        .await;
        let ipv6 = HttpFixture::bind(
            SocketAddr::new(ipv6_address, ipv4.address.port()),
            vec![announce_body(Some("192.0.2.2".parse().unwrap()))],
        )
        .await;
        let dns = DnsFixture::new(None).await;
        let (client, stop) = client_with_dns(&dns, false).await;
        let resolver = dns.resolver(false);
        let mut routes = Vec::new();
        for source in [ipv4_address, ipv6_address] {
            routes.push(TrackerRoute {
                source: Some(source),
                http: reqwest::Client::builder()
                    .no_proxy()
                    .local_address(source)
                    .dns_resolver(Arc::new(resolver.clone()))
                    .build()
                    .unwrap(),
                udp: UdpTrackerClient::new_bound(stop.clone(), None, source)
                    .await
                    .unwrap(),
            });
        }
        let client = client.with_routes(routes);
        let url = Url::parse(&format!(
            "http://tracker.example:{}/announce",
            ipv4.address.port()
        ))
        .unwrap();
        let response = client.announce(&url, &announce_request()).await.unwrap();
        assert_eq!(response.external_addresses.len(), 2);
        for (source, external) in [(ipv4_address, "2001:db8::2"), (ipv6_address, "192.0.2.2")] {
            assert!(
                response
                    .external_addresses
                    .iter()
                    .any(|observation| observation.source == Some(source)
                        && observation.address == external.parse::<IpAddr>().unwrap())
            );
        }
        let response = client
            .with_ipv4_only(true)
            .announce(&url, &announce_request())
            .await
            .unwrap();
        assert_eq!(response.external_addresses.len(), 1);
        assert_eq!(response.external_addresses[0].source, Some(ipv4_address));
        assert_eq!(
            response.external_addresses[0].address,
            "2001:db8::2".parse::<IpAddr>().unwrap()
        );
        assert_eq!(ipv4.requests.lock().len(), 2);
        assert_eq!(ipv6.requests.lock().len(), 1);
        assert!(
            ipv4.sources
                .lock()
                .iter()
                .all(|address| address.ip() == ipv4_address)
        );
        assert!(
            ipv6.sources
                .lock()
                .iter()
                .all(|address| address.ip() == ipv6_address)
        );
        stop.cancel();
        ipv4.finish().await;
        ipv6.finish().await;
        dns.finish().await;
    }

    fn dict_peer(ip: &str, port: u16) -> Vec<u8> {
        return format!("d2:ip{}:{ip}4:porti{port}ee", ip.len()).into_bytes();
    }

    fn announce_body_with_dict_peers(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut body = b"d8:intervali60e5:peersl".to_vec();
        for entry in entries {
            body.extend_from_slice(entry);
        }
        body.extend_from_slice(b"ee");
        return body;
    }

    fn sorted(mut peers: Vec<SocketAddr>) -> Vec<SocketAddr> {
        peers.sort();
        return peers;
    }

    fn addrs(values: &[&str]) -> Vec<SocketAddr> {
        return sorted(values.iter().map(|value| value.parse().unwrap()).collect());
    }

    #[tokio::test]
    async fn hostname_dict_peers_resolve_to_both_families_through_configured_resolver() {
        let server = HttpFixture::new(vec![announce_body_with_dict_peers(&[
            dict_peer("192.0.2.1", 100),
            dict_peer("Peer.Example", 200),
            dict_peer("junk host", 300),
        ])])
        .await;
        let dns = DnsFixture::new(None).await;
        let (client, stop) = client_with_dns(&dns, false).await;
        let response = client
            .announce(&server.url(), &announce_request())
            .await
            .unwrap();
        // Resolution of "peer.example" can only succeed through the fixture:
        // the system resolver cannot know a reserved .example name.
        assert_eq!(
            sorted(response.peers),
            addrs(&["192.0.2.1:100", "127.0.0.1:200", "[::1]:200"])
        );
        assert_eq!(dns.queried_names("A"), vec!["peer.example."]);
        assert_eq!(dns.queried_names("AAAA"), vec!["peer.example."]);
        stop.cancel();
        server.finish().await;
        dns.finish().await;
    }

    #[tokio::test]
    async fn hostname_dict_peers_respect_ipv4_only_policy() {
        let body = || {
            announce_body_with_dict_peers(&[
                dict_peer("::ffff:192.0.2.9", 100),
                dict_peer("2001:db8::1", 101),
                dict_peer("peer.example", 200),
            ])
        };
        let server = HttpFixture::new(vec![body(), body()]).await;
        let dns = DnsFixture::new(None).await;
        // Resolver answers both families; the client policy must drop AAAA results
        // and IPv6 literals.
        let (client, stop) = client_with_dns(&dns, false).await;
        let response = client
            .clone()
            .with_ipv4_only(true)
            .announce(&server.url(), &announce_request())
            .await
            .unwrap();
        assert_eq!(
            sorted(response.peers),
            addrs(&["192.0.2.9:100", "127.0.0.1:200"])
        );
        // Without the policy the same response keeps both families.
        let response = client
            .announce(&server.url(), &announce_request())
            .await
            .unwrap();
        assert_eq!(
            sorted(response.peers),
            addrs(&[
                "192.0.2.9:100",
                "[2001:db8::1]:101",
                "127.0.0.1:200",
                "[::1]:200"
            ])
        );
        stop.cancel();
        server.finish().await;
        dns.finish().await;
    }

    #[tokio::test]
    async fn hostname_dict_peers_obey_route_family() {
        let dns = DnsFixture::new(None).await;
        let (client, stop) = client_with_dns(&dns, false).await;
        let server = HttpFixture::new(vec![announce_body_with_dict_peers(&[dict_peer(
            "peer.example",
            200,
        )])])
        .await;
        let source: IpAddr = Ipv4Addr::LOCALHOST.into();
        let client = client.with_routes(vec![TrackerRoute {
            source: Some(source),
            http: reqwest::Client::builder()
                .no_proxy()
                .local_address(source)
                .build()
                .unwrap(),
            udp: UdpTrackerClient::new_bound(stop.clone(), None, source)
                .await
                .unwrap(),
        }]);
        let response = client
            .announce(&server.url(), &announce_request())
            .await
            .unwrap();
        assert_eq!(response.peers, addrs(&["127.0.0.1:200"]));
        stop.cancel();
        server.finish().await;
        dns.finish().await;
    }

    #[tokio::test]
    async fn duplicate_hostname_peers_are_resolved_once() {
        let server = HttpFixture::new(vec![announce_body_with_dict_peers(&[
            dict_peer("dup.example", 300),
            dict_peer("DUP.example", 300),
            dict_peer("dup.example.", 300),
            dict_peer("dup.example", 300),
        ])])
        .await;
        let dns = DnsFixture::new(None).await;
        let (client, stop) = client_with_dns(&dns, true).await;
        let response = client
            .announce(&server.url(), &announce_request())
            .await
            .unwrap();
        assert_eq!(response.peers, addrs(&["127.0.0.1:300"]));
        assert_eq!(dns.queried_names("A"), vec!["dup.example."]);
        stop.cancel();
        server.finish().await;
        dns.finish().await;
    }

    #[tokio::test]
    async fn hostname_dict_peers_are_capped_per_response() {
        let entries: Vec<_> = (0..80)
            .map(|index| dict_peer(&format!("host{index}.example"), 1000 + index))
            .collect();
        let server = HttpFixture::new(vec![announce_body_with_dict_peers(&entries)]).await;
        let dns = DnsFixture::new(None).await;
        let (client, stop) = client_with_dns(&dns, true).await;
        let response = client
            .announce(&server.url(), &announce_request())
            .await
            .unwrap();
        let limit = PeerHostLimits::default().max_hosts;
        assert_eq!(limit, 50);
        // The first `limit` distinct hostnames are resolved, the rest skipped.
        let expected: Vec<String> = (0..limit)
            .map(|index| format!("host{index}.example."))
            .collect();
        let mut queried = dns.queried_names("A");
        queried.sort();
        let mut expected_sorted = expected;
        expected_sorted.sort();
        assert_eq!(queried, expected_sorted);
        assert_eq!(response.peers.len(), limit);
        assert!(
            response
                .peers
                .iter()
                .all(|peer| peer.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST)
                    && (1000..1000 + limit as u16).contains(&peer.port()))
        );
        stop.cancel();
        server.finish().await;
        dns.finish().await;
    }

    #[tokio::test]
    async fn unresponsive_dns_does_not_fail_or_stall_the_announce() {
        let server = HttpFixture::new(vec![announce_body_with_dict_peers(&[
            dict_peer("192.0.2.1", 100),
            dict_peer("slow.example", 200),
        ])])
        .await;
        let dns = DnsFixture::silent().await;
        let (client, stop) = client_with_dns(&dns, true).await;
        let client = client.with_peer_host_limits(PeerHostLimits {
            lookup_timeout: Duration::from_millis(200),
            ..PeerHostLimits::default()
        });
        let started = Instant::now();
        let response = client
            .announce(&server.url(), &announce_request())
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(response.peers, addrs(&["192.0.2.1:100"]));
        assert!(!dns.queried_names("A").is_empty());
        stop.cancel();
        server.finish().await;
        dns.finish().await;
    }

    #[tokio::test]
    async fn overall_hostname_deadline_bounds_many_slow_lookups() {
        let mut entries = vec![dict_peer("192.0.2.1", 100)];
        entries.extend((0..30).map(|index| dict_peer(&format!("slow{index}.example"), 200)));
        let server = HttpFixture::new(vec![announce_body_with_dict_peers(&entries)]).await;
        let dns = DnsFixture::silent().await;
        let (client, stop) = client_with_dns(&dns, true).await;
        let client = client.with_peer_host_limits(PeerHostLimits {
            concurrency: 2,
            lookup_timeout: Duration::from_secs(30),
            deadline: Duration::from_millis(400),
            ..PeerHostLimits::default()
        });
        let started = Instant::now();
        let response = client
            .announce(&server.url(), &announce_request())
            .await
            .unwrap();
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(400));
        assert!(
            elapsed < Duration::from_secs(3),
            "announce took {elapsed:?}"
        );
        assert_eq!(response.peers, addrs(&["192.0.2.1:100"]));
        // Concurrency bound: only two names can have been asked in the window.
        assert!(dns.queried_names("A").len() <= 2);
        stop.cancel();
        server.finish().await;
        dns.finish().await;
    }

    #[tokio::test]
    async fn hostname_peers_fall_back_to_system_resolver_only_without_a_configured_one() {
        let server = HttpFixture::new(vec![announce_body_with_dict_peers(&[dict_peer(
            "localhost",
            400,
        )])])
        .await;
        let (client, stop) = client().await;
        let response = client
            .with_ipv4_only(true)
            .announce(&server.url(), &announce_request())
            .await
            .unwrap();
        assert_eq!(response.peers, addrs(&["127.0.0.1:400"]));
        stop.cancel();
        server.finish().await;
    }

    #[tokio::test]
    async fn bad_dict_peer_entries_do_not_fail_the_announce() {
        let server = HttpFixture::new(vec![announce_body_with_dict_peers(&[
            b"i7e".to_vec(),
            dict_peer("192.0.2.1", 100),
            b"d2:ip4:????4:porti99999ee".to_vec(),
        ])])
        .await;
        let (client, stop) = client().await;
        let response = client
            .announce(&server.url(), &announce_request())
            .await
            .unwrap();
        assert_eq!(response.peers, addrs(&["192.0.2.1:100"]));
        stop.cancel();
        server.finish().await;
    }

    #[tokio::test]
    async fn http_scrape_reports_missing_hashes_and_keeps_failures_as_errors() {
        let present = Id20::new([1; 20]);
        let absent = Id20::new([2; 20]);
        let other = Id20::new([3; 20]);
        let mut partial = b"d5:filesd20:".to_vec();
        partial.extend_from_slice(&present.0);
        partial.extend_from_slice(b"d8:completei1e10:downloadedi2e10:incompletei3ee");
        partial.extend_from_slice(b"20:");
        partial.extend_from_slice(&other.0);
        partial.extend_from_slice(b"d8:completei4e10:downloadedi5e10:incompletei6eeee");
        let server = HttpFixture::new(vec![partial, failure_body("5:never")]).await;
        let (client, stop) = client().await;
        let response = client
            .scrape(&server.url(), &[present, absent, other])
            .await
            .unwrap();
        assert_eq!(response.files.len(), 2);
        assert_eq!(response.files[&other].downloaded, 5);
        assert_eq!(response.missing, std::collections::BTreeSet::from([absent]));
        let error = client
            .scrape(&server.url(), &[present, absent])
            .await
            .unwrap_err();
        assert!(error.downcast_ref::<TrackerFailure>().is_some());
        stop.cancel();
        server.finish().await;
    }
}
