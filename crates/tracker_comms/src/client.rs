#![allow(clippy::needless_return)]

mod address;
mod http;
mod retry;
mod routes;
mod udp;

#[cfg(test)]
mod peer_host_tests;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use futures::future::BoxFuture;
use librqbit_core::hash_id::Id20;
use parking_lot::Mutex;
use tokio::time::Instant;
use url::Url;

use crate::{
    TrackerDnsResolver, TrackerExternalAddress, TrackerFailure, UdpTrackerClient,
    tracker_comms_http::TrackerRequestEvent,
};
use address::PeerHostLimits;
use retry::{RetryEntry, endpoint_key, suppressed};

const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const SCRAPE_TIMEOUT: Duration = Duration::from_secs(7680);

#[derive(Clone)]
pub struct TrackerRoute {
    pub source: Option<IpAddr>,
    pub http: reqwest::Client,
    pub udp: UdpTrackerClient,
}

/// Makes the HTTP(S) requests of a [`TrackerClient`] in place of the `http` client of its
/// routes, so that the owner can decide which URLs a tracker request may go to (the address
/// policy of the session, with the redirects that it follows).
pub trait TrackerHttpGate: Send + Sync {
    /// GET `url` through the route bound to `source` (`None`: the route without a source
    /// address), following redirects as the gate sees fit, giving up after `timeout` per
    /// request. An error must not contain the URL: it holds the tracker's secrets.
    fn get(
        &self,
        source: Option<IpAddr>,
        url: Url,
        timeout: Duration,
    ) -> BoxFuture<'_, anyhow::Result<reqwest::Response>>;
}

/// Judges the addresses that the host of a UDP tracker resolved to (given the host, for the
/// error): the ones to use, or an error if none may be used.
pub type TrackerAddressFilter =
    Arc<dyn Fn(&str, Vec<SocketAddr>) -> anyhow::Result<Vec<SocketAddr>> + Send + Sync>;

#[derive(Clone)]
pub struct TrackerClient {
    routes: Arc<Vec<TrackerRoute>>,
    http_gate: Option<Arc<dyn TrackerHttpGate>>,
    address_filter: Option<TrackerAddressFilter>,
    resolver: Option<TrackerDnsResolver>,
    ipv4_only: bool,
    peer_host_limits: PeerHostLimits,
    retries: Arc<Mutex<HashMap<Url, RetryEntry>>>,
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

fn has_retry_hint(error: &anyhow::Error) -> bool {
    return error
        .downcast_ref::<TrackerFailure>()
        .is_some_and(|failure| failure.retry.is_some());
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
            http_gate: None,
            address_filter: None,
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

    /// Send the HTTP(S) requests through `gate` instead of the `http` client of the routes
    /// (which are then not used for requests).
    pub fn with_http_gate(mut self, gate: Arc<dyn TrackerHttpGate>) -> Self {
        self.http_gate = Some(gate);
        return self;
    }

    /// Judge the addresses of every UDP tracker host (and of every IP literal, as a host).
    pub fn with_address_filter(mut self, filter: TrackerAddressFilter) -> Self {
        self.address_filter = Some(filter);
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
}
