use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use anyhow::Context;
use futures::StreamExt;
use tokio::time::{Instant, timeout};
use url::Url;

use super::{TrackerClient, TrackerRoute, safe_tracker};

/// Bounds for resolving hostnames found in dictionary-model peer lists
/// (BEP 3 allows a DNS name as the peer `ip`). They keep a slow or hostile
/// DNS server from stalling announces.
#[derive(Clone, Copy, Debug)]
pub(super) struct PeerHostLimits {
    /// Distinct `(host, port)` pairs resolved per response; extras are skipped.
    pub(super) max_hosts: usize,
    /// Lookups in flight at once.
    pub(super) concurrency: usize,
    /// Budget for a single lookup.
    pub(super) lookup_timeout: Duration,
    /// Budget for all lookups of one response.
    pub(super) deadline: Duration,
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

type IndexedLookup = (
    usize,
    Result<anyhow::Result<Vec<SocketAddr>>, tokio::time::error::Elapsed>,
);

struct HostLookups {
    resolved: Vec<(usize, Vec<SocketAddr>)>,
    failed: usize,
    timed_out: bool,
}

pub(super) fn normalize_ip(address: IpAddr) -> IpAddr {
    if let IpAddr::V6(ipv6) = address
        && let Some(ipv4) = ipv6.to_ipv4_mapped()
    {
        return IpAddr::V4(ipv4);
    }
    return address;
}

pub(super) fn usable_external(address: IpAddr) -> bool {
    let address = normalize_ip(address);
    return !address.is_unspecified()
        && !address.is_multicast()
        && !matches!(address, IpAddr::V4(address) if address.is_broadcast());
}

pub(super) fn compatible(source: Option<IpAddr>, address: SocketAddr, ipv4_only: bool) -> bool {
    return (!ipv4_only || address.is_ipv4())
        && source.is_none_or(|source| {
            usable_external(source)
                && (!ipv4_only || source.is_ipv4())
                && source.is_ipv4() == address.is_ipv4()
        });
}

fn normalize_socket(address: SocketAddr) -> SocketAddr {
    if let IpAddr::V4(ipv4) = normalize_ip(address.ip()) {
        return SocketAddr::new(ipv4.into(), address.port());
    }
    return address;
}

impl TrackerClient {
    pub(super) async fn urls(&self, url: &Url) -> anyhow::Result<Vec<Url>> {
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

    async fn lookup_indexed(&self, index: usize, host: String, port: u16) -> IndexedLookup {
        let result = timeout(
            self.peer_host_limits.lookup_timeout,
            self.lookup(&host, port),
        )
        .await;
        return (index, result);
    }

    async fn lookup_hosts(&self, hosts: &[(String, u16)]) -> HostLookups {
        let limits = self.peer_host_limits;
        let deadline = Instant::now() + limits.deadline;
        let mut lookups = futures::stream::iter(
            hosts
                .iter()
                .cloned()
                .enumerate()
                .map(|(index, (host, port))| self.lookup_indexed(index, host, port)),
        )
        .buffer_unordered(limits.concurrency.max(1));
        let mut result = HostLookups {
            resolved: Vec::new(),
            failed: 0,
            timed_out: false,
        };
        loop {
            match tokio::time::timeout_at(deadline, lookups.next()).await {
                Ok(Some((index, Ok(Ok(addresses))))) => result.resolved.push((index, addresses)),
                Ok(Some(_)) => result.failed += 1,
                Ok(None) => break,
                Err(_) => {
                    result.timed_out = true;
                    break;
                }
            }
        }
        return result;
    }

    /// Resolve hostname peers from a dictionary-model peer list through the
    /// same resolver as tracker hosts, then apply the address filters used for
    /// tracker addresses and announce peers. Failures are dropped.
    pub(super) async fn resolve_peer_hosts(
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
        let HostLookups {
            mut resolved,
            failed,
            timed_out,
        } = self.lookup_hosts(&unique).await;
        // Deterministic order regardless of lookup completion order.
        resolved.sort_by_key(|(index, _)| *index);
        let mut peers = Vec::new();
        for address in resolved
            .into_iter()
            .flat_map(|(_, addresses)| addresses)
            .map(normalize_socket)
        {
            if compatible(route.source, address, self.ipv4_only) && !peers.contains(&address) {
                peers.push(address);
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

    pub(super) async fn addresses(&self, url: &Url) -> anyhow::Result<Vec<SocketAddr>> {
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
        for address in addresses.into_iter().map(normalize_socket) {
            if (!self.ipv4_only || address.is_ipv4()) && !filtered.contains(&address) {
                filtered.push(address);
            }
        }
        // UDP is sent to these addresses as they are. (An HTTP(S) request resolves its host
        // again, and is judged by the gate that makes it.)
        if url.scheme() == "udp"
            && let Some(filter) = &self.address_filter
        {
            filtered = filter(host, filtered)?;
        }
        anyhow::ensure!(!filtered.is_empty(), "tracker has no usable address");
        return Ok(filtered);
    }
}
