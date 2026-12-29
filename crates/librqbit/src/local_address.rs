#![allow(clippy::needless_return)]

//! The local address a remote peer sees us as, for BEP 40 canonical peer
//! priority.
//!
//! BEP 40 requires both ends to hash the same pair of addresses, so our side
//! must be the address the *peer* sees, not whatever we bound locally (often
//! `0.0.0.0`, or a private or VPN-internal address).
//!
//! Precedence, for a remote of a given family:
//!
//! 1. Remote in a loopback, private or link-local network (same scope as us):
//!    the routing-derived local address toward that remote.
//! 2. Otherwise, the first available of
//!    a. a consensus of BEP 10 `yourip` values from connected peers: at least
//!    [`MIN_YOURIP_REPORTERS`] distinct public reporters that agree and are a
//!    strict majority of all usable reports of that family (a single peer is
//!    never trusted, as BEP 40 requires),
//!    b. the most frequently reported tracker (BEP 24) external address,
//!    c. the DHT's latest observed external address.
//!
//!    A port-mapping (UPnP) external address would slot in after (b), but the
//!    UPnP forwarder does not currently learn or expose one.
//! 3. Fallback: the routing-derived local address toward the remote (honouring
//!    the session's bind device), then the session's listen address if it is
//!    a specific address of the remote's family.
//!
//! External sources (a-c) must be globally routable: unspecified, multicast,
//! broadcast, loopback, private and link-local addresses are ignored.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};

use parking_lot::Mutex;

/// Reporting peers remembered at once; the oldest report is evicted first.
const YOURIP_CAPACITY: usize = 256;
/// Reports older than this no longer count towards the consensus.
const YOURIP_MAX_AGE: Duration = Duration::from_secs(30 * 60);
/// Distinct reporters that must agree before a `yourip` value is believed.
const MIN_YOURIP_REPORTERS: usize = 2;
/// How long a derived local address is reused before it is recomputed.
const CACHE_TTL: Duration = Duration::from_secs(5);

/// How a remote address relates to the local host's networks.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Scope {
    Loopback,
    /// Private, unique-local, shared (CGNAT) or link-local.
    Local,
    Public,
}

fn canonical(address: IpAddr) -> IpAddr {
    return address.to_canonical();
}

fn is_private_v4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    return address.is_private()
        || address.is_link_local()
        || (octets[0] == 100 && (octets[1] & 0xc0) == 0x40);
}

fn is_local_v6(address: Ipv6Addr) -> bool {
    let first = address.segments()[0];
    return (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80;
}

pub(crate) fn scope_of(address: IpAddr) -> Scope {
    return match canonical(address) {
        address if address.is_loopback() => Scope::Loopback,
        IpAddr::V4(address) if is_private_v4(address) => Scope::Local,
        IpAddr::V6(address) if is_local_v6(address) => Scope::Local,
        _ => Scope::Public,
    };
}

/// Whether `address` can be what a remote in another network sees us as.
pub(crate) fn usable_external(address: IpAddr) -> bool {
    let address = canonical(address);
    return !address.is_unspecified()
        && !address.is_multicast()
        && !matches!(address, IpAddr::V4(address) if address.is_broadcast())
        && scope_of(address) == Scope::Public;
}

/// Whether `address` is plausible as a local address at all.
fn usable_local(address: IpAddr) -> bool {
    let address = canonical(address);
    return !address.is_unspecified()
        && !address.is_multicast()
        && !matches!(address, IpAddr::V4(address) if address.is_broadcast());
}

/// Inputs gathered from the rest of the session when the cache is cold.
#[derive(Clone, Debug, Default)]
pub(crate) struct LocalAddressSources {
    /// Source address the OS would use to reach the remote.
    pub routed: Option<IpAddr>,
    /// Tracker-reported external addresses, oldest first.
    pub tracker: Vec<IpAddr>,
    /// DHT-observed external addresses.
    pub dht: Vec<IpAddr>,
    /// The session's listen address.
    pub listen: Option<IpAddr>,
}

/// The most frequent usable external address of the remote's family; ties go
/// to the most recently listed one.
fn plurality(addresses: &[IpAddr], remote_is_v4: bool) -> Option<IpAddr> {
    let mut counts: HashMap<IpAddr, (usize, usize)> = HashMap::new();
    for (index, address) in addresses.iter().copied().map(canonical).enumerate() {
        if address.is_ipv4() != remote_is_v4 || !usable_external(address) {
            continue;
        }
        let entry = counts.entry(address).or_default();
        entry.0 += 1;
        entry.1 = index;
    }
    return counts
        .into_iter()
        .max_by_key(|(_, rank)| *rank)
        .map(|(address, _)| address);
}

/// `yourip` consensus over `(reporter, reported)` pairs with distinct
/// reporters: needs >= [`MIN_YOURIP_REPORTERS`] agreeing public reporters and
/// a strict majority of all usable reports of the remote's family.
pub(crate) fn yourip_consensus(
    reports: impl Iterator<Item = (IpAddr, IpAddr)>,
    remote_is_v4: bool,
) -> Option<IpAddr> {
    let mut counts: HashMap<IpAddr, usize> = HashMap::new();
    let mut total = 0usize;
    for (reporter, reported) in reports {
        let reported = canonical(reported);
        if reported.is_ipv4() != remote_is_v4
            || !usable_external(reported)
            || scope_of(reporter) != Scope::Public
        {
            continue;
        }
        total += 1;
        *counts.entry(reported).or_default() += 1;
    }
    let (address, count) = counts
        .into_iter()
        .max_by_key(|(address, count)| (*count, *address))?;
    if count >= MIN_YOURIP_REPORTERS && count * 2 > total {
        return Some(address);
    }
    return None;
}

/// Pure selection of the local address a `remote` sees; see the module docs.
pub(crate) fn select_local_address(
    remote: IpAddr,
    sources: &LocalAddressSources,
    consensus: Option<IpAddr>,
) -> Option<IpAddr> {
    let remote = canonical(remote);
    let remote_is_v4 = remote.is_ipv4();
    let same_family = |address: IpAddr| canonical(address).is_ipv4() == remote_is_v4;
    let routed = sources
        .routed
        .filter(|address| same_family(*address) && usable_local(*address))
        .map(canonical);

    if scope_of(remote) != Scope::Public && routed.is_some() {
        return routed;
    }
    let external = consensus
        .filter(|address| same_family(*address) && usable_external(*address))
        .map(canonical)
        .or_else(|| plurality(&sources.tracker, remote_is_v4))
        .or_else(|| plurality(&sources.dht, remote_is_v4));
    if external.is_some() {
        return external;
    }
    if routed.is_some() {
        return routed;
    }
    return sources
        .listen
        .filter(|address| same_family(*address) && usable_local(*address))
        .map(canonical);
}

struct YourIpReport {
    reported: IpAddr,
    sequence: u64,
    at: Instant,
}

#[derive(Default)]
struct Inner {
    yourip: HashMap<IpAddr, YourIpReport>,
    next_sequence: u64,
    cache: HashMap<(bool, Scope), (Instant, Option<IpAddr>)>,
}

/// Session-wide record of `yourip` observations plus a short-lived cache of
/// the derived local address per `(family, remote scope)`.
#[derive(Default)]
pub(crate) struct LocalAddressTracker {
    inner: Mutex<Inner>,
}

impl LocalAddressTracker {
    /// Records the address `reporter` says it sees us as. One entry per
    /// reporter, so a single peer cannot outvote the others.
    pub fn record_yourip(&self, reporter: IpAddr, reported: IpAddr, now: Instant) {
        let reporter = canonical(reporter);
        let reported = canonical(reported);
        let mut inner = self.inner.lock();
        let changed = inner
            .yourip
            .get(&reporter)
            .is_none_or(|previous| previous.reported != reported);
        if !inner.yourip.contains_key(&reporter) && inner.yourip.len() >= YOURIP_CAPACITY {
            let oldest = inner
                .yourip
                .iter()
                .min_by_key(|(_, report)| report.sequence)
                .map(|(reporter, _)| *reporter);
            if let Some(oldest) = oldest {
                inner.yourip.remove(&oldest);
            }
        }
        let sequence = inner.next_sequence;
        inner.next_sequence += 1;
        inner.yourip.insert(
            reporter,
            YourIpReport {
                reported,
                sequence,
                at: now,
            },
        );
        if changed {
            inner.cache.clear();
        }
    }

    /// Drops cached results, e.g. after new tracker observations arrive.
    pub fn invalidate(&self) {
        self.inner.lock().cache.clear();
    }

    /// The local address `remote` sees us as. `gather` runs only on a cache
    /// miss and may perform syscalls.
    pub fn resolve(
        &self,
        remote: IpAddr,
        now: Instant,
        gather: impl FnOnce() -> LocalAddressSources,
    ) -> Option<IpAddr> {
        let remote = canonical(remote);
        let key = (remote.is_ipv4(), scope_of(remote));
        if let Some((at, address)) = self.inner.lock().cache.get(&key).copied()
            && now.saturating_duration_since(at) < CACHE_TTL
        {
            return address;
        }
        let sources = gather();
        let mut inner = self.inner.lock();
        let consensus = yourip_consensus(
            inner
                .yourip
                .iter()
                .filter(|(_, report)| now.saturating_duration_since(report.at) < YOURIP_MAX_AGE)
                .map(|(reporter, report)| (*reporter, report.reported)),
            remote.is_ipv4(),
        );
        let address = select_local_address(remote, &sources, consensus);
        inner.cache.insert(key, (now, address));
        return address;
    }

    #[cfg(test)]
    fn yourip_len(&self) -> usize {
        return self.inner.lock().yourip.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        return text.parse().unwrap();
    }

    fn reports(entries: &[(&str, &str)]) -> Vec<(IpAddr, IpAddr)> {
        return entries.iter().map(|(a, b)| (ip(a), ip(b))).collect();
    }

    #[test]
    fn loopback_and_private_remotes_use_routing_address() {
        let sources = LocalAddressSources {
            routed: Some(ip("192.168.1.5")),
            tracker: vec![ip("203.0.113.9")],
            ..Default::default()
        };
        let consensus = Some(ip("198.51.100.7"));
        for remote in ["192.168.1.77", "10.1.2.3", "169.254.1.1", "100.64.0.9"] {
            assert_eq!(
                select_local_address(ip(remote), &sources, consensus),
                Some(ip("192.168.1.5")),
                "{remote}"
            );
        }
        let loopback = LocalAddressSources {
            routed: Some(ip("127.0.0.1")),
            ..sources.clone()
        };
        assert_eq!(
            select_local_address(ip("127.0.0.1"), &loopback, consensus),
            Some(ip("127.0.0.1"))
        );
        let v6 = LocalAddressSources {
            routed: Some(ip("fd00::5")),
            ..Default::default()
        };
        assert_eq!(
            select_local_address(ip("fd00::77"), &v6, None),
            Some(ip("fd00::5"))
        );
    }

    #[test]
    fn public_remote_prefers_consensus_then_tracker_then_dht() {
        let mut sources = LocalAddressSources {
            routed: Some(ip("192.168.1.5")),
            tracker: vec![ip("203.0.113.9")],
            dht: vec![ip("203.0.113.50")],
            listen: Some(ip("192.168.1.5")),
        };
        let remote = ip("8.8.8.8");
        assert_eq!(
            select_local_address(remote, &sources, Some(ip("198.51.100.7"))),
            Some(ip("198.51.100.7"))
        );
        assert_eq!(
            select_local_address(remote, &sources, None),
            Some(ip("203.0.113.9"))
        );
        sources.tracker.clear();
        assert_eq!(
            select_local_address(remote, &sources, None),
            Some(ip("203.0.113.50"))
        );
        sources.dht.clear();
        assert_eq!(
            select_local_address(remote, &sources, None),
            Some(ip("192.168.1.5"))
        );
    }

    #[test]
    fn tracker_addresses_use_plurality_and_ignore_unusable() {
        let sources = LocalAddressSources {
            tracker: vec![
                ip("203.0.113.1"),
                ip("203.0.113.2"),
                ip("203.0.113.2"),
                ip("0.0.0.0"),
                ip("10.0.0.1"),
                ip("224.0.0.1"),
                ip("255.255.255.255"),
                ip("127.0.0.1"),
            ],
            ..Default::default()
        };
        assert_eq!(
            select_local_address(ip("8.8.8.8"), &sources, None),
            Some(ip("203.0.113.2"))
        );
    }

    #[test]
    fn family_mismatch_is_ignored() {
        let sources = LocalAddressSources {
            routed: Some(ip("192.168.1.5")),
            tracker: vec![ip("203.0.113.9")],
            dht: vec![ip("203.0.113.50")],
            listen: Some(ip("192.168.1.5")),
        };
        assert_eq!(
            select_local_address(ip("2001:db8::1"), &sources, Some(ip("198.51.100.7"))),
            None
        );
        assert_eq!(select_local_address(ip("fd00::1"), &sources, None), None);
        let v6 = LocalAddressSources {
            tracker: vec![ip("2001:db8::99")],
            ..sources
        };
        assert_eq!(
            select_local_address(ip("2001:db8::1"), &v6, None),
            Some(ip("2001:db8::99"))
        );
        assert_eq!(
            select_local_address(ip("8.8.8.8"), &v6, None),
            Some(ip("203.0.113.50"))
        );
    }

    #[test]
    fn mapped_v4_remote_is_treated_as_v4() {
        let sources = LocalAddressSources {
            tracker: vec![ip("203.0.113.9")],
            ..Default::default()
        };
        assert_eq!(
            select_local_address(ip("::ffff:8.8.8.8"), &sources, None),
            Some(ip("203.0.113.9"))
        );
    }

    #[test]
    fn nothing_known_yields_none_and_listen_is_last_resort() {
        let mut sources = LocalAddressSources::default();
        assert_eq!(select_local_address(ip("8.8.8.8"), &sources, None), None);
        sources.listen = Some(ip("0.0.0.0"));
        assert_eq!(select_local_address(ip("8.8.8.8"), &sources, None), None);
        sources.listen = Some(ip("192.168.1.5"));
        assert_eq!(
            select_local_address(ip("8.8.8.8"), &sources, None),
            Some(ip("192.168.1.5"))
        );
    }

    #[test]
    fn consensus_needs_two_distinct_agreeing_reporters() {
        assert_eq!(
            yourip_consensus(reports(&[("1.1.1.1", "203.0.113.9")]).into_iter(), true),
            None,
            "a single reporter must not be trusted"
        );
        assert_eq!(
            yourip_consensus(
                reports(&[("1.1.1.1", "203.0.113.9"), ("2.2.2.2", "203.0.113.9")]).into_iter(),
                true
            ),
            Some(ip("203.0.113.9"))
        );
    }

    #[test]
    fn consensus_needs_strict_majority() {
        assert_eq!(
            yourip_consensus(
                reports(&[
                    ("1.1.1.1", "203.0.113.9"),
                    ("2.2.2.2", "203.0.113.9"),
                    ("3.3.3.3", "203.0.113.5"),
                    ("4.4.4.4", "203.0.113.5"),
                ])
                .into_iter(),
                true
            ),
            None,
            "a tie is not a majority"
        );
        assert_eq!(
            yourip_consensus(
                reports(&[
                    ("1.1.1.1", "203.0.113.9"),
                    ("2.2.2.2", "203.0.113.9"),
                    ("3.3.3.3", "203.0.113.9"),
                    ("4.4.4.4", "203.0.113.5"),
                ])
                .into_iter(),
                true
            ),
            Some(ip("203.0.113.9")),
            "a single liar is outvoted"
        );
    }

    #[test]
    fn consensus_ignores_local_reporters_unusable_values_and_other_family() {
        assert_eq!(
            yourip_consensus(
                reports(&[
                    ("192.168.1.2", "203.0.113.9"),
                    ("127.0.0.1", "203.0.113.9"),
                    ("2.2.2.2", "203.0.113.9"),
                ])
                .into_iter(),
                true
            ),
            None,
            "private and loopback reporters do not count"
        );
        assert_eq!(
            yourip_consensus(
                reports(&[
                    ("1.1.1.1", "10.0.0.1"),
                    ("2.2.2.2", "10.0.0.1"),
                    ("3.3.3.3", "0.0.0.0"),
                    ("4.4.4.4", "0.0.0.0"),
                ])
                .into_iter(),
                true
            ),
            None
        );
        assert_eq!(
            yourip_consensus(
                reports(&[
                    ("1.1.1.1", "2001:db8::9"),
                    ("2.2.2.2", "2001:db8::9"),
                    ("3.3.3.3", "203.0.113.9"),
                ])
                .into_iter(),
                true
            ),
            None,
            "other-family reports are neither votes nor counted"
        );
    }

    #[test]
    fn resolver_applies_consensus_and_one_reporter_cannot_dominate() {
        let tracker = LocalAddressTracker::default();
        let now = Instant::now();
        let sources = || LocalAddressSources {
            routed: Some(ip("192.168.1.5")),
            tracker: vec![ip("203.0.113.1")],
            ..Default::default()
        };
        // One reporter repeating itself (and changing its claim) is one vote.
        for claim in ["198.51.100.7", "198.51.100.7", "198.51.100.8"] {
            tracker.record_yourip(ip("1.1.1.1"), ip(claim), now);
        }
        assert_eq!(tracker.yourip_len(), 1);
        assert_eq!(
            tracker.resolve(ip("8.8.8.8"), now, sources),
            Some(ip("203.0.113.1")),
            "falls through to the tracker without a consensus"
        );
        tracker.record_yourip(ip("2.2.2.2"), ip("198.51.100.8"), now);
        assert_eq!(
            tracker.resolve(ip("8.8.8.8"), now, sources),
            Some(ip("198.51.100.8")),
            "a new report invalidates the cache"
        );
        // Private remotes are unaffected by external knowledge.
        assert_eq!(
            tracker.resolve(ip("192.168.1.9"), now, sources),
            Some(ip("192.168.1.5"))
        );
    }

    #[test]
    fn resolver_expires_old_reports_and_caches_within_ttl() {
        let tracker = LocalAddressTracker::default();
        let now = Instant::now();
        tracker.record_yourip(ip("1.1.1.1"), ip("198.51.100.7"), now);
        tracker.record_yourip(ip("2.2.2.2"), ip("198.51.100.7"), now);
        let calls = std::cell::Cell::new(0);
        let sources = || {
            calls.set(calls.get() + 1);
            return LocalAddressSources::default();
        };
        assert_eq!(
            tracker.resolve(ip("8.8.8.8"), now, sources),
            Some(ip("198.51.100.7"))
        );
        assert_eq!(
            tracker.resolve(ip("9.9.9.9"), now + Duration::from_secs(1), sources),
            Some(ip("198.51.100.7"))
        );
        assert_eq!(calls.get(), 1, "second lookup is served from the cache");
        let later = now + YOURIP_MAX_AGE + Duration::from_secs(1);
        assert_eq!(tracker.resolve(ip("8.8.8.8"), later, sources), None);
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn yourip_observations_are_bounded() {
        let tracker = LocalAddressTracker::default();
        let now = Instant::now();
        for index in 0..(YOURIP_CAPACITY * 2) {
            let index = u32::try_from(index).unwrap();
            let reporter = IpAddr::V4(Ipv4Addr::from(0x0100_0000 + index));
            tracker.record_yourip(reporter, ip("198.51.100.7"), now);
        }
        assert_eq!(tracker.yourip_len(), YOURIP_CAPACITY);
    }
}
