//! Which addresses an HTTP(S) request that a remote party chose may reach (SSRF mitigation).
//!
//! A web seed URL comes out of a `.torrent` or a magnet link: whoever made that file picks the
//! address that this client then sends requests to. Without a policy the file can point the
//! client at the cloud metadata service (169.254.169.254), at a service on the loopback
//! interface, or at a router on the local network.
//!
//! Everything here is pure, or an adapter over a pure function:
//!
//! - [`classify`] sorts an address into [`AddressClass`]: global, local network (allowed, with
//!   restrictions), or blocked (never allowed, with a [`BlockReason`]).
//! - [`AddressPolicy::inspect`] judges a URL before a request is made (what does not need a
//!   lookup), [`AddressPolicy::reach_of_answer`] judges the answer of a lookup, and
//!   [`AddressPolicy::admit`] applies the rules that depend on where the request came from.
//! - [`check_redirect`] judges the structure of a redirect: the limit, loops, the scheme, https
//!   to http.
//! - [`FilteringResolver`] wraps a DNS resolver and removes the addresses that are not allowed,
//!   so that a connection is only ever made to an address that passed (a second lookup is
//!   filtered again, so DNS rebinding does not help).
//! - [`UrlBlocked`] is the one error type of all of them.
//!
//! # The rules
//!
//! Always blocked: loopback, link-local (this includes the metadata address), unspecified,
//! `0.0.0.0/8`, multicast, broadcast, and ranges that are reserved or for documentation and
//! never hold a legitimate server (see [`classify`] for each). IPv6 forms that embed an IPv4
//! address are classified as that IPv4 address.
//!
//! Allowed, but "local network": RFC 1918, CGNAT (`100.64.0.0/10`), `198.18.0.0/15`, ULA
//! (`fc00::/7`) and site-local (`fec0::/10`). The rules of libtorrent's `ssrf_mitigation` apply:
//! a URL on a local-network address may not have a query string (also after a redirect), and a
//! request to a global address may not be redirected to a local-network address.
//!
//! # Trackers and `.torrent` URLs
//!
//! [`AddressPolicy::tracker`] and [`AddressPolicy::for_fetch`] are for the requests that the
//! user or a torrent file points at a tracker, or at a `.torrent` file: people run both on their
//! own machine and network, so loopback is allowed, and counts as the local network. What stays
//! is what is dangerous whoever chose the URL: the classes that are always blocked (the
//! metadata address and the other link-local addresses, multicast, ...), and the redirect
//! rule (a request to a public address may not be redirected to loopback or the local
//! network). A query string is fine there. On a loopback address a tracker URL needs a path with
//! an `announce` (or `scrape`) segment (libtorrent's rule, which asks for a path that starts with
//! `/announce`, relaxed for the trackers that keep a key in the path; it applies after a redirect
//! too), so that a tracker URL can not be used to reach the other services of the machine; a
//! `.torrent` URL has no such path.
//!
//! Redirects have rules of their own that do not depend on addresses: at most
//! [`MAX_REDIRECTS`], no loops, never from https to http.
//!
//! # Host names
//!
//! The URL rules need the address that a URL names. For an IP literal that is the URL itself.
//! For a host name it is the answer of a lookup, so the caller resolves every name before it
//! sends the request and hands the answer to [`AddressPolicy::reach_of_answer`], which gives the
//! [`Reach`] of the name (a name with a global address among its answers is global: that is
//! the address it is connected to). [`AddressPolicy::admit`] then applies the query-string and
//! redirect rules to that reach, for names and literals alike.
//!
//! Between that lookup and the connection there is another lookup, and a name can change its
//! answer (DNS rebinding). The connection is therefore pinned to the class that was judged: a
//! [`FilteringResolver::public_only`] resolver, used for the requests to names (and literals)
//! that are global, gives public addresses only, so a name that moved into a private network
//! fails the connection. Requests to local-network hops use the other resolver, which gives
//! global addresses first and local-network ones if there is no global one. Blocked addresses
//! are removed by both. The caller keeps one HTTP client (one connection pool) per resolver,
//! so a connection made for one class is never reused for the other.
//!
//! A name that does not resolve (or answers nothing) when it is judged is treated as global:
//! the connection then uses the public-only resolver, which decides at connect time.
//!
//! What is not covered: a proxy that resolves names itself (`socks5h`, an HTTP proxy). The client
//! connects to the proxy and the proxy to whatever the name means to it, so neither the
//! answer judged here nor the connection can be pinned. IP literals, redirects and every rule
//! that does not need a lookup still apply. See `WebSeedHttp` for how rqbit configures its
//! client.

use std::{
    collections::HashSet,
    fmt::{self, Display},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::{Host, Url};

#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
mod tracker_tests;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// How many redirects are followed: the sixth is refused.
pub(crate) const MAX_REDIRECTS: usize = 5;

/// Why an address is never allowed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BlockReason {
    /// `127.0.0.0/8`, `::1`: services of this machine.
    Loopback,
    /// `169.254.0.0/16`, `fe80::/10`: not routed, and where cloud providers put their metadata
    /// service (169.254.169.254).
    LinkLocal,
    /// `0.0.0.0`, `::`: connecting to it means connecting to this machine.
    Unspecified,
    /// `0.0.0.0/8` but for `0.0.0.0` itself: "this network", which several systems send to
    /// this machine.
    ThisNetwork,
    /// `224.0.0.0/4`, `ff00::/8`: not a host.
    Multicast,
    /// `255.255.255.255`: not a host.
    Broadcast,
    /// `240.0.0.0/4` (class E), `192.0.0.0/24` (IETF protocol assignments), `100::/64`
    /// (discard only), and `::/96` without an IPv4 address in it (IPv4-compatible, deprecated):
    /// not routable on the Internet, never a legitimate server, and some systems treat them as
    /// local.
    Reserved,
    /// `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, `3fff::/20`:
    /// reserved for examples. Never routed, so a request is either lost or goes to a private
    /// deployment that reused the range: neither is a web seed.
    Documentation,
}

impl Display for BlockReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            BlockReason::Loopback => "a loopback address",
            BlockReason::LinkLocal => "a link-local address",
            BlockReason::Unspecified => "an unspecified address",
            BlockReason::ThisNetwork => "in the \"this network\" range 0.0.0.0/8",
            BlockReason::Multicast => "a multicast address",
            BlockReason::Broadcast => "the broadcast address",
            BlockReason::Reserved => "in a reserved range",
            BlockReason::Documentation => "in a documentation range",
        })
    }
}

/// What kind of network an address is on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AddressClass {
    /// Routed on the Internet (or at least nothing says it is not).
    Global,
    /// A private network: allowed, but a URL on it may not have a query string, and a request to
    /// a global address may not be redirected to it.
    LocalNetwork,
    /// Never allowed.
    Blocked(BlockReason),
}

/// The class of an IP address.
///
/// IPv6 addresses that carry an IPv4 address are classified by it:
/// IPv4-mapped (`::ffff:a.b.c.d`), IPv4-compatible (`::a.b.c.d`, deprecated: blocked as
/// reserved when the IPv4 address is global, as it is routed nowhere), NAT64
/// (`64:ff9b::a.b.c.d`) and 6to4 (`2002:aabb:ccdd::/48`). The prefix of NAT64 for local use,
/// `64:ff9b:1::/48`, is a local network: its operator chose where the IPv4 address sits.
///
/// Teredo (`2001::/32`) is not looked into: it only works through a relay on the Internet, it
/// never leads to this machine's own IPv4 stack.
pub(crate) fn classify(ip: IpAddr) -> AddressClass {
    match ip {
        IpAddr::V4(ip) => classify_v4(ip),
        IpAddr::V6(ip) => classify_v6(ip),
    }
}

fn classify_v4(ip: Ipv4Addr) -> AddressClass {
    use AddressClass::{Blocked, Global, LocalNetwork};
    use BlockReason::*;
    match ip.octets() {
        [0, 0, 0, 0] => Blocked(Unspecified),
        [0, ..] => Blocked(ThisNetwork),
        [10, ..] => LocalNetwork,
        // Carrier-grade NAT, RFC 6598: the network of a provider, or a VPN.
        [100, 64..=127, ..] => LocalNetwork,
        [127, ..] => Blocked(Loopback),
        [169, 254, ..] => Blocked(LinkLocal),
        [172, 16..=31, ..] => LocalNetwork,
        [192, 0, 0, _] => Blocked(Reserved),
        [192, 0, 2, _] => Blocked(Documentation),
        [192, 168, ..] => LocalNetwork,
        // Benchmarking, RFC 2544. Not blocked: it is what the "fake IP" mode of several
        // transparent proxies answers to every lookup (198.18.0.0/16), so blocking it breaks
        // their users. It is not global either.
        [198, 18 | 19, ..] => LocalNetwork,
        [198, 51, 100, _] => Blocked(Documentation),
        [203, 0, 113, _] => Blocked(Documentation),
        [255, 255, 255, 255] => Blocked(Broadcast),
        [224..=239, ..] => Blocked(Multicast),
        [240..=255, ..] => Blocked(Reserved),
        _ => Global,
    }
}

fn embedded_v4(high: u16, low: u16) -> Ipv4Addr {
    let [a, b] = high.to_be_bytes();
    let [c, d] = low.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}

fn classify_v6(ip: Ipv6Addr) -> AddressClass {
    use AddressClass::{Blocked, Global, LocalNetwork};
    use BlockReason::*;
    if ip.is_unspecified() {
        return Blocked(Unspecified);
    }
    if ip.is_loopback() {
        return Blocked(Loopback);
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_v4(v4);
    }
    let s = ip.segments();
    match s {
        // ::a.b.c.d
        [0, 0, 0, 0, 0, 0, high, low] => match classify_v4(embedded_v4(high, low)) {
            Global => Blocked(Reserved),
            other => other,
        },
        // NAT64, RFC 6052.
        [0x64, 0xff9b, 0, 0, 0, 0, high, low] => classify_v4(embedded_v4(high, low)),
        // NAT64 for local use, RFC 8215.
        [0x64, 0xff9b, 1, ..] => LocalNetwork,
        // 6to4, RFC 3056.
        [0x2002, high, low, ..] => classify_v4(embedded_v4(high, low)),
        [0x100, 0, 0, 0, ..] => Blocked(Reserved),
        [0x2001, 0xdb8, ..] => Blocked(Documentation),
        [0x3fff, 0..=0x0fff, ..] => Blocked(Documentation),
        _ if s[0] & 0xffc0 == 0xfe80 => Blocked(LinkLocal),
        // Site-local, RFC 3879 (deprecated): private networks that still exist.
        _ if s[0] & 0xffc0 == 0xfec0 => LocalNetwork,
        // Unique local, RFC 4193.
        _ if s[0] & 0xfe00 == 0xfc00 => LocalNetwork,
        _ if s[0] & 0xff00 == 0xff00 => Blocked(Multicast),
        _ => Global,
    }
}

/// Whether the name means this machine: `localhost`, `*.localhost` (RFC 6761), with or without
/// the root dot, in any case.
pub(crate) fn is_local_hostname(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    let Some(start) = host.len().checked_sub("localhost".len()) else {
        return false;
    };
    let Some(tail) = host.get(start..) else {
        return false;
    };
    tail.eq_ignore_ascii_case("localhost") && (start == 0 || host.as_bytes()[start - 1] == b'.')
}

/// A request that the policy does not allow.
///
/// Reaches the caller either directly (from [`AddressPolicy::check_url`]) or inside a
/// `reqwest::Error` (from the redirect policy and the resolver): [`UrlBlocked::in_chain`] finds
/// it there.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub(crate) enum UrlBlocked {
    #[error("the URL scheme {0:?} is not allowed, only http and https")]
    Scheme(String),
    #[error("the URL has no host")]
    NoHost,
    #[error("the host name {0:?} means this machine")]
    LocalHostname(String),
    #[error("the address {ip} is {reason}")]
    Address { ip: IpAddr, reason: BlockReason },
    /// A lookup that only gave addresses that are not allowed.
    #[error(
        "{host:?} resolves only to addresses that are not allowed: {}",
        list_rejected(rejected)
    )]
    NoPermittedAddress {
        host: String,
        rejected: Vec<(IpAddr, BlockReason)>,
    },
    /// A lookup for a connection that may only use public addresses gave local-network ones:
    /// the name had a public address when it was judged, and has moved since (DNS rebinding),
    /// or never had one.
    #[error(
        "{host:?} resolves to the local network address {ip}, and this connection may only use public addresses"
    )]
    LocalNetworkNotAllowed { host: String, ip: IpAddr },
    #[error("the URL is on the local network address {ip}, where a query string is not allowed")]
    QueryOnLocalNetwork { ip: IpAddr },
    #[error("a redirect from a public address (or a name) to the local network address {ip}")]
    RedirectToLocalNetwork { ip: IpAddr },
    /// Only for trackers: the path is not given, a tracker URL can carry a secret in it.
    #[error(
        "a tracker on the loopback address {ip} must have a path with an \"announce\" (or \"scrape\") segment"
    )]
    LoopbackPath { ip: IpAddr },
    #[error("more than {MAX_REDIRECTS} redirects")]
    TooManyRedirects,
    #[error("a redirect back to {host:?}, a place the request has been to already")]
    RedirectLoop { host: String },
    #[error("a redirect from https to http")]
    HttpsDowngrade,
}

fn list_rejected(rejected: &[(IpAddr, BlockReason)]) -> String {
    const SHOWN: usize = 4;
    let mut text = rejected
        .iter()
        .take(SHOWN)
        .map(|(ip, reason)| format!("{ip} ({reason})"))
        .collect::<Vec<_>>()
        .join(", ");
    if rejected.len() > SHOWN {
        text.push_str(&format!(" and {} more", rejected.len() - SHOWN));
    }
    text
}

impl UrlBlocked {
    /// Whether asking again can not help: the answer comes from the URL, or from the server's
    /// way of redirecting, and does not change. Only the lookups that gave nothing allowed can
    /// change, because DNS records do.
    ///
    /// A caller that drops a web seed for good on a permanent error retries on the others.
    pub(crate) fn is_permanent(&self) -> bool {
        !matches!(
            self,
            UrlBlocked::NoPermittedAddress { .. } | UrlBlocked::LocalNetworkNotAllowed { .. }
        )
    }

    /// The policy error that caused `error`, looking through its `source()`s: the resolver of
    /// a client reports its refusals inside a `reqwest::Error`.
    pub(crate) fn in_chain<'a>(
        error: &'a (dyn std::error::Error + 'static),
    ) -> Option<&'a UrlBlocked> {
        let mut current = Some(error);
        while let Some(error) = current {
            if let Some(blocked) = error.downcast_ref::<UrlBlocked>() {
                return Some(blocked);
            }
            current = error.source();
        }
        None
    }
}

/// What a request is for, which decides how the rules treat the loopback interface and
/// the query string.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Purpose {
    /// A web seed (BEP 19): the rules of the module doc. Loopback is blocked, and a URL on the
    /// local network has no query string.
    WebSeed,
    /// An HTTP(S) tracker: loopback is allowed (people run a tracker next to the client) but
    /// counts as the local network, so a request to a public address may not be redirected to
    /// it, and a URL there needs a path that names an announce or scrape endpoint
    /// ([`tracker_path_allowed`]; libtorrent's rule: it keeps a hostile redirect from reaching
    /// the other services of the machine).
    /// A tracker URL has a query string by nature, so none of the web seed rule applies.
    Tracker,
    /// A `.torrent` file that a URL names: as a tracker, without the path rule.
    TorrentFile,
}

/// Whether `path` (of a URL, so already normalised: no `.` or `..` segments) may be requested
/// from a tracker on a loopback address: a segment of it starts with `announce`, or with
/// `scrape`, which is what the scrape of an announce URL has instead.
///
/// libtorrent only accepts a path that starts with `/announce`. That would refuse the trackers
/// that keep a key in the path (`/<passkey>/announce`), which is what most private trackers
/// have. The point is the same: the path names a tracker's endpoint, not whatever service
/// listens on that port. Anything that is not named so (`/`, `/containers/json`, `/metrics`) is
/// refused.
fn tracker_path_allowed(path: &str) -> bool {
    path.split('/')
        .any(|segment| segment.starts_with("announce") || segment.starts_with("scrape"))
}

/// The address policy.
#[derive(Clone, Debug)]
pub(crate) struct AddressPolicy {
    enforce: bool,
    purpose: Purpose,
    /// Classes to use instead of [`classify`], so that a test can run the real client against a
    /// server on loopback (127.0.0.1 as global, or as a local network) and still exercise
    /// every rule. There is no way to set it outside tests.
    #[cfg(test)]
    overrides: Vec<(IpAddr, AddressClass)>,
}

/// Where a request ends up, for the rules that are about where it came from: the class of the
/// address that it is connected to, with the blocked ones already out.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Reach {
    /// A public address.
    Global,
    /// A private network, at this address.
    LocalNetwork { ip: IpAddr },
}

/// What a URL names.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Target {
    /// A host name: the address is only known when it is resolved.
    Name,
    /// An IP literal and where it leads (never blocked). With a policy that does not enforce,
    /// always global: nothing is judged.
    Ip(Reach),
}

impl AddressPolicy {
    /// The policy of the rules above.
    pub(crate) fn enforcing() -> Self {
        Self::with_purpose(true, Purpose::WebSeed)
    }

    /// The rules for the HTTP(S) requests to a tracker: what [`Purpose::Tracker`] says, and the
    /// classes that are blocked for a web seed (link-local, the metadata address, multicast,
    /// ...) are blocked here too. Not optional: `allow_local_web_seeds` is about web seeds.
    pub(crate) fn tracker() -> Self {
        Self::with_purpose(true, Purpose::Tracker)
    }

    /// The rules for fetching a `.torrent` file by URL: [`Self::tracker`] without the rule of
    /// the path (a file can be anywhere on the server).
    pub(crate) fn for_fetch() -> Self {
        Self::with_purpose(true, Purpose::TorrentFile)
    }

    /// No address rules at all (`allow_local_web_seeds`). What is not about addresses stays:
    /// the scheme, and the limits of redirects.
    pub(crate) fn disabled() -> Self {
        Self::with_purpose(false, Purpose::WebSeed)
    }

    fn with_purpose(enforce: bool, purpose: Purpose) -> Self {
        Self {
            enforce,
            purpose,
            #[cfg(test)]
            overrides: Vec::new(),
        }
    }

    /// Whether the loopback interface is allowed (as a local network).
    fn allows_loopback(&self) -> bool {
        self.purpose != Purpose::WebSeed
    }

    /// Whether `ip` is on the loopback interface, whatever a test says its class is.
    fn is_loopback(ip: IpAddr) -> bool {
        classify(ip) == AddressClass::Blocked(BlockReason::Loopback)
    }

    pub(crate) fn new(allow_local: bool) -> Self {
        if allow_local {
            Self::disabled()
        } else {
            Self::enforcing()
        }
    }

    #[cfg(test)]
    pub(crate) fn with_class(mut self, ip: IpAddr, class: AddressClass) -> Self {
        self.overrides.push((ip, class));
        self
    }

    pub(crate) fn is_enforcing(&self) -> bool {
        self.enforce
    }

    /// The class of an address under this policy.
    pub(crate) fn classify(&self, ip: IpAddr) -> AddressClass {
        #[cfg(test)]
        if let Some((_, class)) = self.overrides.iter().find(|(over, _)| *over == ip) {
            return *class;
        }
        match classify(ip) {
            AddressClass::Blocked(BlockReason::Loopback) if self.allows_loopback() => {
                AddressClass::LocalNetwork
            }
            class => class,
        }
    }

    /// What a request to `url` needs before it may be made, without a lookup: the scheme, the
    /// names that mean this machine, and an IP literal (blocked, or on the local network
    /// with a query string). For every URL of a request, and every URL a redirect names.
    pub(crate) fn inspect(&self, url: &Url) -> Result<Target, UrlBlocked> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(UrlBlocked::Scheme(url.scheme().to_owned()));
        }
        let host = url.host().ok_or(UrlBlocked::NoHost)?;
        let ip = match host {
            Host::Domain(name) => {
                if self.blocks_local_hostname(name) {
                    return Err(UrlBlocked::LocalHostname(name.to_owned()));
                }
                return Ok(Target::Name);
            }
            Host::Ipv4(ip) => IpAddr::V4(ip),
            Host::Ipv6(ip) => IpAddr::V6(ip),
        };
        if !self.enforce {
            return Ok(Target::Ip(Reach::Global));
        }
        match self.classify(ip) {
            AddressClass::Blocked(reason) => Err(UrlBlocked::Address { ip, reason }),
            AddressClass::LocalNetwork if self.limits_query() && url.query().is_some() => {
                Err(UrlBlocked::QueryOnLocalNetwork { ip })
            }
            AddressClass::LocalNetwork => Ok(Target::Ip(Reach::LocalNetwork { ip })),
            AddressClass::Global => Ok(Target::Ip(Reach::Global)),
        }
    }

    /// [`Self::inspect`] without what it found; for the tests of the rules.
    #[cfg(test)]
    pub(crate) fn check_url(&self, url: &Url) -> Result<(), UrlBlocked> {
        self.inspect(url).map(drop)
    }

    /// The rules for a URL whose [`Reach`] is known (an IP literal, or a name that was
    /// resolved): on a local network a URL may not have a query string, and a request that
    /// came from a public address (`from`, `None` for the first request) may not be
    /// redirected to one.
    pub(crate) fn admit(
        &self,
        url: &Url,
        reach: Reach,
        from: Option<Reach>,
    ) -> Result<(), UrlBlocked> {
        if !self.enforce {
            return Ok(());
        }
        if let Reach::LocalNetwork { ip } = reach {
            if self.limits_query() && url.query().is_some() {
                return Err(UrlBlocked::QueryOnLocalNetwork { ip });
            }
            if from == Some(Reach::Global) {
                return Err(UrlBlocked::RedirectToLocalNetwork { ip });
            }
            if self.purpose == Purpose::Tracker
                && Self::is_loopback(ip)
                && !tracker_path_allowed(url.path())
            {
                return Err(UrlBlocked::LoopbackPath { ip });
            }
        }
        Ok(())
    }

    /// Whether a URL on the local network may not have a query string (web seeds only).
    fn limits_query(&self) -> bool {
        self.purpose == Purpose::WebSeed
    }

    /// Whether `name` is refused because it means this machine. Where loopback is allowed,
    /// `localhost` is a fine name for a tracker.
    fn blocks_local_hostname(&self, name: &str) -> bool {
        self.enforce && !self.allows_loopback() && is_local_hostname(name)
    }

    fn partition(&self, addresses: Vec<SocketAddr>) -> Partition {
        let mut parts = Partition::default();
        for address in addresses {
            match self.classify(address.ip()) {
                AddressClass::Global => parts.global.push(address),
                AddressClass::LocalNetwork => parts.local.push(address),
                AddressClass::Blocked(reason) => parts.rejected.push((address.ip(), reason)),
            }
        }
        parts
    }

    /// The [`Reach`] of a name, from the answer of a lookup of it: global if there is a global
    /// address (the address that it is connected to), else local network if there is a
    /// local-network address. An answer of blocked addresses only is an error. Nothing to judge
    /// (an empty answer, or a policy that does not enforce) is global.
    pub(crate) fn reach_of_answer(
        &self,
        host: &str,
        addresses: &[SocketAddr],
    ) -> Result<Reach, UrlBlocked> {
        if !self.enforce || addresses.is_empty() {
            return Ok(Reach::Global);
        }
        let parts = self.partition(addresses.to_vec());
        if !parts.global.is_empty() {
            return Ok(Reach::Global);
        }
        // The strictest: when a name has a loopback address among its local ones, the
        // connection can end up there, so the rules of loopback apply.
        let strictest = parts
            .local
            .iter()
            .find(|address| Self::is_loopback(address.ip()))
            .or(parts.local.first());
        match strictest {
            Some(address) => Ok(Reach::LocalNetwork { ip: address.ip() }),
            None => Err(UrlBlocked::NoPermittedAddress {
                host: host.to_owned(),
                rejected: parts.rejected,
            }),
        }
    }

    /// The addresses of an answer that may be connected to.
    ///
    /// Blocked addresses are dropped. Local-network addresses are dropped too when there is a
    /// global one: a name that is on the Internet has no business pointing into a private
    /// network. If nothing is left of a non-empty answer, it is an error.
    pub(crate) fn filter_addresses(
        &self,
        host: &str,
        addresses: Vec<SocketAddr>,
    ) -> Result<Vec<SocketAddr>, UrlBlocked> {
        if !self.enforce || addresses.is_empty() {
            return Ok(addresses);
        }
        let parts = self.partition(addresses);
        if !parts.global.is_empty() {
            return Ok(parts.global);
        }
        if !parts.local.is_empty() {
            return Ok(parts.local);
        }
        Err(UrlBlocked::NoPermittedAddress {
            host: host.to_owned(),
            rejected: parts.rejected,
        })
    }

    /// The addresses of an answer for a connection that may only go to public addresses: the
    /// global ones. Local-network addresses alone are [`UrlBlocked::LocalNetworkNotAllowed`],
    /// blocked ones alone [`UrlBlocked::NoPermittedAddress`].
    pub(crate) fn filter_public_addresses(
        &self,
        host: &str,
        addresses: Vec<SocketAddr>,
    ) -> Result<Vec<SocketAddr>, UrlBlocked> {
        if !self.enforce || addresses.is_empty() {
            return Ok(addresses);
        }
        let parts = self.partition(addresses);
        if !parts.global.is_empty() {
            return Ok(parts.global);
        }
        match parts.local.first() {
            Some(address) => Err(UrlBlocked::LocalNetworkNotAllowed {
                host: host.to_owned(),
                ip: address.ip(),
            }),
            None => Err(UrlBlocked::NoPermittedAddress {
                host: host.to_owned(),
                rejected: parts.rejected,
            }),
        }
    }
}

/// The addresses of an answer, by class.
#[derive(Default)]
struct Partition {
    global: Vec<SocketAddr>,
    local: Vec<SocketAddr>,
    rejected: Vec<(IpAddr, BlockReason)>,
}

fn same_place(a: &Url, b: &Url) -> bool {
    let mut a = a.clone();
    let mut b = b.clone();
    a.set_fragment(None);
    b.set_fragment(None);
    a == b
}

/// The rules of a redirect that do not depend on addresses, for the redirect to `next` after
/// the requests to `previous` (the first one first, the one that answered with the redirect
/// last).
///
/// In this order: at most [`MAX_REDIRECTS`]; the scheme; no loops (the same URL again, the
/// fragment ignored); never from https to http. `next` is absolute (`Url::join` resolves a
/// relative `Location`).
pub(crate) fn check_redirect(previous: &[Url], next: &Url) -> Result<(), UrlBlocked> {
    if previous.len() > MAX_REDIRECTS {
        return Err(UrlBlocked::TooManyRedirects);
    }
    if !matches!(next.scheme(), "http" | "https") {
        return Err(UrlBlocked::Scheme(next.scheme().to_owned()));
    }
    if previous.iter().any(|seen| same_place(seen, next)) {
        return Err(UrlBlocked::RedirectLoop {
            host: next.host_str().unwrap_or_default().to_owned(),
        });
    }
    if previous.last().is_some_and(|from| from.scheme() == "https") && next.scheme() == "http" {
        return Err(UrlBlocked::HttpsDowngrade);
    }
    Ok(())
}

/// A DNS resolver that only gives the addresses that the policy allows.
///
/// The connector connects to what the resolver returns and to nothing else, so the check and
/// the connection can not disagree (no time-of-check to time-of-use gap, and a second lookup
/// that gives another answer is filtered again).
///
/// IP literals do not go through the resolver in the connector (hyper-util's `call_async`
/// parses the host first), so the URL checks of [`AddressPolicy`] are needed as well. They
/// do go through it when a SOCKS proxy that resolves locally is used; they are filtered then.
#[derive(Clone)]
pub(crate) struct FilteringResolver {
    inner: Arc<dyn Resolve>,
    policy: AddressPolicy,
    /// Names that are not filtered (lowercase): the hosts of proxies that the operator
    /// configured. The client resolves the proxy's name with the same resolver.
    trusted: Arc<HashSet<String>>,
    /// Only global addresses are given ([`AddressPolicy::filter_public_addresses`]).
    public_only: bool,
}

impl FilteringResolver {
    pub(crate) fn new(
        inner: Arc<dyn Resolve>,
        policy: AddressPolicy,
        trusted: HashSet<String>,
    ) -> Self {
        Self {
            inner,
            policy,
            trusted: Arc::new(trusted),
            public_only: false,
        }
    }

    /// The resolver for connections that were judged to go to public addresses: a name that
    /// has moved into a private network since fails here.
    pub(crate) fn public_only(mut self) -> Self {
        self.public_only = true;
        self
    }
}

impl Resolve for FilteringResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        if !self.policy.is_enforcing() || self.trusted.contains(&host.to_ascii_lowercase()) {
            return self.inner.resolve(name);
        }
        if self.policy.blocks_local_hostname(&host) {
            let error: BoxError = UrlBlocked::LocalHostname(host).into();
            return Box::pin(async move { Err(error) });
        }
        let lookup = self.inner.resolve(name);
        let policy = self.policy.clone();
        let public_only = self.public_only;
        Box::pin(async move {
            let answer: Vec<SocketAddr> = lookup.await?.collect();
            let allowed = if public_only {
                policy.filter_public_addresses(&host, answer)?
            } else {
                policy.filter_addresses(&host, answer)?
            };
            Ok::<Addrs, BoxError>(Box::new(allowed.into_iter()))
        })
    }
}
