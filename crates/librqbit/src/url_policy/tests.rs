use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::Arc,
};

use parking_lot::Mutex;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::Url;

use super::{
    AddressClass::{self, Blocked, Global, LocalNetwork},
    AddressPolicy, BlockReason, FilteringResolver, MAX_REDIRECTS, Reach, Target, UrlBlocked,
    check_redirect, classify, is_local_hostname,
};

type Answer = Result<Vec<IpAddr>, String>;

/// A resolver that answers from a script, and counts the lookups, for the tests here and the
/// ones of the clients that use the policy.
#[derive(Default)]
pub(crate) struct FakeResolver {
    /// For each host name, the answers of its successive lookups; the last one repeats.
    answers: Mutex<HashMap<String, VecDeque<Answer>>>,
    lookups: Mutex<Vec<String>>,
}

impl FakeResolver {
    pub(crate) fn new() -> Arc<Self> {
        Arc::default()
    }

    pub(crate) fn answer(&self, host: &str, addresses: &[&str]) {
        self.push(
            host,
            Ok(addresses.iter().map(|a| a.parse().unwrap()).collect()),
        );
    }

    pub(crate) fn fail(&self, host: &str, message: &str) {
        self.push(host, Err(message.to_owned()));
    }

    fn push(&self, host: &str, answer: Answer) {
        self.answers
            .lock()
            .entry(host.to_owned())
            .or_default()
            .push_back(answer);
    }

    pub(crate) fn lookups(&self) -> Vec<String> {
        self.lookups.lock().clone()
    }
}

impl Resolve for FakeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        self.lookups.lock().push(host.clone());
        let answer = {
            let mut answers = self.answers.lock();
            let queue = answers.entry(host.clone()).or_default();
            if queue.len() > 1 {
                queue.pop_front()
            } else {
                queue.front().cloned()
            }
        };
        Box::pin(async move {
            match answer {
                Some(Ok(addresses)) => Ok(Box::new(
                    addresses
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, 0))
                        .collect::<Vec<_>>()
                        .into_iter(),
                ) as Addrs),
                Some(Err(message)) => Err(message.into()),
                None => Err(format!("no answer scripted for {host}").into()),
            }
        })
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn url(text: &str) -> Url {
    Url::parse(text).unwrap()
}

fn class(text: &str) -> AddressClass {
    classify(ip(text))
}

// ---------------------------------------------------------------------------------------------
// classify
// ---------------------------------------------------------------------------------------------

#[test]
fn ipv4_ranges_are_classified_at_their_first_and_last_address_and_just_outside() {
    use BlockReason::*;
    let table: &[(&str, AddressClass)] = &[
        // 0.0.0.0/8
        ("0.0.0.0", Blocked(Unspecified)),
        ("0.0.0.1", Blocked(ThisNetwork)),
        ("0.255.255.255", Blocked(ThisNetwork)),
        ("1.0.0.0", Global),
        // 10.0.0.0/8
        ("9.255.255.255", Global),
        ("10.0.0.0", LocalNetwork),
        ("10.255.255.255", LocalNetwork),
        ("11.0.0.0", Global),
        // 100.64.0.0/10
        ("100.63.255.255", Global),
        ("100.64.0.0", LocalNetwork),
        ("100.127.255.255", LocalNetwork),
        ("100.128.0.0", Global),
        // 127.0.0.0/8
        ("126.255.255.255", Global),
        ("127.0.0.0", Blocked(Loopback)),
        ("127.0.0.1", Blocked(Loopback)),
        ("127.255.255.255", Blocked(Loopback)),
        ("128.0.0.0", Global),
        // 169.254.0.0/16
        ("169.253.255.255", Global),
        ("169.254.0.0", Blocked(LinkLocal)),
        ("169.254.169.254", Blocked(LinkLocal)),
        ("169.254.255.255", Blocked(LinkLocal)),
        ("169.255.0.0", Global),
        // 172.16.0.0/12
        ("172.15.255.255", Global),
        ("172.16.0.0", LocalNetwork),
        ("172.31.255.255", LocalNetwork),
        ("172.32.0.0", Global),
        // 192.0.0.0/24
        ("191.255.255.255", Global),
        ("192.0.0.0", Blocked(Reserved)),
        ("192.0.0.255", Blocked(Reserved)),
        ("192.0.1.0", Global),
        // 192.0.2.0/24
        ("192.0.1.255", Global),
        ("192.0.2.0", Blocked(Documentation)),
        ("192.0.2.255", Blocked(Documentation)),
        ("192.0.3.0", Global),
        // 192.168.0.0/16
        ("192.167.255.255", Global),
        ("192.168.0.0", LocalNetwork),
        ("192.168.255.255", LocalNetwork),
        ("192.169.0.0", Global),
        // 198.18.0.0/15
        ("198.17.255.255", Global),
        ("198.18.0.0", LocalNetwork),
        ("198.19.255.255", LocalNetwork),
        ("198.20.0.0", Global),
        // 198.51.100.0/24
        ("198.51.99.255", Global),
        ("198.51.100.0", Blocked(Documentation)),
        ("198.51.100.255", Blocked(Documentation)),
        ("198.51.101.0", Global),
        // 203.0.113.0/24
        ("203.0.112.255", Global),
        ("203.0.113.0", Blocked(Documentation)),
        ("203.0.113.255", Blocked(Documentation)),
        ("203.0.114.0", Global),
        // 224.0.0.0/4, 240.0.0.0/4, broadcast
        ("223.255.255.255", Global),
        ("224.0.0.0", Blocked(Multicast)),
        ("224.0.0.251", Blocked(Multicast)),
        ("239.255.255.255", Blocked(Multicast)),
        ("240.0.0.0", Blocked(Reserved)),
        ("255.255.255.254", Blocked(Reserved)),
        ("255.255.255.255", Blocked(Broadcast)),
        // addresses of real servers
        ("1.1.1.1", Global),
        ("8.8.8.8", Global),
        ("93.184.216.34", Global),
    ];
    for (text, expected) in table {
        assert_eq!(class(text), *expected, "{text}");
    }
}

#[test]
fn ipv6_ranges_are_classified_at_their_first_and_last_address_and_just_outside() {
    use BlockReason::*;
    let table: &[(&str, AddressClass)] = &[
        ("::", Blocked(Unspecified)),
        ("::1", Blocked(Loopback)),
        // fe80::/10
        ("fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Global),
        ("fe80::", Blocked(LinkLocal)),
        ("fe80::1", Blocked(LinkLocal)),
        (
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            Blocked(LinkLocal),
        ),
        // fec0::/10: site-local, a private network
        ("fec0::", LocalNetwork),
        ("feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", LocalNetwork),
        // fc00::/7
        ("fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Global),
        ("fc00::", LocalNetwork),
        ("fd12:3456::1", LocalNetwork),
        ("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", LocalNetwork),
        ("fe00::", Global),
        // ff00::/8
        ("feff::", LocalNetwork),
        ("ff00::", Blocked(Multicast)),
        ("ff02::1", Blocked(Multicast)),
        (
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            Blocked(Multicast),
        ),
        // 100::/64
        ("100::", Blocked(Reserved)),
        ("100::ffff:ffff:ffff:ffff", Blocked(Reserved)),
        ("100:0:0:1::", Global),
        ("101::", Global),
        // 2001:db8::/32
        ("2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", Global),
        ("2001:db8::", Blocked(Documentation)),
        (
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            Blocked(Documentation),
        ),
        ("2001:db9::", Global),
        // 3fff::/20
        ("3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Global),
        ("3fff::", Blocked(Documentation)),
        (
            "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff",
            Blocked(Documentation),
        ),
        ("3fff:1000::", Global),
        // real servers
        ("2606:4700:4700::1111", Global),
        ("2001:4860:4860::8888", Global),
        ("2a00:1450:4001:81b::200e", Global),
    ];
    for (text, expected) in table {
        assert_eq!(class(text), *expected, "{text}");
    }
}

#[test]
fn ipv4_mapped_addresses_are_classified_as_the_ipv4_address() {
    use BlockReason::*;
    let table: &[(&str, AddressClass)] = &[
        ("::ffff:0.0.0.0", Blocked(Unspecified)),
        ("::ffff:0.0.0.1", Blocked(ThisNetwork)),
        ("::ffff:127.0.0.1", Blocked(Loopback)),
        ("::ffff:7f00:1", Blocked(Loopback)),
        ("::ffff:127.255.255.255", Blocked(Loopback)),
        ("::ffff:169.254.169.254", Blocked(LinkLocal)),
        ("::ffff:a9fe:a9fe", Blocked(LinkLocal)),
        ("::ffff:224.0.0.1", Blocked(Multicast)),
        ("::ffff:255.255.255.255", Blocked(Broadcast)),
        ("::ffff:240.0.0.1", Blocked(Reserved)),
        ("::ffff:192.0.2.1", Blocked(Documentation)),
        ("::ffff:10.0.0.1", LocalNetwork),
        ("::ffff:172.16.0.1", LocalNetwork),
        ("::ffff:192.168.1.1", LocalNetwork),
        ("::ffff:100.64.0.1", LocalNetwork),
        ("::ffff:8.8.8.8", Global),
        ("::ffff:808:808", Global),
        // Not mapped: one bit off.
        ("::fffe:7f00:1", Global),
        ("::1:ffff:7f00:1", Global),
        ("1::ffff:7f00:1", Global),
    ];
    for (text, expected) in table {
        assert_eq!(class(text), *expected, "{text}");
    }
}

#[test]
fn ipv4_compatible_addresses_are_blocked_or_classified_as_the_ipv4_address() {
    use BlockReason::*;
    let table: &[(&str, AddressClass)] = &[
        // Deprecated and routed nowhere: even a global IPv4 address in it is not allowed.
        ("::808:808", Blocked(Reserved)),
        ("::101:101", Blocked(Reserved)),
        ("::1:0", Blocked(ThisNetwork)),
        ("::ffff:ffff", Blocked(Broadcast)),
        ("::7f00:1", Blocked(Loopback)),
        ("::a9fe:a9fe", Blocked(LinkLocal)),
        ("::e000:1", Blocked(Multicast)),
        ("::a00:1", LocalNetwork),
        ("::c0a8:101", LocalNetwork),
        ("::2", Blocked(ThisNetwork)),
        ("::ffff:0:0", Blocked(Unspecified)),
        // The first address that is not in ::/96.
        ("0:0:0:0:0:1:0:0", Global),
    ];
    for (text, expected) in table {
        assert_eq!(class(text), *expected, "{text}");
    }
}

#[test]
fn nat64_addresses_are_classified_as_the_ipv4_address() {
    use BlockReason::*;
    let table: &[(&str, AddressClass)] = &[
        ("64:ff9b::7f00:1", Blocked(Loopback)),
        ("64:ff9b::127.0.0.1", Blocked(Loopback)),
        ("64:ff9b::a9fe:a9fe", Blocked(LinkLocal)),
        ("64:ff9b::0.0.0.0", Blocked(Unspecified)),
        ("64:ff9b::e000:1", Blocked(Multicast)),
        ("64:ff9b::ffff:ffff", Blocked(Broadcast)),
        ("64:ff9b::a00:1", LocalNetwork),
        ("64:ff9b::c0a8:1", LocalNetwork),
        // A global IPv4 address stays reachable: that is what NAT64 is for.
        ("64:ff9b::808:808", Global),
        ("64:ff9b::1.1.1.1", Global),
        // The local-use prefix, RFC 8215, is a private network.
        ("64:ff9b:1::", LocalNetwork),
        ("64:ff9b:1:ffff:ffff:ffff:ffff:ffff", LocalNetwork),
        // Outside of both.
        ("64:ff9b:2::7f00:1", Global),
        ("64:ff9a::7f00:1", Global),
        ("64:ff9c::7f00:1", Global),
        ("65:ff9b::7f00:1", Global),
        ("64:ff9b::1:7f00:1", Global),
    ];
    for (text, expected) in table {
        assert_eq!(class(text), *expected, "{text}");
    }
}

#[test]
fn six_to_four_addresses_are_classified_as_the_ipv4_address() {
    use BlockReason::*;
    let table: &[(&str, AddressClass)] = &[
        ("2002:7f00:1::", Blocked(Loopback)),
        ("2002:7f00:1:abcd::1", Blocked(Loopback)),
        ("2002:a9fe:a9fe::1", Blocked(LinkLocal)),
        ("2002::", Blocked(Unspecified)),
        ("2002:0:1::", Blocked(ThisNetwork)),
        ("2002:e000:1::", Blocked(Multicast)),
        ("2002:ffff:ffff::", Blocked(Broadcast)),
        ("2002:a00:1::", LocalNetwork),
        ("2002:c0a8:101::", LocalNetwork),
        ("2002:808:808::1", Global),
        // Outside of 2002::/16.
        ("2001:ffff:7f00:1::", Global),
        ("2003:7f00:1::", Global),
    ];
    for (text, expected) in table {
        assert_eq!(class(text), *expected, "{text}");
    }
}

#[test]
fn local_host_names() {
    for name in [
        "localhost",
        "LOCALHOST",
        "LocalHost",
        "localhost.",
        "localhost..",
        "a.localhost",
        "a.b.LOCALHOST.",
        "evil.example.localhost",
    ] {
        assert!(is_local_hostname(name), "{name}");
    }
    for name in [
        "",
        ".",
        "local",
        "localhos",
        "notlocalhost",
        "xlocalhost.com",
        "localhost.example.com",
        "localhostx",
        "localhost.local",
        "example.com",
        "é.localhost.é",
        "ééééééé",
    ] {
        assert!(!is_local_hostname(name), "{name}");
    }
    // A multi-byte character right where the check cuts the string.
    assert!(!is_local_hostname("éocalhost"));
    assert!(!is_local_hostname("aéocalhost"));
}

// ---------------------------------------------------------------------------------------------
// check_url
// ---------------------------------------------------------------------------------------------

#[test]
fn urls_that_are_allowed() {
    let policy = AddressPolicy::enforcing();
    for text in [
        "http://example.com/",
        "https://example.com:8443/a/b.bin?x=1",
        "http://8.8.8.8/",
        "https://[2606:4700:4700::1111]/seed/",
        "http://[2606:4700:4700::1111]:8080/?a=b",
        "http://10.0.0.1/seed/",
        "http://10.255.255.255:8080/a/b",
        "http://172.16.5.4/",
        "http://192.168.1.10/files/#fragment",
        "http://100.64.0.1/",
        "http://198.18.0.1/",
        "http://[fd00::1]/x",
        "http://[::ffff:10.0.0.1]/x",
        "http://[::ffff:8.8.8.8]/x",
        "http://[64:ff9b::808:808]/",
        "http://[2002:808:808::1]/",
        // The host is what follows the @, whatever precedes it looks like.
        "http://127.0.0.1@example.com/",
        "http://127.0.0.1:80@8.8.8.8/",
        "http://localhost:80@example.com/",
        // Names that only contain the word.
        "http://localhost.example.com/",
        "http://notlocalhost/",
        // A query on a name is fine: its address is not known here.
        "http://nas.lan/files?token=1",
    ] {
        assert_eq!(policy.check_url(&url(text)), Ok(()), "{text}");
    }
}

#[test]
fn urls_on_blocked_addresses() {
    use BlockReason::*;
    let policy = AddressPolicy::enforcing();
    let table: &[(&str, &str, BlockReason)] = &[
        ("http://127.0.0.1/", "127.0.0.1", Loopback),
        ("http://127.0.0.1:8080/a?b=c", "127.0.0.1", Loopback),
        ("https://127.255.255.254/", "127.255.255.254", Loopback),
        // Other spellings of an IPv4 address are parsed into it by the URL parser.
        ("http://127.1/", "127.0.0.1", Loopback),
        ("http://2130706433/", "127.0.0.1", Loopback),
        ("http://0x7f.0.0.1/", "127.0.0.1", Loopback),
        ("http://0177.0.0.1/", "127.0.0.1", Loopback),
        ("http://%31%32%37.0.0.1/", "127.0.0.1", Loopback),
        ("http://127.0.0.1./", "127.0.0.1", Loopback),
        ("http://[::1]/", "::1", Loopback),
        ("http://[0:0:0:0:0:0:0:1]:80/", "::1", Loopback),
        // Reported as written: the class is the one of the IPv4 address in it.
        ("http://[::ffff:127.0.0.1]/", "::ffff:127.0.0.1", Loopback),
        ("http://[::ffff:7f00:1]/", "::ffff:127.0.0.1", Loopback),
        ("http://[64:ff9b::7f00:1]/", "64:ff9b::7f00:1", Loopback),
        ("http://[2002:7f00:1::]/", "2002:7f00:1::", Loopback),
        ("http://[::7f00:1]/", "::7f00:1", Loopback),
        (
            "http://169.254.169.254/latest/meta-data/",
            "169.254.169.254",
            LinkLocal,
        ),
        (
            "http://[::ffff:169.254.169.254]/",
            "::ffff:169.254.169.254",
            LinkLocal,
        ),
        ("http://[fe80::1]/", "fe80::1", LinkLocal),
        ("http://0.0.0.0/", "0.0.0.0", Unspecified),
        ("http://0.0.0.0:3030/", "0.0.0.0", Unspecified),
        ("http://0/", "0.0.0.0", Unspecified),
        ("http://[::]/", "::", Unspecified),
        ("http://0.1.2.3/", "0.1.2.3", ThisNetwork),
        ("http://224.0.0.1/", "224.0.0.1", Multicast),
        ("http://[ff02::1]/", "ff02::1", Multicast),
        ("http://255.255.255.255/", "255.255.255.255", Broadcast),
        ("http://250.1.1.1/", "250.1.1.1", Reserved),
        ("http://192.0.0.1/", "192.0.0.1", Reserved),
        ("http://192.0.2.7/", "192.0.2.7", Documentation),
        ("http://[2001:db8::1]/", "2001:db8::1", Documentation),
        // Credentials do not change where the connection goes.
        ("http://user:secret@127.0.0.1/", "127.0.0.1", Loopback),
        ("http://example.com@127.0.0.1/", "127.0.0.1", Loopback),
        (
            "http://example.com:80@169.254.169.254/",
            "169.254.169.254",
            LinkLocal,
        ),
        ("http://127.0.0.1\\@example.com/", "127.0.0.1", Loopback),
    ];
    for (text, address, reason) in table {
        assert_eq!(
            policy.check_url(&url(text)),
            Err(UrlBlocked::Address {
                ip: ip(address),
                reason: *reason
            }),
            "{text}"
        );
    }
}

#[test]
fn names_that_mean_this_machine_are_blocked() {
    let policy = AddressPolicy::enforcing();
    for (text, host) in [
        ("http://localhost/", "localhost"),
        ("http://LOCALHOST:8080/a", "localhost"),
        ("http://localhost./", "localhost."),
        ("http://foo.localhost/", "foo.localhost"),
        ("https://a.b.localhost.:1/", "a.b.localhost."),
    ] {
        assert_eq!(
            policy.check_url(&url(text)),
            Err(UrlBlocked::LocalHostname(host.to_owned())),
            "{text}"
        );
    }
}

#[test]
fn a_query_string_is_not_allowed_on_a_local_network_address() {
    let policy = AddressPolicy::enforcing();
    for (text, address) in [
        ("http://10.0.0.1/a?b=1", "10.0.0.1"),
        ("http://192.168.1.1/?", "192.168.1.1"),
        ("http://172.31.0.1/file.bin?token=abc", "172.31.0.1"),
        ("http://100.64.0.1/?x", "100.64.0.1"),
        ("http://198.19.0.1/?x", "198.19.0.1"),
        ("http://[fd00::1]/?x", "fd00::1"),
        ("http://[fec0::1]/?x", "fec0::1"),
        ("http://[::ffff:10.0.0.1]/?x", "::ffff:10.0.0.1"),
        ("http://user@10.0.0.1/?x", "10.0.0.1"),
        ("https://10.0.0.1:8443/a/?x=1#frag", "10.0.0.1"),
    ] {
        assert_eq!(
            policy.check_url(&url(text)),
            Err(UrlBlocked::QueryOnLocalNetwork { ip: ip(address) }),
            "{text}"
        );
    }
    // No query: a `?` inside the fragment, or none at all.
    for text in [
        "http://10.0.0.1/a",
        "http://10.0.0.1/a#x?y",
        "http://192.168.1.1/",
        "http://[fd00::1]/",
    ] {
        assert_eq!(policy.check_url(&url(text)), Ok(()), "{text}");
    }
    // Global addresses may have one.
    assert_eq!(policy.check_url(&url("http://8.8.8.8/?a=b")), Ok(()));
    assert_eq!(policy.check_url(&url("http://[2606:4700::1]/?a")), Ok(()));
}

#[test]
fn schemes_other_than_http_and_https_are_not_allowed() {
    for policy in [AddressPolicy::enforcing(), AddressPolicy::disabled()] {
        for (text, scheme) in [
            ("ftp://example.com/a", "ftp"),
            ("file:///etc/passwd", "file"),
            ("gopher://8.8.8.8/", "gopher"),
            ("data:text/plain,a", "data"),
            ("ws://example.com/", "ws"),
        ] {
            assert_eq!(
                policy.check_url(&url(text)),
                Err(UrlBlocked::Scheme(scheme.to_owned())),
                "{text}"
            );
        }
    }
}

#[test]
fn a_disabled_policy_checks_nothing_but_the_scheme() {
    let policy = AddressPolicy::disabled();
    assert!(!policy.is_enforcing());
    for text in [
        "http://127.0.0.1/",
        "http://127.0.0.1:8080/?x=1",
        "http://[::1]/",
        "http://169.254.169.254/latest/meta-data/",
        "http://0.0.0.0/",
        "http://224.0.0.1/",
        "http://255.255.255.255/",
        "http://localhost/",
        "http://foo.localhost/",
        "http://10.0.0.1/?x=1",
        "http://[fd00::1]/?x",
    ] {
        assert_eq!(policy.check_url(&url(text)), Ok(()), "{text}");
    }
    assert!(AddressPolicy::enforcing().is_enforcing());
    assert!(AddressPolicy::new(false).is_enforcing());
    assert!(!AddressPolicy::new(true).is_enforcing());
}

#[test]
fn a_class_override_replaces_the_class_of_one_address() {
    let policy = AddressPolicy::enforcing()
        .with_class(ip("127.0.0.1"), Global)
        .with_class(ip("127.0.0.3"), LocalNetwork);
    assert_eq!(policy.check_url(&url("http://127.0.0.1/?q")), Ok(()));
    assert_eq!(
        policy.check_url(&url("http://127.0.0.3/?q")),
        Err(UrlBlocked::QueryOnLocalNetwork {
            ip: ip("127.0.0.3")
        })
    );
    assert_eq!(
        policy.classify(ip("127.0.0.2")),
        Blocked(BlockReason::Loopback)
    );
}

// ---------------------------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------------------------

#[test]
fn only_a_lookup_that_gave_nothing_allowed_is_not_permanent() {
    let permanent = [
        UrlBlocked::Scheme("ftp".into()),
        UrlBlocked::NoHost,
        UrlBlocked::LocalHostname("localhost".into()),
        UrlBlocked::Address {
            ip: ip("127.0.0.1"),
            reason: BlockReason::Loopback,
        },
        UrlBlocked::QueryOnLocalNetwork { ip: ip("10.0.0.1") },
        UrlBlocked::RedirectToLocalNetwork { ip: ip("10.0.0.1") },
        UrlBlocked::TooManyRedirects,
        UrlBlocked::RedirectLoop { host: "a".into() },
        UrlBlocked::HttpsDowngrade,
    ];
    for error in permanent {
        assert!(error.is_permanent(), "{error}");
    }
    assert!(
        !UrlBlocked::NoPermittedAddress {
            host: "a".into(),
            rejected: vec![(ip("127.0.0.1"), BlockReason::Loopback)],
        }
        .is_permanent()
    );
    // The name may be back on a public address the next time.
    assert!(
        !UrlBlocked::LocalNetworkNotAllowed {
            host: "a".into(),
            ip: ip("10.0.0.1"),
        }
        .is_permanent()
    );
}

#[test]
fn error_messages_say_what_was_refused_and_never_the_query() {
    let mut messages = Vec::new();
    for text in [
        "http://127.0.0.1/a?secret=1",
        "http://169.254.169.254/?secret=1",
        "http://10.0.0.1/?secret=1",
    ] {
        messages.push(
            AddressPolicy::enforcing()
                .check_url(&url(text))
                .unwrap_err()
                .to_string(),
        );
    }
    assert_eq!(
        messages,
        [
            "the address 127.0.0.1 is a loopback address",
            "the address 169.254.169.254 is a link-local address",
            "the URL is on the local network address 10.0.0.1, where a query string is not allowed",
        ]
    );
    let decision = redirect_decision(
        &[url("http://a.example/x?secret=1")],
        &url("http://a.example/x?secret=1"),
        &AddressPolicy::enforcing(),
    );
    let Decision::Refuse(error) = decision else {
        panic!("a loop was followed");
    };
    assert!(!error.to_string().contains("secret"), "{error}");
    assert!(error.to_string().contains("a.example"), "{error}");
}

#[test]
fn every_block_reason_has_a_message_that_reads_after_the_address() {
    for (reason, text) in [
        (BlockReason::Loopback, "a loopback address"),
        (BlockReason::LinkLocal, "a link-local address"),
        (BlockReason::Unspecified, "an unspecified address"),
        (
            BlockReason::ThisNetwork,
            "in the \"this network\" range 0.0.0.0/8",
        ),
        (BlockReason::Multicast, "a multicast address"),
        (BlockReason::Broadcast, "the broadcast address"),
        (BlockReason::Reserved, "in a reserved range"),
        (BlockReason::Documentation, "in a documentation range"),
    ] {
        assert_eq!(reason.to_string(), text);
        let error = UrlBlocked::Address {
            ip: ip("192.0.2.1"),
            reason,
        };
        assert_eq!(
            error.to_string(),
            format!("the address 192.0.2.1 is {text}")
        );
    }
}

#[test]
fn the_rejected_addresses_of_a_lookup_are_listed_up_to_four() {
    let rejected: Vec<_> = (1..=6)
        .map(|n| (ip(&format!("127.0.0.{n}")), BlockReason::Loopback))
        .collect();
    let error = UrlBlocked::NoPermittedAddress {
        host: "evil.test".into(),
        rejected: rejected[..2].to_vec(),
    };
    assert_eq!(
        error.to_string(),
        "\"evil.test\" resolves only to addresses that are not allowed: \
         127.0.0.1 (a loopback address), 127.0.0.2 (a loopback address)"
    );
    let error = UrlBlocked::NoPermittedAddress {
        host: "evil.test".into(),
        rejected,
    };
    let text = error.to_string();
    assert!(
        text.contains("127.0.0.4 (a loopback address) and 2 more"),
        "{text}"
    );
    assert!(!text.contains("127.0.0.5"), "{text}");
}

#[test]
fn in_chain_finds_the_policy_error_among_the_sources() {
    #[derive(Debug, thiserror::Error)]
    #[error("outer")]
    struct Outer(#[source] Box<dyn std::error::Error + Send + Sync>);

    let inner = UrlBlocked::HttpsDowngrade;
    let direct: &(dyn std::error::Error + 'static) = &inner;
    assert_eq!(
        UrlBlocked::in_chain(direct),
        Some(&UrlBlocked::HttpsDowngrade)
    );

    let wrapped = Outer(Box::new(Outer(Box::new(UrlBlocked::TooManyRedirects))));
    assert_eq!(
        UrlBlocked::in_chain(&wrapped),
        Some(&UrlBlocked::TooManyRedirects)
    );

    let unrelated = Outer(Box::new(std::io::Error::other("nothing")));
    assert_eq!(UrlBlocked::in_chain(&unrelated), None);
}

// ---------------------------------------------------------------------------------------------
// the rules of a redirect, in the order that `WebSeedHttp::send_range` applies them
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Decision {
    Follow,
    Refuse(UrlBlocked),
}

/// What `send_range` does with a redirect to `next` for what the URLs say (an IP literal has its
/// address judged; a name would be looked up, which the real client does and this does not):
/// [`check_redirect`], then [`AddressPolicy::inspect`] and [`AddressPolicy::admit`] with the
/// reach of the request that was redirected. The tests of the client itself, against servers,
/// are in `session/web_seed_http/tests.rs`.
pub(super) fn redirect_decision(previous: &[Url], next: &Url, policy: &AddressPolicy) -> Decision {
    if let Err(error) = check_redirect(previous, next) {
        return Decision::Refuse(error);
    }
    let target = match policy.inspect(next) {
        Ok(target) => target,
        Err(error) => return Decision::Refuse(error),
    };
    let Target::Ip(reach) = target else {
        return Decision::Follow;
    };
    let from = match previous.last().map(|from| policy.inspect(from)) {
        Some(Ok(Target::Ip(reach))) => reach,
        _ => Reach::Global,
    };
    match policy.admit(next, reach, Some(from)) {
        Ok(()) => Decision::Follow,
        Err(error) => Decision::Refuse(error),
    }
}

fn urls(texts: &[&str]) -> Vec<Url> {
    texts.iter().map(|text| url(text)).collect()
}

fn decide(previous: &[&str], next: &str) -> Decision {
    redirect_decision(&urls(previous), &url(next), &AddressPolicy::enforcing())
}

fn refused(previous: &[&str], next: &str) -> UrlBlocked {
    match decide(previous, next) {
        Decision::Refuse(error) => error,
        Decision::Follow => panic!("{previous:?} -> {next} was followed"),
    }
}

#[test]
fn ordinary_redirects_are_followed() {
    for (previous, next) in [
        (&["http://example.com/a"][..], "http://example.com/b"),
        (&["http://example.com/a"], "http://other.example/b?x=1"),
        (&["http://example.com/a"], "https://example.com/a"),
        (&["https://example.com/a"], "https://cdn.example.net/a"),
        (&["http://example.com/a"], "http://8.8.8.8/a?x=1"),
        (&["http://8.8.8.8/a"], "http://example.com/a"),
        (&["http://8.8.8.8/a"], "http://1.1.1.1:8080/a"),
        (&["http://example.com/a"], "http://[2606:4700::1]/a"),
        // A different query is another URL, not a loop.
        (&["http://example.com/a?x=1"], "http://example.com/a?x=2"),
        (&["http://example.com/a"], "http://example.com/a?x=2"),
        (&["http://example.com/a"], "http://example.com:8080/a"),
        (&["http://example.com/a"], "https://example.com/a"),
    ] {
        assert_eq!(
            decide(previous, next),
            Decision::Follow,
            "{previous:?} {next}"
        );
    }
}

#[test]
fn at_most_five_redirects_are_followed() {
    let chain: Vec<String> = (0..8).map(|n| format!("http://example.com/{n}")).collect();
    for redirects_so_far in 1..=MAX_REDIRECTS {
        let previous: Vec<&str> = chain[..redirects_so_far]
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(
            decide(&previous, "http://example.com/next"),
            Decision::Follow,
            "redirect number {redirects_so_far}"
        );
    }
    let previous: Vec<&str> = chain[..MAX_REDIRECTS + 1]
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(
        refused(&previous, "http://example.com/next"),
        UrlBlocked::TooManyRedirects
    );
    let previous: Vec<&str> = chain.iter().map(String::as_str).collect();
    assert_eq!(
        refused(&previous, "http://example.com/next"),
        UrlBlocked::TooManyRedirects
    );
}

#[test]
fn a_redirect_to_a_place_that_was_visited_is_a_loop() {
    assert_eq!(
        refused(&["http://example.com/a"], "http://example.com/a"),
        UrlBlocked::RedirectLoop {
            host: "example.com".into()
        }
    );
    assert_eq!(
        refused(
            &[
                "http://example.com/a",
                "http://example.com/b",
                "http://example.com/c"
            ],
            "http://example.com/a"
        ),
        UrlBlocked::RedirectLoop {
            host: "example.com".into()
        }
    );
    assert_eq!(
        refused(
            &[
                "http://example.com/a",
                "http://example.com/b",
                "http://example.com/c"
            ],
            "http://example.com/b"
        ),
        UrlBlocked::RedirectLoop {
            host: "example.com".into()
        }
    );
    // The fragment is not sent: the same request.
    assert_eq!(
        refused(
            &["http://example.com/a?x=1"],
            "http://example.com/a?x=1#top"
        ),
        UrlBlocked::RedirectLoop {
            host: "example.com".into()
        }
    );
    assert_eq!(
        refused(&["http://example.com/a#one"], "http://example.com/a#two"),
        UrlBlocked::RedirectLoop {
            host: "example.com".into()
        }
    );
    // Same path on another host or scheme or port is not the same place.
    assert_eq!(
        decide(&["http://example.com/a"], "http://www.example.com/a"),
        Decision::Follow
    );
}

#[test]
fn a_redirect_from_https_to_http_is_refused() {
    assert_eq!(
        refused(&["https://example.com/a"], "http://example.com/a"),
        UrlBlocked::HttpsDowngrade
    );
    assert_eq!(
        refused(&["https://example.com/a"], "http://other.example/b"),
        UrlBlocked::HttpsDowngrade
    );
    assert_eq!(
        refused(
            &["http://example.com/a", "https://example.com/b"],
            "http://example.com/c"
        ),
        UrlBlocked::HttpsDowngrade
    );
    // Upgrades, and http to http, are fine.
    assert_eq!(
        decide(&["http://example.com/a"], "https://example.com/b"),
        Decision::Follow
    );
    assert_eq!(
        decide(&["http://example.com/a"], "http://example.com/b"),
        Decision::Follow
    );
}

#[test]
fn a_redirect_to_another_scheme_is_refused() {
    for next in [
        "ftp://example.com/a",
        "file:///etc/passwd",
        "gopher://8.8.8.8/",
    ] {
        assert!(matches!(
            refused(&["http://example.com/a"], next),
            UrlBlocked::Scheme(_)
        ));
    }
}

#[test]
fn a_redirect_to_a_blocked_address_is_refused() {
    use BlockReason::*;
    for (previous, next, address, reason) in [
        (
            "http://example.com/a",
            "http://127.0.0.1/a",
            "127.0.0.1",
            Loopback,
        ),
        (
            "http://8.8.8.8/a",
            "http://127.0.0.1:3030/a",
            "127.0.0.1",
            Loopback,
        ),
        ("https://8.8.8.8/a", "https://[::1]/a", "::1", Loopback),
        (
            "http://8.8.8.8/a",
            "http://[::ffff:127.0.0.1]/a",
            "::ffff:127.0.0.1",
            Loopback,
        ),
        (
            "http://8.8.8.8/a",
            "http://[64:ff9b::7f00:1]/a",
            "64:ff9b::7f00:1",
            Loopback,
        ),
        (
            "http://8.8.8.8/a",
            "http://[2002:7f00:1::]/a",
            "2002:7f00:1::",
            Loopback,
        ),
        (
            "http://example.com/a",
            "http://169.254.169.254/latest/meta-data/",
            "169.254.169.254",
            LinkLocal,
        ),
        (
            "http://example.com/a",
            "http://[fe80::1]/a",
            "fe80::1",
            LinkLocal,
        ),
        (
            "http://example.com/a",
            "http://0.0.0.0/a",
            "0.0.0.0",
            Unspecified,
        ),
        (
            "http://example.com/a",
            "http://224.0.0.1/a",
            "224.0.0.1",
            Multicast,
        ),
        (
            "http://example.com/a",
            "http://255.255.255.255/a",
            "255.255.255.255",
            Broadcast,
        ),
        // Also from a local network address: blocked is blocked.
        (
            "http://10.0.0.1/a",
            "http://127.0.0.1/a",
            "127.0.0.1",
            Loopback,
        ),
        (
            "http://10.0.0.1/a",
            "http://169.254.169.254/a",
            "169.254.169.254",
            LinkLocal,
        ),
    ] {
        assert_eq!(
            refused(&[previous], next),
            UrlBlocked::Address {
                ip: ip(address),
                reason
            },
            "{previous} -> {next}"
        );
    }
    assert_eq!(
        refused(&["http://example.com/a"], "http://localhost:8080/a"),
        UrlBlocked::LocalHostname("localhost".into())
    );
    assert_eq!(
        refused(&["http://10.0.0.1/a"], "http://x.localhost/a"),
        UrlBlocked::LocalHostname("x.localhost".into())
    );
}

#[test]
fn only_a_request_on_a_local_network_address_may_be_redirected_to_one() {
    let local = |address: &str| UrlBlocked::RedirectToLocalNetwork { ip: ip(address) };
    // From a global address, or a name (class unknown), to a local-network IP literal.
    assert_eq!(
        refused(&["http://8.8.8.8/a"], "http://10.0.0.1/a"),
        local("10.0.0.1")
    );
    assert_eq!(
        refused(&["http://[2606:4700::1]/a"], "http://192.168.1.1/a"),
        local("192.168.1.1")
    );
    assert_eq!(
        refused(&["http://8.8.8.8/a"], "http://[fd00::1]/a"),
        local("fd00::1")
    );
    assert_eq!(
        refused(&["http://8.8.8.8/a"], "http://[::ffff:10.0.0.1]/a"),
        local("::ffff:10.0.0.1")
    );
    assert_eq!(
        refused(&["http://8.8.8.8/a"], "http://100.64.0.1/a"),
        local("100.64.0.1")
    );
    assert_eq!(
        refused(&["http://example.com/a"], "http://172.16.0.1/a"),
        local("172.16.0.1")
    );
    assert_eq!(
        refused(&["http://nas.lan/a"], "http://192.168.1.1/a"),
        local("192.168.1.1")
    );
    // Anywhere along the chain: global, then global, then local.
    assert_eq!(
        refused(
            &["http://8.8.8.8/a", "http://1.1.1.1/b"],
            "http://10.0.0.1/c"
        ),
        local("10.0.0.1")
    );
    // From a local network address: allowed, to another one, to a global one, to a name.
    for next in [
        "http://10.0.0.2/b",
        "http://192.168.1.1/b",
        "http://[fd00::2]/b",
        "http://8.8.8.8/b",
        "http://example.com/b",
        "https://nas.lan/b",
    ] {
        assert_eq!(
            decide(&["http://10.0.0.1/a"], next),
            Decision::Follow,
            "{next}"
        );
    }
    // A chain that leaves the local network and comes back is refused where it comes back.
    assert_eq!(
        refused(
            &["http://10.0.0.1/a", "http://8.8.8.8/b"],
            "http://10.0.0.3/c"
        ),
        local("10.0.0.3")
    );
}

#[test]
fn a_redirect_to_a_local_network_address_may_not_have_a_query() {
    assert_eq!(
        refused(&["http://10.0.0.1/a"], "http://10.0.0.2/b?x=1"),
        UrlBlocked::QueryOnLocalNetwork { ip: ip("10.0.0.2") }
    );
    assert_eq!(
        refused(&["http://192.168.1.1/a"], "http://192.168.1.2/b?"),
        UrlBlocked::QueryOnLocalNetwork {
            ip: ip("192.168.1.2")
        }
    );
    assert_eq!(
        refused(&["http://[fd00::1]/a"], "http://[fd00::2]/b?x"),
        UrlBlocked::QueryOnLocalNetwork { ip: ip("fd00::2") }
    );
    // The same query is another URL, the rule applies to it all the same.
    assert_eq!(
        refused(&["http://10.0.0.1/a?x=1"], "http://10.0.0.1/a?x=2"),
        UrlBlocked::QueryOnLocalNetwork { ip: ip("10.0.0.1") }
    );
    // A query is fine on a global address, from anywhere, and on a name.
    assert_eq!(
        decide(&["http://10.0.0.1/a"], "http://8.8.8.8/b?x=1"),
        Decision::Follow
    );
    assert_eq!(
        decide(&["http://8.8.8.8/a"], "http://1.1.1.1/b?x=1"),
        Decision::Follow
    );
    assert_eq!(
        decide(&["http://10.0.0.1/a"], "http://nas.lan/b?x=1"),
        Decision::Follow
    );
    assert_eq!(
        decide(&["http://10.0.0.1/a"], "http://10.0.0.2/b"),
        Decision::Follow
    );
}

#[test]
fn a_redirect_from_a_name_to_a_name_is_followed() {
    assert_eq!(
        decide(&["http://example.com/a"], "http://cdn.example.net/a?x=1"),
        Decision::Follow
    );
    assert_eq!(
        decide(&["http://8.8.8.8/a"], "http://cdn.example.net/a"),
        Decision::Follow
    );
}

#[test]
fn a_disabled_policy_follows_redirects_to_any_address_but_keeps_the_limits() {
    let policy = AddressPolicy::disabled();
    let decide =
        |previous: &[&str], next: &str| redirect_decision(&urls(previous), &url(next), &policy);
    for next in [
        "http://127.0.0.1/a",
        "http://[::1]/a",
        "http://169.254.169.254/latest/meta-data/",
        "http://0.0.0.0/",
        "http://localhost/",
        "http://10.0.0.1/a?x=1",
        "http://224.0.0.1/",
    ] {
        assert_eq!(
            decide(&["http://8.8.8.8/a"], next),
            Decision::Follow,
            "{next}"
        );
    }
    assert_eq!(
        decide(&["http://a/a"], "http://a/a"),
        Decision::Refuse(UrlBlocked::RedirectLoop { host: "a".into() })
    );
    assert_eq!(
        decide(&["https://a/a"], "http://127.0.0.1/a"),
        Decision::Refuse(UrlBlocked::HttpsDowngrade)
    );
    assert_eq!(
        decide(
            &[
                "http://a/0",
                "http://a/1",
                "http://a/2",
                "http://a/3",
                "http://a/4",
                "http://a/5"
            ],
            "http://a/6"
        ),
        Decision::Refuse(UrlBlocked::TooManyRedirects)
    );
    assert!(matches!(
        decide(&["http://a/a"], "ftp://127.0.0.1/a"),
        Decision::Refuse(UrlBlocked::Scheme(_))
    ));
}

#[test]
fn redirect_rules_are_checked_in_order() {
    // Too many beats everything else.
    let long = [
        "http://a/0",
        "http://a/1",
        "http://a/2",
        "http://a/3",
        "http://a/4",
        "https://a/5",
    ];
    assert_eq!(
        refused(&long, "http://127.0.0.1/"),
        UrlBlocked::TooManyRedirects
    );
    assert_eq!(refused(&long, "ftp://a/"), UrlBlocked::TooManyRedirects);
    // The scheme beats the loop.
    assert!(matches!(
        refused(&["ftp://a/x"], "ftp://a/x"),
        UrlBlocked::Scheme(_)
    ));
    // A loop beats a downgrade and the address rules.
    assert!(matches!(
        refused(&["https://a/x"], "https://a/x"),
        UrlBlocked::RedirectLoop { .. }
    ));
    assert!(matches!(
        refused(&["http://127.0.0.1/x"], "http://127.0.0.1/x"),
        UrlBlocked::RedirectLoop { .. }
    ));
    // A downgrade beats the address rules.
    assert_eq!(
        refused(&["https://8.8.8.8/x"], "http://127.0.0.1/x"),
        UrlBlocked::HttpsDowngrade
    );
}

// ---------------------------------------------------------------------------------------------
// FilteringResolver
// ---------------------------------------------------------------------------------------------

fn filtering(fake: &Arc<FakeResolver>, policy: AddressPolicy) -> FilteringResolver {
    FilteringResolver::new(fake.clone(), policy, HashSet::new())
}

async fn lookup(
    resolver: &FilteringResolver,
    host: &str,
) -> Result<Vec<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
    Ok(resolver
        .resolve(Name::from_str(host).unwrap())
        .await?
        .collect())
}

fn blocked_error(error: &(dyn std::error::Error + 'static)) -> UrlBlocked {
    UrlBlocked::in_chain(error)
        .expect("not a policy error")
        .clone()
}

fn sockets(texts: &[&str]) -> Vec<SocketAddr> {
    texts
        .iter()
        .map(|text| SocketAddr::new(ip(text), 0))
        .collect()
}

#[tokio::test]
async fn the_resolver_keeps_only_the_addresses_that_are_allowed() {
    let fake = FakeResolver::new();
    fake.answer(
        "mixed.test",
        &[
            "127.0.0.1",
            "8.8.8.8",
            "169.254.169.254",
            "::1",
            "2606:4700::1111",
            "0.0.0.0",
        ],
    );
    let resolver = filtering(&fake, AddressPolicy::enforcing());
    assert_eq!(
        lookup(&resolver, "mixed.test").await.unwrap(),
        sockets(&["8.8.8.8", "2606:4700::1111"])
    );
}

#[tokio::test]
async fn local_network_addresses_are_dropped_next_to_a_global_one_and_kept_without() {
    let fake = FakeResolver::new();
    fake.answer("both.test", &["10.0.0.5", "8.8.8.8", "fd00::1"]);
    fake.answer(
        "lan.test",
        &["10.0.0.5", "127.0.0.1", "192.168.1.9", "fd00::1"],
    );
    let resolver = filtering(&fake, AddressPolicy::enforcing());
    assert_eq!(
        lookup(&resolver, "both.test").await.unwrap(),
        sockets(&["8.8.8.8"])
    );
    assert_eq!(
        lookup(&resolver, "lan.test").await.unwrap(),
        sockets(&["10.0.0.5", "192.168.1.9", "fd00::1"])
    );
}

#[tokio::test]
async fn embedded_ipv4_addresses_in_an_answer_are_filtered_as_the_ipv4_address() {
    let fake = FakeResolver::new();
    fake.answer(
        "mapped.test",
        &[
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
            "::7f00:1",
        ],
    );
    let resolver = filtering(&fake, AddressPolicy::enforcing());
    let error = lookup(&resolver, "mapped.test").await.unwrap_err();
    let UrlBlocked::NoPermittedAddress { host, rejected } = blocked_error(&*error) else {
        panic!("{error}");
    };
    assert_eq!(host, "mapped.test");
    assert_eq!(rejected.len(), 5);
    assert!(
        rejected
            .iter()
            .all(|(_, reason)| matches!(reason, BlockReason::Loopback | BlockReason::LinkLocal))
    );
}

#[tokio::test]
async fn an_answer_with_nothing_allowed_is_an_error_that_says_why() {
    let fake = FakeResolver::new();
    fake.answer("evil.test", &["127.0.0.1"]);
    fake.answer("evil2.test", &["169.254.169.254", "::1"]);
    let resolver = filtering(&fake, AddressPolicy::enforcing());
    let error = lookup(&resolver, "evil.test").await.unwrap_err();
    assert_eq!(
        blocked_error(&*error),
        UrlBlocked::NoPermittedAddress {
            host: "evil.test".into(),
            rejected: vec![(ip("127.0.0.1"), BlockReason::Loopback)]
        }
    );
    assert!(error.to_string().contains("127.0.0.1"), "{error}");
    let error = lookup(&resolver, "evil2.test").await.unwrap_err();
    assert_eq!(
        blocked_error(&*error),
        UrlBlocked::NoPermittedAddress {
            host: "evil2.test".into(),
            rejected: vec![
                (ip("169.254.169.254"), BlockReason::LinkLocal),
                (ip("::1"), BlockReason::Loopback)
            ]
        }
    );
}

#[tokio::test]
async fn every_lookup_is_filtered_again_so_rebinding_does_not_help() {
    let fake = FakeResolver::new();
    // A name that answers with a public address first, then points at this machine, then back.
    fake.answer("rebind.test", &["8.8.8.8"]);
    fake.answer("rebind.test", &["127.0.0.1"]);
    fake.answer("rebind.test", &["1.1.1.1"]);
    let resolver = filtering(&fake, AddressPolicy::enforcing());
    assert_eq!(
        lookup(&resolver, "rebind.test").await.unwrap(),
        sockets(&["8.8.8.8"])
    );
    let error = lookup(&resolver, "rebind.test").await.unwrap_err();
    assert!(matches!(
        blocked_error(&*error),
        UrlBlocked::NoPermittedAddress { .. }
    ));
    assert_eq!(
        lookup(&resolver, "rebind.test").await.unwrap(),
        sockets(&["1.1.1.1"])
    );
    // Nothing was cached by the filter: three lookups, three questions to the resolver.
    assert_eq!(fake.lookups(), ["rebind.test"; 3]);
}

#[tokio::test]
async fn names_that_mean_this_machine_are_refused_without_a_lookup() {
    let fake = FakeResolver::new();
    fake.answer("localhost", &["8.8.8.8"]);
    let resolver = filtering(&fake, AddressPolicy::enforcing());
    for host in ["localhost", "LOCALHOST", "localhost.", "app.localhost"] {
        let error = lookup(&resolver, host).await.unwrap_err();
        assert!(
            matches!(blocked_error(&*error), UrlBlocked::LocalHostname(_)),
            "{host}"
        );
    }
    assert_eq!(fake.lookups(), Vec::<String>::new());
}

#[tokio::test]
async fn ip_literals_that_reach_the_resolver_are_filtered_too() {
    // A SOCKS proxy that resolves locally asks the resolver for IP literals as well.
    let fake = FakeResolver::new();
    for literal in [
        "127.0.0.1",
        "[::1]",
        "169.254.169.254",
        "10.0.0.1",
        "8.8.8.8",
    ] {
        fake.answer(literal, &[literal.trim_matches(['[', ']'])]);
    }
    let resolver = filtering(&fake, AddressPolicy::enforcing());
    for literal in ["127.0.0.1", "[::1]", "169.254.169.254"] {
        let error = lookup(&resolver, literal).await.unwrap_err();
        assert!(
            matches!(
                blocked_error(&*error),
                UrlBlocked::NoPermittedAddress { .. }
            ),
            "{literal}"
        );
    }
    assert_eq!(
        lookup(&resolver, "10.0.0.1").await.unwrap(),
        sockets(&["10.0.0.1"])
    );
    assert_eq!(
        lookup(&resolver, "8.8.8.8").await.unwrap(),
        sockets(&["8.8.8.8"])
    );
}

#[tokio::test]
async fn an_empty_answer_and_a_failed_lookup_pass_through_unchanged() {
    let fake = FakeResolver::new();
    fake.answer("empty.test", &[]);
    fake.fail("broken.test", "the name server is down");
    let resolver = filtering(&fake, AddressPolicy::enforcing());
    assert_eq!(lookup(&resolver, "empty.test").await.unwrap(), vec![]);
    let error = lookup(&resolver, "broken.test").await.unwrap_err();
    assert_eq!(error.to_string(), "the name server is down");
    assert!(UrlBlocked::in_chain(&*error).is_none());
}

#[tokio::test]
async fn trusted_names_are_not_filtered() {
    let fake = FakeResolver::new();
    fake.answer("proxy.test", &["127.0.0.1"]);
    fake.answer("PROXY.test", &["127.0.0.1"]);
    fake.answer("sub.proxy.test", &["127.0.0.1"]);
    fake.answer("evil.test", &["127.0.0.1"]);
    let resolver = FilteringResolver::new(
        fake.clone(),
        AddressPolicy::enforcing(),
        HashSet::from(["proxy.test".to_owned()]),
    );
    assert_eq!(
        lookup(&resolver, "proxy.test").await.unwrap(),
        sockets(&["127.0.0.1"])
    );
    assert_eq!(
        lookup(&resolver, "PROXY.test").await.unwrap(),
        sockets(&["127.0.0.1"])
    );
    assert!(lookup(&resolver, "evil.test").await.is_err());
    assert!(lookup(&resolver, "sub.proxy.test").await.is_err());
}

#[tokio::test]
async fn a_disabled_policy_does_not_filter_the_resolver() {
    let fake = FakeResolver::new();
    fake.answer(
        "evil.test",
        &["127.0.0.1", "169.254.169.254", "10.0.0.1", "8.8.8.8"],
    );
    fake.answer("localhost", &["127.0.0.1"]);
    let resolver = filtering(&fake, AddressPolicy::disabled());
    assert_eq!(
        lookup(&resolver, "evil.test").await.unwrap(),
        sockets(&["127.0.0.1", "169.254.169.254", "10.0.0.1", "8.8.8.8"])
    );
    assert_eq!(
        lookup(&resolver, "localhost").await.unwrap(),
        sockets(&["127.0.0.1"])
    );
}

#[test]
fn filtering_addresses_directly_follows_the_policy_too() {
    let answer = sockets(&["127.0.0.1", "::1", "169.254.169.254", "10.0.0.1"]);
    assert_eq!(
        AddressPolicy::disabled().filter_addresses("x.test", answer.clone()),
        Ok(answer.clone())
    );
    assert_eq!(
        AddressPolicy::enforcing().filter_addresses("x.test", answer),
        Ok(sockets(&["10.0.0.1"]))
    );
    assert_eq!(
        AddressPolicy::enforcing().filter_addresses("x.test", vec![]),
        Ok(vec![])
    );
}

#[tokio::test]
async fn the_resolver_uses_the_overrides_of_the_policy() {
    let fake = FakeResolver::new();
    fake.answer("seed.test", &["127.0.0.1"]);
    let policy = AddressPolicy::enforcing().with_class(ip("127.0.0.1"), Global);
    let resolver = filtering(&fake, policy);
    assert_eq!(
        lookup(&resolver, "seed.test").await.unwrap(),
        sockets(&["127.0.0.1"])
    );
}

// ---------------------------------------------------------------------------------------------
// the judgement of names: reach_of_answer, admit, the public-only resolver
// ---------------------------------------------------------------------------------------------

fn local(text: &str) -> Reach {
    Reach::LocalNetwork { ip: ip(text) }
}

#[test]
fn inspect_says_what_a_url_names() {
    let policy = AddressPolicy::enforcing();
    assert_eq!(policy.inspect(&url("http://seed.test/a")), Ok(Target::Name));
    assert_eq!(
        policy.inspect(&url("http://8.8.8.8/a?q=1")),
        Ok(Target::Ip(Reach::Global))
    );
    assert_eq!(
        policy.inspect(&url("http://[2606:4700::1]/a")),
        Ok(Target::Ip(Reach::Global))
    );
    assert_eq!(
        policy.inspect(&url("http://10.1.2.3/a")),
        Ok(Target::Ip(local("10.1.2.3")))
    );
    assert_eq!(
        policy.inspect(&url("http://[fd00::1]/a")),
        Ok(Target::Ip(local("fd00::1")))
    );
    // A policy that does not enforce judges no address, whatever it is.
    let off = AddressPolicy::disabled();
    for text in ["http://127.0.0.1/a", "http://10.1.2.3/a?q", "http://[::1]/"] {
        assert_eq!(
            off.inspect(&url(text)),
            Ok(Target::Ip(Reach::Global)),
            "{text}"
        );
    }
    assert_eq!(off.inspect(&url("http://localhost/")), Ok(Target::Name));
    // The scheme is checked by every policy.
    assert_eq!(
        off.inspect(&url("ftp://seed.test/a")),
        Err(UrlBlocked::Scheme("ftp".into()))
    );
}

#[test]
fn the_reach_of_a_name_follows_its_answer() {
    let policy = AddressPolicy::enforcing();
    let reach = |texts: &[&str]| policy.reach_of_answer("seed.test", &sockets(texts));
    assert_eq!(reach(&["8.8.8.8"]), Ok(Reach::Global));
    assert_eq!(reach(&["10.0.0.5"]), Ok(local("10.0.0.5")));
    // The first local-network address is the one named in a refusal.
    assert_eq!(
        reach(&["fd00::2", "10.0.0.5"]),
        Ok(local("fd00::2")),
        "all local network"
    );
    // A global address among the answers is where it is connected to.
    assert_eq!(reach(&["10.0.0.5", "8.8.8.8"]), Ok(Reach::Global));
    assert_eq!(reach(&["127.0.0.1", "8.8.8.8"]), Ok(Reach::Global));
    // Blocked addresses do not count.
    assert_eq!(reach(&["127.0.0.1", "10.0.0.5"]), Ok(local("10.0.0.5")));
    assert_eq!(
        reach(&["127.0.0.1", "169.254.169.254"]),
        Err(UrlBlocked::NoPermittedAddress {
            host: "seed.test".into(),
            rejected: vec![
                (ip("127.0.0.1"), BlockReason::Loopback),
                (ip("169.254.169.254"), BlockReason::LinkLocal),
            ],
        })
    );
    // Nothing to judge.
    assert_eq!(reach(&[]), Ok(Reach::Global));
    assert_eq!(
        AddressPolicy::disabled().reach_of_answer("seed.test", &sockets(&["127.0.0.1"])),
        Ok(Reach::Global)
    );
    // The classes of the policy, not only the built-in ones.
    let overridden = AddressPolicy::enforcing().with_class(ip("127.0.0.1"), LocalNetwork);
    assert_eq!(
        overridden.reach_of_answer("seed.test", &sockets(&["127.0.0.1"])),
        Ok(local("127.0.0.1"))
    );
}

#[test]
fn a_local_network_url_may_not_have_a_query_and_may_not_be_reached_from_a_public_one() {
    let policy = AddressPolicy::enforcing();
    let plain = url("http://seed.test/a");
    let with_query = url("http://seed.test/a?token=1");
    let lan = local("10.0.0.5");
    type Case<'a> = (&'a Url, Reach, Option<Reach>, Result<(), UrlBlocked>);
    let table: Vec<Case> = vec![
        // Public, anywhere, with or without a query.
        (&plain, Reach::Global, None, Ok(())),
        (&with_query, Reach::Global, None, Ok(())),
        (&with_query, Reach::Global, Some(Reach::Global), Ok(())),
        (&plain, Reach::Global, Some(lan), Ok(())),
        // Local network: as a first request, or from another local-network request.
        (&plain, lan, None, Ok(())),
        (&plain, lan, Some(lan), Ok(())),
        (
            &with_query,
            lan,
            None,
            Err(UrlBlocked::QueryOnLocalNetwork { ip: ip("10.0.0.5") }),
        ),
        (
            &with_query,
            lan,
            Some(lan),
            Err(UrlBlocked::QueryOnLocalNetwork { ip: ip("10.0.0.5") }),
        ),
        // From a public address: never.
        (
            &plain,
            lan,
            Some(Reach::Global),
            Err(UrlBlocked::RedirectToLocalNetwork { ip: ip("10.0.0.5") }),
        ),
        // Both rules apply: the query is what is reported.
        (
            &with_query,
            lan,
            Some(Reach::Global),
            Err(UrlBlocked::QueryOnLocalNetwork { ip: ip("10.0.0.5") }),
        ),
    ];
    for (url, reach, from, expected) in table {
        assert_eq!(policy.admit(url, reach, from), expected, "{url} {reach:?}");
    }
    // A policy that does not enforce admits everything.
    assert_eq!(
        AddressPolicy::disabled().admit(&with_query, lan, Some(Reach::Global)),
        Ok(())
    );
}

#[test]
fn a_connection_for_public_addresses_only_takes_the_global_ones() {
    let policy = AddressPolicy::enforcing();
    let public = |texts: &[&str]| policy.filter_public_addresses("seed.test", sockets(texts));
    assert_eq!(public(&["8.8.8.8"]), Ok(sockets(&["8.8.8.8"])));
    assert_eq!(
        public(&["10.0.0.1", "127.0.0.1", "8.8.8.8", "2606:4700::1"]),
        Ok(sockets(&["8.8.8.8", "2606:4700::1"]))
    );
    // Only the local network: the name has moved (or never was public).
    assert_eq!(
        public(&["127.0.0.1", "10.0.0.1", "192.168.0.1"]),
        Err(UrlBlocked::LocalNetworkNotAllowed {
            host: "seed.test".into(),
            ip: ip("10.0.0.1"),
        })
    );
    // Nothing but blocked addresses is the same error as for the other connections.
    assert_eq!(
        public(&["127.0.0.1"]),
        Err(UrlBlocked::NoPermittedAddress {
            host: "seed.test".into(),
            rejected: vec![(ip("127.0.0.1"), BlockReason::Loopback)],
        })
    );
    assert_eq!(public(&[]), Ok(vec![]));
    assert_eq!(
        AddressPolicy::disabled().filter_public_addresses("seed.test", sockets(&["10.0.0.1"])),
        Ok(sockets(&["10.0.0.1"]))
    );
    // The other filter, for comparison, takes the local network when it is all there is.
    assert_eq!(
        policy.filter_addresses("seed.test", sockets(&["10.0.0.1"])),
        Ok(sockets(&["10.0.0.1"]))
    );
}

#[tokio::test]
async fn the_public_only_resolver_refuses_a_name_that_moved_into_the_local_network() {
    let fake = FakeResolver::new();
    // The answers of successive lookups: public, then private, then blocked.
    fake.answer("moving.test", &["8.8.8.8", "10.0.0.1"]);
    fake.answer("moving.test", &["10.0.0.1", "192.168.0.7"]);
    fake.answer("moving.test", &["127.0.0.1"]);
    let strict = filtering(&fake, AddressPolicy::enforcing()).public_only();
    assert_eq!(
        lookup(&strict, "moving.test").await.unwrap(),
        sockets(&["8.8.8.8"])
    );
    let error = lookup(&strict, "moving.test").await.unwrap_err();
    assert_eq!(
        blocked_error(error.as_ref()),
        UrlBlocked::LocalNetworkNotAllowed {
            host: "moving.test".into(),
            ip: ip("10.0.0.1"),
        }
    );
    let error = lookup(&strict, "moving.test").await.unwrap_err();
    assert!(matches!(
        blocked_error(error.as_ref()),
        UrlBlocked::NoPermittedAddress { .. }
    ));

    // The ordinary resolver accepts the local network when nothing public is there.
    let fake = FakeResolver::new();
    fake.answer("lan.test", &["10.0.0.1", "192.168.0.7"]);
    let normal = filtering(&fake, AddressPolicy::enforcing());
    assert_eq!(
        lookup(&normal, "lan.test").await.unwrap(),
        sockets(&["10.0.0.1", "192.168.0.7"])
    );
    // And the public-only one passes everything when the policy is off, `localhost` too.
    fake.answer("localhost", &["127.0.0.1"]);
    let off = filtering(&fake, AddressPolicy::disabled()).public_only();
    assert_eq!(
        lookup(&off, "lan.test").await.unwrap(),
        sockets(&["10.0.0.1", "192.168.0.7"])
    );
    assert_eq!(
        lookup(&off, "localhost").await.unwrap(),
        sockets(&["127.0.0.1"])
    );
    // It still refuses the names that mean this machine, and exempts the trusted ones.
    let strict = FilteringResolver::new(
        fake.clone(),
        AddressPolicy::enforcing(),
        HashSet::from(["lan.test".to_owned()]),
    )
    .public_only();
    assert_eq!(
        blocked_error(lookup(&strict, "localhost").await.unwrap_err().as_ref()),
        UrlBlocked::LocalHostname("localhost".into())
    );
    assert_eq!(
        lookup(&strict, "lan.test").await.unwrap(),
        sockets(&["10.0.0.1", "192.168.0.7"])
    );
}

#[test]
fn the_rules_of_a_redirect_that_need_no_address() {
    let first = url("http://a.example/x");
    let table: Vec<(Vec<Url>, Url, Result<(), UrlBlocked>)> = vec![
        (vec![first.clone()], url("http://b.example/y"), Ok(())),
        (
            vec![first.clone()],
            url("ftp://b.example/y"),
            Err(UrlBlocked::Scheme("ftp".into())),
        ),
        (
            vec![first.clone()],
            url("http://a.example/x#frag"),
            Err(UrlBlocked::RedirectLoop {
                host: "a.example".into(),
            }),
        ),
        (
            vec![url("https://a.example/x")],
            url("http://b.example/y"),
            Err(UrlBlocked::HttpsDowngrade),
        ),
        (
            vec![url("http://a.example/x")],
            url("https://b.example/y"),
            Ok(()),
        ),
    ];
    for (previous, next, expected) in table {
        assert_eq!(check_redirect(&previous, &next), expected, "{next}");
    }
    // The fifth redirect is followed, the sixth is not.
    let chain = |n: usize| -> Vec<Url> {
        (0..n)
            .map(|i| url(&format!("http://h{i}.example/")))
            .collect()
    };
    assert_eq!(
        check_redirect(&chain(MAX_REDIRECTS), &url("http://next.example/")),
        Ok(())
    );
    assert_eq!(
        check_redirect(&chain(MAX_REDIRECTS + 1), &url("http://next.example/")),
        Err(UrlBlocked::TooManyRedirects)
    );
}
