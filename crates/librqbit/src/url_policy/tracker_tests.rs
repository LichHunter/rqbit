//! The rules of [`AddressPolicy::tracker`] and [`AddressPolicy::for_fetch`], at the level of
//! the pure functions: what is allowed (loopback and private networks, `localhost`, a query
//! string), what is refused (the always-blocked classes, a loopback tracker whose path does not
//! start with `/announce`, a redirect from a public address to loopback or the local network).

use std::{collections::HashSet, net::IpAddr, str::FromStr};

use reqwest::dns::{Name, Resolve};
use url::Url;

use super::{
    AddressClass, AddressPolicy, BlockReason, FilteringResolver, Reach, Target, UrlBlocked,
    tests::{Decision, FakeResolver, redirect_decision},
};

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn url(text: &str) -> Url {
    Url::parse(text).unwrap()
}

fn lan(text: &str) -> Reach {
    Reach::LocalNetwork { ip: ip(text) }
}

fn loopback_path(address: &str) -> UrlBlocked {
    UrlBlocked::LoopbackPath { ip: ip(address) }
}

/// Both policies: the rules that they share.
fn both() -> [(&'static str, AddressPolicy); 2] {
    [
        ("tracker", AddressPolicy::tracker()),
        ("fetch", AddressPolicy::for_fetch()),
    ]
}

#[test]
fn loopback_and_private_networks_are_allowed_for_trackers_and_torrent_urls() {
    for (name, policy) in both() {
        for (text, expected) in [
            ("http://127.0.0.1:6969/announce", lan("127.0.0.1")),
            ("http://127.1.2.3/announce", lan("127.1.2.3")),
            ("http://[::1]:6969/announce", lan("::1")),
            (
                "http://[::ffff:127.0.0.1]/announce",
                lan("::ffff:127.0.0.1"),
            ),
            ("http://10.1.2.3/announce", lan("10.1.2.3")),
            ("http://192.168.1.1:8080/announce", lan("192.168.1.1")),
            ("http://[fd00::1]/announce", lan("fd00::1")),
            ("http://100.64.0.1/announce", lan("100.64.0.1")),
            ("http://8.8.8.8/announce", Reach::Global),
        ] {
            assert_eq!(
                policy.inspect(&url(text)),
                Ok(Target::Ip(expected)),
                "{name} {text}"
            );
        }
        // The names are looked up: `localhost` is a fine name for a tracker.
        for host in ["localhost", "LOCALHOST.", "tracker.localhost"] {
            assert_eq!(
                policy.inspect(&url(&format!("http://{host}:6969/announce"))),
                Ok(Target::Name),
                "{name} {host}"
            );
        }
        // And a query string is what a tracker URL has: not a rule here, also on the local
        // network.
        for text in [
            "http://127.0.0.1/announce?passkey=1",
            "http://10.0.0.1/announce?passkey=1",
            "http://10.0.0.1/file.torrent?id=7",
        ] {
            assert!(policy.inspect(&url(text)).is_ok(), "{name} {text}");
        }
    }
    // Web seeds: unchanged. Loopback and `localhost` are refused.
    let web_seeds = AddressPolicy::enforcing();
    assert_eq!(
        web_seeds.inspect(&url("http://127.0.0.1/a")),
        Err(UrlBlocked::Address {
            ip: ip("127.0.0.1"),
            reason: BlockReason::Loopback,
        })
    );
    assert_eq!(
        web_seeds.inspect(&url("http://localhost/a")),
        Err(UrlBlocked::LocalHostname("localhost".into()))
    );
}

#[test]
fn the_classes_that_are_always_blocked_are_blocked_for_trackers_and_torrent_urls() {
    // Everything that classify() blocks, but loopback.
    let blocked = [
        ("169.254.169.254", BlockReason::LinkLocal),
        ("169.254.0.1", BlockReason::LinkLocal),
        ("fe80::1", BlockReason::LinkLocal),
        ("0.0.0.0", BlockReason::Unspecified),
        ("::", BlockReason::Unspecified),
        ("0.1.2.3", BlockReason::ThisNetwork),
        ("224.0.0.1", BlockReason::Multicast),
        ("ff02::1", BlockReason::Multicast),
        ("255.255.255.255", BlockReason::Broadcast),
        ("240.0.0.1", BlockReason::Reserved),
        ("192.0.2.1", BlockReason::Documentation),
        ("::ffff:169.254.169.254", BlockReason::LinkLocal),
        ("64:ff9b::a9fe:a9fe", BlockReason::LinkLocal),
        ("2002:a9fe:a9fe::1", BlockReason::LinkLocal),
    ];
    for (name, policy) in both() {
        for (address, reason) in blocked {
            let host = if address.contains(':') {
                format!("[{address}]")
            } else {
                address.to_owned()
            };
            assert_eq!(
                policy.inspect(&url(&format!("http://{host}/announce"))),
                Err(UrlBlocked::Address {
                    ip: ip(address),
                    reason,
                }),
                "{name} {address}"
            );
            assert_eq!(policy.classify(ip(address)), AddressClass::Blocked(reason));
        }
    }
}

#[test]
fn a_tracker_on_loopback_needs_a_path_with_an_announce_or_scrape_segment() {
    let policy = AddressPolicy::tracker();
    for (address, host) in [
        ("127.0.0.1", "127.0.0.1:6969"),
        ("127.5.5.5", "127.5.5.5"),
        ("::1", "[::1]:6969"),
        ("::ffff:127.0.0.1", "[::ffff:127.0.0.1]"),
    ] {
        let reach = lan(address);
        for (path, allowed) in [
            ("/announce", true),
            ("/announce/", true),
            ("/announce/x", true),
            ("/announce.php", true),
            ("/announce?passkey=1", true),
            // The scrape of an announce URL.
            ("/scrape", true),
            ("/scrape?info_hash=1", true),
            ("/scrape/x", true),
            // A key in the path, as private trackers have it (the existing tests of a tracker
            // on loopback have `/raw%2f%25/announce`).
            ("/x/announce", true),
            ("/0123abcd/announce", true),
            ("/raw%2f%25/announce", true),
            ("/0123abcd/scrape", true),
            ("//announce", true),
            ("/other", false),
            ("/scrap", false),
            ("/", false),
            ("", false),
            ("/a", false),
            ("/Announce", false),
            ("/announc", false),
            // The services of the machine.
            ("/containers/json", false),
            ("/metrics", false),
            ("/v1/some-announce", false),
            ("/xannounce/", false),
            // The path of a URL is normalised before it is judged.
            ("/./announce", true),
            ("/foo/../announce", true),
            ("/announce/../other", false),
        ] {
            let target = url(&format!("http://{host}{path}"));
            let expected = if allowed {
                Ok(())
            } else {
                Err(loopback_path(address))
            };
            assert_eq!(policy.admit(&target, reach, None), expected, "{host}{path}");
        }
    }
}

#[test]
fn the_path_rule_is_for_trackers_on_loopback_only() {
    let scrape = url("http://10.0.0.1/scrape");
    let root = url("http://127.0.0.1/");
    let tracker = AddressPolicy::tracker();
    // The local network and the Internet have no path rule.
    assert_eq!(tracker.admit(&scrape, lan("10.0.0.1"), None), Ok(()));
    assert_eq!(tracker.admit(&scrape, Reach::Global, None), Ok(()));
    // A `.torrent` URL has none on loopback either.
    assert_eq!(
        AddressPolicy::for_fetch().admit(&root, lan("127.0.0.1"), None),
        Ok(())
    );
    // A policy that does not enforce judges nothing.
    assert_eq!(
        AddressPolicy::disabled().admit(&root, lan("127.0.0.1"), None),
        Ok(())
    );
    // Which address is loopback is not up to the class of a test override.
    let overridden =
        AddressPolicy::tracker().with_class(ip("127.0.0.1"), AddressClass::LocalNetwork);
    assert_eq!(
        overridden.admit(&root, lan("127.0.0.1"), None),
        Err(loopback_path("127.0.0.1"))
    );
}

#[test]
fn the_path_error_says_what_is_needed_and_never_the_path() {
    let error = AddressPolicy::tracker()
        .admit(
            &url("http://127.0.0.1/secretpasskey/metrics"),
            lan("127.0.0.1"),
            None,
        )
        .unwrap_err();
    let message = error.to_string();
    assert!(message.contains("127.0.0.1"), "{message}");
    assert!(message.contains("announce"), "{message}");
    assert!(!message.contains("secretpasskey"), "{message}");
    assert!(error.is_permanent());
}

#[test]
fn a_request_to_a_public_address_may_not_be_redirected_to_loopback_or_the_local_network() {
    let policy = AddressPolicy::tracker();
    let previous = [url("http://tracker.example/announce")];
    for (next, why) in [
        ("http://127.0.0.1/announce", "127.0.0.1"),
        ("http://[::1]/announce", "::1"),
        ("http://10.0.0.1/announce", "10.0.0.1"),
        ("http://192.168.1.1/announce", "192.168.1.1"),
    ] {
        assert_eq!(
            redirect_decision(&previous, &url(next), &policy),
            Decision::Refuse(UrlBlocked::RedirectToLocalNetwork { ip: ip(why) }),
            "{next}"
        );
    }
    // Between public addresses it is followed.
    assert_eq!(
        redirect_decision(&previous, &url("http://8.8.8.8/announce"), &policy),
        Decision::Follow
    );
}

#[test]
fn a_redirect_on_loopback_keeps_the_path_rule_and_never_reaches_blocked_addresses() {
    let policy = AddressPolicy::tracker();
    let from_loopback = [url("http://127.0.0.1:6969/announce")];
    // To another announce path on loopback, and to the private network: followed (it started
    // on the local network).
    assert_eq!(
        redirect_decision(
            &from_loopback,
            &url("http://127.0.0.1:7000/announce/x"),
            &policy
        ),
        Decision::Follow
    );
    assert_eq!(
        redirect_decision(&from_loopback, &url("http://10.0.0.1/anything"), &policy),
        Decision::Follow
    );
    // Away from /announce, on loopback: refused.
    for next in ["http://127.0.0.1:7000/other", "http://127.0.0.1:7000/"] {
        assert_eq!(
            redirect_decision(&from_loopback, &url(next), &policy),
            Decision::Refuse(loopback_path("127.0.0.1")),
            "{next}"
        );
    }
    // To the Internet: followed, to the metadata address: never.
    assert_eq!(
        redirect_decision(&from_loopback, &url("http://8.8.8.8/x"), &policy),
        Decision::Follow
    );
    assert_eq!(
        redirect_decision(
            &from_loopback,
            &url("http://169.254.169.254/announce"),
            &policy
        ),
        Decision::Refuse(UrlBlocked::Address {
            ip: ip("169.254.169.254"),
            reason: BlockReason::LinkLocal,
        })
    );
    // The `.torrent` policy has no path rule, and the same redirect rule.
    let fetch = AddressPolicy::for_fetch();
    assert_eq!(
        redirect_decision(&from_loopback, &url("http://127.0.0.1:7000/other"), &fetch),
        Decision::Follow
    );
    assert_eq!(
        redirect_decision(
            &[url("http://tracker.example/a.torrent")],
            &url("http://127.0.0.1/a.torrent"),
            &fetch
        ),
        Decision::Refuse(UrlBlocked::RedirectToLocalNetwork {
            ip: ip("127.0.0.1")
        })
    );
}

#[test]
fn a_name_with_a_loopback_address_among_its_local_ones_is_judged_as_loopback() {
    let policy = AddressPolicy::tracker();
    let sockets = |texts: &[&str]| -> Vec<std::net::SocketAddr> {
        texts
            .iter()
            .map(|text| format!("{text}:80").parse().unwrap())
            .collect()
    };
    for (answer, expected) in [
        (&["127.0.0.1"][..], Ok(lan("127.0.0.1"))),
        // The connection can end up on either: the strictest rules apply.
        (&["10.0.0.1", "127.0.0.1"][..], Ok(lan("127.0.0.1"))),
        (&["127.0.0.1", "10.0.0.1"][..], Ok(lan("127.0.0.1"))),
        (&["10.0.0.1", "10.0.0.2"][..], Ok(lan("10.0.0.1"))),
        // A global address is what a name that has one connects to.
        (&["127.0.0.1", "8.8.8.8"][..], Ok(Reach::Global)),
        // Blocked ones are not counted.
        (&["169.254.169.254", "127.0.0.1"][..], Ok(lan("127.0.0.1"))),
    ] {
        assert_eq!(
            policy.reach_of_answer("t.test", &sockets(answer)),
            expected,
            "{answer:?}"
        );
    }
    let error = policy
        .reach_of_answer("t.test", &sockets(&["169.254.169.254", "0.0.0.0"]))
        .unwrap_err();
    assert!(matches!(error, UrlBlocked::NoPermittedAddress { .. }));
    // The same answer for a web seed: loopback is not there.
    assert!(matches!(
        AddressPolicy::enforcing().reach_of_answer("t.test", &sockets(&["127.0.0.1"])),
        Err(UrlBlocked::NoPermittedAddress { .. })
    ));
}

async fn lookup(
    resolver: &FilteringResolver,
    host: &str,
) -> Result<Vec<std::net::SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
    Ok(resolver
        .resolve(Name::from_str(host).unwrap())
        .await?
        .collect())
}

#[tokio::test]
async fn the_resolver_of_trackers_gives_loopback_and_private_addresses_and_not_blocked_ones() {
    let fake = FakeResolver::new();
    fake.answer("local.test", &["127.0.0.1"]);
    fake.answer("localhost", &["127.0.0.1", "::1"]);
    fake.answer("mixed.test", &["169.254.169.254", "127.0.0.1"]);
    fake.answer("meta.test", &["169.254.169.254"]);
    fake.answer("moved.test", &["127.0.0.1"]);
    let normal = FilteringResolver::new(fake.clone(), AddressPolicy::tracker(), HashSet::new());
    let sock = |text: &str| -> std::net::SocketAddr { format!("{text}:0").parse().unwrap() };
    assert_eq!(
        lookup(&normal, "local.test").await.unwrap(),
        [sock("127.0.0.1")]
    );
    // `localhost` is not refused by name, as it is for web seeds.
    assert_eq!(
        lookup(&normal, "localhost").await.unwrap(),
        [sock("127.0.0.1"), sock("[::1]")]
    );
    assert_eq!(
        lookup(&normal, "mixed.test").await.unwrap(),
        [sock("127.0.0.1")]
    );
    let error = lookup(&normal, "meta.test").await.unwrap_err();
    assert!(matches!(
        UrlBlocked::in_chain(error.as_ref()),
        Some(UrlBlocked::NoPermittedAddress { .. })
    ));
    // A connection that was judged to go to a public address does not go to loopback if the
    // name has moved there: DNS rebinding.
    let strict = FilteringResolver::new(fake.clone(), AddressPolicy::tracker(), HashSet::new())
        .public_only();
    let error = lookup(&strict, "moved.test").await.unwrap_err();
    assert_eq!(
        UrlBlocked::in_chain(error.as_ref()),
        Some(&UrlBlocked::LocalNetworkNotAllowed {
            host: "moved.test".into(),
            ip: ip("127.0.0.1"),
        })
    );
    // The web seed policy keeps refusing `localhost` by name.
    let web_seed = FilteringResolver::new(fake, AddressPolicy::enforcing(), HashSet::new());
    let error = lookup(&web_seed, "localhost").await.unwrap_err();
    assert_eq!(
        UrlBlocked::in_chain(error.as_ref()),
        Some(&UrlBlocked::LocalHostname("localhost".into()))
    );
}

#[test]
fn filtering_the_addresses_of_a_udp_tracker() {
    let policy = AddressPolicy::tracker();
    let sockets = |texts: &[&str]| -> Vec<std::net::SocketAddr> {
        texts
            .iter()
            .map(|text| format!("{text}:6969").parse().unwrap())
            .collect()
    };
    // Loopback and private: fine. Blocked classes: dropped, and an error when nothing is left.
    assert_eq!(
        policy
            .filter_addresses("t", sockets(&["127.0.0.1", "[::1]"]))
            .unwrap(),
        sockets(&["127.0.0.1", "[::1]"])
    );
    assert_eq!(
        policy
            .filter_addresses("t", sockets(&["169.254.169.254", "10.0.0.1"]))
            .unwrap(),
        sockets(&["10.0.0.1"])
    );
    let error = policy
        .filter_addresses("t", sockets(&["169.254.169.254"]))
        .unwrap_err();
    assert_eq!(
        error,
        UrlBlocked::NoPermittedAddress {
            host: "t".into(),
            rejected: vec![(ip("169.254.169.254"), BlockReason::LinkLocal)],
        }
    );
}
