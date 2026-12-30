use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use tokio::time::Instant;

use super::{
    TrackerRoute,
    address::PeerHostLimits,
    test_support::{DnsFixture, HttpFixture, announce_request, client, client_with_dns},
};
use crate::UdpTrackerClient;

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
