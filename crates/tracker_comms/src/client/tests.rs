use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use librqbit_core::hash_id::Id20;
use parking_lot::Mutex;
use tokio::{net::TcpListener, time::Instant};
use url::Url;

use super::{
    HTTP_TIMEOUT, SCRAPE_TIMEOUT, TrackerRoute,
    address::{compatible, usable_external},
    remember_failure,
    retry::{MAX_RETRY_ENDPOINTS, RetryDeadline, RetryPermit, endpoint_key},
    safe_tracker,
    test_support::{
        DnsFixture, HttpFixture, announce_body, announce_request, client, client_with_dns,
        failure_body, retry_error, scrape_body,
    },
};
use crate::{TrackerFailure, TrackerRetry, UdpTrackerClient};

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
    let error = RetryPermit::acquire(&cache, &endpoint, deadline + Duration::from_secs(1_000_000))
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
