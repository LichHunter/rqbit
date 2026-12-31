//! The gate and the address filter as a `TrackerClient` uses them: the requests that reach a
//! server, the refusals (typed, and without the tracker's URL), and the UDP addresses.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use librqbit_core::hash_id::Id20;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;
use tracker_comms::{TrackerClient, TrackerHttpGate, UdpTrackerClient};
use url::Url;

use super::{TrackerGate, udp_address_filter};
use crate::{
    policy_http::{
        PolicyHttpError,
        tests::{Server, http},
    },
    url_policy::{AddressPolicy, BlockReason, UrlBlocked, tests::FakeResolver},
};

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
const TIMEOUT: Duration = Duration::from_secs(5);

fn gate() -> TrackerGate {
    TrackerGate::new(HashMap::from([(
        None,
        http(AddressPolicy::tracker(), FakeResolver::new()),
    )]))
}

/// The policy error somewhere in the chain of an error of the gate.
fn blocked(error: &anyhow::Error) -> UrlBlocked {
    error
        .chain()
        .find_map(UrlBlocked::in_chain)
        .unwrap_or_else(|| panic!("not a policy error: {error:?}"))
        .clone()
}

async fn client_with(gate: TrackerGate) -> (TrackerClient, CancellationToken) {
    let stop = CancellationToken::new();
    let udp = UdpTrackerClient::new(stop.clone(), None).await.unwrap();
    let client = TrackerClient::new(reqwest::Client::builder().no_proxy().build().unwrap(), udp)
        .with_http_gate(Arc::new(gate))
        .with_address_filter(udp_address_filter(AddressPolicy::tracker()));
    (client, stop)
}

#[tokio::test]
async fn the_gate_makes_the_request_through_the_policy_and_keeps_the_url_out_of_errors() {
    let server = Server::start(LOOPBACK, &[]).await;
    let gate = gate();

    let response = gate
        .get(
            None,
            Url::parse(&server.url("127.0.0.1", "/announce?passkey=secret")).unwrap(),
            TIMEOUT,
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(server.targets(), ["/announce?passkey=secret"]);

    // Refused: a typed policy error, and nothing in it names the path.
    let error = gate
        .get(
            None,
            Url::parse(&server.url("127.0.0.1", "/secretpath/metrics")).unwrap(),
            TIMEOUT,
        )
        .await
        .unwrap_err();
    assert!(matches!(blocked(&error), UrlBlocked::LoopbackPath { .. }));
    assert!(!format!("{error:?}").contains("secretpath"), "{error:?}");
    assert_eq!(server.count(), 1);

    // A request that fails: the error does not name the URL either.
    let closed = {
        let listener = tokio::net::TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let error = gate
        .get(
            None,
            Url::parse(&format!(
                "http://127.0.0.1:{closed}/announce?passkey=secret"
            ))
            .unwrap(),
            TIMEOUT,
        )
        .await
        .unwrap_err();
    assert!(error.downcast_ref::<PolicyHttpError>().is_some());
    assert!(!format!("{error:?}").contains("secret"), "{error:?}");

    // A route that the session does not have.
    let error = gate
        .get(
            Some(IpAddr::V4(LOOPBACK)),
            Url::parse(&server.url("127.0.0.1", "/announce")).unwrap(),
            TIMEOUT,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("no HTTP client"), "{error}");
}

#[tokio::test]
async fn a_tracker_client_scrapes_through_the_gate_and_reports_the_refusal() {
    let server = Server::start(LOOPBACK, &[]).await;
    let (client, stop) = client_with(gate()).await;
    let hashes = [Id20::new([7; 20])];

    // The scrape of an /announce URL goes to /scrape, which is allowed (the server's answer is
    // no scrape response, and that is the error).
    let tracker = Url::parse(&server.url("127.0.0.1", "/announce")).unwrap();
    let error = client.scrape(&tracker, &hashes).await.unwrap_err();
    assert!(
        error.chain().find_map(UrlBlocked::in_chain).is_none(),
        "{error:?}"
    );
    assert_eq!(server.targets().len(), 1);
    assert!(
        server.targets()[0].starts_with("/scrape?"),
        "{:?}",
        server.targets()
    );

    // The metadata address: refused, and no connection.
    let error = client
        .scrape(
            &Url::parse("http://169.254.169.254/announce").unwrap(),
            &hashes,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            blocked(&error),
            UrlBlocked::Address {
                reason: BlockReason::LinkLocal,
                ..
            }
        ),
        "{error:?}"
    );
    stop.cancel();
}

#[tokio::test]
async fn a_tracker_client_without_a_gate_is_unchanged() {
    // The same scrape, with the plain client: it reaches the server (which answers with
    // something that is not a scrape response).
    let server = Server::start(LOOPBACK, &[]).await;
    let stop = CancellationToken::new();
    let udp = UdpTrackerClient::new(stop.clone(), None).await.unwrap();
    let client = TrackerClient::new(reqwest::Client::builder().no_proxy().build().unwrap(), udp);
    let tracker = Url::parse(&server.url("127.0.0.1", "/announce")).unwrap();
    let error = client
        .scrape(&tracker, &[Id20::new([7; 20])])
        .await
        .unwrap_err();
    assert_eq!(server.targets().len(), 1, "{error:?}");
    assert!(error.chain().find_map(UrlBlocked::in_chain).is_none());
    stop.cancel();
}

#[tokio::test]
async fn udp_trackers_on_blocked_addresses_are_not_contacted_and_others_are() {
    let (client, stop) = client_with(gate()).await;
    let hashes = [Id20::new([7; 20])];

    for host in ["169.254.169.254", "0.0.0.0", "224.0.0.1", "[fe80::1]"] {
        // (The deadline is for a scrape that was let through and waits for a server that is
        // not there: a failure, not a hang.)
        let error = tokio::time::timeout(
            TIMEOUT,
            client.scrape(
                &Url::parse(&format!("udp://{host}:6969/announce")).unwrap(),
                &hashes,
            ),
        )
        .await
        .unwrap_or_else(|_| panic!("{host} was not refused"))
        .unwrap_err();
        assert!(
            matches!(blocked(&error), UrlBlocked::NoPermittedAddress { .. }),
            "{host}: {error:?}"
        );
    }

    // Loopback is fine for UDP (no path rule): the first packet of the protocol arrives.
    let socket = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let tracker = Url::parse(&format!("udp://127.0.0.1:{port}/announce")).unwrap();
    let scrape = tokio::spawn({
        let client = client.clone();
        async move { client.scrape(&tracker, &hashes).await }
    });
    let mut buffer = [0u8; 64];
    // (A deadline for a hang, not a delay: the packet is awaited.)
    let (read, _): (usize, SocketAddr) =
        tokio::time::timeout(TIMEOUT, socket.recv_from(&mut buffer))
            .await
            .expect("the tracker was not contacted")
            .unwrap();
    // A connect request: 8 bytes of protocol id, action 0, a transaction id.
    assert_eq!(read, 16);
    scrape.abort();
    stop.cancel();
}

#[tokio::test]
async fn a_tracker_response_over_one_mebibyte_is_refused() {
    // The limit of the tracker client (not of the gate): a response of 1 MiB is read (and is not
    // a scrape response), one byte more is refused for its size.
    const LIMIT: usize = 1024 * 1024;
    let hashes = [Id20::new([7; 20])];
    for (length, refused) in [(LIMIT, false), (LIMIT + 1, true)] {
        let server = Server::start_with_body(LOOPBACK, &[], vec![b'x'; length]).await;
        let (client, stop) = client_with(gate()).await;
        let tracker = Url::parse(&server.url("127.0.0.1", "/announce")).unwrap();
        let error = client.scrape(&tracker, &hashes).await.unwrap_err();
        assert_eq!(
            error.to_string().contains("exceeds limit"),
            refused,
            "{length}: {error:?}"
        );
        stop.cancel();
    }
}

#[test]
fn the_address_filter_follows_the_tracker_policy() {
    let filter = udp_address_filter(AddressPolicy::tracker());
    let sockets =
        |texts: &[&str]| -> Vec<SocketAddr> { texts.iter().map(|t| t.parse().unwrap()).collect() };
    assert_eq!(
        filter(
            "t",
            sockets(&["127.0.0.1:1", "10.0.0.1:1", "169.254.169.254:1"])
        )
        .unwrap(),
        sockets(&["127.0.0.1:1", "10.0.0.1:1"])
    );
    let error = filter("t", sockets(&["169.254.169.254:1"])).unwrap_err();
    assert!(matches!(
        blocked(&error),
        UrlBlocked::NoPermittedAddress { .. }
    ));
    assert_eq!(filter("t", Vec::new()).unwrap(), Vec::<SocketAddr>::new());
}
