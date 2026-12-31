//! The client under the policies of trackers and `.torrent` URLs, against real servers on
//! loopback: the path rule of loopback trackers, the redirect rules (also through host names that
//! a scripted resolver gives), the blocked classes, and the pinned connection.
//!
//! Loopback is the real class in these tests (a local network that allows loopback). Where a test
//! needs a "public" server, it gives 127.0.0.1 the class `Global` with
//! `AddressPolicy::with_class`, and uses 127.0.0.2 (still loopback) as the local one.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use parking_lot::Mutex;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    task::JoinHandle,
};
use url::Url;

use super::{PolicyHttp, PolicyHttpError};
use crate::url_policy::{
    AddressClass, AddressPolicy, BlockReason, UrlBlocked, tests::FakeResolver,
};

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
const LOOPBACK_2: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

fn ip(address: Ipv4Addr) -> IpAddr {
    IpAddr::V4(address)
}

/// What a [`Server`] saw of a request.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Seen {
    /// The path and query, as sent.
    target: String,
    /// The value of the `x-test` header, if sent.
    marker: Option<String>,
}

/// A small HTTP/1.1 server: each route is a status and a `Location`; any other path is
/// answered with 200 and a body. It closes the connection after each response.
pub(crate) struct Server {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
    /// The number of requests seen, to wait for.
    count_rx: tokio::sync::watch::Receiver<usize>,
    task: JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// What the tasks that answer share.
struct ServerState {
    /// The path of a route: its status and its `Location`.
    routes: HashMap<String, (u16, Option<String>)>,
    body: Vec<u8>,
    seen: Arc<Mutex<Vec<Seen>>>,
    count_tx: tokio::sync::watch::Sender<usize>,
}

impl ServerState {
    /// Read one request, record it, answer it.
    async fn serve(self: Arc<Self>, stream: tokio::net::TcpStream) {
        let mut stream = BufReader::new(stream);
        let mut request_line = String::new();
        if stream.read_line(&mut request_line).await.unwrap_or(0) == 0 {
            return;
        }
        let target = request_line
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .to_owned();
        let mut marker = None;
        loop {
            let mut line = String::new();
            let read = stream.read_line(&mut line).await.unwrap_or(0);
            if line == "\r\n" || read == 0 {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("x-test:") {
                marker = Some(value.trim().to_owned());
            }
        }
        let path = target.split('?').next().unwrap_or_default().to_owned();
        let total = {
            let mut seen = self.seen.lock();
            seen.push(Seen { target, marker });
            seen.len()
        };
        self.count_tx.send_replace(total);
        let (status, location) = self.routes.get(&path).cloned().unwrap_or((200, None));
        let body: &[u8] = if location.is_some() { b"" } else { &self.body };
        let mut response = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\n", body.len());
        if let Some(location) = location {
            response.push_str(&format!("Location: {location}\r\n"));
        }
        response.push_str("Connection: close\r\n\r\n");
        let mut response = response.into_bytes();
        response.extend_from_slice(body);
        let _ = stream.get_mut().write_all(&response).await;
        let _ = stream.get_mut().shutdown().await;
    }
}

impl Server {
    pub(crate) async fn start(bind: Ipv4Addr, routes: &[(&str, u16, Option<&str>)]) -> Self {
        Self::start_with_body(bind, routes, b"ok".to_vec()).await
    }

    /// As [`Self::start`], with `body` for the paths that are not routes.
    pub(crate) async fn start_with_body(
        bind: Ipv4Addr,
        routes: &[(&str, u16, Option<&str>)],
        body: Vec<u8>,
    ) -> Self {
        let routes = routes
            .iter()
            .map(|(path, status, location)| {
                ((*path).to_owned(), (*status, location.map(str::to_owned)))
            })
            .collect();
        let listener = TcpListener::bind((bind, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (count_tx, count_rx) = tokio::sync::watch::channel(0usize);
        let state = Arc::new(ServerState {
            routes,
            body,
            seen: seen.clone(),
            count_tx,
        });
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(state.clone().serve(stream));
            }
        });
        Self {
            port,
            seen,
            count_rx,
            task,
        }
    }

    /// Wait until `n` requests have been seen.
    pub(crate) async fn wait_for_count(&self, n: usize) {
        self.count_rx
            .clone()
            .wait_for(|count| *count >= n)
            .await
            .unwrap();
    }

    pub(crate) fn url(&self, host: &str, path: &str) -> String {
        format!("http://{host}:{}{path}", self.port)
    }

    pub(crate) fn targets(&self) -> Vec<String> {
        self.seen.lock().iter().map(|s| s.target.clone()).collect()
    }

    pub(crate) fn count(&self) -> usize {
        self.seen.lock().len()
    }
}

pub(crate) fn http(policy: AddressPolicy, resolver: Arc<FakeResolver>) -> PolicyHttp {
    PolicyHttp::build(
        &mut || Ok(reqwest::Client::builder().no_proxy()),
        resolver,
        Default::default(),
        policy,
    )
    .unwrap()
}

async fn get(http: &PolicyHttp, url: &str) -> Result<reqwest::Response, PolicyHttpError> {
    http.send(&Url::parse(url).unwrap(), |request| request)
        .await
}

fn blocked(error: &PolicyHttpError) -> UrlBlocked {
    error
        .blocked()
        .unwrap_or_else(|| panic!("not a policy error: {error:?}"))
        .clone()
}

fn loopback_path(address: Ipv4Addr) -> UrlBlocked {
    UrlBlocked::LoopbackPath { ip: ip(address) }
}

// ---------------------------------------------------------------------------------------------
// a tracker on loopback: the path
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_tracker_on_loopback_is_reached_on_announce_paths_only() {
    let server = Server::start(LOOPBACK, &[]).await;
    let client = http(AddressPolicy::tracker(), FakeResolver::new());

    for path in [
        "/announce",
        "/announce/x",
        "/announce?passkey=1&info_hash=2",
    ] {
        let response = get(&client, &server.url("127.0.0.1", path)).await.unwrap();
        assert_eq!(response.status(), 200, "{path}");
    }
    assert_eq!(server.count(), 3);

    // The scrape of an announce URL goes to /scrape.
    let response = get(&client, &server.url("127.0.0.1", "/scrape?info_hash=1"))
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(server.count(), 4);

    for path in ["/other", "/", "/Announce", "/containers/json"] {
        let error = get(&client, &server.url("127.0.0.1", path))
            .await
            .unwrap_err();
        assert_eq!(blocked(&error), loopback_path(LOOPBACK), "{path}");
        assert!(error.is_permanent(), "{path}");
    }
    // Refused before anything was sent.
    assert_eq!(server.count(), 4);
}

#[tokio::test]
async fn a_tracker_name_that_resolves_to_loopback_has_the_same_rule() {
    // `localhost`, and a name of the resolver's.
    let server = Server::start(LOOPBACK, &[]).await;
    let resolver = FakeResolver::new();
    resolver.answer("localhost", &["127.0.0.1"]);
    resolver.answer("tracker.test", &["127.0.0.1"]);
    let client = http(AddressPolicy::tracker(), resolver);
    for host in ["localhost", "tracker.test"] {
        let response = get(&client, &server.url(host, "/announce")).await.unwrap();
        assert_eq!(response.status(), 200, "{host}");
        let error = get(&client, &server.url(host, "/other")).await.unwrap_err();
        assert_eq!(blocked(&error), loopback_path(LOOPBACK), "{host}");
    }
    assert_eq!(server.count(), 2);
}

#[tokio::test]
async fn a_tracker_on_loopback_may_redirect_to_another_announce_path_and_not_away_from_it() {
    let server = Server::start(
        LOOPBACK,
        &[
            ("/announce", 302, Some("/announce/next")),
            ("/announce/away", 302, Some("/other")),
            ("/announce/scrape", 301, Some("http://127.0.0.1/scrape")),
        ],
    )
    .await;
    let client = http(AddressPolicy::tracker(), FakeResolver::new());

    let response = get(&client, &server.url("127.0.0.1", "/announce"))
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.url().path(), "/announce/next");
    assert_eq!(server.targets(), ["/announce", "/announce/next"]);

    // Away from /announce: refused, and the target was never requested.
    let error = get(&client, &server.url("127.0.0.1", "/announce/away"))
        .await
        .unwrap_err();
    assert_eq!(blocked(&error), loopback_path(LOOPBACK));
    assert_eq!(
        server.targets(),
        ["/announce", "/announce/next", "/announce/away"]
    );
}

// ---------------------------------------------------------------------------------------------
// redirects from a public address
// ---------------------------------------------------------------------------------------------

/// The address 127.0.0.1 as a public one; 127.0.0.2 is loopback as it is.
fn public_loopback(policy: AddressPolicy) -> AddressPolicy {
    policy.with_class(ip(LOOPBACK), AddressClass::Global)
}

#[tokio::test]
async fn a_request_to_a_public_address_may_not_be_redirected_to_loopback() {
    for (name, policy, path) in [
        (
            "tracker",
            public_loopback(AddressPolicy::tracker()),
            "/announce",
        ),
        (
            "fetch",
            public_loopback(AddressPolicy::for_fetch()),
            "/a.torrent",
        ),
    ] {
        let target = Server::start(LOOPBACK_2, &[]).await;
        let resolver = FakeResolver::new();
        resolver.answer("inner.test", &["127.0.0.2"]);
        resolver.answer("outer.test", &["127.0.0.1"]);
        // To a literal, a name, and a name by way of another redirect.
        let locations = [
            target.url("127.0.0.2", path),
            target.url("inner.test", path),
            target.url("[::ffff:127.0.0.2]", path),
        ];
        for location in locations {
            let origin = Server::start(LOOPBACK, &[(path, 302, Some(&location))]).await;
            let client = http(policy.clone(), resolver.clone());
            let error = get(&client, &origin.url("outer.test", path))
                .await
                .unwrap_err();
            assert!(
                matches!(blocked(&error), UrlBlocked::RedirectToLocalNetwork { .. }),
                "{name} {location}: {error:?}"
            );
            assert!(error.is_permanent());
            assert_eq!(origin.count(), 1, "{name} {location}");
        }
        assert_eq!(
            target.count(),
            0,
            "{name}: nothing reached the loopback server"
        );
    }
}

#[tokio::test]
async fn a_request_to_a_public_address_may_be_redirected_to_another_public_address() {
    let second = Server::start(LOOPBACK_2, &[]).await;
    let origin = Server::start(
        LOOPBACK,
        &[(
            "/announce",
            302,
            Some(&second.url("127.0.0.2", "/announce")),
        )],
    )
    .await;
    let policy =
        public_loopback(AddressPolicy::tracker()).with_class(ip(LOOPBACK_2), AddressClass::Global);
    let client = http(policy, FakeResolver::new());
    let response = get(&client, &origin.url("127.0.0.1", "/announce"))
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(second.targets(), ["/announce"]);
}

#[tokio::test]
async fn a_request_on_loopback_may_be_redirected_to_loopback_for_a_torrent_url_on_any_path() {
    let second = Server::start(LOOPBACK_2, &[]).await;
    let origin = Server::start(
        LOOPBACK,
        &[(
            "/a.torrent",
            302,
            Some(&second.url("127.0.0.2", "/files/b.torrent?id=7")),
        )],
    )
    .await;
    let client = http(AddressPolicy::for_fetch(), FakeResolver::new());
    let response = get(&client, &origin.url("127.0.0.1", "/a.torrent?id=1"))
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(second.targets(), ["/files/b.torrent?id=7"]);
}

// ---------------------------------------------------------------------------------------------
// the classes that are always blocked
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn trackers_and_torrent_urls_never_go_to_the_metadata_address_or_other_blocked_classes() {
    for (name, policy) in [
        ("tracker", AddressPolicy::tracker()),
        ("fetch", AddressPolicy::for_fetch()),
    ] {
        let resolver = FakeResolver::new();
        resolver.answer("meta.test", &["169.254.169.254"]);
        resolver.answer("mixed.test", &["169.254.169.254", "0.0.0.0"]);
        let client = http(policy, resolver.clone());
        for (url, reason) in [
            ("http://169.254.169.254/announce", BlockReason::LinkLocal),
            (
                "http://169.254.169.254/latest/meta-data/",
                BlockReason::LinkLocal,
            ),
            ("http://[fe80::1]/announce", BlockReason::LinkLocal),
            ("http://0.0.0.0/announce", BlockReason::Unspecified),
            ("http://224.0.0.1/announce", BlockReason::Multicast),
            (
                "http://[::ffff:169.254.169.254]/announce",
                BlockReason::LinkLocal,
            ),
        ] {
            let error = get(&client, url).await.unwrap_err();
            assert!(
                matches!(blocked(&error), UrlBlocked::Address { reason: found, .. } if found == reason),
                "{name} {url}: {error:?}"
            );
            assert!(error.is_permanent());
        }
        // Names: by their lookup.
        for host in ["meta.test", "mixed.test"] {
            let error = get(&client, &format!("http://{host}:80/announce"))
                .await
                .unwrap_err();
            assert!(
                matches!(blocked(&error), UrlBlocked::NoPermittedAddress { .. }),
                "{name} {host}: {error:?}"
            );
            // Not permanent: DNS changes.
            assert!(!error.is_permanent());
        }
    }
}

#[tokio::test]
async fn a_redirect_to_the_metadata_address_is_refused_before_it_is_requested() {
    let resolver = FakeResolver::new();
    resolver.answer("meta.test", &["169.254.169.254"]);
    for (name, policy, path) in [
        ("tracker", AddressPolicy::tracker(), "/announce"),
        ("fetch", AddressPolicy::for_fetch(), "/a.torrent"),
    ] {
        for location in [
            "http://169.254.169.254/latest/meta-data/",
            "http://meta.test/latest/meta-data/",
            "http://[fe80::1]/",
        ] {
            // The origin is on loopback, which these policies allow: even from there.
            let origin = Server::start(LOOPBACK, &[(path, 302, Some(location))]).await;
            let client = http(policy.clone(), resolver.clone());
            let error = get(&client, &origin.url("127.0.0.1", path))
                .await
                .unwrap_err();
            assert!(
                matches!(
                    blocked(&error),
                    UrlBlocked::Address { .. } | UrlBlocked::NoPermittedAddress { .. }
                ),
                "{name} {location}: {error:?}"
            );
            assert_eq!(origin.count(), 1);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// the shared client behaviour
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_limits_of_redirects_apply_to_torrent_urls() {
    let server = Server::start(
        LOOPBACK,
        &[
            ("/loop-a", 302, Some("/loop-b")),
            ("/loop-b", 302, Some("/loop-a")),
            ("/ftp", 302, Some("ftp://127.0.0.1/a.torrent")),
            ("/0", 302, Some("/1")),
            ("/1", 302, Some("/2")),
            ("/2", 302, Some("/3")),
            ("/3", 302, Some("/4")),
            ("/4", 302, Some("/5")),
            ("/5", 302, Some("/6")),
        ],
    )
    .await;
    let client = http(AddressPolicy::for_fetch(), FakeResolver::new());
    let error = get(&client, &server.url("127.0.0.1", "/loop-a"))
        .await
        .unwrap_err();
    assert!(
        matches!(blocked(&error), UrlBlocked::RedirectLoop { .. }),
        "{error:?}"
    );
    let error = get(&client, &server.url("127.0.0.1", "/ftp"))
        .await
        .unwrap_err();
    assert_eq!(blocked(&error), UrlBlocked::Scheme("ftp".into()));
    // Five redirects are followed, the sixth is not.
    let error = get(&client, &server.url("127.0.0.1", "/0"))
        .await
        .unwrap_err();
    assert_eq!(blocked(&error), UrlBlocked::TooManyRedirects);
    assert_eq!(
        server.targets().iter().filter(|t| t.len() == 2).count(),
        6,
        "/0 to /5 were requested, /6 was not"
    );
}

#[tokio::test]
async fn the_request_is_prepared_for_every_hop() {
    let server = Server::start(LOOPBACK, &[("/announce", 302, Some("/announce/next"))]).await;
    let client = http(AddressPolicy::tracker(), FakeResolver::new());
    let response = client
        .send(
            &Url::parse(&server.url("127.0.0.1", "/announce")).unwrap(),
            |request| request.header("x-test", "marker"),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let seen = server.seen.lock().clone();
    assert_eq!(seen.len(), 2);
    assert!(
        seen.iter().all(|s| s.marker.as_deref() == Some("marker")),
        "{seen:?}"
    );
}

#[tokio::test]
async fn a_name_that_moves_to_loopback_after_it_was_judged_public_is_not_connected_to() {
    // The first lookup judges "rebind.test" (127.0.0.1, public in this test); the lookup of
    // the connection gets 127.0.0.2, loopback.
    let server = Server::start(LOOPBACK_2, &[]).await;
    let resolver = FakeResolver::new();
    resolver.answer("rebind.test", &["127.0.0.1"]);
    resolver.answer("rebind.test", &["127.0.0.2"]);
    let client = http(public_loopback(AddressPolicy::tracker()), resolver.clone());
    let error = get(&client, &server.url("rebind.test", "/announce"))
        .await
        .unwrap_err();
    assert!(
        matches!(blocked(&error), UrlBlocked::LocalNetworkNotAllowed { .. }),
        "{error:?}"
    );
    assert_eq!(server.count(), 0);
    assert_eq!(resolver.lookups(), ["rebind.test", "rebind.test"]);
}

#[tokio::test]
async fn a_failed_request_can_keep_its_url_without_the_query_string() {
    let closed = {
        let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let client = http(AddressPolicy::tracker(), FakeResolver::new());
    let error = get(
        &client,
        &format!("http://127.0.0.1:{closed}/announce?passkey=secret#frag"),
    )
    .await
    .unwrap_err()
    .redacted();
    assert!(matches!(error, PolicyHttpError::Request(_)));
    for text in [error.to_string(), format!("{error:?}")] {
        assert!(!text.contains("secret") && !text.contains("frag"), "{text}");
        assert!(text.contains("/announce"), "{text}");
    }
    // An error that has no URL stays as it is, and so does a refusal.
    let bare = error.without_url().redacted();
    assert!(matches!(bare, PolicyHttpError::Request(_)));
    assert!(!bare.to_string().contains("127.0.0.1"), "{bare}");
    let refused = PolicyHttpError::from(UrlBlocked::HttpsDowngrade).redacted();
    assert!(matches!(
        refused,
        PolicyHttpError::Blocked(UrlBlocked::HttpsDowngrade)
    ));
}

#[tokio::test]
async fn a_failed_request_is_not_a_policy_error_and_hides_the_url() {
    let closed = {
        let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let client = http(AddressPolicy::tracker(), FakeResolver::new());
    let error = get(
        &client,
        &format!("http://127.0.0.1:{closed}/announce?passkey=secret"),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, PolicyHttpError::Request(_)));
    assert_eq!(error.blocked(), None);
    assert!(!error.is_permanent());
    assert!(
        error.to_string().contains("secret"),
        "reqwest names the URL"
    );
    let error = error.without_url();
    assert!(!error.to_string().contains("secret"), "{error}");
    assert!(!format!("{error:?}").contains("secret"), "{error:?}");
    // A refusal has none to take out.
    let refused = PolicyHttpError::from(UrlBlocked::HttpsDowngrade).without_url();
    assert!(matches!(
        refused,
        PolicyHttpError::Blocked(UrlBlocked::HttpsDowngrade)
    ));
}
