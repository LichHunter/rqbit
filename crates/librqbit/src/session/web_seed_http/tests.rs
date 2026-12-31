//! The web seed client against real servers: the redirects that it follows itself, the address
//! policy for IP literals and for host names (judged by a lookup before the request, pinned by
//! the lookup of the connection), the resolver, and a SOCKS proxy.
//!
//! The servers are on loopback, which the policy blocks: the policy of these tests gives chosen
//! loopback addresses another class (`AddressPolicy::with_class`), and keeps the rest of it. The
//! names are scripted in a fake resolver, which also records every lookup, in order: the lookups
//! tell what the client resolved, and when. The tests of the default (a `Session` that was not
//! told anything) are at the end.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use librqbit_protocol_test_support::web_seed::{WebSeedFault, WebSeedFile, WebSeedServer};
use parking_lot::Mutex;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use url::Url;

use super::{WebSeedHttp, WebSeedHttpError, proxy_hosts};
use crate::{
    Session, SessionOptions,
    policy_http::RequestLog,
    url_policy::{
        AddressClass, AddressPolicy, BlockReason, MAX_REDIRECTS, UrlBlocked, tests::FakeResolver,
    },
};

fn content() -> Vec<u8> {
    (0..100u8).collect()
}

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
const LOOPBACK_2: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const LOOPBACK_4: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 4);

fn ip(address: Ipv4Addr) -> IpAddr {
    IpAddr::V4(address)
}

/// The paths `/0`, `/1`, ... (the content of each is the same), and `/a.bin`.
async fn server_at(address: Ipv4Addr, paths: usize) -> WebSeedServer {
    let mut files = vec![WebSeedFile::new(&["a.bin"], content())];
    for n in 0..paths {
        files.push(WebSeedFile::new(&[&n.to_string()], content()));
    }
    WebSeedServer::bind(ip(address), files).await.unwrap()
}

fn client(policy: AddressPolicy) -> WebSeedHttp {
    client_with(policy, FakeResolver::new())
}

fn client_with(policy: AddressPolicy, resolver: Arc<FakeResolver>) -> WebSeedHttp {
    WebSeedHttp::build(
        || Ok(reqwest::Client::builder()),
        resolver,
        HashSet::new(),
        policy,
    )
    .unwrap()
}

/// 127.0.0.1 as a global address: the other loopback addresses stay blocked.
fn global_loopback() -> AddressPolicy {
    AddressPolicy::enforcing().with_class(ip(LOOPBACK), AddressClass::Global)
}

/// 127.0.0.1 as an address of the local network.
fn local_loopback() -> AddressPolicy {
    AddressPolicy::enforcing().with_class(ip(LOOPBACK), AddressClass::LocalNetwork)
}

/// The range that the tests ask for.
const RANGE_START: u64 = 10;
const RANGE_END: u64 = 20;
const RANGE_HEADER: &str = "bytes=10-19";

async fn send(http: &WebSeedHttp, url: &str) -> Result<reqwest::Response, WebSeedHttpError> {
    http.send_range(&Url::parse(url).unwrap(), RANGE_START..RANGE_END, &())
        .await
}

/// The refusal of the policy that `error` is or carries.
fn blocked(error: &WebSeedHttpError) -> UrlBlocked {
    error
        .blocked()
        .unwrap_or_else(|| panic!("not a policy error: {error:?}"))
        .clone()
}

// ---------------------------------------------------------------------------------------------
// the error type
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_error_finds_the_policy_in_a_request_error_and_knows_if_it_is_permanent() {
    // A refusal that comes out of the client's resolver arrives inside a reqwest error.
    let server = server_at(LOOPBACK, 0).await;
    let port = server.socket_addr().port();
    // The bare client has the filtering resolver and no judgement of its own.
    let http = client(AddressPolicy::enforcing());
    let error = http
        .normal
        .get(format!("http://localhost:{port}/a.bin"))
        .send()
        .await
        .unwrap_err();
    let error = WebSeedHttpError::from(error);
    assert!(matches!(error, WebSeedHttpError::Request(_)));
    assert_eq!(
        error.blocked(),
        Some(&UrlBlocked::LocalHostname("localhost".into()))
    );
    assert!(error.is_permanent());

    // A refusal that comes before the request.
    let error = WebSeedHttpError::from(UrlBlocked::TooManyRedirects);
    assert!(matches!(error, WebSeedHttpError::Blocked(_)));
    assert!(error.is_permanent());
    assert_eq!(error.to_string(), UrlBlocked::TooManyRedirects.to_string());
    let error = WebSeedHttpError::from(UrlBlocked::LocalNetworkNotAllowed {
        host: "a.test".into(),
        ip: "10.0.0.1".parse().unwrap(),
    });
    assert!(!error.is_permanent());

    // A request that failed for another reason is not a policy error, and may work next time.
    let closed = {
        let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let error = send(
        &client(global_loopback()),
        &format!("http://127.0.0.1:{closed}/"),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, WebSeedHttpError::Request(_)), "{error:?}");
    assert_eq!(error.blocked(), None);
    assert!(!error.is_permanent());
}

// ---------------------------------------------------------------------------------------------
// redirects that are followed
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_redirect_to_the_same_server_is_followed_and_keeps_the_range() {
    for location in ["/0", "../0", "0"] {
        let server = server_at(LOOPBACK, 1).await;
        server.set_path_fault(&["a.bin"], WebSeedFault::Redirect(location.to_owned()));
        let http = client(global_loopback());

        let response = send(&http, &server.file_url(&["a.bin"])).await.unwrap();
        assert_eq!(response.status(), 206, "{location}");
        assert_eq!(
            response.headers()["content-range"],
            "bytes 10-19/100",
            "{location}"
        );
        assert_eq!(response.url().path(), "/0", "{location}");
        assert_eq!(response.bytes().await.unwrap().as_ref(), &content()[10..20]);

        let requests = server.requests();
        assert_eq!(requests.len(), 2, "{location}");
        assert_eq!(requests[0].path_string(), "a.bin");
        assert_eq!(requests[0].status, Some(302));
        assert_eq!(requests[1].path_string(), "0");
        assert_eq!(requests[1].status, Some(206));
        // The Range header of the first request is on the second one, and no encoding is asked.
        for request in &requests {
            assert_eq!(request.range.as_deref(), Some(RANGE_HEADER), "{location}");
            assert!(
                request
                    .headers
                    .contains(&("accept-encoding".to_owned(), "identity".to_owned())),
                "{location}: {:?}",
                request.headers
            );
        }
    }
}

#[tokio::test]
async fn a_redirect_to_an_absolute_url_on_another_global_address_is_followed() {
    let first = server_at(LOOPBACK, 0).await;
    let second = server_at(LOOPBACK_2, 1).await;
    first.set_path_fault(&["a.bin"], WebSeedFault::Redirect(second.file_url(&["0"])));
    let policy = global_loopback().with_class(ip(LOOPBACK_2), AddressClass::Global);
    let http = client(policy);

    let response = send(&http, &first.file_url(&["a.bin"])).await.unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(response.bytes().await.unwrap().as_ref(), &content()[10..20]);
    assert_eq!(first.request_count(), 1);
    let requests = second.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].range.as_deref(), Some(RANGE_HEADER));
}

#[tokio::test]
async fn up_to_five_redirects_are_followed() {
    let server = server_at(LOOPBACK, MAX_REDIRECTS + 2).await;
    // /0 -> /1 -> ... -> /5: five redirects, then the file.
    for n in 0..MAX_REDIRECTS {
        server.set_path_fault(
            &[&n.to_string()],
            WebSeedFault::Redirect(format!("/{}", n + 1)),
        );
    }
    let http = client(global_loopback());
    let response = send(&http, &server.file_url(&["0"])).await.unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(response.url().path(), format!("/{MAX_REDIRECTS}"));
    assert_eq!(server.request_count(), MAX_REDIRECTS + 1);
    // Every request of the chain had the Range.
    for request in server.requests() {
        assert_eq!(request.range.as_deref(), Some(RANGE_HEADER));
    }
}

// ---------------------------------------------------------------------------------------------
// what is a redirect, and what is just a response
// ---------------------------------------------------------------------------------------------

/// What a [`RawServer`] saw of a request.
#[derive(Clone, Debug, Eq, PartialEq)]
struct RawRequest {
    /// The index in `RawServer::connections`.
    connection: usize,
    path: String,
    range: Option<String>,
    accept_encoding: Option<String>,
}

/// A small HTTP/1.1 server with keep-alive, for what [`WebSeedServer`] can not do: any bind
/// address, redirect statuses other than 302, a count of connections. The routes give a status
/// and a `Location`; any other path is answered with 206 for bytes 10-19 of 100.
struct RawServer {
    port: u16,
    /// The local address of each accepted connection, in order.
    connections: Arc<Mutex<Vec<SocketAddr>>>,
    requests: Arc<Mutex<Vec<RawRequest>>>,
    task: JoinHandle<()>,
}

impl Drop for RawServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RawServer {
    async fn start(bind: Ipv4Addr, routes: &[(&str, u16, Option<&str>)]) -> Self {
        let routes: Arc<HashMap<String, (u16, Option<String>)>> = Arc::new(
            routes
                .iter()
                .map(|(path, status, location)| {
                    ((*path).to_owned(), (*status, location.map(str::to_owned)))
                })
                .collect(),
        );
        let listener = TcpListener::bind((bind, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(Mutex::new(Vec::new()));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn({
            let connections = connections.clone();
            let requests = requests.clone();
            async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    let connection = {
                        let mut connections = connections.lock();
                        connections.push(stream.local_addr().unwrap());
                        connections.len() - 1
                    };
                    let routes = routes.clone();
                    let requests = requests.clone();
                    tokio::spawn(async move {
                        let _ = Self::serve(stream, connection, routes, requests).await;
                    });
                }
            }
        });
        Self {
            port,
            connections,
            requests,
            task,
        }
    }

    async fn serve(
        stream: TcpStream,
        connection: usize,
        routes: Arc<HashMap<String, (u16, Option<String>)>>,
        requests: Arc<Mutex<Vec<RawRequest>>>,
    ) -> std::io::Result<()> {
        let mut stream = BufReader::new(stream);
        loop {
            let mut request_line = String::new();
            if stream.read_line(&mut request_line).await? == 0 {
                return Ok(());
            }
            let path = request_line
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            let mut range = None;
            let mut accept_encoding = None;
            loop {
                let mut line = String::new();
                stream.read_line(&mut line).await?;
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    let value = value.trim().to_owned();
                    match name.to_ascii_lowercase().as_str() {
                        "range" => range = Some(value),
                        "accept-encoding" => accept_encoding = Some(value),
                        _ => {}
                    }
                }
            }
            requests.lock().push(RawRequest {
                connection,
                path: path.clone(),
                range,
                accept_encoding,
            });
            let answer = match routes.get(&path) {
                Some((status, location)) => {
                    let location = location
                        .as_ref()
                        .map(|location| format!("Location: {location}\r\n"))
                        .unwrap_or_default();
                    format!("HTTP/1.1 {status} Status\r\n{location}Content-Length: 0\r\n\r\n")
                        .into_bytes()
                }
                None => {
                    let mut answer = b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 10-19/100\r\nContent-Length: 10\r\n\r\n".to_vec();
                    answer.extend_from_slice(&content()[10..20]);
                    answer
                }
            };
            stream.get_mut().write_all(&answer).await?;
        }
    }

    fn url(&self, host: &str, path: &str) -> String {
        format!("http://{host}:{}{path}", self.port)
    }
}

#[tokio::test]
async fn every_redirect_status_with_a_location_is_followed() {
    let server = RawServer::start(
        LOOPBACK,
        &[
            ("/301", 301, Some("/ok")),
            ("/302", 302, Some("/ok")),
            ("/303", 303, Some("/ok")),
            ("/307", 307, Some("/ok")),
            ("/308", 308, Some("/ok")),
        ],
    )
    .await;
    let http = client(global_loopback());
    for status in [301, 302, 303, 307, 308] {
        server.requests.lock().clear();
        let response = send(&http, &server.url("127.0.0.1", &format!("/{status}")))
            .await
            .unwrap();
        assert_eq!(response.status(), 206, "{status}");
        assert_eq!(response.url().path(), "/ok", "{status}");
        let requests = server.requests.lock().clone();
        assert_eq!(
            requests.iter().map(|r| r.path.as_str()).collect::<Vec<_>>(),
            [format!("/{status}"), "/ok".to_owned()],
            "{status}"
        );
        for request in requests {
            assert_eq!(request.range.as_deref(), Some(RANGE_HEADER), "{status}");
            assert_eq!(request.accept_encoding.as_deref(), Some("identity"));
        }
    }
}

#[tokio::test]
async fn other_responses_are_returned_as_they_are() {
    let server = RawServer::start(
        LOOPBACK,
        &[
            ("/missing", 404, None),
            ("/denied", 403, None),
            // A redirect that does not say where.
            ("/nowhere", 302, None),
            // Not a redirect, whatever it says.
            ("/not-modified", 304, Some("/ok")),
            ("/multiple", 300, Some("/ok")),
            // A Location that is not a URL.
            ("/garbage", 302, Some("http://[::1")),
        ],
    )
    .await;
    let http = client(global_loopback());
    for (path, status) in [
        ("/missing", 404),
        ("/denied", 403),
        ("/nowhere", 302),
        ("/not-modified", 304),
        ("/multiple", 300),
        ("/garbage", 302),
    ] {
        server.requests.lock().clear();
        let response = send(&http, &server.url("127.0.0.1", path)).await.unwrap();
        assert_eq!(response.status(), status, "{path}");
        assert_eq!(server.requests.lock().len(), 1, "{path}");
    }
}

// ---------------------------------------------------------------------------------------------
// redirects that are refused
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_chain_of_six_redirects_is_an_error() {
    let server = server_at(LOOPBACK, MAX_REDIRECTS + 3).await;
    // /0 -> /1 -> ... -> /6: six redirects.
    for n in 0..=MAX_REDIRECTS {
        server.set_path_fault(
            &[&n.to_string()],
            WebSeedFault::Redirect(format!("/{}", n + 1)),
        );
    }
    let http = client(global_loopback());
    let error = send(&http, &server.file_url(&["0"])).await.unwrap_err();
    assert_eq!(blocked(&error), UrlBlocked::TooManyRedirects);
    assert!(error.is_permanent());
    // /0 to /5 were asked for; the sixth redirect was not followed.
    assert_eq!(server.request_count(), MAX_REDIRECTS + 1);
    let asked: Vec<_> = server.requests().iter().map(|r| r.path_string()).collect();
    assert_eq!(asked, ["0", "1", "2", "3", "4", "5"]);
}

#[tokio::test]
async fn a_redirect_loop_is_an_error() {
    // A file that redirects to itself.
    let server = server_at(LOOPBACK, 0).await;
    server.set_path_fault(&["a.bin"], WebSeedFault::Redirect("/a.bin".to_owned()));
    let http = client(global_loopback());
    let error = send(&http, &server.file_url(&["a.bin"])).await.unwrap_err();
    assert!(matches!(blocked(&error), UrlBlocked::RedirectLoop { .. }));
    assert_eq!(server.request_count(), 1);

    // Two files that redirect to each other.
    let server = server_at(LOOPBACK, 2).await;
    server.set_path_fault(&["0"], WebSeedFault::Redirect("/1".to_owned()));
    server.set_path_fault(&["1"], WebSeedFault::Redirect("/0".to_owned()));
    let error = send(&http, &server.file_url(&["0"])).await.unwrap_err();
    let UrlBlocked::RedirectLoop { host } = blocked(&error) else {
        panic!("{error:?}");
    };
    assert_eq!(host, "127.0.0.1");
    assert_eq!(server.request_count(), 2);
}

#[tokio::test]
async fn a_redirect_to_a_blocked_address_is_refused_and_never_connected_to() {
    let server = server_at(LOOPBACK, 1).await;
    let http = client(global_loopback());
    let port = server.socket_addr().port();
    let table: Vec<(String, UrlBlocked)> = vec![
        (
            // Loopback, but not the one that the policy of this test calls global.
            format!("http://127.0.0.2:{port}/0"),
            UrlBlocked::Address {
                ip: ip(LOOPBACK_2),
                reason: BlockReason::Loopback,
            },
        ),
        (
            "http://169.254.169.254/latest/meta-data/".to_owned(),
            UrlBlocked::Address {
                ip: "169.254.169.254".parse().unwrap(),
                reason: BlockReason::LinkLocal,
            },
        ),
        (
            format!("http://[::1]:{port}/0"),
            UrlBlocked::Address {
                ip: "::1".parse().unwrap(),
                reason: BlockReason::Loopback,
            },
        ),
        (
            format!("http://[::ffff:7f00:2]:{port}/0"),
            UrlBlocked::Address {
                ip: "::ffff:127.0.0.2".parse().unwrap(),
                reason: BlockReason::Loopback,
            },
        ),
        (
            "http://0.0.0.0:1/".to_owned(),
            UrlBlocked::Address {
                ip: "0.0.0.0".parse().unwrap(),
                reason: BlockReason::Unspecified,
            },
        ),
        (
            format!("http://localhost:{port}/0"),
            UrlBlocked::LocalHostname("localhost".to_owned()),
        ),
        (
            // A local network address, from an address that is global.
            "http://10.255.255.1:9/0".to_owned(),
            UrlBlocked::RedirectToLocalNetwork {
                ip: "10.255.255.1".parse().unwrap(),
            },
        ),
        (
            "http://[fd00::1]:9/0".to_owned(),
            UrlBlocked::RedirectToLocalNetwork {
                ip: "fd00::1".parse().unwrap(),
            },
        ),
        (
            "ftp://127.0.0.1/0".to_owned(),
            UrlBlocked::Scheme("ftp".to_owned()),
        ),
    ];
    for (location, expected) in table {
        server.clear_requests();
        server.set_path_fault(&["a.bin"], WebSeedFault::Redirect(location.clone()));
        let error = send(&http, &server.file_url(&["a.bin"])).await.unwrap_err();
        assert_eq!(blocked(&error), expected, "{location}");
        assert!(error.is_permanent(), "{location}");
        // Only the first request was made.
        assert_eq!(server.request_count(), 1, "{location}");
    }
}

// ---------------------------------------------------------------------------------------------
// local-network addresses (literals)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_query_string_on_a_local_network_address_is_refused_before_a_request() {
    let server = server_at(LOOPBACK, 1).await;
    let http = client(local_loopback());
    let with_query = format!("{}?token=1", server.file_url(&["a.bin"]));
    let error = send(&http, &with_query).await.unwrap_err();
    assert_eq!(
        blocked(&error),
        UrlBlocked::QueryOnLocalNetwork { ip: ip(LOOPBACK) }
    );
    assert_eq!(server.request_count(), 0);
    // Without it, the same server works.
    let response = send(&http, &server.file_url(&["a.bin"])).await.unwrap();
    assert_eq!(response.status(), 206);
}

#[tokio::test]
async fn a_redirect_on_the_local_network_may_not_add_a_query_string() {
    let server = server_at(LOOPBACK, 2).await;
    let http = client(local_loopback());
    server.set_path_fault(&["a.bin"], WebSeedFault::Redirect("/0?token=1".to_owned()));
    let error = send(&http, &server.file_url(&["a.bin"])).await.unwrap_err();
    assert_eq!(
        blocked(&error),
        UrlBlocked::QueryOnLocalNetwork { ip: ip(LOOPBACK) }
    );
    assert_eq!(server.request_count(), 1);

    // Without the query, a redirect from a local network address to another path is fine.
    server.clear_requests();
    server.set_path_fault(&["a.bin"], WebSeedFault::Redirect("/1".to_owned()));
    let response = send(&http, &server.file_url(&["a.bin"])).await.unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(server.request_count(), 2);
}

#[tokio::test]
async fn a_local_network_address_may_redirect_to_a_global_one_but_not_the_other_way() {
    let local = server_at(LOOPBACK, 1).await;
    let global = server_at(LOOPBACK_2, 1).await;
    let policy = local_loopback().with_class(ip(LOOPBACK_2), AddressClass::Global);
    let http = client(policy);

    local.set_path_fault(&["a.bin"], WebSeedFault::Redirect(global.file_url(&["0"])));
    let response = send(&http, &local.file_url(&["a.bin"])).await.unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(global.request_count(), 1);

    global.clear_requests();
    global.set_path_fault(&["a.bin"], WebSeedFault::Redirect(local.file_url(&["0"])));
    local.clear_requests();
    let error = send(&http, &global.file_url(&["a.bin"])).await.unwrap_err();
    assert_eq!(
        blocked(&error),
        UrlBlocked::RedirectToLocalNetwork { ip: ip(LOOPBACK) }
    );
    assert_eq!(global.request_count(), 1);
    assert_eq!(
        local.request_count(),
        0,
        "the local server was connected to"
    );
}

#[tokio::test]
async fn a_disabled_policy_follows_redirects_to_any_address_and_allows_any_url() {
    let first = server_at(LOOPBACK, 0).await;
    let second = server_at(LOOPBACK_2, 1).await;
    let http = client(AddressPolicy::disabled());
    first.set_path_fault(&["a.bin"], WebSeedFault::Redirect(second.file_url(&["0"])));
    let url = format!("{}?token=1", first.file_url(&["a.bin"]));
    let response = send(&http, &url).await.unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(second.request_count(), 1);

    // The limits stay: a loop is a loop.
    first.set_path_fault(&["a.bin"], WebSeedFault::Redirect("/a.bin".to_owned()));
    let error = send(&http, &first.file_url(&["a.bin"])).await.unwrap_err();
    assert!(matches!(blocked(&error), UrlBlocked::RedirectLoop { .. }));
    // So is the scheme.
    let error = send(&http, "ftp://127.0.0.1/a").await.unwrap_err();
    assert_eq!(blocked(&error), UrlBlocked::Scheme("ftp".into()));
}

// ---------------------------------------------------------------------------------------------
// host names: judged by a lookup before the request
// ---------------------------------------------------------------------------------------------

/// `public.test` leads to 127.0.0.1 (global), `internal.test` to 127.0.0.2 (local network), and
/// each has a server there. The policy is that of a default client, with those two classes.
struct Names {
    public: WebSeedServer,
    internal: WebSeedServer,
    resolver: Arc<FakeResolver>,
    http: WebSeedHttp,
}

impl Names {
    async fn new() -> Self {
        let public = server_at(LOOPBACK, 1).await;
        let internal = server_at(LOOPBACK_2, 1).await;
        let resolver = FakeResolver::new();
        resolver.answer("public.test", &["127.0.0.1"]);
        resolver.answer("internal.test", &["127.0.0.2"]);
        let policy = global_loopback().with_class(ip(LOOPBACK_2), AddressClass::LocalNetwork);
        let http = client_with(policy, resolver.clone());
        Self {
            public,
            internal,
            resolver,
            http,
        }
    }

    fn public_url(&self, path: &str) -> String {
        format!(
            "http://public.test:{}{path}",
            self.public.socket_addr().port()
        )
    }

    fn internal_url(&self, path: &str) -> String {
        format!(
            "http://internal.test:{}{path}",
            self.internal.socket_addr().port()
        )
    }
}

#[tokio::test]
async fn a_name_on_the_internet_may_not_be_redirected_to_a_name_on_the_local_network() {
    let names = Names::new().await;
    names
        .public
        .set_path_fault(&["a.bin"], WebSeedFault::Redirect(names.internal_url("/0")));

    let error = send(&names.http, &names.public_url("/a.bin"))
        .await
        .unwrap_err();
    assert_eq!(
        blocked(&error),
        UrlBlocked::RedirectToLocalNetwork { ip: ip(LOOPBACK_2) }
    );
    assert!(error.is_permanent());
    assert_eq!(names.public.request_count(), 1);
    assert_eq!(
        names.internal.request_count(),
        0,
        "the local network was connected to"
    );
    // The lookups: the name was judged (1) and connected to (2), the target only judged (3):
    // it was never looked up for a connection.
    assert_eq!(
        names.resolver.lookups(),
        ["public.test", "public.test", "internal.test"]
    );
}

#[tokio::test]
async fn a_name_on_the_local_network_may_be_redirected_to_a_name_on_the_internet() {
    let names = Names::new().await;
    names
        .internal
        .set_path_fault(&["a.bin"], WebSeedFault::Redirect(names.public_url("/0")));

    let response = send(&names.http, &names.internal_url("/a.bin"))
        .await
        .unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(response.url().host_str(), Some("public.test"));
    assert_eq!(response.remote_addr().unwrap().ip(), ip(LOOPBACK));
    assert_eq!(response.bytes().await.unwrap().as_ref(), &content()[10..20]);
    for server in [&names.internal, &names.public] {
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].range.as_deref(), Some(RANGE_HEADER));
    }
    assert_eq!(
        names.resolver.lookups(),
        [
            "internal.test",
            "internal.test",
            "public.test",
            "public.test"
        ]
    );
}

#[tokio::test]
async fn a_name_on_the_local_network_may_be_redirected_to_another_one() {
    let names = Names::new().await;
    // The same name, under the same rules as a literal on the local network.
    names
        .internal
        .set_path_fault(&["a.bin"], WebSeedFault::Redirect("/0".to_owned()));
    let response = send(&names.http, &names.internal_url("/a.bin"))
        .await
        .unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(names.internal.request_count(), 2);
    assert_eq!(names.public.request_count(), 0);
}

#[tokio::test]
async fn a_name_on_the_local_network_may_not_have_a_query_string() {
    let names = Names::new().await;
    let error = send(&names.http, &names.internal_url("/a.bin?token=1"))
        .await
        .unwrap_err();
    assert_eq!(
        blocked(&error),
        UrlBlocked::QueryOnLocalNetwork { ip: ip(LOOPBACK_2) }
    );
    // Refused after the lookup that judged it, before any lookup for a connection or a request.
    assert_eq!(names.resolver.lookups(), ["internal.test"]);
    assert_eq!(names.internal.request_count(), 0);

    // On the Internet, a query string is fine.
    let response = send(&names.http, &names.public_url("/a.bin?token=1"))
        .await
        .unwrap();
    assert_eq!(response.status(), 206);

    // A redirect on the local network may not add one either.
    names
        .internal
        .set_path_fault(&["a.bin"], WebSeedFault::Redirect("/0?token=1".to_owned()));
    let error = send(&names.http, &names.internal_url("/a.bin"))
        .await
        .unwrap_err();
    assert_eq!(
        blocked(&error),
        UrlBlocked::QueryOnLocalNetwork { ip: ip(LOOPBACK_2) }
    );
    assert_eq!(names.internal.request_count(), 1);
}

#[tokio::test]
async fn a_redirect_from_a_literal_to_a_name_is_judged_by_the_name() {
    let names = Names::new().await;
    let literal = server_at(LOOPBACK, 0).await;
    // From an address on the Internet to a name on the local network: refused...
    literal.set_path_fault(&["a.bin"], WebSeedFault::Redirect(names.internal_url("/0")));
    let error = send(&names.http, &literal.file_url(&["a.bin"]))
        .await
        .unwrap_err();
    assert_eq!(
        blocked(&error),
        UrlBlocked::RedirectToLocalNetwork { ip: ip(LOOPBACK_2) }
    );
    assert_eq!(names.internal.request_count(), 0);
    // ... and to a name on the Internet: followed.
    literal.set_path_fault(&["a.bin"], WebSeedFault::Redirect(names.public_url("/0")));
    let response = send(&names.http, &literal.file_url(&["a.bin"]))
        .await
        .unwrap();
    assert_eq!(response.status(), 206);
}

#[tokio::test]
async fn a_name_with_a_public_address_among_its_answers_is_public() {
    // 127.0.0.4 is on the local network and 127.0.0.1 is public: the connection goes to the
    // public one, so a redirect from the Internet to this name is fine.
    let origin = server_at(LOOPBACK, 0).await;
    let target = server_at(LOOPBACK, 1).await;
    let resolver = FakeResolver::new();
    resolver.answer("mixed.test", &["127.0.0.4", "127.0.0.1"]);
    let policy = global_loopback().with_class(ip(LOOPBACK_4), AddressClass::LocalNetwork);
    let http = client_with(policy, resolver.clone());
    origin.set_path_fault(
        &["a.bin"],
        WebSeedFault::Redirect(format!(
            "http://mixed.test:{}/0",
            target.socket_addr().port()
        )),
    );

    let response = send(&http, &origin.file_url(&["a.bin"])).await.unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(response.remote_addr().unwrap().ip(), ip(LOOPBACK));
    assert_eq!(resolver.lookups(), ["mixed.test", "mixed.test"]);
}

#[tokio::test]
async fn a_name_that_resolves_only_to_blocked_addresses_is_never_connected_to() {
    let server = server_at(LOOPBACK, 0).await;
    let port = server.socket_addr().port();
    let resolver = FakeResolver::new();
    resolver.answer("evil.test", &["127.0.0.1", "169.254.169.254"]);
    // No class override: 127.0.0.1 is what it is.
    let http = client_with(AddressPolicy::enforcing(), resolver.clone());

    let error = send(&http, &format!("http://evil.test:{port}/a.bin"))
        .await
        .unwrap_err();
    let UrlBlocked::NoPermittedAddress { host, rejected } = blocked(&error) else {
        panic!("{error:?}");
    };
    assert_eq!(host, "evil.test");
    assert_eq!(rejected.len(), 2);
    assert!(!error.is_permanent());
    assert_eq!(server.request_count(), 0);
    // Refused by the lookup that judged it: there was no other.
    assert_eq!(resolver.lookups(), ["evil.test"]);
}

#[tokio::test]
async fn a_host_name_is_connected_to_the_address_that_the_filter_kept() {
    let server = server_at(LOOPBACK, 0).await;
    let port = server.socket_addr().port();
    let resolver = FakeResolver::new();
    // 127.0.0.2 is blocked, 127.0.0.1 is global in the policy of this test.
    resolver.answer("seed.test", &["127.0.0.2", "127.0.0.1"]);
    let http = client_with(global_loopback(), resolver.clone());

    let response = send(&http, &format!("http://seed.test:{port}/a.bin"))
        .await
        .unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(response.remote_addr().unwrap().ip(), ip(LOOPBACK));
    assert_eq!(resolver.lookups(), ["seed.test", "seed.test"]);
}

#[tokio::test]
async fn a_name_that_does_not_resolve_goes_on_as_public_and_fails_at_the_connection() {
    let resolver = FakeResolver::new();
    resolver.fail("down.test", "no such host");
    let http = client_with(global_loopback(), resolver.clone());
    let error = send(&http, "http://down.test:9/a.bin").await.unwrap_err();
    // A failure of the network, not a decision of the policy; worth a retry.
    assert!(matches!(error, WebSeedHttpError::Request(_)), "{error:?}");
    assert_eq!(error.blocked(), None);
    assert!(!error.is_permanent());
    // Looked up to judge it, and again for the connection.
    assert_eq!(resolver.lookups(), ["down.test", "down.test"]);
}

#[tokio::test]
async fn localhost_is_refused_by_the_url_check_and_by_the_resolver() {
    let server = server_at(LOOPBACK, 0).await;
    let port = server.socket_addr().port();
    let resolver = FakeResolver::new();
    let http = client_with(global_loopback(), resolver.clone());
    let url = format!("http://localhost:{port}/a.bin");
    for name in ["localhost", "LOCALHOST.", "a.b.localhost"] {
        let error = send(&http, &url.replace("localhost", name))
            .await
            .unwrap_err();
        assert!(
            matches!(blocked(&error), UrlBlocked::LocalHostname(_)),
            "{name}"
        );
    }
    assert!(resolver.lookups().is_empty(), "no lookup of a local name");
    // The bare client (without the judgement of the URL): the resolver refuses it.
    let error = http
        .normal
        .get(Url::parse(&url).unwrap())
        .send()
        .await
        .unwrap_err();
    assert_eq!(
        WebSeedHttpError::from(error).blocked(),
        Some(&UrlBlocked::LocalHostname("localhost".into()))
    );
    assert_eq!(server.request_count(), 0);
}

#[tokio::test]
async fn a_disabled_policy_does_not_look_names_up_or_filter_them() {
    let server = server_at(LOOPBACK, 0).await;
    let port = server.socket_addr().port();
    let resolver = FakeResolver::new();
    resolver.answer("evil.test", &["127.0.0.1"]);
    resolver.answer("localhost", &["127.0.0.1"]);
    let http = client_with(AddressPolicy::disabled(), resolver.clone());
    for host in ["evil.test", "localhost"] {
        let response = send(&http, &format!("http://{host}:{port}/a.bin"))
            .await
            .unwrap();
        assert_eq!(response.status(), 206, "{host}");
    }
    // Only the lookups of the connections.
    assert_eq!(resolver.lookups(), ["evil.test", "localhost"]);
    // A query string is allowed too, on a name that leads to a private (here, loopback)
    // address.
    resolver.answer("lan.test", &["127.0.0.1"]);
    let response = send(&http, &format!("http://lan.test:{port}/a.bin?token=1"))
        .await
        .unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(resolver.lookups(), ["evil.test", "localhost", "lan.test"]);
}

// ---------------------------------------------------------------------------------------------
// the connection is pinned to what was judged
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_name_that_moves_to_the_local_network_after_it_was_judged_is_not_connected_to() {
    // A name answers 127.0.0.2 (public) when it is judged, and then what the case says when the
    // connection looks it up (DNS rebinding). The server of the local network counts every
    // connection that reaches it.
    let policy = || {
        AddressPolicy::enforcing()
            .with_class(ip(LOOPBACK), AddressClass::LocalNetwork)
            .with_class(ip(LOOPBACK_2), AddressClass::Global)
    };
    type Case = (&'static str, Option<&'static str>, fn(&UrlBlocked) -> bool);
    let cases: [Case; 3] = [
        // The usual rebinding: public, then private.
        (
            "127.0.0.1",
            Some("127.0.0.2"),
            |b| matches!(b, UrlBlocked::LocalNetworkNotAllowed { ip, .. } if *ip == IpAddr::V4(LOOPBACK)),
        ),
        // Public, then blocked.
        ("127.0.0.3", Some("127.0.0.2"), |b| {
            matches!(b, UrlBlocked::NoPermittedAddress { .. })
        }),
        // The lookup that judges it fails, the one of the connection gives a private address.
        ("127.0.0.1", None, |b| {
            matches!(b, UrlBlocked::LocalNetworkNotAllowed { .. })
        }),
    ];
    for (at_connect, at_judgement, expected) in cases {
        let local = RawServer::start(LOOPBACK, &[]).await;
        let resolver = FakeResolver::new();
        match at_judgement {
            Some(address) => resolver.answer("rebind.test", &[address]),
            None => resolver.fail("rebind.test", "timeout"),
        }
        resolver.answer("rebind.test", &[at_connect]);
        let http = client_with(policy(), resolver.clone());

        let error = send(&http, &local.url("rebind.test", "/a.bin"))
            .await
            .unwrap_err();
        let reason = blocked(&error);
        assert!(expected(&reason), "{at_connect}: {reason:?}");
        assert!(!error.is_permanent(), "{at_connect}: {reason:?}");
        assert_eq!(resolver.lookups().len(), 2, "{at_connect}");
        assert_eq!(
            local.connections.lock().len(),
            0,
            "{at_connect}: the server was connected to"
        );
    }
}

#[tokio::test]
async fn a_redirect_to_a_name_that_moves_after_it_was_judged_is_not_connected_to() {
    let origin = server_at(LOOPBACK_2, 0).await;
    let local = RawServer::start(LOOPBACK, &[]).await;
    let resolver = FakeResolver::new();
    resolver.answer("origin.test", &["127.0.0.2"]);
    resolver.answer("rebind.test", &["127.0.0.2"]);
    resolver.answer("rebind.test", &["127.0.0.1"]);
    let policy = AddressPolicy::enforcing()
        .with_class(ip(LOOPBACK), AddressClass::LocalNetwork)
        .with_class(ip(LOOPBACK_2), AddressClass::Global);
    let http = client_with(policy, resolver.clone());
    origin.set_path_fault(
        &["a.bin"],
        WebSeedFault::Redirect(local.url("rebind.test", "/x")),
    );

    let error = send(
        &http,
        &format!("http://origin.test:{}/a.bin", origin.socket_addr().port()),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        blocked(&error),
        UrlBlocked::LocalNetworkNotAllowed { .. }
    ));
    assert_eq!(origin.request_count(), 1);
    assert_eq!(local.connections.lock().len(), 0);
}

#[tokio::test]
async fn the_connections_of_the_two_classes_are_never_shared() {
    // One server that is on both 127.0.0.1 (local network, in this test) and 127.0.0.2
    // (public). The name is judged local, then public, then local again.
    let server = RawServer::start(Ipv4Addr::UNSPECIFIED, &[]).await;
    let resolver = FakeResolver::new();
    // Lookups, in order: judged, connected (local); judged, connected (public); judged (local).
    for address in [
        "127.0.0.1",
        "127.0.0.1",
        "127.0.0.2",
        "127.0.0.2",
        "127.0.0.1",
    ] {
        resolver.answer("moving.test", &[address]);
    }
    let policy = AddressPolicy::enforcing()
        .with_class(ip(LOOPBACK), AddressClass::LocalNetwork)
        .with_class(ip(LOOPBACK_2), AddressClass::Global);
    let http = client_with(policy, resolver.clone());
    let url = server.url("moving.test", "/a.bin");

    let first = send(&http, &url).await.unwrap();
    assert_eq!(first.remote_addr().unwrap().ip(), ip(LOOPBACK));
    first.bytes().await.unwrap();
    // The connection of the first request is idle in the pool. A public request to the same
    // name and port does not take it.
    let second = send(&http, &url).await.unwrap();
    assert_eq!(second.remote_addr().unwrap().ip(), ip(LOOPBACK_2));
    second.bytes().await.unwrap();
    // A local-network request takes the connection of its own pool again, without a lookup.
    let third = send(&http, &url).await.unwrap();
    assert_eq!(third.remote_addr().unwrap().ip(), ip(LOOPBACK));
    third.bytes().await.unwrap();

    let connections = server.connections.lock().clone();
    assert_eq!(connections.len(), 2, "{connections:?}");
    assert_eq!(connections[0].ip(), ip(LOOPBACK));
    assert_eq!(connections[1].ip(), ip(LOOPBACK_2));
    let requests = server.requests.lock().clone();
    assert_eq!(
        requests.iter().map(|r| r.connection).collect::<Vec<_>>(),
        [0, 1, 0]
    );
    assert_eq!(resolver.lookups().len(), 5);
}

// ---------------------------------------------------------------------------------------------
// a SOCKS proxy
// ---------------------------------------------------------------------------------------------

/// What a SOCKS5 client asked the proxy to connect to.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Destination {
    Ip(IpAddr, u16),
    Name(String, u16),
}

/// A SOCKS5 proxy that records the destinations of CONNECT requests. It refuses them all, or
/// (`tunnelling`) connects every one of them to a server of its own, whatever the destination.
struct FakeSocks {
    address: SocketAddr,
    accepted: Arc<AtomicUsize>,
    destinations: Arc<Mutex<Vec<Destination>>>,
    task: JoinHandle<()>,
}

impl Drop for FakeSocks {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeSocks {
    async fn start() -> Self {
        Self::start_with(None).await
    }

    async fn tunnelling(to: SocketAddr) -> Self {
        Self::start_with(Some(to)).await
    }

    async fn start_with(tunnel: Option<SocketAddr>) -> Self {
        let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let destinations = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn({
            let accepted = accepted.clone();
            let destinations = destinations.clone();
            async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    accepted.fetch_add(1, Ordering::SeqCst);
                    let destinations = destinations.clone();
                    tokio::spawn(async move {
                        let _ = Self::serve(stream, destinations, tunnel).await;
                    });
                }
            }
        });
        Self {
            address,
            accepted,
            destinations,
            task,
        }
    }

    async fn serve(
        mut stream: tokio::net::TcpStream,
        destinations: Arc<Mutex<Vec<Destination>>>,
        tunnel: Option<SocketAddr>,
    ) -> std::io::Result<()> {
        // Greeting: version, number of methods, the methods. No authentication.
        let mut head = [0u8; 2];
        stream.read_exact(&mut head).await?;
        let mut methods = vec![0u8; head[1] as usize];
        stream.read_exact(&mut methods).await?;
        stream.write_all(&[5, 0]).await?;
        // Request: version, command, reserved, address type.
        let mut request = [0u8; 4];
        stream.read_exact(&mut request).await?;
        let host = match request[3] {
            1 => {
                let mut octets = [0u8; 4];
                stream.read_exact(&mut octets).await?;
                Ok(IpAddr::from(octets))
            }
            4 => {
                let mut octets = [0u8; 16];
                stream.read_exact(&mut octets).await?;
                Ok(IpAddr::from(octets))
            }
            _ => {
                let mut length = [0u8; 1];
                stream.read_exact(&mut length).await?;
                let mut name = vec![0u8; length[0] as usize];
                stream.read_exact(&mut name).await?;
                Err(String::from_utf8_lossy(&name).into_owned())
            }
        };
        let mut port = [0u8; 2];
        stream.read_exact(&mut port).await?;
        let port = u16::from_be_bytes(port);
        destinations.lock().push(match host {
            Ok(ip) => Destination::Ip(ip, port),
            Err(name) => Destination::Name(name, port),
        });
        if let Some(server) = tunnel {
            let mut upstream = TcpStream::connect(server).await?;
            // Succeeded.
            stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
            return Ok(());
        }
        // General failure: the request ends here.
        stream.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        stream.shutdown().await
    }

    fn url(&self, scheme: &str, host: &str) -> String {
        format!("{scheme}://{host}:{}", self.address.port())
    }

    fn proxied_client(
        &self,
        scheme: &str,
        proxy_host: &str,
        resolver: Arc<FakeResolver>,
        trusted: &[&str],
        policy: AddressPolicy,
    ) -> WebSeedHttp {
        let proxy = self.url(scheme, proxy_host);
        WebSeedHttp::build(
            || Ok(reqwest::Client::builder().proxy(reqwest::Proxy::all(&proxy)?)),
            resolver,
            trusted.iter().map(|host| (*host).to_owned()).collect(),
            policy,
        )
        .unwrap()
    }
}

#[tokio::test]
async fn with_a_proxy_literals_are_checked_before_anything_is_sent() {
    let proxy = FakeSocks::start().await;
    let http = proxy.proxied_client(
        "socks5",
        "127.0.0.1",
        FakeResolver::new(),
        &[],
        AddressPolicy::enforcing(),
    );
    for url in [
        "http://127.0.0.1:8080/a",
        "http://[::1]/a",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:7f00:1]/a",
        "http://localhost/a",
        "http://10.0.0.1/a?token=1",
    ] {
        assert!(send(&http, url).await.unwrap_err().is_permanent(), "{url}");
    }
    assert_eq!(proxy.accepted.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn with_a_socks5_proxy_names_are_resolved_here_and_filtered() {
    let proxy = FakeSocks::start().await;
    let resolver = FakeResolver::new();
    resolver.answer("evil.test", &["127.0.0.1", "169.254.169.254"]);
    resolver.answer("seed.test", &["10.1.1.1", "127.0.0.1", "8.8.8.8"]);
    let http = proxy.proxied_client(
        "socks5",
        "127.0.0.1",
        resolver,
        &[],
        AddressPolicy::enforcing(),
    );

    // Nothing allowed: the proxy is not even connected to.
    let error = send(&http, "http://evil.test/a.bin").await.unwrap_err();
    assert!(matches!(
        blocked(&error),
        UrlBlocked::NoPermittedAddress { .. }
    ));
    assert_eq!(proxy.accepted.load(Ordering::SeqCst), 0);

    // Something allowed: the proxy is asked for the address that the filter kept, not the name.
    let error = send(&http, "http://seed.test:8080/a.bin")
        .await
        .unwrap_err();
    assert_eq!(error.blocked(), None, "{error:?}");
    assert_eq!(
        *proxy.destinations.lock(),
        [Destination::Ip("8.8.8.8".parse().unwrap(), 8080)]
    );
}

#[tokio::test]
async fn through_a_socks5_proxy_names_follow_the_same_flow() {
    // The proxy connects every request to this server, whatever address it is asked for: the
    // addresses are the ones of the fake DNS, which are real (public and private) ones.
    let server = server_at(LOOPBACK, 1).await;
    let proxy = FakeSocks::tunnelling(server.socket_addr()).await;
    let resolver = FakeResolver::new();
    resolver.answer("pub.test", &["8.8.8.8"]);
    resolver.answer("lan.test", &["10.1.1.1"]);
    let http = proxy.proxied_client(
        "socks5",
        "127.0.0.1",
        resolver.clone(),
        &[],
        AddressPolicy::enforcing(),
    );

    // A name on the Internet redirects to a name on the local network: refused after one
    // request, without asking the proxy for the second.
    server.set_path_fault(
        &["a.bin"],
        WebSeedFault::Redirect("http://lan.test:81/0".to_owned()),
    );
    let error = send(&http, "http://pub.test:80/a.bin").await.unwrap_err();
    assert_eq!(
        blocked(&error),
        UrlBlocked::RedirectToLocalNetwork {
            ip: "10.1.1.1".parse().unwrap()
        }
    );
    assert_eq!(
        *proxy.destinations.lock(),
        [Destination::Ip("8.8.8.8".parse().unwrap(), 80)]
    );
    assert_eq!(server.request_count(), 1);

    // The other way round it is followed, and the proxy is asked for each address in turn.
    proxy.destinations.lock().clear();
    server.clear_requests();
    server.set_path_fault(
        &["a.bin"],
        WebSeedFault::Redirect("http://pub.test:82/0".to_owned()),
    );
    let response = send(&http, "http://lan.test:81/a.bin").await.unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(
        *proxy.destinations.lock(),
        [
            Destination::Ip("10.1.1.1".parse().unwrap(), 81),
            Destination::Ip("8.8.8.8".parse().unwrap(), 82),
        ]
    );
    for request in server.requests() {
        assert_eq!(request.range.as_deref(), Some(RANGE_HEADER));
    }

    // A query string on a name on the local network: refused before the proxy is asked.
    proxy.destinations.lock().clear();
    let error = send(&http, "http://lan.test:81/a.bin?token=1")
        .await
        .unwrap_err();
    assert_eq!(
        blocked(&error),
        UrlBlocked::QueryOnLocalNetwork {
            ip: "10.1.1.1".parse().unwrap()
        }
    );
    assert!(proxy.destinations.lock().is_empty());
}

#[tokio::test]
async fn the_host_name_of_the_proxy_is_not_filtered_if_it_is_trusted() {
    let proxy = FakeSocks::start().await;
    let resolver = FakeResolver::new();
    resolver.answer("proxy.test", &["127.0.0.1"]);
    resolver.answer("seed.test", &["8.8.8.8"]);

    // The proxy is on loopback, as proxies often are, and reached by name.
    let trusting = proxy.proxied_client(
        "socks5",
        "proxy.test",
        resolver.clone(),
        &["proxy.test"],
        AddressPolicy::enforcing(),
    );
    let error = send(&trusting, "http://seed.test/a.bin").await.unwrap_err();
    assert_eq!(error.blocked(), None, "{error:?}");
    assert_eq!(
        *proxy.destinations.lock(),
        [Destination::Ip("8.8.8.8".parse().unwrap(), 80)]
    );

    // Not trusted: the filter takes the name of the proxy for a web seed's.
    proxy.destinations.lock().clear();
    let distrusting = proxy.proxied_client(
        "socks5",
        "proxy.test",
        resolver,
        &[],
        AddressPolicy::enforcing(),
    );
    let error = send(&distrusting, "http://seed.test/a.bin")
        .await
        .unwrap_err();
    // reqwest's SOCKS connector does not chain `source()` through its connect error, so
    // `UrlBlocked::in_chain` does not find the cause here: it is in the message.
    let text = format!("{error:?}");
    assert!(
        text.contains("NoPermittedAddress") && text.contains("proxy.test"),
        "{text}"
    );
    assert!(proxy.destinations.lock().is_empty());
}

#[tokio::test]
async fn a_proxy_that_resolves_names_itself_can_not_be_pinned() {
    // rqbit does not accept `socks5h`, but the proxy of the environment can be one: this is
    // the limit that the module documents. The name goes to the proxy as it is.
    let proxy = FakeSocks::start().await;
    let resolver = FakeResolver::new();
    // Not known here (only the proxy's resolver may know it): taken for public.
    resolver.fail("remote.test", "no such host");
    resolver.answer("evil.test", &["127.0.0.1"]);
    let http = proxy.proxied_client(
        "socks5h",
        "127.0.0.1",
        resolver.clone(),
        &[],
        AddressPolicy::enforcing(),
    );
    let error = send(&http, "http://remote.test:8080/a.bin")
        .await
        .unwrap_err();
    assert_eq!(error.blocked(), None, "{error:?}");
    assert_eq!(
        *proxy.destinations.lock(),
        [Destination::Name("remote.test".to_owned(), 8080)]
    );
    // What our own resolver says about a name is still judged, as far as it goes.
    proxy.destinations.lock().clear();
    let error = send(&http, "http://evil.test:8080/a.bin")
        .await
        .unwrap_err();
    assert!(matches!(
        blocked(&error),
        UrlBlocked::NoPermittedAddress { .. }
    ));
    assert!(proxy.destinations.lock().is_empty());
    // Literals are still refused.
    assert!(
        send(&http, "http://127.0.0.1:8080/a")
            .await
            .unwrap_err()
            .is_permanent()
    );
}

#[test]
fn the_hosts_of_the_proxies_are_the_trusted_names() {
    let env = |values: &'static [(&'static str, &'static str)]| {
        move |name: &str| {
            values
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        }
    };
    // A configured proxy wins over the environment, which is then not read.
    assert_eq!(
        proxy_hosts(
            Some("socks5://Proxy.Example:1080"),
            env(&[("ALL_PROXY", "http://other.example:3128")])
        ),
        HashSet::from(["proxy.example".to_owned()])
    );
    // Without one, every variable of the environment counts, with or without the scheme.
    assert_eq!(
        proxy_hosts(
            None,
            env(&[
                ("ALL_PROXY", "socks5h://all.example:1080"),
                ("https_proxy", "https://secure.example:443"),
                ("HTTP_PROXY", "plain.example:3128"),
                ("http_proxy", "  spaced.example:8080 "),
            ])
        ),
        HashSet::from([
            "all.example".to_owned(),
            "secure.example".to_owned(),
            "plain.example".to_owned(),
            "spaced.example".to_owned(),
        ])
    );
    // Literals need no exemption (the connector does not resolve them), and junk is skipped.
    assert_eq!(
        proxy_hosts(
            None,
            env(&[
                ("ALL_PROXY", "http://127.0.0.1:3128"),
                ("HTTPS_PROXY", "http://[::1]:3128"),
                ("HTTP_PROXY", "http://"),
                ("http_proxy", ""),
            ])
        ),
        HashSet::new()
    );
    assert_eq!(proxy_hosts(None, env(&[])), HashSet::new());
    assert_eq!(
        proxy_hosts(Some("not a url at all://"), env(&[])),
        HashSet::new()
    );
}

// ---------------------------------------------------------------------------------------------
// through a Session
// ---------------------------------------------------------------------------------------------

async fn session(allow_local_web_seeds: bool) -> (tempfile::TempDir, Arc<Session>) {
    let folder = tempfile::TempDir::new().unwrap();
    let session = Session::new_with_opts(
        folder.path().to_owned(),
        SessionOptions {
            dht: None,
            persistence: None,
            listen: None,
            disable_trackers: true,
            disable_local_service_discovery: true,
            allow_local_web_seeds,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    (folder, session)
}

#[tokio::test]
async fn by_default_a_session_refuses_web_seeds_on_loopback_and_metadata_addresses() {
    let server = server_at(LOOPBACK, 0).await;
    let (_folder, session) = session(false).await;
    let http = session.web_seed_http();

    let error = send(http, &server.file_url(&["a.bin"])).await.unwrap_err();
    assert_eq!(
        blocked(&error),
        UrlBlocked::Address {
            ip: ip(LOOPBACK),
            reason: BlockReason::Loopback
        }
    );
    for refused in [
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:80/a",
        "http://localhost:80/a",
        "http://0.0.0.0/a",
        "http://[::ffff:127.0.0.1]/a",
        "http://10.0.0.1/a?x=1",
    ] {
        assert!(
            send(http, refused).await.unwrap_err().is_permanent(),
            "{refused}"
        );
    }
    assert_eq!(server.request_count(), 0);
    // A private network address without a query, and a public address, are allowed (a request
    // would leave this machine: only the judgement is looked at).
    for allowed in [
        "http://10.0.0.1/a",
        "http://192.168.1.1:8080/a",
        "http://8.8.8.8/a?x=1",
    ] {
        assert!(
            http.policy.check_url(&Url::parse(allowed).unwrap()).is_ok(),
            "{allowed}"
        );
    }
}

#[tokio::test]
async fn a_session_that_allows_local_web_seeds_has_no_address_policy() {
    let server = server_at(LOOPBACK, 1).await;
    let (_folder, session) = session(true).await;
    let http = session.web_seed_http();
    let url = format!("{}?token=1", server.file_url(&["a.bin"]));
    let response = send(http, &url).await.unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(response.bytes().await.unwrap().as_ref(), &content()[10..20]);
    for allowed in [
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:80/a",
        "http://localhost:80/a",
        "http://0.0.0.0/a",
        "http://10.0.0.1/a?x=1",
    ] {
        assert!(
            http.policy.check_url(&Url::parse(allowed).unwrap()).is_ok(),
            "{allowed}"
        );
    }
    // The limits of redirects are still there.
    server.set_path_fault(&["a.bin"], WebSeedFault::Redirect("/a.bin".to_owned()));
    let error = send(http, &server.file_url(&["a.bin"])).await.unwrap_err();
    assert!(matches!(blocked(&error), UrlBlocked::RedirectLoop { .. }));
}

#[tokio::test]
async fn a_session_with_a_proxy_on_localhost_still_reaches_web_seeds_through_it() {
    // The proxy is configured by name and resolves to loopback: the name is the operator's, so
    // it is not filtered (and a web seed's name that resolved there would be).
    let proxy = FakeSocks::start().await;
    let folder = tempfile::TempDir::new().unwrap();
    let session = Session::new_with_opts(
        folder.path().to_owned(),
        SessionOptions {
            dht: None,
            persistence: None,
            listen: None,
            disable_trackers: true,
            disable_local_service_discovery: true,
            connect: Some(crate::ConnectionOptions {
                proxy_url: Some(format!("socks5://localhost:{}", proxy.address.port())),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let http = session.web_seed_http();

    let error = send(http, "http://8.8.8.8:8080/a.bin").await.unwrap_err();
    // The proxy refuses every connection; what matters is that it was asked, for the address.
    assert_eq!(error.blocked(), None, "{error:?}");
    assert_eq!(
        *proxy.destinations.lock(),
        [Destination::Ip("8.8.8.8".parse().unwrap(), 8080)]
    );
    // Literals on this machine are refused before the proxy is asked.
    assert!(send(http, "http://127.0.0.1:8080/a.bin").await.is_err());
    assert_eq!(proxy.destinations.lock().len(), 1);
}

// ---------------------------------------------------------------------------------------------
// the count of requests that were sent: each hop is one, a hop refused before it is sent is none
// ---------------------------------------------------------------------------------------------

/// A [`RequestLog`] that keeps what it was told.
#[derive(Default)]
struct Tally {
    started: AtomicUsize,
    refused: AtomicUsize,
}

impl RequestLog for Tally {
    fn started(&self) {
        self.started.fetch_add(1, Ordering::SeqCst);
    }

    fn refused(&self) {
        self.refused.fetch_add(1, Ordering::SeqCst);
    }
}

impl Tally {
    /// The requests that were sent, by the count of whoever is told.
    fn sent(&self) -> usize {
        self.started.load(Ordering::SeqCst) - self.refused.load(Ordering::SeqCst)
    }
}

/// `send`, with the requests counted. The count is checked against the server's own, which is the
/// truth: what reached it.
async fn counted(
    http: &WebSeedHttp,
    url: &str,
    server: &WebSeedServer,
) -> (Result<reqwest::Response, WebSeedHttpError>, usize) {
    let tally = Tally::default();
    let result = http
        .send_range(&Url::parse(url).unwrap(), RANGE_START..RANGE_END, &tally)
        .await;
    assert_eq!(
        tally.sent(),
        server.request_count(),
        "the count is not what the server saw"
    );
    (result, tally.sent())
}

#[tokio::test]
async fn a_request_with_no_redirect_is_one_request() {
    let server = server_at(LOOPBACK, 0).await;
    let http = client(global_loopback());
    let (result, sent) = counted(&http, &server.file_url(&["a.bin"]), &server).await;
    assert_eq!(result.unwrap().status(), 206);
    assert_eq!(sent, 1);
}

#[tokio::test]
async fn every_hop_of_a_chain_that_succeeds_is_a_request() {
    // a.bin -> /0 -> /1, which is the file: three requests.
    let server = server_at(LOOPBACK, 2).await;
    server.set_path_fault(&["a.bin"], WebSeedFault::Redirect("/0".to_owned()));
    server.set_path_fault(&["0"], WebSeedFault::Redirect("/1".to_owned()));
    let http = client(global_loopback());
    let (result, sent) = counted(&http, &server.file_url(&["a.bin"]), &server).await;
    assert_eq!(result.unwrap().status(), 206);
    assert_eq!(sent, 3);
}

#[tokio::test]
async fn a_redirect_that_the_policy_refuses_costs_the_request_that_was_sent_and_not_the_refused_hop()
 {
    let server = server_at(LOOPBACK, 1).await;
    let http = client(global_loopback());
    let port = server.socket_addr().port();
    for location in [
        format!("http://127.0.0.2:{port}/0"),
        "http://169.254.169.254/latest/meta-data/".to_owned(),
        format!("http://localhost:{port}/0"),
        "http://10.255.255.1:9/0".to_owned(),
        "ftp://127.0.0.1/0".to_owned(),
    ] {
        server.clear_requests();
        server.set_path_fault(&["a.bin"], WebSeedFault::Redirect(location.clone()));
        let (result, sent) = counted(&http, &server.file_url(&["a.bin"]), &server).await;
        let error = result.unwrap_err();
        assert!(matches!(error, WebSeedHttpError::Blocked(_)), "{location}");
        assert_eq!(
            sent, 1,
            "{location}: one request went out, the redirect did not"
        );
    }
}

#[tokio::test]
async fn a_chain_that_is_refused_at_its_third_hop_is_two_requests() {
    // a.bin -> /0 -> a blocked address.
    let server = server_at(LOOPBACK, 1).await;
    server.set_path_fault(&["a.bin"], WebSeedFault::Redirect("/0".to_owned()));
    server.set_path_fault(
        &["0"],
        WebSeedFault::Redirect("http://169.254.169.254/latest/meta-data/".to_owned()),
    );
    let http = client(global_loopback());
    let (result, sent) = counted(&http, &server.file_url(&["a.bin"]), &server).await;
    assert!(matches!(
        blocked(&result.unwrap_err()),
        UrlBlocked::Address { .. }
    ));
    assert_eq!(sent, 2);
}

#[tokio::test]
async fn loops_and_long_chains_count_the_requests_that_were_sent() {
    let http = client(global_loopback());

    // A file that redirects to itself: the second hop is the same place.
    let server = server_at(LOOPBACK, 0).await;
    server.set_path_fault(&["a.bin"], WebSeedFault::Redirect("/a.bin".to_owned()));
    let (result, sent) = counted(&http, &server.file_url(&["a.bin"]), &server).await;
    assert!(matches!(
        blocked(&result.unwrap_err()),
        UrlBlocked::RedirectLoop { .. }
    ));
    assert_eq!(sent, 1);

    // Two that redirect to each other.
    let server = server_at(LOOPBACK, 2).await;
    server.set_path_fault(&["0"], WebSeedFault::Redirect("/1".to_owned()));
    server.set_path_fault(&["1"], WebSeedFault::Redirect("/0".to_owned()));
    let (result, sent) = counted(&http, &server.file_url(&["0"]), &server).await;
    assert!(matches!(
        blocked(&result.unwrap_err()),
        UrlBlocked::RedirectLoop { .. }
    ));
    assert_eq!(sent, 2);

    // Six redirects: the first six URLs were asked for, the seventh was not.
    let server = server_at(LOOPBACK, MAX_REDIRECTS + 3).await;
    for n in 0..=MAX_REDIRECTS {
        server.set_path_fault(
            &[&n.to_string()],
            WebSeedFault::Redirect(format!("/{}", n + 1)),
        );
    }
    let (result, sent) = counted(&http, &server.file_url(&["0"]), &server).await;
    assert_eq!(blocked(&result.unwrap_err()), UrlBlocked::TooManyRedirects);
    assert_eq!(sent, MAX_REDIRECTS + 1);
}

#[tokio::test]
async fn a_url_that_is_refused_before_anything_is_sent_is_no_request() {
    let server = server_at(LOOPBACK, 0).await;
    // A query string on the local network, and a blocked address.
    let http = client(local_loopback());
    let (result, sent) = counted(
        &http,
        &format!("{}?token=1", server.file_url(&["a.bin"])),
        &server,
    )
    .await;
    assert!(matches!(
        blocked(&result.unwrap_err()),
        UrlBlocked::QueryOnLocalNetwork { .. }
    ));
    assert_eq!(sent, 0);
    let http = client(AddressPolicy::enforcing());
    let (result, sent) = counted(&http, &server.file_url(&["a.bin"]), &server).await;
    assert!(matches!(
        blocked(&result.unwrap_err()),
        UrlBlocked::Address { .. }
    ));
    assert_eq!(sent, 0);
}

#[tokio::test]
async fn a_hop_that_the_resolver_of_the_connection_refuses_is_no_request() {
    // The name is judged public, and moves to the local network before the connection is made:
    // the connection is refused by the resolver of the client, and nothing is sent to it.
    let origin = server_at(LOOPBACK_2, 0).await;
    let local = RawServer::start(LOOPBACK, &[]).await;
    let resolver = FakeResolver::new();
    resolver.answer("origin.test", &["127.0.0.2"]);
    resolver.answer("rebind.test", &["127.0.0.2"]);
    resolver.answer("rebind.test", &["127.0.0.1"]);
    let policy = AddressPolicy::enforcing()
        .with_class(ip(LOOPBACK), AddressClass::LocalNetwork)
        .with_class(ip(LOOPBACK_2), AddressClass::Global);
    let http = client_with(policy, resolver);
    origin.set_path_fault(
        &["a.bin"],
        WebSeedFault::Redirect(local.url("rebind.test", "/x")),
    );
    let (result, sent) = counted(
        &http,
        &format!("http://origin.test:{}/a.bin", origin.socket_addr().port()),
        &origin,
    )
    .await;
    assert!(matches!(
        blocked(&result.unwrap_err()),
        UrlBlocked::LocalNetworkNotAllowed { .. }
    ));
    assert_eq!(sent, 1);
    assert_eq!(local.connections.lock().len(), 0);
}

#[tokio::test]
async fn a_request_that_waits_for_its_answer_is_counted_and_so_is_one_that_is_cut_off() {
    let server = server_at(LOOPBACK, 0).await;
    let hold = server.hold_responses();
    let http = client(global_loopback());
    let tally = Tally::default();
    let url = Url::parse(&server.file_url(&["a.bin"])).unwrap();
    tokio::select! {
        _ = http.send_range(&url, RANGE_START..RANGE_END, &tally) => {
            panic!("the answer is held")
        }
        waited = server.wait_for_requests(1) => waited.unwrap(),
    }
    // The request is at the server, and the future that made it is dropped: it was counted
    // before it was sent, so that it is not lost.
    assert_eq!(tally.sent(), 1);
    drop(hold);
}

#[tokio::test]
async fn the_errors_of_a_web_seed_request_do_not_have_the_query_string() {
    // A connection that fails: reqwest names the URL in its error, with the query.
    let closed = {
        let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let http = client(global_loopback());
    let url = format!("http://127.0.0.1:{closed}/a.bin?token=SECRET#SECRET");
    let error = send(&http, &url).await.unwrap_err();
    assert!(matches!(error, WebSeedHttpError::Request(_)));
    for text in [
        error.to_string(),
        format!("{error:?}"),
        format!("{error:#}"),
    ] {
        assert!(!text.contains("SECRET"), "{text}");
    }
    // Where the request went is still said.
    assert!(
        error.to_string().contains("127.0.0.1") && error.to_string().contains("/a.bin"),
        "{error}"
    );

    // The hop that fails is the one of a redirect, with a query string and userinfo of its own.
    let server = server_at(LOOPBACK, 0).await;
    server.set_path_fault(
        &["a.bin"],
        WebSeedFault::Redirect(format!(
            "http://user:SECRET@127.0.0.1:{closed}/b.bin?token=SECRET"
        )),
    );
    let error = send(&http, &server.file_url(&["a.bin"])).await.unwrap_err();
    assert!(matches!(error, WebSeedHttpError::Request(_)));
    for text in [
        error.to_string(),
        format!("{error:?}"),
        format!("{error:#}"),
    ] {
        assert!(!text.contains("SECRET"), "{text}");
    }
    assert!(error.to_string().contains("/b.bin"), "{error}");
}

#[tokio::test]
async fn the_refusals_do_not_name_a_url_with_a_token() {
    let server = server_at(LOOPBACK, 1).await;
    let http = client(global_loopback());
    let port = server.socket_addr().port();
    for location in [
        format!("http://127.0.0.2:{port}/0?token=SECRET"),
        "http://169.254.169.254/latest/meta-data/?token=SECRET".to_owned(),
        format!("http://localhost:{port}/0?token=SECRET"),
        "http://10.255.255.1:9/0?token=SECRET".to_owned(),
        "ftp://127.0.0.1/0?token=SECRET".to_owned(),
        "http://user:SECRET@169.254.169.254/".to_owned(),
    ] {
        server.set_path_fault(&["a.bin"], WebSeedFault::Redirect(location.clone()));
        let error = send(&http, &server.file_url(&["a.bin"])).await.unwrap_err();
        assert!(matches!(error, WebSeedHttpError::Blocked(_)), "{location}");
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains("SECRET"), "{location}: {text}");
        }
    }
}

#[tokio::test]
async fn a_redirect_with_credentials_is_judged_like_any_other_and_never_shown() {
    // A `Location` with userinfo to a good address is followed (the server chose it, and
    // it is not ours to hide from the server); what matters is that it is not printed.
    let first = server_at(LOOPBACK, 0).await;
    let second = server_at(LOOPBACK_2, 1).await;
    first.set_path_fault(
        &["a.bin"],
        WebSeedFault::Redirect(format!(
            "http://user:SECRET@127.0.0.2:{}/0",
            second.socket_addr().port()
        )),
    );
    let policy = global_loopback().with_class(ip(LOOPBACK_2), AddressClass::Global);
    let http = client(policy);
    let tally = Tally::default();
    let url = Url::parse(&first.file_url(&["a.bin"])).unwrap();
    let response = http
        .send_range(&url, RANGE_START..RANGE_END, &tally)
        .await
        .unwrap();
    assert_eq!(tally.sent(), 2);
    // The URL of the response is the one with the userinfo: callers must not print it, and
    // the redaction of the URL leaves no trace of it.
    let shown = crate::url_redact::redact_url(response.url());
    assert!(
        !shown.contains("SECRET") && !shown.contains("user"),
        "{shown}"
    );
}
