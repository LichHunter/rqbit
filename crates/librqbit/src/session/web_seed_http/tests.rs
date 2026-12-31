//! The web seed client against real servers: the redirect policy, the address policy, the
//! resolver, and a SOCKS proxy.
//!
//! The servers are on loopback, which the policy blocks: the policy of these tests gives chosen
//! loopback addresses another class (`AddressPolicy::with_class`), and keeps the rest of it. The
//! tests of the default (a `Session` that was not told anything) are at the end.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use librqbit_protocol_test_support::web_seed::{WebSeedFault, WebSeedFile, WebSeedServer};
use parking_lot::Mutex;
use reqwest::header::RANGE;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};
use url::Url;

use super::{WebSeedHttp, proxy_hosts};
use crate::{
    Session, SessionOptions,
    url_policy::{
        AddressClass, AddressPolicy, BlockReason, MAX_REDIRECTS, UrlBlocked, tests::FakeResolver,
    },
};

fn content() -> Vec<u8> {
    (0..100u8).collect()
}

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
const LOOPBACK_2: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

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
    WebSeedHttp::build(reqwest::Client::builder(), resolver, HashSet::new(), policy).unwrap()
}

/// Loopback 127.0.0.1 as a global address, and 127.0.0.2 as a global address too if asked: the
/// others of 127.0.0.0/8 stay blocked.
fn global_loopback() -> AddressPolicy {
    AddressPolicy::enforcing().with_class(ip(LOOPBACK), AddressClass::Global)
}

async fn get_range(http: &WebSeedHttp, url: &str) -> Result<reqwest::Response, reqwest::Error> {
    http.get(&Url::parse(url).unwrap())
        .unwrap()
        .header(RANGE, "bytes=10-19")
        .send()
        .await
}

fn blocked(error: &reqwest::Error) -> UrlBlocked {
    UrlBlocked::in_chain(error)
        .unwrap_or_else(|| panic!("not a policy error: {error:?}"))
        .clone()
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

        let response = get_range(&http, &server.file_url(&["a.bin"]))
            .await
            .unwrap();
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
        // The Range header of the first request is on the second one.
        for request in &requests {
            assert_eq!(request.range.as_deref(), Some("bytes=10-19"), "{location}");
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

    let response = get_range(&http, &first.file_url(&["a.bin"])).await.unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(response.bytes().await.unwrap().as_ref(), &content()[10..20]);
    assert_eq!(first.request_count(), 1);
    let requests = second.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].range.as_deref(), Some("bytes=10-19"));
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
    let response = get_range(&http, &server.file_url(&["0"])).await.unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(response.url().path(), format!("/{MAX_REDIRECTS}"));
    assert_eq!(server.request_count(), MAX_REDIRECTS + 1);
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
    let error = get_range(&http, &server.file_url(&["0"]))
        .await
        .unwrap_err();
    assert!(error.is_redirect(), "{error:?}");
    assert_eq!(blocked(&error), UrlBlocked::TooManyRedirects);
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
    let error = get_range(&http, &server.file_url(&["a.bin"]))
        .await
        .unwrap_err();
    assert!(matches!(blocked(&error), UrlBlocked::RedirectLoop { .. }));
    assert_eq!(server.request_count(), 1);

    // Two files that redirect to each other.
    let server = server_at(LOOPBACK, 2).await;
    server.set_path_fault(&["0"], WebSeedFault::Redirect("/1".to_owned()));
    server.set_path_fault(&["1"], WebSeedFault::Redirect("/0".to_owned()));
    let error = get_range(&http, &server.file_url(&["0"]))
        .await
        .unwrap_err();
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
    ];
    for (location, expected) in table {
        server.clear_requests();
        server.set_path_fault(&["a.bin"], WebSeedFault::Redirect(location.clone()));
        let error = get_range(&http, &server.file_url(&["a.bin"]))
            .await
            .unwrap_err();
        assert!(error.is_redirect(), "{location}: {error:?}");
        assert_eq!(blocked(&error), expected, "{location}");
        assert!(blocked(&error).is_permanent(), "{location}");
        // Only the first request was made.
        assert_eq!(server.request_count(), 1, "{location}");
    }
}

// ---------------------------------------------------------------------------------------------
// local-network addresses
// ---------------------------------------------------------------------------------------------

fn local_loopback() -> AddressPolicy {
    AddressPolicy::enforcing().with_class(ip(LOOPBACK), AddressClass::LocalNetwork)
}

#[tokio::test]
async fn a_query_string_on_a_local_network_address_is_refused_before_a_request() {
    let server = server_at(LOOPBACK, 1).await;
    let http = client(local_loopback());
    let with_query = Url::parse(&format!("{}?token=1", server.file_url(&["a.bin"]))).unwrap();
    assert_eq!(
        http.get(&with_query).unwrap_err(),
        UrlBlocked::QueryOnLocalNetwork { ip: ip(LOOPBACK) }
    );
    assert_eq!(server.request_count(), 0);
    // Without it, the same server works.
    let response = get_range(&http, &server.file_url(&["a.bin"]))
        .await
        .unwrap();
    assert_eq!(response.status(), 206);
}

#[tokio::test]
async fn a_redirect_on_the_local_network_may_not_add_a_query_string() {
    let server = server_at(LOOPBACK, 2).await;
    let http = client(local_loopback());
    server.set_path_fault(&["a.bin"], WebSeedFault::Redirect("/0?token=1".to_owned()));
    let error = get_range(&http, &server.file_url(&["a.bin"]))
        .await
        .unwrap_err();
    assert_eq!(
        blocked(&error),
        UrlBlocked::QueryOnLocalNetwork { ip: ip(LOOPBACK) }
    );
    assert_eq!(server.request_count(), 1);

    // Without the query, a redirect from a local network address to another path is fine.
    server.clear_requests();
    server.set_path_fault(&["a.bin"], WebSeedFault::Redirect("/1".to_owned()));
    let response = get_range(&http, &server.file_url(&["a.bin"]))
        .await
        .unwrap();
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
    let response = get_range(&http, &local.file_url(&["a.bin"])).await.unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(global.request_count(), 1);

    global.clear_requests();
    global.set_path_fault(&["a.bin"], WebSeedFault::Redirect(local.file_url(&["0"])));
    local.clear_requests();
    let error = get_range(&http, &global.file_url(&["a.bin"]))
        .await
        .unwrap_err();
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
    let response = get_range(&http, &url).await.unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(second.request_count(), 1);

    // The limits stay: a loop is a loop.
    first.set_path_fault(&["a.bin"], WebSeedFault::Redirect("/a.bin".to_owned()));
    let error = get_range(&http, &first.file_url(&["a.bin"]))
        .await
        .unwrap_err();
    assert!(matches!(blocked(&error), UrlBlocked::RedirectLoop { .. }));
}

// ---------------------------------------------------------------------------------------------
// host names and the resolver
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_host_name_is_connected_to_the_address_that_the_filter_kept() {
    let server = server_at(LOOPBACK, 0).await;
    let port = server.socket_addr().port();
    let resolver = FakeResolver::new();
    // 127.0.0.2 is blocked, 127.0.0.1 is global in the policy of this test.
    resolver.answer("seed.test", &["127.0.0.2", "127.0.0.1"]);
    let http = client_with(global_loopback(), resolver.clone());

    let response = get_range(&http, &format!("http://seed.test:{port}/a.bin"))
        .await
        .unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(response.remote_addr().unwrap().ip(), ip(LOOPBACK));
    assert_eq!(resolver.lookups(), ["seed.test"]);
}

#[tokio::test]
async fn a_host_name_that_resolves_only_to_blocked_addresses_is_never_connected_to() {
    let server = server_at(LOOPBACK, 0).await;
    let port = server.socket_addr().port();
    let resolver = FakeResolver::new();
    resolver.answer("evil.test", &["127.0.0.1", "169.254.169.254"]);
    // No class override: 127.0.0.1 is what it is.
    let http = client_with(AddressPolicy::enforcing(), resolver);

    let error = get_range(&http, &format!("http://evil.test:{port}/a.bin"))
        .await
        .unwrap_err();
    let UrlBlocked::NoPermittedAddress { host, rejected } = blocked(&error) else {
        panic!("{error:?}");
    };
    assert_eq!(host, "evil.test");
    assert_eq!(rejected.len(), 2);
    assert!(!blocked(&error).is_permanent());
    assert_eq!(server.request_count(), 0);
}

#[tokio::test]
async fn localhost_is_refused_by_the_url_check_and_by_the_resolver() {
    let server = server_at(LOOPBACK, 0).await;
    let port = server.socket_addr().port();
    let http = client(global_loopback());
    let url = Url::parse(&format!("http://localhost:{port}/a.bin")).unwrap();
    assert_eq!(
        http.get(&url).unwrap_err(),
        UrlBlocked::LocalHostname("localhost".into())
    );
    // Without the URL check (the bare client): the resolver refuses it.
    let error = http.client().get(url).send().await.unwrap_err();
    assert_eq!(
        blocked(&error),
        UrlBlocked::LocalHostname("localhost".into())
    );
    assert_eq!(server.request_count(), 0);
}

#[tokio::test]
async fn a_disabled_policy_does_not_filter_host_names() {
    let server = server_at(LOOPBACK, 0).await;
    let port = server.socket_addr().port();
    let resolver = FakeResolver::new();
    resolver.answer("evil.test", &["127.0.0.1"]);
    resolver.answer("localhost", &["127.0.0.1"]);
    let http = client_with(AddressPolicy::disabled(), resolver);
    for host in ["evil.test", "localhost"] {
        let response = get_range(&http, &format!("http://{host}:{port}/a.bin"))
            .await
            .unwrap();
        assert_eq!(response.status(), 206, "{host}");
    }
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

/// A SOCKS5 proxy that records the destinations of CONNECT requests and refuses them all.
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
                        let _ = Self::serve(stream, destinations).await;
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
        let proxy = reqwest::Proxy::all(self.url(scheme, proxy_host)).unwrap();
        WebSeedHttp::build(
            reqwest::Client::builder().proxy(proxy),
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
        assert!(http.get(&Url::parse(url).unwrap()).is_err(), "{url}");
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
    let error = get_range(&http, "http://evil.test/a.bin")
        .await
        .unwrap_err();
    assert!(matches!(
        blocked(&error),
        UrlBlocked::NoPermittedAddress { .. }
    ));
    assert_eq!(proxy.accepted.load(Ordering::SeqCst), 0);

    // Something allowed: the proxy is asked for the address that the filter kept, not the name.
    let error = get_range(&http, "http://seed.test:8080/a.bin")
        .await
        .unwrap_err();
    assert!(UrlBlocked::in_chain(&error).is_none(), "{error:?}");
    assert_eq!(
        *proxy.destinations.lock(),
        [Destination::Ip("8.8.8.8".parse().unwrap(), 8080)]
    );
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
    let error = get_range(&trusting, "http://seed.test/a.bin")
        .await
        .unwrap_err();
    assert!(UrlBlocked::in_chain(&error).is_none(), "{error:?}");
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
    let error = get_range(&distrusting, "http://seed.test/a.bin")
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
async fn a_proxy_that_resolves_names_itself_is_not_filtered_for_names() {
    // rqbit does not accept `socks5h`, but the proxy of the environment can be one: this is
    // the limit that the module documents. The name goes to the proxy as it is.
    let proxy = FakeSocks::start().await;
    let resolver = FakeResolver::new();
    resolver.answer("evil.test", &["127.0.0.1"]);
    let http = proxy.proxied_client(
        "socks5h",
        "127.0.0.1",
        resolver.clone(),
        &[],
        AddressPolicy::enforcing(),
    );
    let error = get_range(&http, "http://evil.test:8080/a.bin")
        .await
        .unwrap_err();
    assert!(UrlBlocked::in_chain(&error).is_none(), "{error:?}");
    assert_eq!(
        *proxy.destinations.lock(),
        [Destination::Name("evil.test".to_owned(), 8080)]
    );
    assert_eq!(resolver.lookups(), Vec::<String>::new());
    // Literals are still refused.
    assert!(
        http.get(&Url::parse("http://127.0.0.1:8080/a").unwrap())
            .is_err()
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
    let url = Url::parse(&server.file_url(&["a.bin"])).unwrap();

    let error = session.web_seed_http().get(&url).unwrap_err();
    assert_eq!(
        error,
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
            session
                .web_seed_http()
                .get(&Url::parse(refused).unwrap())
                .is_err(),
            "{refused}"
        );
    }
    // A private network address without a query, and a public address, are allowed.
    for allowed in [
        "http://10.0.0.1/a",
        "http://192.168.1.1:8080/a",
        "http://8.8.8.8/a?x=1",
    ] {
        assert!(
            session
                .web_seed_http()
                .get(&Url::parse(allowed).unwrap())
                .is_ok(),
            "{allowed}"
        );
    }
    assert_eq!(server.request_count(), 0);
}

#[tokio::test]
async fn a_session_that_allows_local_web_seeds_has_no_address_policy() {
    let server = server_at(LOOPBACK, 1).await;
    let (_folder, session) = session(true).await;
    let url = Url::parse(&format!("{}?token=1", server.file_url(&["a.bin"]))).unwrap();
    let response = session
        .web_seed_http()
        .get(&url)
        .unwrap()
        .header(RANGE, "bytes=10-19")
        .send()
        .await
        .unwrap();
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
            session
                .web_seed_http()
                .get(&Url::parse(allowed).unwrap())
                .is_ok(),
            "{allowed}"
        );
    }
    // The limits of redirects are still there.
    server.set_path_fault(&["a.bin"], WebSeedFault::Redirect("/a.bin".to_owned()));
    let error = session
        .web_seed_http()
        .get(&Url::parse(&server.file_url(&["a.bin"])).unwrap())
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(matches!(blocked(&error), UrlBlocked::RedirectLoop { .. }));
}

#[tokio::test]
async fn the_bare_client_of_a_session_refuses_redirects_to_metadata_addresses() {
    // The client of the session, started with the default policy. Its first request goes
    // to the loopback server (a literal is not seen by the resolver: only `get` refuses it),
    // the redirect to the metadata address is refused by the redirect policy.
    let server = server_at(LOOPBACK, 0).await;
    server.set_path_fault(
        &["a.bin"],
        WebSeedFault::Redirect("http://169.254.169.254/latest/meta-data/".to_owned()),
    );
    let (_folder, session) = session(false).await;
    let error = session
        .web_seed_client()
        .get(server.file_url(&["a.bin"]))
        .send()
        .await
        .unwrap_err();
    assert!(matches!(
        blocked(&error),
        UrlBlocked::Address {
            reason: BlockReason::LinkLocal,
            ..
        }
    ));
    assert_eq!(server.request_count(), 1);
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

    let url = Url::parse("http://8.8.8.8:8080/a.bin").unwrap();
    let error = session
        .web_seed_http()
        .get(&url)
        .unwrap()
        .send()
        .await
        .unwrap_err();
    // The proxy refuses every connection; what matters is that it was asked, for the address.
    assert!(UrlBlocked::in_chain(&error).is_none(), "{error:?}");
    assert_eq!(
        *proxy.destinations.lock(),
        [Destination::Ip("8.8.8.8".parse().unwrap(), 8080)]
    );
    // Literals on this machine are refused before the proxy is asked.
    let refused = Url::parse("http://127.0.0.1:8080/a.bin").unwrap();
    assert!(session.web_seed_http().get(&refused).is_err());
    assert_eq!(proxy.destinations.lock().len(), 1);
}
