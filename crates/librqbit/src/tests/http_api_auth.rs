//! Basic authentication of the HTTP API, through a real server and real requests.

use std::{net::SocketAddr, sync::Arc};

use base64::Engine;
use librqbit_dualstack_sockets::TcpListener;
use reqwest::StatusCode;

use crate::{
    Session, SessionOptions,
    api::Api,
    http_api::{HttpApi, HttpApiOptions},
};

const USER: &str = "alice";
const PASS: &str = "se:cret";

/// Starts an HTTP API on a free loopback port that wants `alice:se:cret`. The caller aborts the
/// returned server task and stops the session.
async fn start_server() -> (SocketAddr, tokio::task::JoinHandle<()>, Arc<Session>) {
    let session = Session::new_with_opts(
        std::env::temp_dir().join("does_not_exist"),
        SessionOptions {
            dht: None,
            persistence: None,
            listen: None,
            disable_local_service_discovery: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let api = Api::new(
        session.clone(),
        None,
        #[cfg(feature = "tracing-subscriber-utils")]
        None,
    );
    let http_api = HttpApi::new(
        api,
        Some(HttpApiOptions {
            basic_auth: Some((USER.to_owned(), PASS.to_owned())),
            ..Default::default()
        }),
    );
    let listener = TcpListener::bind_tcp("127.0.0.1:0".parse().unwrap(), Default::default())
        .expect("bind the HTTP API listener");
    let addr = listener.bind_addr();
    let server = tokio::spawn(async move {
        let _ = http_api.make_http_api_and_run(listener, None).await;
    });
    return (addr, server, session);
}

fn basic(credentials: &[u8]) -> String {
    return format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(credentials)
    );
}

async fn status(addr: SocketAddr, authorization: Option<&str>) -> (StatusCode, bool) {
    let mut request = reqwest::Client::new().get(format!("http://{addr}/"));
    if let Some(value) = authorization {
        request = request.header("Authorization", value);
    }
    let response = request.send().await.expect("the server answers");
    let challenges = response.headers().contains_key("WWW-Authenticate");
    return (response.status(), challenges);
}

#[tokio::test]
async fn the_api_answers_only_the_configured_credentials() {
    let (addr, server, session) = start_server().await;

    // No header: rejected, with a challenge so a browser asks for credentials.
    assert_eq!(status(addr, None).await, (StatusCode::UNAUTHORIZED, true));

    // The right credentials, with a ':' inside the password.
    let (code, _) = status(addr, Some(&basic(format!("{USER}:{PASS}").as_bytes()))).await;
    assert_eq!(code, StatusCode::OK);

    // Each way of being wrong.
    let wrong: [(&str, String); 8] = [
        ("wrong password", basic(b"alice:nope")),
        ("wrong user", basic(format!("bob:{PASS}").as_bytes())),
        ("password prefix", basic(b"alice:se")),
        (
            "password extended",
            basic(format!("{USER}:{PASS}x").as_bytes()),
        ),
        ("no separator", basic(b"alicesecret")),
        ("empty credentials", basic(b"")),
        ("not base64", "Basic !!!not-base64!!!".to_owned()),
        ("not UTF-8", basic(&[0xff, b':', 0xfe])),
    ];
    for (what, header) in wrong {
        let (code, _) = status(addr, Some(&header)).await;
        assert_eq!(code, StatusCode::UNAUTHORIZED, "{what}");
    }

    // Right credentials under another scheme, or without the scheme.
    let encoded = basic(format!("{USER}:{PASS}").as_bytes());
    let token = encoded.strip_prefix("Basic ").unwrap().to_owned();
    for (what, header) in [
        ("bearer scheme", format!("Bearer {token}")),
        ("no scheme", token.clone()),
    ] {
        let (code, _) = status(addr, Some(&header)).await;
        assert_eq!(code, StatusCode::UNAUTHORIZED, "{what}");
    }

    server.abort();
    session.stop().await;
}
