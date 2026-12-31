#![allow(clippy::needless_return)]

//! `GET`, `POST` and `DELETE` of `/torrents/{id}/web_seeds`, through a real server and real
//! requests: what they answer, and what each failure is answered with.

use std::{net::SocketAddr, sync::Arc};

use librqbit_dualstack_sockets::TcpListener;
use librqbit_protocol_test_support::fixtures::TorrentFixture;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use crate::{
    AddTorrent, AddTorrentOptions, Session, SessionOptions,
    api::Api,
    http_api::{HttpApi, HttpApiOptions},
};

struct Server {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
    session: Arc<Session>,
    id: usize,
    _dir: tempfile::TempDir,
}

impl Server {
    async fn start(read_only: bool) -> Self {
        let dir = tempfile::TempDir::new().unwrap();
        let session = Session::new_with_opts(
            dir.path().to_owned(),
            SessionOptions {
                dht: None,
                persistence: None,
                listen: None,
                disable_trackers: true,
                disable_local_service_discovery: true,
                allow_local_web_seeds: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let fixture = TorrentFixture::single_file("api.bin", 3, 4 * 16384, 16384).unwrap();
        let handle = session
            .add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    paused: true,
                    disable_trackers: true,
                    web_seeds: Some(vec!["http://listed.example/files/".to_owned()]),
                    ..Default::default()
                }),
            )
            .await
            .unwrap()
            .into_handle()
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
                read_only,
                ..Default::default()
            }),
        );
        let listener = TcpListener::bind_tcp("127.0.0.1:0".parse().unwrap(), Default::default())
            .expect("bind the HTTP API listener");
        let addr = listener.bind_addr();
        let task = tokio::spawn(async move {
            let _ = http_api.make_http_api_and_run(listener, None).await;
        });
        return Self {
            addr,
            task,
            session,
            id: handle.id(),
            _dir: dir,
        };
    }

    async fn call(
        &self,
        method: Method,
        torrent: &str,
        body: Option<String>,
    ) -> (StatusCode, Value) {
        let mut request = reqwest::Client::new().request(
            method,
            format!("http://{}/torrents/{torrent}/web_seeds", self.addr),
        );
        if let Some(body) = body {
            request = request.body(body);
        }
        let response = request.send().await.expect("the server answers");
        let status = response.status();
        let text = response.text().await.unwrap();
        let json = serde_json::from_str(&text).unwrap_or(Value::String(text));
        return (status, json);
    }

    async fn on_torrent(&self, method: Method, url: &str) -> (StatusCode, Value) {
        return self
            .call(
                method,
                &self.id.to_string(),
                Some(json!({ "url": url }).to_string()),
            )
            .await;
    }

    async fn stop(self) {
        self.task.abort();
        self.session.stop().await;
    }
}

#[tokio::test]
async fn the_web_seeds_of_a_torrent_are_listed() {
    let server = Server::start(false).await;
    let (status, body) = server.call(Method::GET, &server.id.to_string(), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({ "web_seeds": ["http://listed.example/files/"] })
    );
    server.stop().await;
}

#[tokio::test]
async fn adding_a_web_seed_says_whether_it_was_new() {
    let server = Server::start(false).await;
    let (status, body) = server
        .on_torrent(Method::POST, "http://new.example/files/")
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        json!({
            "added": true,
            "web_seeds": ["http://listed.example/files/", "http://new.example/files/"]
        })
    );

    // Again, and the one the file lists: present, not an error.
    for url in ["http://new.example/files/", "http://listed.example/files/"] {
        let (status, body) = server.on_torrent(Method::POST, url).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["added"], json!(false), "{url}");
    }
    let (_, body) = server.call(Method::GET, &server.id.to_string(), None).await;
    assert_eq!(body["web_seeds"].as_array().unwrap().len(), 2);
    server.stop().await;
}

#[tokio::test]
async fn removing_a_web_seed_says_whether_it_was_there() {
    let server = Server::start(false).await;
    let (status, body) = server
        .on_torrent(Method::DELETE, "http://listed.example/files/")
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({ "removed": true, "web_seeds": [] }));

    let (status, body) = server
        .on_torrent(Method::DELETE, "http://listed.example/files/")
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({ "removed": false, "web_seeds": [] }));
    server.stop().await;
}

#[tokio::test]
async fn a_url_that_is_not_a_web_seed_is_a_400_in_the_json_error_format() {
    let server = Server::start(false).await;
    for method in [Method::POST, Method::DELETE] {
        for url in [
            "ftp://mirror.example/files",
            "https://alice:hunter2@mirror.example/",
            "not a url",
            "",
        ] {
            let (status, body) = server.on_torrent(method.clone(), url).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {url:?}: {body}");
            assert_eq!(body["error_kind"], json!("invalid_web_seed"), "{body}");
            assert_eq!(body["status"], json!(400));
            assert!(
                !body.to_string().contains("hunter2"),
                "the password is in the answer: {body}"
            );
        }
    }
    // Nothing changed.
    let (_, body) = server.call(Method::GET, &server.id.to_string(), None).await;
    assert_eq!(
        body,
        json!({ "web_seeds": ["http://listed.example/files/"] })
    );
    server.stop().await;
}

#[tokio::test]
async fn a_body_that_is_not_the_request_is_a_400_in_the_json_error_format() {
    let server = Server::start(false).await;
    let id = server.id.to_string();
    for method in [Method::POST, Method::DELETE] {
        for body in [None, Some("not json"), Some("{}"), Some(r#"{"url": 5}"#)] {
            let (status, answer) = server
                .call(method.clone(), &id, body.map(str::to_owned))
                .await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{method} {body:?}: {answer}"
            );
            assert_eq!(answer["status"], json!(400), "{answer}");
            assert!(answer["human_readable"].is_string(), "{answer}");
        }
    }
    server.stop().await;
}

#[tokio::test]
async fn a_torrent_that_is_not_there_is_a_404() {
    let server = Server::start(false).await;
    let unknown = (server.id + 100).to_string();
    for method in [Method::GET, Method::POST, Method::DELETE] {
        let body = (method != Method::GET)
            .then(|| json!({ "url": "http://new.example/files/" }).to_string());
        let (status, answer) = server.call(method.clone(), &unknown, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}: {answer}");
        assert_eq!(answer["error_kind"], json!("torrent_not_found"), "{answer}");
    }
    server.stop().await;
}

#[tokio::test]
async fn a_torrent_with_the_most_web_seeds_answers_409() {
    let server = Server::start(false).await;
    // One is listed already.
    for index in 1..librqbit_core::torrent_metainfo::MAX_WEB_SEEDS {
        let url = format!("http://mirror{index}.example/files/");
        let (status, body) = server.on_torrent(Method::POST, &url).await;
        assert_eq!(status, StatusCode::OK, "{index}: {body}");
    }
    let (status, body) = server
        .on_torrent(Method::POST, "http://one-too-many.example/files/")
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error_kind"], json!("too_many_web_seeds"));
    // Taking one away makes room.
    let (status, _) = server
        .on_torrent(Method::DELETE, "http://mirror1.example/files/")
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = server
        .on_torrent(Method::POST, "http://one-too-many.example/files/")
        .await;
    assert_eq!(status, StatusCode::OK);
    server.stop().await;
}

/// A server that may not change anything does not offer the changes, and still lists.
#[tokio::test]
async fn a_read_only_server_lists_web_seeds_and_does_not_change_them() {
    let server = Server::start(true).await;
    let (status, _) = server.call(Method::GET, &server.id.to_string(), None).await;
    assert_eq!(status, StatusCode::OK);
    for method in [Method::POST, Method::DELETE] {
        let (status, _) = server
            .on_torrent(method.clone(), "http://new.example/files/")
            .await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
    }
    server.stop().await;
}
