//! The size limit of a `.torrent` file that is downloaded from a URL: refused by its
//! `Content-Length`, refused when the body goes past the limit, and accepted exactly at it. The
//! server sees the client close the connection (it never finishes sending).

use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use librqbit_protocol_test_support::fixtures::TorrentFixture;
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::oneshot,
    time::timeout,
};

use super::{
    Session, SessionOptions,
    torrent_file::{
        MAX_TORRENT_FILE_BYTES, TorrentFileTooLarge, torrent_from_url, torrent_from_url_with_limit,
    },
};

/// A deadline for a hang, not a delay.
const DEADLINE: Duration = Duration::from_secs(10);

/// What the server does after the request head.
#[derive(Clone, Copy)]
enum Body {
    /// `Content-Length` is `length`, and nothing follows: the client must not wait for it.
    DeclaredOnly { length: u64 },
    /// The file, with its `Content-Length`.
    File { declare: bool },
    /// No `Content-Length`: the file, then filler for ever, until the client closes.
    FileThenForever,
}

/// A server for one request on 127.0.0.1. `closed` fires when the client has closed the
/// connection, with the number of body bytes that the server had written.
struct OneShot {
    port: u16,
    closed: oneshot::Receiver<u64>,
}

impl OneShot {
    async fn start(file: Vec<u8>, body: Body) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (closed_tx, closed) = oneshot::channel();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            loop {
                let mut line = String::new();
                let read = stream.read_line(&mut line).await.unwrap_or(0);
                if line == "\r\n" || read == 0 {
                    break;
                }
            }
            let mut stream = stream.into_inner();
            let mut head = String::from("HTTP/1.1 200 OK\r\nConnection: close\r\n");
            match body {
                Body::DeclaredOnly { length } => {
                    head.push_str(&format!("Content-Length: {length}\r\n"))
                }
                Body::File { declare: true } => {
                    head.push_str(&format!("Content-Length: {}\r\n", file.len()))
                }
                Body::File { declare: false } | Body::FileThenForever => {}
            }
            head.push_str("\r\n");
            // The bytes of the body that were written (the head does not count).
            let mut written = 0u64;
            if stream.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            match body {
                Body::DeclaredOnly { .. } => {
                    // Nothing more to send: wait for the client to go away.
                    let mut buffer = [0u8; 16];
                    while stream.read(&mut buffer).await.unwrap_or(0) > 0 {}
                }
                Body::File { .. } => {
                    let _ = stream.write_all(&file).await;
                    written += file.len() as u64;
                    let _ = stream.shutdown().await;
                }
                Body::FileThenForever => {
                    let filler = vec![b'x'; 16 * 1024];
                    if stream.write_all(&file).await.is_ok() {
                        written += file.len() as u64;
                        while stream.write_all(&filler).await.is_ok() {
                            written += filler.len() as u64;
                        }
                    }
                }
            }
            let _ = closed_tx.send(written);
        });
        Self { port, closed }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/a.torrent", self.port)
    }
}

async fn session() -> (TempDir, Arc<Session>) {
    let folder = TempDir::new().unwrap();
    let session = Session::new_with_opts(
        folder.path().to_owned(),
        SessionOptions {
            dht: None,
            persistence: None,
            listen: None,
            disable_trackers: true,
            disable_local_service_discovery: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    (folder, session)
}

fn metainfo() -> Vec<u8> {
    TorrentFixture::single_file("a.bin", 1, 1000, 512)
        .unwrap()
        .metainfo
}

fn too_large(error: &anyhow::Error) -> Option<TorrentFileTooLarge> {
    error.downcast_ref::<TorrentFileTooLarge>().copied()
}

#[tokio::test]
async fn a_file_exactly_at_the_limit_is_accepted_with_and_without_a_content_length() {
    let (_folder, session) = session().await;
    let file = metainfo();
    let limit = file.len() as u64;
    for body in [Body::File { declare: true }, Body::File { declare: false }] {
        let server = OneShot::start(file.clone(), body).await;
        let parsed = torrent_from_url_with_limit(&session.torrent_http, &server.url(), limit)
            .await
            .unwrap_or_else(|error| panic!("{error:#}"));
        drop(parsed);
        // The server finished sending.
        assert_eq!(
            timeout(DEADLINE, server.closed).await.unwrap().unwrap(),
            limit
        );
    }
}

#[tokio::test]
async fn a_file_one_byte_over_the_limit_is_refused_with_and_without_a_content_length() {
    let (_folder, session) = session().await;
    let file = metainfo();
    let limit = file.len() as u64 - 1;
    for body in [Body::File { declare: true }, Body::File { declare: false }] {
        let server = OneShot::start(file.clone(), body).await;
        let error = torrent_from_url_with_limit(&session.torrent_http, &server.url(), limit)
            .await
            .err()
            .expect("a file over the limit was accepted");
        assert_eq!(too_large(&error), Some(TorrentFileTooLarge { limit }));
        timeout(DEADLINE, server.closed).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn a_declared_length_over_the_limit_is_refused_before_the_body_and_the_connection_is_closed()
{
    let (_folder, session) = session().await;
    let limit = 1000;
    let server = OneShot::start(Vec::new(), Body::DeclaredOnly { length: limit + 1 }).await;
    // The server sends no body at all: only the declaration can have refused it.
    let error = timeout(
        DEADLINE,
        torrent_from_url_with_limit(&session.torrent_http, &server.url(), limit),
    )
    .await
    .unwrap()
    .err()
    .expect("a declared length over the limit was accepted");
    assert_eq!(too_large(&error), Some(TorrentFileTooLarge { limit }));
    // And the server saw the client close the connection.
    assert_eq!(timeout(DEADLINE, server.closed).await.unwrap().unwrap(), 0);
}

#[tokio::test]
async fn a_body_that_never_ends_is_cut_off_at_the_limit_and_the_connection_is_closed() {
    let (_folder, session) = session().await;
    let file = metainfo();
    let limit = file.len() as u64;
    // The file and then filler for ever, without a length.
    let server = OneShot::start(file, Body::FileThenForever).await;
    let error = timeout(
        DEADLINE,
        torrent_from_url_with_limit(&session.torrent_http, &server.url(), limit),
    )
    .await
    .unwrap()
    .err()
    .expect("an endless body was accepted");
    assert_eq!(too_large(&error), Some(TorrentFileTooLarge { limit }));
    // The server's writes failed because the client closed: it did not send for ever.
    let written = timeout(DEADLINE, server.closed).await.unwrap().unwrap();
    assert!(written >= limit, "{written}");
}

#[tokio::test]
async fn the_limit_of_a_session_is_64_mib_and_an_ordinary_torrent_url_is_downloaded() {
    assert_eq!(MAX_TORRENT_FILE_BYTES, 64 * 1024 * 1024);
    let (_folder, session) = session().await;
    let server = OneShot::start(metainfo(), Body::File { declare: true }).await;
    torrent_from_url(&session.torrent_http, &server.url())
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
}
