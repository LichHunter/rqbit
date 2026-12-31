//! The address policy of a `Session` for what it asks of trackers and of the URLs of `.torrent`
//! files: the real clients that the session builds, against servers on loopback (which both
//! allow, with their rules), and the addresses that are always blocked.

use std::{sync::Arc, time::Duration};

use librqbit_core::hash_id::Id20;
use librqbit_protocol_test_support::fixtures::TorrentFixture;
use tempfile::TempDir;
use tokio::time::timeout;
use url::Url;

use super::{Session, SessionOptions};
use crate::{
    AddTorrent, AddTorrentOptions, AddTorrentResponse,
    policy_http::tests::Server,
    url_policy::{BlockReason, UrlBlocked},
};

/// How long a test waits for something that must happen (a deadline for a hang, not a delay).
const DEADLINE: Duration = Duration::from_secs(10);

const LOOPBACK: std::net::Ipv4Addr = std::net::Ipv4Addr::LOCALHOST;

async fn session(disable_trackers: bool) -> (TempDir, Arc<Session>) {
    let folder = TempDir::new().unwrap();
    let session = Session::new_with_opts(
        folder.path().to_owned(),
        SessionOptions {
            dht: None,
            persistence: None,
            listen: None,
            disable_trackers,
            disable_local_service_discovery: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    (folder, session)
}

fn fixture() -> TorrentFixture {
    TorrentFixture::single_file("a.bin", 1, 1000, 512).unwrap()
}

/// The refusal of the policy somewhere in the chain of `error`.
fn blocked(error: &anyhow::Error) -> UrlBlocked {
    error
        .chain()
        .find_map(UrlBlocked::in_chain)
        .unwrap_or_else(|| panic!("not a policy error: {error:?}"))
        .clone()
}

async fn list(session: &Arc<Session>, url: &str) -> anyhow::Result<AddTorrentResponse> {
    session
        .add_torrent(
            AddTorrent::from_url(url),
            Some(AddTorrentOptions {
                list_only: true,
                ..Default::default()
            }),
        )
        .await
}

/// The error of adding the torrent at `url`.
async fn list_error(session: &Arc<Session>, url: &str) -> anyhow::Error {
    match list(session, url).await {
        Ok(_) => panic!("{url} was added"),
        Err(error) => error,
    }
}

// ---------------------------------------------------------------------------------------------
// `.torrent` URLs
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_torrent_url_on_loopback_is_fetched_with_any_path_and_query() {
    let torrent = fixture();
    let server = Server::start_with_body(
        LOOPBACK,
        &[("/old/a.torrent", 302, Some("/files/a.torrent?id=7"))],
        torrent.metainfo.clone(),
    )
    .await;
    let (_folder, session) = session(true).await;

    for path in ["/a.torrent", "/dl.php?id=1", "/old/a.torrent"] {
        let response = list(&session, &server.url("127.0.0.1", path))
            .await
            .unwrap();
        let AddTorrentResponse::ListOnly(listed) = response else {
            panic!("not list-only");
        };
        assert_eq!(listed.info_hash.0, torrent.info_hash, "{path}");
    }
    assert_eq!(
        server.targets(),
        [
            "/a.torrent",
            "/dl.php?id=1",
            "/old/a.torrent",
            "/files/a.torrent?id=7"
        ]
    );
}

#[tokio::test]
async fn a_torrent_url_on_the_metadata_address_or_another_blocked_class_is_refused() {
    let (_folder, session) = session(true).await;
    for (url, reason) in [
        (
            "http://169.254.169.254/latest/meta-data/a.torrent",
            BlockReason::LinkLocal,
        ),
        ("http://[fe80::1]/a.torrent", BlockReason::LinkLocal),
        ("http://0.0.0.0/a.torrent", BlockReason::Unspecified),
        ("http://224.0.0.1/a.torrent", BlockReason::Multicast),
    ] {
        let error = list_error(&session, url).await;
        assert!(
            matches!(blocked(&error), UrlBlocked::Address { reason: found, .. } if found == reason),
            "{url}: {error:?}"
        );
    }
}

#[tokio::test]
async fn a_torrent_url_that_redirects_to_the_metadata_address_is_refused_there() {
    let server = Server::start(
        LOOPBACK,
        &[
            (
                "/a.torrent",
                302,
                Some("http://169.254.169.254/latest/meta-data/"),
            ),
            ("/v6.torrent", 302, Some("http://[fe80::1]/")),
            ("/loop.torrent", 302, Some("/loop.torrent?again")),
            ("/loop.torrent?again", 302, Some("/loop.torrent")),
        ],
    )
    .await;
    let (_folder, session) = session(true).await;

    for path in ["/a.torrent", "/v6.torrent"] {
        let error = list_error(&session, &server.url("127.0.0.1", path)).await;
        assert!(
            matches!(
                blocked(&error),
                UrlBlocked::Address {
                    reason: BlockReason::LinkLocal,
                    ..
                }
            ),
            "{path}: {error:?}"
        );
    }
    // The redirect rules of web seeds apply: a loop.
    let error = list_error(&session, &server.url("127.0.0.1", "/loop.torrent")).await;
    assert!(
        matches!(blocked(&error), UrlBlocked::RedirectLoop { .. }),
        "{error:?}"
    );
    assert_eq!(
        server.count(),
        4,
        "one request to each redirect, none to the targets"
    );
}

// ---------------------------------------------------------------------------------------------
// trackers
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_tracker_client_of_a_session_applies_the_policy_to_http_and_udp_trackers() {
    let (_folder, session) = session(true).await;
    let hashes = [Id20::new([7; 20])];
    let scrape = |url: String| {
        let session = session.clone();
        async move {
            // Refused without a request. (The deadline is for a scrape that was let through,
            // which waits on a server that is not there: a failure, not a hang.)
            timeout(
                DEADLINE,
                session
                    .tracker_client
                    .scrape(&Url::parse(&url).unwrap(), &hashes),
            )
            .await
            .unwrap_or_else(|_| panic!("{url} was not refused"))
            .unwrap_err()
        }
    };

    // The metadata address, over HTTP and UDP, never.
    let error = scrape("http://169.254.169.254/announce".into()).await;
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
    let error = scrape("udp://169.254.169.254:6969/announce".into()).await;
    assert!(
        matches!(blocked(&error), UrlBlocked::NoPermittedAddress { .. }),
        "{error:?}"
    );
    // (A loopback tracker whose path is not an announce path is refused too: the next test.)
}

#[tokio::test]
async fn a_tracker_that_the_policy_refuses_is_skipped_and_the_next_one_is_used() {
    // Tier 1: a loopback tracker whose path is not /announce, and the metadata address. Tier 2:
    // a loopback tracker on /announce, which must be asked.
    let refused = Server::start(LOOPBACK, &[]).await;
    let good =
        Server::start_with_body(LOOPBACK, &[], b"d8:intervali1800e5:peers0:e".to_vec()).await;
    let torrent = fixture().with_announce_tiers([
        vec![
            refused.url("127.0.0.1", "/tracker"),
            "http://169.254.169.254/announce".to_owned(),
        ],
        vec![good.url("127.0.0.1", "/announce")],
    ]);
    let (folder, session) = session(false).await;
    session
        .add_torrent(
            AddTorrent::from_bytes(torrent.metainfo.clone()),
            Some(AddTorrentOptions {
                output_folder: Some(folder.path().join("out").to_string_lossy().into_owned()),
                paused: false,
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    timeout(DEADLINE, good.wait_for_count(1)).await.unwrap();
    // The first tier was tried before the second, and its server never saw anything.
    assert_eq!(refused.count(), 0);
    assert!(
        good.targets()[0].starts_with("/announce?"),
        "{:?}",
        good.targets()
    );
}
