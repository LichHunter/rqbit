#![allow(clippy::needless_return)]

//! BEP 19 web seeds, the downloading side: pieces come from an HTTP server that lists no peers
//! and no trackers, with `Range` requests, and are checked like any other piece.
//!
//! The server is the support crate's `WebSeedServer`, which records every request. Its URL
//! layout was checked against an independent client (libtorrent) by the interop tests.

#[allow(dead_code)]
mod common;

use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use common::{LocalSession, completed, settled_requests};
use librqbit::{
    AddTorrent, AddTorrentOptions, ListenerMode, ManagedTorrent, Session, SessionOptions,
    SessionPersistenceConfig, api::TorrentIdOrHash,
};
use librqbit_protocol_test_support::{
    content::deterministic_bytes,
    fixtures::{Bep47Entry, Bep47TorrentFixture, TorrentFixture},
    web_seed::{WebSeedFault, WebSeedRequest, WebSeedServer},
};
use tempfile::TempDir;

const PIECE_LENGTH: usize = 16384;

struct Download {
    session: LocalSession,
    root: TempDir,
    handle: Arc<ManagedTorrent>,
}

/// Adds the torrent to a session that has no tracker, no DHT and no peers.
async fn add(
    metainfo: Vec<u8>,
    initial_peers: Option<Vec<std::net::SocketAddr>>,
) -> Result<Download> {
    let root = TempDir::new()?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(metainfo),
            Some(AddTorrentOptions {
                disable_trackers: true,
                initial_peers,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("the torrent was not added")?;
    return Ok(Download {
        session,
        root,
        handle,
    });
}

fn bytes_sent_for(requests: &[WebSeedRequest], path: &[&str]) -> u64 {
    return requests
        .iter()
        .filter(|request| request.path == path)
        .map(|request| request.bytes_sent)
        .sum();
}

/// Every request is a ranged read of real content that was answered with 206.
fn ensure_only_ranged_reads(requests: &[WebSeedRequest]) -> Result<()> {
    ensure!(!requests.is_empty(), "the web seed was never asked");
    for request in requests {
        ensure!(request.method == "GET", "{request:?}");
        ensure!(request.range.is_some(), "no Range: {request:?}");
        ensure!(request.status == Some(206), "not 206: {request:?}");
        ensure!(request.fault.is_none(), "{request:?}");
        ensure!(!request.padding, "padding was asked for: {request:?}");
    }
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_single_file_torrent_downloads_from_a_web_seed_alone() -> Result<()> {
    // Four pieces, the last one short.
    let fixture =
        TorrentFixture::single_file("seeded.bin", 31, 3 * PIECE_LENGTH + 700, PIECE_LENGTH)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let fixture = fixture.with_url_list(vec![server.base_url(&[])]);

    let download = add(fixture.metainfo.clone(), None).await?;
    completed(&download.handle).await?;

    fixture.verify(&std::fs::read(download.root.path().join(&fixture.name))?)?;
    let requests = settled_requests(&server).await?;
    ensure_only_ranged_reads(&requests)?;
    // Each piece was asked for once, so exactly the file was sent.
    ensure!(
        bytes_sent_for(&requests, &[&fixture.name]) == fixture.content.len() as u64,
        "{requests:?}"
    );
    // The bytes are in the torrent's download counters, which the speed is made from, and in
    // the session's.
    let fetched = download
        .handle
        .stats()
        .live
        .context("the torrent is not live")?
        .snapshot
        .fetched_bytes;
    ensure!(
        fetched == fixture.content.len() as u64,
        "{fetched} bytes counted"
    );
    download.session.shutdown().await?;
    return Ok(());
}

/// Files that start and end in the middle of pieces, names that need percent-encoding, and
/// padding that must never be asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_folder_torrent_downloads_file_by_file_and_never_asks_for_padding() -> Result<()> {
    let first = deterministic_bytes(1, 20000);
    let second = deterministic_bytes(2, 30000);
    let last = deterministic_bytes(3, 9000);
    let fixture = Bep47TorrentFixture::new(
        "my album",
        vec![
            Bep47Entry::File {
                path: vec!["disc one".to_owned(), "b\u{fc}cher & 100%.bin".to_owned()],
                content: first.clone(),
                executable: false,
            },
            Bep47Entry::File {
                path: vec!["second.bin".to_owned()],
                content: second.clone(),
                executable: false,
            },
            // Up to the end of the fourth piece: 50000 + 15536 = 4 * 16384.
            Bep47Entry::Padding {
                length: 4 * PIECE_LENGTH - 50000,
                with_path: true,
            },
            Bep47Entry::File {
                path: vec!["the end.txt".to_owned()],
                content: last.clone(),
                executable: false,
            },
        ],
        PIECE_LENGTH,
    )?;
    let server = WebSeedServer::bep47(&fixture, &[]).await?;
    let fixture = fixture.with_url_list(vec![server.base_url(&[])]);

    let download = add(fixture.metainfo.clone(), None).await?;
    completed(&download.handle).await?;

    let folder = download.root.path().join("my album");
    ensure!(std::fs::read(folder.join("disc one").join("b\u{fc}cher & 100%.bin"))? == first);
    ensure!(std::fs::read(folder.join("second.bin"))? == second);
    ensure!(std::fs::read(folder.join("the end.txt"))? == last);

    let requests = settled_requests(&server).await?;
    ensure_only_ranged_reads(&requests)?;
    // The pieces that hold the end of one file and the start of the next are two requests, and
    // each byte of each file was sent once.
    for (path, length) in [
        (
            vec!["my album", "disc one", "b\u{fc}cher & 100%.bin"],
            first.len(),
        ),
        (vec!["my album", "second.bin"], second.len()),
        (vec!["my album", "the end.txt"], last.len()),
    ] {
        ensure!(
            bytes_sent_for(&requests, &path) == length as u64,
            "{path:?}: {requests:?}"
        );
    }
    download.session.shutdown().await?;
    return Ok(());
}

/// A web seed next to a peer: whoever is faster gets pieces, and what comes out is the torrent.
///
/// Which of the two sent which piece is up to timing, so this checks the result only; that the
/// web seed does send pieces is shown by the tests above, where it is the only source.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_and_a_peer_finish_the_torrent_together() -> Result<()> {
    let fixture = TorrentFixture::single_file("both.bin", 32, 40 * PIECE_LENGTH, PIECE_LENGTH)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let fixture = fixture.with_url_list(vec![server.base_url(&[])]);

    let seed_root = TempDir::new()?;
    fixture.write_seed(seed_root.path())?;
    let seed = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
    seed.seed(&fixture).await?;

    let seed_address = seed.listen_addr().context("the seed is not listening")?;
    let download = add(fixture.metainfo.clone(), Some(vec![seed_address])).await?;
    completed(&download.handle).await?;

    fixture.verify(&std::fs::read(download.root.path().join(&fixture.name))?)?;
    download.session.shutdown().await?;
    seed.shutdown().await?;
    return Ok(());
}

/// A session that does not allow web seeds on the local network (the default) is given a torrent
/// whose only web seed is on loopback. The address policy refuses it for good, before any
/// request is made, and the torrent comes from a peer all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_that_the_address_policy_refuses_is_never_asked_and_a_peer_gives_the_torrent()
-> Result<()> {
    let fixture = TorrentFixture::single_file("refused.bin", 38, 20 * PIECE_LENGTH, PIECE_LENGTH)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let fixture = fixture.with_url_list(vec![server.base_url(&[])]);

    let seed_root = TempDir::new()?;
    fixture.write_seed(seed_root.path())?;
    let seed = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
    seed.seed(&fixture).await?;
    let seed_address = seed.listen_addr().context("the seed is not listening")?;

    let root = TempDir::new()?;
    let session = librqbit::Session::new_with_opts(
        root.path().to_owned(),
        librqbit::SessionOptions {
            dht: None,
            persistence: None,
            disable_trackers: true,
            disable_local_service_discovery: true,
            // The default, said out loud: web seeds on the local network are refused.
            allow_local_web_seeds: false,
            listen: None,
            ..Default::default()
        },
    )
    .await?;
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                disable_trackers: true,
                initial_peers: Some(vec![seed_address]),
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("the torrent was not added")?;
    completed(&handle).await?;

    fixture.verify(&std::fs::read(root.path().join(&fixture.name))?)?;
    ensure!(
        server.request_count() == 0,
        "the refused web seed was asked {} times",
        server.request_count()
    );
    session.stop().await;
    seed.shutdown().await?;
    return Ok(());
}

/// A web seed that sends wrong bytes is not trusted: nothing it sent is kept, the torrent
/// completes from the other one, and after three pieces that failed their check it is not asked
/// again.
///
/// The good web seed is held until the bad one has been asked three times, so that the bad
/// one is the only source while it is still used. Once it is banned the good one is released:
/// the torrent can only complete if the pieces that the bad one got were given back. The bad
/// one has been asked exactly three times at the end, which it could not be if it were not
/// banned (it is asked again as soon as it has pieces to give).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_that_sends_wrong_bytes_is_banned_after_three_pieces() -> Result<()> {
    let fixture = TorrentFixture::single_file("corrupt.bin", 33, 30 * PIECE_LENGTH, PIECE_LENGTH)?;
    let bad = WebSeedServer::single_file(&fixture, &["bad"]).await?;
    let good = WebSeedServer::single_file(&fixture, &["good"]).await?;
    bad.set_fault(WebSeedFault::WrongBytes);
    let hold = good.hold_responses();
    let fixture = fixture.with_url_list(vec![bad.base_url(&["bad"]), good.base_url(&["good"])]);

    let download = add(fixture.metainfo.clone(), None).await?;
    bad.wait_for_answered(3).await?;
    hold.release();
    completed(&download.handle).await?;

    fixture.verify(&std::fs::read(download.root.path().join(&fixture.name))?)?;
    ensure!(
        bad.request_count() == 3,
        "the bad web seed was asked {} times, not 3",
        bad.request_count()
    );
    download.session.shutdown().await?;
    return Ok(());
}

/// A web seed that does not have a file is not asked for it again, and the other web seed
/// provides it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_without_the_file_is_not_asked_again() -> Result<()> {
    let fixture = TorrentFixture::single_file("gone.bin", 34, 20 * PIECE_LENGTH, PIECE_LENGTH)?;
    let missing = WebSeedServer::single_file(&fixture, &["missing"]).await?;
    let good = WebSeedServer::single_file(&fixture, &["good"]).await?;
    missing.set_fault(WebSeedFault::NotFound);
    let hold = good.hold_responses();
    let fixture = fixture.with_url_list(vec![
        missing.base_url(&["missing"]),
        good.base_url(&["good"]),
    ]);

    let download = add(fixture.metainfo.clone(), None).await?;
    missing.wait_for_answered(1).await?;
    hold.release();
    completed(&download.handle).await?;

    fixture.verify(&std::fs::read(download.root.path().join(&fixture.name))?)?;
    ensure!(missing.request_count() == 1, "{:?}", missing.requests());
    download.session.shutdown().await?;
    return Ok(());
}

/// A web seed that ignores `Range` would send the whole file for each piece. It is dropped
/// after the first answer, whose bytes are not used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_that_ignores_range_is_dropped_after_one_request() -> Result<()> {
    let fixture = TorrentFixture::single_file("whole.bin", 35, 20 * PIECE_LENGTH, PIECE_LENGTH)?;
    let greedy = WebSeedServer::single_file(&fixture, &["greedy"]).await?;
    let good = WebSeedServer::single_file(&fixture, &["good"]).await?;
    greedy.set_fault(WebSeedFault::IgnoreRange);
    let hold = good.hold_responses();
    let fixture =
        fixture.with_url_list(vec![greedy.base_url(&["greedy"]), good.base_url(&["good"])]);

    let download = add(fixture.metainfo.clone(), None).await?;
    greedy.wait_for_answered(1).await?;
    hold.release();
    completed(&download.handle).await?;

    fixture.verify(&std::fs::read(download.root.path().join(&fixture.name))?)?;
    ensure!(greedy.request_count() == 1, "{:?}", greedy.requests());
    download.session.shutdown().await?;
    return Ok(());
}

fn header_of<'a>(request: &'a WebSeedRequest, name: &str) -> Option<&'a str> {
    return request
        .headers
        .iter()
        .find(|(candidate, _)| candidate == name)
        .map(|(_, value)| value.as_str());
}

/// The client asks for the bytes as they are: a compressed answer to a range request would not
/// be the range that was asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_request_asks_for_the_bytes_without_encoding() -> Result<()> {
    let fixture = TorrentFixture::single_file("plain.bin", 39, 3 * PIECE_LENGTH, PIECE_LENGTH)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let fixture = fixture.with_url_list(vec![server.base_url(&[])]);

    let download = add(fixture.metainfo.clone(), None).await?;
    completed(&download.handle).await?;

    let requests = server.requests();
    ensure!(!requests.is_empty());
    for request in &requests {
        ensure!(
            header_of(request, "accept-encoding") == Some("identity"),
            "{request:?}"
        );
    }
    download.session.shutdown().await?;
    return Ok(());
}

/// An answer that says it is encoded is not the bytes of the range: the web seed is dropped
/// after that one answer, whose bytes are not used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_that_encodes_its_answers_is_dropped_after_one_request() -> Result<()> {
    let fixture = TorrentFixture::single_file("zipped.bin", 40, 20 * PIECE_LENGTH, PIECE_LENGTH)?;
    let zipping = WebSeedServer::single_file(&fixture, &["zipping"]).await?;
    let good = WebSeedServer::single_file(&fixture, &["good"]).await?;
    zipping.set_fault(WebSeedFault::ContentEncoding("gzip".to_owned()));
    let hold = good.hold_responses();
    let fixture = fixture.with_url_list(vec![
        zipping.base_url(&["zipping"]),
        good.base_url(&["good"]),
    ]);

    let download = add(fixture.metainfo.clone(), None).await?;
    zipping.wait_for_answered(1).await?;
    hold.release();
    completed(&download.handle).await?;

    fixture.verify(&std::fs::read(download.root.path().join(&fixture.name))?)?;
    ensure!(zipping.request_count() == 1, "{:?}", zipping.requests());
    download.session.shutdown().await?;
    return Ok(());
}

/// `identity` says that nothing is encoded, whatever its case.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_says_identity_is_accepted() -> Result<()> {
    let fixture = TorrentFixture::single_file("same.bin", 41, 3 * PIECE_LENGTH, PIECE_LENGTH)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    server.set_fault(WebSeedFault::ContentEncoding("Identity".to_owned()));
    let fixture = fixture.with_url_list(vec![server.base_url(&[])]);

    let download = add(fixture.metainfo.clone(), None).await?;
    completed(&download.handle).await?;

    fixture.verify(&std::fs::read(download.root.path().join(&fixture.name))?)?;
    download.session.shutdown().await?;
    return Ok(());
}

fn web_seeds_of(handle: &ManagedTorrent) -> Vec<String> {
    return handle.web_seeds().iter().map(ToString::to_string).collect();
}

/// Web seeds that the caller adds are used next to the ones the file lists, each once, and the
/// ones that are not usable URLs are left out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn given_web_seeds_are_added_to_the_ones_in_the_file_without_repeats() -> Result<()> {
    let fixture = TorrentFixture::single_file("merged.bin", 36, 2 * PIECE_LENGTH, PIECE_LENGTH)?
        .with_url_list(vec!["http://one.example/files/".to_owned()]);
    let root = TempDir::new()?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                paused: true,
                disable_trackers: true,
                web_seeds: Some(vec![
                    "http://one.example/files/".to_owned(),
                    "https://two.example/".to_owned(),
                    "ftp://three.example/".to_owned(),
                    "not a url".to_owned(),
                ]),
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("the torrent was not added")?;

    ensure!(
        web_seeds_of(&handle) == ["http://one.example/files/", "https://two.example/"],
        "{:?}",
        web_seeds_of(&handle)
    );
    session.shutdown().await?;
    return Ok(());
}

/// What a torrent was given is still there after a restart, for a magnet link too, whose
/// metadata has no web seeds of its own. Not only listed: the restarted torrent downloads from
/// them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn web_seeds_survive_a_restart_and_are_used_after_it() -> Result<()> {
    let fixture = TorrentFixture::single_file("restart.bin", 37, 6 * PIECE_LENGTH, PIECE_LENGTH)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let given = server.base_url(&[]);

    let root = TempDir::new()?;
    let downloads = root.path().join("downloads");
    let persistence = root.path().join("session");
    std::fs::create_dir_all(&downloads)?;
    std::fs::create_dir_all(&persistence)?;
    let start = || async {
        let session = Session::new_with_opts(
            downloads.clone(),
            SessionOptions {
                dht: None,
                persistence: Some(SessionPersistenceConfig::Json {
                    folder: Some(persistence.clone()),
                }),
                listen: None,
                disable_trackers: true,
                disable_local_service_discovery: true,
                // The web seed server of the test is on loopback.
                allow_local_web_seeds: true,
                // One request per piece, as this test counts.
                web_seed: librqbit::WebSeedOptions {
                    max_batch_bytes: 0,
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await?;
        session.wait_for_restore().await;
        anyhow::Ok(session)
    };

    let first = start().await?;
    let handle = first
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                paused: true,
                disable_trackers: true,
                web_seeds: Some(vec![given.clone()]),
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("the torrent was not added")?;
    let id = handle.id();
    ensure!(web_seeds_of(&handle) == std::slice::from_ref(&given));
    first.stop().await;

    let second = start().await?;
    let handle = second
        .get(TorrentIdOrHash::Id(id))
        .context("the torrent is not listed after the restart")?;
    ensure!(
        web_seeds_of(&handle) == [given.clone()],
        "after the restart: {:?}",
        web_seeds_of(&handle)
    );

    second.unpause(&handle).await?;
    completed(&handle).await?;
    fixture.verify(&std::fs::read(downloads.join(&fixture.name))?)?;
    ensure!(
        !server.requests().is_empty(),
        "the web seed was not asked after the restart"
    );
    second.stop().await;
    return Ok(());
}
