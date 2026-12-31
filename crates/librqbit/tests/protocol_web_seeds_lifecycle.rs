#![allow(clippy::needless_return)]

//! BEP 19 web seeds over the life of a torrent: pausing with a request in flight, finishing,
//! selecting files, files and servers that fail, several web seeds at once, and streaming.
//!
//! Every test waits on events of the server (`wait_for_requests`, `wait_for_answered`) and holds
//! its answers (`hold_responses`) to stand still at a known point: nothing here sleeps or polls.
//! "No request was made" is asserted at points that an event of the torrent has passed, such as
//! the first request after a pause.

#[allow(dead_code)]
mod common;
#[allow(dead_code)]
mod web_seed_support;

use std::{collections::HashSet, time::Duration};

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, LocalSession, completed};
use librqbit::{AddTorrentOptions, ListenerMode};
use librqbit_protocol_test_support::{
    fixtures::{MultiFileTorrentFixture, TorrentFixture},
    web_seed::{WebSeedFault, WebSeedFile, WebSeedRequest, WebSeedServer},
};
use tempfile::TempDir;
use tokio::{io::AsyncReadExt, time::timeout};
use web_seed_support::{
    DataFile, Dataset, LOCALHOST, add, add_to, answered, arrived, ensure_each_byte_fetched_once,
    parse_range, settled, web_seeds,
};

const PIECE_LENGTH: usize = 16384;

fn single_dataset(fixture: &TorrentFixture) -> Dataset {
    return Dataset::single(&fixture.name, fixture.content.clone());
}

fn folder_dataset(fixture: &MultiFileTorrentFixture) -> Dataset {
    return Dataset::folder(
        &fixture.name,
        fixture
            .files
            .iter()
            .map(|file| DataFile::new(&[&file.name], file.content.clone()))
            .collect(),
    );
}

/// The torrent that the web seed in these tests serves, as one `.torrent`.
fn single(name: &str, seed: u64, pieces: usize) -> Result<TorrentFixture> {
    return TorrentFixture::single_file(name, seed, pieces * PIECE_LENGTH, PIECE_LENGTH);
}

fn path_of(fixture: &MultiFileTorrentFixture, file: usize) -> Vec<String> {
    return vec![fixture.name.clone(), fixture.files[file].name.clone()];
}

/// The requests that were answered with 206.
fn ranged_reads(requests: Vec<WebSeedRequest>) -> Vec<WebSeedRequest> {
    return requests
        .into_iter()
        .filter(|request| request.status == Some(206))
        .collect();
}

// -------------------------------------------------------------------------------------------
// Pause
// -------------------------------------------------------------------------------------------

/// A torrent that is paused while a web seed's request is in flight stops asking: the request is
/// given up, the piece it was for is not left reserved, and the torrent that is started again
/// gets it and completes.
///
/// The server holds its answers. After `pause` returns the old answer is let go (to nobody: the
/// connection was dropped with the task) and the server is made to hold again. The first request
/// of the restarted torrent then arrives, and it is the only request there is: there was no other
/// between the pause and it, which a task that outlived the pause would have made as soon as the
/// answer reached it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pausing_with_a_request_in_flight_stops_asking_and_resuming_completes() -> Result<()> {
    let pieces = 20;
    let fixture = single("paused.bin", 71, pieces)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let first_hold = server.hold_responses();
    let fixture = fixture.with_url_list(vec![server.base_url(&[])]);

    let download = add(
        fixture.metainfo.clone().into(),
        AddTorrentOptions::default(),
    )
    .await?;
    // The only web seed is waiting for its first answer: one request, and the torrent is
    // blocked on it.
    arrived(&server, 1).await?;
    ensure!(server.request_count() == 1, "{:?}", server.requests());
    ensure!(server.requests()[0].status.is_none(), "it was answered");
    ensure!(!download.handle.stats().finished);

    download.session.pause(&download.handle).await?;
    ensure!(download.handle.live().is_none(), "still live after pause");
    ensure!(download.handle.is_paused());

    // New holds replace the old one (whose request keeps waiting on it) before it is let go.
    let second_hold = server.hold_responses();
    first_hold.release();
    // The abandoned request was dealt with: the server wrote its answer (nobody reads it).
    answered(&server, 1).await?;
    ensure!(
        server.request_count() == 1,
        "a request was made after the pause: {:?}",
        server.requests()
    );

    download.session.unpause(&download.handle).await?;
    // The restarted torrent asks again, and only once while its answer is held.
    arrived(&server, 2).await?;
    ensure!(server.request_count() == 2, "{:?}", server.requests());
    second_hold.release();
    completed(&download.handle).await?;

    fixture.verify(&std::fs::read(download.root.path().join(&fixture.name))?)?;
    // The piece of the abandoned request was fetched again, once, and the others once: nothing
    // else was asked for.
    let requests = settled(&server).await?;
    ensure!(
        requests.len() == pieces + 1,
        "{} requests for {pieces} pieces: {requests:?}",
        requests.len()
    );
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for request in &requests[1..] {
        ensure!(request.status == Some(206), "{request:?}");
        ranges.push(parse_range(request.range.as_deref().context("no range")?)?);
    }
    ranges.sort_unstable();
    for (index, (first, last)) in ranges.iter().enumerate() {
        ensure!(
            *first == (index * PIECE_LENGTH) as u64 && *last == first + PIECE_LENGTH as u64 - 1,
            "piece {index}: {first}-{last}"
        );
    }
    download.session.shutdown().await?;
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Nothing to get
// -------------------------------------------------------------------------------------------

/// A finished torrent asks for nothing, however often it is woken: selecting the same files
/// again, and pausing and starting it, are the events that wake the web seed task.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_finished_torrent_makes_no_further_requests() -> Result<()> {
    let fixture = MultiFileTorrentFixture::new("finished", 72, &[3, 2], PIECE_LENGTH)?;
    let server = WebSeedServer::multi_file(&fixture, &[]).await?;
    let fixture = fixture.with_url_list(vec![server.base_url(&[])]);

    let download = add(
        fixture.metainfo.clone().into(),
        AddTorrentOptions::default(),
    )
    .await?;
    completed(&download.handle).await?;
    fixture.verify(download.root.path())?;
    ensure_each_byte_fetched_once(&settled(&server).await?, &folder_dataset(&fixture), &[])?;
    let count = server.request_count();
    ensure!(count == 5, "{count} requests for 5 pieces");

    let all: HashSet<usize> = [0, 1].into();
    for _ in 0..3 {
        download
            .session
            .update_only_files(&download.handle, &all)
            .await?;
    }
    ensure!(server.request_count() == count, "{:?}", server.requests());

    // A restart: the new torrent state starts its web seed task again, which finds nothing to
    // get (the files are all there), and is woken by the selection that follows.
    download.session.pause(&download.handle).await?;
    download.session.unpause(&download.handle).await?;
    download.handle.wait_until_initialized().await?;
    completed(&download.handle).await?;
    download
        .session
        .update_only_files(&download.handle, &all)
        .await?;
    ensure!(
        server.request_count() == count,
        "requests after restarting a finished torrent: {:?}",
        &server.requests()[count..]
    );
    download.session.shutdown().await?;
    return Ok(());
}

/// A torrent added with nothing selected has nothing to get from its web seed. What is selected
/// later is fetched, and nothing else: that this happens shows that the web seed was alive and
/// listening all along, so the silence before it was its choice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_torrent_with_nothing_selected_asks_for_nothing_until_a_file_is_selected() -> Result<()> {
    let fixture = MultiFileTorrentFixture::new("nothing", 73, &[2, 2, 2], PIECE_LENGTH)?;
    let server = WebSeedServer::multi_file(&fixture, &[]).await?;
    let url = server.base_url(&[]);

    let download = add(
        fixture.metainfo.clone().into(),
        AddTorrentOptions {
            only_files: Some(Vec::new()),
            web_seeds: Some(vec![url]),
            ..Default::default()
        },
    )
    .await?;
    completed(&download.handle).await?;
    // The selection is an event of the torrent too.
    download
        .session
        .update_only_files(&download.handle, &HashSet::new())
        .await?;
    ensure!(
        server.request_count() == 0,
        "asked for something that was not selected: {:?}",
        server.requests()
    );

    download
        .session
        .update_only_files(&download.handle, &HashSet::from([1]))
        .await?;
    arrived(&server, 1).await?;
    completed(&download.handle).await?;
    ensure!(
        std::fs::read(
            download
                .root
                .path()
                .join(&fixture.name)
                .join(&fixture.files[1].name)
        )? == fixture.files[1].content
    );
    let requests = settled(&server).await?;
    ensure!(
        requests.len() == 2 && requests.iter().all(|r| r.path == path_of(&fixture, 1)),
        "{requests:?}"
    );
    download.session.shutdown().await?;
    return Ok(());
}

/// A torrent whose files are all there already (a restart, or files put there by hand) asks for
/// nothing, with the web seed listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_torrent_that_is_complete_on_disk_asks_for_nothing() -> Result<()> {
    let fixture = MultiFileTorrentFixture::new("ondisk", 74, &[2, 3], PIECE_LENGTH)?;
    let server = WebSeedServer::multi_file(&fixture, &[]).await?;
    let url = server.base_url(&[]);

    let root = TempDir::new()?;
    fixture.write_seed(root.path())?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = add_to(
        &session,
        fixture.metainfo.clone().into(),
        AddTorrentOptions {
            overwrite: true,
            web_seeds: Some(vec![url]),
            ..Default::default()
        },
    )
    .await?;
    completed(&handle).await?;
    ensure!(handle.stats().finished);
    session
        .update_only_files(&handle, &HashSet::from([0, 1]))
        .await?;
    ensure!(
        server.request_count() == 0,
        "asked for what was on disk: {:?}",
        server.requests()
    );
    fixture.verify(root.path())?;
    session.shutdown().await?;
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Selecting files
// -------------------------------------------------------------------------------------------

/// Files that are not selected are not fetched (the server does not have the middle one), and a
/// web seed that is asked for a file it does not have goes on serving the others:
///
/// 1. Only the first file is selected: it completes, and nothing else is asked for.
/// 2. The middle file, which the server does not have, is selected: one request, answered 404.
/// 3. The last file is selected too: it is fetched from the same web seed, which the 404 did not
///    drop.
/// 4. The middle file is deselected: the torrent is finished.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn selecting_files_fetches_only_them_and_a_missing_file_does_not_drop_the_web_seed()
-> Result<()> {
    let fixture = MultiFileTorrentFixture::new("selected", 75, &[2, 2, 2], PIECE_LENGTH)?;
    let files: Vec<WebSeedFile> = [0, 2]
        .into_iter()
        .map(|index| {
            let path = path_of(&fixture, index);
            let path: Vec<&str> = path.iter().map(String::as_str).collect();
            return WebSeedFile::new(&path, fixture.files[index].content.clone());
        })
        .collect();
    let server = WebSeedServer::bind(LOCALHOST, files).await?;
    let url = server.base_url(&[]);

    let download = add(
        fixture.metainfo.clone().into(),
        AddTorrentOptions {
            only_files: Some(vec![0]),
            web_seeds: Some(vec![url]),
            ..Default::default()
        },
    )
    .await?;
    // 1.
    completed(&download.handle).await?;
    let folder = download.root.path().join(&fixture.name);
    ensure!(std::fs::read(folder.join(&fixture.files[0].name))? == fixture.files[0].content);
    let requests = settled(&server).await?;
    ensure!(
        requests.len() == 2 && requests.iter().all(|r| r.path == path_of(&fixture, 0)),
        "{requests:?}"
    );
    for unselected in [1, 2] {
        let path = folder.join(&fixture.files[unselected].name);
        ensure!(
            std::fs::read(&path).map_or(true, |bytes| bytes != fixture.files[unselected].content),
            "{path:?} has its content, it was not selected"
        );
    }

    // 2.
    download
        .session
        .update_only_files(&download.handle, &HashSet::from([0, 1]))
        .await?;
    answered(&server, 3).await?;
    // 3.
    download
        .session
        .update_only_files(&download.handle, &HashSet::from([0, 1, 2]))
        .await?;
    answered(&server, 5).await?;
    // 4.
    download
        .session
        .update_only_files(&download.handle, &HashSet::from([0, 2]))
        .await?;
    completed(&download.handle).await?;
    ensure!(std::fs::read(folder.join(&fixture.files[2].name))? == fixture.files[2].content);

    let requests = settled(&server).await?;
    let for_middle: Vec<&WebSeedRequest> = requests
        .iter()
        .filter(|r| r.path == path_of(&fixture, 1))
        .collect();
    ensure!(
        for_middle.len() == 1 && for_middle[0].status == Some(404),
        "the missing file was asked for {} times: {requests:?}",
        for_middle.len()
    );
    // The others: every piece once.
    let others: Vec<WebSeedRequest> = ranged_reads(requests);
    ensure!(others.len() == 4, "{others:?}");
    download.session.shutdown().await?;
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Several web seeds
// -------------------------------------------------------------------------------------------

/// Two web seeds that both have everything share the pieces, and no piece is fetched from both:
/// each is held at its first request, so that both are known to be taking part.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_good_web_seeds_fetch_every_piece_once_between_them() -> Result<()> {
    let pieces = 40;
    let fixture = single("shared.bin", 76, pieces)?;
    let one = WebSeedServer::single_file(&fixture, &["one"]).await?;
    let two = WebSeedServer::single_file(&fixture, &["two"]).await?;
    let (hold_one, hold_two) = (one.hold_responses(), two.hold_responses());
    let urls = vec![one.base_url(&["one"]), two.base_url(&["two"])];

    let download = add(fixture.metainfo.clone().into(), web_seeds(urls)).await?;
    arrived(&one, 1).await?;
    arrived(&two, 1).await?;
    hold_one.release();
    hold_two.release();
    completed(&download.handle).await?;
    fixture.verify(&std::fs::read(download.root.path().join(&fixture.name))?)?;

    let (from_one, from_two) = (settled(&one).await?, settled(&two).await?);
    ensure!(!from_one.is_empty() && !from_two.is_empty());
    // The same file name on two servers: the ranges of both together are the file, once.
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for request in from_one.iter().chain(from_two.iter()) {
        ensure!(request.status == Some(206), "{request:?}");
        ranges.push(parse_range(request.range.as_deref().context("no range")?)?);
    }
    ranges.sort_unstable();
    ensure!(
        ranges.len() == pieces,
        "{} requests for {pieces} pieces: one {from_one:?}, two {from_two:?}",
        ranges.len()
    );
    for (index, (first, last)) in ranges.iter().enumerate() {
        ensure!(
            *first == (index * PIECE_LENGTH) as u64 && *last == first + PIECE_LENGTH as u64 - 1,
            "piece {index}: {first}-{last}"
        );
    }
    download.session.shutdown().await?;
    return Ok(());
}

/// A web seed that lacks a file (404) is not asked for it again, and the other one provides it.
///
/// The second web seed's answers are held, so that it has one piece in flight and the first one
/// is the only one working. That piece is one of the first file or of the second: the number of
/// requests the first web seed makes before it has been refused the second file (once, and then
/// it knows) follows from which.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_one_web_seed_lacks_is_fetched_from_the_other() -> Result<()> {
    let fixture = MultiFileTorrentFixture::new("lacking", 77, &[2, 2], PIECE_LENGTH)?;
    let path = path_of(&fixture, 0);
    let path_refs: Vec<&str> = path.iter().map(String::as_str).collect();
    // Has the first file only.
    let partial = WebSeedServer::bind(
        LOCALHOST,
        vec![WebSeedFile::new(
            &path_refs,
            fixture.files[0].content.clone(),
        )],
    )
    .await?;
    let complete = WebSeedServer::multi_file(&fixture, &["complete"]).await?;
    let hold = complete.hold_responses();
    let urls = vec![partial.base_url(&[]), complete.base_url(&["complete"])];

    let download = add(fixture.metainfo.clone().into(), web_seeds(urls)).await?;
    arrived(&complete, 1).await?;
    // The complete web seed is under a prefix of its own: the file is the end of the path.
    let held = complete.requests()[0].path[1..].to_vec();
    // The partial one gets all pieces but the held one, until the second file is refused.
    let first_file_pieces = 2;
    let expected = if held == path {
        first_file_pieces - 1 + 1
    } else {
        first_file_pieces + 1
    };
    answered(&partial, expected).await?;
    hold.release();
    completed(&download.handle).await?;

    fixture.verify(download.root.path())?;
    let requests = settled(&partial).await?;
    let for_second: Vec<&WebSeedRequest> = requests
        .iter()
        .filter(|r| r.path == path_of(&fixture, 1))
        .collect();
    ensure!(
        for_second.len() == 1 && for_second[0].status == Some(404),
        "{requests:?}"
    );
    ensure!(
        requests.len() == expected,
        "{} requests to the partial web seed, {expected} expected: {requests:?}",
        requests.len()
    );
    download.session.shutdown().await?;
    return Ok(());
}

/// A web seed that answers 403 is not used again (the web seed, not just the file that was
/// refused: the torrent has two files and the server refuses both, so a web seed that was only
/// told off for one file would be asked a second time), and the other one finishes the torrent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_that_says_403_is_dropped_and_the_other_finishes() -> Result<()> {
    let fixture = MultiFileTorrentFixture::new("forbidden", 78, &[3, 3], PIECE_LENGTH)?;
    let forbidden = WebSeedServer::multi_file(&fixture, &["no"]).await?;
    let good = WebSeedServer::multi_file(&fixture, &["yes"]).await?;
    forbidden.set_fault(WebSeedFault::Forbidden);
    let hold = good.hold_responses();
    let urls = vec![forbidden.base_url(&["no"]), good.base_url(&["yes"])];

    let download = add(fixture.metainfo.clone().into(), web_seeds(urls)).await?;
    answered(&forbidden, 1).await?;
    hold.release();
    completed(&download.handle).await?;

    fixture.verify(download.root.path())?;
    let requests = settled(&forbidden).await?;
    ensure!(
        requests.len() == 1 && requests[0].status == Some(403),
        "{requests:?}"
    );
    download.session.shutdown().await?;
    return Ok(());
}

/// A server error is a failure that may go away: the same piece is asked for again, and the
/// torrent completes from the one web seed there is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_error_is_retried_and_the_torrent_completes() -> Result<()> {
    let pieces = 6;
    let fixture = single("flaky.bin", 79, pieces)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    server.fail_next(1, WebSeedFault::ServerError);
    let fixture = fixture.with_url_list(vec![server.base_url(&[])]);

    let download = add(
        fixture.metainfo.clone().into(),
        AddTorrentOptions::default(),
    )
    .await?;
    completed(&download.handle).await?;

    fixture.verify(&std::fs::read(download.root.path().join(&fixture.name))?)?;
    let requests = settled(&server).await?;
    ensure!(
        requests[0].status == Some(500),
        "the first request was not the failed one: {requests:?}"
    );
    ensure!(requests.len() == pieces + 1, "{requests:?}");
    // The piece that failed was asked for again, and every piece was read once.
    ensure_each_byte_fetched_once(&ranged_reads(requests), &single_dataset(&fixture), &[])?;
    download.session.shutdown().await?;
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Streaming
// -------------------------------------------------------------------------------------------

/// The most that opening a stream may take to start a web seed that is idle, for a web seed
/// that is told about the stream. The web seed looks again by itself every 5 seconds, so a
/// request that comes later than this was not caused by the stream.
const WOKEN_BY_THE_STREAM: Duration = Duration::from_secs(3);

/// A torrent with nothing selected is finished, and its web seed idle. Opening a stream on a file
/// of it makes the file wanted: the web seed has to start getting its pieces then, not at its
/// next look.
///
/// BUG (torrent_state/live/web_seed.rs and streaming.rs): `FileStream` creation does not signal
/// `new_pieces_notify`, so the idle web seed task only notices the stream at its 5 second timer
/// (`IDLE_RECHECK`). Measured: with a 12 s budget the first request arrives and the test passes
/// after 5.36 s in total; with the 3 s budget it fails with "deadline has elapsed". Remove the
/// `ignore` when opening a stream wakes the web seed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "bug: opening a stream does not wake an idle web seed task, it starts at its 5 s timer"]
async fn opening_a_stream_on_a_finished_torrent_wakes_its_web_seed() -> Result<()> {
    let fixture = single("streamed.bin", 80, 8)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let url = server.base_url(&[]);

    let download = add(
        fixture.metainfo.clone().into(),
        AddTorrentOptions {
            only_files: Some(Vec::new()),
            web_seeds: Some(vec![url]),
            ..Default::default()
        },
    )
    .await?;
    completed(&download.handle).await?;
    ensure!(server.request_count() == 0);

    let mut stream = download.handle.clone().stream(0).await?;
    timeout(WOKEN_BY_THE_STREAM, arrived(&server, 1))
        .await
        .context(
            "the web seed was not asked for the file that is streamed until its next look",
        )??;
    let mut head = vec![0u8; 1000];
    timeout(DEADLINE, stream.read_exact(&mut head))
        .await
        .context("the stream got no data")??;
    ensure!(head == fixture.content[..1000]);
    download.session.shutdown().await?;
    return Ok(());
}

/// Streaming a file of a torrent that has a web seed and nothing else reads the file, from the
/// pieces the web seed provides.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_reads_a_file_from_a_web_seed() -> Result<()> {
    let fixture = single("whole.bin", 81, 6)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let fixture = fixture.with_url_list(vec![server.base_url(&[])]);

    let download = add(
        fixture.metainfo.clone().into(),
        AddTorrentOptions::default(),
    )
    .await?;
    download.handle.wait_until_initialized().await?;
    let mut stream = download.handle.clone().stream(0).await?;
    let mut bytes = Vec::new();
    timeout(DEADLINE, stream.read_to_end(&mut bytes))
        .await
        .context("the stream did not end")??;
    ensure!(bytes == fixture.content, "{} bytes", bytes.len());
    ensure!(!server.requests().is_empty());
    drop(stream);
    download.session.shutdown().await?;
    return Ok(());
}
