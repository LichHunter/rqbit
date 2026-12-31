#![allow(clippy::needless_return)]

//! BEP 19 web seeds: the timers and limits that `WebSeedOptions` sets, with timers of tens of
//! milliseconds so that the tests are quick.
//!
//! None of these tests sleeps or polls. Each one waits for an event: a request that arrives at
//! the test server, an answer that was written, the torrent that completes. What makes a request
//! come again after a timeout is the client's own timer, and the test waits for the request.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use librqbit::{
    AddTorrent, AddTorrentOptions, ManagedTorrent, Session, SessionOptions, WebSeedOptions,
};
use librqbit_protocol_test_support::{
    fixtures::{MultiFileTorrentFixture, TorrentFixture},
    web_seed::{WebSeedFault, WebSeedServer},
};
use tempfile::TempDir;
use tokio::{io::AsyncReadExt, time::timeout};

const PIECE_LENGTH: usize = 16384;
/// Longer than anything that should take long; it ends a test that would otherwise hang.
const DEADLINE: Duration = Duration::from_secs(20);
const SHORT: Duration = Duration::from_millis(50);

struct Download {
    session: Arc<Session>,
    root: TempDir,
    handle: Arc<ManagedTorrent>,
}

impl Download {
    async fn completed(&self) -> Result<()> {
        timeout(DEADLINE, self.handle.wait_until_completed())
            .await
            .context("the torrent did not complete")??;
        return Ok(());
    }
}

/// Adds the torrent to a session with these web seed options, without trackers, DHT and peers.
async fn add(metainfo: Vec<u8>, web_seed: WebSeedOptions) -> Result<Download> {
    return add_files(metainfo, web_seed, None).await;
}

/// Like [`add`], with only some of the files selected.
async fn add_files(
    metainfo: Vec<u8>,
    web_seed: WebSeedOptions,
    only_files: Option<Vec<usize>>,
) -> Result<Download> {
    let root = TempDir::new()?;
    let session = Session::new_with_opts(
        root.path().to_owned(),
        SessionOptions {
            dht: None,
            persistence: None,
            listen: None,
            disable_trackers: true,
            disable_local_service_discovery: true,
            // The test servers are on loopback.
            allow_local_web_seeds: true,
            // One request per piece, as these tests count; batches are in
            // `protocol_web_seeds_batch`.
            web_seed: WebSeedOptions {
                max_batch_bytes: 0,
                ..web_seed
            },
            ..Default::default()
        },
    )
    .await?;
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(metainfo),
            Some(AddTorrentOptions {
                disable_trackers: true,
                only_files,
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

#[test]
fn the_defaults_are_the_documented_ones() {
    let options = WebSeedOptions::default();
    assert_eq!(options.first_byte_timeout, Duration::from_secs(30));
    assert_eq!(options.read_timeout, Duration::from_secs(30));
    assert_eq!(options.min_rate, 16 * 1024);
    assert_eq!(options.first_backoff, Duration::from_secs(1));
    assert_eq!(options.max_backoff, Duration::from_secs(60));
    assert_eq!(options.max_strikes, 3);
    assert_eq!(options.idle_recheck, Duration::from_secs(5));
    assert_eq!(options.max_batch_bytes, 4 << 20);
    // The session gets the same defaults.
    assert_eq!(SessionOptions::default().web_seed, options);
}

/// A server that does not answer is given up on after the timeout, and asked again; another
/// server completes the torrent meanwhile.
///
/// Both servers hold their answers, so both time out and both are asked again (the test waits
/// for the second request of each: the client's timer and backoff have run). Then the second
/// server is let go and the torrent completes from it, while the first still says nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_does_not_answer_is_asked_again_and_the_other_one_completes_the_torrent()
-> Result<()> {
    let fixture = TorrentFixture::single_file("silent.bin", 51, 6 * PIECE_LENGTH, PIECE_LENGTH)?;
    let silent = WebSeedServer::single_file(&fixture, &["silent"]).await?;
    let slow = WebSeedServer::single_file(&fixture, &["slow"]).await?;
    let _hold_silent = silent.hold_responses();
    let hold_slow = slow.hold_responses();
    let fixture =
        fixture.with_url_list(vec![silent.base_url(&["silent"]), slow.base_url(&["slow"])]);

    let download = add(
        fixture.metainfo.clone(),
        WebSeedOptions {
            first_byte_timeout: SHORT,
            first_backoff: SHORT,
            max_backoff: SHORT,
            ..Default::default()
        },
    )
    .await?;
    timeout(DEADLINE, silent.wait_for_requests(2)).await??;
    timeout(DEADLINE, slow.wait_for_requests(2)).await??;
    hold_slow.release();
    download.completed().await?;

    fixture.verify(&std::fs::read(download.root.path().join(&fixture.name))?)?;
    // The silent server never answered anything.
    ensure!(
        silent
            .requests()
            .iter()
            .all(|request| request.status.is_none()),
        "{:?}",
        silent.requests()
    );
    download.session.stop().await;
    return Ok(());
}

/// What `trickling` tests have in common: a server that sends one step of its answer to the
/// first request and then nothing more (the test lets no other step through), and a good one.
/// With `options`, the trickling server must be given up on and asked again, which the test
/// sees as the second request, while the good one, held until then, completes the torrent.
async fn a_trickling_server_is_given_up_on(options: WebSeedOptions) -> Result<()> {
    let fixture = TorrentFixture::single_file("trickle.bin", 54, 6 * PIECE_LENGTH, PIECE_LENGTH)?;
    let trickling = WebSeedServer::single_file(&fixture, &["trickling"]).await?;
    let good = WebSeedServer::single_file(&fixture, &["good"]).await?;
    trickling.set_fault(WebSeedFault::Trickle { step: 1024 });
    // One step, for the first request. The head of every answer comes at once.
    trickling.release_trickle(1);
    let hold = good.hold_responses();
    let fixture = fixture.with_url_list(vec![
        trickling.base_url(&["trickling"]),
        good.base_url(&["good"]),
    ]);

    let download = add(fixture.metainfo.clone(), options).await?;
    timeout(DEADLINE, trickling.wait_for_trickle_steps(1)).await??;
    // The second request is the retry: it is only made once the first was given up on.
    timeout(DEADLINE, trickling.wait_for_requests(2)).await??;
    hold.release();
    download.completed().await?;

    fixture.verify(&std::fs::read(download.root.path().join(&fixture.name))?)?;
    download.session.stop().await;
    return Ok(());
}

/// The server is not silent (it sent a step and its head) but slow. The request may take the
/// first byte timeout plus the time that the piece takes at the minimum rate, and that is
/// about 50 ms here, while the read timeout is an hour: only the deadline for the whole request
/// can end this.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_trickles_is_given_up_on_when_the_request_takes_too_long() -> Result<()> {
    return a_trickling_server_is_given_up_on(WebSeedOptions {
        first_byte_timeout: SHORT,
        read_timeout: Duration::from_secs(3600),
        // A piece of 16 KiB takes 16 microseconds at this rate.
        min_rate: 1 << 30,
        first_backoff: SHORT,
        max_backoff: SHORT,
        ..Default::default()
    })
    .await;
}

/// The same server, with no minimum rate and the first byte timeout of an hour: now it is the
/// time between two parts of the body that gives it away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_stops_in_the_middle_of_a_body_is_given_up_on_after_the_read_timeout()
-> Result<()> {
    return a_trickling_server_is_given_up_on(WebSeedOptions {
        first_byte_timeout: Duration::from_secs(3600),
        read_timeout: SHORT,
        min_rate: 0,
        first_backoff: SHORT,
        max_backoff: SHORT,
        ..Default::default()
    })
    .await;
}

/// A web seed whose torrent has everything that was selected waits for something to want. A
/// stream on a file that was not selected is that: it has to wake the web seed up, and here
/// nothing else can (the recheck timer is an hour).
///
/// The stream is opened after the selected file is complete, when the web seed has nothing
/// more to get and is on its way to waiting; if it was not yet waiting, it sees the stream
/// when it looks, so what this test can't do is fail for the wrong reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_on_a_file_that_was_not_selected_wakes_the_web_seed_up() -> Result<()> {
    let fixture = MultiFileTorrentFixture::new("pair", 56, &[3, 3], PIECE_LENGTH)?;
    let server = WebSeedServer::multi_file(&fixture, &[]).await?;
    let fixture = fixture.with_url_list(vec![server.base_url(&[])]);

    let download = add_files(
        fixture.metainfo.clone(),
        WebSeedOptions {
            idle_recheck: Duration::from_secs(3600),
            ..Default::default()
        },
        Some(vec![0]),
    )
    .await?;
    download.completed().await?;
    // The second file is not wanted: nothing of it was asked for.
    ensure!(
        server
            .requests()
            .iter()
            .all(|request| request.path.last().map(String::as_str) == Some("file-0.bin")),
        "{:?}",
        server.requests()
    );

    let mut stream = download.handle.clone().stream(1).await?;
    let mut bytes = vec![0u8; fixture.files[1].content.len()];
    timeout(DEADLINE, stream.read_exact(&mut bytes))
        .await
        .context("the stream got nothing: the web seed was not woken up")??;
    ensure!(bytes == fixture.files[1].content);
    download.session.stop().await;
    return Ok(());
}

/// A server error is retried after the backoff, and the second error after twice that.
///
/// One piece, so that the order of the requests says it all: the same piece is asked for three
/// times, the first two are answered with 500, and the third works. Without a lower bound
/// on the time, "after the backoff" would be a claim about order only, so the time from adding
/// the torrent to its completion is checked to be at least the two waits (timers never fire
/// early, so this can't fail on a fast machine).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_error_is_retried_after_the_backoff_which_doubles() -> Result<()> {
    let fixture = TorrentFixture::single_file("flaky.bin", 52, PIECE_LENGTH, PIECE_LENGTH)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    server.fail_next(2, WebSeedFault::ServerError);
    let fixture = fixture.with_url_list(vec![server.base_url(&[])]);

    let started = Instant::now();
    let download = add(
        fixture.metainfo.clone(),
        WebSeedOptions {
            first_backoff: SHORT,
            max_backoff: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .await?;
    download.completed().await?;
    let elapsed = started.elapsed();

    fixture.verify(&std::fs::read(download.root.path().join(&fixture.name))?)?;
    let requests = timeout(DEADLINE, server.settled_requests())
        .await
        .context("the server did not answer every request")??;
    let summary: Vec<(Option<u16>, Option<String>)> = requests
        .iter()
        .map(|request| (request.status, request.range.clone()))
        .collect();
    let range = Some(format!("bytes=0-{}", PIECE_LENGTH - 1));
    ensure!(
        summary
            == [
                (Some(500), range.clone()),
                (Some(500), range.clone()),
                (Some(206), range.clone())
            ],
        "{summary:?}"
    );
    ensure!(
        elapsed >= SHORT + 2 * SHORT,
        "completed after {elapsed:?}, before the backoffs of {SHORT:?} and {:?} had passed",
        2 * SHORT
    );
    download.session.stop().await;
    return Ok(());
}

/// A web seed whose answer breaks off in the middle of a piece: the chunks that it got in are
/// not kept as if they were the piece. Another web seed gets the piece whole, and what lands on
/// disk is the torrent, byte for byte.
///
/// The torrent has pieces of four chunks and the first server cuts its answer off after two and
/// a half. Two chunks of the piece it starts are written and counted, the half chunk is not (it
/// never made a chunk), and the piece is released with all of its chunks unmarked, for the
/// second server to get in full. The first server is made to wait an hour before it is asked
/// again, so it is asked once. The second server is held until the first has answered, so that
/// the first is certain to have started a piece.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_piece_that_breaks_off_half_way_is_got_whole_from_another_web_seed() -> Result<()> {
    const PIECE: usize = 4 * PIECE_LENGTH;
    const CHUNKS_GOT: usize = 2 * PIECE_LENGTH;
    let fixture = TorrentFixture::single_file("broken.bin", 38, 8 * PIECE, PIECE)?;
    let breaking = WebSeedServer::single_file(&fixture, &["breaking"]).await?;
    let whole = WebSeedServer::single_file(&fixture, &["whole"]).await?;
    breaking.set_fault(WebSeedFault::TruncateAfter(CHUNKS_GOT + PIECE_LENGTH / 2));
    let hold = whole.hold_responses();
    let fixture = fixture.with_url_list(vec![
        breaking.base_url(&["breaking"]),
        whole.base_url(&["whole"]),
    ]);

    let hour = Duration::from_secs(3600);
    let download = add(
        fixture.metainfo.clone(),
        WebSeedOptions {
            first_backoff: hour,
            max_backoff: hour,
            ..Default::default()
        },
    )
    .await?;
    timeout(DEADLINE, breaking.wait_for_answered(1)).await??;
    hold.release();
    download.completed().await?;

    fixture.verify(&std::fs::read(download.root.path().join(&fixture.name))?)?;
    // Every byte of the torrent was counted once when it was kept, and the two chunks that the
    // first server sent before it broke off came on top.
    let fetched = download
        .handle
        .stats()
        .live
        .context("the torrent is not live")?
        .snapshot
        .fetched_bytes;
    ensure!(
        fetched == (fixture.content.len() + CHUNKS_GOT) as u64,
        "{fetched} bytes were counted for a torrent of {} and {CHUNKS_GOT} that were lost",
        fixture.content.len()
    );
    ensure!(breaking.request_count() == 1, "{:?}", breaking.requests());
    download.session.stop().await;
    return Ok(());
}

/// How many pieces a web seed may send that fail their check, before it is not used again, is
/// an option: the bad server is asked exactly that many times.
async fn a_bad_server_is_banned_after(max_strikes: u32) -> Result<()> {
    let fixture = TorrentFixture::single_file("strikes.bin", 53, 12 * PIECE_LENGTH, PIECE_LENGTH)?;
    let bad = WebSeedServer::single_file(&fixture, &["bad"]).await?;
    let good = WebSeedServer::single_file(&fixture, &["good"]).await?;
    bad.set_fault(WebSeedFault::WrongBytes);
    // The good server only answers when the bad one has been asked as often as it will be, so
    // that the pieces that it gets are the ones it sends wrong.
    let hold = good.hold_responses();
    let fixture = fixture.with_url_list(vec![bad.base_url(&["bad"]), good.base_url(&["good"])]);

    let download = add(
        fixture.metainfo.clone(),
        WebSeedOptions {
            max_strikes,
            ..Default::default()
        },
    )
    .await?;
    timeout(DEADLINE, bad.wait_for_answered(max_strikes as usize)).await??;
    hold.release();
    download.completed().await?;

    fixture.verify(&std::fs::read(download.root.path().join(&fixture.name))?)?;
    ensure!(
        bad.request_count() == max_strikes as usize,
        "the bad server was asked {} times, not {max_strikes}",
        bad.request_count()
    );
    download.session.stop().await;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_strike_is_enough_when_the_option_says_so() -> Result<()> {
    return a_bad_server_is_banned_after(1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_strikes_ban_when_the_option_says_so() -> Result<()> {
    return a_bad_server_is_banned_after(2).await;
}
