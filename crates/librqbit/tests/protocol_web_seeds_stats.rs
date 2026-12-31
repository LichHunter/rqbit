#![allow(clippy::needless_return)]

//! BEP 19 web seeds: what the torrent says about each of them (`ManagedTorrent::web_seed_stats`
//! and `LiveStats::web_seeds`), end to end.
//!
//! The test server holds its answers or fails them on purpose, so that every test stands still at
//! a point that the stats must describe: a request that is at the server is `Fetching`, a request
//! that failed is a wait, a drop or a strike. Nothing here sleeps or polls: a test waits for an
//! event of the server, or for the stats themselves (`wait_web_seed_stats` looks again after every
//! change, it does not poll).

#[allow(dead_code)]
mod common;
#[allow(dead_code)]
mod web_seed_support;

use std::{num::NonZeroU32, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, completed};
use librqbit::{
    AddTorrent, AddTorrentOptions, ManagedTorrent, Session, SessionOptions, WebSeedDisabledReason,
    WebSeedFailureKind, WebSeedOptions, WebSeedState, WebSeedStats, limits::LimitsConfig,
};
use librqbit_core::info_hash::TorrentVersion;
use librqbit_protocol_test_support::{
    content::deterministic_bytes,
    fixtures::{MultiFileTorrentFixture, TorrentFixture},
    web_seed::{WebSeedFault, WebSeedServer},
};
use tempfile::TempDir;
use tokio::time::timeout;
use web_seed_support::{DataFile, Dataset, arrived, build, settled};

const PIECE_LENGTH: usize = 16384;
const PIECES: usize = 4;
/// A wait that no test outlasts: a test that ends in `BackingOff` must find it still there.
const LONG: Duration = Duration::from_secs(600);
const SHORT: Duration = Duration::from_millis(20);

struct Run {
    session: Arc<Session>,
    root: TempDir,
    handle: Arc<ManagedTorrent>,
}

/// Adds the torrent to a session of its own (no tracker, DHT or peers) with `urls` as its web
/// seeds, in this order.
async fn start(
    torrent: AddTorrent<'static>,
    urls: Vec<String>,
    web_seed: WebSeedOptions,
    allow_local_web_seeds: bool,
    paused: bool,
) -> Result<Run> {
    let options = SessionOptions {
        allow_local_web_seeds,
        web_seed,
        ..Default::default()
    };
    return start_with(torrent, urls, options, paused).await;
}

/// Like [`start`], with the session's options as given (but for no tracker, DHT or peers).
async fn start_with(
    torrent: AddTorrent<'static>,
    urls: Vec<String>,
    options: SessionOptions,
    paused: bool,
) -> Result<Run> {
    let root = TempDir::new()?;
    let session = Session::new_with_opts(
        root.path().to_owned(),
        SessionOptions {
            dht: None,
            persistence: None,
            listen: None,
            disable_trackers: true,
            disable_local_service_discovery: true,
            ..options
        },
    )
    .await?;
    let handle = session
        .add_torrent(
            torrent,
            Some(AddTorrentOptions {
                disable_trackers: true,
                web_seeds: Some(urls),
                paused,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("the torrent was not added")?;
    return Ok(Run {
        session,
        root,
        handle,
    });
}

/// The usual: one torrent of `PIECES` pieces, one server that has it. `prepare` is given the
/// server before the torrent is added, so that a fault or a hold is there for its first request
/// (what it returns, a hold for example, is handed back).
async fn simple<T>(
    options: WebSeedOptions,
    prepare: impl FnOnce(&WebSeedServer) -> T,
) -> Result<(Run, WebSeedServer, TorrentFixture, T)> {
    let fixture =
        TorrentFixture::single_file("stats.bin", 91, PIECES * PIECE_LENGTH, PIECE_LENGTH)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let prepared = prepare(&server);
    let run = start(
        AddTorrent::from_bytes(fixture.metainfo.clone()),
        vec![server.base_url(&[])],
        options,
        true,
        false,
    )
    .await?;
    return Ok((run, server, fixture, prepared));
}

/// Waits until `done` says yes about the stats of the torrent's web seeds, and returns them.
async fn wait(
    handle: &ManagedTorrent,
    done: impl FnMut(&[WebSeedStats]) -> bool,
) -> Result<Vec<WebSeedStats>> {
    return timeout(DEADLINE, handle.wait_web_seed_stats(done))
        .await
        .with_context(|| {
            format!(
                "the stats never were as waited for: {:#?}",
                handle.web_seed_stats()
            )
        });
}

/// The stats of the one web seed that the torrent has.
fn only(stats: Vec<WebSeedStats>) -> Result<WebSeedStats> {
    ensure!(stats.len() == 1, "{} web seeds: {stats:#?}", stats.len());
    return Ok(stats.into_iter().next().unwrap());
}

fn kinds(stats: &WebSeedStats) -> Vec<(WebSeedFailureKind, u64)> {
    return stats
        .failures
        .by_kind
        .iter()
        .map(|(kind, count)| (*kind, *count))
        .collect();
}

fn disabled(stats: &[WebSeedStats]) -> bool {
    return matches!(stats[0].state, WebSeedState::Disabled { .. });
}

// -------------------------------------------------------------------------------------------
// States
// -------------------------------------------------------------------------------------------

/// A torrent that is not started has its web seed listed, with nothing done; started, the web
/// seed is `Fetching` the piece that its request is for while the answer is held, and `Idle`
/// again when the torrent is done, with the counts of what it did.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_is_idle_then_fetching_while_an_answer_is_held_then_idle() -> Result<()> {
    let fixture = TorrentFixture::single_file("idle.bin", 92, PIECES * PIECE_LENGTH, PIECE_LENGTH)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let url = server.base_url(&[]);
    let run = start(
        AddTorrent::from_bytes(fixture.metainfo.clone()),
        vec![url.clone()],
        WebSeedOptions::default(),
        true,
        true,
    )
    .await?;

    // Not started: no task yet, the entry is there.
    ensure!(run.handle.live().is_none());
    let stats = only(run.handle.web_seed_stats())?;
    ensure!(stats.url == url, "{}", stats.url);
    ensure!(stats.state == WebSeedState::Idle);
    ensure!(
        (
            stats.requests,
            stats.fetched_bytes,
            stats.pieces_ok,
            stats.strikes
        ) == (0, 0, 0, 0)
    );
    ensure!(stats.failures.total == 0 && stats.failures.by_kind.is_empty());
    ensure!(stats.last_error.is_none());

    let hold = server.hold_responses();
    run.session.unpause(&run.handle).await?;
    arrived(&server, 1).await?;
    // The request is at the server: the status was set before it was sent.
    let stats = only(run.handle.web_seed_stats())?;
    let WebSeedState::Fetching { piece } = stats.state else {
        anyhow::bail!("not fetching: {stats:#?}");
    };
    ensure!((piece as usize) < PIECES, "piece {piece}");
    ensure!(stats.requests == 1 && stats.fetched_bytes == 0 && stats.pieces_ok == 0);
    // The same through the live stats.
    let live = run.handle.stats().live.context("not live")?;
    ensure!(live.web_seeds == run.handle.web_seed_stats());

    hold.release();
    completed(&run.handle).await?;
    let stats = only(
        wait(&run.handle, |stats| {
            stats[0].pieces_ok == PIECES as u64 && stats[0].state == WebSeedState::Idle
        })
        .await?,
    )?;
    ensure!(stats.requests == PIECES as u64, "{stats:#?}");
    ensure!(stats.fetched_bytes == (PIECES * PIECE_LENGTH) as u64);
    ensure!(stats.failures.total == 0 && stats.strikes == 0 && stats.last_error.is_none());
    fixture.verify(&std::fs::read(run.root.path().join(&fixture.name))?)?;
    return Ok(());
}

/// The counts are the server's own: one request per piece, and the bytes that it wrote.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_counters_are_the_requests_and_bytes_that_the_server_saw_and_stay_after_completion()
-> Result<()> {
    let (run, server, _fixture, ()) = simple(WebSeedOptions::default(), |_| ()).await?;
    completed(&run.handle).await?;
    let done = |stats: &[WebSeedStats]| {
        stats[0].pieces_ok == PIECES as u64 && stats[0].state == WebSeedState::Idle
    };
    let stats = only(wait(&run.handle, done).await?)?;
    let requests = settled(&server).await?;
    let sent: u64 = requests.iter().map(|request| request.bytes_sent).sum();
    ensure!(stats.requests == requests.len() as u64, "{stats:#?}");
    ensure!(stats.fetched_bytes == sent, "{stats:#?} / {sent}");
    // The torrent's own counter says the same.
    let live = run.handle.stats().live.context("not live")?;
    ensure!(live.snapshot.fetched_bytes == stats.fetched_bytes);
    ensure!(live.web_seeds == vec![stats.clone()]);

    // Still there, and unchanged, once the torrent has been seeding and is paused.
    run.session.pause(&run.handle).await?;
    ensure!(run.handle.live().is_none());
    ensure!(only(run.handle.web_seed_stats())? == stats);
    return Ok(());
}

/// A 5xx is a failure that may go away: the web seed waits, and the state says for how long and
/// why. With waits of 20 ms it recovers and the torrent completes, the failure stays counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_error_is_a_wait_with_its_reason_and_the_web_seed_recovers() -> Result<()> {
    // First: a wait that is not over while the test looks at it.
    let long = WebSeedOptions {
        first_backoff: LONG,
        max_backoff: LONG,
        ..Default::default()
    };
    let (run, server, _fixture, ()) = simple(long, |server| {
        server.fail_next(1, WebSeedFault::ServerError);
    })
    .await?;
    let stats = only(
        wait(&run.handle, |stats| {
            matches!(stats[0].state, WebSeedState::BackingOff { .. })
        })
        .await?,
    )?;
    let WebSeedState::BackingOff {
        retry_in_ms,
        reason,
    } = stats.state
    else {
        anyhow::bail!("{stats:#?}");
    };
    ensure!(reason == WebSeedFailureKind::BadStatus);
    ensure!(
        retry_in_ms > 0 && retry_in_ms <= LONG.as_millis() as u64,
        "{retry_in_ms}"
    );
    ensure!(kinds(&stats) == [(WebSeedFailureKind::BadStatus, 1)]);
    ensure!(stats.failures.total == 1);
    ensure!(stats.requests == 1 && server.request_count() == 1);
    ensure!(
        stats
            .last_error
            .as_deref()
            .is_some_and(|error| error.contains("500")),
        "{:?}",
        stats.last_error
    );
    drop(run);

    // Then: with short waits it goes on.
    let short = WebSeedOptions {
        first_backoff: SHORT,
        max_backoff: SHORT,
        ..Default::default()
    };
    let (run, server, _fixture, ()) = simple(short, |server| {
        server.fail_next(2, WebSeedFault::ServerError);
    })
    .await?;
    completed(&run.handle).await?;
    let stats = only(
        wait(&run.handle, |stats| {
            stats[0].pieces_ok == PIECES as u64 && stats[0].state == WebSeedState::Idle
        })
        .await?,
    )?;
    ensure!(
        kinds(&stats) == [(WebSeedFailureKind::BadStatus, 2)],
        "{stats:#?}"
    );
    let requests = settled(&server).await?;
    ensure!(requests.len() == PIECES + 2);
    ensure!(stats.requests == (PIECES + 2) as u64, "{stats:#?}");
    // The error is the latest failure, and stays.
    ensure!(stats.last_error.is_some());
    return Ok(());
}

/// A server that says nothing for longer than the timeout is a wait of the kind `timeout`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_does_not_answer_is_a_timeout_wait() -> Result<()> {
    let options = WebSeedOptions {
        first_byte_timeout: SHORT,
        first_backoff: LONG,
        max_backoff: LONG,
        ..Default::default()
    };
    let (run, _server, _fixture, _hold) = simple(options, |server| server.hold_responses()).await?;
    let stats = only(
        wait(&run.handle, |stats| {
            matches!(stats[0].state, WebSeedState::BackingOff { .. })
        })
        .await?,
    )?;
    ensure!(
        matches!(
            stats.state,
            WebSeedState::BackingOff {
                reason: WebSeedFailureKind::Timeout,
                ..
            }
        ),
        "{stats:#?}"
    );
    ensure!(kinds(&stats) == [(WebSeedFailureKind::Timeout, 1)]);
    ensure!(stats.requests == 1);
    return Ok(());
}

/// A body that breaks off is a failure of the request, not a verdict on the server: a wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_that_breaks_off_is_a_wait_for_a_request_failure() -> Result<()> {
    let options = WebSeedOptions {
        first_backoff: LONG,
        max_backoff: LONG,
        ..Default::default()
    };
    let (run, server, _fixture, ()) = simple(options, |server| {
        server.fail_next(1, WebSeedFault::Truncate);
    })
    .await?;
    let stats = only(
        wait(&run.handle, |stats| {
            matches!(stats[0].state, WebSeedState::BackingOff { .. })
        })
        .await?,
    )?;
    ensure!(
        matches!(
            stats.state,
            WebSeedState::BackingOff {
                reason: WebSeedFailureKind::Request,
                ..
            }
        ),
        "{stats:#?}"
    );
    ensure!(kinds(&stats) == [(WebSeedFailureKind::Request, 1)]);
    ensure!(stats.requests == 1 && server.request_count() == 1);
    // Half of the chunk came: bytes count when a whole chunk is accepted for writing, so nothing.
    ensure!(
        stats.fetched_bytes == 0 && stats.pieces_ok == 0,
        "{stats:#?}"
    );
    return Ok(());
}

/// A download limit that is lower than a chunk can never be waited for: the web seed backs off
/// with that reason, and the server is not blamed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_download_limit_below_a_chunk_is_a_wait_with_its_own_reason() -> Result<()> {
    let fixture = TorrentFixture::single_file("limit.bin", 98, PIECE_LENGTH, PIECE_LENGTH)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let run = start_with(
        AddTorrent::from_bytes(fixture.metainfo.clone()),
        vec![server.base_url(&[])],
        SessionOptions {
            allow_local_web_seeds: true,
            web_seed: WebSeedOptions {
                first_backoff: LONG,
                max_backoff: LONG,
                ..Default::default()
            },
            ratelimits: LimitsConfig {
                download_bps: NonZeroU32::new(1000),
                ..Default::default()
            },
            ..Default::default()
        },
        false,
    )
    .await?;
    let stats = only(
        wait(&run.handle, |stats| {
            matches!(stats[0].state, WebSeedState::BackingOff { .. })
        })
        .await?,
    )?;
    ensure!(
        matches!(
            stats.state,
            WebSeedState::BackingOff {
                reason: WebSeedFailureKind::DownloadLimits,
                ..
            }
        ),
        "{stats:#?}"
    );
    ensure!(kinds(&stats) == [(WebSeedFailureKind::DownloadLimits, 1)]);
    ensure!(stats.fetched_bytes == 0 && stats.pieces_ok == 0);
    ensure!(stats.last_error.is_some());
    return Ok(());
}

/// What a server does that makes it useless for good: the state says that it is disabled and
/// why, and the web seed keeps its entry.
async fn is_disabled_by(
    fault: WebSeedFault,
    reason: WebSeedDisabledReason,
    kind: WebSeedFailureKind,
    message: &str,
) -> Result<()> {
    let (run, server, _fixture, ()) = simple(WebSeedOptions::default(), |server| {
        server.set_fault(fault.clone());
    })
    .await?;
    let stats = only(wait(&run.handle, disabled).await?)?;
    ensure!(
        stats.state == WebSeedState::Disabled { reason },
        "{stats:#?}"
    );
    ensure!(kinds(&stats) == [(kind, 1)], "{stats:#?}");
    ensure!(stats.failures.total == 1);
    ensure!(
        stats.requests == 1,
        "{fault:?}: {} requests",
        stats.requests
    );
    ensure!(server.request_count() == 1);
    ensure!(
        (stats.fetched_bytes, stats.pieces_ok, stats.strikes) == (0, 0, 0),
        "{stats:#?}"
    );
    ensure!(
        stats
            .last_error
            .as_deref()
            .is_some_and(|error| error.contains(message)),
        "{fault:?}: {:?}",
        stats.last_error
    );
    // It is not asked again, and its entry stays.
    ensure!(!run.handle.stats().finished);
    ensure!(only(run.handle.web_seed_stats())?.state == stats.state);
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_ignores_ranges_is_disabled() -> Result<()> {
    return is_disabled_by(
        WebSeedFault::IgnoreRange,
        WebSeedDisabledReason::RangeIgnored,
        WebSeedFailureKind::RangeIgnored,
        "ignored the range",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_denies_access_is_disabled() -> Result<()> {
    return is_disabled_by(
        WebSeedFault::Forbidden,
        WebSeedDisabledReason::Denied,
        WebSeedFailureKind::Denied,
        "403",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_encodes_its_answers_is_disabled() -> Result<()> {
    return is_disabled_by(
        WebSeedFault::ContentEncoding("gzip".to_owned()),
        WebSeedDisabledReason::Encoded,
        WebSeedFailureKind::Encoded,
        "gzip",
    )
    .await;
}

/// A server that has none of the files is disabled as well, but the web seed was not dropped by
/// a verdict on the server: it has nothing left to ask for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_does_not_have_the_file_is_disabled_for_want_of_files() -> Result<()> {
    return is_disabled_by(
        WebSeedFault::NotFound,
        WebSeedDisabledReason::NoFiles,
        WebSeedFailureKind::NotFound,
        "404",
    )
    .await;
}

/// A server that lacks one of two files is not disabled: the other file is still fetched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_lacks_one_file_of_two_is_not_disabled() -> Result<()> {
    let fixture = MultiFileTorrentFixture::new("two", 97, &[2, 2], PIECE_LENGTH)?;
    let server = WebSeedServer::multi_file(&fixture, &[]).await?;
    server.set_path_fault(&["two", "file-1.bin"], WebSeedFault::NotFound);
    let run = start(
        AddTorrent::from_bytes(fixture.metainfo.clone()),
        vec![server.base_url(&[])],
        WebSeedOptions::default(),
        true,
        false,
    )
    .await?;
    // The first file's two pieces came, and the second file was found missing.
    let stats = only(
        wait(&run.handle, |stats| {
            stats[0].pieces_ok == 2
                && stats[0].failures.total == 1
                && stats[0].state == WebSeedState::Idle
        })
        .await?,
    )?;
    ensure!(
        kinds(&stats) == [(WebSeedFailureKind::NotFound, 1)],
        "{stats:#?}"
    );
    ensure!(
        stats.fetched_bytes == (2 * PIECE_LENGTH) as u64,
        "{stats:#?}"
    );
    return Ok(());
}

/// By default a web seed on loopback is not allowed: its entry is there, disabled by the address
/// policy with the reason in the message, and nothing was sent to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_that_the_address_policy_refuses_is_listed_as_disabled_with_no_request()
-> Result<()> {
    let fixture =
        TorrentFixture::single_file("blocked.bin", 93, PIECES * PIECE_LENGTH, PIECE_LENGTH)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let run = start(
        AddTorrent::from_bytes(fixture.metainfo.clone()),
        vec![server.base_url(&[])],
        WebSeedOptions::default(),
        false,
        false,
    )
    .await?;
    let stats = only(wait(&run.handle, disabled).await?)?;
    ensure!(
        stats.state
            == WebSeedState::Disabled {
                reason: WebSeedDisabledReason::AddressPolicy
            },
        "{stats:#?}"
    );
    ensure!(stats.requests == 0, "{stats:#?}");
    ensure!(server.request_count() == 0);
    ensure!(kinds(&stats) == [(WebSeedFailureKind::AddressPolicy, 1)]);
    ensure!(
        stats
            .last_error
            .as_deref()
            .is_some_and(|error| error.contains("loopback")),
        "{:?}",
        stats.last_error
    );
    ensure!(stats.url == server.base_url(&[]));
    return Ok(());
}

/// Pieces that fail their check are strikes; the last one bans the web seed, and the state says
/// how many.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_that_sends_wrong_bytes_is_banned_after_its_strikes() -> Result<()> {
    let options = WebSeedOptions {
        max_strikes: 2,
        ..Default::default()
    };
    let (run, server, _fixture, ()) = simple(options, |server| {
        server.set_fault(WebSeedFault::WrongBytes);
    })
    .await?;
    let stats = only(
        wait(&run.handle, |stats| {
            matches!(stats[0].state, WebSeedState::Banned { .. })
        })
        .await?,
    )?;
    ensure!(
        stats.state == WebSeedState::Banned { strikes: 2 },
        "{stats:#?}"
    );
    ensure!(stats.strikes == 2);
    ensure!(kinds(&stats) == [(WebSeedFailureKind::CorruptPiece, 2)]);
    ensure!(stats.requests == 2 && server.request_count() == 2);
    ensure!(stats.pieces_ok == 0);
    // The bytes were taken and written before the check found them wrong.
    ensure!(
        stats.fetched_bytes == (2 * PIECE_LENGTH) as u64,
        "{stats:#?}"
    );
    ensure!(
        stats
            .last_error
            .as_deref()
            .is_some_and(|error| error.contains("failed its check")),
        "{:?}",
        stats.last_error
    );
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Several web seeds, pause, folders
// -------------------------------------------------------------------------------------------

/// Two web seeds have stats of their own, in the order of the torrent's list: one is useless
/// and disabled, the other gives everything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_web_seeds_have_independent_stats_in_list_order() -> Result<()> {
    let fixture = TorrentFixture::single_file("two.bin", 94, 6 * PIECE_LENGTH, PIECE_LENGTH)?;
    let denying = WebSeedServer::single_file(&fixture, &["denying"]).await?;
    let good = WebSeedServer::single_file(&fixture, &["good"]).await?;
    denying.set_fault(WebSeedFault::Forbidden);
    let urls = vec![denying.base_url(&["denying"]), good.base_url(&["good"])];
    // The good one waits until the other has been asked: the torrent can't be done before.
    let hold = good.hold_responses();
    let run = start(
        AddTorrent::from_bytes(fixture.metainfo.clone()),
        urls.clone(),
        WebSeedOptions::default(),
        true,
        false,
    )
    .await?;
    arrived(&denying, 1).await?;
    hold.release();
    completed(&run.handle).await?;
    let stats = wait(&run.handle, |stats| {
        stats.len() == 2
            && disabled(stats)
            && stats[1].state == WebSeedState::Idle
            && stats[0].pieces_ok + stats[1].pieces_ok == 6
    })
    .await?;
    ensure!(
        stats.iter().map(|s| s.url.clone()).collect::<Vec<_>>() == urls,
        "{stats:#?}"
    );
    ensure!(
        run.handle
            .shared()
            .web_seeds
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            == urls
    );
    // The one that denies: asked once, never gave a byte.
    ensure!(
        stats[0].state
            == WebSeedState::Disabled {
                reason: WebSeedDisabledReason::Denied
            }
    );
    ensure!(stats[0].requests == 1 && denying.request_count() == 1);
    ensure!((stats[0].fetched_bytes, stats[0].pieces_ok) == (0, 0));
    ensure!(kinds(&stats[0]) == [(WebSeedFailureKind::Denied, 1)]);
    // The good one gave the whole torrent, and had no failure.
    let sent: u64 = settled(&good)
        .await?
        .iter()
        .map(|request| request.bytes_sent)
        .sum();
    ensure!(stats[1].requests == good.request_count() as u64);
    ensure!(stats[1].fetched_bytes == sent && sent == (6 * PIECE_LENGTH) as u64);
    ensure!(stats[1].pieces_ok == 6);
    ensure!(stats[1].failures.total == 0 && stats[1].last_error.is_none());
    return Ok(());
}

/// Pausing with a request in flight puts a web seed that was fetching back to idle (there is no
/// task), with the counts kept; a web seed that was disabled stays disabled in the stats until
/// the torrent is started again, which gives it another chance, and the counts go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pausing_keeps_the_stats_and_starting_again_gives_a_disabled_web_seed_another_chance()
-> Result<()> {
    let (run, server, fixture, ()) = simple(WebSeedOptions::default(), |server| {
        server.set_fault(WebSeedFault::Forbidden);
    })
    .await?;
    wait(&run.handle, disabled).await?;
    ensure!(server.request_count() == 1);

    run.session.pause(&run.handle).await?;
    ensure!(run.handle.live().is_none());
    let stats = only(run.handle.web_seed_stats())?;
    ensure!(
        stats.state
            == WebSeedState::Disabled {
                reason: WebSeedDisabledReason::Denied
            },
        "{stats:#?}"
    );

    // Started again with a server that now works, and holds its first answer.
    server.clear_faults();
    let hold = server.hold_responses();
    run.session.unpause(&run.handle).await?;
    arrived(&server, 2).await?;
    let stats = only(run.handle.web_seed_stats())?;
    ensure!(
        matches!(stats.state, WebSeedState::Fetching { .. }),
        "{stats:#?}"
    );
    ensure!(stats.requests == 2, "{stats:#?}");

    // Paused with the request in flight: no task, so not fetching.
    run.session.pause(&run.handle).await?;
    ensure!(run.handle.live().is_none());
    let stats = only(wait(&run.handle, |stats| stats[0].state == WebSeedState::Idle).await?)?;
    ensure!(
        stats.requests == 2 && stats.failures.total == 1,
        "{stats:#?}"
    );
    drop(hold);

    // And once more, to the end: the counts of the earlier runs are in it.
    run.session.unpause(&run.handle).await?;
    completed(&run.handle).await?;
    let stats = only(
        wait(&run.handle, |stats| {
            stats[0].pieces_ok == PIECES as u64 && stats[0].state == WebSeedState::Idle
        })
        .await?,
    )?;
    ensure!(
        kinds(&stats) == [(WebSeedFailureKind::Denied, 1)],
        "{stats:#?}"
    );
    ensure!(stats.requests >= (PIECES + 2) as u64, "{stats:#?}");
    let requests = settled(&server).await?;
    ensure!(stats.requests == requests.len() as u64, "{stats:#?}");
    fixture.verify(&std::fs::read(run.root.path().join(&fixture.name))?)?;
    return Ok(());
}

fn folder_dataset() -> Dataset {
    return Dataset::folder(
        "stats-layout",
        vec![
            DataFile::new(&["small.bin"], deterministic_bytes(1, 1000)),
            DataFile::new(
                &["many", "pieces.bin"],
                deterministic_bytes(3, 3 * PIECE_LENGTH + 123),
            ),
            DataFile::new(&["tail.bin"], deterministic_bytes(5, 5)),
        ],
    );
}

/// Padding is zeros that the torrent makes up: the bytes of the stats are the server's own
/// count, which has none of it, and every piece is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bytes_of_a_v2_folder_do_not_include_its_padding() -> Result<()> {
    let dataset = folder_dataset();
    let built = build(&dataset, TorrentVersion::V2, PIECE_LENGTH as u32).await?;
    let server = dataset.server(&[]).await?;
    let run = start(
        AddTorrent::from_bytes(built.torrent.clone()),
        vec![server.base_url(&[])],
        WebSeedOptions::default(),
        true,
        false,
    )
    .await?;
    completed(&run.handle).await?;
    let pieces = u64::from(run.handle.with_metadata(|m| m.lengths.total_pieces())?);
    let stats = only(
        wait(&run.handle, |stats| {
            stats[0].pieces_ok == pieces && stats[0].state == WebSeedState::Idle
        })
        .await?,
    )?;
    let requests = settled(&server).await?;
    let sent: u64 = requests.iter().map(|request| request.bytes_sent).sum();
    ensure!(sent == dataset.total_len() as u64, "{sent}");
    ensure!(stats.fetched_bytes == sent, "{stats:#?}");
    ensure!(stats.requests == requests.len() as u64, "{stats:#?}");
    ensure!(stats.failures.total == 0);
    dataset.verify(run.root.path())?;
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// HTTP API
// -------------------------------------------------------------------------------------------

#[cfg(feature = "http-api")]
mod http_api {
    use std::net::SocketAddr;

    use anyhow::{Context, Result, ensure};
    use librqbit::{
        api::Api,
        http_api::{HttpApi, HttpApiOptions},
    };
    use librqbit_dualstack_sockets::TcpListener;
    use serde_json::{Value, json};

    use super::*;

    struct Served {
        addr: SocketAddr,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for Served {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn serve(session: &Arc<Session>) -> Result<Served> {
        let api = Api::new(
            session.clone(),
            None,
            #[cfg(feature = "tracing-subscriber-utils")]
            None,
        );
        let http_api = HttpApi::new(api, Some(HttpApiOptions::default()));
        let listener = TcpListener::bind_tcp("127.0.0.1:0".parse()?, Default::default())
            .context("bind the HTTP API listener")?;
        let addr = listener.bind_addr();
        let task = tokio::spawn(async move {
            let _ = http_api.make_http_api_and_run(listener, None).await;
        });
        return Ok(Served { addr, task });
    }

    async fn stats_json(served: &Served, handle: &ManagedTorrent) -> Result<Value> {
        return Ok(reqwest::get(format!(
            "http://{}/torrents/{}/stats/v1",
            served.addr,
            handle.id()
        ))
        .await?
        .error_for_status()?
        .json()
        .await?);
    }

    /// The JSON of the stats of a torrent with two web seeds, written out in full: one that
    /// denies access, one that gives the torrent. A torrent without web seeds has no such field.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_stats_of_a_torrent_with_two_web_seeds_are_in_the_json() -> Result<()> {
        let fixture = TorrentFixture::single_file("api.bin", 95, 3 * PIECE_LENGTH, PIECE_LENGTH)?;
        let denying = WebSeedServer::single_file(&fixture, &["denying"]).await?;
        let good = WebSeedServer::single_file(&fixture, &["good"]).await?;
        denying.set_fault(WebSeedFault::Forbidden);
        let urls = vec![denying.base_url(&["denying"]), good.base_url(&["good"])];
        // The good one waits until the other has been asked: the torrent can't be done before.
        let hold = good.hold_responses();
        let run = start(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            urls.clone(),
            WebSeedOptions::default(),
            true,
            false,
        )
        .await?;
        let plain = start(
            AddTorrent::from_bytes(
                TorrentFixture::single_file("plain.bin", 96, PIECE_LENGTH, PIECE_LENGTH)?.metainfo,
            ),
            Vec::new(),
            WebSeedOptions::default(),
            true,
            false,
        )
        .await?;
        let served = serve(&run.session)?;
        let served_plain = serve(&plain.session)?;

        arrived(&denying, 1).await?;
        hold.release();
        completed(&run.handle).await?;
        wait(&run.handle, |stats| {
            disabled(stats) && stats[1].pieces_ok == 3 && stats[1].state == WebSeedState::Idle
        })
        .await?;
        let requests = settled(&good).await?;
        ensure!(requests.len() == 3);
        let json = stats_json(&served, &run.handle).await?;
        ensure!(
            json["live"]["web_seeds"]
                == json!([
                    {
                        "url": urls[0],
                        "state": {"type": "disabled", "reason": "denied"},
                        "requests": 1,
                        "fetched_bytes": 0,
                        "pieces_ok": 0,
                        "failures": {"total": 1, "by_kind": {"denied": 1}},
                        "strikes": 0,
                        "last_error": "access denied: HTTP 403 Forbidden",
                    },
                    {
                        "url": urls[1],
                        "state": {"type": "idle"},
                        "requests": 3,
                        "fetched_bytes": 3 * PIECE_LENGTH,
                        "pieces_ok": 3,
                        "failures": {"total": 0, "by_kind": {}},
                        "strikes": 0,
                        "last_error": null,
                    }
                ]),
            "{:#}",
            json["live"]
        );
        // What was in the stats is still there.
        ensure!(json["finished"] == true && json["live"]["snapshot"].is_object());

        // No peers, so it never completes: it is live, and has no web seed.
        timeout(DEADLINE, plain.handle.wait_until_initialized()).await??;
        let json = stats_json(&served_plain, &plain.handle).await?;
        ensure!(json["live"].is_object());
        ensure!(
            json["live"].get("web_seeds").is_none(),
            "{:#}",
            json["live"]
        );
        return Ok(());
    }
}
