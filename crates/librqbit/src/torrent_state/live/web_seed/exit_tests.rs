#![allow(clippy::needless_return)]

//! What a web seed task leaves behind when it ends, and what it says about why.
//!
//! The task under test is started by the test (`run_web_seed`), on a torrent that has no web
//! seeds of its own, so that it is the only one and the test sees when it ends.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use librqbit_core::lengths::ValidPieceIndex;
use librqbit_protocol_test_support::{
    fixtures::TorrentFixture,
    web_seed::{WebSeedFault, WebSeedServer},
};
use tempfile::TempDir;
use tokio::time::timeout;

use super::{FetchError, WebSeedExit, web_seed_address};
use crate::{
    AddTorrent, AddTorrentOptions, ManagedTorrent, Session, SessionOptions, WebSeedOptions,
    piece_tracker::{AcquireRequest, AcquireResult},
    torrent_state::live::{TorrentStateLive, TorrentStateLocked},
    web_seed_status::{WebSeedDisabledReason, WebSeedState, WebSeedStats, WebSeedStatus},
};

const DEADLINE: Duration = Duration::from_secs(30);
const PIECE: usize = 16384;

struct Setup {
    _dir: TempDir,
    _session: Arc<Session>,
    _handle: Arc<ManagedTorrent>,
    live: Arc<TorrentStateLive>,
    server: WebSeedServer,
}

/// A torrent of 4 pieces that has no web seeds, and a server that has its file.
async fn setup(options: WebSeedOptions) -> Result<Setup> {
    return setup_with_policy(options, true).await;
}

/// Like [`setup`]; `allow_local_web_seeds` is the session's option (the server is on loopback).
async fn setup_with_policy(options: WebSeedOptions, allow_local_web_seeds: bool) -> Result<Setup> {
    let fixture = TorrentFixture::single_file("exits.bin", 61, 4 * PIECE, PIECE)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let dir = TempDir::new()?;
    let session = Session::new_with_opts(
        dir.path().to_owned(),
        SessionOptions {
            dht: None,
            persistence: None,
            listen: None,
            disable_trackers: true,
            disable_local_service_discovery: true,
            allow_local_web_seeds,
            web_seed: options,
            ..Default::default()
        },
    )
    .await?;
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                disable_trackers: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("the torrent was not added")?;
    let live = handle
        .live_wait_initializing(DEADLINE)
        .await
        .context("the torrent did not become live")?;
    return Ok(Setup {
        _dir: dir,
        _session: session,
        _handle: handle,
        live,
        server,
    });
}

/// Runs the task of a web seed at `url` (index 0, a status of its own) until it ends.
async fn run(setup: &Setup, url: &str) -> Result<(WebSeedExit, WebSeedStats)> {
    let url: url::Url = url.parse()?;
    let status = WebSeedStatus::new(0, &url);
    let exit = timeout(DEADLINE, setup.live.run_web_seed(url, 0, status.clone())).await??;
    return Ok((exit, status.snapshot()));
}

fn pieces(live: &TorrentStateLive) -> Vec<ValidPieceIndex> {
    return (0..4)
        .map(|piece| live.lengths.validate_piece_index(piece).unwrap())
        .collect();
}

/// How many pieces the made-up address has reserved.
fn reserved_by(live: &TorrentStateLive, addr: SocketAddr) -> Result<usize> {
    let guard = live.lock_read("test: reserved_by");
    let tracker = guard.get_pieces()?;
    return Ok(pieces(live)
        .into_iter()
        .filter(|piece| {
            tracker
                .get_inflight(*piece)
                .is_some_and(|inflight| inflight.peer == addr)
        })
        .count());
}

/// Someone else asks for a piece, as a peer does: gets one if there is one that nobody has.
fn another_peer_reserves_a_piece(live: &TorrentStateLive) -> Result<ValidPieceIndex> {
    let mut guard = live.lock_write("test: another peer");
    let TorrentStateLocked {
        pieces,
        file_priorities,
        ..
    } = &mut **guard;
    let result = pieces
        .as_mut()
        .context("no piece tracker")?
        .acquire_piece(AcquireRequest {
            peer: "127.0.0.9:6881".parse()?,
            peer_avg_time: None,
            priority_pieces: std::iter::empty(),
            file_priorities,
            file_infos: &live.metadata.file_infos,
            peer_has_piece: |_| true,
            can_steal: |_| false,
        });
    match result {
        AcquireResult::Reserved(piece) => return Ok(piece),
        other => anyhow::bail!("no piece was reserved: {other:?}"),
    }
}

/// The task is cancelled (as it is when the torrent is stopped) while it waits for the answer
/// to a piece: the piece is given back at once, not held for a task that is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_web_seed_gives_back_the_piece_it_was_getting() -> Result<()> {
    return cancelled_while_waiting(
        WebSeedOptions {
            max_batch_bytes: 0,
            ..Default::default()
        },
        1,
    )
    .await;
}

/// The same with a batch: the one request is for all four pieces of the file, they are all
/// reserved while it is waited for, and all are given back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_web_seed_gives_back_every_piece_of_its_batch() -> Result<()> {
    return cancelled_while_waiting(WebSeedOptions::default(), 4).await;
}

async fn cancelled_while_waiting(options: WebSeedOptions, reserved: usize) -> Result<()> {
    let setup = setup(options).await?;
    let hold = setup.server.hold_responses();
    let url: url::Url = setup.server.base_url(&[]).parse()?;
    let addr = web_seed_address(0);

    let live = setup.live.clone();
    let status = WebSeedStatus::new(0, &url);
    let seen = status.clone();
    let task = tokio::spawn(async move { live.run_web_seed(url, 0, status).await });
    // The request is at the server, so the pieces are reserved and the task waits for the answer.
    timeout(DEADLINE, setup.server.wait_for_requests(1)).await??;
    ensure!(reserved_by(&setup.live, addr)? == reserved);
    ensure!(matches!(
        seen.snapshot().state,
        WebSeedState::Fetching { .. }
    ));

    task.abort();
    ensure!(task.await.unwrap_err().is_cancelled());
    // What the task was in the middle of is not left in the stats; what it did stays.
    let stats = seen.snapshot();
    ensure!(stats.state == WebSeedState::Idle, "{stats:?}");
    ensure!(stats.requests == 1, "{stats:?}");
    ensure!(
        reserved_by(&setup.live, addr)? == 0,
        "the cancelled task still has a piece reserved"
    );
    // And it can be had: the piece went back to the queue, not to nowhere.
    let mut got = Vec::new();
    for _ in 0..4 {
        got.push(another_peer_reserves_a_piece(&setup.live)?.get());
    }
    got.sort_unstable();
    ensure!(got == [0, 1, 2, 3], "{got:?}");
    drop(hold);
    return Ok(());
}

/// A server that has to be dropped: the task ends with the reason, as a value, and has nothing
/// reserved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_web_seed_says_why_and_has_nothing_reserved() -> Result<()> {
    let setup = setup(WebSeedOptions::default()).await?;
    setup.server.set_fault(WebSeedFault::IgnoreRange);
    let url = setup.server.base_url(&[]);

    let (exit, stats) = run(&setup, &url).await?;
    ensure!(
        matches!(exit, WebSeedExit::Dropped(FetchError::RangeIgnored)),
        "{exit:?}"
    );
    ensure!(exit.to_string().starts_with("not using web seed again"));
    // What the task made of it is what the stats say.
    ensure!(
        stats.state
            == WebSeedState::Disabled {
                reason: WebSeedDisabledReason::RangeIgnored
            },
        "{stats:?}"
    );
    ensure!(setup.server.request_count() == 1);
    ensure!(reserved_by(&setup.live, web_seed_address(0))? == 0);
    return Ok(());
}

/// A server whose pieces fail their check is banned after as many as the option says, and the
/// task says how many that was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_banned_web_seed_says_how_many_pieces_failed_and_has_nothing_reserved() -> Result<()> {
    let setup = setup(WebSeedOptions {
        max_strikes: 2,
        // A request for each piece: the strikes come with different requests (a batch has its
        // own test, see `batch_tests`).
        max_batch_bytes: 0,
        ..Default::default()
    })
    .await?;
    setup.server.set_fault(WebSeedFault::WrongBytes);
    let url = setup.server.base_url(&[]);

    let (exit, stats) = run(&setup, &url).await?;
    ensure!(
        matches!(exit, WebSeedExit::Banned { strikes: 2 }),
        "{exit:?}"
    );
    ensure!(
        stats.state == WebSeedState::Banned { strikes: 2 },
        "{stats:?}"
    );
    ensure!(
        exit.to_string()
            .contains("2 of its pieces failed their check")
    );
    ensure!(setup.server.request_count() == 2);
    ensure!(reserved_by(&setup.live, web_seed_address(0))? == 0);
    return Ok(());
}

/// The session does not allow web seeds on the local network (the default) and this one is on
/// loopback: the address policy refuses it before any request is made, for a reason that does
/// not change, so the task ends with that reason and has nothing reserved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_that_the_address_policy_refuses_is_dropped_for_good_without_a_request()
-> Result<()> {
    let setup = setup_with_policy(WebSeedOptions::default(), false).await?;
    let url = setup.server.base_url(&[]);

    let (exit, stats) = run(&setup, &url).await?;
    let WebSeedExit::Dropped(FetchError::Request(error)) = &exit else {
        anyhow::bail!("not dropped for the policy: {exit:?}");
    };
    ensure!(
        stats.state
            == WebSeedState::Disabled {
                reason: WebSeedDisabledReason::AddressPolicy
            },
        "{stats:?}"
    );
    ensure!(stats.requests == 0, "a refusal is not a request: {stats:?}");
    ensure!(error.is_permanent(), "{error:?}");
    ensure!(
        exit.to_string().contains("loopback"),
        "the reason is not in the message: {exit}"
    );
    ensure!(
        setup.server.request_count() == 0,
        "the refused server was asked"
    );
    ensure!(reserved_by(&setup.live, web_seed_address(0))? == 0);
    return Ok(());
}

/// What a subscriber of this thread wrote: every event of every level, with the fields of its
/// spans. The task under test is awaited by the test itself, so that its lines are on this thread.
struct Logged(Arc<std::sync::Mutex<Vec<u8>>>);

impl Logged {
    fn start() -> (Self, tracing::subscriber::DefaultGuard) {
        struct Writer(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                return Ok(bytes.len());
            }
            fn flush(&mut self) -> std::io::Result<()> {
                return Ok(());
            }
        }
        let buffer = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || Writer(writer.clone()))
            .finish();
        return (Self(buffer), tracing::subscriber::set_default(subscriber));
    }

    fn text(&self) -> String {
        return String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned();
    }
}

/// A web seed whose URL has a token in its query string, and that ends for each of the reasons
/// that the task says out loud (the server is useless, its pieces are wrong, the policy refuses
/// it): the line that says so, and the ones before it, name the URL without the token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_lines_a_web_seed_logs_when_it_ends_do_not_have_the_secret_of_its_url() -> Result<()> {
    const SECRET: &str = "SECRET-0badf00d";
    for (fault, allow_local, says) in [
        (Some(WebSeedFault::IgnoreRange), true, "ignored the range"),
        (Some(WebSeedFault::WrongBytes), true, "failed their check"),
        (None, false, "loopback"),
    ] {
        let setup = setup_with_policy(
            WebSeedOptions {
                max_strikes: 2,
                ..Default::default()
            },
            allow_local,
        )
        .await?;
        if let Some(fault) = fault {
            setup.server.set_fault(fault);
        }
        let url: url::Url = format!("{}?token={SECRET}", setup.server.base_url(&[])).parse()?;
        let status = WebSeedStatus::new(0, &url);
        let (logged, _guard) = Logged::start();
        timeout(
            DEADLINE,
            setup.live.clone().task_web_seed(url, 0, status.clone()),
        )
        .await??;
        let log = logged.text();
        // The lines are there, and name the web seed without its query.
        ensure!(
            log.contains(says) && log.contains("?[redacted]"),
            "{says}: {log}"
        );
        ensure!(
            !log.contains(SECRET),
            "{says}: a log line has the secret: {log}"
        );
        let stats = status.snapshot();
        ensure!(
            !serde_json::to_string(&stats)?.contains(SECRET),
            "{says}: {stats:?}"
        );
    }
    return Ok(());
}

/// A task that ends with an error that is not the server's (here: the torrent has no piece
/// tracker) says so in its stats: disabled for an internal error, with the message, and no
/// failure of the server is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_that_fails_for_a_reason_of_its_own_is_listed_as_an_internal_error() -> Result<()>
{
    let setup = setup(WebSeedOptions::default()).await?;
    // Stop the torrent's own web seeds (it has none) from being the ones that look.
    setup.live.lock_write("test: no pieces").pieces = None;
    let url: url::Url = setup.server.base_url(&[]).parse()?;
    let status = WebSeedStatus::new(0, &url);
    let result = timeout(DEADLINE, setup.live.run_web_seed(url, 0, status.clone())).await?;
    ensure!(result.is_err(), "{:?}", result.map(|exit| exit.to_string()));
    let stats = status.snapshot();
    ensure!(
        stats.state
            == WebSeedState::Disabled {
                reason: WebSeedDisabledReason::InternalError
            },
        "{stats:?}"
    );
    ensure!(stats.last_error.is_some(), "{stats:?}");
    ensure!(
        stats.failures.total == 0 && stats.requests == 0,
        "{stats:?}"
    );
    ensure!(setup.server.request_count() == 0);
    return Ok(());
}
