#![allow(clippy::needless_return)]

//! What a web seed does with a batch (several consecutive pieces got with one request) when the
//! pieces of it are taken from it by peers.
//!
//! As in `steal_tests`, a peer that steals is played by the test: it acquires the piece from the
//! piece tracker with an average time of zero (which may steal anything) and writes its chunks
//! with `write_to_disk`. The server's answers are held, so the web seed has reserved the whole
//! batch and waits at its first byte when the thief acts.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use librqbit_protocol_test_support::{fixtures::TorrentFixture, web_seed::WebSeedServer};
use tempfile::TempDir;
use tokio::time::timeout;

use super::steal_tests::{steal_piece, write_piece_as};
use crate::{
    AddTorrent, AddTorrentOptions, ManagedTorrent, Session, SessionOptions, WebSeedOptions,
    web_seed_status::{WebSeedState, WebSeedStats},
};

const DEADLINE: Duration = Duration::from_secs(30);
const PIECE: usize = 32768;
const PIECES: usize = 8;
const PIECE_COUNT: u32 = 8;

struct Setup {
    dir: TempDir,
    session: Arc<Session>,
    handle: Arc<ManagedTorrent>,
    fixture: TorrentFixture,
    server: WebSeedServer,
}

/// A torrent of 8 pieces, a server that holds its answers, and a session whose web seed has all
/// of the pieces in one batch, with the first request made (and held).
async fn setup() -> Result<(Setup, librqbit_protocol_test_support::web_seed::WebSeedHold)> {
    let fixture = TorrentFixture::single_file("batch.bin", 81, PIECES * PIECE, PIECE)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let hold = server.hold_responses();
    let dir = TempDir::new()?;
    let session = Session::new_with_opts(
        dir.path().to_owned(),
        SessionOptions {
            dht: None,
            persistence: None,
            listen: None,
            disable_trackers: true,
            disable_local_service_discovery: true,
            allow_local_web_seeds: true,
            web_seed: WebSeedOptions {
                max_batch_bytes: (PIECES * PIECE) as u64,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await?;
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                disable_trackers: true,
                web_seeds: Some(vec![server.base_url(&[])]),
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("the torrent was not added")?;
    timeout(DEADLINE, server.wait_for_requests(1)).await??;
    return Ok((
        Setup {
            dir,
            session,
            handle,
            fixture,
            server,
        },
        hold,
    ));
}

impl Setup {
    /// The web seed's stats when it is idle after `pieces_ok` pieces.
    async fn idle_with(&self, pieces_ok: u64) -> Result<WebSeedStats> {
        let stats = timeout(
            DEADLINE,
            self.handle.wait_web_seed_stats(|stats| {
                stats[0].pieces_ok == pieces_ok && stats[0].state == WebSeedState::Idle
            }),
        )
        .await
        .context("the web seed did not get idle")?;
        ensure!(stats.len() == 1, "{stats:?}");
        return stats.into_iter().next().context("no stats");
    }

    fn ensure_file_is_right(&self) -> Result<()> {
        self.fixture
            .verify(&std::fs::read(self.dir.path().join(&self.fixture.name))?)?;
        return Ok(());
    }
}

/// A piece in the middle of the batch is taken by a peer: the web seed reads its bytes and
/// throws them away, the pieces on both sides are accepted, and no byte of the piece that the
/// peer has is counted as the web seed's. The torrent is complete when the peer is done.
///
/// `thief_completes_first`: the peer has written the piece before the web seed gets to it, or
/// the web seed passes the piece first and the peer completes it after.
async fn a_piece_in_the_middle_is_stolen(thief_completes_first: bool) -> Result<()> {
    let (setup, hold) = setup().await?;
    let live = setup.handle.live().context("the torrent is not live")?;
    let piece = live.lengths.validate_piece_index(3).context("no piece 3")?;
    let thief: SocketAddr = "127.0.0.9:6881".parse()?;
    steal_piece(&live, thief, piece)?;
    if thief_completes_first {
        write_piece_as(&live, thief, piece, &setup.fixture.content)?;
        hold.release();
        timeout(DEADLINE, setup.handle.wait_until_completed()).await??;
    } else {
        hold.release();
        // The web seed went through the whole answer and left the piece that is not its own.
        let stats = setup.idle_with(PIECES as u64 - 1).await?;
        ensure!(
            !setup.handle.stats().finished,
            "the torrent is not complete yet"
        );
        ensure!(stats.requests == 1, "{stats:?}");
        write_piece_as(&live, thief, piece, &setup.fixture.content)?;
        timeout(DEADLINE, setup.handle.wait_until_completed()).await??;
    }
    setup.ensure_file_is_right()?;

    let stats = setup.idle_with(PIECES as u64 - 1).await?;
    ensure!(
        stats.fetched_bytes == ((PIECES - 1) * PIECE) as u64,
        "the piece of the peer was counted: {stats:?}"
    );
    ensure!(
        stats.failures.total == 0 && stats.strikes == 0 && stats.last_error.is_none(),
        "{stats:?}"
    );
    // One request, whole: the pieces after the stolen one came out of the same answer.
    ensure!(
        setup.server.request_count() == 1,
        "{:?}",
        setup.server.requests()
    );
    let fetched = setup
        .handle
        .stats()
        .live
        .context("the torrent is not live")?
        .snapshot
        .fetched_bytes;
    ensure!(
        fetched == ((PIECES - 1) * PIECE) as u64,
        "the torrent counted {fetched} bytes as fetched"
    );
    setup.session.stop().await;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_piece_in_the_middle_of_a_batch_that_a_peer_completed_is_skipped() -> Result<()> {
    return a_piece_in_the_middle_is_stolen(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_piece_in_the_middle_of_a_batch_that_a_peer_took_is_skipped() -> Result<()> {
    return a_piece_in_the_middle_is_stolen(false).await;
}

/// Every piece after the first is taken: the web seed has nothing more to do with its answer,
/// and does not read the rest of it. What it counts is the first piece.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_of_which_the_rest_is_taken_ends_after_the_piece_that_is_still_its_own()
-> Result<()> {
    let (setup, hold) = setup().await?;
    let live = setup.handle.live().context("the torrent is not live")?;
    let thief: SocketAddr = "127.0.0.9:6881".parse()?;
    let rest: Vec<_> = (1..PIECE_COUNT)
        .map(|index| live.lengths.validate_piece_index(index).context("no piece"))
        .collect::<Result<_>>()?;
    for piece in &rest {
        steal_piece(&live, thief, *piece)?;
    }
    hold.release();
    let stats = setup.idle_with(1).await?;
    ensure!(stats.fetched_bytes == PIECE as u64, "{stats:?}");
    ensure!(
        stats.failures.total == 0 && stats.strikes == 0 && stats.last_error.is_none(),
        "{stats:?}"
    );
    // Nothing was asked for again: the pieces are the peer's.
    ensure!(
        setup.server.request_count() == 1,
        "{:?}",
        setup.server.requests()
    );
    for piece in rest {
        write_piece_as(&live, thief, piece, &setup.fixture.content)?;
    }
    timeout(DEADLINE, setup.handle.wait_until_completed()).await??;
    setup.ensure_file_is_right()?;
    setup.session.stop().await;
    return Ok(());
}
