#![allow(clippy::needless_return, clippy::cast_possible_truncation)]

//! What a web seed does when a piece that it is getting is taken from it.
//!
//! A peer that is faster than the web seed may steal a piece (see `PieceTracker::try_steal`),
//! and a piece may be completed by someone else. To make that happen at a known point, without
//! waiting for the timing that a real steal depends on (the stealer needs an average piece time
//! and the piece must be old compared to it), these tests do what a stealing peer does to the
//! piece tracker: `acquire_piece` as a made-up peer with an average time of zero, which is
//! allowed to steal anything, and write the chunks with `write_to_disk`, the function that the
//! chunks of real peers go through. The web seed is real, and so is the server it gets the
//! bytes from: its answers are held, so the web seed is certain to be waiting for the piece
//! when it is stolen.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use librqbit_core::lengths::ValidPieceIndex;
use librqbit_protocol_test_support::{
    content::deterministic_bytes,
    fixtures::{Bep47Entry, Bep47TorrentFixture},
    web_seed::{WebSeedRequest, WebSeedServer},
};
use peer_binary_protocol::Piece;
use tempfile::TempDir;
use tokio::time::timeout;

use crate::{
    AddTorrent, AddTorrentOptions, ManagedTorrent, Session, SessionOptions, WebSeedState,
    piece_tracker::{AcquireRequest, AcquireResult},
    torrent_state::live::{
        TorrentStateLive, TorrentStateLocked,
        peer::stats::atomic::PeerCountersAtomic,
        piece_receive::{WriteOutcome, write_to_disk},
    },
};

const DEADLINE: Duration = Duration::from_secs(30);
const PIECE: usize = 32768;
const B_LENGTH: usize = 80000;

/// Two files, `a.bin` and then `b.bin`, in pieces of 32 KiB: the first piece is all of `a.bin`
/// (which is shorter than a piece) and the start of `b.bin`.
fn fixture(a_length: usize) -> Result<Bep47TorrentFixture> {
    return Bep47TorrentFixture::new(
        "stolen",
        vec![
            Bep47Entry::File {
                path: vec!["a.bin".to_owned()],
                content: deterministic_bytes(1, a_length),
                executable: false,
            },
            Bep47Entry::File {
                path: vec!["b.bin".to_owned()],
                content: deterministic_bytes(2, B_LENGTH),
                executable: false,
            },
        ],
        PIECE,
    );
}

/// What a peer that steals piece 0 does to the piece tracker.
fn steal_piece(live: &TorrentStateLive, thief: SocketAddr, piece: ValidPieceIndex) -> Result<()> {
    let result = {
        let mut guard = live.lock_write("test: steal");
        let TorrentStateLocked {
            pieces,
            file_priorities,
            ..
        } = &mut **guard;
        pieces
            .as_mut()
            .context("no piece tracker")?
            .acquire_piece(AcquireRequest {
                peer: thief,
                // A stealer that has never been slower than zero: nothing is too young to steal.
                peer_avg_time: Some(Duration::ZERO),
                priority_pieces: std::iter::empty(),
                file_priorities,
                file_infos: &live.metadata.file_infos,
                peer_has_piece: |candidate| candidate == piece,
                can_steal: |_| true,
            })
    };
    match result {
        AcquireResult::Stolen { from_peer, .. } => {
            live.peers.on_steal(from_peer, thief, piece);
            return Ok(());
        }
        other => anyhow::bail!("the piece was not stolen: {other:?}"),
    }
}

/// Sends the chunks of the piece the way a peer does, and says what became of them.
fn write_piece_as(
    live: &TorrentStateLive,
    who: SocketAddr,
    piece: ValidPieceIndex,
    stream: &[u8],
) -> Result<()> {
    let counters = PeerCountersAtomic::default();
    let start = live.lengths.piece_offset(piece) as usize;
    for chunk in live.lengths.iter_chunk_infos(piece) {
        let from = start + chunk.offset as usize;
        let block = &stream[from..from + chunk.size as usize];
        let message = Piece::from_data(piece.get(), chunk.offset, block);
        let outcome = write_to_disk(live, who, &counters, &message, &chunk)?;
        ensure!(
            outcome == WriteOutcome::Accepted,
            "the thief's chunk was not accepted"
        );
    }
    return Ok(());
}

fn ranges_of_pieces_1_and_2(a_length: usize) -> Vec<String> {
    let total = a_length + B_LENGTH;
    return (1..3)
        .map(|piece| {
            let start = piece * PIECE - a_length;
            let end = ((piece + 1) * PIECE).min(total) - a_length;
            return format!("bytes={start}-{}", end - 1);
        })
        .collect();
}

/// Piece 0 is stolen while the web seed waits for its first answer. Then:
/// - the web seed gets nothing more of piece 0 (no second request for it),
/// - the bytes of it are not counted as fetched,
/// - the rest of the torrent comes from the web seed, and the torrent verifies.
///
/// `thief_completes_first`: the thief finishes the piece before the web seed's answer is let
/// through (the web seed finds the piece done), or after the web seed has moved on (it finds
/// the piece owned by the thief).
async fn run(a_length: usize, thief_completes_first: bool) -> Result<()> {
    let fixture = fixture(a_length)?;
    let server = WebSeedServer::bep47(&fixture, &[]).await?;
    let hold = server.hold_responses();

    let dir = TempDir::new()?;
    let session = Session::new_with_opts(
        dir.path().to_owned(),
        SessionOptions {
            dht: None,
            listen: None,
            disable_trackers: true,
            disable_local_service_discovery: true,
            // The test server is on loopback.
            allow_local_web_seeds: true,
            ..Default::default()
        },
    )
    .await?;
    let handle: Arc<ManagedTorrent> = session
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

    // The web seed has reserved piece 0 and waits for the server's answer to its first request.
    timeout(DEADLINE, server.wait_for_requests(1)).await??;
    let live = handle.live().context("the torrent is not live")?;
    let piece = live.lengths.validate_piece_index(0).context("no piece 0")?;
    let thief: SocketAddr = "127.0.0.9:6881".parse()?;
    steal_piece(&live, thief, piece)?;

    if thief_completes_first {
        write_piece_as(&live, thief, piece, &fixture.stream)?;
        hold.release();
    } else {
        hold.release();
        // The web seed asks for pieces 1 and 2 once it has dealt with the answer for piece 0.
        timeout(DEADLINE, server.wait_for_requests(3)).await??;
        write_piece_as(&live, thief, piece, &fixture.stream)?;
    }
    timeout(DEADLINE, handle.wait_until_completed()).await??;

    let a = std::fs::read(dir.path().join("stolen").join("a.bin"))?;
    let b = std::fs::read(dir.path().join("stolen").join("b.bin"))?;
    ensure!(a == deterministic_bytes(1, a_length), "a.bin is wrong");
    ensure!(b == deterministic_bytes(2, B_LENGTH), "b.bin is wrong");

    // One request for piece 0 (which was held), and one each for pieces 1 and 2. In particular
    // no request for the part of `b.bin` that piece 0 has.
    let requests = server.requests();
    let mut summary: Vec<(String, Option<String>)> = requests
        .iter()
        .map(|request: &WebSeedRequest| (request.path_string(), request.range.clone()))
        .collect();
    let first = summary.remove(0);
    ensure!(
        first
            == (
                "stolen/a.bin".to_owned(),
                Some(format!("bytes=0-{}", a_length - 1))
            ),
        "the first request was {first:?}"
    );
    // The order in which the web seed takes pieces 1 and 2 is the piece tracker's business.
    summary.sort();
    let mut expected: Vec<(String, Option<String>)> = ranges_of_pieces_1_and_2(a_length)
        .into_iter()
        .map(|range| ("stolen/b.bin".to_owned(), Some(range)))
        .collect();
    expected.sort();
    ensure!(
        summary == expected,
        "requests after the first: {summary:?}, expected {expected:?}"
    );

    // Pieces 1 and 2 came from the web seed, and what it sent of piece 0 was not counted.
    let total = (a_length + B_LENGTH) as u64;
    let fetched = handle
        .stats()
        .live
        .context("the torrent is not live")?
        .snapshot
        .fetched_bytes;
    ensure!(
        fetched == total - PIECE as u64,
        "{fetched} bytes counted, the web seed got {} of the torrent",
        total - PIECE as u64
    );
    ensure_stats_of_the_web_seed(&handle, total - PIECE as u64, requests.len()).await?;
    session.stop().await;
    return Ok(());
}

/// The web seed's own stats say the same: a piece that was taken from it is no failure, and not
/// one of its pieces.
async fn ensure_stats_of_the_web_seed(
    handle: &ManagedTorrent,
    fetched: u64,
    requests: usize,
) -> Result<()> {
    let stats = timeout(
        DEADLINE,
        handle.wait_web_seed_stats(|stats| {
            stats[0].pieces_ok == 2 && stats[0].state == WebSeedState::Idle
        }),
    )
    .await
    .context("the web seed did not get idle with two pieces")?;
    ensure!(stats.len() == 1, "{stats:?}");
    ensure!(stats[0].fetched_bytes == fetched, "{stats:?}");
    ensure!(stats[0].requests == requests as u64, "{stats:?}");
    ensure!(
        stats[0].failures.total == 0 && stats[0].strikes == 0 && stats[0].last_error.is_none(),
        "{stats:?}"
    );
    return Ok(());
}

/// The first request holds a whole chunk: the web seed notices when it has the chunk.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_piece_completed_by_a_peer_is_not_got_on_from_the_web_seed() -> Result<()> {
    return run(16384, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_piece_stolen_by_a_peer_is_not_got_on_from_the_web_seed() -> Result<()> {
    return run(16384, false).await;
}

/// The first request holds less than a chunk, so no chunk is there to be refused: the web seed
/// has to look before it asks for the rest of the piece.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_looks_before_asking_for_the_next_file_of_a_piece() -> Result<()> {
    return run(8192, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_looks_before_asking_for_the_next_file_of_a_stolen_piece() -> Result<()> {
    return run(8192, false).await;
}
