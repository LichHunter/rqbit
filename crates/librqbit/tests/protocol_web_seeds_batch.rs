#![allow(clippy::needless_return)]

//! BEP 19 web seeds that get several consecutive pieces of a file with ONE `Range` request
//! (`WebSeedOptions::max_batch_bytes`).
//!
//! What these tests are about:
//!
//! - How many requests there are, and exactly which bytes each one asks for: for a single file,
//!   files that start and end in the middle of pieces, empty files, a short last piece, and the
//!   padding of v2 and hybrid torrents (a request never spans two files, and padding is never
//!   asked for).
//! - What a batch does when the server is not as it should be: a piece that fails its check in
//!   the middle (a strike for that piece, the others are fine; the last strike bans the web
//!   seed and gives the rest back), an answer that breaks off or is shorter than the range.
//! - Where a batch meets the rest of the torrent: pausing, selecting files, two web seeds, and
//!   what the web seed says it is doing.
//!
//! The pieces of a file are got in this order: its first piece, its last piece, then the rest
//! from the start. A run of pieces is the piece that is got, with the ones after it and, with
//! what room is left, the ones before it (that is how the last piece of a file comes with those
//! next to it).
//!
//! Nothing here sleeps or polls: the tests wait for what the server and the web seed report.

#[allow(dead_code)]
mod common;
#[allow(dead_code)]
mod web_seed_support;

use std::{collections::HashSet, time::Duration};

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, completed};
use librqbit::{
    ManagedTorrent, WebSeedDisabledReason, WebSeedFailureKind, WebSeedOptions, WebSeedState,
    WebSeedStats,
};
use librqbit_core::info_hash::TorrentVersion;
use librqbit_protocol_test_support::{
    content::deterministic_bytes,
    fixtures::{MultiFileTorrentFixture, TorrentFixture},
    web_seed::{WebSeedFault, WebSeedRequest, WebSeedServer},
};
use tokio::time::timeout;
use web_seed_support::{
    DataFile, Dataset, Download, add_with, answered, arrived, build, ensure_each_byte_fetched_once,
    padding_entries, parse_range, settled, web_seeds,
};

const PIECE: usize = 16384;
const SHORT: Duration = Duration::from_millis(5);

/// Options for a batch of at most `pieces` pieces of `piece_length` bytes, and waits after a
/// failure that are as short as they can be.
fn batch_of(pieces: usize, piece_length: usize) -> WebSeedOptions {
    return WebSeedOptions {
        max_batch_bytes: (pieces * piece_length) as u64,
        first_backoff: SHORT,
        max_backoff: SHORT,
        ..Default::default()
    };
}

/// `(first, last)` of the `Range` of every request for the file at `path`, in order of the
/// bytes.
fn ranges(requests: &[WebSeedRequest], path: &[&str]) -> Result<Vec<(u64, u64)>> {
    let mut found = Vec::new();
    for request in requests.iter().filter(|request| request.path == path) {
        let range = request
            .range
            .as_deref()
            .context("a request without Range")?;
        found.push(parse_range(range)?);
    }
    found.sort_unstable();
    return Ok(found);
}

/// The bytes of pieces `from..to` (of `piece_length` bytes, none of them the last short one) as
/// `(first, last)`.
fn span(piece_length: usize, from: usize, to: usize) -> (u64, u64) {
    return ((from * piece_length) as u64, (to * piece_length - 1) as u64);
}

fn only(stats: Vec<WebSeedStats>) -> Result<WebSeedStats> {
    ensure!(stats.len() == 1, "{stats:#?}");
    return stats.into_iter().next().context("no stats");
}

/// The stats of the web seeds once together they have `pieces_ok` pieces and none is in the
/// middle of one. The torrent is complete when its last chunk is written, which is a moment
/// before the web seed counts the piece: the stats are not to be read at that point.
async fn stats_after(torrent: &ManagedTorrent, pieces_ok: u64) -> Result<Vec<WebSeedStats>> {
    return bounded(
        "the web seeds to count their pieces",
        torrent.wait_web_seed_stats(|stats| {
            stats.iter().map(|stats| stats.pieces_ok).sum::<u64>() == pieces_ok
                && stats
                    .iter()
                    .all(|stats| !matches!(stats.state, WebSeedState::Fetching { .. }))
        }),
    )
    .await;
}

async fn bounded<T>(what: &str, future: impl std::future::Future<Output = T>) -> Result<T> {
    return timeout(DEADLINE, future)
        .await
        .with_context(|| format!("timed out waiting for {what}"));
}

async fn add_web(
    metainfo: Vec<u8>,
    urls: Vec<String>,
    options: WebSeedOptions,
) -> Result<Download> {
    return add_with(metainfo.into(), web_seeds(urls), options).await;
}

/// A single-file torrent, the server that has its file, and a download of it from that server.
struct Single {
    fixture: TorrentFixture,
    server: WebSeedServer,
    download: Download,
}

impl Single {
    async fn start(name: &str, length: usize, options: WebSeedOptions) -> Result<Self> {
        return Self::start_with(name, length, PIECE, options, |_| ()).await;
    }

    /// Like [`Self::start`], with pieces of `piece_length` bytes, and the server set up by
    /// `prepare` before the torrent is added.
    async fn start_with(
        name: &str,
        length: usize,
        piece_length: usize,
        options: WebSeedOptions,
        prepare: impl FnOnce(&WebSeedServer),
    ) -> Result<Self> {
        let fixture = TorrentFixture::single_file(name, 71, length, piece_length)?;
        let server = WebSeedServer::single_file(&fixture, &[]).await?;
        prepare(&server);
        let download = add_web(
            fixture.metainfo.clone(),
            vec![server.base_url(&[])],
            options,
        )
        .await?;
        return Ok(Self {
            fixture,
            server,
            download,
        });
    }

    fn handle(&self) -> &std::sync::Arc<ManagedTorrent> {
        return &self.download.handle;
    }

    async fn completed(&self) -> Result<()> {
        completed(&self.download.handle).await?;
        self.fixture.verify(&std::fs::read(
            self.download.root.path().join(&self.fixture.name),
        )?)?;
        return Ok(());
    }

    fn name(&self) -> &str {
        return &self.fixture.name;
    }

    /// The stats of the web seed once it is idle with `pieces_ok` pieces.
    async fn idle_with(&self, pieces_ok: u64) -> Result<WebSeedStats> {
        let stats = bounded(
            "the web seed to be idle",
            self.handle().wait_web_seed_stats(|stats| {
                stats[0].pieces_ok == pieces_ok && stats[0].state == WebSeedState::Idle
            }),
        )
        .await?;
        return only(stats);
    }
}

// -------------------------------------------------------------------------------------------
// Requests and ranges
// -------------------------------------------------------------------------------------------

/// A file of 64 pieces and a short one (65 pieces), with room for 16 pieces in a request: the
/// first run is the first piece with the 15 after it, the second is the last piece with the 15
/// before it, then the rest from the start, in runs of 16. `ceil(65 / 16)` requests, and not a
/// byte twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_single_file_is_asked_for_in_runs_of_the_size_that_the_option_says() -> Result<()> {
    let length = 64 * PIECE + 700;
    let single = Single::start("runs.bin", length, batch_of(16, PIECE)).await?;
    single.completed().await?;

    let requests = settled(&single.server).await?;
    ensure!(requests.len() == 65usize.div_ceil(16), "{requests:#?}");
    ensure!(
        ranges(&requests, &[single.name()])?
            == [
                span(PIECE, 0, 16),
                span(PIECE, 16, 32),
                span(PIECE, 32, 48),
                span(PIECE, 48, 49),
                // The short piece 64 and the 15 pieces before it.
                (49 * PIECE as u64, length as u64 - 1),
            ],
        "{:?}",
        ranges(&requests, &[single.name()])?
    );
    // Every byte of the file was sent once, and counted as the web seed's.
    ensure!(requests.iter().map(|r| r.bytes_sent).sum::<u64>() == length as u64);
    let stats = single.idle_with(65).await?;
    ensure!(
        stats.requests == 5 && stats.fetched_bytes == length as u64,
        "{stats:#?}"
    );
    ensure!(
        stats.failures.total == 0 && stats.strikes == 0,
        "{stats:#?}"
    );
    return Ok(());
}

/// A batch of no bytes, of less than a piece and of exactly one piece is one request per
/// piece, as before the option existed; a batch of two pieces is half as many requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_of_at_most_one_piece_is_one_request_per_piece() -> Result<()> {
    for (max_batch_bytes, expected) in [
        (0, 8),
        (1, 8),
        (PIECE as u64, 8),
        (PIECE as u64 + PIECE as u64 / 2, 8),
        (2 * PIECE as u64, 4),
    ] {
        let single = Single::start(
            "one.bin",
            8 * PIECE,
            WebSeedOptions {
                max_batch_bytes,
                ..batch_of(0, PIECE)
            },
        )
        .await?;
        single.completed().await?;
        let requests = settled(&single.server).await?;
        ensure!(
            requests.len() == expected,
            "max_batch_bytes {max_batch_bytes}: {} requests: {requests:#?}",
            requests.len()
        );
        let found = ranges(&requests, &[single.name()])?;
        let width = 8 / expected;
        let wanted: Vec<_> = (0..expected)
            .map(|index| span(PIECE, index * width, (index + 1) * width))
            .collect();
        ensure!(
            found == wanted,
            "max_batch_bytes {max_batch_bytes}: {found:?}"
        );
        single.download.session.shutdown().await?;
    }
    return Ok(());
}

/// Files that each hold a whole number of pieces: every file is asked for by itself, in runs of
/// the size that the option says, and a run never holds a piece of the next file even when
/// there is room for it. The batch is of 4 pieces and the files of 6, 6 and 2 pieces: a run of
/// 4 and one of 2 for the first two, one of 2 for the last: `ceil(6 / 4) + ceil(6 / 4) + 1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_does_not_go_on_into_the_next_file_when_there_is_room() -> Result<()> {
    let fixture = MultiFileTorrentFixture::new("aligned", 74, &[6, 6, 2], PIECE)?;
    let server = WebSeedServer::multi_file(&fixture, &[]).await?;
    let download = add_web(
        fixture.metainfo.clone(),
        vec![server.base_url(&[])],
        batch_of(4, PIECE),
    )
    .await?;
    completed(&download.handle).await?;
    let requests = settled(&server).await?;
    ensure!(requests.len() == 5, "{requests:#?}");
    let found = |file: usize| ranges(&requests, &["aligned", fixture.files[file].name.as_str()]);
    ensure!(
        found(0)? == [span(PIECE, 0, 4), span(PIECE, 4, 6)],
        "{:?}",
        found(0)?
    );
    ensure!(
        found(1)? == [span(PIECE, 0, 4), span(PIECE, 4, 6)],
        "{:?}",
        found(1)?
    );
    ensure!(found(2)? == [span(PIECE, 0, 2)], "{:?}", found(2)?);
    for (index, file) in fixture.files.iter().enumerate() {
        let path = download.root.path().join("aligned").join(&file.name);
        ensure!(std::fs::read(path)? == file.content, "file {index} differs");
    }
    download.session.shutdown().await?;
    return Ok(());
}

/// Files that start and end in the middle of pieces, and empty files.
///
/// ```text
/// a.bin 40960 bytes | (empty) | c.bin 8192 | d.bin 49152 | (empty)      pieces of 16384
/// piece 0, 1: in a.bin      piece 2: the end of a.bin and c.bin    pieces 3, 4, 5: d.bin
/// ```
///
/// Pieces 0 and 1 are one request, piece 2 is two (one for each file, not part of a run), and
/// pieces 3 to 5 are one. The empty files are not asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_ends_where_a_file_does_and_a_piece_of_two_files_is_asked_for_alone() -> Result<()> {
    let dataset = Dataset::folder(
        "mix",
        vec![
            DataFile::new(&["a.bin"], deterministic_bytes(1, 40960)),
            DataFile::new(&["b-empty.bin"], Vec::new()),
            DataFile::new(&["c.bin"], deterministic_bytes(2, 8192)),
            DataFile::new(&["d.bin"], deterministic_bytes(3, 49152)),
            DataFile::new(&["z-empty.bin"], Vec::new()),
        ],
    );
    let built = build(&dataset, TorrentVersion::V1, PIECE as u32).await?;
    let server = dataset.server(&[]).await?;
    let download = add_web(
        built.torrent.to_vec(),
        vec![server.base_url(&[])],
        batch_of(64, PIECE),
    )
    .await?;
    completed(&download.handle).await?;
    dataset.verify(download.root.path())?;

    let requests = settled(&server).await?;
    ensure_each_byte_fetched_once(&requests, &dataset, &[])?;
    ensure!(requests.len() == 4, "{requests:#?}");
    ensure!(ranges(&requests, &["mix", "a.bin"])? == [(0, 32767), (32768, 40959)]);
    ensure!(ranges(&requests, &["mix", "c.bin"])? == [(0, 8191)]);
    ensure!(ranges(&requests, &["mix", "d.bin"])? == [(0, 49151)]);
    download.session.shutdown().await?;
    return Ok(());
}

/// A v2 torrent has a gap after each file that makes the next one start on a piece boundary,
/// and a hybrid has padding files for it. The gap is made up locally, never asked for, and a run
/// never goes from one file over the gap into the next.
///
/// `f1.bin` is three and a half pieces, `f2.bin` two and a half: pieces 0 to 3 are `f1.bin` (the
/// last of them with a gap in its second half), pieces 4 to 6 are `f2.bin`.
async fn padded_files_are_asked_for_by_file(version: TorrentVersion) -> Result<()> {
    let dataset = Dataset::folder(
        "gap",
        vec![
            DataFile::new(&["f1.bin"], deterministic_bytes(1, 3 * PIECE + PIECE / 2)),
            DataFile::new(&["f2.bin"], deterministic_bytes(2, 2 * PIECE + PIECE / 2)),
        ],
    );
    let built = build(&dataset, version, PIECE as u32).await?;
    let f1 = (3 * PIECE + PIECE / 2) as u64;
    let f2 = (2 * PIECE + PIECE / 2) as u64;

    // Room for every piece: one request for each file.
    let server = dataset.server(&[]).await?;
    let download = add_web(
        built.torrent.to_vec(),
        vec![server.base_url(&[])],
        batch_of(64, PIECE),
    )
    .await?;
    ensure!(padding_entries(&download.handle)? > 0, "no padding");
    completed(&download.handle).await?;
    dataset.verify(download.root.path())?;
    let requests = settled(&server).await?;
    ensure_each_byte_fetched_once(&requests, &dataset, &[])?;
    ensure!(requests.len() == 2, "{requests:#?}");
    ensure!(ranges(&requests, &["gap", "f1.bin"])? == [(0, f1 - 1)]);
    ensure!(ranges(&requests, &["gap", "f2.bin"])? == [(0, f2 - 1)]);
    ensure!(!requests.iter().any(|request| request.padding));
    // The web seed's bytes are the files', not the gaps that it made up.
    let stats = only(stats_after(&download.handle, 7).await?)?;
    ensure!(stats.fetched_bytes == f1 + f2, "{stats:#?}");
    download.session.shutdown().await?;

    // Room for two pieces: `f1.bin` (4 pieces) is its first two pieces, then its last piece
    // with the one before it; `f2.bin` (3 pieces) is its first two pieces, then the last one
    // alone. No run holds a piece of each file.
    let server = dataset.server(&[]).await?;
    let download = add_web(
        built.torrent.to_vec(),
        vec![server.base_url(&[])],
        batch_of(2, PIECE),
    )
    .await?;
    completed(&download.handle).await?;
    dataset.verify(download.root.path())?;
    let requests = settled(&server).await?;
    ensure_each_byte_fetched_once(&requests, &dataset, &[])?;
    ensure!(requests.len() == 4, "{requests:#?}");
    ensure!(ranges(&requests, &["gap", "f1.bin"])? == [(0, 32767), (32768, f1 - 1)]);
    ensure!(ranges(&requests, &["gap", "f2.bin"])? == [(0, 32767), (32768, f2 - 1)]);
    download.session.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_v2_gap_is_never_asked_for_and_a_run_does_not_cross_it() -> Result<()> {
    return padded_files_are_asked_for_by_file(TorrentVersion::V2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hybrid_padding_file_is_never_asked_for_and_a_run_does_not_cross_it() -> Result<()> {
    return padded_files_are_asked_for_by_file(TorrentVersion::Hybrid).await;
}

// -------------------------------------------------------------------------------------------
// A server that is not as it should be
// -------------------------------------------------------------------------------------------

/// One piece of eight is wrong in the answer to a batch. It is a strike, the pieces on both
/// sides of it are fine (they are accepted and counted), and it is got again, alone, from the
/// same server (which is right the second time).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_piece_that_fails_its_check_in_the_middle_of_a_batch_is_one_strike_and_got_again()
-> Result<()> {
    let single = Single::start_with(
        "middle.bin",
        8 * PIECE,
        PIECE,
        batch_of(64, PIECE),
        |server| {
            server.fail_next(1, WebSeedFault::CorruptBytes(3 * PIECE..4 * PIECE));
        },
    )
    .await?;
    single.completed().await?;

    let requests = settled(&single.server).await?;
    ensure!(requests.len() == 2, "{requests:#?}");
    let found = ranges(&requests, &[single.name()])?;
    ensure!(found == [span(PIECE, 0, 8), span(PIECE, 3, 4)], "{found:?}");
    // The first answer was whole: nothing was cut off after the wrong piece.
    ensure!(requests[0].bytes_sent == 8 * PIECE as u64);
    let stats = single.idle_with(8).await?;
    ensure!(stats.strikes == 1, "{stats:#?}");
    ensure!(
        stats
            .failures
            .by_kind
            .get(&WebSeedFailureKind::CorruptPiece)
            == Some(&1)
            && stats.failures.total == 1,
        "{stats:#?}"
    );
    // The wrong piece was written and counted, as any piece that comes from a server is.
    ensure!(stats.fetched_bytes == 9 * PIECE as u64, "{stats:#?}");
    ensure!(stats.state == WebSeedState::Idle);
    return Ok(());
}

/// A server that has the wrong bytes for three pieces of a batch of eight is banned at the third
/// of them, which is in the middle of the answer: what was after it is not got from it, and is
/// given back, for another web seed to get in one request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_strike_in_the_middle_of_a_batch_bans_the_web_seed_and_gives_the_rest_back()
-> Result<()> {
    let bad = Single::start_with("ban.bin", 8 * PIECE, PIECE, batch_of(64, PIECE), |server| {
        server.set_fault(WebSeedFault::CorruptBytes(PIECE..4 * PIECE));
    })
    .await?;
    let stats = bounded(
        "the web seed to be banned",
        bad.handle()
            .wait_web_seed_stats(|stats| matches!(stats[0].state, WebSeedState::Banned { .. })),
    )
    .await?;
    let stats = only(stats)?;
    ensure!(
        stats.state == WebSeedState::Banned { strikes: 3 },
        "{stats:#?}"
    );
    // Piece 0 was right, 1 to 3 were not: three strikes in one request.
    ensure!(stats.pieces_ok == 1 && stats.strikes == 3, "{stats:#?}");
    ensure!(
        stats
            .failures
            .by_kind
            .get(&WebSeedFailureKind::CorruptPiece)
            == Some(&3),
        "{stats:#?}"
    );
    ensure!(
        bad.server.request_count() == 1,
        "{:?}",
        bad.server.requests()
    );

    // The pieces 1 to 7 are all there for the taking, and not reserved by the banned web seed:
    // another one gets them. (Not necessarily with one request: the three pieces that failed
    // were given back one by one as they failed, and the rest when the web seed was banned, and
    // the other web seed may start between the two.) Together the requests are the pieces 1 to 7,
    // each once.
    let good = WebSeedServer::single_file(&bad.fixture, &[]).await?;
    ensure!(bad.handle().add_web_seed(&good.base_url(&[])).await?);
    bad.completed().await?;
    let requests = settled(&good).await?;
    let mut next = PIECE as u64;
    for (first, last) in ranges(&requests, &[bad.name()])? {
        ensure!(
            first == next,
            "a gap or an overlap at {first}: {requests:#?}"
        );
        next = last + 1;
    }
    ensure!(next == 8 * PIECE as u64, "{requests:#?}");
    ensure!(
        bad.server.request_count() == 1,
        "the banned web seed was asked again"
    );
    return Ok(());
}

/// The answer breaks off in the middle of the third piece (the connection is closed): the two
/// pieces before it are kept, a part of the third that was written is not (the piece is got
/// again, whole), and nobody is blamed for it: no strike, the failure is one that goes away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_breaks_off_keeps_the_pieces_before_the_break_and_is_no_strike() -> Result<()>
{
    // Pieces of two chunks, so that a piece can be written in part.
    let piece = 2 * 16384;
    let cut = 2 * piece + 16384 + 1000;
    let single = Single::start_with("cut.bin", 8 * piece, piece, batch_of(64, piece), |server| {
        server.fail_next(1, WebSeedFault::TruncateAfter(cut));
    })
    .await?;
    single.completed().await?;

    let requests = settled(&single.server).await?;
    ensure!(requests.len() == 2, "{requests:#?}");
    ensure!(requests[0].bytes_sent == cut as u64, "{:?}", requests[0]);
    // The second request starts at the third piece: the first two were kept. It is a run of the
    // last piece and the ones before it.
    ensure!(
        ranges(&requests, &[single.name()])? == [span(piece, 0, 8), span(piece, 2, 8)],
        "{requests:#?}"
    );
    let stats = single.idle_with(8).await?;
    ensure!(
        stats.strikes == 0 && stats.failures.total == 1,
        "{stats:#?}"
    );
    ensure!(
        !stats
            .failures
            .by_kind
            .contains_key(&WebSeedFailureKind::CorruptPiece)
    );
    // The chunk of the third piece that was written before the break was counted, and the piece
    // was got again.
    ensure!(
        stats.fetched_bytes == (8 * piece + 16384) as u64,
        "{stats:#?}"
    );
    return Ok(());
}

/// A server that answers a range with less than was asked, and says so (a 206 for the start of
/// the range): the pieces that are all there are kept, the rest is asked for again. That is no
/// failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_honest_short_answer_keeps_its_pieces_and_the_rest_is_asked_for_again() -> Result<()> {
    // Not a whole number of pieces: the piece that the answer ends in is not kept.
    let single = Single::start_with(
        "short.bin",
        8 * PIECE,
        PIECE,
        batch_of(64, PIECE),
        |server| {
            server.fail_next(1, WebSeedFault::ShortRange(3 * PIECE + 100));
        },
    )
    .await?;
    single.completed().await?;

    let requests = settled(&single.server).await?;
    ensure!(requests.len() == 2, "{requests:#?}");
    ensure!(
        ranges(&requests, &[single.name()])? == [span(PIECE, 0, 8), span(PIECE, 3, 8)],
        "{requests:#?}"
    );
    ensure!(requests[0].bytes_sent == (3 * PIECE + 100) as u64);
    let stats = single.idle_with(8).await?;
    ensure!(
        stats.failures.total == 0 && stats.strikes == 0 && stats.last_error.is_none(),
        "{stats:#?}"
    );
    ensure!(stats.fetched_bytes == 8 * PIECE as u64, "{stats:#?}");
    return Ok(());
}

/// An answer that holds less than the first piece is of no use, and the range it names is not the
/// one that was asked for: as ever, that is a web seed that is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_with_less_than_the_first_piece_is_the_wrong_range() -> Result<()> {
    let single = Single::start_with(
        "tiny.bin",
        8 * PIECE,
        PIECE,
        batch_of(64, PIECE),
        |server| {
            server.set_fault(WebSeedFault::ShortRange(PIECE / 2));
        },
    )
    .await?;
    let stats = bounded(
        "the web seed to be dropped",
        single
            .handle()
            .wait_web_seed_stats(|stats| matches!(stats[0].state, WebSeedState::Disabled { .. })),
    )
    .await?;
    let stats = only(stats)?;
    ensure!(
        stats.state
            == WebSeedState::Disabled {
                reason: WebSeedDisabledReason::WrongRange
            },
        "{stats:#?}"
    );
    ensure!(single.server.request_count() == 1);
    ensure!(
        stats.pieces_ok == 0 && stats.fetched_bytes == 0,
        "{stats:#?}"
    );
    return Ok(());
}

/// A server that ignores the range and sends the whole file is dropped after one request, as for
/// a single piece: a client that took the file for every batch would get it over and over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_ignores_the_range_of_a_batch_is_dropped() -> Result<()> {
    let single = Single::start_with(
        "whole.bin",
        8 * PIECE,
        PIECE,
        batch_of(64, PIECE),
        |server| {
            server.set_fault(WebSeedFault::IgnoreRange);
        },
    )
    .await?;
    let stats = bounded(
        "the web seed to be dropped",
        single
            .handle()
            .wait_web_seed_stats(|stats| matches!(stats[0].state, WebSeedState::Disabled { .. })),
    )
    .await?;
    ensure!(
        only(stats)?.state
            == WebSeedState::Disabled {
                reason: WebSeedDisabledReason::RangeIgnored
            }
    );
    ensure!(single.server.request_count() == 1);
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// The rest of the torrent
// -------------------------------------------------------------------------------------------

/// The torrent is paused while the answer to a batch is awaited: every piece that the batch
/// reserved is given back, so that when the torrent is started again the web seed asks for all
/// of them, in one request, and completes the torrent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pausing_in_the_middle_of_a_batch_gives_every_piece_back() -> Result<()> {
    let single = Single::start("paused.bin", 8 * PIECE, batch_of(64, PIECE)).await;
    // (The server must hold its answers before the request is made: set it up first.)
    drop(single);
    let fixture = TorrentFixture::single_file("paused.bin", 72, 8 * PIECE, PIECE)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let hold = server.hold_responses();
    let download = add_web(
        fixture.metainfo.clone(),
        vec![server.base_url(&[])],
        batch_of(64, PIECE),
    )
    .await?;
    bounded("the request", arrived(&server, 1)).await??;

    download.session.pause(&download.handle).await?;
    // The client gave up the request that was awaited.
    bounded("the client to go", server.wait_for_disconnects(1)).await??;
    drop(hold);
    download.session.unpause(&download.handle).await?;
    completed(&download.handle).await?;
    fixture.verify(&std::fs::read(download.root.path().join(&fixture.name))?)?;

    let requests = settled(&server).await?;
    // Both requests are for the whole file: nothing of it had been got.
    ensure!(
        ranges(&requests, &[&fixture.name])? == [span(PIECE, 0, 8), span(PIECE, 0, 8)],
        "{requests:#?}"
    );
    let stats = only(stats_after(&download.handle, 8).await?)?;
    ensure!(stats.strikes == 0, "{stats:#?}");
    download.session.shutdown().await?;
    return Ok(());
}

/// Two web seeds that are asked at the same time reserve a run each, which are different runs:
/// no byte is asked for twice, between them they ask for all of the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_web_seeds_with_batches_split_the_file_without_getting_a_piece_twice() -> Result<()> {
    let dataset = Dataset::single("split.bin", deterministic_bytes(5, 32 * PIECE));
    let built = build(&dataset, TorrentVersion::V1, PIECE as u32).await?;
    let first = dataset.server(&[]).await?;
    let second = dataset.server(&[]).await?;
    // Neither answers until both have asked: both have a run reserved by then.
    let hold_first = first.hold_responses();
    let hold_second = second.hold_responses();
    let download = add_web(
        built.torrent.to_vec(),
        vec![first.base_url(&[]), second.base_url(&[])],
        batch_of(8, PIECE),
    )
    .await?;
    bounded("the first request", arrived(&first, 1)).await??;
    bounded("the second request", arrived(&second, 1)).await??;
    let mut runs = vec![
        ranges(&first.requests(), &["split.bin"])?[0],
        ranges(&second.requests(), &["split.bin"])?[0],
    ];
    runs.sort_unstable();
    // The first piece with those after it, and the last piece with those before it.
    ensure!(runs == [span(PIECE, 0, 8), span(PIECE, 24, 32)], "{runs:?}");
    drop((hold_first, hold_second));
    completed(&download.handle).await?;
    dataset.verify(download.root.path())?;

    let mut all = settled(&first).await?;
    all.extend(settled(&second).await?);
    ensure_each_byte_fetched_once(&all, &dataset, &[])?;
    ensure!(all.len() == 4, "{all:#?}");
    let stats = stats_after(&download.handle, 32).await?;
    ensure!(stats.len() == 2);
    ensure!(
        stats.iter().map(|s| s.pieces_ok).sum::<u64>() == 32,
        "{stats:#?}"
    );
    ensure!(
        stats.iter().map(|s| s.fetched_bytes).sum::<u64>() == 32 * PIECE as u64,
        "{stats:#?}"
    );
    download.session.shutdown().await?;
    return Ok(());
}

/// A file is deselected while the answer to a batch for it is on its way: the piece that was
/// being got is finished, the rest of the batch is given back and not got (nor is it queued
/// again, the file is not wanted), and the web seed goes on with the file that is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_is_deselected_in_the_middle_of_a_batch_is_not_got_on_with() -> Result<()> {
    let fixture = MultiFileTorrentFixture::new("pair", 73, &[8, 8], PIECE)?;
    let server = WebSeedServer::multi_file(&fixture, &[]).await?;
    let hold = server.hold_responses();
    let download = add_web(
        fixture.metainfo.clone(),
        vec![server.base_url(&[])],
        batch_of(64, PIECE),
    )
    .await?;
    bounded("the request", arrived(&server, 1)).await??;
    let requests = server.requests();
    ensure!(
        requests[0].path == ["pair", "file-0.bin"]
            && requests[0].range.as_deref() == Some("bytes=0-131071"),
        "{requests:#?}"
    );

    // Only the second file is wanted now. The answer is let through after that.
    download
        .session
        .update_only_files(&download.handle, &HashSet::from([1usize]))
        .await?;
    drop(hold);
    completed(&download.handle).await?;
    let second = std::fs::read(download.root.path().join("pair").join("file-1.bin"))?;
    ensure!(second == fixture.files[1].content);

    let requests = settled(&server).await?;
    ensure!(requests.len() == 2, "{requests:#?}");
    ensure!(
        ranges(&requests, &["pair", "file-1.bin"])? == [span(PIECE, 0, 8)],
        "{requests:#?}"
    );
    // Of the first file only the piece that was being got is there: one piece, and nothing more
    // was got from the batch.
    let stats = only(stats_after(&download.handle, 9).await?)?;
    ensure!(stats.fetched_bytes == 9 * PIECE as u64, "{stats:#?}");
    let first = std::fs::read(download.root.path().join("pair").join("file-0.bin"))?;
    ensure!(first[..PIECE] == fixture.files[0].content[..PIECE]);
    ensure!(
        first[PIECE..].iter().all(|byte| *byte == 0),
        "more than one piece of the deselected file was written"
    );
    download.session.shutdown().await?;
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// What the web seed says
// -------------------------------------------------------------------------------------------

/// While a batch is on its way the web seed says that it is fetching the piece that the answer is
/// at: the first one, and then each one in turn as the one before it is done. With a piece of one
/// chunk, a step of the server's answer is a piece.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_state_is_the_piece_that_the_answer_is_at() -> Result<()> {
    let single = Single::start_with(
        "says.bin",
        4 * PIECE,
        PIECE,
        batch_of(64, PIECE),
        |server| {
            server.fail_next(1, WebSeedFault::Trickle { step: PIECE });
        },
    )
    .await?;
    for piece in 0..4u32 {
        let stats = bounded(
            "the web seed to be at the piece",
            single.handle().wait_web_seed_stats(|stats| {
                stats[0].state == WebSeedState::Fetching { piece }
                    && stats[0].pieces_ok == u64::from(piece)
            }),
        )
        .await?;
        only(stats)?;
        single.server.release_trickle(1);
    }
    single.completed().await?;
    let stats = single.idle_with(4).await?;
    ensure!(stats.requests == 1, "{stats:#?}");
    return Ok(());
}

/// The time that a request may take is for the bytes that it asks for: a batch of six pieces gets
/// six times as long (after the first byte) as one piece does. The server answers with the head
/// and a step, and then nothing; the web seed gives up when the time is out, and says how much
/// time it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_time_that_a_batch_may_take_is_for_all_of_its_bytes() -> Result<()> {
    let options = WebSeedOptions {
        first_byte_timeout: Duration::from_millis(50),
        read_timeout: Duration::from_secs(3600),
        // 1 MiB per second: 6 pieces of 16 KiB are 93.75 ms.
        min_rate: 1 << 20,
        ..batch_of(6, PIECE)
    };
    let single = Single::start_with("slow.bin", 6 * PIECE, PIECE, options, |server| {
        server.fail_next(1, WebSeedFault::Trickle { step: 1024 });
        server.release_trickle(1);
    })
    .await?;
    // The request that is given up on is followed by the one that completes the torrent.
    single.completed().await?;
    let stats = single.idle_with(6).await?;
    let error = stats.last_error.clone().context("no error")?;
    ensure!(
        error.contains("of the 98304 bytes asked") && error.contains("143.75ms"),
        "{error}"
    );
    ensure!(
        stats.failures.by_kind.get(&WebSeedFailureKind::TooSlow) == Some(&1),
        "{stats:#?}"
    );
    ensure!(single.server.request_count() == 2);
    // (`answered` here so that the unused import is a use of the support module.)
    answered(&single.server, 1).await?;
    return Ok(());
}
