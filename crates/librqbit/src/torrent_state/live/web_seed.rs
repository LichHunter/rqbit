//! BEP 19 web seeds: pieces fetched from HTTP servers that have the torrent's files.
//!
//! A web seed is a task of its own that does for one HTTP server what a peer's requester does
//! for a peer: it reserves a piece from the piece tracker, gets its bytes, and hands them to
//! the same code that handles the chunks a peer sends, which writes them and checks the piece.
//! To the piece tracker it is a peer with a made-up address, so that reserving, stealing and
//! releasing pieces work as they do for peers, and a peer can take a piece over from a slow web
//! seed.
//!
//! What a web seed sends is not trusted more than what a peer sends: a piece is checked as
//! always, and a web seed that sends pieces that fail the check is dropped for good.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    ops::Range,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use anyhow::Context;
use librqbit_core::{
    constants::CHUNK_SIZE,
    lengths::{ChunkInfo, ValidPieceIndex},
};
use peer_binary_protocol::Piece;
use reqwest::StatusCode;
use tracing::{debug, trace, warn};
use url::Url;

use crate::{
    piece_tracker::{AcquireRequest, AcquireResult},
    web_seed::{Segment, WebSeedLayout, segments},
};

use self::chunker::ChunkAssembler;
use super::{
    TorrentStateLive, TorrentStateLocked,
    peer::stats::atomic::PeerCountersAtomic,
    piece_receive::{CorruptPiece, WriteOutcome, write_to_disk},
};

mod chunker;
#[cfg(test)]
mod steal_tests;

/// How long the server may take to answer, or to send the next part of the answer.
const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// The wait after the first failure that may go away, doubled for each one that follows.
const FIRST_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// How long a web seed with nothing to do waits before it looks again.
const IDLE_RECHECK: Duration = Duration::from_secs(5);

/// A web seed that sent this many pieces that failed their check is not used again.
const MAX_STRIKES: u32 = 3;

/// Why a request for part of a file did not give the bytes.
#[derive(Debug, thiserror::Error)]
enum FetchError {
    #[error("the server ignored the range and answered with the whole file (HTTP 200)")]
    RangeIgnored,
    #[error("the file is not there: HTTP {0}")]
    Missing(StatusCode),
    #[error("the file has {got} bytes on the server, the torrent says {expected}")]
    WrongSize { got: u64, expected: u64 },
    #[error("access denied: HTTP {0}")]
    Denied(StatusCode),
    #[error("unexpected HTTP status {0}")]
    Status(StatusCode),
    #[error("the answer is not for the range that was asked: {0}")]
    WrongRange(String),
    #[error("the server sent {got} bytes of the {expected} that were asked")]
    WrongLength { got: u64, expected: u64 },
    #[error("request failed: {0}")]
    Request(#[source] reqwest::Error),
    #[error("nothing from the server for {0:?}")]
    Timeout(Duration),
}

/// What to do about a failed request.
enum Remedy {
    /// Try again later: the failure may go away.
    Retry,
    /// Do not ask for this file again, the others may be fine.
    DropFile,
    /// Do not use this web seed again.
    DropSeed,
}

impl FetchError {
    fn remedy(&self) -> Remedy {
        match self {
            // The whole point of a range request is lost, and a client that takes whole files
            // from a server it asked for a piece would download the torrent over and over.
            FetchError::RangeIgnored | FetchError::WrongRange(_) | FetchError::Denied(_) => {
                Remedy::DropSeed
            }
            FetchError::Missing(_) | FetchError::WrongSize { .. } => Remedy::DropFile,
            FetchError::Status(_)
            | FetchError::WrongLength { .. }
            | FetchError::Request(_)
            | FetchError::Timeout(_) => Remedy::Retry,
        }
    }
}

/// How getting one piece went wrong.
enum PieceError {
    /// A request failed. `file` is the entry of the file list it was for.
    Fetch { file: usize, error: FetchError },
    /// Waiting for the download limits failed; trying again may work.
    Limits(crate::Error),
    /// The piece came, and did not match its hash.
    Corrupt,
    /// Not a failure: someone else took the piece over or completed it while it was being got,
    /// so what the web seed sends for it is of no use. Getting it stopped at once.
    NoLongerOurs,
    /// Something that no server can fix (a write failed, the torrent is shutting down).
    Other(anyhow::Error),
}

/// The made-up address of the `index`th web seed of a torrent, in the range reserved for
/// documentation (RFC 3849) and with port 0, so that it can't be a peer's.
fn web_seed_address(index: usize) -> SocketAddr {
    let index = u16::try_from(index.saturating_add(1)).unwrap_or(u16::MAX);
    SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xb19, 0, 0, 0, 0, index)),
        0,
    )
}

/// Waits for a wake-up, or the timer if there is none: like the requester of a peer, a web seed
/// does not get told of every change that makes a piece wanted.
async fn wait_for(notified: tokio::sync::futures::Notified<'_>) {
    let _ = tokio::time::timeout(IDLE_RECHECK, notified).await;
}

/// What a web seed task knows about its server.
struct SeedState {
    url: Url,
    addr: SocketAddr,
    layout: WebSeedLayout,
    client: reqwest::Client,
    counters: PeerCountersAtomic,
    /// Entries of the file list that the server does not have.
    dropped_files: HashSet<usize>,
    strikes: u32,
    /// Failures in a row that may go away.
    failures: u32,
}

impl SeedState {
    /// Whether the server can give every file that this range of the torrent covers.
    fn can_serve(&self, file_infos: &[crate::file_info::FileInfo], range: Range<u64>) -> bool {
        let Some(segments) = segments(file_infos, range) else {
            return false;
        };
        segments.iter().all(|segment| match segment {
            Segment::Zeros { .. } => true,
            Segment::File { file_index, .. } => {
                !self.dropped_files.contains(file_index)
                    && self.layout.url(&self.url, *file_index).is_some()
            }
        })
    }
}

impl TorrentStateLive {
    /// The task of one web seed: gets pieces from it until the torrent is stopped, the server
    /// turns out to be no good, or it has nothing more that we need.
    pub(super) async fn task_web_seed(
        self: Arc<Self>,
        url: Url,
        index: usize,
    ) -> crate::Result<()> {
        let Some(session) = self.torrent().session.upgrade() else {
            return Ok(());
        };
        let mut seed = SeedState {
            addr: web_seed_address(index),
            layout: WebSeedLayout::new(&self.metadata),
            client: session.web_seed_client().clone(),
            counters: PeerCountersAtomic::default(),
            dropped_files: HashSet::new(),
            strikes: 0,
            failures: 0,
            url,
        };
        drop(session);

        loop {
            // Created before looking, so that a piece that turns up meanwhile is not missed.
            let notified = self.new_pieces_notify.notified();
            if self.is_finished_and_no_active_streams() {
                // Nothing to get now. Selecting more files or streaming wakes this up, and
                // the timer covers what does not.
                wait_for(notified).await;
                continue;
            }
            let Some(piece) = self.acquire_piece_for_web_seed(&seed)? else {
                debug!(url = %seed.url, "web seed: no piece to get from it");
                wait_for(notified).await;
                continue;
            };
            trace!(url = %seed.url, piece = piece.get(), "web seed: getting a piece");

            match self.get_piece_from_web_seed(&seed, piece).await {
                Ok(()) => seed.failures = 0,
                Err(PieceError::NoLongerOurs) => {
                    // Nothing is wrong with the server, and the piece is not ours to release.
                    debug!(url = %seed.url, piece = piece.get(), "web seed: the piece was taken over, not getting it any more");
                }
                Err(PieceError::Other(e)) => {
                    self.release_web_seed_pieces(&seed)?;
                    return Err(crate::Error::Anyhow(e));
                }
                Err(PieceError::Corrupt) => {
                    seed.strikes += 1;
                    self.release_web_seed_pieces(&seed)?;
                    if seed.strikes >= MAX_STRIKES {
                        warn!(url = %seed.url, "web seed sent {} pieces that failed their check, not using it again", seed.strikes);
                        return Ok(());
                    }
                    warn!(url = %seed.url, strikes = seed.strikes, "web seed sent a piece that failed its check");
                }
                Err(PieceError::Limits(error)) => {
                    self.release_web_seed_pieces(&seed)?;
                    let wait = FIRST_BACKOFF
                        .saturating_mul(1 << seed.failures.min(6))
                        .min(MAX_BACKOFF);
                    seed.failures = seed.failures.saturating_add(1);
                    debug!(url = %seed.url, ?wait, "web seed could not wait for the download limits, will retry: {error}");
                    tokio::time::sleep(wait).await;
                }
                Err(PieceError::Fetch { file, error }) => {
                    self.release_web_seed_pieces(&seed)?;
                    match error.remedy() {
                        Remedy::DropSeed => {
                            warn!(url = %seed.url, "not using web seed again: {error}");
                            return Ok(());
                        }
                        Remedy::DropFile => {
                            warn!(url = %seed.url, file, "web seed does not have a file: {error}");
                            seed.dropped_files.insert(file);
                        }
                        Remedy::Retry => {
                            let wait = FIRST_BACKOFF
                                .saturating_mul(1 << seed.failures.min(6))
                                .min(MAX_BACKOFF);
                            seed.failures = seed.failures.saturating_add(1);
                            debug!(url = %seed.url, ?wait, "web seed failed, will retry: {error}");
                            tokio::time::sleep(wait).await;
                        }
                    }
                }
            }
        }
    }

    /// Reserves the next piece that the web seed can give, as a peer's requester does.
    fn acquire_piece_for_web_seed(
        &self,
        seed: &SeedState,
    ) -> crate::Result<Option<ValidPieceIndex>> {
        let result = {
            let mut guard = self.lock_write("acquire_piece_for_web_seed");
            let TorrentStateLocked {
                pieces,
                file_priorities,
                ..
            } = &mut **guard;
            let pieces = pieces.as_mut().ok_or(crate::Error::ChunkTrackerEmpty)?;
            pieces.acquire_piece(AcquireRequest {
                peer: seed.addr,
                peer_avg_time: None,
                priority_pieces: self.streams.iter_next_pieces(&self.lengths),
                file_priorities,
                file_infos: &self.metadata.file_infos,
                peer_has_piece: |piece| {
                    let offset = self.lengths.piece_offset(piece);
                    let end = offset + u64::from(self.lengths.piece_length(piece));
                    seed.can_serve(&self.metadata.file_infos, offset..end)
                        && !self.piece_awaits_layer(piece)
                },
                can_steal: |piece| {
                    self.per_piece_locks[piece.get_usize()]
                        .try_write()
                        .is_some()
                },
            })
        };
        // With the lock released, as for peers.
        match result {
            AcquireResult::Reserved(piece) => Ok(Some(piece)),
            AcquireResult::Stolen { piece, from_peer } => {
                debug!(%from_peer, piece = piece.get(), "web seed took a piece over");
                self.peers.on_steal(from_peer, seed.addr, piece);
                Ok(Some(piece))
            }
            AcquireResult::NoneAvailable => Ok(None),
        }
    }

    /// Gives the pieces that the web seed had reserved back, for others to get.
    fn release_web_seed_pieces(&self, seed: &SeedState) -> crate::Result<()> {
        let released = self
            .lock_write("release_web_seed_pieces")
            .get_pieces_mut()?
            .release_pieces_owned_by(seed.addr);
        if released > 0 {
            self.new_pieces_notify.notify_waiters();
        }
        Ok(())
    }

    /// Whether the piece is still reserved for the web seed: it is not if a peer stole it or
    /// someone completed it.
    fn web_seed_owns_piece(
        &self,
        seed: &SeedState,
        piece: ValidPieceIndex,
    ) -> anyhow::Result<bool> {
        Ok(self
            .lock_read("web_seed_owns_piece")
            .get_pieces()?
            .get_inflight(piece)
            .is_some_and(|inflight| inflight.peer == seed.addr))
    }

    /// Gets all of a piece from the web seed, and has it written and checked.
    ///
    /// The bytes are not collected: they are cut into chunks as they come in and each chunk is
    /// written at once, so what is held is a chunk and a part of an HTTP body, however long the
    /// piece is.
    async fn get_piece_from_web_seed(
        &self,
        seed: &SeedState,
        piece: ValidPieceIndex,
    ) -> Result<(), PieceError> {
        let offset = self.lengths.piece_offset(piece);
        let len = u64::from(self.lengths.piece_length(piece));
        let parts = segments(&self.metadata.file_infos, offset..offset + len)
            .context("bug: the piece is not in the file list")
            .map_err(PieceError::Other)?;

        let mut writer = PieceWriter {
            state: self,
            seed,
            assembler: ChunkAssembler::new(self.lengths.iter_chunk_infos(piece)),
        };
        for part in parts {
            match part {
                Segment::Zeros { len } => writer.push_zeros(len).await?,
                Segment::File {
                    file_index,
                    range_in_file,
                } => {
                    // Asking a server for bytes that are of no use is a waste of its time and
                    // ours: look before each request.
                    if !self
                        .web_seed_owns_piece(seed, piece)
                        .map_err(PieceError::Other)?
                    {
                        return Err(PieceError::NoLongerOurs);
                    }
                    let url = seed
                        .layout
                        .url(&seed.url, file_index)
                        .context("bug: asked for a file that has no URL")
                        .map_err(PieceError::Other)?;
                    let file_len = self.metadata.file_infos[file_index].len;
                    self.fetch_range(seed, &url, file_len, range_in_file, &mut writer)
                        .await
                        .map_err(|error| match error {
                            RangeError::Fetch(error) => PieceError::Fetch {
                                file: file_index,
                                error,
                            },
                            RangeError::Piece(error) => error,
                        })?;
                }
            }
        }
        if !writer.assembler.is_complete() {
            return Err(PieceError::Other(anyhow::anyhow!(
                "bug: the parts of piece {} do not add up to its {len} bytes",
                piece.get(),
            )));
        }
        Ok(())
    }

    /// Reads `range` of the file at `url` and gives it to `writer`.
    async fn fetch_range<I: Iterator<Item = ChunkInfo>>(
        &self,
        seed: &SeedState,
        url: &Url,
        file_len: u64,
        range: Range<u64>,
        writer: &mut PieceWriter<'_, I>,
    ) -> Result<(), RangeError> {
        let expected = range.end - range.start;
        let mut response =
            tokio::time::timeout(READ_TIMEOUT, send_range_request(&seed.client, url, &range))
                .await
                .map_err(|_| FetchError::Timeout(READ_TIMEOUT))??;

        match response.status() {
            StatusCode::PARTIAL_CONTENT => {}
            StatusCode::OK => return Err(FetchError::RangeIgnored.into()),
            status @ (StatusCode::NOT_FOUND
            | StatusCode::GONE
            | StatusCode::RANGE_NOT_SATISFIABLE) => return Err(FetchError::Missing(status).into()),
            status @ (StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) => {
                return Err(FetchError::Denied(status).into());
            }
            status => return Err(FetchError::Status(status).into()),
        }

        let content_range = response
            .headers()
            .get(reqwest::header::CONTENT_RANGE)
            .and_then(|value| value.to_str().ok())
            .and_then(parse_content_range)
            .ok_or_else(|| FetchError::WrongRange("no usable Content-Range".to_owned()))?;
        if content_range.first != range.start || content_range.last != range.end - 1 {
            return Err(FetchError::WrongRange(format!(
                "asked for bytes {}-{}, got {}-{}",
                range.start,
                range.end - 1,
                content_range.first,
                content_range.last
            ))
            .into());
        }
        if let Some(total) = content_range.total
            && total != file_len
        {
            return Err(FetchError::WrongSize {
                got: total,
                expected: file_len,
            }
            .into());
        }

        let mut got = 0u64;
        loop {
            let part = tokio::time::timeout(READ_TIMEOUT, response.chunk())
                .await
                .map_err(|_| FetchError::Timeout(READ_TIMEOUT))?
                .map_err(FetchError::Request)?;
            let Some(part) = part else {
                break;
            };
            got += part.len() as u64;
            if got > expected {
                return Err(FetchError::WrongLength { got, expected }.into());
            }
            writer.push(&part).await?;
        }
        if got != expected {
            return Err(FetchError::WrongLength { got, expected }.into());
        }
        Ok(())
    }
}

/// Sends the request for `range` of a file, and gives the answer once its head is in.
///
/// This is the only place where the web seed task sends a request.
async fn send_range_request(
    client: &reqwest::Client,
    url: &Url,
    range: &Range<u64>,
) -> Result<reqwest::Response, FetchError> {
    client
        .get(url.clone())
        .header(
            reqwest::header::RANGE,
            format!("bytes={}-{}", range.start, range.end - 1),
        )
        .send()
        .await
        .map_err(FetchError::Request)
}

/// Why reading a range for a piece stopped.
enum RangeError {
    Fetch(FetchError),
    Piece(PieceError),
}

impl From<FetchError> for RangeError {
    fn from(error: FetchError) -> Self {
        RangeError::Fetch(error)
    }
}

impl From<PieceError> for RangeError {
    fn from(error: PieceError) -> Self {
        RangeError::Piece(error)
    }
}

/// Takes the bytes of a piece as they come and writes them chunk by chunk.
struct PieceWriter<'a, I> {
    state: &'a TorrentStateLive,
    seed: &'a SeedState,
    assembler: ChunkAssembler<I>,
}

/// Zeros for the padding of a torrent, which is never asked of a server.
static ZEROS: [u8; CHUNK_SIZE as usize] = [0; CHUNK_SIZE as usize];

impl<I: Iterator<Item = ChunkInfo>> PieceWriter<'_, I> {
    /// `len` zero bytes, as padding gives them.
    async fn push_zeros(&mut self, mut len: u64) -> Result<(), PieceError> {
        while len > 0 {
            let step = ZEROS.len().min(usize::try_from(len).unwrap_or(usize::MAX));
            self.push(&ZEROS[..step]).await?;
            len -= u64::try_from(step).unwrap_or(len);
        }
        Ok(())
    }

    /// Takes the next bytes of the piece, and writes the chunks that they complete.
    async fn push(&mut self, mut bytes: &[u8]) -> Result<(), PieceError> {
        loop {
            let next = self
                .assembler
                .next_chunk(&mut bytes)
                .map_err(|e| PieceError::Other(anyhow::anyhow!("bug: {e}")))?;
            let Some((chunk, block)) = next else {
                return Ok(());
            };
            Self::write_chunk(self.state, self.seed, chunk, block).await?;
        }
    }

    async fn write_chunk(
        state: &TorrentStateLive,
        seed: &SeedState,
        chunk: ChunkInfo,
        block: &[u8],
    ) -> Result<(), PieceError> {
        // Like for a peer: a chunk of nothing but padding is not part of the download.
        if state.padding.is_padding_chunk(&state.lengths, &chunk) {
            return Ok(());
        }
        state
            .wait_for_download_ratelimits(chunk.size)
            .await
            .map_err(PieceError::Limits)?;
        let message = Piece::from_data(chunk.piece_index.get(), chunk.offset, block);
        let written = state
            .torrent()
            .spawner
            .block_in_place_with_semaphore(|| {
                write_to_disk(state, seed.addr, &seed.counters, &message, &chunk)
            })
            .await;
        let corrupt = match written {
            Ok(WriteOutcome::Accepted) => false,
            // Stolen or completed by someone else: nothing was written, so nothing is counted,
            // and the rest of the piece is not worth getting.
            Ok(WriteOutcome::NotOurs) => return Err(PieceError::NoLongerOurs),
            Err(e) if e.downcast_ref::<CorruptPiece>().is_some() => true,
            Err(e) => {
                return Err(PieceError::Other(e.context(format!(
                    "error processing a chunk of a web seed: {chunk:?}"
                ))));
            }
        };
        let size = u64::from(chunk.size);
        seed.counters
            .fetched_bytes
            .fetch_add(size, Ordering::Relaxed);
        seed.counters.fetched_chunks.fetch_add(1, Ordering::Relaxed);
        state.stats.fetched_bytes.fetch_add(size, Ordering::Relaxed);
        state
            .session_stats
            .counters
            .fetched_bytes
            .fetch_add(size, Ordering::Relaxed);
        if corrupt {
            return Err(PieceError::Corrupt);
        }
        Ok(())
    }
}

/// The part of a `Content-Range: bytes first-last/total` header that is used.
#[derive(Debug, PartialEq, Eq)]
struct ContentRange {
    first: u64,
    last: u64,
    /// `None` when the server does not know (`*`).
    total: Option<u64>,
}

fn parse_content_range(value: &str) -> Option<ContentRange> {
    let rest = value.trim().strip_prefix("bytes")?.trim_start();
    let (range, total) = rest.split_once('/')?;
    let (first, last) = range.split_once('-')?;
    Some(ContentRange {
        first: first.trim().parse().ok()?,
        last: last.trim().parse().ok()?,
        total: match total.trim() {
            "*" => None,
            total => Some(total.parse().ok()?),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_range_headers_are_read() {
        assert_eq!(
            parse_content_range("bytes 0-99/1000"),
            Some(ContentRange {
                first: 0,
                last: 99,
                total: Some(1000)
            })
        );
        assert_eq!(
            parse_content_range(" bytes  5-9/* "),
            Some(ContentRange {
                first: 5,
                last: 9,
                total: None
            })
        );
        for bad in [
            "",
            "bytes",
            "bytes 1-2",
            "bytes */100",
            "bytes a-2/3",
            "bytes 1-b/3",
            "items 1-2/3",
            "bytes 1-2/x",
            "bytes -1-2/3",
        ] {
            assert_eq!(parse_content_range(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn each_failure_has_the_remedy_that_fits_it() {
        let status = |code: u16| StatusCode::from_u16(code).unwrap();
        let remedy = |error: FetchError| match error.remedy() {
            Remedy::Retry => "retry",
            Remedy::DropFile => "file",
            Remedy::DropSeed => "seed",
        };
        // A server that answers a range with the whole file would be asked for the whole
        // file again for every piece.
        assert_eq!(remedy(FetchError::RangeIgnored), "seed");
        assert_eq!(remedy(FetchError::WrongRange(String::new())), "seed");
        assert_eq!(remedy(FetchError::Denied(status(403))), "seed");
        assert_eq!(remedy(FetchError::Missing(status(404))), "file");
        assert_eq!(
            remedy(FetchError::WrongSize {
                got: 1,
                expected: 2
            }),
            "file"
        );
        assert_eq!(remedy(FetchError::Status(status(503))), "retry");
        assert_eq!(
            remedy(FetchError::WrongLength {
                got: 1,
                expected: 2
            }),
            "retry"
        );
        assert_eq!(remedy(FetchError::Timeout(READ_TIMEOUT)), "retry");
    }

    #[test]
    fn a_web_seed_has_an_address_of_its_own_that_no_peer_has() {
        let a = web_seed_address(0);
        let b = web_seed_address(1);
        assert_ne!(a, b);
        assert_eq!(a.port(), 0);
        assert!(a.ip().to_string().starts_with("2001:db8:"));
        assert_ne!(web_seed_address(usize::MAX), web_seed_address(0));
    }
}
