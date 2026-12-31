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
use librqbit_core::lengths::ValidPieceIndex;
use peer_binary_protocol::Piece;
use reqwest::StatusCode;
use tracing::{debug, trace, warn};
use url::Url;

use crate::{
    piece_tracker::{AcquireRequest, AcquireResult},
    web_seed::{Segment, WebSeedLayout, segments},
};

use super::{
    TorrentStateLive, TorrentStateLocked,
    peer::stats::atomic::PeerCountersAtomic,
    piece_receive::{CorruptPiece, write_to_disk},
};

/// How long the server may take to answer, or to send the next part of the answer.
const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// The wait after the first failure that may go away, doubled for each one that follows.
const FIRST_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// How long a web seed with nothing to do waits before it looks again.
const IDLE_RECHECK: Duration = Duration::from_secs(5);

/// A web seed that sent this many pieces that failed their check is not used again.
const MAX_STRIKES: u32 = 3;

/// The size of what is taken from the download limits at a time: one chunk, the most that the
/// limits are asked for.
const LIMIT_STEP: usize = 16384;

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
    #[error("waiting for the download limits: {0}")]
    Limits(#[source] crate::Error),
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
            | FetchError::Timeout(_)
            | FetchError::Limits(_) => Remedy::Retry,
        }
    }
}

/// How getting one piece went wrong.
enum PieceError {
    /// A request failed. `file` is the entry of the file list it was for.
    Fetch { file: usize, error: FetchError },
    /// The piece came, and did not match its hash.
    Corrupt,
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

    /// Gets all of a piece from the web seed, and has it written and checked.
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

        let mut data = Vec::with_capacity(self.lengths.piece_length(piece) as usize);
        for part in parts {
            match part {
                Segment::Zeros { len } => {
                    // Padding is never longer than the piece that holds it.
                    data.resize(data.len() + part_len(len), 0)
                }
                Segment::File {
                    file_index,
                    range_in_file,
                } => {
                    let url = seed
                        .layout
                        .url(&seed.url, file_index)
                        .context("bug: asked for a file that has no URL")
                        .map_err(PieceError::Other)?;
                    let file_len = self.metadata.file_infos[file_index].len;
                    self.fetch_range(seed, &url, file_len, range_in_file, &mut data)
                        .await
                        .map_err(|error| PieceError::Fetch {
                            file: file_index,
                            error,
                        })?;
                }
            }
        }
        if data.len() as u64 != len {
            return Err(PieceError::Other(anyhow::anyhow!(
                "bug: the parts of piece {} add up to {} bytes, not {len}",
                piece.get(),
                data.len()
            )));
        }

        self.stats.fetched_bytes.fetch_add(len, Ordering::Relaxed);
        self.session_stats
            .counters
            .fetched_bytes
            .fetch_add(len, Ordering::Relaxed);

        for chunk in self.lengths.iter_chunk_infos(piece) {
            let block = &data[chunk.offset as usize..(chunk.offset + chunk.size) as usize];
            let message = Piece::from_data(piece.get(), chunk.offset, block);
            let written = self
                .torrent()
                .spawner
                .block_in_place_with_semaphore(|| {
                    write_to_disk(self, seed.addr, &seed.counters, &message, &chunk)
                })
                .await;
            if let Err(e) = written {
                return Err(match e.downcast_ref::<CorruptPiece>() {
                    Some(_) => PieceError::Corrupt,
                    None => PieceError::Other(
                        e.context(format!("error processing a chunk of a web seed: {chunk:?}")),
                    ),
                });
            }
        }
        Ok(())
    }

    /// Appends `range` of the file at `url` to `data`.
    async fn fetch_range(
        &self,
        seed: &SeedState,
        url: &Url,
        file_len: u64,
        range: Range<u64>,
        data: &mut Vec<u8>,
    ) -> Result<(), FetchError> {
        let expected = range.end - range.start;
        let request = seed
            .client
            .get(url.clone())
            .header(
                reqwest::header::RANGE,
                format!("bytes={}-{}", range.start, range.end - 1),
            )
            .send();
        let mut response = tokio::time::timeout(READ_TIMEOUT, request)
            .await
            .map_err(|_| FetchError::Timeout(READ_TIMEOUT))?
            .map_err(FetchError::Request)?;

        match response.status() {
            StatusCode::PARTIAL_CONTENT => {}
            StatusCode::OK => return Err(FetchError::RangeIgnored),
            status @ (StatusCode::NOT_FOUND
            | StatusCode::GONE
            | StatusCode::RANGE_NOT_SATISFIABLE) => return Err(FetchError::Missing(status)),
            status @ (StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) => {
                return Err(FetchError::Denied(status));
            }
            status => return Err(FetchError::Status(status)),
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
            )));
        }
        if let Some(total) = content_range.total
            && total != file_len
        {
            return Err(FetchError::WrongSize {
                got: total,
                expected: file_len,
            });
        }

        let before = data.len();
        loop {
            let part = tokio::time::timeout(READ_TIMEOUT, response.chunk())
                .await
                .map_err(|_| FetchError::Timeout(READ_TIMEOUT))?
                .map_err(FetchError::Request)?;
            let Some(part) = part else {
                break;
            };
            let got = (data.len() - before + part.len()) as u64;
            if got > expected {
                return Err(FetchError::WrongLength { got, expected });
            }
            for step in part.chunks(LIMIT_STEP) {
                self.wait_for_download_ratelimits(u32::try_from(step.len()).unwrap_or(u32::MAX))
                    .await
                    .map_err(FetchError::Limits)?;
            }
            data.extend_from_slice(&part);
        }
        let got = (data.len() - before) as u64;
        if got != expected {
            data.truncate(before);
            return Err(FetchError::WrongLength { got, expected });
        }
        Ok(())
    }
}

/// The length of a part that lies within a piece, which is far below `usize::MAX`.
fn part_len(len: u64) -> usize {
    usize::try_from(len).unwrap_or(usize::MAX)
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
