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
//!
//! # Batches
//!
//! A web seed reserves a run of consecutive pieces that lie in one file, up to
//! `WebSeedOptions::max_batch_bytes`, and gets all of them with one `Range` request: the body of
//! the answer is cut into pieces as it comes in, and each piece goes through exactly what a piece
//! got on its own goes through (chunks are written as they arrive, the piece is checked when its
//! last chunk is written, a piece that fails is a strike, a piece that was taken over by someone
//! else is dropped without being written). What is held is a chunk, not a piece and not a batch.
//! The reservations of a batch are all given back whichever way the task ends.

use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    ops::Range,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use anyhow::Context;
use librqbit_core::spawn_utils::spawn_with_cancel;
use librqbit_core::{
    constants::CHUNK_SIZE,
    lengths::{ChunkInfo, ValidPieceIndex},
};
use peer_binary_protocol::Piece;
use reqwest::StatusCode;
use tokio_util::sync::CancellationToken;
use tracing::{debug, debug_span, trace, warn};
use url::Url;

use crate::{
    WebSeedOptions,
    piece_tracker::{AcquireRequest, AcquireResult, PieceTracker},
    session::{WebSeedHttp, web_seed_http::WebSeedHttpError},
    torrent_state::web_seeds::{WebSeedId, WebSeedWorker},
    url_redact::redact_url,
    web_seed::{Segment, WebSeedLayout, batch_span, segments},
    web_seed_status::{WebSeedDisabledReason, WebSeedFailureKind, WebSeedStatus},
};

use self::{
    blocked::BlockedFiles,
    chunker::{ChunkAssembler, bytes_from_server},
    stream::ServerStream,
    timing::{Backoff, Strikes, TransferBudget},
};
use super::{
    TorrentStateLive, TorrentStateLocked,
    peer::stats::atomic::PeerCountersAtomic,
    piece_receive::{CorruptPiece, WriteOutcome, write_to_disk_counting},
};

#[cfg(test)]
mod batch_tests;
mod blocked;
mod chunker;
#[cfg(test)]
mod exit_tests;
#[cfg(test)]
mod steal_tests;
mod stream;
mod timing;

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
    /// The request could not be made, or the body broke off. If it is the address policy that
    /// refused the URL, a redirect, or what a name resolves to, see
    /// [`WebSeedHttpError::is_permanent`].
    #[error("request failed: {0}")]
    Request(#[source] WebSeedHttpError),
    #[error("nothing from the server for {0:?}")]
    Timeout(Duration),
    #[error(
        "the server sent {got} of the {expected} bytes asked and used up the {allowed:?} that the request may take"
    )]
    TooSlow {
        got: u64,
        expected: u64,
        allowed: Duration,
    },
    #[error("the answer is encoded ({0:?}), which no range of the file is")]
    Encoded(String),
}

/// What to do about a failed request.
enum Remedy {
    /// Try again later: the failure may go away.
    Retry,
    /// Do not ask for this file again, the others may be fine.
    DropFile,
    /// Do not use this web seed again, for this reason (which is what the statistics say).
    DropSeed(WebSeedDisabledReason),
}

impl FetchError {
    /// What kind of failure this is, for the statistics.
    fn kind(&self) -> WebSeedFailureKind {
        match self {
            FetchError::RangeIgnored => WebSeedFailureKind::RangeIgnored,
            FetchError::Missing(_) => WebSeedFailureKind::NotFound,
            FetchError::WrongSize { .. } => WebSeedFailureKind::WrongSize,
            FetchError::Denied(_) => WebSeedFailureKind::Denied,
            FetchError::Status(_) => WebSeedFailureKind::BadStatus,
            FetchError::WrongRange(_) => WebSeedFailureKind::WrongRange,
            FetchError::WrongLength { .. } => WebSeedFailureKind::WrongLength,
            FetchError::Request(error) if error.is_permanent() => WebSeedFailureKind::AddressPolicy,
            FetchError::Request(_) => WebSeedFailureKind::Request,
            FetchError::Timeout(_) => WebSeedFailureKind::Timeout,
            FetchError::TooSlow { .. } => WebSeedFailureKind::TooSlow,
            FetchError::Encoded(_) => WebSeedFailureKind::Encoded,
        }
    }

    fn remedy(&self) -> Remedy {
        match self {
            // The whole point of a range request is lost, and a client that takes whole files
            // from a server it asked for a piece would download the torrent over and over.
            FetchError::RangeIgnored => Remedy::DropSeed(WebSeedDisabledReason::RangeIgnored),
            FetchError::WrongRange(_) => Remedy::DropSeed(WebSeedDisabledReason::WrongRange),
            FetchError::Denied(_) => Remedy::DropSeed(WebSeedDisabledReason::Denied),
            FetchError::Encoded(_) => Remedy::DropSeed(WebSeedDisabledReason::Encoded),
            // The policy refused the URL (or a redirect) for a reason that does not change:
            // no later try will be allowed either. A name whose lookup may change is a retry.
            FetchError::Request(error) if error.is_permanent() => {
                Remedy::DropSeed(WebSeedDisabledReason::AddressPolicy)
            }
            FetchError::Missing(_) | FetchError::WrongSize { .. } => Remedy::DropFile,
            FetchError::Status(_)
            | FetchError::WrongLength { .. }
            | FetchError::Request(_)
            | FetchError::Timeout(_)
            | FetchError::TooSlow { .. } => Remedy::Retry,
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
    /// Not a failure: the server answered with less of the range than was asked (which a server
    /// may do, a range is a request that it may answer in part) and what it sent holds no more
    /// of the pieces that are waiting. They are given back and asked for again.
    AnswerEnds,
    /// Something that no server can fix (a write failed, the torrent is shutting down).
    Other(anyhow::Error),
}

/// What ended a batch before its last piece.
enum BatchStop {
    /// A request failed. `file` is the entry of the file list it was for.
    Fetch { file: usize, error: FetchError },
    /// Waiting for the download limits failed; trying again may work.
    Limits(crate::Error),
    /// A piece of the batch used up the strikes of the web seed.
    Banned,
    /// Something that no server can fix (a write failed, the torrent is shutting down).
    Other(anyhow::Error),
}

/// How a batch that did not fail ended.
#[derive(Debug, PartialEq, Eq)]
enum Completion {
    /// Every piece of it was dealt with (got, or taken over by someone else).
    All,
    /// It stopped with pieces left: they are still reserved and are to be given back.
    Cut,
}

/// How a web seed stands with its server: what it keeps count of while it runs.
struct Standing {
    /// Pieces that failed their check.
    strikes: Strikes,
    /// The wait after failures in a row that may go away.
    backoff: Backoff,
}

/// Which of the pieces of a batch that are still to come are the web seed's.
struct Ownership {
    /// The next one.
    first: bool,
    /// Any of them.
    any: bool,
}

/// The made-up address of the web seed with id `index` (never reused in a torrent, see
/// `torrent_state::web_seeds`), in the range reserved for documentation (RFC 3849) and with
/// port 0, so that it can't be a peer's. The id fills the 64 low bits: seeds that are added and
/// removed over and over never get the same address.
fn web_seed_address(index: usize) -> SocketAddr {
    let index = u64::try_from(index)
        .unwrap_or(u64::MAX - 1)
        .saturating_add(1);
    let [a, b, c, d] = [48, 32, 16, 0].map(|shift| ((index >> shift) & 0xffff) as u16);
    SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xb19, 0, a, b, c, d)),
        0,
    )
}

/// The address of the web seed with this id.
#[cfg(test)]
pub(crate) fn web_seed_address_of(id: WebSeedId) -> SocketAddr {
    web_seed_address(id.get())
}

/// What a web seed task knows about its server.
struct SeedState {
    url: Url,
    /// The URL as it may be written in a log line or a message (no query string, no userinfo,
    /// see [`redact_url`]). `url` is only for the requests.
    shown: String,
    addr: SocketAddr,
    layout: WebSeedLayout,
    /// The only way this task reaches a server: it judges every URL by the address policy.
    http: WebSeedHttp,
    options: WebSeedOptions,
    counters: PeerCountersAtomic,
    /// Entries of the file list that the server can't give: those with no usable URL, and those
    /// that it turned out not to have.
    blocked: BlockedFiles,
    /// What is said about this web seed to whoever asks: only this task writes to it.
    status: Arc<WebSeedStatus>,
}

impl SeedState {
    /// Waits for a wake-up, or the timer if there is none: like the requester of a peer, a web
    /// seed does not get told of every change that makes a piece wanted.
    async fn wait_for(&self, notified: tokio::sync::futures::Notified<'_>) {
        let _ = tokio::time::timeout(self.options.idle_recheck, notified).await;
    }
}

/// Why a web seed task ended on its own (it also ends when the torrent is stopped, which
/// cancels it).
#[derive(Debug, thiserror::Error)]
enum WebSeedExit {
    #[error("not using web seed again: {0}")]
    Dropped(FetchError),
    #[error("not using web seed again: {strikes} of its pieces failed their check")]
    Banned { strikes: u32 },
    #[error("the session is gone")]
    SessionGone,
}

/// Holds the pieces that a web seed has reserved for as long as the task lives: whichever way
/// the task ends (an error, a ban, being cancelled with the torrent), they are given back, for
/// others to get.
struct Reservations<'a> {
    state: &'a TorrentStateLive,
    addr: SocketAddr,
}

impl Drop for Reservations<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.state.release_pieces_of(self.addr) {
            // The torrent is being torn down: nothing is left to give back to.
            debug!(addr = %self.addr, "web seed: could not give its pieces back: {error:#}");
        }
    }
}

impl TorrentStateLive {
    /// Starts the task of one web seed. The only place where one is started: both the start of
    /// the torrent and adding a web seed to a live torrent come through here.
    ///
    /// The task ends when the returned worker is cancelled, or the torrent is paused or stopped
    /// (its token is the parent of the worker's), or by itself if the server turns out to be no
    /// good. Whichever way it ends, it gives back the pieces it had reserved before the worker
    /// is `finished`.
    pub(crate) fn spawn_web_seed(
        self: &Arc<Self>,
        id: WebSeedId,
        url: &Url,
        status: Arc<WebSeedStatus>,
    ) -> WebSeedWorker {
        let cancel = self.cancellation_token.child_token();
        let finished = CancellationToken::new();
        let done = finished.clone().drop_guard();
        let state = self.clone();
        let task_url = url.clone();
        // Not the URL itself: its query string can be a secret.
        let shown = redact_url(url);
        spawn_with_cancel(
            debug_span!(parent: self.shared.span.clone(), "web_seed", url = %shown),
            format!("[{}]web_seed {shown}", self.shared.id),
            cancel.clone(),
            async move {
                // Declared before the task is made, so that it is dropped after it: after the
                // reservations of the task have been given back.
                let _done = done;
                state.task_web_seed(task_url, id.get(), status).await
            },
        );
        WebSeedWorker::new(cancel, finished)
    }

    /// The task of one web seed, see [`Self::run_web_seed`]. Says once why it ended.
    pub(super) async fn task_web_seed(
        self: Arc<Self>,
        url: Url,
        index: usize,
        status: Arc<WebSeedStatus>,
    ) -> crate::Result<()> {
        let shown = redact_url(&url);
        match self.run_web_seed(url, index, status).await? {
            WebSeedExit::SessionGone => debug!(url = %shown, "web seed: the session is gone"),
            exit => warn!(url = %shown, "{exit}"),
        }
        Ok(())
    }

    /// Gets pieces from one web seed until the torrent is stopped (the task is cancelled), the
    /// server turns out to be no good, or something fails that no server can fix. What happens
    /// is recorded in `status`.
    async fn run_web_seed(
        &self,
        url: Url,
        index: usize,
        status: Arc<WebSeedStatus>,
    ) -> crate::Result<WebSeedExit> {
        let Some(session) = self.torrent().session.upgrade() else {
            return Ok(WebSeedExit::SessionGone);
        };
        // However the task ends, what it was in the middle of is not left in the status.
        let _run = status.start();
        let options = session.web_seed_options().clone();
        let layout = WebSeedLayout::new(&self.metadata);
        let mut seed = SeedState {
            addr: web_seed_address(index),
            blocked: BlockedFiles::new(&self.metadata.file_infos, |file| {
                layout.url(&url, file).is_some()
            }),
            layout,
            http: session.web_seed_http().clone(),
            counters: PeerCountersAtomic::default(),
            options,
            shown: redact_url(&url),
            url,
            status,
        };
        drop(session);
        let _reservations = Reservations {
            state: self,
            addr: seed.addr,
        };
        if seed.blocked.all_blocked(&self.metadata.file_infos) {
            // No file can be asked for: nothing will ever be fetched.
            seed.status.disabled(WebSeedDisabledReason::NoFiles);
        }

        let mut standing = Standing {
            strikes: Strikes::new(seed.options.max_strikes),
            backoff: Backoff::new(seed.options.first_backoff, seed.options.max_backoff),
        };
        let exit = self.web_seed_loop(&mut seed, &mut standing).await;
        if let Err(error) = &exit {
            // Not the server's doing, and nothing that another try would change.
            seed.status.error(&error);
            seed.status.disabled(WebSeedDisabledReason::InternalError);
        }
        exit
    }

    /// The work of [`Self::run_web_seed`]: reserve a batch of pieces, get it, deal with what went
    /// wrong.
    async fn web_seed_loop(
        &self,
        seed: &mut SeedState,
        standing: &mut Standing,
    ) -> crate::Result<WebSeedExit> {
        loop {
            // Created before looking, so that a piece that turns up meanwhile is not missed.
            let notified = self.new_pieces_notify.notified();
            if self.is_finished_and_no_active_streams() {
                // Nothing to get now. What makes a piece wanted (selecting files, starting a
                // stream, a piece that was given back) signals `new_pieces_notify`, which wakes
                // this up; the timer is only the backstop for what does not signal.
                seed.wait_for(notified).await;
                continue;
            }
            let Some(batch) = self.acquire_batch_for_web_seed(seed)? else {
                debug!(url = %seed.shown, "web seed: no piece to get from it");
                seed.wait_for(notified).await;
                continue;
            };
            trace!(url = %seed.shown, piece = batch[0].get(), pieces = batch.len(), "web seed: getting pieces");
            // Until the stream gets to another piece, this is the one that is being got.
            seed.status.fetching(batch[0].get());

            match self.get_batch_from_web_seed(seed, standing, &batch).await {
                Ok(Completion::All) => seed.status.idle(),
                Ok(Completion::Cut) => {
                    // Nothing is wrong with the server: what was not got is given back for
                    // others (or for the next request) to get.
                    self.release_pieces_of(seed.addr)?;
                    seed.status.idle();
                }
                Err(BatchStop::Other(e)) => {
                    // The reservations are given back as this returns.
                    return Err(crate::Error::Anyhow(e));
                }
                Err(BatchStop::Banned) => {
                    self.release_pieces_of(seed.addr)?;
                    return Ok(WebSeedExit::Banned {
                        strikes: standing.strikes.count(),
                    });
                }
                Err(BatchStop::Limits(error)) => {
                    self.release_pieces_of(seed.addr)?;
                    let wait = standing.backoff.failed();
                    seed.status
                        .failed(WebSeedFailureKind::DownloadLimits, &error);
                    seed.status
                        .backing_off(wait, WebSeedFailureKind::DownloadLimits);
                    debug!(url = %seed.shown, ?wait, "web seed could not wait for the download limits, will retry: {error}");
                    tokio::time::sleep(wait).await;
                    seed.status.idle();
                }
                Err(BatchStop::Fetch { file, error }) => {
                    self.release_pieces_of(seed.addr)?;
                    seed.status.failed(error.kind(), &error);
                    match error.remedy() {
                        Remedy::DropSeed(reason) => {
                            seed.status.disabled(reason);
                            return Ok(WebSeedExit::Dropped(error));
                        }
                        Remedy::DropFile => {
                            warn!(url = %seed.shown, file, "web seed does not have a file: {error}");
                            seed.blocked.block(file);
                            if seed.blocked.all_blocked(&self.metadata.file_infos) {
                                seed.status.disabled(WebSeedDisabledReason::NoFiles);
                            } else {
                                seed.status.idle();
                            }
                        }
                        Remedy::Retry => {
                            let wait = standing.backoff.failed();
                            seed.status.backing_off(wait, error.kind());
                            debug!(url = %seed.shown, ?wait, "web seed failed, will retry: {error}");
                            tokio::time::sleep(wait).await;
                            seed.status.idle();
                        }
                    }
                }
            }
        }
    }

    /// Whether the web seed can give this piece: the files it has bytes of are not blocked, and
    /// the piece can be checked once it is there.
    fn web_seed_can_give(&self, seed: &SeedState, piece: ValidPieceIndex) -> bool {
        let offset = self.lengths.piece_offset(piece);
        let end = offset + u64::from(self.lengths.piece_length(piece));
        seed.blocked
            .can_serve(&self.metadata.file_infos, offset..end)
            && !self.piece_awaits_layer(piece)
    }

    /// Reserves the next piece that the web seed can give, as a peer's requester does, and the
    /// pieces next to it that go with it in one request. Gives them all, in the order of the
    /// torrent.
    ///
    /// The other pieces are the ones that come right after (and, with room left, right before)
    /// the first in the torrent, in the same file (see [`batch_span`]), that are waiting for
    /// someone to get them (selected, not had, not reserved) and that the web seed can give,
    /// while the bytes of the pieces stay within `max_batch_bytes` (a batch is never shorter than
    /// one piece). Nothing is stolen for them. The batch is in the order of the torrent.
    fn acquire_batch_for_web_seed(
        &self,
        seed: &SeedState,
    ) -> crate::Result<Option<Vec<ValidPieceIndex>>> {
        let (result, neighbours) = {
            let mut guard = self.lock_write("acquire_piece_for_web_seed");
            let TorrentStateLocked {
                pieces,
                file_priorities,
                ..
            } = &mut **guard;
            let pieces = pieces.as_mut().ok_or(crate::Error::ChunkTrackerEmpty)?;
            let result = pieces.acquire_piece(AcquireRequest {
                peer: seed.addr,
                peer_avg_time: None,
                priority_pieces: self.streams.iter_next_pieces(&self.lengths),
                file_priorities,
                file_infos: &self.metadata.file_infos,
                peer_has_piece: |piece| self.web_seed_can_give(seed, piece),
                can_steal: |piece| {
                    self.per_piece_locks[piece.get_usize()]
                        .try_write()
                        .is_some()
                },
            });
            let neighbours = match &result {
                AcquireResult::Reserved(first) => self.reserve_neighbours(seed, pieces, *first),
                _ => (Vec::new(), Vec::new()),
            };
            (result, neighbours)
        };
        // With the lock released, as for peers.
        match result {
            AcquireResult::Reserved(piece) => {
                let (before, after) = neighbours;
                let mut batch = before;
                batch.push(piece);
                batch.extend(after);
                Ok(Some(batch))
            }
            AcquireResult::Stolen { piece, from_peer } => {
                debug!(%from_peer, piece = piece.get(), "web seed took a piece over");
                self.peers.on_steal(from_peer, seed.addr, piece);
                Ok(Some(vec![piece]))
            }
            AcquireResult::NoneAvailable => Ok(None),
        }
    }

    /// Reserves the pieces that go with `first` in one request, see
    /// [`Self::acquire_batch_for_web_seed`]: those after it, as many as fit, and then those
    /// before it with what room is left (the order in which a file is got has its last piece
    /// early, and that one has nothing after it). Gives those before, in the order of the
    /// torrent, and those after. With the torrent's lock held, so it does not wait for anything
    /// and builds no URLs.
    fn reserve_neighbours(
        &self,
        seed: &SeedState,
        pieces: &mut PieceTracker,
        first: ValidPieceIndex,
    ) -> (Vec<ValidPieceIndex>, Vec<ValidPieceIndex>) {
        let first_start = self.lengths.piece_offset(first);
        let first_len = u64::from(self.lengths.piece_length(first));
        let Some(span) = batch_span(
            &self.metadata.file_infos,
            first_start..first_start + first_len,
        ) else {
            return (Vec::new(), Vec::new());
        };
        // Reserves `candidate` if it goes with the batch, which has `bytes` so far.
        let mut take = |candidate: ValidPieceIndex, bytes: &mut u64| {
            let start = self.lengths.piece_offset(candidate);
            let len = u64::from(self.lengths.piece_length(candidate));
            if *bytes + len > seed.options.max_batch_bytes
                || start < span.start_limit
                || start + len > span.end_limit
                || !self.web_seed_can_give(seed, candidate)
                || !pieces.reserve_if_queued(candidate, seed.addr)
            {
                return false;
            }
            *bytes += len;
            true
        };
        let mut bytes = first_len;
        let mut after = Vec::new();
        let mut next = first.get();
        while let Some(candidate) = next
            .checked_add(1)
            .and_then(|index| self.lengths.validate_piece_index(index))
        {
            if !take(candidate, &mut bytes) {
                break;
            }
            after.push(candidate);
            next = candidate.get();
        }
        let mut before = Vec::new();
        let mut previous = first.get();
        while let Some(candidate) = previous
            .checked_sub(1)
            .and_then(|index| self.lengths.validate_piece_index(index))
        {
            if !take(candidate, &mut bytes) {
                break;
            }
            before.push(candidate);
            previous = candidate.get();
        }
        before.reverse();
        (before, after)
    }

    /// How many pieces the web seed with this id has reserved.
    #[cfg(test)]
    pub(crate) fn pieces_reserved_by_web_seed(&self, id: WebSeedId) -> crate::Result<usize> {
        let addr = web_seed_address(id.get());
        let guard = self.lock_read("test: pieces_reserved_by_web_seed");
        let tracker = guard.get_pieces()?;
        Ok((0..self.lengths.total_pieces())
            .filter_map(|piece| self.lengths.validate_piece_index(piece))
            .filter(|piece| {
                tracker
                    .get_inflight(*piece)
                    .is_some_and(|inflight| inflight.peer == addr)
            })
            .count())
    }

    /// Gives the pieces that the web seed had reserved back, for others to get.
    fn release_pieces_of(&self, addr: SocketAddr) -> crate::Result<()> {
        let released = self
            .lock_write("release_web_seed_pieces")
            .get_pieces_mut()?
            .release_pieces_owned_by(addr);
        if released > 0 {
            self.new_pieces_notify.notify_waiters();
        }
        Ok(())
    }

    /// Which of `pieces` (the ones of a batch that are still to come) are still reserved for the
    /// web seed: a piece is not if a peer stole it or someone completed it.
    fn web_seed_ownership(
        &self,
        seed: &SeedState,
        pieces: &[ValidPieceIndex],
    ) -> anyhow::Result<Ownership> {
        let guard = self.lock_read("web_seed_owns_piece");
        let tracker = guard.get_pieces()?;
        let ours = |piece: &ValidPieceIndex| {
            tracker
                .get_inflight(*piece)
                .is_some_and(|inflight| inflight.peer == seed.addr)
        };
        let first = pieces.first().is_some_and(ours);
        Ok(Ownership {
            first,
            any: first || pieces.iter().skip(1).any(ours),
        })
    }

    /// Whether anyone still wants the piece: it is in a file that is selected, or a stream needs
    /// it. A file that is deselected while a batch is on its way is not got on.
    fn web_seed_piece_is_wanted(&self, piece: ValidPieceIndex) -> anyhow::Result<bool> {
        if self
            .lock_read("web_seed_piece_is_wanted")
            .get_pieces()?
            .is_piece_selected(piece)
        {
            return Ok(true);
        }
        Ok(self
            .streams
            .iter_next_pieces(&self.lengths)
            .any(|needed| needed == piece))
    }

    /// Gets the pieces of a batch from the web seed with as few requests as it takes (one, when
    /// they are all in one file), and has them written and checked, one after the other, as the
    /// answer comes in.
    ///
    /// The bytes are not collected: they are cut into chunks as they come in and each chunk is
    /// written at once, so what is held is a chunk and a part of an HTTP body, however long the
    /// piece or the batch is.
    ///
    /// A piece that comes through is final whatever happens to the rest of the batch. A piece
    /// that fails its check is a strike and the batch goes on (the answer is still where it
    /// should be), unless it was the last strike. A piece that someone else took over or
    /// completed is skipped without being written or counted. When the answer breaks off, or
    /// ends before the batch does, the pieces that were not completed stay reserved for the
    /// caller to give back.
    async fn get_batch_from_web_seed(
        &self,
        seed: &SeedState,
        standing: &mut Standing,
        batch: &[ValidPieceIndex],
    ) -> Result<Completion, BatchStop> {
        let (Some(first), Some(last)) = (batch.first(), batch.last()) else {
            return Ok(Completion::All);
        };
        let start = self.lengths.piece_offset(*first);
        let end = self.lengths.piece_offset(*last) + u64::from(self.lengths.piece_length(*last));
        // What the server has of it: one range of one file for a batch of several pieces, and one
        // for each file that a lone piece has bytes of.
        let mut requests: VecDeque<(usize, Range<u64>)> =
            segments(&self.metadata.file_infos, start..end)
                .context("bug: the batch is not in the file list")
                .map_err(BatchStop::Other)?
                .into_iter()
                .filter_map(|part| match part {
                    Segment::File {
                        file_index,
                        range_in_file,
                    } => Some((file_index, range_in_file)),
                    Segment::Zeros { .. } => None,
                })
                .collect();
        let mut stream: Option<ServerStream> = None;

        for (index, piece) in batch.iter().copied().enumerate() {
            let ownership = self
                .web_seed_ownership(seed, &batch[index..])
                .map_err(BatchStop::Other)?;
            if !ownership.any {
                // Everything that is left was taken over: nothing more to ask for.
                return Ok(Completion::Cut);
            }
            if index > 0
                && !self
                    .web_seed_piece_is_wanted(piece)
                    .map_err(BatchStop::Other)?
            {
                debug!(url = %seed.shown, piece = piece.get(), "web seed: the piece is not wanted any more, not getting the rest of the batch");
                return Ok(Completion::Cut);
            }
            let offset = self.lengths.piece_offset(piece);
            let len = u64::from(self.lengths.piece_length(piece));
            let parts = segments(&self.metadata.file_infos, offset..offset + len)
                .context("bug: the piece is not in the file list")
                .map_err(BatchStop::Other)?;
            let outcome = if ownership.first {
                seed.status.fetching(piece.get());
                self.get_piece_from_stream(seed, piece, &parts, &mut stream, &mut requests)
                    .await
            } else {
                // Taken over: its bytes are in the answer all the same, and are read and thrown
                // away to get to the pieces after it.
                Err(PieceError::NoLongerOurs)
            };
            match outcome {
                Ok(()) => {
                    standing.backoff.reset();
                    seed.status.piece_ok();
                }
                Err(PieceError::AnswerEnds) => return Ok(Completion::Cut),
                Err(PieceError::NoLongerOurs) => {
                    // Nothing is wrong with the server, and the piece is not ours to release.
                    debug!(url = %seed.shown, piece = piece.get(), "web seed: the piece was taken over, not getting it any more");
                    self.skip_rest_of_piece(
                        seed,
                        &parts,
                        &mut stream,
                        &mut requests,
                        index + 1 < batch.len(),
                    )
                    .await?;
                }
                Err(PieceError::Corrupt) => {
                    let banned = standing.strikes.add();
                    seed.status.failed(
                        WebSeedFailureKind::CorruptPiece,
                        &format_args!("piece {} failed its check", piece.get()),
                    );
                    seed.status.struck(standing.strikes.count(), banned);
                    if banned {
                        return Err(BatchStop::Banned);
                    }
                    warn!(url = %seed.shown, strikes = standing.strikes.count(), "web seed sent a piece that failed its check");
                    // The piece was all there (that is how it came to be checked): the answer is
                    // where the next piece starts.
                    self.skip_rest_of_piece(
                        seed,
                        &parts,
                        &mut stream,
                        &mut requests,
                        index + 1 < batch.len(),
                    )
                    .await?;
                }
                Err(PieceError::Fetch { file, error }) => {
                    return Err(BatchStop::Fetch { file, error });
                }
                Err(PieceError::Limits(error)) => return Err(BatchStop::Limits(error)),
                Err(PieceError::Other(error)) => return Err(BatchStop::Other(error)),
            }
        }
        // The answer ends where the batch does, and says nothing more.
        if let Some(mut stream) = stream.take() {
            let file = stream.file_index();
            stream
                .finish()
                .await
                .map_err(|error| BatchStop::Fetch { file, error })?;
        }
        Ok(Completion::All)
    }

    /// Reads and drops the bytes of the piece that the answer still holds (all of them if the
    /// piece was skipped before it was begun), so that the answer is where the next piece starts.
    /// Only matters when `more` pieces follow in the batch: a lone piece has no next one.
    async fn skip_rest_of_piece(
        &self,
        seed: &SeedState,
        parts: &[Segment],
        stream: &mut Option<ServerStream>,
        requests: &mut VecDeque<(usize, Range<u64>)>,
        more: bool,
    ) -> Result<(), BatchStop> {
        if !more {
            return Ok(());
        }
        for part in parts {
            let Segment::File {
                file_index,
                range_in_file,
            } = part
            else {
                continue;
            };
            let skipped = async {
                let open = if stream
                    .as_ref()
                    .is_some_and(|open| open.is_reading(*file_index, range_in_file))
                {
                    match stream.as_mut() {
                        Some(open) => open,
                        None => return Err(PieceError::Other(anyhow::anyhow!("bug: no answer"))),
                    }
                } else {
                    self.stream_for(seed, stream, requests, *file_index, range_in_file, None)
                        .await?
                };
                let rest = range_in_file.end - range_in_file.start.max(open.next_in_file());
                if rest > open.remaining() {
                    return Err(PieceError::AnswerEnds);
                }
                open.skip(rest).await.map_err(|error| PieceError::Fetch {
                    file: *file_index,
                    error,
                })
            };
            match skipped.await {
                Ok(()) => {}
                // The next piece finds out that there is no more: the batch is cut there.
                Err(PieceError::AnswerEnds) => return Ok(()),
                Err(PieceError::Fetch { file, error }) => {
                    return Err(BatchStop::Fetch { file, error });
                }
                Err(PieceError::Limits(error)) => return Err(BatchStop::Limits(error)),
                Err(PieceError::Other(error)) => return Err(BatchStop::Other(error)),
                Err(PieceError::Corrupt | PieceError::NoLongerOurs) => {}
            }
        }
        Ok(())
    }

    /// The answer to the request for this part of the file: the one that is open if the part
    /// comes next in it, or else (the one before it read to the end) a new one, for the next
    /// range that the batch needs from a server.
    ///
    /// `owner` is the piece that is to be got with it: nothing is asked for if someone else has
    /// it by now, a request for bytes that are of no use is a waste of the server's time and ours.
    async fn stream_for<'s>(
        &self,
        seed: &SeedState,
        stream: &'s mut Option<ServerStream>,
        requests: &mut VecDeque<(usize, Range<u64>)>,
        file_index: usize,
        range: &Range<u64>,
        owner: Option<ValidPieceIndex>,
    ) -> Result<&'s mut ServerStream, PieceError> {
        if stream
            .as_ref()
            .is_some_and(|open| open.continues_at(file_index, range.start))
        {
            return match stream.as_mut() {
                Some(open) if open.remaining() >= range.end - range.start => Ok(open),
                // The server sent less than was asked of it, and what is left of its answer
                // is not enough for this part.
                Some(_) => Err(PieceError::AnswerEnds),
                None => Err(PieceError::Other(anyhow::anyhow!("bug: no answer"))),
            };
        }
        if let Some(mut done) = stream.take() {
            if done.remaining() != 0 {
                return Err(PieceError::Other(anyhow::anyhow!(
                    "bug: asked for the next range with {} bytes of the last answer not read",
                    done.remaining()
                )));
            }
            let file = done.file_index();
            done.finish()
                .await
                .map_err(|error| PieceError::Fetch { file, error })?;
        }
        if let Some(piece) = owner
            && !self
                .web_seed_ownership(seed, &[piece])
                .map_err(PieceError::Other)?
                .first
        {
            return Err(PieceError::NoLongerOurs);
        }
        let (planned_file, planned) = requests
            .pop_front()
            .context("bug: more bytes are wanted than were planned")
            .map_err(PieceError::Other)?;
        if planned_file != file_index || planned.start != range.start {
            return Err(PieceError::Other(anyhow::anyhow!(
                "bug: the next range {planned:?} of file {planned_file} is not the one wanted, {range:?} of file {file_index}"
            )));
        }
        let url = seed
            .layout
            .url(&seed.url, file_index)
            .context("bug: asked for a file that has no URL")
            .map_err(PieceError::Other)?;
        let file_len = self.metadata.file_infos[file_index].len;
        let opened = ServerStream::open(seed, &url, file_index, file_len, planned, range.end)
            .await
            .map_err(|error| PieceError::Fetch {
                file: file_index,
                error,
            })?;
        Ok(stream.insert(opened))
    }

    /// Gets one piece out of the answer that is open (or opens it), and has it written and
    /// checked.
    async fn get_piece_from_stream(
        &self,
        seed: &SeedState,
        piece: ValidPieceIndex,
        parts: &[Segment],
        stream: &mut Option<ServerStream>,
        requests: &mut VecDeque<(usize, Range<u64>)>,
    ) -> Result<(), PieceError> {
        // Where in the piece the bytes come from a server: the rest is padding.
        let mut from_server = Vec::new();
        let mut position = 0u64;
        for part in parts {
            match part {
                Segment::Zeros { len } => position += len,
                Segment::File { range_in_file, .. } => {
                    let end = position + (range_in_file.end - range_in_file.start);
                    from_server.push(position..end);
                    position = end;
                }
            }
        }
        let mut writer = PieceWriter {
            state: self,
            seed,
            assembler: ChunkAssembler::new(self.lengths.iter_chunk_infos(piece)),
            from_server,
        };
        for part in parts {
            match part {
                Segment::Zeros { len } => writer.push_zeros(*len).await?,
                Segment::File {
                    file_index,
                    range_in_file,
                } => {
                    let open = self
                        .stream_for(
                            seed,
                            stream,
                            requests,
                            *file_index,
                            range_in_file,
                            Some(piece),
                        )
                        .await?;
                    open.pump(range_in_file.end - range_in_file.start, &mut writer)
                        .await?;
                }
            }
        }
        if !writer.assembler.is_complete() {
            return Err(PieceError::Other(anyhow::anyhow!(
                "bug: the parts of piece {} do not add up to its {} bytes",
                piece.get(),
                self.lengths.piece_length(piece)
            )));
        }
        Ok(())
    }
}

/// How waiting for the server ended without an answer.
enum WaitFailure {
    /// The server said nothing for the limit of the wait.
    Silent,
    /// The time that the whole request may take ran out.
    OutOfTime,
}

impl WaitFailure {
    fn into_error(self, limit: Duration, too_slow: FetchError) -> FetchError {
        match self {
            WaitFailure::Silent => FetchError::Timeout(limit),
            WaitFailure::OutOfTime => too_slow,
        }
    }
}

/// Waits for the server for as long as `limit` and what is left of the budget allow, and takes
/// the time that it waited out of the budget.
async fn wait_for_server<F: std::future::Future>(
    budget: &mut TransferBudget,
    limit: Duration,
    future: F,
) -> Result<F::Output, WaitFailure> {
    let wait = budget.next_wait(limit);
    let started = tokio::time::Instant::now();
    let result = tokio::time::timeout(wait.timeout, future).await;
    budget.spend(started.elapsed());
    result.map_err(|_| {
        if wait.budget_bound {
            WaitFailure::OutOfTime
        } else {
            WaitFailure::Silent
        }
    })
}

/// Whether the answer to the request for `range` is what was asked for, by its status and
/// headers. Gives the end of the bytes that the answer holds.
///
/// That is the end of `range`, unless the server answered with less of it, which RFC 9110 lets a
/// server do (a limit on what it sends in one answer): an answer that starts where `range` does
/// and ends no sooner than `shortest_end` is accepted, and the caller gets what it holds. An
/// answer for any other bytes is the wrong range.
fn check_answer(
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
    range: &Range<u64>,
    shortest_end: u64,
    file_len: u64,
) -> Result<u64, FetchError> {
    match status {
        StatusCode::PARTIAL_CONTENT => {}
        StatusCode::OK => return Err(FetchError::RangeIgnored),
        status @ (StatusCode::NOT_FOUND | StatusCode::GONE | StatusCode::RANGE_NOT_SATISFIABLE) => {
            return Err(FetchError::Missing(status));
        }
        status @ (StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) => {
            return Err(FetchError::Denied(status));
        }
        status => return Err(FetchError::Status(status)),
    }

    // Bytes that are compressed are not the bytes of the range that was asked for. We ask for
    // none of it, so a server that does it anyway is not one to trust with ranges.
    if let Some(encoding) = encoding_other_than_identity(headers) {
        return Err(FetchError::Encoded(encoding));
    }

    let content_range = headers
        .get(reqwest::header::CONTENT_RANGE)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_content_range)
        .ok_or_else(|| FetchError::WrongRange("no usable Content-Range".to_owned()))?;
    let answered_end = content_range.last.saturating_add(1);
    if content_range.first != range.start
        || answered_end > range.end
        || answered_end < shortest_end.clamp(range.start + 1, range.end)
    {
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
    Ok(answered_end)
}

/// The `Content-Encoding` of an answer, if it is anything but `identity` (which says that
/// nothing was done to the bytes). Several headers or several values in one header are all looked
/// at; what is not text counts as an encoding.
fn encoding_other_than_identity(headers: &reqwest::header::HeaderMap) -> Option<String> {
    for value in headers.get_all(reqwest::header::CONTENT_ENCODING) {
        let Ok(text) = value.to_str() else {
            return Some(String::from_utf8_lossy(value.as_bytes()).into_owned());
        };
        let encoded = text
            .split(',')
            .map(str::trim)
            .any(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case("identity"));
        if encoded {
            return Some(text.to_owned());
        }
    }
    None
}

/// Takes the bytes of a piece as they come and writes them chunk by chunk.
struct PieceWriter<'a, I> {
    state: &'a TorrentStateLive,
    seed: &'a SeedState,
    assembler: ChunkAssembler<I>,
    /// The ranges of the piece that a server sends, in order; the rest is padding.
    from_server: Vec<Range<u64>>,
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
            let sent = bytes_from_server(
                &self.from_server,
                u64::from(chunk.offset)..u64::from(chunk.offset) + u64::from(chunk.size),
            );
            Self::write_chunk(self.state, self.seed, chunk, block, sent).await?;
        }
    }

    async fn write_chunk(
        state: &TorrentStateLive,
        seed: &SeedState,
        chunk: ChunkInfo,
        block: &[u8],
        sent: u64,
    ) -> Result<(), PieceError> {
        // Like for a peer: a chunk of nothing but padding is not part of the download.
        if state.padding.is_padding_chunk(&state.lengths, &chunk) {
            return Ok(());
        }
        // A chunk that is partly padding was sent in part: the limits and the counters are for
        // what came over the network.
        let size = sent;
        state
            .wait_for_download_ratelimits(u32::try_from(size).unwrap_or(chunk.size))
            .await
            .map_err(PieceError::Limits)?;
        let message = Piece::from_data(chunk.piece_index.get(), chunk.offset, block);
        // Counted when the chunk is known to be wanted and before it is written: the write of
        // the last chunk of the torrent completes it, and whoever sees it complete must see these
        // bytes counted.
        let count = || {
            seed.counters
                .fetched_bytes
                .fetch_add(size, Ordering::Relaxed);
            seed.counters.fetched_chunks.fetch_add(1, Ordering::Relaxed);
            seed.status.bytes_fetched(size);
            state.stats.fetched_bytes.fetch_add(size, Ordering::Relaxed);
            state
                .session_stats
                .counters
                .fetched_bytes
                .fetch_add(size, Ordering::Relaxed);
        };
        let written = state
            .torrent()
            .spawner
            .block_in_place_with_semaphore(|| {
                write_to_disk_counting(state, seed.addr, &seed.counters, &message, &chunk, count)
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
            Remedy::DropSeed(_) => "seed",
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
        assert_eq!(
            remedy(FetchError::Timeout(Duration::from_secs(30))),
            "retry"
        );
        // Slow is not wrong: another try may be quicker.
        assert_eq!(
            remedy(FetchError::TooSlow {
                got: 1,
                expected: 2,
                allowed: Duration::from_secs(1)
            }),
            "retry"
        );
        // An answer that is encoded is never the bytes of the range.
        assert_eq!(remedy(FetchError::Encoded("gzip".to_owned())), "seed");
    }

    /// Each failure is counted under the kind that names it, and a drop says why.
    #[test]
    fn each_failure_has_its_kind_and_each_drop_its_reason() {
        use crate::url_policy::{BlockReason, UrlBlocked};

        let status = |code: u16| StatusCode::from_u16(code).unwrap();
        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let blocked = FetchError::Request(WebSeedHttpError::Blocked(UrlBlocked::Address {
            ip,
            reason: BlockReason::Loopback,
        }));
        // A name that moves is not a verdict: a plain request failure.
        let moves = FetchError::Request(WebSeedHttpError::Blocked(
            UrlBlocked::LocalNetworkNotAllowed {
                host: "moves.test".into(),
                ip: "10.0.0.1".parse().unwrap(),
            },
        ));
        let cases = [
            (FetchError::RangeIgnored, WebSeedFailureKind::RangeIgnored),
            (
                FetchError::Missing(status(404)),
                WebSeedFailureKind::NotFound,
            ),
            (
                FetchError::WrongSize {
                    got: 1,
                    expected: 2,
                },
                WebSeedFailureKind::WrongSize,
            ),
            (FetchError::Denied(status(403)), WebSeedFailureKind::Denied),
            (
                FetchError::Status(status(503)),
                WebSeedFailureKind::BadStatus,
            ),
            (
                FetchError::WrongRange(String::new()),
                WebSeedFailureKind::WrongRange,
            ),
            (
                FetchError::WrongLength {
                    got: 1,
                    expected: 2,
                },
                WebSeedFailureKind::WrongLength,
            ),
            (blocked, WebSeedFailureKind::AddressPolicy),
            (moves, WebSeedFailureKind::Request),
            (
                FetchError::Timeout(Duration::from_secs(1)),
                WebSeedFailureKind::Timeout,
            ),
            (
                FetchError::TooSlow {
                    got: 1,
                    expected: 2,
                    allowed: Duration::from_secs(1),
                },
                WebSeedFailureKind::TooSlow,
            ),
            (
                FetchError::Encoded("gzip".to_owned()),
                WebSeedFailureKind::Encoded,
            ),
        ];
        for (error, kind) in cases {
            assert_eq!(error.kind(), kind, "{error}");
        }

        let reason = |error: FetchError| match error.remedy() {
            Remedy::DropSeed(reason) => Some(reason),
            _ => None,
        };
        assert_eq!(
            reason(FetchError::RangeIgnored),
            Some(WebSeedDisabledReason::RangeIgnored)
        );
        assert_eq!(
            reason(FetchError::WrongRange(String::new())),
            Some(WebSeedDisabledReason::WrongRange)
        );
        assert_eq!(
            reason(FetchError::Denied(status(401))),
            Some(WebSeedDisabledReason::Denied)
        );
        assert_eq!(
            reason(FetchError::Encoded("br".to_owned())),
            Some(WebSeedDisabledReason::Encoded)
        );
        assert_eq!(
            reason(FetchError::Request(WebSeedHttpError::Blocked(
                UrlBlocked::TooManyRedirects
            ))),
            Some(WebSeedDisabledReason::AddressPolicy)
        );
        assert_eq!(reason(FetchError::Missing(status(404))), None);
        assert_eq!(reason(FetchError::Status(status(500))), None);
    }

    #[test]
    fn a_refusal_of_the_address_policy_is_a_drop_unless_the_answer_of_a_lookup_can_change() {
        use crate::url_policy::{BlockReason, UrlBlocked};

        let remedy =
            |blocked: UrlBlocked| match FetchError::Request(WebSeedHttpError::Blocked(blocked))
                .remedy()
            {
                Remedy::Retry => "retry",
                Remedy::DropFile => "file",
                Remedy::DropSeed(_) => "seed",
            };
        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        // What the URL says does not change.
        assert_eq!(
            remedy(UrlBlocked::Address {
                ip,
                reason: BlockReason::Loopback
            }),
            "seed"
        );
        assert_eq!(
            remedy(UrlBlocked::LocalHostname("localhost".into())),
            "seed"
        );
        assert_eq!(remedy(UrlBlocked::TooManyRedirects), "seed");
        assert_eq!(
            remedy(UrlBlocked::RedirectToLocalNetwork {
                ip: "10.0.0.1".parse().unwrap()
            }),
            "seed"
        );
        // A name whose lookup gave nothing allowed, or moved into the local network since it
        // was judged, may be fine at the next try: DNS changes.
        assert_eq!(
            remedy(UrlBlocked::LocalNetworkNotAllowed {
                host: "moves.test".into(),
                ip: "10.0.0.1".parse().unwrap()
            }),
            "retry"
        );
        assert_eq!(
            remedy(UrlBlocked::NoPermittedAddress {
                host: "nothing.test".into(),
                rejected: vec![(ip, BlockReason::Loopback)]
            }),
            "retry"
        );
    }

    fn headers(pairs: &[(&str, &str)]) -> reqwest::header::HeaderMap {
        let mut map = reqwest::header::HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                reqwest::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                reqwest::header::HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    #[test]
    fn only_identity_is_no_encoding() {
        let encoding = |pairs: &[(&str, &str)]| encoding_other_than_identity(&headers(pairs));
        assert_eq!(encoding(&[]), None);
        assert_eq!(encoding(&[("content-encoding", "identity")]), None);
        assert_eq!(encoding(&[("content-encoding", "Identity")]), None);
        assert_eq!(
            encoding(&[("content-encoding", " identity , identity ")]),
            None
        );
        assert_eq!(encoding(&[("content-encoding", "")]), None);
        assert_eq!(
            encoding(&[("content-encoding", "gzip")]),
            Some("gzip".to_owned())
        );
        assert_eq!(
            encoding(&[("content-encoding", "identity, br")]),
            Some("identity, br".to_owned())
        );
        // Any of several headers.
        assert_eq!(
            encoding(&[
                ("content-encoding", "identity"),
                ("content-encoding", "deflate")
            ]),
            Some("deflate".to_owned())
        );
        // Bytes that are not text can't be identity.
        let mut map = reqwest::header::HeaderMap::new();
        map.insert(
            reqwest::header::CONTENT_ENCODING,
            reqwest::header::HeaderValue::from_bytes(b"\xff\xfe").unwrap(),
        );
        assert!(encoding_other_than_identity(&map).is_some());
    }

    #[test]
    fn an_answer_is_checked_against_the_range_and_the_file() {
        let range = 100..200;
        let check = |status: u16, pairs: &[(&str, &str)]| {
            check_answer(
                StatusCode::from_u16(status).unwrap(),
                &headers(pairs),
                &range,
                // The whole range is needed.
                range.end,
                1000,
            )
        };
        let good = [("content-range", "bytes 100-199/1000")];
        assert_eq!(check(206, &good).ok(), Some(200));
        // `*` for the length is allowed.
        assert!(check(206, &[("content-range", "bytes 100-199/*")]).is_ok());
        assert!(matches!(check(200, &good), Err(FetchError::RangeIgnored)));
        assert!(matches!(check(404, &[]), Err(FetchError::Missing(_))));
        assert!(matches!(check(416, &[]), Err(FetchError::Missing(_))));
        assert!(matches!(check(403, &[]), Err(FetchError::Denied(_))));
        assert!(matches!(check(503, &[]), Err(FetchError::Status(_))));
        assert!(matches!(check(206, &[]), Err(FetchError::WrongRange(_))));
        assert!(matches!(
            check(206, &[("content-range", "bytes 100-198/1000")]),
            Err(FetchError::WrongRange(_))
        ));
        assert!(matches!(
            check(206, &[("content-range", "bytes 101-199/1000")]),
            Err(FetchError::WrongRange(_))
        ));
        assert!(matches!(
            check(206, &[("content-range", "bytes 100-199/999")]),
            Err(FetchError::WrongSize {
                got: 999,
                expected: 1000
            })
        ));
        // The encoding is looked at before the range: an encoded answer is the worse fault.
        assert!(matches!(
            check(
                206,
                &[
                    ("content-range", "bytes 100-199/1000"),
                    ("content-encoding", "gzip")
                ]
            ),
            Err(FetchError::Encoded(_))
        ));
        assert!(
            check(
                206,
                &[
                    ("content-range", "bytes 100-199/1000"),
                    ("content-encoding", "identity")
                ]
            )
            .is_ok()
        );
    }

    /// A server may answer with the start of the range and no more of it. That is taken when the
    /// answer holds what the caller needs (`shortest_end`), and is the wrong range when it holds
    /// less, starts elsewhere, or goes past what was asked.
    #[test]
    fn an_answer_may_hold_the_start_of_the_range_when_that_is_enough() {
        let range = 1000..5000;
        let check = |shortest_end: u64, content_range: &str| {
            check_answer(
                StatusCode::PARTIAL_CONTENT,
                &headers(&[("content-range", content_range)]),
                &range,
                shortest_end,
                10_000,
            )
        };
        // The whole range, and a start of it that is as long as is needed or longer.
        assert_eq!(check(2000, "bytes 1000-4999/10000").ok(), Some(5000));
        assert_eq!(check(2000, "bytes 1000-1999/10000").ok(), Some(2000));
        assert_eq!(check(2000, "bytes 1000-2999/10000").ok(), Some(3000));
        // Shorter than needed.
        assert!(matches!(
            check(2000, "bytes 1000-1998/10000"),
            Err(FetchError::WrongRange(_))
        ));
        // Not the start, or beyond the end.
        assert!(matches!(
            check(2000, "bytes 1001-4999/10000"),
            Err(FetchError::WrongRange(_))
        ));
        assert!(matches!(
            check(2000, "bytes 1000-5000/10000"),
            Err(FetchError::WrongRange(_))
        ));
        // A `shortest_end` that is out of the range is held to it: never less than one byte
        // and never more than was asked.
        assert_eq!(check(0, "bytes 1000-1000/10000").ok(), Some(1001));
        assert!(matches!(
            check(9999, "bytes 1000-4998/10000"),
            Err(FetchError::WrongRange(_))
        ));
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
