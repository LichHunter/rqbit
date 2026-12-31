//! What is known about each web seed of a torrent, for whoever wants to show it.
//!
//! A [`WebSeedStatus`] is shared between the task that works with one web seed (the only one
//! that writes to it) and readers; [`WebSeedStatus::snapshot`] gives a [`WebSeedStats`], which is
//! what the library and the HTTP API expose. The status of a web seed is created when the web seed
//! is registered with the torrent (see [`WebSeedStatus::new`]) and lives as long as the torrent
//! does, so what it says survives pausing and the end of the download: the counts go on from where
//! they were when the torrent is started again.
//!
//! The task decides, the status only records: it is told what happened and what the task made of
//! it (a wait, a drop, a ban), and does not derive a decision of its own.

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use parking_lot::Mutex;
use serde::Serialize;
use tokio::sync::watch;
use url::Url;

use crate::{
    ManagedTorrent, ManagedTorrentShared, policy_http::RequestLog,
    torrent_state::live::TorrentStateLive, url_redact::redact_url,
};

/// How much of an error message is kept: enough to say what happened, not a page.
const MAX_ERROR_CHARS: usize = 300;

/// What went wrong with a request or a piece. Counted per web seed ([`WebSeedFailures`]), and
/// the reason of a wait ([`WebSeedState::BackingOff`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WebSeedFailureKind {
    /// HTTP 404, 410 or 416: the server does not have the file (or not that part of it).
    NotFound,
    /// The server has the file with a different length than the torrent says.
    WrongSize,
    /// HTTP 401 or 403.
    Denied,
    /// Any other HTTP status than 206.
    BadStatus,
    /// HTTP 200 for a request for a range: the server sent the whole file.
    RangeIgnored,
    /// The answer is for another range than the one asked, or says nothing usable about it.
    WrongRange,
    /// The server sent more or fewer bytes than the range has.
    WrongLength,
    /// The answer has a `Content-Encoding`, so its bytes are not those of the file.
    Encoded,
    /// The request could not be made or the body broke off (connection, TLS, name lookup).
    Request,
    /// The server said nothing for the time that the options allow.
    Timeout,
    /// The server sent bytes, but not fast enough to finish within the time that a request may
    /// take.
    TooSlow,
    /// The address policy refuses the URL, a redirect, or what a name leads to (see
    /// `SessionOptions::allow_local_web_seeds`).
    AddressPolicy,
    /// A piece that came from the server did not match its hash.
    CorruptPiece,
    /// The wait for the download rate limit failed.
    DownloadLimits,
}

/// Why a web seed is not used (any more) until the torrent is started again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WebSeedDisabledReason {
    /// The server answers a request for a range with the whole file.
    RangeIgnored,
    /// The server answers with another range than the one asked.
    WrongRange,
    /// The server refuses access (HTTP 401 or 403).
    Denied,
    /// The server encodes (compresses) its answers.
    Encoded,
    /// The address policy refuses the URL for a reason that does not change.
    AddressPolicy,
    /// The server does not have any of the torrent's files, or none of them has a usable URL.
    NoFiles,
    /// The task of the web seed stopped because of an error that is not the server's.
    InternalError,
}

/// What a web seed is doing, as of [`WebSeedStatus::snapshot`].
///
/// Serialized with the variant in `type` (`idle`, `fetching`, `backing_off`, `disabled`,
/// `banned`) and its fields next to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WebSeedState {
    /// Not asking the server for anything: the torrent has no piece that it wants from it, or the
    /// torrent is paused or stopped, or the last request is done and the next one not yet made.
    Idle,
    /// Getting this piece from the server (it is reserved for the web seed).
    Fetching { piece: u32 },
    /// A request failed in a way that may go away: waiting before the next one. The wait doubles
    /// with every failure in a row, up to the maximum in the options, and the first success ends
    /// it.
    BackingOff {
        /// How long is left of the wait, when the snapshot was taken.
        retry_in_ms: u64,
        /// The failure that caused the wait.
        reason: WebSeedFailureKind,
    },
    /// Not used any more for the life of the torrent in this state (until it is paused and
    /// started again), for a reason that retrying does not fix.
    Disabled { reason: WebSeedDisabledReason },
    /// Not used any more because too many of the pieces that it sent failed their check.
    Banned { strikes: u32 },
}

/// Failures of a web seed, in total and by kind (only the kinds that happened are listed).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct WebSeedFailures {
    pub total: u64,
    pub by_kind: BTreeMap<WebSeedFailureKind, u64>,
}

/// The statistics of one web seed. `bytes`, requests and the failures are counted since the
/// torrent was added to the session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WebSeedStats {
    /// The identity of the web seed in its torrent: stable for the life of the entry (it does not
    /// change when other web seeds are removed), never used again for another web seed of the
    /// torrent, even after this one is removed. It is not a position in the list. The `url` can
    /// not tell two web seeds apart that differ only in their query string, so this does.
    pub id: usize,
    /// The URL of the web seed with its secrets taken out: a query string is written
    /// `?[redacted]`, and there is no fragment (signed-URL tokens are in queries). A URL with
    /// credentials is not accepted as a web seed, so there are none to take out.
    pub url: String,
    pub state: WebSeedState,
    /// HTTP requests sent to the server: each hop of a redirect is one, the ones that a failed
    /// request had sent before it failed are, and a URL that the address policy refuses before
    /// anything is sent is not.
    pub requests: u64,
    /// Bytes that the server sent and the torrent accepted for writing. Padding is zeros that
    /// the torrent makes up, not bytes of the server's, and is not counted.
    pub fetched_bytes: u64,
    /// Pieces that were got from this web seed and passed their check.
    pub pieces_ok: u64,
    pub failures: WebSeedFailures,
    /// Pieces that failed their check, since the task was started; the web seed is banned at
    /// the number that `WebSeedOptions::max_strikes` says.
    pub strikes: u32,
    /// The latest failure, as a short message; kept until the next one.
    pub last_error: Option<String>,
}

#[derive(Clone, Copy, Debug)]
enum StateKind {
    Idle,
    Fetching(u32),
    BackingOff {
        until: Instant,
        reason: WebSeedFailureKind,
    },
    Disabled(WebSeedDisabledReason),
    Banned(u32),
}

struct Inner {
    state: StateKind,
    last_error: Option<String>,
    /// Number of the run of the task that owns the state: see [`WebSeedStatus::start`].
    run: u64,
}

/// The shared, live record of one web seed. Only the task of the web seed updates it.
pub(crate) struct WebSeedStatus {
    /// See [`WebSeedStats::id`].
    id: usize,
    url: String,
    requests: AtomicU64,
    fetched_bytes: AtomicU64,
    pieces_ok: AtomicU64,
    strikes: AtomicU32,
    failures: [AtomicU64; FAILURE_KINDS.len()],
    inner: Mutex<Inner>,
    /// Signalled whenever anything changes, so that a reader can wait for what it looks for.
    changed: watch::Sender<()>,
}

const FAILURE_KINDS: [WebSeedFailureKind; 14] = [
    WebSeedFailureKind::NotFound,
    WebSeedFailureKind::WrongSize,
    WebSeedFailureKind::Denied,
    WebSeedFailureKind::BadStatus,
    WebSeedFailureKind::RangeIgnored,
    WebSeedFailureKind::WrongRange,
    WebSeedFailureKind::WrongLength,
    WebSeedFailureKind::Encoded,
    WebSeedFailureKind::Request,
    WebSeedFailureKind::Timeout,
    WebSeedFailureKind::TooSlow,
    WebSeedFailureKind::AddressPolicy,
    WebSeedFailureKind::CorruptPiece,
    WebSeedFailureKind::DownloadLimits,
];

impl WebSeedStatus {
    /// The status of the web seed with `id` (see [`WebSeedStats::id`]) at `url`, in the state of
    /// one that has not been asked for anything. Every web seed of a torrent has one, from the
    /// moment that it is registered.
    pub(crate) fn new(id: usize, url: &Url) -> Arc<Self> {
        Arc::new(Self {
            id,
            url: redact_url(url),
            requests: AtomicU64::new(0),
            fetched_bytes: AtomicU64::new(0),
            pieces_ok: AtomicU64::new(0),
            strikes: AtomicU32::new(0),
            failures: std::array::from_fn(|_| AtomicU64::new(0)),
            inner: Mutex::new(Inner {
                state: StateKind::Idle,
                last_error: None,
                run: 0,
            }),
            changed: watch::channel(()).0,
        })
    }

    fn touch(&self) {
        self.changed.send_replace(());
    }

    /// A receiver that is woken at every change. Take it before reading what is waited for: a
    /// change after that is not missed.
    pub(crate) fn subscribe(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    /// The task of the web seed starts (the torrent was started, or started again): it begins
    /// idle with no strikes, whatever it was when its last run ended. The returned guard puts
    /// a state that the task did not get to finish (a request that was cancelled) back to idle
    /// when the run ends, unless a newer run has begun.
    pub(crate) fn start(self: &Arc<Self>) -> RunGuard {
        let run = {
            let mut inner = self.inner.lock();
            inner.run += 1;
            inner.state = StateKind::Idle;
            inner.run
        };
        self.strikes.store(0, Ordering::Relaxed);
        self.touch();
        RunGuard {
            status: self.clone(),
            run,
        }
    }

    /// Getting `piece` from the server.
    pub(crate) fn fetching(&self, piece: u32) {
        self.set_unless_final(StateKind::Fetching(piece));
    }

    /// Not doing anything, if it was getting a piece or waiting: what is final stays.
    pub(crate) fn idle(&self) {
        let mut inner = self.inner.lock();
        if matches!(
            inner.state,
            StateKind::Fetching(_) | StateKind::BackingOff { .. }
        ) {
            inner.state = StateKind::Idle;
            drop(inner);
            self.touch();
        }
    }

    /// Waiting `wait` before the next request, because of `reason`.
    pub(crate) fn backing_off(&self, wait: Duration, reason: WebSeedFailureKind) {
        let until = Instant::now()
            .checked_add(wait)
            .unwrap_or_else(Instant::now);
        self.set_unless_final(StateKind::BackingOff { until, reason });
    }

    pub(crate) fn disabled(&self, reason: WebSeedDisabledReason) {
        self.inner.lock().state = StateKind::Disabled(reason);
        self.touch();
    }

    /// The web seed has `strikes` strikes. `banned`: that is the end of it.
    pub(crate) fn struck(&self, strikes: u32, banned: bool) {
        self.strikes.store(strikes, Ordering::Relaxed);
        if banned {
            self.inner.lock().state = StateKind::Banned(strikes);
        }
        self.touch();
    }

    fn set_unless_final(&self, state: StateKind) {
        let mut inner = self.inner.lock();
        if !matches!(inner.state, StateKind::Disabled(_) | StateKind::Banned(_)) {
            inner.state = state;
        }
        drop(inner);
        self.touch();
    }

    /// A request is made.
    pub(crate) fn request_started(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.touch();
    }

    /// The request that was counted was refused before anything was sent: it is not one.
    pub(crate) fn request_refused(&self) {
        self.requests.fetch_sub(1, Ordering::Relaxed);
        self.touch();
    }

    /// `bytes` of the server's were accepted.
    pub(crate) fn bytes_fetched(&self, bytes: u64) {
        self.fetched_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.touch();
    }

    /// A piece from the server passed its check.
    pub(crate) fn piece_ok(&self) {
        self.pieces_ok.fetch_add(1, Ordering::Relaxed);
        self.touch();
    }

    /// Records a failure of `kind`, with its message.
    pub(crate) fn failed(&self, kind: WebSeedFailureKind, message: &dyn std::fmt::Display) {
        if let Some(index) = FAILURE_KINDS.iter().position(|k| *k == kind) {
            self.failures[index].fetch_add(1, Ordering::Relaxed);
        }
        self.error(message);
    }

    /// Records an error that is not a failure of the server, with its message.
    pub(crate) fn error(&self, message: &dyn std::fmt::Display) {
        self.inner.lock().last_error = Some(short(&message.to_string()));
        self.touch();
    }

    /// Says what the web seed is, at this moment.
    pub(crate) fn snapshot(&self) -> WebSeedStats {
        let (state, last_error) = {
            let inner = self.inner.lock();
            (inner.state, inner.last_error.clone())
        };
        let state = match state {
            StateKind::Idle => WebSeedState::Idle,
            StateKind::Fetching(piece) => WebSeedState::Fetching { piece },
            StateKind::BackingOff { until, reason } => WebSeedState::BackingOff {
                retry_in_ms: u64::try_from(
                    until.saturating_duration_since(Instant::now()).as_millis(),
                )
                .unwrap_or(u64::MAX),
                reason,
            },
            StateKind::Disabled(reason) => WebSeedState::Disabled { reason },
            StateKind::Banned(strikes) => WebSeedState::Banned { strikes },
        };
        let mut failures = WebSeedFailures::default();
        for (kind, count) in FAILURE_KINDS.iter().zip(&self.failures) {
            let count = count.load(Ordering::Relaxed);
            if count > 0 {
                failures.total += count;
                failures.by_kind.insert(*kind, count);
            }
        }
        WebSeedStats {
            id: self.id,
            url: self.url.clone(),
            state,
            requests: self.requests.load(Ordering::Relaxed),
            fetched_bytes: self.fetched_bytes.load(Ordering::Relaxed),
            pieces_ok: self.pieces_ok.load(Ordering::Relaxed),
            failures,
            strikes: self.strikes.load(Ordering::Relaxed),
            last_error,
        }
    }
}

/// The task of a web seed counts the requests of the client as they are made.
impl RequestLog for WebSeedStatus {
    fn started(&self) {
        self.request_started();
    }

    fn refused(&self) {
        self.request_refused();
    }
}

/// Keeps the start of a message, cut at a character.
fn short(message: &str) -> String {
    match message.char_indices().nth(MAX_ERROR_CHARS) {
        Some((end, _)) => format!("{}...", &message[..end]),
        None => message.to_owned(),
    }
}

/// Held by a run of the task of a web seed; see [`WebSeedStatus::start`].
pub(crate) struct RunGuard {
    status: Arc<WebSeedStatus>,
    run: u64,
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        let mut inner = self.status.inner.lock();
        if inner.run == self.run
            && matches!(
                inner.state,
                StateKind::Fetching(_) | StateKind::BackingOff { .. }
            )
        {
            inner.state = StateKind::Idle;
            drop(inner);
            self.status.touch();
        }
    }
}

impl ManagedTorrentShared {
    /// The statistics of the torrent's web seeds, in the order of [`Self::web_seeds`]: a web seed
    /// that is removed is gone from them, one that is added has an entry (new, all zero) from
    /// the moment it is added.
    pub fn web_seed_stats(&self) -> Vec<WebSeedStats> {
        self.web_seeds
            .statuses()
            .iter()
            .map(|status| status.snapshot())
            .collect()
    }
}

impl TorrentStateLive {
    /// The statistics of the torrent's web seeds, see [`ManagedTorrent::web_seed_stats`].
    pub fn web_seed_stats(&self) -> Vec<WebSeedStats> {
        self.torrent().web_seed_stats()
    }
}

impl ManagedTorrent {
    /// The statistics of the torrent's web seeds, one entry per web seed in the order of the
    /// torrent's list, whatever state the torrent is in (a paused torrent keeps what its web
    /// seeds did; a web seed that is disabled or banned keeps its entry, with the reason).
    pub fn web_seed_stats(&self) -> Vec<WebSeedStats> {
        self.shared().web_seed_stats()
    }

    /// Waits until `done` says yes about the statistics of the web seeds, and returns them. It is
    /// looked at once at the start and again after every change of any web seed, so it does not
    /// poll. It never returns if `done` never says yes: bound the wait from outside.
    pub async fn wait_web_seed_stats(
        &self,
        mut done: impl FnMut(&[WebSeedStats]) -> bool,
    ) -> Vec<WebSeedStats> {
        loop {
            // The receivers are taken before looking, so that a change in between is not missed:
            // that of the list (a web seed added or removed) and that of each web seed in it.
            let web_seeds = &self.shared().web_seeds;
            let mut receivers = vec![web_seeds.subscribe()];
            let statuses = web_seeds.statuses();
            receivers.extend(statuses.iter().map(|status| status.subscribe()));
            let stats: Vec<_> = statuses.iter().map(|status| status.snapshot()).collect();
            if done(&stats) {
                return stats;
            }
            let waits = receivers
                .iter_mut()
                .map(|receiver| Box::pin(receiver.changed()));
            let _ = futures::future::select_all(waits).await;
        }
    }
}

#[cfg(test)]
mod tests;
