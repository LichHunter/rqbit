#![allow(clippy::needless_return)]

use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::Context;
use futures::future::{BoxFuture, join_all};
use futures::stream::BoxStream;
use futures::{FutureExt, StreamExt};
use rand::seq::SliceRandom;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::debug;
use url::Url;

use crate::client::{TrackerAnnounce, TrackerAnnounceResponse, safe_tracker};
use crate::tracker_comms_http;
use crate::tracker_comms_udp;
use crate::tracker_comms_udp::UdpTrackerClient;
use crate::{TrackerClient, TrackerExternalAddress, TrackerFailure, TrackerRetry};
use librqbit_core::hash_id::Id20;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(7680);
const STOP_TIMEOUT: Duration = Duration::from_secs(2);
const STATS_POLL_INTERVAL: Duration = Duration::from_millis(100);
const RETRY_INTERVAL: Duration = Duration::from_secs(5);
const MIN_ANNOUNCE_INTERVAL: Duration = Duration::from_secs(5);

#[cfg(test)]
#[path = "scheduler_tests.rs"]
mod tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrackerPolicy {
    Public,
    Private,
}

#[derive(Clone, Debug)]
pub struct TrackerSet {
    tiers: Vec<Vec<Url>>,
    policy: TrackerPolicy,
}

impl TrackerSet {
    pub fn new(tiers: Vec<Vec<Url>>, policy: TrackerPolicy) -> Self {
        let mut seen = HashSet::new();
        let tiers = tiers
            .into_iter()
            .map(|tier| {
                tier.into_iter()
                    .filter(|url| {
                        matches!(url.scheme(), "http" | "https" | "udp") && seen.insert(url.clone())
                    })
                    .collect::<Vec<_>>()
            })
            .filter(|tier| !tier.is_empty())
            .collect();
        return Self { tiers, policy };
    }

    pub fn tiers(&self) -> &[Vec<Url>] {
        return &self.tiers;
    }

    pub fn policy(&self) -> TrackerPolicy {
        return self.policy;
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrackerMessage {
    TrackerChanged(Url),
    Peer(SocketAddr),
    ExternalIp(TrackerExternalAddress),
}

#[derive(Clone)]
pub struct TrackerControl {
    stop: CancellationToken,
    done: CancellationToken,
    download_completed: CancellationToken,
    deadline: Arc<OnceLock<Instant>>,
}

impl TrackerControl {
    fn request_stop(&self) -> Instant {
        let deadline = *self.deadline.get_or_init(|| Instant::now() + STOP_TIMEOUT);
        self.stop.cancel();
        return deadline;
    }

    pub async fn stop(&self) -> bool {
        let deadline = self.request_stop();
        return tokio::time::timeout_at(deadline, self.done.cancelled())
            .await
            .is_ok();
    }

    pub fn notify_download_completed(&self) {
        self.download_completed.cancel();
    }
}

struct StopOnDrop(TrackerControl);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.request_stop();
    }
}

pub struct TrackerComms {
    info_hash: Id20,
    peer_id: Id20,
    stats: Box<dyn TorrentStatsProvider>,
    force_tracker_interval: Option<Duration>,
    announce_port: u16,
    client: TrackerClient,
    key: u32,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TrackerCommsStatsState {
    #[default]
    None,
    Initializing,
    Paused,
    Live,
}

#[derive(Clone, Debug, Default)]
pub struct TrackerCommsStats {
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub torrent_state: TrackerCommsStatsState,
}

impl TrackerCommsStats {
    pub fn get_left_to_download_bytes(&self) -> u64 {
        return self.total_bytes.saturating_sub(self.downloaded_bytes);
    }

    pub fn is_completed(&self) -> bool {
        return self.total_bytes > 0 && self.downloaded_bytes >= self.total_bytes;
    }
}

pub trait TorrentStatsProvider: Send + Sync {
    fn get(&self) -> TrackerCommsStats;

    fn is_partial_seed(&self) -> bool {
        return false;
    }

    fn downloaded_in_session(&self) -> bool {
        return false;
    }
}

impl TorrentStatsProvider for () {
    fn get(&self) -> TrackerCommsStats {
        return Default::default();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AnnounceEvent {
    None,
    Started,
    Completed,
    Stopped,
    Paused,
}

impl AnnounceEvent {
    fn http_event(self) -> Option<tracker_comms_http::TrackerRequestEvent> {
        return match self {
            Self::None => None,
            Self::Started => Some(tracker_comms_http::TrackerRequestEvent::Started),
            Self::Completed => Some(tracker_comms_http::TrackerRequestEvent::Completed),
            Self::Stopped => Some(tracker_comms_http::TrackerRequestEvent::Stopped),
            Self::Paused => Some(tracker_comms_http::TrackerRequestEvent::Paused),
        };
    }

    fn udp_event(self) -> u32 {
        return match self {
            Self::None | Self::Paused => tracker_comms_udp::EVENT_NONE,
            Self::Started => tracker_comms_udp::EVENT_STARTED,
            Self::Completed => tracker_comms_udp::EVENT_COMPLETED,
            Self::Stopped => tracker_comms_udp::EVENT_STOPPED,
        };
    }
}

/// Per-tracker lifecycle state.
///
/// `started`, `completed` and `stopped` are only ever set once the tracker has
/// *acknowledged* the corresponding announce (see `SchedulerState::commit_event`),
/// never when a request merely begins. A failed announce therefore leaves the
/// event pending and it is carried by the next request to that tracker.
struct TrackerState {
    url: Url,
    started: bool,
    completion_pending: bool,
    completed: bool,
    stopped: bool,
    retry_at: Option<Instant>,
    /// Backoff for dedicated `completed` retries after a failure without a BEP 31
    /// `retry in`. Does not affect regular cycle announces, which still carry the
    /// pending event whenever they reach this tracker.
    completion_retry_at: Option<Instant>,
    disabled: bool,
}

struct SchedulerState {
    trackers: Vec<TrackerState>,
    tiers: Vec<Vec<usize>>,
    policy: TrackerPolicy,
    active: Option<usize>,
    observed_incomplete: bool,
    observed_completion: bool,
    completion_before_participation: bool,
    private_completion_sent: bool,
    partial_seed: bool,
}

impl SchedulerState {
    fn new(trackers: TrackerSet) -> Self {
        let mut states = Vec::new();
        let tiers = trackers
            .tiers
            .into_iter()
            .map(|tier| {
                return tier
                    .into_iter()
                    .map(|url| {
                        let index = states.len();
                        states.push(TrackerState {
                            url,
                            started: false,
                            completion_pending: false,
                            completed: false,
                            stopped: false,
                            retry_at: None,
                            completion_retry_at: None,
                            disabled: false,
                        });
                        return index;
                    })
                    .collect();
            })
            .collect();
        return Self {
            trackers: states,
            tiers,
            policy: trackers.policy,
            active: None,
            observed_incomplete: false,
            observed_completion: false,
            completion_before_participation: false,
            private_completion_sent: false,
            partial_seed: false,
        };
    }

    fn candidates(&self) -> VecDeque<usize> {
        let mut candidates: VecDeque<_> = self
            .tiers
            .iter()
            .flatten()
            .copied()
            .filter(|index| self.is_ready(*index))
            .collect();
        if self.policy == TrackerPolicy::Private
            && let Some(active) = self.active
        {
            candidates.retain(|index| *index != active);
            if self.is_ready(active) {
                candidates.push_front(active);
            }
        }
        return candidates;
    }

    fn record_success(&mut self, index: usize) -> bool {
        self.trackers[index].retry_at = None;
        self.trackers[index].completion_retry_at = None;
        for tier in &mut self.tiers {
            if let Some(position) = tier.iter().position(|candidate| *candidate == index) {
                tier.remove(position);
                tier.insert(0, index);
                break;
            }
        }
        let changed = self.active != Some(index);
        self.active = Some(index);
        if self.policy == TrackerPolicy::Private {
            for tracker in &mut self.trackers {
                tracker.completion_pending = false;
            }
            if self.observed_completion && !self.private_completion_sent {
                self.trackers[index].completion_pending = true;
            }
        }
        return changed;
    }

    fn is_ready(&self, index: usize) -> bool {
        let tracker = &self.trackers[index];
        return !tracker.disabled
            && tracker
                .retry_at
                .is_none_or(|deadline| Instant::now() >= deadline);
    }

    fn record_failure(&mut self, index: usize, error: &anyhow::Error) {
        let Some(failure) = error.downcast_ref::<TrackerFailure>() else {
            return;
        };
        let tracker = &mut self.trackers[index];
        match failure.retry {
            Some(TrackerRetry::Never) => tracker.disabled = true,
            Some(TrackerRetry::After(delay)) => {
                tracker.retry_at = Instant::now().checked_add(delay);
                if tracker.retry_at.is_none() {
                    tracker.disabled = true;
                }
            }
            None => {}
        }
    }

    fn retire_private(&mut self, index: usize) -> bool {
        if self.policy != TrackerPolicy::Private || self.active != Some(index) {
            return false;
        }
        let tracker = &mut self.trackers[index];
        tracker.completion_pending = false;
        self.active = None;
        return true;
    }

    /// Records that the tracker acknowledged a retirement `stopped`.
    fn commit_stopped(&mut self, index: usize) {
        self.trackers[index].stopped = true;
    }

    /// Backs off dedicated `completed` retries to a tracker whose completion
    /// announce just failed. The completion stays pending.
    fn defer_completion(&mut self, index: usize) {
        self.trackers[index].completion_retry_at = Instant::now().checked_add(RETRY_INTERVAL);
    }

    fn observe(&mut self, stats: &TrackerCommsStats) {
        if stats.torrent_state != TrackerCommsStatsState::Live
            || stats.total_bytes == 0
            || self.observed_completion
        {
            return;
        }
        if !stats.is_completed() {
            self.observed_incomplete = true;
        } else if self.observed_incomplete {
            self.record_download_completion();
        }
    }

    fn observe_download(&mut self, stats: &TrackerCommsStats, downloaded_in_session: bool) {
        if downloaded_in_session
            && stats.torrent_state == TrackerCommsStatsState::Live
            && stats.is_completed()
        {
            self.record_download_completion();
        } else {
            self.observe(stats);
        }
    }

    fn record_download_completion(&mut self) {
        if self.observed_completion {
            return;
        }
        self.observed_completion = true;
        self.completion_before_participation = self.trackers.iter().all(|tracker| !tracker.started);
        for (index, tracker) in self.trackers.iter_mut().enumerate() {
            tracker.completion_pending = tracker.started
                && !tracker.completed
                && (self.policy == TrackerPolicy::Public || self.active == Some(index));
        }
    }

    /// Whether `index` may be sent a pending `completed` right now, ignoring the
    /// dedicated retry backoff (shutdown tries regardless of that backoff).
    fn completion_deliverable(&self, index: usize) -> bool {
        let tracker = &self.trackers[index];
        return !self.partial_seed
            && tracker.completion_pending
            && !tracker.completed
            && self.is_ready(index)
            && (self.policy == TrackerPolicy::Public || self.active == Some(index));
    }

    fn next_completion(&self) -> Option<usize> {
        return (0..self.trackers.len()).find(|index| {
            return self.completion_deliverable(*index)
                && self.trackers[*index]
                    .completion_retry_at
                    .is_none_or(|deadline| Instant::now() >= deadline);
        });
    }

    /// Computes the event the next request to `index` should carry. Pure: nothing
    /// is marked as sent until the response succeeds (`commit_event`).
    fn peek_event(&self, index: usize) -> AnnounceEvent {
        let tracker = &self.trackers[index];
        let reactivating = self.policy == TrackerPolicy::Private && tracker.stopped;
        if !tracker.started || reactivating {
            return if self.partial_seed {
                AnnounceEvent::Paused
            } else {
                AnnounceEvent::Started
            };
        }
        if self.partial_seed {
            return AnnounceEvent::Paused;
        }
        if tracker.completion_pending
            && !tracker.completed
            && (self.policy == TrackerPolicy::Public || self.active == Some(index))
        {
            return AnnounceEvent::Completed;
        }
        return AnnounceEvent::None;
    }

    /// Commits `event` as delivered to `index`. Call only when the announce that
    /// carried it succeeded. `completion_observed_at_send` is whether the download
    /// completion had already been observed when the request was built.
    fn commit_event(
        &mut self,
        index: usize,
        event: AnnounceEvent,
        completion_observed_at_send: bool,
    ) {
        let policy = self.policy;
        let observed_completion = self.observed_completion;
        let tracker = &mut self.trackers[index];
        let first_participation =
            !tracker.started || (policy == TrackerPolicy::Private && tracker.stopped);
        tracker.stopped = false;
        match event {
            AnnounceEvent::Started | AnnounceEvent::Paused if first_participation => {
                tracker.started = true;
                if self.completion_before_participation {
                    tracker.completion_pending = policy == TrackerPolicy::Public;
                    self.completion_before_participation = false;
                } else if observed_completion
                    && !completion_observed_at_send
                    && policy == TrackerPolicy::Public
                {
                    // The download finished while this first announce was in
                    // flight, so it was sent with `left > 0`: it still owes a
                    // `completed`. Private trackers get theirs in `record_success`.
                    tracker.completion_pending = true;
                }
            }
            AnnounceEvent::Completed => {
                tracker.completion_pending = false;
                tracker.completed = true;
                tracker.completion_retry_at = None;
                if policy == TrackerPolicy::Private {
                    self.private_completion_sent = true;
                }
            }
            _ => {}
        }
    }

    /// Trackers to send a final `stopped`. Only trackers that acknowledged
    /// `started` (or `paused`) qualify: a tracker that never answered either has
    /// nothing to forget or is unreachable, and probing it would only delay
    /// shutdown by the stop timeout.
    fn take_stopped(&mut self) -> Vec<Url> {
        let now = Instant::now();
        return self
            .trackers
            .iter_mut()
            .filter_map(|tracker| {
                if !tracker.started
                    || tracker.stopped
                    || tracker.disabled
                    || tracker.retry_at.is_some_and(|deadline| now < deadline)
                {
                    return None;
                }
                tracker.stopped = true;
                return Some(tracker.url.clone());
            })
            .collect();
    }

    fn take_shutdown_events(&mut self) -> Vec<(Url, Vec<AnnounceEvent>)> {
        // Shutdown is terminal and its results are not observed, so deliveries are
        // marked here (each tracker gets `completed` at most once).
        let mut completed = HashSet::new();
        for index in 0..self.trackers.len() {
            if self.trackers[index].stopped {
                self.trackers[index].completion_pending = false;
                continue;
            }
            if !self.completion_deliverable(index) {
                continue;
            }
            self.commit_event(index, AnnounceEvent::Completed, true);
            completed.insert(self.trackers[index].url.clone());
        }
        return self
            .take_stopped()
            .into_iter()
            .map(|url| {
                let mut events = Vec::new();
                if completed.contains(&url) {
                    events.push(AnnounceEvent::Completed);
                }
                events.push(AnnounceEvent::Stopped);
                return (url, events);
            })
            .collect();
    }

    fn success_messages(
        &mut self,
        index: usize,
        peers: Vec<SocketAddr>,
    ) -> VecDeque<TrackerMessage> {
        let mut messages = VecDeque::new();
        if self.record_success(index) {
            messages.push_back(TrackerMessage::TrackerChanged(
                self.trackers[index].url.clone(),
            ));
        }
        messages.extend(peers.into_iter().map(TrackerMessage::Peer));
        return messages;
    }
}

type AnnounceResponse = TrackerAnnounceResponse;

#[derive(Clone, Copy)]
enum RequestPurpose {
    Cycle,
    Completion,
    Retire,
}

struct InFlight {
    index: usize,
    purpose: RequestPurpose,
    /// The event this request carries; committed only if the response succeeds.
    event: AnnounceEvent,
    completion_observed: bool,
    request: BoxFuture<'static, anyhow::Result<AnnounceResponse>>,
}

struct RunState {
    state: SchedulerState,
    stats: TrackerCommsStats,
    candidates: VecDeque<usize>,
    retiring: VecDeque<usize>,
    pending: VecDeque<TrackerMessage>,
    in_flight: Option<InFlight>,
    completion_notified: bool,
    next_cycle: Instant,
}

fn on_cycle_failure(run: &mut RunState, finished: &InFlight, error: &anyhow::Error) {
    run.state.record_failure(finished.index, error);
    debug!(tracker = %safe_tracker(&run.state.trackers[finished.index].url), "tracker announce failed");
    if run.state.retire_private(finished.index) {
        run.retiring.push_back(finished.index);
    }
    if run.candidates.is_empty() {
        run.next_cycle = Instant::now() + RETRY_INTERVAL;
    }
}

fn on_completion_failure(run: &mut RunState, finished: &InFlight, error: &anyhow::Error) {
    run.state.record_failure(finished.index, error);
    run.state.defer_completion(finished.index);
    debug!(tracker = %safe_tracker(&run.state.trackers[finished.index].url), "tracker completion failed");
    if run.state.active != Some(finished.index) {
        return;
    }
    run.candidates = run.state.candidates();
    run.candidates.retain(|index| *index != finished.index);
    run.next_cycle = Instant::now() + RETRY_INTERVAL;
    if run.state.retire_private(finished.index) {
        run.retiring.push_back(finished.index);
    }
}

async fn wait_for_initial_stats(
    provider: &dyn TorrentStatsProvider,
    mut stats: TrackerCommsStats,
    control: &TrackerControl,
) -> Option<TrackerCommsStats> {
    // The initial snapshot can be stale: unpause() builds the announcer before
    // handle.start() flips the torrent Paused->Live. A Paused initial snapshot
    // therefore gets one poll to refresh; a Paused observed after that is a real
    // pause and ends the announcer.
    let mut initial_snapshot = true;
    loop {
        if control.stop.is_cancelled() {
            return None;
        }
        if stats.torrent_state == TrackerCommsStatsState::Paused && !initial_snapshot {
            return None;
        }
        if stats.torrent_state != TrackerCommsStatsState::Initializing
            && stats.torrent_state != TrackerCommsStatsState::Paused
        {
            return Some(stats);
        }
        initial_snapshot = false;
        tokio::select! {
            biased;
            _ = control.stop.cancelled() => return None,
            _ = tokio::time::sleep(STATS_POLL_INTERVAL) => {
                stats = provider.get();
            }
        }
    }
}

#[cfg(test)]
fn udp_tracker_addresses(addresses: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut ipv4 = None;
    let mut ipv6 = None;
    for address in addresses {
        match address {
            SocketAddr::V4(_) if ipv4.is_none() => ipv4 = Some(address),
            SocketAddr::V6(_) if ipv6.is_none() => ipv6 = Some(address),
            _ => {}
        }
        if ipv4.is_some() && ipv6.is_some() {
            break;
        }
    }
    return ipv4.into_iter().chain(ipv6).collect();
}

impl TrackerComms {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        info_hash: Id20,
        peer_id: Id20,
        trackers: HashSet<Url>,
        stats: Box<dyn TorrentStatsProvider>,
        force_interval: Option<Duration>,
        announce_port: u16,
        reqwest_client: reqwest::Client,
        udp_client: UdpTrackerClient,
    ) -> Option<BoxStream<'static, SocketAddr>> {
        let (messages, control) = Self::start_managed(
            info_hash,
            peer_id,
            TrackerSet::new(vec![trackers.into_iter().collect()], TrackerPolicy::Public),
            stats,
            force_interval,
            announce_port,
            reqwest_client,
            udp_client,
        )?;
        drop(control);
        return Some(
            messages
                .filter_map(|message| async move {
                    return match message {
                        TrackerMessage::Peer(peer) => Some(peer),
                        TrackerMessage::TrackerChanged(_) | TrackerMessage::ExternalIp(_) => None,
                    };
                })
                .boxed(),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_managed(
        info_hash: Id20,
        peer_id: Id20,
        trackers: TrackerSet,
        stats: Box<dyn TorrentStatsProvider>,
        force_interval: Option<Duration>,
        announce_port: u16,
        reqwest_client: reqwest::Client,
        udp_client: UdpTrackerClient,
    ) -> Option<(BoxStream<'static, TrackerMessage>, TrackerControl)> {
        return Self::start_managed_with_client(
            info_hash,
            peer_id,
            trackers,
            stats,
            force_interval,
            announce_port,
            TrackerClient::new(reqwest_client, udp_client),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_managed_with_client(
        info_hash: Id20,
        peer_id: Id20,
        mut trackers: TrackerSet,
        stats: Box<dyn TorrentStatsProvider>,
        force_interval: Option<Duration>,
        announce_port: u16,
        client: TrackerClient,
    ) -> Option<(BoxStream<'static, TrackerMessage>, TrackerControl)> {
        if trackers.tiers.is_empty() {
            return None;
        }
        for tier in &mut trackers.tiers {
            tier.shuffle(&mut rand::rng());
        }
        let initial_stats = stats.get();
        let initial_downloaded_in_session = stats.downloaded_in_session();
        let comms = Arc::new(Self {
            info_hash,
            peer_id,
            stats,
            force_tracker_interval: force_interval,
            announce_port,
            client,
            key: rand::random(),
        });
        let control = TrackerControl {
            stop: CancellationToken::new(),
            done: CancellationToken::new(),
            download_completed: CancellationToken::new(),
            deadline: Arc::new(OnceLock::new()),
        };
        let task_control = control.clone();
        let (sender, mut receiver) = mpsc::channel(16);
        tokio::spawn(async move {
            comms
                .run(
                    trackers,
                    initial_stats,
                    initial_downloaded_in_session,
                    sender,
                    &task_control,
                )
                .await;
            task_control.done.cancel();
        });
        let guard = StopOnDrop(control.clone());
        let messages = async_stream::stream! {
            let _guard = guard;
            while let Some(message) = receiver.recv().await {
                yield message;
            }
        };
        return Some((messages.boxed(), control));
    }

    fn begin_request(
        self: &Arc<Self>,
        state: &mut SchedulerState,
        index: usize,
        purpose: RequestPurpose,
        stats: &TrackerCommsStats,
    ) -> InFlight {
        let event = match purpose {
            RequestPurpose::Retire => AnnounceEvent::Stopped,
            _ => state.peek_event(index),
        };
        let completion_observed = state.observed_completion;
        let url = state.trackers[index].url.clone();
        let comms = self.clone();
        let stats = stats.clone();
        return InFlight {
            index,
            purpose,
            event,
            completion_observed,
            request: async move {
                if matches!(purpose, RequestPurpose::Retire) {
                    return tokio::time::timeout(STOP_TIMEOUT, comms.announce(&url, event, &stats))
                        .await
                        .context("tracker retirement timed out")?;
                }
                return comms.announce(&url, event, &stats).await;
            }
            .boxed(),
        };
    }

    async fn run(
        self: Arc<Self>,
        trackers: TrackerSet,
        stats: TrackerCommsStats,
        initial_downloaded_in_session: bool,
        sender: mpsc::Sender<TrackerMessage>,
        control: &TrackerControl,
    ) {
        let Some(stats) = wait_for_initial_stats(self.stats.as_ref(), stats, control).await else {
            return;
        };
        let mut state = SchedulerState::new(trackers);
        state.observe_download(
            &stats,
            initial_downloaded_in_session || self.stats.downloaded_in_session(),
        );
        let mut run = RunState {
            state,
            stats,
            candidates: VecDeque::new(),
            retiring: VecDeque::new(),
            pending: VecDeque::new(),
            in_flight: None,
            completion_notified: false,
            next_cycle: Instant::now(),
        };
        let mut poll = tokio::time::interval(STATS_POLL_INTERVAL);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            run.state.partial_seed = self.stats.is_partial_seed();
            if control.stop.is_cancelled()
                || run.stats.torrent_state == TrackerCommsStatsState::Paused
            {
                break;
            }
            self.start_next_request(&mut run);
            tokio::select! {
                biased;
                _ = control.stop.cancelled() => break,
                _ = control.download_completed.cancelled(), if !run.completion_notified => {
                    self.on_download_completed(&mut run);
                }
                _ = poll.tick() => {
                    if !self.on_poll(&mut run) {
                        break;
                    }
                }
                response = async { return run.in_flight.as_mut().unwrap().request.as_mut().await; }, if run.in_flight.is_some() => {
                    let finished = run.in_flight.take().unwrap();
                    self.handle_response(&mut run, finished, response);
                }
                permit = sender.reserve(), if !run.pending.is_empty() => {
                    let Ok(permit) = permit else { break; };
                    permit.send(run.pending.pop_front().unwrap());
                }
                _ = tokio::time::sleep_until(run.next_cycle), if run.in_flight.is_none() && run.pending.is_empty() => {}
            }
        }
        self.shutdown(run, control).await;
    }

    fn start_next_request(self: &Arc<Self>, run: &mut RunState) {
        if run.in_flight.is_some() {
            return;
        }
        if let Some(index) = run.retiring.pop_front() {
            if run.state.is_ready(index) {
                run.in_flight = Some(self.begin_request(
                    &mut run.state,
                    index,
                    RequestPurpose::Retire,
                    &run.stats,
                ));
            }
            return;
        }
        if let Some(index) = run.state.next_completion() {
            run.in_flight = Some(self.begin_request(
                &mut run.state,
                index,
                RequestPurpose::Completion,
                &run.stats,
            ));
            return;
        }
        if run.candidates.is_empty() && run.pending.is_empty() && Instant::now() >= run.next_cycle {
            run.candidates = run.state.candidates();
            if run.candidates.is_empty() {
                run.next_cycle = Instant::now() + STATS_POLL_INTERVAL;
            }
        }
        run.candidates.retain(|index| run.state.is_ready(*index));
        if let Some(index) = run.candidates.pop_front() {
            run.in_flight =
                Some(self.begin_request(&mut run.state, index, RequestPurpose::Cycle, &run.stats));
        }
    }

    fn on_download_completed(&self, run: &mut RunState) {
        run.completion_notified = true;
        let current = self.stats.get();
        if current.torrent_state != TrackerCommsStatsState::Paused {
            run.stats = current;
        }
        run.state.observe_download(&run.stats, true);
    }

    /// Returns `false` when the torrent was paused and the loop must stop.
    fn on_poll(&self, run: &mut RunState) -> bool {
        let current = self.stats.get();
        if current.torrent_state == TrackerCommsStatsState::Paused {
            return false;
        }
        run.stats = current;
        run.state
            .observe_download(&run.stats, self.stats.downloaded_in_session());
        return true;
    }

    fn handle_response(
        &self,
        run: &mut RunState,
        finished: InFlight,
        response: anyhow::Result<AnnounceResponse>,
    ) {
        match (finished.purpose, response) {
            (RequestPurpose::Cycle, Ok(response)) => {
                self.on_cycle_success(run, &finished, response);
            }
            (RequestPurpose::Cycle, Err(error)) => on_cycle_failure(run, &finished, &error),
            (RequestPurpose::Completion, Ok(_)) => {
                run.state.commit_event(
                    finished.index,
                    finished.event,
                    finished.completion_observed,
                );
            }
            (RequestPurpose::Completion, Err(error)) => {
                on_completion_failure(run, &finished, &error);
            }
            (RequestPurpose::Retire, Ok(_)) => run.state.commit_stopped(finished.index),
            (RequestPurpose::Retire, Err(error)) => {
                run.state.record_failure(finished.index, &error);
                debug!(tracker = %safe_tracker(&run.state.trackers[finished.index].url), "tracker retirement failed");
            }
        }
    }

    fn on_cycle_success(
        &self,
        run: &mut RunState,
        finished: &InFlight,
        response: AnnounceResponse,
    ) {
        run.state
            .commit_event(finished.index, finished.event, finished.completion_observed);
        run.candidates.clear();
        run.next_cycle = Instant::now() + self.announce_interval(response.interval);
        run.pending
            .extend(run.state.success_messages(finished.index, response.peers));
        run.pending.extend(
            response
                .external_addresses
                .into_iter()
                .map(TrackerMessage::ExternalIp),
        );
    }

    async fn shutdown(&self, mut run: RunState, control: &TrackerControl) {
        let deadline = control.request_stop();
        let completion_deadline =
            Instant::now() + deadline.saturating_duration_since(Instant::now()) / 2;
        // A request already on the wire is given a short grace period to finish
        // instead of being dropped. Dropping it aborts a TCP connection the
        // tracker may already have accepted (it sees a connection close with no
        // request), and an unacknowledged lifecycle event would be left
        // uncommitted, so the shutdown path would send it a second time (e.g.
        // `completed`).
        if let Some(flight) = run.in_flight.take()
            && let Ok(Ok(_)) = tokio::time::timeout_at(completion_deadline, flight.request).await
        {
            match flight.purpose {
                RequestPurpose::Retire => run.state.commit_stopped(flight.index),
                RequestPurpose::Cycle | RequestPurpose::Completion => {
                    run.state
                        .commit_event(flight.index, flight.event, flight.completion_observed);
                }
            }
        }
        let current = self.stats.get();
        run.state.partial_seed = self.stats.is_partial_seed();
        run.state.observe_download(
            &current,
            self.stats.downloaded_in_session() || control.download_completed.is_cancelled(),
        );
        if current.torrent_state == TrackerCommsStatsState::Live {
            run.stats = current;
        }
        let comms = self;
        let final_stats = &run.stats;
        let requests =
            run.state
                .take_shutdown_events()
                .into_iter()
                .map(|(url, events)| async move {
                    for event in events {
                        let request = comms.announce(&url, event, final_stats);
                        if event == AnnounceEvent::Completed {
                            let _ = tokio::time::timeout_at(completion_deadline, request).await;
                        } else {
                            let _ = request.await;
                        }
                    }
                });
        let _ = tokio::time::timeout_at(deadline, join_all(requests)).await;
    }

    fn announce_interval(&self, interval: Duration) -> Duration {
        return self
            .force_tracker_interval
            .unwrap_or(interval.max(MIN_ANNOUNCE_INTERVAL))
            .max(Duration::from_millis(1));
    }

    async fn announce(
        &self,
        tracker_url: &Url,
        event: AnnounceEvent,
        stats: &TrackerCommsStats,
    ) -> anyhow::Result<AnnounceResponse> {
        let request = TrackerAnnounce {
            info_hash: self.info_hash,
            peer_id: self.peer_id,
            downloaded: stats.downloaded_bytes,
            left: if event == AnnounceEvent::Completed {
                0
            } else {
                stats.get_left_to_download_bytes()
            },
            uploaded: stats.uploaded_bytes,
            udp_event: event.udp_event(),
            http_event: event.http_event(),
            key: self.key,
            port: self.announce_port,
        };
        return tokio::time::timeout(REQUEST_TIMEOUT, self.client.announce(tracker_url, &request))
            .await
            .context("tracker announce timed out")?;
    }
}
