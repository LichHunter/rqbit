use std::{
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU32, AtomicU64},
    },
    time::{Duration, Instant},
};

use anyhow::Context;
use parking_lot::{Mutex, RwLock};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tracing::debug_span;

use librqbit_core::speed_estimator::SpeedEstimator;

use crate::{
    limits::Limits, padding::PaddingRanges, piece_tracker::PieceTracker,
    type_aliases::FilePriorities,
};

use super::{
    TorrentStateLive, TorrentStateLocked, UploadRequest, choke_control, hashes, holepunch,
    peer_admission, peers::PeerStates, stats::atomic::AtomicStats, superseed,
};
use crate::torrent_state::paused::TorrentStatePaused;

impl TorrentStateLive {
    pub(crate) fn new(
        paused: TorrentStatePaused,
        fatal_errors_tx: tokio::sync::oneshot::Sender<anyhow::Error>,
        cancellation_token: CancellationToken,
    ) -> anyhow::Result<Arc<Self>> {
        let session = paused
            .shared
            .session
            .upgrade()
            .context("session is dead, cannot start torrent")?;
        let session_stats = session.stats.clone();

        let have_bytes = paused.chunk_tracker.get_hns().have_bytes;
        let lengths = *paused.chunk_tracker.get_lengths();
        let padding = PaddingRanges::from_file_infos(&paused.metadata.file_infos);
        anyhow::ensure!(
            !paused.shared.options.super_seeding || have_bytes == lengths.total_length(),
            "superseeding requires a fully verified seed"
        );
        let superseed = paused
            .shared
            .options
            .super_seeding
            .then(|| superseed::SuperseedState::new(lengths.total_pieces()));

        let file_priorities = Self::sorted_file_priorities(&paused);

        let (have_broadcast_tx, _) = tokio::sync::broadcast::channel(128);

        let (ratelimit_upload_tx, ratelimit_upload_rx) =
            tokio::sync::mpsc::unbounded_channel::<UploadRequest>();
        let ratelimits = Limits::new(paused.shared.options.ratelimits);
        let layer_fetch = Self::initial_layer_fetch(&paused);

        let state = Arc::new(TorrentStateLive {
            superseed: Mutex::new(superseed),
            holepunch: Mutex::new(holepunch::HolepunchState::new()),
            choker: Mutex::new(choke_control::ChokerState::new()),
            unchoked_peers: AtomicU32::new(0),
            shared: paused.shared.clone(),
            metadata: paused.metadata.clone(),
            peers: PeerStates {
                session_stats: session_stats.peers.clone(),
                stats: Default::default(),
                states: Default::default(),
                live_outgoing_peers: Default::default(),
            },
            _locked: RwLock::new(TorrentStateLocked {
                pieces: Some(PieceTracker::new(paused.chunk_tracker)),
                file_priorities,
                fatal_errors_tx: Some(fatal_errors_tx),
                unflushed_bitv_bytes: 0,
            }),
            files: paused.files,
            stats: AtomicStats {
                have_bytes: AtomicU64::new(have_bytes),
                ..Default::default()
            },
            lengths,
            admission: peer_admission::Admission::new(
                paused.shared.options.peer_limit.unwrap_or(128),
                cancellation_token.clone(),
            ),
            new_pieces_notify: Notify::new(),
            finished_notify: Notify::new(),
            down_speed_estimator: SpeedEstimator::default(),
            up_speed_estimator: SpeedEstimator::default(),
            cancellation_token,
            have_broadcast_tx,
            session_stats,
            streams: paused.streams,
            padding,
            per_piece_locks: (0..lengths.total_pieces())
                .map(|_| RwLock::new(()))
                .collect(),
            ratelimit_upload_tx,
            ratelimits,
            layer_fetch: Mutex::new(layer_fetch),
            layer_notify: Notify::new(),
            layers_finalized: AtomicBool::new(false),
            v2_swarm_peers: Default::default(),
        });

        state.spawn_background_tasks(ratelimit_upload_rx);
        Ok(state)
    }

    // TODO: make it configurable
    fn sorted_file_priorities(paused: &TorrentStatePaused) -> FilePriorities {
        let mut pri = (0..paused.metadata.file_infos.len()).collect::<Vec<usize>>();
        // sort by filename, cause many torrents have random sort order.
        pri.sort_unstable_by_key(|id| {
            paused
                .metadata
                .file_infos
                .get(*id)
                .map(|fi| fi.relative_filename.as_path())
        });
        pri
    }

    fn initial_layer_fetch(paused: &TorrentStatePaused) -> hashes::LayerFetch {
        paused
            .metadata
            .verifier
            .v2()
            .map(|v2| hashes::LayerFetch::new(v2.layers(), v2.files()))
            .unwrap_or_default()
    }

    fn spawn_background_tasks(
        self: &Arc<Self>,
        ratelimit_upload_rx: tokio::sync::mpsc::UnboundedReceiver<UploadRequest>,
    ) {
        self.spawn(
            debug_span!(parent: self.shared.span.clone(), "speed_estimator_updater"),
            format!("[{}]speed_estimator_updater", self.shared.id),
            Self::task_speed_estimator_updater(Arc::downgrade(self)),
        );

        self.spawn(
            debug_span!(parent: self.shared.span.clone(), "peer_adder"),
            format!("[{}]peer_adder", self.shared.id),
            self.clone().task_peer_adder(),
        );

        self.spawn(
            debug_span!(parent: self.shared.span.clone(), "upload_scheduler"),
            format!("[{}]upload_scheduler", self.shared.id),
            self.clone().task_upload_scheduler(ratelimit_upload_rx),
        );

        let seeds = self
            .shared
            .web_seeds
            .iter()
            .zip(&self.shared.web_seed_status);
        for (index, (url, status)) in seeds.enumerate() {
            self.spawn(
                debug_span!(parent: self.shared.span.clone(), "web_seed", %url),
                format!("[{}]web_seed {url}", self.shared.id),
                self.clone()
                    .task_web_seed(url.clone(), index, status.clone()),
            );
        }

        if self.shared.options.choke.enabled() {
            self.spawn(
                debug_span!(parent: self.shared.span.clone(), "choker"),
                format!("[{}]choker", self.shared.id),
                self.clone().task_choker(),
            );
        }
    }

    async fn task_speed_estimator_updater(state: Weak<Self>) -> crate::Result<()> {
        loop {
            let state = match state.upgrade() {
                Some(state) => state,
                None => return Ok(()),
            };
            let now = Instant::now();
            let stats = state.stats_snapshot();
            let fetched = stats.fetched_bytes;
            let remaining = state
                .lock_read("get_remaining_bytes")
                .get_chunks()?
                .get_remaining_bytes();
            state
                .down_speed_estimator
                .add_snapshot(fetched, Some(remaining), now);
            state
                .up_speed_estimator
                .add_snapshot(stats.uploaded_bytes, None, now);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}
