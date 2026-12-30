#![allow(clippy::needless_return)]

// The main logic of rqbit is here - connecting to peers, reading and writing messages
// to them, tracking peer state etc.
//
// ## Architecture
// There are many tasks cooperating to download the torrent. Tasks communicate both with message passing
// and shared memory.
//
// ### Shared locked state
// Shared state is access by almost all actors through RwLocks.
//
// There's one source of truth (TorrentStateLocked) for which chunks we have, need, and what peers are we waiting them from.
//
// Peer states that are important to the outsiders (tasks other than manage_peer) are in a sharded hash-map (DashMap)
//
// ### Tasks (actors)
// Peer adder task:
// - spawns new peers as they become known. It pulls them from a queue. The queue is filled in by DHT and torrent trackers.
//   Also gets updated when peers are reconnecting after errors.
//
// Each peer has one main task "manage_peer". It's composed of 2 futures running as one task through tokio::select:
// - "manage_peer" - this talks to the peer over network and calls callbacks on PeerHandler. The callbacks are not async,
//   and are supposed to finish quickly (apart from writing to disk, which is accounted for as "spawn_blocking").
// - "peer_chunk_requester" - this continuously sends requests for chunks to the peer.
//   it may steal chunks/pieces from other peers.
//
// ## Peer lifecycle
// State transitions:
// - queued (initial state) -> connected
// - connected -> live
// - ANY STATE -> dead (on error)
// - ANY STATE -> not_needed (when we don't need to talk to the peer anymore)
//
// When the peer dies, it's rescheduled with exponential backoff.
//
// > NOTE: deadlock notice:
// > peers and stateLocked are behind 2 different locks.
// > if you lock them in different order, this may deadlock.
// >
// > so don't lock them both at the same time at all, or at the worst lock them in the
// > same order (peers one first, then the global one).

mod choke_control;
pub mod choker;
mod hashes;
pub mod holepunch;
pub mod peer;
mod peer_admission;
pub mod peers;
pub mod stats;
mod superseed;
mod swarm_peers;

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashSet},
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::Context;
use buffers::{ByteBuf, ByteBufOwned};
use clone_to_owned::CloneToOwned;
use librqbit_core::{
    constants::CHUNK_SIZE,
    hash_id::Id20,
    lengths::{ChunkInfo, Lengths, UploadRange, UploadRangeError, ValidPieceIndex},
    peer_priority::canonical_priority,
    spawn_utils::spawn_with_cancel,
    speed_estimator::SpeedEstimator,
};
use parking_lot::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use peer_binary_protocol::{
    Handshake, Message, Piece, Request,
    extended::{
        ExtendedMessage,
        handshake::ExtendedHandshake,
        ut_metadata::{UtMetadata, UtMetadataData},
        ut_pex::{PEX_PROCESS_LIMIT, PexError, PexPeerInfo, UtPex},
    },
};
use tokio::sync::{Notify, mpsc::unbounded_channel};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, debug_span, error, info, trace, warn};

use crate::{
    Error,
    chunk_tracker::{ChunkMarkingResult, ChunkTracker, HaveNeededSelected},
    file_ops::FileOps,
    limits::Limits,
    padding::PaddingRanges,
    peer_connection::{PeerConnection, PeerConnectionHandler, UploadRequestToken, WriterRequest},
    piece_tracker::{AcquireRequest, AcquireResult, PieceTracker},
    piece_verifier::VerifyError,
    session::CheckedIncomingConnection,
    session_stats::SessionStats,
    stream_connect::ConnectionKind,
    torrent_state::{peer::Peer, utils::atomic_inc},
    type_aliases::{BF, FilePriorities, FileStorage, PeerHandle, SwarmPeer},
};

use self::{
    peer::{
        PeerRx, PeerState, PeerTx, PendingUploads, RemoveInflightRequestResult,
        stats::{
            atomic::PeerCountersAtomic as AtomicPeerCounters,
            snapshot::{PeerStatsFilter, PeerStatsSnapshot},
        },
    },
    peers::PeerStates,
    stats::{atomic::AtomicStats, snapshot::StatsSnapshot},
};

use super::{
    ManagedTorrentShared, TorrentMetadata,
    paused::TorrentStatePaused,
    streaming::TorrentStreams,
    utils::{TimedExistence, timeit},
};

fn make_piece_bitfield(lengths: &Lengths) -> BF {
    BF::from_boxed_slice(vec![0; lengths.piece_bitfield_bytes()].into_boxed_slice())
}

pub(crate) struct TorrentStateLocked {
    // Coordinates piece state: what chunks we have, need, and what pieces are in-flight.
    // If this is None, the torrent was paused, and this live state is useless, and needs to be dropped.
    pub(crate) pieces: Option<PieceTracker>,

    // The sorted file list in which order to download them.
    file_priorities: FilePriorities,

    // If this is None, then it was already used
    fatal_errors_tx: Option<tokio::sync::oneshot::Sender<anyhow::Error>>,

    unflushed_bitv_bytes: u64,
}

impl TorrentStateLocked {
    pub(crate) fn get_chunks(&self) -> crate::Result<&ChunkTracker> {
        self.pieces
            .as_ref()
            .map(|p| p.chunks())
            .ok_or(Error::ChunkTrackerEmpty)
    }

    pub(crate) fn get_pieces(&self) -> crate::Result<&PieceTracker> {
        self.pieces.as_ref().ok_or(Error::ChunkTrackerEmpty)
    }

    pub(crate) fn get_pieces_mut(&mut self) -> crate::Result<&mut PieceTracker> {
        self.pieces.as_mut().ok_or(Error::ChunkTrackerEmpty)
    }

    fn try_flush_bitv(&mut self, shared: &ManagedTorrentShared, flush_async: bool) {
        if self.unflushed_bitv_bytes == 0 {
            return;
        }
        trace!("trying to flush bitfield");
        if let Some(Err(e)) = self
            .pieces
            .as_mut()
            .map(|pt| pt.flush_have_pieces(flush_async))
        {
            warn!(id=?shared.id, info_hash = ?shared.info_hash, "error flushing bitfield: {e:#}");
        } else {
            trace!("flushed bitfield");
            self.unflushed_bitv_bytes = 0;
        }
    }
}

const FLUSH_BITV_EVERY_BYTES: u64 = 16 * 1024 * 1024;

pub enum AddIncomingPeerResult {
    Added,
    AlreadyActive,
    ConcurrencyLimitReached,
}

enum PendingPeer {
    Outgoing(SocketAddr),
    Incoming(CheckedIncomingConnection),
}

pub struct TorrentStateLive {
    superseed: Mutex<Option<superseed::SuperseedState>>,
    holepunch: Mutex<holepunch::HolepunchState>,
    peers: PeerStates,
    choker: Mutex<choke_control::ChokerState>,
    unchoked_peers: AtomicU32,
    pub(crate) shared: Arc<ManagedTorrentShared>,
    metadata: Arc<TorrentMetadata>,
    _locked: RwLock<TorrentStateLocked>,

    pub(crate) files: FileStorage,

    per_piece_locks: Vec<RwLock<()>>,

    // BEP 47: chunks lying entirely in padding are never requested from peers.
    padding: PaddingRanges,

    stats: AtomicStats,
    lengths: Lengths,

    admission: Arc<peer_admission::Admission<PendingPeer>>,

    finished_notify: Notify,
    new_pieces_notify: Notify,

    down_speed_estimator: SpeedEstimator,
    up_speed_estimator: SpeedEstimator,
    cancellation_token: CancellationToken,

    session_stats: Arc<SessionStats>,

    pub(crate) streams: Arc<TorrentStreams>,
    have_broadcast_tx: tokio::sync::broadcast::Sender<ValidPieceIndex>,

    ratelimit_upload_tx: tokio::sync::mpsc::UnboundedSender<(
        tokio::sync::mpsc::UnboundedSender<WriterRequest>,
        UploadRange,
        UploadRequestToken,
    )>,
    ratelimits: Limits,

    /// BEP 52: what is left to fetch of the piece layers, and from whom.
    layer_fetch: Mutex<hashes::LayerFetch>,
    /// Woken when the hash requesters have something to do: a layer arrived, or a request went
    /// back to the queue.
    layer_notify: Notify,
    /// The metadata with all the layers in it was made (once).
    layers_finalized: AtomicBool,

    /// BEP 52, hybrids: which peers are dialled with the truncated v2 hash.
    v2_swarm_peers: swarm_peers::V2SwarmPeers,
}

impl TorrentStateLive {
    #[expect(clippy::too_many_lines)]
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
        let down_speed_estimator = SpeedEstimator::default();
        let up_speed_estimator = SpeedEstimator::default();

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

        // TODO: make it configurable
        let file_priorities = {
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
        };

        let (have_broadcast_tx, _) = tokio::sync::broadcast::channel(128);

        let (ratelimit_upload_tx, ratelimit_upload_rx) = tokio::sync::mpsc::unbounded_channel::<(
            tokio::sync::mpsc::UnboundedSender<WriterRequest>,
            UploadRange,
            UploadRequestToken,
        )>();
        let ratelimits = Limits::new(paused.shared.options.ratelimits);
        let layer_fetch = paused
            .metadata
            .verifier
            .v2()
            .map(|v2| hashes::LayerFetch::new(v2.layers(), v2.files()))
            .unwrap_or_default();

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
            down_speed_estimator,
            up_speed_estimator,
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

        state.spawn(
            debug_span!(parent: state.shared.span.clone(), "speed_estimator_updater"),
            format!("[{}]speed_estimator_updater", state.shared.id),
            {
                let state = Arc::downgrade(&state);
                async move {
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
            },
        );

        state.spawn(
            debug_span!(parent: state.shared.span.clone(), "peer_adder"),
            format!("[{}]peer_adder", state.shared.id),
            state.clone().task_peer_adder(),
        );

        state.spawn(
            debug_span!(parent: state.shared.span.clone(), "upload_scheduler"),
            format!("[{}]upload_scheduler", state.shared.id),
            state.clone().task_upload_scheduler(ratelimit_upload_rx),
        );

        if state.shared.options.choke.enabled() {
            state.spawn(
                debug_span!(parent: state.shared.span.clone(), "choker"),
                format!("[{}]choker", state.shared.id),
                state.clone().task_choker(),
            );
        }
        Ok(state)
    }

    #[track_caller]
    pub(crate) fn spawn(
        &self,
        span: tracing::Span,
        name: impl Into<Cow<'static, str>>,
        fut: impl std::future::Future<Output = crate::Result<()>> + Send + 'static,
    ) {
        spawn_with_cancel(span, name, self.cancellation_token.clone(), fut);
    }

    pub fn down_speed_estimator(&self) -> &SpeedEstimator {
        &self.down_speed_estimator
    }

    pub fn up_speed_estimator(&self) -> &SpeedEstimator {
        &self.up_speed_estimator
    }

    pub(crate) fn add_incoming_peer(
        self: &Arc<Self>,
        checked_peer: CheckedIncomingConnection,
    ) -> anyhow::Result<AddIncomingPeerResult> {
        let result = self.admission.enqueue(
            checked_peer.addr,
            self.canonical_peer_priority(checked_peer.addr),
            PendingPeer::Incoming(checked_peer),
        );
        return Ok(match result {
            peer_admission::Enqueued::Accepted(displaced) => {
                if let Some(candidate) = displaced {
                    self.discard_pending_peer(candidate);
                }
                AddIncomingPeerResult::Added
            }
            peer_admission::Enqueued::Duplicate(PendingPeer::Incoming(checked_peer)) => {
                match self.holepunch_resolve_duplicate(checked_peer) {
                    holepunch::DuplicateResolution::Replaced(displaced) => {
                        if let Some(candidate) = displaced {
                            self.discard_pending_peer(candidate);
                        }
                        AddIncomingPeerResult::Added
                    }
                    holepunch::DuplicateResolution::Kept => AddIncomingPeerResult::AlreadyActive,
                }
            }
            peer_admission::Enqueued::Duplicate(PendingPeer::Outgoing(_)) => {
                AddIncomingPeerResult::AlreadyActive
            }
            peer_admission::Enqueued::Rejected(_) => AddIncomingPeerResult::ConcurrencyLimitReached,
        });
    }

    fn start_incoming_peer(
        self: &Arc<Self>,
        checked_peer: CheckedIncomingConnection,
        admission: peer_admission::Lease<PendingPeer>,
    ) -> anyhow::Result<AddIncomingPeerResult> {
        use dashmap::mapref::entry::Entry;
        let (tx, rx) = unbounded_channel();

        let counters = match self.peers.states.entry(checked_peer.addr) {
            Entry::Occupied(mut occ) => {
                let peer = occ.get_mut();
                if let Err(e) = peer.incoming_connection(
                    checked_peer.handshake.peer_id,
                    tx.clone(),
                    &self.peers,
                    checked_peer.kind,
                ) {
                    match e {
                        peer::IncomingConnectionResult::AlreadyActive => {
                            debug!(
                                addr = %checked_peer.addr,
                                kind = %checked_peer.kind,
                                "peer already active, ignoring incoming connection"
                            );
                            return Ok(AddIncomingPeerResult::AlreadyActive);
                        }
                    }
                }
                peer.stats.counters.clone()
            }
            Entry::Vacant(vac) => {
                atomic_inc(&self.peers.stats.seen);
                let peer = Peer::new_live_for_incoming_connection(
                    *vac.key(),
                    checked_peer.handshake.peer_id,
                    tx.clone(),
                    &self.peers,
                    checked_peer.kind,
                );
                let counters = peer.stats.counters.clone();
                vac.insert(peer);
                counters
            }
        };
        atomic_inc(&counters.incoming_connections);

        self.spawn(
            debug_span!(
                parent: self.shared.span.clone(),
                "manage_incoming_peer",
                addr = %checked_peer.addr
            ),
            format!(
                "[{}][addr={}]manage_incoming_peer",
                self.shared.id, checked_peer.addr
            ),
            aframe!(self.clone().task_manage_incoming_peer(
                checked_peer,
                counters,
                tx,
                rx,
                admission
            )),
        );
        Ok(AddIncomingPeerResult::Added)
    }

    async fn task_upload_scheduler(
        self: Arc<Self>,
        mut rx: tokio::sync::mpsc::UnboundedReceiver<(
            tokio::sync::mpsc::UnboundedSender<WriterRequest>,
            UploadRange,
            UploadRequestToken,
        )>,
    ) -> crate::Result<()> {
        while let Some((tx, ci, token)) = rx.recv().await {
            tokio::select! {
                biased;
                _ = token.cancelled() => continue,
                _ = tx.closed() => {
                    continue;
                }
                res = self.ratelimits.prepare_for_upload(NonZeroU32::new(ci.size).unwrap()) => {
                    res?;
                }
            };
            if let Some(session) = self.shared.session.upgrade() {
                tokio::select! {
                    biased;
                    _ = token.cancelled() => continue,
                    _ = tx.closed() => {
                        continue;
                    }
                    res = session.ratelimits.prepare_for_upload(NonZeroU32::new(ci.size).unwrap()) => {
                        res?;
                    }
                }
            }
            if !token.is_cancelled() {
                let _ = tx.send(WriterRequest::ReadChunkRequestCancellable(ci, token));
            }
        }
        Ok(())
    }

    async fn task_manage_incoming_peer(
        self: Arc<Self>,
        checked_peer: CheckedIncomingConnection,
        counters: Arc<AtomicPeerCounters>,
        tx: PeerTx,
        rx: PeerRx,
        admission: peer_admission::Lease<PendingPeer>,
    ) -> crate::Result<()> {
        let handler = PeerHandler {
            addr: checked_peer.addr,
            incoming: true,
            on_bitfield_notify: Default::default(),
            flow_control: Mutex::new(PeerFlowControl::default()),
            pending_uploads: Default::default(),
            pex_sender: Default::default(),
            pex_receiver: Default::default(),
            hash_requests: Default::default(),
            served_hash_requests: Default::default(),
            state: self.clone(),
            tx,
            counters,
            first_message_received: AtomicBool::new(false),
            cancel_token: admission.cancellation(),
            admission_generation: admission.generation(),
            transport_connected: AtomicBool::new(false),
            client_name_and_version: self.shared.client_name_and_version().to_owned(),
        };
        let _token_guard = handler.cancel_token.clone().drop_guard();
        let options = self.shared.options.peer_connection_options();
        let peer_connection = PeerConnection::new(
            checked_peer.addr,
            self.shared.info_hash,
            self.shared.peer_id,
            &handler,
            Some(options),
            self.shared.spawner.clone(),
            self.shared.connector.clone(),
        )
        .with_info_hashes(self.shared.info_hashes);
        let requester = handler.task_peer_chunk_requester();

        let res = tokio::select! {
            _ = handler.cancel_token.cancelled() => Ok(()),
            r = handler.task_peer_interest() => {r}
            r = requester => {r}
            r = handler.task_peer_hash_requester() => {r}
            r = peer_connection.manage_peer_incoming(
                rx,
                checked_peer,
                self.have_broadcast_tx.subscribe()
            ) => {r}
        };

        self.admission
            .retiring(handler.addr, handler.admission_generation);
        match res {
            // We disconnected the peer ourselves as we don't need it
            Ok(()) => {
                handler.on_peer_died(None)?;
            }
            Err(e) => {
                debug!("error managing peer: {:#}", e);
                handler.on_peer_died(Some(e))?;
            }
        };
        drop(admission);
        Ok(())
    }

    async fn task_manage_outgoing_peer(
        self: Arc<Self>,
        addr: SocketAddr,
        admission: peer_admission::Lease<PendingPeer>,
    ) -> crate::Result<()> {
        let state = self;
        if !state.private_peer_allowed(addr) {
            return Ok(());
        }
        let (rx, tx) = state.peers.mark_peer_connecting(addr)?;
        let counters = state
            .peers
            .with_peer(addr, |p| p.stats.counters.clone())
            .ok_or(Error::BugPeerNotFound)?;

        let handler = PeerHandler {
            addr,
            incoming: false,
            on_bitfield_notify: Default::default(),
            flow_control: Mutex::new(PeerFlowControl::default()),
            pending_uploads: Default::default(),
            pex_sender: Default::default(),
            pex_receiver: Default::default(),
            hash_requests: Default::default(),
            served_hash_requests: Default::default(),
            state: state.clone(),
            tx,
            counters,
            first_message_received: AtomicBool::new(false),
            cancel_token: admission.cancellation(),
            admission_generation: admission.generation(),
            transport_connected: AtomicBool::new(false),
            client_name_and_version: state.shared.client_name_and_version().to_owned(),
        };
        let _token_guard = handler.cancel_token.clone().drop_guard();

        let options = state.shared.options.peer_connection_options();
        let holepunch_dial = state.holepunch_start_dial(addr);
        let peer_connection = PeerConnection::new(
            addr,
            state.dial_info_hash(addr),
            state.shared.peer_id,
            &handler,
            Some(options),
            state.shared.spawner.clone(),
            state.shared.connector.clone(),
        )
        .with_info_hashes(state.shared.info_hashes)
        .with_utp_only(holepunch_dial);
        let requester = aframe!(
            handler
                .task_peer_chunk_requester()
                .instrument(debug_span!("chunk_requester"))
        );
        let conn_manager = aframe!(
            peer_connection
                .manage_peer_outgoing(rx, state.have_broadcast_tx.subscribe())
                .instrument(debug_span!("peer_connection"))
        );

        handler
            .counters
            .outgoing_connection_attempts
            .fetch_add(1, Ordering::Relaxed);
        let res = tokio::select! {
            _ = handler.cancel_token.cancelled() => Ok(()),
            r = handler.task_peer_interest() => {r}
            r = requester => {r}
            r = handler.task_peer_hash_requester() => {r}
            r = conn_manager => {r}
        };

        state
            .admission
            .retiring(handler.addr, handler.admission_generation);
        if holepunch_dial {
            state.holepunch_finish_dial(addr);
        }
        let connect_failed = res.is_err() && !handler.transport_connected.load(Ordering::Relaxed);
        match res {
            // We disconnected the peer ourselves as we don't need it
            Ok(()) => {
                handler.on_peer_died(None)?;
            }
            Err(e) => {
                debug!("error managing peer: {:#}", e);
                handler.on_peer_died(Some(e))?;
            }
        }
        // A holepunch dial that fails is not retried through another rendezvous.
        if connect_failed && !holepunch_dial {
            state.holepunch_after_connect_failure(addr);
        }
        drop(admission);
        Ok(())
    }

    async fn task_peer_adder(self: Arc<Self>) -> crate::Result<()> {
        loop {
            let notified = self.admission.changed.notified();
            while let Some((candidate, admission)) = self.admission.next() {
                match candidate {
                    PendingPeer::Outgoing(address) => self.spawn(
                        debug_span!(parent: self.shared.span.clone(), "manage_peer", peer = ?address),
                        format!("[{}][addr={address}]manage_peer", self.shared.id),
                        aframe!(self.clone().task_manage_outgoing_peer(address, admission)),
                    ),
                    PendingPeer::Incoming(checked_peer) => {
                        if let Err(error) = self.start_incoming_peer(checked_peer, admission) {
                            debug!(?error, "incoming peer admission failed");
                        }
                    }
                }
            }
            notified.await;
        }
    }

    fn canonical_peer_priority(&self, remote: SocketAddr) -> Option<u32> {
        // BEP 40: our side is the address the remote sees us as, which is not
        // the (possibly unspecified or private) bound address.
        let session = self.shared.session.upgrade()?;
        let port = session.listen_addr()?.port();
        let ip = session.local_address_seen_by(remote.ip())?;
        return canonical_priority(SocketAddr::new(ip, port), remote);
    }

    fn discard_pending_peer(&self, candidate: PendingPeer) {
        if let PendingPeer::Outgoing(address) = candidate {
            self.peers
                .with_peer_mut(address, "discard pending peer", |peer| {
                    if matches!(peer.get_state(), PeerState::Queued) {
                        peer.set_state(PeerState::NotNeeded, &self.peers);
                    }
                });
        }
    }

    fn queue_outgoing_peer(&self, address: SocketAddr) -> bool {
        let allowed = self.shared.session.upgrade().is_some_and(|session| {
            if !self.private_peer_allowed(address)
                || (self.shared.options.disable_upload()
                    && self.is_finished_and_no_active_streams())
                || (session.ipv4_only && address.is_ipv6())
                || address.port() == 0
            {
                return false;
            }
            if session.blocklist.has(address.ip())
                || session
                    .allowlist
                    .as_ref()
                    .is_some_and(|list| !list.has(address.ip()))
            {
                session
                    .stats
                    .counters
                    .blocked_outgoing
                    .fetch_add(1, Ordering::Relaxed);
                return false;
            }
            return true;
        });
        if !allowed {
            self.discard_pending_peer(PendingPeer::Outgoing(address));
            return false;
        }
        match self.admission.enqueue(
            address,
            self.canonical_peer_priority(address),
            PendingPeer::Outgoing(address),
        ) {
            peer_admission::Enqueued::Accepted(displaced) => {
                if let Some(candidate) = displaced {
                    self.discard_pending_peer(candidate);
                }
                return true;
            }
            peer_admission::Enqueued::Duplicate(_) => return false,
            peer_admission::Enqueued::Rejected(candidate) => {
                self.discard_pending_peer(candidate);
                return false;
            }
        }
    }

    pub fn torrent(&self) -> &ManagedTorrentShared {
        &self.shared
    }

    pub fn metadata(&self) -> &TorrentMetadata {
        &self.metadata
    }
    pub fn info_hash(&self) -> Id20 {
        self.shared.info_hash
    }
    pub fn peer_id(&self) -> Id20 {
        self.shared.peer_id
    }
    pub(crate) fn file_ops(&self) -> FileOps<'_> {
        FileOps::new(&self.metadata, &*self.files)
    }

    pub(crate) fn lock_read(
        &self,
        reason: &'static str,
    ) -> TimedExistence<RwLockReadGuard<'_, TorrentStateLocked>> {
        TimedExistence::new(timeit(reason, || self._locked.read()), reason)
    }
    pub(crate) fn lock_write(
        &self,
        reason: &'static str,
    ) -> TimedExistence<RwLockWriteGuard<'_, TorrentStateLocked>> {
        TimedExistence::new(timeit(reason, || self._locked.write()), reason)
    }

    fn set_peer_live(&self, handle: PeerHandle, h: Handshake, connection_kind: ConnectionKind) {
        self.peers.with_peer_mut(handle, "set_peer_live", |p| {
            p.connecting_to_live(h.peer_id, &self.peers, connection_kind);
        });
    }

    pub fn get_uploaded_bytes(&self) -> u64 {
        self.stats.uploaded_bytes.load(Ordering::Relaxed)
    }
    pub fn get_downloaded_bytes(&self) -> u64 {
        self.stats
            .downloaded_and_checked_bytes
            .load(Ordering::Acquire)
    }

    pub fn get_approx_have_bytes(&self) -> u64 {
        self.stats.have_bytes.load(Ordering::Relaxed)
    }

    pub fn get_hns(&self) -> Option<HaveNeededSelected> {
        self.lock_read("get_hns")
            .get_chunks()
            .ok()
            .map(|c| *c.get_hns())
    }

    fn transmit_haves(&self, index: ValidPieceIndex) {
        let _ = self.have_broadcast_tx.send(index);
    }

    /// The info hash to dial `addr` with (BEP 52).
    ///
    /// - v1 and v2-only torrents: their only id.
    /// - Hybrids: the truncated v2 hash for a peer that only the v2 swarm knows, otherwise the
    ///   v1 hash, with the v2 bit to offer an upgrade.
    fn dial_info_hash(&self, addr: SocketAddr) -> Id20 {
        let hashes = &self.shared.info_hashes;
        if let (Some(_), Some(v2_id)) = (hashes.v1(), hashes.v2_truncated())
            && self.v2_swarm_peers.dial_v2(&addr)
        {
            return v2_id;
        }
        return self.shared.info_hash;
    }

    /// Add a peer that a peer source found in the swarm of the protocol id `swarm`.
    ///
    /// For a hybrid, a peer found only under the truncated v2 hash is remembered as a v2 swarm
    /// peer and dialled with that hash. A peer found under the v1 hash, or already known, is
    /// dialled once, with the v1 hash and the upgrade bit.
    pub(crate) fn add_swarm_peer(&self, peer: SwarmPeer) -> crate::Result<bool> {
        let hashes = &self.shared.info_hashes;
        if hashes.v1().is_some() && hashes.v2().is_some() {
            if hashes.v2_truncated() == Some(peer.swarm) {
                self.v2_swarm_peers
                    .found_in_v2_swarm(peer.addr, || self.peers.states.contains_key(&peer.addr));
            } else {
                self.v2_swarm_peers.found_in_v1_swarm(peer.addr);
            }
        }
        return self.add_peer_if_not_seen(peer.addr);
    }

    pub(crate) fn add_peer_if_not_seen(&self, addr: SocketAddr) -> crate::Result<bool> {
        if !self.private_peer_allowed(addr) {
            return Ok(false);
        }
        match self.peers.add_if_not_seen(addr) {
            Some(handle) => handle,
            None => return Ok(false),
        };

        return Ok(self.queue_outgoing_peer(addr));
    }

    fn private_peer_allowed(&self, addr: SocketAddr) -> bool {
        return self
            .shared
            .session
            .upgrade()
            .is_some_and(|session| session.private_peer_allowed(self.shared.info_hash, addr));
    }

    pub(crate) fn retire_private_tracker_peers(&self) {
        for mut entry in self.peers.states.iter_mut() {
            let peer = entry.value_mut();
            let previous = peer.set_not_needed(&self.peers);
            let sender = match previous {
                PeerState::Live(live) => Some(live.tx),
                PeerState::Connecting(sender) => Some(sender),
                _ => None,
            };
            if let Some(sender) = sender {
                peer.retiring_connection = Some(sender.clone());
                let mut locked = self.lock_write("retire_private_tracker_peers");
                if let Ok(pieces) = locked.get_pieces_mut()
                    && pieces.release_pieces_owned_by(peer.addr) > 0
                {
                    self.new_pieces_notify.notify_waiters();
                }
                let _ = sender.send(WriterRequest::Disconnect(Ok(())));
            }
        }
    }

    pub fn stats_snapshot(&self) -> StatsSnapshot {
        use Ordering::*;
        let downloaded_bytes = self.stats.downloaded_and_checked_bytes.load(Relaxed);
        StatsSnapshot {
            downloaded_and_checked_bytes: downloaded_bytes,
            downloaded_and_checked_pieces: self.stats.downloaded_and_checked_pieces.load(Relaxed),
            fetched_bytes: self.stats.fetched_bytes.load(Relaxed),
            uploaded_bytes: self.stats.uploaded_bytes.load(Relaxed),
            unchoked_peers: self.unchoked_peers.load(Relaxed),
            total_piece_download_ms: self.stats.total_piece_download_ms.load(Relaxed),
            peer_stats: self.peers.stats(),
        }
    }

    pub fn per_peer_stats_snapshot(&self, filter: PeerStatsFilter) -> PeerStatsSnapshot {
        PeerStatsSnapshot {
            peers: self
                .peers
                .states
                .iter()
                .filter(|e| filter.state.matches(e.value().get_state()))
                .map(|e| (e.key().to_string(), e.value().into()))
                .collect(),
        }
    }

    pub async fn wait_until_completed(&self) {
        if self.is_finished() {
            return;
        }
        self.finished_notify.notified().await;
    }

    pub fn pause(&self) -> anyhow::Result<TorrentStatePaused> {
        self.cancellation_token.cancel();

        let mut g = self.lock_write("pause");

        // It should be impossible to make a fatal error after pausing.
        g.fatal_errors_tx.take();

        let piece_tracker = g
            .pieces
            .take()
            .context("bug: pausing already paused torrent")?;
        // into_chunks() will requeue any in-flight pieces
        let chunk_tracker = piece_tracker.into_chunks();

        Ok(TorrentStatePaused {
            shared: self.shared.clone(),
            metadata: self.metadata.clone(),
            files: self.files.take()?,
            chunk_tracker,
            streams: self.streams.clone(),
        })
    }

    fn on_fatal_error(&self, e: anyhow::Error) -> anyhow::Result<()> {
        let mut g = self.lock_write("fatal_error");
        let tx = g
            .fatal_errors_tx
            .take()
            .context("fatal_errors_tx already taken")?;
        let res = anyhow::anyhow!("fatal error: {:?}", e);
        if tx.send(e).is_err() {
            warn!(id=self.shared.id, info_hash=?self.shared.info_hash, "there's nowhere to send fatal error, receiver is dead");
        }
        Err(res)
    }

    pub(crate) fn update_only_files(&self, only_files: &HashSet<usize>) -> anyhow::Result<()> {
        let mut g = self.lock_write("update_only_files");
        let pt = g.get_pieces_mut()?;
        let hns = pt.update_only_files(&self.metadata.file_infos, only_files)?;
        drop(g);
        self.update_all_peer_interest();
        self.new_pieces_notify.notify_waiters();
        if !hns.finished() {
            self.reconnect_all_not_needed_peers();
        }
        Ok(())
    }

    fn update_peer_interest(&self, handle: PeerHandle) -> anyhow::Result<()> {
        self.peers
            .with_live_mut(handle, "update_interest", |live| {
                let locked = self.lock_read("update_interest");
                let chunks = locked.get_chunks()?;
                let streamed: HashSet<usize> = self
                    .streams
                    .iter_next_pieces(&self.lengths)
                    .map(|piece| piece.get_usize())
                    .collect();
                return live.update_interest(|index| {
                    return chunks
                        .get_have_pieces()
                        .as_slice()
                        .get(index)
                        .is_some_and(|have| !*have)
                        && (chunks
                            .get_selected_pieces()
                            .get(index)
                            .is_some_and(|selected| *selected)
                            || streamed.contains(&index));
                });
            })
            .transpose()?;
        return Ok(());
    }

    fn update_all_peer_interest(&self) {
        let handles: Vec<_> = self.peers.states.iter().map(|peer| *peer.key()).collect();
        for handle in handles {
            if let Err(error) = self.update_peer_interest(handle) {
                debug!(?handle, ?error, "could not update peer interest");
            }
        }
    }

    // If we have all selected pieces but not necessarily all pieces.
    pub(crate) fn is_finished(&self) -> bool {
        self.get_hns().map(|h| h.finished()).unwrap_or_default()
    }

    pub(crate) fn is_partial_seed(&self) -> bool {
        return self.is_finished_and_no_active_streams()
            && self.get_approx_have_bytes() < self.lengths.total_length();
    }

    fn send_superseed_advertisements(&self, advertisements: Vec<(SocketAddr, u32)>) {
        for (address, piece) in advertisements {
            self.peers.with_live(address, |live| {
                let _ = live.tx.send(WriterRequest::Message(Message::Have(piece)));
            });
        }
    }

    fn superseed_peer_has_piece(&self, address: SocketAddr, piece: u32) -> bool {
        return self
            .peers
            .with_live(address, |live| {
                return live
                    .bitfield
                    .get(piece as usize)
                    .is_some_and(|available| *available);
            })
            .unwrap_or(true);
    }

    fn has_active_streams_unfinished_files(&self, state: &TorrentStateLocked) -> bool {
        let chunks = match state.get_chunks() {
            Ok(c) => c,
            Err(_) => return false,
        };
        self.streams
            .streamed_file_ids()
            .any(|file_id| !chunks.is_file_finished(&self.metadata.file_infos[file_id]))
    }

    // We might have the torrent "finished" i.e. no selected files. But if someone is streaming files despite
    // them being selected, we aren't fully "finished".
    fn is_finished_and_no_active_streams(&self) -> bool {
        self.is_finished()
            && !self.has_active_streams_unfinished_files(
                &self.lock_read("is_finished_and_dont_need_peers"),
            )
    }

    fn on_piece_completed(&self, id: ValidPieceIndex) -> anyhow::Result<()> {
        if let Err(e) = self.files.on_piece_completed(id) {
            debug!(?id, "file storage errored in on_piece_completed(): {e:#}");
        }
        let mut g = self.lock_write("on_piece_completed");
        let locked = &mut **g;
        let pieces = locked.get_pieces_mut()?;

        // if we have all the pieces of the file, reopen it read only
        for (idx, file_info) in self
            .metadata
            .file_infos
            .iter()
            .enumerate()
            .skip_while(|(_, fi)| !fi.piece_range.contains(&id.get()))
            .take_while(|(_, fi)| fi.piece_range.contains(&id.get()))
        {
            let _remaining = pieces.update_file_have_on_piece_completed(id, idx, file_info);
        }

        self.streams
            .wake_streams_on_piece_completed(id, self.metadata.lengths());

        locked.unflushed_bitv_bytes += self.metadata.lengths().piece_length(id) as u64;
        if locked.unflushed_bitv_bytes >= FLUSH_BITV_EVERY_BYTES {
            locked.try_flush_bitv(&self.shared, true)
        }

        let disconnect_finished =
            locked.get_chunks()?.is_finished() && !self.has_active_streams_unfinished_files(locked);
        let chunks = locked.get_chunks()?;
        if chunks.is_finished() {
            if chunks.get_selected_pieces()[id.get_usize()] {
                locked.try_flush_bitv(&self.shared, false);
                info!(id=self.shared.id, info_hash=?self.shared.info_hash, "torrent finished downloading");
            }
            self.finished_notify.notify_waiters();
        }
        drop(g);
        self.update_all_peer_interest();
        if disconnect_finished {
            self.disconnect_all_peers_that_have_full_torrent();
        }
        Ok(())
    }

    fn disconnect_all_peers_that_have_full_torrent(&self) {
        if self.layers_wanted() {
            // The peers may still be the ones to ask for the piece layers; the connections
            // that are no use any more are closed once the layers are in.
            return;
        }
        for mut pe in self.peers.states.iter_mut() {
            if let PeerState::Live(l) = pe.value().get_state()
                && l.has_full_torrent(self.lengths.total_pieces() as usize)
            {
                let prev = pe.value_mut().set_not_needed(&self.peers);
                let _ = prev
                    .take_live_no_counters()
                    .unwrap()
                    .tx
                    .send(WriterRequest::Disconnect(Ok(())));
            }
        }
    }

    pub(crate) fn reconnect_all_not_needed_peers(&self) {
        self.peers
            .states
            .iter_mut()
            .filter_map(|mut p| p.value_mut().reconnect_not_needed_peer(&self.peers))
            .collect::<Vec<_>>()
            .into_iter()
            .for_each(|address| {
                self.queue_outgoing_peer(address);
            });
    }

    async fn task_send_pex_to_peer(
        self: Arc<Self>,
        this_peer_addr: SocketAddr,
        tx: PeerTx,
        control: Arc<PexSenderControl>,
    ) -> anyhow::Result<()> {
        let mut view = PexSendView::default();
        let mut next_poll = Instant::now() + Duration::from_secs(10);
        loop {
            if tx.is_closed() {
                return Ok(());
            }
            let changed = control.changed.notified();
            if !control.state.lock().enabled {
                tokio::select! {
                    _ = tx.closed() => return Ok(()),
                    _ = changed => continue,
                }
            }
            tokio::select! {
                _ = tx.closed() => return Ok(()),
                _ = changed => continue,
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(next_poll)) => {}
            }
            if !control.state.lock().enabled {
                continue;
            }
            let own_address = self
                .shared
                .session
                .upgrade()
                .and_then(|session| session.listen_addr());
            let recipient_address = self
                .peers
                .with_peer(this_peer_addr, |peer| peer.outgoing_address)
                .flatten();
            let mut contacts = Vec::new();
            let holepunch_enabled = self.holepunch_enabled();
            for entry in self.peers.states.iter() {
                if *entry.key() == this_peer_addr {
                    continue;
                }
                let peer = entry.value();
                let Some(live) = peer.get_live() else {
                    continue;
                };
                let Some(address) = peer.outgoing_address else {
                    continue;
                };
                if Some(address) == own_address || Some(address) == recipient_address {
                    continue;
                }
                let mut flags = 0;
                if peer
                    .stats
                    .counters
                    .outgoing_connections
                    .load(Ordering::Relaxed)
                    > 0
                {
                    flags |= 0x10;
                }
                flags |= pex_seed_flag(
                    live.has_full_torrent(self.lengths.total_pieces() as usize),
                    live.upload_only,
                );
                if matches!(live.connection_kind, ConnectionKind::Utp) {
                    flags |= 0x04;
                }
                if live.supports_holepunch && holepunch_enabled {
                    flags |= holepunch::PEX_FLAG_HOLEPUNCH;
                }
                contacts.push(PexPeerInfo {
                    addr: address,
                    flags,
                });
            }
            let delta = view.delta(this_peer_addr, contacts);
            if delta.added.is_empty() && delta.dropped.is_empty() {
                next_poll = Instant::now() + PEX_INTERVAL;
                continue;
            }
            let message =
                UtPex::from_peers(delta.added.iter().copied(), delta.dropped.iter().copied());
            let (completion, received) = tokio::sync::oneshot::channel();
            if tx
                .send(WriterRequest::UtPexWithCompletion(message, completion))
                .is_err()
            {
                return Ok(());
            }
            let sent = tokio::select! {
                _ = tx.closed() => return Ok(()),
                result = received => result.unwrap_or(false),
            };
            if sent {
                view.commit(&delta);
                next_poll = Instant::now() + PEX_INTERVAL;
            }
        }
    }
}

const PEX_INTERVAL: Duration = Duration::from_secs(60);
/// Minimum spacing between two PEX messages whose additions the receiver
/// accepts. Deliberately below `PEX_INTERVAL`: a sender pacing at 60 s with
/// jitter or scheduling delay must not lose its updates.
const PEX_RECEIVE_MIN_INTERVAL: Duration = Duration::from_secs(45);
/// BEP 11 flag 0x02: the peer is a seed / upload-only.
const PEX_FLAG_SEED: u8 = 0x02;

/// The BEP 11 seed flag is set for peers holding every piece and for peers
/// that announced BEP 21 `upload_only` (partial seeds).
fn pex_seed_flag(has_full_torrent: bool, upload_only: bool) -> u8 {
    if has_full_torrent || upload_only {
        return PEX_FLAG_SEED;
    }
    return 0;
}
const PEX_MAX_CONTACTS: usize = 50;

#[derive(Default)]
struct PexSenderStatus {
    enabled: bool,
    started: bool,
}

#[derive(Default)]
struct PexSenderControl {
    state: Mutex<PexSenderStatus>,
    changed: Notify,
}

impl PexSenderControl {
    fn set_enabled(&self, enabled: bool) -> bool {
        let mut state = self.state.lock();
        if state.enabled != enabled {
            state.enabled = enabled;
            self.changed.notify_one();
        }
        if enabled && !state.started {
            state.started = true;
            return true;
        }
        return false;
    }
}

fn canonical_pex_address(address: SocketAddr) -> SocketAddr {
    let ip = match address.ip() {
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ip)),
        ip => ip,
    };
    return SocketAddr::new(ip, address.port());
}

fn pex_local_ip(ip: IpAddr) -> bool {
    return match ip {
        IpAddr::V4(ip) => {
            ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
        }
    };
}

struct PexDelta {
    added: Vec<PexPeerInfo>,
    dropped: Vec<SocketAddr>,
}

#[derive(Default)]
struct PexSendView {
    advertised: BTreeSet<SocketAddr>,
}

impl PexSendView {
    fn delta(
        &self,
        recipient: SocketAddr,
        contacts: impl IntoIterator<Item = PexPeerInfo>,
    ) -> PexDelta {
        let recipient = canonical_pex_address(recipient);
        let mut live = BTreeMap::<SocketAddr, u8>::new();
        for contact in contacts {
            let address = canonical_pex_address(contact.addr);
            if address.port() == 0
                || address == recipient
                || (!pex_local_ip(recipient.ip()) && pex_local_ip(address.ip()))
            {
                continue;
            }
            *live.entry(address).or_default() |= contact.flags;
        }
        let added = live
            .iter()
            .filter(|(address, _)| !self.advertised.contains(*address))
            .take(PEX_MAX_CONTACTS)
            .map(|(address, flags)| PexPeerInfo {
                addr: *address,
                flags: *flags,
            })
            .collect();
        let dropped = self
            .advertised
            .iter()
            .filter(|address| !live.contains_key(*address))
            .take(PEX_MAX_CONTACTS)
            .copied()
            .collect();
        return PexDelta { added, dropped };
    }

    fn commit(&mut self, delta: &PexDelta) {
        for address in &delta.dropped {
            self.advertised.remove(address);
        }
        self.advertised
            .extend(delta.added.iter().map(|contact| contact.addr));
    }
}

#[derive(Default)]
struct PexReceiverState {
    contacts: HashSet<SocketAddr>,
    last_received: Option<Instant>,
}

/// What `PexReceiverState::apply` accepted from a message.
#[derive(Debug, Default, PartialEq, Eq)]
struct PexApplied {
    /// Newly learned contacts to try connecting to.
    added: Vec<SocketAddr>,
    /// How many leading entries of the message's `added` list were
    /// considered; 0 when additions were not accepted.
    added_considered: usize,
}

impl PexReceiverState {
    /// Apply an incoming message.
    ///
    /// - A message with none of the four contact fields is invalid but not
    ///   egregious: it is ignored. A message whose fields are all empty is a
    ///   valid no-op. Neither consumes the rate-limit slot, so a keepalive-like
    ///   empty message cannot make the next real update look early.
    /// - Non-initial lists above `PEX_PROCESS_LIMIT` are truncated to their
    ///   first `PEX_PROCESS_LIMIT` entries; far larger ones are an error.
    /// - A message less than `PEX_RECEIVE_MIN_INTERVAL` after the last
    ///   accepted one still has its `dropped` applied (the contact set stays
    ///   accurate) but its `added` ignored. It does not move `last_received`:
    ///   otherwise a peer sending faster than the interval would push the
    ///   window forward forever and never have an addition accepted, and
    ///   additions are bounded to one batch per interval either way.
    fn apply(
        &mut self,
        message: &UtPex<ByteBuf<'_>>,
        now: Instant,
    ) -> Result<PexApplied, PexError> {
        let initial = self.last_received.is_none();
        match message.validate(initial) {
            Ok(()) => {}
            Err(PexError::NoFields) => {
                debug!("ignoring PEX message without any contact field");
                return Ok(PexApplied::default());
            }
            Err(error) => return Err(error),
        }
        if message.is_empty() {
            return Ok(PexApplied::default());
        }
        let limit = if initial {
            usize::MAX
        } else {
            PEX_PROCESS_LIMIT
        };
        let dropped_total = message.dropped_peers().count();
        let added_total = message.added_peers().count();
        if dropped_total > limit || added_total > limit {
            debug!(
                added = added_total,
                dropped = dropped_total,
                limit,
                "truncating oversized PEX update"
            );
        }
        for contact in message.dropped_peers().take(limit) {
            self.contacts.remove(&canonical_pex_address(contact.addr));
        }
        if self.last_received.is_some_and(|previous| {
            now.saturating_duration_since(previous) < PEX_RECEIVE_MIN_INTERVAL
        }) {
            debug!("PEX update arrived early, applied dropped contacts only");
            return Ok(PexApplied::default());
        }
        let mut added = Vec::new();
        for contact in message.added_peers().take(limit) {
            let address = canonical_pex_address(contact.addr);
            if address.port() != 0 && self.contacts.insert(address) {
                added.push(address);
            }
        }
        self.last_received = Some(now);
        return Ok(PexApplied {
            added,
            added_considered: added_total.min(limit),
        });
    }
}

const DEFAULT_PEER_REQUEST_WINDOW: usize = 128;

#[cfg(test)]
mod pex_runtime_tests {
    use super::*;

    fn contact(index: u16) -> PexPeerInfo {
        let [high, low] = index.to_be_bytes();
        return PexPeerInfo {
            addr: SocketAddr::new(
                std::net::Ipv4Addr::new(11, 0, high, low).into(),
                10000 + index,
            ),
            flags: 0x10,
        };
    }

    #[test]
    fn sender_starts_once_across_disable_and_repeated_handshakes() {
        let control = PexSenderControl::default();
        assert!(!control.set_enabled(false));
        assert!(control.set_enabled(true));
        assert!(!control.set_enabled(true));
        assert!(!control.set_enabled(false));
        assert!(!control.set_enabled(false));
        assert!(!control.set_enabled(true));
        assert!(control.state.lock().enabled);
    }

    #[test]
    fn sender_limits_committed_deltas_and_keeps_untransmitted_changes() {
        let recipient = "8.8.8.8:6881".parse().unwrap();
        let mut view = PexSendView::default();
        let first = view.delta(recipient, (0..120).map(contact));
        assert_eq!(first.added.len(), 50);
        assert_eq!(view.delta(recipient, (0..120).map(contact)).added.len(), 50);
        for expected in [50, 50, 20] {
            let delta = view.delta(recipient, (0..120).map(contact));
            assert_eq!(delta.added.len(), expected);
            assert!(delta.dropped.is_empty());
            view.commit(&delta);
        }
        assert!(
            view.delta(recipient, (0..120).map(contact))
                .added
                .is_empty()
        );
        for expected in [50, 50, 20] {
            let delta = view.delta(recipient, []);
            assert!(delta.added.is_empty());
            assert_eq!(delta.dropped.len(), expected);
            view.commit(&delta);
        }
        assert!(view.advertised.is_empty());
    }

    #[test]
    fn sender_filters_before_serialization_and_deduplicates_address_families() {
        let recipient = "8.8.8.8:6881".parse().unwrap();
        let addresses = [
            "127.0.0.1:1",
            "10.0.0.1:2",
            "169.254.1.1:3",
            "[::1]:4",
            "[fc00::1]:5",
            "[fe80::1]:6",
            "8.8.8.8:6881",
            "9.9.9.9:0",
            "9.9.9.9:6881",
            "[::ffff:9.9.9.9]:6881",
            "[2606:4700::1111]:6881",
        ];
        let contacts = addresses
            .iter()
            .enumerate()
            .map(|(index, address)| PexPeerInfo {
                addr: address.parse().unwrap(),
                flags: if index == 8 { 0x12 } else { 0x04 },
            });
        let delta = PexSendView::default().delta(recipient, contacts.clone());
        assert_eq!(delta.added.len(), 2);
        assert_eq!(delta.added[0].flags, 0x16);
        let encoded = UtPex::from_peers(delta.added.iter().copied(), delta.dropped.iter().copied());
        encoded.as_borrowed().validate(true).unwrap();
        assert_eq!(encoded.as_borrowed().added_peers().count(), 2);
        let local = PexSendView::default().delta("127.0.0.1:6881".parse().unwrap(), contacts);
        assert!(
            local
                .added
                .iter()
                .any(|contact| contact.addr == "10.0.0.1:2".parse::<SocketAddr>().unwrap())
        );
    }

    #[test]
    fn seed_flag_follows_full_torrent_or_upload_only() {
        assert_eq!(pex_seed_flag(false, false), 0);
        assert_eq!(pex_seed_flag(true, false), 0x02);
        assert_eq!(pex_seed_flag(false, true), 0x02);
        assert_eq!(pex_seed_flag(true, true), 0x02);
    }

    #[test]
    fn receiver_initial_limit_is_independent_of_handshakes_and_later_updates_are_paced() {
        let mut receiver = PexReceiverState::default();
        let now = Instant::now();
        let initial = UtPex::from_peers((0..80).map(contact), std::iter::empty());
        assert_eq!(
            receiver
                .apply(&initial.as_borrowed(), now)
                .unwrap()
                .added
                .len(),
            80
        );
        // A 60 s sender with jitter (59.9 s) must not lose its update.
        let added = UtPex::from_peers([contact(90)].into_iter(), [contact(0).addr].into_iter());
        let now = now + Duration::from_millis(59_900);
        assert_eq!(
            receiver.apply(&added.as_borrowed(), now).unwrap().added,
            vec![contact(90).addr]
        );
        assert!(!receiver.contacts.contains(&contact(0).addr));
        assert_eq!(receiver.last_received, Some(now));
        // Non-initial lists beyond the violation limit are an error.
        let oversized = UtPex::from_peers((1000..1501).map(contact), std::iter::empty());
        assert_eq!(
            receiver.apply(&oversized.as_borrowed(), now + PEX_INTERVAL),
            Err(PexError::TooManyAdded { count: 501 })
        );
    }

    #[test]
    fn receiver_early_message_applies_drops_but_ignores_adds_and_keeps_the_timer() {
        let mut receiver = PexReceiverState::default();
        let t0 = Instant::now();
        let initial = UtPex::from_peers((0..3).map(contact), std::iter::empty());
        receiver.apply(&initial.as_borrowed(), t0).unwrap();
        let update = UtPex::from_peers([contact(90)].into_iter(), [contact(0).addr].into_iter());
        for early in [Duration::from_secs(10), Duration::from_millis(44_900)] {
            let applied = receiver.apply(&update.as_borrowed(), t0 + early).unwrap();
            assert_eq!(applied, PexApplied::default());
            assert!(!receiver.contacts.contains(&contact(0).addr), "{early:?}");
            assert!(!receiver.contacts.contains(&contact(90).addr), "{early:?}");
            assert_eq!(receiver.last_received, Some(t0), "{early:?}");
        }
        // Exactly the minimum interval after the last *accepted* message.
        let at = t0 + PEX_RECEIVE_MIN_INTERVAL;
        let applied = receiver.apply(&update.as_borrowed(), at).unwrap();
        assert_eq!(applied.added, vec![contact(90).addr]);
        assert_eq!(applied.added_considered, 1);
        assert_eq!(receiver.last_received, Some(at));
    }

    #[test]
    fn receiver_early_message_is_still_validated() {
        let mut receiver = PexReceiverState::default();
        let t0 = Instant::now();
        let initial = UtPex::from_peers([contact(0)].into_iter(), std::iter::empty());
        receiver.apply(&initial.as_borrowed(), t0).unwrap();
        let oversized = UtPex::from_peers((1000..1501).map(contact), std::iter::empty());
        assert!(
            receiver
                .apply(&oversized.as_borrowed(), t0 + Duration::from_secs(1))
                .is_err()
        );
    }

    #[test]
    fn receiver_empty_and_fieldless_messages_are_noops_that_keep_the_timer() {
        let mut receiver = PexReceiverState::default();
        let t0 = Instant::now();
        let empty: UtPex<ByteBuf<'_>> = bencode::from_bytes(b"d5:added0:7:dropped0:e").unwrap();
        let fieldless: UtPex<ByteBuf<'_>> = bencode::from_bytes(b"de").unwrap();
        // Before the initial message: state stays "initial", so a large first
        // message is still accepted in full.
        for message in [&empty, &fieldless] {
            assert_eq!(receiver.apply(message, t0), Ok(PexApplied::default()));
            assert!(receiver.last_received.is_none());
        }
        let initial = UtPex::from_peers((0..80).map(contact), std::iter::empty());
        assert_eq!(
            receiver
                .apply(&initial.as_borrowed(), t0)
                .unwrap()
                .added
                .len(),
            80
        );
        // An empty message must not consume the slot: the real update 10 s
        // after it is 60 s after the last accepted one.
        let t1 = t0 + Duration::from_secs(50);
        for message in [&empty, &fieldless] {
            assert_eq!(receiver.apply(message, t1), Ok(PexApplied::default()));
            assert_eq!(receiver.last_received, Some(t0));
        }
        assert_eq!(receiver.contacts.len(), 80);
        let update = UtPex::from_peers([contact(90)].into_iter(), std::iter::empty());
        let t2 = t0 + PEX_INTERVAL;
        assert_eq!(
            receiver.apply(&update.as_borrowed(), t2).unwrap().added,
            vec![contact(90).addr]
        );
    }

    #[test]
    fn receiver_truncates_non_initial_lists_to_the_processing_limit() {
        let mut receiver = PexReceiverState::default();
        let t0 = Instant::now();
        let initial = UtPex::from_peers((0..150).map(contact), std::iter::empty());
        assert_eq!(
            receiver
                .apply(&initial.as_borrowed(), t0)
                .unwrap()
                .added
                .len(),
            150
        );
        // 100 entries are processed in full.
        let hundred = UtPex::from_peers((200..300).map(contact), (0..100).map(|i| contact(i).addr));
        let t1 = t0 + PEX_INTERVAL;
        let applied = receiver.apply(&hundred.as_borrowed(), t1).unwrap();
        assert_eq!(applied.added.len(), 100);
        assert_eq!(applied.added_considered, 100);
        assert_eq!(receiver.contacts.len(), 150);
        // 150 added and 150 dropped: only the first 100 of each list count.
        // The dropped list is 100 unknown contacts followed by 50 known ones,
        // so the known ones fall beyond the limit and are kept.
        let big = UtPex::from_peers(
            (300..450).map(contact),
            (1000..1100).chain(200..250).map(|i| contact(i).addr),
        );
        let t2 = t1 + PEX_INTERVAL;
        let applied = receiver.apply(&big.as_borrowed(), t2).unwrap();
        assert_eq!(
            applied.added,
            (300..400).map(|i| contact(i).addr).collect::<Vec<_>>()
        );
        assert_eq!(applied.added_considered, 100);
        assert!(receiver.contacts.contains(&contact(200).addr));
        assert!(receiver.contacts.contains(&contact(249).addr));
        assert!(!receiver.contacts.contains(&contact(400).addr));
    }

    #[test]
    fn receiver_dropped_contacts_are_source_local_and_never_discovered() {
        let now = Instant::now();
        let added = UtPex::from_peers([contact(0)].into_iter(), std::iter::empty());
        let dropped = UtPex::from_peers(
            std::iter::empty(),
            [contact(0).addr, contact(1).addr].into_iter(),
        );
        let mut first = PexReceiverState::default();
        let mut second = PexReceiverState::default();
        first.apply(&added.as_borrowed(), now).unwrap();
        second.apply(&added.as_borrowed(), now).unwrap();
        assert!(
            first
                .apply(&dropped.as_borrowed(), now + PEX_INTERVAL)
                .unwrap()
                .added
                .is_empty()
        );
        assert!(first.contacts.is_empty());
        assert!(second.contacts.contains(&contact(0).addr));
        assert!(!first.contacts.contains(&contact(1).addr));
    }

    #[test]
    fn receiver_rejects_duplicates_overlap_and_bad_flags_without_consuming_initial_state() {
        let mut receiver = PexReceiverState::default();
        let now = Instant::now();
        let duplicate = UtPex::from_peers([contact(0), contact(0)].into_iter(), std::iter::empty());
        let overlap = UtPex::from_peers([contact(0)].into_iter(), [contact(0).addr].into_iter());
        let flags: UtPex<ByteBuf<'_>> =
            bencode::from_bytes(b"d5:added6:\x08\x08\x08\x08\x1a\xe17:added.f0:e").unwrap();
        assert!(receiver.apply(&duplicate.as_borrowed(), now).is_err());
        assert!(receiver.apply(&overlap.as_borrowed(), now).is_err());
        assert!(receiver.apply(&flags, now).is_err());
        assert!(receiver.last_received.is_none());
        assert!(receiver.contacts.is_empty());
    }
}

fn complete_peer_retirement(
    peer: &mut Peer,
    counters: &PeerStates,
    connection: &PeerTx,
    private: bool,
    authorized: bool,
) -> Option<bool> {
    if !peer
        .retiring_connection
        .as_ref()
        .is_some_and(|sender| sender.same_channel(connection))
    {
        return None;
    }
    peer.retiring_connection = None;
    let requeue = private && authorized && peer.outgoing_address == Some(peer.addr);
    peer.set_state(
        if requeue {
            PeerState::Queued
        } else {
            PeerState::NotNeeded
        },
        counters,
    );
    return Some(requeue);
}

#[cfg(test)]
mod private_retirement_tests {
    use super::*;

    fn retiring_peer() -> (PeerStates, SocketAddr, PeerTx) {
        let peers = PeerStates {
            session_stats: Default::default(),
            live_outgoing_peers: Default::default(),
            stats: Default::default(),
            states: Default::default(),
        };
        let address = "127.0.0.1:6881".parse().unwrap();
        let (sender, _receiver) = unbounded_channel();
        assert_eq!(peers.add_if_not_seen(address), Some(address));
        peers
            .with_peer_mut(address, "prepare retirement", |peer| {
                peer.set_not_needed(&peers);
                peer.retiring_connection = Some(sender.clone());
            })
            .unwrap();
        return (peers, address, sender);
    }

    #[test]
    fn authorized_readvertisement_requeues_only_after_retiring_connection_exits() {
        let (peers, address, sender) = retiring_peer();
        assert!(peers.add_if_not_seen(address).is_none());
        let requeue = peers
            .with_peer_mut(address, "finish retirement", |peer| {
                return complete_peer_retirement(peer, &peers, &sender, true, true);
            })
            .unwrap();
        assert_eq!(requeue, Some(true));
        peers
            .with_peer(address, |peer| {
                assert!(peer.retiring_connection.is_none());
                assert!(matches!(peer.get_state(), PeerState::Queued));
            })
            .unwrap();
        assert!(peers.add_if_not_seen(address).is_none());
    }

    #[test]
    fn unauthorized_public_and_incoming_retirements_stay_not_needed() {
        for (private, authorized, outgoing) in [
            (true, false, Some("127.0.0.1:6881")),
            (false, true, Some("127.0.0.1:6881")),
            (true, true, None),
            (true, true, Some("127.0.0.1:6882")),
        ] {
            let (peers, address, sender) = retiring_peer();
            let requeue = peers
                .with_peer_mut(address, "finish retirement", |peer| {
                    peer.outgoing_address = outgoing.map(|address| address.parse().unwrap());
                    return complete_peer_retirement(peer, &peers, &sender, private, authorized);
                })
                .unwrap();
            assert_eq!(requeue, Some(false));
            peers
                .with_peer(address, |peer| {
                    assert!(peer.retiring_connection.is_none());
                    assert!(matches!(peer.get_state(), PeerState::NotNeeded));
                })
                .unwrap();
        }
    }

    #[test]
    fn stale_connection_cleanup_cannot_clear_another_retirement() {
        let (peers, address, sender) = retiring_peer();
        let (stale, _receiver) = unbounded_channel();
        let requeue = peers
            .with_peer_mut(address, "stale cleanup", |peer| {
                return complete_peer_retirement(peer, &peers, &stale, true, true);
            })
            .unwrap();
        assert_eq!(requeue, None);
        peers
            .with_peer(address, |peer| {
                assert!(
                    peer.retiring_connection
                        .as_ref()
                        .unwrap()
                        .same_channel(&sender)
                );
                assert!(matches!(peer.get_state(), PeerState::NotNeeded));
            })
            .unwrap();
    }
}

struct PeerFlowControl {
    i_am_choked: bool,
    request_window: usize,
    fast: bool,
    supports_extended: bool,
    supports_dht: bool,
    dht_candidate_seen: bool,
    allowed_fast: HashSet<u32>,
    rejected_pieces: HashSet<u32>,
    last_upload_only: Option<bool>,
    /// BEP 52: the connection is a v2 one, so the peer understands hash messages. See
    /// [`PeerConnectionHandler::on_protocol_negotiated`].
    protocol_v2: bool,
}

impl Default for PeerFlowControl {
    fn default() -> Self {
        Self {
            i_am_choked: true,
            request_window: DEFAULT_PEER_REQUEST_WINDOW,
            fast: false,
            supports_extended: false,
            supports_dht: false,
            dht_candidate_seen: false,
            allowed_fast: Default::default(),
            rejected_pieces: Default::default(),
            last_upload_only: None,
            protocol_v2: false,
        }
    }
}

impl PeerFlowControl {
    fn negotiate_dht(&mut self, enabled: bool) {
        self.supports_dht = enabled;
    }

    fn admit_dht_candidate(&mut self, port: u16) -> bool {
        let allowed = port != 0 && self.supports_dht && !self.dht_candidate_seen;
        self.dht_candidate_seen |= allowed;
        return allowed;
    }
}

#[cfg(test)]
mod dht_negotiation_tests {
    use super::*;

    #[test]
    fn port_requires_confirmed_connection_negotiation() {
        for enabled in [false, true] {
            let mut flow = PeerFlowControl::default();
            flow.negotiate_dht(enabled);
            assert_eq!(flow.admit_dht_candidate(6882), enabled);
        }
    }

    #[test]
    fn unconfirmed_port_does_not_consume_candidate_before_negotiation() {
        let mut flow = PeerFlowControl::default();
        assert!(!flow.admit_dht_candidate(6882));
        flow.negotiate_dht(false);
        assert!(!flow.admit_dht_candidate(6882));
        assert!(!flow.dht_candidate_seen);
        flow.negotiate_dht(true);
        assert!(flow.admit_dht_candidate(6882));
    }

    #[test]
    fn zero_port_does_not_consume_the_single_valid_candidate() {
        let mut flow = PeerFlowControl::default();
        flow.negotiate_dht(true);
        assert!(!flow.admit_dht_candidate(0));
        assert!(!flow.dht_candidate_seen);
        assert!(flow.admit_dht_candidate(6882));
        assert!(!flow.admit_dht_candidate(6883));
    }
}

// All peer state that would never be used by other actors should pe put here.
// This state tracks a live peer.
struct PeerHandler {
    state: Arc<TorrentStateLive>,
    counters: Arc<AtomicPeerCounters>,
    // Semantically, we don't need a lock here, as this is only requested from
    // one future (requester + manage_peer).
    //
    // However as PeerConnectionHandler takes &self everywhere, we need shared mutability.
    // RefCell would do, but tokio is unhappy when we use it.
    flow_control: Mutex<PeerFlowControl>,
    pending_uploads: Arc<Mutex<PendingUploads>>,
    pex_sender: Arc<PexSenderControl>,
    pex_receiver: Mutex<PexReceiverState>,

    /// BEP 52 hash requests that we sent and the peer has not answered.
    hash_requests: Mutex<hashes::PendingHashRequests>,
    /// How many hash requests of the peer are being answered.
    served_hash_requests: Arc<AtomicUsize>,

    // This is used to unpause chunk requester once the bitfield
    // is received.
    on_bitfield_notify: Notify,

    addr: SocketAddr,
    incoming: bool,
    tx: PeerTx,

    first_message_received: AtomicBool,

    cancel_token: CancellationToken,
    admission_generation: u64,

    /// The outgoing transport connected (as opposed to failing to connect).
    transport_connected: AtomicBool,

    client_name_and_version: String,
}

impl PeerConnectionHandler for &'_ PeerHandler {
    fn dht_port(&self) -> Option<u16> {
        if self.state.metadata.private {
            return None;
        }
        return self
            .state
            .shared
            .session
            .upgrade()?
            .dht_port_for(self.addr.ip())
            .filter(|port| *port != 0);
    }
    fn on_dht_negotiated(&self, enabled: bool) {
        self.lock_flow_control("DHT negotiated")
            .negotiate_dht(enabled);
    }
    fn fast_extension_enabled(&self) -> bool {
        return self.state.shared.options.enable_fast;
    }
    fn send_initial_unchoke(&self) -> bool {
        // With the choker, peers start choked and are unchoked when they show interest.
        return !self.state.shared.options.choke.enabled();
    }
    fn expecting_data(&self) -> bool {
        // Outstanding requests (including cancelled ones the peer still owes a reply for)
        // mean the peer should be sending us something soon.
        return !self.hash_requests.lock().is_empty()
            || self
                .state
                .peers
                .with_live(self.addr, |live| live.requested_inflight_count() > 0)
                .unwrap_or(false);
    }
    fn on_connected(&self, connection_time: Duration) {
        self.transport_connected.store(true, Ordering::Relaxed);
        self.counters
            .outgoing_connections
            .fetch_add(1, Ordering::Relaxed);
        #[allow(clippy::cast_possible_truncation)]
        self.counters
            .total_time_connecting_ms
            .fetch_add(connection_time.as_millis() as u64, Ordering::Relaxed);
    }

    #[expect(clippy::too_many_lines)]
    async fn on_received_message(&self, message: Message<'_>) -> anyhow::Result<()> {
        let fast = self.lock_flow_control("fast negotiated").fast;
        let availability = matches!(
            &message,
            Message::Bitfield(_) | Message::HaveAll | Message::HaveNone
        );
        // Keep-alives carry no information and may precede the availability
        // message, so they never count as the first message.
        let first = !matches!(&message, Message::KeepAlive)
            && !self.first_message_received.swap(true, Ordering::Relaxed);
        if fast {
            anyhow::ensure!(
                availability == first,
                "Fast requires exactly one initial availability message"
            );
        } else {
            anyhow::ensure!(
                !matches!(
                    &message,
                    Message::HaveAll
                        | Message::HaveNone
                        | Message::AllowedFast(_)
                        | Message::SuggestPiece(_)
                        | Message::RejectRequest(_)
                ),
                "Fast message received without negotiation"
            );
            // BEP 3: a bitfield may only be sent immediately after the handshake.
            anyhow::ensure!(
                first || !matches!(&message, Message::Bitfield(_)),
                "bitfield received after the first message"
            );
            if first && !availability {
                self.on_bitfield(ByteBufOwned::from(vec![
                    0;
                    self.state
                        .lengths
                        .piece_bitfield_bytes()
                ]))?;
            }
        }

        match message {
            Message::Port(port) => {
                let allowed = self
                    .lock_flow_control("DHT port candidate")
                    .admit_dht_candidate(port);
                if allowed && let Some(session) = self.state.shared.session.upgrade() {
                    let candidate = SocketAddr::new(self.addr.ip(), port);
                    self.state.spawn(
                        debug_span!(parent: self.state.shared.span.clone(), "peer DHT candidate", ?candidate),
                        "peer DHT candidate",
                        async move {
                            if let Err(error) = session.bootstrap_dht_candidate(candidate).await {
                                debug!(?candidate, ?error, "peer DHT bootstrap failed");
                            }
                            return Ok(());
                        },
                    );
                }
            }
            Message::Request(request) => {
                self.on_download_request(request)
                    .context("on_download_request")?;
            }
            Message::Bitfield(b) => self
                .on_bitfield(b.clone_to_owned(None))
                .context("on_bitfield")?,
            Message::Choke => self.on_i_am_choked(),
            Message::Unchoke => self.on_i_am_unchoked(),
            Message::Interested => self.on_peer_interested(),
            Message::Piece(piece) => self
                .on_received_piece(piece)
                .await
                .context("on_received_piece")?,
            Message::KeepAlive => {
                trace!("keepalive received");
            }
            Message::Have(h) => self.on_have(h).context("on_have")?,
            Message::NotInterested => {
                self.state.peers.mark_peer_interested(self.addr, false);
                // An uninterested peer gives up its slot at once; hand it to a waiting peer.
                self.state.choker_fill();
            }
            Message::Cancel(request) => {
                if fast {
                    for rejected in self.pending_uploads.lock().cancel_fast(request) {
                        self.tx
                            .send(WriterRequest::Message(Message::RejectRequest(rejected)))?;
                    }
                } else {
                    self.pending_uploads.lock().cancel(request);
                }
            }
            Message::HaveAll => {
                let mut bitfield = make_piece_bitfield(&self.state.lengths);
                bitfield[..self.state.lengths.total_pieces() as usize].fill(true);
                self.on_bitfield(ByteBufOwned::from(bitfield.as_raw_slice().to_vec()))?;
            }
            Message::HaveNone => self.on_bitfield(ByteBufOwned::from(vec![
                0;
                self.state
                    .lengths
                    .piece_bitfield_bytes(
                    )
            ]))?,
            Message::AllowedFast(piece) => {
                anyhow::ensure!(
                    self.state.lengths.validate_piece_index(piece).is_some(),
                    "allowed-fast index out of range"
                );
                self.lock_flow_control("allowed fast")
                    .allowed_fast
                    .insert(piece);
                self.notify_request_slots_changed();
                self.state.new_pieces_notify.notify_waiters();
            }
            Message::SuggestPiece(piece) => {
                anyhow::ensure!(
                    self.state.lengths.validate_piece_index(piece).is_some(),
                    "suggested index out of range"
                );
            }
            Message::RejectRequest(request) => self.on_reject_request(request)?,
            Message::HashRequest(request) => self.on_hash_request(request)?,
            Message::Hashes(hashes) => self.on_hashes(hashes).context("on_hashes")?,
            Message::HashReject(request) => self.on_hash_reject(request),
            Message::Extended(ExtendedMessage::LtDontHave(piece)) => self.on_dont_have(piece)?,
            Message::Extended(ExtendedMessage::UtHolepunch(message)) => self.on_holepunch(message),
            Message::Extended(ExtendedMessage::UtMetadata(UtMetadata::Request(
                metadata_piece_id,
            ))) => {
                if self.state.metadata.private {
                    // BEP 9/27: private torrents do not share metadata. Answer with a reject so
                    // the peer does not wait for a reply that will never come.
                    debug!(
                        id = self.state.shared.id,
                        info_hash = ?self.state.shared.info_hash,
                        "received ut_metadata request for private torrent from {}, rejecting",
                        self.addr
                    );
                    self.tx
                        .send(WriterRequest::UtMetadata(UtMetadata::Reject(
                            metadata_piece_id,
                        )))
                        .context("error sending UtMetadata reject: channel closed")?;
                } else {
                    self.send_metadata_piece(metadata_piece_id)
                        .with_context(|| {
                            format!("error sending metadata piece {metadata_piece_id}")
                        })?;
                }
            }
            // BEP 9: an unrecognized ut_metadata message type MUST be ignored.
            Message::Extended(ExtendedMessage::UtMetadata(UtMetadata::Unknown {
                msg_type,
                piece,
            })) => {
                debug!(
                    id = self.state.shared.id,
                    info_hash = ?self.state.shared.info_hash,
                    "ignoring ut_metadata message of unknown type {msg_type} (piece {piece}) from {}",
                    self.addr
                );
            }
            Message::Extended(ExtendedMessage::UtPex(pex)) => {
                if self.state.metadata.private {
                    warn!(
                        id = self.state.shared.id,
                        info_hash = ?self.state.shared.info_hash,
                        "received noncompliant PEX message from {}, ignoring",
                        self.addr
                    );
                } else {
                    self.on_pex_message(pex)?;
                }
            }
            message => {
                warn!(
                    id = self.state.shared.id,
                    info_hash = ?self.state.shared.info_hash,
                    "received unsupported message {:?}, ignoring", message
                );
            }
        };
        if first && self.state.shared.options.super_seeding {
            let piece = self.state.superseed.lock().as_mut().and_then(|state| {
                if fast {
                    return state.peer_connected_filtered(self.addr, |address, piece| {
                        return self.state.superseed_peer_has_piece(address, piece);
                    });
                }
                return state.initial_availability_filtered(self.addr, |address, piece| {
                    return self.state.superseed_peer_has_piece(address, piece);
                });
            });
            if let Some(piece) = piece {
                self.tx.send(WriterRequest::Message(Message::Have(piece)))?;
            }
        }
        Ok(())
    }

    fn serialize_bitfield_message_to_buf(&self, buf: &mut [u8]) -> anyhow::Result<usize> {
        let fast = self.lock_flow_control("initial availability").fast;
        let g = self.state.lock_read("serialize_bitfield_message_to_buf");
        let empty = vec![0; self.state.lengths.piece_bitfield_bytes()];
        let bytes = if self.state.shared.options.super_seeding
            || self.state.shared.options.disable_upload()
        {
            empty.as_slice()
        } else {
            g.get_chunks()?.get_have_pieces().as_bytes()
        };
        let msg = if fast && bytes.iter().all(|byte| *byte == 0) {
            Message::HaveNone
        } else if fast && self.state.get_approx_have_bytes() == self.state.lengths.total_length() {
            Message::HaveAll
        } else {
            Message::Bitfield(ByteBuf(bytes))
        };
        let len = msg.serialize(buf, &Default::default)?;
        trace!("sending: {:?}, length={}", &msg, len);
        Ok(len)
    }

    fn on_protocol_negotiated(&self, protocol_v2: bool) {
        self.lock_flow_control("protocol version").protocol_v2 = protocol_v2;
    }

    fn on_handshake(&self, handshake: Handshake, ckind: ConnectionKind) -> anyhow::Result<()> {
        let fast = self.fast_extension_enabled() && handshake.supports_fast();
        // The remote's bit is informational. What decides if hash messages may flow is the
        // connection's protocol version.
        let peer_v2_bit = handshake.supports_v2();
        let upload_only = self.state.is_finished_and_no_active_streams();
        let protocol_v2 = {
            let mut flow = self.lock_flow_control("handshake capabilities");
            flow.fast = fast;
            flow.supports_extended = handshake.supports_extended();
            flow.negotiate_dht(false);
            flow.last_upload_only = Some(upload_only);
            flow.protocol_v2
        };
        self.state.set_peer_live(self.addr, handshake, ckind);
        // BEP 6 hashes the info hash of the connection, as libtorrent does: on a v2 connection
        // (a v2-only torrent, or a hybrid reached by its truncated v2 hash or upgraded) that is
        // the truncated v2 hash, otherwise the torrent's primary id.
        let fast_id = match self.state.shared.info_hashes.v2_truncated() {
            Some(v2_id) if protocol_v2 => v2_id,
            _ => self.state.shared.info_hash,
        };
        let advertised: Vec<u32> = if fast && !self.state.shared.options.super_seeding {
            peer_binary_protocol::allowed_fast_set(
                fast_id,
                self.addr.ip(),
                self.state.lengths.total_pieces(),
                10,
            )
        } else {
            Vec::new()
        };
        let allowed_fast: HashSet<u32> = advertised.iter().copied().collect();
        let unchoked_from_start = !self.state.shared.options.choke.enabled();
        let pending_uploads = self.pending_uploads.clone();
        self.state
            .peers
            .with_live_mut(self.addr, "fast state", |live| {
                live.fast = fast;
                live.supports_v2 = peer_v2_bit;
                live.protocol_v2 = protocol_v2;
                live.choke.allowed_fast_sent = allowed_fast;
                live.choke.pending_uploads = Some(pending_uploads);
                if unchoked_from_start {
                    // Legacy mode (`upload_slots = 0`): everybody is unchoked, always.
                    live.choke.slot = Some(choker::UnchokeSlot::Regular);
                }
            });
        self.state
            .admission
            .connected(self.addr, self.admission_generation);
        if !fast && self.state.shared.options.super_seeding {
            let piece = self.state.superseed.lock().as_mut().and_then(|state| {
                return state.peer_connected_filtered(self.addr, |address, piece| {
                    return self.state.superseed_peer_has_piece(address, piece);
                });
            });
            if let Some(piece) = piece {
                self.tx.send(WriterRequest::Message(Message::Have(piece)))?;
            }
        }
        for piece in advertised {
            self.tx
                .send(WriterRequest::Message(Message::AllowedFast(piece)))?;
        }
        Ok(())
    }

    fn on_uploaded_bytes(&self, bytes: u32) {
        self.counters
            .uploaded_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
        self.state
            .stats
            .uploaded_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
        self.state
            .session_stats
            .counters
            .uploaded_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    fn read_chunk(&self, chunk: &UploadRange, buf: &mut [u8]) -> anyhow::Result<()> {
        self.state.file_ops().read_chunk(self.addr, chunk, buf)
    }

    fn on_extended_handshake(&self, hs: &ExtendedHandshake<ByteBuf>) -> anyhow::Result<()> {
        if let Some(reqq) = hs.reqq.and_then(|reqq| usize::try_from(reqq).ok())
            && reqq > 0
        {
            let request_window = reqq.min(DEFAULT_PEER_REQUEST_WINDOW);
            let mut flow = self.lock_flow_control("update request window");
            if flow.request_window != request_window {
                debug!(
                    reqq,
                    request_window, "updated peer request window from extended handshake"
                );
                flow.request_window = request_window;
                self.notify_request_slots_changed();
            }
        }

        // BEP 10 `yourip` is only a hint: the session keeps one observation per
        // reporter and requires several to agree before using it (BEP 40).
        if let Some(yourip) = hs.yourip
            && let Some(session) = self.state.shared.session.upgrade()
        {
            session.record_yourip(self.addr.ip(), yourip.0);
        }

        // `hs` is the merged view of all of the peer's extended handshakes, so
        // a later `upload_only: 0` clears an earlier `1`.
        let upload_only = hs.upload_only.is_some_and(|value| value != 0);
        let supports_holepunch = hs.m.ut_holepunch.is_some_and(|identifier| identifier != 0);
        self.state
            .peers
            .with_live_mut(self.addr, "holepunch and upload_only support", |live| {
                live.supports_holepunch = supports_holepunch;
                live.upload_only = upload_only;
            });

        let pex_enabled =
            !self.state.metadata.private && hs.m.ut_pex.is_some_and(|identifier| identifier != 0);
        if self.pex_sender.set_enabled(pex_enabled) {
            spawn_with_cancel(
                debug_span!(
                    parent: self.state.shared.span.clone(),
                    "sending_pex_to_peer",
                    peer = ?self.addr,
                ),
                format!(
                    "[{}][addr={}]sending_pex_to_peer",
                    self.state.shared.id, self.addr
                ),
                self.cancel_token.clone(),
                self.state.clone().task_send_pex_to_peer(
                    self.addr,
                    self.tx.clone(),
                    self.pex_sender.clone(),
                ),
            );
        }
        // Lets update outgoing Socket address for incoming connection
        if self.incoming
            && let Some(port) = hs.port()
        {
            let peer_ip = hs.ip_addr().unwrap_or(self.addr.ip());
            let outgoing_addr = SocketAddr::new(peer_ip, port);
            self.state
                .peers
                .with_peer_mut(self.addr, "update outgoing addr", |peer| {
                    peer.outgoing_address = Some(outgoing_addr)
                });
        }

        Ok(())
    }

    fn should_send_bitfield(&self) -> bool {
        if self.state.shared.options.super_seeding {
            return true;
        }
        if self.state.torrent().options.disable_upload() {
            return false;
        }

        self.state.get_approx_have_bytes() > 0
    }

    fn should_transmit_have(&self, id: ValidPieceIndex) -> bool {
        if self.state.shared.options.super_seeding {
            return false;
        }
        if self.state.shared.options.disable_upload() {
            return false;
        }
        let have = self
            .state
            .peers
            .with_live(self.addr, |l| {
                l.bitfield.get(id.get_usize()).map(|p| *p).unwrap_or(true)
            })
            .unwrap_or(true);
        !have
    }

    fn update_my_extended_handshake(
        &self,
        handshake: &mut ExtendedHandshake<ByteBuf>,
    ) -> anyhow::Result<()> {
        let upload_only = self.state.is_finished_and_no_active_streams();
        handshake.upload_only =
            (!self.state.shared.options.super_seeding).then_some(u32::from(upload_only));
        self.lock_flow_control("initial upload-only")
            .last_upload_only = Some(upload_only);
        if self.state.metadata.private {
            handshake.m.ut_pex = None;
        }
        handshake.m.ut_holepunch = self.holepunch_advertisement();
        // BEP 10 `p`: our listen port, the same one announced to trackers.
        // Without it, a peer that only knows our connection's source port
        // (always the case for connections we initiate, e.g. from behind NAT)
        // can neither advertise us through PEX nor introduce us for BEP 55.
        if let Some(port) = self.state.shared.session.upgrade().and_then(|session| {
            session
                .announce_port()
                .or_else(|| session.listen_addr().map(|address| address.port()))
        }) && port != 0
        {
            handshake.p = Some(u32::from(port));
        }
        let info_bytes = &self.state.metadata.info_bytes;
        if !info_bytes.is_empty()
            && let Ok(len) = info_bytes.len().try_into()
        {
            handshake.metadata_size = Some(len);
        }

        Ok(())
    }

    fn client_name_and_version(&self) -> &str {
        &self.client_name_and_version
    }
}

impl PeerHandler {
    fn on_peer_died(self, error: Option<crate::Error>) -> crate::Result<()> {
        let state = self.state.clone();
        let result = self.on_peer_died_inner(error);
        // The dead peer's slot (if any) is free now: hand it to a waiting peer.
        state.choker_fill();
        return result;
    }

    #[expect(clippy::too_many_lines)]
    fn on_peer_died_inner(self, error: Option<crate::Error>) -> crate::Result<()> {
        let owns_connection = self
            .state
            .peers
            .with_peer(self.addr, |peer| {
                return match peer.get_state() {
                    PeerState::Live(live) => live.tx.same_channel(&self.tx),
                    PeerState::Connecting(sender) => sender.same_channel(&self.tx),
                    PeerState::NotNeeded => peer
                        .retiring_connection
                        .as_ref()
                        .is_some_and(|sender| sender.same_channel(&self.tx)),
                    _ => false,
                };
            })
            .unwrap_or(false);
        if owns_connection {
            let advertisements = self
                .state
                .superseed
                .lock()
                .as_mut()
                .map(|state| {
                    state.peer_disconnected_filtered(self.addr, |address, piece| {
                        return self.state.superseed_peer_has_piece(address, piece);
                    })
                })
                .unwrap_or_default();
            self.state.send_superseed_advertisements(advertisements);
        }
        let peers = &self.state.peers;
        let handle = self.addr;
        let mut pe = match peers.states.get_mut(&handle) {
            Some(peer) => TimedExistence::new(peer, "on_peer_died"),
            None => {
                warn!(
                    id = self.state.shared.id,
                    info_hash = ?self.state.shared.info_hash,
                    addr=?handle,
                    "bug: peer not found in table. Forgetting it forever"
                );
                return Ok(());
            }
        };
        let private = self.state.metadata.private;
        let authorized = private && self.state.private_peer_allowed(handle);
        if let Some(requeue) =
            complete_peer_retirement(pe.value_mut(), peers, &self.tx, private, authorized)
        {
            drop(pe);
            if requeue {
                self.state.queue_outgoing_peer(handle);
            }
            return Ok(());
        }
        let is_current_connection = match pe.value().get_state() {
            PeerState::Live(live) => live.tx.same_channel(&self.tx),
            PeerState::Connecting(sender) => sender.same_channel(&self.tx),
            PeerState::NotNeeded => true,
            _ => false,
        };
        if !is_current_connection {
            return Ok(());
        }
        let prev = pe.value_mut().take_state(peers);

        match prev {
            PeerState::Connecting(_) => {}
            PeerState::Live(live) => {
                // What it was asked for in hash requests is free for others.
                self.state.layer_fetch.lock().release_peer(self.addr);
                self.state.layer_notify.notify_waiters();
                let mut g = self.state.lock_write("mark_chunk_requests_canceled");

                // Release all pieces owned by this peer (fixes the bug where pieces
                // could be in both queue_pieces AND inflight_pieces after peer death)
                let released = g.get_pieces_mut()?.release_pieces_owned_by(self.addr);
                if released > 0 {
                    trace!(
                        "peer dead, released {} in-flight pieces back to queue",
                        released
                    );
                }

                // Also handle any active chunk-level inflight requests.
                let mut had_inflight = false;
                for req in live.inflight_requests() {
                    had_inflight = true;
                    trace!(
                        "peer dead, marking chunk request cancelled, index={}, chunk={}",
                        req.piece_index.get(),
                        req.chunk_index
                    );
                }

                if released > 0 || had_inflight {
                    self.state.new_pieces_notify.notify_waiters();
                }
            }
            PeerState::NotNeeded => {
                // Restore it as std::mem::take() replaced it above.
                pe.value_mut().set_state(PeerState::NotNeeded, peers);
                return Ok(());
            }
            s @ PeerState::Queued | s @ PeerState::Dead => {
                warn!(
                    id = self.state.shared.id,
                    info_hash = ?self.state.shared.info_hash,
                    addr = ?handle,
                    "bug: peer was in a wrong state {s:?}, ignoring it forever"
                );
                // Prevent deadlocks.
                drop(pe);
                self.state.peers.drop_peer(handle);
                return Ok(());
            }
        };

        let _error = match error {
            Some(e) => e,
            None => {
                trace!("peer died without errors, not re-queueing");
                pe.value_mut().set_state(PeerState::NotNeeded, peers);
                return Ok(());
            }
        };

        self.counters.errors.fetch_add(1, Ordering::Relaxed);

        if self.state.is_finished_and_no_active_streams() {
            debug!("torrent finished, not re-queueing");
            pe.value_mut().set_state(PeerState::NotNeeded, peers);
            return Ok(());
        }

        pe.value_mut().set_state(PeerState::Dead, peers);

        if self.incoming {
            // do not retry incoming peers
            debug!(
                peer = handle.to_string(),
                "incoming peer died, not re-queueing"
            );
            return Ok(());
        }

        let backoff = pe.value_mut().stats.backoff.next();

        // Prevent deadlocks.
        drop(pe);

        if let Some(dur) = backoff {
            if cfg!(feature = "_disable_reconnect_test") {
                return Ok(());
            }
            self.state.clone().spawn(
                debug_span!(
                    parent: self.state.shared.span.clone(),
                    "wait_for_peer",
                    peer = ?handle,
                    duration = format!("{dur:?}")
                ),
                format!("[{}][addr={}]wait_for_peer", self.state.shared.id, handle),
                async move {
                    trace!("waiting to reconnect again");
                    tokio::time::sleep(dur).await;
                    if !self.state.private_peer_allowed(handle) {
                        return Ok(());
                    }
                    trace!("finished waiting");
                    let should_requeue = self
                        .state
                        .peers
                        .with_peer_mut(handle, "dead_to_queued", |peer| {
                            match peer.get_state() {
                                PeerState::Dead => {
                                    peer.set_state(PeerState::Queued, &self.state.peers);
                                    true
                                }
                                // Peer reconnected (e.g. via incoming connection) while we were
                                // waiting. No need to queue - it's already connected or queued.
                                PeerState::Live(_)
                                | PeerState::Connecting(_)
                                | PeerState::Queued => {
                                    trace!(
                                        state = peer.get_state().name(),
                                        "peer is no longer dead, skipping requeue"
                                    );
                                    false
                                }
                                // Don't need this peer anymore.
                                PeerState::NotNeeded => false,
                            }
                        })
                        .unwrap_or(false);
                    if should_requeue {
                        self.state.queue_outgoing_peer(handle);
                    }
                    Ok::<_, Error>(())
                },
            );
        } else {
            debug!("dropping peer, backoff exhausted");
            self.state.peers.drop_peer(handle);
        };
        Ok(())
    }

    /// Acquire a piece for this peer: try steal (10x) → reserve → steal (3x).
    ///
    /// Returns the piece index to download, or None if no pieces are available.
    fn acquire_next_piece(&self) -> crate::Result<Option<ValidPieceIndex>> {
        let (choked, fast, allowed, rejected) = {
            let flow = self.lock_flow_control("piece eligibility");
            (
                flow.i_am_choked,
                flow.fast,
                flow.allowed_fast.clone(),
                flow.rejected_pieces.clone(),
            )
        };

        // Steal info to process after releasing the peer lock
        let mut steal_info: Option<(SocketAddr, ValidPieceIndex)> = None;

        let result = self
            .state
            .peers
            .with_live_mut(self.addr, "acquire_next_piece", |live| {
                let mut g = self.state.lock_write("acquire_next_piece");

                let bf = &live.bitfield;
                // Extract references to disjoint fields
                let TorrentStateLocked {
                    pieces,
                    file_priorities,
                    ..
                } = &mut **g;
                let pieces = pieces.as_mut().ok_or(Error::ChunkTrackerEmpty)?;
                let result = pieces.acquire_piece(AcquireRequest {
                    peer: self.addr,
                    peer_avg_time: self.counters.average_piece_download_time(),
                    priority_pieces: self.state.streams.iter_next_pieces(&self.state.lengths),
                    file_priorities,
                    file_infos: &self.state.metadata.file_infos,
                    peer_has_piece: |piece| {
                        bf.get(piece.get() as usize).map(|value| *value) == Some(true)
                            && (!choked || fast && allowed.contains(&piece.get()))
                            && !rejected.contains(&piece.get())
                            && !self.state.piece_awaits_layer(piece)
                    },
                    can_steal: |p| {
                        self.state.per_piece_locks[p.get_usize()]
                            .try_write()
                            .is_some()
                    },
                });

                match result {
                    AcquireResult::Reserved(piece) => {
                        trace!("reserved piece {}", piece);
                        Ok(Some(piece))
                    }
                    AcquireResult::Stolen { piece, from_peer } => {
                        debug!("stole piece {} from {}", piece, from_peer);
                        // Store steal info to process after releasing peer lock to avoid deadlock
                        steal_info = Some((from_peer, piece));
                        Ok(Some(piece))
                    }
                    AcquireResult::NoneAvailable => Ok(None),
                }
            })
            .transpose()
            .map(|r| r.flatten());

        // Process steal notification outside the peer lock to avoid deadlock
        if let Some((from_peer, piece)) = steal_info {
            self.state.peers.on_steal(from_peer, self.addr, piece);
        }

        result
    }

    /// Whether a request must not be served because we choke the peer. Requests for pieces in
    /// the allowed-fast set we sent are served regardless (BEP 6).
    fn request_refused_while_choked(&self, request: Request, fast: bool) -> bool {
        return self
            .state
            .peers
            .with_live(self.addr, |live| {
                return live.choke.is_choked()
                    && !(fast && live.choke.allowed_fast_sent.contains(&request.index));
            })
            .unwrap_or(true);
    }

    /// With Fast a request from a choked peer is rejected; otherwise it is ignored, as the peer
    /// may simply have raced our choke message.
    fn refuse_choked_request(&self, request: Request, fast: bool) -> anyhow::Result<()> {
        debug!(?request, fast, "refusing request from a choked peer");
        if fast {
            self.tx
                .send(WriterRequest::Message(Message::RejectRequest(request)))?;
        }
        return Ok(());
    }

    fn on_download_request(&self, request: Request) -> anyhow::Result<()> {
        let fast = self.lock_flow_control("upload fast").fast;
        if self.state.torrent().options.disable_upload() {
            if fast {
                self.tx
                    .send(WriterRequest::Message(Message::RejectRequest(request)))?;
                return Ok(());
            }
            anyhow::bail!("upload disabled, but peer requested a piece")
        }

        let range = self
            .state
            .lengths
            .upload_range(request.index, request.begin, request.length);
        let range = match range {
            Ok(range) => range,
            // BEP 3: close connections which request an amount greater than 16 KiB.
            // Dropped regardless of Fast, as BEP 6 does not relax this.
            Err(error @ UploadRangeError::TooLarge(_)) => {
                anyhow::bail!("received {:?}: {}", request, error);
            }
            Err(error) => {
                if fast {
                    debug!(?request, %error, "rejecting invalid upload request");
                    self.tx
                        .send(WriterRequest::Message(Message::RejectRequest(request)))?;
                    return Ok(());
                }
                anyhow::bail!("received {:?}: {}", request, error);
            }
        };

        if self.request_refused_while_choked(request, fast) {
            return self.refuse_choked_request(request, fast);
        }

        if self.state.shared.options.super_seeding {
            let revealed = self
                .state
                .superseed
                .lock()
                .as_ref()
                .is_some_and(|state| state.revealed_to(self.addr, range.piece_index.get()));
            if !revealed {
                // The peer may know about the piece from other peers' HAVEs, so
                // this is not a protocol violation.
                debug!(
                    ?request,
                    "refusing request for a piece not revealed to the peer"
                );
                if fast {
                    self.tx
                        .send(WriterRequest::Message(Message::RejectRequest(request)))?;
                }
                return Ok(());
            }
        }

        if !self
            .state
            .lock_read("is_piece_ready_to_upload")
            .get_chunks()?
            .is_piece_ready_to_upload(range.piece_index)
        {
            if fast {
                self.tx
                    .send(WriterRequest::Message(Message::RejectRequest(request)))?;
                return Ok(());
            }
            anyhow::bail!(
                "got request for a range that is not ready to upload. range {:?}",
                range
            );
        }

        let token = UploadRequestToken::new(&self.cancel_token);
        {
            // Re-check under the pending-uploads lock: `choke_peer` clears the slot first and
            // then sweeps this list under the same lock, so a request is either refused here
            // or registered in time to be swept.
            let mut pending = self.pending_uploads.lock();
            if self.request_refused_while_choked(request, fast) {
                drop(pending);
                return self.refuse_choked_request(request, fast);
            }
            pending.register(range, token.clone());
        }
        self.state
            .ratelimit_upload_tx
            .send((self.tx.clone(), range, token))?;
        return Ok(());
    }

    fn on_have(&self, have: u32) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.state.lengths.validate_piece_index(have).is_some(),
            "received have {have} out of range"
        );
        self.lock_flow_control("have clears rejection")
            .rejected_pieces
            .remove(&have);
        self.state
            .peers
            .with_live_mut(self.addr, "on_have", |live| {
                // If bitfield wasn't allocated yet, let's do it. Some clients start empty so they never
                // send bitfields.
                if live.bitfield.is_empty() {
                    live.bitfield = make_piece_bitfield(&self.state.lengths);
                }
                if let Some(mut v) = live.bitfield.get_mut(have as usize) {
                    *v = true;
                }
                trace!("updated bitfield with have={}", have);
                if let Some(true) = live
                    .bitfield
                    .get(..self.state.lengths.total_pieces() as usize)
                    .map(|s| s.all())
                {
                    debug!("peer has full torrent");
                }
            });
        self.on_bitfield_notify.notify_waiters();
        if let Err(error) = self.state.update_peer_interest(self.addr) {
            debug!(?error, "could not update interest after have");
        }
        let advertisements = self
            .state
            .superseed
            .lock()
            .as_mut()
            .map(|state| {
                state.peer_have_filtered(self.addr, have, |address, piece| {
                    return self.state.superseed_peer_has_piece(address, piece);
                })
            })
            .unwrap_or_default();
        self.state.send_superseed_advertisements(advertisements);
        self.notify_request_slots_changed();
        self.state.new_pieces_notify.notify_waiters();
        return Ok(());
    }

    fn release_piece_if_idle(&self, piece: ValidPieceIndex) {
        let pending = self
            .state
            .peers
            .with_live(self.addr, |live| {
                return live
                    .inflight_requests()
                    .any(|chunk| chunk.piece_index == piece);
            })
            .unwrap_or(false);
        if !pending {
            if let Ok(pieces) = self
                .state
                .lock_write("release unavailable piece")
                .get_pieces_mut()
            {
                pieces.release_piece_owned_by(self.addr, piece);
            }
            self.state.new_pieces_notify.notify_waiters();
        }
    }

    fn on_dont_have(&self, index: u32) -> anyhow::Result<()> {
        let piece = self
            .state
            .lengths
            .validate_piece_index(index)
            .context("lt_donthave index out of range")?;
        let fast = self.lock_flow_control("donthave fast").fast;
        self.state
            .peers
            .with_live_mut(self.addr, "withdraw availability", |live| {
                if let Some(mut available) = live.bitfield.get_mut(index as usize) {
                    *available = false;
                }
                if !fast {
                    live.forget_requests(Some(piece));
                }
            });
        self.release_piece_if_idle(piece);
        self.state.update_peer_interest(self.addr)?;
        self.notify_request_slots_changed();
        return Ok(());
    }

    fn on_reject_request(&self, request: Request) -> anyhow::Result<()> {
        let piece = self
            .state
            .lengths
            .validate_piece_index(request.index)
            .context("rejected piece out of range")?;
        let chunk = self
            .state
            .lengths
            .chunk_info_from_received_data(piece, request.begin, request.length)
            .context("invalid rejected chunk")?;
        let expected = self
            .state
            .peers
            .with_live_mut(self.addr, "reject request", |live| {
                return live.reject_request(&chunk);
            })
            .unwrap_or(false);
        anyhow::ensure!(expected, "reject for a request that was never sent");
        self.lock_flow_control("rejected piece")
            .rejected_pieces
            .insert(request.index);
        self.release_piece_if_idle(piece);
        self.notify_request_slots_changed();
        return Ok(());
    }

    fn on_bitfield(&self, bitfield: ByteBufOwned) -> anyhow::Result<()> {
        if bitfield.as_ref().len() != self.state.lengths.piece_bitfield_bytes() {
            anyhow::bail!(
                "dropping peer as its bitfield has unexpected size. Got {}, expected {}",
                bitfield.as_ref().len(),
                self.state.lengths.piece_bitfield_bytes(),
            );
        }
        let bf = BF::from_boxed_slice(bitfield.0.to_vec().into_boxed_slice());
        anyhow::ensure!(
            !bf[self.state.lengths.total_pieces() as usize..].any(),
            "bitfield has nonzero spare bits"
        );
        if let Some(true) = bf
            .get(..self.state.lengths.total_pieces() as usize)
            .map(|s| s.all())
        {
            debug!("peer has full torrent");
        }
        self.state.peers.update_bitfield(self.addr, bf);
        self.state.update_peer_interest(self.addr)?;
        self.on_bitfield_notify.notify_waiters();
        self.notify_request_slots_changed();
        self.state.new_pieces_notify.notify_waiters();
        Ok(())
    }

    async fn wait_for_any_notify(&self, notify: &Notify, check: impl Fn() -> bool) {
        loop {
            // To remove possibility of races, we first grab a token, then check
            // if we need it, and only if so, await.
            let notified = notify.notified();
            if check() {
                return;
            }
            notified.await;
        }
    }

    async fn wait_for_bitfield(&self) {
        self.wait_for_any_notify(&self.on_bitfield_notify, || {
            self.state
                .peers
                .with_live(self.addr, |live| !live.bitfield.is_empty())
                .unwrap_or_default()
        })
        .await;
    }

    async fn wait_for_request_slot(&self) {
        loop {
            let Some(notify) = self.request_slots_changed() else {
                return;
            };
            let notified = notify.notified();
            if self.can_send_request() {
                return;
            }
            notified.await;
        }
    }

    fn piece_available(&self, piece: ValidPieceIndex) -> bool {
        if self
            .lock_flow_control("piece rejected")
            .rejected_pieces
            .contains(&piece.get())
        {
            return false;
        }
        return self
            .state
            .peers
            .with_live(self.addr, |live| {
                return live
                    .bitfield
                    .get(piece.get_usize())
                    .is_some_and(|available| *available);
            })
            .unwrap_or(false);
    }

    async fn wait_for_piece_request_slot(&self, piece: ValidPieceIndex) {
        loop {
            let Some(notify) = self.request_slots_changed() else {
                return;
            };
            let notified = notify.notified();
            let eligible = {
                let flow = self.lock_flow_control("piece request slot");
                !flow.i_am_choked || flow.fast && flow.allowed_fast.contains(&piece.get())
            };
            if !self.piece_available(piece) || eligible && self.can_send_request() {
                return;
            }
            notified.await;
        }
    }

    // The job of this is to request chunks and also to keep peer alive.
    // The moment this ends, the peer is disconnected.
    async fn task_peer_interest(&self) -> crate::Result<()> {
        let mut interval = tokio::time::interval(Duration::from_millis(100));
        loop {
            interval.tick().await;
            if self.state.peers.with_peer(self.addr, |peer| {
                return peer.retiring_connection.as_ref().is_some_and(|sender| {
                    return sender.same_channel(&self.tx);
                });
            }) == Some(true)
            {
                return Ok(());
            }
            self.state
                .update_peer_interest(self.addr)
                .map_err(Error::Anyhow)?;
            let upload_only = self.state.is_finished_and_no_active_streams();
            let update = {
                let mut flow = self.lock_flow_control("upload-only state changed");
                if !self.state.shared.options.super_seeding
                    && flow.supports_extended
                    && flow.last_upload_only != Some(upload_only)
                {
                    flow.last_upload_only = Some(upload_only);
                    true
                } else {
                    false
                }
            };
            if update {
                self.tx
                    .send(WriterRequest::Message(Message::Extended(
                        ExtendedMessage::Handshake(ExtendedHandshake {
                            upload_only: Some(u32::from(upload_only)),
                            ..Default::default()
                        }),
                    )))
                    .map_err(|_| Error::PeerTaskDead)?;
            }
        }
    }

    #[expect(clippy::too_many_lines)]
    async fn task_peer_chunk_requester(&self) -> crate::Result<()> {
        let handle = self.addr;
        self.wait_for_bitfield().await;

        loop {
            self.state
                .update_peer_interest(handle)
                .map_err(Error::Anyhow)?;
            // If we have full torrent, we don't need to request more pieces.
            // However we might still need to seed them to the peer.
            if self.state.is_finished_and_no_active_streams() {
                if !self.wants_hashes_from_peer()
                    && self
                        .state
                        .peers
                        .is_peer_not_interested_and_has_full_torrent(
                            self.addr,
                            self.state.lengths.total_pieces() as usize,
                        )
                {
                    debug!("nothing left to do, neither of us is interested, disconnecting peer");
                    self.tx
                        .send(WriterRequest::Disconnect(Ok(())))
                        .ok()
                        .ok_or(Error::PeerTaskDead)?;
                    // wait until the receiver gets the message so that it doesn't finish with an error.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    return Ok(());
                } else {
                    // TODO: wait for a notification of interest, e.g. update of selected files or new streams or change
                    // in peer interest.
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
            }

            aframe!(self.wait_for_request_slot()).await;

            // Acquire a piece using the strategy: try steal (10x) → reserve → steal (3x).
            let new_piece_notify = self.state.new_pieces_notify.notified();
            let next = match self.acquire_next_piece()? {
                Some(next) => next,
                None => {
                    debug!("no pieces to request");
                    match aframe!(tokio::time::timeout(
                        // Half of default rw timeout not to race with it.
                        Duration::from_secs(5),
                        new_piece_notify
                    ))
                    .await
                    {
                        Ok(()) => debug!("woken up, new pieces might be available"),
                        Err(_) => debug!("woken up by sleep timer"),
                    }
                    continue;
                }
            };

            for chunk in self.state.lengths.iter_chunk_infos(next) {
                // BEP 47: don't ask for bytes that are known zeros (padding files). The chunk
                // tracker already counts these chunks as received.
                if self
                    .state
                    .padding
                    .is_padding_chunk(&self.state.lengths, &chunk)
                {
                    continue;
                }
                let request = Request {
                    index: next.get(),
                    begin: chunk.offset,
                    length: chunk.size,
                };

                aframe!(self.wait_for_piece_request_slot(next)).await;
                if !self.piece_available(next) {
                    self.release_piece_if_idle(next);
                    break;
                }

                self.state
                    .ratelimits
                    .prepare_for_download(NonZeroU32::new(request.length).unwrap())
                    .await?;

                if let Some(session) = self.state.torrent().session.upgrade() {
                    session
                        .ratelimits
                        .prepare_for_download(NonZeroU32::new(request.length).unwrap())
                        .await?;
                }

                aframe!(self.wait_for_piece_request_slot(next)).await;
                if !self.piece_available(next) {
                    self.release_piece_if_idle(next);
                    break;
                }

                match self
                    .state
                    .peers
                    .with_live_mut(handle, "add chunk request", |live| {
                        if !live
                            .bitfield
                            .get(next.get_usize())
                            .is_some_and(|available| *available)
                        {
                            return false;
                        }
                        live.add_inflight_request(chunk)
                    }) {
                    Some(true) => {}
                    Some(false) => {
                        if !self.piece_available(next) {
                            self.release_piece_if_idle(next);
                            break;
                        }
                        // This request was already in-flight for this peer for this chunk.
                        // This might happen in theory, but not very likely.
                        //
                        // Example:
                        // someone stole a piece from us, and then died, the piece became "needed" again, and we reserved it
                        // all before the piece request was processed by us.
                        warn!(
                            id = self.state.shared.id,
                            info_hash = ?self.state.shared.info_hash,
                            addr = ?self.addr,
                            "we already requested {:?} previously",
                            chunk
                        );
                        continue;
                    }
                    // peer died
                    None => return Ok(()),
                };

                if self
                    .tx
                    .send(WriterRequest::Message(Message::Request(request)))
                    .is_err()
                {
                    return Ok(());
                }
            }
        }
    }

    fn on_i_am_choked(&self) {
        let fast = {
            let mut flow = self.lock_flow_control("i_am_choked = true");
            flow.i_am_choked = true;
            flow.fast
        };
        self.state
            .peers
            .with_live_mut(self.addr, "peer choking us", |live| {
                live.choke.peer_choking_us = true;
            });
        if !fast {
            self.state
                .peers
                .with_live_mut(self.addr, "legacy choke cancels", |live| {
                    live.forget_requests(None);
                });
            if let Ok(pieces) = self
                .state
                .lock_write("legacy choke releases")
                .get_pieces_mut()
            {
                pieces.release_pieces_owned_by(self.addr);
            }
            self.state.new_pieces_notify.notify_waiters();
        }
        self.notify_request_slots_changed();
    }

    fn on_peer_interested(&self) {
        trace!("peer is interested");
        self.state.peers.mark_peer_interested(self.addr, true);
        // Unchoke the peer right away if a slot is free.
        self.state.choker_fill();
    }

    fn on_i_am_unchoked(&self) {
        trace!("we are unchoked");
        {
            let mut flow = self.lock_flow_control("i_am_choked = false");
            flow.i_am_choked = false;
            flow.rejected_pieces.clear();
        }
        self.state
            .peers
            .with_live_mut(self.addr, "peer unchoked us", |live| {
                live.choke.peer_choking_us = false;
            });
        self.notify_request_slots_changed();
    }

    #[expect(clippy::too_many_lines)]
    async fn on_received_piece(&self, piece: Piece<ByteBuf<'_>>) -> anyhow::Result<()> {
        let piece_index = self
            .state
            .lengths
            .validate_piece_index(piece.index)
            .with_context(|| format!("peer sent an invalid piece {}", piece.index))?;
        let chunk_info = match self.state.lengths.chunk_info_from_received_data(
            piece_index,
            piece.begin,
            piece.len().try_into().context("bug")?,
        ) {
            Some(i) => i,
            None => {
                anyhow::bail!("peer sent us an invalid piece {:?}", piece,);
            }
        };

        // Peer chunk/byte counters.
        self.counters
            .fetched_bytes
            .fetch_add(piece.len() as u64, Ordering::Relaxed);
        self.counters.fetched_chunks.fetch_add(1, Ordering::Relaxed);

        let should_process = self
            .state
            .peers
            .with_live_mut(self.addr, "inflight_requests.remove", |h| {
                match h.remove_inflight_request(&chunk_info) {
                    RemoveInflightRequestResult::Expected => Ok(true),
                    RemoveInflightRequestResult::LateCanceled => {
                        trace!(?piece, "peer sent us a chunk we did not ask for");
                        Ok(false)
                    }
                    RemoveInflightRequestResult::Unexpected => anyhow::bail!(
                        "peer sent us a piece we did not ask. Inflight requests: {:?}. Got: {:?}",
                        h.inflight_requests_debug(),
                        piece,
                    ),
                }
            })
            .context("peer not found")??;

        if !should_process {
            return Ok(());
        }

        // This one is used to calculate download speed.
        self.state
            .stats
            .fetched_bytes
            .fetch_add(piece.len() as u64, Ordering::Relaxed);
        self.state
            .session_stats
            .counters
            .fetched_bytes
            .fetch_add(piece.len() as u64, Ordering::Relaxed);

        #[expect(clippy::too_many_lines)]
        fn write_to_disk(
            state: &TorrentStateLive,
            addr: PeerHandle,
            counters: &AtomicPeerCounters,
            piece: &Piece<ByteBuf<'_>>,
            chunk_info: &ChunkInfo,
        ) -> anyhow::Result<()> {
            let index = piece.index;

            // If someone stole the piece by now, ignore it.
            // However if they didn't, don't let them steal it while we are writing.
            // So that by the time we are done writing AND if it was the last piece,
            // we can actually checksum etc.
            // Otherwise it might get into some weird state.
            let ppl_guard = {
                let g = state.lock_read("check_steal");

                let ppl = state
                    .per_piece_locks
                    .get(piece.index as usize)
                    .map(|l| l.read());

                match g.get_pieces()?.get_inflight(chunk_info.piece_index) {
                    Some(inflight) if inflight.peer == addr => {}
                    Some(inflight) => {
                        debug!(
                            "in-flight piece {} was stolen by {}, ignoring",
                            chunk_info.piece_index, inflight.peer
                        );
                        return Ok(());
                    }
                    None => {
                        debug!(
                            "in-flight piece {} not found. it was probably completed by someone else",
                            chunk_info.piece_index
                        );
                        return Ok(());
                    }
                };

                ppl
            };

            // While we hold per piece lock, noone can steal it.
            // So we can proceed writing knowing that the piece is ours now and will still be by the time
            // the write is finished.
            //

            if !cfg!(feature = "_disable_disk_write_net_benchmark") {
                match state.file_ops().write_chunk(addr, piece, chunk_info) {
                    Ok(()) => {}
                    Err(e) => {
                        error!(
                            id = state.shared.id,
                            info_hash = ?state.shared.info_hash,
                            "FATAL: error writing chunk to disk: {e:#}"
                        );
                        return state.on_fatal_error(e);
                    }
                };
            }

            let full_piece_download_time = {
                let mut g = state.lock_write("mark_chunk_downloaded");
                let chunk_marking_result = g.get_pieces_mut()?.mark_chunk_downloaded(piece);
                trace!(?piece, chunk_marking_result=?chunk_marking_result);

                match chunk_marking_result {
                    Some(ChunkMarkingResult::Completed) => {
                        trace!("piece={} done, will write and checksum", piece.index);
                        // Remove from inflight to prevent others from stealing it during hash check.
                        g.get_pieces_mut()?.take_inflight(chunk_info.piece_index)
                    }
                    Some(ChunkMarkingResult::PreviouslyCompleted) => {
                        // TODO: we might need to send cancellations here.
                        debug!("piece={} was done by someone else, ignoring", piece.index);
                        return Ok(());
                    }
                    Some(ChunkMarkingResult::NotCompleted) => None,
                    None => {
                        anyhow::bail!(
                            "bogus data received: {:?}, cannot map this to a chunk, dropping peer",
                            piece
                        );
                    }
                }
            };

            // We don't care about per piece lock anymore, as it's removed from inflight pieces.
            // It shouldn't impact perf anyway, but dropping just in case.
            drop(ppl_guard);

            let full_piece_download_time = match full_piece_download_time {
                Some(t) => t,
                None => return Ok(()),
            };

            let checked = match state.file_ops().check_piece(chunk_info.piece_index) {
                // The torrent contradicts itself: this piece is right under one format and
                // wrong under the other. Fetching it again can't help, stop the torrent.
                Err(e)
                    if matches!(
                        e.downcast_ref::<VerifyError>(),
                        Some(VerifyError::HybridInconsistent { .. })
                    ) =>
                {
                    error!(
                        id = state.shared.id,
                        info_hash = ?state.shared.info_hash,
                        "FATAL: {e:#}"
                    );
                    return state.on_fatal_error(e);
                }
                other => other.with_context(|| format!("error checking piece={index}"))?,
            };
            match checked {
                true => {
                    {
                        let mut g = state.lock_write("mark_piece_downloaded");
                        g.get_pieces_mut()?
                            .mark_piece_hash_ok(chunk_info.piece_index);
                    }

                    // Global piece counters.
                    let piece_len = state.lengths.piece_length(chunk_info.piece_index) as u64;
                    state
                        .stats
                        .downloaded_and_checked_bytes
                        // This counter is used to compute "is_finished", so using
                        // stronger ordering.
                        .fetch_add(piece_len, Ordering::Release);
                    state
                        .stats
                        .downloaded_and_checked_pieces
                        // This counter is used to compute "is_finished", so using
                        // stronger ordering.
                        .fetch_add(1, Ordering::Release);
                    state
                        .stats
                        .have_bytes
                        .fetch_add(piece_len, Ordering::Relaxed);
                    #[allow(clippy::cast_possible_truncation)]
                    state.stats.total_piece_download_ms.fetch_add(
                        full_piece_download_time.as_millis() as u64,
                        Ordering::Relaxed,
                    );

                    // Per-peer piece counters.
                    counters.on_piece_completed(piece_len, full_piece_download_time);
                    state.peers.reset_peer_backoff(addr);

                    trace!(piece = index, "successfully downloaded and verified");

                    state.on_piece_completed(chunk_info.piece_index)?;

                    state.transmit_haves(chunk_info.piece_index);
                }
                false => {
                    warn!(
                        id = state.shared.id,
                        info_hash = ?state.shared.info_hash,
                        ?addr,
                        "checksum for piece={} did not validate. disconnecting peer.", index
                    );
                    state
                        .lock_write("mark_piece_broken")
                        .get_pieces_mut()?
                        .mark_piece_hash_failed(chunk_info.piece_index);
                    state.new_pieces_notify.notify_waiters();
                    anyhow::bail!("i am probably a bogus peer. dying.")
                }
            };
            Ok(())
        }

        self.state
            .shared
            .spawner
            .block_in_place_with_semaphore(|| {
                write_to_disk(&self.state, self.addr, &self.counters, &piece, &chunk_info)
            })
            .await
            .with_context(|| format!("error processing received chunk {chunk_info:?}"))?;

        Ok(())
    }

    fn send_metadata_piece(&self, piece_id: u32) -> anyhow::Result<()> {
        // BEP 9: peers that do not have the (entire) metadata, or that get a request for a
        // piece that does not exist, must answer with a reject carrying the same piece.
        // Disconnecting the peer is not part of the protocol.
        let data = &self.state.metadata.info_bytes;
        let range = match metadata_piece_range(data.len(), piece_id) {
            Some(range) => range,
            None => {
                self.tx
                    .send(WriterRequest::UtMetadata(UtMetadata::Reject(piece_id)))
                    .context("error sending UtMetadata reject: channel closed")?;
                return Ok(());
            }
        };
        let total_size: u32 = data
            .len()
            .try_into()
            .context("can't send metadata: len doesn't fit into u32")?;
        let data = data.slice(range);

        self.tx
            .send(WriterRequest::UtMetadata(UtMetadata::Data(
                UtMetadataData::from_bytes(piece_id, total_size, data.into()),
            )))
            .context("error sending UtMetadata: channel closed")?;
        return Ok(());
    }

    fn on_pex_message(&self, msg: UtPex<ByteBuf<'_>>) -> anyhow::Result<()> {
        let applied = self
            .pex_receiver
            .lock()
            .apply(&msg, Instant::now())
            .map_err(anyhow::Error::from)?;
        if self.state.holepunch_enabled() {
            self.state
                .record_holepunch_introductions(self.addr, &msg, applied.added_considered);
        }
        for address in applied.added {
            self.state.add_peer_if_not_seen(address)?;
        }
        return Ok(());
    }

    fn requested_inflight_count(&self) -> Option<usize> {
        self.state
            .peers
            .with_live(self.addr, |live| live.requested_inflight_count())
    }

    fn can_send_request(&self) -> bool {
        let (i_am_choked, request_window, allowed) = {
            let flow = self.lock_flow_control("can_send_request");
            (
                flow.i_am_choked,
                flow.request_window,
                if flow.fast {
                    flow.allowed_fast.clone()
                } else {
                    HashSet::new()
                },
            )
        };

        if i_am_choked
            && !self
                .state
                .peers
                .with_live(self.addr, |live| {
                    return allowed.iter().any(|piece| {
                        live.bitfield
                            .get(*piece as usize)
                            .is_some_and(|available| *available)
                    });
                })
                .unwrap_or(false)
        {
            return false;
        }

        self.requested_inflight_count()
            .is_some_and(|requested| requested < request_window)
    }

    fn lock_flow_control(
        &self,
        reason: &'static str,
    ) -> TimedExistence<MutexGuard<'_, PeerFlowControl>> {
        TimedExistence::new(timeit(reason, || self.flow_control.lock()), reason)
    }

    fn request_slots_changed(&self) -> Option<Arc<Notify>> {
        self.state
            .peers
            .with_live(self.addr, |live| live.request_slots_changed())
    }

    fn notify_request_slots_changed(&self) {
        if let Some(notify) = self.request_slots_changed() {
            notify.notify_waiters();
        }
    }
}

/// Byte range of metadata piece `piece` (BEP 9, 16 KiB pieces) within `metadata_len` bytes of
/// info dict. `None` if there is no metadata or the piece is out of range. Never panics.
fn metadata_piece_range(metadata_len: usize, piece: u32) -> Option<std::ops::Range<usize>> {
    if metadata_len == 0 {
        return None;
    }
    let chunk = CHUNK_SIZE as usize;
    let offset = (piece as usize).checked_mul(chunk)?;
    if offset >= metadata_len {
        return None;
    }
    let end = offset.saturating_add(chunk).min(metadata_len);
    return Some(offset..end);
}

#[cfg(test)]
mod metadata_piece_range_tests {
    use super::metadata_piece_range;

    #[test]
    fn partial_last_piece() {
        // 20000 bytes -> 2 pieces: 16384 + 3616.
        assert_eq!(metadata_piece_range(20000, 0), Some(0..16384));
        assert_eq!(metadata_piece_range(20000, 1), Some(16384..20000));
        assert_eq!(metadata_piece_range(20000, 2), None);
        assert_eq!(metadata_piece_range(20000, u32::MAX), None);
    }

    #[test]
    fn exact_multiple() {
        // 32768 bytes -> exactly 2 full pieces; piece 2 == total_pieces is out of range.
        assert_eq!(metadata_piece_range(32768, 0), Some(0..16384));
        assert_eq!(metadata_piece_range(32768, 1), Some(16384..32768));
        assert_eq!(metadata_piece_range(32768, 2), None);
        assert_eq!(metadata_piece_range(32768, 3), None);
        assert_eq!(metadata_piece_range(32768, u32::MAX), None);
    }

    #[test]
    fn single_byte() {
        assert_eq!(metadata_piece_range(1, 0), Some(0..1));
        assert_eq!(metadata_piece_range(1, 1), None);
        assert_eq!(metadata_piece_range(1, 2), None);
        assert_eq!(metadata_piece_range(1, u32::MAX), None);
    }

    #[test]
    fn no_metadata() {
        assert_eq!(metadata_piece_range(0, 0), None);
        assert_eq!(metadata_piece_range(0, u32::MAX), None);
    }
}
