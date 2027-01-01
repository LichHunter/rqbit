#![allow(clippy::needless_return)]

#[cfg(test)]
mod phase2_tests;
pub mod stats;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, atomic::Ordering};
use std::time::Instant;

use librqbit_core::hash_id::Id20;
use librqbit_core::lengths::{ChunkInfo, UploadRange, ValidPieceIndex};
use peer_binary_protocol::{Message, Request};

use parking_lot::Mutex;
use tokio::sync::{
    Notify,
    mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
};
use tracing::debug;

use super::choker::UnchokeSlot;
use crate::peer_connection::{UploadRequestToken, WriterRequest};
use crate::stream_connect::ConnectionKind;
use crate::type_aliases::BF;

use super::PeerStates;

pub(crate) type InflightRequest = ChunkInfo;
pub(crate) type PeerRx = UnboundedReceiver<WriterRequest>;
pub(crate) type PeerTx = UnboundedSender<WriterRequest>;

#[derive(Debug)]
pub(crate) struct Peer {
    pub addr: SocketAddr,
    state: PeerState,
    pub stats: stats::atomic::PeerStats,
    pub outgoing_address: Option<SocketAddr>,
    pub retiring_connection: Option<PeerTx>,
}

impl Peer {
    pub fn new_live_for_incoming_connection(
        addr: SocketAddr,
        peer_id: Id20,
        tx: PeerTx,
        counters: &PeerStates,
        connection_kind: ConnectionKind,
    ) -> Self {
        let state = PeerState::Live(LivePeerState::new(
            peer_id,
            tx,
            false,
            connection_kind,
            true,
        ));
        for counter in [&counters.session_stats, &counters.stats] {
            counter.inc(&state);
        }
        Self {
            addr,
            state,
            stats: Default::default(),
            outgoing_address: None,
            retiring_connection: None,
        }
    }

    pub fn new_with_outgoing_address(addr: SocketAddr) -> Self {
        Self {
            addr,
            outgoing_address: Some(addr),
            stats: Default::default(),
            state: Default::default(),
            retiring_connection: None,
        }
    }

    pub(crate) fn reconnect_not_needed_peer(
        &mut self,
        counters: &PeerStates,
    ) -> Option<SocketAddr> {
        if self.retiring_connection.is_some() {
            return None;
        }
        if let PeerState::NotNeeded = self.get_state() {
            match self.outgoing_address {
                None => None,
                Some(socket_addr) if self.addr == socket_addr => {
                    self.set_state(PeerState::Queued, counters);
                    Some(socket_addr)
                }
                Some(socket_addr) => {
                    debug!(
                        peer = %self.addr,
                        outgoing_addr = %socket_addr,
                        "peer will by retried on different address",
                    );
                    Some(socket_addr)
                }
            }
        } else {
            None
        }
    }
}

#[derive(Debug, Default)]
pub(crate) enum PeerState {
    #[default]
    // Will be tried to be connected as soon as possible.
    Queued,
    Connecting(PeerTx),
    Live(LivePeerState),
    // There was an error, and it's waiting for exponential backoff.
    Dead,
    // We don't need to do anything with the peer any longer.
    // The peer has the full torrent, and we have the full torrent, so no need
    // to keep talking to it.
    NotNeeded,
}

impl std::fmt::Display for PeerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.name())
    }
}

impl PeerState {
    pub fn name(&self) -> &'static str {
        match self {
            PeerState::Queued => "queued",
            PeerState::Connecting(_) => "connecting",
            PeerState::Live(_) => "live",
            PeerState::Dead => "dead",
            PeerState::NotNeeded => "not needed",
        }
    }

    pub fn take_live_no_counters(self) -> Option<LivePeerState> {
        match self {
            PeerState::Live(l) => Some(l),
            _ => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum IncomingConnectionResult {
    #[error("peer already active")]
    AlreadyActive,
}

impl Peer {
    pub fn get_state(&self) -> &PeerState {
        &self.state
    }

    pub fn take_state(&mut self, counters: &PeerStates) -> PeerState {
        self.set_state(Default::default(), counters)
    }

    pub fn destroy(self, counters: &PeerStates) {
        for counter in [&counters.session_stats, &counters.stats] {
            counter.dec(&self.state);
        }
        if let (Some(addr), PeerState::Live(..)) = (self.outgoing_address, &self.state) {
            counters.live_outgoing_peers.write().remove(&addr);
        }
    }

    pub fn set_state(&mut self, new: PeerState, counters: &PeerStates) -> PeerState {
        for counter in [&counters.session_stats, &counters.stats] {
            counter.incdec(&self.state, &new);
        }
        if let Some(addr) = self.outgoing_address {
            if matches!(&self.state, PeerState::Live(..)) {
                counters.live_outgoing_peers.write().remove(&addr);
            }
            if matches!(&new, PeerState::Live(..))
                && self
                    .stats
                    .counters
                    .outgoing_connections
                    .load(Ordering::Relaxed)
                    > 0
            {
                counters.live_outgoing_peers.write().insert(addr);
            }
        }

        std::mem::replace(&mut self.state, new)
    }

    pub fn get_live(&self) -> Option<&LivePeerState> {
        match &self.state {
            PeerState::Live(l) => Some(l),
            _ => None,
        }
    }

    pub fn get_live_mut(&mut self) -> Option<&mut LivePeerState> {
        match &mut self.state {
            PeerState::Live(l) => Some(l),
            _ => None,
        }
    }

    pub fn idle_to_connecting(&mut self, counters: &PeerStates) -> Option<(PeerRx, PeerTx)> {
        if self.retiring_connection.is_some() {
            return None;
        }
        match &self.state {
            PeerState::Queued | PeerState::NotNeeded => {
                let (tx, rx) = unbounded_channel();
                let tx_2 = tx.clone();
                self.set_state(PeerState::Connecting(tx), counters);
                Some((rx, tx_2))
            }
            _ => None,
        }
    }

    pub fn incoming_connection(
        &mut self,
        peer_id: Id20,
        tx: PeerTx,
        counters: &PeerStates,
        connection_kind: ConnectionKind,
    ) -> Result<(), IncomingConnectionResult> {
        if self.retiring_connection.is_some()
            || matches!(&self.state, PeerState::Connecting(..) | PeerState::Live(..))
        {
            return Err(IncomingConnectionResult::AlreadyActive);
        }
        match self.take_state(counters) {
            PeerState::Queued | PeerState::Dead | PeerState::NotNeeded => {
                self.set_state(
                    PeerState::Live(LivePeerState::new(
                        peer_id,
                        tx,
                        false,
                        connection_kind,
                        true,
                    )),
                    counters,
                );
            }
            PeerState::Connecting(..) | PeerState::Live(..) => unreachable!(),
        }
        Ok(())
    }

    pub fn connecting_to_live(
        &mut self,
        peer_id: Id20,
        counters: &PeerStates,
        conn_kind: ConnectionKind,
    ) -> Option<&mut LivePeerState> {
        if let PeerState::Connecting(_) = &self.state {
            let tx = match self.take_state(counters) {
                PeerState::Connecting(tx) => tx,
                _ => unreachable!(),
            };
            self.set_state(
                PeerState::Live(LivePeerState::new(peer_id, tx, false, conn_kind, false)),
                counters,
            );
            self.get_live_mut()
        } else {
            None
        }
    }

    pub fn set_not_needed(&mut self, counters: &PeerStates) -> PeerState {
        self.set_state(PeerState::NotNeeded, counters)
    }
}

#[derive(Debug)]
pub(crate) struct LivePeerState {
    pub fast: bool,
    pub peer_interested: bool,
    pub local_interested: bool,

    // This is used to track the pieces the peer has.
    pub bitfield: BF,

    // When the peer sends us data this is used to track if we asked for it.
    inflight_requests: HashSet<InflightRequest>,
    cancelled_fast_requests: HashSet<InflightRequest>,

    // Bounded tolerance for chunks that arrive after we cancel requests.
    // This is intentionally approximate: we track a count instead of storing every
    // canceled chunk, so a peer is not disconnected for racing our cancel messages.
    late_cancelled_request_tolerance: u32,

    request_slots_changed: Arc<Notify>,

    // The main channel to send requests to peer.
    pub tx: PeerTx,

    pub connection_kind: ConnectionKind,

    /// The peer ID the remote sent in its handshake.
    pub remote_peer_id: Id20,

    /// The remote opened this connection to us (we accepted it), as opposed to us dialling it.
    pub incoming: bool,

    /// The peer negotiated BEP 55 `ut_holepunch` in its extended handshake.
    pub supports_holepunch: bool,

    /// The peer announced BEP 21 `upload_only` (non-zero) in its extended
    /// handshake.
    pub upload_only: bool,

    /// The peer set the BEP 52 v2 bit in its handshake: it speaks v2, and understands the
    /// hash messages. `None` until the handshake has been processed: the peer is live a moment
    /// before that, and a `false` would be a claim that it did not set the bit.
    pub supports_v2: Option<bool>,

    /// The connection is a BEP 52 v2 one: its handshake settled on the torrent's truncated v2
    /// hash, directly or by an upgrade. Hash messages flow only on these. `None` until the
    /// handshake has been processed, as `supports_v2`.
    pub protocol_v2: Option<bool>,

    /// How the connection is protected (message stream encryption). `None` until the handshake
    /// has been processed, as `supports_v2`.
    pub encryption: Option<crate::PeerEncryption>,

    /// Our choking state towards this peer.
    pub choke: Box<UploadChoke>,
}

/// Whether and why we are choking a peer (we choke by default), plus what the choker needs
/// to apply a decision to this connection.
#[derive(Debug)]
pub(crate) struct UploadChoke {
    /// The unchoke slot the peer holds; `None` means we are choking it.
    pub slot: Option<UnchokeSlot>,
    /// Sequence number of the last unchoke (`0`: never), used to rotate peers fairly.
    pub last_unchoked_seq: u64,
    pub connected_at: Instant,
    /// The BEP 6 allowed-fast pieces we advertised to this peer. Requests for them are served
    /// (and never rejected) even while we choke the peer.
    pub allowed_fast_sent: HashSet<u32>,
    /// The uploads the connection still owes the peer; shared with the connection handler so
    /// that choking can drop or reject them.
    pub pending_uploads: Option<Arc<Mutex<PendingUploads>>>,
    /// The peer is choking us (mirror of the handler's flow state).
    pub peer_choking_us: bool,
}

impl UploadChoke {
    pub fn is_choked(&self) -> bool {
        return self.slot.is_none();
    }
}

impl LivePeerState {
    pub fn new(
        peer_id: Id20,
        tx: PeerTx,
        initial_interested: bool,
        connection_kind: ConnectionKind,
        incoming: bool,
    ) -> Self {
        LivePeerState {
            remote_peer_id: peer_id,
            incoming,
            fast: false,
            peer_interested: initial_interested,
            local_interested: false,
            bitfield: BF::default(),
            inflight_requests: Default::default(),
            cancelled_fast_requests: Default::default(),
            late_cancelled_request_tolerance: 0,
            request_slots_changed: Default::default(),
            tx,
            connection_kind,
            supports_holepunch: false,
            upload_only: false,
            supports_v2: None,
            protocol_v2: None,
            encryption: None,
            choke: Box::new(UploadChoke {
                slot: None,
                last_unchoked_seq: 0,
                connected_at: Instant::now(),
                allowed_fast_sent: HashSet::new(),
                pending_uploads: None,
                peer_choking_us: true,
            }),
        }
    }

    pub fn update_interest(&mut self, needed: impl Fn(usize) -> bool) -> anyhow::Result<()> {
        let interested = self.bitfield.iter_ones().any(needed);
        if interested != self.local_interested {
            self.tx.send(WriterRequest::Message(if interested {
                Message::Interested
            } else {
                Message::NotInterested
            }))?;
            self.local_interested = interested;
        }
        return Ok(());
    }

    pub fn set_peer_interested(&mut self, interested: bool) -> bool {
        return std::mem::replace(&mut self.peer_interested, interested);
    }

    pub fn has_full_torrent(&self, total_pieces: usize) -> bool {
        self.bitfield.get(0..total_pieces).is_some_and(|s| s.all())
    }

    pub fn request_slots_changed(&self) -> Arc<Notify> {
        self.request_slots_changed.clone()
    }

    /// Requests we sent that were neither answered nor cancelled.
    pub fn outstanding_request_count(&self) -> usize {
        return self.inflight_requests.len();
    }

    pub fn requested_inflight_count(&self) -> usize {
        return self.inflight_requests.len() + self.cancelled_fast_requests.len();
    }

    pub fn add_inflight_request(&mut self, chunk: ChunkInfo) -> bool {
        if self.cancelled_fast_requests.contains(&chunk) {
            return false;
        }
        return self.inflight_requests.insert(chunk);
    }

    pub fn remove_inflight_request(&mut self, chunk: &ChunkInfo) -> RemoveInflightRequestResult {
        if self.inflight_requests.remove(chunk) {
            self.request_slots_changed.notify_waiters();
            return RemoveInflightRequestResult::Expected;
        }

        if self.fast {
            return if self.cancelled_fast_requests.remove(chunk) {
                self.request_slots_changed.notify_waiters();
                RemoveInflightRequestResult::LateCanceled
            } else {
                RemoveInflightRequestResult::Unexpected
            };
        }
        if self.late_cancelled_request_tolerance > 0 {
            // This may be any unexpected chunk, not necessarily the exact canceled
            // one, but the tolerance is bounded by cancels we sent.
            self.late_cancelled_request_tolerance -= 1;
            RemoveInflightRequestResult::LateCanceled
        } else {
            RemoveInflightRequestResult::Unexpected
        }
    }

    pub fn cancel_inflight_requests_for_piece(&mut self, piece: ValidPieceIndex) {
        let tx = &self.tx;
        let fast = self.fast;
        let cancelled_fast_requests = &mut self.cancelled_fast_requests;
        let late_cancelled_request_tolerance = &mut self.late_cancelled_request_tolerance;
        let before = self.inflight_requests.len();
        self.inflight_requests.retain(|req| {
            if req.piece_index == piece {
                let _ = tx.send(WriterRequest::Message(Message::Cancel(Request {
                    index: piece.get(),
                    begin: req.offset,
                    length: req.size,
                })));
                if fast {
                    cancelled_fast_requests.insert(*req);
                } else {
                    *late_cancelled_request_tolerance += 1;
                }
                false
            } else {
                true
            }
        });

        if self.inflight_requests.len() != before {
            self.request_slots_changed.notify_waiters();
        }
    }

    pub fn inflight_requests(&self) -> impl Iterator<Item = &InflightRequest> {
        self.inflight_requests.iter()
    }

    pub fn reject_request(&mut self, chunk: &ChunkInfo) -> bool {
        let removed =
            self.inflight_requests.remove(chunk) || self.cancelled_fast_requests.remove(chunk);
        if removed {
            self.request_slots_changed.notify_waiters();
        }
        return removed;
    }

    pub fn forget_requests(&mut self, piece: Option<ValidPieceIndex>) -> Vec<ChunkInfo> {
        let removed: Vec<_> = self
            .inflight_requests
            .iter()
            .filter(|chunk| {
                return piece.is_none_or(|piece| chunk.piece_index == piece);
            })
            .copied()
            .collect();
        for chunk in &removed {
            self.inflight_requests.remove(chunk);
        }
        self.late_cancelled_request_tolerance = self
            .late_cancelled_request_tolerance
            .saturating_add(u32::try_from(removed.len()).unwrap_or(u32::MAX));
        if !removed.is_empty() {
            self.request_slots_changed.notify_waiters();
        }
        return removed;
    }

    pub fn inflight_requests_debug(&self) -> &HashSet<InflightRequest> {
        &self.inflight_requests
    }
}

pub(crate) enum RemoveInflightRequestResult {
    Expected,
    LateCanceled,
    Unexpected,
}

#[derive(Default, Debug)]
pub(crate) struct PendingUploads {
    requests: HashMap<UploadRange, Vec<UploadRequestToken>>,
}

impl PendingUploads {
    pub fn cancel_fast(&mut self, request: Request) -> Vec<Request> {
        let mut rejected = Vec::new();
        self.requests.retain(|range, tokens| {
            if range.piece_index.get() == request.index
                && range.offset == request.begin
                && range.size == request.length
            {
                for token in tokens {
                    if token.try_finish() {
                        token.cancel();
                        rejected.push(request);
                    }
                }
                return false;
            }
            return true;
        });
        return rejected;
    }
    /// We are choking the peer: drop every pending upload except, with Fast, the allowed-fast
    /// ones. Returns the requests that must be answered with `RejectRequest` (BEP 6); without
    /// Fast they are dropped silently. A request that the writer already started to send
    /// (`try_finish` lost) is neither dropped nor rejected.
    pub fn choke(&mut self, fast: bool, allowed_fast: &HashSet<u32>) -> Vec<Request> {
        let mut rejected = Vec::new();
        self.requests.retain(|range, tokens| {
            if fast && allowed_fast.contains(&range.piece_index.get()) {
                return true;
            }
            for token in tokens.iter() {
                if token.is_cancelled() {
                    continue;
                }
                if fast {
                    if token.try_finish() {
                        token.cancel();
                        rejected.push(Request {
                            index: range.piece_index.get(),
                            begin: range.offset,
                            length: range.size,
                        });
                    }
                } else {
                    token.cancel();
                }
            }
            return false;
        });
        return rejected;
    }

    pub fn register(&mut self, range: UploadRange, token: UploadRequestToken) {
        self.requests.retain(|_, tokens| {
            tokens.retain(|token| !token.is_finished());
            return !tokens.is_empty();
        });
        self.requests.entry(range).or_default().push(token);
    }

    pub fn cancel(&mut self, request: Request) {
        self.requests.retain(|range, tokens| {
            if range.piece_index.get() == request.index
                && range.offset == request.begin
                && range.size == request.length
            {
                for token in tokens {
                    token.cancel();
                }
                return false;
            }
            return true;
        });
    }
}

#[cfg(test)]
mod phase1_tests {
    use super::*;
    use tokio_util::sync::CancellationToken;

    fn live_peer() -> (LivePeerState, PeerRx) {
        let (sender, receiver) = unbounded_channel();
        return (
            LivePeerState::new(
                Id20::new([7; 20]),
                sender,
                false,
                ConnectionKind::Tcp,
                false,
            ),
            receiver,
        );
    }

    fn chunk() -> ChunkInfo {
        let lengths = librqbit_core::lengths::Lengths::new(32768, 16384).unwrap();
        return lengths
            .iter_chunk_infos(lengths.validate_piece_index(0).unwrap())
            .next()
            .unwrap();
    }

    fn request(chunk: ChunkInfo) -> Request {
        return Request {
            index: chunk.piece_index.get(),
            begin: chunk.offset,
            length: chunk.size,
        };
    }

    #[test]
    fn interest_starts_false_and_requires_needed_remote_piece() {
        let (mut live, mut receiver) = live_peer();
        assert!(!live.peer_interested);
        assert!(!live.local_interested);
        live.update_interest(|_| true).unwrap();
        live.bitfield = BF::from_boxed_slice(vec![0x80].into_boxed_slice());
        live.update_interest(|index| index == 1).unwrap();
        live.update_interest(|_| false).unwrap();
        assert!(receiver.try_recv().is_err());
        live.update_interest(|index| index == 0).unwrap();
        assert!(matches!(
            receiver.try_recv().unwrap(),
            WriterRequest::Message(Message::Interested)
        ));
        live.update_interest(|index| index == 0).unwrap();
        assert!(receiver.try_recv().is_err());
        live.update_interest(|_| false).unwrap();
        assert!(matches!(
            receiver.try_recv().unwrap(),
            WriterRequest::Message(Message::NotInterested)
        ));
        live.update_interest(|_| false).unwrap();
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn remote_not_interested_resets_only_remote_interest() {
        let (mut live, mut receiver) = live_peer();
        live.local_interested = true;
        assert!(!live.set_peer_interested(true));
        assert!(live.set_peer_interested(false));
        assert!(!live.peer_interested);
        assert!(live.local_interested);
        assert!(!live.set_peer_interested(false));
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn cancel_invalidates_every_duplicate_but_not_a_new_identical_request() {
        let connection = CancellationToken::new();
        let mut pending = PendingUploads::default();
        let chunk = chunk();
        let first = UploadRequestToken::new(&connection);
        let duplicate = UploadRequestToken::new(&connection);
        pending.register(chunk.into(), first.clone());
        pending.register(chunk.into(), duplicate.clone());
        pending.cancel(request(chunk));
        let replacement = UploadRequestToken::new(&connection);
        pending.register(chunk.into(), replacement.clone());
        assert!(first.is_cancelled());
        assert!(duplicate.is_cancelled());
        assert!(!replacement.is_cancelled());
        first.finish();
        duplicate.finish();
        assert!(!replacement.is_finished());
        pending.cancel(request(chunk));
        assert!(replacement.is_cancelled());
    }

    #[test]
    fn cancel_requires_all_three_fields_and_unknown_cancel_is_inert() {
        let connection = CancellationToken::new();
        let mut pending = PendingUploads::default();
        let chunk = chunk();
        pending.cancel(request(chunk));
        let token = UploadRequestToken::new(&connection);
        pending.register(chunk.into(), token.clone());
        for mismatch in [
            Request {
                index: 1,
                ..request(chunk)
            },
            Request {
                begin: 1,
                ..request(chunk)
            },
            Request {
                length: 1,
                ..request(chunk)
            },
        ] {
            pending.cancel(mismatch);
            assert!(!token.is_cancelled());
        }
        connection.cancel();
        assert!(token.is_cancelled());
    }

    fn chunk_of_piece(piece: u32) -> ChunkInfo {
        let lengths = librqbit_core::lengths::Lengths::new(65536, 16384).unwrap();
        return lengths
            .iter_chunk_infos(lengths.validate_piece_index(piece).unwrap())
            .next()
            .unwrap();
    }

    #[test]
    fn fast_choke_rejects_pending_uploads_except_allowed_fast_ones() {
        let connection = CancellationToken::new();
        let mut pending = PendingUploads::default();
        let (denied, allowed) = (chunk_of_piece(1), chunk_of_piece(2));
        let denied_token = UploadRequestToken::new(&connection);
        let allowed_token = UploadRequestToken::new(&connection);
        pending.register(denied.into(), denied_token.clone());
        pending.register(allowed.into(), allowed_token.clone());
        let rejected = pending.choke(true, &HashSet::from([2]));
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0].index, 1);
        assert!(denied_token.is_cancelled());
        assert!(!allowed_token.is_cancelled());
        // Nothing is rejected twice, and the allowed-fast upload is still cancellable.
        assert!(pending.choke(true, &HashSet::from([2])).is_empty());
        pending.cancel(request(allowed));
        assert!(allowed_token.is_cancelled());
    }

    #[test]
    fn choke_does_not_reject_an_upload_the_writer_already_took() {
        let connection = CancellationToken::new();
        let mut pending = PendingUploads::default();
        let chunk = chunk_of_piece(1);
        let token = UploadRequestToken::new(&connection);
        pending.register(chunk.into(), token.clone());
        // The writer won the race: it is about to put the piece on the wire.
        assert!(token.try_finish());
        assert!(pending.choke(true, &HashSet::new()).is_empty());
        assert!(!token.is_cancelled());
    }

    #[test]
    fn legacy_choke_drops_pending_uploads_silently() {
        let connection = CancellationToken::new();
        let mut pending = PendingUploads::default();
        let chunk = chunk_of_piece(0);
        let token = UploadRequestToken::new(&connection);
        pending.register(chunk.into(), token.clone());
        // Allowed-fast sets are meaningless without Fast.
        assert!(pending.choke(false, &HashSet::from([0])).is_empty());
        assert!(token.is_cancelled());
    }

    #[test]
    fn completed_uploads_are_pruned_without_consuming_pending_replacements() {
        let connection = CancellationToken::new();
        let mut pending = PendingUploads::default();
        let chunk = chunk();
        let sent = UploadRequestToken::new(&connection);
        pending.register(chunk.into(), sent.clone());
        sent.finish();
        let replacement = UploadRequestToken::new(&connection);
        pending.register(chunk.into(), replacement.clone());
        assert_eq!(pending.requests[&UploadRange::from(chunk)].len(), 1);
        pending.cancel(request(chunk));
        assert!(!sent.is_cancelled());
        assert!(replacement.is_cancelled());
    }
}

#[cfg(test)]
mod v2_flags_tests {
    use super::*;
    use crate::torrent_state::live::peer::stats::snapshot::PeerStats;

    fn peers() -> PeerStates {
        return PeerStates {
            session_stats: Default::default(),
            live_outgoing_peers: Default::default(),
            stats: Default::default(),
            states: Default::default(),
        };
    }

    /// A peer is live before its handshake is processed. Until then its snapshot must not claim
    /// that the connection is not v2: a connection that settles on v2 would show v2, then not
    /// v2, then v2 again.
    #[test]
    fn no_v2_claim_until_the_handshake_is_processed() {
        let peers = peers();
        let (sender, _receiver) = unbounded_channel();
        let addr: SocketAddr = "127.0.0.1:6881".parse().unwrap();
        let mut peer = Peer::new_live_for_incoming_connection(
            addr,
            Id20::new([1; 20]),
            sender,
            &peers,
            ConnectionKind::Tcp,
        );
        let stats = PeerStats::from(&peer);
        assert_eq!((stats.supports_v2, stats.protocol_v2), (None, None));

        let live = peer.get_live_mut().unwrap();
        live.supports_v2 = Some(false);
        live.protocol_v2 = Some(true);
        let stats = PeerStats::from(&peer);
        assert_eq!(
            (stats.supports_v2, stats.protocol_v2),
            (Some(false), Some(true))
        );
        peer.destroy(&peers);
    }

    /// A live peer exists a moment before its handshake is processed: until then it makes no
    /// claim about its encryption (`none` would say the connection is plain), and the JSON of the
    /// stats has no field; after, it says what the connection has.
    #[test]
    fn no_encryption_claim_until_the_handshake_is_processed() {
        use crate::PeerEncryption;
        let peers = peers();
        let (sender, _receiver) = unbounded_channel();
        let addr: SocketAddr = "127.0.0.1:6883".parse().unwrap();
        let mut peer = Peer::new_live_for_incoming_connection(
            addr,
            Id20::new([3; 20]),
            sender,
            &peers,
            ConnectionKind::Tcp,
        );
        let stats = PeerStats::from(&peer);
        assert_eq!(stats.encryption, None);
        assert!(
            serde_json::to_value(&stats)
                .unwrap()
                .get("encryption")
                .is_none()
        );

        for (encryption, json) in [
            (PeerEncryption::None, "none"),
            (PeerEncryption::Plaintext, "plaintext"),
            (PeerEncryption::Rc4, "rc4"),
        ] {
            peer.get_live_mut().unwrap().encryption = Some(encryption);
            let stats = PeerStats::from(&peer);
            assert_eq!(stats.encryption, Some(encryption));
            assert_eq!(serde_json::to_value(&stats).unwrap()["encryption"], json);
        }
        peer.destroy(&peers);
    }

    #[test]
    fn an_outgoing_peer_has_no_v2_claim_when_it_goes_live_either() {
        let peers = peers();
        let (sender, _receiver) = unbounded_channel();
        let addr: SocketAddr = "127.0.0.1:6882".parse().unwrap();
        assert_eq!(peers.add_if_not_seen(addr), Some(addr));
        peers
            .with_peer_mut(addr, "connecting", |peer| {
                peer.set_state(PeerState::Connecting(sender), &peers);
                peer.connecting_to_live(Id20::new([2; 20]), &peers, ConnectionKind::Tcp);
                let stats = PeerStats::from(&*peer);
                assert_eq!((stats.supports_v2, stats.protocol_v2), (None, None));
                assert_eq!(stats.encryption, None);
            })
            .unwrap();
    }
}
