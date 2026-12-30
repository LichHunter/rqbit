use std::{
    net::SocketAddr,
    num::NonZeroU32,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use librqbit_core::{hash_id::Id20, peer_priority::canonical_priority};
use parking_lot::Mutex;
use tokio::sync::mpsc::unbounded_channel;
use tracing::{Instrument, debug, debug_span};

use crate::{
    Error,
    peer_connection::{PeerConnection, WriterRequest},
    session::CheckedIncomingConnection,
    stream_connect::ConnectionKind,
    torrent_state::{peer::Peer, utils::atomic_inc},
    type_aliases::{PeerHandle, SwarmPeer},
};

use super::{
    AddIncomingPeerResult, PeerHandler, PendingPeer, TorrentStateLive, UploadRequest,
    flow_control::PeerFlowControl,
    holepunch, peer,
    peer::stats::atomic::PeerCountersAtomic as AtomicPeerCounters,
    peer::{PeerRx, PeerState, PeerTx},
    peer_admission,
};
use peer_binary_protocol::Handshake;

impl TorrentStateLive {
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

    pub(super) async fn task_upload_scheduler(
        self: Arc<Self>,
        mut rx: tokio::sync::mpsc::UnboundedReceiver<UploadRequest>,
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

    pub(super) async fn task_peer_adder(self: Arc<Self>) -> crate::Result<()> {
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

    pub(super) fn canonical_peer_priority(&self, remote: SocketAddr) -> Option<u32> {
        // BEP 40: our side is the address the remote sees us as, which is not
        // the (possibly unspecified or private) bound address.
        let session = self.shared.session.upgrade()?;
        let port = session.listen_addr()?.port();
        let ip = session.local_address_seen_by(remote.ip())?;
        return canonical_priority(SocketAddr::new(ip, port), remote);
    }

    pub(super) fn discard_pending_peer(&self, candidate: PendingPeer) {
        if let PendingPeer::Outgoing(address) = candidate {
            self.peers
                .with_peer_mut(address, "discard pending peer", |peer| {
                    if matches!(peer.get_state(), PeerState::Queued) {
                        peer.set_state(PeerState::NotNeeded, &self.peers);
                    }
                });
        }
    }

    pub(super) fn queue_outgoing_peer(&self, address: SocketAddr) -> bool {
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

    pub(super) fn set_peer_live(
        &self,
        handle: PeerHandle,
        h: Handshake,
        connection_kind: ConnectionKind,
    ) {
        self.peers.with_peer_mut(handle, "set_peer_live", |p| {
            p.connecting_to_live(h.peer_id, &self.peers, connection_kind);
        });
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

    pub(super) fn private_peer_allowed(&self, addr: SocketAddr) -> bool {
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
}
