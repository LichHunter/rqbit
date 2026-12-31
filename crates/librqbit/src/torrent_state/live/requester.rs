use std::{net::SocketAddr, num::NonZeroU32, sync::Arc, time::Duration};

use std::collections::HashSet;

use librqbit_core::lengths::{ChunkInfo, ValidPieceIndex};
use peer_binary_protocol::extended::handshake::ExtendedHandshake;
use peer_binary_protocol::{Message, Request, extended::ExtendedMessage};
use tokio::sync::Notify;
use tracing::{debug, trace, warn};

use crate::{
    Error,
    peer_connection::WriterRequest,
    piece_tracker::{AcquireRequest, AcquireResult},
};

use super::{PeerHandler, TorrentStateLive, TorrentStateLocked};

/// What happened to one chunk of a piece the requester went through.
enum ChunkRequest {
    Sent,
    Skipped,
    PieceUnavailable,
    PeerGone,
}

impl PeerHandler {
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

    pub(super) async fn wait_for_bitfield(&self) {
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
    pub(super) async fn task_peer_interest(&self) -> crate::Result<()> {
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

    pub(super) async fn task_peer_chunk_requester(&self) -> crate::Result<()> {
        self.wait_for_bitfield().await;

        loop {
            self.state
                .update_peer_interest(self.addr)
                .map_err(Error::Anyhow)?;
            // If we have full torrent, we don't need to request more pieces.
            // However we might still need to seed them to the peer.
            if self.state.is_finished_and_no_active_streams() {
                if self.idle_while_finished().await? {
                    return Ok(());
                }
                continue;
            }

            aframe!(self.wait_for_request_slot()).await;

            // Acquire a piece using the strategy: try steal (10x) → reserve → steal (3x).
            let new_piece_notify = self.state.new_pieces_notify.notified();
            let Some(next) = self.acquire_next_piece()? else {
                Self::wait_for_new_pieces(new_piece_notify).await;
                continue;
            };

            for chunk in self.state.lengths.iter_chunk_infos(next) {
                match self.request_chunk(next, chunk).await? {
                    ChunkRequest::Sent | ChunkRequest::Skipped => {}
                    ChunkRequest::PieceUnavailable => break,
                    ChunkRequest::PeerGone => return Ok(()),
                }
            }
        }
    }

    /// Returns whether the requester is done and the peer should be disconnected.
    async fn idle_while_finished(&self) -> crate::Result<bool> {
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
            return Ok(true);
        }
        // TODO: wait for a notification of interest, e.g. update of selected files or new streams or change
        // in peer interest.
        tokio::time::sleep(Duration::from_secs(5)).await;
        Ok(false)
    }

    async fn wait_for_new_pieces(new_piece_notify: tokio::sync::futures::Notified<'_>) {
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
    }

    async fn request_chunk(
        &self,
        next: ValidPieceIndex,
        chunk: ChunkInfo,
    ) -> crate::Result<ChunkRequest> {
        // BEP 47: don't ask for bytes that are known zeros (padding files). The chunk
        // tracker already counts these chunks as received.
        if self
            .state
            .padding
            .is_padding_chunk(&self.state.lengths, &chunk)
        {
            return Ok(ChunkRequest::Skipped);
        }
        let request = Request {
            index: next.get(),
            begin: chunk.offset,
            length: chunk.size,
        };

        aframe!(self.wait_for_piece_request_slot(next)).await;
        if !self.piece_available(next) {
            self.release_piece_if_idle(next);
            return Ok(ChunkRequest::PieceUnavailable);
        }

        self.wait_for_download_ratelimits(request.length).await?;

        aframe!(self.wait_for_piece_request_slot(next)).await;
        if !self.piece_available(next) {
            self.release_piece_if_idle(next);
            return Ok(ChunkRequest::PieceUnavailable);
        }

        match self
            .state
            .peers
            .with_live_mut(self.addr, "add chunk request", |live| {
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
                    return Ok(ChunkRequest::PieceUnavailable);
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
                return Ok(ChunkRequest::Skipped);
            }
            // peer died
            None => return Ok(ChunkRequest::PeerGone),
        };

        if self
            .tx
            .send(WriterRequest::Message(Message::Request(request)))
            .is_err()
        {
            return Ok(ChunkRequest::PeerGone);
        }
        Ok(ChunkRequest::Sent)
    }

    async fn wait_for_download_ratelimits(&self, length: u32) -> crate::Result<()> {
        self.state.wait_for_download_ratelimits(length).await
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

    fn request_slots_changed(&self) -> Option<Arc<Notify>> {
        self.state
            .peers
            .with_live(self.addr, |live| live.request_slots_changed())
    }

    pub(super) fn notify_request_slots_changed(&self) {
        if let Some(notify) = self.request_slots_changed() {
            notify.notify_waiters();
        }
    }
}

impl TorrentStateLive {
    /// Waits until `length` more bytes may be downloaded, under the limits of the torrent and
    /// of the session. `length` is at most one chunk.
    pub(super) async fn wait_for_download_ratelimits(&self, length: u32) -> crate::Result<()> {
        self.ratelimits
            .prepare_for_download(NonZeroU32::new(length).unwrap())
            .await?;

        if let Some(session) = self.torrent().session.upgrade() {
            session
                .ratelimits
                .prepare_for_download(NonZeroU32::new(length).unwrap())
                .await?;
        }
        Ok(())
    }
}
