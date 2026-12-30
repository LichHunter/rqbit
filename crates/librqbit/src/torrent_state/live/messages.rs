use std::{net::SocketAddr, sync::atomic::Ordering, time::Instant};

use anyhow::Context;
use buffers::{ByteBuf, ByteBufOwned};
use clone_to_owned::CloneToOwned;
use librqbit_core::lengths::ValidPieceIndex;
use peer_binary_protocol::{
    Message, Request,
    extended::{ExtendedMessage, ut_metadata::UtMetadata, ut_pex::UtPex},
};
use tracing::{debug, debug_span, trace, warn};

use crate::{peer_connection::WriterRequest, type_aliases::BF};

use super::{PeerHandler, make_piece_bitfield};

impl PeerHandler {
    pub(super) async fn handle_message(&self, message: Message<'_>) -> anyhow::Result<()> {
        let (fast, first) = self.check_message_order(&message)?;
        self.dispatch_message(message, fast).await?;
        if first && self.state.shared.options.super_seeding {
            self.send_superseed_first_have(fast)?;
        }
        Ok(())
    }

    /// Returns whether Fast is negotiated and whether this is the first message of the
    /// connection.
    fn check_message_order(&self, message: &Message<'_>) -> anyhow::Result<(bool, bool)> {
        let fast = self.lock_flow_control("fast negotiated").fast;
        let availability = matches!(
            message,
            Message::Bitfield(_) | Message::HaveAll | Message::HaveNone
        );
        // Keep-alives carry no information and may precede the availability
        // message, so they never count as the first message.
        let first = !matches!(message, Message::KeepAlive)
            && !self.first_message_received.swap(true, Ordering::Relaxed);
        if fast {
            anyhow::ensure!(
                availability == first,
                "Fast requires exactly one initial availability message"
            );
        } else {
            anyhow::ensure!(
                !matches!(
                    message,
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
                first || !matches!(message, Message::Bitfield(_)),
                "bitfield received after the first message"
            );
            if first && !availability {
                self.on_have_none()?;
            }
        }
        Ok((fast, first))
    }

    async fn dispatch_message(&self, message: Message<'_>, fast: bool) -> anyhow::Result<()> {
        match message {
            Message::Port(port) => self.on_port(port),
            Message::Request(request) => self
                .on_download_request(request)
                .context("on_download_request")?,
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
            Message::Cancel(request) => self.on_cancel(request, fast)?,
            Message::HaveAll => self.on_have_all()?,
            Message::HaveNone => self.on_have_none()?,
            Message::AllowedFast(piece) => self.on_allowed_fast(piece)?,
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
            ))) => self.on_metadata_request(metadata_piece_id)?,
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
            Message::Extended(ExtendedMessage::UtPex(pex)) => self.on_ut_pex(pex)?,
            message => {
                warn!(
                    id = self.state.shared.id,
                    info_hash = ?self.state.shared.info_hash,
                    "received unsupported message {:?}, ignoring", message
                );
            }
        };
        Ok(())
    }

    fn send_superseed_first_have(&self, fast: bool) -> anyhow::Result<()> {
        let has_piece = |address, piece| self.state.superseed_peer_has_piece(address, piece);
        let (piece, advertisements) = {
            let mut superseed = self.state.superseed.lock();
            match superseed.as_mut() {
                None => (None, Vec::new()),
                // Fast: the first message is the only availability message, and this is
                // where the connection is registered.
                Some(state) if fast => {
                    let piece = state.peer_connected_filtered(self.addr, has_piece);
                    (piece, state.initial_bitfield_filtered(self.addr, has_piece))
                }
                // Otherwise the connection was registered at the handshake, and its
                // bitfield may show pieces other peers still hold grants for.
                Some(state) => {
                    let advertisements = state.initial_bitfield_filtered(self.addr, has_piece);
                    (
                        state.initial_availability_filtered(self.addr, has_piece),
                        advertisements,
                    )
                }
            }
        };
        if let Some(piece) = piece {
            self.tx.send(WriterRequest::Message(Message::Have(piece)))?;
        }
        self.state.send_superseed_advertisements(advertisements);
        Ok(())
    }

    fn on_port(&self, port: u16) {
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

    fn on_cancel(&self, request: Request, fast: bool) -> anyhow::Result<()> {
        if fast {
            for rejected in self.pending_uploads.lock().cancel_fast(request) {
                self.tx
                    .send(WriterRequest::Message(Message::RejectRequest(rejected)))?;
            }
        } else {
            self.pending_uploads.lock().cancel(request);
        }
        Ok(())
    }

    fn on_have_all(&self) -> anyhow::Result<()> {
        let mut bitfield = make_piece_bitfield(&self.state.lengths);
        bitfield[..self.state.lengths.total_pieces() as usize].fill(true);
        self.on_bitfield(ByteBufOwned::from(bitfield.as_raw_slice().to_vec()))
    }

    fn on_have_none(&self) -> anyhow::Result<()> {
        let empty = vec![0; self.state.lengths.piece_bitfield_bytes()];
        self.on_bitfield(ByteBufOwned::from(empty))
    }

    fn on_allowed_fast(&self, piece: u32) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.state.lengths.validate_piece_index(piece).is_some(),
            "allowed-fast index out of range"
        );
        self.lock_flow_control("allowed fast")
            .allowed_fast
            .insert(piece);
        self.notify_request_slots_changed();
        self.state.new_pieces_notify.notify_waiters();
        Ok(())
    }

    fn on_ut_pex(&self, pex: UtPex<ByteBuf<'_>>) -> anyhow::Result<()> {
        if self.state.metadata.private {
            warn!(
                id = self.state.shared.id,
                info_hash = ?self.state.shared.info_hash,
                "received noncompliant PEX message from {}, ignoring",
                self.addr
            );
            return Ok(());
        }
        self.on_pex_message(pex)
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

    pub(super) fn release_piece_if_idle(&self, piece: ValidPieceIndex) {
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

    pub(super) fn on_bitfield(&self, bitfield: ByteBufOwned) -> anyhow::Result<()> {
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
}
