use std::{collections::HashSet, net::SocketAddr, sync::atomic::Ordering, time::Duration};

use buffers::ByteBuf;
use librqbit_core::{lengths::UploadRange, spawn_utils::spawn_with_cancel};
use peer_binary_protocol::{Handshake, Message, extended::handshake::ExtendedHandshake};
use tracing::{debug, debug_span, trace};

use crate::{
    peer_connection::{PeerConnectionHandler, WriterRequest},
    stream_connect::ConnectionKind,
};

use super::{PeerHandler, choker, flow_control::DEFAULT_PEER_REQUEST_WINDOW};
use librqbit_core::lengths::ValidPieceIndex;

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

    async fn on_received_message(&self, message: Message<'_>) -> anyhow::Result<()> {
        self.handle_message(message).await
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

    fn on_encryption_negotiated(&self, encryption: crate::PeerEncryption) {
        self.lock_flow_control("encryption").encryption = encryption;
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
        let (protocol_v2, encryption) = {
            let mut flow = self.lock_flow_control("handshake capabilities");
            flow.fast = fast;
            flow.supports_extended = handshake.supports_extended();
            flow.negotiate_dht(false);
            flow.last_upload_only = Some(upload_only);
            (flow.protocol_v2, flow.encryption)
        };
        let remote_id = handshake.peer_id;
        self.state.set_peer_live(self.addr, handshake, ckind);
        // A second connection to the same peer, opened the other way round, is dropped on
        // one side or the other: the one opened by the greater peer ID survives.
        if !self
            .state
            .resolve_duplicate_connection(self.addr, self.incoming, remote_id)
        {
            let _ = self.tx.send(WriterRequest::Disconnect(Ok(())));
            return Ok(());
        }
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
                live.supports_v2 = Some(peer_v2_bit);
                live.protocol_v2 = Some(protocol_v2);
                live.encryption = Some(encryption);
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
