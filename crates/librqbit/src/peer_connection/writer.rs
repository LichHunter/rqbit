use std::time::Duration;

use librqbit_core::lengths::{UploadRange, ValidPieceIndex};
use parking_lot::RwLock;
use peer_binary_protocol::{
    MAX_MSG_LEN, Message,
    extended::{ExtendedMessage, PeerExtendedMessageIds},
    serialize_piece_preamble,
};
use tokio::sync::{broadcast, mpsc};
use tracing::{debug, trace};

use super::{
    DEFAULT_KEEP_ALIVE_INTERVAL, PeerConnection, PeerConnectionHandler, UploadRequestToken,
    WriterRequest, write_message,
};
use crate::{Error, Result, type_aliases::BoxAsyncWrite};

pub(super) struct WriterArgs<'a> {
    pub fast_negotiated: bool,
    pub dht_port: Option<u16>,
    pub write_buf: Box<[u8; MAX_MSG_LEN]>,
    pub write: BoxAsyncWrite,
    pub outgoing_chan: mpsc::UnboundedReceiver<WriterRequest>,
    pub have_broadcast: broadcast::Receiver<ValidPieceIndex>,
    pub extended_handshake: &'a RwLock<PeerExtendedMessageIds>,
}

/// A request serialized into the write buffer.
struct SerializedRequest {
    len: usize,
    uploaded: Option<u32>,
}

pub(super) fn writer_extension_enabled(
    request: &WriterRequest,
    messages: PeerExtendedMessageIds,
) -> bool {
    return match request {
        WriterRequest::UtMetadata(_)
        | WriterRequest::Message(Message::Extended(ExtendedMessage::UtMetadata(_))) => messages
            .ut_metadata
            .is_some_and(|identifier| identifier != 0),
        WriterRequest::UtPex(_)
        | WriterRequest::UtPexWithCompletion(..)
        | WriterRequest::Message(Message::Extended(ExtendedMessage::UtPex(_))) => {
            messages.ut_pex.is_some_and(|identifier| identifier != 0)
        }
        WriterRequest::Message(Message::Extended(ExtendedMessage::LtDontHave(_))) => {
            return messages
                .lt_donthave
                .is_some_and(|identifier| identifier != 0);
        }
        WriterRequest::Message(Message::Extended(ExtendedMessage::UtHolepunch(_))) => {
            return messages
                .ut_holepunch
                .is_some_and(|identifier| identifier != 0);
        }
        _ => true,
    };
}

impl<H: PeerConnectionHandler> PeerConnection<H> {
    pub(super) async fn run_writer(&self, args: WriterArgs<'_>) -> Result<()> {
        let WriterArgs {
            fast_negotiated,
            dht_port,
            mut write_buf,
            mut write,
            mut outgoing_chan,
            mut have_broadcast,
            extended_handshake,
        } = args;
        let rwtimeout = self.read_write_timeout();
        let keep_alive_interval = self
            .options
            .keep_alive_interval
            .unwrap_or(DEFAULT_KEEP_ALIVE_INTERVAL);

        self.write_initial_messages(
            &mut write,
            &mut write_buf[..],
            fast_negotiated,
            dht_port,
            rwtimeout,
        )
        .await?;

        let mut broadcast_closed = false;
        // Absolute deadline for the next keep-alive. It moves only when we actually write
        // something, so frequent non-transmitted `have`s cannot postpone keep-alives.
        let mut next_keep_alive = tokio::time::Instant::now() + keep_alive_interval;

        loop {
            let req = self
                .next_request(
                    &mut outgoing_chan,
                    &mut have_broadcast,
                    &mut broadcast_closed,
                    next_keep_alive,
                )
                .await?;

            tokio::task::yield_now().await;

            let (req, pex_completion) = match req {
                WriterRequest::UtPexWithCompletion(message, completion) => {
                    (WriterRequest::UtPex(message), Some(completion))
                }
                request => (request, None),
            };
            let messages = *extended_handshake.read();
            if !writer_extension_enabled(&req, messages) {
                if let Some(completion) = pex_completion {
                    let _ = completion.send(false);
                }
                continue;
            }
            let (req, upload_token) = match req {
                WriterRequest::ReadChunkRequestCancellable(chunk, token) => {
                    if token.is_cancelled() {
                        continue;
                    }
                    (WriterRequest::ReadChunkRequest(chunk), Some(token))
                }
                request => (request, None),
            };

            trace!("about to send: {:?}", &req);
            let Some(serialized) = self
                .serialize_request(req, upload_token.as_ref(), messages, &mut write_buf[..])
                .await?
            else {
                continue;
            };

            if let Some(token) = &upload_token
                && (token.is_cancelled() || !token.try_finish())
            {
                continue;
            }
            write_message(
                &mut write,
                &write_buf[..serialized.len],
                "writing",
                rwtimeout,
            )
            .await?;

            next_keep_alive = tokio::time::Instant::now() + keep_alive_interval;

            if let Some(uploaded) = serialized.uploaded {
                self.handler.on_uploaded_bytes(uploaded)
            }
            if let Some(completion) = pex_completion {
                let _ = completion.send(true);
            }
        }
    }

    async fn write_initial_messages(
        &self,
        write: &mut BoxAsyncWrite,
        write_buf: &mut [u8],
        fast_negotiated: bool,
        dht_port: Option<u16>,
        rwtimeout: Duration,
    ) -> Result<()> {
        if !fast_negotiated && self.handler.should_send_bitfield() {
            self.write_availability(write, write_buf, rwtimeout, "writing bitfield")
                .await?;
            trace!("sent bitfield");
        }

        if let Some(port) = dht_port {
            let length = Message::Port(port).serialize(write_buf, &Default::default)?;
            write_message(write, &write_buf[..length], "writing DHT port", rwtimeout).await?;
        }

        if self.handler.send_initial_unchoke() {
            let len = Message::Unchoke.serialize(write_buf, &Default::default)?;
            write_message(write, &write_buf[..len], "writing", rwtimeout).await?;
            trace!("sent unchoke");
        }
        Ok(())
    }

    async fn next_request(
        &self,
        outgoing_chan: &mut mpsc::UnboundedReceiver<WriterRequest>,
        have_broadcast: &mut broadcast::Receiver<ValidPieceIndex>,
        broadcast_closed: &mut bool,
        next_keep_alive: tokio::time::Instant,
    ) -> Result<WriterRequest> {
        loop {
            tokio::select! {
                r = have_broadcast.recv(), if !*broadcast_closed => match r {
                    Ok(id) => {
                        if self.handler.should_transmit_have(id) {
                            return Ok(WriterRequest::Message(Message::Have(id.get())));
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        *broadcast_closed = true;
                        debug!("broadcast channel closed, will not poll it anymore");
                    }
                    _ => {}
                },
                r = outgoing_chan.recv() => {
                    return r.ok_or(Error::TorrentIsNotLive);
                },
                _ = tokio::time::sleep_until(next_keep_alive) => {
                    return Ok(WriterRequest::Message(Message::KeepAlive));
                }
            }
        }
    }

    /// Serializes `request` into `write_buf`. `None` if it is to be dropped instead of sent.
    async fn serialize_request(
        &self,
        request: WriterRequest,
        upload_token: Option<&UploadRequestToken>,
        messages: PeerExtendedMessageIds,
        write_buf: &mut [u8],
    ) -> Result<Option<SerializedRequest>> {
        let ext_msg_ids = &|| messages;
        let len = match request {
            WriterRequest::Message(msg) => msg.serialize(write_buf, ext_msg_ids)?,
            WriterRequest::UtMetadata(utm) => {
                Message::Extended(ExtendedMessage::UtMetadata(utm.as_borrowed()))
                    .serialize(write_buf, ext_msg_ids)?
            }
            WriterRequest::UtPex(ut_pex) => {
                Message::Extended(ExtendedMessage::UtPex(ut_pex.as_borrowed()))
                    .serialize(write_buf, ext_msg_ids)?
            }
            WriterRequest::Hashes(hashes) => {
                Message::Hashes(hashes.as_borrowed()).serialize(write_buf, ext_msg_ids)?
            }
            WriterRequest::ReadChunkRequest(chunk) => {
                return self.serialize_chunk(chunk, upload_token, write_buf).await;
            }
            WriterRequest::Disconnect(res) => {
                trace!("disconnect requested, closing writer");
                return Err(match res {
                    Ok(()) => Error::Disconnect,
                    Err(e) => Error::DisconnectWithSource(e),
                });
            }
            WriterRequest::ReadChunkRequestCancellable(..) => unreachable!(),
            WriterRequest::UtPexWithCompletion(..) => unreachable!(),
        };
        Ok(Some(SerializedRequest {
            len,
            uploaded: None,
        }))
    }

    async fn serialize_chunk(
        &self,
        chunk: UploadRange,
        upload_token: Option<&UploadRequestToken>,
        write_buf: &mut [u8],
    ) -> Result<Option<SerializedRequest>> {
        #[cfg(test)]
        let skip_reading_for_e2e_tests = self.inject_test_faults(write_buf).await?;
        #[cfg(not(test))]
        let skip_reading_for_e2e_tests = false;

        // this whole section is an optimization
        let preamble_len = serialize_piece_preamble(&chunk, &mut *write_buf);
        let full_len = preamble_len + chunk.size as usize;
        if !skip_reading_for_e2e_tests {
            let reading = self.spawner.block_in_place_with_semaphore(|| {
                self.handler
                    .read_chunk(&chunk, &mut write_buf[preamble_len..])
            });
            if let Some(token) = upload_token {
                tokio::select! {
                    biased;
                    _ = token.cancelled() => return Ok(None),
                    result = reading => result.map_err(Error::ReadChunk)?,
                }
            } else {
                reading.await.map_err(Error::ReadChunk)?;
            }
        }

        Ok(Some(SerializedRequest {
            len: full_len,
            uploaded: Some(chunk.size),
        }))
    }

    /// This is poor-mans fault injection for running e2e tests.
    /// Returns whether to skip reading the chunk (garbage is sent instead).
    #[cfg(test)]
    async fn inject_test_faults(&self, write_buf: &mut [u8]) -> Result<bool> {
        use crate::tests::test_util::TestPeerMetadata;
        use rand::Rng;
        use tracing::warn;

        let tpm = TestPeerMetadata::from_peer_id(self.peer_id);
        if rand::rng().random_bool(tpm.disconnect_probability()) {
            return Err(Error::TestDisconnect);
        }

        #[allow(clippy::cast_possible_truncation)]
        let sleep_ms = (rand::rng().random::<f64>() * (tpm.max_random_sleep_ms as f64)) as u64;
        if sleep_ms > 0 {
            tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
        }

        if rand::rng().random_bool(tpm.bad_data_probability()) {
            warn!(
                "will NOT actually read the data to simulate a malicious peer that sends garbage"
            );
            write_buf.fill(0);
            return Ok(true);
        }
        Ok(false)
    }
}
