use anyhow::Context;
use librqbit_core::{constants::CHUNK_SIZE, lengths::UploadRangeError};
use peer_binary_protocol::{
    Message, Request,
    extended::ut_metadata::{UtMetadata, UtMetadataData},
};
use tracing::debug;

use crate::peer_connection::{UploadRequestToken, WriterRequest};

use super::PeerHandler;

impl PeerHandler {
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

    pub(super) fn on_download_request(&self, request: Request) -> anyhow::Result<()> {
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

    pub(super) fn on_metadata_request(&self, metadata_piece_id: u32) -> anyhow::Result<()> {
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
                .with_context(|| format!("error sending metadata piece {metadata_piece_id}"))?;
        }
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
