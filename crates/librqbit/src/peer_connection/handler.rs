use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use buffers::{ByteBuf, ByteBufOwned};
use librqbit_core::lengths::{UploadRange, ValidPieceIndex};
use peer_binary_protocol::{
    Handshake, Hashes, Message,
    extended::{handshake::ExtendedHandshake, ut_metadata::UtMetadata, ut_pex::UtPex},
};
use tokio_util::sync::CancellationToken;

use crate::{peer_encryption::PeerEncryption, stream_connect::ConnectionKind};

pub trait PeerConnectionHandler {
    fn dht_port(&self) -> Option<u16> {
        return None;
    }
    fn fast_extension_enabled(&self) -> bool {
        return false;
    }
    /// Whether to send `unchoke` right after the handshake and the initial availability.
    /// Handlers that manage choking themselves return false and unchoke peers later.
    fn send_initial_unchoke(&self) -> bool {
        return true;
    }
    /// The transport is connected (TCP, uTP or SOCKS), before any handshake. Called once per
    /// dialed peer: when the first connection succeeds, even if a second one is made afterwards
    /// to retry without (or with) encryption.
    fn on_connected(&self, _connection_time: Duration) {}
    /// How a dialed connection is protected: called once, with the peer's handshake accepted and
    /// right before [`Self::on_protocol_negotiated`]. `PeerEncryption::None` is a plain
    /// connection (policy `Disabled`, or the fallback after a failed MSE attempt). Only
    /// `manage_peer_outgoing` calls it; what an incoming connection has is known to whoever
    /// accepted it.
    fn on_encryption_negotiated(&self, _encryption: PeerEncryption) {}
    /// Whether we are currently waiting for the peer to send us data (e.g. we have
    /// outstanding requests to it). While true, a silent peer is dropped after
    /// `read_write_timeout`; otherwise it may stay idle up to `idle_timeout`, as it is only
    /// obliged to send keep-alives every couple of minutes (BEP 3).
    fn expecting_data(&self) -> bool;
    fn should_send_bitfield(&self) -> bool;
    fn serialize_bitfield_message_to_buf(&self, buf: &mut [u8]) -> anyhow::Result<usize>;
    /// BEP 52: whether the connection is a v2 one, i.e. the info hash it settled on in the
    /// handshake is the torrent's truncated v2 hash (whether it was sent directly or reached
    /// by an upgrade). Called right before [`Self::on_handshake`].
    fn on_protocol_negotiated(&self, _protocol_v2: bool) {}
    fn on_handshake(&self, handshake: Handshake, ckind: ConnectionKind) -> anyhow::Result<()>;
    fn on_dht_negotiated(&self, _enabled: bool) {}
    fn on_extended_handshake(
        &self,
        extended_handshake: &ExtendedHandshake<ByteBuf>,
    ) -> anyhow::Result<()>;
    async fn on_received_message(&self, msg: Message<'_>) -> anyhow::Result<()>;
    fn should_transmit_have(&self, id: ValidPieceIndex) -> bool;
    fn on_uploaded_bytes(&self, bytes: u32);
    fn read_chunk(&self, chunk: &UploadRange, buf: &mut [u8]) -> anyhow::Result<()>;
    fn update_my_extended_handshake(
        &self,
        _handshake: &mut ExtendedHandshake<ByteBuf>,
    ) -> anyhow::Result<()> {
        Ok(())
    }
    fn client_name_and_version(&self) -> &str {
        crate::client_name_and_version()
    }
}

#[derive(Debug)]
pub enum WriterRequest {
    Message(Message<'static>),
    UtMetadata(UtMetadata<ByteBufOwned>),
    UtPex(UtPex<ByteBufOwned>),
    UtPexWithCompletion(UtPex<ByteBufOwned>, tokio::sync::oneshot::Sender<bool>),
    ReadChunkRequest(UploadRange),
    ReadChunkRequestCancellable(UploadRange, UploadRequestToken),
    /// BEP 52: the answer to a hash request, with the hashes it carries.
    Hashes(Hashes<ByteBufOwned>),
    Disconnect(anyhow::Result<()>),
}

#[derive(Clone, Debug)]
pub struct UploadRequestToken {
    cancellation: CancellationToken,
    finished: Arc<AtomicBool>,
}

impl UploadRequestToken {
    pub(crate) fn new(connection: &CancellationToken) -> Self {
        return Self {
            cancellation: connection.child_token(),
            finished: Arc::new(AtomicBool::new(false)),
        };
    }

    pub(crate) fn cancel(&self) {
        self.cancellation.cancel();
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        return self.cancellation.is_cancelled();
    }

    pub(crate) async fn cancelled(&self) {
        self.cancellation.cancelled().await;
    }

    #[cfg(test)]
    pub(crate) fn finish(&self) {
        self.finished.store(true, Ordering::Relaxed);
    }

    pub(crate) fn try_finish(&self) -> bool {
        return self
            .finished
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
    }

    pub(crate) fn is_finished(&self) -> bool {
        return self.finished.load(Ordering::Relaxed) || self.is_cancelled();
    }
}
