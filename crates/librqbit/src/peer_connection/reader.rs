use buffers::{ByteBuf, ByteBufOwned, ByteBufT};
use clone_to_owned::CloneToOwned;
use parking_lot::RwLock;
use peer_binary_protocol::{
    Message,
    extended::{ExtendedMessage, PeerExtendedMessageIds, handshake::ExtendedHandshake},
};
use tracing::trace;

use super::{DEFAULT_IDLE_TIMEOUT, PeerConnection, PeerConnectionHandler};
use crate::{
    Error, Result,
    read_buf::{ReadBuf, ReadTimeouts},
    type_aliases::BoxAsyncReadVectored,
};

pub(super) fn map_handshake_buffer<'buffer, Buffer: ByteBufT, Target: ByteBufT>(
    handshake: &'buffer ExtendedHandshake<Buffer>,
    convert: impl FnOnce(&'buffer Buffer) -> Target,
) -> ExtendedHandshake<Target> {
    return ExtendedHandshake {
        m: handshake.m,
        p: handshake.p,
        v: handshake.v.as_ref().map(convert),
        yourip: handshake.yourip,
        ipv6: handshake.ipv6,
        ipv4: handshake.ipv4,
        reqq: handshake.reqq,
        metadata_size: handshake.metadata_size,
        complete_ago: handshake.complete_ago,
        upload_only: handshake.upload_only,
    };
}

impl<H: PeerConnectionHandler> PeerConnection<H> {
    pub(super) async fn run_reader(
        &self,
        mut read_buf: ReadBuf,
        mut read: BoxAsyncReadVectored,
        extended_handshake: &RwLock<PeerExtendedMessageIds>,
    ) -> Result<()> {
        let read_timeouts = ReadTimeouts {
            short: self.read_write_timeout(),
            idle: self.options.idle_timeout.unwrap_or(DEFAULT_IDLE_TIMEOUT),
            expecting_data: || self.handler.expecting_data(),
        };
        let mut merged_handshake: ExtendedHandshake<ByteBufOwned> = Default::default();
        loop {
            let message = read_buf
                .read_message_with(&mut read, &read_timeouts)
                .await?;
            trace!("received: {:?}", &message);

            tokio::task::yield_now().await;

            self.handle_message(message, &mut merged_handshake, extended_handshake)
                .await?;
        }
    }

    async fn handle_message(
        &self,
        message: Message<'_>,
        merged_handshake: &mut ExtendedHandshake<ByteBufOwned>,
        extended_handshake: &RwLock<PeerExtendedMessageIds>,
    ) -> Result<()> {
        let Message::Extended(ExtendedMessage::Handshake(h)) = &message else {
            return self
                .handler
                .on_received_message(message)
                .await
                .map_err(Error::Anyhow);
        };
        let update = map_handshake_buffer(h, |buffer| buffer.clone_to_owned(None));
        merged_handshake.merge_from(&update);
        extended_handshake
            .write()
            .apply_update(h.peer_extended_messages());
        let merged = map_handshake_buffer(merged_handshake, |buffer| ByteBuf(buffer.as_ref()));
        self.handler
            .on_extended_handshake(&merged)
            .map_err(Error::Anyhow)?;
        Ok(())
    }
}
