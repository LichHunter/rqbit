#![allow(clippy::needless_return)]

mod dial;
mod handler;
mod handshake;
mod options;
mod reader;
#[cfg(test)]
mod tests;
mod writer;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use buffers::ByteBuf;
use futures::TryFutureExt;
use librqbit_core::{hash_id::Id20, info_hash::InfoHashes, lengths::ValidPieceIndex};
use parking_lot::RwLock;
use peer_binary_protocol::{
    MAX_MSG_LEN, Message,
    extended::{ExtendedMessage, PeerExtendedMessageIds, handshake::ExtendedHandshake},
};
use tokio::io::AsyncWriteExt;
use tracing::trace;

use crate::{
    Error, Result,
    read_buf::ReadBuf,
    spawn_utils::BlockingSpawner,
    stream_connect::StreamConnector,
    type_aliases::{BoxAsyncReadVectored, BoxAsyncWrite},
};
use writer::WriterArgs;

pub use handler::{PeerConnectionHandler, UploadRequestToken, WriterRequest};
pub(crate) use options::with_timeout;
pub use options::{
    DEFAULT_IDLE_TIMEOUT, DEFAULT_KEEP_ALIVE_INTERVAL, DEFAULT_READ_WRITE_TIMEOUT,
    PeerConnectionOptions,
};

pub(crate) struct PeerConnection<H> {
    handler: H,
    addr: SocketAddr,
    /// The id we handshake with when dialing out, and the one an outgoing handshake must be
    /// answered with.
    info_hash: Id20,
    /// The other ids an incoming handshake may use (BEP 52: the truncated v2 hash of a hybrid).
    /// It is answered with the id the peer used.
    alias_info_hashes: Vec<Id20>,
    /// The identity of the torrent, if known (BEP 52 handshakes need it): which id is the v2
    /// one, and whether the torrent is a hybrid that can upgrade connections.
    info_hashes: Option<InfoHashes>,
    peer_id: Id20,
    options: PeerConnectionOptions,
    spawner: BlockingSpawner,
    connector: Arc<StreamConnector>,
    utp_only: bool,
}

struct ManagePeerArgs {
    handshake_supports_extended: bool,
    fast_negotiated: bool,
    dht_port: Option<u16>,
    read_buf: ReadBuf,
    write_buf: Box<[u8; MAX_MSG_LEN]>,
    read: BoxAsyncReadVectored,
    write: BoxAsyncWrite,
    outgoing_chan: tokio::sync::mpsc::UnboundedReceiver<WriterRequest>,
    have_broadcast: tokio::sync::broadcast::Receiver<ValidPieceIndex>,
}

async fn write_message(
    write: &mut BoxAsyncWrite,
    bytes: &[u8],
    name: &'static str,
    rwtimeout: Duration,
) -> Result<()> {
    with_timeout(
        name,
        rwtimeout,
        write.write_all(bytes).map_err(Error::Write),
    )
    .await
}

fn trace_finished(side: &str, result: &Result<()>) {
    if let Err(e) = result {
        trace!("{side} finished with error: {e:#}");
    } else {
        trace!("{side} finished without error");
    }
}

impl<H: PeerConnectionHandler> PeerConnection<H> {
    pub fn new(
        addr: SocketAddr,
        info_hash: Id20,
        peer_id: Id20,
        handler: H,
        options: Option<PeerConnectionOptions>,
        spawner: BlockingSpawner,
        connector: Arc<StreamConnector>,
    ) -> Self {
        PeerConnection {
            handler,
            addr,
            info_hash,
            alias_info_hashes: Vec::new(),
            info_hashes: None,
            peer_id,
            spawner,
            options: options.unwrap_or_default(),
            connector,
            utp_only: false,
        }
    }

    /// Handshake as the torrent `info_hashes` (BEP 52).
    ///
    /// - Incoming: any of its protocol ids is accepted, and answered with the id the peer used.
    ///   A peer that sent the v1 hash with the v2 bit of a hybrid is answered with the
    ///   truncated v2 hash (the upgrade).
    /// - Outgoing: a hybrid dialled with its v1 hash offers the upgrade (v2 bit), and accepts
    ///   either of its ids in the reply.
    ///
    /// The connection is `protocol_v2` when it settles on the truncated v2 hash.
    pub fn with_info_hashes(mut self, info_hashes: InfoHashes) -> Self {
        self.alias_info_hashes = info_hashes
            .protocol_ids()
            .into_iter()
            .filter(|id| *id != self.info_hash)
            .collect();
        self.info_hashes = Some(info_hashes);
        return self;
    }

    /// Dial over uTP only (BEP 55 holepunch).
    pub fn with_utp_only(mut self, utp_only: bool) -> Self {
        self.utp_only = utp_only;
        return self;
    }

    fn read_write_timeout(&self) -> Duration {
        return self
            .options
            .read_write_timeout
            .unwrap_or(DEFAULT_READ_WRITE_TIMEOUT);
    }

    async fn write_availability(
        &self,
        write: &mut BoxAsyncWrite,
        write_buf: &mut [u8],
        rwtimeout: Duration,
        name: &'static str,
    ) -> Result<()> {
        let length = self
            .handler
            .serialize_bitfield_message_to_buf(write_buf)
            .map_err(Error::Anyhow)?;
        write_message(write, &write_buf[..length], name, rwtimeout).await
    }

    async fn write_extended_handshake(
        &self,
        write: &mut BoxAsyncWrite,
        write_buf: &mut [u8],
        rwtimeout: Duration,
    ) -> Result<()> {
        let mut my_extended = ExtendedHandshake::new();
        my_extended.v = Some(ByteBuf(self.handler.client_name_and_version().as_bytes()));
        my_extended.yourip = Some(self.addr.ip().into());
        self.handler
            .update_my_extended_handshake(&mut my_extended)
            .map_err(Error::Anyhow)?;
        let my_extended = Message::Extended(ExtendedMessage::Handshake(my_extended));
        trace!("sending extended handshake: {:?}", &my_extended);
        let esz = my_extended.serialize(write_buf, &Default::default)?;
        write_message(
            write,
            &write_buf[..esz],
            "writing extended handshake",
            rwtimeout,
        )
        .await
    }

    async fn manage_peer(&self, args: ManagePeerArgs) -> Result<()> {
        let ManagePeerArgs {
            handshake_supports_extended,
            fast_negotiated,
            dht_port,
            read_buf,
            mut write_buf,
            read,
            mut write,
            outgoing_chan,
            have_broadcast,
        } = args;

        let rwtimeout = self.read_write_timeout();
        let extended_handshake: RwLock<PeerExtendedMessageIds> = RwLock::new(Default::default());

        if fast_negotiated {
            self.write_availability(
                &mut write,
                &mut write_buf[..],
                rwtimeout,
                "writing initial availability",
            )
            .await?;
        }

        if handshake_supports_extended {
            self.write_extended_handshake(&mut write, &mut write_buf[..], rwtimeout)
                .await?;
        }

        let writer = self.run_writer(WriterArgs {
            fast_negotiated,
            dht_port,
            write_buf,
            write,
            outgoing_chan,
            have_broadcast,
            extended_handshake: &extended_handshake,
        });
        let reader = self.run_reader(read_buf, read, &extended_handshake);

        tokio::select! {
            r = reader => {
                trace_finished("reader", &r);
                r
            }
            r = writer => {
                trace_finished("writer", &r);
                r
            }
        }
    }
}
