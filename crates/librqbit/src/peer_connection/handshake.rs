use std::time::{Duration, Instant};

use futures::TryFutureExt;
use librqbit_core::{hash_id::Id20, lengths::ValidPieceIndex, peer_id::try_decode_peer_id};
use peer_binary_protocol::{Handshake, MAX_MSG_LEN};
use tokio::io::AsyncWriteExt;
use tracing::{Instrument, trace, trace_span};

use super::{ManagePeerArgs, PeerConnection, PeerConnectionHandler, WriterRequest, with_timeout};
use crate::{
    Error, Result,
    read_buf::ReadBuf,
    session::CheckedIncomingConnection,
    stream_connect::ConnectionKind,
    type_aliases::{BoxAsyncReadVectored, BoxAsyncWrite},
};

impl<H: PeerConnectionHandler> PeerConnection<H> {
    /// Whether `id` is the truncated v2 hash of the torrent.
    fn is_v2_id(&self, id: Id20) -> bool {
        return self
            .info_hashes
            .is_some_and(|hashes| hashes.v2_truncated() == Some(id));
    }

    /// An outgoing handshake with the v1 hash of a hybrid torrent offers to upgrade.
    pub(super) fn offers_upgrade(&self) -> bool {
        return self
            .info_hashes
            .is_some_and(|hashes| hashes.v1() == Some(self.info_hash) && hashes.v2().is_some());
    }

    /// The reply to an incoming handshake: the id to answer with, and whether the connection
    /// is a v2 one. `None` if the torrent does not have the id.
    pub(super) fn answer_incoming(&self, received: &Handshake) -> Option<(Id20, bool)> {
        let id = received.info_hash;
        if id != self.info_hash && !self.alias_info_hashes.contains(&id) {
            return None;
        }
        if self.is_v2_id(id) {
            return Some((id, true));
        }
        // The v1 hash with the v2 bit: the initiator offers an upgrade, if we can.
        if received.supports_v2()
            && let Some(hashes) = self.info_hashes
            && hashes.v1() == Some(id)
            && let Some(v2_id) = hashes.v2_truncated()
        {
            return Some((v2_id, true));
        }
        return Some((id, false));
    }

    /// Whether the reply to an outgoing handshake settles the connection, and if so, whether
    /// it is a v2 one. `None` if the reply has an id we did not offer.
    pub(super) fn accept_outgoing_reply(&self, reply: &Handshake) -> Option<bool> {
        if reply.info_hash == self.info_hash {
            return Some(self.is_v2_id(self.info_hash));
        }
        if self.offers_upgrade() && self.is_v2_id(reply.info_hash) {
            return Some(true);
        }
        return None;
    }

    // By the time this is called:
    // read_buf should start with valuable data. The handshake should be removed from it.
    pub async fn manage_peer_incoming(
        &self,
        outgoing_chan: tokio::sync::mpsc::UnboundedReceiver<WriterRequest>,
        mut incoming: CheckedIncomingConnection,
        have_broadcast: tokio::sync::broadcast::Receiver<ValidPieceIndex>,
    ) -> Result<()> {
        let rwtimeout = self.read_write_timeout();

        // BEP 52: the receiver answers with the same id the initiator used, if it is in its
        // list, or with the truncated v2 hash if the initiator offers to upgrade a hybrid.
        let (info_hash, protocol_v2) = self
            .answer_incoming(&incoming.handshake)
            .ok_or(Error::WrongInfoHash)?;

        if incoming.handshake.peer_id == self.peer_id {
            return Err(Error::ConnectingToOurselves);
        }

        trace!(
            "incoming connection: id={:?} encryption={:?}",
            try_decode_peer_id(incoming.handshake.peer_id),
            incoming.encryption
        );

        let mut write_buf = Box::new([0u8; MAX_MSG_LEN]);
        let dht_port = self.handler.dht_port().filter(|port| *port != 0);
        let handshake = Handshake::new(info_hash, self.peer_id)
            .with_fast(self.handler.fast_extension_enabled())
            .with_dht(dht_port.is_some());
        let hlen = handshake.serialize_unchecked_len(&mut *write_buf);
        with_timeout(
            "writing handshake",
            rwtimeout,
            incoming
                .writer
                .write_all(&write_buf[..hlen])
                .map_err(Error::WriteHandshake),
        )
        .await?;

        let handshake_supports_extended = incoming.handshake.supports_extended();
        let fast_negotiated = handshake.supports_fast() && incoming.handshake.supports_fast();
        let dht_port = dht_port.filter(|_| incoming.handshake.supports_dht());

        self.handler.on_protocol_negotiated(protocol_v2);
        self.handler
            .on_handshake(incoming.handshake, incoming.kind)
            .map_err(Error::Anyhow)?;
        self.handler.on_dht_negotiated(dht_port.is_some());

        self.manage_peer(ManagePeerArgs {
            handshake_supports_extended,
            fast_negotiated,
            dht_port,
            read_buf: incoming.read_buf,
            write_buf,
            read: incoming.reader,
            write: incoming.writer,
            outgoing_chan,
            have_broadcast,
        })
        .await
    }

    pub async fn manage_peer_outgoing(
        &self,
        outgoing_chan: tokio::sync::mpsc::UnboundedReceiver<WriterRequest>,
        have_broadcast: tokio::sync::broadcast::Receiver<ValidPieceIndex>,
    ) -> Result<()> {
        let connect_timeout = self
            .options
            .connect_timeout
            .unwrap_or_else(|| Duration::from_secs(10));

        let now = Instant::now();
        let (ckind, read, write) = with_timeout("connecting", connect_timeout, async {
            if self.utp_only {
                return self.connector.connect_utp(self.addr).await;
            }
            return self.connector.connect(self.addr).await;
        })
        .await?;

        self.outgoing_handshake_and_manage(now, ckind, read, write, outgoing_chan, have_broadcast)
            .instrument(trace_span!("", kind=%ckind))
            .await
    }

    async fn outgoing_handshake_and_manage(
        &self,
        connect_started: Instant,
        ckind: ConnectionKind,
        mut read: BoxAsyncReadVectored,
        mut write: BoxAsyncWrite,
        outgoing_chan: tokio::sync::mpsc::UnboundedReceiver<WriterRequest>,
        have_broadcast: tokio::sync::broadcast::Receiver<ValidPieceIndex>,
    ) -> Result<()> {
        self.handler.on_connected(connect_started.elapsed());
        let rwtimeout = self.read_write_timeout();

        let mut write_buf = Box::new([0u8; MAX_MSG_LEN]);
        let dht_port = self.handler.dht_port().filter(|port| *port != 0);
        let handshake = Handshake::new(self.info_hash, self.peer_id)
            .with_fast(self.handler.fast_extension_enabled())
            .with_dht(dht_port.is_some())
            .with_v2(self.offers_upgrade());
        let hsz = handshake.serialize_unchecked_len(&mut *write_buf);
        with_timeout(
            "writing",
            rwtimeout,
            write
                .write_all(&write_buf[..hsz])
                .map_err(Error::WriteHandshake),
        )
        .await?;

        let mut read_buf = ReadBuf::new();
        let h = read_buf.read_handshake(&mut read, rwtimeout).await?;
        let handshake_supports_extended = h.supports_extended();
        let fast_negotiated = handshake.supports_fast() && h.supports_fast();
        let dht_port = dht_port.filter(|_| h.supports_dht());
        trace!(
            peer_id=?h.peer_id,
            decoded_id=?try_decode_peer_id(h.peer_id),
            "connected",
        );
        let protocol_v2 = self.accept_outgoing_reply(&h).ok_or(Error::WrongInfoHash)?;

        if h.peer_id == self.peer_id {
            return Err(Error::ConnectingToOurselves);
        }

        self.handler.on_protocol_negotiated(protocol_v2);
        self.handler.on_handshake(h, ckind).map_err(Error::Anyhow)?;
        self.handler.on_dht_negotiated(dht_port.is_some());

        self.manage_peer(ManagePeerArgs {
            handshake_supports_extended,
            fast_negotiated,
            dht_port,
            read_buf,
            write_buf,
            read,
            write,
            outgoing_chan,
            have_broadcast,
        })
        .await
    }
}
