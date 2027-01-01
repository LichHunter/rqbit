//! Dialing a peer: the connection, the encryption (MSE) attempt and the plain one, and the
//! handshake of the BitTorrent protocol on whichever of them works.
//!
//! What is tried, in which order, follows [`mse::EncryptionOptions`]:
//!
//! | policy     | first                    | then, if the first failed before the peer spoke |
//! |------------|--------------------------|-------------------------------------------------|
//! | `Disabled` | plain                    | nothing                                         |
//! | `Required` | MSE                      | nothing (an error, and no plain byte was sent)  |
//! | `Enabled`  | `outgoing_first` (MSE)   | the other one, on a new connection              |
//!
//! All of it happens inside `manage_peer_outgoing`: what reaches the caller is the outcome of the
//! last attempt, and [`PeerConnectionHandler::on_connected`] was called once, for the first
//! connection that was made, whatever the number of attempts.
//!
//! An attempt that fails is not continued on the same stream: the peer saw bytes that mean
//! something else to it (a key exchange where it expects a handshake, or the other way round), so
//! the stream is closed and the next attempt connects again.

use std::time::Instant;

use futures::TryFutureExt;
use librqbit_core::{lengths::ValidPieceIndex, peer_id::try_decode_peer_id};
use peer_binary_protocol::{Handshake, MAX_MSG_LEN};
use tokio::io::AsyncWriteExt;
use tracing::{Instrument, debug, trace, trace_span};

use super::{ManagePeerArgs, PeerConnection, PeerConnectionHandler, WriterRequest, with_timeout};
use crate::{
    Error, Result,
    peer_encryption::{self, PeerEncryption},
    read_buf::ReadBuf,
    stream_connect::ConnectionKind,
    type_aliases::{BoxAsyncReadVectored, BoxAsyncWrite},
};

/// How one attempt protects the connection it makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attempt {
    Plain,
    Mse,
}

/// The attempts `options` asks for: the first, and the one to try when the first fails.
fn attempts(options: &mse::EncryptionOptions) -> (Attempt, Option<Attempt>) {
    use mse::{EncryptionPolicy as Policy, OutgoingFirst as First};
    match (options.policy, options.outgoing_first) {
        (Policy::Disabled, _) => (Attempt::Plain, None),
        (Policy::Required, _) => (Attempt::Mse, None),
        (Policy::Enabled, First::Mse) => (Attempt::Mse, Some(Attempt::Plain)),
        (Policy::Enabled, First::Plain) => (Attempt::Plain, Some(Attempt::Mse)),
    }
}

/// What is known about the dial while its attempts go on.
struct Dial {
    started: Instant,
    /// `on_connected` was called.
    reported_connected: bool,
}

/// An attempt that did not get to a peer's BitTorrent handshake.
struct Failure {
    error: Error,
    /// The other kind of connection may work: the peer has not answered, or not in a way that
    /// says it speaks what was tried. False for a connection that could not be made (the same
    /// address would not accept the other kind either), and for a peer that answered.
    retryable: bool,
    /// The failure is the MSE handshake's (it is counted).
    mse: bool,
}

impl Failure {
    fn final_error(error: Error) -> Self {
        Self {
            error,
            retryable: false,
            mse: false,
        }
    }

    fn before_handshake(error: Error) -> Self {
        Self {
            error,
            retryable: true,
            mse: false,
        }
    }

    fn mse(error: mse::MseError) -> Self {
        Self {
            error: Error::MseHandshake(error),
            retryable: true,
            mse: true,
        }
    }
}

/// Our handshake, serialized.
struct Outgoing {
    write_buf: Box<[u8; MAX_MSG_LEN]>,
    len: usize,
    handshake: Handshake,
    dht_port: Option<u16>,
}

/// A dialed connection, with the handshake of the peer.
struct Dialed {
    kind: ConnectionKind,
    encryption: PeerEncryption,
    read: BoxAsyncReadVectored,
    write: BoxAsyncWrite,
    read_buf: ReadBuf,
    ours: Outgoing,
    theirs: Handshake,
}

impl<H: PeerConnectionHandler> PeerConnection<H> {
    /// Connect to the peer, shake hands, and run the connection until it ends.
    ///
    /// The connection is protected as the `encryption` option says (see the module docs). The
    /// handler is told about it once (`on_encryption_negotiated`) when the peer's handshake is
    /// accepted.
    pub async fn manage_peer_outgoing(
        &self,
        outgoing_chan: tokio::sync::mpsc::UnboundedReceiver<WriterRequest>,
        have_broadcast: tokio::sync::broadcast::Receiver<ValidPieceIndex>,
    ) -> Result<()> {
        let dialed = self.dial().await?;
        let span = trace_span!("", kind=%dialed.kind);
        self.manage_dialed(dialed, outgoing_chan, have_broadcast)
            .instrument(span)
            .await
    }

    /// Make a connection with a handshake from the peer: the attempts of the policy, in order.
    async fn dial(&self) -> Result<Dialed> {
        let options = self.options.encryption.unwrap_or_default();
        let (first, second) = attempts(&options);
        let mut dial = Dial {
            started: Instant::now(),
            reported_connected: false,
        };

        let mut result = self.attempt(first, &options, &mut dial).await;
        let mut mse_failed = false;
        if let Err(failure) = &result
            && let Some(second) = second
            && failure.retryable
        {
            mse_failed = failure.mse;
            debug!(
                error = %failure.error,
                ?first,
                ?second,
                "the first attempt failed, connecting again",
            );
            result = self.attempt(second, &options, &mut dial).await;
        }

        let stats = &self.connector.stats().mse;
        match &result {
            Ok(_) if mse_failed => stats.fallbacks(1),
            Err(failure) if mse_failed || failure.mse => stats.outgoing_failed(1),
            _ => {}
        }
        result.map_err(|failure| failure.error)
    }

    /// One connection, and its handshake.
    async fn attempt(
        &self,
        attempt: Attempt,
        options: &mse::EncryptionOptions,
        dial: &mut Dial,
    ) -> std::result::Result<Dialed, Failure> {
        let (kind, read, write) = self.connect_transport(dial).await?;
        let span = trace_span!("", kind=%kind);
        let handshake = async {
            match attempt {
                Attempt::Plain => self.handshake_plain(kind, read, write).await,
                Attempt::Mse => self.handshake_mse(kind, read, write, options).await,
            }
        };
        handshake.instrument(span).await
    }

    async fn connect_transport(
        &self,
        dial: &mut Dial,
    ) -> std::result::Result<(ConnectionKind, BoxAsyncReadVectored, BoxAsyncWrite), Failure> {
        let connect_timeout = self
            .options
            .connect_timeout
            .unwrap_or_else(|| std::time::Duration::from_secs(10));
        let connected = with_timeout("connecting", connect_timeout, async {
            if self.utp_only {
                return self.connector.connect_utp(self.addr).await;
            }
            return self.connector.connect(self.addr).await;
        })
        .await
        .map_err(Failure::final_error)?;
        if !dial.reported_connected {
            dial.reported_connected = true;
            self.handler.on_connected(dial.started.elapsed());
        }
        Ok(connected)
    }

    fn our_handshake(&self) -> Outgoing {
        let mut write_buf = Box::new([0u8; MAX_MSG_LEN]);
        let dht_port = self.handler.dht_port().filter(|port| *port != 0);
        let handshake = Handshake::new(self.info_hash, self.peer_id)
            .with_fast(self.handler.fast_extension_enabled())
            .with_dht(dht_port.is_some())
            .with_v2(self.offers_upgrade());
        let len = handshake.serialize_unchecked_len(&mut *write_buf);
        Outgoing {
            write_buf,
            len,
            handshake,
            dht_port,
        }
    }

    /// The plain BitTorrent handshake: ours, then theirs.
    async fn handshake_plain(
        &self,
        kind: ConnectionKind,
        mut read: BoxAsyncReadVectored,
        mut write: BoxAsyncWrite,
    ) -> std::result::Result<Dialed, Failure> {
        let rwtimeout = self.read_write_timeout();
        let ours = self.our_handshake();
        with_timeout(
            "writing",
            rwtimeout,
            write
                .write_all(&ours.write_buf[..ours.len])
                .map_err(Error::WriteHandshake),
        )
        .await
        .map_err(Failure::before_handshake)?;

        let mut read_buf = ReadBuf::new();
        let theirs = read_buf
            .read_handshake(&mut read, rwtimeout)
            .await
            .map_err(Failure::before_handshake)?;
        Ok(Dialed {
            kind,
            encryption: PeerEncryption::None,
            read,
            write,
            read_buf,
            ours,
            theirs,
        })
    }

    /// The MSE handshake, with our BitTorrent handshake as its initial payload (it costs no round
    /// trip, and nothing else is ever written in the clear), then the peer's BitTorrent
    /// handshake, read from the decrypted stream.
    ///
    /// The torrent the MSE handshake names is the id the plain handshake carries: the one we
    /// dial the peer with (for a hybrid torrent dialed with its v1 hash, that is the v1 hash,
    /// and the upgrade is offered by the bit in the initial payload).
    async fn handshake_mse(
        &self,
        kind: ConnectionKind,
        mut read: BoxAsyncReadVectored,
        mut write: BoxAsyncWrite,
        options: &mse::EncryptionOptions,
    ) -> std::result::Result<Dialed, Failure> {
        let ours = self.our_handshake();
        let established = mse::handshake::initiate(
            &mut read,
            &mut write,
            &self.info_hash.0,
            &ours.write_buf[..ours.len],
            options,
        )
        .await
        .map_err(Failure::mse)?;
        self.connector.stats().mse.outgoing(1);
        let encrypted = peer_encryption::apply(established, read, write);

        // The peer answered the key exchange: whatever goes wrong from here is not a reason to
        // connect again without encryption.
        let (mut read, write) = (encrypted.reader, encrypted.writer);
        let mut read_buf = ReadBuf::new();
        let theirs = read_buf
            .read_handshake(&mut read, self.read_write_timeout())
            .await
            .map_err(Failure::final_error)?;
        Ok(Dialed {
            kind,
            encryption: encrypted.encryption,
            read,
            write,
            read_buf,
            ours,
            theirs,
        })
    }

    async fn manage_dialed(
        &self,
        dialed: Dialed,
        outgoing_chan: tokio::sync::mpsc::UnboundedReceiver<WriterRequest>,
        have_broadcast: tokio::sync::broadcast::Receiver<ValidPieceIndex>,
    ) -> Result<()> {
        let Dialed {
            kind,
            encryption,
            read,
            write,
            read_buf,
            ours:
                Outgoing {
                    write_buf,
                    handshake,
                    dht_port,
                    ..
                },
            theirs: h,
        } = dialed;

        let handshake_supports_extended = h.supports_extended();
        let fast_negotiated = handshake.supports_fast() && h.supports_fast();
        let dht_port = dht_port.filter(|_| h.supports_dht());
        trace!(
            peer_id=?h.peer_id,
            decoded_id=?try_decode_peer_id(h.peer_id),
            ?encryption,
            dialed_with=?self.info_hash,
            answered_with=?h.info_hash,
            "connected",
        );
        let protocol_v2 = self.accept_outgoing_reply(&h).ok_or(Error::WrongInfoHash)?;

        if h.peer_id == self.peer_id {
            return Err(Error::ConnectingToOurselves);
        }

        self.handler.on_encryption_negotiated(encryption);
        self.handler.on_protocol_negotiated(protocol_v2);
        self.handler.on_handshake(h, kind).map_err(Error::Anyhow)?;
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
