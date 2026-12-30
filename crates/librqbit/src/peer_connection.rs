#![allow(clippy::needless_return)]
// Lint baseline: nesting predates the limit; remove when refactored.
#![expect(clippy::excessive_nesting)]

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use crate::{Error, Result, session::CheckedIncomingConnection, stream_connect::ConnectionKind};
use buffers::{ByteBuf, ByteBufOwned, ByteBufT};
use clone_to_owned::CloneToOwned;
use futures::TryFutureExt;
use librqbit_core::{
    hash_id::Id20,
    info_hash::InfoHashes,
    lengths::{UploadRange, ValidPieceIndex},
    peer_id::try_decode_peer_id,
};
use parking_lot::RwLock;
use peer_binary_protocol::{
    Handshake, Hashes, MAX_MSG_LEN, Message,
    extended::{
        ExtendedMessage, PeerExtendedMessageIds, handshake::ExtendedHandshake,
        ut_metadata::UtMetadata, ut_pex::UtPex,
    },
    serialize_piece_preamble,
};
use serde::{Deserialize, Serialize};
use serde_with::serde_as;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, trace, trace_span};

use crate::{
    read_buf::{ReadBuf, ReadTimeouts},
    spawn_utils::BlockingSpawner,
    stream_connect::StreamConnector,
    type_aliases::{BoxAsyncReadVectored, BoxAsyncWrite},
};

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
    fn on_connected(&self, _connection_time: Duration) {}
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

fn map_handshake_buffer<'buffer, Buffer: ByteBufT, Target: ByteBufT>(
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

fn writer_extension_enabled(request: &WriterRequest, messages: PeerExtendedMessageIds) -> bool {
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

#[cfg(test)]
mod extension_runtime_tests {
    use super::*;

    #[test]
    fn merged_handshake_preserves_omissions_and_honors_explicit_disables() {
        let mut merged: ExtendedHandshake<ByteBufOwned> = Default::default();
        let mut identifiers = PeerExtendedMessageIds::default();
        for encoded in [
            b"d1:md11:ut_metadatai7e6:ut_pexi9ee4:reqqi12ee".as_slice(),
            b"d1:v4:teste",
            b"d1:md6:ut_pexi0eee",
        ] {
            let update: ExtendedHandshake<ByteBuf<'_>> = bencode::from_bytes(encoded).unwrap();
            identifiers.apply_update(update.m);
            merged.merge_from(&map_handshake_buffer(&update, |buffer| {
                buffer.clone_to_owned(None)
            }));
            assert_eq!(identifiers, merged.m);
        }
        let borrowed = map_handshake_buffer(&merged, |buffer| ByteBuf(buffer.as_ref()));
        assert_eq!(borrowed.m.ut_metadata, Some(7));
        assert_eq!(borrowed.m.ut_pex, None);
        assert_eq!(borrowed.reqq, Some(12));
        assert_eq!(borrowed.v.unwrap().as_ref(), b"test");
    }

    #[test]
    fn disabled_queued_extensions_are_skipped_without_affecting_other_messages() {
        let metadata = WriterRequest::UtMetadata(UtMetadata::Request(0));
        let pex = WriterRequest::UtPex(UtPex::default());
        let unchoke = WriterRequest::Message(Message::Unchoke);
        let mut identifiers = PeerExtendedMessageIds::default();
        assert!(!writer_extension_enabled(&metadata, identifiers));
        assert!(!writer_extension_enabled(&pex, identifiers));
        assert!(writer_extension_enabled(&unchoke, identifiers));
        identifiers.apply_update(PeerExtendedMessageIds {
            ut_metadata: Some(7),
            ut_pex: Some(9),
            ..Default::default()
        });
        assert!(writer_extension_enabled(&metadata, identifiers));
        assert!(writer_extension_enabled(&pex, identifiers));
        identifiers.apply_update(PeerExtendedMessageIds {
            ut_metadata: None,
            ut_pex: Some(0),
            ..Default::default()
        });
        assert!(writer_extension_enabled(&metadata, identifiers));
        assert!(!writer_extension_enabled(&pex, identifiers));
    }
}

#[cfg(test)]
mod dht_negotiation_tests {
    use super::*;
    use crate::{
        stream_connect::StreamConnectorArgs, vectored_traits::AsyncReadVectoredIntoCompat,
    };
    use anyhow::Context;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{broadcast, mpsc},
    };

    struct DhtTestHandler {
        port: Option<u16>,
        fast: bool,
        fast_negotiated: AtomicBool,
        dht_negotiated: Arc<RwLock<Option<bool>>>,
    }

    impl PeerConnectionHandler for DhtTestHandler {
        fn expecting_data(&self) -> bool {
            return false;
        }

        fn dht_port(&self) -> Option<u16> {
            return self.port;
        }

        fn fast_extension_enabled(&self) -> bool {
            return self.fast;
        }

        fn should_send_bitfield(&self) -> bool {
            return true;
        }

        fn serialize_bitfield_message_to_buf(&self, buffer: &mut [u8]) -> anyhow::Result<usize> {
            assert!(self.dht_negotiated.read().is_some());
            let availability = if self.fast_negotiated.load(Ordering::Relaxed) {
                Message::HaveNone
            } else {
                Message::Bitfield(ByteBuf(&[0]))
            };
            return Ok(availability.serialize(buffer, &Default::default)?);
        }

        fn on_handshake(&self, handshake: Handshake, _kind: ConnectionKind) -> anyhow::Result<()> {
            assert!(self.dht_negotiated.read().is_none());
            self.fast_negotiated
                .store(self.fast && handshake.supports_fast(), Ordering::Relaxed);
            return Ok(());
        }

        fn on_dht_negotiated(&self, enabled: bool) {
            let mut negotiated = self.dht_negotiated.write();
            assert!(negotiated.is_none());
            *negotiated = Some(enabled);
        }

        fn on_extended_handshake(
            &self,
            _handshake: &ExtendedHandshake<ByteBuf>,
        ) -> anyhow::Result<()> {
            return Ok(());
        }

        async fn on_received_message(&self, _message: Message<'_>) -> anyhow::Result<()> {
            anyhow::bail!("unexpected inbound message in DHT negotiation test");
        }

        fn should_transmit_have(&self, _index: ValidPieceIndex) -> bool {
            return false;
        }

        fn on_uploaded_bytes(&self, _bytes: u32) {}

        fn read_chunk(&self, _chunk: &UploadRange, _buffer: &mut [u8]) -> anyhow::Result<()> {
            anyhow::bail!("unexpected upload in DHT negotiation test");
        }
    }

    async fn connection_transcript(
        incoming: bool,
        local_port: Option<u16>,
        remote_dht: bool,
        local_fast: bool,
        remote_fast: bool,
        remote_extended: bool,
    ) -> anyhow::Result<(Handshake, Vec<Vec<u8>>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let info_hash = Id20::new([0x11; 20]);
        let connector = StreamConnector::new(StreamConnectorArgs {
            enable_tcp: true,
            ..Default::default()
        })
        .await?;
        let dht_negotiated = Arc::new(RwLock::new(None));
        let peer = PeerConnection::new(
            address,
            info_hash,
            Id20::new([0x22; 20]),
            DhtTestHandler {
                port: local_port,
                fast: local_fast,
                fast_negotiated: AtomicBool::new(false),
                dht_negotiated: dht_negotiated.clone(),
            },
            Some(PeerConnectionOptions {
                connect_timeout: Some(Duration::from_secs(5)),
                read_write_timeout: Some(Duration::from_secs(5)),
                ..Default::default()
            }),
            BlockingSpawner::new(1),
            Arc::new(connector),
        );
        let (outgoing_sender, outgoing_receiver) = mpsc::unbounded_channel();
        let (_have_sender, have_receiver) = broadcast::channel(1);
        let connection = async {
            let result = if incoming {
                let (stream, remote_address) = listener.accept().await?;
                stream.set_nodelay(true)?;
                let (reader, writer) = stream.into_split();
                let mut reader: BoxAsyncReadVectored = Box::new(reader.into_vectored_compat());
                let mut read_buf = ReadBuf::new();
                let handshake = read_buf
                    .read_handshake(&mut reader, Duration::from_secs(5))
                    .await?;
                peer.manage_peer_incoming(
                    outgoing_receiver,
                    CheckedIncomingConnection {
                        kind: ConnectionKind::Tcp,
                        addr: remote_address,
                        reader,
                        writer: Box::new(writer),
                        read_buf,
                        handshake,
                    },
                    have_receiver,
                )
                .await
            } else {
                peer.manage_peer_outgoing(outgoing_receiver, have_receiver)
                    .await
            };
            return match result {
                Err(Error::Disconnect) => Ok(()),
                Err(error) => Err(anyhow::Error::from(error)),
                Ok(()) => anyhow::bail!("connection stopped before requested test disconnect"),
            };
        };
        let observer = async {
            let mut stream = if incoming {
                TcpStream::connect(address).await?
            } else {
                listener.accept().await?.0
            };
            stream.set_nodelay(true)?;
            let mut remote = Handshake::new(info_hash, Id20::new([0x33; 20]))
                .with_dht(remote_dht)
                .with_fast(remote_fast);
            if !remote_extended {
                remote.reserved &= !(1 << 20);
            }
            let mut handshake_bytes = [0; 68];
            let handshake_length = remote.serialize_unchecked_len(&mut handshake_bytes);
            stream
                .write_all(&handshake_bytes[..handshake_length])
                .await?;
            stream.read_exact(&mut handshake_bytes).await?;
            let (local, consumed) = Handshake::deserialize(&handshake_bytes)?;
            anyhow::ensure!(consumed == 68, "incorrect handshake size");
            let mut frames = Vec::new();
            loop {
                anyhow::ensure!(frames.len() < 8, "unexpected startup frame count");
                let length = stream.read_u32().await? as usize;
                anyhow::ensure!(
                    (1..=MAX_MSG_LEN - 4).contains(&length),
                    "invalid startup frame length {length}"
                );
                let mut frame = vec![0; 4 + length];
                frame[..4].copy_from_slice(
                    &u32::try_from(length)
                        .expect("startup frame length is bounded by MAX_MSG_LEN")
                        .to_be_bytes(),
                );
                stream.read_exact(&mut frame[4..]).await?;
                let (message, consumed) = Message::deserialize(&frame, &[])?;
                anyhow::ensure!(consumed == frame.len(), "incorrect frame consumption");
                let unchoke = matches!(message, Message::Unchoke);
                drop(message);
                frames.push(frame);
                if unchoke {
                    break;
                }
            }
            outgoing_sender.send(WriterRequest::Disconnect(Ok(())))?;
            return Ok::<_, anyhow::Error>((local, frames, stream));
        };
        let (_, (handshake, frames, _stream)) = timeout(Duration::from_secs(5), async {
            return tokio::try_join!(connection, observer);
        })
        .await
        .context("DHT negotiation connection deadline")??;
        assert_eq!(
            *dht_negotiated.read(),
            Some(local_port.is_some_and(|port| port != 0) && remote_dht)
        );
        return Ok((handshake, frames));
    }

    async fn assert_negotiation_matrix(incoming: bool) {
        for local_port in [None, Some(0), Some(51413)] {
            for remote_dht in [false, true] {
                for local_fast in [false, true] {
                    for remote_fast in [false, true] {
                        for remote_extended in [false, true] {
                            let (handshake, frames) = connection_transcript(
                                incoming,
                                local_port,
                                remote_dht,
                                local_fast,
                                remote_fast,
                                remote_extended,
                            )
                            .await
                            .unwrap();
                            let active_port = local_port.filter(|port| *port != 0);
                            assert_eq!(handshake.supports_dht(), active_port.is_some());
                            assert_eq!(handshake.supports_fast(), local_fast);
                            assert!(handshake.supports_extended());
                            let port_frames: Vec<_> =
                                frames.iter().filter(|frame| frame[4] == 9).collect();
                            if let Some(port) = active_port.filter(|_| remote_dht) {
                                assert_eq!(port_frames.len(), 1);
                                let [high, low] = port.to_be_bytes();
                                assert_eq!(port_frames[0].as_slice(), &[0, 0, 0, 3, 9, high, low]);
                            } else {
                                assert!(port_frames.is_empty());
                            }
                            let availability = if local_fast && remote_fast { 15 } else { 5 };
                            let availability_position = frames
                                .iter()
                                .position(|frame| frame[4] == availability)
                                .unwrap();
                            assert_eq!(
                                frames
                                    .iter()
                                    .filter(|frame| matches!(frame[4], 5 | 14 | 15))
                                    .count(),
                                1
                            );
                            assert_eq!(
                                frames.iter().filter(|frame| frame[4] == 20).count(),
                                usize::from(remote_extended)
                            );
                            if let Some(port_position) =
                                frames.iter().position(|frame| frame[4] == 9)
                            {
                                assert!(port_position > availability_position);
                            }
                            assert_eq!(frames.last().unwrap().as_slice(), &[0, 0, 0, 1, 1]);
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn incoming_dht_port_requires_nonzero_local_port_and_both_capability_bits() {
        assert_negotiation_matrix(true).await;
    }

    #[tokio::test]
    async fn outgoing_dht_port_requires_nonzero_local_port_and_both_capability_bits() {
        assert_negotiation_matrix(false).await;
    }
}

#[cfg(test)]
mod idle_timeout_tests {
    use super::*;
    use crate::stream_connect::StreamConnectorArgs;
    use parking_lot::Mutex;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        sync::{broadcast, mpsc},
    };

    /// Handler whose "waiting for data from the peer" state is driven by the test.
    struct IdleHandler {
        expecting: Arc<AtomicBool>,
    }

    impl PeerConnectionHandler for IdleHandler {
        fn expecting_data(&self) -> bool {
            return self.expecting.load(Ordering::Relaxed);
        }

        fn should_send_bitfield(&self) -> bool {
            return false;
        }

        fn serialize_bitfield_message_to_buf(&self, _buf: &mut [u8]) -> anyhow::Result<usize> {
            return Ok(0);
        }

        fn on_handshake(&self, _handshake: Handshake, _kind: ConnectionKind) -> anyhow::Result<()> {
            return Ok(());
        }

        fn on_extended_handshake(
            &self,
            _handshake: &ExtendedHandshake<ByteBuf>,
        ) -> anyhow::Result<()> {
            return Ok(());
        }

        async fn on_received_message(&self, _message: Message<'_>) -> anyhow::Result<()> {
            return Ok(());
        }

        fn should_transmit_have(&self, _index: ValidPieceIndex) -> bool {
            return false;
        }

        fn on_uploaded_bytes(&self, _bytes: u32) {}

        fn read_chunk(&self, _chunk: &UploadRange, _buf: &mut [u8]) -> anyhow::Result<()> {
            anyhow::bail!("unexpected upload in idle timeout test");
        }
    }

    struct Outcome {
        /// `None` if the connection was still up when `give_up` elapsed.
        result: Option<Result<()>>,
        elapsed: Duration,
        /// Offsets (from the start) at which the scripted peer saw keep-alives.
        keep_alives: Vec<Duration>,
    }

    /// Connects a `PeerConnection` to a scripted peer which completes the handshake and then
    /// never sends another byte (not even keep-alives), recording what the connection sends.
    /// `expecting_data` is switched to `true` after `expect_after`, if given.
    async fn run_against_silent_peer(
        options: PeerConnectionOptions,
        expect_after: Option<Duration>,
        give_up: Duration,
    ) -> Outcome {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let info_hash = Id20::new([0x11; 20]);
        let connector = StreamConnector::new(StreamConnectorArgs {
            enable_tcp: true,
            ..Default::default()
        })
        .await
        .unwrap();
        let expecting = Arc::new(AtomicBool::new(false));
        let peer = PeerConnection::new(
            address,
            info_hash,
            Id20::new([0x22; 20]),
            IdleHandler {
                expecting: expecting.clone(),
            },
            Some(options),
            BlockingSpawner::new(1),
            Arc::new(connector),
        );
        let (_outgoing_sender, outgoing_receiver) = mpsc::unbounded_channel();
        let (_have_sender, have_receiver) = broadcast::channel(1);
        let start = tokio::time::Instant::now();

        let keep_alives = Arc::new(Mutex::new(Vec::new()));
        let scripted_peer = {
            let keep_alives = keep_alives.clone();
            tokio::spawn(async move {
                let mut stream = listener.accept().await.unwrap().0;
                let mut remote = Handshake::new(info_hash, Id20::new([0x33; 20]));
                remote.reserved &= !(1 << 20);
                let mut bytes = [0; 68];
                let len = remote.serialize_unchecked_len(&mut bytes);
                stream.write_all(&bytes[..len]).await.unwrap();
                stream.read_exact(&mut bytes).await.unwrap();
                // From here on only read, never write.
                loop {
                    let Ok(length) = stream.read_u32().await else {
                        return;
                    };
                    if length == 0 {
                        keep_alives.lock().push(start.elapsed());
                        continue;
                    }
                    let mut body = vec![0; length as usize];
                    if stream.read_exact(&mut body).await.is_err() {
                        return;
                    }
                }
            })
        };
        if let Some(after) = expect_after {
            tokio::spawn(async move {
                tokio::time::sleep(after).await;
                expecting.store(true, Ordering::Relaxed);
            });
        }

        let result = timeout(
            give_up,
            peer.manage_peer_outgoing(outgoing_receiver, have_receiver),
        )
        .await
        .ok();
        let elapsed = start.elapsed();
        drop(peer);
        let _ = timeout(Duration::from_secs(2), scripted_peer).await;
        let keep_alives = keep_alives.lock().clone();
        return Outcome {
            result,
            elapsed,
            keep_alives,
        };
    }

    fn options() -> PeerConnectionOptions {
        return PeerConnectionOptions {
            connect_timeout: Some(Duration::from_secs(5)),
            read_write_timeout: Some(Duration::from_millis(200)),
            keep_alive_interval: Some(Duration::from_secs(1)),
            idle_timeout: Some(Duration::from_secs(3)),
        };
    }

    #[tokio::test]
    async fn silent_peer_survives_many_short_timeouts_while_nothing_is_expected() {
        let outcome = run_against_silent_peer(options(), None, Duration::from_secs(10)).await;
        // Survived 15 read/write timeouts of silence, and was dropped only by the idle timeout.
        assert!(
            matches!(outcome.result, Some(Err(Error::Timeout(_)))),
            "{:?}",
            outcome.result.map(|r| r.map_err(|e| e.to_string()))
        );
        assert!(
            outcome.elapsed >= Duration::from_millis(2900),
            "dropped too early: {:?}",
            outcome.elapsed
        );
        assert!(
            outcome.elapsed < Duration::from_secs(5),
            "idle timeout not enforced: {:?}",
            outcome.elapsed
        );
        // Our keep-alives went out on schedule (about once per second).
        assert!(outcome.keep_alives.len() >= 2, "{:?}", outcome.keep_alives);
        for pair in outcome.keep_alives.windows(2) {
            let gap = pair[1] - pair[0];
            assert!(
                (Duration::from_millis(800)..Duration::from_millis(1500)).contains(&gap),
                "keep-alive gap {gap:?}"
            );
        }
    }

    #[tokio::test]
    async fn silent_peer_is_dropped_after_short_timeout_when_data_is_expected() {
        let outcome =
            run_against_silent_peer(options(), Some(Duration::ZERO), Duration::from_secs(10)).await;
        assert!(
            matches!(outcome.result, Some(Err(Error::Timeout(_)))),
            "{:?}",
            outcome.result.map(|r| r.map_err(|e| e.to_string()))
        );
        assert!(
            outcome.elapsed < Duration::from_millis(1000),
            "short timeout not enforced: {:?}",
            outcome.elapsed
        );
    }

    #[tokio::test]
    async fn request_sent_during_idle_wait_switches_to_short_timeout() {
        // The reader is already blocked in its (3 s) idle wait when data becomes expected at 1 s.
        let outcome = run_against_silent_peer(
            options(),
            Some(Duration::from_secs(1)),
            Duration::from_secs(10),
        )
        .await;
        assert!(
            matches!(outcome.result, Some(Err(Error::Timeout(_)))),
            "{:?}",
            outcome.result.map(|r| r.map_err(|e| e.to_string()))
        );
        assert!(
            outcome.elapsed >= Duration::from_millis(1200),
            "dropped before the short timeout elapsed: {:?}",
            outcome.elapsed
        );
        assert!(
            outcome.elapsed < Duration::from_millis(1900),
            "short timeout did not apply from the request: {:?}",
            outcome.elapsed
        );
    }
}

#[cfg(test)]
mod bep52_handshake_tests {
    use super::*;
    use crate::{
        stream_connect::StreamConnectorArgs, vectored_traits::AsyncReadVectoredIntoCompat,
    };
    use librqbit_core::hash_id::Id32;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{broadcast, mpsc},
    };

    fn v1() -> Id20 {
        return Id20::new([0x11; 20]);
    }

    fn other() -> Id20 {
        return Id20::new([0x99; 20]);
    }

    fn v2_hash() -> Id32 {
        return Id32::new([0x22; 32]);
    }

    fn v2_id() -> Id20 {
        return v2_hash().truncate_for_dht();
    }

    /// What a torrent of this version would handshake with.
    async fn connection(hashes: InfoHashes, dial: Id20) -> PeerConnection<NoHandler> {
        let connector = StreamConnector::new(StreamConnectorArgs {
            enable_tcp: true,
            ..Default::default()
        })
        .await
        .unwrap();
        return PeerConnection::new(
            "127.0.0.1:1".parse().unwrap(),
            dial,
            Id20::new([0x22; 20]),
            NoHandler::default(),
            None,
            BlockingSpawner::new(1),
            Arc::new(connector),
        )
        .with_info_hashes(hashes);
    }

    #[derive(Default)]
    struct NoHandler {
        negotiated: parking_lot::Mutex<Option<bool>>,
        received: parking_lot::Mutex<Option<Handshake>>,
    }

    impl PeerConnectionHandler for NoHandler {
        fn expecting_data(&self) -> bool {
            return false;
        }
        fn should_send_bitfield(&self) -> bool {
            return false;
        }
        fn serialize_bitfield_message_to_buf(&self, _buf: &mut [u8]) -> anyhow::Result<usize> {
            anyhow::bail!("unexpected bitfield");
        }
        fn on_protocol_negotiated(&self, protocol_v2: bool) {
            *self.negotiated.lock() = Some(protocol_v2);
        }
        fn on_handshake(&self, handshake: Handshake, _kind: ConnectionKind) -> anyhow::Result<()> {
            *self.received.lock() = Some(handshake);
            return Ok(());
        }
        fn on_extended_handshake(&self, _: &ExtendedHandshake<ByteBuf>) -> anyhow::Result<()> {
            return Ok(());
        }
        async fn on_received_message(&self, _msg: Message<'_>) -> anyhow::Result<()> {
            anyhow::bail!("unexpected message");
        }
        fn should_transmit_have(&self, _id: ValidPieceIndex) -> bool {
            return false;
        }
        fn on_uploaded_bytes(&self, _bytes: u32) {}
        fn read_chunk(&self, _chunk: &UploadRange, _buf: &mut [u8]) -> anyhow::Result<()> {
            anyhow::bail!("unexpected upload");
        }
    }

    fn hybrid() -> InfoHashes {
        return InfoHashes::hybrid(v1(), v2_hash());
    }

    fn received(id: Id20, v2_bit: bool) -> Handshake {
        return Handshake::new(id, Id20::new([0x33; 20])).with_v2(v2_bit);
    }

    #[tokio::test]
    async fn incoming_on_a_hybrid_upgrades_only_v1_with_the_bit() {
        let peer = connection(hybrid(), v1()).await;
        // v1 with the bit: reply with the truncated v2 hash, a v2 connection.
        assert_eq!(
            peer.answer_incoming(&received(v1(), true)),
            Some((v2_id(), true))
        );
        // v1 without it stays v1.
        assert_eq!(
            peer.answer_incoming(&received(v1(), false)),
            Some((v1(), false))
        );
        // The truncated v2 hash stays v2, with or without the bit.
        for bit in [false, true] {
            assert_eq!(
                peer.answer_incoming(&received(v2_id(), bit)),
                Some((v2_id(), true))
            );
        }
        // Another torrent.
        for bit in [false, true] {
            assert_eq!(peer.answer_incoming(&received(other(), bit)), None);
        }
    }

    #[tokio::test]
    async fn incoming_on_v1_and_v2_only_torrents_ignores_the_bit() {
        let peer = connection(InfoHashes::from_v1(v1()), v1()).await;
        assert_eq!(
            peer.answer_incoming(&received(v1(), true)),
            Some((v1(), false))
        );
        assert_eq!(
            peer.answer_incoming(&received(v1(), false)),
            Some((v1(), false))
        );
        assert_eq!(peer.answer_incoming(&received(v2_id(), false)), None);

        let peer = connection(InfoHashes::from_v2(v2_hash()), v2_id()).await;
        for bit in [false, true] {
            assert_eq!(
                peer.answer_incoming(&received(v2_id(), bit)),
                Some((v2_id(), true))
            );
            // There is no v1 hash to answer to.
            assert_eq!(peer.answer_incoming(&received(v1(), bit)), None);
        }
    }

    #[tokio::test]
    async fn outgoing_hybrid_offers_the_upgrade_only_with_its_v1_hash() {
        assert!(connection(hybrid(), v1()).await.offers_upgrade());
        assert!(!connection(hybrid(), v2_id()).await.offers_upgrade());
        assert!(
            !connection(InfoHashes::from_v1(v1()), v1())
                .await
                .offers_upgrade()
        );
        assert!(
            !connection(InfoHashes::from_v2(v2_hash()), v2_id())
                .await
                .offers_upgrade()
        );
    }

    #[tokio::test]
    async fn outgoing_reply_matrix() {
        let reply = |id, bit| received(id, bit);
        // A hybrid that dialled v1 with the bit takes either id, v2 is an upgrade.
        let peer = connection(hybrid(), v1()).await;
        for bit in [false, true] {
            assert_eq!(peer.accept_outgoing_reply(&reply(v1(), bit)), Some(false));
            assert_eq!(peer.accept_outgoing_reply(&reply(v2_id(), bit)), Some(true));
            assert_eq!(peer.accept_outgoing_reply(&reply(other(), bit)), None);
        }
        // A hybrid that dialled the v2 hash takes only that: no upgrade was offered, and a
        // downgrade is not a thing.
        let peer = connection(hybrid(), v2_id()).await;
        assert_eq!(
            peer.accept_outgoing_reply(&reply(v2_id(), false)),
            Some(true)
        );
        assert_eq!(peer.accept_outgoing_reply(&reply(v1(), false)), None);
        assert_eq!(peer.accept_outgoing_reply(&reply(v1(), true)), None);
        // v1 and v2-only torrents take only their id.
        let peer = connection(InfoHashes::from_v1(v1()), v1()).await;
        assert_eq!(peer.accept_outgoing_reply(&reply(v1(), true)), Some(false));
        assert_eq!(peer.accept_outgoing_reply(&reply(v2_id(), true)), None);
        let peer = connection(InfoHashes::from_v2(v2_hash()), v2_id()).await;
        assert_eq!(
            peer.accept_outgoing_reply(&reply(v2_id(), false)),
            Some(true)
        );
        assert_eq!(peer.accept_outgoing_reply(&reply(v1(), false)), None);
    }

    #[tokio::test]
    async fn a_connection_without_an_identity_is_never_v2() {
        let connector = StreamConnector::new(StreamConnectorArgs {
            enable_tcp: true,
            ..Default::default()
        })
        .await
        .unwrap();
        let peer = PeerConnection::new(
            "127.0.0.1:1".parse().unwrap(),
            v1(),
            Id20::new([0x22; 20]),
            NoHandler::default(),
            None,
            BlockingSpawner::new(1),
            Arc::new(connector),
        );
        assert!(!peer.offers_upgrade());
        assert_eq!(
            peer.accept_outgoing_reply(&received(v1(), true)),
            Some(false)
        );
        assert_eq!(
            peer.answer_incoming(&received(v1(), true)),
            Some((v1(), false))
        );
    }

    /// What we send and what the handler is told, over a real socket, for an outgoing
    /// connection to a peer that answers with `reply_id`.
    async fn outgoing_transcript(
        hashes: InfoHashes,
        dial: Id20,
        reply_id: Id20,
        reply_bit: bool,
    ) -> (Handshake, Result<Option<bool>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let connector = StreamConnector::new(StreamConnectorArgs {
            enable_tcp: true,
            ..Default::default()
        })
        .await
        .unwrap();
        let peer = PeerConnection::new(
            address,
            dial,
            Id20::new([0x22; 20]),
            NoHandler::default(),
            Some(PeerConnectionOptions {
                connect_timeout: Some(Duration::from_secs(5)),
                read_write_timeout: Some(Duration::from_millis(500)),
                ..Default::default()
            }),
            BlockingSpawner::new(1),
            Arc::new(connector),
        )
        .with_info_hashes(hashes);
        let (_sender, receiver) = mpsc::unbounded_channel();
        let (_have, have_receiver) = broadcast::channel(1);
        let remote = async {
            let mut stream = listener.accept().await.unwrap().0;
            let mut greeting = [0u8; 68];
            stream.read_exact(&mut greeting).await.unwrap();
            let (greeting, _) = Handshake::deserialize(&greeting).unwrap();
            let mut reply = [0u8; 68];
            let length = Handshake::new(reply_id, Id20::new([0x33; 20]))
                .with_v2(reply_bit)
                .serialize_unchecked_len(&mut reply);
            assert_eq!(length, 68);
            stream.write_all(&reply).await.unwrap();
            // Keep the socket until the connection gave up.
            let mut sink = Vec::new();
            let _ = timeout(Duration::from_secs(1), stream.read_to_end(&mut sink)).await;
            return greeting;
        };
        let local = async {
            let result = timeout(
                Duration::from_secs(1),
                peer.manage_peer_outgoing(receiver, have_receiver),
            )
            .await;
            let negotiated = *peer.handler.negotiated.lock();
            return match result {
                Ok(Err(Error::WrongInfoHash)) => Err(Error::WrongInfoHash),
                _ => Ok(negotiated),
            };
        };
        let (greeting, result) = tokio::join!(remote, local);
        return (greeting, result);
    }

    #[tokio::test]
    async fn outgoing_handshake_bits_and_negotiated_version_on_the_wire() {
        // A hybrid dialled with its v1 hash sends the bit.
        let (greeting, result) = outgoing_transcript(hybrid(), v1(), v1(), false).await;
        assert_eq!((greeting.info_hash, greeting.supports_v2()), (v1(), true));
        assert_eq!(result.unwrap(), Some(false));
        // Answered with the truncated v2 hash: upgraded.
        let (_, result) = outgoing_transcript(hybrid(), v1(), v2_id(), false).await;
        assert_eq!(result.unwrap(), Some(true));
        // Answered with v1 and the bit set: still a v1 connection.
        let (_, result) = outgoing_transcript(hybrid(), v1(), v1(), true).await;
        assert_eq!(result.unwrap(), Some(false));
        // An unknown hash: the connection is refused, the handler is never told.
        let (_, result) = outgoing_transcript(hybrid(), v1(), other(), false).await;
        assert!(matches!(result, Err(Error::WrongInfoHash)));
        // Dialled with the v2 hash: no bit, a v2 connection.
        let (greeting, result) = outgoing_transcript(hybrid(), v2_id(), v2_id(), false).await;
        assert_eq!(
            (greeting.info_hash, greeting.supports_v2()),
            (v2_id(), false)
        );
        assert_eq!(result.unwrap(), Some(true));
        // v1 and v2-only torrents never send the bit.
        let (greeting, result) =
            outgoing_transcript(InfoHashes::from_v1(v1()), v1(), v1(), false).await;
        assert!(!greeting.supports_v2());
        assert_eq!(result.unwrap(), Some(false));
        let (greeting, result) =
            outgoing_transcript(InfoHashes::from_v2(v2_hash()), v2_id(), v2_id(), false).await;
        assert!(!greeting.supports_v2());
        assert_eq!(result.unwrap(), Some(true));
    }

    /// The reply an incoming connection writes, for a peer that dials with `id`.
    async fn incoming_reply(hashes: InfoHashes, id: Id20, bit: bool) -> (Id20, Option<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let connector = StreamConnector::new(StreamConnectorArgs {
            enable_tcp: true,
            ..Default::default()
        })
        .await
        .unwrap();
        let peer = PeerConnection::new(
            address,
            hashes.primary(),
            Id20::new([0x22; 20]),
            NoHandler::default(),
            Some(PeerConnectionOptions {
                read_write_timeout: Some(Duration::from_millis(500)),
                ..Default::default()
            }),
            BlockingSpawner::new(1),
            Arc::new(connector),
        )
        .with_info_hashes(hashes);
        let (_sender, receiver) = mpsc::unbounded_channel();
        let (_have, have_receiver) = broadcast::channel(1);
        let dialer = async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let mut greeting = [0u8; 68];
            let length = Handshake::new(id, Id20::new([0x33; 20]))
                .with_v2(bit)
                .serialize_unchecked_len(&mut greeting);
            assert_eq!(length, 68);
            stream.write_all(&greeting).await.unwrap();
            let mut reply = [0u8; 68];
            stream.read_exact(&mut reply).await.unwrap();
            let (reply, _) = Handshake::deserialize(&reply).unwrap();
            return reply;
        };
        let listening = async {
            let (stream, remote_address) = listener.accept().await.unwrap();
            let (reader, writer) = stream.into_split();
            let mut reader: BoxAsyncReadVectored = Box::new(reader.into_vectored_compat());
            let mut read_buf = ReadBuf::new();
            let handshake = read_buf
                .read_handshake(&mut reader, Duration::from_secs(2))
                .await
                .unwrap();
            let _ = timeout(
                Duration::from_millis(700),
                peer.manage_peer_incoming(
                    receiver,
                    CheckedIncomingConnection {
                        kind: ConnectionKind::Tcp,
                        addr: remote_address,
                        reader,
                        writer: Box::new(writer),
                        read_buf,
                        handshake,
                    },
                    have_receiver,
                ),
            )
            .await;
            return *peer.handler.negotiated.lock();
        };
        let (reply, negotiated) = tokio::join!(dialer, listening);
        // Our reply never offers anything: the bit is ours to set only when we dial.
        assert!(!reply.supports_v2());
        return (reply.info_hash, negotiated);
    }

    #[tokio::test]
    async fn incoming_reply_on_the_wire() {
        assert_eq!(
            incoming_reply(hybrid(), v1(), true).await,
            (v2_id(), Some(true))
        );
        assert_eq!(
            incoming_reply(hybrid(), v1(), false).await,
            (v1(), Some(false))
        );
        assert_eq!(
            incoming_reply(hybrid(), v2_id(), false).await,
            (v2_id(), Some(true))
        );
        // The bit on a v1-only torrent is ignored.
        assert_eq!(
            incoming_reply(InfoHashes::from_v1(v1()), v1(), true).await,
            (v1(), Some(false))
        );
        assert_eq!(
            incoming_reply(InfoHashes::from_v2(v2_hash()), v2_id(), false).await,
            (v2_id(), Some(true))
        );
    }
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

#[serde_as]
#[derive(Default, Debug, Copy, Clone, Serialize, Deserialize, Eq, PartialEq)]
pub struct PeerConnectionOptions {
    #[serde_as(as = "Option<serde_with::DurationSeconds>")]
    pub connect_timeout: Option<Duration>,

    #[serde_as(as = "Option<serde_with::DurationSeconds>")]
    pub read_write_timeout: Option<Duration>,

    /// How often to send keep-alives to an otherwise silent peer. Default: 120s.
    #[serde_as(as = "Option<serde_with::DurationSeconds>")]
    pub keep_alive_interval: Option<Duration>,

    /// How long a peer may stay silent while we expect nothing from it (no outstanding
    /// requests). Must comfortably exceed twice the peers' keep-alive interval. Default: 300s.
    /// Unlike `read_write_timeout`, which applies to the handshake, writes and to reads
    /// while data is expected.
    #[serde_as(as = "Option<serde_with::DurationSeconds>")]
    pub idle_timeout: Option<Duration>,
}

pub const DEFAULT_READ_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(120);
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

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

#[cfg(not(feature = "miri"))]
pub(crate) async fn with_timeout<T>(
    name: &'static str,
    timeout_value: Duration,
    fut: impl std::future::Future<Output = Result<T>>,
) -> crate::Result<T> {
    match timeout(timeout_value, fut).await {
        Ok(v) => v,
        Err(_) => Err(Error::Timeout(name)),
    }
}

#[cfg(feature = "miri")]
pub(crate) async fn with_timeout<T>(
    _name: &'static str,
    _timeout_value: Duration,
    fut: impl std::future::Future<Output = Result<T>>,
) -> crate::Result<T> {
    fut.await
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

    /// Whether `id` is the truncated v2 hash of the torrent.
    fn is_v2_id(&self, id: Id20) -> bool {
        return self
            .info_hashes
            .is_some_and(|hashes| hashes.v2_truncated() == Some(id));
    }

    /// An outgoing handshake with the v1 hash of a hybrid torrent offers to upgrade.
    fn offers_upgrade(&self) -> bool {
        return self
            .info_hashes
            .is_some_and(|hashes| hashes.v1() == Some(self.info_hash) && hashes.v2().is_some());
    }

    /// The reply to an incoming handshake: the id to answer with, and whether the connection
    /// is a v2 one. `None` if the torrent does not have the id.
    fn answer_incoming(&self, received: &Handshake) -> Option<(Id20, bool)> {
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
    fn accept_outgoing_reply(&self, reply: &Handshake) -> Option<bool> {
        if reply.info_hash == self.info_hash {
            return Some(self.is_v2_id(self.info_hash));
        }
        if self.offers_upgrade() && self.is_v2_id(reply.info_hash) {
            return Some(true);
        }
        return None;
    }

    /// Dial over uTP only (BEP 55 holepunch).
    pub fn with_utp_only(mut self, utp_only: bool) -> Self {
        self.utp_only = utp_only;
        return self;
    }

    // By the time this is called:
    // read_buf should start with valuable data. The handshake should be removed from it.
    pub async fn manage_peer_incoming(
        &self,
        outgoing_chan: tokio::sync::mpsc::UnboundedReceiver<WriterRequest>,
        mut incoming: CheckedIncomingConnection,
        have_broadcast: tokio::sync::broadcast::Receiver<ValidPieceIndex>,
    ) -> Result<()> {
        use tokio::io::AsyncWriteExt;

        let rwtimeout = self
            .options
            .read_write_timeout
            .unwrap_or(DEFAULT_READ_WRITE_TIMEOUT);

        // BEP 52: the receiver answers with the same id the initiator used, if it is in its
        // list, or with the truncated v2 hash if the initiator offers to upgrade a hybrid.
        let (info_hash, protocol_v2) = self
            .answer_incoming(&incoming.handshake)
            .ok_or(Error::WrongInfoHash)?;

        if incoming.handshake.peer_id == self.peer_id {
            return Err(Error::ConnectingToOurselves);
        }

        trace!(
            "incoming connection: id={:?}",
            try_decode_peer_id(incoming.handshake.peer_id)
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
        use tokio::io::AsyncWriteExt;
        let rwtimeout = self
            .options
            .read_write_timeout
            .unwrap_or(DEFAULT_READ_WRITE_TIMEOUT);

        let connect_timeout = self
            .options
            .connect_timeout
            .unwrap_or_else(|| Duration::from_secs(10));

        let now = Instant::now();
        let (ckind, mut read, mut write) = with_timeout("connecting", connect_timeout, async {
            if self.utp_only {
                return self.connector.connect_utp(self.addr).await;
            }
            return self.connector.connect(self.addr).await;
        })
        .await?;

        async move {
            self.handler.on_connected(now.elapsed());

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
        .instrument(trace_span!("", kind=%ckind))
        .await
    }

    #[expect(clippy::too_many_lines)]
    async fn manage_peer(&self, args: ManagePeerArgs) -> Result<()> {
        let ManagePeerArgs {
            handshake_supports_extended,
            fast_negotiated,
            dht_port,
            mut read_buf,
            mut write_buf,
            mut read,
            mut write,
            mut outgoing_chan,
            mut have_broadcast,
        } = args;

        use tokio::io::AsyncWriteExt;

        let rwtimeout = self
            .options
            .read_write_timeout
            .unwrap_or(DEFAULT_READ_WRITE_TIMEOUT);

        let extended_handshake: RwLock<PeerExtendedMessageIds> = RwLock::new(Default::default());
        let extended_handshake_ref = &extended_handshake;
        let supports_extended = handshake_supports_extended;

        if fast_negotiated {
            let length = self
                .handler
                .serialize_bitfield_message_to_buf(&mut *write_buf)
                .map_err(Error::Anyhow)?;
            with_timeout(
                "writing initial availability",
                rwtimeout,
                write.write_all(&write_buf[..length]).map_err(Error::Write),
            )
            .await?;
        }

        if supports_extended {
            let mut my_extended = ExtendedHandshake::new();
            my_extended.v = Some(ByteBuf(self.handler.client_name_and_version().as_bytes()));
            my_extended.yourip = Some(self.addr.ip().into());
            self.handler
                .update_my_extended_handshake(&mut my_extended)
                .map_err(Error::Anyhow)?;
            let my_extended = Message::Extended(ExtendedMessage::Handshake(my_extended));
            trace!("sending extended handshake: {:?}", &my_extended);
            let esz = my_extended.serialize(&mut *write_buf, &Default::default)?;
            with_timeout(
                "writing extended handshake",
                rwtimeout,
                write.write_all(&write_buf[..esz]).map_err(Error::Write),
            )
            .await?;
        }

        let writer = async move {
            let keep_alive_interval = self
                .options
                .keep_alive_interval
                .unwrap_or(DEFAULT_KEEP_ALIVE_INTERVAL);

            if !fast_negotiated && self.handler.should_send_bitfield() {
                let len = self
                    .handler
                    .serialize_bitfield_message_to_buf(&mut *write_buf)
                    .map_err(Error::Anyhow)?;
                with_timeout(
                    "writing bitfield",
                    rwtimeout,
                    write.write_all(&write_buf[..len]).map_err(Error::Write),
                )
                .await?;
                trace!("sent bitfield");
            }

            if let Some(port) = dht_port {
                let length = Message::Port(port).serialize(&mut *write_buf, &Default::default)?;
                with_timeout(
                    "writing DHT port",
                    rwtimeout,
                    write.write_all(&write_buf[..length]).map_err(Error::Write),
                )
                .await?;
            }

            if self.handler.send_initial_unchoke() {
                let len = Message::Unchoke.serialize(&mut *write_buf, &Default::default)?;
                with_timeout(
                    "writing",
                    rwtimeout,
                    write.write_all(&write_buf[..len]).map_err(Error::Write),
                )
                .await?;
                trace!("sent unchoke");
            }

            let mut broadcast_closed = false;
            // Absolute deadline for the next keep-alive. It moves only when we actually write
            // something, so frequent non-transmitted `have`s cannot postpone keep-alives.
            let mut next_keep_alive = tokio::time::Instant::now() + keep_alive_interval;

            loop {
                let req = loop {
                    break tokio::select! {
                        r = have_broadcast.recv(), if !broadcast_closed => match r {
                            Ok(id) => {
                                if self.handler.should_transmit_have(id) {
                                     WriterRequest::Message(Message::Have(id.get()))
                                } else {
                                    continue
                                }
                            },
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                broadcast_closed = true;
                                debug!("broadcast channel closed, will not poll it anymore");
                                continue
                            },
                            _ => continue
                        },
                        r = outgoing_chan.recv() => match r {
                            Some(msg) => msg,
                            None => {
                                return Err(Error::TorrentIsNotLive);
                            }
                        },
                        _ = tokio::time::sleep_until(next_keep_alive) => {
                            WriterRequest::Message(Message::KeepAlive)
                        }
                    };
                };

                tokio::task::yield_now().await;

                let (req, pex_completion) = match req {
                    WriterRequest::UtPexWithCompletion(message, completion) => {
                        (WriterRequest::UtPex(message), Some(completion))
                    }
                    request => (request, None),
                };
                let messages = *extended_handshake_ref.read();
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
                let mut uploaded_add = None;

                trace!("about to send: {:?}", &req);
                let ext_msg_ids = &|| messages;

                let len = match req {
                    WriterRequest::Message(msg) => msg.serialize(&mut *write_buf, ext_msg_ids)?,
                    WriterRequest::UtMetadata(utm) => {
                        Message::Extended(ExtendedMessage::UtMetadata(utm.as_borrowed()))
                            .serialize(&mut *write_buf, ext_msg_ids)?
                    }
                    WriterRequest::UtPex(ut_pex) => {
                        Message::Extended(ExtendedMessage::UtPex(ut_pex.as_borrowed()))
                            .serialize(&mut *write_buf, ext_msg_ids)?
                    }
                    WriterRequest::Hashes(hashes) => Message::Hashes(hashes.as_borrowed())
                        .serialize(&mut *write_buf, ext_msg_ids)?,
                    WriterRequest::ReadChunkRequest(chunk) => {
                        #[allow(unused_mut)]
                        let mut skip_reading_for_e2e_tests = false;

                        #[cfg(test)]
                        {
                            use tracing::warn;
                            // This is poor-mans fault injection for running e2e tests.
                            use crate::tests::test_util::TestPeerMetadata;
                            let tpm = TestPeerMetadata::from_peer_id(self.peer_id);
                            use rand::Rng;
                            if rand::rng().random_bool(tpm.disconnect_probability()) {
                                return Err(Error::TestDisconnect);
                            }

                            #[allow(clippy::cast_possible_truncation)]
                            let sleep_ms = (rand::rng().random::<f64>()
                                * (tpm.max_random_sleep_ms as f64))
                                as u64;
                            if sleep_ms > 0 {
                                tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
                            }

                            if rand::rng().random_bool(tpm.bad_data_probability()) {
                                warn!(
                                    "will NOT actually read the data to simulate a malicious peer that sends garbage"
                                );
                                write_buf.fill(0);
                                skip_reading_for_e2e_tests = true;
                            }
                        }

                        // this whole section is an optimization
                        let preamble_len = serialize_piece_preamble(&chunk, &mut *write_buf);
                        let full_len = preamble_len + chunk.size as usize;
                        if !skip_reading_for_e2e_tests {
                            let reading = self.spawner.block_in_place_with_semaphore(|| {
                                self.handler
                                    .read_chunk(&chunk, &mut write_buf[preamble_len..])
                            });
                            if let Some(token) = upload_token.as_ref() {
                                tokio::select! {
                                    biased;
                                    _ = token.cancelled() => continue,
                                    result = reading => result.map_err(Error::ReadChunk)?,
                                }
                            } else {
                                reading.await.map_err(Error::ReadChunk)?;
                            }
                        }

                        uploaded_add = Some(chunk.size);
                        full_len
                    }
                    WriterRequest::Disconnect(res) => {
                        trace!("disconnect requested, closing writer");
                        match res {
                            Ok(()) => return Err(Error::Disconnect),
                            Err(e) => return Err(Error::DisconnectWithSource(e)),
                        }
                    }
                    WriterRequest::ReadChunkRequestCancellable(..) => unreachable!(),
                    WriterRequest::UtPexWithCompletion(..) => unreachable!(),
                };

                if let Some(token) = upload_token {
                    if token.is_cancelled() || !token.try_finish() {
                        continue;
                    }
                    with_timeout(
                        "writing",
                        rwtimeout,
                        write.write_all(&write_buf[..len]).map_err(Error::Write),
                    )
                    .await?;
                } else {
                    with_timeout(
                        "writing",
                        rwtimeout,
                        write.write_all(&write_buf[..len]).map_err(Error::Write),
                    )
                    .await?;
                }

                next_keep_alive = tokio::time::Instant::now() + keep_alive_interval;

                if let Some(uploaded_add) = uploaded_add {
                    self.handler.on_uploaded_bytes(uploaded_add)
                }
                if let Some(completion) = pex_completion {
                    let _ = completion.send(true);
                }
            }

            // For type inference.
            #[allow(unreachable_code)]
            Ok::<_, Error>(())
        };

        let read_timeouts = ReadTimeouts {
            short: rwtimeout,
            idle: self.options.idle_timeout.unwrap_or(DEFAULT_IDLE_TIMEOUT),
            expecting_data: || self.handler.expecting_data(),
        };
        let reader = async move {
            let mut merged_handshake: ExtendedHandshake<ByteBufOwned> = Default::default();
            loop {
                let message = read_buf
                    .read_message_with(&mut read, &read_timeouts)
                    .await?;
                trace!("received: {:?}", &message);

                tokio::task::yield_now().await;

                if let Message::Extended(ExtendedMessage::Handshake(h)) = &message {
                    let update = map_handshake_buffer(h, |buffer| buffer.clone_to_owned(None));
                    merged_handshake.merge_from(&update);
                    extended_handshake_ref
                        .write()
                        .apply_update(h.peer_extended_messages());
                    let merged =
                        map_handshake_buffer(&merged_handshake, |buffer| ByteBuf(buffer.as_ref()));
                    self.handler
                        .on_extended_handshake(&merged)
                        .map_err(Error::Anyhow)?;
                } else {
                    self.handler
                        .on_received_message(message)
                        .await
                        .map_err(Error::Anyhow)?;
                }
            }

            // For type inference.
            #[allow(unreachable_code)]
            Ok::<_, Error>(())
        };

        tokio::select! {
            r = reader => {
                if let Err(e) = r.as_ref() {
                    trace!("reader finished with error: {e:#}");
                } else {
                    trace!("reader finished without error");
                }
                r
            }
            r = writer => {
                if let Err(e) = r.as_ref() {
                    trace!("writer finished with error: {e:#}");
                } else {
                    trace!("writer finished without error");
                }
                r
            }
        }
    }
}
