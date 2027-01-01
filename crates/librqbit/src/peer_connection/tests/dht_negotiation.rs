use super::*;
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

    fn on_extended_handshake(&self, _handshake: &ExtendedHandshake<ByteBuf>) -> anyhow::Result<()> {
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
            encryption: super::no_encryption(),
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
                    encryption: crate::peer_encryption::PeerEncryption::None,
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
                        if let Some(port_position) = frames.iter().position(|frame| frame[4] == 9) {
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
