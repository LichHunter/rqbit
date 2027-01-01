use super::*;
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
            encryption: super::no_encryption(),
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
            encryption: super::no_encryption(),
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
                    encryption: crate::peer_encryption::PeerEncryption::None,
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
