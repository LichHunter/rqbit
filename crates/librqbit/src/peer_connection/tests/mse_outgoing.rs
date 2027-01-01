//! Dialing with message stream encryption: what `manage_peer_outgoing` does per policy, against
//! real sockets and scripted peers.
//!
//! The listener (`TestPeer`) hands each connection it accepts to the next item of a list of
//! behaviours, and keeps a record of what it saw of it, so that a test can say how many
//! connections were made, what came first on each, and which MSE handshake the peer itself
//! made. Nothing here waits for a fixed time: the tests stop when the peer has seen what they
//! are about, and the ones that are about a timeout set it to milliseconds and assert no more
//! than that it took at least that long (a timer never fires early). The clock is not paused:
//! a paused clock jumps ahead whenever the runtime waits for a socket, and a connect does.

use std::{collections::BTreeMap, net::SocketAddr};

use librqbit_core::hash_id::Id32;
use mse::{Crypto, EncryptionLevel, EncryptionOptions, EncryptionPolicy, OutgoingFirst};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex as AsyncMutex, broadcast, mpsc},
    task::JoinHandle,
};

use super::*;
use crate::{
    peer_encryption::{self, PeerEncryption},
    stream_connect::MseStatsSnapshot,
};

/// What a hung test is stopped by. A passing test never gets near it: it is what a dial that
/// waits for something that does not come (a timeout that is not applied) ends at.
const GUARD: Duration = Duration::from_secs(30);
const HEADER: &[u8] = b"\x13BitTorrent protocol";
/// The extension id the metadata peer declares for `ut_metadata`, and the one rqbit declares.
const THEIR_UT_METADATA: u8 = 37;
const OUR_UT_METADATA: u8 = 3;

fn v1_id() -> Id20 {
    Id20::new([0x11; 20])
}

fn v2_hash() -> Id32 {
    Id32::new([0x22; 32])
}

fn v2_id() -> Id20 {
    v2_hash().truncate_for_dht()
}

fn our_peer_id() -> Id20 {
    Id20::new([0x22; 20])
}

fn their_peer_id() -> Id20 {
    Id20::new([0x33; 20])
}

// ---------------------------------------------------------------------------------------------
// The peer
// ---------------------------------------------------------------------------------------------

/// What a peer does with a connection it accepted.
#[derive(Clone)]
enum Behaviour {
    /// Closes it at once.
    Close,
    /// Closes the listening socket, then the connection: a later connect is refused.
    CloseAndStopListening,
    /// Reads everything and never answers.
    Silent,
    /// Answers with 96 bytes that are no public key (they are 0xff, above the prime).
    Garbage,
    /// A peer that speaks the plain protocol only: a connection that does not start with the
    /// BitTorrent handshake is closed after its first 20 bytes.
    Plain,
    /// A peer that speaks MSE with these options; `plain`: it also serves a plain handshake,
    /// otherwise it closes a connection that starts with one.
    Mse {
        options: EncryptionOptions,
        plain: bool,
    },
    /// Completes the MSE handshake and reads the BitTorrent handshake that came with it, then
    /// closes the connection without a word.
    MseThenClose,
}

/// What a served connection does after the handshakes.
#[derive(Clone)]
enum Serve {
    /// Reads one message (what it is is recorded), sends an unchoke, reads until the end.
    Basic,
    /// Answers the handshake with the id of another torrent, then reads until the end.
    WrongTorrent,
    /// Serves this info dict as the metadata (BEP 9), in one piece.
    Metadata(Vec<u8>),
}

/// What a peer saw of one connection.
#[derive(Debug, Default)]
struct Record {
    /// What was read off the wire: the first 20 bytes when the peer had to tell MSE from a plain
    /// handshake, everything for a silent peer.
    raw: Vec<u8>,
    /// What the peer's own MSE handshake gave: the torrent the dialer named, and the crypto
    /// chosen.
    mse: Option<(Id20, Crypto)>,
    /// What it ended with if it failed.
    mse_error: Option<String>,
    /// The BitTorrent handshake the dialer sent, as it arrived (after decryption).
    handshake: Option<Handshake>,
    /// The id of the first message after the handshake.
    first_message: Option<u8>,
}

impl Record {
    fn started_with_a_plain_handshake(&self) -> bool {
        self.raw.starts_with(HEADER)
    }
}

struct TestPeer {
    address: SocketAddr,
    /// The connections accepted, in order, with the address they came from.
    accepted: AsyncMutex<tokio::sync::mpsc::UnboundedReceiver<(usize, SocketAddr)>>,
    tasks: std::sync::Arc<parking_lot::Mutex<BTreeMap<usize, JoinHandle<Record>>>>,
    _listener_task: JoinHandle<()>,
}

impl TestPeer {
    /// `ids`: the torrents the peer knows, for the MSE handshake.
    async fn start(behaviours: Vec<Behaviour>, serve: Serve, ids: Vec<Id20>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (accepted_tx, accepted) = mpsc::unbounded_channel();
        let tasks = std::sync::Arc::new(parking_lot::Mutex::new(BTreeMap::new()));
        let task_list = tasks.clone();
        let listener_task = tokio::spawn(async move {
            let mut index = 0;
            loop {
                let Ok((stream, from)) = listener.accept().await else {
                    return;
                };
                // A connection the script has no behaviour for is closed (and counted).
                let behaviour = behaviours.get(index).cloned().unwrap_or(Behaviour::Close);
                if matches!(behaviour, Behaviour::CloseAndStopListening) {
                    drop(listener);
                    drop(stream);
                    let _ = accepted_tx.send((index, from));
                    return;
                }
                let handle = tokio::spawn(run_connection(
                    stream,
                    behaviour,
                    serve.clone(),
                    ids.clone(),
                ));
                task_list.lock().insert(index, handle);
                let _ = accepted_tx.send((index, from));
                index += 1;
            }
        });
        Self {
            address,
            accepted: AsyncMutex::new(accepted),
            tasks,
            _listener_task: listener_task,
        }
    }

    /// How many connections were made to the peer. It makes one more, and waits for the peer to
    /// accept it: connections are accepted in the order they were made, so when it is accepted,
    /// all the others are, and the number of the probe is the number of the others.
    async fn connections_made(&self) -> usize {
        let probe = TcpStream::connect(self.address).await.unwrap();
        let me = probe.local_addr().unwrap();
        let mut accepted = self.accepted.lock().await;
        loop {
            let (index, from) = accepted.recv().await.unwrap();
            if from == me {
                return index;
            }
        }
    }

    /// What the peer saw of the first `made` connections, after they have all ended (the dialer
    /// is gone, so they do).
    async fn records(&self, made: usize) -> Vec<Record> {
        let mut records = Vec::new();
        for index in 0..made {
            let handle = self.tasks.lock().remove(&index).expect("a connection task");
            records.push(handle.await.unwrap());
        }
        records
    }
}

async fn run_connection(
    stream: TcpStream,
    behaviour: Behaviour,
    serve: Serve,
    ids: Vec<Id20>,
) -> Record {
    let mut record = Record::default();
    match behaviour {
        Behaviour::Close | Behaviour::CloseAndStopListening => {}
        Behaviour::Silent => {
            let mut stream = stream;
            let mut raw = Vec::new();
            let _ = stream.read_to_end(&mut raw).await;
            record.raw = raw;
        }
        Behaviour::Garbage => {
            let mut stream = stream;
            stream.write_all(&[0xff; 96]).await.unwrap();
            let mut raw = Vec::new();
            let _ = stream.read_to_end(&mut raw).await;
            record.raw = raw;
        }
        Behaviour::Plain => {
            let (mut reader, writer) = stream.into_split();
            if !start_plain(&mut reader, &mut record).await {
                return record;
            }
            serve_connection(reader, writer, &serve, &mut record).await;
        }
        Behaviour::Mse { options, plain } => {
            let (mut reader, mut writer) = stream.into_split();
            let mut head = [0u8; 20];
            if reader.read_exact(&mut head).await.is_err() {
                return record;
            }
            record.raw = head.to_vec();
            if head == HEADER {
                if plain && finish_plain_handshake(&mut reader, &mut record).await {
                    serve_connection(reader, writer, &serve, &mut record).await;
                }
                return record;
            }
            let mut replay = mse::stream::MseReader::replay(head.to_vec(), reader);
            let established = mse::handshake::receive(
                &mut replay,
                &mut writer,
                |is_it| ids.iter().find(|id| is_it(&id.0)).map(|id| id.0),
                &options,
            )
            .await;
            let established = match established {
                Ok(established) => established,
                Err(error) => {
                    record.mse_error = Some(format!("{error:?}"));
                    return record;
                }
            };
            let encrypted = peer_encryption::apply(
                established,
                Box::new(replay.into_vectored_compat()),
                Box::new(writer),
            );
            record.mse = Some((
                Id20::new(encrypted.skey),
                match encrypted.encryption {
                    PeerEncryption::Rc4 => Crypto::Rc4,
                    _ => Crypto::Plaintext,
                },
            ));
            serve_connection(encrypted.reader, encrypted.writer, &serve, &mut record).await;
        }
        Behaviour::MseThenClose => {
            let (mut reader, mut writer) = stream.into_split();
            let established = mse::handshake::receive(
                &mut reader,
                &mut writer,
                |is_it| ids.iter().find(|id| is_it(&id.0)).map(|id| id.0),
                &EncryptionOptions::default(),
            )
            .await
            .unwrap();
            let mut encrypted = peer_encryption::apply(
                established,
                Box::new(reader.into_vectored_compat()),
                Box::new(writer),
            );
            record.handshake = read_handshake(&mut encrypted.reader).await;
        }
    }
    record
}

/// The ids every test peer accepts for MSE: those of the torrents of the tests.
fn served_ids() -> Vec<Id20> {
    vec![v1_id(), v2_id()]
}

/// Reads the first 20 bytes of a plain connection; false if they are not a handshake's.
async fn start_plain(reader: &mut tokio::net::tcp::OwnedReadHalf, record: &mut Record) -> bool {
    let mut head = [0u8; 20];
    if reader.read_exact(&mut head).await.is_err() {
        return false;
    }
    record.raw = head.to_vec();
    head == HEADER && finish_plain_handshake(reader, record).await
}

/// Reads the rest of a plain handshake, of which the first 20 bytes are read.
async fn finish_plain_handshake(
    reader: &mut tokio::net::tcp::OwnedReadHalf,
    record: &mut Record,
) -> bool {
    let mut rest = [0u8; 48];
    if reader.read_exact(&mut rest).await.is_err() {
        return false;
    }
    let mut bytes = HEADER.to_vec();
    bytes.extend_from_slice(&rest);
    record.handshake = Handshake::deserialize(&bytes)
        .ok()
        .map(|(handshake, _)| handshake);
    record.handshake.is_some()
}

/// Reads exactly one handshake off a stream, leaving what follows.
async fn read_handshake(reader: &mut (impl AsyncRead + Unpin)) -> Option<Handshake> {
    let mut bytes = [0u8; 68];
    reader.read_exact(&mut bytes).await.ok()?;
    Handshake::deserialize(&bytes)
        .ok()
        .map(|(handshake, _)| handshake)
}

/// The rest of a served connection, when the dialer's handshake is read (`record.handshake`, or
/// still to be read from `reader` when it came through MSE).
async fn serve_connection(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    serve: &Serve,
    record: &mut Record,
) {
    if record.handshake.is_none() {
        record.handshake = read_handshake(&mut reader).await;
    }
    let Some(received_id) = record.handshake.as_ref().map(|h| h.info_hash) else {
        return;
    };
    let reply_id = match serve {
        Serve::WrongTorrent => Id20::new([0x99; 20]),
        _ => received_id,
    };
    let mut reply = [0u8; 68];
    let len = Handshake::new(reply_id, their_peer_id()).serialize_unchecked_len(&mut reply);
    assert_eq!(len, 68);
    if writer.write_all(&reply).await.is_err() {
        return;
    }
    match serve {
        Serve::WrongTorrent => {
            let mut rest = Vec::new();
            let _ = reader.read_to_end(&mut rest).await;
        }
        Serve::Basic => {
            let Some(frame) = read_frame(&mut reader).await else {
                return;
            };
            record.first_message = frame.first().copied();
            // An unchoke.
            if writer.write_all(&[0, 0, 0, 1, 1]).await.is_err() {
                return;
            }
            let mut rest = Vec::new();
            let _ = reader.read_to_end(&mut rest).await;
        }
        Serve::Metadata(info) => {
            let mut extended = vec![0u8];
            extended.extend_from_slice(
                format!(
                    "d1:md11:ut_metadatai{THEIR_UT_METADATA}ee13:metadata_sizei{}ee",
                    info.len()
                )
                .as_bytes(),
            );
            if writer.write_all(&message(20, &extended)).await.is_err() {
                return;
            }
            while let Some(frame) = read_frame(&mut reader).await {
                if frame.len() >= 2 && frame[0] == 20 && frame[1] == THEIR_UT_METADATA {
                    let mut data = vec![OUR_UT_METADATA];
                    data.extend_from_slice(
                        format!("d8:msg_typei1e5:piecei0e10:total_sizei{}ee", info.len())
                            .as_bytes(),
                    );
                    data.extend_from_slice(info);
                    if writer.write_all(&message(20, &data)).await.is_err() {
                        return;
                    }
                }
            }
        }
    }
}

async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> Option<Vec<u8>> {
    let mut length = [0u8; 4];
    reader.read_exact(&mut length).await.ok()?;
    let mut frame = vec![0u8; u32::from_be_bytes(length) as usize];
    reader.read_exact(&mut frame).await.ok()?;
    Some(frame)
}

fn message(id: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = u32::try_from(payload.len() + 1)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    bytes.push(id);
    bytes.extend_from_slice(payload);
    bytes
}

// ---------------------------------------------------------------------------------------------
// The dialer
// ---------------------------------------------------------------------------------------------

/// A handler that counts what the connection tells it, and reports the peer's messages.
struct Probe {
    connected: std::sync::atomic::AtomicUsize,
    encryption: parking_lot::Mutex<Vec<PeerEncryption>>,
    messages: mpsc::UnboundedSender<()>,
}

impl PeerConnectionHandler for Arc<Probe> {
    fn on_connected(&self, _connection_time: Duration) {
        self.connected
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    fn on_encryption_negotiated(&self, encryption: PeerEncryption) {
        self.encryption.lock().push(encryption);
    }

    fn expecting_data(&self) -> bool {
        false
    }

    fn should_send_bitfield(&self) -> bool {
        false
    }

    fn serialize_bitfield_message_to_buf(&self, _buf: &mut [u8]) -> anyhow::Result<usize> {
        anyhow::bail!("unexpected bitfield")
    }

    fn on_handshake(&self, _handshake: Handshake, _kind: ConnectionKind) -> anyhow::Result<()> {
        Ok(())
    }

    fn on_extended_handshake(&self, _: &ExtendedHandshake<ByteBuf>) -> anyhow::Result<()> {
        Ok(())
    }

    async fn on_received_message(&self, _msg: Message<'_>) -> anyhow::Result<()> {
        let _ = self.messages.send(());
        Ok(())
    }

    fn should_transmit_have(&self, _id: ValidPieceIndex) -> bool {
        false
    }

    fn on_uploaded_bytes(&self, _bytes: u32) {}

    fn read_chunk(&self, _chunk: &UploadRange, _buf: &mut [u8]) -> anyhow::Result<()> {
        anyhow::bail!("unexpected upload")
    }
}

/// What to dial with.
#[derive(Clone)]
struct Dialing {
    encryption: EncryptionOptions,
    hashes: InfoHashes,
    dial_id: Id20,
    read_write_timeout: Duration,
}

impl Dialing {
    fn new(encryption: EncryptionOptions) -> Self {
        Self {
            encryption,
            hashes: InfoHashes::from_v1(v1_id()),
            dial_id: v1_id(),
            read_write_timeout: Duration::from_secs(10),
        }
    }

    fn torrent(mut self, hashes: InfoHashes, dial_id: Id20) -> Self {
        self.hashes = hashes;
        self.dial_id = dial_id;
        self
    }
}

/// What came of a dial.
struct Outcome {
    /// What `manage_peer_outgoing` returned, if it did: it does not when the test stopped it
    /// after the peer's unchoke came through (the connection worked both ways).
    ended: Option<Result<()>>,
    probe: Arc<Probe>,
    stats: MseStatsSnapshot,
    elapsed: Duration,
}

impl Outcome {
    /// (handshakes completed, fallbacks, failures with nothing connected)
    fn counters(&self) -> (u64, u64, u64) {
        (
            self.stats.outgoing,
            self.stats.fallbacks,
            self.stats.outgoing_failed,
        )
    }

    fn connected(&self) -> usize {
        self.probe
            .connected
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn encryption(&self) -> Vec<PeerEncryption> {
        self.probe.encryption.lock().clone()
    }

    /// The connection worked and the peer's unchoke arrived.
    fn assert_worked(&self) {
        if let Some(ended) = &self.ended {
            panic!(
                "the connection ended: {:?}",
                ended.as_ref().map_err(|e| e.to_string())
            );
        }
    }

    /// The error the dial ended with.
    fn error(&self) -> &Error {
        match &self.ended {
            Some(Err(error)) => error,
            Some(Ok(())) => panic!("the connection ended without an error"),
            None => panic!("the connection worked"),
        }
    }
}

/// Dial `address` until the peer's unchoke arrives or the dial ends. The connection is closed
/// when this returns.
async fn dial(address: SocketAddr, dialing: Dialing) -> Outcome {
    let connector = Arc::new(
        StreamConnector::new(StreamConnectorArgs {
            enable_tcp: true,
            ..Default::default()
        })
        .await
        .unwrap(),
    );
    let (messages, mut unchokes) = mpsc::unbounded_channel();
    let probe = Arc::new(Probe {
        connected: Default::default(),
        encryption: Default::default(),
        messages,
    });
    let peer = PeerConnection::new(
        address,
        dialing.dial_id,
        our_peer_id(),
        probe.clone(),
        Some(PeerConnectionOptions {
            connect_timeout: Some(Duration::from_secs(5)),
            read_write_timeout: Some(dialing.read_write_timeout),
            encryption: Some(dialing.encryption),
            ..Default::default()
        }),
        BlockingSpawner::new(1),
        connector.clone(),
    )
    .with_info_hashes(dialing.hashes);
    let (_sender, receiver) = mpsc::unbounded_channel();
    let (_have, have_receiver) = broadcast::channel(1);
    let started = tokio::time::Instant::now();
    let ended = {
        let run = peer.manage_peer_outgoing(receiver, have_receiver);
        tokio::select! {
            result = timeout(GUARD, run) => Some(result.expect("the dial hung")),
            _ = unchokes.recv() => None,
        }
    };
    let elapsed = started.elapsed();
    drop(peer);
    Outcome {
        ended,
        probe,
        stats: connector.stats().mse.snapshot(),
        elapsed,
    }
}

fn options(policy: EncryptionPolicy, first: OutgoingFirst) -> EncryptionOptions {
    EncryptionOptions {
        policy,
        outgoing_first: first,
        ..Default::default()
    }
}

fn enabled() -> EncryptionOptions {
    options(EncryptionPolicy::Enabled, OutgoingFirst::Mse)
}

fn plain_first() -> EncryptionOptions {
    options(EncryptionPolicy::Enabled, OutgoingFirst::Plain)
}

fn required() -> EncryptionOptions {
    options(EncryptionPolicy::Required, OutgoingFirst::Mse)
}

fn disabled() -> EncryptionOptions {
    options(EncryptionPolicy::Disabled, OutgoingFirst::Mse)
}

/// A peer that speaks MSE, takes a plain handshake as well, and picks RC4 (or not) from an offer
/// of both.
fn mse_peer(prefer_rc4: bool) -> Behaviour {
    Behaviour::Mse {
        options: EncryptionOptions {
            prefer_rc4,
            ..Default::default()
        },
        plain: true,
    }
}

/// A peer that speaks only MSE.
fn mse_only_peer() -> Behaviour {
    Behaviour::Mse {
        options: EncryptionOptions::default(),
        plain: false,
    }
}

/// Run a dial against a peer with `behaviours`, and gather what the peer saw.
async fn run(behaviours: Vec<Behaviour>, dialing: Dialing) -> (Outcome, Vec<Record>) {
    run_serving(behaviours, Serve::Basic, dialing).await
}

async fn run_serving(
    behaviours: Vec<Behaviour>,
    serve: Serve,
    dialing: Dialing,
) -> (Outcome, Vec<Record>) {
    let peer = TestPeer::start(behaviours, serve, served_ids()).await;
    let outcome = dial(peer.address, dialing).await;
    let made = peer.connections_made().await;
    let records = peer.records(made).await;
    (outcome, records)
}

// ---------------------------------------------------------------------------------------------
// MSE first, against a peer that speaks it
// ---------------------------------------------------------------------------------------------

/// The peer chooses the protection (we offer both): whatever it chooses carries data both ways,
/// and the initial payload of the handshake is our BitTorrent handshake.
#[tokio::test]
async fn mse_first_against_an_mse_peer_carries_data_both_ways() {
    for (prefer_rc4, expected, crypto) in [
        (true, PeerEncryption::Rc4, Crypto::Rc4),
        (false, PeerEncryption::Plaintext, Crypto::Plaintext),
    ] {
        let (outcome, records) = run(vec![mse_peer(prefer_rc4)], Dialing::new(enabled())).await;
        // The peer's unchoke arrived (it is decrypted right), and the peer read our extended
        // handshake (ours is encrypted right).
        outcome.assert_worked();
        assert_eq!(outcome.encryption(), vec![expected]);
        assert_eq!(outcome.connected(), 1);
        assert_eq!(outcome.counters(), (1, 0, 0));
        assert_eq!(records.len(), 1, "one connection");
        let record = &records[0];
        assert!(
            !record.started_with_a_plain_handshake(),
            "the wire started with {:?}",
            record.raw
        );
        assert_eq!(record.mse, Some((v1_id(), crypto)));
        let handshake = record.handshake.as_ref().expect("the initial payload");
        assert_eq!(handshake.info_hash, v1_id());
        assert_eq!(handshake.peer_id, our_peer_id());
        assert_eq!(record.first_message, Some(20));
    }
}

/// `level` is what we offer: RC4 only, and a peer that would choose plain data from both has to
/// take RC4; plain data only, and it has to take that.
#[tokio::test]
async fn the_level_is_what_is_offered() {
    for (level, expected) in [
        (EncryptionLevel::Rc4, PeerEncryption::Rc4),
        (EncryptionLevel::Plaintext, PeerEncryption::Plaintext),
    ] {
        // This peer prefers plain data when it has the choice, for `Rc4`, and RC4 for `Plaintext`.
        let prefer_rc4 = level == EncryptionLevel::Plaintext;
        let (outcome, records) = run(
            vec![mse_peer(prefer_rc4)],
            Dialing::new(EncryptionOptions { level, ..enabled() }),
        )
        .await;
        outcome.assert_worked();
        assert_eq!(outcome.encryption(), vec![expected]);
        assert_eq!(records.len(), 1);
    }
}

/// A peer that allows plain data only has nothing in common with an offer of RC4 only: its own
/// handshake fails (it is the one that would have had to choose plain data).
#[tokio::test]
async fn an_offer_of_rc4_only_is_not_taken_by_a_peer_that_allows_plain_data_only() {
    let plaintext_only = Behaviour::Mse {
        options: EncryptionOptions {
            level: EncryptionLevel::Plaintext,
            ..Default::default()
        },
        plain: false,
    };
    let (outcome, records) = run(
        vec![plaintext_only],
        Dialing::new(EncryptionOptions {
            level: EncryptionLevel::Rc4,
            ..required()
        }),
    )
    .await;
    assert!(matches!(outcome.error(), Error::MseHandshake(_)));
    assert_eq!(records.len(), 1, "no second connection");
    let peer_error = records[0].mse_error.as_deref().expect("the peer's error");
    assert!(peer_error.contains("NoCommonCrypto"), "{peer_error}");
    assert_eq!(outcome.counters(), (0, 0, 1));
}

/// The MSE handshake names the torrent with the id the plain handshake carries: the one the
/// peer is dialed with, for v1, v2-only and hybrid torrents, and for a hybrid with either id.
#[tokio::test]
async fn the_skey_is_the_id_the_peer_is_dialed_with() {
    let hybrid = InfoHashes::hybrid(v1_id(), v2_hash());
    let cases = [
        ("v1", InfoHashes::from_v1(v1_id()), v1_id()),
        ("v2-only", InfoHashes::from_v2(v2_hash()), v2_id()),
        ("hybrid dialed with v1", hybrid, v1_id()),
        ("hybrid dialed with v2", hybrid, v2_id()),
    ];
    for (name, hashes, dial_id) in cases {
        let (outcome, records) = run(
            vec![mse_peer(true)],
            Dialing::new(enabled()).torrent(hashes, dial_id),
        )
        .await;
        outcome.assert_worked();
        assert_eq!(records.len(), 1, "{name}");
        assert_eq!(
            records[0].mse.map(|(skey, _)| skey),
            Some(dial_id),
            "{name}: the skey"
        );
        let handshake = records[0].handshake.as_ref().expect(name);
        assert_eq!(handshake.info_hash, dial_id, "{name}: the initial payload");
        // A hybrid dialed with its v1 hash offers the upgrade in the handshake, as a plain
        // connection does; nothing else has the bit.
        assert_eq!(
            handshake.supports_v2(),
            name == "hybrid dialed with v1",
            "{name}: the v2 bit"
        );
        assert_eq!(outcome.counters(), (1, 0, 0), "{name}");
    }
}

// ---------------------------------------------------------------------------------------------
// MSE first, against a peer that does not speak it: the plain connection
// ---------------------------------------------------------------------------------------------

/// What a fallback to a plain connection looks like from both sides.
fn assert_fell_back_to_plain(outcome: &Outcome, records: &[Record]) {
    outcome.assert_worked();
    assert_eq!(outcome.encryption(), vec![PeerEncryption::None]);
    assert_eq!(
        outcome.connected(),
        1,
        "on_connected is called once per peer"
    );
    assert_eq!(outcome.counters(), (0, 1, 0));
    assert_eq!(records.len(), 2, "the MSE connection and the plain one");
    assert!(records[1].started_with_a_plain_handshake());
    let handshake = records[1].handshake.as_ref().expect("a plain handshake");
    assert_eq!(handshake.info_hash, v1_id());
    assert_eq!(records[1].first_message, Some(20));
}

#[tokio::test]
async fn a_peer_that_closes_the_connection_at_once_is_dialed_again_plain() {
    let (outcome, records) = run(
        vec![Behaviour::Close, Behaviour::Plain],
        Dialing::new(enabled()),
    )
    .await;
    assert_fell_back_to_plain(&outcome, &records);
}

#[tokio::test]
async fn a_plain_peer_that_drops_the_key_exchange_is_dialed_again_plain() {
    let (outcome, records) = run(
        vec![Behaviour::Plain, Behaviour::Plain],
        Dialing::new(enabled()),
    )
    .await;
    assert_fell_back_to_plain(&outcome, &records);
    // It saw a key exchange where it expected a handshake.
    assert!(!records[0].started_with_a_plain_handshake());
    assert_eq!(records[0].raw.len(), 20);
    assert!(records[0].handshake.is_none());
}

#[tokio::test]
async fn a_peer_that_answers_garbage_is_dialed_again_plain() {
    let (outcome, records) = run(
        vec![Behaviour::Garbage, Behaviour::Plain],
        Dialing::new(enabled()),
    )
    .await;
    assert_fell_back_to_plain(&outcome, &records);
}

/// A peer that says nothing is waited for as long as the MSE handshake may take, which is
/// shorter than what a plain one may; then it is dialed again, and the plain connection has all
/// of its time.
#[tokio::test]
async fn a_silent_peer_is_dialed_again_plain_after_the_mse_timeout() {
    let mse_timeout = Duration::from_millis(50);
    let mut dialing = Dialing::new(EncryptionOptions {
        handshake_timeout: mse_timeout,
        ..enabled()
    });
    // If the MSE attempt waited for this, the guard would end the test.
    dialing.read_write_timeout = Duration::from_secs(600);
    let (outcome, records) = run(vec![Behaviour::Silent, Behaviour::Plain], dialing).await;
    assert_fell_back_to_plain(&outcome, &records);
    assert!(outcome.elapsed >= mse_timeout, "took {:?}", outcome.elapsed);
    // What the silent peer got was the start of a key exchange: no handshake in the clear.
    assert!(!records[0].started_with_a_plain_handshake());
    assert!(!records[0].raw.is_empty());
}

/// The plain connection after a fallback gets the normal timeouts, and it is its error that
/// comes out.
#[tokio::test]
async fn the_plain_retry_has_the_normal_timeouts_and_its_error_is_the_one_that_comes_out() {
    let mse_timeout = Duration::from_millis(50);
    let mut dialing = Dialing::new(EncryptionOptions {
        handshake_timeout: mse_timeout,
        ..enabled()
    });
    // Much longer than the MSE timeout: the retry waits for the whole of it, not for that.
    let rwtimeout = Duration::from_millis(400);
    dialing.read_write_timeout = rwtimeout;
    let (outcome, records) = run(vec![Behaviour::Silent, Behaviour::Silent], dialing).await;
    assert!(
        matches!(outcome.error(), Error::Timeout("reading")),
        "{}",
        outcome.error()
    );
    assert!(
        outcome.elapsed >= mse_timeout + rwtimeout,
        "took {:?}",
        outcome.elapsed
    );
    assert_eq!(records.len(), 2);
    assert!(records[1].started_with_a_plain_handshake());
    // The MSE attempt failed and nothing was connected.
    assert_eq!(outcome.counters(), (0, 0, 1));
    assert_eq!(outcome.connected(), 1);
    assert!(outcome.encryption().is_empty());
}

/// Neither works: the error that comes out is the plain connection's, whatever the MSE
/// attempt's was.
#[tokio::test]
async fn when_both_attempts_fail_the_plain_error_comes_out() {
    let (outcome, records) = run(
        vec![Behaviour::Close, Behaviour::Close],
        Dialing::new(enabled()),
    )
    .await;
    assert!(
        matches!(
            outcome.error(),
            Error::PeerDisconnectedReadingHandshake
                | Error::ReadHandshake(_)
                | Error::WriteHandshake(_)
        ),
        "{}",
        outcome.error()
    );
    assert_eq!(records.len(), 2);
    assert_eq!(outcome.connected(), 1);
    assert_eq!(outcome.counters(), (0, 0, 1));
}

/// The second connection is refused: the error is the connection's, `on_connected` was called
/// once (for the first connection), and the attempt counts as a failure.
#[tokio::test]
async fn a_second_connection_that_cannot_be_made_ends_the_dial() {
    let peer = TestPeer::start(
        vec![Behaviour::CloseAndStopListening],
        Serve::Basic,
        served_ids(),
    )
    .await;
    let outcome = dial(peer.address, Dialing::new(enabled())).await;
    assert!(
        matches!(
            outcome.error(),
            Error::TcpConnect(_) | Error::Connect { .. }
        ),
        "{}",
        outcome.error()
    );
    assert_eq!(outcome.connected(), 1);
    assert_eq!(outcome.counters(), (0, 0, 1));
}

/// A peer that cannot be connected to at all is a plain connect failure: nothing was connected,
/// nothing is retried and no MSE counter moves.
#[tokio::test]
async fn a_connect_failure_is_not_retried_and_is_not_an_mse_failure() {
    let address = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };
    let outcome = dial(address, Dialing::new(enabled())).await;
    assert!(
        matches!(
            outcome.error(),
            Error::TcpConnect(_) | Error::Connect { .. }
        ),
        "{}",
        outcome.error()
    );
    assert_eq!(outcome.connected(), 0);
    assert_eq!(outcome.counters(), (0, 0, 0));
}

// ---------------------------------------------------------------------------------------------
// A peer that answered is not dialed again
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_peer_that_breaks_after_a_valid_mse_reply_is_not_dialed_again() {
    let (outcome, records) = run(
        vec![Behaviour::MseThenClose, Behaviour::Plain],
        Dialing::new(enabled()),
    )
    .await;
    assert!(
        matches!(
            outcome.error(),
            Error::PeerDisconnectedReadingHandshake | Error::ReadHandshake(_)
        ),
        "{}",
        outcome.error()
    );
    assert_eq!(records.len(), 1, "no second connection");
    // The peer had our handshake, as the initial payload.
    assert_eq!(
        records[0].handshake.as_ref().map(|h| h.info_hash),
        Some(v1_id())
    );
    assert_eq!(outcome.connected(), 1);
    // The handshake completed; nothing was a failure of it.
    assert_eq!(outcome.counters(), (1, 0, 0));
    assert!(outcome.encryption().is_empty());
}

// ---------------------------------------------------------------------------------------------
// Required
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn required_connects_to_an_mse_peer() {
    let (outcome, records) = run(vec![mse_only_peer()], Dialing::new(required())).await;
    outcome.assert_worked();
    assert_eq!(outcome.encryption(), vec![PeerEncryption::Rc4]);
    assert_eq!(records.len(), 1);
    assert_eq!(outcome.counters(), (1, 0, 0));
}

/// Against a peer that speaks plain only, the typed error comes out, no second connection is
/// made, and the peer got nothing that is a BitTorrent handshake.
#[tokio::test]
async fn required_against_a_plain_peer_fails_and_sends_no_plain_handshake() {
    let (outcome, records) = run(
        vec![Behaviour::Plain, Behaviour::Plain],
        Dialing::new(required()),
    )
    .await;
    assert!(
        matches!(outcome.error(), Error::MseHandshake(mse::MseError::Io(_))),
        "{}",
        outcome.error()
    );
    assert_eq!(records.len(), 1, "no second connection");
    assert!(!records[0].started_with_a_plain_handshake());
    assert!(records[0].handshake.is_none());
    assert_eq!(outcome.counters(), (0, 0, 1));
    assert_eq!(outcome.connected(), 1);
    assert!(outcome.encryption().is_empty());
}

/// Against a peer that reads and never answers, everything that was sent is what the MSE
/// handshake sends: no plain handshake at all, at any point, and the error is the timeout.
#[tokio::test]
async fn required_against_a_silent_peer_times_out_and_sends_no_plain_handshake() {
    let mse_timeout = Duration::from_millis(50);
    let mut dialing = Dialing::new(EncryptionOptions {
        handshake_timeout: mse_timeout,
        ..required()
    });
    dialing.read_write_timeout = Duration::from_secs(600);
    let (outcome, records) = run(vec![Behaviour::Silent, Behaviour::Plain], dialing).await;
    assert!(
        matches!(
            outcome.error(),
            Error::MseHandshake(mse::MseError::Timeout(t)) if *t == mse_timeout
        ),
        "{}",
        outcome.error()
    );
    assert_eq!(records.len(), 1, "no second connection");
    // All of what the peer read, not only its start.
    assert!(!records[0].raw.is_empty());
    assert!(
        !records[0]
            .raw
            .windows(HEADER.len())
            .any(|window| window == HEADER),
        "a plain handshake was sent"
    );
    assert_eq!(outcome.counters(), (0, 0, 1));
}

/// `Required` with a peer that answers garbage: the typed error, nothing sent in the clear.
#[tokio::test]
async fn required_against_garbage_fails_with_the_typed_error() {
    let (outcome, records) = run(
        vec![Behaviour::Garbage, Behaviour::Plain],
        Dialing::new(required()),
    )
    .await;
    assert!(
        matches!(
            outcome.error(),
            Error::MseHandshake(mse::MseError::DegeneratePublicKey)
        ),
        "{}",
        outcome.error()
    );
    assert_eq!(records.len(), 1);
    assert!(!records[0].started_with_a_plain_handshake());
    assert_eq!(outcome.counters(), (0, 0, 1));
}

// ---------------------------------------------------------------------------------------------
// Disabled
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn disabled_sends_the_plain_handshake_first_and_only() {
    let (outcome, records) = run(vec![Behaviour::Plain], Dialing::new(disabled())).await;
    outcome.assert_worked();
    assert_eq!(outcome.encryption(), vec![PeerEncryption::None]);
    assert_eq!(records.len(), 1);
    assert!(records[0].started_with_a_plain_handshake());
    assert_eq!(outcome.connected(), 1);
    assert_eq!(outcome.counters(), (0, 0, 0));
}

/// A peer that insists on MSE is not dialed again with MSE: `Disabled` means it.
#[tokio::test]
async fn disabled_never_tries_mse_not_even_after_a_failure() {
    let (outcome, records) = run(
        vec![mse_only_peer(), mse_peer(true)],
        Dialing::new(disabled()),
    )
    .await;
    assert!(
        matches!(
            outcome.error(),
            Error::PeerDisconnectedReadingHandshake | Error::ReadHandshake(_)
        ),
        "{}",
        outcome.error()
    );
    assert_eq!(records.len(), 1, "no second connection");
    assert!(records[0].started_with_a_plain_handshake());
    assert_eq!(outcome.counters(), (0, 0, 0));
}

// ---------------------------------------------------------------------------------------------
// Plain first
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn plain_first_against_a_plain_peer_is_one_plain_connection() {
    let (outcome, records) = run(vec![Behaviour::Plain], Dialing::new(plain_first())).await;
    outcome.assert_worked();
    assert_eq!(outcome.encryption(), vec![PeerEncryption::None]);
    assert_eq!(records.len(), 1);
    assert!(records[0].started_with_a_plain_handshake());
    assert_eq!(outcome.counters(), (0, 0, 0));
}

/// A peer that refuses the plain handshake is tried with MSE, on a second connection; it is not
/// a fallback (the counter is for plain connections after an MSE failure).
#[tokio::test]
async fn plain_first_retries_with_mse_when_the_plain_attempt_fails() {
    let (outcome, records) = run(
        vec![mse_only_peer(), mse_only_peer()],
        Dialing::new(plain_first()),
    )
    .await;
    outcome.assert_worked();
    assert_eq!(outcome.encryption(), vec![PeerEncryption::Rc4]);
    assert_eq!(outcome.connected(), 1);
    assert_eq!(records.len(), 2);
    assert!(records[0].started_with_a_plain_handshake());
    assert!(
        records[0].handshake.is_none(),
        "the first was refused, unserved"
    );
    assert!(!records[1].started_with_a_plain_handshake());
    assert_eq!(records[1].mse.map(|(skey, _)| skey), Some(v1_id()));
    assert_eq!(outcome.counters(), (1, 0, 0));
}

/// Both fail: the error is the MSE attempt's, which came last, and it is a failure to connect.
#[tokio::test]
async fn plain_first_when_both_fail_reports_the_mse_error() {
    let (outcome, records) = run(
        vec![Behaviour::Close, Behaviour::Close],
        Dialing::new(plain_first()),
    )
    .await;
    assert!(
        matches!(outcome.error(), Error::MseHandshake(_)),
        "{}",
        outcome.error()
    );
    assert_eq!(records.len(), 2);
    assert_eq!(outcome.connected(), 1);
    assert_eq!(outcome.counters(), (0, 0, 1));
}

/// A plain peer that answers with a handshake of another torrent did answer: no second
/// connection.
#[tokio::test]
async fn plain_first_does_not_retry_a_peer_that_answered() {
    let (outcome, records) = run_serving(
        vec![Behaviour::Plain, mse_peer(true)],
        Serve::WrongTorrent,
        Dialing::new(plain_first()),
    )
    .await;
    assert!(
        matches!(outcome.error(), Error::WrongInfoHash),
        "{}",
        outcome.error()
    );
    assert_eq!(records.len(), 1, "no second connection");
    assert_eq!(outcome.counters(), (0, 0, 0));
}

// ---------------------------------------------------------------------------------------------
// The metadata of a magnet
// ---------------------------------------------------------------------------------------------

/// A magnet link with no metadata: the fetch (`read_metainfo_from_peer`) dials like any
/// other connection and gets the metadata from a peer that speaks MSE.
#[tokio::test]
async fn the_metadata_is_fetched_from_an_mse_peer() {
    use sha1w::ISha1;

    let mut info = b"d6:lengthi1e4:name1:a12:piece lengthi16384e6:pieces20:".to_vec();
    info.extend_from_slice(&[0x5a; 20]);
    info.push(b'e');
    let id = {
        let mut digest = sha1w::Sha1::new();
        digest.update(&info);
        Id20::new(digest.finish())
    };
    let peer = TestPeer::start(
        vec![Behaviour::Mse {
            options: EncryptionOptions::default(),
            plain: false,
        }],
        Serve::Metadata(info.clone()),
        vec![id],
    )
    .await;
    let connector = Arc::new(
        StreamConnector::new(StreamConnectorArgs {
            enable_tcp: true,
            ..Default::default()
        })
        .await
        .unwrap(),
    );
    let fetched = timeout(
        GUARD,
        crate::peer_info_reader::read_metainfo_from_peer(
            peer.address,
            id,
            our_peer_id(),
            InfoHashes::from_v1(id),
            Some(PeerConnectionOptions::default()),
            BlockingSpawner::new(1),
            connector.clone(),
            "test".to_owned(),
        ),
    )
    .await
    .expect("the fetch hung")
    .unwrap();
    assert_eq!(&fetched.info_bytes.0[..], &info[..]);
    let made = peer.connections_made().await;
    let records = peer.records(made).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].mse, Some((id, Crypto::Rc4)));
    assert_eq!(connector.stats().mse.snapshot().outgoing, 1);
}
