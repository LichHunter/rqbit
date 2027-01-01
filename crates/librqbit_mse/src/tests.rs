//! The handshake, end to end, over in-memory connections. All of it runs on a paused clock, so a
//! handshake that waits for something that never comes ends in a timeout at once, not after
//! real seconds.

use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, ReadHalf, WriteHalf,
};

use crate::{
    CRYPTO_PLAINTEXT, CRYPTO_RC4, Crypto, EncryptionLevel, EncryptionOptions, KEY_LEN, KeyPair,
    MseError, Rc4, Skey,
    handshake::{
        Established, MAX_INITIAL_PAYLOAD, MAX_PAD, Randomness, initiate, initiate_with, receive,
        receive_with,
    },
    keys, vectors,
};

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn skey() -> Skey {
    std::array::from_fn(|i| 0xA0 + i as u8)
}

fn private(first: u8) -> [u8; 20] {
    std::array::from_fn(|i| first + i as u8)
}

fn options(level: EncryptionLevel, prefer_rc4: bool) -> EncryptionOptions {
    EncryptionOptions {
        level,
        prefer_rc4,
        ..Default::default()
    }
}

/// The initiator of `reference_vectors.py`: private key 0x01.., `PadA` of 5 bytes a1, `PadC` of
/// 2 bytes c3.
fn initiator_random() -> Randomness {
    Randomness {
        private_key: private(0x01),
        pad_after_key: vec![0xa1; 5],
        pad_after_negotiation: vec![0xc3; 2],
    }
}

/// The receiver of `reference_vectors.py`: private key 0x21.., `PadB` of 3 bytes b2, `PadD` of 4
/// bytes d4.
fn receiver_random() -> Randomness {
    Randomness {
        private_key: private(0x21),
        pad_after_key: vec![0xb2; 3],
        pad_after_negotiation: vec![0xd4; 4],
    }
}

fn random_with_pads(seed: u8, pad_after_key: usize, pad_after_negotiation: usize) -> Randomness {
    Randomness {
        private_key: private(seed),
        pad_after_key: (0..pad_after_key).map(|i| (i * 7) as u8).collect(),
        pad_after_negotiation: (0..pad_after_negotiation).map(|i| (i * 5) as u8).collect(),
    }
}

/// The lookup of a receiver that has this torrent only.
fn knows(skey: Option<Skey>) -> impl FnOnce(&dyn Fn(&Skey) -> bool) -> Option<Skey> {
    move |is_it| skey.filter(|candidate| is_it(candidate))
}

/// A writer that keeps a copy of everything written through it.
struct Tap<T> {
    inner: T,
    log: Arc<Mutex<Vec<u8>>>,
}

impl<T> Tap<T> {
    fn new(inner: T) -> (Self, Arc<Mutex<Vec<u8>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                inner,
                log: log.clone(),
            },
            log,
        )
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Tap<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = std::task::ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
        self.log.lock().unwrap().extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A connection that moves one byte per read and one per write, the worst a network does.
struct OneByte<T>(T);

impl<T: AsyncRead + Unpin> AsyncRead for OneByte<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut byte = [0u8; 1];
        let mut one = ReadBuf::new(&mut byte);
        std::task::ready!(Pin::new(&mut self.0).poll_read(cx, &mut one))?;
        buf.put_slice(one.filled());
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for OneByte<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, &buf[..buf.len().min(1)])
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

type Half = (ReadHalf<DuplexStream>, WriteHalf<DuplexStream>);

fn connection() -> (Half, Half) {
    let (a, b) = tokio::io::duplex(1 << 20);
    (tokio::io::split(a), tokio::io::split(b))
}

/// What a finished side has: how it protects the stream, and the stream.
struct Side<R, W> {
    established: Established,
    reader: crate::stream::MseReader<R>,
    writer: crate::stream::MseWriter<W>,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Side<R, W> {
    fn new(mut established: Established, reader: R, writer: W) -> Self {
        let read = std::mem::replace(
            &mut established.read,
            crate::stream::ReadHalf {
                prefix: Vec::new(),
                rc4: None,
            },
        );
        let write = std::mem::replace(
            &mut established.write,
            crate::stream::WriteHalf { rc4: None },
        );
        Self {
            reader: read.wrap(reader),
            writer: write.wrap(writer),
            established,
        }
    }
}

/// Everything that goes across one exchange.
struct Exchange {
    initiator: Result<Crypto, String>,
    receiver: Result<Crypto, String>,
    initiator_wire: Vec<u8>,
    receiver_wire: Vec<u8>,
    /// What the receiver read first: the initial payload, then the text the initiator sent.
    receiver_got: Vec<u8>,
    initiator_got: Vec<u8>,
}

const HELLO_INITIATOR: &[u8] = b"hello receiver";
const HELLO_RECEIVER: &[u8] = b"hello initiator";

/// Run both sides against each other and, if both finish, send each side's text to the other.
#[allow(clippy::too_many_arguments)]
async fn exchange(
    skey: Skey,
    initial_payload: &[u8],
    initiator_options: &EncryptionOptions,
    receiver_options: &EncryptionOptions,
    initiator_random: Randomness,
    receiver_random: Randomness,
    initiator_text: &[u8],
    receiver_text: &[u8],
) -> Exchange {
    let ((ir, iw), (rr, rw)) = connection();
    let (iw, initiator_log) = Tap::new(iw);
    let (rw, receiver_log) = Tap::new(rw);

    let initiator = async move {
        let (mut ir, mut iw) = (ir, iw);
        let established = initiate_with(
            &mut ir,
            &mut iw,
            &skey,
            initial_payload,
            initiator_options,
            initiator_random,
        )
        .await
        .map_err(|e| e.to_string())?;
        let mut side = Side::new(established, ir, iw);
        side.writer.write_all(initiator_text).await.unwrap();
        side.writer.flush().await.unwrap();
        let mut got = vec![0; receiver_text.len()];
        bounded(side.reader.read_exact(&mut got)).await.unwrap();
        Ok::<_, String>((side.established.crypto, got))
    };
    let receiver = async move {
        let (mut rr, mut rw) = (rr, rw);
        let established = receive_with(
            &mut rr,
            &mut rw,
            knows(Some(skey)),
            receiver_options,
            receiver_random,
        )
        .await
        .map_err(|e| e.to_string())?;
        let mut side = Side::new(established, rr, rw);
        side.writer.write_all(receiver_text).await.unwrap();
        side.writer.flush().await.unwrap();
        let mut got = vec![0; initial_payload.len() + initiator_text.len()];
        bounded(side.reader.read_exact(&mut got)).await.unwrap();
        Ok::<_, String>((side.established.crypto, got))
    };
    let (initiator, receiver) = tokio::join!(initiator, receiver);
    let wire = |log: &Arc<Mutex<Vec<u8>>>| log.lock().unwrap().clone();
    Exchange {
        initiator_wire: wire(&initiator_log),
        receiver_wire: wire(&receiver_log),
        initiator_got: initiator
            .as_ref()
            .map(|(_, got)| got.clone())
            .unwrap_or_default(),
        receiver_got: receiver
            .as_ref()
            .map(|(_, got)| got.clone())
            .unwrap_or_default(),
        initiator: initiator.map(|(crypto, _)| crypto),
        receiver: receiver.map(|(crypto, _)| crypto),
    }
}

// ---------------------------------------------------------------------------------------------
// Byte-exact: the independent implementation.
// ---------------------------------------------------------------------------------------------

/// The whole exchange, bytes in both directions, for fixed keys and paddings, equals what the
/// independent implementation (`tests/reference_vectors.py`) puts on the wire: the keys, the
/// hashes, the order of the fields, the lengths, RC4 and its discarded 1024 bytes, and where
/// the key stream goes on from the handshake into the payload.
#[tokio::test(start_paused = true)]
async fn the_wire_is_what_the_independent_implementation_sends_rc4() {
    let result = exchange(
        skey(),
        b"IA-bytes",
        &options(EncryptionLevel::Both, true),
        &options(EncryptionLevel::Both, true),
        initiator_random(),
        receiver_random(),
        HELLO_INITIATOR,
        HELLO_RECEIVER,
    )
    .await;
    assert_eq!(result.initiator, Ok(Crypto::Rc4));
    assert_eq!(result.receiver, Ok(Crypto::Rc4));
    assert_eq!(
        result.initiator_wire,
        from_hex(vectors::RC4_INITIATOR_TO_RECEIVER)
    );
    assert_eq!(
        result.receiver_wire,
        from_hex(vectors::RC4_RECEIVER_TO_INITIATOR)
    );
    assert_eq!(result.receiver_got, b"IA-byteshello receiver");
    assert_eq!(result.initiator_got, HELLO_RECEIVER);
}

/// The same with plain data selected: the handshake is encrypted, then the text is not, and the
/// initial payload still is (it is sent before the choice is known).
#[tokio::test(start_paused = true)]
async fn the_wire_is_what_the_independent_implementation_sends_plaintext() {
    let result = exchange(
        skey(),
        b"IA-bytes",
        &options(EncryptionLevel::Both, true),
        &options(EncryptionLevel::Both, false),
        initiator_random(),
        receiver_random(),
        HELLO_INITIATOR,
        HELLO_RECEIVER,
    )
    .await;
    assert_eq!(result.initiator, Ok(Crypto::Plaintext));
    assert_eq!(result.receiver, Ok(Crypto::Plaintext));
    assert_eq!(
        result.initiator_wire,
        from_hex(vectors::PLAIN_INITIATOR_TO_RECEIVER)
    );
    assert_eq!(
        result.receiver_wire,
        from_hex(vectors::PLAIN_RECEIVER_TO_INITIATOR)
    );
    // The text is on the wire as it is.
    assert!(result.initiator_wire.ends_with(HELLO_INITIATOR));
    assert!(result.receiver_wire.ends_with(HELLO_RECEIVER));
    assert_eq!(result.receiver_got, b"IA-byteshello receiver");
}

/// No padding, no initial payload, RC4 only offered.
#[tokio::test(start_paused = true)]
async fn the_wire_without_padding_or_initial_payload() {
    let result = exchange(
        skey(),
        b"",
        &options(EncryptionLevel::Rc4, true),
        &options(EncryptionLevel::Both, false),
        Randomness {
            pad_after_key: vec![],
            pad_after_negotiation: vec![],
            ..initiator_random()
        },
        Randomness {
            pad_after_key: vec![],
            pad_after_negotiation: vec![],
            ..receiver_random()
        },
        HELLO_INITIATOR,
        HELLO_RECEIVER,
    )
    .await;
    // The receiver would take plain data if it were offered; RC4 is all there is.
    assert_eq!(result.receiver, Ok(Crypto::Rc4));
    assert_eq!(
        result.initiator_wire,
        from_hex(vectors::RC4_ONLY_NO_PADS_INITIATOR_TO_RECEIVER)
    );
    assert_eq!(
        result.receiver_wire,
        from_hex(vectors::RC4_ONLY_NO_PADS_RECEIVER_TO_INITIATOR)
    );
}

// ---------------------------------------------------------------------------------------------
// Policy: who chooses what.
// ---------------------------------------------------------------------------------------------

/// Every pair of levels, and the receiver's preference: the choice is what the receiver's
/// options and the initiator's offer have in common, RC4 or plain by `prefer_rc4` when both; no
/// common way is a failure for both; and whatever is chosen, text goes both ways intact.
#[tokio::test(start_paused = true)]
async fn the_choice_for_every_pair_of_levels() {
    use EncryptionLevel::{Both, Plaintext, Rc4 as Rc4Only};
    for initiator_level in [Plaintext, Rc4Only, Both] {
        for receiver_level in [Plaintext, Rc4Only, Both] {
            for prefer_rc4 in [true, false] {
                let common = initiator_level.bits() & receiver_level.bits();
                let expected = match common {
                    0 => None,
                    CRYPTO_PLAINTEXT => Some(Crypto::Plaintext),
                    CRYPTO_RC4 => Some(Crypto::Rc4),
                    _ if prefer_rc4 => Some(Crypto::Rc4),
                    _ => Some(Crypto::Plaintext),
                };
                let result = exchange(
                    skey(),
                    b"first",
                    &options(initiator_level, false),
                    &options(receiver_level, prefer_rc4),
                    random_with_pads(1, 40, 3),
                    random_with_pads(9, 0, 100),
                    HELLO_INITIATOR,
                    HELLO_RECEIVER,
                )
                .await;
                let case =
                    format!("{initiator_level:?} / {receiver_level:?}, prefer_rc4 {prefer_rc4}");
                match expected {
                    Some(crypto) => {
                        assert_eq!(result.initiator, Ok(crypto), "{case}");
                        assert_eq!(result.receiver, Ok(crypto), "{case}");
                        assert_eq!(result.receiver_got, b"firsthello receiver", "{case}");
                        assert_eq!(result.initiator_got, HELLO_RECEIVER, "{case}");
                    }
                    None => {
                        assert!(result.receiver.is_err(), "{case}");
                        assert!(result.initiator.is_err(), "{case}");
                    }
                }
            }
        }
    }
}

/// The initiator's preference is not looked at: it offers, the receiver chooses.
#[tokio::test(start_paused = true)]
async fn the_initiators_preference_does_not_choose() {
    for initiator_prefers_rc4 in [true, false] {
        let result = exchange(
            skey(),
            b"",
            &options(EncryptionLevel::Both, initiator_prefers_rc4),
            &options(EncryptionLevel::Both, true),
            random_with_pads(1, 1, 1),
            random_with_pads(2, 1, 1),
            b"x",
            b"y",
        )
        .await;
        assert_eq!(result.receiver, Ok(Crypto::Rc4));
        assert_eq!(result.initiator, Ok(Crypto::Rc4));
    }
}

/// Nothing is chosen when nothing is in common, and the reason is the typed one.
#[tokio::test(start_paused = true)]
async fn no_common_crypto_is_said_so() {
    let ((mut ir, mut iw), (mut rr, mut rw)) = connection();
    let initiator_options = options(EncryptionLevel::Plaintext, false);
    let receiver_options = options(EncryptionLevel::Rc4, true);
    let key = skey();
    let (initiator, receiver) = tokio::join!(
        initiate_with(
            &mut ir,
            &mut iw,
            &key,
            b"",
            &initiator_options,
            random_with_pads(1, 2, 2)
        ),
        async {
            let result = receive_with(
                &mut rr,
                &mut rw,
                knows(Some(skey())),
                &receiver_options,
                random_with_pads(2, 2, 2),
            )
            .await;
            drop((rr, rw));
            result
        },
    );
    assert!(
        matches!(
            receiver,
            Err(MseError::NoCommonCrypto {
                offered: CRYPTO_PLAINTEXT,
                allowed: CRYPTO_RC4
            })
        ),
        "{receiver:?}"
    );
    // The initiator sees the connection closed: the receiver does not answer.
    assert!(matches!(initiator, Err(MseError::Io(_))), "{initiator:?}");
}

// ---------------------------------------------------------------------------------------------
// Sizes: padding, initial payload, awkward connections.
// ---------------------------------------------------------------------------------------------

/// Paddings of 0 and of the longest allowed, on each side, in all combinations.
#[tokio::test(start_paused = true)]
async fn paddings_of_zero_and_of_the_longest_length() {
    for (a, b, c, d) in [
        (0, 0, 0, 0),
        (MAX_PAD, 0, 0, 0),
        (0, MAX_PAD, 0, 0),
        (0, 0, MAX_PAD, 0),
        (0, 0, 0, MAX_PAD),
        (MAX_PAD, MAX_PAD, MAX_PAD, MAX_PAD),
    ] {
        let result = exchange(
            skey(),
            b"ia",
            &options(EncryptionLevel::Both, true),
            &options(EncryptionLevel::Both, true),
            random_with_pads(1, a, c),
            random_with_pads(2, b, d),
            HELLO_INITIATOR,
            HELLO_RECEIVER,
        )
        .await;
        assert_eq!(result.receiver, Ok(Crypto::Rc4), "pads {a} {b} {c} {d}");
        assert_eq!(result.initiator, Ok(Crypto::Rc4), "pads {a} {b} {c} {d}");
        assert_eq!(result.receiver_got, b"iahello receiver");
    }
}

/// Initial payloads of every interesting size reach the receiver whole and first, in front of
/// what comes after them, with both ways of protecting the stream.
#[tokio::test(start_paused = true)]
async fn the_initial_payload_arrives_whole_and_first() {
    for size in [0, 1, 68, 1023, 1024, 1025, 4096, MAX_INITIAL_PAYLOAD] {
        for prefer_rc4 in [true, false] {
            let payload: Vec<u8> = (0..size).map(|i| (i * 31 + 7) as u8).collect();
            let result = exchange(
                skey(),
                &payload,
                &options(EncryptionLevel::Both, false),
                &options(EncryptionLevel::Both, prefer_rc4),
                random_with_pads(1, 3, 3),
                random_with_pads(2, 3, 3),
                b"and after",
                b"reply",
            )
            .await;
            let mut expected = payload.clone();
            expected.extend_from_slice(b"and after");
            assert!(
                result.receiver_got == expected,
                "{size} bytes, prefer_rc4 {prefer_rc4}: wrong or missing"
            );
            assert_eq!(result.initiator_got, b"reply");
        }
    }
}

/// An initial payload that does not fit in 16 bits is refused before anything is sent.
#[tokio::test(start_paused = true)]
async fn too_long_an_initial_payload_is_refused_before_anything_is_written() {
    let ((mut ir, mut iw), (mut rr, _rw)) = connection();
    let result = initiate_with(
        &mut ir,
        &mut iw,
        &skey(),
        &vec![0; MAX_INITIAL_PAYLOAD + 1],
        &EncryptionOptions::default(),
        random_with_pads(1, 1, 1),
    )
    .await;
    assert!(
        matches!(
            result,
            Err(MseError::InitialPayloadTooLong {
                len: 65536,
                max: 65535
            })
        ),
        "{result:?}"
    );
    drop((ir, iw));
    let mut sent = Vec::new();
    rr.read_to_end(&mut sent).await.unwrap();
    assert!(sent.is_empty());
}

/// Padding longer than the 512 allowed is not sent.
#[tokio::test(start_paused = true)]
async fn too_long_a_padding_is_refused_before_anything_is_written() {
    for (a, c) in [(MAX_PAD + 1, 0), (0, MAX_PAD + 1)] {
        let ((mut ir, mut iw), (mut rr, mut rw)) = connection();
        let result = initiate_with(
            &mut ir,
            &mut iw,
            &skey(),
            b"",
            &EncryptionOptions::default(),
            random_with_pads(1, a, c),
        )
        .await;
        assert!(
            matches!(result, Err(MseError::PadTooLong { len: 513, max: 512 })),
            "{result:?}"
        );
        let result = receive_with(
            &mut rr,
            &mut rw,
            knows(None),
            &EncryptionOptions::default(),
            random_with_pads(1, a, c),
        )
        .await;
        assert!(
            matches!(result, Err(MseError::PadTooLong { len: 513, max: 512 })),
            "{result:?}"
        );
        drop((ir, iw));
        let mut sent = Vec::new();
        rr.read_to_end(&mut sent).await.unwrap();
        assert!(sent.is_empty());
    }
}

/// The generator's output is within the bounds and different each time.
#[test]
fn generated_randomness_is_within_bounds_and_varies() {
    let all: Vec<Randomness> = (0..64).map(|_| Randomness::generate()).collect();
    for random in &all {
        assert!(random.pad_after_key.len() <= MAX_PAD);
        assert!(random.pad_after_negotiation.len() <= MAX_PAD);
        assert!(random.private_key[0] & 0x80 != 0, "the top bit is set");
    }
    assert!(
        all.iter().any(|r| r.pad_after_key.is_empty())
            || all.iter().any(|r| r.pad_after_key.len() > 100)
    );
    let distinct: std::collections::HashSet<_> = all.iter().map(|r| r.private_key).collect();
    assert_eq!(distinct.len(), all.len());
    let lengths: std::collections::HashSet<_> = all.iter().map(|r| r.pad_after_key.len()).collect();
    assert!(
        lengths.len() > 8,
        "paddings have different lengths: {lengths:?}"
    );
}

/// A connection that moves one byte at a time, in both directions and on both sides, does not
/// change the outcome: nothing in the handshake depends on how the bytes are cut.
#[tokio::test(start_paused = true)]
async fn one_byte_at_a_time() {
    for prefer_rc4 in [true, false] {
        let ((ir, iw), (rr, rw)) = connection();
        let (mut ir, mut iw) = (OneByte(ir), OneByte(iw));
        let (mut rr, mut rw) = (OneByte(rr), OneByte(rw));
        let initiator_options = options(EncryptionLevel::Both, false);
        let receiver_options = options(EncryptionLevel::Both, prefer_rc4);
        let key = skey();
        let (initiator, receiver) = tokio::join!(
            initiate_with(
                &mut ir,
                &mut iw,
                &key,
                b"initial payload",
                &initiator_options,
                random_with_pads(1, 300, 70)
            ),
            receive_with(
                &mut rr,
                &mut rw,
                knows(Some(skey())),
                &receiver_options,
                random_with_pads(2, 200, 50)
            ),
        );
        let (initiator, receiver) = (initiator.unwrap(), receiver.unwrap());
        let crypto = if prefer_rc4 {
            Crypto::Rc4
        } else {
            Crypto::Plaintext
        };
        assert_eq!(initiator.crypto, crypto);
        assert_eq!(receiver.crypto, crypto);

        let mut initiator = Side::new(initiator, ir, iw);
        let mut receiver = Side::new(receiver, rr, rw);
        let text: Vec<u8> = (0..3000).map(|i| (i % 251) as u8).collect();
        let (_, got) = tokio::join!(
            async {
                initiator.writer.write_all(&text).await.unwrap();
                initiator.writer.flush().await.unwrap();
            },
            async {
                let mut got = vec![0; b"initial payload".len() + text.len()];
                bounded(receiver.reader.read_exact(&mut got)).await.unwrap();
                got
            }
        );
        assert_eq!(&got[..15], b"initial payload");
        assert_eq!(&got[15..], &text[..]);
    }
}

// ---------------------------------------------------------------------------------------------
// A peer that does not follow the protocol, on each side.
// ---------------------------------------------------------------------------------------------

/// The other end of a connection, driven by the test.
struct Peer {
    reader: ReadHalf<DuplexStream>,
    writer: WriteHalf<DuplexStream>,
}

/// Run a receiver against a test-driven initiator. The peer's end of the connection stays open
/// until the receiver is done, whatever the peer's script has finished by then: a receiver that
/// has more to say (its reply) can say it, and one that waits for what the script did not send
/// waits for the handshake timeout, which on the paused clock is no time at all.
async fn receiver_against(
    receiver_options: &EncryptionOptions,
    lookup: Option<Skey>,
    script: impl AsyncFnOnce(&mut Peer),
) -> Result<Established, MseError> {
    let (a, b) = tokio::io::duplex(1 << 20);
    let (mut rr, mut rw) = tokio::io::split(a);
    let (reader, writer) = tokio::io::split(b);
    let mut peer = Peer { reader, writer };
    let (result, ()) = tokio::join!(
        bounded(receive_with(
            &mut rr,
            &mut rw,
            knows(lookup),
            receiver_options,
            receiver_random()
        )),
        script(&mut peer),
    );
    drop(peer);
    result
}

/// A handshake ends on its own, by its timeout; one that does not is a failure of the test and
/// not a hang of it (the clock being paused, nothing else would ever end it).
async fn bounded<T>(handshake: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(600), handshake)
        .await
        .expect("the handshake did not end by itself")
}

/// Run an initiator against a test-driven receiver, with the peer's end kept open as above.
async fn initiator_against(
    initiator_options: &EncryptionOptions,
    script: impl AsyncFnOnce(&mut Peer),
) -> Result<Established, MseError> {
    initiator_against_timed(initiator_options, script).await.0
}

/// [`initiator_against`], and how long (on the paused clock) the initiator took to finish, not
/// counting what the peer's script goes on doing.
async fn initiator_against_timed(
    initiator_options: &EncryptionOptions,
    script: impl AsyncFnOnce(&mut Peer),
) -> (Result<Established, MseError>, Duration) {
    let (a, b) = tokio::io::duplex(1 << 20);
    let (mut ir, mut iw) = tokio::io::split(a);
    let (reader, writer) = tokio::io::split(b);
    let mut peer = Peer { reader, writer };
    let started = tokio::time::Instant::now();
    let key = skey();
    let (result, ()) = tokio::join!(
        async {
            let result = bounded(initiate_with(
                &mut ir,
                &mut iw,
                &key,
                b"IA",
                initiator_options,
                initiator_random(),
            ))
            .await;
            (result, started.elapsed())
        },
        script(&mut peer),
    );
    drop(peer);
    result
}

/// The initiator side of an exchange, by hand.
struct HandInitiator {
    secret: [u8; KEY_LEN],
    encrypt: Rc4,
}

impl HandInitiator {
    /// Send `Ya` and `padding`, read `Yb`, and have the keys.
    async fn start(peer: &mut Peer, padding: &[u8]) -> Self {
        let keys = KeyPair::from_private(&private(0x01));
        peer.writer.write_all(keys.public()).await.unwrap();
        peer.writer.write_all(padding).await.unwrap();
        let mut yb = [0u8; KEY_LEN];
        peer.reader.read_exact(&mut yb).await.unwrap();
        let secret = keys.shared_secret(&yb).unwrap();
        let (key_a, _) = keys::stream_keys(&secret, &skey());
        Self {
            secret,
            encrypt: Rc4::for_mse(&key_a),
        }
    }

    /// `req1`, the torrent's name, and the encrypted negotiation, as one message of the initiator
    /// would have it, with whatever `vc`, `provide` and lengths are asked for.
    fn negotiation(
        &mut self,
        skey: &Skey,
        vc: [u8; 8],
        provide: u32,
        declared_pad: u16,
        pad: &[u8],
        initial_payload: &[u8],
    ) -> Vec<u8> {
        let mut out = keys::req1(&self.secret).to_vec();
        out.extend_from_slice(&keys::req2_xor_req3(skey, &self.secret));
        let mut encrypted = vc.to_vec();
        encrypted.extend_from_slice(&provide.to_be_bytes());
        encrypted.extend_from_slice(&declared_pad.to_be_bytes());
        encrypted.extend_from_slice(pad);
        encrypted.extend_from_slice(&(initial_payload.len() as u16).to_be_bytes());
        encrypted.extend_from_slice(initial_payload);
        self.encrypt.apply(&mut encrypted);
        out.extend_from_slice(&encrypted);
        out
    }
}

/// The receiver side, by hand.
struct HandReceiver {
    encrypt: Rc4,
}

impl HandReceiver {
    /// Read `Ya` and its padding (as much as `padding_len`), send `Yb` and `padding`.
    async fn start(peer: &mut Peer, padding: &[u8]) -> Self {
        let keys = KeyPair::from_private(&private(0x21));
        let mut ya = [0u8; KEY_LEN];
        peer.reader.read_exact(&mut ya).await.unwrap();
        let secret = keys.shared_secret(&ya).unwrap();
        peer.writer.write_all(keys.public()).await.unwrap();
        peer.writer.write_all(padding).await.unwrap();
        let (_, key_b) = keys::stream_keys(&secret, &skey());
        Self {
            encrypt: Rc4::for_mse(&key_b),
        }
    }

    fn reply(&mut self, vc: [u8; 8], select: u32, declared_pad: u16, pad: &[u8]) -> Vec<u8> {
        let mut out = vc.to_vec();
        out.extend_from_slice(&select.to_be_bytes());
        out.extend_from_slice(&declared_pad.to_be_bytes());
        out.extend_from_slice(pad);
        self.encrypt.apply(&mut out);
        out
    }
}

fn default_options() -> EncryptionOptions {
    EncryptionOptions::default()
}

/// The hand-made initiator that does everything right is accepted: it shows the helpers above
/// send what the receiver wants, so the refusals below are the refusals of what they change.
#[tokio::test(start_paused = true)]
async fn a_correct_peer_by_hand_is_accepted() {
    let established = receiver_against(&default_options(), Some(skey()), async move |peer| {
        let mut hand = HandInitiator::start(peer, &[1, 2, 3]).await;
        let message = hand.negotiation(&skey(), [0; 8], 3, 2, &[9, 9], b"IA");
        peer.writer.write_all(&message).await.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(established.skey, skey());
    assert_eq!(established.crypto, Crypto::Rc4);
}

/// A padding after `Ya` that is as long as allowed is found past; one byte longer is not.
#[tokio::test(start_paused = true)]
async fn the_padding_after_the_initiators_key_is_bounded() {
    for (padding, accepted) in [(MAX_PAD, true), (MAX_PAD + 1, false)] {
        let result = receiver_against(&default_options(), Some(skey()), async move |peer| {
            let mut hand = HandInitiator::start(peer, &vec![0x55; padding]).await;
            let message = hand.negotiation(&skey(), [0; 8], 3, 0, &[], b"");
            peer.writer.write_all(&message).await.unwrap();
        })
        .await;
        match (accepted, result) {
            (true, Ok(_)) => {}
            (false, Err(MseError::SyncNotFound { window: 532, .. })) => {}
            (_, other) => panic!("padding {padding}: {other:?}"),
        }
    }
}

/// Bytes that are not MSE at all, however many, end in a refusal after the longest wait the
/// protocol has, and not a read of everything that comes.
#[tokio::test(start_paused = true)]
async fn a_stream_that_is_not_mse_is_refused() {
    let result = receiver_against(&default_options(), Some(skey()), async move |peer| {
        // A public key, and then a lot of something else.
        peer.writer
            .write_all(KeyPair::from_private(&private(1)).public())
            .await
            .unwrap();
        peer.writer.write_all(&vec![0x42; 100_000]).await.unwrap();
    })
    .await;
    assert!(
        matches!(result, Err(MseError::SyncNotFound { .. })),
        "{result:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn an_unknown_torrent_is_refused() {
    let mut other = skey();
    other[0] ^= 1;
    let result = receiver_against(&default_options(), Some(other), async move |peer| {
        let mut hand = HandInitiator::start(peer, &[]).await;
        let message = hand.negotiation(&skey(), [0; 8], 3, 0, &[], b"");
        peer.writer.write_all(&message).await.unwrap();
    })
    .await;
    assert!(
        matches!(result, Err(MseError::UnknownTorrent)),
        "{result:?}"
    );
    let result = receiver_against(&default_options(), None, async move |peer| {
        let mut hand = HandInitiator::start(peer, &[]).await;
        let message = hand.negotiation(&skey(), [0; 8], 3, 0, &[], b"");
        peer.writer.write_all(&message).await.unwrap();
    })
    .await;
    assert!(
        matches!(result, Err(MseError::UnknownTorrent)),
        "{result:?}"
    );
}

/// The verification constant must be zeros: any one bit off is refused.
#[tokio::test(start_paused = true)]
async fn a_wrong_verification_constant_is_refused() {
    for bit in 0..64 {
        let mut vc = [0u8; 8];
        vc[bit / 8] ^= 1 << (bit % 8);
        let result = receiver_against(&default_options(), Some(skey()), async move |peer| {
            let mut hand = HandInitiator::start(peer, &[]).await;
            let message = hand.negotiation(&skey(), vc, 3, 0, &[], b"");
            peer.writer.write_all(&message).await.unwrap();
        })
        .await;
        assert!(
            matches!(result, Err(MseError::BadVerificationConstant)),
            "bit {bit}: {result:?}"
        );
    }
}

/// A padding after the negotiation is bounded too, and its declared length is what counts.
#[tokio::test(start_paused = true)]
async fn the_padding_after_the_negotiation_is_bounded() {
    for (declared, accepted) in [
        (MAX_PAD as u16, true),
        (MAX_PAD as u16 + 1, false),
        (u16::MAX, false),
    ] {
        let result = receiver_against(&default_options(), Some(skey()), async move |peer| {
            let mut hand = HandInitiator::start(peer, &[]).await;
            let pad = vec![0x77; usize::from(declared).min(MAX_PAD + 1)];
            let message = hand.negotiation(&skey(), [0; 8], 3, declared, &pad, b"");
            peer.writer.write_all(&message).await.unwrap();
        })
        .await;
        match (accepted, result) {
            (true, Ok(_)) => {}
            (false, Err(MseError::PadTooLong { len, max: 512 }))
                if len == usize::from(declared) => {}
            (_, other) => panic!("declared {declared}: {other:?}"),
        }
    }
}

/// An offer with nothing in it we know is no offer.
#[tokio::test(start_paused = true)]
async fn an_offer_of_nothing_we_know_is_refused() {
    for provide in [0u32, 0x04, 0x8000_0000, 0xffff_fff0] {
        let result = receiver_against(&default_options(), Some(skey()), async move |peer| {
            let mut hand = HandInitiator::start(peer, &[]).await;
            let message = hand.negotiation(&skey(), [0; 8], provide, 0, &[], b"");
            peer.writer.write_all(&message).await.unwrap();
        })
        .await;
        assert!(
            matches!(result, Err(MseError::NoCommonCrypto { offered, .. }) if offered == provide),
            "{provide:#x}: {result:?}"
        );
    }
}

/// Unknown bits next to known ones are ignored, not refused.
#[tokio::test(start_paused = true)]
async fn unknown_offered_bits_next_to_known_ones_are_ignored() {
    let established = receiver_against(&default_options(), Some(skey()), async move |peer| {
        let mut hand = HandInitiator::start(peer, &[]).await;
        let message =
            hand.negotiation(&skey(), [0; 8], 0xffff_ff00 | CRYPTO_PLAINTEXT, 0, &[], b"");
        peer.writer.write_all(&message).await.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(established.crypto, Crypto::Plaintext);
}

/// The key of a peer that makes the secret the same for everyone is refused, on both sides.
#[tokio::test(start_paused = true)]
async fn degenerate_public_keys_are_refused_on_both_sides() {
    let prime_hex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A36210000000000090563";
    let prime = from_hex(prime_hex);
    let mut minus_one = prime.clone();
    *minus_one.last_mut().unwrap() -= 1;
    let mut one = vec![0u8; 96];
    one[95] = 1;
    for (name, key) in [
        ("zero", vec![0u8; 96]),
        ("one", one),
        ("P-1", minus_one),
        ("P", prime),
        ("ones", vec![0xff; 96]),
    ] {
        let sent = key.clone();
        let result = receiver_against(&default_options(), Some(skey()), async move |peer| {
            peer.writer.write_all(&sent).await.unwrap();
        })
        .await;
        assert!(
            matches!(result, Err(MseError::DegeneratePublicKey)),
            "initiator sends {name}: {result:?}"
        );
        let result = initiator_against(&default_options(), async move |peer| {
            let mut ya = [0u8; 96];
            peer.reader.read_exact(&mut ya).await.unwrap();
            peer.writer.write_all(&key).await.unwrap();
        })
        .await;
        assert!(
            matches!(result, Err(MseError::DegeneratePublicKey)),
            "receiver sends {name}: {result:?}"
        );
    }
}

/// The receiver's padding is found past if it is as long as allowed, and not if it is longer.
#[tokio::test(start_paused = true)]
async fn the_padding_after_the_receivers_key_is_bounded() {
    for (padding, accepted) in [(0, true), (MAX_PAD, true), (MAX_PAD + 1, false)] {
        let result = initiator_against(&default_options(), async move |peer| {
            let mut hand = HandReceiver::start(peer, &vec![0x31; padding]).await;
            let reply = hand.reply([0; 8], CRYPTO_RC4, 0, &[]);
            peer.writer.write_all(&reply).await.unwrap();
        })
        .await;
        match (accepted, result) {
            (true, Ok(established)) => assert_eq!(established.crypto, Crypto::Rc4),
            (false, Err(MseError::SyncNotFound { window: 520, .. })) => {}
            (_, other) => panic!("padding {padding}: {other:?}"),
        }
    }
}

/// A reply that is encrypted under another key, or with a wrong constant, is not found.
#[tokio::test(start_paused = true)]
async fn a_reply_that_is_not_for_this_exchange_is_not_found() {
    let result = initiator_against(&default_options(), async move |peer| {
        let mut hand = HandReceiver::start(peer, &[]).await;
        // One bit of the constant off.
        let reply = hand.reply([0x80, 0, 0, 0, 0, 0, 0, 0], CRYPTO_RC4, 0, &[]);
        peer.writer.write_all(&reply).await.unwrap();
        // And enough after it that the end of the longest padding is reached.
        peer.writer.write_all(&[0x5a; 600]).await.unwrap();
    })
    .await;
    assert!(
        matches!(result, Err(MseError::SyncNotFound { .. })),
        "{result:?}"
    );
}

/// The receiver must choose one of what was offered, and one way.
#[tokio::test(start_paused = true)]
async fn a_selection_that_was_not_offered_is_refused() {
    // (offered level, selected bits)
    let cases = [
        (EncryptionLevel::Rc4, CRYPTO_PLAINTEXT),
        (EncryptionLevel::Plaintext, CRYPTO_RC4),
        (EncryptionLevel::Both, 0),
        (EncryptionLevel::Both, CRYPTO_PLAINTEXT | CRYPTO_RC4),
        (EncryptionLevel::Both, 0x04),
        (EncryptionLevel::Both, 0x8000_0002),
    ];
    for (level, select) in cases {
        let result = initiator_against(&options(level, false), async move |peer| {
            let mut hand = HandReceiver::start(peer, &[]).await;
            let reply = hand.reply([0; 8], select, 0, &[]);
            peer.writer.write_all(&reply).await.unwrap();
        })
        .await;
        assert!(
            matches!(result, Err(MseError::BadCryptoSelect { selected, .. }) if selected == select),
            "{level:?} offered, {select:#x} selected: {result:?}"
        );
    }
}

/// The receiver's padding after its choice is bounded.
#[tokio::test(start_paused = true)]
async fn the_padding_after_the_receivers_choice_is_bounded() {
    for (declared, accepted) in [(MAX_PAD as u16, true), (MAX_PAD as u16 + 1, false)] {
        let result = initiator_against(&default_options(), async move |peer| {
            let mut hand = HandReceiver::start(peer, &[]).await;
            let pad = vec![0x12; usize::from(declared)];
            let reply = hand.reply([0; 8], CRYPTO_RC4, declared, &pad);
            peer.writer.write_all(&reply).await.unwrap();
        })
        .await;
        match (accepted, result) {
            (true, Ok(_)) => {}
            (false, Err(MseError::PadTooLong { len: 513, max: 512 })) => {}
            (_, other) => panic!("declared {declared}: {other:?}"),
        }
    }
}

/// What the receiver sent in the same breath as its reply is the start of the stream, and is
/// decrypted when the stream is.
#[tokio::test(start_paused = true)]
async fn the_bytes_that_come_with_the_reply_are_the_start_of_the_stream() {
    for (select, level) in [
        (CRYPTO_RC4, EncryptionLevel::Both),
        (CRYPTO_PLAINTEXT, EncryptionLevel::Both),
    ] {
        let (a, b) = tokio::io::duplex(1 << 20);
        let (mut ir, mut iw) = tokio::io::split(a);
        let (reader, writer) = tokio::io::split(b);
        let initiator_options = options(level, false);
        let key = skey();
        let (result, peer) = tokio::join!(
            initiate_with(
                &mut ir,
                &mut iw,
                &key,
                b"IA",
                &initiator_options,
                initiator_random()
            ),
            async move {
                let mut owned = Peer { reader, writer };
                let peer = &mut owned;
                let mut hand = HandReceiver::start(peer, &[1, 2]).await;
                let mut all = hand.reply([0; 8], select, 1, &[0xee]);
                let mut stream = b"first bytes of the stream".to_vec();
                if select == CRYPTO_RC4 {
                    hand.encrypt.apply(&mut stream);
                }
                all.extend_from_slice(&stream);
                peer.writer.write_all(&all).await.unwrap();
                // Kept open until the initiator has finished writing its own part.
                owned
            }
        );
        let _peer = peer;
        let established = result.unwrap();
        let mut reader = established.read.wrap(ir);
        let mut got = vec![0; 25];
        reader.read_exact(&mut got).await.unwrap();
        assert_eq!(got, b"first bytes of the stream");
    }
}

// ---------------------------------------------------------------------------------------------
// Time, and a connection that ends.
// ---------------------------------------------------------------------------------------------

/// A peer that says nothing is waited for exactly `handshake_timeout` (of the paused clock),
/// not longer, and the error says so.
#[tokio::test(start_paused = true)]
async fn a_silent_peer_times_out_after_the_handshake_timeout() {
    let timeout = Duration::from_millis(1234);
    let opts = EncryptionOptions {
        handshake_timeout: timeout,
        ..Default::default()
    };
    let started = tokio::time::Instant::now();
    let (a, _kept_open) = tokio::io::duplex(1 << 20);
    let (mut r, mut w) = tokio::io::split(a);
    let result = bounded(initiate(&mut r, &mut w, &skey(), b"", &opts)).await;
    assert!(
        matches!(result, Err(MseError::Timeout(t)) if t == timeout),
        "{result:?}"
    );
    assert_eq!(started.elapsed(), timeout);

    let started = tokio::time::Instant::now();
    let (a, _kept_open) = tokio::io::duplex(1 << 20);
    let (mut r, mut w) = tokio::io::split(a);
    let result = bounded(receive(&mut r, &mut w, knows(Some(skey())), &opts)).await;
    assert!(
        matches!(result, Err(MseError::Timeout(t)) if t == timeout),
        "{result:?}"
    );
    assert_eq!(started.elapsed(), timeout);
}

/// A peer that starts and stops is waited for no longer than one that says nothing: the time is
/// for the handshake, not for each message.
#[tokio::test(start_paused = true)]
async fn a_peer_that_stops_halfway_times_out_at_the_same_time() {
    let timeout = Duration::from_millis(900);
    let opts = EncryptionOptions {
        handshake_timeout: timeout,
        ..Default::default()
    };
    let (result, elapsed) = initiator_against_timed(&opts, async move |peer| {
        let mut hand = HandReceiver::start(peer, &[]).await;
        // The first half of the reply, and then nothing, with the connection kept open.
        let reply = hand.reply([0; 8], CRYPTO_RC4, 0, &[]);
        peer.writer.write_all(&reply[..5]).await.unwrap();
        tokio::time::sleep(timeout * 10).await;
    })
    .await;
    assert!(matches!(result, Err(MseError::Timeout(_))), "{result:?}");
    assert_eq!(elapsed, timeout);
}

/// The initiator's bytes up to the end of its initial payload, cut at every point and followed by
/// the end of the connection: the receiver refuses each cut, and takes the whole.
#[tokio::test(start_paused = true)]
async fn the_receiver_survives_a_cut_at_every_byte() {
    let full = from_hex(vectors::RC4_INITIATOR_TO_RECEIVER);
    let handshake_len = full.len() - HELLO_INITIATOR.len();
    for cut in 0..=handshake_len {
        let bytes = full[..cut].to_vec();
        let mut reader = &bytes[..];
        let mut writer = tokio::io::sink();
        let result = receive_with(
            &mut reader,
            &mut writer,
            knows(Some(skey())),
            &default_options(),
            receiver_random(),
        )
        .await;
        if cut == handshake_len {
            let established = result.unwrap_or_else(|e| panic!("the whole handshake: {e}"));
            assert_eq!(established.crypto, Crypto::Rc4);
        } else {
            assert!(
                matches!(result, Err(MseError::Io(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof),
                "cut at {cut} of {handshake_len}: {result:?}"
            );
        }
    }
}

/// The same for the initiator reading the receiver's bytes.
#[tokio::test(start_paused = true)]
async fn the_initiator_survives_a_cut_at_every_byte() {
    let full = from_hex(vectors::RC4_RECEIVER_TO_INITIATOR);
    let handshake_len = full.len() - HELLO_RECEIVER.len();
    for cut in 0..=handshake_len {
        let bytes = full[..cut].to_vec();
        let mut reader = &bytes[..];
        let mut writer = tokio::io::sink();
        let result = initiate_with(
            &mut reader,
            &mut writer,
            &skey(),
            b"IA-bytes",
            &default_options(),
            initiator_random(),
        )
        .await;
        if cut == handshake_len {
            let established = result.unwrap_or_else(|e| panic!("the whole handshake: {e}"));
            assert_eq!(established.crypto, Crypto::Rc4);
        } else {
            assert!(result.is_err(), "cut at {cut} of {handshake_len}: ok");
        }
    }
}

/// Another torrent's initiator with the right key exchange is not accepted as ours even though
/// everything else is right: the receiver derives its keys from the torrent it found, and the
/// constant does not come out zero when the torrent is not the one that was meant.
#[tokio::test(start_paused = true)]
async fn the_keys_depend_on_the_torrent() {
    // The initiator encrypts for skey(); the receiver's lookup says the request names a torrent
    // that is another one (a lookup that lies: accepts everything and returns a different key).
    let mut wrong = skey();
    wrong[5] ^= 0x10;
    let (a, b) = tokio::io::duplex(1 << 20);
    let (mut rr, mut rw) = tokio::io::split(a);
    let (reader, writer) = tokio::io::split(b);
    let opts = default_options();
    let (result, ()) = tokio::join!(
        receive_with(
            &mut rr,
            &mut rw,
            move |_| Some(wrong),
            &opts,
            receiver_random()
        ),
        async move {
            let mut owned = Peer { reader, writer };
            let peer = &mut owned;
            let mut hand = HandInitiator::start(peer, &[]).await;
            let message = hand.negotiation(&skey(), [0; 8], 3, 0, &[], b"");
            peer.writer.write_all(&message).await.unwrap();
        }
    );
    assert!(
        matches!(result, Err(MseError::BadVerificationConstant)),
        "{result:?}"
    );
}
