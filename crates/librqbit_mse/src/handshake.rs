//! The two sides of the MSE handshake.
//!
//! ```text
//! initiator                                          receiver
//! Ya, PadA                          ->
//!                                   <-               Yb, PadB
//! req1, req2^req3,
//! E(VC, crypto_provide, len(PadC), PadC, len(IA)), E(IA)   ->
//!                                   <-               E(VC, crypto_select, len(PadD), PadD)
//! the stream, plain or E(...)       <->              the stream, plain or E(...)
//! ```
//!
//! `Ya`/`Yb` are 96-byte Diffie-Hellman public keys, `Pad*` up to 512 random bytes, `VC` 8 zero
//! bytes, `IA` the initial payload (the BitTorrent handshake, so that it costs no round trip),
//! `E` the RC4 stream of the sender (`keyA` for the initiator, `keyB` for the receiver), which
//! goes on from the handshake into the payload when RC4 is selected. All the lengths are 16 bits,
//! `crypto_*` 32.
//!
//! Each side is a function that does it all on a reader and a writer and gives back what the
//! caller needs to go on: [`Established`].

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    CRYPTO_PLAINTEXT, CRYPTO_RC4, Crypto, EncryptionOptions, KeyPair, MseError, PRIVATE_KEY_LEN,
    Rc4, Skey,
    dh::KEY_LEN,
    keys,
    stream::{ReadHalf, WriteHalf},
};

/// The longest padding there is.
pub const MAX_PAD: usize = 512;
/// The longest initial payload there is: its length is 16 bits.
pub const MAX_INITIAL_PAYLOAD: usize = u16::MAX as usize;
/// The verification constant.
const VC: [u8; 8] = [0; 8];

/// What a finished handshake gives.
#[derive(Debug)]
pub struct Established {
    /// How the stream is protected from here on.
    pub crypto: Crypto,
    /// The torrent the handshake was about.
    pub skey: Skey,
    /// For the connection's read half.
    pub read: ReadHalf,
    /// For the connection's write half.
    pub write: WriteHalf,
}

/// Everything a handshake draws from the random number generator, drawn before it starts (so
/// that the generator, which cannot be held across an await point in a task that moves between
/// threads, is out of the way) and so that a test can give it fixed values.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Randomness {
    /// The private key of the Diffie-Hellman exchange.
    pub private_key: [u8; PRIVATE_KEY_LEN],
    /// The padding after the public key: `PadA` for the initiator, `PadB` for the receiver.
    pub pad_after_key: Vec<u8>,
    /// The padding after the negotiation: `PadC` for the initiator, `PadD` for the receiver.
    pub pad_after_negotiation: Vec<u8>,
}

impl Randomness {
    /// Fresh randomness from the system's generator: a private key (with its top bit set, so
    /// that it is never a small number), and two paddings of 0 to 512 bytes each.
    pub fn generate() -> Self {
        use rand::{Rng, RngCore};
        let mut rng = rand::rng();
        let mut private_key = [0u8; PRIVATE_KEY_LEN];
        rng.fill_bytes(&mut private_key);
        private_key[0] |= 0x80;
        let mut pad = || {
            let mut pad = vec![0u8; rng.random_range(0..=MAX_PAD)];
            rng.fill_bytes(&mut pad);
            pad
        };
        let pad_after_key = pad();
        let pad_after_negotiation = pad();
        Self {
            private_key,
            pad_after_key,
            pad_after_negotiation,
        }
    }

    fn check(&self) -> Result<(), MseError> {
        for pad in [&self.pad_after_key, &self.pad_after_negotiation] {
            if pad.len() > MAX_PAD {
                return Err(MseError::PadTooLong {
                    len: pad.len(),
                    max: MAX_PAD,
                });
            }
        }
        Ok(())
    }
}

/// Start an MSE connection on `reader` and `writer`, which are one connection's two halves, for
/// the torrent `skey`, and send `initial_payload` (up to 65535 bytes) with the last message: the
/// receiver has it when the handshake is done.
///
/// The whole of it, from the first byte written to the last read, takes at most
/// `options.handshake_timeout`. What the options offer ([`EncryptionOptions::level`]) is what
/// the receiver may choose from; `policy`, `prefer_rc4` and `outgoing_first` are not the
/// handshake's business.
pub async fn initiate<R, W>(
    reader: &mut R,
    writer: &mut W,
    skey: &Skey,
    initial_payload: &[u8],
    options: &EncryptionOptions,
) -> Result<Established, MseError>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    initiate_with(
        reader,
        writer,
        skey,
        initial_payload,
        options,
        Randomness::generate(),
    )
    .await
}

/// [`initiate`] with the random values given.
pub async fn initiate_with<R, W>(
    reader: &mut R,
    writer: &mut W,
    skey: &Skey,
    initial_payload: &[u8],
    options: &EncryptionOptions,
    random: Randomness,
) -> Result<Established, MseError>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    random.check()?;
    if initial_payload.len() > MAX_INITIAL_PAYLOAD {
        return Err(MseError::InitialPayloadTooLong {
            len: initial_payload.len(),
            max: MAX_INITIAL_PAYLOAD,
        });
    }
    within(
        options,
        initiate_inner(reader, writer, skey, initial_payload, options, random),
    )
    .await
}

async fn initiate_inner<R, W>(
    reader: &mut R,
    writer: &mut W,
    skey: &Skey,
    initial_payload: &[u8],
    options: &EncryptionOptions,
    random: Randomness,
) -> Result<Established, MseError>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let keys = KeyPair::from_private(&random.private_key);
    let mut input = Input::new(reader);

    // Ya, PadA.
    let mut out = keys.public().to_vec();
    out.extend_from_slice(&random.pad_after_key);
    send(writer, &out).await?;

    // Yb. Its padding is not waited for: what comes next goes out at once.
    let their_public: [u8; KEY_LEN] = input.read_array().await?;
    let secret = keys.shared_secret(&their_public)?;
    let (key_a, key_b) = keys::stream_keys(&secret, skey);
    let mut encrypt = Rc4::for_mse(&key_a);
    let mut decrypt = Rc4::for_mse(&key_b);

    // req1, req2^req3, E(VC, crypto_provide, len(PadC), PadC, len(IA)), E(IA).
    let provide = options.level.bits();
    let mut out = keys::req1(&secret).to_vec();
    out.extend_from_slice(&keys::req2_xor_req3(skey, &secret));
    let mut negotiation = VC.to_vec();
    negotiation.extend_from_slice(&provide.to_be_bytes());
    negotiation.extend_from_slice(&length(&random.pad_after_negotiation));
    negotiation.extend_from_slice(&random.pad_after_negotiation);
    negotiation.extend_from_slice(&length(initial_payload));
    negotiation.extend_from_slice(initial_payload);
    encrypt.apply(&mut negotiation);
    out.extend_from_slice(&negotiation);
    send(writer, &out).await?;

    // PadB, and then E(VC) of the receiver's stream: which is that stream's first 8 bytes, as
    // the constant is zeros. Found by looking for them in what comes.
    let mut marker = VC;
    decrypt.clone().apply(&mut marker);
    input
        .skip_to(&marker, MAX_PAD, "the receiver's verification constant")
        .await?;
    decrypt.discard(marker.len());

    // crypto_select, len(PadD), PadD.
    let mut head: [u8; 6] = input.read_array().await?;
    decrypt.apply(&mut head);
    let selected = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    let crypto = match selected {
        CRYPTO_PLAINTEXT if provide & CRYPTO_PLAINTEXT != 0 => Crypto::Plaintext,
        CRYPTO_RC4 if provide & CRYPTO_RC4 != 0 => Crypto::Rc4,
        _ => {
            return Err(MseError::BadCryptoSelect {
                selected,
                offered: provide,
            });
        }
    };
    let pad_len = usize::from(u16::from_be_bytes([head[4], head[5]]));
    check_pad(pad_len)?;
    let mut pad = input.read_vec(pad_len).await?;
    decrypt.apply(&mut pad);

    // What was read past it is the stream.
    let mut prefix = input.into_rest();
    if crypto == Crypto::Rc4 {
        decrypt.apply(&mut prefix);
    }
    Ok(established(
        crypto,
        *skey,
        prefix,
        (crypto == Crypto::Rc4).then_some((decrypt, encrypt)),
    ))
}

/// Answer an MSE connection on `reader` and `writer`, which are one connection's two halves.
/// Whether the connection is one is for the caller to have found out (what a plain peer sends
/// first is a BitTorrent handshake, see `Handshake::check_prefix`); bytes the caller took off the
/// connection to find out are to be given back in front of it ([`crate::stream::MseReader::replay`]).
///
/// `lookup` is given a test (`is_it(skey)`: does the peer's request name this torrent?) and
/// returns the key of the torrent it finds that passes, or `None`; it is called once, and does
/// not wait. Whether the torrent is one that wants this peer is not decided here.
///
/// The initial payload the initiator sent is in the [`Established`]'s read half, to be read
/// first. The whole of it takes at most `options.handshake_timeout`. What the options allow
/// ([`EncryptionOptions::level`]) is what is chosen from; when both the peer's offer and the
/// options allow RC4 and plain data, `prefer_rc4` decides.
pub async fn receive<R, W>(
    reader: &mut R,
    writer: &mut W,
    lookup: impl FnOnce(&dyn Fn(&Skey) -> bool) -> Option<Skey>,
    options: &EncryptionOptions,
) -> Result<Established, MseError>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    receive_with(reader, writer, lookup, options, Randomness::generate()).await
}

/// [`receive`] with the random values given.
pub async fn receive_with<R, W>(
    reader: &mut R,
    writer: &mut W,
    lookup: impl FnOnce(&dyn Fn(&Skey) -> bool) -> Option<Skey>,
    options: &EncryptionOptions,
    random: Randomness,
) -> Result<Established, MseError>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    random.check()?;
    within(
        options,
        receive_inner(reader, writer, lookup, options, random),
    )
    .await
}

async fn receive_inner<R, W>(
    reader: &mut R,
    writer: &mut W,
    lookup: impl FnOnce(&dyn Fn(&Skey) -> bool) -> Option<Skey>,
    options: &EncryptionOptions,
    random: Randomness,
) -> Result<Established, MseError>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let keys = KeyPair::from_private(&random.private_key);
    let mut input = Input::new(reader);

    // Ya; the answer goes out before its padding is waited for.
    let their_public: [u8; KEY_LEN] = input.read_array().await?;
    let secret = keys.shared_secret(&their_public)?;
    let mut out = keys.public().to_vec();
    out.extend_from_slice(&random.pad_after_key);
    send(writer, &out).await?;

    // PadA, and then req1.
    input
        .skip_to(&keys::req1(&secret), MAX_PAD, "the initiator's req1")
        .await?;

    // req2^req3 names the torrent.
    let named: [u8; 20] = input.read_array().await?;
    let req3 = keys::req3(&secret);
    let skey = lookup(&|candidate| keys::names_torrent(&named, &req3, candidate))
        .ok_or(MseError::UnknownTorrent)?;
    let (key_a, key_b) = keys::stream_keys(&secret, &skey);
    let mut decrypt = Rc4::for_mse(&key_a);
    let mut encrypt = Rc4::for_mse(&key_b);

    // E(VC, crypto_provide, len(PadC)), PadC, len(IA), IA.
    let mut head: [u8; 14] = input.read_array().await?;
    decrypt.apply(&mut head);
    if head[..8] != VC {
        return Err(MseError::BadVerificationConstant);
    }
    let provided = u32::from_be_bytes([head[8], head[9], head[10], head[11]]);
    let pad_len = usize::from(u16::from_be_bytes([head[12], head[13]]));
    check_pad(pad_len)?;
    let mut pad = input.read_vec(pad_len).await?;
    decrypt.apply(&mut pad);
    let mut ia_len: [u8; 2] = input.read_array().await?;
    decrypt.apply(&mut ia_len);
    let mut initial_payload = input
        .read_vec(usize::from(u16::from_be_bytes(ia_len)))
        .await?;
    decrypt.apply(&mut initial_payload);

    // The choice.
    let allowed = options.level.bits();
    let common = provided & allowed & (CRYPTO_PLAINTEXT | CRYPTO_RC4);
    let crypto = match common {
        0 => {
            return Err(MseError::NoCommonCrypto {
                offered: provided,
                allowed,
            });
        }
        CRYPTO_PLAINTEXT => Crypto::Plaintext,
        CRYPTO_RC4 => Crypto::Rc4,
        _ if options.prefer_rc4 => Crypto::Rc4,
        _ => Crypto::Plaintext,
    };

    // E(VC, crypto_select, len(PadD), PadD).
    let mut reply = VC.to_vec();
    reply.extend_from_slice(&crypto.bit().to_be_bytes());
    reply.extend_from_slice(&length(&random.pad_after_negotiation));
    reply.extend_from_slice(&random.pad_after_negotiation);
    encrypt.apply(&mut reply);
    send(writer, &reply).await?;

    // The initial payload, and what came with it, is what is read first.
    let mut rest = input.into_rest();
    if crypto == Crypto::Rc4 {
        decrypt.apply(&mut rest);
    }
    initial_payload.extend_from_slice(&rest);
    Ok(established(
        crypto,
        skey,
        initial_payload,
        (crypto == Crypto::Rc4).then_some((decrypt, encrypt)),
    ))
}

fn established(
    crypto: Crypto,
    skey: Skey,
    prefix: Vec<u8>,
    ciphers: Option<(Rc4, Rc4)>,
) -> Established {
    let (read_rc4, write_rc4) = match ciphers {
        Some((read, write)) => (Some(read), Some(write)),
        None => (None, None),
    };
    Established {
        crypto,
        skey,
        read: ReadHalf {
            prefix,
            rc4: read_rc4,
        },
        write: WriteHalf { rc4: write_rc4 },
    }
}

fn check_pad(len: usize) -> Result<(), MseError> {
    if len > MAX_PAD {
        return Err(MseError::PadTooLong { len, max: MAX_PAD });
    }
    Ok(())
}

/// `bytes.len()` as the 16 bits the protocol has for it (the callers have checked it fits).
fn length(bytes: &[u8]) -> [u8; 2] {
    u16::try_from(bytes.len())
        .expect("a length that was checked")
        .to_be_bytes()
}

async fn send<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    bytes: &[u8],
) -> Result<(), MseError> {
    writer.write_all(bytes).await?;
    writer.flush().await?;
    Ok(())
}

async fn within<T>(
    options: &EncryptionOptions,
    handshake: impl std::future::Future<Output = Result<T, MseError>>,
) -> Result<T, MseError> {
    tokio::time::timeout(options.handshake_timeout, handshake)
        .await
        .map_err(|_| MseError::Timeout(options.handshake_timeout))?
}

/// What the peer sends, read as the handshake needs it: an exact number of bytes, or until a
/// marker. Whatever is read beyond what the handshake takes is kept, in order, for the stream.
struct Input<'a, R: ?Sized> {
    reader: &'a mut R,
    buffer: Vec<u8>,
}

/// How much one read asks for.
const READ_SIZE: usize = 1024;

impl<'a, R: AsyncRead + Unpin + ?Sized> Input<'a, R> {
    fn new(reader: &'a mut R) -> Self {
        Self {
            reader,
            buffer: Vec::new(),
        }
    }

    /// Read until the buffer has at least `len` bytes.
    async fn fill_to(&mut self, len: usize) -> Result<(), MseError> {
        let mut chunk = [0u8; READ_SIZE];
        while self.buffer.len() < len {
            let n = self.reader.read(&mut chunk).await?;
            if n == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
            }
            self.buffer.extend_from_slice(&chunk[..n]);
        }
        Ok(())
    }

    async fn read_vec(&mut self, len: usize) -> Result<Vec<u8>, MseError> {
        self.fill_to(len).await?;
        Ok(self.buffer.drain(..len).collect())
    }

    async fn read_array<const N: usize>(&mut self) -> Result<[u8; N], MseError> {
        self.fill_to(N).await?;
        let mut array = [0u8; N];
        array.copy_from_slice(&self.buffer[..N]);
        self.buffer.drain(..N);
        Ok(array)
    }

    /// Drop everything up to and including the first `marker`, which must start within the first
    /// `max_skip` bytes: padding comes before it and is no longer than that.
    async fn skip_to(
        &mut self,
        marker: &[u8],
        max_skip: usize,
        what: &'static str,
    ) -> Result<(), MseError> {
        let window = max_skip + marker.len();
        loop {
            if let Some(at) = self
                .buffer
                .windows(marker.len())
                .position(|candidate| candidate == marker)
            {
                if at > max_skip {
                    break;
                }
                self.buffer.drain(..at + marker.len());
                return Ok(());
            }
            if self.buffer.len() >= window {
                break;
            }
            self.fill_to(self.buffer.len() + 1).await?;
        }
        Err(MseError::SyncNotFound { what, window })
    }

    /// What has been read and not taken.
    fn into_rest(self) -> Vec<u8> {
        self.buffer
    }
}
