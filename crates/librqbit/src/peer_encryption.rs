//! What a peer connection is protected with (message stream encryption), and how a finished MSE
//! handshake is put on the connection's halves. The handshake itself is the `mse` crate's.

use serde::{Deserialize, Serialize};

use crate::{
    type_aliases::{BoxAsyncReadVectored, BoxAsyncWrite},
    vectored_traits::AsyncReadVectoredIntoCompat,
};

/// How a peer connection's bytes are protected.
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerEncryption {
    /// No MSE handshake: a plain BitTorrent connection.
    #[default]
    None,
    /// An MSE handshake (the start of the connection is obfuscated), then plain data.
    Plaintext,
    /// An MSE handshake, then RC4.
    Rc4,
}

impl PeerEncryption {
    pub fn from_crypto(crypto: mse::Crypto) -> Self {
        match crypto {
            mse::Crypto::Plaintext => Self::Plaintext,
            mse::Crypto::Rc4 => Self::Rc4,
        }
    }

    /// Whether the connection started with an MSE handshake.
    // Neither the listener nor the dialer uses it: it is for the peer stats.
    #[allow(dead_code)]
    pub fn is_mse(self) -> bool {
        self != Self::None
    }
}

/// A connection after a successful MSE handshake.
pub(crate) struct Encrypted {
    pub encryption: PeerEncryption,
    /// The torrent the handshake was about: what the peer asked for (incoming) or what we asked
    /// for (outgoing).
    // The dialer knows it already; the incoming path reads it (it is what the peer asked for).
    #[allow(dead_code)]
    pub skey: mse::Skey,
    /// Reads the connection decrypted, starting with the initial payload the peer sent with its
    /// handshake (incoming) or what came with the reply (outgoing).
    pub reader: BoxAsyncReadVectored,
    pub writer: BoxAsyncWrite,
}

/// Put a finished handshake on the connection's halves, which are the ones it was made on.
///
/// A half that the handshake changes nothing about (plain data, and no bytes that came with the
/// handshake) is returned as it is, so that it keeps what it can do (reading into several buffers
/// at once).
pub(crate) fn apply(
    established: mse::handshake::Established,
    reader: BoxAsyncReadVectored,
    writer: BoxAsyncWrite,
) -> Encrypted {
    let mse::handshake::Established {
        crypto,
        skey,
        read,
        write,
    } = established;
    let reader: BoxAsyncReadVectored = if read.is_transparent() {
        reader
    } else {
        Box::new(read.wrap(reader).into_vectored_compat())
    };
    let writer: BoxAsyncWrite = if write.is_transparent() {
        writer
    } else {
        Box::new(write.wrap(writer))
    };
    Encrypted {
        encryption: PeerEncryption::from_crypto(crypto),
        skey,
        reader,
        writer,
    }
}

#[cfg(test)]
mod tests {
    use mse::{EncryptionLevel, EncryptionOptions};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn skey() -> mse::Skey {
        [0x5a; 20]
    }

    fn options(level: EncryptionLevel, prefer_rc4: bool) -> EncryptionOptions {
        EncryptionOptions {
            level,
            prefer_rc4,
            ..Default::default()
        }
    }

    /// Both ends of an MSE connection, put on boxed halves, carry bytes both ways, and the
    /// initiator's initial payload is the first thing the receiver reads.
    #[tokio::test(start_paused = true)]
    async fn both_ends_carry_bytes_whatever_was_chosen() {
        for (prefer_rc4, expected) in [
            (true, PeerEncryption::Rc4),
            (false, PeerEncryption::Plaintext),
        ] {
            let (a, b) = tokio::io::duplex(1 << 16);
            let (ar, aw) = tokio::io::split(a);
            let (br, bw) = tokio::io::split(b);
            let (mut ar, mut aw): (BoxAsyncReadVectored, BoxAsyncWrite) =
                (Box::new(ar.into_vectored_compat()), Box::new(aw));
            let (mut br, mut bw): (BoxAsyncReadVectored, BoxAsyncWrite) =
                (Box::new(br.into_vectored_compat()), Box::new(bw));
            let initiator_options = options(EncryptionLevel::Both, false);
            let receiver_options = options(EncryptionLevel::Both, prefer_rc4);
            let key = skey();
            let (initiator, receiver) = tokio::join!(
                mse::handshake::initiate(&mut ar, &mut aw, &key, b"hello", &initiator_options),
                mse::handshake::receive(
                    &mut br,
                    &mut bw,
                    |is_it| is_it(&key).then_some(key),
                    &receiver_options
                ),
            );
            let initiator = apply(initiator.unwrap(), ar, aw);
            let receiver = apply(receiver.unwrap(), br, bw);
            assert_eq!(initiator.encryption, expected);
            assert_eq!(receiver.encryption, expected);
            assert_eq!(receiver.skey, key);

            let (mut ir, mut iw) = (initiator.reader, initiator.writer);
            let (mut rr, mut rw) = (receiver.reader, receiver.writer);
            iw.write_all(b" world").await.unwrap();
            rw.write_all(b"reply").await.unwrap();
            let mut got = [0u8; 11];
            rr.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello world");
            let mut got = [0u8; 5];
            ir.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"reply");
        }
    }

    #[test]
    fn the_names_are_the_ones_the_api_shows() {
        for (value, name) in [
            (PeerEncryption::None, "\"none\""),
            (PeerEncryption::Plaintext, "\"plaintext\""),
            (PeerEncryption::Rc4, "\"rc4\""),
        ] {
            assert_eq!(serde_json::to_string(&value).unwrap(), name);
        }
        assert!(!PeerEncryption::None.is_mse());
        assert!(PeerEncryption::Plaintext.is_mse());
        assert!(PeerEncryption::Rc4.is_mse());
    }
}
