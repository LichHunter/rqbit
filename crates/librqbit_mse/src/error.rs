use std::time::Duration;

/// Why an MSE handshake did not complete. All of them leave the stream unusable: the caller
/// closes it (and, if it may, tries a plain connection).
#[derive(thiserror::Error, Debug)]
pub enum MseError {
    /// The whole handshake did not finish in time, or the peer was too slow or silent.
    #[error("the encryption handshake did not finish in {0:?}")]
    Timeout(Duration),

    /// A read or a write failed, or the peer closed the connection in the middle.
    #[error("the connection failed during the encryption handshake")]
    Io(#[from] std::io::Error),

    /// The peer's Diffie-Hellman public key is one that makes the shared secret guessable
    /// (0, 1, P-1) or is not a number below P.
    #[error("the peer's encryption key is not a valid public key")]
    DegeneratePublicKey,

    /// The marker that must follow the random padding did not come where it can: the peer
    /// is not speaking MSE, or its padding is longer than the 512 bytes allowed.
    #[error("{what} not found in the {window} bytes it may take")]
    SyncNotFound { what: &'static str, window: usize },

    /// The torrent the peer asked for is not one we have.
    #[error("the peer asked for a torrent we do not have")]
    UnknownTorrent,

    /// The verification constant, 8 zero bytes after decryption, was not zero: the keys do not
    /// agree (a different torrent, a different secret, or not MSE at all).
    #[error("the peer's verification constant is wrong")]
    BadVerificationConstant,

    /// A padding length above the 512 bytes the protocol allows.
    #[error("a padding of {len} bytes is longer than the {max} allowed")]
    PadTooLong { len: usize, max: usize },

    /// The initial payload does not fit the 16 bits that give its length.
    #[error("the initial payload of {len} bytes is longer than the {max} allowed")]
    InitialPayloadTooLong { len: usize, max: usize },

    /// The peer offers no way of encrypting that we allow.
    #[error("the peer offers {offered:#04x} and we allow {allowed:#04x}: nothing in common")]
    NoCommonCrypto { offered: u32, allowed: u32 },

    /// The peer chose a way of encrypting that we did not offer, or none or several.
    #[error("the peer selected {selected:#06x}, we offered {offered:#04x}")]
    BadCryptoSelect { selected: u32, offered: u32 },
}
