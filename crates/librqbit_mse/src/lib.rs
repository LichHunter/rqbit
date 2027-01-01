//! Message Stream Encryption (also called protocol encryption, PE, or "header obfuscation"):
//! the way BitTorrent clients hide the BitTorrent protocol from a connection's observers, and
//! the way some of them (libtorrent's `pe_forced`, many clients' "require encryption") insist on
//! being spoken to. It is not a BEP: the specification is Vuze's, and libtorrent's behaviour is
//! the reference.
//!
//! It is obfuscation, not security. The Diffie-Hellman group is 768 bits, the cipher is RC4, and
//! nobody is authenticated: a person who watches the start of a connection can read all of it,
//! and one who sits in the middle can change it. What it does is leave a stream that has no
//! recognizable bytes in it, which defeats filters that look for the BitTorrent handshake.
//!
//! The crate does the handshake and the stream wrappers, over any reader and writer; what to do
//! about the policy, which torrent a peer asked for and what a failure means is the caller's.
//!
//! The handshake is: the initiator sends its public key and random padding; the receiver sends
//! its own and padding; the initiator then names the torrent (hashes of the shared secret and of
//! the torrent's id), gives the ways of encrypting it supports, and may send an initial payload;
//! the receiver answers with the one it chose; and what follows is the BitTorrent protocol, plain
//! or RC4, whichever was chosen.

mod dh;
mod error;
pub mod handshake;
mod keys;
mod policy;
mod rc4;
pub mod stream;

#[cfg(test)]
mod stream_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use dh::{KEY_LEN, KeyPair, PRIVATE_KEY_LEN};
pub use error::MseError;
pub use keys::Skey;
pub use policy::{
    CRYPTO_PLAINTEXT, CRYPTO_RC4, Crypto, DEFAULT_HANDSHAKE_TIMEOUT, EncryptionLevel,
    EncryptionOptions, EncryptionPolicy, OutgoingFirst,
};
pub use rc4::Rc4;
