//! The Diffie-Hellman exchange of MSE: a fixed 768-bit prime, generator 2, 160-bit private keys.
//!
//! The arithmetic is `num-bigint`'s, which is not constant-time. That is no loss here: the
//! secret protects against nobody who can see the connection and wants to (the prime is small
//! and the keys are short, anyone who watches the key exchange can break it), and the point of
//! MSE is only that nothing in the stream looks like BitTorrent to a filter that does not try.

use std::sync::LazyLock;

use num_bigint::BigUint;

use crate::MseError;

/// The length of a public key and of the shared secret, in bytes.
pub const KEY_LEN: usize = 96;
/// The length of a private key, in bytes.
pub const PRIVATE_KEY_LEN: usize = 20;

/// The prime of the MSE specification. It is not the 768-bit prime of RFC 2409: the last 64
/// bits and a few before differ.
const PRIME_HEX: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A36210000000000090563";

static PRIME: LazyLock<BigUint> = LazyLock::new(|| {
    BigUint::parse_bytes(PRIME_HEX.as_bytes(), 16).expect("the prime constant is hexadecimal")
});

/// One side's key pair of an exchange.
pub struct KeyPair {
    private: BigUint,
    public: [u8; KEY_LEN],
}

impl std::fmt::Debug for KeyPair {
    /// The private key is not printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair").finish_non_exhaustive()
    }
}

impl KeyPair {
    /// The key pair of a private key, which must be random (the handshake draws it from the
    /// system's generator).
    pub fn from_private(private: &[u8; PRIVATE_KEY_LEN]) -> Self {
        let private = BigUint::from_bytes_be(private);
        let public = to_key_bytes(&BigUint::from(2u8).modpow(&private, &PRIME));
        Self { private, public }
    }

    /// The 96 bytes that go on the wire.
    pub fn public(&self) -> &[u8; KEY_LEN] {
        &self.public
    }

    /// The shared secret `S`, 96 bytes (leading zeros kept, as the hashes over it need), from
    /// the other side's public key. A key that is not strictly between 1 and P-1 is refused:
    /// with 0, 1 or P-1 the secret is the same for every private key, and nobody is deceived by
    /// it but us.
    pub fn shared_secret(&self, peer_public: &[u8; KEY_LEN]) -> Result<[u8; KEY_LEN], MseError> {
        let peer = BigUint::from_bytes_be(peer_public);
        let one = BigUint::from(1u8);
        if peer <= one || peer >= &*PRIME - &one {
            return Err(MseError::DegeneratePublicKey);
        }
        Ok(to_key_bytes(&peer.modpow(&self.private, &PRIME)))
    }
}

/// `n` as 96 big-endian bytes, with the zeros in front that `to_bytes_be` leaves out.
fn to_key_bytes(n: &BigUint) -> [u8; KEY_LEN] {
    let bytes = n.to_bytes_be();
    debug_assert!(bytes.len() <= KEY_LEN);
    let mut key = [0u8; KEY_LEN];
    key[KEY_LEN - bytes.len()..].copy_from_slice(&bytes);
    key
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors;

    fn from_hex<const N: usize>(text: &str) -> [u8; N] {
        let bytes: Vec<u8> = (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        bytes.try_into().unwrap()
    }

    fn private(first: u8) -> [u8; PRIVATE_KEY_LEN] {
        std::array::from_fn(|i| first + i as u8)
    }

    /// The expected keys come from `tests/reference_vectors.py`, which uses Python's `pow`.
    #[test]
    fn public_keys_and_the_secret_are_the_independent_values() {
        let a = KeyPair::from_private(&private(0x01));
        let b = KeyPair::from_private(&private(0x21));
        assert_eq!(*a.public(), from_hex::<96>(vectors::PUBLIC_A));
        assert_eq!(*b.public(), from_hex::<96>(vectors::PUBLIC_B));
        let secret = from_hex::<96>(vectors::SHARED_SECRET);
        assert_eq!(a.shared_secret(b.public()).unwrap(), secret);
        assert_eq!(b.shared_secret(a.public()).unwrap(), secret);
    }

    /// The constant is typed in by hand: it must be 768 bits, and a prime (Fermat's test with
    /// two bases, which a wrong digit does not pass) of which (P-1)/2 is one too, as a safe
    /// prime is. Primality itself was also checked, outside, with Miller-Rabin.
    #[test]
    fn the_prime_is_768_bits_and_a_prime() {
        assert_eq!(PRIME.bits(), 768);
        assert_eq!(PRIME_HEX.len(), 192);
        let minus_one = &*PRIME - 1u8;
        for base in [2u8, 3, 5] {
            assert_eq!(
                BigUint::from(base).modpow(&minus_one, &PRIME),
                BigUint::from(1u8),
                "Fermat with base {base}"
            );
        }
        let half = &minus_one >> 1;
        for base in [2u8, 3, 5] {
            assert_eq!(
                BigUint::from(base).modpow(&(&half - 1u8), &half),
                BigUint::from(1u8),
                "Fermat on (P-1)/2 with base {base}"
            );
        }
    }

    /// Public keys and secrets are 96 bytes whatever their value: a secret with leading zero
    /// bytes is hashed with them.
    #[test]
    fn keys_keep_their_leading_zeros() {
        assert_eq!(
            to_key_bytes(&BigUint::from(0x0102u16)),
            from_hex::<96>(&format!("{}0102", "00".repeat(94)))
        );
        assert_eq!(to_key_bytes(&BigUint::from(0u8)), [0u8; 96]);
        let mut all = [0xffu8; 96];
        all[0] = 0;
        all[1] = 0;
        assert_eq!(to_key_bytes(&BigUint::from_bytes_be(&all[2..])), all);
    }

    #[test]
    fn degenerate_public_keys_are_refused() {
        let pair = KeyPair::from_private(&private(0x01));
        let prime = to_key_bytes(&PRIME);
        let minus_one = to_key_bytes(&(&*PRIME - 1u8));
        let plus_one = to_key_bytes(&(&*PRIME + 1u8));
        let refused = [
            ("zero", [0u8; 96]),
            ("one", to_key_bytes(&BigUint::from(1u8))),
            ("P-1", minus_one),
            ("P", prime),
            ("P+1", plus_one),
            ("all ones", [0xff; 96]),
        ];
        for (name, key) in refused {
            assert!(
                matches!(pair.shared_secret(&key), Err(MseError::DegeneratePublicKey)),
                "{name} was accepted"
            );
        }
        // The keys next to the refused ones are fine.
        for key in [
            to_key_bytes(&BigUint::from(2u8)),
            to_key_bytes(&(&*PRIME - 2u8)),
        ] {
            pair.shared_secret(&key).unwrap();
        }
    }

    #[test]
    fn debug_does_not_print_the_private_key() {
        assert_eq!(
            format!("{:?}", KeyPair::from_private(&private(1))),
            "KeyPair { .. }"
        );
    }
}
