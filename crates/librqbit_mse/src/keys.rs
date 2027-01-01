//! The hashes of the MSE handshake. `S` is the Diffie-Hellman secret, `SKEY` the 20 bytes that
//! name the torrent (its info hash), and `HASH` is SHA-1.

use sha1w::ISha1;

use crate::dh::KEY_LEN;

/// 20 bytes that name a torrent: the stream key, "SKEY" in the specification.
pub type Skey = [u8; 20];

fn hash(parts: &[&[u8]]) -> [u8; 20] {
    let mut sha = sha1w::Sha1::new();
    for part in parts {
        sha.update(part);
    }
    sha.finish()
}

/// `HASH('req1', S)`: what the receiver looks for in the padding that follows the initiator's key.
pub fn req1(s: &[u8; KEY_LEN]) -> [u8; 20] {
    hash(&[b"req1", s])
}

/// `HASH('req3', S)`: the part of the torrent identification that does not depend on the torrent.
pub fn req3(s: &[u8; KEY_LEN]) -> [u8; 20] {
    hash(&[b"req3", s])
}

/// `HASH('req2', SKEY)`: the part that depends on the torrent.
pub fn req2(skey: &Skey) -> [u8; 20] {
    hash(&[b"req2", skey])
}

/// `HASH('req2', SKEY) xor HASH('req3', S)`: it names the torrent without giving its hash to
/// anyone who has not got `S`.
pub fn req2_xor_req3(skey: &Skey, s: &[u8; KEY_LEN]) -> [u8; 20] {
    xor(&req2(skey), &req3(s))
}

/// Whether `received`, a `req2 xor req3` that came on the wire, is the one of `skey`.
pub fn names_torrent(received: &[u8; 20], req3: &[u8; 20], skey: &Skey) -> bool {
    xor(&req2(skey), req3) == *received
}

/// `(keyA, keyB)`: the RC4 keys of the stream from the initiator and of the stream from the
/// receiver. `keyX = HASH('keyX', S, SKEY)`.
pub fn stream_keys(s: &[u8; KEY_LEN], skey: &Skey) -> ([u8; 20], [u8; 20]) {
    (hash(&[b"keyA", s, skey]), hash(&[b"keyB", s, skey]))
}

fn xor(a: &[u8; 20], b: &[u8; 20]) -> [u8; 20] {
    std::array::from_fn(|i| a[i] ^ b[i])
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

    fn skey() -> Skey {
        std::array::from_fn(|i| 0xA0 + i as u8)
    }

    /// Each value is what `tests/reference_vectors.py` computes with Python's hashlib.
    #[test]
    fn the_hashes_are_the_independent_values() {
        let s = from_hex::<96>(vectors::SHARED_SECRET);
        assert_eq!(req1(&s), from_hex::<20>(vectors::REQ1));
        assert_eq!(
            req2_xor_req3(&skey(), &s),
            from_hex::<20>(vectors::REQ2_XOR_REQ3)
        );
        let (key_a, key_b) = stream_keys(&s, &skey());
        assert_eq!(key_a, from_hex::<20>(vectors::KEY_A));
        assert_eq!(key_b, from_hex::<20>(vectors::KEY_B));
    }

    #[test]
    fn a_torrent_is_recognised_by_its_hash_and_no_other() {
        let s = from_hex::<96>(vectors::SHARED_SECRET);
        let wire = req2_xor_req3(&skey(), &s);
        assert!(names_torrent(&wire, &req3(&s), &skey()));
        let mut other = skey();
        other[19] ^= 1;
        assert!(!names_torrent(&wire, &req3(&s), &other));
        // Another secret does not name it either.
        let mut other_s = s;
        other_s[95] ^= 1;
        assert!(!names_torrent(&wire, &req3(&other_s), &skey()));
    }

    /// The two directions have different keys: a mix-up of them is the classic mistake.
    #[test]
    fn the_two_keys_differ() {
        let s = from_hex::<96>(vectors::SHARED_SECRET);
        let (key_a, key_b) = stream_keys(&s, &skey());
        assert_ne!(key_a, key_b);
    }
}
