//! RC4, the stream cipher of message stream encryption.
//!
//! RC4 is weak, and so is everything else about MSE: it hides what a connection is from a
//! passive observer who is not looking for it, nothing more. It is written here, in a few lines,
//! because a dependency for it would be larger than the cipher.

/// How many bytes of key stream MSE throws away before it uses any: the first bytes of an RC4
/// stream are the least random ones.
pub const MSE_DISCARD: usize = 1024;

/// An RC4 key stream, at some position.
#[derive(Clone)]
pub struct Rc4 {
    state: [u8; 256],
    i: u8,
    j: u8,
}

impl std::fmt::Debug for Rc4 {
    /// The state is the key, however weak: it is not printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rc4").finish_non_exhaustive()
    }
}

impl Rc4 {
    /// Plain RC4 with `key` (1 to 256 bytes), at the start of the key stream.
    ///
    /// # Panics
    /// If the key is empty or longer than 256 bytes. MSE keys are 20 bytes.
    pub fn new(key: &[u8]) -> Self {
        assert!(
            (1..=256).contains(&key.len()),
            "an RC4 key is 1 to 256 bytes"
        );
        let mut state = [0u8; 256];
        for (i, byte) in state.iter_mut().enumerate() {
            *byte = i as u8;
        }
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(state[i]).wrapping_add(key[i % key.len()]);
            state.swap(i, usize::from(j));
        }
        Self { state, i: 0, j: 0 }
    }

    /// RC4 as MSE uses it: with the first [`MSE_DISCARD`] bytes of the key stream dropped.
    pub fn for_mse(key: &[u8]) -> Self {
        let mut rc4 = Self::new(key);
        rc4.discard(MSE_DISCARD);
        rc4
    }

    /// Skip `count` bytes of the key stream.
    pub fn discard(&mut self, count: usize) {
        for _ in 0..count {
            self.next_byte();
        }
    }

    /// XOR `data` with the next bytes of the key stream: encrypts plain text and decrypts cipher
    /// text alike. The stream advances by `data.len()`, whatever the chunks `data` comes in.
    pub fn apply(&mut self, data: &mut [u8]) {
        for byte in data {
            *byte ^= self.next_byte();
        }
    }

    fn next_byte(&mut self) -> u8 {
        self.i = self.i.wrapping_add(1);
        self.j = self.j.wrapping_add(self.state[usize::from(self.i)]);
        self.state.swap(usize::from(self.i), usize::from(self.j));
        let index = self.state[usize::from(self.i)].wrapping_add(self.state[usize::from(self.j)]);
        self.state[usize::from(index)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keystream(rc4: &mut Rc4, count: usize) -> Vec<u8> {
        let mut bytes = vec![0; count];
        rc4.apply(&mut bytes);
        bytes
    }

    // The expected values below are RFC 6229 and the best known RC4 example, and were each
    // also computed with an independent RC4 (Python, written for this check).

    /// RFC 6229, key 0102030405 (40 bits), key stream at offset 0.
    #[test]
    fn rfc_6229_offset_0() {
        let mut rc4 = Rc4::new(&[1, 2, 3, 4, 5]);
        assert_eq!(
            hex(&keystream(&mut rc4, 16)),
            "b2396305f03dc027ccc3524a0a1118a8"
        );
    }

    /// RFC 6229, the same key, offset 1008: shows the stream goes on right past 256 and 1024
    /// bytes, where the state has been permuted many times.
    #[test]
    fn rfc_6229_offset_1008() {
        let mut rc4 = Rc4::new(&[1, 2, 3, 4, 5]);
        rc4.discard(1008);
        assert_eq!(
            hex(&keystream(&mut rc4, 16)),
            "45129048e6a0ed0b56b490338f078da5"
        );
    }

    /// The textbook example: key "Key", text "Plaintext".
    #[test]
    fn key_and_plaintext_example() {
        let mut data = *b"Plaintext";
        Rc4::new(b"Key").apply(&mut data);
        assert_eq!(hex(&data), "bbf316e8d940af0ad3");
    }

    /// MSE's variant is the plain one with 1024 bytes dropped: the first bytes it gives are the
    /// plain stream's bytes 1024 on.
    #[test]
    fn for_mse_drops_the_first_1024_bytes() {
        // The number is the specification's, and is written out here, not read from the constant
        // under test.
        assert_eq!(MSE_DISCARD, 1024);
        let key = [7u8; 20];
        let mut plain = Rc4::new(&key);
        let all = keystream(&mut plain, 1024 + 32);
        let mut mse = Rc4::for_mse(&key);
        assert_eq!(keystream(&mut mse, 32), all[1024..]);
    }

    /// The stream does not care how the data is cut: this is what lets the stream wrappers
    /// encrypt whatever a socket hands them.
    #[test]
    fn the_chunking_of_the_data_does_not_matter() {
        let key = [3u8; 20];
        let text: Vec<u8> = (0..=255u8).cycle().take(5000).collect();

        let mut whole = text.clone();
        Rc4::for_mse(&key).apply(&mut whole);

        for chunk in [1, 2, 3, 7, 255, 256, 257, 4999] {
            let mut cut = text.clone();
            let mut rc4 = Rc4::for_mse(&key);
            for part in cut.chunks_mut(chunk) {
                rc4.apply(part);
            }
            assert_eq!(cut, whole, "chunks of {chunk}");
        }
    }

    /// Applying twice from the same position gives the text back.
    #[test]
    fn applying_twice_restores_the_text() {
        let key = [9u8; 20];
        let text = b"the same stream both ways".to_vec();
        let mut data = text.clone();
        Rc4::for_mse(&key).apply(&mut data);
        assert_ne!(data, text);
        Rc4::for_mse(&key).apply(&mut data);
        assert_eq!(data, text);
    }

    /// A clone is at the same position, and moves on by itself.
    #[test]
    fn a_clone_continues_from_where_the_original_was() {
        let mut rc4 = Rc4::for_mse(&[5u8; 20]);
        rc4.discard(100);
        let mut copy = rc4.clone();
        assert_eq!(keystream(&mut rc4, 50), keystream(&mut copy, 50));
    }

    #[test]
    #[should_panic(expected = "1 to 256 bytes")]
    fn an_empty_key_is_refused() {
        Rc4::new(&[]);
    }

    #[test]
    fn debug_does_not_print_the_state() {
        let text = format!("{:?}", Rc4::new(b"secret"));
        assert_eq!(text, "Rc4 { .. }");
    }

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write;
        bytes.iter().fold(String::new(), |mut s, b| {
            write!(s, "{b:02x}").unwrap();
            s
        })
    }
}
