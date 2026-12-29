//! BEP 52 `hash request` (21), `hashes` (22) and `hash reject` (23).
//!
//! All three start with the same 48 bytes, big-endian integers after the root:
//!
//! ```text
//! pieces_root[32] base_layer index length proof_layers
//! ```
//!
//! `hashes` goes on with `length + uncles` hashes of 32 bytes: the `length` hashes of the base
//! layer starting at `index`, then the uncle hashes from the lowest layer to the one closest to
//! the root. The spec omits the first `log2(length) - 1` proof layers, because the requested
//! hashes imply them, but counts them in `proof_layers`:
//!
//! ```text
//! uncles = max(0, proof_layers - (log2(length) - 1))
//! ```
//!
//! This is also what libtorrent (`hash_picker.cpp`, `bt_peer_connection.cpp`) does, so the two
//! interoperate.

#![allow(clippy::needless_return)]

use buffers::{ByteBuf, ByteBufOwned};
use bytes::Bytes;
use clone_to_owned::CloneToOwned;

/// A SHA-256 node of a merkle tree (the same as `librqbit_core::merkle::Hash`).
pub type Hash = [u8; 32];

/// The number of bytes of a hash request, without the message header.
pub const HASH_REQUEST_LEN: usize = 32 + 4 * 4;

/// The most hashes of the base layer that a request may ask for (the spec's SHOULD NOT go
/// above). It is also what we send, and the most we accept.
pub const MAX_HASH_REQUEST_LENGTH: u32 = 512;

/// No merkle tree is taller than this, so no request needs more proof layers. It bounds the
/// size of a `hashes` message.
pub const MAX_PROOF_LAYERS: u32 = 64;

/// The most hashes that a valid `hashes` message carries.
pub const MAX_HASHES_PER_MESSAGE: usize =
    MAX_HASH_REQUEST_LENGTH as usize + MAX_PROOF_LAYERS as usize;

#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashRequestError {
    #[error("length {0} is not a power of two that is at least 2")]
    LengthNotPowerOfTwo(u32),
    #[error("length {0} is more than the {MAX_HASH_REQUEST_LENGTH} hashes of a request")]
    LengthTooLarge(u32),
    #[error("index {index} is not a multiple of length {length}")]
    IndexNotAligned { index: u32, length: u32 },
    #[error("{0} proof layers is more than any merkle tree has")]
    TooManyProofLayers(u32),
}

/// The 48 bytes that `hash request`, `hashes` and `hash reject` start with.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct HashRequest {
    /// The `pieces root` of the file: the root of its merkle tree.
    pub pieces_root: Hash,
    /// How many layers above the leaves the requested hashes are. 0 is the leaf layer.
    pub base_layer: u32,
    /// The offset, in hashes, of the first requested hash in the base layer.
    pub index: u32,
    /// How many hashes of the base layer to include.
    pub length: u32,
    /// How many ancestor layers to include (the ones that `length` implies are counted).
    pub proof_layers: u32,
}

impl HashRequest {
    /// Check what the spec requires of every request: `length` is a power of two that is at
    /// least 2 (and at most [`MAX_HASH_REQUEST_LENGTH`]), `index` is a multiple of it.
    ///
    /// It says nothing about whether the request fits a particular file.
    pub fn validate(&self) -> Result<(), HashRequestError> {
        if self.length < 2 || !self.length.is_power_of_two() {
            return Err(HashRequestError::LengthNotPowerOfTwo(self.length));
        }
        if self.length > MAX_HASH_REQUEST_LENGTH {
            return Err(HashRequestError::LengthTooLarge(self.length));
        }
        if !self.index.is_multiple_of(self.length) {
            return Err(HashRequestError::IndexNotAligned {
                index: self.index,
                length: self.length,
            });
        }
        if self.proof_layers > MAX_PROOF_LAYERS {
            return Err(HashRequestError::TooManyProofLayers(self.proof_layers));
        }
        return Ok(());
    }

    /// The number of uncle hashes that follow the base layer in the `hashes` answer.
    ///
    /// Only meaningful for a [valid](Self::validate) request.
    pub fn uncle_count(&self) -> u32 {
        // `length` is a power of two that is at least 2, so `log2(length) >= 1`.
        let implied = self.length.trailing_zeros().saturating_sub(1);
        return self.proof_layers.saturating_sub(implied);
    }

    /// The number of hashes of the `hashes` answer: the base layer and the uncles.
    ///
    /// Only meaningful for a [valid](Self::validate) request.
    pub fn hash_count(&self) -> usize {
        return self.length as usize + self.uncle_count() as usize;
    }

    pub(crate) fn serialize_unchecked_len(&self, buf: &mut [u8]) -> usize {
        buf[0..32].copy_from_slice(&self.pieces_root);
        buf[32..36].copy_from_slice(&self.base_layer.to_be_bytes());
        buf[36..40].copy_from_slice(&self.index.to_be_bytes());
        buf[40..44].copy_from_slice(&self.length.to_be_bytes());
        buf[44..48].copy_from_slice(&self.proof_layers.to_be_bytes());
        return HASH_REQUEST_LEN;
    }

    pub(crate) fn from_bytes(bytes: &[u8; HASH_REQUEST_LEN]) -> Self {
        let integer = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
        return Self {
            pieces_root: bytes[0..32].try_into().unwrap(),
            base_layer: integer(32),
            index: integer(36),
            length: integer(40),
            proof_layers: integer(44),
        };
    }
}

#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashesError {
    #[error(transparent)]
    InvalidRequest(#[from] HashRequestError),
    #[error("the request needs {expected} hashes, got {actual}")]
    WrongHashCount { expected: usize, actual: usize },
}

/// A `hashes` message: the request it answers, and its hashes. Like
/// [`Piece`](crate::Piece), it may sit in two buffers, because a message can wrap around the
/// end of the read buffer.
pub struct Hashes<B> {
    pub request: HashRequest,
    data_0: B,
    data_1: B,
}

impl<B: AsRef<[u8]>> std::fmt::Debug for Hashes<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hashes")
            .field("request", &self.request)
            .field("hashes", &self.hash_count())
            .finish_non_exhaustive()
    }
}

impl<B: AsRef<[u8]>> Hashes<B> {
    /// How many hashes the message has (always the number the request needs).
    pub fn hash_count(&self) -> usize {
        return (self.data_0.as_ref().len() + self.data_1.as_ref().len()) / 32;
    }

    /// The hashes, in message order: the base layer, then the uncles.
    pub fn hashes(&self) -> Vec<Hash> {
        let mut bytes = Vec::with_capacity(self.hash_count() * 32);
        bytes.extend_from_slice(self.data_0.as_ref());
        bytes.extend_from_slice(self.data_1.as_ref());
        return bytes.as_chunks::<32>().0.to_vec();
    }

    pub(crate) fn serialize_unchecked_len(&self, buf: &mut [u8]) -> usize {
        let mut at = self.request.serialize_unchecked_len(buf);
        for data in [self.data_0.as_ref(), self.data_1.as_ref()] {
            buf[at..at + data.len()].copy_from_slice(data);
            at += data.len();
        }
        return at;
    }
}

impl Hashes<ByteBufOwned> {
    /// A message that answers `request` with `hashes`, which must be exactly the hashes that
    /// it needs.
    pub fn new(request: HashRequest, hashes: &[Hash]) -> Result<Self, HashesError> {
        request.validate()?;
        if hashes.len() != request.hash_count() {
            return Err(HashesError::WrongHashCount {
                expected: request.hash_count(),
                actual: hashes.len(),
            });
        }
        let bytes: Vec<u8> = hashes.iter().flatten().copied().collect();
        return Ok(Self {
            request,
            data_0: ByteBufOwned::from(bytes),
            data_1: ByteBufOwned::from(Bytes::new()),
        });
    }

    pub fn as_borrowed(&self) -> Hashes<ByteBuf<'_>> {
        return Hashes {
            request: self.request,
            data_0: ByteBuf(self.data_0.as_ref()),
            data_1: ByteBuf(self.data_1.as_ref()),
        };
    }
}

impl<'a> Hashes<ByteBuf<'a>> {
    pub(crate) fn from_parts(request: HashRequest, data_0: &'a [u8], data_1: &'a [u8]) -> Self {
        return Self {
            request,
            data_0: ByteBuf(data_0),
            data_1: ByteBuf(data_1),
        };
    }
}

impl CloneToOwned for Hashes<ByteBuf<'_>> {
    type Target = Hashes<ByteBufOwned>;

    fn clone_to_owned(&self, within_buffer: Option<&Bytes>) -> Self::Target {
        return Hashes {
            request: self.request,
            data_0: self.data_0.clone_to_owned(within_buffer),
            data_1: self.data_1.clone_to_owned(within_buffer),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        MAX_MSG_LEN, Message, MessageDeserializeError, MsgIdDebug, PREAMBLE_LEN, SerializeError,
    };

    fn request(base: u32, index: u32, length: u32, proof_layers: u32) -> HashRequest {
        return HashRequest {
            pieces_root: std::array::from_fn(|i| i as u8 + 1),
            base_layer: base,
            index,
            length,
            proof_layers,
        };
    }

    fn hash(seed: u8) -> Hash {
        return [seed; 32];
    }

    fn serialize(message: &Message<'_>) -> Vec<u8> {
        let mut out = vec![0xa5; MAX_MSG_LEN];
        let written = message.serialize(&mut out, &Default::default).unwrap();
        out.truncate(written);
        return out;
    }

    /// The exact bytes of a message: `length id root base index length proof_layers [hashes]`.
    fn wire(id: u8, request: &HashRequest, hashes: &[Hash]) -> Vec<u8> {
        let mut bytes = Vec::new();
        let body = HASH_REQUEST_LEN + hashes.len() * 32;
        bytes.extend_from_slice(&(body as u32 + 1).to_be_bytes());
        bytes.push(id);
        bytes.extend_from_slice(&request.pieces_root);
        for integer in [
            request.base_layer,
            request.index,
            request.length,
            request.proof_layers,
        ] {
            bytes.extend_from_slice(&integer.to_be_bytes());
        }
        bytes.extend(hashes.iter().flatten());
        return bytes;
    }

    #[test]
    fn uncle_counts_match_the_spec_and_libtorrent() {
        // (length, proof_layers, uncles): the first log2(length) - 1 proof layers are implied.
        for (length, proof_layers, uncles) in [
            (2, 0, 0),
            (2, 1, 1),
            (2, 5, 5),
            (4, 0, 0),
            (4, 1, 0),
            (4, 2, 1),
            (4, 7, 6),
            (8, 2, 0),
            (8, 3, 1),
            (16, 3, 0),
            (16, 4, 1),
            (512, 8, 0),
            (512, 9, 1),
            (512, 20, 12),
        ] {
            let r = request(0, 0, length, proof_layers);
            assert_eq!(
                r.uncle_count(),
                uncles,
                "length {length}, layers {proof_layers}"
            );
            assert_eq!(r.hash_count(), (length + uncles) as usize);
        }
    }

    #[test]
    fn validation_follows_the_spec() {
        assert_eq!(request(0, 0, 2, 0).validate(), Ok(()));
        assert_eq!(request(9, 512, 512, 64).validate(), Ok(()));
        assert_eq!(request(0, 6, 2, 3).validate(), Ok(()));
        for length in [0, 1, 3, 6, 100, 511, 1023] {
            assert_eq!(
                request(0, 0, length, 0).validate(),
                Err(HashRequestError::LengthNotPowerOfTwo(length))
            );
        }
        assert_eq!(
            request(0, 0, 1024, 0).validate(),
            Err(HashRequestError::LengthTooLarge(1024))
        );
        assert_eq!(
            request(0, 3, 2, 0).validate(),
            Err(HashRequestError::IndexNotAligned {
                index: 3,
                length: 2
            })
        );
        assert_eq!(
            request(0, 4, 8, 0).validate(),
            Err(HashRequestError::IndexNotAligned {
                index: 4,
                length: 8
            })
        );
        assert_eq!(
            request(0, 0, 2, 65).validate(),
            Err(HashRequestError::TooManyProofLayers(65))
        );
    }

    #[test]
    fn request_and_reject_are_the_48_bytes_after_the_id() {
        let r = request(4, 1024, 512, 6);
        for (message, id, name) in [
            (Message::HashRequest(r), 21, "hash_request"),
            (Message::HashReject(r), 23, "hash_reject"),
        ] {
            let bytes = serialize(&message);
            assert_eq!(bytes, wire(id, &r, &[]), "{name}");
            assert_eq!(bytes.len(), PREAMBLE_LEN + HASH_REQUEST_LEN);
            assert_eq!(&bytes[..5], &[0, 0, 0, 49, id]);
            assert_eq!(&bytes[5..37], &r.pieces_root);
            assert_eq!(&bytes[37..41], &4u32.to_be_bytes());
            assert_eq!(&bytes[41..45], &1024u32.to_be_bytes());
            assert_eq!(&bytes[45..49], &512u32.to_be_bytes());
            assert_eq!(&bytes[49..53], &6u32.to_be_bytes());
            assert_eq!(format!("{:?}", MsgIdDebug(id)), name);
            for split in 0..=bytes.len() {
                let (decoded, consumed) =
                    Message::deserialize(&bytes[..split], &bytes[split..]).unwrap();
                assert_eq!(consumed, bytes.len());
                match (decoded, id) {
                    (Message::HashRequest(got), 21) | (Message::HashReject(got), 23) => {
                        assert_eq!(got, r)
                    }
                    (other, _) => panic!("{name}: {other:?}"),
                }
            }
        }
    }

    #[test]
    fn requests_with_an_odd_shape_still_decode() {
        // Whether a request makes sense for a file is for the responder to decide, with a
        // `hash reject`: the codec only frames it.
        let r = request(3, 5, 3, 1000);
        let bytes = wire(21, &r, &[]);
        let (decoded, consumed) = Message::deserialize(&bytes, &[]).unwrap();
        assert_eq!(consumed, bytes.len());
        assert!(matches!(decoded, Message::HashRequest(got) if got == r));
    }

    #[test]
    fn request_and_reject_need_exactly_48_bytes() {
        for id in [21u8, 23] {
            for payload in (0..=60).filter(|len| *len != HASH_REQUEST_LEN) {
                let mut bytes = ((payload + 1) as u32).to_be_bytes().to_vec();
                bytes.push(id);
                bytes.resize(5 + payload, 0);
                for split in 0..=bytes.len() {
                    match Message::deserialize(&bytes[..split], &bytes[split..]) {
                        Err(MessageDeserializeError::IncorrectMsgLen {
                            received,
                            expected,
                            msg_id,
                        }) => {
                            assert_eq!(received as usize, payload);
                            assert_eq!(expected as usize, HASH_REQUEST_LEN);
                            assert_eq!(msg_id.0, id);
                        }
                        other => panic!("id {id}, payload {payload}: {other:?}"),
                    }
                }
            }
        }
    }

    fn hashes_for(r: &HashRequest) -> Vec<Hash> {
        return (0..r.hash_count())
            .map(|i| hash((i % 200) as u8 + 10))
            .collect();
    }

    #[test]
    fn hashes_roundtrip_in_every_split_for_the_requests_libtorrent_sends() {
        for r in [
            request(0, 0, 2, 0),
            request(0, 2, 2, 3),
            request(0, 16, 16, 5),
            request(4, 0, 512, 8),
            request(4, 512, 512, 9),
            request(4, 1024, 512, 12),
            request(0, 32, 16, 20),
        ] {
            let hashes = hashes_for(&r);
            let message = Hashes::new(r, &hashes).unwrap();
            let bytes = serialize(&Message::Hashes(message.as_borrowed()));
            assert_eq!(bytes, wire(22, &r, &hashes));
            let step = (bytes.len() / 40).max(1);
            for split in (0..=bytes.len()).step_by(step).chain([bytes.len()]) {
                let (decoded, consumed) =
                    Message::deserialize(&bytes[..split], &bytes[split..]).unwrap();
                assert_eq!(consumed, bytes.len());
                match decoded {
                    Message::Hashes(got) => {
                        assert_eq!(got.request, r);
                        assert_eq!(got.hash_count(), hashes.len());
                        assert_eq!(got.hashes(), hashes);
                    }
                    other => panic!("{other:?}"),
                }
            }
        }
    }

    #[test]
    fn the_largest_message_fits_the_buffers() {
        let r = request(4, 0, MAX_HASH_REQUEST_LENGTH, MAX_PROOF_LAYERS);
        assert_eq!(r.hash_count(), 512 + 56);
        assert!(r.hash_count() <= MAX_HASHES_PER_MESSAGE);
        let hashes = hashes_for(&r);
        let bytes = serialize(&Message::Hashes(
            Hashes::new(r, &hashes).unwrap().as_borrowed(),
        ));
        assert!(
            bytes.len() <= MAX_MSG_LEN,
            "{} > {MAX_MSG_LEN}",
            bytes.len()
        );
        // Exactly what a seeder with a deep tree and a full request sends fits.
        let ordinary = request(4, 0, 512, 20);
        let bytes = serialize(&Message::Hashes(
            Hashes::new(ordinary, &hashes_for(&ordinary))
                .unwrap()
                .as_borrowed(),
        ));
        assert_eq!(bytes.len(), 5 + 48 + 32 * (512 + 12));
        assert!(bytes.len() <= MAX_MSG_LEN);
    }

    #[test]
    fn hashes_with_a_wrong_hash_count_are_malformed() {
        let r = request(4, 0, 4, 3); // 4 hashes + 2 uncles
        let hashes = hashes_for(&r);
        assert_eq!(hashes.len(), 6);
        for count in 0..=9usize {
            let mut bytes = wire(22, &r, &vec![hash(1); count]);
            // `wire` sizes the message after the hashes it was given.
            if count == 6 {
                assert!(Message::deserialize(&bytes, &[]).is_ok());
                continue;
            }
            let err = Message::deserialize(&bytes, &[]).unwrap_err();
            assert!(
                matches!(err, MessageDeserializeError::IncorrectMsgLen { .. }),
                "{count}: {err:?}"
            );
            // A trailing partial hash is just as wrong.
            bytes.push(0);
            let len = (bytes.len() - 4) as u32;
            bytes[..4].copy_from_slice(&len.to_be_bytes());
            assert!(matches!(
                Message::deserialize(&bytes, &[]).unwrap_err(),
                MessageDeserializeError::IncorrectMsgLen { .. }
            ));
        }
    }

    #[test]
    fn hashes_for_an_invalid_request_are_malformed() {
        for r in [
            request(0, 0, 3, 0),
            request(0, 0, 1, 0),
            request(0, 0, 0, 0),
            request(0, 1, 2, 0),
            request(0, 0, 1024, 0),
            request(0, 0, 2, 65),
        ] {
            let bytes = wire(22, &r, &[hash(1); 4]);
            assert!(
                matches!(
                    Message::deserialize(&bytes, &[]).unwrap_err(),
                    MessageDeserializeError::InvalidHashes(_)
                ),
                "{r:?}"
            );
        }
    }

    #[test]
    fn hashes_shorter_than_their_header_are_malformed() {
        for payload in 0..HASH_REQUEST_LEN {
            let mut bytes = ((payload + 1) as u32).to_be_bytes().to_vec();
            bytes.push(22);
            bytes.resize(5 + payload, 0);
            assert!(matches!(
                Message::deserialize(&bytes, &[]).unwrap_err(),
                MessageDeserializeError::IncorrectMsgLen { .. }
            ));
        }
    }

    #[test]
    fn truncated_frames_report_what_is_missing() {
        let r = request(4, 0, 8, 4);
        let hashes = hashes_for(&r);
        for bytes in [wire(21, &r, &[]), wire(22, &r, &hashes), wire(23, &r, &[])] {
            for available in 0..bytes.len() {
                for split in [0, available / 2, available] {
                    let truncated = &bytes[..available];
                    match Message::deserialize(&truncated[..split], &truncated[split..]) {
                        Err(MessageDeserializeError::NotEnoughData(missing, _)) => {
                            let expected = if available < 4 {
                                4 - available
                            } else {
                                bytes.len() - available
                            };
                            assert_eq!(missing, expected, "{available}");
                        }
                        other => panic!("{available}: {other:?}"),
                    }
                }
            }
        }
    }

    #[test]
    fn short_output_buffers_are_refused_without_writing() {
        let r = request(4, 0, 8, 4);
        let hashes = hashes_for(&r);
        let hashes_message = Hashes::new(r, &hashes).unwrap();
        for message in [
            Message::HashRequest(r),
            Message::HashReject(r),
            Message::Hashes(hashes_message.as_borrowed()),
        ] {
            let full = serialize(&message).len();
            for available in 0..full {
                let mut out = vec![0xa5; available];
                assert!(matches!(
                    message.serialize(&mut out, &Default::default),
                    Err(SerializeError::NoSpaceInBuffer)
                ));
                assert!(out.iter().all(|b| *b == 0xa5));
            }
        }
    }

    #[test]
    fn a_hashes_message_does_not_swallow_the_next_frame() {
        let r = request(4, 0, 2, 1);
        let hashes = hashes_for(&r);
        let mut stream = wire(22, &r, &hashes);
        let first_len = stream.len();
        stream.extend_from_slice(&[0, 0, 0, 0]);
        for split in 0..=stream.len() {
            let (decoded, consumed) =
                Message::deserialize(&stream[..split], &stream[split..]).unwrap();
            assert_eq!(consumed, first_len);
            assert!(matches!(decoded, Message::Hashes(_)));
        }
    }

    #[test]
    fn constructing_hashes_checks_the_count() {
        let r = request(0, 0, 4, 2);
        assert_eq!(
            Hashes::new(r, &[hash(1); 4]).unwrap_err(),
            HashesError::WrongHashCount {
                expected: 5,
                actual: 4
            }
        );
        assert!(Hashes::new(r, &[hash(1); 5]).is_ok());
        assert!(matches!(
            Hashes::new(request(0, 1, 2, 0), &[]),
            Err(HashesError::InvalidRequest(_))
        ));
    }

    #[test]
    fn clone_to_owned_keeps_the_hashes() {
        let r = request(0, 0, 2, 1);
        let hashes = hashes_for(&r);
        let bytes = wire(22, &r, &hashes);
        let (decoded, _) = Message::deserialize(&bytes[..30], &bytes[30..]).unwrap();
        let Message::Hashes(borrowed) = decoded else {
            panic!("not hashes");
        };
        let owned = borrowed.clone_to_owned(None);
        assert_eq!(owned.request, r);
        assert_eq!(owned.hashes(), hashes);
    }
}
