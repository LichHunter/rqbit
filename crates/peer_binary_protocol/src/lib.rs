#![allow(clippy::needless_return)]

// BitTorrent peer protocol implementation: parsing, serialization etc.
//
// Can be used outside of librqbit.

mod double_buf;
pub mod extended;
#[cfg(any(feature = "sha1-crypto-hash", feature = "sha1-ring"))]
mod fast;
mod hashes;

use buffers::{ByteBuf, ByteBufOwned};
use byteorder::{BE, ByteOrder};
use bytes::Bytes;
use clone_to_owned::CloneToOwned;
use extended::PeerExtendedMessageIds;
use librqbit_core::{constants::CHUNK_SIZE, hash_id::Id20, lengths::UploadRange};
use serde_derive::{Deserialize, Serialize};

pub use crate::double_buf::DoubleBufHelper;
#[cfg(any(feature = "sha1-crypto-hash", feature = "sha1-ring"))]
pub use crate::fast::allowed_fast_set;
pub use crate::hashes::{
    HASH_REQUEST_LEN, Hash, HashRequest, HashRequestError, Hashes, HashesError,
    MAX_HASH_REQUEST_LENGTH, MAX_HASHES_PER_MESSAGE, MAX_PROOF_LAYERS,
};

use self::extended::ExtendedMessage;

const INTEGER_LEN: usize = 4;
const MSGID_LEN: usize = 1;
const PREAMBLE_LEN: usize = INTEGER_LEN + MSGID_LEN;
const PIECE_MESSAGE_PREAMBLE_LEN: usize = PREAMBLE_LEN + INTEGER_LEN * 2;
pub const PIECE_MESSAGE_DEFAULT_LEN: usize = PIECE_MESSAGE_PREAMBLE_LEN + CHUNK_SIZE as usize;

// extended message ut_metadata request is the largest known message, apart from the BEP 52
// `hashes` message, which carries up to 512 hashes of the base layer and the uncles.
const MAX_MSG_LEN_LEN_JUST_IN_CASE_EXTRA: usize = 64;
const MAX_EXTENDED_MSG_LEN: usize = PREAMBLE_LEN
    + 1
    + b"d8:msg_typei1e5:piecei42e10:total_sizei16384ee".len()
    + CHUNK_SIZE as usize
    + MAX_MSG_LEN_LEN_JUST_IN_CASE_EXTRA;
const MAX_HASHES_MSG_LEN: usize = PREAMBLE_LEN + HASH_REQUEST_LEN + 32 * MAX_HASHES_PER_MESSAGE;
pub const MAX_MSG_LEN: usize = if MAX_EXTENDED_MSG_LEN > MAX_HASHES_MSG_LEN {
    MAX_EXTENDED_MSG_LEN
} else {
    MAX_HASHES_MSG_LEN
};

const PSTR_BT1: &str = "BitTorrent protocol";

type MsgId = u8;

const MSGID_CHOKE: MsgId = 0;
const MSGID_UNCHOKE: MsgId = 1;
const MSGID_INTERESTED: MsgId = 2;
const MSGID_NOT_INTERESTED: MsgId = 3;
const MSGID_HAVE: MsgId = 4;
const MSGID_BITFIELD: MsgId = 5;
const MSGID_REQUEST: MsgId = 6;
const MSGID_PIECE: MsgId = 7;
const MSGID_CANCEL: MsgId = 8;
const MSGID_PORT: MsgId = 9;
const MSGID_SUGGEST_PIECE: MsgId = 13;
const MSGID_HAVE_ALL: MsgId = 14;
const MSGID_HAVE_NONE: MsgId = 15;
const MSGID_REJECT_REQUEST: MsgId = 16;
const MSGID_ALLOWED_FAST: MsgId = 17;
const MSGID_EXTENDED: MsgId = 20;
const MSGID_HASH_REQUEST: MsgId = 21;
const MSGID_HASHES: MsgId = 22;
const MSGID_HASH_REJECT: MsgId = 23;

pub const EXTENDED_UT_METADATA_KEY: &[u8] = b"ut_metadata";
pub const MY_EXTENDED_UT_METADATA: u8 = 3;

pub const EXTENDED_UT_PEX_KEY: &[u8] = b"ut_pex";
pub const MY_EXTENDED_UT_PEX: u8 = 1;

#[derive(Clone, Copy)]
pub struct MsgIdDebug(MsgId);
impl MsgIdDebug {
    const fn name(&self) -> Option<&'static str> {
        let n = match self.0 {
            MSGID_CHOKE => "choke",
            MSGID_UNCHOKE => "unchoke",
            MSGID_INTERESTED => "interested",
            MSGID_NOT_INTERESTED => "not_interested",
            MSGID_HAVE => "have",
            MSGID_BITFIELD => "bitfield",
            MSGID_REQUEST => "request",
            MSGID_PIECE => "piece",
            MSGID_CANCEL => "cancel",
            MSGID_PORT => "port",
            MSGID_SUGGEST_PIECE => "suggest_piece",
            MSGID_HAVE_ALL => "have_all",
            MSGID_HAVE_NONE => "have_none",
            MSGID_REJECT_REQUEST => "reject_request",
            MSGID_ALLOWED_FAST => "allowed_fast",
            MSGID_EXTENDED => "extended",
            MSGID_HASH_REQUEST => "hash_request",
            MSGID_HASHES => "hashes",
            MSGID_HASH_REJECT => "hash_reject",
            _ => return None,
        };
        Some(n)
    }
}
impl core::fmt::Debug for MsgIdDebug {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "<unknown msg_id {}>", self.0),
        }
    }
}

#[derive(thiserror::Error, Debug)]
pub enum MessageDeserializeError {
    #[error("not enough data (msgid={1:?}): expected at least {0} more bytes")]
    NotEnoughData(usize, Option<MsgIdDebug>),
    #[error("need a contiguous input to deserialize")]
    NeedContiguous,
    #[error("unsupported message id {0}")]
    UnsupportedMessageId(u8),
    #[error(transparent)]
    Bencode(#[from] bencode::DeserializeError),
    #[error("incorrect message length msg_id={msg_id:?}, expected={expected}, received={received}")]
    IncorrectMsgLen {
        received: u32,
        expected: u32,
        msg_id: MsgIdDebug,
    },
    #[error("ut_metadata:data received {received_len} >= total_size is {total_size}")]
    UtMetadataBufLargerThanTotalSize { total_size: u32, received_len: u32 },
    #[error("ut_metadata:data length must be <= {CHUNK_SIZE} but received {0} bytes")]
    UtMetadataTooLarge(u32),
    #[error("ut_metadata: trailing bytes when decoding")]
    UtMetadataTrailingBytes,
    #[error("ut_metadata: missing total_size")]
    UtMetadataMissingTotalSize,
    #[error("ut_metadata: received piece {received_piece} > total pieces {total_pieces}")]
    UtMetadataPieceOutOfBounds {
        total_pieces: u32,
        received_piece: u32,
    },
    #[error("ut_metadata: expected size {expected_size} != received size {received_size}")]
    UtMetadataSizeMismatch {
        expected_size: u32,
        received_size: u32,
    },
    #[error("invalid hashes message: {0}")]
    InvalidHashes(#[from] HashRequestError),
    #[error("pstr doesn't match {PSTR_BT1:?}")]
    HandshakePstrWrongContent,
    #[error("pstr should be 19 bytes long but got {0}")]
    HandshakePstrWrongLength(u8),
}

pub fn serialize_piece_preamble(chunk: &UploadRange, mut buf: &mut [u8]) -> usize {
    let len_prefix = MSGID_LEN as u32 + INTEGER_LEN as u32 * 2 + chunk.size;
    BE::write_u32(&mut buf[0..4], len_prefix);
    buf[4] = MSGID_PIECE;

    buf = &mut buf[5..];
    BE::write_u32(&mut buf[0..4], chunk.piece_index.get());
    BE::write_u32(&mut buf[4..8], chunk.offset);

    PIECE_MESSAGE_PREAMBLE_LEN
}

pub struct Piece<B> {
    pub index: u32,
    pub begin: u32,
    block_0: B,
    block_1: B,
}

impl<B: AsRef<[u8]>> std::fmt::Debug for Piece<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Piece")
            .field("index", &self.index)
            .field("begin", &self.begin)
            .field("len", &self.len())
            .field("len_0", &self.block_0.as_ref().len())
            .field("len_1", &self.block_1.as_ref().len())
            .finish_non_exhaustive()
    }
}

impl CloneToOwned for Piece<ByteBuf<'_>> {
    type Target = Piece<ByteBufOwned>;

    fn clone_to_owned(&self, within_buffer: Option<&Bytes>) -> Self::Target {
        Piece {
            index: self.index,
            begin: self.begin,
            block_0: self.block_0.clone_to_owned(within_buffer),
            block_1: self.block_1.clone_to_owned(within_buffer),
        }
    }
}

impl<B: AsRef<[u8]>> Piece<B> {
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.block_0.as_ref().len() + self.block_1.as_ref().len()
    }

    pub fn serialize_unchecked_len(&self, mut buf: &mut [u8]) -> usize {
        buf[0..4].copy_from_slice(&self.index.to_be_bytes());
        buf[4..8].copy_from_slice(&self.begin.to_be_bytes());
        buf = &mut buf[8..];

        let b0 = self.block_0.as_ref();
        let b1 = self.block_1.as_ref();

        buf[..b0.len()].copy_from_slice(b0);
        buf = &mut buf[b0.len()..];
        buf[..b1.len()].copy_from_slice(b1);
        8 + b0.len() + b1.len()
    }
}

impl Piece<ByteBufOwned> {
    pub fn as_borrowed(&self) -> Piece<ByteBuf<'_>> {
        Piece {
            index: self.index,
            begin: self.begin,
            block_0: self.block_0.as_ref().into(),
            block_1: self.block_1.as_ref().into(),
        }
    }
}

impl<'a> Piece<ByteBuf<'a>> {
    pub fn data(&self) -> (&'a [u8], &'a [u8]) {
        (self.block_0.0, self.block_1.0)
    }

    pub fn from_data(index: u32, begin: u32, block: &'a [u8]) -> Self {
        Piece {
            index,
            begin,
            block_0: ByteBuf(block),
            block_1: ByteBuf(&[]),
        }
    }
}

#[derive(Debug)]
pub enum Message<'a> {
    Request(Request),
    Cancel(Request),
    Bitfield(ByteBuf<'a>),
    KeepAlive,
    Have(u32),
    Port(u16),
    Choke,
    Unchoke,
    Interested,
    NotInterested,
    Piece(Piece<ByteBuf<'a>>),
    Extended(ExtendedMessage<ByteBuf<'a>>),
    SuggestPiece(u32),
    HaveAll,
    HaveNone,
    RejectRequest(Request),
    AllowedFast(u32),
    /// BEP 52: ask for a slice of a file's merkle tree.
    HashRequest(HashRequest),
    /// BEP 52: the answer to a hash request.
    Hashes(Hashes<ByteBuf<'a>>),
    /// BEP 52: the peer will not answer a hash request.
    HashReject(HashRequest),
}

#[derive(thiserror::Error, Debug)]
pub enum SerializeError {
    #[error("not enough space in buffer")]
    NoSpaceInBuffer,
    #[error(transparent)]
    Bencode(#[from] bencode::SerializeError),
    #[error("need peer's handshake to serialize ut_metadata, or peer does't support ut_metadata")]
    NeedUtMetadata,
    #[error("need peer's handshake to serialize ut_pex, or peer does't support ut_pex")]
    NeedPex,
    #[error("need peer's handshake to serialize lt_donthave, or peer doesn't support lt_donthave")]
    NeedLtDontHave,
    #[error(
        "need peer's handshake to serialize ut_holepunch, or peer doesn't support ut_holepunch"
    )]
    NeedUtHolepunch,
    #[error("cannot serialize an unrecognized ut_holepunch message")]
    InvalidHolepunch,
    #[error("cannot serialize a ut_metadata message of an unrecognized type")]
    UtMetadataUnknown,
}

impl From<std::io::Error> for SerializeError {
    fn from(_: std::io::Error) -> Self {
        Self::NoSpaceInBuffer
    }
}

fn check_len(out: &[u8], len: usize) -> Result<(), SerializeError> {
    if out.len() < len {
        return Err(SerializeError::NoSpaceInBuffer);
    }
    Ok(())
}

/// `out` must be at least [`PREAMBLE_LEN`] long.
fn write_preamble(out: &mut [u8], payload_len: u32, msg_id: MsgId) {
    out[0..4].copy_from_slice(&((payload_len + 1u32).to_be_bytes()));
    out[4] = msg_id;
}

/// A message that is only its preamble.
fn serialize_no_payload(out: &mut [u8], msg_id: MsgId) -> Result<usize, SerializeError> {
    check_len(out, PREAMBLE_LEN)?;
    write_preamble(out, 0, msg_id);
    Ok(PREAMBLE_LEN)
}

/// A message that is a preamble and one `u32`.
fn serialize_u32(out: &mut [u8], msg_id: MsgId, value: u32) -> Result<usize, SerializeError> {
    check_len(out, PREAMBLE_LEN + INTEGER_LEN)?;
    write_preamble(out, INTEGER_LEN as u32, msg_id);
    out[PREAMBLE_LEN..PREAMBLE_LEN + INTEGER_LEN].copy_from_slice(&value.to_be_bytes());
    Ok(PREAMBLE_LEN + INTEGER_LEN)
}

fn serialize_request(
    out: &mut [u8],
    msg_id: MsgId,
    request: &Request,
) -> Result<usize, SerializeError> {
    const TOTAL_LEN: usize = PREAMBLE_LEN + INTEGER_LEN * 3;
    check_len(out, TOTAL_LEN)?;
    write_preamble(out, (INTEGER_LEN * 3) as u32, msg_id);
    request.serialize_unchecked_len(&mut out[PREAMBLE_LEN..]);
    Ok(TOTAL_LEN)
}

fn serialize_hash_request(
    out: &mut [u8],
    msg_id: MsgId,
    request: &HashRequest,
) -> Result<usize, SerializeError> {
    const TOTAL_LEN: usize = PREAMBLE_LEN + HASH_REQUEST_LEN;
    check_len(out, TOTAL_LEN)?;
    write_preamble(out, HASH_REQUEST_LEN as u32, msg_id);
    request.serialize_unchecked_len(&mut out[PREAMBLE_LEN..]);
    Ok(TOTAL_LEN)
}

impl Message<'_> {
    pub fn serialize(
        &self,
        out: &mut [u8],
        peer_extended_messages: &dyn Fn() -> PeerExtendedMessageIds,
    ) -> Result<usize, SerializeError> {
        match self {
            Message::Request(request) => serialize_request(out, MSGID_REQUEST, request),
            Message::Cancel(request) => serialize_request(out, MSGID_CANCEL, request),
            Message::RejectRequest(request) => {
                serialize_request(out, MSGID_REJECT_REQUEST, request)
            }
            Message::Bitfield(b) => {
                let block_len = b.as_ref().len();
                let total_len: usize = PREAMBLE_LEN + block_len;
                check_len(out, total_len)?;
                write_preamble(out, block_len as u32, MSGID_BITFIELD);
                out[PREAMBLE_LEN..PREAMBLE_LEN + block_len].copy_from_slice(b.as_ref());
                Ok(total_len)
            }
            Message::Choke => serialize_no_payload(out, MSGID_CHOKE),
            Message::Unchoke => serialize_no_payload(out, MSGID_UNCHOKE),
            Message::Interested => serialize_no_payload(out, MSGID_INTERESTED),
            Message::NotInterested => serialize_no_payload(out, MSGID_NOT_INTERESTED),
            Message::HaveAll => serialize_no_payload(out, MSGID_HAVE_ALL),
            Message::HaveNone => serialize_no_payload(out, MSGID_HAVE_NONE),
            Message::Piece(p) => {
                let block_len = p.len();
                let payload_len = INTEGER_LEN * 2 + block_len;
                let total_len = PREAMBLE_LEN + payload_len;
                check_len(out, total_len)?;
                write_preamble(out, payload_len as u32, MSGID_PIECE);
                p.serialize_unchecked_len(&mut out[PREAMBLE_LEN..]);
                Ok(total_len)
            }
            Message::KeepAlive => {
                check_len(out, 4)?;
                out[0..4].copy_from_slice(&0u32.to_be_bytes());
                Ok(4)
            }
            Message::Have(v) => serialize_u32(out, MSGID_HAVE, *v),
            Message::Port(port) => {
                check_len(out, PREAMBLE_LEN + 2)?;
                write_preamble(out, 2, MSGID_PORT);
                out[PREAMBLE_LEN..PREAMBLE_LEN + 2].copy_from_slice(&port.to_be_bytes());
                Ok(PREAMBLE_LEN + 2)
            }
            Message::SuggestPiece(index) => serialize_u32(out, MSGID_SUGGEST_PIECE, *index),
            Message::AllowedFast(index) => serialize_u32(out, MSGID_ALLOWED_FAST, *index),
            Message::Extended(e) => {
                check_len(out, PREAMBLE_LEN + 2)?;
                let msg_len = e.serialize(&mut out[PREAMBLE_LEN..], peer_extended_messages)?;
                write_preamble(out, msg_len as u32, MSGID_EXTENDED);
                Ok(PREAMBLE_LEN + msg_len)
            }
            Message::HashRequest(request) => {
                serialize_hash_request(out, MSGID_HASH_REQUEST, request)
            }
            Message::HashReject(request) => serialize_hash_request(out, MSGID_HASH_REJECT, request),
            Message::Hashes(hashes) => {
                let payload_len = HASH_REQUEST_LEN + hashes.hash_count() * 32;
                let total_len = PREAMBLE_LEN + payload_len;
                check_len(out, total_len)?;
                write_preamble(out, payload_len as u32, MSGID_HASHES);
                hashes.serialize_unchecked_len(&mut out[PREAMBLE_LEN..]);
                Ok(total_len)
            }
        }
    }
}

/// What `Message::deserialize` knows about the message being read, to check its length.
#[derive(Clone, Copy)]
struct MsgLenCheck {
    msg_len: usize,
    msg_id: MsgId,
}

impl MsgLenCheck {
    fn incorrect(self, expected: usize) -> MessageDeserializeError {
        MessageDeserializeError::IncorrectMsgLen {
            received: self.msg_len as u32,
            expected: expected as u32,
            msg_id: MsgIdDebug(self.msg_id),
        }
    }

    fn exact(self, expected: usize) -> Result<(), MessageDeserializeError> {
        if self.msg_len != expected {
            return Err(self.incorrect(expected));
        }
        Ok(())
    }

    fn at_least(self, min: usize) -> Result<(), MessageDeserializeError> {
        if self.msg_len < min {
            return Err(self.incorrect(min));
        }
        Ok(())
    }
}

fn deserialize_request(
    buf: &mut DoubleBufHelper<'_>,
    msg_id: MsgId,
) -> Result<Message<'static>, MessageDeserializeError> {
    const I32: usize = 4;
    const I32_3: usize = I32 * 3;
    let req = buf.consume::<I32_3>().unwrap();
    let request = Request {
        index: BE::read_u32(&req[0..I32]),
        begin: BE::read_u32(&req[I32..I32 * 2]),
        length: BE::read_u32(&req[I32 * 2..I32 * 3]),
    };
    Ok(match msg_id {
        MSGID_REQUEST => Message::Request(request),
        MSGID_REJECT_REQUEST => Message::RejectRequest(request),
        _ => Message::Cancel(request),
    })
}

fn deserialize_piece<'a>(
    buf: &mut DoubleBufHelper<'a>,
    check: MsgLenCheck,
) -> Result<Message<'a>, MessageDeserializeError> {
    const MIN_PAYLOAD: usize = 1;
    const MIN_LENGTH: usize = INTEGER_LEN * 2 + MIN_PAYLOAD;
    check.at_least(MIN_LENGTH)?;

    let index = buf.read_u32_be().unwrap();
    let begin = buf.read_u32_be().unwrap();

    let block_len = check.msg_len - INTEGER_LEN * 2;
    let (block_0, block_1) = buf.consume_variable(block_len).unwrap();

    Ok(Message::Piece(Piece {
        index,
        begin,
        block_0: block_0.into(),
        block_1: block_1.into(),
    }))
}

fn deserialize_hashes<'a>(
    buf: &mut DoubleBufHelper<'a>,
    check: MsgLenCheck,
) -> Result<Message<'a>, MessageDeserializeError> {
    check.at_least(HASH_REQUEST_LEN)?;
    let request = HashRequest::from_bytes(&buf.consume::<HASH_REQUEST_LEN>().unwrap());
    request.validate()?;
    check.exact(HASH_REQUEST_LEN + request.hash_count() * 32)?;
    let (data_0, data_1) = buf.consume_variable(request.hash_count() * 32).unwrap();
    Ok(Message::Hashes(Hashes::from_parts(request, data_0, data_1)))
}

impl Message<'_> {
    pub fn deserialize<'a>(
        buf: &'a [u8],
        buf2: &'a [u8],
    ) -> Result<(Message<'a>, usize), MessageDeserializeError> {
        let mut buf = DoubleBufHelper::new(buf, buf2);
        let len_prefix = buf
            .read_u32_be()
            .map_err(|rem| MessageDeserializeError::NotEnoughData(rem, None))?;
        let total_len = len_prefix as usize + 4;
        if len_prefix == 0 {
            return Ok((Message::KeepAlive, total_len));
        }

        let msg_id = buf.read_u8().ok_or(MessageDeserializeError::NotEnoughData(
            len_prefix as usize,
            None,
        ))?;

        let msg_len = len_prefix as usize - 1;
        if buf.len() < msg_len {
            return Err(MessageDeserializeError::NotEnoughData(
                msg_len - buf.len(),
                Some(MsgIdDebug(msg_id)),
            ));
        }

        let check = MsgLenCheck { msg_len, msg_id };

        let message = match msg_id {
            MSGID_CHOKE => {
                check.exact(0)?;
                Message::Choke
            }
            MSGID_UNCHOKE => {
                check.exact(0)?;
                Message::Unchoke
            }
            MSGID_INTERESTED => {
                check.exact(0)?;
                Message::Interested
            }
            MSGID_NOT_INTERESTED => {
                check.exact(0)?;
                Message::NotInterested
            }
            MSGID_HAVE => {
                check.exact(4)?;
                Message::Have(buf.read_u32_be().unwrap())
            }
            MSGID_PORT => {
                check.exact(2)?;
                Message::Port(u16::from_be_bytes(buf.consume::<2>().unwrap()))
            }
            MSGID_SUGGEST_PIECE | MSGID_ALLOWED_FAST => {
                check.exact(4)?;
                let index = buf.read_u32_be().unwrap();
                if msg_id == MSGID_SUGGEST_PIECE {
                    Message::SuggestPiece(index)
                } else {
                    Message::AllowedFast(index)
                }
            }
            MSGID_HAVE_ALL => {
                check.exact(0)?;
                Message::HaveAll
            }
            MSGID_HAVE_NONE => {
                check.exact(0)?;
                Message::HaveNone
            }
            MSGID_BITFIELD => {
                check.at_least(1)?;
                // In practice, as bitfield is always (almost) the first message, it should be contiguous.
                let data = buf
                    .get_contiguous(msg_len)
                    .ok_or(MessageDeserializeError::NeedContiguous)?;
                Message::Bitfield(ByteBuf::from(data))
            }
            MSGID_REQUEST | MSGID_CANCEL | MSGID_REJECT_REQUEST => {
                check.exact(12)?;
                deserialize_request(&mut buf, msg_id)?
            }
            MSGID_PIECE => deserialize_piece(&mut buf, check)?,
            MSGID_EXTENDED => {
                return Ok((
                    Message::Extended(ExtendedMessage::deserialize(buf.with_max_len(msg_len))?),
                    PREAMBLE_LEN + msg_len,
                ));
            }
            MSGID_HASH_REQUEST | MSGID_HASH_REJECT => {
                check.exact(HASH_REQUEST_LEN)?;
                let request = HashRequest::from_bytes(&buf.consume::<HASH_REQUEST_LEN>().unwrap());
                if msg_id == MSGID_HASH_REQUEST {
                    Message::HashRequest(request)
                } else {
                    Message::HashReject(request)
                }
            }
            MSGID_HASHES => deserialize_hashes(&mut buf, check)?,
            msg_id => return Err(MessageDeserializeError::UnsupportedMessageId(msg_id)),
        };
        Ok((message, total_len))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Handshake {
    pub reserved: u64,
    pub info_hash: Id20,
    pub peer_id: Id20,
}

impl Handshake {
    pub fn new(info_hash: Id20, peer_id: Id20) -> Handshake {
        debug_assert_eq!(PSTR_BT1.len(), 19);

        let mut reserved: u64 = 0;
        // supports extended messaging
        reserved |= 1 << 20;

        Handshake {
            reserved,
            info_hash,
            peer_id,
        }
    }

    /// Whether `b`, the first bytes of a stream (any number of them, even none), can still be
    /// the start of a handshake: the length byte and as much of the protocol string as there is
    /// are right. It says no at the first byte that is wrong, so that a stream that is not a
    /// handshake (an encrypted one, say) is known to be one before 68 bytes have come.
    pub fn check_prefix(b: &[u8]) -> Result<(), MessageDeserializeError> {
        if let Some(&length) = b.first()
            && length as usize != PSTR_BT1.len()
        {
            return Err(MessageDeserializeError::HandshakePstrWrongLength(length));
        }
        let known = b.get(1..).unwrap_or_default();
        let known = &known[..known.len().min(PSTR_BT1.len())];
        if known != &PSTR_BT1.as_bytes()[..known.len()] {
            return Err(MessageDeserializeError::HandshakePstrWrongContent);
        }
        Ok(())
    }

    pub fn deserialize(b: &[u8]) -> Result<(Handshake, usize), MessageDeserializeError> {
        const LEN: usize = 1 + PSTR_BT1.len() + 8 + 20 + 20;
        if b.len() < LEN {
            return Err(MessageDeserializeError::NotEnoughData(LEN - b.len(), None));
        }
        if b[0] as usize != PSTR_BT1.len() {
            return Err(MessageDeserializeError::HandshakePstrWrongLength(b[0]));
        }
        if &b[1..20] != PSTR_BT1.as_bytes() {
            return Err(MessageDeserializeError::HandshakePstrWrongContent);
        }

        let h = Handshake {
            reserved: BE::read_u64(&b[20..28]),
            info_hash: Id20::new(b[28..48].try_into().unwrap()),
            peer_id: Id20::new(b[48..68].try_into().unwrap()),
        };
        Ok((h, LEN))
    }

    pub fn supports_extended(&self) -> bool {
        self.reserved.to_be_bytes()[5] & 0x10 > 0
    }

    pub fn supports_fast(&self) -> bool {
        return self.reserved & 0x04 != 0;
    }

    pub fn supports_dht(&self) -> bool {
        return self.reserved & 0x01 != 0;
    }

    /// BEP 52: the peer sets the 4th most significant bit of the last reserved byte (`0x10` of
    /// `reserved[7]`) if it speaks v2, and so understands the hash messages.
    pub fn supports_v2(&self) -> bool {
        return self.reserved & 0x10 != 0;
    }

    /// BEP 52: set or clear the v2 bit. An initiator of a hybrid torrent sets it on a handshake
    /// with the v1 info hash, to offer an upgrade to the v2 hash.
    #[must_use]
    pub fn with_v2(mut self, enabled: bool) -> Self {
        if enabled {
            self.reserved |= 0x10;
        } else {
            self.reserved &= !0x10;
        }
        return self;
    }

    #[must_use]
    pub fn with_dht(mut self, enabled: bool) -> Self {
        if enabled {
            self.reserved |= 0x01;
        } else {
            self.reserved &= !0x01;
        }
        return self;
    }

    #[must_use]
    pub fn with_fast(mut self, enabled: bool) -> Self {
        if enabled {
            self.reserved |= 0x04;
        } else {
            self.reserved &= !0x04;
        }
        return self;
    }

    #[must_use]
    pub fn serialize_unchecked_len(&self, buf: &mut [u8]) -> usize {
        debug_assert_eq!(PSTR_BT1.len(), 19);
        buf[0] = 19;
        buf[1..20].copy_from_slice(PSTR_BT1.as_bytes());
        buf[20..28].copy_from_slice(&self.reserved.to_be_bytes());
        buf[28..48].copy_from_slice(&self.info_hash.0);
        buf[48..68].copy_from_slice(&self.peer_id.0);
        68
    }
}

#[cfg(test)]
mod handshake_prefix_tests {
    use super::*;

    fn handshake_bytes() -> [u8; 68] {
        let mut bytes = [0; 68];
        let handshake = Handshake::new(Id20::new([1; 20]), Id20::new([2; 20]));
        assert_eq!(handshake.serialize_unchecked_len(&mut bytes), 68);
        bytes
    }

    /// Every prefix of a real handshake, from nothing to all of it, can still be one.
    #[test]
    fn every_prefix_of_a_handshake_is_a_possible_handshake() {
        let bytes = handshake_bytes();
        for len in 0..=bytes.len() {
            assert!(
                Handshake::check_prefix(&bytes[..len]).is_ok(),
                "a prefix of {len} bytes was refused"
            );
        }
    }

    /// A wrong first byte, or a wrong byte of the protocol string, is known at once, however
    /// few bytes there are.
    #[test]
    fn a_wrong_start_is_known_from_the_first_wrong_byte() {
        assert!(matches!(
            Handshake::check_prefix(&[0x12]),
            Err(MessageDeserializeError::HandshakePstrWrongLength(0x12))
        ));
        assert!(matches!(
            Handshake::check_prefix(&[0]),
            Err(MessageDeserializeError::HandshakePstrWrongLength(0))
        ));
        let mut bytes = handshake_bytes();
        for index in 1..20 {
            let mut changed = bytes;
            changed[index] ^= 0x01;
            assert!(
                matches!(
                    Handshake::check_prefix(&changed[..=index]),
                    Err(MessageDeserializeError::HandshakePstrWrongContent)
                ),
                "a wrong byte at {index} was not noticed"
            );
            // The bytes before it are fine.
            assert!(Handshake::check_prefix(&changed[..index]).is_ok());
        }
        // What follows the protocol string is not looked at: it is any reserved bits, info
        // hash and peer id.
        bytes[20..].fill(0xff);
        assert!(Handshake::check_prefix(&bytes).is_ok());
    }

    /// An MSE key exchange starts with 96 bytes of a Diffie-Hellman key: the first byte is
    /// not 19 in all but about 1 in 256 of them, and a key that starts with 19 goes on with
    /// bytes that are not the protocol string.
    #[test]
    fn the_start_of_an_mse_key_is_not_a_handshake() {
        let mut key = [0xA5u8; 96];
        assert!(Handshake::check_prefix(&key).is_err());
        key[0] = 19;
        assert!(Handshake::check_prefix(&key).is_err());
    }
}

#[cfg(test)]
mod dht_wire_tests {
    use super::*;

    const PORT_6881_FRAME: &[u8; 7] = &[0, 0, 0, 3, 9, 0x1a, 0xe1];

    #[test]
    fn dht_handshake_is_opt_in_and_uses_reserved_byte_seven_bit_zero() {
        let legacy_handshake = || Handshake::new(Id20::new([0x11; 20]), Id20::new([0x22; 20]));
        let legacy = legacy_handshake();
        assert!(!legacy.supports_dht());
        assert!(legacy.supports_extended());
        assert!(!legacy.supports_fast());
        assert_eq!(legacy_handshake().with_dht(false), legacy);
        let mut legacy_bytes = [0; 68];
        assert_eq!(legacy.serialize_unchecked_len(&mut legacy_bytes), 68);
        assert_eq!(&legacy_bytes[20..28], &[0, 0, 0, 0, 0, 0x10, 0, 0]);
        let enabled = legacy_handshake().with_dht(true);
        assert!(enabled.supports_dht());
        assert!(enabled.supports_extended());
        assert!(!enabled.supports_fast());
        let mut enabled_bytes = [0; 68];
        assert_eq!(enabled.serialize_unchecked_len(&mut enabled_bytes), 68);
        let mut expected = legacy_bytes;
        expected[27] |= 1;
        assert_eq!(enabled_bytes, expected);
        let (decoded, consumed) = Handshake::deserialize(&enabled_bytes).unwrap();
        assert_eq!(consumed, 68);
        assert_eq!(decoded, enabled);
        assert_eq!(decoded.with_dht(false), legacy);
    }

    #[test]
    fn dht_handshake_preserves_fast_and_all_unrelated_reserved_bits() {
        for reserved in [0, 1 << 20, 0x04, u64::MAX, 0x0123456789abcdef] {
            let handshake = || Handshake {
                reserved,
                info_hash: Id20::new([0; 20]),
                peer_id: Id20::new([1; 20]),
            };
            assert_eq!(handshake().with_dht(true).reserved, reserved | 1);
            assert_eq!(handshake().with_dht(false).reserved, reserved & !1);
            assert_eq!(
                handshake().with_dht(true).supports_fast(),
                handshake().supports_fast()
            );
            assert_eq!(
                handshake().with_dht(false).supports_extended(),
                handshake().supports_extended()
            );
            assert_eq!(
                handshake().with_dht(true).with_fast(true),
                handshake().with_fast(true).with_dht(true)
            );
        }
    }

    #[test]
    fn port_codec_exact_bytes_and_every_two_buffer_split() {
        for port in [0, 1, 6881, u16::MAX] {
            let mut frame = [0xa5; 9];
            let length = Message::Port(port)
                .serialize(&mut frame, &Default::default)
                .unwrap();
            assert_eq!(length, 7);
            let [high, low] = port.to_be_bytes();
            assert_eq!(&frame[..length], &[0, 0, 0, 3, 9, high, low]);
            assert_eq!(&frame[length..], &[0xa5; 2]);
            for split in 0..=length {
                let (decoded, consumed) =
                    Message::deserialize(&frame[..split], &frame[split..length]).unwrap();
                assert!(matches!(decoded, Message::Port(actual) if actual == port));
                assert_eq!(consumed, length);
            }
        }
        assert_eq!(format!("{:?}", MsgIdDebug(MSGID_PORT)), "port");
    }

    #[test]
    fn port_codec_rejects_every_wrong_payload_length() {
        for payload_length in 0..=8 {
            if payload_length == 2 {
                continue;
            }
            let mut frame = ((payload_length + 1) as u32).to_be_bytes().to_vec();
            frame.push(MSGID_PORT);
            frame.resize(5 + payload_length, 0);
            for split in 0..=frame.len() {
                assert!(matches!(
                    Message::deserialize(&frame[..split], &frame[split..]),
                    Err(MessageDeserializeError::IncorrectMsgLen {
                        received,
                        expected: 2,
                        msg_id: MsgIdDebug(MSGID_PORT),
                    }) if received as usize == payload_length
                ));
            }
        }
    }

    #[test]
    fn port_codec_rejects_short_writes_and_reports_partial_frames() {
        for length in 0..7 {
            let mut output = vec![0xa5; length];
            assert!(matches!(
                Message::Port(6881).serialize(&mut output, &Default::default),
                Err(SerializeError::NoSpaceInBuffer)
            ));
            assert_eq!(output, vec![0xa5; length]);
            for split in 0..=length {
                assert!(matches!(
                    Message::deserialize(
                        &PORT_6881_FRAME[..split],
                        &PORT_6881_FRAME[split..length]
                    ),
                    Err(MessageDeserializeError::NotEnoughData(..))
                ));
            }
        }
    }

    #[test]
    fn port_codec_consumes_only_its_own_frame() {
        let mut stream = PORT_6881_FRAME.to_vec();
        stream.extend_from_slice(&[0; 4]);
        for split in 0..=stream.len() {
            let (decoded, consumed) =
                Message::deserialize(&stream[..split], &stream[split..]).unwrap();
            assert!(matches!(decoded, Message::Port(6881)));
            assert_eq!(consumed, PORT_6881_FRAME.len());
            let (following, consumed) = Message::deserialize(&stream[consumed..], &[]).unwrap();
            assert!(matches!(following, Message::KeepAlive));
            assert_eq!(consumed, 4);
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy)]
pub struct Request {
    pub index: u32,
    pub begin: u32,
    pub length: u32,
}

impl Request {
    pub fn new(index: u32, begin: u32, length: u32) -> Self {
        Self {
            index,
            begin,
            length,
        }
    }

    pub fn serialize_unchecked_len(&self, buf: &mut [u8]) -> usize {
        buf[0..4].copy_from_slice(&self.index.to_be_bytes());
        buf[4..8].copy_from_slice(&self.begin.to_be_bytes());
        buf[8..12].copy_from_slice(&self.length.to_be_bytes());
        12
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context;

    use crate::extended::handshake::ExtendedHandshake;

    const EXTENDED: &[u8] = include_bytes!("../../librqbit/resources/test/extended-handshake.bin");

    use super::*;

    fn fast_message_cases() -> [(Message<'static>, &'static [u8], &'static str); 5] {
        return [
            (
                Message::SuggestPiece(0x12345678),
                &[0, 0, 0, 5, 13, 0x12, 0x34, 0x56, 0x78],
                "suggest_piece",
            ),
            (Message::HaveAll, &[0, 0, 0, 1, 14], "have_all"),
            (Message::HaveNone, &[0, 0, 0, 1, 15], "have_none"),
            (
                Message::RejectRequest(Request::new(0x12345678, 0x23456789, 0x3456789a)),
                &[
                    0, 0, 0, 13, 16, 0x12, 0x34, 0x56, 0x78, 0x23, 0x45, 0x67, 0x89, 0x34, 0x56,
                    0x78, 0x9a,
                ],
                "reject_request",
            ),
            (
                Message::AllowedFast(u32::MAX),
                &[0, 0, 0, 5, 17, 0xff, 0xff, 0xff, 0xff],
                "allowed_fast",
            ),
        ];
    }

    fn assert_fast_message(actual: &Message<'_>, expected: &Message<'_>) {
        match (actual, expected) {
            (Message::SuggestPiece(actual), Message::SuggestPiece(expected))
            | (Message::AllowedFast(actual), Message::AllowedFast(expected)) => {
                assert_eq!(actual, expected);
            }
            (Message::HaveAll, Message::HaveAll) | (Message::HaveNone, Message::HaveNone) => {}
            (Message::RejectRequest(actual), Message::RejectRequest(expected)) => {
                assert_eq!(actual.index, expected.index);
                assert_eq!(actual.begin, expected.begin);
                assert_eq!(actual.length, expected.length);
            }
            _ => panic!("expected {expected:?}, received {actual:?}"),
        }
    }

    #[test]
    fn test_fast_handshake_opt_in_and_roundtrip() {
        let info_hash = Id20::new([0xaa; 20]);
        let peer_id = Id20::new([0xbb; 20]);
        let legacy = Handshake::new(info_hash, peer_id);
        assert_eq!(legacy.reserved, 1 << 20);
        assert!(legacy.supports_extended());
        assert!(!legacy.supports_fast());

        let fast = Handshake::new(info_hash, peer_id).with_fast(true);
        assert!(fast.supports_fast());
        assert!(fast.supports_extended());
        assert_eq!(fast.reserved, legacy.reserved | 0x04);

        let mut wire = [0u8; 68];
        assert_eq!(fast.serialize_unchecked_len(&mut wire), wire.len());
        assert_eq!(&wire[20..28], &[0, 0, 0, 0, 0, 0x10, 0, 0x04]);
        let (decoded, consumed) = Handshake::deserialize(&wire).unwrap();
        assert_eq!(consumed, wire.len());
        assert!(decoded.supports_fast());
        assert_eq!(decoded, fast);
        assert_eq!(decoded.with_fast(false), legacy);
    }

    #[test]
    fn test_v2_bit_is_the_4th_most_significant_bit_of_the_last_reserved_byte() {
        let info_hash = Id20::new([0xaa; 20]);
        let peer_id = Id20::new([0xbb; 20]);
        let ours = Handshake::new(info_hash, peer_id);
        // A new handshake does not offer v2, only `with_v2` does.
        assert!(!ours.supports_v2());
        let mut wire = [0u8; 68];
        assert_eq!(ours.serialize_unchecked_len(&mut wire), 68);
        assert_eq!(wire[27] & 0x10, 0);
        // What a v2 peer sends: the bit set in the last reserved byte.
        wire[27] |= 0x10;
        let (decoded, _) = Handshake::deserialize(&wire).unwrap();
        assert!(decoded.supports_v2());
        assert_eq!(decoded.reserved & 0xff, 0x10);
        assert!(
            decoded.supports_extended(),
            "the extension bit is unrelated"
        );
        // Neighbouring bits of that byte are not it.
        for bit in [0x01u8, 0x04, 0x08, 0x20, 0x40, 0x80] {
            let mut wire = wire;
            wire[27] = bit;
            assert!(
                !Handshake::deserialize(&wire).unwrap().0.supports_v2(),
                "{bit:#x}"
            );
        }
    }

    #[test]
    fn test_with_v2_sets_only_the_v2_bit() {
        for reserved in [0, 1 << 20, u64::MAX, 0x0123456789abcdef] {
            let handshake = Handshake {
                reserved,
                info_hash: Id20::new([0; 20]),
                peer_id: Id20::new([0; 20]),
            };
            let on = handshake.with_v2(true);
            assert!(on.supports_v2());
            assert_eq!(on.reserved, reserved | 0x10);
            let off = on.with_v2(false);
            assert!(!off.supports_v2());
            assert_eq!(off.reserved, reserved & !0x10);
        }
    }

    #[test]
    fn test_fast_handshake_preserves_other_reserved_bits() {
        for reserved in [0, 1 << 20, u64::MAX, 0x0123456789abcdef] {
            let handshake = Handshake {
                reserved,
                info_hash: Id20::new([0; 20]),
                peer_id: Id20::new([0; 20]),
            }
            .with_fast(true);
            assert!(handshake.supports_fast());
            assert_eq!(handshake.reserved, reserved | 0x04);
            let handshake = handshake.with_fast(false);
            assert!(!handshake.supports_fast());
            assert_eq!(handshake.reserved, reserved & !0x04);
        }
    }

    #[test]
    fn test_fast_message_exact_codecs_and_debug() {
        for (message, wire, name) in fast_message_cases() {
            assert_eq!(format!("{:?}", MsgIdDebug(wire[4])), name);
            let mut output = [0xa5; 32];
            let written = message.serialize(&mut output, &Default::default).unwrap();
            assert_eq!(written, wire.len());
            assert_eq!(&output[..written], wire);
            assert!(output[written..].iter().all(|byte| *byte == 0xa5));

            for split_point in 0..=wire.len() {
                let (first, second) = wire.split_at(split_point);
                let (decoded, consumed) = Message::deserialize(first, second).unwrap();
                assert_eq!(consumed, wire.len());
                assert_fast_message(&decoded, &message);
            }
        }
    }

    #[test]
    fn test_fast_message_truncated_frames() {
        for (_, wire, name) in fast_message_cases() {
            for available in 0..wire.len() {
                let truncated = &wire[..available];
                for split_point in 0..=truncated.len() {
                    let (first, second) = truncated.split_at(split_point);
                    let result = Message::deserialize(first, second);
                    let expected_missing = if available < INTEGER_LEN {
                        INTEGER_LEN - available
                    } else {
                        wire.len() - available
                    };
                    match result {
                        Err(MessageDeserializeError::NotEnoughData(missing, msg_id)) => {
                            assert_eq!(missing, expected_missing, "{name}, {available}");
                            if available >= PREAMBLE_LEN {
                                assert_eq!(msg_id.unwrap().0, wire[4]);
                            } else {
                                assert!(msg_id.is_none());
                            }
                        }
                        other => panic!("{name}, {available}, {split_point}: {other:?}"),
                    }
                }
            }
        }
    }

    #[test]
    fn test_fast_message_incorrect_declared_lengths() {
        for (_, wire, name) in fast_message_cases() {
            let expected_payload = wire.len() - PREAMBLE_LEN;
            for declared_len in 1u32..=20 {
                if declared_len as usize == wire.len() - INTEGER_LEN {
                    continue;
                }
                let mut malformed = vec![0; INTEGER_LEN + declared_len as usize];
                malformed[..INTEGER_LEN].copy_from_slice(&declared_len.to_be_bytes());
                malformed[INTEGER_LEN] = wire[4];
                for split_point in 0..=malformed.len() {
                    let (first, second) = malformed.split_at(split_point);
                    match Message::deserialize(first, second) {
                        Err(MessageDeserializeError::IncorrectMsgLen {
                            received,
                            expected,
                            msg_id,
                        }) => {
                            assert_eq!(received, declared_len - 1, "{name}");
                            assert_eq!(expected as usize, expected_payload, "{name}");
                            assert_eq!(msg_id.0, wire[4]);
                        }
                        other => panic!("{name}, {declared_len}, {split_point}: {other:?}"),
                    }
                }
            }
        }
    }

    #[test]
    fn test_fast_message_short_output_buffers() {
        for (message, wire, name) in fast_message_cases() {
            for available in 0..wire.len() {
                let mut output = [0xa5; 32];
                assert!(
                    matches!(
                        message.serialize(&mut output[..available], &Default::default),
                        Err(SerializeError::NoSpaceInBuffer)
                    ),
                    "{name}, {available}"
                );
                assert!(output.iter().all(|byte| *byte == 0xa5));
            }
        }
    }

    #[test]
    fn test_fast_message_preserves_following_frame() {
        for (message, wire, _) in fast_message_cases() {
            let mut stream = wire.to_vec();
            stream.extend_from_slice(&[0, 0, 0, 0]);
            for split_point in 0..=stream.len() {
                let (first, second) = stream.split_at(split_point);
                let (decoded, consumed) = Message::deserialize(first, second).unwrap();
                assert_eq!(consumed, wire.len());
                assert_fast_message(&decoded, &message);
                let (following, consumed) = Message::deserialize(&stream[consumed..], &[]).unwrap();
                assert!(matches!(following, Message::KeepAlive));
                assert_eq!(consumed, INTEGER_LEN);
            }
        }
    }

    #[test]
    fn test_lt_donthave_serialize_error_message() {
        assert_eq!(
            SerializeError::NeedLtDontHave.to_string(),
            "need peer's handshake to serialize lt_donthave, or peer doesn't support lt_donthave"
        );
    }

    #[test]
    fn test_handshake_serialize() {
        let info_hash = Id20::new([
            1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
        ]);
        let peer_id = Id20::new([
            1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
        ]);
        let mut buf = [0u8; 100];
        let se = Handshake::new(info_hash, peer_id);
        let len = se.serialize_unchecked_len(&mut buf);
        assert_eq!(len, 20 + 20 + 8 + 19 + 1);
        assert_eq!(buf[0], 19);
        assert_eq!(&buf[1..20], PSTR_BT1.as_bytes());
        assert_eq!(&buf[28..48], &info_hash.0);
        assert_eq!(&buf[48..68], &peer_id.0);

        let (de, dlen) = Handshake::deserialize(&buf).unwrap();
        assert_eq!(dlen, len);
        assert_eq!(se, de);
    }

    #[test]
    fn test_extended_serialize() {
        let msg = Message::Extended(ExtendedMessage::Handshake(ExtendedHandshake::new()));
        let mut out = [0u8; 100];
        msg.serialize(&mut out, &Default::default).unwrap();
        dbg!(out);
    }

    #[test]
    fn test_deserialize_serialize_extended_non_contiguous() {
        for split_point in 0..EXTENDED.len() {
            let (first, second) = EXTENDED.split_at(split_point);
            let res = Message::deserialize(first, second);
            if split_point > PREAMBLE_LEN + 1 && split_point < EXTENDED.len() {
                assert!(
                    matches!(res, Err(MessageDeserializeError::NeedContiguous)),
                    "expected NeedContiguous: {split_point}"
                )
            } else {
                let (msg, len) = res
                    .inspect_err(|e| panic!("split_point={split_point:?}; error: {e:#}"))
                    .unwrap();
                assert!(matches!(msg, Message::Extended(..)));
                assert_eq!(len, EXTENDED.len());
            }
        }
    }

    #[test]
    fn test_deserialize_piece() {
        const LEN: usize = 100;
        const EXTRA: usize = 100;
        let mut buf = [0u8; LEN + EXTRA];

        #[allow(clippy::needless_range_loop)]
        for id in 0..buf.len() {
            buf[id] = id as u8;
        }

        let block_len = LEN - PREAMBLE_LEN - INTEGER_LEN * 2;
        let len_prefix: u32 = (block_len + INTEGER_LEN * 2 + MSGID_LEN) as u32;
        let index: u32 = 42;
        let begin: u32 = 43;

        buf[0..4].copy_from_slice(&len_prefix.to_be_bytes());
        buf[4] = MSGID_PIECE;
        buf[5..9].copy_from_slice(&index.to_be_bytes());
        buf[9..13].copy_from_slice(&begin.to_be_bytes());

        for split_point in 0..buf.len() {
            dbg!(split_point);
            let (first, second) = buf.split_at(split_point);
            let (msg, len) = Message::deserialize(first, second).unwrap();

            let piece = match &msg {
                Message::Piece(piece) => piece,
                other => panic!("expected piece got {other:?}"),
            };

            assert_eq!(piece.len(), block_len);
            assert_eq!(piece.index, index);
            assert_eq!(piece.begin, begin);
            assert_eq!(len, LEN);

            let mut tmp = [0u8; 100];
            let slen = msg.serialize(&mut tmp, &|| Default::default()).unwrap();
            assert_eq!(slen, len);
            assert_eq!(buf[..len], tmp[..len]);

            let (first, second) = piece.data();

            assert_eq!(first.len() + second.len(), block_len);
            assert_eq!(first, &buf[13..13 + first.len()]);
            assert_eq!(
                second,
                &buf[13 + first.len()..13 + first.len() + second.len()]
            );
        }
    }

    #[test]
    fn test_deserialize_request() {
        let mut buf = [0u8; 100];

        let len_prefix: u32 = (MSGID_LEN + INTEGER_LEN * 3) as u32;
        let index: u32 = 42;
        let begin: u32 = 43;
        let length: u32 = 44;

        buf[0..4].copy_from_slice(&len_prefix.to_be_bytes());
        buf[4] = MSGID_REQUEST;
        buf[5..9].copy_from_slice(&index.to_be_bytes());
        buf[9..13].copy_from_slice(&begin.to_be_bytes());
        buf[13..17].copy_from_slice(&length.to_be_bytes());

        for split_point in 0..buf.len() {
            dbg!(split_point);
            let (first, second) = buf.split_at(split_point);
            let (msg, len) = Message::deserialize(first, second).unwrap();

            let request = match msg {
                Message::Request(req) => req,
                other => panic!("expected request got {other:?}"),
            };

            assert_eq!(request.index, index);
            assert_eq!(request.begin, begin);
            assert_eq!(request.length, length);
            assert_eq!(len, 17);

            let mut tmp = [0u8; 100];
            let slen = msg.serialize(&mut tmp, &|| Default::default()).unwrap();
            assert_eq!(slen, len);
            assert_eq!(buf[..len], tmp[..len]);
        }
    }

    #[test]
    fn test_keepalive() {
        let buf = [0u8; 100];

        for split_point in 0..buf.len() {
            let (first, second) = buf.split_at(split_point);
            let (msg, len) = Message::deserialize(first, second).unwrap();
            assert!(matches!(msg, Message::KeepAlive));
            assert_eq!(len, 4);
            let mut tmp = [0u8; 100];
            let slen = msg.serialize(&mut tmp, &|| Default::default()).unwrap();
            assert_eq!(slen, len);
            assert_eq!(buf[..len], tmp[..len]);
        }
    }

    #[test]
    fn test_have() {
        let mut buf = [0u8; 100];
        buf[0..4].copy_from_slice(&5u32.to_be_bytes());
        buf[4] = MSGID_HAVE;
        buf[5..9].copy_from_slice(&42u32.to_be_bytes());

        for split_point in 0..buf.len() {
            let (first, second) = buf.split_at(split_point);
            let (msg, len) = Message::deserialize(first, second).unwrap();
            assert!(matches!(msg, Message::Have(42)));
            assert_eq!(len, 9);
            let mut tmp = [0u8; 100];
            let slen = msg.serialize(&mut tmp, &|| Default::default()).unwrap();
            assert_eq!(slen, len);
            assert_eq!(buf[..len], tmp[..len]);
        }
    }

    #[test]
    fn test_bitfield() {
        let mut buf = [0u8; 100];
        buf[0..4].copy_from_slice(&43u32.to_be_bytes());
        buf[4] = MSGID_BITFIELD;
        for byte in buf[5..47].iter_mut() {
            *byte = 0b10101010;
        }

        for split_point in 0..buf.len() {
            let (first, second) = buf.split_at(split_point);
            let res = Message::deserialize(first, second);
            if (6..47).contains(&split_point) {
                assert!(
                    matches!(res, Err(MessageDeserializeError::NeedContiguous)),
                    "expected NeedContiguous: split_point={split_point}"
                );
                continue;
            }
            let (msg, len) = res.context(split_point).unwrap();
            let bf = match &msg {
                Message::Bitfield(bf) => bf,
                other => panic!("expected bitfield, got {other:?}"),
            };
            assert_eq!(len, 47);
            assert_eq!(bf.as_ref().len(), 42);
            for byte in bf.as_ref() {
                assert_eq!(*byte, 0b10101010);
            }
            let mut tmp = [0u8; 100];
            let slen = msg.serialize(&mut tmp, &|| Default::default()).unwrap();
            assert_eq!(slen, len);
            assert_eq!(buf[..len], tmp[..len]);
        }
    }

    #[test]
    fn test_no_data_messages() {
        let mut buf = [0u8; 100];

        for msgid in [
            MSGID_CHOKE,
            MSGID_UNCHOKE,
            MSGID_INTERESTED,
            MSGID_NOT_INTERESTED,
        ] {
            buf[0..4].copy_from_slice(&1u32.to_be_bytes());
            buf[4] = msgid;
            for split_point in 0..buf.len() {
                let (first, second) = buf.split_at(split_point);
                let (msg, len) = Message::deserialize(first, second).unwrap();
                match (msgid, &msg) {
                    (MSGID_CHOKE, Message::Choke)
                    | (MSGID_UNCHOKE, Message::Unchoke)
                    | (MSGID_INTERESTED, Message::Interested)
                    | (MSGID_NOT_INTERESTED, Message::NotInterested) => {}
                    (msgid, msg) => panic!("msgid={msgid}, msg={msg:?}"),
                }
                assert_eq!(len, 5);
                let mut tmp = [0u8; 100];
                let slen = msg.serialize(&mut tmp, &|| Default::default()).unwrap();
                assert_eq!(slen, len);
                assert_eq!(buf[..len], tmp[..len]);
            }
        }
    }
}
