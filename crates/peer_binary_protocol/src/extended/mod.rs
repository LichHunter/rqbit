use std::io::Cursor;

use bencode::BencodeValue;
use bencode::bencode_serialize_to_writer;
use buffers::ByteBuf;
use buffers::ByteBufT;
use byteorder::WriteBytesExt;
use serde_derive::Deserialize;
use serde_derive::Serialize;
use ut_pex::UtPex;

use crate::DoubleBufHelper;
use crate::MSGID_EXTENDED;
use crate::MY_EXTENDED_UT_PEX;
use crate::SerializeError;

use self::{handshake::ExtendedHandshake, ut_metadata::UtMetadata};

use super::MessageDeserializeError;

pub mod handshake;
pub mod lt_donthave;
pub mod ut_holepunch;
pub mod ut_metadata;
pub mod ut_pex;

use super::MY_EXTENDED_UT_METADATA;

pub const MY_EXTENDED_LT_DONTHAVE: u8 = 4;
pub const MY_EXTENDED_UT_HOLEPUNCH: u8 = 5;

#[derive(Debug, Default, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
pub struct PeerExtendedMessageIds {
    #[serde(
        default,
        deserialize_with = "handshake::lenient_int",
        skip_serializing_if = "Option::is_none"
    )]
    pub ut_metadata: Option<u8>,
    #[serde(
        default,
        deserialize_with = "handshake::lenient_int",
        skip_serializing_if = "Option::is_none"
    )]
    pub ut_pex: Option<u8>,
    #[serde(
        default,
        deserialize_with = "handshake::lenient_int",
        skip_serializing_if = "Option::is_none"
    )]
    pub lt_donthave: Option<u8>,
    /// BEP 55. Not part of [`Self::my`]: holepunching is opt-in, and only
    /// advertised by torrents that can act on it.
    #[serde(
        default,
        deserialize_with = "handshake::lenient_int",
        skip_serializing_if = "Option::is_none"
    )]
    pub ut_holepunch: Option<u8>,
}

impl PeerExtendedMessageIds {
    pub fn my() -> Self {
        Self {
            ut_metadata: Some(MY_EXTENDED_UT_METADATA),
            ut_pex: Some(MY_EXTENDED_UT_PEX),
            lt_donthave: Some(MY_EXTENDED_LT_DONTHAVE),
            ut_holepunch: None,
        }
    }

    pub fn apply_update(&mut self, update: Self) {
        if let Some(message_id) = update.ut_metadata {
            self.ut_metadata = (message_id != 0).then_some(message_id);
        }
        if let Some(message_id) = update.ut_pex {
            self.ut_pex = (message_id != 0).then_some(message_id);
        }
        if let Some(message_id) = update.lt_donthave {
            self.lt_donthave = (message_id != 0).then_some(message_id);
        }
        if let Some(message_id) = update.ut_holepunch {
            self.ut_holepunch = (message_id != 0).then_some(message_id);
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum ExtendedMessage<ByteBuf: ByteBufT> {
    Handshake(ExtendedHandshake<ByteBuf>),
    UtMetadata(UtMetadata<ByteBuf>),
    UtPex(UtPex<ByteBuf>),
    LtDontHave(u32),
    UtHolepunch(ut_holepunch::UtHolepunch),
    Dyn(u8, BencodeValue<ByteBuf>),
}

impl<'a> ExtendedMessage<ByteBuf<'a>> {
    pub fn serialize(
        &self,
        out: &mut [u8],
        peer_extended_msg_ids: &dyn Fn() -> PeerExtendedMessageIds,
    ) -> Result<usize, SerializeError> {
        let mut out = Cursor::new(out);
        match self {
            ExtendedMessage::Dyn(msg_id, v) => {
                out.write_u8(*msg_id)?;
                bencode_serialize_to_writer(v, &mut out)?;
            }
            ExtendedMessage::Handshake(h) => {
                out.write_u8(0)?;
                bencode_serialize_to_writer(h, &mut out)?;
            }
            ExtendedMessage::UtMetadata(u) => {
                let emsg_id = peer_extended_msg_ids()
                    .ut_metadata
                    .filter(|message_id| *message_id != 0)
                    .ok_or(SerializeError::NeedUtMetadata)?;
                out.write_u8(emsg_id)?;
                u.serialize(&mut out)?;
            }
            ExtendedMessage::UtPex(m) => {
                let emsg_id = peer_extended_msg_ids()
                    .ut_pex
                    .filter(|message_id| *message_id != 0)
                    .ok_or(SerializeError::NeedPex)?;
                out.write_u8(emsg_id)?;
                bencode_serialize_to_writer(m, &mut out)?;
            }
            ExtendedMessage::LtDontHave(piece_index) => {
                let message_id = peer_extended_msg_ids()
                    .lt_donthave
                    .filter(|message_id| *message_id != 0)
                    .ok_or(SerializeError::NeedLtDontHave)?;
                out.write_u8(message_id)?;
                lt_donthave::serialize(*piece_index, &mut out)?;
            }
            ExtendedMessage::UtHolepunch(message) => {
                if matches!(message, ut_holepunch::UtHolepunch::Unrecognized { .. }) {
                    return Err(SerializeError::InvalidHolepunch);
                }
                let message_id = peer_extended_msg_ids()
                    .ut_holepunch
                    .filter(|message_id| *message_id != 0)
                    .ok_or(SerializeError::NeedUtHolepunch)?;
                out.write_u8(message_id)?;
                ut_holepunch::serialize(message, &mut out)?;
            }
        }
        Ok(out.position() as usize)
    }

    pub fn deserialize(mut buf: DoubleBufHelper<'a>) -> Result<Self, MessageDeserializeError> {
        let msg_id = crate::MsgIdDebug(MSGID_EXTENDED);
        let emsg_id = buf
            .read_u8()
            .ok_or(MessageDeserializeError::NotEnoughData(1, Some(msg_id)))?;

        fn from_bytes_contig<'a, T>(buf: &DoubleBufHelper<'a>) -> Result<T, MessageDeserializeError>
        where
            T: serde::de::Deserialize<'a>,
        {
            let buf = buf
                .get_contiguous(buf.len())
                .ok_or(MessageDeserializeError::NeedContiguous)?;
            bencode::from_bytes(buf).map_err(|e| {
                tracing::trace!("error deserializing extended: {e:#}");
                MessageDeserializeError::Bencode(e.into_kind())
            })
        }

        match emsg_id {
            0 => Ok(ExtendedMessage::Handshake(from_bytes_contig(&buf)?)),
            MY_EXTENDED_UT_METADATA => {
                Ok(ExtendedMessage::UtMetadata(UtMetadata::deserialize(buf)?))
            }
            MY_EXTENDED_UT_PEX => Ok(ExtendedMessage::UtPex(from_bytes_contig(&buf)?)),
            MY_EXTENDED_LT_DONTHAVE => {
                return Ok(ExtendedMessage::LtDontHave(lt_donthave::deserialize(buf)?));
            }
            MY_EXTENDED_UT_HOLEPUNCH => {
                return Ok(ExtendedMessage::UtHolepunch(ut_holepunch::deserialize(
                    buf,
                )?));
            }
            _ => Ok(ExtendedMessage::Dyn(emsg_id, from_bytes_contig(&buf)?)),
        }
    }
}

#[cfg(test)]
mod tests {
    use buffers::ByteBuf;

    use crate::{
        DoubleBufHelper, MessageDeserializeError, SerializeError,
        extended::{
            ExtendedMessage, PeerExtendedMessageIds,
            handshake::ExtendedHandshake,
            ut_metadata::{UtMetadata, UtMetadataData},
            ut_pex::UtPex,
        },
    };

    #[test]
    fn test_message_id_updates_from_default_state() {
        let mut state = PeerExtendedMessageIds::default();
        for fixture in [b"de".as_slice(), b"d8:xx_extrai7ee"] {
            state.apply_update(bencode::from_bytes(fixture).unwrap());
            assert_eq!(state, PeerExtendedMessageIds::default());
        }

        state.apply_update(bencode::from_bytes(b"d11:ut_metadatai0e6:ut_pexi9ee").unwrap());
        assert_eq!(state.ut_metadata, None);
        assert_eq!(state.ut_pex, Some(9));

        state.apply_update(bencode::from_bytes(b"d11:ut_metadatai8ee").unwrap());
        assert_eq!(state.ut_metadata, Some(8));
        assert_eq!(state.ut_pex, Some(9));
    }

    #[test]
    fn test_per_peer_mapping_and_outgoing_ids_are_independent() {
        let mut first_peer = PeerExtendedMessageIds::default();
        first_peer.apply_update(bencode::from_bytes(b"d11:ut_metadatai42e6:ut_pexi43ee").unwrap());
        let mut second_peer = PeerExtendedMessageIds::default();
        second_peer.apply_update(bencode::from_bytes(b"d11:ut_metadatai44e6:ut_pexi45ee").unwrap());
        first_peer.apply_update(bencode::from_bytes(b"d8:xx_extrai7ee").unwrap());

        let mut output = [0u8; 100];
        for (message, first_id, second_id) in [
            (ExtendedMessage::UtMetadata(UtMetadata::Request(1)), 42, 44),
            (ExtendedMessage::UtPex(UtPex::default()), 43, 45),
        ] {
            message.serialize(&mut output, &|| first_peer).unwrap();
            assert_eq!(output[0], first_id);
            message.serialize(&mut output, &|| second_peer).unwrap();
            assert_eq!(output[0], second_id);
        }

        first_peer.apply_update(bencode::from_bytes(b"d11:ut_metadatai0e6:ut_pexi99ee").unwrap());
        assert_eq!(first_peer.ut_metadata, None);
        assert_eq!(first_peer.ut_pex, Some(99));
        assert_eq!(second_peer.ut_metadata, Some(44));
        assert_eq!(second_peer.ut_pex, Some(45));
        assert_eq!(
            PeerExtendedMessageIds::my(),
            PeerExtendedMessageIds {
                ut_metadata: Some(crate::MY_EXTENDED_UT_METADATA),
                ut_pex: Some(crate::MY_EXTENDED_UT_PEX),
                lt_donthave: Some(super::MY_EXTENDED_LT_DONTHAVE),
                ut_holepunch: None,
            }
        );
    }

    #[test]
    fn test_incoming_extensions_use_our_message_ids() {
        let metadata = ExtendedMessage::deserialize(DoubleBufHelper::new(
            b"\x03d8:msg_typei0e5:piecei1ee",
            &[],
        ))
        .unwrap();
        assert_eq!(
            metadata,
            ExtendedMessage::UtMetadata(UtMetadata::Request(1))
        );

        let pex = ExtendedMessage::deserialize(DoubleBufHelper::new(b"\x01de", &[])).unwrap();
        assert_eq!(pex, ExtendedMessage::UtPex(UtPex::default()));
    }

    #[test]
    fn test_zero_and_absent_extension_ids_reject_serialization() {
        for message_id in [None, Some(0)] {
            let peer_ids = PeerExtendedMessageIds {
                ut_metadata: message_id,
                ut_pex: message_id,
                lt_donthave: message_id,
                ut_holepunch: message_id,
            };
            let mut output = [0xaa; 100];
            let metadata = ExtendedMessage::UtMetadata(UtMetadata::Request(1));
            assert!(matches!(
                metadata.serialize(&mut output, &|| peer_ids),
                Err(SerializeError::NeedUtMetadata)
            ));
            assert_eq!(output, [0xaa; 100]);

            let pex = ExtendedMessage::UtPex(UtPex::default());
            assert!(matches!(
                pex.serialize(&mut output, &|| peer_ids),
                Err(SerializeError::NeedPex)
            ));
            assert_eq!(output, [0xaa; 100]);
        }
    }

    #[test]
    fn test_handshake_decodes_without_mapping_dictionary() {
        let message = ExtendedMessage::deserialize(DoubleBufHelper::new(
            b"\x00d1:pi6881e10:xx_unknownd3:fooi1eee",
            &[],
        ))
        .unwrap();
        let ExtendedMessage::Handshake(handshake) = message else {
            panic!("expected extended handshake");
        };
        assert_eq!(handshake.m, PeerExtendedMessageIds::default());
        assert_eq!(handshake.port(), Some(6881));
    }

    #[test]
    fn test_handshake_keeps_reserved_zero_id() {
        let handshake: ExtendedHandshake<ByteBuf<'_>> =
            bencode::from_bytes(b"d1:md11:ut_metadatai0eee").unwrap();
        let mut output = [0u8; 100];
        let size = ExtendedMessage::Handshake(handshake)
            .serialize(&mut output, &|| panic!("handshake does not use remote IDs"))
            .unwrap();
        assert_eq!(&output[..size], b"\x00d1:md11:ut_metadatai0eee");
    }

    #[track_caller]
    fn ut_metadata_trailing_bytes_is_error(msg: ExtendedMessage<ByteBuf>) {
        let mut buf = [0u8; 100];
        let sz = msg
            .serialize(&mut buf, &|| PeerExtendedMessageIds::my())
            .unwrap();

        let deserialized =
            ExtendedMessage::deserialize(DoubleBufHelper::new(&buf[..sz], &[])).unwrap();
        assert_eq!(msg, deserialized);

        let res = ExtendedMessage::deserialize(DoubleBufHelper::new(&buf[..sz + 1], &[]));
        assert!(
            matches!(
                res,
                Err(MessageDeserializeError::UtMetadataTrailingBytes
                    | MessageDeserializeError::UtMetadataSizeMismatch {
                        expected_size: 5,
                        received_size: 6
                    })
            ),
            "expected trailing bytes error, got {res:?}"
        )
    }

    #[test]
    fn test_ut_metadata_trailing_bytes_is_error() {
        ut_metadata_trailing_bytes_is_error(ExtendedMessage::UtMetadata(UtMetadata::Request(42)));
        ut_metadata_trailing_bytes_is_error(ExtendedMessage::UtMetadata(UtMetadata::Reject(43)));
        ut_metadata_trailing_bytes_is_error(ExtendedMessage::UtMetadata(UtMetadata::Data(
            UtMetadataData::from_bytes(0, 5, b"\x42\x42\x42\x42\x42"[..].into()),
        )));
    }

    #[test]
    fn test_ut_metadata_non_contiguous() {
        let mut buf = [0u8; 100];
        let msg = ExtendedMessage::UtMetadata(UtMetadata::Data(UtMetadataData::from_bytes(
            0,
            5,
            b"\x42\x42\x42\x42\x42"[..].into(),
        )));
        let sz = msg
            .serialize(&mut buf, &|| PeerExtendedMessageIds::my())
            .unwrap();
        let bencode_sz = buf[..sz].iter().position(|byte| *byte == 0x42).unwrap();

        for split_point in 0..sz {
            let (d0, d1) = buf[..sz].split_at(split_point);
            let buf = DoubleBufHelper::new(d0, d1);
            let res = ExtendedMessage::deserialize(buf);
            if (2..bencode_sz).contains(&split_point) {
                assert!(
                    matches!(res, Err(MessageDeserializeError::NeedContiguous)),
                    "expected NeedContiguous, got {res:?}, split_point={split_point}, bencode_sz={bencode_sz}"
                );
                continue;
            }
            let de = res.unwrap();
            match de {
                ExtendedMessage::UtMetadata(UtMetadata::Data(d)) => {
                    assert_eq!(d.piece(), 0);
                    assert_eq!(d.len(), 5);
                    let mut debuf = [0u8; 5];
                    d.copy_to_slice(&mut debuf);
                    assert_eq!(debuf, b"\x42\x42\x42\x42\x42"[..]);
                }
                _ => panic!("bad msg"),
            }
        }
    }
}
