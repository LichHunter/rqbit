use std::io::Write;

use crate::{DoubleBufHelper, MSGID_EXTENDED, MessageDeserializeError, MsgIdDebug, SerializeError};

pub(super) fn serialize(piece_index: u32, output: &mut impl Write) -> Result<(), SerializeError> {
    output.write_all(&piece_index.to_be_bytes())?;
    return Ok(());
}

pub(super) fn deserialize(mut buffer: DoubleBufHelper<'_>) -> Result<u32, MessageDeserializeError> {
    if buffer.len() != 4 {
        return Err(MessageDeserializeError::IncorrectMsgLen {
            received: buffer.len() as u32,
            expected: 4,
            msg_id: MsgIdDebug(MSGID_EXTENDED),
        });
    }
    return buffer.read_u32_be().map_err(|missing| {
        MessageDeserializeError::NotEnoughData(missing, Some(MsgIdDebug(MSGID_EXTENDED)))
    });
}

#[cfg(test)]
mod tests {
    use buffers::ByteBuf;

    use crate::{DoubleBufHelper, Message, MessageDeserializeError, SerializeError};

    use super::super::{ExtendedMessage, MY_EXTENDED_LT_DONTHAVE, PeerExtendedMessageIds};

    #[test]
    fn test_mapping_updates_are_additive_and_zero_disables() {
        let mut mapping = PeerExtendedMessageIds::my();
        for fixture in [b"de".as_slice(), b"d8:xx_extrai7ee"] {
            mapping.apply_update(bencode::from_bytes(fixture).unwrap());
            assert_eq!(mapping, PeerExtendedMessageIds::my());
        }

        mapping.apply_update(bencode::from_bytes(b"d11:lt_donthavei42ee").unwrap());
        let expected = PeerExtendedMessageIds {
            lt_donthave: Some(42),
            ..PeerExtendedMessageIds::my()
        };
        assert_eq!(mapping, expected);
        mapping.apply_update(bencode::from_bytes(b"d6:ut_pexi9ee").unwrap());
        assert_eq!(mapping.lt_donthave, Some(42));
        assert_eq!(mapping.ut_pex, Some(9));

        mapping.apply_update(bencode::from_bytes(b"d11:lt_donthavei0ee").unwrap());
        assert_eq!(mapping.lt_donthave, None);
        assert_eq!(mapping.ut_pex, Some(9));
        assert_eq!(
            mapping.ut_metadata,
            PeerExtendedMessageIds::my().ut_metadata
        );
        mapping.apply_update(bencode::from_bytes(b"de").unwrap());
        assert_eq!(mapping.lt_donthave, None);

        mapping.apply_update(bencode::from_bytes(b"d11:lt_donthavei255ee").unwrap());
        assert_eq!(mapping.lt_donthave, Some(255));
    }

    #[test]
    fn test_mapping_exact_key_and_zero_roundtrip() {
        for message_id in [None, Some(0), Some(MY_EXTENDED_LT_DONTHAVE), Some(255)] {
            let mapping = PeerExtendedMessageIds {
                lt_donthave: message_id,
                ..Default::default()
            };
            let mut encoded = Vec::new();
            bencode::bencode_serialize_to_writer(&mapping, &mut encoded).unwrap();
            let expected = match message_id {
                None => "de".to_owned(),
                Some(value) => format!("d11:lt_donthavei{value}ee"),
            };
            assert_eq!(encoded, expected.as_bytes());
            assert_eq!(
                bencode::from_bytes::<PeerExtendedMessageIds>(&encoded).unwrap(),
                mapping
            );
        }
    }

    #[test]
    fn test_exact_wire_bytes_use_negotiated_id_and_big_endian_index() {
        let mapping = PeerExtendedMessageIds {
            lt_donthave: Some(42),
            ..Default::default()
        };
        let mut output = [0xaa; 16];
        let written = Message::Extended(ExtendedMessage::LtDontHave(0x12345678))
            .serialize(&mut output, &|| mapping)
            .unwrap();
        assert_eq!(written, 10);
        assert_eq!(
            &output[..written],
            b"\x00\x00\x00\x06\x14\x2a\x12\x34\x56\x78"
        );
        assert_eq!(&output[written..], &[0xaa; 6]);
    }

    #[test]
    fn test_absent_and_zero_mapping_reject_serialization_without_writes() {
        for message_id in [None, Some(0)] {
            let mapping = PeerExtendedMessageIds {
                lt_donthave: message_id,
                ..Default::default()
            };
            let mut output = [0xaa; 16];
            let message = ExtendedMessage::<ByteBuf<'_>>::LtDontHave(7);
            assert!(matches!(
                message.serialize(&mut output, &|| mapping),
                Err(SerializeError::NeedLtDontHave)
            ));
            assert_eq!(output, [0xaa; 16]);
        }
    }

    #[test]
    fn test_local_id_decodes_every_index_and_buffer_split() {
        assert_eq!(MY_EXTENDED_LT_DONTHAVE, 4);
        for piece_index in [0, 1, 0x12345678, u32::MAX] {
            let mut payload = [MY_EXTENDED_LT_DONTHAVE; 5];
            payload[1..].copy_from_slice(&piece_index.to_be_bytes());
            for split_point in 0..=payload.len() {
                let (first, second) = payload.split_at(split_point);
                let message =
                    ExtendedMessage::deserialize(DoubleBufHelper::new(first, second)).unwrap();
                assert_eq!(message, ExtendedMessage::LtDontHave(piece_index));
            }
        }
    }

    #[test]
    fn test_non_four_byte_payloads_are_rejected() {
        for payload_length in [0, 1, 2, 3, 5, 6, 8, 256] {
            let mut payload = vec![0; payload_length + 1];
            payload[0] = MY_EXTENDED_LT_DONTHAVE;
            for split_point in 0..=payload.len() {
                let (first, second) = payload.split_at(split_point);
                assert!(matches!(
                    ExtendedMessage::deserialize(DoubleBufHelper::new(first, second)),
                    Err(MessageDeserializeError::IncorrectMsgLen {
                        received,
                        expected: 4,
                        msg_id,
                    }) if received == payload_length as u32 && msg_id.0 == crate::MSGID_EXTENDED
                ));
            }
        }
    }

    #[test]
    fn test_short_output_reports_no_space() {
        let mapping = PeerExtendedMessageIds {
            lt_donthave: Some(42),
            ..Default::default()
        };
        for output_length in 0..5 {
            let mut output = vec![0; output_length];
            assert!(matches!(
                ExtendedMessage::<ByteBuf<'_>>::LtDontHave(7).serialize(&mut output, &|| mapping),
                Err(SerializeError::NoSpaceInBuffer)
            ));
        }
    }
}
