//! BEP 55 `ut_holepunch` payload codec.
//!
//! Payload: `msg_type` (u8), `addr_type` (u8: 0 IPv4, 1 IPv6), `addr` (4 or 16
//! bytes, big-endian), `port` (u16 BE) and `err_code` (u32 BE, 0 in non-error
//! messages). The encoder always writes `err_code`, as the specification
//! defines it. The decoder also accepts non-error messages without it, because
//! libtorrent writes `err_code` only in error messages.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::{DoubleBufHelper, MSGID_EXTENDED, MessageDeserializeError, MsgIdDebug, SerializeError};

pub const MSG_TYPE_RENDEZVOUS: u8 = 0x00;
pub const MSG_TYPE_CONNECT: u8 = 0x01;
pub const MSG_TYPE_ERROR: u8 = 0x02;

pub const ADDR_TYPE_IPV4: u8 = 0x00;
pub const ADDR_TYPE_IPV6: u8 = 0x01;

/// BEP 55 error codes. Unknown values received from peers are preserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HolepunchErrorCode {
    /// The target endpoint is invalid.
    NoSuchPeer,
    /// The relaying peer is not connected to the target peer.
    NotConnected,
    /// The target peer does not support the holepunch extension.
    NoSupport,
    /// The target endpoint belongs to the relaying peer.
    NoSelf,
    Other(u32),
}

impl HolepunchErrorCode {
    pub fn from_u32(value: u32) -> Self {
        return match value {
            1 => Self::NoSuchPeer,
            2 => Self::NotConnected,
            3 => Self::NoSupport,
            4 => Self::NoSelf,
            other => Self::Other(other),
        };
    }

    pub fn as_u32(self) -> u32 {
        return match self {
            Self::NoSuchPeer => 1,
            Self::NotConnected => 2,
            Self::NoSupport => 3,
            Self::NoSelf => 4,
            Self::Other(other) => other,
        };
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UtHolepunch {
    /// Ask the relaying peer to introduce us to the peer at this endpoint.
    Rendezvous(SocketAddr),
    /// Initiate a uTP connection to this endpoint.
    Connect(SocketAddr),
    /// The rendezvous for this endpoint cannot be completed.
    Error {
        addr: SocketAddr,
        code: HolepunchErrorCode,
    },
    /// A message type or address type this implementation does not know.
    /// BEP 55 defines no response to it; receivers ignore it.
    Unrecognized { msg_type: u8, addr_type: u8 },
}

impl UtHolepunch {
    pub fn addr(&self) -> Option<SocketAddr> {
        return match self {
            Self::Rendezvous(addr) | Self::Connect(addr) | Self::Error { addr, .. } => Some(*addr),
            Self::Unrecognized { .. } => None,
        };
    }
}

fn encoded_len(addr: &SocketAddr) -> usize {
    let ip_len = if addr.is_ipv4() { 4 } else { 16 };
    return 2 + ip_len + 2 + 4;
}

pub(super) fn serialize(
    message: &UtHolepunch,
    output: &mut impl Write,
) -> Result<(), SerializeError> {
    let (msg_type, addr, code) = match message {
        UtHolepunch::Rendezvous(addr) => (MSG_TYPE_RENDEZVOUS, addr, 0),
        UtHolepunch::Connect(addr) => (MSG_TYPE_CONNECT, addr, 0),
        UtHolepunch::Error { addr, code } => (MSG_TYPE_ERROR, addr, code.as_u32()),
        UtHolepunch::Unrecognized { .. } => return Err(SerializeError::InvalidHolepunch),
    };
    let mut buffer = [0u8; 24];
    let length = encoded_len(addr);
    buffer[0] = msg_type;
    let mut offset = 2;
    match addr.ip() {
        IpAddr::V4(ip) => {
            buffer[1] = ADDR_TYPE_IPV4;
            buffer[offset..offset + 4].copy_from_slice(&ip.octets());
            offset += 4;
        }
        IpAddr::V6(ip) => {
            buffer[1] = ADDR_TYPE_IPV6;
            buffer[offset..offset + 16].copy_from_slice(&ip.octets());
            offset += 16;
        }
    }
    buffer[offset..offset + 2].copy_from_slice(&addr.port().to_be_bytes());
    offset += 2;
    buffer[offset..offset + 4].copy_from_slice(&code.to_be_bytes());
    debug_assert_eq!(offset + 4, length);
    output.write_all(&buffer[..length])?;
    return Ok(());
}

pub(super) fn deserialize(
    mut buffer: DoubleBufHelper<'_>,
) -> Result<UtHolepunch, MessageDeserializeError> {
    let not_enough =
        |missing| MessageDeserializeError::NotEnoughData(missing, Some(MsgIdDebug(MSGID_EXTENDED)));
    let total = buffer.len();
    let header: [u8; 2] = buffer.consume().map_err(not_enough)?;
    let [msg_type, addr_type] = header;
    let ip_len = match addr_type {
        ADDR_TYPE_IPV4 => 4,
        ADDR_TYPE_IPV6 => 16,
        _ => {
            return Ok(UtHolepunch::Unrecognized {
                msg_type,
                addr_type,
            });
        }
    };
    if msg_type > MSG_TYPE_ERROR {
        return Ok(UtHolepunch::Unrecognized {
            msg_type,
            addr_type,
        });
    }
    let without_code = 2 + ip_len + 2;
    let with_code = without_code + 4;
    let valid_length = if msg_type == MSG_TYPE_ERROR {
        total == with_code
    } else {
        total == with_code || total == without_code
    };
    if !valid_length {
        return Err(MessageDeserializeError::IncorrectMsgLen {
            received: total as u32,
            expected: with_code as u32,
            msg_id: MsgIdDebug(MSGID_EXTENDED),
        });
    }
    let ip = if ip_len == 4 {
        let octets: [u8; 4] = buffer.consume().map_err(not_enough)?;
        IpAddr::V4(Ipv4Addr::from(octets))
    } else {
        let octets: [u8; 16] = buffer.consume().map_err(not_enough)?;
        IpAddr::V6(Ipv6Addr::from(octets))
    };
    let port: [u8; 2] = buffer.consume().map_err(not_enough)?;
    let addr = SocketAddr::new(ip, u16::from_be_bytes(port));
    let code = if buffer.is_empty() {
        0
    } else {
        buffer.read_u32_be().map_err(not_enough)?
    };
    return Ok(match msg_type {
        MSG_TYPE_RENDEZVOUS => UtHolepunch::Rendezvous(addr),
        MSG_TYPE_CONNECT => UtHolepunch::Connect(addr),
        _ => UtHolepunch::Error {
            addr,
            code: HolepunchErrorCode::from_u32(code),
        },
    });
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use crate::{DoubleBufHelper, MessageDeserializeError, SerializeError};

    use super::super::{ExtendedMessage, MY_EXTENDED_UT_HOLEPUNCH, PeerExtendedMessageIds};
    use super::{HolepunchErrorCode, UtHolepunch};

    fn v4() -> SocketAddr {
        return "192.0.2.10:6881".parse().unwrap();
    }

    fn v6() -> SocketAddr {
        return "[2001:db8::1:2]:51413".parse().unwrap();
    }

    fn encode(message: UtHolepunch, remote_id: u8) -> Vec<u8> {
        let ids = PeerExtendedMessageIds {
            ut_holepunch: Some(remote_id),
            ..Default::default()
        };
        let mut output = [0u8; 64];
        let size = ExtendedMessage::UtHolepunch(message)
            .serialize(&mut output, &|| ids)
            .unwrap();
        return output[..size].to_vec();
    }

    fn decode(payload: &[u8]) -> Result<UtHolepunch, MessageDeserializeError> {
        let mut framed = vec![MY_EXTENDED_UT_HOLEPUNCH];
        framed.extend_from_slice(payload);
        return match ExtendedMessage::deserialize(DoubleBufHelper::new(&framed, &[]))? {
            ExtendedMessage::UtHolepunch(message) => Ok(message),
            other => panic!("expected ut_holepunch, got {other:?}"),
        };
    }

    #[test]
    fn exact_spec_layout_for_every_type_and_family() {
        assert_eq!(
            encode(UtHolepunch::Rendezvous(v4()), 9),
            b"\x09\x00\x00\xc0\x00\x02\x0a\x1a\xe1\x00\x00\x00\x00"
        );
        assert_eq!(
            encode(UtHolepunch::Connect(v4()), 9),
            b"\x09\x01\x00\xc0\x00\x02\x0a\x1a\xe1\x00\x00\x00\x00"
        );
        assert_eq!(
            encode(
                UtHolepunch::Error {
                    addr: v4(),
                    code: HolepunchErrorCode::NoSupport
                },
                9
            ),
            b"\x09\x02\x00\xc0\x00\x02\x0a\x1a\xe1\x00\x00\x00\x03"
        );
        let mut expected_v6 = vec![0x2a, 0x01, 0x01];
        expected_v6.extend_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0x02,
        ]);
        expected_v6.extend_from_slice(&[0xc8, 0xd5, 0, 0, 0, 0]);
        assert_eq!(encode(UtHolepunch::Connect(v6()), 0x2a), expected_v6);
    }

    #[test]
    fn roundtrip_all_error_codes_and_families() {
        for addr in [v4(), v6()] {
            for message in [
                UtHolepunch::Rendezvous(addr),
                UtHolepunch::Connect(addr),
                UtHolepunch::Error {
                    addr,
                    code: HolepunchErrorCode::NoSuchPeer,
                },
                UtHolepunch::Error {
                    addr,
                    code: HolepunchErrorCode::NotConnected,
                },
                UtHolepunch::Error {
                    addr,
                    code: HolepunchErrorCode::NoSupport,
                },
                UtHolepunch::Error {
                    addr,
                    code: HolepunchErrorCode::NoSelf,
                },
                UtHolepunch::Error {
                    addr,
                    code: HolepunchErrorCode::Other(77),
                },
            ] {
                let encoded = encode(message, 5);
                assert_eq!(encoded[0], 5);
                assert_eq!(decode(&encoded[1..]).unwrap(), message);
            }
        }
    }

    #[test]
    fn accepts_libtorrent_form_without_err_code_for_non_errors_only() {
        let rendezvous = b"\x00\x00\xc0\x00\x02\x0a\x1a\xe1";
        assert_eq!(decode(rendezvous).unwrap(), UtHolepunch::Rendezvous(v4()));
        let connect = b"\x01\x00\xc0\x00\x02\x0a\x1a\xe1";
        assert_eq!(decode(connect).unwrap(), UtHolepunch::Connect(v4()));
        let error_without_code = b"\x02\x00\xc0\x00\x02\x0a\x1a\xe1";
        assert!(matches!(
            decode(error_without_code),
            Err(MessageDeserializeError::IncorrectMsgLen { .. })
        ));
    }

    #[test]
    fn rejects_truncated_and_trailing_payloads() {
        let full = encode(UtHolepunch::Connect(v4()), 5);
        for length in 1..full.len() - 1 {
            if length == 1 + 8 {
                continue; // libtorrent's err_code-less form
            }
            assert!(decode(&full[1..length]).is_err(), "length {length}");
        }
        let mut trailing = full[1..].to_vec();
        trailing.push(0);
        assert!(decode(&trailing).is_err());
        assert!(decode(&[]).is_err());
    }

    #[test]
    fn unknown_types_are_reported_not_rejected() {
        assert_eq!(
            decode(b"\x03\x00\xc0\x00\x02\x0a\x1a\xe1\0\0\0\0").unwrap(),
            UtHolepunch::Unrecognized {
                msg_type: 3,
                addr_type: 0
            }
        );
        assert_eq!(
            decode(b"\x01\x07garbage").unwrap(),
            UtHolepunch::Unrecognized {
                msg_type: 1,
                addr_type: 7
            }
        );
    }

    #[test]
    fn serialization_requires_negotiated_nonzero_id() {
        for remote_id in [None, Some(0)] {
            let ids = PeerExtendedMessageIds {
                ut_holepunch: remote_id,
                ..PeerExtendedMessageIds::my()
            };
            let mut output = [0xaa; 64];
            assert!(matches!(
                ExtendedMessage::UtHolepunch(UtHolepunch::Connect(v4()))
                    .serialize(&mut output, &|| ids),
                Err(SerializeError::NeedUtHolepunch)
            ));
            assert_eq!(output, [0xaa; 64]);
        }
        let mut output = [0u8; 64];
        assert!(matches!(
            ExtendedMessage::UtHolepunch(UtHolepunch::Unrecognized {
                msg_type: 9,
                addr_type: 0
            })
            .serialize(&mut output, &|| PeerExtendedMessageIds {
                ut_holepunch: Some(5),
                ..Default::default()
            }),
            Err(SerializeError::InvalidHolepunch)
        ));
    }

    #[test]
    fn mapping_key_is_exact_and_not_advertised_by_default() {
        let mapping: PeerExtendedMessageIds = bencode::from_bytes(b"d12:ut_holepunchi4ee").unwrap();
        assert_eq!(mapping.ut_holepunch, Some(4));
        let mut encoded = Vec::new();
        bencode::bencode_serialize_to_writer(mapping, &mut encoded).unwrap();
        assert_eq!(encoded, b"d12:ut_holepunchi4ee");
        assert_eq!(PeerExtendedMessageIds::my().ut_holepunch, None);

        let mut state = PeerExtendedMessageIds::default();
        state.apply_update(bencode::from_bytes(b"d12:ut_holepunchi4ee").unwrap());
        state.apply_update(bencode::from_bytes(b"d6:ut_pexi2ee").unwrap());
        assert_eq!(state.ut_holepunch, Some(4));
        state.apply_update(bencode::from_bytes(b"d12:ut_holepunchi0ee").unwrap());
        assert_eq!(state.ut_holepunch, None);
    }
}
