#![allow(clippy::needless_return)]

use std::{
    collections::HashSet,
    net::{SocketAddr, SocketAddrV4, SocketAddrV6},
};

use buffers::{ByteBuf, ByteBufOwned, ByteBufT};
use librqbit_core::compact_ip::{
    CompactListInBuffer, CompactListInBufferOwned, CompactSerialize, CompactSerializeFixedLen,
};
use serde_derive::{Deserialize, Serialize};

#[derive(Clone, Copy)]
pub struct PexPeerInfo {
    pub flags: u8,
    pub addr: SocketAddr,
}

impl core::fmt::Debug for PexPeerInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.addr)?;
        if self.flags != 0 {
            write!(f, ";flags={}", self.flags)?;
        }
        Ok(())
    }
}

#[derive(Eq, PartialEq)]
struct Flags(u8);

impl CompactSerialize for Flags {
    type Slice = [u8; 1];

    fn expecting() -> &'static str {
        "1 byte"
    }

    fn as_slice(&self) -> [u8; 1] {
        [self.0]
    }

    fn from_slice(buf: &[u8]) -> Option<Self> {
        Some(Flags(*buf.first()?))
    }
}

impl CompactSerializeFixedLen for Flags {
    fn fixed_len() -> usize {
        1
    }
}

#[derive(Serialize, Default, Deserialize, Eq, PartialEq)]
pub struct UtPex<B: ByteBufT> {
    #[serde(skip_serializing_if = "Option::is_none")]
    added: Option<CompactListInBuffer<B, SocketAddrV4>>,
    #[serde(rename = "added.f")]
    #[serde(skip_serializing_if = "Option::is_none")]
    added_f: Option<CompactListInBuffer<B, Flags>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    added6: Option<CompactListInBuffer<B, SocketAddrV6>>,
    #[serde(rename = "added6.f")]
    #[serde(skip_serializing_if = "Option::is_none")]
    added6_f: Option<CompactListInBuffer<B, Flags>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dropped: Option<CompactListInBuffer<B, SocketAddrV4>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dropped6: Option<CompactListInBuffer<B, SocketAddrV6>>,
}

struct IterDebug<I>(I);
impl<I> core::fmt::Debug for IterDebug<I>
where
    I: Iterator<Item = PexPeerInfo> + Clone,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.0.clone()).finish()
    }
}

impl<ByteBuf: ByteBufT> core::fmt::Debug for UtPex<ByteBuf> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UtPex")
            .field("added", &IterDebug(self.as_borrowed().added_peers()))
            .field("dropped", &IterDebug(self.as_borrowed().dropped_peers()))
            .finish()
    }
}

impl<B: ByteBufT> UtPex<B> {
    pub fn as_borrowed(&self) -> UtPex<ByteBuf<'_>> {
        UtPex {
            added: self.added.as_ref().map(CompactListInBuffer::as_borrowed),
            added_f: self.added_f.as_ref().map(CompactListInBuffer::as_borrowed),
            added6: self.added6.as_ref().map(CompactListInBuffer::as_borrowed),
            added6_f: self.added6_f.as_ref().map(CompactListInBuffer::as_borrowed),
            dropped: self.dropped.as_ref().map(CompactListInBuffer::as_borrowed),
            dropped6: self.dropped6.as_ref().map(CompactListInBuffer::as_borrowed),
        }
    }
}

impl<'a> UtPex<ByteBuf<'a>> {
    pub fn validate(&self, initial: bool) -> Result<(), &'static str> {
        for (peers, flags) in [
            (
                self.added.as_ref().map(|peers| peers.iter().count()),
                self.added_f.as_ref(),
            ),
            (
                self.added6.as_ref().map(|peers| peers.iter().count()),
                self.added6_f.as_ref(),
            ),
        ] {
            if let Some(flags) = flags
                && flags.iter().count() != peers.unwrap_or_default()
            {
                return Err("PEX flag count does not match address count");
            }
        }
        let mut added = HashSet::new();
        for peer in self.added_peers() {
            if !added.insert(peer.addr) {
                return Err("duplicate added PEX contact");
            }
        }
        let mut dropped = HashSet::new();
        for peer in self.dropped_peers() {
            if added.contains(&peer.addr) {
                return Err("PEX contact both added and dropped");
            }
            if !dropped.insert(peer.addr) {
                return Err("duplicate dropped PEX contact");
            }
        }
        if added.is_empty() && dropped.is_empty() {
            return Err("empty PEX update");
        }
        if !initial && (added.len() > 50 || dropped.len() > 50) {
            return Err("PEX update exceeds 50 added or dropped contacts");
        }
        return Ok(());
    }

    fn added_peers_inner<T: CompactSerialize + CompactSerializeFixedLen + Into<SocketAddr>>(
        &self,
        buf: &Option<CompactListInBuffer<ByteBuf<'a>, T>>,
        flags: &Option<CompactListInBuffer<ByteBuf<'a>, Flags>>,
    ) -> impl Iterator<Item = PexPeerInfo> + Clone {
        buf.iter()
            .flat_map(|l| l.iter())
            .enumerate()
            .map(|(idx, ip)| PexPeerInfo {
                flags: flags
                    .as_ref()
                    .and_then(|f| f.get(idx).map(|f| f.0))
                    .unwrap_or(0),
                addr: ip.into(),
            })
    }

    pub fn added_peers(&self) -> impl Iterator<Item = PexPeerInfo> + Clone {
        self.added_peers_inner(&self.added, &self.added_f)
            .chain(self.added_peers_inner(&self.added6, &self.added6_f))
    }

    pub fn dropped_peers(&self) -> impl Iterator<Item = PexPeerInfo> + Clone {
        self.added_peers_inner(&self.dropped, &None)
            .chain(self.added_peers_inner(&self.dropped6, &None))
    }
}

impl UtPex<ByteBufOwned> {
    pub fn from_peers(
        peers: impl Iterator<Item = PexPeerInfo> + Clone,
        dropped: impl Iterator<Item = SocketAddr> + Clone,
    ) -> Self {
        let mut message = Self::from_addrs(peers.clone().map(|peer| peer.addr), dropped);
        if message.added.is_some() {
            message.added_f = Some(CompactListInBufferOwned::new_from_iter(
                peers
                    .clone()
                    .filter(|peer| peer.addr.is_ipv4())
                    .map(|peer| Flags(peer.flags)),
            ));
        }
        if message.added6.is_some() {
            message.added6_f = Some(CompactListInBufferOwned::new_from_iter(
                peers
                    .filter(|peer| peer.addr.is_ipv6())
                    .map(|peer| Flags(peer.flags)),
            ));
        }
        return message;
    }

    pub fn from_addrs(
        addrs_live: impl Iterator<Item = SocketAddr> + Clone,
        addrs_closed: impl Iterator<Item = SocketAddr> + Clone,
    ) -> Self {
        fn split(
            addrs: impl Iterator<Item = SocketAddr> + Clone,
        ) -> (
            Option<CompactListInBufferOwned<SocketAddrV4>>,
            Option<CompactListInBufferOwned<SocketAddrV6>>,
        ) {
            let v4 =
                CompactListInBufferOwned::new_from_iter(addrs.clone().filter_map(
                    |addr| match addr {
                        SocketAddr::V4(a) => Some(a),
                        _ => None,
                    },
                ));
            let v6 =
                CompactListInBufferOwned::new_from_iter(addrs.clone().filter_map(
                    |addr| match addr {
                        SocketAddr::V6(a) => Some(a),
                        _ => None,
                    },
                ));
            (
                if v4.is_empty() { None } else { Some(v4) },
                if v6.is_empty() { None } else { Some(v6) },
            )
        }

        let (added, added6) = split(addrs_live);
        let (dropped, dropped6) = split(addrs_closed);

        Self {
            added,
            added6,
            dropped,
            dropped6,
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use bencode::{bencode_serialize_to_writer, from_bytes};
    use buffers::ByteBuf;

    use super::*;

    #[test]
    fn validates_empty_and_overlapping_updates() {
        let empty = UtPex::<ByteBufOwned>::default();
        assert!(empty.as_borrowed().validate(true).is_err());
        let address: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let overlap = UtPex::from_addrs([address].into_iter(), [address].into_iter());
        assert!(overlap.as_borrowed().validate(true).is_err());
        let duplicates = UtPex::from_addrs([address, address].into_iter(), std::iter::empty());
        assert!(duplicates.as_borrowed().validate(true).is_err());
        let duplicates = UtPex::from_addrs(std::iter::empty(), [address, address].into_iter());
        assert!(duplicates.as_borrowed().validate(true).is_err());
    }

    #[test]
    fn flags_follow_their_address_family_and_preserve_unknown_bits() {
        let ipv4 = PexPeerInfo {
            addr: "127.0.0.1:1234".parse().unwrap(),
            flags: 0x16,
        };
        let ipv6 = PexPeerInfo {
            addr: "[::1]:5678".parse().unwrap(),
            flags: 0x82,
        };
        let message = UtPex::from_peers([ipv6, ipv4].into_iter(), std::iter::empty());
        let borrowed = message.as_borrowed();
        assert_eq!(borrowed.validate(false), Ok(()));
        let peers: Vec<_> = borrowed.added_peers().collect();
        assert_eq!(peers[0].addr, ipv4.addr);
        assert_eq!(peers[0].flags, ipv4.flags);
        assert_eq!(peers[1].addr, ipv6.addr);
        assert_eq!(peers[1].flags, ipv6.flags);
    }

    #[test]
    fn validates_flag_cardinality_and_compact_address_lengths() {
        let short_flags = b"d5:added12:\x7f\0\0\x01\x04\xd2\x7f\0\0\x01\x16\x2e7:added.f1:\0e";
        let message = from_bytes::<UtPex<ByteBuf>>(short_flags).unwrap();
        assert!(message.validate(true).is_err());
        assert!(from_bytes::<UtPex<ByteBuf>>(b"d5:added5:abcdee").is_err());
        assert!(from_bytes::<UtPex<ByteBuf>>(b"d6:added617:abcdefghijklmnopqe").is_err());
    }

    #[test]
    fn enforces_combined_family_limits_after_initial_message() {
        let addresses: Vec<SocketAddr> = (1..=51)
            .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
            .collect();
        let initial = UtPex::from_addrs(addresses.iter().copied(), std::iter::empty());
        assert_eq!(initial.as_borrowed().validate(true), Ok(()));
        assert!(initial.as_borrowed().validate(false).is_err());
        let update = UtPex::from_addrs(addresses[..50].iter().copied(), std::iter::empty());
        assert_eq!(update.as_borrowed().validate(false), Ok(()));
        let dropped = UtPex::from_addrs(std::iter::empty(), addresses.iter().copied());
        assert!(dropped.as_borrowed().validate(false).is_err());
        let ipv6: SocketAddr = "[::1]:6789".parse().unwrap();
        let mixed = UtPex::from_addrs(
            addresses[..50].iter().copied().chain([ipv6]),
            std::iter::empty(),
        );
        assert!(mixed.as_borrowed().validate(false).is_err());
    }

    fn decode_hex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2));
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn test_pex_deserialization() {
        let msg = "64353a616464656431323ab99f9d14b56797f969861090373a61646465642e66323a0c00363a616464656436303a383a6164646564362e66303a373a64726f70706564303a383a64726f7070656436303a65";
        let bytes = decode_hex(msg);
        let pex = from_bytes::<UtPex<ByteBuf>>(&bytes).unwrap();
        let addrs: Vec<_> = pex.added_peers().collect();
        assert_eq!(2, addrs.len());
        assert_eq!(
            "185.159.157.20:46439".parse::<SocketAddr>().unwrap(),
            addrs[0].addr
        );
        assert_eq!(12, addrs[0].flags);
        assert_eq!(
            "151.249.105.134:4240".parse::<SocketAddr>().unwrap(),
            addrs[1].addr
        );
        assert_eq!(0, addrs[1].flags);
    }

    #[test]
    fn test_pex_roundtrip() {
        let a1 = "185.159.157.20:46439".parse::<SocketAddr>().unwrap();
        let a2 = "151.249.105.134:4240".parse::<SocketAddr>().unwrap();
        //IPV6
        let aa1 = "[5be8:dde9:7f0b:d5a7:bd01:b3be:9c69:573b]:46439"
            .parse::<SocketAddr>()
            .unwrap();
        let aa2 = "[f16c:f7ec:cfa2:e1c5:9a3c:cb08:801f:36b8]:4240"
            .parse::<SocketAddr>()
            .unwrap();

        let addrs = [a1, aa1, a2, aa2];
        let pex = UtPex::from_addrs(addrs.iter().copied(), addrs.iter().copied());
        let pex = pex.as_borrowed();
        let mut bytes = Vec::new();
        bencode_serialize_to_writer(&pex, &mut bytes).unwrap();
        let pex2 = from_bytes::<UtPex<ByteBuf>>(&bytes).unwrap();
        assert_eq!(4, pex2.added_peers().count());
        assert_eq!(pex.added_peers().count(), pex2.added_peers().count());
        let addrs2: Vec<_> = pex2.added_peers().collect();
        assert_eq!(a1, addrs2[0].addr);
        assert_eq!(a2, addrs2[1].addr);
        assert_eq!(aa1, addrs2[2].addr);
        assert_eq!(aa2, addrs2[3].addr);
        let addrs2: Vec<_> = pex2.dropped_peers().collect();
        assert_eq!(a1, addrs2[0].addr);
        assert_eq!(a2, addrs2[1].addr);
        assert_eq!(aa1, addrs2[2].addr);
        assert_eq!(aa2, addrs2[3].addr);
    }
}
