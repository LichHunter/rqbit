use std::{marker::PhantomData, net::IpAddr};

use buffers::{ByteBuf, ByteBufT};
use librqbit_core::compact_ip::{
    Compact, CompactIpAddr, CompactIpV4, CompactIpV6, CompactSerialize,
};
use serde::{
    Deserializer,
    de::{IgnoredAny, MapAccess, SeqAccess, Visitor},
};
use serde_derive::{Deserialize, Serialize};

use super::PeerExtendedMessageIds;

/// Visitor behind the `lenient_*` helpers. BEP 10 only requires the handshake dictionary to be
/// well-formed bencode; a single optional field with an unexpected type or an out-of-range
/// value must not cost us the whole handshake (and the connection), so such a field is
/// treated as absent. Nested lists and dictionaries are consumed so that decoding continues
/// with the next key.
struct Lenient<T, FromInt, FromBytes> {
    from_int: FromInt,
    from_bytes: FromBytes,
    _out: PhantomData<T>,
}

impl<'de, T, FromInt, FromBytes> Visitor<'de> for Lenient<T, FromInt, FromBytes>
where
    FromInt: FnOnce(i128) -> Option<T>,
    FromBytes: FnOnce(&'de [u8]) -> Option<T>,
{
    type Value = Option<T>;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("any bencode value")
    }

    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
        return Ok((self.from_int)(v.into()));
    }

    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
        return Ok((self.from_int)(v.into()));
    }

    fn visit_borrowed_bytes<E: serde::de::Error>(self, v: &'de [u8]) -> Result<Self::Value, E> {
        return Ok((self.from_bytes)(v));
    }

    fn visit_bytes<E: serde::de::Error>(self, _v: &[u8]) -> Result<Self::Value, E> {
        return Ok(None);
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        return Ok(None);
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        return Ok(None);
    }
}

fn lenient<'de, D, T>(
    deserializer: D,
    from_int: impl FnOnce(i128) -> Option<T>,
    from_bytes: impl FnOnce(&'de [u8]) -> Option<T>,
) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
{
    return deserializer.deserialize_any(Lenient {
        from_int,
        from_bytes,
        _out: PhantomData,
    });
}

/// An optional integer that becomes `None` if it is not an integer or does not fit `T`.
pub(super) fn lenient_int<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: TryFrom<i128>,
{
    return lenient(deserializer, |v| T::try_from(v).ok(), |_| None);
}

/// An optional compact IP that becomes `None` if it is not a byte string of a valid length.
fn lenient_compact<'de, D, T>(deserializer: D) -> Result<Option<Compact<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: CompactSerialize,
{
    return lenient(deserializer, |_| None, |b| T::from_slice(b).map(Compact));
}

/// An optional byte string that becomes `None` if it is not a byte string.
fn lenient_bytes<'de, D, B>(deserializer: D) -> Result<Option<B>, D::Error>
where
    D: Deserializer<'de>,
    B: From<&'de [u8]>,
{
    return lenient(deserializer, |_| None, |b| Some(B::from(b)));
}

#[derive(Deserialize, Serialize, Debug, Default, Eq, PartialEq)]
#[serde(bound(deserialize = "ByteBuf: From<&'de [u8]>"))]
pub struct ExtendedHandshake<ByteBuf: ByteBufT> {
    #[serde(default)]
    pub m: PeerExtendedMessageIds,
    #[serde(
        default,
        deserialize_with = "lenient_int",
        skip_serializing_if = "Option::is_none"
    )]
    pub p: Option<u32>,
    #[serde(
        default,
        deserialize_with = "lenient_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub v: Option<ByteBuf>,
    #[serde(
        default,
        deserialize_with = "lenient_compact",
        skip_serializing_if = "Option::is_none"
    )]
    pub yourip: Option<CompactIpAddr>,
    #[serde(
        default,
        deserialize_with = "lenient_compact",
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv6: Option<CompactIpV6>,
    #[serde(
        default,
        deserialize_with = "lenient_compact",
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4: Option<CompactIpV4>,
    #[serde(
        default,
        deserialize_with = "lenient_int",
        skip_serializing_if = "Option::is_none"
    )]
    pub reqq: Option<u32>,
    #[serde(
        default,
        deserialize_with = "lenient_int",
        skip_serializing_if = "Option::is_none"
    )]
    pub metadata_size: Option<u32>,
    #[serde(
        default,
        deserialize_with = "lenient_int",
        skip_serializing_if = "Option::is_none"
    )]
    pub complete_ago: Option<i32>,
    #[serde(
        default,
        deserialize_with = "lenient_int",
        skip_serializing_if = "Option::is_none"
    )]
    pub upload_only: Option<u32>,
}

impl<ByteBuf: ByteBufT> ExtendedHandshake<ByteBuf> {
    pub fn merge_from(&mut self, update: &Self)
    where
        ByteBuf: Clone,
    {
        self.m.apply_update(update.m);
        self.p = update.p.or(self.p);
        if let Some(version) = &update.v {
            self.v = Some(version.clone());
        }
        self.yourip = update.yourip.or(self.yourip);
        self.ipv6 = update.ipv6.or(self.ipv6);
        self.ipv4 = update.ipv4.or(self.ipv4);
        self.reqq = update.reqq.or(self.reqq);
        self.metadata_size = update.metadata_size.or(self.metadata_size);
        self.complete_ago = update.complete_ago.or(self.complete_ago);
        self.upload_only = update.upload_only.or(self.upload_only);
    }
}

impl ExtendedHandshake<ByteBuf<'_>> {
    pub fn new() -> Self {
        Self {
            m: PeerExtendedMessageIds::my(),
            ..Default::default()
        }
    }

    pub fn peer_extended_messages(&self) -> PeerExtendedMessageIds {
        self.m
    }

    pub fn ip_addr(&self) -> Option<IpAddr> {
        if let Some(ref b) = self.ipv4 {
            return Some(b.0.into());
        }
        if let Some(ref b) = self.ipv6 {
            return Some(b.0.into());
        }
        None
    }

    pub fn port(&self) -> Option<u16> {
        self.p.and_then(|p| u16::try_from(p).ok())
    }
}

#[cfg(test)]
mod tests {
    use bencode::{bencode_serialize_to_writer, from_bytes};
    use buffers::{ByteBuf, ByteBufOwned};

    use super::{ExtendedHandshake, PeerExtendedMessageIds};

    const INITIAL: &[u8] = concat!(
        "d12:complete_agoi12e4:ipv44:abcd4:ipv616:0123456789abcdef",
        "1:md11:ut_metadatai3e6:ut_pexi4ee13:metadata_sizei16384e",
        "1:pi6881e4:reqqi250e11:upload_onlyi1e1:v4:test6:yourip4:efghe"
    )
    .as_bytes();

    fn decode(bytes: &[u8]) -> ExtendedHandshake<ByteBuf<'_>> {
        return from_bytes(bytes).unwrap_or_else(|error| {
            panic!(
                "cannot decode {:?}: {error:?}",
                String::from_utf8_lossy(bytes)
            )
        });
    }

    #[test]
    fn test_default_and_unknown_fields() {
        for fixture in [
            b"de".as_slice(),
            b"d1:mdee",
            b"d1:md8:xx_extrai7eee",
            b"d10:xx_unknownld3:fooi1ee4:testee",
        ] {
            assert_eq!(decode(fixture), ExtendedHandshake::default());
        }
    }

    #[test]
    fn test_published_handshake_format() {
        let handshake =
            decode(b"d1:md11:LT_metadatai1e6:ut_pexi2ee1:pi6881e1:v13:\xc2\xb5Torrent 1.2e");
        assert_eq!(handshake.m.ut_metadata, None);
        assert_eq!(handshake.m.ut_pex, Some(2));
        assert_eq!(handshake.port(), Some(6881));
        assert_eq!(handshake.v.unwrap().as_ref(), b"\xc2\xb5Torrent 1.2");
    }

    #[test]
    fn test_zero_is_distinct_from_omitted_mapping() {
        let update = decode(b"d1:md11:ut_metadatai0eee");
        assert_eq!(update.m.ut_metadata, Some(0));
        assert_eq!(update.m.ut_pex, None);

        let mut encoded = Vec::new();
        bencode_serialize_to_writer(&update, &mut encoded).unwrap();
        assert_eq!(encoded, b"d1:md11:ut_metadatai0eee");
        assert_eq!(decode(&encoded), update);
    }

    #[test]
    fn test_unrelated_updates_preserve_all_known_state() {
        for fixture in [
            b"de".as_slice(),
            b"d1:mdee",
            b"d1:md8:xx_extrai7eee",
            b"d1:md8:xx_extrad3:fooi1eee10:xx_unknownld3:fooi1ee4:testee",
        ] {
            let mut state = decode(INITIAL);
            state.merge_from(&decode(fixture));
            assert_eq!(state, decode(INITIAL));
        }
    }

    #[test]
    fn test_mapping_updates_are_additive() {
        let mut state = decode(INITIAL);
        state.merge_from(&decode(b"d1:md6:ut_pexi9eee"));
        assert_eq!(state.m.ut_metadata, Some(3));
        assert_eq!(state.m.ut_pex, Some(9));

        state.merge_from(&decode(b"d1:md11:ut_metadatai8eee"));
        let mut expected = decode(INITIAL);
        expected.m = PeerExtendedMessageIds {
            ut_metadata: Some(8),
            ut_pex: Some(9),
            lt_donthave: None,
            ut_holepunch: None,
        };
        assert_eq!(state, expected);
    }

    #[test]
    fn test_disable_and_reenable_each_extension() {
        let mut state = decode(INITIAL);
        state.merge_from(&decode(b"d1:md11:ut_metadatai0eee"));
        assert_eq!(state.m.ut_metadata, None);
        assert_eq!(state.m.ut_pex, Some(4));

        state.merge_from(&decode(b"d1:md6:ut_pexi0eee"));
        assert_eq!(state.m, PeerExtendedMessageIds::default());

        state.merge_from(&decode(b"d1:md11:ut_metadatai8eee"));
        assert_eq!(state.m.ut_metadata, Some(8));
        assert_eq!(state.m.ut_pex, None);

        state.merge_from(&decode(b"d1:md6:ut_pexi9eee"));
        assert_eq!(state.m.ut_metadata, Some(8));
        assert_eq!(state.m.ut_pex, Some(9));
    }

    #[test]
    fn test_omitted_mapping_preserves_ids_and_updates_optional_fields() {
        let mut state = decode(INITIAL);
        state.merge_from(&decode(b"d1:pi0e4:reqqi0e1:v0:e"));
        let mut expected = decode(INITIAL);
        expected.p = Some(0);
        expected.reqq = Some(0);
        expected.v = Some(b"".as_slice().into());
        assert_eq!(state, expected);
    }

    #[test]
    fn test_present_optional_fields_replace_previous_values() {
        let mut state = decode(INITIAL);
        let update = decode(
            concat!(
                "d12:complete_agoi0e4:ipv44:efgh4:ipv616:fedcba9876543210",
                "13:metadata_sizei0e1:pi6882e4:reqqi0e11:upload_onlyi0e",
                "1:v7:updated6:yourip4:abcde"
            )
            .as_bytes(),
        );
        state.merge_from(&update);
        let mut expected = update;
        expected.m = decode(INITIAL).m;
        assert_eq!(state, expected);
    }

    #[test]
    fn test_owned_handshake_merge() {
        let mut state: ExtendedHandshake<ByteBufOwned> = from_bytes(INITIAL).unwrap();
        let update = from_bytes(b"d1:md6:ut_pexi0ee1:v7:updatede").unwrap();
        state.merge_from(&update);
        assert_eq!(state.m.ut_metadata, Some(3));
        assert_eq!(state.m.ut_pex, None);
        assert_eq!(state.v.unwrap().as_ref(), b"updated");
        assert_eq!(state.metadata_size, Some(16384));
    }

    #[test]
    fn test_upload_only_optional_roundtrip_preserves_public_types() {
        for upload_only in [None, Some(0), Some(1), Some(u32::MAX)] {
            let handshake = ExtendedHandshake::<ByteBuf<'_>> {
                upload_only,
                ..Default::default()
            };
            let mut encoded = Vec::new();
            bencode_serialize_to_writer(&handshake, &mut encoded).unwrap();
            let expected = match upload_only {
                None => "d1:mdee".to_owned(),
                Some(value) => format!("d1:mde11:upload_onlyi{value}ee"),
            };
            assert_eq!(encoded, expected.as_bytes());
            assert_eq!(decode(&encoded), handshake);
        }
    }

    #[test]
    fn test_upload_only_merge_preserves_omission_and_zero_clears_meaning() {
        let mut state = decode(b"d11:upload_onlyi1ee");
        for fixture in [b"de".as_slice(), b"d1:mdee", b"d1:pi6881ee"] {
            state.merge_from(&decode(fixture));
            assert_eq!(state.upload_only, Some(1));
        }

        state.merge_from(&decode(b"d11:upload_onlyi0ee"));
        assert_eq!(state.upload_only, Some(0));
        state.merge_from(&decode(b"de"));
        assert_eq!(state.upload_only, Some(0));

        let mut encoded = Vec::new();
        bencode_serialize_to_writer(&state, &mut encoded).unwrap();
        assert_eq!(encoded, b"d1:mde1:pi6881e11:upload_onlyi0ee");
        assert_eq!(decode(&encoded), state);

        state.merge_from(&decode(b"d11:upload_onlyi1ee"));
        assert_eq!(state.upload_only, Some(1));
    }

    #[test]
    fn test_complete_ago_signed_type_and_merge_are_preserved() {
        let mut state = decode(b"d12:complete_agoi-1ee");
        let complete_ago: Option<i32> = state.complete_ago;
        assert_eq!(complete_ago, Some(-1));
        state.merge_from(&decode(b"d11:upload_onlyi1ee"));
        assert_eq!(state.complete_ago, Some(-1));

        let mut encoded = Vec::new();
        bencode_serialize_to_writer(&state, &mut encoded).unwrap();
        assert_eq!(encoded, b"d12:complete_agoi-1e1:mde11:upload_onlyi1ee");
        assert_eq!(decode(&encoded), state);

        state.merge_from(&decode(b"d12:complete_agoi0ee"));
        assert_eq!(state.complete_ago, Some(0));
    }

    #[test]
    fn test_malformed_optional_scalar_becomes_none_and_rest_is_kept() {
        for (fixture, check) in [
            (
                b"d1:md6:ut_pexi4ee1:p3:abc4:reqqi250ee".as_slice(),
                (None, Some(250), None),
            ),
            (b"d1:pi-1e4:reqqi250ee", (None, Some(250), None)),
            (b"d1:pi70000e4:reqqi250ee", (Some(70000), Some(250), None)),
            (
                b"d1:pl1:ai1ee4:reqqi250e11:upload_onlyi1ee",
                (None, Some(250), Some(1)),
            ),
            (
                b"d1:pd1:ai1ee4:reqqi250e11:upload_onlyi1ee",
                (None, Some(250), Some(1)),
            ),
            (
                b"d4:reqqi1099511627776e11:upload_onlyi1ee",
                (None, None, Some(1)),
            ),
            (b"d4:reqqi-5e11:upload_onlyi1ee", (None, None, Some(1))),
            (b"d4:reqq3:abc11:upload_onlyi1ee", (None, None, Some(1))),
            (b"d11:upload_onlyi-1e4:reqqi7ee", (None, Some(7), None)),
            (b"d11:upload_only1:x4:reqqi7ee", (None, Some(7), None)),
        ] {
            let handshake = decode(fixture);
            assert_eq!(
                (handshake.p, handshake.reqq, handshake.upload_only),
                check,
                "{}",
                String::from_utf8_lossy(fixture)
            );
        }
    }

    #[test]
    fn test_malformed_optional_fields_keep_mapping_and_other_fields() {
        let handshake = decode(
            concat!(
                "d12:complete_agoi4294967296e4:ipv44:abcd",
                "1:md11:ut_metadatai3e6:ut_pexi4ee13:metadata_sizei-1e",
                "1:pl1:ae4:reqqi1099511627776e11:upload_only1:x1:vi5e",
                "6:yourip5:abcdee"
            )
            .as_bytes(),
        );
        assert_eq!(handshake.m.ut_metadata, Some(3));
        assert_eq!(handshake.m.ut_pex, Some(4));
        assert_eq!(handshake.complete_ago, None);
        assert_eq!(handshake.ipv4.map(|ip| ip.0.octets()), Some(*b"abcd"));
        assert_eq!(handshake.metadata_size, None);
        assert_eq!(handshake.p, None);
        assert_eq!(handshake.reqq, None);
        assert_eq!(handshake.upload_only, None);
        assert_eq!(handshake.v, None);
        assert_eq!(handshake.yourip, None);
    }

    #[test]
    fn test_malformed_compact_ips_and_version_become_none() {
        for fixture in [
            b"d4:ipv45:abcde4:ipv615:0123456789abcde6:yourip5:abcdee".as_slice(),
            b"d4:ipv4i1e4:ipv6l1:ae6:youripdee",
            b"d4:ipv40:4:ipv60:6:yourip0:e",
        ] {
            let handshake = decode(fixture);
            assert_eq!(handshake.yourip, None);
            assert_eq!(handshake.ipv6, None);
        }
        // metadata_size beyond u32 must not be truncated into a bogus value.
        assert_eq!(
            decode(b"d13:metadata_sizei4294967296ee").metadata_size,
            None
        );
        assert_eq!(
            decode(b"d13:metadata_sizei4294967295ee").metadata_size,
            Some(u32::MAX)
        );
        assert_eq!(decode(b"d1:vl1:aee").v, None);
        let owned: ExtendedHandshake<ByteBufOwned> = from_bytes(b"d1:vi1e4:reqqi3ee").unwrap();
        assert_eq!((owned.v, owned.reqq), (None, Some(3)));
    }

    #[test]
    fn test_malformed_mapping_entry_only_drops_that_entry() {
        for fixture in [
            b"d1:md11:ut_metadatai3e6:ut_pex3:abce1:pi6881ee".as_slice(),
            b"d1:md11:ut_metadatai3e6:ut_pexi300ee1:pi6881ee",
            b"d1:md11:ut_metadatai3e6:ut_pexi-1ee1:pi6881ee",
            b"d1:md11:ut_metadatai3e6:ut_pexl1:aee1:pi6881ee",
            b"d1:md11:ut_metadatai3e6:ut_pexd1:ai1eee1:pi6881ee",
        ] {
            let handshake = decode(fixture);
            assert_eq!(handshake.m.ut_metadata, Some(3));
            assert_eq!(handshake.m.ut_pex, None);
            assert_eq!(handshake.port(), Some(6881));
        }

        // A bad entry in an update leaves the previously negotiated id alone.
        let mut state = decode(INITIAL);
        state.merge_from(&decode(b"d1:md6:ut_pex3:abc11:ut_metadatai8eee"));
        assert_eq!(state.m.ut_metadata, Some(8));
        assert_eq!(state.m.ut_pex, Some(4));

        // 255 is the largest valid id.
        assert_eq!(decode(b"d1:md6:ut_pexi255eee").m.ut_pex, Some(255));
    }
}
