use std::{collections::HashMap, fmt::Display, marker::PhantomData};

use buffers::{ByteBuf, ByteBufOwned};
use bytes::Bytes;
use clone_to_owned::CloneToOwned;
use serde::{Deserialize, Deserializer, Serialize};

use crate::deserialize::from_bytes;

pub fn dyn_from_bytes<'de, BufT>(
    buf: &'de [u8],
) -> Result<BencodeValue<BufT>, crate::deserialize::ErrorWithContext<'de>>
where
    BufT: From<&'de [u8]> + std::hash::Hash + Eq,
{
    from_bytes(buf)
}

impl<BufT: serde::Serialize + Eq + std::hash::Hash> serde::Serialize for BencodeValue<BufT> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            BencodeValue::Bytes(b) => b.serialize(serializer),
            BencodeValue::Integer(v) => v.serialize(serializer),
            BencodeValue::List(l) => l.serialize(serializer),
            BencodeValue::Dict(d) => d.serialize(serializer),
        }
    }
}

impl<'de, BufT> serde::de::Deserialize<'de> for BencodeValue<BufT>
where
    BufT: From<&'de [u8]> + std::hash::Hash + Eq,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Visitor<BufT> {
            buftype: PhantomData<BufT>,
        }

        impl<'de, BufT> serde::de::Visitor<'de> for Visitor<BufT>
        where
            BufT: From<&'de [u8]> + std::hash::Hash + Eq,
        {
            type Value = BencodeValue<BufT>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(formatter, "a bencode value")
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(BencodeValue::Integer(v))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut v = Vec::new();
                while let Some(value) = seq.next_element()? {
                    v.push(value);
                }
                Ok(BencodeValue::List(v))
            }

            fn visit_borrowed_bytes<E>(self, v: &'de [u8]) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(BencodeValue::Bytes(BufT::from(v)))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut hmap = HashMap::new();
                while let Some(key) = map.next_key::<&'de [u8]>()? {
                    let value = map.next_value()?;
                    hmap.insert(BufT::from(key), value);
                }
                Ok(BencodeValue::Dict(hmap))
            }
        }

        deserializer.deserialize_any(Visitor {
            buftype: PhantomData,
        })
    }
}

// A dynamic value when we don't know exactly what we are deserializing.
// Useful for debugging.

#[derive(PartialEq, Eq)]
pub enum BencodeValue<BufT: std::hash::Hash + Eq> {
    Bytes(BufT),
    Integer(i64),
    List(Vec<BencodeValue<BufT>>),
    Dict(HashMap<BufT, BencodeValue<BufT>>),
}

impl<BufT: std::fmt::Debug + std::hash::Hash + Eq> std::fmt::Debug for BencodeValue<BufT> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BencodeValue::Bytes(b) => std::fmt::Debug::fmt(b, f),
            BencodeValue::Integer(i) => std::fmt::Debug::fmt(i, f),
            BencodeValue::List(l) => std::fmt::Debug::fmt(l, f),
            BencodeValue::Dict(d) => std::fmt::Debug::fmt(d, f),
        }
    }
}

impl<BufT> CloneToOwned for BencodeValue<BufT>
where
    BufT: CloneToOwned + std::hash::Hash + Eq,
    <BufT as CloneToOwned>::Target: Eq + std::hash::Hash,
{
    type Target = BencodeValue<<BufT as CloneToOwned>::Target>;

    fn clone_to_owned(&self, within_buffer: Option<&Bytes>) -> Self::Target {
        match self {
            BencodeValue::Bytes(b) => BencodeValue::Bytes(b.clone_to_owned(within_buffer)),
            BencodeValue::Integer(i) => BencodeValue::Integer(*i),
            BencodeValue::List(l) => BencodeValue::List(l.clone_to_owned(within_buffer)),
            BencodeValue::Dict(d) => BencodeValue::Dict(d.clone_to_owned(within_buffer)),
        }
    }
}

pub type BencodeValueBorrowed<'a> = BencodeValue<ByteBuf<'a>>;
pub type BencodeValueOwned = BencodeValue<ByteBufOwned>;

// A wrapper to deserialize dyn values as strings.
#[derive(PartialEq, Eq, Hash)]
pub struct AsDisplay<T>(T);

impl<'de, T> From<&'de [u8]> for AsDisplay<T>
where
    T: From<&'de [u8]>,
{
    fn from(value: &'de [u8]) -> Self {
        Self(T::from(value))
    }
}

impl<T> Serialize for AsDisplay<T>
where
    T: Display,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&format!("{}", self.0))
    }
}

impl<'de, T> Deserialize<'de> for AsDisplay<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = T::deserialize(deserializer)?;
        Ok(AsDisplay(value))
    }
}

#[cfg(test)]
mod tests {
    use crate::serialize::bencode_serialize_to_writer;

    use super::*;
    use serde::Serialize;
    use std::io::Read;

    #[test]
    fn test_deserialize_torrent_dyn() {
        let mut buf = Vec::new();
        let filename = "../librqbit/resources/ubuntu-21.04-desktop-amd64.iso.torrent";
        std::fs::File::open(filename)
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();

        let torrent_borrowed: BencodeValueBorrowed = from_bytes(&buf).unwrap();
        let torrent_owned: BencodeValueOwned = from_bytes(&buf).unwrap();
        dbg!(torrent_borrowed);
        dbg!(torrent_owned);
    }

    #[test]
    fn test_serialize_torrent_dyn() {
        let mut buf = Vec::new();
        let filename = "../librqbit/resources/ubuntu-21.04-desktop-amd64.iso.torrent";
        std::fs::File::open(filename)
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();

        let torrent: BencodeValueBorrowed = from_bytes(&buf).unwrap();

        let mut buf = Vec::<u8>::new();
        bencode_serialize_to_writer(&torrent, &mut buf).unwrap();

        let new_torrent = from_bytes(&buf).unwrap();
        assert_eq!(torrent, new_torrent);
    }

    #[test]
    fn test_serialize_struct_with_option() {
        #[derive(Serialize)]
        struct Test {
            f1: i64,
            #[serde(skip_serializing_if = "Option::is_none")]
            missing: Option<i64>,
        }
        let test = Test {
            f1: 100,
            missing: None,
        };
        let mut buf = Vec::<u8>::new();
        bencode_serialize_to_writer(&test, &mut buf).unwrap();
        assert_eq!(&buf, b"d2:f1i100ee");
    }

    #[test]
    fn checked_signed_integers_preserve_boundaries_and_reject_overflow() {
        macro_rules! check {
            ($($integer:ty),+ $(,)?) => {
                $(
                    assert_eq!(
                        from_bytes::<$integer>(format!("i{}e", <$integer>::MIN).as_bytes()).unwrap(),
                        <$integer>::MIN
                    );
                    assert_eq!(
                        from_bytes::<$integer>(format!("i{}e", <$integer>::MAX).as_bytes()).unwrap(),
                        <$integer>::MAX
                    );
                    assert!(from_bytes::<$integer>(format!("i{}0e", <$integer>::MIN).as_bytes()).is_err());
                    assert!(from_bytes::<$integer>(format!("i{}0e", <$integer>::MAX).as_bytes()).is_err());
                    assert!(from_bytes::<$integer>(format!("i{}e", "9".repeat(4096)).as_bytes()).is_err());
                    assert!(from_bytes::<$integer>(format!("i-{}e", "9".repeat(4096)).as_bytes()).is_err());
                )+
            };
        }
        check!(i8, i16, i32, i64, i128, isize);
    }

    #[test]
    fn checked_unsigned_integers_preserve_boundaries_and_reject_overflow() {
        macro_rules! check {
            ($($integer:ty),+ $(,)?) => {
                $(
                    assert_eq!(from_bytes::<$integer>(b"i0e").unwrap(), 0);
                    assert_eq!(
                        from_bytes::<$integer>(format!("i{}e", <$integer>::MAX).as_bytes()).unwrap(),
                        <$integer>::MAX
                    );
                    assert!(from_bytes::<$integer>(b"i-1e").is_err());
                    assert!(from_bytes::<$integer>(format!("i{}0e", <$integer>::MAX).as_bytes()).is_err());
                    assert!(from_bytes::<$integer>(format!("i{}e", "9".repeat(4096)).as_bytes()).is_err());
                    assert!(from_bytes::<$integer>(format!("i-{}e", "9".repeat(4096)).as_bytes()).is_err());
                )+
            };
        }
        check!(u8, u16, u32, u64, u128, usize);
    }

    #[test]
    fn checked_integers_reject_one_past_each_fixed_width_boundary() {
        assert!(from_bytes::<u8>(b"i256e").is_err());
        assert!(from_bytes::<u16>(b"i65536e").is_err());
        assert!(from_bytes::<u32>(b"i4294967296e").is_err());
        assert!(from_bytes::<u64>(b"i18446744073709551616e").is_err());
        assert!(from_bytes::<u128>(b"i340282366920938463463374607431768211456e").is_err());
        assert!(from_bytes::<i8>(b"i128e").is_err());
        assert!(from_bytes::<i8>(b"i-129e").is_err());
        assert!(from_bytes::<i16>(b"i32768e").is_err());
        assert!(from_bytes::<i16>(b"i-32769e").is_err());
        assert!(from_bytes::<i32>(b"i2147483648e").is_err());
        assert!(from_bytes::<i32>(b"i-2147483649e").is_err());
        assert!(from_bytes::<i64>(b"i9223372036854775808e").is_err());
        assert!(from_bytes::<i64>(b"i-9223372036854775809e").is_err());
        assert!(from_bytes::<i128>(b"i170141183460469231731687303715884105728e").is_err());
        assert!(from_bytes::<i128>(b"i-170141183460469231731687303715884105729e").is_err());
    }

    #[test]
    fn checked_boolean_integers_do_not_wrap_or_panic() {
        assert!(!from_bytes::<bool>(b"i0e").unwrap());
        assert!(from_bytes::<bool>(b"i1e").unwrap());
        for invalid in [b"i2e".as_slice(), b"i256e", b"i257e", b"i-1e"] {
            assert!(from_bytes::<bool>(invalid).is_err());
        }
        assert!(from_bytes::<bool>(format!("i{}e", "9".repeat(4096)).as_bytes()).is_err());
    }

    #[test]
    #[allow(clippy::needless_return)]
    fn dynamic_integer_dispatch_preserves_signed_values_and_large_unsigned_values() {
        struct IntegerVisitor;

        impl<'de> serde::de::Visitor<'de> for IntegerVisitor {
            type Value = (Option<i64>, Option<u64>);

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                return formatter.write_str("a signed or unsigned integer");
            }

            fn visit_i64<Error>(self, value: i64) -> Result<Self::Value, Error>
            where
                Error: serde::de::Error,
            {
                return Ok((Some(value), None));
            }

            fn visit_u64<Error>(self, value: u64) -> Result<Self::Value, Error>
            where
                Error: serde::de::Error,
            {
                return Ok((None, Some(value)));
            }
        }

        for (bytes, expected) in [
            (b"i0e".as_slice(), (Some(0), None)),
            (b"i42e", (Some(42), None)),
            (b"i-1e", (Some(-1), None)),
            (b"i-9223372036854775808e", (Some(i64::MIN), None)),
            (b"i9223372036854775807e", (Some(i64::MAX), None)),
            (b"i9223372036854775808e", (None, Some(i64::MAX as u64 + 1))),
            (b"i18446744073709551615e", (None, Some(u64::MAX))),
        ] {
            let mut deserializer = crate::BencodeDeserializer::new_from_buf(bytes);
            assert_eq!(
                serde::de::Deserializer::deserialize_any(&mut deserializer, IntegerVisitor)
                    .unwrap(),
                expected
            );
            assert!(deserializer.into_remaining().is_empty());
        }
        assert_eq!(
            from_bytes::<BencodeValueBorrowed>(b"i42e").unwrap(),
            BencodeValue::Integer(42)
        );
        assert_eq!(
            from_bytes::<BencodeValueBorrowed>(b"i-9223372036854775808e").unwrap(),
            BencodeValue::Integer(i64::MIN)
        );
    }

    #[test]
    fn ignored_unknown_nested_integers_accept_full_u64_and_i64_ranges() {
        #[derive(serde_derive::Deserialize)]
        struct TrackerErrorProbe {
            #[serde(rename = "failure reason")]
            failure_reason: Option<String>,
        }

        let scrape = format!(
            "d5:filesd20:{}d8:completei{}e10:downloadedi{}e10:incompletei{}eeee",
            "x".repeat(20),
            u64::MAX,
            u64::MAX,
            u64::MAX,
        );
        let probe = from_bytes::<TrackerErrorProbe>(scrape.as_bytes()).unwrap();
        assert!(probe.failure_reason.is_none());
        let nested = format!("d7:ignoredli{}ei{}eee", u64::MAX, i64::MIN);
        let probe = from_bytes::<TrackerErrorProbe>(nested.as_bytes()).unwrap();
        assert!(probe.failure_reason.is_none());
        for bytes in [
            b"i18446744073709551615e".as_slice(),
            b"i-9223372036854775808e",
        ] {
            assert!(from_bytes::<serde::de::IgnoredAny>(bytes).is_ok());
        }
        let huge = "9".repeat(4096);
        for integer in [
            "18446744073709551616",
            "-9223372036854775809",
            huge.as_str(),
        ] {
            let unknown = format!("d7:ignoredi{integer}ee");
            assert!(from_bytes::<TrackerErrorProbe>(unknown.as_bytes()).is_err());
            let nested = format!("d7:ignoredli{integer}eee");
            assert!(from_bytes::<TrackerErrorProbe>(nested.as_bytes()).is_err());
            assert!(
                from_bytes::<serde::de::IgnoredAny>(format!("i{integer}e").as_bytes()).is_err()
            );
        }
    }

    #[test]
    fn checked_integer_parsing_rejects_missing_digits_and_delimiters() {
        for invalid in [
            b"ie".as_slice(),
            b"i-e",
            b"i+e",
            b"i+1e",
            b"i1",
            b"i-1",
            b"i1xe",
            b"i 1e",
            b"i--1e",
        ] {
            assert!(from_bytes::<i64>(invalid).is_err());
            assert!(from_bytes::<u64>(invalid).is_err());
            assert!(from_bytes::<serde::de::IgnoredAny>(invalid).is_err());
        }
        let (value, rest) =
            crate::from_bytes_with_rest::<u64>(b"i18446744073709551615etail").unwrap();
        assert_eq!(value, u64::MAX);
        assert_eq!(rest, b"tail");
        let (value, rest) =
            crate::from_bytes_with_rest::<i64>(b"i-9223372036854775808etail").unwrap();
        assert_eq!(value, i64::MIN);
        assert_eq!(rest, b"tail");
    }

    #[test]
    fn checked_byte_string_lengths_reject_overflow_without_truncation() {
        assert_eq!(from_bytes::<ByteBuf<'_>>(b"0:").unwrap(), ByteBuf(b""));
        assert_eq!(from_bytes::<ByteBuf<'_>>(b"1:x").unwrap(), ByteBuf(b"x"));
        for prefix in [format!("{}0", usize::MAX), "9".repeat(4096)] {
            let bytes = format!("{prefix}:x");
            assert!(from_bytes::<ByteBuf<'_>>(bytes.as_bytes()).is_err());
            assert!(from_bytes::<serde::de::IgnoredAny>(bytes.as_bytes()).is_err());
        }
        let bytes = format!("{}:x", usize::MAX);
        assert!(from_bytes::<ByteBuf<'_>>(bytes.as_bytes()).is_err());
    }
}
