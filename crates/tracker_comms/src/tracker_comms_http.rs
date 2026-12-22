#![allow(clippy::needless_return)]

use buffers::ByteBuf;
use itertools::Either;
use serde::Deserializer;
use serde_derive::Deserialize;
use serde_with::serde_as;
use std::{
    collections::{BTreeMap, BTreeSet},
    marker::PhantomData,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    time::Duration,
};
use url::Url;

use crate::{ScrapeResponse, ScrapeStats, TrackerFailure, TrackerRetry};

use librqbit_core::{
    compact_ip::{CompactListInBuffer, CompactSerialize, CompactSerializeFixedLen},
    hash_id::Id20,
};

#[derive(Clone, Copy)]
pub enum TrackerRequestEvent {
    Started,
    #[allow(dead_code)]
    Stopped,
    #[allow(dead_code)]
    Completed,
    Paused,
}

pub struct TrackerRequest<'a> {
    pub info_hash: &'a Id20,
    pub peer_id: &'a Id20,
    pub event: Option<TrackerRequestEvent>,
    pub port: u16,
    pub uploaded: u64,
    pub downloaded: u64,
    pub left: u64,
    pub compact: bool,
    pub no_peer_id: bool,

    pub ip: Option<IpAddr>,
    pub numwant: Option<usize>,
    pub key: Option<u32>,
    pub trackerid: Option<&'a str>,
}

#[derive(Deserialize, Debug)]
pub struct TrackerError<'a> {
    #[serde(rename = "failure reason", borrow)]
    pub failure_reason: ByteBuf<'a>,
    #[serde(rename = "retry in", default, deserialize_with = "deserialize_retry")]
    pub retry_in: Option<TrackerRetry>,
}

fn deserialize_retry<'de, D>(deserializer: D) -> Result<Option<TrackerRetry>, D::Error>
where
    D: Deserializer<'de>,
{
    use bencode::BencodeValue;

    let value: BencodeValue<ByteBuf<'de>> = serde::Deserialize::deserialize(deserializer)?;
    let minutes = match value {
        BencodeValue::Integer(minutes) => u64::try_from(minutes).ok(),
        BencodeValue::Bytes(bytes) if bytes.0 == b"never" => {
            return Ok(Some(TrackerRetry::Never));
        }
        BencodeValue::Bytes(bytes)
            if !bytes.0.is_empty() && bytes.0.iter().all(u8::is_ascii_digit) =>
        {
            std::str::from_utf8(bytes.0)
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
        }
        _ => None,
    };
    return Ok(minutes
        .filter(|minutes| *minutes > 0)
        .and_then(|minutes| minutes.checked_mul(60))
        .map(|seconds| TrackerRetry::After(Duration::from_secs(seconds))));
}

pub(crate) fn parse_failure(bytes: &[u8]) -> Option<TrackerFailure> {
    let failure = bencode::from_bytes::<TrackerError<'_>>(bytes).ok()?;
    return Some(TrackerFailure {
        reason: String::from_utf8_lossy(failure.failure_reason.0).into_owned(),
        retry: failure.retry_in,
    });
}

fn deserialize_external_ip<'de, D>(deserializer: D) -> Result<Option<IpAddr>, D::Error>
where
    D: Deserializer<'de>,
{
    let value: bencode::BencodeValue<ByteBuf<'de>> = serde::Deserialize::deserialize(deserializer)?;
    let bencode::BencodeValue::Bytes(bytes) = value else {
        return Ok(None);
    };
    let address = match bytes.0.len() {
        4 => {
            let mut octets = [0; 4];
            octets.copy_from_slice(bytes.0);
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        16 => {
            let mut octets = [0; 16];
            octets.copy_from_slice(bytes.0);
            let address = Ipv6Addr::from(octets);
            Some(match address.to_ipv4_mapped() {
                Some(address) => IpAddr::V4(address),
                None => IpAddr::V6(address),
            })
        }
        _ => None,
    };
    return Ok(address);
}

pub(crate) const MAX_SCRAPE_HASHES: usize = 64;

fn validate_scrape_hashes(hashes: &[Id20]) -> anyhow::Result<BTreeSet<Id20>> {
    anyhow::ensure!(
        !hashes.is_empty() && hashes.len() <= MAX_SCRAPE_HASHES,
        "HTTP scrape requires between 1 and {MAX_SCRAPE_HASHES} info hashes"
    );
    let unique: BTreeSet<_> = hashes.iter().copied().collect();
    anyhow::ensure!(unique.len() == hashes.len(), "duplicate scrape info hash");
    return Ok(unique);
}

pub(crate) fn scrape_url(announce: &Url) -> anyhow::Result<Url> {
    let path = announce.path();
    let position = path
        .find("announce")
        .ok_or_else(|| anyhow::anyhow!("announce URL path has no scrape endpoint"))?;
    let mut path = path.to_owned();
    path.replace_range(position..position + "announce".len(), "scrape");
    let mut scrape = announce.clone();
    scrape.set_path(&path);
    scrape.set_fragment(None);
    return Ok(scrape);
}

pub(crate) fn scrape_query(url: &Url, hashes: &[Id20]) -> anyhow::Result<Url> {
    validate_scrape_hashes(hashes)?;
    let mut query = url.query().unwrap_or_default().to_owned();
    for info_hash in hashes {
        if !query.is_empty() {
            query.push('&');
        }
        query.push_str("info_hash=");
        query.push_str(urlencoding::encode_binary(&info_hash.0).as_ref());
    }
    let mut scrape = url.clone();
    scrape.set_query(Some(&query));
    scrape.set_fragment(None);
    return Ok(scrape);
}

#[derive(Deserialize)]
struct HttpScrapeStats {
    complete: u64,
    downloaded: u64,
    incomplete: u64,
}

#[derive(Deserialize)]
struct HttpScrapeFlags {
    min_request_interval: Option<u64>,
}

#[derive(Deserialize)]
struct HttpScrapeResponse {
    files: BTreeMap<Id20, HttpScrapeStats>,
    flags: Option<HttpScrapeFlags>,
}

pub(crate) fn parse_scrape(bytes: &[u8], hashes: &[Id20]) -> anyhow::Result<ScrapeResponse> {
    let requested = validate_scrape_hashes(hashes)?;
    if let Some(failure) = parse_failure(bytes) {
        return Err(anyhow::Error::new(failure));
    }
    let response = bencode::from_bytes::<HttpScrapeResponse>(bytes)
        .map_err(|_| anyhow::anyhow!("invalid HTTP scrape response"))?;
    let files: BTreeMap<_, _> = response
        .files
        .into_iter()
        .filter(|(info_hash, _)| requested.contains(info_hash))
        .map(|(info_hash, stats)| {
            (
                info_hash,
                ScrapeStats {
                    complete: stats.complete,
                    downloaded: stats.downloaded,
                    incomplete: stats.incomplete,
                },
            )
        })
        .collect();
    anyhow::ensure!(
        files.len() == requested.len(),
        "HTTP scrape response is missing requested info hashes"
    );
    return Ok(ScrapeResponse {
        files,
        min_request_interval: response
            .flags
            .and_then(|flags| flags.min_request_interval)
            .map(Duration::from_secs),
    });
}

pub enum Peers<'a, AddrType> {
    DictPeers(Vec<SocketAddr>),
    Compact(CompactListInBuffer<ByteBuf<'a>, AddrType>),
}

impl<'a, AddrType> std::fmt::Debug for Peers<'a, AddrType>
where
    AddrType:
        std::fmt::Debug + CompactSerialize + CompactSerializeFixedLen + Copy + Into<SocketAddr>,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a, AddrType> Default for Peers<'a, AddrType> {
    fn default() -> Self {
        Self::DictPeers(Default::default())
    }
}

impl<'a, AddrType> Peers<'a, AddrType>
where
    AddrType: CompactSerialize + CompactSerializeFixedLen + Copy + Into<SocketAddr>,
{
    fn iter(&self) -> impl Iterator<Item = SocketAddr> {
        match self {
            Peers::DictPeers(a) => Either::Left(a.iter().copied()),
            Peers::Compact(l) => Either::Right(l.iter().map(Into::into)),
        }
    }
}

impl<'a, 'de, AddrType> serde::de::Deserialize<'de> for Peers<'a, AddrType>
where
    AddrType: CompactSerialize + CompactSerializeFixedLen + Into<SocketAddr> + 'static,
    'de: 'a,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[serde_as]
        #[derive(Deserialize)]
        struct DictPeer {
            #[serde_as(as = "serde_with::DisplayFromStr")]
            ip: IpAddr,
            port: u16,
        }

        struct Visitor<'a, 'de, AddrType> {
            phantom: std::marker::PhantomData<&'de &'a AddrType>,
        }
        impl<'a, 'de, AddrType> serde::de::Visitor<'de> for Visitor<'a, 'de, AddrType>
        where
            AddrType: CompactSerialize + CompactSerializeFixedLen + Into<SocketAddr>,
        {
            type Value = Peers<'de, AddrType>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a list of peers in dict or compact format")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut addrs = Vec::new();
                while let Some(peer) = seq.next_element::<DictPeer>()? {
                    addrs.push(SocketAddr::from((peer.ip, peer.port)))
                }
                Ok(Peers::DictPeers(addrs))
            }

            fn visit_borrowed_bytes<E>(self, v: &'de [u8]) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if !v.len().is_multiple_of(AddrType::fixed_len()) {
                    return Err(E::custom("invalid compact peer list length"));
                }
                Ok(Peers::Compact(CompactListInBuffer::new_from_buf(v.into())))
            }
        }
        deserializer.deserialize_any(Visitor {
            phantom: PhantomData,
        })
    }
}

#[derive(Deserialize, Debug)]
pub struct TrackerResponse<'a> {
    #[allow(dead_code)]
    #[serde(rename = "warning message", borrow)]
    pub warning_message: Option<ByteBuf<'a>>,
    #[allow(dead_code)]
    #[serde(default)]
    pub complete: u64,
    pub interval: u64,
    #[allow(dead_code)]
    #[serde(rename = "min interval")]
    pub min_interval: Option<u64>,
    #[allow(dead_code)]
    pub tracker_id: Option<ByteBuf<'a>>,
    #[allow(dead_code)]
    #[serde(default)]
    pub incomplete: u64,
    #[serde(default, borrow)]
    pub peers: Peers<'a, SocketAddrV4>,
    #[serde(default, borrow)]
    pub peers6: Peers<'a, SocketAddrV6>,
    #[serde(
        rename = "external ip",
        default,
        deserialize_with = "deserialize_external_ip"
    )]
    pub external_ip: Option<IpAddr>,
}

impl TrackerResponse<'_> {
    pub fn iter_peers(&self) -> impl Iterator<Item = SocketAddr> {
        self.peers.iter().chain(self.peers6.iter())
    }
}

impl TrackerRequest<'_> {
    pub fn as_querystring(&self) -> String {
        use std::fmt::Write;
        use urlencoding as u;
        let mut s = String::new();
        s.push_str("info_hash=");
        s.push_str(u::encode_binary(&self.info_hash.0).as_ref());
        s.push_str("&peer_id=");
        s.push_str(u::encode_binary(&self.peer_id.0).as_ref());
        if let Some(event) = self.event {
            write!(
                s,
                "&event={}",
                match event {
                    TrackerRequestEvent::Started => "started",
                    TrackerRequestEvent::Stopped => "stopped",
                    TrackerRequestEvent::Completed => "completed",
                    TrackerRequestEvent::Paused => "paused",
                }
            )
            .unwrap();
        }
        write!(s, "&port={}", self.port).unwrap();
        write!(s, "&uploaded={}", self.uploaded).unwrap();
        write!(s, "&downloaded={}", self.downloaded).unwrap();
        write!(s, "&left={}", self.left).unwrap();
        write!(s, "&compact={}", if self.compact { 1 } else { 0 }).unwrap();
        write!(s, "&no_peer_id={}", if self.no_peer_id { 1 } else { 0 }).unwrap();
        if let Some(ip) = &self.ip {
            write!(s, "&ip={ip}").unwrap();
        }
        if let Some(numwant) = &self.numwant {
            write!(s, "&numwant={numwant}").unwrap();
        }
        if let Some(key) = &self.key {
            write!(s, "&key={key}").unwrap();
        }
        if let Some(trackerid) = &self.trackerid {
            write!(s, "&trackerid={trackerid}").unwrap();
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_bytes(bytes: &[u8]) -> Vec<u8> {
        let mut encoded = format!("{}:", bytes.len()).into_bytes();
        encoded.extend_from_slice(bytes);
        return encoded;
    }

    fn failure_with_retry(retry: &[u8]) -> Vec<u8> {
        let mut response = b"d14:failure reason4:busy8:retry in".to_vec();
        response.extend_from_slice(retry);
        response.push(b'e');
        return response;
    }

    fn announce_with_field(field: &[u8], value: &[u8]) -> Vec<u8> {
        let mut response = b"d".to_vec();
        response.extend_from_slice(&encode_bytes(field));
        response.extend_from_slice(value);
        response.extend_from_slice(b"8:intervali10e5:peers6:iiiippe");
        return response;
    }

    fn scrape_with_files(files: &[(&[u8], &[u8])], flags: Option<&[u8]>) -> Vec<u8> {
        let mut response = b"d5:filesd".to_vec();
        for (info_hash, stats) in files {
            response.extend_from_slice(&encode_bytes(info_hash));
            response.extend_from_slice(stats);
        }
        response.push(b'e');
        if let Some(flags) = flags {
            response.extend_from_slice(b"5:flags");
            response.extend_from_slice(flags);
        }
        response.push(b'e');
        return response;
    }

    const SCRAPE_STATS: &[u8] = b"d8:completei11e10:downloadedi13772e10:incompletei19ee";

    #[test]
    fn failure_retry_minutes_accepts_integers_and_php_byte_strings() {
        for encoded in [b"i5e".as_slice(), b"1:5", b"3:005"] {
            let response = failure_with_retry(encoded);
            let parsed = bencode::from_bytes::<TrackerError<'_>>(&response).unwrap();
            assert_eq!(
                parsed.retry_in,
                Some(TrackerRetry::After(Duration::from_secs(300)))
            );
            assert_eq!(
                parse_failure(&response),
                Some(TrackerFailure {
                    reason: "busy".to_owned(),
                    retry: parsed.retry_in,
                })
            );
        }
    }

    #[test]
    fn failure_retry_never_is_exact_and_invalid_values_use_default_policy() {
        assert_eq!(
            parse_failure(&failure_with_retry(b"5:never"))
                .unwrap()
                .retry,
            Some(TrackerRetry::Never)
        );
        for encoded in [
            b"i0e".as_slice(),
            b"i-1e",
            b"1:0",
            b"2:-1",
            b"0:",
            b"5:Never",
            b"6:never ",
            b"6: never",
            b"6:never\0",
            b"2:+5",
            b"2: 5",
            b"2:5 ",
            b"3:1.5",
            b"3:5e2",
            b"1:\xff",
            b"le",
            b"li5ee",
            b"de",
            b"d5:neveri1ee",
        ] {
            let failure = parse_failure(&failure_with_retry(encoded)).unwrap();
            assert_eq!(failure.reason, "busy");
            assert_eq!(failure.retry, None, "invalid retry bytes: {encoded:?}");
        }
    }

    #[test]
    fn failure_retry_checked_minutes_to_seconds_boundary() {
        let maximum_minutes = u64::MAX / 60;
        for minutes in [1, maximum_minutes] {
            for encoded in [
                format!("i{minutes}e").into_bytes(),
                encode_bytes(minutes.to_string().as_bytes()),
            ] {
                assert_eq!(
                    parse_failure(&failure_with_retry(&encoded)).unwrap().retry,
                    Some(TrackerRetry::After(Duration::from_secs(minutes * 60)))
                );
            }
        }
        for encoded in [
            format!("i{}e", maximum_minutes + 1).into_bytes(),
            encode_bytes((maximum_minutes + 1).to_string().as_bytes()),
            b"i9223372036854775807e".to_vec(),
            encode_bytes(b"18446744073709551615"),
            encode_bytes(b"18446744073709551616"),
        ] {
            assert_eq!(
                parse_failure(&failure_with_retry(&encoded)).unwrap().retry,
                None
            );
        }
    }

    #[test]
    fn failure_parser_owns_reason_and_requires_exact_bencode() {
        let failure = {
            let response = b"d14:failure reason4:busy".to_vec();
            let mut complete = response;
            complete.push(b'e');
            parse_failure(&complete).unwrap()
        };
        assert_eq!(failure.reason, "busy");
        assert_eq!(failure.retry, None);
        assert_eq!(
            parse_failure(b"d14:failure reason1:\xffe").unwrap().reason,
            "\u{fffd}"
        );
        for invalid in [
            b"de".as_slice(),
            b"d8:retry in5:nevere",
            b"d14:failure reasoni1ee",
            b"d14:failure reason4:busy",
            b"d14:failure reason4:busyee",
            b"d14:failure reason4:busyejunk",
        ] {
            assert_eq!(parse_failure(invalid), None);
        }
    }

    #[test]
    fn external_ip_accepts_only_packed_ipv4_ipv6_and_normalizes_mapped() {
        for (packed, expected) in [
            (vec![203, 0, 113, 7], "203.0.113.7"),
            (
                "2001:db8::7".parse::<Ipv6Addr>().unwrap().octets().to_vec(),
                "2001:db8::7",
            ),
            (
                "::ffff:203.0.113.7"
                    .parse::<Ipv6Addr>()
                    .unwrap()
                    .octets()
                    .to_vec(),
                "203.0.113.7",
            ),
            (
                "::203.0.113.7"
                    .parse::<Ipv6Addr>()
                    .unwrap()
                    .octets()
                    .to_vec(),
                "::203.0.113.7",
            ),
        ] {
            let response = announce_with_field(b"external ip", &encode_bytes(&packed));
            let parsed = bencode::from_bytes::<TrackerResponse<'_>>(&response).unwrap();
            assert_eq!(parsed.external_ip, Some(expected.parse().unwrap()));
            assert_eq!(parsed.iter_peers().count(), 1);
        }
    }

    #[test]
    fn invalid_external_ip_does_not_discard_usable_peers() {
        let mut invalid = vec![
            b"i4e".to_vec(),
            b"le".to_vec(),
            b"li1ee".to_vec(),
            b"de".to_vec(),
            encode_bytes(b"203.0.113.7"),
            encode_bytes(b"2001:db8::7"),
        ];
        invalid.extend(
            [0, 1, 3, 5, 15, 17, 32]
                .into_iter()
                .map(|length| encode_bytes(&vec![0; length])),
        );
        for value in invalid {
            let response = announce_with_field(b"external ip", &value);
            let parsed = bencode::from_bytes::<TrackerResponse<'_>>(&response).unwrap();
            assert_eq!(parsed.external_ip, None);
            assert_eq!(
                parsed.iter_peers().collect::<Vec<_>>(),
                vec!["105.105.105.105:28784".parse().unwrap()]
            );
        }
        let parsed =
            bencode::from_bytes::<TrackerResponse<'_>>(b"d8:intervali10e5:peers0:e").unwrap();
        assert_eq!(parsed.external_ip, None);
    }

    #[test]
    fn compact_peers_require_whole_endpoints() {
        for length in 0..=37 {
            let encoded = encode_bytes(&vec![0; length]);
            assert_eq!(
                bencode::from_bytes::<Peers<'_, SocketAddrV4>>(&encoded).is_ok(),
                length % 6 == 0
            );
            assert_eq!(
                bencode::from_bytes::<Peers<'_, SocketAddrV6>>(&encoded).is_ok(),
                length % 18 == 0
            );
        }
        assert!(
            bencode::from_bytes::<TrackerResponse<'_>>(b"d8:intervali10e5:peers5:iiiipe").is_err()
        );
        assert!(
            bencode::from_bytes::<TrackerResponse<'_>>(
                b"d8:intervali10e5:peers0:6:peers617:iiiiiiiiiiiiiiiippe"
            )
            .is_err()
        );
    }

    #[test]
    fn ipv6_only_announce_response_defaults_missing_ipv4_peers() {
        let response = bencode::from_bytes::<TrackerResponse<'_>>(
            b"d8:intervali1800e6:peers618:iiiiiiiiiiiiiiiippe",
        )
        .unwrap();
        assert_eq!(
            response.iter_peers().collect::<Vec<_>>(),
            vec![
                "[6969:6969:6969:6969:6969:6969:6969:6969]:28784"
                    .parse()
                    .unwrap()
            ]
        );
        assert!(
            bencode::from_bytes::<TrackerResponse<'_>>(b"d8:intervali1800ee")
                .unwrap()
                .iter_peers()
                .next()
                .is_none()
        );
    }

    #[test]
    fn scrape_endpoint_changes_only_raw_path_and_strips_fragment() {
        for (announce, expected) in [
            (
                "https://announce.example:443/announce.php?passkey=announce%2f%26#announce",
                "https://announce.example/scrape.php?passkey=announce%2f%26",
            ),
            (
                "https://user:secret@announce.example/a%2fb/%61/announce%2Ftail?key=%2f%25+announce",
                "https://user:secret@announce.example/a%2fb/%61/scrape%2Ftail?key=%2f%25+announce",
            ),
            (
                "http://tracker/announce/extra/announce?announce=1",
                "http://tracker/scrape/extra/announce?announce=1",
            ),
        ] {
            let announce = Url::parse(announce).unwrap();
            let before = announce.as_str().to_owned();
            assert_eq!(scrape_url(&announce).unwrap().as_str(), expected);
            assert_eq!(announce.as_str(), before);
        }
    }

    #[test]
    fn scrape_endpoint_requires_announce_in_path_without_leaking_url_secrets() {
        for announce in [
            "https://announce.example/?passkey=secret&announce=1#announce",
            "https://secret:password@tracker/other?announce=secret",
            "https://tracker/%61nnounce?passkey=secret",
        ] {
            let failure = scrape_url(&Url::parse(announce).unwrap()).unwrap_err();
            assert!(!failure.to_string().contains("secret"));
            assert!(!format!("{failure:?}").contains(announce));
        }
    }

    #[test]
    fn scrape_query_percent_encodes_binary_hashes_without_reencoding_passkey() {
        let first = Id20::new([
            0, 255, b'%', b'&', b'=', b'+', b' ', b'#', b'?', b'/', b':', b';', b'@', 128, b'A',
            b'Z', b'0', b'-', b'_', b'~',
        ]);
        let second = Id20::new([b'a'; 20]);
        let url =
            Url::parse("https://tracker/scrape?passkey=abc%2f%26&empty=&flag#discard").unwrap();
        let query = scrape_query(&url, &[first, second]).unwrap();
        assert_eq!(
            query.query(),
            Some(
                "passkey=abc%2f%26&empty=&flag&info_hash=%00%FF%25%26%3D%2B%20%23%3F%2F%3A%3B%40%80AZ0-_~&info_hash=aaaaaaaaaaaaaaaaaaaa"
            )
        );
        assert!(query.fragment().is_none());
        assert_eq!(url.fragment(), Some("discard"));
        assert_eq!(
            scrape_query(&Url::parse("http://tracker/scrape").unwrap(), &[second])
                .unwrap()
                .query(),
            Some("info_hash=aaaaaaaaaaaaaaaaaaaa")
        );
    }

    #[test]
    fn scrape_query_requires_one_to_sixty_four_distinct_hashes() {
        let hashes: Vec<_> = (0..=MAX_SCRAPE_HASHES)
            .map(|index| Id20::new([index as u8; 20]))
            .collect();
        let url = Url::parse("http://tracker/scrape?passkey=secret").unwrap();
        assert!(scrape_query(&url, &[]).is_err());
        assert!(scrape_query(&url, &hashes[..1]).is_ok());
        let maximum = scrape_query(&url, &hashes[..MAX_SCRAPE_HASHES]).unwrap();
        assert_eq!(
            maximum
                .query_pairs()
                .filter(|(key, _)| key == "info_hash")
                .count(),
            MAX_SCRAPE_HASHES
        );
        assert!(scrape_query(&url, &hashes).is_err());
        let failure = scrape_query(&url, &[hashes[0], hashes[0]]).unwrap_err();
        assert!(!failure.to_string().contains("secret"));
    }

    #[test]
    fn scrape_response_correlates_binary_keys_and_ignores_unknown_hashes() {
        let first = Id20::new([0; 20]);
        let second = Id20::new([255; 20]);
        let unknown = Id20::new([b'x'; 20]);
        let other_stats = b"d8:completei21e10:downloadedi206e10:incompletei20ee";
        let bytes = scrape_with_files(
            &[
                (&second.0, other_stats),
                (&unknown.0, SCRAPE_STATS),
                (&first.0, SCRAPE_STATS),
            ],
            None,
        );
        let response = parse_scrape(&bytes, &[first, second]).unwrap();
        assert_eq!(response.files.len(), 2);
        assert_eq!(
            response.files[&first],
            ScrapeStats {
                complete: 11,
                downloaded: 13772,
                incomplete: 19,
            }
        );
        assert_eq!(
            response.files[&second],
            ScrapeStats {
                complete: 21,
                downloaded: 206,
                incomplete: 20,
            }
        );
        assert!(!response.files.contains_key(&unknown));
        assert_eq!(response.min_request_interval, None);
    }

    #[test]
    fn scrape_response_supports_full_unsigned_counts() {
        let info_hash = Id20::new([0; 20]);
        let stats = format!(
            "d8:completei{}e10:downloadedi{}e10:incompletei0ee",
            u64::MAX,
            u64::MAX
        );
        let bytes = scrape_with_files(&[(&info_hash.0, stats.as_bytes())], None);
        assert_eq!(
            parse_scrape(&bytes, &[info_hash]).unwrap().files[&info_hash],
            ScrapeStats {
                complete: u64::MAX,
                downloaded: u64::MAX,
                incomplete: 0,
            }
        );
    }

    #[test]
    fn scrape_minimum_interval_flags_are_optional_unsigned_seconds() {
        let info_hash = Id20::new([0; 20]);
        for seconds in [0, 300, u64::MAX] {
            let flags = format!("d20:min_request_intervali{seconds}ee");
            let bytes = scrape_with_files(&[(&info_hash.0, SCRAPE_STATS)], Some(flags.as_bytes()));
            assert_eq!(
                parse_scrape(&bytes, &[info_hash])
                    .unwrap()
                    .min_request_interval,
                Some(Duration::from_secs(seconds))
            );
        }
        let empty = scrape_with_files(&[(&info_hash.0, SCRAPE_STATS)], Some(b"de"));
        assert_eq!(
            parse_scrape(&empty, &[info_hash])
                .unwrap()
                .min_request_interval,
            None
        );
        for flags in [
            b"d20:min_request_intervali-1ee".as_slice(),
            b"d20:min_request_interval3:300e",
            b"i1e",
        ] {
            let bytes = scrape_with_files(&[(&info_hash.0, SCRAPE_STATS)], Some(flags));
            assert!(parse_scrape(&bytes, &[info_hash]).is_err());
        }
    }

    #[test]
    fn scrape_response_rejects_negative_missing_or_noninteger_counts() {
        let info_hash = Id20::new([0; 20]);
        for stats in [
            b"d8:completei-1e10:downloadedi2e10:incompletei3ee".as_slice(),
            b"d8:completei1e10:downloadedi-2e10:incompletei3ee",
            b"d8:completei1e10:downloadedi2e10:incompletei-3ee",
            b"d8:complete1:110:downloadedi2e10:incompletei3ee",
            b"d8:completei18446744073709551616e10:downloadedi2e10:incompletei3ee",
            b"d8:completei1e10:incompletei3ee",
            b"d10:downloadedi2e10:incompletei3ee",
            b"d8:completei1e10:downloadedi2ee",
            b"le",
        ] {
            let bytes = scrape_with_files(&[(&info_hash.0, stats)], None);
            assert!(parse_scrape(&bytes, &[info_hash]).is_err());
        }
    }

    #[test]
    fn scrape_response_requires_exact_twenty_byte_keys_and_all_requested_hashes() {
        let info_hash = Id20::new([0; 20]);
        let unknown = Id20::new([1; 20]);
        for key in [vec![0; 19], vec![0; 21], vec![b'0'; 40]] {
            let bytes = scrape_with_files(&[(&key, SCRAPE_STATS)], None);
            assert!(parse_scrape(&bytes, &[info_hash]).is_err());
        }
        for bytes in [
            scrape_with_files(&[], None),
            scrape_with_files(&[(&unknown.0, SCRAPE_STATS)], None),
            b"de".to_vec(),
            b"d5:fileslee".to_vec(),
        ] {
            assert!(parse_scrape(&bytes, &[info_hash]).is_err());
        }
        let bytes = scrape_with_files(&[(&info_hash.0, SCRAPE_STATS)], None);
        assert!(parse_scrape(&bytes, &[info_hash, unknown]).is_err());
    }

    #[test]
    fn scrape_parser_rejects_trailing_bytes_and_invalid_request_sets() {
        let info_hash = Id20::new([0; 20]);
        let bytes = scrape_with_files(&[(&info_hash.0, SCRAPE_STATS)], None);
        for suffix in [b"e".as_slice(), b"de", b"junk", b"\0"] {
            let mut trailing = bytes.clone();
            trailing.extend_from_slice(suffix);
            assert!(parse_scrape(&trailing, &[info_hash]).is_err());
        }
        assert!(parse_scrape(&bytes[..bytes.len() - 1], &[info_hash]).is_err());
        assert!(parse_scrape(&bytes, &[]).is_err());
        assert!(parse_scrape(&bytes, &[info_hash, info_hash]).is_err());
        let oversized: Vec<_> = (0..=MAX_SCRAPE_HASHES)
            .map(|index| Id20::new([index as u8; 20]))
            .collect();
        assert!(parse_scrape(&bytes, &oversized).is_err());
    }

    #[test]
    fn scrape_failure_is_typed_and_preserves_retry_without_exposing_reason() {
        let info_hash = Id20::new([0; 20]);
        for (encoded, retry) in [
            (b"5:never".as_slice(), Some(TrackerRetry::Never)),
            (
                b"i5e".as_slice(),
                Some(TrackerRetry::After(Duration::from_secs(300))),
            ),
            (b"i0e".as_slice(), None),
        ] {
            let failure = parse_scrape(&failure_with_retry(encoded), &[info_hash]).unwrap_err();
            assert_eq!(
                failure.downcast_ref::<TrackerFailure>(),
                Some(&TrackerFailure {
                    reason: "busy".to_owned(),
                    retry,
                })
            );
            assert!(!failure.to_string().contains("busy"));
        }
        let failure = parse_scrape(b"d14:failure reason4:busye", &[info_hash]).unwrap_err();
        assert_eq!(
            failure.downcast_ref::<TrackerFailure>().unwrap().retry,
            None
        );
    }

    #[test]
    fn test_serialize() {
        let info_hash = Id20::new([
            1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
        ]);
        let peer_id = info_hash;
        let request = TrackerRequest {
            info_hash: &info_hash,
            peer_id: &peer_id,
            port: 6881,
            uploaded: 0,
            downloaded: 0,
            left: 1024 * 1024,
            compact: true,
            no_peer_id: false,
            event: Some(TrackerRequestEvent::Started),
            ip: Some("127.0.0.1".parse().unwrap()),
            numwant: None,
            key: None,
            trackerid: None,
        };
        dbg!(request.as_querystring());
    }

    #[test]
    fn test_parse_tracker_response_compact() {
        let data = b"d8:intervali1800e5:peers6:iiiipp6:peers618:iiiiiiiiiiiiiiiippe";
        let response = bencode::from_bytes::<TrackerResponse>(data).unwrap();
        assert_eq!(
            response.iter_peers().collect::<Vec<_>>(),
            vec![
                "105.105.105.105:28784".parse().unwrap(),
                "[6969:6969:6969:6969:6969:6969:6969:6969]:28784"
                    .parse()
                    .unwrap()
            ]
        );
        dbg!(response);
    }

    #[test]
    fn parse_peers_dict() {
        let buf = b"ld2:ip9:127.0.0.14:porti100eed2:ip39:6969:6969:6969:6969:6969:6969:6969:69694:porti101eee";
        dbg!(bencode::dyn_from_bytes::<ByteBuf>(buf).unwrap());
        let peers = bencode::from_bytes::<Peers<SocketAddrV4>>(buf).unwrap();
        assert_eq!(
            peers.iter().collect::<Vec<_>>(),
            vec![
                "127.0.0.1:100".parse().unwrap(),
                "[6969:6969:6969:6969:6969:6969:6969:6969]:101"
                    .parse()
                    .unwrap()
            ]
        );
    }
}
