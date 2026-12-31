#![allow(clippy::needless_return)]

use std::{collections::BTreeSet, net::SocketAddr, str::FromStr};

use anyhow::Context;

use crate::{
    hash_id::{Id20, Id32},
    torrent_metainfo::MAX_WEB_SEEDS,
};

const MAX_SELECT_ONLY_ENTRIES: usize = 65_536;

/// Upper bound on `x.pe` entries kept from one magnet link; the rest are dropped.
pub const MAX_MAGNET_PEERS: usize = 50;

/// Upper bound on `ws` (web seed) entries kept from one magnet link; the rest are dropped. The
/// same as the number of web seeds a `.torrent` may list ([`MAX_WEB_SEEDS`]).
pub const MAX_MAGNET_WEB_SEEDS: usize = MAX_WEB_SEEDS;

/// Add one `ws` value to `web_seeds`, unless it is blank, a repeat, or the list is full. The
/// value is only checked for being text: whether it is a usable web seed URL is for the
/// downloader to decide.
fn push_web_seed(web_seeds: &mut Vec<String>, value: &str) {
    let value = value.trim();
    if web_seeds.len() < MAX_MAGNET_WEB_SEEDS
        && !value.is_empty()
        && !web_seeds.iter().any(|seed| seed == value)
    {
        web_seeds.push(value.to_owned());
    }
}

/// A magnet query value, percent-encoded so that it reads back as the same string: everything but
/// the unreserved characters of RFC 3986 and the `:` and `/` that URLs are full of is escaped.
struct QueryValue<'a>(&'a str);

impl std::fmt::Display for QueryValue<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use std::fmt::Write;

        for byte in self.0.bytes() {
            if byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'.' | b'_' | b'~' | b':' | b'/')
            {
                f.write_char(byte as char)?;
            } else {
                write!(f, "%{byte:02X}")?;
            }
        }
        Ok(())
    }
}

/// A BEP 9 `x.pe` peer address: `hostname:port`, `ipv4-literal:port` or `[ipv6-literal]:port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MagnetPeer {
    /// An IP literal, usable as is.
    Addr(SocketAddr),
    /// A hostname that must be resolved before connecting.
    Host(String, u16),
}

impl MagnetPeer {
    /// Parse one `x.pe` value. Returns None for anything malformed.
    pub fn parse(value: &str) -> Option<Self> {
        if let Ok(addr) = value.parse::<SocketAddr>() {
            return (addr.port() != 0).then_some(MagnetPeer::Addr(addr));
        }
        let (host, port) = value.rsplit_once(':')?;
        let port: u16 = port.parse().ok().filter(|port| *port != 0)?;
        let valid_host = !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'));
        return valid_host.then(|| MagnetPeer::Host(host.to_owned(), port));
    }
}

impl std::fmt::Display for MagnetPeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MagnetPeer::Addr(addr) => write!(f, "{addr}"),
            MagnetPeer::Host(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

/// Parse one comma separated `so` element: `N` or `A-B`. None if malformed or reversed.
fn parse_select_only_range(file_desc: &str) -> Option<(usize, usize)> {
    let (start_idx, end_idx) = if let Some((start, end)) = file_desc.split_once('-') {
        (start.parse::<usize>().ok()?, end.parse::<usize>().ok()?)
    } else {
        let index = file_desc.parse::<usize>().ok()?;
        (index, index)
    };
    (start_idx <= end_idx).then_some((start_idx, end_idx))
}

fn add_select_only_range(
    files: &mut BTreeSet<usize>,
    start_idx: usize,
    end_idx: usize,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        end_idx - start_idx < MAX_SELECT_ONLY_ENTRIES,
        "magnet select-only selection exceeds limit of {MAX_SELECT_ONLY_ENTRIES} entries"
    );
    for index in start_idx..=end_idx {
        anyhow::ensure!(
            files.len() < MAX_SELECT_ONLY_ENTRIES || files.contains(&index),
            "magnet select-only selection exceeds limit of {MAX_SELECT_ONLY_ENTRIES} entries"
        );
        files.insert(index);
    }
    Ok(())
}

/// A parsed magnet link.
pub struct Magnet {
    id20: Option<Id20>,
    id32: Option<Id32>,
    pub trackers: Vec<String>,
    pub name: Option<String>,
    /// Peers from `x.pe` parameters (BEP 9), at most [`MAX_MAGNET_PEERS`].
    pub peers: Vec<MagnetPeer>,
    /// BEP 19 web seeds from `ws` parameters, in order of appearance, each once, at most
    /// [`MAX_MAGNET_WEB_SEEDS`]. Any non-blank text: they are not checked to be URLs here.
    pub web_seeds: Vec<String>,
    select_only: Option<Vec<usize>>,
}

#[derive(thiserror::Error, Debug)]
pub enum MagnetError {
    #[error("magnet link has neither v1 (btih) nor v2 (btmh) info hash")]
    NoInfoHash,
}

impl Magnet {
    pub fn as_id20(&self) -> Option<Id20> {
        self.id20
    }

    pub fn as_id32(&self) -> Option<Id32> {
        self.id32
    }
    pub fn get_select_only(&self) -> Option<Vec<usize>> {
        self.select_only.clone()
    }

    fn canonicalize_select_only(select_only: Option<Vec<usize>>) -> Option<Vec<usize>> {
        return select_only.map(|mut files| {
            files.sort_unstable();
            files.dedup();
            return files;
        });
    }

    pub fn from_id20(id20: Id20, trackers: Vec<String>, select_only: Option<Vec<usize>>) -> Self {
        Self {
            id20: Some(id20),
            id32: None,
            trackers,
            name: None,
            peers: Vec::new(),
            web_seeds: Vec::new(),
            select_only: Self::canonicalize_select_only(select_only),
        }
    }

    /// The same magnet with these web seeds (`ws`): blank and repeated values are dropped, and
    /// so are those after the first [`MAX_MAGNET_WEB_SEEDS`].
    pub fn with_web_seeds(mut self, web_seeds: impl IntoIterator<Item = String>) -> Self {
        self.web_seeds.clear();
        for web_seed in web_seeds {
            push_web_seed(&mut self.web_seeds, &web_seed);
        }
        self
    }

    pub fn new(
        id20: Option<Id20>,
        id32: Option<Id32>,
        trackers: Vec<String>,
        select_only: Option<Vec<usize>>,
    ) -> Result<Self, MagnetError> {
        if id20.is_none() && id32.is_none() {
            return Err(MagnetError::NoInfoHash);
        }
        Ok(Self {
            id20,
            id32,
            trackers,
            name: None,
            peers: Vec::new(),
            web_seeds: Vec::new(),
            select_only: Self::canonicalize_select_only(select_only),
        })
    }

    /// Parse a bare hex info hash (40 characters for v1, 64 for v2).
    fn parse_bare_hash(url: &str) -> Option<Magnet> {
        let (id20, id32) = if url.len() == 40 {
            (Some(Id20::from_str(url).ok()?), None)
        } else if url.len() == 64 {
            // A bare 64 character hex string is a v2 info hash (a magnet with only a `btmh`).
            (None, Some(Id32::from_str(url).ok()?))
        } else {
            return None;
        };
        Some(Magnet {
            id20,
            id32,
            name: None,
            trackers: vec![],
            peers: vec![],
            web_seeds: vec![],
            select_only: None,
        })
    }

    /// Parse a magnet link.
    pub fn parse(url: &str) -> anyhow::Result<Magnet> {
        if let Some(magnet) = Self::parse_bare_hash(url) {
            return Ok(magnet);
        }
        let url = url::Url::parse(url).context("magnet link must be a valid URL")?;
        if url.scheme() != "magnet" {
            anyhow::bail!("expected scheme magnet");
        }
        let mut info_hash_found = false;
        let mut id20: Option<Id20> = None;
        let mut id32: Option<Id32> = None;
        let mut name: Option<String> = None;
        let mut trackers = Vec::<String>::new();
        let mut peers = Vec::<MagnetPeer>::new();
        let mut web_seeds = Vec::<String>::new();
        let mut files = BTreeSet::<usize>::new();
        for (key, value) in url.query_pairs() {
            match key.as_ref() {
                "xt" => {
                    if let Some(ih) = value.as_ref().strip_prefix("urn:btih:") {
                        let i = Id20::from_str(ih)?;
                        id20.replace(i);
                        info_hash_found = true;
                    } else if let Some(ih) = value.as_ref().strip_prefix("urn:btmh:1220") {
                        let i = Id32::from_str(ih)?;
                        id32.replace(i);
                        info_hash_found = true;
                    }
                    // Any other URN (urn:sha1:, urn:ed2k:, btmh with another multihash...) is
                    // not ours to interpret; it must not invalidate the btih/btmh next to it.
                }
                "x.pe" => {
                    if peers.len() < MAX_MAGNET_PEERS
                        && let Some(peer) = MagnetPeer::parse(&value)
                        && !peers.contains(&peer)
                    {
                        peers.push(peer);
                    }
                }
                "tr" => trackers.push(value.into()),
                "ws" => push_web_seed(&mut web_seeds, &value),
                "dn" if !value.is_empty() => name = Some(value.into_owned()),
                "dn" => {}
                "so" => {
                    for file_desc in value.split(',') {
                        let Some((start_idx, end_idx)) = parse_select_only_range(file_desc) else {
                            continue;
                        };
                        add_select_only_range(&mut files, start_idx, end_idx)?;
                    }
                }
                _ => {}
            }
        }
        match info_hash_found {
            true => Ok(Magnet {
                id20,
                id32,
                trackers,
                name,
                peers,
                web_seeds,
                select_only: if files.is_empty() {
                    None
                } else {
                    Some(files.into_iter().collect())
                },
            }),
            false => {
                anyhow::bail!("did not find infohash")
            }
        }
    }
}

impl std::fmt::Display for Magnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "magnet:")?;
        let mut write_ampersand = {
            let mut written_so_far = 0;
            move |f: &mut std::fmt::Formatter<'_>| -> core::fmt::Result {
                if written_so_far == 0 {
                    write!(f, "?")?;
                } else {
                    write!(f, "&")?;
                }
                written_so_far += 1;
                Ok(())
            }
        };
        if let Some(id20) = self.id20 {
            write_ampersand(f)?;
            write!(f, "xt=urn:btih:{}", id20.as_string(),)?;
        }
        if let Some(id32) = self.id32 {
            write_ampersand(f)?;
            write!(f, "xt=urn:btmh:1220{}", id32.as_string(),)?;
        }
        for tracker in self.trackers.iter() {
            write_ampersand(f)?;
            write!(f, "tr={}", QueryValue(tracker))?;
        }
        for peer in self.peers.iter() {
            write_ampersand(f)?;
            write!(f, "x.pe={peer}")?;
        }
        for web_seed in self.web_seeds.iter() {
            write_ampersand(f)?;
            write!(f, "ws={}", QueryValue(web_seed))?;
        }
        if let Some(select_only) = &self.select_only
            && !select_only.is_empty()
        {
            write_ampersand(f)?;
            write!(f, "so=")?;
            for (index, file) in select_only.iter().enumerate() {
                if index > 0 {
                    write!(f, ",")?; // Add a comma before all but the first index
                }
                write!(f, "{file}")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use crate::{Id20, Id32};

    use super::{
        MAX_MAGNET_PEERS, MAX_MAGNET_WEB_SEEDS, MAX_SELECT_ONLY_ENTRIES, Magnet, MagnetPeer,
    };

    const TEST_MAGNET: &str = "magnet:?xt=urn:btih:a621779b5e3d486e127c3efbca9b6f8d135f52e5";

    #[test]
    fn test_select_only_spec_example_roundtrip() {
        let magnet = Magnet::parse(&format!("{TEST_MAGNET}&so=0,2,4,6-8")).unwrap();
        assert_eq!(magnet.get_select_only(), Some(vec![0, 2, 4, 6, 7, 8]));
        assert_eq!(magnet.to_string(), format!("{TEST_MAGNET}&so=0,2,4,6,7,8"));
        let reparsed = Magnet::parse(&magnet.to_string()).unwrap();
        assert_eq!(reparsed.get_select_only(), magnet.get_select_only());
    }

    #[test]
    fn test_select_only_repeated_parameters_union() {
        let magnet =
            Magnet::parse(&format!("{TEST_MAGNET}&so=8,2,2,6-8&so=0,2-4,7&so=4-6")).unwrap();
        assert_eq!(magnet.get_select_only(), Some(vec![0, 2, 3, 4, 5, 6, 7, 8]));
    }

    #[test]
    fn test_select_only_ignores_malformed_tokens() {
        let magnet = Magnet::parse(&format!(
            "{TEST_MAGNET}&so=invalid,,-1,1-,2--3,4-5-6,{}0,3,7-8&so=bad&so=3",
            usize::MAX
        ))
        .unwrap();
        assert_eq!(magnet.get_select_only(), Some(vec![3, 7, 8]));
    }

    #[test]
    fn test_select_only_absent_empty_or_malformed_is_none() {
        for suffix in [
            "",
            "&so=",
            "&so=,,",
            "&so=bad,-1,2-,3--4,1-2-3",
            "&so=bad&so=&so=also-bad",
            "&so=9-4",
        ] {
            let magnet = Magnet::parse(&format!("{TEST_MAGNET}{suffix}")).unwrap();
            assert_eq!(magnet.get_select_only(), None, "{suffix}");
        }
    }

    #[test]
    fn test_select_only_reverse_range_ignored() {
        let magnet = Magnet::parse(&format!("{TEST_MAGNET}&so={}-0,9-4,0", usize::MAX)).unwrap();
        assert_eq!(magnet.get_select_only(), Some(vec![0]));
    }

    #[test]
    fn test_select_only_usize_max_endpoints_roundtrip() {
        for (selection, expected) in [
            (usize::MAX.to_string(), vec![usize::MAX]),
            (format!("{0}-{0}", usize::MAX), vec![usize::MAX]),
            (
                format!("{}-{}", usize::MAX - 1, usize::MAX),
                vec![usize::MAX - 1, usize::MAX],
            ),
        ] {
            let magnet = Magnet::parse(&format!("{TEST_MAGNET}&so={selection}")).unwrap();
            assert_eq!(magnet.get_select_only(), Some(expected));
            let reparsed = Magnet::parse(&magnet.to_string()).unwrap();
            assert_eq!(reparsed.get_select_only(), magnet.get_select_only());
        }
    }

    #[test]
    fn test_select_only_huge_ranges_rejected() {
        for selection in [
            format!("0-{}", usize::MAX),
            format!("1-{}", usize::MAX),
            format!("0-{MAX_SELECT_ONLY_ENTRIES}"),
            format!("{}-{}", usize::MAX - MAX_SELECT_ONLY_ENTRIES, usize::MAX),
        ] {
            let error = Magnet::parse(&format!("{TEST_MAGNET}&so={selection}"))
                .err()
                .expect("oversized selection must fail");
            assert_eq!(
                error.to_string(),
                format!(
                    "magnet select-only selection exceeds limit of {MAX_SELECT_ONLY_ENTRIES} entries"
                )
            );
        }
    }

    #[test]
    fn test_select_only_limit_counts_unique_entries() {
        let last_index = MAX_SELECT_ONLY_ENTRIES - 1;
        let magnet = Magnet::parse(&format!(
            "{TEST_MAGNET}&so=0-{last_index}&so=0-{last_index},0,{last_index}"
        ))
        .unwrap();
        assert_eq!(
            magnet.get_select_only(),
            Some((0..MAX_SELECT_ONLY_ENTRIES).collect())
        );
        let reparsed = Magnet::parse(&magnet.to_string()).unwrap();
        assert_eq!(reparsed.get_select_only(), magnet.get_select_only());
    }

    #[test]
    fn test_select_only_union_over_limit_rejected() {
        let last_index = MAX_SELECT_ONLY_ENTRIES - 1;
        for suffix in [
            format!(",{MAX_SELECT_ONLY_ENTRIES}"),
            format!("&so={MAX_SELECT_ONLY_ENTRIES}"),
            format!("&so={last_index}-{MAX_SELECT_ONLY_ENTRIES}"),
        ] {
            let error = Magnet::parse(&format!("{TEST_MAGNET}&so=0-{last_index}{suffix}"))
                .err()
                .expect("oversized union must fail");
            assert_eq!(
                error.to_string(),
                format!(
                    "magnet select-only selection exceeds limit of {MAX_SELECT_ONLY_ENTRIES} entries"
                )
            );
        }
    }

    #[test]
    fn test_select_only_from_id20_canonical_roundtrip() {
        let info_hash = Id20::from_str("a621779b5e3d486e127c3efbca9b6f8d135f52e5").unwrap();
        let magnet = Magnet::from_id20(info_hash, Vec::new(), Some(vec![8, 0, 2, 8, 4, 2]));
        assert_eq!(magnet.get_select_only(), Some(vec![0, 2, 4, 8]));
        assert_eq!(magnet.to_string(), format!("{TEST_MAGNET}&so=0,2,4,8"));
        let reparsed = Magnet::parse(&magnet.to_string()).unwrap();
        assert_eq!(reparsed.as_id20(), Some(info_hash));
        assert_eq!(reparsed.get_select_only(), magnet.get_select_only());
    }

    #[test]
    fn test_select_only_new_canonical_roundtrip_preserves_identity() {
        let v1_hash = Id20::from_str("a621779b5e3d486e127c3efbca9b6f8d135f52e5").unwrap();
        let v2_hash =
            Id32::from_str("caf1e1c30e81cb361b9ee167c4aa64228a7fa4fa9f6105232b28ad099f3a302e")
                .unwrap();
        for (id20, id32) in [
            (Some(v1_hash), None),
            (None, Some(v2_hash)),
            (Some(v1_hash), Some(v2_hash)),
        ] {
            let magnet = Magnet::new(id20, id32, Vec::new(), Some(vec![8, 0, 2, 8, 4, 2])).unwrap();
            assert_eq!(magnet.get_select_only(), Some(vec![0, 2, 4, 8]));
            let reparsed = Magnet::parse(&magnet.to_string()).unwrap();
            assert_eq!(reparsed.as_id20(), id20);
            assert_eq!(reparsed.as_id32(), id32);
            assert_eq!(reparsed.get_select_only(), magnet.get_select_only());
        }
    }

    #[test]
    fn test_select_only_empty_constructors_preserve_selection() {
        let info_hash = Id20::from_str("a621779b5e3d486e127c3efbca9b6f8d135f52e5").unwrap();
        for magnet in [
            Magnet::from_id20(info_hash, Vec::new(), Some(Vec::new())),
            Magnet::new(Some(info_hash), None, Vec::new(), Some(Vec::new())).unwrap(),
        ] {
            assert_eq!(magnet.get_select_only(), Some(Vec::new()));
            assert_eq!(magnet.to_string(), TEST_MAGNET);
        }
    }

    #[test]
    fn test_xpe_variants() {
        let magnet = Magnet::parse(&format!(
            "{TEST_MAGNET}&x.pe=1.2.3.4:6881&x.pe=[2001:db8::1]:51413&x.pe=peer.example.com:80"
        ))
        .unwrap();
        assert_eq!(
            magnet.peers,
            vec![
                MagnetPeer::Addr("1.2.3.4:6881".parse().unwrap()),
                MagnetPeer::Addr("[2001:db8::1]:51413".parse().unwrap()),
                MagnetPeer::Host("peer.example.com".to_owned(), 80),
            ]
        );
    }

    #[test]
    fn test_xpe_percent_encoded() {
        let magnet = Magnet::parse(&format!("{TEST_MAGNET}&x.pe=%5B%3A%3A1%5D%3A7000")).unwrap();
        assert_eq!(
            magnet.peers,
            vec![MagnetPeer::Addr("[::1]:7000".parse().unwrap())]
        );
    }

    #[test]
    fn test_xpe_invalid_entries_skipped() {
        let magnet = Magnet::parse(&format!(
            "{TEST_MAGNET}&x.pe=garbage&x.pe=host&x.pe=host:&x.pe=host:0&x.pe=host:70000&x.pe=:80&x.pe=1.2.3.4&x.pe=::1:80&x.pe=[::1]&x.pe=bad host:80&x.pe=a/b:80&x.pe=&x.pe=1.2.3.4:0&x.pe=ok.example:1234"
        ))
        .unwrap();
        assert_eq!(
            magnet.peers,
            vec![MagnetPeer::Host("ok.example".to_owned(), 1234)]
        );
    }

    #[test]
    fn test_xpe_duplicates_and_cap() {
        let magnet =
            Magnet::parse(&format!("{TEST_MAGNET}&x.pe=1.2.3.4:5&x.pe=1.2.3.4:5")).unwrap();
        assert_eq!(magnet.peers.len(), 1);

        let mut url = TEST_MAGNET.to_owned();
        for port in 1..=(MAX_MAGNET_PEERS as u16 + 25) {
            url.push_str(&format!("&x.pe=10.0.0.1:{port}"));
        }
        let magnet = Magnet::parse(&url).unwrap();
        assert_eq!(magnet.peers.len(), MAX_MAGNET_PEERS);
        assert_eq!(
            magnet.peers[MAX_MAGNET_PEERS - 1],
            MagnetPeer::Addr(format!("10.0.0.1:{MAX_MAGNET_PEERS}").parse().unwrap())
        );
    }

    #[test]
    fn test_xpe_roundtrip() {
        let magnet = Magnet::parse(&format!(
            "{TEST_MAGNET}&tr=udp://t.example:1&x.pe=1.2.3.4:6881&x.pe=[::1]:7&x.pe=peer.example.com:80"
        ))
        .unwrap();
        let rendered = magnet.to_string();
        assert_eq!(
            rendered,
            format!(
                "{TEST_MAGNET}&tr=udp://t.example:1&x.pe=1.2.3.4:6881&x.pe=[::1]:7&x.pe=peer.example.com:80"
            )
        );
        let reparsed = Magnet::parse(&rendered).unwrap();
        assert_eq!(reparsed.peers, magnet.peers);
        assert_eq!(reparsed.as_id20(), magnet.as_id20());
    }

    #[test]
    fn test_unknown_xt_ignored_next_to_btih() {
        let magnet = Magnet::parse(&format!(
            "magnet:?xt=urn:sha1:YNCKHTQCWBTRNJIV4WNAE52SJUQCZO5C&xt=urn:ed2k:31D6CFE0D16AE931B73C59D7E0C089C0&xt=urn:btmh:1114deadbeef&{}",
            TEST_MAGNET.trim_start_matches("magnet:?")
        ))
        .unwrap();
        assert_eq!(
            magnet.as_id20(),
            Some(Id20::from_str("a621779b5e3d486e127c3efbca9b6f8d135f52e5").unwrap())
        );
        assert_eq!(magnet.as_id32(), None);
    }

    #[test]
    fn test_only_unknown_xt_is_error() {
        for url in [
            "magnet:?xt=urn:sha1:YNCKHTQCWBTRNJIV4WNAE52SJUQCZO5C",
            "magnet:?xt=urn:btmh:1114deadbeef",
            "magnet:?xt=urn:ed2k:31D6CFE0D16AE931B73C59D7E0C089C0&x.pe=1.2.3.4:5",
            "magnet:?dn=nothing",
        ] {
            assert!(Magnet::parse(url).is_err(), "{url}");
        }
    }

    #[test]
    fn test_bad_btih_still_errors() {
        assert!(Magnet::parse("magnet:?xt=urn:btih:nothex").is_err());
    }

    #[test]
    fn test_parse_magnet_as_url() {
        let magnet = "magnet:?xt=urn:btih:a621779b5e3d486e127c3efbca9b6f8d135f52e5&dn=rutor.info_%D0%92%D0%BE%D0%B9%D0%BD%D0%B0+%D0%B1%D1%83%D0%B4%D1%83%D1%89%D0%B5%D0%B3%D0%BE+%2F+The+Tomorrow+War+%282021%29+WEB-DLRip+%D0%BE%D1%82+MegaPeer+%7C+P+%7C+NewComers&tr=udp://opentor.org:2710&tr=udp://opentor.org:2710&tr=http://retracker.local/announce";
        dbg!(url::Url::parse(magnet).unwrap());
    }

    #[test]
    fn test_parse_magnet_v2() {
        use super::Magnet;
        use crate::magnet::Id32;
        use std::str::FromStr;
        let magnet = "magnet:?xt=urn:btmh:1220caf1e1c30e81cb361b9ee167c4aa64228a7fa4fa9f6105232b28ad099f3a302e&dn=bittorrent-v2-test
";
        let info_hash =
            Id32::from_str("caf1e1c30e81cb361b9ee167c4aa64228a7fa4fa9f6105232b28ad099f3a302e")
                .unwrap();
        let m = Magnet::parse(magnet).unwrap();
        assert!(m.as_id32() == Some(info_hash));
    }

    fn web_seeds_of(url: &str) -> Vec<String> {
        return Magnet::parse(url).unwrap().web_seeds;
    }

    #[test]
    fn test_ws_variants_and_order() {
        let magnet = Magnet::parse(&format!(
            "{TEST_MAGNET}&ws=http%3A%2F%2Fa.example%2Ffiles%2F&ws=https://b.example/x&ws=http://c.example:8080/"
        ))
        .unwrap();
        assert_eq!(
            magnet.web_seeds,
            [
                "http://a.example/files/",
                "https://b.example/x",
                "http://c.example:8080/"
            ]
        );
    }

    #[test]
    fn test_ws_mixed_with_the_other_parameters() {
        let magnet = Magnet::parse(&format!(
            "{TEST_MAGNET}&dn=name&ws=http://a.example/&tr=udp://t.example:1&so=0,2&x.pe=1.2.3.4:5&ws=http://b.example/&tr=http://u.example/announce"
        ))
        .unwrap();
        assert_eq!(magnet.web_seeds, ["http://a.example/", "http://b.example/"]);
        assert_eq!(
            magnet.trackers,
            ["udp://t.example:1", "http://u.example/announce"]
        );
        assert_eq!(magnet.name.as_deref(), Some("name"));
        assert_eq!(magnet.get_select_only(), Some(vec![0, 2]));
        assert_eq!(magnet.peers.len(), 1);
    }

    #[test]
    fn test_ws_key_is_case_sensitive_like_the_other_keys() {
        // `xt`, `tr`, `dn`, `so` and `x.pe` are matched exactly; `ws` is no different.
        let magnet = Magnet::parse(&format!("{TEST_MAGNET}&WS=http://a.example/&Ws=http://b.example/&wss=http://c.example/&w=http://d.example/")).unwrap();
        assert!(magnet.web_seeds.is_empty());
    }

    #[test]
    fn test_ws_blank_values_are_ignored_and_others_are_trimmed() {
        let magnet = Magnet::parse(&format!(
            "{TEST_MAGNET}&ws=&ws=%20%20&ws=%09%0A&ws=+&ws=%20http://a.example/%20"
        ))
        .unwrap();
        assert_eq!(magnet.web_seeds, ["http://a.example/"]);
    }

    #[test]
    fn test_ws_repeats_are_dropped_and_do_not_use_up_the_cap() {
        let magnet = Magnet::parse(&format!(
            "{TEST_MAGNET}&ws=http://a.example/&ws=http://a.example/&ws=http%3A%2F%2Fa.example%2F&ws=http://b.example/"
        ))
        .unwrap();
        assert_eq!(magnet.web_seeds, ["http://a.example/", "http://b.example/"]);

        let mut url = TEST_MAGNET.to_owned();
        for _ in 0..MAX_MAGNET_WEB_SEEDS + 10 {
            url.push_str("&ws=http://same.example/");
        }
        url.push_str("&ws=http://other.example/");
        assert_eq!(
            web_seeds_of(&url),
            ["http://same.example/", "http://other.example/"]
        );
    }

    #[test]
    fn test_ws_count_is_capped_keeping_the_first_ones() {
        let mut url = TEST_MAGNET.to_owned();
        for i in 0..1000 {
            url.push_str(&format!("&ws=http://h{i}.example/"));
        }
        let magnet = Magnet::parse(&url).unwrap();
        assert_eq!(magnet.web_seeds.len(), MAX_MAGNET_WEB_SEEDS);
        assert_eq!(magnet.web_seeds[0], "http://h0.example/");
        assert_eq!(
            magnet.web_seeds[MAX_MAGNET_WEB_SEEDS - 1],
            format!("http://h{}.example/", MAX_MAGNET_WEB_SEEDS - 1)
        );
        // Exactly at the cap nothing is lost, one more is.
        assert_eq!(MAX_MAGNET_WEB_SEEDS, crate::torrent_metainfo::MAX_WEB_SEEDS);
    }

    #[test]
    fn test_ws_values_are_kept_as_text_not_validated() {
        // Core does not judge the URL: a downloader that can use only http(s) drops the rest.
        let magnet = Magnet::parse(&format!(
            "{TEST_MAGNET}&ws=ftp://a.example/x&ws=not+a+url&ws=magnet:?xt=urn:btih:00&ws=http://user:pw@h.example/"
        ))
        .unwrap();
        assert_eq!(
            magnet.web_seeds,
            [
                "ftp://a.example/x",
                "not a url",
                "magnet:?xt=urn:btih:00",
                "http://user:pw@h.example/"
            ]
        );
    }

    #[test]
    fn test_ws_malformed_percent_encoding_is_kept_literally() {
        for (suffix, expected) in [
            ("ws=http://a.example/%zz", "http://a.example/%zz"),
            ("ws=http://a.example/%", "http://a.example/%"),
            ("ws=http://a.example/%4", "http://a.example/%4"),
            ("ws=http://a.example/%2", "http://a.example/%2"),
            // Not UTF-8 once decoded: the replacement character, as for every other value.
            ("ws=http://a.example/%FF", "http://a.example/\u{fffd}"),
        ] {
            let magnet = Magnet::parse(&format!("{TEST_MAGNET}&{suffix}")).unwrap();
            assert_eq!(magnet.web_seeds, [expected], "{suffix}");
        }
    }

    #[test]
    fn test_parse_and_new_errors() {
        assert!(Magnet::parse("http://a.example/?ws=http://b.example/").is_err());
        assert!(matches!(
            Magnet::new(None, None, Vec::new(), None),
            Err(super::MagnetError::NoInfoHash)
        ));
        // An empty `dn` is no name.
        assert_eq!(
            Magnet::parse(&format!("{TEST_MAGNET}&dn=")).unwrap().name,
            None
        );
    }

    #[test]
    fn test_ws_does_not_make_a_magnet_without_a_hash_valid() {
        assert!(Magnet::parse("magnet:?ws=http://a.example/").is_err());
    }

    #[test]
    fn test_ws_is_not_in_the_bare_hash_magnet() {
        let magnet = Magnet::parse("a621779b5e3d486e127c3efbca9b6f8d135f52e5").unwrap();
        assert!(magnet.web_seeds.is_empty());
    }

    #[test]
    fn test_with_web_seeds_filters_like_the_parser() {
        let id20 = Id20::from_str("a621779b5e3d486e127c3efbca9b6f8d135f52e5").unwrap();
        let magnet = Magnet::from_id20(id20, Vec::new(), None).with_web_seeds(
            [
                "",
                " http://a.example/ ",
                "http://a.example/",
                "http://b.example/",
            ]
            .map(String::from),
        );
        assert_eq!(magnet.web_seeds, ["http://a.example/", "http://b.example/"]);

        let capped = Magnet::from_id20(id20, Vec::new(), None)
            .with_web_seeds((0..1000).map(|i| format!("http://h{i}.example/")));
        assert_eq!(capped.web_seeds.len(), MAX_MAGNET_WEB_SEEDS);

        // It replaces what was there.
        let replaced = magnet.with_web_seeds(["http://c.example/".to_owned()]);
        assert_eq!(replaced.web_seeds, ["http://c.example/"]);
    }

    #[test]
    fn test_ws_display_is_readable_for_plain_urls() {
        let id20 = Id20::from_str("a621779b5e3d486e127c3efbca9b6f8d135f52e5").unwrap();
        let magnet = Magnet::from_id20(id20, Vec::new(), None)
            .with_web_seeds(["http://a.example/files/x.bin".to_owned()]);
        assert_eq!(
            magnet.to_string(),
            format!("{TEST_MAGNET}&ws=http://a.example/files/x.bin")
        );
    }

    /// Strings that need escaping to be read back as themselves.
    const AWKWARD: &[&str] = &[
        "http://a.example/?q=1&r=2#frag",
        "http://a.example/a b/c%20d/100%/%zz/%25",
        "http://a.example/a=b&c=d",
        "http://a.example/a+b",
        "http://a.example/\u{fc}ber/\u{4e2d}\u{6587}/\u{1f600}",
        "http://[2001:db8::1]:8080/p/",
        "http://a.example/\"quoted\"/<tag>/[brackets]/{braces}/|pipe|/back\\slash",
        "http://a.example/semi;colon,comma@at$dollar!bang*star(paren)'quote",
        "http://a.example/tab\there/new\nline",
        "http://a.example/ends-with-space ",
        "ftp://not.a.web.seed/but-text",
        "x",
        "%",
        "&",
        "=",
        "#",
        "?",
        "+",
        "&ws=http://injected.example/",
        "http://a.example/&tr=udp://injected.example:1&x.pe=1.2.3.4:5&so=1&xt=urn:btih:ffffffffffffffffffffffffffffffffffffffff",
    ];

    #[test]
    fn test_ws_roundtrip_of_awkward_strings() {
        let id20 = Id20::from_str("a621779b5e3d486e127c3efbca9b6f8d135f52e5").unwrap();
        for awkward in AWKWARD {
            let expected = awkward.trim();
            let magnet =
                Magnet::from_id20(id20, Vec::new(), None).with_web_seeds([(*awkward).to_owned()]);
            assert_eq!(magnet.web_seeds, [expected], "{awkward:?}");
            let rendered = magnet.to_string();
            let reparsed = Magnet::parse(&rendered).unwrap();
            assert_eq!(reparsed.web_seeds, [expected], "{awkward:?} -> {rendered}");
            assert_eq!(reparsed.as_id20(), Some(id20), "{rendered}");
            // Nothing leaked into another parameter.
            assert!(reparsed.trackers.is_empty(), "{rendered}");
            assert!(reparsed.peers.is_empty(), "{rendered}");
            assert_eq!(reparsed.get_select_only(), None, "{rendered}");
            // And it is stable.
            assert_eq!(reparsed.to_string(), rendered);
        }
    }

    #[test]
    fn test_ws_roundtrip_of_all_awkward_strings_together_with_everything_else() {
        let v1 = Id20::from_str("a621779b5e3d486e127c3efbca9b6f8d135f52e5").unwrap();
        let v2 = Id32::from_str("caf1e1c30e81cb361b9ee167c4aa64228a7fa4fa9f6105232b28ad099f3a302e")
            .unwrap();
        let magnet = Magnet::new(
            Some(v1),
            Some(v2),
            vec!["http://t.example/announce?k=v&x=1".to_owned()],
            Some(vec![1, 3]),
        )
        .unwrap()
        .with_web_seeds(AWKWARD.iter().map(|s| (*s).to_owned()));
        let reparsed = Magnet::parse(&magnet.to_string()).unwrap();
        assert_eq!(reparsed.web_seeds, magnet.web_seeds);
        assert_eq!(reparsed.trackers, magnet.trackers);
        assert_eq!(reparsed.get_select_only(), Some(vec![1, 3]));
        assert_eq!(reparsed.as_id20(), Some(v1));
        assert_eq!(reparsed.as_id32(), Some(v2));
    }

    #[test]
    fn test_ws_roundtrip_of_every_byte_value() {
        let id20 = Id20::from_str("a621779b5e3d486e127c3efbca9b6f8d135f52e5").unwrap();
        // Every char below 0x250 except those that `trim` would remove at the ends.
        let all: String = (0x21u32..0x250).filter_map(char::from_u32).collect();
        let magnet =
            Magnet::from_id20(id20, Vec::new(), None).with_web_seeds([format!("http://h/{all}")]);
        let reparsed = Magnet::parse(&magnet.to_string()).unwrap();
        assert_eq!(reparsed.web_seeds, magnet.web_seeds);
    }

    #[test]
    fn test_tr_roundtrip_of_a_tracker_with_query_characters() {
        // A tracker URL with `&` must not turn into two parameters.
        let id20 = Id20::from_str("a621779b5e3d486e127c3efbca9b6f8d135f52e5").unwrap();
        let tracker = "http://t.example/announce?passkey=abc&x=1#f%41".to_owned();
        let magnet = Magnet::from_id20(id20, vec![tracker.clone()], None);
        let reparsed = Magnet::parse(&magnet.to_string()).unwrap();
        assert_eq!(reparsed.trackers, [tracker]);
    }

    #[test]
    fn test_magnet_to_string() {
        let id20 = Id20::from_str("a621779b5e3d486e127c3efbca9b6f8d135f52e5").unwrap();
        assert_eq!(
            &Magnet::from_id20(id20, Default::default(), None).to_string(),
            "magnet:?xt=urn:btih:a621779b5e3d486e127c3efbca9b6f8d135f52e5"
        );

        assert_eq!(
            &Magnet::from_id20(id20, vec!["foo".to_string(), "bar".to_string()], None).to_string(),
            "magnet:?xt=urn:btih:a621779b5e3d486e127c3efbca9b6f8d135f52e5&tr=foo&tr=bar"
        );

        assert_eq!(
            &Magnet::from_id20(id20, Default::default(), Some(vec![1, 2, 3])).to_string(),
            "magnet:?xt=urn:btih:a621779b5e3d486e127c3efbca9b6f8d135f52e5&so=1,2,3"
        );
    }
}
