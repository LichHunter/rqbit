#![allow(clippy::needless_return)]
// Lint baseline: nesting predates the limit; remove when refactored.
#![expect(clippy::excessive_nesting)]

use std::{collections::BTreeSet, net::SocketAddr, str::FromStr};

use anyhow::Context;

use crate::hash_id::{Id20, Id32};

const MAX_SELECT_ONLY_ENTRIES: usize = 65_536;

/// Upper bound on `x.pe` entries kept from one magnet link; the rest are dropped.
pub const MAX_MAGNET_PEERS: usize = 50;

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

/// A parsed magnet link.
pub struct Magnet {
    id20: Option<Id20>,
    id32: Option<Id32>,
    pub trackers: Vec<String>,
    pub name: Option<String>,
    /// Peers from `x.pe` parameters (BEP 9), at most [`MAX_MAGNET_PEERS`].
    pub peers: Vec<MagnetPeer>,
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
            select_only: Self::canonicalize_select_only(select_only),
        }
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
            select_only: Self::canonicalize_select_only(select_only),
        })
    }

    /// Parse a magnet link.
    #[expect(clippy::too_many_lines)]
    pub fn parse(url: &str) -> anyhow::Result<Magnet> {
        if url.len() == 40
            && let Ok(id20) = Id20::from_str(url)
        {
            return Ok(Magnet {
                id20: Some(id20),
                id32: None,
                name: None,
                trackers: vec![],
                peers: vec![],
                select_only: None,
            });
        }
        // A bare 64 character hex string is a v2 info hash (a magnet with only a `btmh`).
        if url.len() == 64
            && let Ok(id32) = Id32::from_str(url)
        {
            return Ok(Magnet {
                id20: None,
                id32: Some(id32),
                name: None,
                trackers: vec![],
                peers: vec![],
                select_only: None,
            });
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
                "dn" if !value.is_empty() => name = Some(value.into_owned()),
                "dn" => {}
                "so" => {
                    for file_desc in value.split(',') {
                        let (start_idx, end_idx) =
                            if let Some((start, end)) = file_desc.split_once('-') {
                                let (Ok(start_idx), Ok(end_idx)) =
                                    (start.parse::<usize>(), end.parse::<usize>())
                                else {
                                    continue;
                                };
                                (start_idx, end_idx)
                            } else {
                                let Ok(index) = file_desc.parse::<usize>() else {
                                    continue;
                                };
                                (index, index)
                            };
                        if start_idx > end_idx {
                            continue;
                        }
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
            write!(f, "tr={tracker}")?;
        }
        for peer in self.peers.iter() {
            write_ampersand(f)?;
            write!(f, "x.pe={peer}")?;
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

    use super::{MAX_MAGNET_PEERS, MAX_SELECT_ONLY_ENTRIES, Magnet, MagnetPeer};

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
