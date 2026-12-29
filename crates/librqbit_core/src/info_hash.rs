//! Versioned torrent identity (BEP 3 and BEP 52).
//!
//! A torrent has a v1 identity (SHA-1 of the info dict), a v2 identity (SHA-256 of the same
//! info dict bytes, only when the info dict declares `meta version` 2), or both (a hybrid
//! torrent: one info dict, two hashes).
//!
//! Wherever BEP 52 needs a 20-byte info hash (handshake, trackers, DHT) it uses the first 20
//! bytes of the v2 hash. [`InfoHashes::primary`] is the one 20-byte key the rest of rqbit
//! uses for a torrent: the v1 hash if there is one, otherwise the truncated v2 hash.

#![allow(clippy::needless_return)]

use serde_derive::{Deserialize, Serialize};

use crate::{
    hash_id::{Id20, Id32},
    magnet::Magnet,
};

/// The `meta version` value that declares BEP 52 compatibility.
pub const META_VERSION_V2: u32 = 2;

#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum InfoHashError {
    #[error("info dict has neither v1 fields (pieces) nor `meta version` 2, it has no identity")]
    NoIdentity,
    #[error("info hash mismatch: v1 hash is {actual:?}, expected {expected:?}")]
    V1Mismatch { expected: Id20, actual: Id20 },
    #[error("info hash mismatch: v2 hash is {actual:?}, the magnet link's btmh is {expected:?}")]
    V2Mismatch { expected: Id32, actual: Id32 },
    #[error(
        "the magnet link only has a btmh (v2 hash), but the metadata doesn't declare `meta version` 2"
    )]
    V2NotDeclared,
    #[error("the metadata is not a bencoded info dictionary")]
    MalformedInfo,
}

/// Which BitTorrent protocol version(s) a torrent's identity covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TorrentVersion {
    #[default]
    V1,
    V2,
    Hybrid,
}

impl TorrentVersion {
    pub const fn as_str(&self) -> &'static str {
        match self {
            TorrentVersion::V1 => "v1",
            TorrentVersion::V2 => "v2",
            TorrentVersion::Hybrid => "hybrid",
        }
    }
}

impl std::fmt::Display for TorrentVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        return f.write_str(self.as_str());
    }
}

/// The identity of a torrent. Invariant: at least one of the hashes is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InfoHashes {
    v1: Option<Id20>,
    v2: Option<Id32>,
}

impl InfoHashes {
    /// `None` if both are `None`.
    pub fn new(v1: Option<Id20>, v2: Option<Id32>) -> Option<Self> {
        if v1.is_none() && v2.is_none() {
            return None;
        }
        return Some(Self { v1, v2 });
    }

    /// A v1-only identity.
    pub fn from_v1(hash: Id20) -> Self {
        return Self {
            v1: Some(hash),
            v2: None,
        };
    }

    /// A v2-only identity.
    pub fn from_v2(hash: Id32) -> Self {
        return Self {
            v1: None,
            v2: Some(hash),
        };
    }

    /// A hybrid identity: one info dict, hashed twice.
    pub fn hybrid(v1: Id20, v2: Id32) -> Self {
        return Self {
            v1: Some(v1),
            v2: Some(v2),
        };
    }

    /// The identity a magnet link declares: `btih` and/or `btmh`.
    pub fn from_magnet(magnet: &Magnet) -> Option<Self> {
        return Self::new(magnet.as_id20(), magnet.as_id32());
    }

    /// Compute the identity from the exact bytes of a bencoded info dict.
    ///
    /// - `has_v1_fields`: the dict has the v1 fields (`pieces`), so its SHA-1 is the v1 hash.
    /// - `meta_version`: the dict's `meta version`. Only 2 declares BEP 52, and then its
    ///   SHA-256 is the v2 hash. Any other value is not a v2 declaration.
    ///
    /// A dict with both is a hybrid: one info dict, two hashes.
    #[cfg(any(feature = "sha1-ring", feature = "sha1-crypto-hash"))]
    pub fn from_info_bytes(
        info_bytes: &[u8],
        has_v1_fields: bool,
        meta_version: Option<u32>,
    ) -> Result<Self, InfoHashError> {
        use sha1w::{ISha1, ISha256};

        let v1 = has_v1_fields.then(|| {
            let mut digest = sha1w::Sha1::new();
            digest.update(info_bytes);
            return Id20::new(digest.finish());
        });
        let v2 = (meta_version == Some(META_VERSION_V2)).then(|| {
            let mut digest = sha1w::Sha256::new();
            digest.update(info_bytes);
            return Id32::new(digest.finish());
        });
        return Self::new(v1, v2).ok_or(InfoHashError::NoIdentity);
    }

    pub fn version(&self) -> TorrentVersion {
        return match (self.v1, self.v2) {
            (Some(_), Some(_)) => TorrentVersion::Hybrid,
            (Some(_), None) => TorrentVersion::V1,
            (None, _) => TorrentVersion::V2,
        };
    }

    pub fn v1(&self) -> Option<Id20> {
        return self.v1;
    }

    pub fn v2(&self) -> Option<Id32> {
        return self.v2;
    }

    /// The first 20 bytes of the v2 hash (BEP 52), if there is a v2 hash.
    pub fn v2_truncated(&self) -> Option<Id20> {
        return self.v2.map(|v2| v2.truncate_for_dht());
    }

    /// The 20-byte session key of the torrent: the v1 hash if there is one, otherwise the
    /// truncated v2 hash.
    pub fn primary(&self) -> Id20 {
        return match (self.v1, self.v2) {
            (Some(v1), _) => v1,
            (None, Some(v2)) => v2.truncate_for_dht(),
            (None, None) => unreachable!("InfoHashes always has at least one hash"),
        };
    }

    /// Every 20-byte id this torrent is known by on the wire: the v1 hash and the truncated v2
    /// hash, without duplicates.
    pub fn protocol_ids(&self) -> Vec<Id20> {
        let mut ids = Vec::with_capacity(2);
        ids.extend(self.v1);
        if let Some(truncated) = self.v2_truncated()
            && !ids.contains(&truncated)
        {
            ids.push(truncated);
        }
        return ids;
    }

    /// Whether `id` is one of this torrent's [`protocol_ids`](Self::protocol_ids).
    pub fn matches(&self, id: Id20) -> bool {
        return self.v1 == Some(id) || self.v2_truncated() == Some(id);
    }

    /// Whether `id` is this torrent's full v2 hash.
    pub fn matches_v2(&self, id: Id32) -> bool {
        return self.v2 == Some(id);
    }

    /// Whether the two identities share any protocol id, i.e. they can be the same torrent.
    pub fn overlaps(&self, other: &InfoHashes) -> bool {
        return self.protocol_ids().into_iter().any(|id| other.matches(id));
    }

    /// Check the identity declared by the metadata that was fetched for a magnet (`fetched`)
    /// against the identity the magnet declared (`self`).
    ///
    /// - The v1 hash, if the magnet had one, must match.
    /// - The `btmh`, if the magnet had one, must match the metadata's v2 hash when the
    ///   metadata declares `meta version` 2. If the metadata doesn't declare v2, the `btmh`
    ///   is ignored (the caller should warn, see [`Self::btmh_ignored_by`]).
    ///
    /// Returns what the metadata declares, which is the identity to use from now on.
    ///
    /// A magnet with only a `btmh` has nothing to check metadata against unless the metadata
    /// declares `meta version` 2: that is [`InfoHashError::V2NotDeclared`].
    pub fn verify_fetched(&self, fetched: &InfoHashes) -> Result<InfoHashes, InfoHashError> {
        if let (Some(expected), Some(actual)) = (self.v1, fetched.v1)
            && expected != actual
        {
            return Err(InfoHashError::V1Mismatch { expected, actual });
        }
        if let (Some(expected), Some(actual)) = (self.v2, fetched.v2)
            && expected != actual
        {
            return Err(InfoHashError::V2Mismatch { expected, actual });
        }
        if self.v1.is_none() && fetched.v2.is_none() {
            return Err(InfoHashError::V2NotDeclared);
        }
        return Ok(*fetched);
    }

    /// Verify the exact bytes of an info dict fetched for a magnet (BEP 9) against the identity
    /// the magnet declared, and return the identity the info dict has.
    ///
    /// - With a `btih`, SHA-1(info) must equal it, whatever the dict looks like.
    /// - With a `btmh`, SHA-256(info) must equal it, when the dict declares `meta version` 2.
    ///   A `btmh` is ignored when it doesn't (and then it must have a `btih`, see
    ///   [`Self::verify_fetched`]); use [`Self::btmh_ignored_by`] to warn about it.
    /// - With both, both are checked.
    #[cfg(any(feature = "sha1-ring", feature = "sha1-crypto-hash"))]
    pub fn verify_info_bytes(&self, info_bytes: &[u8]) -> Result<InfoHashes, InfoHashError> {
        use sha1w::ISha1;

        let (meta_version, has_v1_fields) = crate::torrent_metainfo::probe_info_dict(info_bytes)
            .ok_or(InfoHashError::MalformedInfo)?;
        if let Some(expected) = self.v1 {
            let mut digest = sha1w::Sha1::new();
            digest.update(info_bytes);
            let actual = Id20::new(digest.finish());
            if actual != expected {
                return Err(InfoHashError::V1Mismatch { expected, actual });
            }
        }
        let fetched = Self::from_info_bytes(info_bytes, has_v1_fields, meta_version)?;
        return self.verify_fetched(&fetched);
    }

    /// True when `self` (a magnet's identity) has a `btmh` that the fetched metadata doesn't
    /// declare, so [`Self::verify_fetched`] ignored it.
    pub fn btmh_ignored_by(&self, fetched: &InfoHashes) -> bool {
        return self.v2.is_some() && fetched.v2.is_none();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id20(byte: u8) -> Id20 {
        return Id20::new([byte; 20]);
    }

    fn id32(byte: u8) -> Id32 {
        return Id32::new([byte; 32]);
    }

    #[test]
    fn constructors() {
        let v1 = InfoHashes::from_v1(id20(1));
        assert_eq!(v1.v1(), Some(id20(1)));
        assert_eq!(v1.v2(), None);
        assert_eq!(v1.version(), TorrentVersion::V1);

        let v2 = InfoHashes::from_v2(id32(2));
        assert_eq!(v2.v1(), None);
        assert_eq!(v2.v2(), Some(id32(2)));
        assert_eq!(v2.version(), TorrentVersion::V2);

        let hybrid = InfoHashes::hybrid(id20(1), id32(2));
        assert_eq!(hybrid.v1(), Some(id20(1)));
        assert_eq!(hybrid.v2(), Some(id32(2)));
        assert_eq!(hybrid.version(), TorrentVersion::Hybrid);
    }

    #[test]
    fn new_requires_at_least_one_hash() {
        assert_eq!(InfoHashes::new(None, None), None);
        assert_eq!(
            InfoHashes::new(Some(id20(1)), None),
            Some(InfoHashes::from_v1(id20(1)))
        );
        assert_eq!(
            InfoHashes::new(None, Some(id32(2))),
            Some(InfoHashes::from_v2(id32(2)))
        );
        assert_eq!(
            InfoHashes::new(Some(id20(1)), Some(id32(2))),
            Some(InfoHashes::hybrid(id20(1), id32(2)))
        );
    }

    #[test]
    fn primary_and_truncation() {
        let mut v2_bytes = [0u8; 32];
        for (idx, byte) in v2_bytes.iter_mut().enumerate() {
            *byte = idx as u8;
        }
        let v2 = Id32::new(v2_bytes);
        let truncated = Id20::new(v2_bytes[..20].try_into().unwrap());

        assert_eq!(InfoHashes::from_v1(id20(1)).v2_truncated(), None);
        assert_eq!(InfoHashes::from_v1(id20(1)).primary(), id20(1));

        assert_eq!(InfoHashes::from_v2(v2).v2_truncated(), Some(truncated));
        assert_eq!(InfoHashes::from_v2(v2).primary(), truncated);

        let hybrid = InfoHashes::hybrid(id20(9), v2);
        assert_eq!(hybrid.v2_truncated(), Some(truncated));
        assert_eq!(hybrid.primary(), id20(9));
    }

    #[test]
    fn protocol_ids_are_deduplicated() {
        assert_eq!(InfoHashes::from_v1(id20(1)).protocol_ids(), vec![id20(1)]);

        let v2 = id32(2);
        let truncated = v2.truncate_for_dht();
        assert_eq!(InfoHashes::from_v2(v2).protocol_ids(), vec![truncated]);
        assert_eq!(
            InfoHashes::hybrid(id20(1), v2).protocol_ids(),
            vec![id20(1), truncated]
        );

        // A v1 hash that happens to equal the truncated v2 hash is listed once.
        assert_eq!(
            InfoHashes::hybrid(truncated, v2).protocol_ids(),
            vec![truncated]
        );
    }

    #[test]
    fn matches_checks_protocol_ids() {
        let v2 = id32(2);
        let hybrid = InfoHashes::hybrid(id20(1), v2);
        assert!(hybrid.matches(id20(1)));
        assert!(hybrid.matches(v2.truncate_for_dht()));
        assert!(!hybrid.matches(id20(3)));
        assert!(hybrid.matches_v2(v2));
        assert!(!hybrid.matches_v2(id32(3)));

        let v1 = InfoHashes::from_v1(id20(1));
        assert!(v1.matches(id20(1)));
        assert!(!v1.matches(v2.truncate_for_dht()));
        assert!(!v1.matches_v2(v2));

        let only_v2 = InfoHashes::from_v2(v2);
        assert!(only_v2.matches(v2.truncate_for_dht()));
        assert!(!only_v2.matches(id20(1)));
        assert!(only_v2.matches_v2(v2));
    }

    #[test]
    fn overlaps_by_any_protocol_id() {
        let v2 = id32(2);
        let hybrid = InfoHashes::hybrid(id20(1), v2);
        assert!(hybrid.overlaps(&InfoHashes::from_v1(id20(1))));
        assert!(hybrid.overlaps(&InfoHashes::from_v2(v2)));
        assert!(!hybrid.overlaps(&InfoHashes::from_v1(id20(7))));
        assert!(!hybrid.overlaps(&InfoHashes::from_v2(id32(7))));
    }

    #[test]
    fn from_magnet_uses_btih_and_btmh() {
        let v1_hex = "a621779b5e3d486e127c3efbca9b6f8d135f52e5";
        let v2_hex = "caf1e1c30e81cb361b9ee167c4aa64228a7fa4fa9f6105232b28ad099f3a302e";

        let m = Magnet::parse(&format!("magnet:?xt=urn:btih:{v1_hex}")).unwrap();
        let hashes = InfoHashes::from_magnet(&m).unwrap();
        assert_eq!(hashes.version(), TorrentVersion::V1);
        assert_eq!(hashes.v1().unwrap().as_string(), v1_hex);

        let m = Magnet::parse(&format!("magnet:?xt=urn:btmh:1220{v2_hex}")).unwrap();
        let hashes = InfoHashes::from_magnet(&m).unwrap();
        assert_eq!(hashes.version(), TorrentVersion::V2);
        assert_eq!(hashes.v2().unwrap().as_string(), v2_hex);

        let m = Magnet::parse(&format!(
            "magnet:?xt=urn:btih:{v1_hex}&xt=urn:btmh:1220{v2_hex}"
        ))
        .unwrap();
        let hashes = InfoHashes::from_magnet(&m).unwrap();
        assert_eq!(hashes.version(), TorrentVersion::Hybrid);
        assert_eq!(hashes.v1().unwrap().as_string(), v1_hex);
        assert_eq!(hashes.v2().unwrap().as_string(), v2_hex);

        // A bare 64 character hex string is a btmh-only magnet.
        let m = Magnet::parse(v2_hex).unwrap();
        assert_eq!(
            InfoHashes::from_magnet(&m)
                .unwrap()
                .v2()
                .unwrap()
                .as_string(),
            v2_hex
        );
        assert_eq!(InfoHashes::from_magnet(&m).unwrap().v1(), None);
    }

    #[test]
    fn verify_fetched_checks_both_hashes() {
        let v2 = id32(2);
        let hybrid = InfoHashes::hybrid(id20(1), v2);
        let v1_only = InfoHashes::from_v1(id20(1));

        // btih only magnet, hybrid metadata: the metadata's identity wins.
        assert_eq!(v1_only.verify_fetched(&hybrid), Ok(hybrid));
        // btih + btmh magnet, matching hybrid metadata.
        assert_eq!(hybrid.verify_fetched(&hybrid), Ok(hybrid));
        // btih + btmh magnet, metadata that doesn't declare v2: btmh is ignored.
        assert_eq!(hybrid.verify_fetched(&v1_only), Ok(v1_only));
        assert!(hybrid.btmh_ignored_by(&v1_only));
        assert!(!hybrid.btmh_ignored_by(&hybrid));
        assert!(!v1_only.btmh_ignored_by(&hybrid));

        // btmh only magnet: metadata that doesn't declare v2 can't be matched against it.
        let v2_only_magnet = InfoHashes::from_v2(v2);
        assert_eq!(
            v2_only_magnet.verify_fetched(&v1_only),
            Err(InfoHashError::V2NotDeclared)
        );
        assert_eq!(
            v2_only_magnet.verify_fetched(&hybrid),
            Ok(hybrid),
            "a hybrid fetched by btmh switches to the hybrid identity"
        );
        assert_eq!(
            v2_only_magnet.verify_fetched(&InfoHashes::from_v2(v2)),
            Ok(InfoHashes::from_v2(v2))
        );

        // btmh doesn't match the metadata that declares v2.
        let other = InfoHashes::hybrid(id20(1), id32(3));
        assert_eq!(
            hybrid.verify_fetched(&other),
            Err(InfoHashError::V2Mismatch {
                expected: id32(2),
                actual: id32(3)
            })
        );
        // v1 doesn't match.
        assert_eq!(
            v1_only.verify_fetched(&InfoHashes::from_v1(id20(5))),
            Err(InfoHashError::V1Mismatch {
                expected: id20(1),
                actual: id20(5)
            })
        );
    }

    // NOTE: no serde_json here: linking it into this crate's lib tests makes the integer
    // literal inference in lengths.rs ambiguous (`u32: PartialEq<serde_json::Value>`).
    #[test]
    fn version_serde_and_display() {
        use serde::Deserialize;
        use serde::de::{IntoDeserializer, value::Error, value::StrDeserializer};

        assert_eq!(TorrentVersion::default(), TorrentVersion::V1);
        for (version, text) in [
            (TorrentVersion::V1, "v1"),
            (TorrentVersion::V2, "v2"),
            (TorrentVersion::Hybrid, "hybrid"),
        ] {
            assert_eq!(version.to_string(), text);
            let deserializer: StrDeserializer<'_, Error> = text.into_deserializer();
            assert_eq!(TorrentVersion::deserialize(deserializer), Ok(version));
        }
        let deserializer: StrDeserializer<'_, Error> = "v3".into_deserializer();
        assert!(TorrentVersion::deserialize(deserializer).is_err());
    }

    #[cfg(any(feature = "sha1-ring", feature = "sha1-crypto-hash"))]
    mod from_info_bytes {
        use sha1w::{ISha1, ISha256};

        use super::*;

        const V1_DICT: &[u8] =
            b"d6:lengthi5e4:name1:a12:piece lengthi16384e6:pieces20:aaaaaaaaaaaaaaaaaaaae";
        const HYBRID_DICT: &[u8] = b"d6:lengthi5e12:meta versioni2e4:name1:a12:piece lengthi16384e6:pieces20:aaaaaaaaaaaaaaaaaaaae";
        const V2_ONLY_DICT: &[u8] = b"d12:meta versioni2e4:name1:a12:piece lengthi16384ee";

        fn sha1(bytes: &[u8]) -> Id20 {
            let mut digest = sha1w::Sha1::new();
            digest.update(bytes);
            return Id20::new(digest.finish());
        }

        fn sha256(bytes: &[u8]) -> Id32 {
            let mut digest = sha1w::Sha256::new();
            digest.update(bytes);
            return Id32::new(digest.finish());
        }

        #[test]
        fn v1_dict_gives_v1_only() {
            let hashes = InfoHashes::from_info_bytes(V1_DICT, true, None).unwrap();
            assert_eq!(hashes, InfoHashes::from_v1(sha1(V1_DICT)));
            assert_eq!(hashes.version(), TorrentVersion::V1);
        }

        #[test]
        fn meta_version_2_with_v1_fields_is_hybrid() {
            let hashes = InfoHashes::from_info_bytes(HYBRID_DICT, true, Some(2)).unwrap();
            assert_eq!(hashes.version(), TorrentVersion::Hybrid);
            // v2 is the SHA-256 of the exact bytes, v1 is the SHA-1 of the same bytes.
            assert_eq!(hashes.v2(), Some(sha256(HYBRID_DICT)));
            assert_eq!(hashes.v1(), Some(sha1(HYBRID_DICT)));
            assert_eq!(hashes.primary(), sha1(HYBRID_DICT));
            assert_eq!(
                hashes.v2_truncated(),
                Some(sha256(HYBRID_DICT).truncate_for_dht())
            );
        }

        #[test]
        fn meta_version_2_without_v1_fields_is_v2_only() {
            let hashes = InfoHashes::from_info_bytes(V2_ONLY_DICT, false, Some(2)).unwrap();
            assert_eq!(hashes, InfoHashes::from_v2(sha256(V2_ONLY_DICT)));
            assert_eq!(hashes.primary(), sha256(V2_ONLY_DICT).truncate_for_dht());
        }

        #[test]
        fn no_identity_is_an_error() {
            assert_eq!(
                InfoHashes::from_info_bytes(V2_ONLY_DICT, false, None),
                Err(InfoHashError::NoIdentity)
            );
            // Only meta version 2 declares BEP 52.
            assert_eq!(
                InfoHashes::from_info_bytes(V2_ONLY_DICT, false, Some(3)),
                Err(InfoHashError::NoIdentity)
            );
        }

        #[test]
        fn other_meta_versions_do_not_declare_v2() {
            for meta_version in [Some(0), Some(1), Some(3)] {
                let hashes = InfoHashes::from_info_bytes(V1_DICT, true, meta_version).unwrap();
                assert_eq!(hashes, InfoHashes::from_v1(sha1(V1_DICT)));
            }
        }

        #[test]
        fn verify_info_bytes_btih_only() {
            let magnet = InfoHashes::from_v1(sha1(V1_DICT));
            assert_eq!(
                magnet.verify_info_bytes(V1_DICT),
                Ok(InfoHashes::from_v1(sha1(V1_DICT)))
            );
            // A hybrid dict fetched by its btih: the dict decides, it is a hybrid now.
            let magnet = InfoHashes::from_v1(sha1(HYBRID_DICT));
            assert_eq!(
                magnet.verify_info_bytes(HYBRID_DICT),
                Ok(InfoHashes::hybrid(sha1(HYBRID_DICT), sha256(HYBRID_DICT)))
            );
            // Wrong bytes.
            assert_eq!(
                magnet.verify_info_bytes(V1_DICT),
                Err(InfoHashError::V1Mismatch {
                    expected: sha1(HYBRID_DICT),
                    actual: sha1(V1_DICT)
                })
            );
            // The btih is checked even when the dict has no v1 fields.
            assert!(matches!(
                magnet.verify_info_bytes(V2_ONLY_DICT),
                Err(InfoHashError::V1Mismatch { .. })
            ));
        }

        #[test]
        fn verify_info_bytes_btmh_only() {
            let magnet = InfoHashes::from_v2(sha256(V2_ONLY_DICT));
            assert_eq!(
                magnet.verify_info_bytes(V2_ONLY_DICT),
                Ok(InfoHashes::from_v2(sha256(V2_ONLY_DICT)))
            );
            // A hybrid fetched by its btmh becomes a hybrid, v1 learned from the bytes.
            let magnet = InfoHashes::from_v2(sha256(HYBRID_DICT));
            let verified = magnet.verify_info_bytes(HYBRID_DICT).unwrap();
            assert_eq!(
                verified,
                InfoHashes::hybrid(sha1(HYBRID_DICT), sha256(HYBRID_DICT))
            );
            assert_eq!(verified.version(), TorrentVersion::Hybrid);
            assert_eq!(verified.primary(), sha1(HYBRID_DICT));
            // Wrong bytes.
            assert_eq!(
                magnet.verify_info_bytes(V2_ONLY_DICT),
                Err(InfoHashError::V2Mismatch {
                    expected: sha256(HYBRID_DICT),
                    actual: sha256(V2_ONLY_DICT)
                })
            );
            // Metadata without `meta version` 2 can't match a btmh.
            assert_eq!(
                magnet.verify_info_bytes(V1_DICT),
                Err(InfoHashError::V2NotDeclared)
            );
            assert_eq!(
                InfoHashes::from_v2(sha256(V1_DICT)).verify_info_bytes(V1_DICT),
                Err(InfoHashError::V2NotDeclared)
            );
        }

        #[test]
        fn verify_info_bytes_both() {
            let magnet = InfoHashes::hybrid(sha1(HYBRID_DICT), sha256(HYBRID_DICT));
            assert_eq!(magnet.verify_info_bytes(HYBRID_DICT), Ok(magnet));
            // btih ok, btmh wrong.
            let wrong_btmh = InfoHashes::hybrid(sha1(HYBRID_DICT), Id32::new([9; 32]));
            assert_eq!(
                wrong_btmh.verify_info_bytes(HYBRID_DICT),
                Err(InfoHashError::V2Mismatch {
                    expected: Id32::new([9; 32]),
                    actual: sha256(HYBRID_DICT)
                })
            );
            // btmh ok, btih wrong.
            let wrong_btih = InfoHashes::hybrid(Id20::new([9; 20]), sha256(HYBRID_DICT));
            assert!(matches!(
                wrong_btih.verify_info_bytes(HYBRID_DICT),
                Err(InfoHashError::V1Mismatch { .. })
            ));
            // The metadata doesn't declare v2: the btmh is ignored, the btih still decides.
            let magnet = InfoHashes::hybrid(sha1(V1_DICT), Id32::new([9; 32]));
            let verified = magnet.verify_info_bytes(V1_DICT).unwrap();
            assert_eq!(verified, InfoHashes::from_v1(sha1(V1_DICT)));
            assert!(magnet.btmh_ignored_by(&verified));
        }

        #[test]
        fn verify_info_bytes_rejects_non_dictionaries() {
            let magnet = InfoHashes::from_v1(sha1(b"i5e"));
            assert_eq!(
                magnet.verify_info_bytes(b"i5e"),
                Err(InfoHashError::MalformedInfo)
            );
        }
    }
}
