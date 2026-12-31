pub mod json;
#[cfg(feature = "postgres")]
pub mod postgres;

use std::{collections::HashSet, path::PathBuf};

use anyhow::Context;
use async_trait::async_trait;
use bytes::Bytes;
use futures::stream::BoxStream;
use librqbit_core::info_hash::InfoHashes;
use librqbit_core::magnet::Magnet;
use librqbit_core::{Id20, Id32};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{
    AddTorrent, AddTorrentOptions, bitv_factory::BitVFactory, session::TorrentId,
    torrent_state::ManagedTorrentHandle,
};

#[derive(Serialize, Deserialize, Clone)]
pub struct SerializedTorrent {
    #[serde(
        serialize_with = "serialize_info_hash",
        deserialize_with = "deserialize_info_hash"
    )]
    info_hash: Id20,
    /// The full BEP 52 (v2) info hash of v2 and hybrid torrents. Absent for v1 torrents, and in
    /// files written before v2 identities existed, so those load and (for v1) are written back
    /// byte for byte the same.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_info_hash_v2",
        deserialize_with = "deserialize_opt_info_hash_v2"
    )]
    info_hash_v2: Option<Id32>,
    #[serde(skip)]
    torrent_bytes: Bytes,
    trackers: HashSet<String>,
    /// The web seeds the torrent uses. Absent in files written before web seeds were supported.
    ///
    /// With [`web_seeds_exclusive`](Self::web_seeds_exclusive) set this is the whole list, and
    /// nothing is added to it when the torrent is restored. Without (what was written before web
    /// seeds could be removed) it is those the torrent was given, and the ones its `.torrent`
    /// file lists are added to them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    web_seeds: Vec<String>,
    /// `web_seeds` is the whole list: a web seed that is not in it (one that the user removed,
    /// though the `.torrent` file lists it) is not used. The list is always written whole, so
    /// that a removal sticks; only entries written by an older version lack the flag, and they
    /// keep being merged with the file's own list until the list is first changed.
    #[serde(default, skip_serializing_if = "is_false")]
    web_seeds_exclusive: bool,
    output_folder: PathBuf,
    only_files: Option<Vec<usize>>,
    is_paused: bool,
    /// Why the saved `.torrent` file could not be used (empty, unreadable), if it exists but
    /// could not. A file that is missing is not a problem: a magnet that was never resolved has
    /// none. Not stored; set when the entry is loaded.
    #[serde(skip)]
    torrent_file_problem: Option<String>,
}

impl SerializedTorrent {
    pub fn info_hash(&self) -> &Id20 {
        &self.info_hash
    }

    /// Whether the saved `.torrent` file was read. If not, the torrent is restored from a magnet
    /// link, which has to find its metadata from peers first.
    pub(crate) fn has_torrent_bytes(&self) -> bool {
        return !self.torrent_bytes.is_empty();
    }

    pub(crate) fn torrent_file_problem(&self) -> Option<&str> {
        return self.torrent_file_problem.as_deref();
    }

    pub(crate) fn trackers(&self) -> impl Iterator<Item = &str> {
        return self.trackers.iter().map(String::as_str);
    }

    pub(crate) fn output_folder(&self) -> &std::path::Path {
        return &self.output_folder;
    }

    pub(crate) fn only_files(&self) -> Option<&[usize]> {
        return self.only_files.as_deref();
    }

    /// The full identity: `info_hash` is the primary 20-byte hash, `info_hash_v2` adds the v2
    /// hash of v2 and hybrid torrents.
    #[allow(clippy::needless_return)]
    pub fn info_hashes(&self) -> InfoHashes {
        return match self.info_hash_v2 {
            None => InfoHashes::from_v1(self.info_hash),
            // A v2-only torrent has no v1 hash: its primary hash is the truncated v2 hash.
            Some(v2) if v2.truncate_for_dht() == self.info_hash => InfoHashes::from_v2(v2),
            Some(v2) => InfoHashes::hybrid(self.info_hash, v2),
        };
    }

    pub fn into_add_torrent(self) -> anyhow::Result<(AddTorrent<'static>, AddTorrentOptions)> {
        let trackers: Vec<String> = self.trackers.iter().cloned().collect();
        let add_torrent = if !self.torrent_bytes.is_empty() {
            AddTorrent::TorrentFileBytes(self.torrent_bytes)
        } else {
            let info_hashes = self.info_hashes();
            let magnet = Magnet::new(
                info_hashes.v1(),
                info_hashes.v2(),
                self.trackers.into_iter().collect(),
                self.only_files.clone(),
            )?
            .to_string();
            AddTorrent::from_url(magnet)
        };

        let opts = AddTorrentOptions {
            paused: self.is_paused,
            output_folder: Some(
                self.output_folder
                    .to_str()
                    .context("broken path")?
                    .to_owned(),
            ),
            only_files: self.only_files,
            overwrite: true,
            // The stored trackers are all the torrent had: its own and those it was given. A
            // magnet carries them already; for a saved file they are added to the file's own
            // (the ones it lists are not repeated).
            trackers: (!trackers.is_empty()).then_some(trackers),
            // Merged with the file's own `url-list`, without repeating what it lists, unless this
            // is the whole list.
            web_seeds: (!self.web_seeds.is_empty()).then_some(self.web_seeds),
            web_seeds_exclusive: self.web_seeds_exclusive,
            ..Default::default()
        };

        Ok((add_torrent, opts))
    }
}

// TODO: make this info_hash first, ID-second.
// `async_trait` adds `#[must_use]` to a return type that is already must_use.
#[allow(clippy::double_must_use)]
#[async_trait]
pub trait SessionPersistenceStore: core::fmt::Debug + Send + Sync + BitVFactory {
    async fn next_id(&self) -> anyhow::Result<TorrentId>;
    async fn store(&self, id: TorrentId, torrent: &ManagedTorrentHandle) -> anyhow::Result<()>;
    async fn delete(&self, id: TorrentId) -> anyhow::Result<()>;
    async fn get(&self, id: TorrentId) -> anyhow::Result<SerializedTorrent>;
    async fn update_metadata(
        &self,
        id: TorrentId,
        torrent: &ManagedTorrentHandle,
    ) -> anyhow::Result<()>;
    /// Stores the web seeds that the torrent has now, as the whole list (the torrent's
    /// `.torrent` file or magnet link is not consulted for more when it is restored), and nothing
    /// else about it.
    async fn update_web_seeds(
        &self,
        id: TorrentId,
        torrent: &ManagedTorrentHandle,
    ) -> anyhow::Result<()>;
    async fn stream_all(
        &self,
    ) -> anyhow::Result<BoxStream<'_, anyhow::Result<(TorrentId, SerializedTorrent)>>>;
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn serialize_info_hash<S>(id: &Id20, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    id.as_string().serialize(serializer)
}

fn deserialize_info_hash<'de, D>(deserializer: D) -> Result<Id20, D::Error>
where
    D: Deserializer<'de>,
{
    Id20::deserialize(deserializer)
}

fn serialize_opt_info_hash_v2<S>(id: &Option<Id32>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    id.map(|id| id.as_string()).serialize(serializer)
}

fn deserialize_opt_info_hash_v2<'de, D>(deserializer: D) -> Result<Option<Id32>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<Id32>::deserialize(deserializer)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::needless_return)]

    use super::*;

    const V1_HEX: &str = "a621779b5e3d486e127c3efbca9b6f8d135f52e5";
    const V2_HEX: &str = "caf1e1c30e81cb361b9ee167c4aa64228a7fa4fa9f6105232b28ad099f3a302e";

    // The session.json entry, exactly as it was written before `info_hash_v2` existed.
    const OLD_FORMAT_ENTRY: &str = concat!(
        r#"{"info_hash":"a621779b5e3d486e127c3efbca9b6f8d135f52e5","#,
        r#""trackers":["http://tracker.example/announce"],"#,
        r#""output_folder":"/downloads/x","only_files":[0,2],"is_paused":false}"#
    );

    fn id20() -> Id20 {
        return V1_HEX.parse().unwrap();
    }

    fn id32() -> Id32 {
        return V2_HEX.parse().unwrap();
    }

    fn v1_torrent() -> SerializedTorrent {
        return SerializedTorrent {
            info_hash: id20(),
            info_hash_v2: None,
            torrent_bytes: Bytes::new(),
            trackers: HashSet::from(["http://tracker.example/announce".to_owned()]),
            web_seeds: Vec::new(),
            web_seeds_exclusive: false,
            output_folder: PathBuf::from("/downloads/x"),
            only_files: Some(vec![0, 2]),
            is_paused: false,
            torrent_file_problem: None,
        };
    }

    fn hybrid_torrent() -> SerializedTorrent {
        return SerializedTorrent {
            info_hash_v2: Some(id32()),
            ..v1_torrent()
        };
    }

    fn magnet_url(torrent: SerializedTorrent) -> String {
        let (add, _) = torrent.into_add_torrent().unwrap();
        return match add {
            AddTorrent::Url(url) => url.into_owned(),
            AddTorrent::TorrentFileBytes(_) => panic!("expected a magnet"),
        };
    }

    #[test]
    fn old_format_entry_loads() {
        let st: SerializedTorrent = serde_json::from_str(OLD_FORMAT_ENTRY).unwrap();
        assert_eq!(st.info_hash.as_string(), V1_HEX);
        assert_eq!(st.info_hash_v2, None);
        assert_eq!(st.info_hashes(), InfoHashes::from_v1(st.info_hash));
        assert_eq!(st.only_files, Some(vec![0, 2]));
        assert!(!st.is_paused);
    }

    #[test]
    fn v1_torrent_serializes_byte_identically_to_the_old_format() {
        let json = serde_json::to_string(&v1_torrent()).unwrap();
        assert_eq!(json, OLD_FORMAT_ENTRY);
        assert!(!json.contains("info_hash_v2"));
    }

    #[test]
    fn old_format_roundtrips_byte_identically() {
        let st: SerializedTorrent = serde_json::from_str(OLD_FORMAT_ENTRY).unwrap();
        assert_eq!(serde_json::to_string(&st).unwrap(), OLD_FORMAT_ENTRY);
    }

    #[test]
    fn hybrid_roundtrips_with_info_hash_v2() {
        let json = serde_json::to_string(&hybrid_torrent()).unwrap();
        assert!(
            json.contains(&format!(r#""info_hash_v2":"{V2_HEX}""#)),
            "{json}"
        );

        let st: SerializedTorrent = serde_json::from_str(&json).unwrap();
        assert_eq!(st.info_hash.as_string(), V1_HEX);
        assert_eq!(st.info_hash_v2.unwrap().as_string(), V2_HEX);
        assert_eq!(st.info_hashes(), InfoHashes::hybrid(id20(), id32()));
        assert_eq!(serde_json::to_string(&st).unwrap(), json);
    }

    #[test]
    fn web_seeds_are_stored_and_given_back_when_the_torrent_is_restored() {
        let st = SerializedTorrent {
            web_seeds: vec!["http://mirror.example/files/".to_owned()],
            ..v1_torrent()
        };
        let json = serde_json::to_string(&st).unwrap();
        assert!(
            json.contains(r#""web_seeds":["http://mirror.example/files/"]"#),
            "{json}"
        );

        let loaded: SerializedTorrent = serde_json::from_str(&json).unwrap();
        let (_, opts) = loaded.into_add_torrent().unwrap();
        assert_eq!(
            opts.web_seeds,
            Some(vec!["http://mirror.example/files/".to_owned()])
        );

        // Nothing stored, nothing given.
        let (_, opts) = v1_torrent().into_add_torrent().unwrap();
        assert_eq!(opts.web_seeds, None);
    }

    /// A list that is the whole list says so in the entry, also when it is empty (every web seed
    /// removed), and is restored as exactly that; an entry without the flag is the older kind.
    #[test]
    fn a_whole_list_of_web_seeds_is_marked_and_restored_as_such() {
        for web_seeds in [Vec::new(), vec!["http://mirror.example/files/".to_owned()]] {
            let st = SerializedTorrent {
                web_seeds: web_seeds.clone(),
                web_seeds_exclusive: true,
                ..v1_torrent()
            };
            let json = serde_json::to_string(&st).unwrap();
            assert!(json.contains(r#""web_seeds_exclusive":true"#), "{json}");
            let (_, opts) = serde_json::from_str::<SerializedTorrent>(&json)
                .unwrap()
                .into_add_torrent()
                .unwrap();
            assert!(opts.web_seeds_exclusive);
            assert_eq!((!web_seeds.is_empty()).then_some(web_seeds), opts.web_seeds);
        }

        let (_, opts) = serde_json::from_str::<SerializedTorrent>(OLD_FORMAT_ENTRY)
            .unwrap()
            .into_add_torrent()
            .unwrap();
        assert!(!opts.web_seeds_exclusive);
    }

    #[test]
    fn older_rqbit_ignores_info_hash_v2() {
        // What rqbit before `info_hash_v2` reads: the same struct without that field.
        #[derive(Deserialize)]
        struct OldSerializedTorrent {
            info_hash: String,
            only_files: Option<Vec<usize>>,
        }
        let json = serde_json::to_string(&hybrid_torrent()).unwrap();
        let old: OldSerializedTorrent = serde_json::from_str(&json).unwrap();
        assert_eq!(old.info_hash, V1_HEX);
        assert_eq!(old.only_files, Some(vec![0, 2]));
    }

    #[test]
    fn v2_only_entry_has_the_truncated_primary_hash() {
        let v2 = id32();
        let st = SerializedTorrent {
            info_hash: v2.truncate_for_dht(),
            info_hash_v2: Some(v2),
            ..v1_torrent()
        };
        assert_eq!(st.info_hashes(), InfoHashes::from_v2(v2));
        let url = magnet_url(st);
        assert!(!url.contains("btih"), "{url}");
        assert!(url.contains(&format!("xt=urn:btmh:1220{V2_HEX}")), "{url}");
    }

    #[test]
    fn magnet_restore_of_a_v1_torrent_has_no_btmh() {
        let url = magnet_url(v1_torrent());
        assert!(url.contains(&format!("xt=urn:btih:{V1_HEX}")), "{url}");
        assert!(!url.contains("btmh"), "{url}");
        assert!(url.contains("so=0,2"), "{url}");
    }

    #[test]
    fn magnet_restore_of_a_hybrid_includes_btmh() {
        let url = magnet_url(hybrid_torrent());
        assert!(url.contains(&format!("xt=urn:btih:{V1_HEX}")), "{url}");
        assert!(url.contains(&format!("xt=urn:btmh:1220{V2_HEX}")), "{url}");
        assert!(url.contains("so=0,2"), "{url}");

        // It parses back to the same identity.
        let magnet = Magnet::parse(&url).unwrap();
        assert_eq!(
            InfoHashes::from_magnet(&magnet).unwrap(),
            hybrid_torrent().info_hashes()
        );
    }

    #[test]
    fn torrent_bytes_win_over_the_magnet() {
        let mut st = hybrid_torrent();
        st.torrent_bytes = Bytes::from_static(b"d4:infodee");
        let (add, _) = st.into_add_torrent().unwrap();
        assert!(matches!(add, AddTorrent::TorrentFileBytes(_)));
    }
}
