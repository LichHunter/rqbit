#![allow(clippy::needless_return)]

mod options;
mod raw;
#[cfg(test)]
mod tests;
mod v1;
mod v2;
mod walk;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Context;
use bencode::{WithRawBytes, bencode_serialize_to_writer};
use buffers::ByteBufOwned;
use bytes::Bytes;
use librqbit_core::Id20;
use librqbit_core::info_hash::{InfoHashes, META_VERSION_V2, TorrentVersion};
use librqbit_core::magnet::Magnet;
use librqbit_core::merkle::Hash;
use librqbit_core::torrent_metainfo::TorrentMetaV1Owned;

use crate::spawn_utils::BlockingSpawner;
pub use options::{CreateTorrentError, CreateTorrentOptions};
use raw::{CreateTorrentRawResult, create_torrent_raw};
use v1::compute_info_hash;
use v2::{CreatedInfo, PieceLayersOut, TorrentFileV2Out, build_file_tree};

pub struct CreateTorrentResult {
    /// The torrent. For a v2-only torrent, `info.data` is a stub that has no v1 fields (an
    /// empty `pieces`, no files), `info.raw_bytes` is always the exact info dict and
    /// `info_hash` is [`InfoHashes::primary`].
    pub meta: TorrentMetaV1Owned,
    pub output_folder: PathBuf,
    info_hashes: InfoHashes,
    /// The `piece layers` of a v2 or hybrid torrent, by pieces root.
    piece_layers: BTreeMap<Hash, Vec<u8>>,
}

impl std::fmt::Debug for CreateTorrentResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        return f
            .debug_struct("CreateTorrentResult")
            .field("info_hashes", &self.info_hashes)
            .field("output_folder", &self.output_folder)
            .field("meta", &self.meta)
            .finish_non_exhaustive();
    }
}

impl CreateTorrentResult {
    pub fn as_info(&self) -> &TorrentMetaV1Owned {
        &self.meta
    }

    /// The 20 byte key of the torrent: the v1 info hash, or for a v2-only torrent the truncated
    /// v2 one. See [`InfoHashes::primary`].
    pub fn info_hash(&self) -> Id20 {
        self.meta.info_hash
    }

    pub fn info_hashes(&self) -> InfoHashes {
        self.info_hashes
    }

    pub fn version(&self) -> TorrentVersion {
        self.info_hashes.version()
    }

    /// `btih` for v1 and hybrid, `btmh` for v2 and hybrid.
    pub fn as_magnet(&self) -> Magnet {
        let trackers = self
            .meta
            .iter_announce()
            .map(|i| std::str::from_utf8(i.as_ref()).unwrap().to_owned())
            .collect();
        return Magnet::new(self.info_hashes.v1(), self.info_hashes.v2(), trackers, None)
            .expect("InfoHashes has at least one hash");
    }

    /// The `.torrent` file. For v2 and hybrid torrents it has the `piece layers`.
    pub fn as_bytes(&self) -> anyhow::Result<Bytes> {
        let mut b = Vec::new();
        if self.info_hashes.v2().is_some() {
            let out = TorrentFileV2Out {
                announce_list: self.meta.announce_list.clone(),
                encoding: self.meta.encoding.as_ref(),
                info: bencode::raw_value::RawValue(self.meta.info.raw_bytes.as_ref()),
                piece_layers: PieceLayersOut(&self.piece_layers),
            };
            bencode_serialize_to_writer(&out, &mut b).context("error serializing torrent")?;
        } else {
            bencode_serialize_to_writer(&self.meta, &mut b).context("error serializing torrent")?;
        }
        Ok(b.into())
    }
}

/// The exact bytes of the info dict and its hashes.
fn serialize_created_info(
    res: &CreateTorrentRawResult,
) -> anyhow::Result<(InfoHashes, Bytes, BTreeMap<Hash, Vec<u8>>)> {
    let Some(v2) = res.v2.as_ref() else {
        let (hash, bytes) = compute_info_hash(&res.info)?;
        return Ok((InfoHashes::from_v1(hash), bytes, BTreeMap::new()));
    };
    let info = &res.info;
    let hybrid = res.version == TorrentVersion::Hybrid;
    let file_tree = build_file_tree(&v2.files)?;
    let created = CreatedInfo {
        attr: info.attr.as_ref().filter(|_| hybrid),
        file_tree: &file_tree,
        files: info.files.as_ref().filter(|_| hybrid),
        length: info.length.filter(|_| hybrid),
        meta_version: META_VERSION_V2,
        name: info.name.as_ref().context("internal error: no name")?,
        piece_length: info.piece_length,
        pieces: hybrid.then_some(&info.pieces),
        sha1: info.sha1.as_ref().filter(|_| hybrid),
    };
    let mut bytes = Vec::new();
    bencode_serialize_to_writer(&created, &mut bytes)?;
    let hashes = InfoHashes::from_info_bytes(&bytes, hybrid, Some(META_VERSION_V2))?;
    return Ok((hashes, bytes.into(), v2.piece_layers.clone()));
}

pub async fn create_torrent<'a>(
    path: &'a Path,
    options: CreateTorrentOptions<'a>,
    spawner: &BlockingSpawner,
) -> anyhow::Result<CreateTorrentResult> {
    let trackers = options
        .trackers
        .iter()
        .map(|t| ByteBufOwned::from(t.as_bytes()))
        .collect();
    let res = create_torrent_raw(path, options, spawner).await?;
    let (info_hashes, bytes, piece_layers) =
        serialize_created_info(&res).context("error computing info hash")?;
    Ok(CreateTorrentResult {
        meta: TorrentMetaV1Owned {
            nodes: Vec::new(),
            announce: None,
            announce_list: vec![trackers],
            url_list: Vec::new(),
            info: WithRawBytes {
                data: res.info,
                raw_bytes: ByteBufOwned(bytes),
            },
            comment: None,
            created_by: None,
            encoding: Some(b"utf-8"[..].into()),
            publisher: None,
            publisher_url: None,
            creation_date: None,
            info_hash: info_hashes.primary(),
        },
        output_folder: res.output_folder,
        info_hashes,
        piece_layers,
    })
}
