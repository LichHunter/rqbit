//! The piece layers of a v2 or hybrid torrent, which can be filled in while the torrent runs.
//!
//! A `.torrent` may carry fewer `piece layers` than it needs (BEP 52 leaves them optional), and
//! magnet metadata carries none. The rest is fetched from peers with `hash request` messages.
//! A [`PieceLayerStore`] holds the layers by `pieces root`, so two identical files share one.
//! It is shared (in an `Arc`) between the piece verifier, which reads it when a piece is checked,
//! the hash server, which answers other peers with it, and the hash fetcher, which fills it. A
//! layer is written once, after it has been checked against its `pieces root`.

#![allow(clippy::needless_return)]

use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};

use librqbit_core::{
    merkle::{self, BLOCK_SIZE, Hash, LayerTree},
    torrent_metainfo_v2::ValidatedTorrentMetaV2Info,
};

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum LayerError {
    #[error("no file of the torrent has the pieces root {0}")]
    UnknownRoot(String),
    #[error("a piece layer of {actual} hashes was given for {file:?}, which has {expected} pieces")]
    WrongLength {
        file: String,
        expected: usize,
        actual: usize,
    },
    #[error("the piece layer given for {file:?} does not hash to its pieces root")]
    RootMismatch { file: String },
}

/// A file that needs a piece layer (it is longer than a piece), and the layer once known.
#[derive(Debug)]
pub struct LayerEntry {
    root: Hash,
    file_len: u64,
    piece_len: u64,
    /// The path of the first file that has this root, for messages.
    file: String,
    layer: OnceLock<Arc<[Hash]>>,
    tree: OnceLock<Arc<LayerTree>>,
}

impl LayerEntry {
    pub fn root(&self) -> &Hash {
        return &self.root;
    }

    pub fn file_len(&self) -> u64 {
        return self.file_len;
    }

    /// How many hashes the layer has: one per piece of the file.
    pub fn layer_len(&self) -> usize {
        return usize::try_from(merkle::piece_layer_len(self.file_len, self.piece_len))
            .expect("a piece layer is far smaller than the address space");
    }

    /// The number of 16 KiB blocks of the file: the leaves of its tree.
    pub fn leaf_count(&self) -> u64 {
        return self.file_len.div_ceil(BLOCK_SIZE as u64);
    }

    /// The height of the file's tree, counted from the leaves.
    pub fn tree_height(&self) -> u32 {
        return merkle::tree_height(self.leaf_count());
    }

    /// The height of the layer above the leaves: `log2(piece length / 16 KiB)`.
    pub fn piece_height(&self) -> u32 {
        return (self.piece_len / BLOCK_SIZE as u64).trailing_zeros();
    }

    pub fn layer(&self) -> Option<&Arc<[Hash]>> {
        return self.layer.get();
    }
}

/// The piece layers of a torrent, see the [module docs](self).
#[derive(Debug)]
pub struct PieceLayerStore {
    piece_len: u64,
    entries: Vec<LayerEntry>,
    by_root: HashMap<Hash, usize>,
    /// How many entries have no layer yet.
    missing: AtomicUsize,
}

impl PieceLayerStore {
    /// The store of a torrent's v2 info, with the layers it carries.
    pub fn new(info: &ValidatedTorrentMetaV2Info) -> Self {
        let piece_len = u64::from(info.piece_length);
        let mut entries: Vec<LayerEntry> = Vec::new();
        let mut by_root = HashMap::new();
        let mut missing = 0;
        for (file, layer) in info.files.iter().zip(&info.piece_layers) {
            let Some(root) = file.pieces_root else {
                continue;
            };
            if !info.needs_layer(file) || by_root.contains_key(&root) {
                continue;
            }
            let entry = LayerEntry {
                root,
                file_len: file.length,
                piece_len,
                file: file.display_path(),
                layer: OnceLock::new(),
                tree: OnceLock::new(),
            };
            match layer {
                Some(layer) => {
                    let _ = entry.layer.set(Arc::from(layer.as_slice()));
                }
                None => missing += 1,
            }
            by_root.insert(root, entries.len());
            entries.push(entry);
        }
        return Self {
            piece_len,
            entries,
            by_root,
            missing: AtomicUsize::new(missing),
        };
    }

    pub fn piece_length(&self) -> u64 {
        return self.piece_len;
    }

    /// The files that need a layer, one per distinct `pieces root`.
    pub fn entries(&self) -> &[LayerEntry] {
        return &self.entries;
    }

    pub fn entry(&self, root: &Hash) -> Option<&LayerEntry> {
        return self.by_root.get(root).map(|index| &self.entries[*index]);
    }

    /// The layer of the file with this root, if it is known.
    pub fn layer(&self, root: &Hash) -> Option<Arc<[Hash]>> {
        return self.entry(root)?.layer.get().cloned();
    }

    /// The layer and the levels above it, for answering hash requests. Built on first use.
    pub fn tree(&self, root: &Hash) -> Option<Arc<LayerTree>> {
        let entry = self.entry(root)?;
        let layer = entry.layer.get()?;
        let tree = entry.tree.get_or_init(|| {
            // The layer was checked against the root, so the piece length is valid.
            return Arc::new(LayerTree::new(layer, entry.piece_len).expect("a valid piece length"));
        });
        return Some(tree.clone());
    }

    /// How many layers are still to be found.
    pub fn missing(&self) -> usize {
        return self.missing.load(Ordering::Acquire);
    }

    /// Whether every file that needs a layer has one.
    pub fn is_complete(&self) -> bool {
        return self.missing() == 0;
    }

    /// Whether the file with this root has its layer, or needs none.
    pub fn is_known(&self, root: &Hash) -> bool {
        return self
            .entry(root)
            .is_none_or(|entry| entry.layer.get().is_some());
    }

    /// Add the layer of the file with this root, after checking that it makes the root. Returns
    /// whether it is new (a layer that is already there is kept, and not an error).
    pub fn insert(&self, root: &Hash, layer: Vec<Hash>) -> Result<bool, LayerError> {
        let entry = self
            .entry(root)
            .ok_or_else(|| LayerError::UnknownRoot(hex(root)))?;
        if layer.len() != entry.layer_len() {
            return Err(LayerError::WrongLength {
                file: entry.file.clone(),
                expected: entry.layer_len(),
                actual: layer.len(),
            });
        }
        let computed = merkle::root_from_piece_layer(&layer, entry.file_len, entry.piece_len)
            .map_err(|_| LayerError::RootMismatch {
                file: entry.file.clone(),
            })?;
        if &computed != root {
            return Err(LayerError::RootMismatch {
                file: entry.file.clone(),
            });
        }
        if entry.layer.set(Arc::from(layer)).is_err() {
            return Ok(false);
        }
        self.missing.fetch_sub(1, Ordering::AcqRel);
        return Ok(true);
    }

    /// The layers that are known, as the `piece layers` of a `.torrent` has them: the bytes of
    /// each layer by `pieces root`.
    pub fn known_layers(&self) -> BTreeMap<Hash, Vec<u8>> {
        return self
            .entries
            .iter()
            .filter_map(|entry| {
                let layer = entry.layer.get()?;
                return Some((entry.root, layer.iter().flatten().copied().collect()));
            })
            .collect();
    }
}

/// The `.torrent` file `original` with its `piece layers` replaced by `layers` (by `pieces
/// root`), and everything else kept: the other top-level fields, in canonical order. `info_bytes`
/// is the raw info dict, which has to go in unchanged because the info hash is over its bytes.
pub fn torrent_bytes_with_layers(
    original: &[u8],
    info_bytes: &[u8],
    layers: &BTreeMap<Hash, Vec<u8>>,
) -> anyhow::Result<Vec<u8>> {
    use bencode::BencodeValue;
    use buffers::ByteBuf;

    fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(bytes.len().to_string().as_bytes());
        out.push(b':');
        out.extend_from_slice(bytes);
    }

    fn write_value(out: &mut Vec<u8>, value: &BencodeValue<ByteBuf<'_>>) {
        match value {
            BencodeValue::Bytes(bytes) => write_bytes(out, bytes.0),
            BencodeValue::Integer(integer) => {
                out.push(b'i');
                out.extend_from_slice(integer.to_string().as_bytes());
                out.push(b'e');
            }
            BencodeValue::List(items) => {
                out.push(b'l');
                for item in items {
                    write_value(out, item);
                }
                out.push(b'e');
            }
            BencodeValue::Dict(entries) => {
                let mut entries: Vec<_> = entries.iter().collect();
                entries.sort_by_key(|(key, _)| key.0);
                out.push(b'd');
                for (key, value) in entries {
                    write_bytes(out, key.0);
                    write_value(out, value);
                }
                out.push(b'e');
            }
        }
    }

    let top: BencodeValue<ByteBuf<'_>> = bencode::from_bytes(original)
        .map_err(|e| anyhow::anyhow!("the torrent file does not parse: {e:?}"))?;
    let BencodeValue::Dict(top) = top else {
        anyhow::bail!("the torrent file is not a dictionary");
    };
    // The old `piece layers` (if any) are replaced, not kept.
    let mut keys: Vec<&[u8]> = top
        .keys()
        .map(|key| key.0)
        .filter(|key| *key != b"piece layers")
        .collect();
    keys.push(b"info");
    if !layers.is_empty() {
        keys.push(b"piece layers");
    }
    keys.sort_unstable();
    keys.dedup();

    let mut out = vec![b'd'];
    for key in keys {
        match key {
            b"info" => {
                write_bytes(&mut out, key);
                out.extend_from_slice(info_bytes);
            }
            b"piece layers" => {
                write_bytes(&mut out, key);
                out.push(b'd');
                for (root, layer) in layers {
                    write_bytes(&mut out, root);
                    write_bytes(&mut out, layer);
                }
                out.push(b'e');
            }
            _ => {
                write_bytes(&mut out, key);
                write_value(&mut out, &top[&ByteBuf(key)]);
            }
        }
    }
    out.push(b'e');
    return Ok(out);
}

fn hex(hash: &Hash) -> String {
    return hash.iter().map(|byte| format!("{byte:02x}")).collect();
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use librqbit_core::torrent_metainfo_v2::V2File;

    const PL: u64 = 32768;

    fn content(len: usize, seed: u8) -> Vec<u8> {
        return (0..len)
            .map(|i| (i.wrapping_mul(31).wrapping_add(seed as usize) % 251) as u8)
            .collect();
    }

    /// Info with files of the given lengths (and seeds), their layers present or not.
    fn info(files: &[(usize, u8)], with_layers: bool) -> ValidatedTorrentMetaV2Info {
        let mut v2_files = Vec::new();
        let mut layers = Vec::new();
        for (index, (len, seed)) in files.iter().enumerate() {
            let data = content(*len, *seed);
            let leaves = merkle::leaves_from_data(&data);
            let root = merkle::root_from_file_leaves(&leaves, PL).unwrap();
            v2_files.push(V2File {
                raw_path: vec![format!("f{index}").into_bytes()],
                path: vec![format!("f{index}")],
                length: *len as u64,
                pieces_root: Some(root),
                attrs: Default::default(),
                symlink_path: None,
            });
            layers.push(if *len as u64 > PL && with_layers {
                Some(merkle::piece_layer_from_leaves(&leaves, PL).unwrap())
            } else {
                None
            });
        }
        return ValidatedTorrentMetaV2Info {
            name: "t".to_owned(),
            raw_name: b"t".to_vec(),
            piece_length: PL as u32,
            private: false,
            files: v2_files,
            piece_layers: layers,
            total_pieces: 0,
        };
    }

    #[test]
    fn only_files_longer_than_a_piece_need_a_layer() {
        let info = info(
            &[
                (100, 1),
                (PL as usize, 2),
                (PL as usize + 1, 3),
                (200000, 4),
            ],
            true,
        );
        let store = PieceLayerStore::new(&info);
        assert_eq!(store.entries().len(), 2);
        assert!(store.is_complete());
        assert_eq!(store.missing(), 0);
        for index in [2, 3] {
            let root = info.files[index].pieces_root.unwrap();
            assert_eq!(
                store.layer(&root).unwrap().as_ref(),
                info.piece_layers[index].as_ref().unwrap().as_slice()
            );
        }
        // Files without a layer are always "known".
        assert!(store.is_known(&info.files[0].pieces_root.unwrap()));
        assert!(store.layer(&info.files[0].pieces_root.unwrap()).is_none());
    }

    #[test]
    fn files_with_the_same_root_share_a_layer() {
        let info = info(&[(100000, 1), (100000, 1), (50000, 2)], false);
        let store = PieceLayerStore::new(&info);
        assert_eq!(store.entries().len(), 2);
        assert_eq!(store.missing(), 2);
        assert!(!store.is_complete());
    }

    #[test]
    fn insert_verifies_against_the_root() {
        let full = info(&[(100000, 1), (50000, 2)], true);
        let stripped = info(&[(100000, 1), (50000, 2)], false);
        let store = PieceLayerStore::new(&stripped);
        assert_eq!(store.missing(), 2);
        let root0 = full.files[0].pieces_root.unwrap();
        let root1 = full.files[1].pieces_root.unwrap();
        let layer0 = full.piece_layers[0].clone().unwrap();
        let layer1 = full.piece_layers[1].clone().unwrap();

        // Wrong content, wrong size, wrong root: nothing is stored.
        let mut bad = layer0.clone();
        bad[1][5] ^= 1;
        assert!(matches!(
            store.insert(&root0, bad),
            Err(LayerError::RootMismatch { .. })
        ));
        assert!(matches!(
            store.insert(&root0, layer0[..layer0.len() - 1].to_vec()),
            Err(LayerError::WrongLength { .. })
        ));
        assert!(matches!(
            store.insert(&root0, layer1.clone()),
            Err(LayerError::WrongLength { .. }) | Err(LayerError::RootMismatch { .. })
        ));
        assert!(matches!(
            store.insert(&[9; 32], layer0.clone()),
            Err(LayerError::UnknownRoot(_))
        ));
        assert_eq!(store.missing(), 2);
        assert!(store.layer(&root0).is_none());

        assert_eq!(store.insert(&root0, layer0.clone()), Ok(true));
        assert_eq!(store.missing(), 1);
        assert!(!store.is_complete());
        // A second insert keeps the first and says so.
        assert_eq!(store.insert(&root0, layer0.clone()), Ok(false));
        assert_eq!(store.missing(), 1);
        assert_eq!(store.insert(&root1, layer1), Ok(true));
        assert!(store.is_complete());
        assert_eq!(store.layer(&root0).unwrap().as_ref(), layer0.as_slice());
    }

    #[test]
    fn the_tree_is_built_from_the_layer_and_agrees_with_the_root() {
        let full = info(&[(100000, 1)], true);
        let store = PieceLayerStore::new(&full);
        let root = full.files[0].pieces_root.unwrap();
        let tree = store.tree(&root).unwrap();
        assert_eq!(tree.root(), root);
        // Cached: the same tree the second time.
        assert!(Arc::ptr_eq(&tree, &store.tree(&root).unwrap()));
        let stripped = PieceLayerStore::new(&info(&[(100000, 1)], false));
        assert!(stripped.tree(&root).is_none());
    }

    #[test]
    fn known_layers_are_the_bytes_of_a_torrent_file() {
        let full = info(&[(100000, 1), (50000, 2)], true);
        let stripped = info(&[(100000, 1), (50000, 2)], false);
        let store = PieceLayerStore::new(&stripped);
        assert!(store.known_layers().is_empty());
        let root1 = full.files[1].pieces_root.unwrap();
        store
            .insert(&root1, full.piece_layers[1].clone().unwrap())
            .unwrap();
        let known = store.known_layers();
        assert_eq!(known.len(), 1);
        let expected: Vec<u8> = full.piece_layers[1]
            .as_ref()
            .unwrap()
            .iter()
            .flatten()
            .copied()
            .collect();
        assert_eq!(known[&root1], expected);
    }

    #[test]
    fn entry_geometry() {
        let full = info(&[(5 * PL as usize + 100, 1)], true);
        let store = PieceLayerStore::new(&full);
        let entry = &store.entries()[0];
        assert_eq!(entry.layer_len(), 6);
        assert_eq!(entry.piece_height(), 1);
        assert_eq!(entry.leaf_count(), 11);
        assert_eq!(entry.tree_height(), 4);
    }

    // --- the .torrent bytes ---------------------------------------------------------------

    use crate::{CreateTorrentOptions, create_torrent, spawn_utils::BlockingSpawner};
    use librqbit_core::{info_hash::TorrentVersion, torrent_metainfo_v2::split_torrent_file};

    /// A v2 `.torrent` of a few files, as `create_torrent` makes it.
    async fn created_torrent() -> Vec<u8> {
        let dir = tempfile::TempDir::new().unwrap();
        let root = dir.path().join("t");
        std::fs::create_dir_all(&root).unwrap();
        for (name, len, seed) in [("a", 100_000, 1u8), ("b", 70_000, 2), ("c", 500, 3)] {
            std::fs::write(root.join(name), content(len, seed)).unwrap();
        }
        let created = create_torrent(
            &root,
            CreateTorrentOptions {
                name: Some("t"),
                piece_length: Some(PL as u32),
                version: TorrentVersion::V2,
                ..Default::default()
            },
            &BlockingSpawner::new(1),
        )
        .await
        .unwrap();
        return created.as_bytes().unwrap().to_vec();
    }

    #[tokio::test]
    async fn stripping_and_restoring_the_layers_gives_the_same_torrent_bytes() {
        let original = created_torrent().await;
        let parts = split_torrent_file(&original).unwrap();
        let info_bytes = parts.info_bytes.to_vec();
        let v2 = librqbit_core::torrent_metainfo_v2::validate_v2_info(
            parts.info_bytes,
            parts.piece_layers.as_ref(),
        )
        .unwrap();
        assert!(v2.piece_layers_complete());
        let store = PieceLayerStore::new(&v2);
        let layers = store.known_layers();
        assert_eq!(layers.len(), 2, "a and b are longer than a piece");

        let stripped = torrent_bytes_with_layers(&original, &info_bytes, &BTreeMap::new()).unwrap();
        assert!(
            split_torrent_file(&stripped)
                .unwrap()
                .piece_layers
                .is_none()
        );
        assert_eq!(
            split_torrent_file(&stripped).unwrap().info_bytes,
            info_bytes
        );
        assert_ne!(stripped, original);
        let restored = torrent_bytes_with_layers(&stripped, &info_bytes, &layers).unwrap();
        assert_eq!(
            restored, original,
            "the rebuilt file is the creator's, byte for byte"
        );
        // Replacing the layers with themselves changes nothing.
        assert_eq!(
            torrent_bytes_with_layers(&original, &info_bytes, &layers).unwrap(),
            original
        );
    }

    #[test]
    fn other_top_level_fields_are_kept_in_canonical_order() {
        let info = b"d4:name1:x12:piece lengthi16384ee";
        let mut original = b"d8:announce17:http://t.test/ann13:announce-listll7:http://el6:udp://ee7:comment4:test4:info"
            .to_vec();
        original.extend_from_slice(info);
        original.extend_from_slice(b"5:nodesll9:127.0.0.1i6881eee");
        original.extend_from_slice(b"12:piece layersd32:");
        original.extend_from_slice(&[7; 32]);
        original.extend_from_slice(b"32:");
        original.extend_from_slice(&[1; 32]);
        original.extend_from_slice(b"ee");
        let layers: BTreeMap<Hash, Vec<u8>> =
            BTreeMap::from([([3; 32], vec![9; 64]), ([2; 32], vec![8; 32])]);
        let rebuilt = torrent_bytes_with_layers(&original, info, &layers).unwrap();
        let mut expected = b"d8:announce17:http://t.test/ann13:announce-listll7:http://el6:udp://ee7:comment4:test4:info"
            .to_vec();
        expected.extend_from_slice(info);
        expected.extend_from_slice(b"5:nodesll9:127.0.0.1i6881eee12:piece layersd32:");
        expected.extend_from_slice(&[2; 32]);
        expected.extend_from_slice(b"32:");
        expected.extend_from_slice(&[8; 32]);
        expected.extend_from_slice(b"32:");
        expected.extend_from_slice(&[3; 32]);
        expected.extend_from_slice(b"64:");
        expected.extend_from_slice(&[9; 64]);
        expected.extend_from_slice(b"ee");
        assert_eq!(
            String::from_utf8_lossy(&rebuilt),
            String::from_utf8_lossy(&expected)
        );
        // No layers at all: no `piece layers` key either.
        let none = torrent_bytes_with_layers(&original, info, &BTreeMap::new()).unwrap();
        assert!(!none.windows(12).any(|w| w == b"piece layers"));
        assert!(torrent_bytes_with_layers(b"i3e", info, &layers).is_err());
        assert!(torrent_bytes_with_layers(b"d4:infod", info, &layers).is_err());
    }
}
