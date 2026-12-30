use std::collections::BTreeMap;

use anyhow::Context;
use bencode::ByteBuf;
use bencode::raw_value::RawValue;
use buffers::ByteBufOwned;
use librqbit_core::merkle::{self, BLOCK_SIZE, Hash};
use librqbit_core::torrent_metainfo::TorrentMetaV1File;
use serde_derive::Serialize;
use sha1w::ISha256;

/// The BEP 52 hashes of one file, from a single pass over its data.
pub(super) struct FileMerkle {
    piece_length: u64,
    /// Leaves in a piece.
    width: usize,
    length: u64,
    block: sha1w::Sha256,
    block_filled: usize,
    /// Leaves of the piece being filled.
    pending: Vec<Hash>,
    /// Roots of the full pieces so far.
    layer: Vec<Hash>,
}

/// What [`FileMerkle`] found out about a file.
pub(super) struct FileMerkleResult {
    /// `None` for an empty file.
    pub(super) root: Option<Hash>,
    /// The concatenated piece layer, for files longer than a piece.
    pub(super) layer: Option<Vec<u8>>,
}

impl FileMerkle {
    pub(super) fn new(piece_length: u32) -> Self {
        return Self {
            piece_length: piece_length as u64,
            width: piece_length as usize / BLOCK_SIZE,
            length: 0,
            block: sha1w::Sha256::new(),
            block_filled: 0,
            pending: Vec::new(),
            layer: Vec::new(),
        };
    }

    fn finish_block(&mut self) {
        let block = std::mem::replace(&mut self.block, sha1w::Sha256::new());
        self.block_filled = 0;
        self.pending.push(block.finish());
        if self.pending.len() == self.width {
            self.layer.push(merkle::root_from_leaves(&self.pending));
            self.pending.clear();
        }
    }

    pub(super) fn update(&mut self, mut data: &[u8]) {
        self.length += data.len() as u64;
        while !data.is_empty() {
            let take = data.len().min(BLOCK_SIZE - self.block_filled);
            let (chunk, rest) = data.split_at(take);
            self.block.update(chunk);
            self.block_filled += take;
            data = rest;
            if self.block_filled == BLOCK_SIZE {
                self.finish_block();
            }
        }
    }

    pub(super) fn finish(mut self) -> anyhow::Result<FileMerkleResult> {
        if self.block_filled > 0 {
            self.finish_block();
        }
        if self.length == 0 {
            return Ok(FileMerkleResult {
                root: None,
                layer: None,
            });
        }
        if self.layer.is_empty() {
            // Shorter than a piece: the tree is only padded to a power of two.
            return Ok(FileMerkleResult {
                root: Some(merkle::root_from_leaves(&self.pending)),
                layer: None,
            });
        }
        if !self.pending.is_empty() {
            // The last piece is partial: its leaves are padded to the width of a piece.
            let last = merkle::piece_layer_from_leaves(&self.pending, self.piece_length)?;
            self.layer.extend(last);
        }
        if self.layer.len() == 1 {
            // Exactly one piece: no layer.
            return Ok(FileMerkleResult {
                root: Some(self.layer[0]),
                layer: None,
            });
        }
        let root = merkle::root_from_piece_layer(&self.layer, self.length, self.piece_length)?;
        return Ok(FileMerkleResult {
            root: Some(root),
            layer: Some(self.layer.concat()),
        });
    }
}

/// A file (or symlink) of the v2 `file tree`.
pub(super) struct V2Entry {
    pub(super) path: Vec<ByteBufOwned>,
    pub(super) length: u64,
    pub(super) root: Option<Hash>,
    pub(super) attr: Option<ByteBufOwned>,
    pub(super) symlink_path: Option<Vec<ByteBufOwned>>,
}

/// What a file's `""` entry holds.
#[derive(Serialize)]
pub(super) struct V2Leaf {
    #[serde(skip_serializing_if = "Option::is_none")]
    attr: Option<ByteBufOwned>,
    length: u64,
    #[serde(rename = "pieces root", skip_serializing_if = "Option::is_none")]
    pieces_root: Option<ByteBufOwned>,
    #[serde(rename = "symlink path", skip_serializing_if = "Option::is_none")]
    symlink_path: Option<Vec<ByteBufOwned>>,
}

/// The v2 `file tree`. The bencode serializer writes dict keys in sorted order, and this keeps
/// directories in `BTreeMap`s, so the order is the sorted raw path bytes, depth first.
pub(super) enum FileTreeNode {
    Dir(BTreeMap<ByteBufOwned, FileTreeNode>),
    File(V2Leaf),
}

impl serde::Serialize for FileTreeNode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        match self {
            FileTreeNode::Dir(children) => return serializer.collect_map(children.iter()),
            FileTreeNode::File(leaf) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry(&ByteBufOwned::default(), leaf)?;
                return map.end();
            }
        }
    }
}

pub(super) fn build_file_tree(entries: &[V2Entry]) -> anyhow::Result<FileTreeNode> {
    let mut root = BTreeMap::new();
    for entry in entries {
        let (name, dirs) = entry
            .path
            .split_last()
            .context("internal error: a file with an empty path")?;
        let mut dir = &mut root;
        for component in dirs {
            let node = dir
                .entry(component.clone())
                .or_insert_with(|| FileTreeNode::Dir(BTreeMap::new()));
            dir = match node {
                FileTreeNode::Dir(children) => children,
                FileTreeNode::File(_) => {
                    anyhow::bail!("{:?} is both a file and a directory", component)
                }
            };
        }
        let leaf = V2Leaf {
            attr: entry.attr.clone(),
            length: entry.length,
            pieces_root: entry.root.map(|r| ByteBufOwned::from(&r[..])),
            symlink_path: entry.symlink_path.clone(),
        };
        if dir.insert(name.clone(), FileTreeNode::File(leaf)).is_some() {
            anyhow::bail!("{:?} is listed twice", name);
        }
    }
    return Ok(FileTreeNode::Dir(root));
}

/// The info dict of a v2 or hybrid torrent. Field order doesn't matter: the serializer sorts
/// the keys.
#[derive(Serialize)]
pub(super) struct CreatedInfo<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) attr: Option<&'a ByteBufOwned>,
    #[serde(rename = "file tree")]
    pub(super) file_tree: &'a FileTreeNode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) files: Option<&'a Vec<TorrentMetaV1File<ByteBufOwned>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) length: Option<u64>,
    #[serde(rename = "meta version")]
    pub(super) meta_version: u32,
    pub(super) name: &'a ByteBufOwned,
    #[serde(rename = "piece length")]
    pub(super) piece_length: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) pieces: Option<&'a ByteBufOwned>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) sha1: Option<&'a ByteBufOwned>,
}

/// The v2 half of what was read.
pub(super) struct V2Part {
    pub(super) files: Vec<V2Entry>,
    /// Piece layer per pieces root.
    pub(super) piece_layers: BTreeMap<Hash, Vec<u8>>,
}

#[derive(Serialize)]
pub(super) struct TorrentFileV2Out<'a> {
    #[serde(rename = "announce-list", skip_serializing_if = "Vec::is_empty")]
    pub(super) announce_list: Vec<Vec<ByteBufOwned>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) encoding: Option<&'a ByteBufOwned>,
    pub(super) info: RawValue<&'a [u8]>,
    #[serde(rename = "piece layers")]
    pub(super) piece_layers: PieceLayersOut<'a>,
}

pub(super) struct PieceLayersOut<'a>(pub(super) &'a BTreeMap<Hash, Vec<u8>>);

impl serde::Serialize for PieceLayersOut<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        return serializer.collect_map(
            self.0
                .iter()
                .map(|(root, layer)| (ByteBuf(root), ByteBuf(layer))),
        );
    }
}
