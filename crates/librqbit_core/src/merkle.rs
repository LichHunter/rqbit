//! BEP 52 merkle trees.
//!
//! - Leaves are the SHA-256 of each 16 KiB block of a file. The last block may be short.
//! - A tree is balanced by padding the leaves up to a power of two with *zero hashes* (32
//!   zero bytes, not the hash of zeros). Parents are `SHA-256(left || right)`.
//! - A file longer than one piece has a *piece layer*: the nodes of the tree that each cover
//!   one piece (`piece_length / 16 KiB` leaves; the last piece is padded to the full width).
//!   The file's `pieces root` is the root of that layer, padded to a power of two with the
//!   root of a subtree of zero leaves ([`pad_hash`]).
//! - A file that fits in one piece has no layer: its `pieces root` is the root of its leaves,
//!   padded only to the next power of two.

#![allow(clippy::needless_return)]

use std::sync::OnceLock;

use sha1w::{ISha256, Sha256};

/// The size of a leaf block.
pub const BLOCK_SIZE: usize = 16 * 1024;

/// A SHA-256 node of a merkle tree.
pub type Hash = [u8; 32];

/// The all-zero hash that pads the leaf level.
pub const ZERO_HASH: Hash = [0u8; 32];

/// The highest subtree the cache of padding hashes covers. A tree of `2^MAX_HEIGHT` leaves
/// is far beyond any file.
const MAX_HEIGHT: usize = 64;

#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum MerkleError {
    #[error("piece length {0} is not a power of two that is at least 16 KiB")]
    InvalidPieceLength(u64),
    #[error("piece layer has {actual} hashes, expected {expected}")]
    WrongLayerLength { expected: u64, actual: u64 },
    #[error("a file of {0} bytes does not have a piece layer (it fits in one piece)")]
    NoLayerForFile(u64),
}

pub fn sha256(data: &[u8]) -> Hash {
    let mut digest = Sha256::new();
    digest.update(data);
    return digest.finish();
}

/// `SHA-256(left || right)`.
pub fn hash_pair(left: &Hash, right: &Hash) -> Hash {
    let mut digest = Sha256::new();
    digest.update(left);
    digest.update(right);
    return digest.finish();
}

/// The root of a subtree of `2^height` zero leaves. `pad_hash(0)` is the zero hash. Used to
/// pad a level of a tree that has an odd number of nodes.
pub fn pad_hash(height: u32) -> Hash {
    static CACHE: OnceLock<Vec<Hash>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| {
        let mut hashes = Vec::with_capacity(MAX_HEIGHT);
        hashes.push(ZERO_HASH);
        for level in 1..MAX_HEIGHT {
            let below = hashes[level - 1];
            hashes.push(hash_pair(&below, &below));
        }
        return hashes;
    });
    return cache[(height as usize).min(MAX_HEIGHT - 1)];
}

/// `ceil(file_len / piece_len)`: how many hashes the piece layer of a file has.
pub fn piece_layer_len(file_len: u64, piece_len: u64) -> u64 {
    return file_len.div_ceil(piece_len.max(1));
}

/// `log2(piece_len / BLOCK_SIZE)`: the height of a piece's subtree, if `piece_len` is valid.
fn piece_height(piece_len: u64) -> Result<u32, MerkleError> {
    if piece_len < BLOCK_SIZE as u64 || !piece_len.is_power_of_two() {
        return Err(MerkleError::InvalidPieceLength(piece_len));
    }
    return Ok((piece_len / BLOCK_SIZE as u64).trailing_zeros());
}

/// Fold `nodes`, which sit `height` levels above the leaves, up to the root, padding a level
/// with an odd count of nodes with the root of a zero subtree of the right height. An empty
/// input has no root: it gives the zero hash.
fn fold_to_root(mut nodes: Vec<Hash>, mut height: u32) -> Hash {
    if nodes.is_empty() {
        return ZERO_HASH;
    }
    while nodes.len() > 1 {
        if nodes.len() % 2 == 1 {
            nodes.push(pad_hash(height));
        }
        nodes = nodes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[left, right]| hash_pair(left, right))
            .collect();
        height += 1;
    }
    return nodes[0];
}

/// The SHA-256 of each 16 KiB block of `data` (the last one may be short).
pub fn leaves_from_data(data: &[u8]) -> Vec<Hash> {
    return data.chunks(BLOCK_SIZE).map(sha256).collect();
}

/// The root of a merkle tree with these leaves, padded to a power of two with zero hashes.
/// No leaves (an empty file) give the zero hash, but empty files have no root in practice.
pub fn root_from_leaves(leaves: &[Hash]) -> Hash {
    return fold_to_root(leaves.to_vec(), 0);
}

/// The piece layer of a file from its leaf hashes: one hash per piece, where the last
/// piece's leaves are padded with zero hashes to the full width of a piece.
pub fn piece_layer_from_leaves(leaves: &[Hash], piece_len: u64) -> Result<Vec<Hash>, MerkleError> {
    let height = piece_height(piece_len)?;
    let width = (piece_len / BLOCK_SIZE as u64) as usize;
    return Ok(leaves
        .chunks(width)
        .map(|chunk| {
            // Padding a partial chunk to `width` zero leaves is what `fold_to_root` does at
            // every level, except that it stops at the chunk's own power of two: continue
            // with the padding hashes up to the height of a piece.
            let mut nodes = chunk.to_vec();
            let mut level = 0u32;
            while level < height {
                if nodes.len() % 2 == 1 {
                    nodes.push(pad_hash(level));
                }
                nodes = nodes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|[left, right]| hash_pair(left, right))
                    .collect();
                level += 1;
            }
            return nodes[0];
        })
        .collect());
}

/// The `pieces root` of a file longer than one piece, from its piece layer.
///
/// The layer must have exactly [`piece_layer_len`] hashes.
pub fn root_from_piece_layer(
    layer: &[Hash],
    file_len: u64,
    piece_len: u64,
) -> Result<Hash, MerkleError> {
    let height = piece_height(piece_len)?;
    if file_len <= piece_len {
        return Err(MerkleError::NoLayerForFile(file_len));
    }
    let expected = piece_layer_len(file_len, piece_len);
    if layer.len() as u64 != expected {
        return Err(MerkleError::WrongLayerLength {
            expected,
            actual: layer.len() as u64,
        });
    }
    return Ok(fold_to_root(layer.to_vec(), height));
}

/// The `pieces root` of a file: from its leaves, whether or not it has a piece layer.
pub fn root_from_file_leaves(leaves: &[Hash], piece_len: u64) -> Result<Hash, MerkleError> {
    let layer = piece_layer_from_leaves(leaves, piece_len)?;
    if layer.len() <= 1 {
        // The file fits in one piece, so there is no layer and no padding to a piece width.
        return Ok(root_from_leaves(leaves));
    }
    return Ok(fold_to_root(layer, piece_height(piece_len)?));
}

// ---------------------------------------------------------------------------------------------
// Proofs: the slices of a tree that the BEP 52 `hash request` / `hashes` messages carry.
//
// A file's tree has `leaf_count` real leaves (one per 16 KiB block), padded to the next power of
// two. Its *height* is `ceil(log2(leaf_count))`: the number of levels above the leaves. A node
// is addressed by its `level` (0 = leaves) and its `index` in that level. Nodes past the end of
// a level are padding: `pad_hash(level)`.
// ---------------------------------------------------------------------------------------------

/// What a `hash request` asks for, in the terms of the merkle code: `length` hashes of the layer
/// `base_layer` levels above the leaves, from `index`, and `proof_layers` ancestor layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashSlice {
    pub base_layer: u32,
    pub index: u64,
    pub length: u32,
    pub proof_layers: u32,
}

#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofError {
    #[error("length {0} is not a power of two that is at least 2")]
    BadLength(u32),
    #[error("index {index} is not a multiple of length {length}")]
    Misaligned { index: u64, length: u32 },
    #[error("base layer {base} is not below the root of a tree of height {height}")]
    BaseLayerOutOfTree { base: u32, height: u32 },
    #[error("[{index}, {index} + {length}) is outside the {level_size} nodes of that layer")]
    OutsideLayer {
        index: u64,
        length: u32,
        level_size: u64,
    },
    #[error("{proof_layers} proof layers are more than the {available} above the base layer")]
    TooManyProofLayers { proof_layers: u32, available: u32 },
    #[error("the node at level {level}, index {index} is not known")]
    Unavailable { level: u32, index: u64 },
    #[error("the answer has {actual} hashes, expected {expected}")]
    WrongHashCount { expected: usize, actual: usize },
    #[error("the proof does not reach the root: {proof_layers} proof layers, {needed} are needed")]
    ProofDoesNotReachRoot { proof_layers: u32, needed: u32 },
    #[error("the hashes do not belong to the root")]
    RootMismatch,
}

/// `ceil(log2(leaf_count))`: the number of levels above the leaves of a tree with this many
/// real leaves (0 for a single leaf, which is its own root).
pub fn tree_height(leaf_count: u64) -> u32 {
    return leaf_count.max(1).next_power_of_two().trailing_zeros();
}

/// How many real nodes there are in `level` of a tree with `leaf_count` real leaves:
/// `ceil(leaf_count / 2^level)`.
pub fn nodes_at_level(leaf_count: u64, level: u32) -> u64 {
    if level >= 64 {
        return u64::from(leaf_count > 0);
    }
    return leaf_count.div_ceil(1u64 << level);
}

/// Whether `slice` is a request that can be answered for a tree of `leaf_count` real leaves:
/// everything libtorrent's `validate_hash_request` checks of the shape (besides its limit
/// on the length), which is that the slice and its proof lie inside the tree.
pub fn check_slice(slice: &HashSlice, leaf_count: u64) -> Result<(), ProofError> {
    if slice.length < 2 || !slice.length.is_power_of_two() {
        return Err(ProofError::BadLength(slice.length));
    }
    if !slice.index.is_multiple_of(u64::from(slice.length)) {
        return Err(ProofError::Misaligned {
            index: slice.index,
            length: slice.length,
        });
    }
    let height = tree_height(leaf_count);
    if slice.base_layer >= height {
        return Err(ProofError::BaseLayerOutOfTree {
            base: slice.base_layer,
            height,
        });
    }
    // The width of the padded tree at the base layer.
    let level_size = 1u64 << (height - slice.base_layer);
    if slice.index >= level_size || slice.index + u64::from(slice.length) > level_size {
        return Err(ProofError::OutsideLayer {
            index: slice.index,
            length: slice.length,
            level_size,
        });
    }
    let available = height - slice.base_layer;
    if slice.proof_layers >= available {
        return Err(ProofError::TooManyProofLayers {
            proof_layers: slice.proof_layers,
            available,
        });
    }
    return Ok(());
}

/// The number of uncle hashes of an answer: `max(0, proof_layers - (log2(length) - 1))`.
pub fn uncle_count(length: u32, proof_layers: u32) -> u32 {
    return proof_layers.saturating_sub(length.trailing_zeros().saturating_sub(1));
}

/// The hashes that answer `slice`, for a tree of `leaf_count` real leaves: the `length` hashes of
/// the base layer, then the uncles from the lowest layer to the one nearest the root.
///
/// `node(level, index)` gives a real node of the tree (a node with `index <
/// nodes_at_level(leaf_count, level)`, padding included inside it), or `None` if the caller
/// can't tell. Nodes past the end of a level are padding and are never asked for.
///
/// The uncle at relative layer `i` (counted from the base layer) is the sibling of the
/// ancestor of the first requested node, from the layer that `length` implies (`i =
/// log2(length)`) up to `i = proof_layers`.
pub fn hashes_for_slice(
    slice: &HashSlice,
    leaf_count: u64,
    mut node: impl FnMut(u32, u64) -> Option<Hash>,
) -> Result<Vec<Hash>, ProofError> {
    check_slice(slice, leaf_count)?;
    let mut get = |level: u32, index: u64| -> Result<Hash, ProofError> {
        if index >= nodes_at_level(leaf_count, level) {
            return Ok(pad_hash(level));
        }
        return node(level, index).ok_or(ProofError::Unavailable { level, index });
    };
    let uncles = uncle_count(slice.length, slice.proof_layers) as usize;
    let mut hashes = Vec::with_capacity(slice.length as usize + uncles);
    for index in slice.index..slice.index + u64::from(slice.length) {
        hashes.push(get(slice.base_layer, index)?);
    }
    let implied = slice.length.trailing_zeros();
    for relative in implied..=slice.proof_layers {
        let sibling = (slice.index >> relative) ^ 1;
        hashes.push(get(slice.base_layer + relative, sibling)?);
    }
    debug_assert_eq!(hashes.len(), slice.length as usize + uncles);
    return Ok(hashes);
}

/// Check the answer to `slice` against the `pieces root` of the file, whose tree has
/// `leaf_count` real leaves. `hashes` are the base-layer hashes followed by the uncles, as
/// [`hashes_for_slice`] makes them.
///
/// The proof has to reach the root: `proof_layers` must be the most the tree allows
/// (`height - base_layer - 1`), so the root follows from the hashes alone.
pub fn verify_slice(
    slice: &HashSlice,
    leaf_count: u64,
    hashes: &[Hash],
    root: &Hash,
) -> Result<(), ProofError> {
    check_slice(slice, leaf_count)?;
    let height = tree_height(leaf_count);
    let needed = height - slice.base_layer - 1;
    if slice.proof_layers != needed {
        return Err(ProofError::ProofDoesNotReachRoot {
            proof_layers: slice.proof_layers,
            needed,
        });
    }
    let expected = slice.length as usize + uncle_count(slice.length, slice.proof_layers) as usize;
    if hashes.len() != expected {
        return Err(ProofError::WrongHashCount {
            expected,
            actual: hashes.len(),
        });
    }
    let (base, uncles) = hashes.split_at(slice.length as usize);
    let mut current: Vec<Hash> = base.to_vec();
    while current.len() > 1 {
        current = current
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[left, right]| hash_pair(left, right))
            .collect();
    }
    let mut node = current[0];
    let mut position = slice.index >> slice.length.trailing_zeros();
    for uncle in uncles {
        node = if position.is_multiple_of(2) {
            hash_pair(&node, uncle)
        } else {
            hash_pair(uncle, &node)
        };
        position >>= 1;
    }
    if &node != root {
        return Err(ProofError::RootMismatch);
    }
    return Ok(());
}

/// The root of a subtree of `2^height` leaves that starts with `leaves` (fewer than that
/// many are padded with zero leaves): the node `level = height` that covers them.
pub fn subtree_root(leaves: &[Hash], height: u32) -> Hash {
    if leaves.is_empty() {
        return pad_hash(height);
    }
    let mut nodes = leaves.to_vec();
    for level in 0..height {
        if nodes.len() % 2 == 1 {
            nodes.push(pad_hash(level));
        }
        nodes = nodes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[left, right]| hash_pair(left, right))
            .collect();
    }
    return nodes[0];
}

/// All the levels above a piece layer, up to the root, so that any node of a file's tree at or
/// above the piece layer can be read in constant time. A file with the layer of `n` pieces has
/// `n` hashes at `level = piece_height`, `ceil(n / 2)` above, down to the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerTree {
    piece_height: u32,
    /// `levels[0]` is the piece layer, `levels[k]` the nodes `k` levels above it.
    levels: Vec<Vec<Hash>>,
}

impl LayerTree {
    /// `layer` is the piece layer of a file, `piece_len` the piece length.
    pub fn new(layer: &[Hash], piece_len: u64) -> Result<Self, MerkleError> {
        let piece_height = piece_height(piece_len)?;
        let mut levels = vec![layer.to_vec()];
        let mut height = piece_height;
        while levels.last().is_some_and(|level| level.len() > 1) {
            let below = levels.last().expect("just checked");
            let mut nodes = Vec::with_capacity(below.len().div_ceil(2));
            for pair in below.chunks(2) {
                let right = pair.get(1).copied().unwrap_or_else(|| pad_hash(height));
                nodes.push(hash_pair(&pair[0], &right));
            }
            levels.push(nodes);
            height += 1;
        }
        return Ok(Self {
            piece_height,
            levels,
        });
    }

    /// The node at `level` (counted from the leaves, so at least the height of a piece) and
    /// `index`, if it is a real node of the tree.
    pub fn node(&self, level: u32, index: u64) -> Option<Hash> {
        let relative = level.checked_sub(self.piece_height)? as usize;
        return self
            .levels
            .get(relative)?
            .get(usize::try_from(index).ok()?)
            .copied();
    }

    /// The root of the tree: the file's `pieces root`.
    pub fn root(&self) -> Hash {
        return self
            .levels
            .last()
            .and_then(|l| l.first())
            .copied()
            .unwrap_or(ZERO_HASH);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic file content that the test vectors below were generated from (the
    /// BEP 52 reference torrent creator from bittorrent.org, run over files holding
    /// this content).
    fn content(len: usize) -> Vec<u8> {
        return (0..len)
            .map(|i| ((i * 7 + (i >> 8) * 13 + 5) % 256) as u8)
            .collect();
    }

    fn hex(h: &Hash) -> String {
        return h.iter().map(|b| format!("{b:02x}")).collect();
    }

    fn layer_digest(layer: &[Hash]) -> String {
        let flat: Vec<u8> = layer.iter().flatten().copied().collect();
        return hex(&sha256(&flat));
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn pad_hashes() {
        assert_eq!(pad_hash(0), ZERO_HASH);
        assert_eq!(pad_hash(1), hash_pair(&ZERO_HASH, &ZERO_HASH));
        assert_eq!(pad_hash(2), hash_pair(&pad_hash(1), &pad_hash(1)));
        // A subtree of zero leaves is the same however it is built.
        assert_eq!(root_from_leaves(&[ZERO_HASH; 8]), pad_hash(3));
        // Known: SHA-256 of 64 zero bytes.
        assert_eq!(
            hex(&pad_hash(1)),
            "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b"
        );
    }

    #[test]
    fn layer_len() {
        assert_eq!(piece_layer_len(0, 65536), 0);
        assert_eq!(piece_layer_len(1, 65536), 1);
        assert_eq!(piece_layer_len(65536, 65536), 1);
        assert_eq!(piece_layer_len(65537, 65536), 2);
        assert_eq!(piece_layer_len(1_048_576, 65536), 16);
    }

    #[test]
    fn empty_has_zero_root() {
        assert_eq!(root_from_leaves(&[]), ZERO_HASH);
    }

    #[test]
    fn one_leaf_is_its_own_root() {
        let leaves = leaves_from_data(&content(100));
        assert_eq!(leaves.len(), 1);
        assert_eq!(root_from_leaves(&leaves), sha256(&content(100)));
        assert_eq!(root_from_file_leaves(&leaves, 65536).unwrap(), leaves[0]);
    }

    #[test]
    fn exactly_one_block() {
        let data = content(BLOCK_SIZE);
        let leaves = leaves_from_data(&data);
        assert_eq!(leaves.len(), 1);
        assert_eq!(root_from_leaves(&leaves), sha256(&data));
    }

    #[test]
    fn two_leaves_hash_together() {
        let data = content(BLOCK_SIZE + 1);
        let leaves = leaves_from_data(&data);
        assert_eq!(leaves.len(), 2);
        assert_eq!(
            root_from_leaves(&leaves),
            hash_pair(&sha256(&data[..BLOCK_SIZE]), &sha256(&data[BLOCK_SIZE..]))
        );
    }

    #[test]
    fn non_power_of_two_leaves_pad_with_zero_hashes() {
        // 3 leaves: padded with one zero hash, not the hash of an empty block.
        let leaves = [sha256(b"a"), sha256(b"b"), sha256(b"c")];
        let expected = hash_pair(
            &hash_pair(&leaves[0], &leaves[1]),
            &hash_pair(&leaves[2], &ZERO_HASH),
        );
        assert_eq!(root_from_leaves(&leaves), expected);
        // 5 leaves: padded to 8.
        let five = [
            sha256(b"1"),
            sha256(b"2"),
            sha256(b"3"),
            sha256(b"4"),
            sha256(b"5"),
        ];
        let expected = hash_pair(
            &hash_pair(
                &hash_pair(&five[0], &five[1]),
                &hash_pair(&five[2], &five[3]),
            ),
            &hash_pair(&hash_pair(&five[4], &ZERO_HASH), &pad_hash(1)),
        );
        assert_eq!(root_from_leaves(&five), expected);
    }

    #[test]
    fn invalid_piece_lengths() {
        for bad in [0u64, 1, 16383, 16385, 24576, 65537] {
            assert_eq!(
                piece_layer_from_leaves(&[], bad),
                Err(MerkleError::InvalidPieceLength(bad))
            );
        }
    }

    #[test]
    fn layer_errors() {
        let layer = [sha256(b"x"), sha256(b"y")];
        assert_eq!(
            root_from_piece_layer(&layer, 65536, 65536),
            Err(MerkleError::NoLayerForFile(65536))
        );
        assert_eq!(
            root_from_piece_layer(&layer, 3 * 65536, 65536),
            Err(MerkleError::WrongLayerLength {
                expected: 3,
                actual: 2
            })
        );
    }

    /// `(content length, piece length, pieces root, SHA-256 of the concatenated piece layer
    /// or None when the file has no layer)`, from the reference creator
    /// (the BEP 52 reference torrent creator from bittorrent.org) run over files holding
    /// [`content`].
    const REFERENCE_VECTORS: &[(usize, u64, &str, Option<&str>)] = &[
        // One byte: a single short leaf.
        (
            1,
            65536,
            "e77b9a9ae9e30b0dbdb6f510a264ef9de781501d7b6b92ae89eb059c5ab743db",
            None,
        ),
        (
            100,
            65536,
            "6640245fe2cffb527819f52d4d697395a465635e9472ee674031003d18c5f747",
            None,
        ),
        // Exactly one block.
        (
            16384,
            65536,
            "265a4dd1c8fd2bb8edf5ffe7394aea7b6cc0d184a9e68376ca2e27730211716c",
            None,
        ),
        // Shorter than a piece, 2 leaves: no layer.
        (
            20000,
            65536,
            "a6d930b791aaa4a8e6ccaf4fa78172d03cc6f5c7d0c52153ec638bf3d4d69122",
            None,
        ),
        // Exactly one piece: no layer.
        (
            65536,
            65536,
            "67579a6c0fdcddf37bd92d93094bc0b2df79473b859680f1eaf8374b337f44d2",
            None,
        ),
        // Two pieces of one block each.
        (
            16385,
            16384,
            "ac00a9aad1baac5219a4e76cc3cef5b415712f8acc5b33211439fa619d15c035",
            Some("ac00a9aad1baac5219a4e76cc3cef5b415712f8acc5b33211439fa619d15c035"),
        ),
        // Exact power of two: 4 pieces. Same root as the 64 KiB single piece above: the same
        // 4 leaves.
        (
            65536,
            16384,
            "67579a6c0fdcddf37bd92d93094bc0b2df79473b859680f1eaf8374b337f44d2",
            Some("b7732d12b168e774d0ad33ea0a946d1748b832c39256997d4615520f9cf4db09"),
        ),
        // Non power of two: 3 pieces of 2 blocks, the last holding one block.
        (
            81921,
            32768,
            "44432fb92ee5d9a10208c36b246d4a9a81492cbf15d89f0bfcd3187c23d14bfb",
            Some("f5ffb7c2e0c48602014d9c11bb60deccc04ca0247b870e4d2243f48fab805a3b"),
        ),
        (
            200000,
            65536,
            "d122c44d5bd85f2788a1bc130b0ef90fda24ef250b316ab6153bed43e1b2acbb",
            Some("58bf8353a15dc84c083e4c7917cff964e660787bdfbf49f1fc1503685cbce7fa"),
        ),
        // 7 pieces, padded to 8 with the root of a zero piece.
        (
            458752,
            65536,
            "2b93c8741dfdb17cb61efbdd8570c67190933ad87a7dbbec7a22ebefb0118a15",
            Some("782df76ab6345d5787d3c26b28400f8954daa4129ea2a021abef5b30743cfcd8"),
        ),
        (
            1000000,
            262144,
            "4dc02191eaf53962c753036a07544f10e7e7fd958fe8a686946104db78ce45d5",
            Some("ea0cc14c5c58fbc9183e23e2e26400e068225cccb80868297b5ce82e4400e65a"),
        ),
        // Pieces of a single block: the layer is the leaf layer, odd and non power of two
        // counts are padded with zero hashes (5, 89 and 7 leaves).
        (
            81920,
            16384,
            "8caa5ae55dfd7259bc6f73cfd1dfed338079c44c3d2aadc238c896ceacd035e8",
            Some("5dee95d3ca5ff45db2ce05bd15f61a1e6bcb8ac50fd373de5023e42edf8786b8"),
        ),
        (
            1458076,
            16384,
            "52598c9220963235eabb674cb8ea763d8b8ea7bf59b801f831919b211df2a399",
            Some("ee290643f26c30d42d0d1c86fd31d938ffdbaa38bf60a8fc809a9412ab7edcfd"),
        ),
        (
            98305,
            16384,
            "246a73af29fe1252f6a3a74c32c0f9de6ce5e0f81c2a34846179c480c2aefd7d",
            Some("ca028d0918db2a24859b23557ece92f6192ee4e9310e6955104067998d87cde7"),
        ),
        (
            98304,
            32768,
            "08c4e99a4df34b1813aab8dd5eec1f9aa6cf2e76a0832b51e024fe250d25b00f",
            Some("a4991b218bed6d4b04d7caac2d54e03974b7e8f91eba65a4a6cf8a0a6f870326"),
        ),
        // 6 pieces, the last holding a single byte.
        (
            327681,
            65536,
            "2d3681e4e29fe25be5cfc90cf22c28ee571cc41d40300d8c44310566297b0eba",
            Some("5a69333065ef022dec3c7d3138e88e5b493aace9323d16f2c99be144a37e2de3"),
        ),
    ];

    #[test]
    fn matches_reference_creator() {
        for (len, piece_len, root, layer_hash) in REFERENCE_VECTORS {
            let data = content(*len);
            let leaves = leaves_from_data(&data);
            let layer = piece_layer_from_leaves(&leaves, *piece_len).unwrap();
            let computed_root = root_from_file_leaves(&leaves, *piece_len).unwrap();
            assert_eq!(
                &hex(&computed_root),
                root,
                "root of {len} bytes @ {piece_len}"
            );
            match layer_hash {
                Some(expected) => {
                    assert!(*len as u64 > *piece_len);
                    assert_eq!(
                        &layer_digest(&layer),
                        expected,
                        "layer of {len} bytes @ {piece_len}"
                    );
                    // Piece layer to root, against leaves to root.
                    assert_eq!(
                        root_from_piece_layer(&layer, *len as u64, *piece_len).unwrap(),
                        computed_root
                    );
                    assert_eq!(layer.len() as u64, piece_layer_len(*len as u64, *piece_len));
                }
                None => {
                    assert!(*len as u64 <= *piece_len);
                    assert_eq!(
                        computed_root,
                        root_from_leaves(&leaves),
                        "no layer: plain leaves to root"
                    );
                }
            }
        }
    }

    // --- proofs ---------------------------------------------------------------------------

    /// The whole padded tree of `leaves` the slow way: `tree[level][index]`, padding with zero
    /// hashes at the leaves and nothing else. Independent of `pad_hash`.
    fn naive_tree(leaves: &[Hash]) -> Vec<Vec<Hash>> {
        let mut level = leaves.to_vec();
        level.resize(leaves.len().next_power_of_two(), ZERO_HASH);
        let mut tree = vec![level];
        while tree.last().unwrap().len() > 1 {
            let next = tree
                .last()
                .unwrap()
                .chunks(2)
                .map(|pair| hash_pair(&pair[0], &pair[1]))
                .collect();
            tree.push(next);
        }
        return tree;
    }

    /// A file with `pieces` pieces of `piece_len` (the last one a single byte short of full when
    /// `partial`), its leaves, its tree and root.
    fn file_with_pieces(
        pieces: usize,
        piece_len: u64,
        partial: bool,
    ) -> (Vec<Hash>, Vec<Vec<Hash>>) {
        let len = (pieces as u64 - 1) * piece_len + if partial { 777 } else { piece_len };
        // Every leaf different, so that swapping two subtrees is always noticed.
        let blocks = len.div_ceil(BLOCK_SIZE as u64);
        let leaves: Vec<Hash> = (0..blocks).map(|i| sha256(&i.to_be_bytes())).collect();
        let tree = naive_tree(&leaves);
        return (leaves, tree);
    }

    fn slice(base: u32, index: u64, length: u32, proof_layers: u32) -> HashSlice {
        return HashSlice {
            base_layer: base,
            index,
            length,
            proof_layers,
        };
    }

    /// What the answer to `slice` has to be, read off the naive tree.
    fn expected_answer(tree: &[Vec<Hash>], s: &HashSlice) -> Vec<Hash> {
        let mut out: Vec<Hash> = (s.index..s.index + u64::from(s.length))
            .map(|i| tree[s.base_layer as usize][i as usize])
            .collect();
        for relative in s.length.trailing_zeros()..=s.proof_layers {
            let level = (s.base_layer + relative) as usize;
            out.push(tree[level][((s.index >> relative) ^ 1) as usize]);
        }
        return out;
    }

    #[test]
    fn heights_and_level_sizes() {
        assert_eq!(tree_height(1), 0);
        assert_eq!(tree_height(2), 1);
        assert_eq!(tree_height(3), 2);
        assert_eq!(tree_height(4), 2);
        assert_eq!(tree_height(5), 3);
        assert_eq!(tree_height(600), 10);
        assert_eq!(tree_height(1024), 10);
        assert_eq!(tree_height(1025), 11);
        assert_eq!(nodes_at_level(5, 0), 5);
        assert_eq!(nodes_at_level(5, 1), 3);
        assert_eq!(nodes_at_level(5, 2), 2);
        assert_eq!(nodes_at_level(5, 3), 1);
        assert_eq!(nodes_at_level(8, 3), 1);
        assert_eq!(uncle_count(2, 0), 0);
        assert_eq!(uncle_count(2, 3), 3);
        assert_eq!(uncle_count(4, 1), 0);
        assert_eq!(uncle_count(4, 4), 3);
        assert_eq!(uncle_count(512, 8), 0);
        assert_eq!(uncle_count(512, 12), 4);
    }

    #[test]
    fn answers_match_the_naive_tree_for_every_valid_slice() {
        // Pieces of 1 (leaf layer = piece layer), 2 and 4 blocks, and counts of pieces around
        // the interesting sizes, both with a short and with a full last piece.
        for piece_len in [16384u64, 32768, 65536] {
            for pieces in [2usize, 3, 4, 5, 7, 8, 17, 33] {
                for partial in [false, true] {
                    let (leaves, tree) = file_with_pieces(pieces, piece_len, partial);
                    let height = tree_height(leaves.len() as u64);
                    let ph = piece_height(piece_len).unwrap();
                    let root = tree.last().unwrap()[0];
                    for base in [0, ph] {
                        let level_size = 1u64 << (height - base);
                        let mut length = 2u32;
                        while u64::from(length) <= level_size {
                            for index in (0..level_size).step_by(length as usize) {
                                for proof_layers in 0..height - base {
                                    let s = slice(base, index, length, proof_layers);
                                    let mut asked = Vec::new();
                                    let got = hashes_for_slice(&s, leaves.len() as u64, |l, i| {
                                        asked.push((l, i));
                                        return Some(tree[l as usize][i as usize]);
                                    })
                                    .unwrap_or_else(|e| panic!("{s:?}: {e}"));
                                    assert_eq!(got, expected_answer(&tree, &s), "{s:?}");
                                    // Only real nodes are asked for; padding is never read.
                                    for (level, i) in asked {
                                        assert!(
                                            i < nodes_at_level(leaves.len() as u64, level),
                                            "{s:?} asked for padding {level}/{i}"
                                        );
                                    }
                                    if proof_layers == height - base - 1 {
                                        verify_slice(&s, leaves.len() as u64, &got, &root)
                                            .unwrap_or_else(|e| panic!("{s:?}: {e}"));
                                    }
                                }
                            }
                            length *= 2;
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn sizes_libtorrent_uses_round_trip() {
        // 1, 2, 3, 5, 17 and 600 pieces of 64 KiB; the requests are what libtorrent's
        // `pick_hashes` makes: the piece layer in aligned runs of up to 512 (padded to a power
        // of two), and the leaves of one piece, each with the proof up to the root.
        for pieces in [2usize, 3, 5, 17, 600] {
            let piece_len = 65536u64;
            let (leaves, tree) = file_with_pieces(pieces, piece_len, true);
            let count = leaves.len() as u64;
            let height = tree_height(count);
            let ph = piece_height(piece_len).unwrap();
            let root = tree.last().unwrap()[0];
            let width = 1u64 << (height - ph);
            let length = width.min(512) as u32;
            for index in (0..width).step_by(length as usize) {
                let s = slice(ph, index, length, height - ph - 1);
                let hashes =
                    hashes_for_slice(&s, count, |l, i| Some(tree[l as usize][i as usize])).unwrap();
                assert_eq!(
                    hashes.len(),
                    length as usize + uncle_count(length, s.proof_layers) as usize
                );
                verify_slice(&s, count, &hashes, &root).unwrap();
            }
            // Leaves of a piece, with proof layers all the way up.
            for piece in 0..width {
                let s = slice(0, piece * 4, 4, height - 1);
                let hashes =
                    hashes_for_slice(&s, count, |l, i| Some(tree[l as usize][i as usize])).unwrap();
                verify_slice(&s, count, &hashes, &root).unwrap();
            }
        }
    }

    #[test]
    fn requests_at_the_end_of_a_file_pad_with_zero_and_pad_hashes() {
        // 5 pieces of 4 blocks and a 1-block tail: 17 leaves, padded to 32.
        let (leaves, tree) = file_with_pieces(5, 65536, true);
        let count = leaves.len() as u64;
        assert_eq!(count, 17);
        // Leaf layer, the last 4 hashes of the first 32: leaf 16 is real, 17..20 are padding.
        let s = slice(0, 16, 4, 4);
        let got = hashes_for_slice(&s, count, |l, i| Some(tree[l as usize][i as usize])).unwrap();
        assert_eq!(got[0], leaves[16]);
        assert_eq!(&got[1..4], &[ZERO_HASH; 3]);
        // The three uncles above it: two padding subtrees (of 4 and of 8 leaves), then the
        // real node that covers the first 16 leaves.
        assert_eq!(got.len(), 4 + 3);
        assert_eq!(got[4], pad_hash(2));
        assert_eq!(got[5], pad_hash(3));
        assert_eq!(got[6], tree[4][0]);
        // Piece layer: 5 real pieces in a layer of 8.
        let ph = 2;
        let s = slice(ph, 4, 4, 2);
        let got = hashes_for_slice(&s, count, |l, i| Some(tree[l as usize][i as usize])).unwrap();
        assert_eq!(got.len(), 4 + 1);
        assert_eq!(got[0], tree[2][4]);
        assert_eq!(&got[1..4], &[pad_hash(2); 3]);
        assert_eq!(got[4], tree[4][0]);
        let root = tree.last().unwrap()[0];
        verify_slice(&s, count, &got, &root).unwrap();
    }

    #[test]
    fn unknown_nodes_are_reported() {
        let (leaves, tree) = file_with_pieces(4, 65536, false);
        let s = slice(0, 0, 4, 3);
        let err = hashes_for_slice(&s, leaves.len() as u64, |l, i| {
            // The tree above the piece layer is known, the leaves are not.
            return (l >= 2).then(|| tree[l as usize][i as usize]);
        })
        .unwrap_err();
        assert_eq!(err, ProofError::Unavailable { level: 0, index: 0 });
    }

    #[test]
    fn invalid_slices_are_refused() {
        // 600 blocks: height 10.
        let count = 600u64;
        let check = |s: HashSlice| check_slice(&s, count);
        assert_eq!(check(slice(0, 0, 2, 0)), Ok(()));
        assert_eq!(check(slice(0, 1022, 2, 8)), Ok(()));
        assert_eq!(check(slice(2, 0, 256, 7)), Ok(()));
        assert_eq!(check(slice(0, 0, 3, 0)), Err(ProofError::BadLength(3)));
        assert_eq!(check(slice(0, 0, 1, 0)), Err(ProofError::BadLength(1)));
        assert_eq!(check(slice(0, 0, 0, 0)), Err(ProofError::BadLength(0)));
        assert_eq!(
            check(slice(0, 1, 2, 0)),
            Err(ProofError::Misaligned {
                index: 1,
                length: 2
            })
        );
        assert_eq!(
            check(slice(10, 0, 2, 0)),
            Err(ProofError::BaseLayerOutOfTree {
                base: 10,
                height: 10
            })
        );
        assert!(matches!(
            check(slice(0, 1024, 2, 0)),
            Err(ProofError::OutsideLayer { .. })
        ));
        assert!(matches!(
            check(slice(1, 512, 2, 0)),
            Err(ProofError::OutsideLayer { .. })
        ));
        assert!(matches!(
            check(slice(0, 0, 2048, 0)),
            Err(ProofError::OutsideLayer { .. })
        ));
        // At most height - base - 1 proof layers.
        assert_eq!(check(slice(0, 0, 2, 9)), Ok(()));
        assert_eq!(
            check(slice(0, 0, 2, 10)),
            Err(ProofError::TooManyProofLayers {
                proof_layers: 10,
                available: 10
            })
        );
        assert_eq!(
            check(slice(3, 0, 2, 7)),
            Err(ProofError::TooManyProofLayers {
                proof_layers: 7,
                available: 7
            })
        );
        // A single block has no layer to ask for.
        assert!(matches!(
            check_slice(&slice(0, 0, 2, 0), 1),
            Err(ProofError::BaseLayerOutOfTree { .. })
        ));
    }

    #[test]
    fn tampering_with_any_hash_fails_verification() {
        for pieces in [2usize, 5, 17] {
            let (leaves, tree) = file_with_pieces(pieces, 32768, true);
            let count = leaves.len() as u64;
            let height = tree_height(count);
            let root = tree.last().unwrap()[0];
            for (base, length) in [(0u32, 2u32), (0, 4), (1, 2), (1, 4)] {
                if base + length.trailing_zeros() >= height {
                    continue;
                }
                let s = slice(base, 0, length, height - base - 1);
                let good =
                    hashes_for_slice(&s, count, |l, i| Some(tree[l as usize][i as usize])).unwrap();
                verify_slice(&s, count, &good, &root).unwrap();
                for at in 0..good.len() {
                    for bit in [0usize, 100, 255] {
                        let mut bad = good.clone();
                        bad[at][bit / 8] ^= 1 << (bit % 8);
                        assert_eq!(
                            verify_slice(&s, count, &bad, &root),
                            Err(ProofError::RootMismatch),
                            "pieces {pieces}, {s:?}, hash {at}"
                        );
                    }
                }
                // The right hashes for the wrong place or the wrong root.
                let mut wrong_root = root;
                wrong_root[0] ^= 1;
                assert_eq!(
                    verify_slice(&s, count, &good, &wrong_root),
                    Err(ProofError::RootMismatch)
                );
                if length as u64 <= (1 << (height - base)) / 2 {
                    let moved = slice(base, u64::from(length), length, s.proof_layers);
                    assert_eq!(
                        verify_slice(&moved, count, &good, &root),
                        Err(ProofError::RootMismatch)
                    );
                }
            }
        }
    }

    #[test]
    fn answers_of_the_wrong_size_or_without_a_full_proof_are_refused() {
        let (leaves, tree) = file_with_pieces(8, 65536, false);
        let count = leaves.len() as u64;
        let height = tree_height(count);
        assert_eq!(height, 5);
        let root = tree.last().unwrap()[0];
        let s = slice(2, 0, 4, height - 2 - 1);
        let good = hashes_for_slice(&s, count, |l, i| Some(tree[l as usize][i as usize])).unwrap();
        verify_slice(&s, count, &good, &root).unwrap();
        for len in [0, 3, good.len() - 1, good.len() + 1] {
            let mut hashes = good.clone();
            hashes.resize(len, ZERO_HASH);
            assert_eq!(
                verify_slice(&s, count, &hashes, &root),
                Err(ProofError::WrongHashCount {
                    expected: good.len(),
                    actual: len
                })
            );
        }
        // Fewer proof layers than the root needs can't be checked against the root alone.
        let short = slice(2, 0, 4, 1);
        let hashes =
            hashes_for_slice(&short, count, |l, i| Some(tree[l as usize][i as usize])).unwrap();
        assert_eq!(
            verify_slice(&short, count, &hashes, &root),
            Err(ProofError::ProofDoesNotReachRoot {
                proof_layers: 1,
                needed: 2
            })
        );
    }

    #[test]
    fn layer_tree_serves_the_levels_above_the_piece_layer() {
        for pieces in [2usize, 3, 5, 17, 600] {
            let piece_len = 32768u64;
            let (leaves, tree) = file_with_pieces(pieces, piece_len, true);
            let layer = piece_layer_from_leaves(&leaves, piece_len).unwrap();
            let layer_tree = LayerTree::new(&layer, piece_len).unwrap();
            let count = leaves.len() as u64;
            let ph = piece_height(piece_len).unwrap();
            assert_eq!(layer_tree.root(), tree.last().unwrap()[0]);
            assert_eq!(
                layer_tree.root(),
                root_from_piece_layer(&layer, (pieces as u64 - 1) * piece_len + 777, piece_len)
                    .unwrap()
            );
            for level in ph..=tree_height(count) {
                for index in 0..nodes_at_level(count, level) {
                    assert_eq!(
                        layer_tree.node(level, index),
                        Some(tree[level as usize][index as usize]),
                        "{pieces} pieces, {level}/{index}"
                    );
                }
                // Only real nodes.
                assert_eq!(layer_tree.node(level, nodes_at_level(count, level)), None);
            }
            assert_eq!(layer_tree.node(ph - 1, 0), None);
            // It answers the requests for the piece layer.
            let height = tree_height(count);
            let width = 1u64 << (height - ph);
            let length = width.min(512) as u32;
            let s = slice(ph, 0, length, height - ph - 1);
            let from_tree = hashes_for_slice(&s, count, |l, i| layer_tree.node(l, i)).unwrap();
            assert_eq!(from_tree, expected_answer(&tree, &s));
        }
    }

    #[test]
    fn subtree_roots_pad_with_zero_leaves() {
        let (leaves, tree) = file_with_pieces(3, 65536, true);
        // 4 leaves per piece: the pieces.
        assert_eq!(subtree_root(&leaves[0..4], 2), tree[2][0]);
        assert_eq!(subtree_root(&leaves[0..2], 1), tree[1][0]);
        assert_eq!(subtree_root(&leaves[8..9], 2), tree[2][2]);
        assert_eq!(subtree_root(&leaves[8..9], 0), leaves[8]);
        assert_eq!(subtree_root(&[], 3), pad_hash(3));
        assert_eq!(subtree_root(&leaves[8..9], 3), tree[3][1]);
    }
}
