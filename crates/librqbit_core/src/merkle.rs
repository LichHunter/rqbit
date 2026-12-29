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

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic file content that the test vectors below were generated from (the
    /// reference creator in `docs/specs/bep_0052_torrent_creator.py`, run over files holding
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
    /// (`docs/specs/bep_0052_torrent_creator.py`) run over files holding [`content`].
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
}
