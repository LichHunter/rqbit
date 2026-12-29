//! Piece verification for BEP 3 (v1), BEP 52 (v2) and hybrid torrents.
//!
//! A [`PieceVerifier`] is chosen once per torrent. To check a piece, start a [`PieceHasher`]
//! with [`PieceVerifier::hasher`], feed it the bytes of the piece in order (gaps and padding
//! files included, as zeros), then call [`PieceHasher::finish`].
//!
//! - **v1**: SHA-1 of the whole piece against the `pieces` string.
//! - **v2**: a piece lies inside one file, gaps belong to no file. The hasher takes the SHA-256
//!   of each 16 KiB block of that file's data in the piece, folds the leaves up to the root of
//!   the piece's subtree and compares it with the file's piece layer. A file that fits in one
//!   piece has no layer: the root of its leaves is compared with its `pieces root`. The
//!   bytes of the piece that come after the file's data (the gap) are ignored.
//! - **hybrid**: both. They must agree: a piece that is right under one format and wrong
//!   under the other means that the torrent itself is inconsistent, which is a
//!   [`VerifyError::HybridInconsistent`] and not a failed piece. While a piece layer is not
//!   known yet, the pieces of its file are checked over v1 only.
//!
//! The piece layers live in a [`PieceLayerStore`] that is filled in while the torrent runs
//! (they are fetched from peers when the `.torrent` has none), so a verifier changes without
//! being replaced: a layer that arrives is used from the next piece on. A v2-only torrent
//! can't check the pieces of a file whose layer it doesn't have: that is
//! [`VerifyError::NoLayerHash`].

#![allow(clippy::needless_return)]

use std::sync::Arc;

use buffers::ByteBufOwned;
use librqbit_core::{
    lengths::{Lengths, ValidPieceIndex},
    merkle::{self, BLOCK_SIZE, Hash},
    torrent_metainfo::ValidatedTorrentMetaV1Info,
    torrent_metainfo_v2::ValidatedTorrentMetaV2Info,
};
use sha1w::{ISha1, ISha256, Sha1, Sha256};

use crate::{file_info::FileInfo, piece_layers::PieceLayerStore};

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// The data of the piece matches one of the two formats of a hybrid torrent but not the
    /// other. Re-downloading it can't fix that.
    #[error(
        "hybrid torrent is inconsistent at piece {piece}: the data {} its v1 (SHA-1) hash but {} its v2 (SHA-256) hash",
        verdict(*.v1_matches),
        verdict(*.v2_matches)
    )]
    HybridInconsistent {
        piece: u32,
        v1_matches: bool,
        v2_matches: bool,
    },
    #[error("the torrent has no SHA-1 hash for piece {0}")]
    NoV1Hash(u32),
    #[error("piece {piece} lies in {file:?}, whose piece layer is not known (yet)")]
    NoLayerHash { piece: u32, file: String },
    #[error("piece {0} lies in no file that has data")]
    NoFileForPiece(u32),
    #[error("piece {piece} was given {got} bytes of data, expected {expected}")]
    ShortPiece { piece: u32, expected: u64, got: u64 },
    #[error("the v2 files don't line up with the file list of the torrent: {0}")]
    FileMismatch(String),
    #[error("the torrent has neither v1 nor v2 metadata")]
    NoMetadata,
}

fn verdict(matches: bool) -> &'static str {
    return if matches { "matches" } else { "doesn't match" };
}

/// One file with data of a v2 (or hybrid) torrent, where it is in the piece space.
#[derive(Debug, Clone)]
pub struct V2DataFile {
    /// Absolute offset of the first byte of the file. A multiple of the piece length.
    pub start: u64,
    pub len: u64,
    pub first_piece: u32,
    /// Index in the v2 file list (and its `piece_layers`).
    pub v2_index: usize,
    /// The `pieces root` of the file.
    pub root: Hash,
}

impl V2DataFile {
    /// Whether the file is longer than a piece, and so has a piece layer.
    pub fn has_layer(&self, piece_length: u64) -> bool {
        return self.len > piece_length;
    }

    /// How many pieces the file has.
    pub fn piece_count(&self, piece_length: u64) -> u32 {
        return u32::try_from(self.len.div_ceil(piece_length)).unwrap_or(u32::MAX);
    }
}

/// The SHA-256 half of a verifier, see [`PieceVerifier`].
#[derive(Debug, Clone)]
pub struct V2Verifier {
    info: Arc<ValidatedTorrentMetaV2Info>,
    /// Files with data, sorted by `start`.
    files: Vec<V2DataFile>,
    piece_length: u64,
    /// The piece layers: the ones the `.torrent` carries and the ones fetched since.
    layers: Arc<PieceLayerStore>,
}

impl V2Verifier {
    fn new(
        info: &Arc<ValidatedTorrentMetaV2Info>,
        file_infos: &[FileInfo],
    ) -> Result<Self, VerifyError> {
        // The file list has the v2 files in order, with padding files (explicit in a hybrid,
        // made from the gaps in a v2-only torrent) in between.
        let mut real = file_infos.iter().filter(|fi| !fi.attrs.padding);
        let mut files = Vec::new();
        for (v2_index, v2_file) in info.files.iter().enumerate() {
            let fi = real.next().ok_or_else(|| {
                VerifyError::FileMismatch(format!(
                    "the v2 file list has {} files, the torrent has fewer",
                    info.files.len()
                ))
            })?;
            if fi.attrs.symlink != v2_file.attrs.symlink {
                return Err(VerifyError::FileMismatch(format!(
                    "{:?} is not a symlink in both halves",
                    fi.relative_filename
                )));
            }
            if !v2_file.has_data() {
                continue;
            }
            if fi.len != v2_file.length {
                return Err(VerifyError::FileMismatch(format!(
                    "{:?} is {} bytes in the file list, {} in v2",
                    fi.relative_filename, fi.len, v2_file.length
                )));
            }
            let root = v2_file.pieces_root.ok_or_else(|| {
                VerifyError::FileMismatch(format!(
                    "{:?} has data but no pieces root",
                    fi.relative_filename
                ))
            })?;
            if fi.offset_in_torrent % info.piece_length as u64 != 0 {
                return Err(VerifyError::FileMismatch(format!(
                    "{:?} doesn't start on a piece boundary",
                    fi.relative_filename
                )));
            }
            files.push(V2DataFile {
                start: fi.offset_in_torrent,
                len: fi.len,
                first_piece: fi.piece_range.start,
                v2_index,
                root,
            });
        }
        if real.next().is_some() {
            return Err(VerifyError::FileMismatch(
                "the torrent has more files than the v2 file list".to_owned(),
            ));
        }
        return Ok(Self {
            piece_length: info.piece_length as u64,
            layers: Arc::new(PieceLayerStore::new(info)),
            info: info.clone(),
            files,
        });
    }

    /// The files with data, in piece order.
    pub fn files(&self) -> &[V2DataFile] {
        return &self.files;
    }

    pub fn layers(&self) -> &Arc<PieceLayerStore> {
        return &self.layers;
    }

    pub fn piece_length(&self) -> u64 {
        return self.piece_length;
    }

    pub fn file_of_piece(&self, piece: u32) -> Option<&V2DataFile> {
        let piece_start = piece as u64 * self.piece_length;
        let after = self.files.partition_point(|f| f.start <= piece_start);
        let file = self.files.get(after.checked_sub(1)?)?;
        return (piece_start < file.start + file.len).then_some(file);
    }
}

/// The SHA-1 half of a verifier, see [`PieceVerifier`].
#[derive(Debug, Clone)]
pub struct V1Verifier {
    pieces: ByteBufOwned,
}

impl V1Verifier {
    fn compare(&self, piece: u32, hash: [u8; 20]) -> Result<bool, VerifyError> {
        let start = piece as usize * 20;
        let expected = self
            .pieces
            .as_ref()
            .get(start..start + 20)
            .ok_or(VerifyError::NoV1Hash(piece))?;
        return Ok(expected == hash);
    }
}

/// How the pieces of a torrent are checked. Chosen once, see the [module docs](self).
#[derive(Debug, Clone)]
pub enum PieceVerifier {
    V1(V1Verifier),
    V2(V2Verifier),
    Hybrid(V1Verifier, V2Verifier),
}

impl PieceVerifier {
    /// Choose the verifier.
    ///
    /// - v1 only: [`PieceVerifier::V1`].
    /// - v2 only: [`PieceVerifier::V2`].
    /// - hybrid: both. The pieces of a file whose piece layer is not known yet (magnet metadata
    ///   has none) are checked over v1 only, until the layer is fetched.
    pub fn new(
        v1: Option<&ValidatedTorrentMetaV1Info<ByteBufOwned>>,
        v2: Option<&Arc<ValidatedTorrentMetaV2Info>>,
        file_infos: &[FileInfo],
    ) -> Result<Self, VerifyError> {
        let v1 = v1.map(|info| {
            return V1Verifier {
                pieces: info.info().pieces.clone(),
            };
        });
        return match (v1, v2) {
            (None, None) => Err(VerifyError::NoMetadata),
            (Some(v1), None) => Ok(Self::V1(v1)),
            (None, Some(v2)) => Ok(Self::V2(V2Verifier::new(v2, file_infos)?)),
            (Some(v1), Some(v2)) => Ok(Self::Hybrid(v1, V2Verifier::new(v2, file_infos)?)),
        };
    }

    /// Whether every piece is checked against v2 (SHA-256) hashes: there is a v2 half, and all
    /// the piece layers it needs are known.
    pub fn verifies_v2(&self) -> bool {
        return self.v2().is_some_and(|v2| v2.layers.is_complete());
    }

    /// The SHA-256 half, for a v2 or hybrid torrent.
    pub fn v2(&self) -> Option<&V2Verifier> {
        return match self {
            Self::V1(_) => None,
            Self::V2(v2) | Self::Hybrid(_, v2) => Some(v2),
        };
    }

    /// The piece layers of a v2 or hybrid torrent, shared with whoever fills them in.
    pub fn layers(&self) -> Option<&Arc<PieceLayerStore>> {
        return self.v2().map(V2Verifier::layers);
    }

    /// Whether a piece is checked against v1 (SHA-1) hashes.
    pub fn verifies_v1(&self) -> bool {
        return !matches!(self, Self::V2(_));
    }

    /// Start checking a piece.
    ///
    /// `lengths` is the piece space of the torrent. The hasher expects exactly the bytes of the
    /// piece, `lengths.piece_length(piece)` of them.
    pub fn hasher(
        &self,
        lengths: &Lengths,
        piece: ValidPieceIndex,
    ) -> Result<PieceHasher<'_>, VerifyError> {
        let (v1, v2) = match self {
            Self::V1(v1) => (Some(v1), None),
            Self::V2(v2) => (None, Some(v2)),
            Self::Hybrid(v1, v2) => (Some(v1), Some(v2)),
        };
        let v2 = match v2.map(|verifier| V2PieceState::new(verifier, lengths, piece)) {
            None => None,
            Some(Ok(state)) => Some(state),
            // A hybrid torrent without this layer yet has the v1 hashes to go by.
            Some(Err(VerifyError::NoLayerHash { .. })) if v1.is_some() => None,
            Some(Err(error)) => return Err(error),
        };
        return Ok(PieceHasher {
            piece: piece.get(),
            expected_len: lengths.piece_length(piece) as u64,
            fed: 0,
            v1: v1.map(|verifier| (Sha1::new(), verifier)),
            v2,
        });
    }

    /// Check a piece from its bytes in memory (all of them, gaps included).
    pub fn verify_piece(
        &self,
        lengths: &Lengths,
        piece: ValidPieceIndex,
        data: &[u8],
    ) -> Result<bool, VerifyError> {
        let mut hasher = self.hasher(lengths, piece)?;
        hasher.update(data);
        return hasher.finish();
    }
}

/// The incremental check of one piece. See [`PieceVerifier::hasher`].
pub struct PieceHasher<'a> {
    piece: u32,
    expected_len: u64,
    fed: u64,
    v1: Option<(Sha1, &'a V1Verifier)>,
    v2: Option<V2PieceState<'a>>,
}

struct V2PieceState<'a> {
    verifier: &'a V2Verifier,
    file: &'a V2DataFile,
    piece: u32,
    /// The bytes of the file that this piece has.
    data_len: u64,
    /// The piece layer of the file, as it was when the check started. `None` for a file of at
    /// most one piece, which has none.
    layer: Option<Arc<[Hash]>>,
    consumed: u64,
    block: Sha256,
    block_filled: usize,
    leaves: Vec<Hash>,
}

impl<'a> V2PieceState<'a> {
    fn new(
        verifier: &'a V2Verifier,
        lengths: &Lengths,
        piece: ValidPieceIndex,
    ) -> Result<Self, VerifyError> {
        let file = verifier
            .file_of_piece(piece.get())
            .ok_or(VerifyError::NoFileForPiece(piece.get()))?;
        let piece_start = lengths.piece_offset(piece);
        let piece_end = piece_start + lengths.piece_length(piece) as u64;
        let data_len = (file.start + file.len).min(piece_end) - piece_start;
        let layer = if file.has_layer(verifier.piece_length) {
            Some(
                verifier
                    .layers
                    .layer(&file.root)
                    .ok_or_else(|| VerifyError::NoLayerHash {
                        piece: piece.get(),
                        file: verifier.info.files[file.v2_index].display_path(),
                    })?,
            )
        } else {
            None
        };
        return Ok(Self {
            verifier,
            file,
            piece: piece.get(),
            data_len,
            layer,
            consumed: 0,
            block: Sha256::new(),
            block_filled: 0,
            leaves: Vec::with_capacity(
                usize::try_from(data_len.div_ceil(BLOCK_SIZE as u64)).unwrap_or(0),
            ),
        });
    }

    fn push_leaf(&mut self) {
        let block = std::mem::replace(&mut self.block, Sha256::new());
        self.leaves.push(block.finish());
        self.block_filled = 0;
    }

    fn update(&mut self, mut data: &[u8]) {
        // Whatever follows the data of the file is a gap, it is not part of any v2 hash.
        let room = usize::try_from(self.data_len - self.consumed)
            .unwrap_or(usize::MAX)
            .min(data.len());
        data = &data[..room];
        self.consumed += room as u64;
        while !data.is_empty() {
            let n = (BLOCK_SIZE - self.block_filled).min(data.len());
            self.block.update(&data[..n]);
            self.block_filled += n;
            data = &data[n..];
            if self.block_filled == BLOCK_SIZE {
                self.push_leaf();
            }
        }
    }

    fn finish(mut self) -> Result<bool, VerifyError> {
        if self.consumed != self.data_len {
            return Err(VerifyError::ShortPiece {
                piece: self.piece,
                expected: self.data_len,
                got: self.consumed,
            });
        }
        if self.block_filled > 0 {
            self.push_leaf();
        }
        let piece_length = self.verifier.piece_length;
        if let Some(layer) = &self.layer {
            // A subtree of one piece: its leaves are padded to the width of a piece.
            let computed = merkle::piece_layer_from_leaves(&self.leaves, piece_length)
                .ok()
                .and_then(|layer| layer.first().copied());
            let expected = layer.get((self.piece - self.file.first_piece) as usize);
            return match expected {
                Some(expected) => Ok(computed.as_ref() == Some(expected)),
                None => Err(VerifyError::NoLayerHash {
                    piece: self.piece,
                    file: self.verifier.info.files[self.file.v2_index].display_path(),
                }),
            };
        }
        // The file fits in one piece: no layer, its leaves make the `pieces root`.
        return Ok(merkle::root_from_leaves(&self.leaves) == self.file.root);
    }
}

impl PieceHasher<'_> {
    /// The next bytes of the piece.
    pub fn update(&mut self, data: &[u8]) {
        self.fed += data.len() as u64;
        if let Some((sha1, _)) = &mut self.v1 {
            sha1.update(data);
        }
        if let Some(v2) = &mut self.v2 {
            v2.update(data);
        }
    }

    /// Whether the piece is right.
    ///
    /// For a hybrid torrent, `Err(HybridInconsistent)` if the two formats disagree.
    pub fn finish(self) -> Result<bool, VerifyError> {
        if self.fed != self.expected_len {
            return Err(VerifyError::ShortPiece {
                piece: self.piece,
                expected: self.expected_len,
                got: self.fed,
            });
        }
        let v1 = match self.v1 {
            Some((sha1, verifier)) => Some(verifier.compare(self.piece, sha1.finish())?),
            None => None,
        };
        let v2 = self.v2.map(V2PieceState::finish).transpose()?;
        return match (v1, v2) {
            (Some(v1_matches), Some(v2_matches)) if v1_matches != v2_matches => {
                Err(VerifyError::HybridInconsistent {
                    piece: self.piece,
                    v1_matches,
                    v2_matches,
                })
            }
            (Some(ok), _) | (None, Some(ok)) => Ok(ok),
            (None, None) => Err(VerifyError::NoMetadata),
        };
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::cast_possible_truncation)]

    use std::path::Path;

    use librqbit_core::{info_hash::TorrentVersion, lengths::Lengths};
    use tempfile::TempDir;

    use super::*;
    use crate::{
        CreateTorrentOptions, TorrentMetadata, create_torrent, session::torrent_from_bytes,
        spawn_utils::BlockingSpawner,
    };

    const PL: u32 = 32768;

    /// (path, length, seed): a multi-piece file with a short last piece, files of at most one
    /// piece (one an exact piece), an empty file and, in `make_tree`, a symlink in between.
    const FILES: [(&str, usize, u32); 6] = [
        ("a.bin", 1000, 1),
        ("empty", 0, 4),
        ("exact.bin", 32768, 2),
        ("multi.bin", 151072, 3),
        ("sub/inner.bin", 40000, 5),
        ("sub.txt", 777, 6),
    ];

    fn content(len: usize, seed: u32) -> Vec<u8> {
        return (0..len as u32)
            .map(|i| (i.wrapping_mul(7).wrapping_add(seed) % 251) as u8)
            .collect();
    }

    fn make_tree() -> TempDir {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        for (name, len, seed) in FILES {
            std::fs::write(dir.path().join(name), content(len, seed)).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink("a.bin", dir.path().join("link")).unwrap();
        return dir;
    }

    struct Fixture {
        dir: TempDir,
        metadata: TorrentMetadata,
    }

    impl Fixture {
        async fn new(version: TorrentVersion) -> Self {
            let dir = make_tree();
            let created = create_torrent(
                dir.path(),
                CreateTorrentOptions {
                    name: Some("t"),
                    piece_length: Some(PL),
                    version,
                    include_symlinks: cfg!(unix),
                    ..Default::default()
                },
                &BlockingSpawner::new(1),
            )
            .await
            .unwrap();
            let (metadata, hashes) = torrent_from_bytes(created.as_bytes().unwrap())
                .unwrap()
                .into_metadata()
                .unwrap();
            assert_eq!(hashes.version(), version);
            return Self { dir, metadata };
        }

        fn lengths(&self) -> &Lengths {
            return self.metadata.lengths();
        }

        /// The whole piece space: files from disk, gaps and padding as zeros.
        fn piece_space(&self) -> Vec<u8> {
            return piece_space(self.dir.path(), &self.metadata);
        }

        fn piece_of(&self, space: &[u8], piece: u32) -> Vec<u8> {
            let index = self.lengths().validate_piece_index(piece).unwrap();
            let start = self.lengths().piece_offset(index) as usize;
            let len = self.lengths().piece_length(index) as usize;
            return space[start..start + len].to_vec();
        }

        fn verify(&self, piece: u32, data: &[u8]) -> Result<bool, VerifyError> {
            let index = self.lengths().validate_piece_index(piece).unwrap();
            return self
                .metadata
                .verifier
                .verify_piece(self.lengths(), index, data);
        }
    }

    fn piece_space(dir: &Path, metadata: &TorrentMetadata) -> Vec<u8> {
        let mut space = Vec::new();
        for fi in &metadata.file_infos {
            assert_eq!(space.len() as u64, fi.offset_in_torrent, "{fi:?}");
            if fi.attrs.padding {
                space.resize(space.len() + fi.len as usize, 0);
            } else if !fi.attrs.symlink && fi.len > 0 {
                let data = std::fs::read(dir.join(&fi.relative_filename)).unwrap();
                assert_eq!(data.len() as u64, fi.len);
                space.extend_from_slice(&data);
            }
        }
        assert_eq!(space.len() as u64, metadata.lengths().total_length());
        return space;
    }

    #[tokio::test]
    async fn v2_layout_makes_the_gaps_virtual_padding() {
        let f = Fixture::new(TorrentVersion::V2).await;
        assert!(matches!(f.metadata.verifier, PieceVerifier::V2(_)));
        assert!(f.metadata.v1.is_none());
        assert!(f.metadata.verifier.verifies_v2() && !f.metadata.verifier.verifies_v1());
        let pads: Vec<_> = f
            .metadata
            .file_infos
            .iter()
            .filter(|fi| fi.attrs.padding)
            .collect();
        // a.bin, exact.bin (no gap), multi.bin's last piece, inner.bin: gaps after a.bin,
        // multi.bin and inner.bin.
        assert_eq!(
            pads.iter().map(|p| p.len).collect::<Vec<_>>(),
            vec![
                PL as u64 - 1000,
                PL as u64 - 20000,
                PL as u64 - (40000 - PL as u64)
            ]
        );
        for pad in &pads {
            assert_eq!(
                pad.relative_filename,
                Path::new(".pad").join(pad.len.to_string())
            );
            assert!(pad.is_virtual());
        }
        // Every file with data starts on a piece boundary.
        for fi in f
            .metadata
            .file_infos
            .iter()
            .filter(|fi| !fi.is_virtual() && fi.len > 0)
        {
            assert_eq!(fi.offset_in_torrent % PL as u64, 0, "{fi:?}");
        }
        // The last piece is the end of the last file, not padded.
        assert_eq!(f.lengths().total_length() % PL as u64, 777);
    }

    #[tokio::test]
    async fn v2_every_piece_verifies() {
        let f = Fixture::new(TorrentVersion::V2).await;
        let space = f.piece_space();
        for piece in 0..f.lengths().total_pieces() {
            assert_eq!(
                f.verify(piece, &f.piece_of(&space, piece)),
                Ok(true),
                "{piece}"
            );
        }
    }

    #[tokio::test]
    async fn v2_chunking_does_not_matter() {
        let f = Fixture::new(TorrentVersion::V2).await;
        let space = f.piece_space();
        for piece in 0..f.lengths().total_pieces() {
            let data = f.piece_of(&space, piece);
            let index = f.lengths().validate_piece_index(piece).unwrap();
            for chunk in [1usize, 777, 16384, 16385, 65536] {
                let mut hasher = f.metadata.verifier.hasher(f.lengths(), index).unwrap();
                for part in data.chunks(chunk.max(1)) {
                    hasher.update(part);
                }
                assert_eq!(
                    hasher.finish(),
                    Ok(true),
                    "piece {piece}, chunks of {chunk}"
                );
            }
        }
    }

    /// A flipped byte at the start of every block, and at the end of the data, of every piece.
    #[tokio::test]
    async fn v2_a_corrupted_block_fails_its_piece_only() {
        let f = Fixture::new(TorrentVersion::V2).await;
        let space = f.piece_space();
        for piece in 0..f.lengths().total_pieces() {
            let original = f.piece_of(&space, piece);
            // The data of the piece ends before the gap, which is zeros that are never part of a
            // hash.
            let data_len = {
                let index = f.lengths().validate_piece_index(piece).unwrap();
                let start = f.lengths().piece_offset(index);
                let end = start + original.len() as u64;
                let file = f
                    .metadata
                    .file_infos
                    .iter()
                    .find(|fi| {
                        !fi.is_virtual()
                            && fi.len > 0
                            && fi.offset_in_torrent <= start
                            && start < fi.offset_in_torrent + fi.len
                    })
                    .unwrap();
                (file.offset_in_torrent + file.len).min(end) - start
            } as usize;
            let mut positions: Vec<usize> = (0..data_len).step_by(BLOCK_SIZE).collect();
            positions.push(data_len - 1);
            positions.push(data_len / 2);
            for position in positions {
                let mut data = original.clone();
                data[position] ^= 0x80;
                assert_eq!(
                    f.verify(piece, &data),
                    Ok(false),
                    "piece {piece}, byte {position} of {data_len}"
                );
            }
            assert_eq!(f.verify(piece, &original), Ok(true), "piece {piece}");
        }
    }

    #[tokio::test]
    async fn v2_ignores_the_gap() {
        let f = Fixture::new(TorrentVersion::V2).await;
        let space = f.piece_space();
        let mut gap_pieces = 0;
        for pad in f.metadata.file_infos.iter().filter(|fi| fi.attrs.padding) {
            let piece = (pad.offset_in_torrent / PL as u64) as u32;
            let mut data = f.piece_of(&space, piece);
            let start = (pad.offset_in_torrent % PL as u64) as usize;
            data[start..start + pad.len as usize].fill(0xff);
            assert_eq!(f.verify(piece, &data), Ok(true), "gap of piece {piece}");
            gap_pieces += 1;
        }
        assert_eq!(gap_pieces, 3);
    }

    #[tokio::test]
    async fn v2_roots_match_a_cross_check_with_the_merkle_module() {
        let f = Fixture::new(TorrentVersion::V2).await;
        let v2 = f.metadata.v2.as_ref().unwrap();
        for file in v2.files.iter().filter(|file| file.has_data()) {
            let data = std::fs::read(f.dir.path().join(file.path.join("/"))).unwrap();
            let leaves = merkle::leaves_from_data(&data);
            let root = merkle::root_from_file_leaves(&leaves, PL as u64).unwrap();
            assert_eq!(Some(root), file.pieces_root, "{}", file.display_path());
        }
    }

    #[tokio::test]
    async fn short_data_is_an_error() {
        let f = Fixture::new(TorrentVersion::V2).await;
        let space = f.piece_space();
        let data = f.piece_of(&space, 0);
        assert_eq!(
            f.verify(0, &data[..data.len() - 1]),
            Err(VerifyError::ShortPiece {
                piece: 0,
                expected: PL as u64,
                got: PL as u64 - 1
            })
        );
    }

    /// A v2-only torrent can't check the pieces of a file whose layer it doesn't have, and
    /// checks the others (the files of at most one piece need no layer).
    #[tokio::test]
    async fn v2_without_piece_layers_checks_only_the_files_that_need_none() {
        let f = Fixture::new(TorrentVersion::V2).await;
        let mut v2 = (**f.metadata.v2.as_ref().unwrap()).clone();
        v2.piece_layers.fill(None);
        assert!(!v2.piece_layers_complete());
        let verifier = PieceVerifier::new(None, Some(&Arc::new(v2)), &f.metadata.file_infos)
            .expect("a v2 torrent without its layers is a valid torrent");
        assert!(!verifier.verifies_v2());
        let layers = verifier.layers().unwrap();
        // multi.bin and inner.bin are longer than a piece.
        assert_eq!(layers.missing(), 2);
        let space = f.piece_space();
        let needing_a_layer: Vec<_> = ["multi.bin", "sub/inner.bin"]
            .iter()
            .flat_map(|name| {
                f.metadata
                    .file_infos
                    .iter()
                    .find(|fi| fi.relative_filename == Path::new(name))
                    .unwrap()
                    .piece_range
                    .clone()
            })
            .collect();
        for piece in 0..f.lengths().total_pieces() {
            let index = f.lengths().validate_piece_index(piece).unwrap();
            let result = verifier.verify_piece(f.lengths(), index, &f.piece_of(&space, piece));
            if needing_a_layer.contains(&piece) {
                assert!(
                    matches!(result, Err(VerifyError::NoLayerHash { piece: p, .. }) if p == piece),
                    "{piece}: {result:?}"
                );
            } else {
                assert_eq!(result, Ok(true), "{piece}");
            }
        }

        // Once the layer is in, the pieces of that file verify, through the same verifier.
        let full = f.metadata.v2.as_ref().unwrap();
        for (index, file) in full.files.iter().enumerate() {
            if let Some(layer) = &full.piece_layers[index] {
                assert!(!verifier.verifies_v2());
                layers
                    .insert(file.pieces_root.as_ref().unwrap(), layer.clone())
                    .unwrap();
            }
        }
        assert!(verifier.verifies_v2());
        for piece in 0..f.lengths().total_pieces() {
            let index = f.lengths().validate_piece_index(piece).unwrap();
            assert_eq!(
                verifier.verify_piece(f.lengths(), index, &f.piece_of(&space, piece)),
                Ok(true),
                "{piece}"
            );
        }
    }

    #[tokio::test]
    async fn hybrid_every_piece_verifies_both_ways() {
        let f = Fixture::new(TorrentVersion::Hybrid).await;
        assert!(matches!(f.metadata.verifier, PieceVerifier::Hybrid(..)));
        assert!(f.metadata.verifier.verifies_v1() && f.metadata.verifier.verifies_v2());
        // The padding files are the explicit v1 ones.
        assert!(f.metadata.file_infos.iter().any(|fi| fi.attrs.padding));
        let space = f.piece_space();
        for piece in 0..f.lengths().total_pieces() {
            assert_eq!(
                f.verify(piece, &f.piece_of(&space, piece)),
                Ok(true),
                "{piece}"
            );
        }
        // Corrupted data fails both, which is a failed piece and not an inconsistency.
        for piece in 0..f.lengths().total_pieces() {
            let mut data = f.piece_of(&space, piece);
            data[0] ^= 1;
            assert_eq!(f.verify(piece, &data), Ok(false), "{piece}");
        }
    }

    /// The gap is part of the v1 piece but not of v2: bytes in it are right for one format and
    /// wrong for the other.
    #[tokio::test]
    async fn hybrid_a_corrupted_gap_is_an_inconsistency() {
        let f = Fixture::new(TorrentVersion::Hybrid).await;
        let space = f.piece_space();
        let pad = f
            .metadata
            .file_infos
            .iter()
            .find(|fi| fi.attrs.padding)
            .unwrap();
        let piece = (pad.offset_in_torrent / PL as u64) as u32;
        let mut data = f.piece_of(&space, piece);
        let start = (pad.offset_in_torrent % PL as u64) as usize;
        data[start] = 1;
        assert_eq!(
            f.verify(piece, &data),
            Err(VerifyError::HybridInconsistent {
                piece,
                v1_matches: false,
                v2_matches: true
            })
        );
    }

    #[tokio::test]
    async fn hybrid_v1_right_and_v2_wrong_is_an_inconsistency() {
        let f = Fixture::new(TorrentVersion::Hybrid).await;
        let v1 = f.metadata.v1.as_ref().unwrap();
        let mut v2 = (**f.metadata.v2.as_ref().unwrap()).clone();
        // Break the first hash of the piece layer of the multi-piece file.
        let multi = v2
            .files
            .iter()
            .position(|file| file.path == ["multi.bin"])
            .unwrap();
        v2.piece_layers[multi].as_mut().unwrap()[0][0] ^= 1;
        let verifier =
            PieceVerifier::new(Some(v1), Some(&Arc::new(v2)), &f.metadata.file_infos).unwrap();
        let space = f.piece_space();
        let first_piece = f
            .metadata
            .file_infos
            .iter()
            .find(|fi| fi.relative_filename == Path::new("multi.bin"))
            .unwrap()
            .piece_range
            .start;
        let index = f.lengths().validate_piece_index(first_piece).unwrap();
        let data = f.piece_of(&space, first_piece);
        assert_eq!(
            verifier.verify_piece(f.lengths(), index, &data),
            Err(VerifyError::HybridInconsistent {
                piece: first_piece,
                v1_matches: true,
                v2_matches: false
            })
        );
        // The next piece is untouched.
        let index = f.lengths().validate_piece_index(first_piece + 1).unwrap();
        assert_eq!(
            verifier.verify_piece(f.lengths(), index, &f.piece_of(&space, first_piece + 1)),
            Ok(true)
        );
    }

    #[tokio::test]
    async fn hybrid_v1_wrong_and_v2_right_is_an_inconsistency() {
        let f = Fixture::new(TorrentVersion::Hybrid).await;
        let mut raw = f.metadata.v1.as_ref().unwrap().info().clone();
        let mut pieces = raw.pieces.as_ref().to_vec();
        pieces[0] ^= 1;
        raw.pieces = pieces.into();
        let v1 = raw.validate().unwrap();
        let verifier =
            PieceVerifier::new(Some(&v1), f.metadata.v2.as_ref(), &f.metadata.file_infos).unwrap();
        let space = f.piece_space();
        let index = f.lengths().validate_piece_index(0).unwrap();
        assert_eq!(
            verifier.verify_piece(f.lengths(), index, &f.piece_of(&space, 0)),
            Err(VerifyError::HybridInconsistent {
                piece: 0,
                v1_matches: false,
                v2_matches: true
            })
        );
    }

    /// Magnet metadata of a hybrid has no piece layers: the pieces of the files that need one
    /// are checked over v1 only, v2 is reported as unverified, until the layers arrive.
    #[tokio::test]
    async fn hybrid_without_piece_layers_is_verified_over_v1_only_until_they_arrive() {
        let f = Fixture::new(TorrentVersion::Hybrid).await;
        let full = f.metadata.v2.as_ref().unwrap().clone();
        let mut v2 = (*full).clone();
        v2.piece_layers.fill(None);
        let verifier = PieceVerifier::new(
            f.metadata.v1.as_ref(),
            Some(&Arc::new(v2)),
            &f.metadata.file_infos,
        )
        .unwrap();
        assert!(matches!(verifier, PieceVerifier::Hybrid(..)));
        assert!(!verifier.verifies_v2() && verifier.verifies_v1());
        let space = f.piece_space();
        let verify_all = |expected: &dyn Fn(u32) -> Result<bool, VerifyError>| {
            for piece in 0..f.lengths().total_pieces() {
                let index = f.lengths().validate_piece_index(piece).unwrap();
                assert_eq!(
                    verifier.verify_piece(f.lengths(), index, &f.piece_of(&space, piece)),
                    expected(piece),
                    "{piece}"
                );
            }
        };
        verify_all(&|_| Ok(true));

        // Without its layer, a file's piece that is right under v1 and corrupted under v2 can
        // not be told apart; with it, it is an inconsistency, found by the same verifier.
        let multi = full
            .files
            .iter()
            .position(|file| file.path == ["multi.bin"])
            .unwrap();
        let first_piece = f
            .metadata
            .file_infos
            .iter()
            .find(|fi| fi.relative_filename == Path::new("multi.bin"))
            .unwrap()
            .piece_range
            .start;
        let mut wrong_layer = full.piece_layers[multi].clone().unwrap();
        wrong_layer[0][0] ^= 1;
        // A layer that doesn't make the root is refused, so the torrent can't be made
        // inconsistent from outside.
        let root = full.files[multi].pieces_root.unwrap();
        let layers = verifier.layers().unwrap();
        assert!(layers.insert(&root, wrong_layer).is_err());
        verify_all(&|_| Ok(true));
        for (index, file) in full.files.iter().enumerate() {
            if let Some(layer) = &full.piece_layers[index] {
                layers
                    .insert(file.pieces_root.as_ref().unwrap(), layer.clone())
                    .unwrap();
            }
        }
        assert!(verifier.verifies_v2());
        verify_all(&|_| Ok(true));
        let index = f.lengths().validate_piece_index(first_piece).unwrap();
        let mut data = f.piece_of(&space, first_piece);
        data[0] ^= 1;
        assert_eq!(verifier.verify_piece(f.lengths(), index, &data), Ok(false));
    }
}
