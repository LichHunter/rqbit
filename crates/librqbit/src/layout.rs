//! Maps a torrent's file list into the piece space.
//!
//! This module is pure: it knows nothing about metainfo parsing, storage or hashing.
//!
//! - [`LayoutKind::Contiguous`] (BEP 3 v1 and hybrid torrents): files are concatenated, file
//!   `n` starts where file `n - 1` ends. BEP 47 padding files are ordinary files here.
//! - [`LayoutKind::PieceAligned`] (BEP 52 v2 torrents): every file that has data starts on a
//!   piece boundary. The gaps between files are implicit, they are never stored or hashed.
//!   The last file is not padded, so the piece space ends where its data ends. Zero-length
//!   files, symlinks and padding files take no piece space (padding files are the v1
//!   materialization of the gaps, which a v2 layout represents implicitly).
//!
//! Only `Contiguous` is wired into the session in this slice. `PieceAligned` is used by the
//! later v2 verification and storage slices.

#![allow(clippy::needless_return)]

use std::ops::Range;

use librqbit_core::torrent_metainfo::FileDetailsAttrs;

#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum LayoutError {
    #[error("piece length must not be zero")]
    ZeroPieceLength,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutKind {
    /// Files are concatenated (v1 and hybrid).
    Contiguous,
    /// Files with data start on piece boundaries (v2).
    PieceAligned,
}

/// An entry of the file list: what the layout needs to know about a file.
#[derive(Debug, Clone, Copy)]
pub struct LayoutFile {
    pub len: u64,
    pub attrs: FileDetailsAttrs,
}

impl LayoutFile {
    pub fn new(len: u64, attrs: FileDetailsAttrs) -> Self {
        return Self { len, attrs };
    }

    /// A regular file: no BEP 47 attributes.
    pub fn regular(len: u64) -> Self {
        return Self::new(len, FileDetailsAttrs::default());
    }

    /// Whether the file occupies piece space in a piece aligned layout.
    fn has_piece_data(&self) -> bool {
        return self.len > 0 && !self.attrs.symlink && !self.attrs.padding;
    }
}

/// Where one file lives in the piece space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSlot {
    /// Absolute offset of the file in the piece space.
    ///
    /// For a file without piece data in a piece aligned layout, this is the end of the data
    /// of the file before it.
    pub offset_in_torrent: u64,
    pub len: u64,
    /// The pieces that contain the file. Empty for files without piece data.
    pub piece_range: Range<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorrentLayout {
    kind: LayoutKind,
    piece_length: u32,
    files: Vec<FileSlot>,
    total_length: u64,
    gaps: Vec<Range<u64>>,
}

impl TorrentLayout {
    pub fn new(
        kind: LayoutKind,
        piece_length: u32,
        files: impl IntoIterator<Item = LayoutFile>,
    ) -> Result<Self, LayoutError> {
        if piece_length == 0 {
            return Err(LayoutError::ZeroPieceLength);
        }
        let piece_length_u64 = piece_length as u64;

        // First pass: offsets, and the gaps.
        let mut offsets_and_lens = Vec::new();
        let mut gaps = Vec::new();
        // The end of the data placed so far.
        let mut cursor = 0u64;
        for file in files {
            match kind {
                LayoutKind::Contiguous => {
                    offsets_and_lens.push((cursor, file.len));
                    cursor = cursor.saturating_add(file.len);
                }
                LayoutKind::PieceAligned if file.has_piece_data() => {
                    let start = cursor
                        .div_ceil(piece_length_u64)
                        .saturating_mul(piece_length_u64);
                    if start > cursor {
                        gaps.push(cursor..start);
                    }
                    offsets_and_lens.push((start, file.len));
                    cursor = start.saturating_add(file.len);
                }
                LayoutKind::PieceAligned => {
                    offsets_and_lens.push((cursor, 0));
                }
            }
        }
        let total_length = cursor;

        // Second pass: piece ranges, clamped to the piece space like `Lengths` does.
        let files = offsets_and_lens
            .into_iter()
            .map(|(offset, len)| FileSlot {
                offset_in_torrent: offset,
                len,
                piece_range: pieces_within(offset, len, total_length, piece_length_u64),
            })
            .collect();

        return Ok(Self {
            kind,
            piece_length,
            files,
            total_length,
            gaps,
        });
    }

    /// Shorthand for [`LayoutKind::Contiguous`].
    pub fn contiguous(
        piece_length: u32,
        files: impl IntoIterator<Item = LayoutFile>,
    ) -> Result<Self, LayoutError> {
        return Self::new(LayoutKind::Contiguous, piece_length, files);
    }

    /// Shorthand for [`LayoutKind::PieceAligned`].
    pub fn piece_aligned(
        piece_length: u32,
        files: impl IntoIterator<Item = LayoutFile>,
    ) -> Result<Self, LayoutError> {
        return Self::new(LayoutKind::PieceAligned, piece_length, files);
    }

    pub fn kind(&self) -> LayoutKind {
        return self.kind;
    }

    pub fn piece_length(&self) -> u32 {
        return self.piece_length;
    }

    /// One slot per input file, in the input order.
    pub fn files(&self) -> &[FileSlot] {
        return &self.files;
    }

    /// The length of the piece space: where the data of the last file ends. For a piece
    /// aligned layout this excludes the gaps in front of files, and there's no tail padding.
    pub fn total_length(&self) -> u64 {
        return self.total_length;
    }

    pub fn total_pieces(&self) -> u32 {
        return self
            .total_length
            .div_ceil(self.piece_length as u64)
            .try_into()
            .unwrap_or(u32::MAX);
    }

    /// The byte ranges of the piece space that belong to no file. Always empty for a
    /// contiguous layout.
    pub fn gaps(&self) -> &[Range<u64>] {
        return &self.gaps;
    }
}

/// The same computation as `Lengths::iter_pieces_within_offset`.
fn pieces_within(offset: u64, len: u64, total_length: u64, piece_length: u64) -> Range<u32> {
    let offset = offset.min(total_length);
    let end = offset.saturating_add(len).min(total_length);

    let start_piece = u32::try_from(offset / piece_length).unwrap_or(u32::MAX);
    let end_piece = if end == offset {
        start_piece
    } else {
        u32::try_from(end.div_ceil(piece_length)).unwrap_or(u32::MAX)
    };
    return start_piece..end_piece;
}

#[cfg(test)]
mod tests {
    #![allow(clippy::single_range_in_vec_init)]

    use super::*;

    fn regular(lens: &[u64]) -> Vec<LayoutFile> {
        return lens.iter().copied().map(LayoutFile::regular).collect();
    }

    fn with_attrs(len: u64, symlink: bool, padding: bool) -> LayoutFile {
        return LayoutFile::new(
            len,
            FileDetailsAttrs {
                symlink,
                padding,
                ..Default::default()
            },
        );
    }

    fn slots(layout: &TorrentLayout) -> Vec<(u64, u64, Range<u32>)> {
        return layout
            .files()
            .iter()
            .map(|f| (f.offset_in_torrent, f.len, f.piece_range.clone()))
            .collect();
    }

    #[test]
    fn zero_piece_length_is_an_error() {
        assert_eq!(
            TorrentLayout::contiguous(0, regular(&[1])),
            Err(LayoutError::ZeroPieceLength)
        );
        assert_eq!(
            TorrentLayout::piece_aligned(0, regular(&[1])),
            Err(LayoutError::ZeroPieceLength)
        );
    }

    #[test]
    fn contiguous_concatenates_files() {
        let layout = TorrentLayout::contiguous(10, regular(&[5, 7, 10, 0, 4])).unwrap();
        assert_eq!(layout.kind(), LayoutKind::Contiguous);
        assert_eq!(layout.total_length(), 26);
        assert_eq!(layout.total_pieces(), 3);
        assert!(layout.gaps().is_empty());
        assert_eq!(
            slots(&layout),
            vec![
                (0, 5, 0..1),
                (5, 7, 0..2),
                (12, 10, 1..3),
                (22, 0, 2..2),
                (22, 4, 2..3),
            ]
        );
    }

    #[test]
    fn contiguous_counts_padding_files_and_symlinks_as_listed() {
        // Padding files are ordinary files in a contiguous layout.
        let layout = TorrentLayout::contiguous(
            10,
            vec![
                LayoutFile::regular(7),
                with_attrs(3, false, true),
                LayoutFile::regular(4),
                with_attrs(0, true, false),
            ],
        )
        .unwrap();
        assert_eq!(layout.total_length(), 14);
        assert_eq!(
            slots(&layout),
            vec![(0, 7, 0..1), (7, 3, 0..1), (10, 4, 1..2), (14, 0, 1..1)]
        );
    }

    #[test]
    fn piece_aligned_starts_files_on_piece_boundaries() {
        let layout = TorrentLayout::piece_aligned(10, regular(&[5, 12, 10, 3])).unwrap();
        assert_eq!(layout.kind(), LayoutKind::PieceAligned);
        assert_eq!(
            slots(&layout),
            vec![(0, 5, 0..1), (10, 12, 1..3), (30, 10, 3..4), (40, 3, 4..5),]
        );
        for slot in layout.files() {
            assert_eq!(slot.offset_in_torrent % 10, 0);
        }
    }

    #[test]
    fn piece_aligned_gap_ranges() {
        let layout = TorrentLayout::piece_aligned(10, regular(&[5, 12, 10, 3])).unwrap();
        // 5..10 after the first file, 22..30 after the second. The third is an exact
        // multiple of the piece length: no gap before the fourth.
        assert_eq!(layout.gaps(), &[5..10, 22..30]);
    }

    #[test]
    fn piece_aligned_total_length_does_not_pad_the_last_file() {
        let layout = TorrentLayout::piece_aligned(10, regular(&[5, 12])).unwrap();
        // The last file ends at 10 + 12 = 22; it is not padded to 30.
        assert_eq!(layout.total_length(), 22);
        assert_eq!(layout.total_pieces(), 3);
        assert_eq!(layout.gaps(), &[5..10]);
    }

    #[test]
    fn piece_aligned_exact_multiple_has_no_gap() {
        let layout = TorrentLayout::piece_aligned(10, regular(&[20, 10, 4])).unwrap();
        assert!(layout.gaps().is_empty());
        assert_eq!(
            slots(&layout),
            vec![(0, 20, 0..2), (20, 10, 2..3), (30, 4, 3..4)]
        );
        assert_eq!(layout.total_length(), 34);
        // Same as the contiguous layout when every file is a multiple of the piece length.
        let contiguous = TorrentLayout::contiguous(10, regular(&[20, 10, 4])).unwrap();
        assert_eq!(layout.files(), contiguous.files());
    }

    #[test]
    fn piece_aligned_single_file() {
        let layout = TorrentLayout::piece_aligned(16384, regular(&[40000])).unwrap();
        assert_eq!(slots(&layout), vec![(0, 40000, 0..3)]);
        assert_eq!(layout.total_length(), 40000);
        assert_eq!(layout.total_pieces(), 3);
        assert!(layout.gaps().is_empty());

        let small = TorrentLayout::piece_aligned(16384, regular(&[1])).unwrap();
        assert_eq!(slots(&small), vec![(0, 1, 0..1)]);
        assert_eq!(small.total_pieces(), 1);
    }

    #[test]
    fn piece_aligned_zero_length_files_and_symlinks_take_no_space() {
        let layout = TorrentLayout::piece_aligned(
            10,
            vec![
                LayoutFile::regular(0),
                LayoutFile::regular(5),
                LayoutFile::regular(0),
                with_attrs(0, true, false),
                // A symlink never owns piece data, whatever length it carries.
                with_attrs(7, true, false),
                LayoutFile::regular(5),
                LayoutFile::regular(0),
            ],
        )
        .unwrap();
        assert_eq!(
            slots(&layout),
            vec![
                (0, 0, 0..0),
                (0, 5, 0..1),
                (5, 0, 0..0),
                (5, 0, 0..0),
                (5, 0, 0..0),
                (10, 5, 1..2),
                (15, 0, 1..1),
            ]
        );
        assert_eq!(layout.total_length(), 15);
        assert_eq!(layout.gaps(), &[5..10]);
    }

    #[test]
    fn piece_aligned_padding_files_take_no_space() {
        // The padding file is the v1 view of the gap.
        let layout = TorrentLayout::piece_aligned(
            10,
            vec![
                LayoutFile::regular(7),
                with_attrs(3, false, true),
                LayoutFile::regular(4),
            ],
        )
        .unwrap();
        assert_eq!(layout.files()[0].piece_range, 0..1);
        assert_eq!(layout.files()[1].len, 0);
        assert_eq!(layout.files()[2].offset_in_torrent, 10);
        assert_eq!(layout.gaps(), &[7..10]);
    }

    #[test]
    fn only_empty_files() {
        let layout = TorrentLayout::piece_aligned(10, regular(&[0, 0])).unwrap();
        assert_eq!(layout.total_length(), 0);
        assert_eq!(layout.total_pieces(), 0);
        assert_eq!(slots(&layout), vec![(0, 0, 0..0), (0, 0, 0..0)]);
    }

    #[test]
    fn contiguous_matches_lengths() {
        // Cross-check with the computation `Lengths` does, over a grid of cases.
        for piece_length in [1u32, 3, 10, 16384] {
            for lens in [
                vec![1u64],
                vec![5, 7, 10, 0, 4],
                vec![16384, 16384, 1],
                vec![0, 3, 0, 20000],
            ] {
                let layout = TorrentLayout::contiguous(piece_length, regular(&lens)).unwrap();
                let total: u64 = lens.iter().sum();
                let lengths = librqbit_core::lengths::Lengths::new(total, piece_length).unwrap();
                assert_eq!(layout.total_length(), lengths.total_length());
                assert_eq!(layout.total_pieces(), lengths.total_pieces());
                let mut offset = 0;
                for (slot, len) in layout.files().iter().zip(lens.iter().copied()) {
                    assert_eq!(slot.offset_in_torrent, offset);
                    assert_eq!(
                        slot.piece_range,
                        lengths.iter_pieces_within_offset(offset, len)
                    );
                    offset += len;
                }
            }
        }
    }
}

/// `TorrentMetadata::new` builds `FileInfo` through the contiguous layout: it must give exactly
/// what the old `iter_file_details_ext` computation gave.
#[cfg(test)]
mod regression_tests {
    use bytes::Bytes;
    use clone_to_owned::CloneToOwned;
    use librqbit_core::torrent_metainfo::torrent_from_bytes;
    use librqbit_protocol_test_support::{
        content::deterministic_bytes,
        fixtures::{Bep47Entry, Bep47TorrentFixture, MultiFileTorrentFixture, TorrentFixture},
    };
    use tempfile::TempDir;

    use super::*;
    use crate::{
        CreateTorrentOptions, TorrentMetadata, create_torrent, spawn_utils::BlockingSpawner,
    };

    const TEST_TORRENTS: &[(&str, &[u8])] = &[
        (
            "ubuntu-21.04-desktop-amd64.iso.torrent",
            include_bytes!("../resources/ubuntu-21.04-desktop-amd64.iso.torrent"),
        ),
        (
            "ubuntu-21.04-live-server-amd64.iso.torrent",
            include_bytes!("../resources/ubuntu-21.04-live-server-amd64.iso.torrent"),
        ),
        (
            "private.torrent",
            include_bytes!("../../librqbit_core/src/resources/test/private.torrent"),
        ),
    ];

    /// Returns the number of files and how many of them are padding files.
    fn check_torrent(name: &str, torrent: &[u8]) -> (usize, usize) {
        let bytes = Bytes::copy_from_slice(torrent);
        let parsed = torrent_from_bytes(&bytes)
            .unwrap()
            .clone_to_owned(Some(&bytes));
        let info_bytes = parsed.info.raw_bytes.0.clone();
        let validated = parsed.info.data.validate().unwrap();
        let metadata = TorrentMetadata::new(Some(validated), None, bytes, info_bytes).unwrap();

        // The old computation, as `TorrentMetadata::new` did it before layouts.
        let old = metadata
            .v1
            .as_ref()
            .unwrap()
            .iter_file_details_ext()
            .collect::<Vec<_>>();
        assert_eq!(old.len(), metadata.file_infos.len(), "{name}");
        let mut padding = 0;
        for (old, new) in old.iter().zip(metadata.file_infos.iter()) {
            assert_eq!(new.offset_in_torrent, old.offset, "{name}: offset");
            assert_eq!(new.piece_range, old.pieces, "{name}: pieces");
            assert_eq!(new.len, old.details.len, "{name}: len");
            assert_eq!(
                new.relative_filename,
                old.details.filename.to_pathbuf(),
                "{name}: filename"
            );
            padding += usize::from(new.attrs.padding);
        }

        // And the layout agrees with `Lengths`.
        let lengths = metadata.lengths();
        let layout = TorrentLayout::contiguous(
            lengths.default_piece_length(),
            metadata
                .v1
                .as_ref()
                .unwrap()
                .iter_file_details()
                .map(|fd| LayoutFile::new(fd.len, fd.attrs())),
        )
        .unwrap();
        assert_eq!(layout.total_length(), lengths.total_length(), "{name}");
        assert_eq!(layout.total_pieces(), lengths.total_pieces(), "{name}");
        assert!(layout.gaps().is_empty());
        return (metadata.file_infos.len(), padding);
    }

    #[test]
    fn contiguous_matches_old_computation_for_the_test_resources() {
        for (name, torrent) in TEST_TORRENTS {
            let (files, padding) = check_torrent(name, torrent);
            assert!(files >= 1, "{name}");
            assert_eq!(padding, 0, "{name}");
        }
    }

    #[test]
    fn contiguous_matches_old_computation_for_fixtures() {
        let single = TorrentFixture::single_file("single.bin", 1, 40000, 16384).unwrap();
        check_torrent("single fixture", &single.metainfo);

        let multi = MultiFileTorrentFixture::new("multi", 2, &[1, 3, 2], 16384).unwrap();
        check_torrent("multi fixture", &multi.metainfo);
    }

    #[test]
    fn contiguous_matches_old_computation_with_bep47_padding_and_symlinks() {
        let path = |components: &[&str]| -> Vec<String> {
            return components.iter().map(|c| (*c).to_owned()).collect();
        };
        let fixture = Bep47TorrentFixture::new(
            "bep47-layout",
            vec![
                Bep47Entry::File {
                    path: path(&["dir", "data.bin"]),
                    content: deterministic_bytes(1, 20000),
                    executable: false,
                },
                Bep47Entry::Padding {
                    length: 45536,
                    with_path: false,
                },
                Bep47Entry::File {
                    path: path(&["bin", "run.sh"]),
                    content: deterministic_bytes(2, 30000),
                    executable: true,
                },
                Bep47Entry::Padding {
                    length: 35536,
                    with_path: true,
                },
                Bep47Entry::Symlink {
                    path: path(&["links", "data-link"]),
                    target: path(&["dir", "data.bin"]),
                    with_length: false,
                },
                Bep47Entry::File {
                    path: path(&["docs", "tail.txt"]),
                    content: deterministic_bytes(3, 5000),
                    executable: false,
                },
                Bep47Entry::Padding {
                    length: 126072,
                    with_path: false,
                },
                Bep47Entry::File {
                    path: path(&["last.bin"]),
                    content: deterministic_bytes(4, 10),
                    executable: false,
                },
            ],
            65536,
        )
        .unwrap();
        let (files, padding) = check_torrent("bep47 fixture", &fixture.metainfo);
        assert_eq!(files, 8);
        assert_eq!(padding, 3);
    }

    #[tokio::test]
    async fn contiguous_matches_old_computation_for_a_created_padded_torrent() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("a.bin"), deterministic_bytes(1, 2500)).unwrap();
        std::fs::write(dir.path().join("sub/b.bin"), deterministic_bytes(2, 2048)).unwrap();
        std::fs::write(dir.path().join("empty"), []).unwrap();
        std::fs::write(dir.path().join("c.bin"), deterministic_bytes(3, 100)).unwrap();
        std::fs::write(dir.path().join("last.bin"), deterministic_bytes(4, 777)).unwrap();
        let created = create_torrent(
            dir.path(),
            CreateTorrentOptions {
                name: Some("padded"),
                piece_length: Some(1024),
                pad_files: true,
                ..Default::default()
            },
            &BlockingSpawner::new(1),
        )
        .await
        .unwrap();
        let (files, padding) = check_torrent("created padded", &created.as_bytes().unwrap());
        assert!(
            padding >= 1,
            "expected padding files, got {padding} of {files}"
        );
    }

    #[test]
    fn padded_contiguous_layout_equals_piece_aligned_without_the_padding() {
        // A hybrid torrent materializes the gaps of the aligned v2 layout as padding files, so
        // the two layouts have to agree on where the real files are.
        let piece_length = 1024u32;
        let real = [2500u64, 2048, 100, 777];
        let mut padded = Vec::new();
        for (idx, len) in real.iter().copied().enumerate() {
            padded.push(LayoutFile::regular(len));
            let tail = len % piece_length as u64;
            if tail != 0 && idx + 1 < real.len() {
                padded.push(LayoutFile::new(
                    piece_length as u64 - tail,
                    librqbit_core::torrent_metainfo::FileDetailsAttrs {
                        padding: true,
                        ..Default::default()
                    },
                ));
            }
        }
        let contiguous = TorrentLayout::contiguous(piece_length, padded.iter().copied()).unwrap();
        let aligned = TorrentLayout::piece_aligned(piece_length, padded.iter().copied()).unwrap();

        assert_eq!(contiguous.total_length(), aligned.total_length());
        assert_eq!(contiguous.total_pieces(), aligned.total_pieces());
        for (c, a) in contiguous.files().iter().zip(aligned.files()) {
            if a.len == 0 {
                continue;
            }
            assert_eq!(c.offset_in_torrent, a.offset_in_torrent);
            assert_eq!(c.piece_range, a.piece_range);
        }
        // The gaps of the aligned layout are exactly the padding files of the contiguous one.
        let mut offset = 0;
        let mut padding_ranges = Vec::new();
        for (file, slot) in padded.iter().zip(contiguous.files()) {
            if file.attrs.padding {
                padding_ranges.push(offset..offset + slot.len);
            }
            offset += slot.len;
        }
        assert_eq!(aligned.gaps(), &padding_ranges[..]);
    }
}
