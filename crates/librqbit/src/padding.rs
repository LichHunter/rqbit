//! BEP 47 padding byte ranges.
//!
//! Clients aware of BEP 47 "should avoid requesting byte-ranges covering" padding files. A chunk
//! that lies entirely inside padding carries only zeros we already know, so it is never
//! requested from peers and is treated as received. (Serving such ranges to peers keeps
//! working, it reads zeros.)

#![allow(clippy::needless_return)]

use std::ops::Range;

use librqbit_core::lengths::{ChunkInfo, Lengths};

use crate::file_info::FileInfo;

/// Sorted, merged, non-empty absolute byte ranges (in the torrent's flat byte space) that are
/// padding.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PaddingRanges {
    ranges: Vec<Range<u64>>,
}

impl PaddingRanges {
    pub fn from_file_infos(file_infos: &[FileInfo]) -> Self {
        let mut ranges: Vec<Range<u64>> = Vec::new();
        for fi in file_infos
            .iter()
            .filter(|fi| fi.attrs.padding && fi.len > 0)
        {
            let range = fi.offset_in_torrent..fi.offset_in_torrent + fi.len;
            match ranges.last_mut() {
                Some(last) if last.end >= range.start => last.end = last.end.max(range.end),
                _ => ranges.push(range),
            }
        }
        return Self { ranges };
    }

    pub fn is_empty(&self) -> bool {
        return self.ranges.is_empty();
    }

    pub fn ranges(&self) -> &[Range<u64>] {
        return &self.ranges;
    }

    /// True if all of `start..start+len` is padding.
    pub fn covers(&self, start: u64, len: u64) -> bool {
        if len == 0 {
            return false;
        }
        // The last range starting at or before `start`.
        let idx = self.ranges.partition_point(|r| r.start <= start);
        let Some(range) = idx.checked_sub(1).and_then(|i| self.ranges.get(i)) else {
            return false;
        };
        return start + len <= range.end;
    }

    /// True if the chunk contains nothing but padding.
    pub fn is_padding_chunk(&self, lengths: &Lengths, chunk: &ChunkInfo) -> bool {
        if self.ranges.is_empty() {
            return false;
        }
        return self.covers(lengths.chunk_absolute_offset(chunk), chunk.size as u64);
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use librqbit_core::{constants::CHUNK_SIZE, lengths::Lengths};

    use super::PaddingRanges;
    use crate::file_info::FileInfo;

    fn fi(offset: u64, len: u64, padding: bool) -> FileInfo {
        FileInfo {
            relative_filename: PathBuf::from("f"),
            offset_in_torrent: offset,
            piece_range: 0..0,
            attrs: librqbit_core::torrent_metainfo::FileDetailsAttrs {
                padding,
                ..Default::default()
            },
            len,
            symlink_target: None,
            sha1_hint: None,
        }
    }

    #[test]
    fn test_ranges_merge_and_skip_non_padding() {
        let infos = [
            fi(0, 10, false),
            fi(10, 5, true),
            fi(15, 5, true),
            fi(20, 0, true),
            fi(20, 10, false),
            fi(30, 4, true),
        ];
        let p = PaddingRanges::from_file_infos(&infos);
        assert_eq!(p.ranges(), &[10..20, 30..34]);
        assert!(PaddingRanges::from_file_infos(&[fi(0, 5, false)]).is_empty());
    }

    #[test]
    fn test_covers() {
        let p = PaddingRanges::from_file_infos(&[fi(10, 10, true), fi(40, 10, true)]);
        assert!(p.covers(10, 10));
        assert!(p.covers(12, 3));
        assert!(!p.covers(9, 2));
        assert!(!p.covers(15, 6));
        assert!(!p.covers(20, 1));
        assert!(p.covers(40, 10));
        assert!(!p.covers(45, 6));
        assert!(!p.covers(0, 5));
        assert!(!p.covers(12, 0));
    }

    #[test]
    fn test_is_padding_chunk() {
        // 4 chunks per piece, 3 pieces. Padding covers bytes [CHUNK*1 + 100, CHUNK*7).
        let piece_length = 4 * CHUNK_SIZE;
        let lengths = Lengths::new(12 * CHUNK_SIZE as u64, piece_length).unwrap();
        let start = CHUNK_SIZE as u64 + 100;
        let end = 7 * CHUNK_SIZE as u64;
        let p = PaddingRanges::from_file_infos(&[fi(start, end - start, true)]);
        let mut padding_chunks = Vec::new();
        for piece in lengths.iter_piece_infos() {
            for chunk in lengths.iter_chunk_infos(piece.piece_index) {
                if p.is_padding_chunk(&lengths, &chunk) {
                    padding_chunks.push(chunk.absolute_index);
                }
            }
        }
        // Chunk 1 only partly overlaps (starts 100 bytes in), chunks 2..7 are padding.
        assert_eq!(padding_chunks, vec![2, 3, 4, 5, 6]);
    }
}
