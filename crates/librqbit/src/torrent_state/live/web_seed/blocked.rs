//! The files that a web seed can't give, and the check whether it can give a piece.
//!
//! The check runs for every piece that is a candidate when a piece is reserved, with the
//! torrent's lock held, so it must not allocate or build URLs: what can't be given is worked out
//! once (files with no usable URL) or when it happens (files the server turned out not to have),
//! and the check is a walk over the files that the piece touches.

use std::{collections::BTreeSet, ops::Range};

use crate::file_info::FileInfo;

/// Entries of the file list that the server can't give.
#[derive(Debug, Default)]
pub(super) struct BlockedFiles {
    files: BTreeSet<usize>,
}

impl BlockedFiles {
    /// Blocks the files for which `has_url` says no. Files that hold no bytes of their own
    /// (empty, padding) are never asked of the server and so are never blocked.
    pub(super) fn new(file_infos: &[FileInfo], has_url: impl Fn(usize) -> bool) -> Self {
        let files = file_infos
            .iter()
            .enumerate()
            .filter(|(index, file)| file.len > 0 && !file.attrs.padding && !has_url(*index))
            .map(|(index, _)| index)
            .collect();
        Self { files }
    }

    pub(super) fn block(&mut self, file: usize) {
        self.files.insert(file);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Whether the server can give none of the files that hold bytes: there is at least one, and
    /// each of them is blocked.
    pub(super) fn all_blocked(&self, file_infos: &[FileInfo]) -> bool {
        let mut with_bytes = file_infos
            .iter()
            .enumerate()
            .filter(|(_, file)| file.len > 0 && !file.attrs.padding)
            .peekable();
        with_bytes.peek().is_some() && with_bytes.all(|(index, _)| self.files.contains(&index))
    }

    /// Whether `range` of the torrent's bytes is inside the file list, and none of the files it
    /// has bytes of is blocked.
    pub(super) fn can_serve(&self, file_infos: &[FileInfo], range: Range<u64>) -> bool {
        if range.start >= range.end {
            return false;
        }
        let Some(total) = file_infos
            .last()
            .map(|file| file.offset_in_torrent + file.len)
        else {
            return false;
        };
        if range.end > total {
            return false;
        }
        if self.is_empty() {
            return true;
        }
        // The first file that ends after the range starts, then every file up to the end of the
        // range.
        let first =
            file_infos.partition_point(|file| file.offset_in_torrent + file.len <= range.start);
        for (index, file) in file_infos.iter().enumerate().skip(first) {
            if file.offset_in_torrent >= range.end {
                break;
            }
            if file.len > 0 && !file.attrs.padding && self.files.contains(&index) {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::needless_return)]

    use librqbit_core::torrent_metainfo::FileDetailsAttrs;

    use super::*;
    use crate::web_seed::{Segment, segments};

    fn file(offset: u64, len: u64, padding: bool) -> FileInfo {
        return FileInfo {
            relative_filename: format!("f{offset}").into(),
            offset_in_torrent: offset,
            piece_range: 0..0,
            attrs: FileDetailsAttrs {
                padding,
                ..Default::default()
            },
            len,
            symlink_target: None,
            sha1_hint: None,
        };
    }

    /// Files in order, contiguous: `(len, padding)`.
    fn layout(files: &[(u64, bool)]) -> Vec<FileInfo> {
        let mut offset = 0;
        return files
            .iter()
            .map(|(len, padding)| {
                let info = file(offset, *len, *padding);
                offset += len;
                info
            })
            .collect();
    }

    /// What the check replaced: the segments of the range, and whether the server can give each
    /// of them.
    fn by_segments(blocked: &BlockedFiles, file_infos: &[FileInfo], range: Range<u64>) -> bool {
        let Some(found) = segments(file_infos, range) else {
            return false;
        };
        return found.iter().all(|segment| match segment {
            Segment::Zeros { .. } => true,
            Segment::File { file_index, .. } => !blocked.files.contains(file_index),
        });
    }

    #[test]
    fn without_blocked_files_any_range_inside_the_torrent_can_be_served() {
        let files = layout(&[(10, false), (5, true), (0, false), (20, false)]);
        let blocked = BlockedFiles::default();
        assert!(blocked.can_serve(&files, 0..35));
        assert!(blocked.can_serve(&files, 34..35));
        // Empty, and past the end: nothing to serve, as for `segments`.
        assert!(!blocked.can_serve(&files, 5..5));
        // Reversed: built by hand, as a range that came out of a subtraction might be.
        let (start, end) = (10, 5);
        assert!(!blocked.can_serve(&files, start..end));
        assert!(!blocked.can_serve(&files, 0..36));
        assert!(!blocked.can_serve(&[], 0..1));
    }

    #[test]
    fn a_blocked_file_blocks_the_ranges_that_touch_it_and_no_others() {
        let files = layout(&[(10, false), (10, false), (10, false)]);
        let mut blocked = BlockedFiles::default();
        blocked.block(1);
        assert!(blocked.can_serve(&files, 0..10));
        assert!(!blocked.can_serve(&files, 9..11));
        assert!(!blocked.can_serve(&files, 10..11));
        assert!(!blocked.can_serve(&files, 19..20));
        assert!(!blocked.can_serve(&files, 5..25));
        assert!(blocked.can_serve(&files, 20..30));
    }

    #[test]
    fn padding_and_empty_files_are_never_in_the_way() {
        let files = layout(&[(10, false), (6, true), (0, false), (4, false)]);
        // Even if told to block them: they hold nothing that is asked of the server.
        let mut blocked = BlockedFiles::new(&files, |index| index != 0 && index != 3);
        blocked.block(1);
        blocked.block(2);
        assert!(!blocked.can_serve(&files, 0..10));
        assert!(blocked.can_serve(&files, 10..16));
        assert!(!blocked.can_serve(&files, 15..17));
        let mut only_padding = BlockedFiles::default();
        only_padding.block(1);
        only_padding.block(2);
        assert!(only_padding.can_serve(&files, 0..20));
    }

    #[test]
    fn files_without_a_url_are_blocked_from_the_start_unless_they_hold_no_bytes() {
        let files = layout(&[(10, false), (6, true), (0, false), (4, false)]);
        let blocked = BlockedFiles::new(&files, |_| false);
        assert_eq!(blocked.files.iter().copied().collect::<Vec<_>>(), [0, 3]);
        let blocked = BlockedFiles::new(&files, |_| true);
        assert!(blocked.is_empty());
    }

    #[test]
    fn all_are_blocked_when_each_file_with_bytes_is_and_there_is_one() {
        let files = layout(&[(10, false), (6, true), (0, false), (4, false)]);
        let mut blocked = BlockedFiles::default();
        assert!(!blocked.all_blocked(&files));
        blocked.block(0);
        assert!(!blocked.all_blocked(&files));
        // Padding and empty files do not count, either way.
        blocked.block(3);
        assert!(blocked.all_blocked(&files));
        // Nothing to ask for at all is not "all are blocked": there is nothing to be missing.
        assert!(!BlockedFiles::default().all_blocked(&layout(&[(6, true), (0, false)])));
        assert!(!BlockedFiles::default().all_blocked(&[]));
    }

    /// Every range of a layout with all kinds of files agrees with the check that it replaced,
    /// whichever files are blocked.
    #[test]
    fn it_agrees_with_the_segments_of_every_range_whatever_is_blocked() {
        let files = layout(&[
            (3, false),
            (0, false),
            (4, true),
            (2, false),
            (0, true),
            (5, false),
            (1, false),
        ]);
        let total = 15u64;
        for mask in 0u32..(1 << files.len()) {
            let mut blocked = BlockedFiles::default();
            for index in 0..files.len() {
                if mask & (1 << index) != 0 {
                    blocked.block(index);
                }
            }
            for start in 0..=total + 1 {
                for end in 0..=total + 2 {
                    assert_eq!(
                        blocked.can_serve(&files, start..end),
                        by_segments(&blocked, &files, start..end),
                        "mask {mask:b}, range {start}..{end}"
                    );
                }
            }
        }
    }
}
