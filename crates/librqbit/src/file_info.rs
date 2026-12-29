use std::path::PathBuf;

use librqbit_core::{Id20, torrent_metainfo::FileDetailsAttrs};

#[derive(Debug, Clone)]
pub struct FileInfo {
    pub relative_filename: PathBuf,
    pub offset_in_torrent: u64,
    pub piece_range: std::ops::Range<u32>,
    pub attrs: FileDetailsAttrs,
    pub len: u64,
    /// BEP 47 symlink target, relative to the torrent root. Set only for symlink entries.
    pub symlink_target: Option<PathBuf>,
    /// BEP 47 `sha1` hint (for deduplication, BEP 38). Never used for integrity checks.
    pub sha1_hint: Option<Id20>,
}

// Iterate file pieces in the following order: first, last, everything else from start to end.
fn iter_piece_priorities(range: std::ops::Range<usize>) -> impl Iterator<Item = usize> {
    // First and last of each file first, then the rest of pieces in that file.
    let r = range;
    use std::iter::once;

    let first = once(r.start);
    let last = once(r.start + r.len().overflowing_sub(1).0); // it's ok if it repeats, doesn't matter
    let mid = r.clone().skip(1).take(r.len().overflowing_sub(2).0);

    // The take(r.len()) is to not yield start/end pieces in case of 0 and 1 lengths.
    first.chain(last).chain(mid).take(r.len())
}

impl FileInfo {
    /// True for entries that own no bytes on disk and no storage handle: padding files and
    /// symlinks. They are never opened, created, read or written as regular files.
    pub fn is_virtual(&self) -> bool {
        self.attrs.padding || self.attrs.symlink
    }

    /// The components of `relative_filename`.
    #[allow(clippy::needless_return)]
    pub fn path_components(&self) -> Vec<String> {
        return self
            .relative_filename
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
    }

    pub fn piece_range_usize(&self) -> std::ops::Range<usize> {
        self.piece_range.start as usize..self.piece_range.end as usize
    }

    pub fn iter_piece_priorities(&self) -> impl Iterator<Item = usize> {
        iter_piece_priorities(self.piece_range_usize())
    }
}

#[cfg(test)]
mod tests {
    use super::iter_piece_priorities;

    #[test]
    fn test_iter_piece_priorities() {
        let it = |r: std::ops::Range<usize>| -> Vec<usize> { iter_piece_priorities(r).collect() };
        assert_eq!(it(0..0), Vec::<usize>::new());

        assert_eq!(it(0..1), vec![0]);
        assert_eq!(it(0..2), vec![0, 1]);
        assert_eq!(it(0..3), vec![0, 2, 1]);
        assert_eq!(it(0..4), vec![0, 3, 1, 2]);
    }
}
