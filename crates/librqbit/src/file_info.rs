use std::path::{Path, PathBuf};

use librqbit_core::{
    Id20,
    path_safety::{PathEscape, check_relative_path, escapes_root},
    torrent_metainfo::FileDetailsAttrs,
};

/// A name from a torrent that can't be put below the output folder.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum UnsafeFileName {
    #[error("file {index} ({path:?}) is not a path below the output folder: {reason}")]
    Path {
        index: usize,
        path: PathBuf,
        reason: PathEscape,
    },
    #[error(
        "symlink {index} ({path:?}) has a target ({target:?}) that is not below the root: {reason}"
    )]
    SymlinkTarget {
        index: usize,
        path: PathBuf,
        target: PathBuf,
        reason: PathEscape,
    },
}

/// Check every name of a torrent's files, and of the symlinks' targets, under the rules of the
/// platform: all of them are plain relative names that stay below the output folder.
///
/// `TorrentMetadata` runs this once for every torrent, with the platform it runs on. The names
/// are made safe when the torrent is validated (see `librqbit_core::path_safety`), so for
/// them this finds nothing: it is the gate that makes sure of that for all code that reads
/// `FileInfo::relative_filename` (the storage, the deletion, the symlinks, the UPnP server).
pub fn check_file_names(infos: &[FileInfo], windows: bool) -> Result<(), UnsafeFileName> {
    for (index, info) in infos.iter().enumerate() {
        check_relative_path(&info.relative_filename, windows).map_err(|reason| {
            UnsafeFileName::Path {
                index,
                path: info.relative_filename.clone(),
                reason,
            }
        })?;
        if let Some(target) = info.symlink_target.as_deref() {
            check_relative_path(target, windows).map_err(|reason| {
                UnsafeFileName::SymlinkTarget {
                    index,
                    path: info.relative_filename.clone(),
                    target: target.to_owned(),
                    reason,
                }
            })?;
        }
    }
    Ok(())
}

/// `root.join(relative)`, if `relative` is a non-empty path of plain names. Whatever the
/// platform's `join` would make of anything else (an absolute path or a drive replaces the
/// root, `..` leaves it) is refused.
pub(crate) fn join_below_root(root: &Path, relative: &Path) -> Result<PathBuf, PathEscape> {
    match escapes_root(root, relative, cfg!(windows)) {
        Some(escape) => Err(escape),
        None => Ok(root.join(relative)),
    }
}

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
    use super::*;
    use librqbit_core::path_safety::PathProblem;

    fn info(path: &str, target: Option<&str>) -> FileInfo {
        FileInfo {
            relative_filename: PathBuf::from(path),
            offset_in_torrent: 0,
            piece_range: 0..0,
            attrs: FileDetailsAttrs {
                symlink: target.is_some(),
                ..Default::default()
            },
            len: 0,
            symlink_target: target.map(PathBuf::from),
            sha1_hint: None,
        }
    }

    fn path_error(files: &[FileInfo], windows: bool) -> Option<(usize, PathEscape)> {
        match check_file_names(files, windows) {
            Err(UnsafeFileName::Path { index, reason, .. }) => Some((index, reason)),
            Err(other) => panic!("not a path error: {other}"),
            Ok(()) => None,
        }
    }

    #[test]
    fn names_are_checked_for_the_platform() {
        let names = ["a", "d/f.txt", ".pad/100", "a:b", "CON", "x.", "C:foo"];
        let files: Vec<_> = names.iter().map(|n| info(n, None)).collect();
        // Fine on Linux, all of them.
        assert_eq!(check_file_names(&files, false), Ok(()));
        // On Windows, the first three are fine and the first of the others is the one found.
        assert_eq!(
            path_error(&files, true),
            Some((
                3,
                PathEscape::Component {
                    index: 0,
                    component: "a:b".to_owned(),
                    problem: PathProblem::DrivePrefix
                }
            ))
        );
        assert_eq!(check_file_names(&files[..3], true), Ok(()));
        // What the torrent validation makes of those names is fine there.
        let made: Vec<_> = ["a_b", "_CON", "x_", "C_foo"]
            .iter()
            .map(|n| info(n, None))
            .collect();
        assert_eq!(check_file_names(&made, true), Ok(()));
    }

    #[test]
    fn a_name_that_is_not_plain_is_found_on_both_platforms() {
        for windows in [false, true] {
            for bad in [
                "",
                "/etc/passwd",
                "../x",
                "a/../../x",
                "a/..",
                ".",
                "./a",
                "a//b",
                "a/",
                "a\0b",
            ] {
                let files = [info("ok", None), info(bad, None)];
                let (index, _) = path_error(&files, windows)
                    .unwrap_or_else(|| panic!("{bad:?} windows={windows}"));
                assert_eq!(index, 1, "{bad:?}");
            }
        }
        for bad in ["C:\\x", "\\\\?\\C:\\x", "\\x", "a\\..\\b", "C:"] {
            assert!(path_error(&[info(bad, None)], true).is_some(), "{bad:?}");
        }
    }

    #[test]
    fn a_symlink_target_is_checked_like_a_name() {
        let ok = [info("l", Some("a/b")), info("l2", Some("a:b"))];
        assert_eq!(check_file_names(&ok, false), Ok(()));
        for windows in [false, true] {
            for target in ["/etc", "../x", "a/../..", "", ".", "a//b"] {
                let files = [info("ok", None), info("l", Some(target))];
                match check_file_names(&files, windows) {
                    Err(UnsafeFileName::SymlinkTarget { index: 1, .. }) => {}
                    other => panic!("{target:?} windows={windows}: {other:?}"),
                }
            }
        }
        assert!(matches!(
            check_file_names(&ok, true),
            Err(UnsafeFileName::SymlinkTarget { index: 1, .. })
        ));
    }

    #[test]
    fn joining_below_the_root() {
        let root = Path::new("/srv/out");
        assert_eq!(
            join_below_root(root, Path::new("a/b")),
            Ok(PathBuf::from("/srv/out/a/b"))
        );
        for bad in ["", "/etc", "../x", "a/../../x"] {
            assert!(join_below_root(root, Path::new(bad)).is_err(), "{bad:?}");
        }
    }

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
