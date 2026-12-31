//! BEP 47 policy for the filesystem storage: symlinks, the executable bit and the hidden flag.
//!
//! Padding files and symlinks are "virtual" entries: they own no bytes of the piece space on
//! disk, so the storage hands out a dummy opened file for them and never opens, creates, reads
//! or writes a regular file at their path.
//!
//! Policy summary:
//! - Symlinks (Unix only) are created after all regular files have been opened, with a relative
//!   target. Anything unsafe is refused with a warning and skipped; it never fails the torrent.
//!   An existing regular file or directory at the link path is never touched.
//! - Executable (`x`, Unix only): execute bits are added wherever read bits are set.
//! - Hidden (`h`): a deliberate no-op. On Unix hidden is name-based (leading dot), and on
//!   Windows the attribute is not set by this storage (untested), so it is only surfaced through
//!   `FileDetailsAttrs`.

#![allow(clippy::needless_return)]

use std::{
    collections::{HashMap, HashSet},
    path::{Component, Path, PathBuf},
};

use anyhow::Context;
use librqbit_core::path_safety::{PathEscape, check_relative_path};
use tracing::{debug, warn};

use crate::file_info::{FileInfo, join_below_root};

/// Why a symlink entry is not created. Always a warn-and-skip, never a torrent error.
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub(crate) enum SymlinkRefusal {
    #[error("symlink entry has no target")]
    NoTarget,
    #[error("symlink target {0:?} is not a plain path under the torrent root")]
    TargetOutsideRoot(PathBuf),
    #[error("the link path is a parent directory of another file in the torrent ({0:?})")]
    ParentOfFile(PathBuf),
    #[error("symlink target {0:?} points back at the link itself, directly or via other links")]
    Loop(PathBuf),
    #[error("something that is not a symlink already exists at the link path")]
    ExistingNotSymlink,
    #[error("a symlink with a different target already exists ({0:?})")]
    ExistingDifferentTarget(PathBuf),
    #[error("the link path is not a plain path below the output folder: {0}")]
    UnsafeLinkPath(PathEscape),
    #[error("the link content {0:?} does not stay below the output folder")]
    ContentLeavesRoot(PathBuf),
}

/// Add execute permission wherever read permission is set (`rw-r--r--` becomes `rwxr-xr-x`).
/// Idempotent.
pub(crate) const fn executable_mode(mode: u32) -> u32 {
    return mode | ((mode & 0o444) >> 2);
}

/// Make an opened regular file executable (BEP 47 `x`). Unix only; best-effort.
#[cfg(unix)]
pub(crate) fn apply_executable(file: &std::fs::File, path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let mode = match file.metadata() {
        Ok(m) => m.permissions().mode(),
        Err(e) => {
            warn!(
                ?path,
                "cannot read permissions to set the executable bit: {e:#}"
            );
            return;
        }
    };
    let new_mode = executable_mode(mode);
    if new_mode == mode {
        return;
    }
    if let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(new_mode)) {
        warn!(?path, "cannot set the executable bit: {e:#}");
    }
}

#[cfg(not(unix))]
pub(crate) fn apply_executable(_file: &std::fs::File, _path: &Path) {
    // The executable attribute has no equivalent here.
}

/// A target is acceptable only if it is a non-empty chain of plain components (no `..`, `.`,
/// root or prefix). Validation of the torrent already guarantees most of this; this is the
/// defensive double check.
fn is_plain_relative(path: &Path) -> bool {
    return check_relative_path(path, cfg!(windows)).is_ok()
        && path.components().all(|c| matches!(c, Component::Normal(_)));
}

/// Where a link at `link` (relative to the root) with this `content` points, relative to the
/// root, reading `..` lexically. `None` if it leaves the root (more `..` than there are
/// directories above the link) or the content is not a relative path of names and `..`.
///
/// Only the torrent's own links are followed, by the caller: this does not look at the
/// filesystem.
pub(crate) fn resolve_content(link: &Path, content: &Path) -> Option<PathBuf> {
    let mut resolved: Vec<&std::ffi::OsStr> = link
        .parent()?
        .components()
        .map(|c| match c {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect::<Option<_>>()?;
    for c in content.components() {
        match c {
            Component::Normal(name) => resolved.push(name),
            Component::ParentDir => {
                resolved.pop()?;
            }
            _ => return None,
        }
    }
    if resolved.is_empty() {
        return None;
    }
    return Some(resolved.into_iter().collect());
}

/// Compute the symlink content that, placed at `link` (relative to the torrent root), points at
/// `target` (also relative to the torrent root). Both must be plain relative paths.
///
/// The result is relative to the link's parent directory, so the tree stays valid if moved.
pub(crate) fn relative_target(link: &Path, target_path: &Path) -> Option<PathBuf> {
    if !is_plain_relative(link) || !is_plain_relative(target_path) {
        return None;
    }
    let link_parent: Vec<_> = link.parent()?.components().collect();
    let target: Vec<_> = target_path.components().collect();

    // Never consume the last component of the target as "common": it is the thing pointed at.
    let max_common = link_parent.len().min(target.len() - 1);
    let common = link_parent
        .iter()
        .zip(target.iter())
        .take(max_common)
        .take_while(|(a, b)| a == b)
        .count();

    let mut result = PathBuf::new();
    for _ in common..link_parent.len() {
        result.push("..");
    }
    for c in &target[common..] {
        result.push(c);
    }
    // The content, read from the link's directory, is the target and nothing else.
    if resolve_content(link, &result).as_deref() != Some(target_path) {
        return None;
    }
    return Some(result);
}

/// Decide, purely from the torrent's file list, which symlink entries may be created.
///
/// Returns `(file_id, relative content)` or the reason for refusing, for every symlink entry.
pub(crate) fn plan_symlinks(
    file_infos: &[FileInfo],
) -> Vec<(usize, Result<PathBuf, SymlinkRefusal>)> {
    let links: HashMap<&Path, usize> = file_infos
        .iter()
        .enumerate()
        .filter(|(_, fi)| fi.attrs.symlink)
        .map(|(id, fi)| (fi.relative_filename.as_path(), id))
        .collect();

    // Everything that gets written as a regular file, or created as a link.
    let others: Vec<&Path> = file_infos
        .iter()
        .filter(|fi| !fi.attrs.padding)
        .map(|fi| fi.relative_filename.as_path())
        .collect();

    let mut out = Vec::new();
    for (id, fi) in file_infos.iter().enumerate() {
        if !fi.attrs.symlink {
            continue;
        }
        out.push((id, plan_one(fi, file_infos, &links, &others)));
    }
    return out;
}

fn plan_one(
    fi: &FileInfo,
    file_infos: &[FileInfo],
    links: &HashMap<&Path, usize>,
    others: &[&Path],
) -> Result<PathBuf, SymlinkRefusal> {
    let link = fi.relative_filename.as_path();
    let target = fi
        .symlink_target
        .as_deref()
        .ok_or(SymlinkRefusal::NoTarget)?;

    // A link that is a directory of another entry would redirect that entry's writes.
    if let Some(child) = others.iter().find(|p| **p != link && p.starts_with(link)) {
        return Err(SymlinkRefusal::ParentOfFile((*child).to_owned()));
    }

    // Follow the chain link -> link -> ... and refuse if it ever comes back around
    // (this also covers a link pointing at itself).
    let mut visited = HashSet::new();
    visited.insert(link);
    let mut current = target;
    loop {
        if !visited.insert(current) {
            return Err(SymlinkRefusal::Loop(target.to_owned()));
        }
        match links
            .get(current)
            .and_then(|next_id| file_infos[*next_id].symlink_target.as_deref())
        {
            Some(next) => current = next,
            None => break,
        }
    }

    // `relative_target` refuses a link or a target that is not a plain relative path of names,
    // and content that would not read back as the target.
    return relative_target(link, target)
        .ok_or_else(|| SymlinkRefusal::TargetOutsideRoot(target.to_owned()));
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SymlinkOutcome {
    Created,
    /// A symlink with the same target was already there.
    Kept,
}

/// Create one symlink at `output_folder/link` with the given (relative) content, never
/// replacing anything that is already there.
#[cfg(unix)]
pub(crate) fn create_symlink(
    output_folder: &Path,
    link: &Path,
    content: &Path,
) -> anyhow::Result<Result<SymlinkOutcome, SymlinkRefusal>> {
    // Whatever the plan said: the link is below the output folder, and what it points at is too.
    let full = match join_below_root(output_folder, link) {
        Ok(full) => full,
        Err(escape) => return Ok(Err(SymlinkRefusal::UnsafeLinkPath(escape))),
    };
    if resolve_content(link, content).is_none() {
        return Ok(Err(SymlinkRefusal::ContentLeavesRoot(content.to_owned())));
    }
    match std::fs::symlink_metadata(&full) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let existing = std::fs::read_link(&full)
                .with_context(|| format!("error reading existing symlink {full:?}"))?;
            return Ok(if existing == content {
                Ok(SymlinkOutcome::Kept)
            } else {
                Err(SymlinkRefusal::ExistingDifferentTarget(existing))
            });
        }
        Ok(_) => return Ok(Err(SymlinkRefusal::ExistingNotSymlink)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("error inspecting {full:?}")),
    }
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("error creating directory {parent:?}"))?;
    }
    match std::os::unix::fs::symlink(content, &full) {
        Ok(()) => return Ok(Ok(SymlinkOutcome::Created)),
        // Lost a race with someone creating the same path: do not touch what is there.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Ok(Err(SymlinkRefusal::ExistingNotSymlink));
        }
        Err(e) => return Err(e).with_context(|| format!("error creating symlink {full:?}")),
    }
}

/// Create all symlinks of the torrent. Must run after every regular file has been opened.
/// Refusals and I/O errors are logged and skipped.
#[cfg(unix)]
pub(crate) fn create_symlinks(output_folder: &Path, file_infos: &[FileInfo]) {
    for (id, plan) in plan_symlinks(file_infos) {
        let link = file_infos[id].relative_filename.as_path();
        let content = match plan {
            Ok(content) => content,
            Err(refusal) => {
                warn!(?link, "not creating BEP 47 symlink: {refusal}");
                continue;
            }
        };
        match create_symlink(output_folder, link, &content) {
            Ok(Ok(outcome)) => debug!(?link, ?content, ?outcome, "BEP 47 symlink ready"),
            Ok(Err(refusal)) => warn!(?link, "not creating BEP 47 symlink: {refusal}"),
            Err(e) => warn!(?link, "error creating BEP 47 symlink, skipping: {e:#}"),
        }
    }
}

#[cfg(not(unix))]
pub(crate) fn create_symlinks(_output_folder: &Path, file_infos: &[FileInfo]) {
    if file_infos.iter().any(|fi| fi.attrs.symlink) {
        debug!("BEP 47 symlinks are only created on Unix, skipping");
    }
}

/// Remove the symlink at `output_folder/link`, but only if it is a symlink: the link itself is
/// removed, its target is never followed, and a regular file or directory that we preserved at
/// that path is left alone.
pub(crate) fn remove_symlink(output_folder: &Path, link: &Path) -> anyhow::Result<()> {
    let full = join_below_root(output_folder, link)
        .with_context(|| format!("refusing {link:?}: not a path below the output folder"))?;
    match std::fs::symlink_metadata(&full) {
        Ok(meta) if meta.file_type().is_symlink() => Ok(std::fs::remove_file(&full)?),
        Ok(_) => {
            debug!(?full, "not removing: not a symlink");
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use librqbit_core::torrent_metainfo::FileDetailsAttrs;

    fn fi(path: &str, attrs: FileDetailsAttrs, target: Option<&str>) -> FileInfo {
        FileInfo {
            relative_filename: PathBuf::from(path),
            offset_in_torrent: 0,
            piece_range: 0..0,
            attrs,
            len: 0,
            symlink_target: target.map(PathBuf::from),
            sha1_hint: None,
        }
    }

    fn regular(path: &str) -> FileInfo {
        fi(path, Default::default(), None)
    }

    fn link(path: &str, target: &str) -> FileInfo {
        fi(
            path,
            FileDetailsAttrs {
                symlink: true,
                ..Default::default()
            },
            Some(target),
        )
    }

    fn rel(link: &str, target: &str) -> Option<String> {
        relative_target(Path::new(link), Path::new(target))
            .map(|p| p.to_string_lossy().into_owned())
    }

    #[test]
    fn test_executable_mode() {
        assert_eq!(executable_mode(0o644), 0o755);
        assert_eq!(executable_mode(0o600), 0o700);
        assert_eq!(executable_mode(0o640), 0o750);
        assert_eq!(executable_mode(0o444), 0o555);
        assert_eq!(executable_mode(0o000), 0o000);
        // Idempotent.
        assert_eq!(executable_mode(executable_mode(0o644)), 0o755);
        // Existing exec bits and other bits (setuid etc.) are preserved.
        assert_eq!(executable_mode(0o4701), 0o4701);
    }

    #[test]
    fn test_relative_target() {
        assert_eq!(rel("link", "a").as_deref(), Some("a"));
        assert_eq!(rel("link", "d/a").as_deref(), Some("d/a"));
        assert_eq!(rel("d/link", "a").as_deref(), Some("../a"));
        assert_eq!(rel("d/e/link", "a").as_deref(), Some("../../a"));
        assert_eq!(rel("d/link", "d/a").as_deref(), Some("a"));
        assert_eq!(rel("d/e/link", "d/f/a").as_deref(), Some("../f/a"));
        assert_eq!(rel("d/e/link", "d/e/a").as_deref(), Some("a"));
        // Linking to the directory the link lives in: the last component is never "common".
        assert_eq!(rel("d/e/link", "d/e").as_deref(), Some("../e"));
        assert_eq!(rel("d/link", "d").as_deref(), Some("../d"));
    }

    #[test]
    fn test_relative_target_rejects_unsafe() {
        assert_eq!(rel("link", "../a"), None);
        assert_eq!(rel("link", "/etc/passwd"), None);
        assert_eq!(rel("link", "./a"), None);
        assert_eq!(rel("link", ""), None);
        assert_eq!(rel("../link", "a"), None);
    }

    #[test]
    fn test_plan_ok_and_dangling() {
        let infos = [
            regular("a"),
            link("l", "a"),
            link("d/dangling", "nothing/here"),
        ];
        let plan = plan_symlinks(&infos);
        assert_eq!(plan.len(), 2);
        assert_eq!(plan[0], (1, Ok(PathBuf::from("a"))));
        // Dangling targets are allowed.
        assert_eq!(plan[1], (2, Ok(PathBuf::from("../nothing/here"))));
    }

    #[test]
    fn test_plan_refuses_target_outside_root() {
        let infos = [link("l", "../x"), link("m", "/abs")];
        for (_, r) in plan_symlinks(&infos) {
            assert!(
                matches!(r, Err(SymlinkRefusal::TargetOutsideRoot(_))),
                "{r:?}"
            );
        }
    }

    #[test]
    fn test_plan_refuses_no_target() {
        let mut l = link("l", "a");
        l.symlink_target = None;
        assert_eq!(plan_symlinks(&[l])[0].1, Err(SymlinkRefusal::NoTarget));
    }

    #[test]
    fn test_plan_refuses_parent_of_file() {
        let infos = [link("d", "elsewhere"), regular("d/file")];
        assert_eq!(
            plan_symlinks(&infos)[0].1,
            Err(SymlinkRefusal::ParentOfFile(PathBuf::from("d/file")))
        );
        // A link under another link is refused for the outer one as well.
        let infos = [link("d", "x"), link("d/inner", "x")];
        assert!(matches!(
            plan_symlinks(&infos)[0].1,
            Err(SymlinkRefusal::ParentOfFile(_))
        ));
        // A padding file named below the link does not count: it is never written.
        let pad = fi(
            "d/pad",
            FileDetailsAttrs {
                padding: true,
                ..Default::default()
            },
            None,
        );
        assert!(plan_symlinks(&[link("d", "x"), pad])[0].1.is_ok());
        // Sibling with a shared name prefix is not a child.
        assert!(
            plan_symlinks(&[link("d", "x"), regular("d2/f")])[0]
                .1
                .is_ok()
        );
    }

    #[test]
    fn test_plan_refuses_loops() {
        // Self.
        let infos = [link("a", "a")];
        assert!(matches!(
            plan_symlinks(&infos)[0].1,
            Err(SymlinkRefusal::Loop(_))
        ));
        // Two-cycle.
        let infos = [link("a", "b"), link("b", "a")];
        for (_, r) in plan_symlinks(&infos) {
            assert!(matches!(r, Err(SymlinkRefusal::Loop(_))), "{r:?}");
        }
        // Three-cycle.
        let infos = [link("a", "b"), link("b", "c"), link("c", "a")];
        for (_, r) in plan_symlinks(&infos) {
            assert!(matches!(r, Err(SymlinkRefusal::Loop(_))), "{r:?}");
        }
        // A tail leading into a cycle also never terminates.
        let infos = [link("t", "a"), link("a", "b"), link("b", "a")];
        for (_, r) in plan_symlinks(&infos) {
            assert!(matches!(r, Err(SymlinkRefusal::Loop(_))), "{r:?}");
        }
        // Chains that end at a regular file are fine.
        let infos = [regular("f"), link("a", "b"), link("b", "f")];
        assert!(plan_symlinks(&infos).iter().all(|(_, r)| r.is_ok()));
    }

    fn resolved(link: &str, content: &str) -> Option<String> {
        resolve_content(Path::new(link), Path::new(content)).map(|p| p.display().to_string())
    }

    #[test]
    fn test_resolve_content_reads_dotdot_lexically_and_never_leaves_the_root() {
        assert_eq!(resolved("l", "a").as_deref(), Some("a"));
        assert_eq!(resolved("d/l", "a").as_deref(), Some("d/a"));
        assert_eq!(resolved("d/l", "../a").as_deref(), Some("a"));
        assert_eq!(resolved("d/e/l", "../../a/b").as_deref(), Some("a/b"));
        assert_eq!(resolved("d/e/l", "../f/../g").as_deref(), Some("d/g"));
        // One `..` too many leaves the root.
        assert_eq!(resolved("l", "../a"), None);
        assert_eq!(resolved("d/l", "../../a"), None);
        assert_eq!(resolved("d/e/l", "../../../a"), None);
        assert_eq!(resolved("l", "a/../../b"), None);
        // Pointing at the root itself is not a file of the torrent.
        assert_eq!(resolved("d/l", ".."), None);
        assert_eq!(resolved("l", "a/.."), None);
        // Not plain relative content.
        assert_eq!(resolved("l", "/etc/passwd"), None);
        assert_eq!(resolved("l", ""), None);
        assert_eq!(resolved("/l", "a"), None);
        assert_eq!(resolved("../d/l", "a"), None);
        // Content is never made with `.`, so it is not accepted either.
        assert_eq!(resolved("l", "./a"), None);
    }

    #[test]
    fn test_relative_target_resolves_back_to_the_target() {
        // Whatever the link and target, the content read from the link's directory is the
        // target again, and nothing else.
        let paths = [
            "a", "d", "d/a", "d/e", "d/e/f", "d/e/f/g", "x/y", "d2/a", "..a", "a:b",
        ];
        for link in paths {
            for target in paths {
                let content = relative_target(Path::new(link), Path::new(target)).unwrap();
                assert_eq!(
                    resolve_content(Path::new(link), &content).as_deref(),
                    Some(Path::new(target)),
                    "{link} -> {target} via {content:?}"
                );
            }
        }
    }

    #[test]
    fn test_plan_refuses_names_the_platform_would_not_join_plainly() {
        let infos = [
            link("l1", "a:b"),
            link("l2", "a/../b"),
            link("l3", "./a"),
            link("l4", "a//b"),
            link("../l5", "a"),
            link("/l6", "a"),
        ];
        let plan = plan_symlinks(&infos);
        assert_eq!(plan[0].1, Ok(PathBuf::from("a:b")), "a ':' is a name here");
        for (id, refusal) in &plan[1..] {
            assert!(
                matches!(refusal, Err(SymlinkRefusal::TargetOutsideRoot(_))),
                "{id}: {refusal:?}"
            );
        }
    }

    #[cfg(unix)]
    mod unix {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        #[test]
        fn test_create_symlink_refuses_what_leaves_the_root() {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("root");
            std::fs::create_dir_all(&root).unwrap();
            // Content that climbs out, or is absolute, whatever the plan said.
            for (link, content) in [
                ("l", "../outside"),
                ("l", "/etc/passwd"),
                ("d/l", "../../outside"),
                ("d/l", "../.."),
                ("l", ".."),
                ("l", ""),
            ] {
                assert_eq!(
                    create_symlink(&root, Path::new(link), Path::new(content)).unwrap(),
                    Err(SymlinkRefusal::ContentLeavesRoot(PathBuf::from(content))),
                    "{link} -> {content:?}"
                );
            }
            // A link that is not below the root.
            for link in ["../l", "/abs/l", "a/../../l", "", "./l", "a//l"] {
                let refusal = create_symlink(&root, Path::new(link), Path::new("a")).unwrap();
                assert!(
                    matches!(refusal, Err(SymlinkRefusal::UnsafeLinkPath(_))),
                    "{link:?}: {refusal:?}"
                );
            }
            assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
            // Content that stays inside is made.
            assert_eq!(
                create_symlink(&root, Path::new("d/l"), Path::new("../a")).unwrap(),
                Ok(SymlinkOutcome::Created)
            );
        }

        #[test]
        fn test_remove_symlink_refuses_what_is_outside_the_root() {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("root");
            std::fs::create_dir_all(&root).unwrap();
            std::os::unix::fs::symlink("x", dir.path().join("link")).unwrap();
            assert!(remove_symlink(&root, Path::new("../link")).is_err());
            assert!(remove_symlink(&root, &dir.path().join("link")).is_err());
            assert!(std::fs::symlink_metadata(dir.path().join("link")).is_ok());
        }

        #[test]
        fn test_create_symlink_relative_and_readable() {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(dir.path().join("d")).unwrap();
            std::fs::write(dir.path().join("a"), b"hello").unwrap();
            let infos = [regular("a"), link("d/l", "a")];
            create_symlinks(dir.path(), &infos);
            let l = dir.path().join("d/l");
            assert_eq!(std::fs::read_link(&l).unwrap(), PathBuf::from("../a"));
            assert_eq!(std::fs::read(&l).unwrap(), b"hello");
        }

        #[test]
        fn test_create_symlink_dangling_allowed() {
            let dir = tempfile::tempdir().unwrap();
            create_symlinks(dir.path(), &[link("l", "missing")]);
            let l = dir.path().join("l");
            assert_eq!(std::fs::read_link(&l).unwrap(), PathBuf::from("missing"));
            assert!(!l.exists());
        }

        #[test]
        fn test_existing_regular_file_is_preserved() {
            let dir = tempfile::tempdir().unwrap();
            let l = dir.path().join("l");
            std::fs::write(&l, b"precious").unwrap();
            create_symlinks(dir.path(), &[regular("a"), link("l", "a")]);
            assert!(
                !std::fs::symlink_metadata(&l)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(std::fs::read(&l).unwrap(), b"precious");
            assert_eq!(
                create_symlink(dir.path(), Path::new("l"), Path::new("a")).unwrap(),
                Err(SymlinkRefusal::ExistingNotSymlink)
            );
        }

        #[test]
        fn test_existing_directory_is_preserved() {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(dir.path().join("l")).unwrap();
            std::fs::write(dir.path().join("l/inner"), b"x").unwrap();
            create_symlinks(dir.path(), &[regular("a"), link("l", "a")]);
            assert!(dir.path().join("l").is_dir());
            assert_eq!(std::fs::read(dir.path().join("l/inner")).unwrap(), b"x");
        }

        #[test]
        fn test_existing_symlink_same_target_kept_different_untouched() {
            let dir = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink("a", dir.path().join("same")).unwrap();
            std::os::unix::fs::symlink("other", dir.path().join("diff")).unwrap();
            create_symlinks(
                dir.path(),
                &[regular("a"), link("same", "a"), link("diff", "a")],
            );
            assert_eq!(
                std::fs::read_link(dir.path().join("same")).unwrap(),
                PathBuf::from("a")
            );
            assert_eq!(
                std::fs::read_link(dir.path().join("diff")).unwrap(),
                PathBuf::from("other")
            );
            assert_eq!(
                create_symlink(dir.path(), Path::new("same"), Path::new("a")).unwrap(),
                Ok(SymlinkOutcome::Kept)
            );
        }

        #[test]
        fn test_refused_links_create_nothing() {
            let dir = tempfile::tempdir().unwrap();
            create_symlinks(
                dir.path(),
                &[
                    link("self", "self"),
                    link("up", "../x"),
                    link("d", "x"),
                    regular("d/file"),
                ],
            );
            for name in ["self", "up", "d"] {
                assert!(
                    std::fs::symlink_metadata(dir.path().join(name)).is_err(),
                    "{name} must not exist"
                );
            }
        }

        #[test]
        fn test_write_to_regular_file_never_traverses_a_torrent_symlink() {
            // The link `d` would redirect writes to `d/file` to `outside`; it is refused,
            // so the regular file ends up in a real directory.
            let dir = tempfile::tempdir().unwrap();
            let outside = dir.path().join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            let root = dir.path().join("root");
            std::fs::create_dir_all(&root).unwrap();
            let infos = [link("d", "x"), regular("d/file")];
            // Regular files are opened first (as FilesystemStorage::init does), then links.
            std::fs::create_dir_all(root.join("d")).unwrap();
            std::fs::write(root.join("d/file"), b"data").unwrap();
            create_symlinks(&root, &infos);
            assert!(root.join("d").is_dir());
            assert!(
                !std::fs::symlink_metadata(root.join("d"))
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(std::fs::read(root.join("d/file")).unwrap(), b"data");
            assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
        }

        #[test]
        fn test_remove_symlink_only_removes_symlinks() {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("target"), b"keep").unwrap();
            std::os::unix::fs::symlink("target", dir.path().join("l")).unwrap();
            std::fs::write(dir.path().join("regular"), b"keep too").unwrap();

            remove_symlink(dir.path(), Path::new("l")).unwrap();
            assert!(std::fs::symlink_metadata(dir.path().join("l")).is_err());
            assert_eq!(std::fs::read(dir.path().join("target")).unwrap(), b"keep");

            remove_symlink(dir.path(), Path::new("regular")).unwrap();
            assert_eq!(
                std::fs::read(dir.path().join("regular")).unwrap(),
                b"keep too"
            );
            // Missing is fine.
            remove_symlink(dir.path(), Path::new("gone")).unwrap();
        }

        #[test]
        fn test_apply_executable_is_idempotent() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("x");
            std::fs::write(&path, b"#!/bin/sh").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            apply_executable(&f, &path);
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode(&path), 0o750);
            apply_executable(&f, &path);
            assert_eq!(mode(&path), 0o750);
        }
    }
}
