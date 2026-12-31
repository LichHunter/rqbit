use std::borrow::Cow;
use std::ffi::OsStr;
use std::path::Path;

use anyhow::Context;
use buffers::ByteBufOwned;
use tracing::warn;

pub(super) enum InputKind {
    File,
    Symlink {
        /// Resolved target, relative to the torrent root.
        target: Vec<ByteBufOwned>,
    },
}

pub(super) struct InputEntry<'a> {
    pub(super) path: Cow<'a, Path>,
    pub(super) kind: InputKind,
}

pub(super) fn path_to_components(p: &Path) -> Vec<ByteBufOwned> {
    p.components()
        .map(|c| osstr_to_bytes(c.as_os_str()).into())
        .collect()
}

/// Try to turn a symlink into a torrent entry. Returns `None` (after warning) if it can't be
/// represented.
fn resolve_symlink(link: &Path, canonical_root: &Path) -> Option<Vec<ByteBufOwned>> {
    let target = match std::fs::canonicalize(link) {
        Ok(t) => t,
        Err(e) => {
            warn!(?link, "skipping symlink: can't resolve target: {e:#}");
            return None;
        }
    };
    let rel = match target.strip_prefix(canonical_root) {
        Ok(rel) if !rel.as_os_str().is_empty() => rel,
        _ => {
            warn!(
                ?link,
                ?target,
                "skipping symlink: target is not inside the torrent directory"
            );
            return None;
        }
    };
    match std::fs::metadata(&target) {
        Ok(m) if m.is_file() || m.is_dir() => {}
        _ => {
            warn!(
                ?link,
                ?target,
                "skipping symlink: target is not a regular file or directory"
            );
            return None;
        }
    }
    return Some(path_to_components(rel));
}

pub(super) fn walk_dir_find_paths<'a>(
    dir: &'a Path,
    include_symlinks: bool,
    out: &mut Vec<InputEntry<'a>>,
) -> anyhow::Result<()> {
    let canonical_root = if include_symlinks {
        Some(
            dir.canonicalize()
                .with_context(|| format!("error canonicalizing {dir:?}"))?,
        )
    } else {
        None
    };
    for e in walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let ft = e.file_type();
        if ft.is_file() {
            out.push(InputEntry {
                path: e.path().to_owned().into(),
                kind: InputKind::File,
            });
        } else if ft.is_symlink()
            && let Some(root) = canonical_root.as_deref()
            && let Some(target) = resolve_symlink(e.path(), root)
        {
            out.push(InputEntry {
                path: e.path().to_owned().into(),
                kind: InputKind::Symlink { target },
            });
        }
    }
    Ok(())
}

pub(super) fn choose_piece_length(_input_files: &[InputEntry<'_>]) -> u32 {
    // TODO: make this smarter or smth
    2 * 1024 * 1024
}

/// The bytes of a file name, as the torrent has them. A name that is not UTF-8 is a valid name
/// on Unix, and a torrent may have it (BEP 3 says "string"): it must not make creating a torrent
/// panic. Elsewhere the names are Unicode already (or are made so, with U+FFFD for what has no
/// Unicode form).
pub(super) fn osstr_to_bytes(o: &OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        o.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        o.to_string_lossy().into_owned().into_bytes()
    }
}

/// Compute BEP 47 `attr` flags for a regular file. Returns `None` if there are none.
pub(super) fn file_attr(path: &Path) -> Option<ByteBufOwned> {
    let mut attr = Vec::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = std::fs::metadata(path)
            && m.permissions().mode() & 0o111 != 0
        {
            attr.push(b'x');
        }
    }
    if hidden_attr(path) {
        attr.push(b'h');
    }
    if attr.is_empty() {
        return None;
    }
    return Some(attr.into());
}

pub(super) fn hidden_attr(path: &Path) -> bool {
    return path
        .file_name()
        .is_some_and(|n| n.as_encoded_bytes().starts_with(b"."));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_name_that_is_not_utf8_keeps_its_bytes() {
        use std::os::unix::ffi::OsStrExt;
        let raw = b"caf\xe9 \xff.bin";
        assert_eq!(osstr_to_bytes(OsStr::from_bytes(raw)), raw);
        assert_eq!(
            osstr_to_bytes(OsStr::new("na\u{ef}ve")),
            "na\u{ef}ve".as_bytes()
        );
    }
}
