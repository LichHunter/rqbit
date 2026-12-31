//! Which names in a torrent can be put on a filesystem, decided without touching one.
//!
//! A torrent names its files; whoever made it chose those names. Everything in here takes the
//! platform as a `windows` flag instead of asking the compiler, so that the rules of both
//! platforms are tested on every platform. Production code passes `cfg!(windows)`.
//!
//! Two kinds of problems are told apart:
//!
//! - Structural ones ([`PathProblem::is_structural`]): an empty component, `.`, `..`, a path
//!   separator or a NUL byte. They name a different place than the torrent's other peers see
//!   (or no place at all), on every platform. The torrent is refused.
//! - Platform ones (Windows only): reserved device names, characters Windows forbids, trailing
//!   dots and spaces, drive prefixes. They are fine names on other platforms, so refusing the
//!   torrent would make a good torrent unusable for no reason. They are rewritten, the same way
//!   libtorrent does, by [`portable_component`]. The rewrite is a pure function of the name, so
//!   every code path that applies it agrees on the on-disk name.

use std::{borrow::Cow, path::Path};

/// What is wrong with one path component.
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathProblem {
    /// Structural.
    #[error("empty path component")]
    Empty,
    /// Structural.
    #[error("\".\" path component")]
    CurrentDir,
    /// Structural.
    #[error("\"..\" path component")]
    ParentDir,
    /// Structural: `/` everywhere, and `\` too (a torrent that uses it means a separator on
    /// the platforms that have it, and the torrent must name the same files everywhere).
    #[error("path separator inside a path component")]
    Separator,
    /// Structural: no filesystem has a name with a NUL in it.
    #[error("NUL byte in a path component")]
    Nul,
    /// Windows: `C:` or `C:name`. A path with this component replaces the folder it is joined
    /// to (`C:`) or is relative to the current directory of a drive (`C:name`).
    #[error("drive prefix in a path component")]
    DrivePrefix,
    /// Windows: one of the characters `< > : " | ? *` (`:` also starts an alternate data
    /// stream, and `?` makes `\\?\` paths), or a control character.
    #[error("character that Windows does not allow in file names")]
    ForbiddenChar,
    /// Windows: `CON`, `PRN`, `AUX`, `NUL`, `COM0-9`, `LPT0-9` (and the superscript digit
    /// variants), `CONIN$`, `CONOUT$`, in any case, with or without an extension.
    #[error("reserved Windows device name")]
    ReservedDeviceName,
    /// Windows: a name that ends in a dot or a space is silently changed by the Win32 API.
    #[error("path component ends in a dot or a space")]
    TrailingDotOrSpace,
}

impl PathProblem {
    /// A problem on every platform, one that renaming can't fix.
    pub const fn is_structural(self) -> bool {
        return matches!(
            self,
            Self::Empty | Self::CurrentDir | Self::ParentDir | Self::Separator | Self::Nul
        );
    }
}

const WINDOWS_FORBIDDEN: &[char] = &['<', '>', ':', '"', '|', '?', '*'];

fn is_windows_forbidden(c: char) -> bool {
    return WINDOWS_FORBIDDEN.contains(&c) || (c as u32) < 0x20;
}

/// Whether Windows treats this name as a device, whatever the directory and the extension.
///
/// The device is the name up to the first dot, with trailing spaces ignored: `con.txt`,
/// `CON .txt` and `Con.tar.gz` all name the console.
fn is_reserved_device_name(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    // COM0..COM9 and LPT0..LPT9, also with the superscript digits 1 2 3.
    for prefix in ["COM", "LPT"] {
        if let Some(digit) = upper.strip_prefix(prefix) {
            let mut chars = digit.chars();
            if let (Some(c), None) = (chars.next(), chars.next())
                && (c.is_ascii_digit() || matches!(c, '\u{b9}' | '\u{b2}' | '\u{b3}'))
            {
                return true;
            }
        }
    }
    return false;
}

fn has_drive_prefix(component: &str) -> bool {
    let mut chars = component.chars();
    return matches!((chars.next(), chars.next()), (Some(letter), Some(':')) if letter.is_ascii_alphabetic());
}

fn ends_in_dot_or_space(component: &str) -> bool {
    return component.ends_with('.') || component.ends_with(' ');
}

/// The problems of a component on every platform. `backslash_is_separator` is false only for
/// the name of a torrent's folder on a platform where a `\` is an ordinary character there.
fn structural_problem(component: &str, backslash_is_separator: bool) -> Option<PathProblem> {
    if component.is_empty() {
        return Some(PathProblem::Empty);
    }
    if component == "." {
        return Some(PathProblem::CurrentDir);
    }
    if component == ".." {
        return Some(PathProblem::ParentDir);
    }
    if component.contains('/') || (backslash_is_separator && component.contains('\\')) {
        return Some(PathProblem::Separator);
    }
    if component.contains('\0') {
        return Some(PathProblem::Nul);
    }
    return None;
}

/// The first thing that is wrong with `component` as one name in a path, or `None` if it can be
/// used as it is on the given platform.
///
/// With `windows == false` only the structural problems are looked for: `a:b` and `CON` are
/// good names there.
pub fn component_problem(component: &str, windows: bool) -> Option<PathProblem> {
    if let Some(problem) = structural_problem(component, true) {
        return Some(problem);
    }
    if !windows {
        return None;
    }
    if has_drive_prefix(component) {
        return Some(PathProblem::DrivePrefix);
    }
    if component.chars().any(is_windows_forbidden) {
        return Some(PathProblem::ForbiddenChar);
    }
    if is_reserved_device_name(component) {
        return Some(PathProblem::ReservedDeviceName);
    }
    if ends_in_dot_or_space(component) {
        return Some(PathProblem::TrailingDotOrSpace);
    }
    return None;
}

/// Rewrite a component so that it has no platform problem, leaving it as it is when it has
/// none.
///
/// Only the Windows rules rewrite anything: forbidden characters and a trailing dot or space
/// become `_`, and a reserved device name gets a `_` in front. Structural problems (see
/// [`PathProblem::is_structural`]) are returned as they are: the caller has to refuse them,
/// there is no name to rewrite them to that every peer would agree on.
///
/// The result has no platform problem, and rewriting it again changes nothing.
pub fn portable_component(component: &str, windows: bool) -> Cow<'_, str> {
    if !windows || component_problem(component, true).is_none_or(PathProblem::is_structural) {
        return Cow::Borrowed(component);
    }
    let mut out: String = component
        .chars()
        .map(|c| if is_windows_forbidden(c) { '_' } else { c })
        .collect();
    // Trailing dots and spaces, one `_` for each, so the length (and so the pieces of
    // information in the name) is kept.
    let kept = out.trim_end_matches(['.', ' ']).len();
    let trailing = out.len() - kept;
    out.truncate(kept);
    out.extend(std::iter::repeat_n('_', trailing));
    if is_reserved_device_name(&out) {
        out.insert(0, '_');
    }
    return Cow::Owned(out);
}

/// How two names compare on the platform: Windows (and, in practice, macOS) filesystems
/// treat names that differ in case as the same name.
pub fn name_key(component: &str, windows: bool) -> Cow<'_, str> {
    if windows {
        return Cow::Owned(component.to_lowercase());
    }
    return Cow::Borrowed(component);
}

/// Why a relative path can't be joined to a root.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum PathEscape {
    #[error("the path is empty")]
    Empty,
    /// It starts with a separator, so joining it replaces the root.
    #[error("the path is absolute")]
    Absolute,
    #[error("component {index} ({component:?}) is not safe: {problem}")]
    Component {
        index: usize,
        component: String,
        problem: PathProblem,
    },
    /// The path, as the platform this runs on reads it, has a root, a prefix, `.` or `..`.
    #[error("the platform reads the path as something other than plain names")]
    NotPlain,
}

/// Split a relative path like the given platform does: on `/`, and on `\` too for Windows.
fn split_components(path: &str, windows: bool) -> impl Iterator<Item = &str> {
    return path.split(move |c| c == '/' || (windows && c == '\\'));
}

/// Check that `relative` is a non-empty chain of plain names under the rules of the given
/// platform: no root, no drive, no `.`, no `..`, nothing that [`component_problem`] reports.
///
/// A path whose bytes are not UTF-8 can't be written in this form; it is checked as the
/// lossy conversion, which only changes bytes that were not valid text anyway.
pub fn check_relative_path(relative: &Path, windows: bool) -> Result<(), PathEscape> {
    let text = relative.to_string_lossy();
    if text.is_empty() {
        return Err(PathEscape::Empty);
    }
    for (index, component) in split_components(&text, windows).enumerate() {
        // A path that starts with a separator is absolute: joining it replaces the root.
        if index == 0 && component.is_empty() {
            return Err(PathEscape::Absolute);
        }
        // The platform's own rules for the components, always the ones for a `\` that is
        // inside a name (`component_problem` refuses that on every platform).
        if let Some(problem) = component_problem(component, windows) {
            return Err(PathEscape::Component {
                index,
                component: component.to_owned(),
                problem,
            });
        }
    }
    return Ok(());
}

/// Whether `root.join(relative)` could be anywhere but strictly below `root`. `None` means it
/// stays inside.
///
/// The check is lexical, it doesn't look at the filesystem. It holds `relative` to the rules
/// of `windows` ([`check_relative_path`]) and, since the real join is done by the platform
/// this code runs on, also to what that platform makes of it: every component must be a plain
/// name for [`Path::components`].
pub fn escapes_root(root: &Path, relative: &Path, windows: bool) -> Option<PathEscape> {
    if let Err(escape) = check_relative_path(relative, windows) {
        return Some(escape);
    }
    if relative
        .components()
        .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Some(PathEscape::NotPlain);
    }
    let joined = root.join(relative);
    if !joined.starts_with(root) || joined == root {
        return Some(PathEscape::NotPlain);
    }
    return None;
}

/// Why a name for the folder of a torrent can't be used.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
#[error("unsafe torrent name {name:?}: {problem}")]
pub struct UnsafeName {
    pub name: String,
    pub problem: PathProblem,
}

/// The folder a torrent is put in, from its name (or the `dn` of its magnet link).
///
/// The name may have separators (a few torrents are named `a/b`): each part is a folder, made
/// portable like a file's name. Structural problems refuse the name.
pub fn folder_path(name: &str, windows: bool) -> Result<std::path::PathBuf, UnsafeName> {
    let mut folder = std::path::PathBuf::new();
    for part in split_components(name, windows) {
        // Where `\` is not a separator it is an ordinary character of the folder's name.
        if let Some(problem) = structural_problem(part, windows) {
            return Err(UnsafeName {
                name: name.to_owned(),
                problem,
            });
        }
        folder.push(portable_component(part, windows).as_ref());
    }
    return Ok(folder);
}

#[cfg(test)]
mod tests;
