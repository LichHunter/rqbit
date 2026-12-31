//! BEP 52 metainfo: parsing and validation of the v2 half of a torrent.
//!
//! The input is the raw bytes of the info dict and, for `.torrent` files, the top-level
//! `piece layers`. A magnet's metadata is the info dict alone, so piece layers are optional:
//! a file without one is accepted, and reported by [`ValidatedTorrentMetaV2Info::piece_layers_complete`]
//! so that the hash-request messages of later slices can fetch it from peers.
//!
//! Validation is strict and the result typed ([`MetaV2Error`]). Nothing is repaired: the
//! info dict must be canonical bencoding (sorted keys, no leading zeros), because the info
//! hash is over the exact bytes and a lenient reader would disagree with strict ones.
//!
//! What is *not* done here: transferring anything over v2. That is later slices.

#![allow(clippy::needless_return)]

use std::collections::{HashMap, HashSet};

use bencode::{BencodeValue, ByteBuf, WithRawBytes, canonical::CanonicalError};
use serde::de::IgnoredAny;
use serde_derive::Deserialize;

use crate::{
    hash_id::Id32,
    merkle::{self, BLOCK_SIZE, Hash, ZERO_HASH},
    path_safety::{name_key, portable_component},
    torrent_metainfo::{FileDetailsAttrs, TorrentMetaV1Info},
};

/// The lowest `piece length` BEP 52 allows: a piece is made of whole 16 KiB blocks.
pub const MIN_PIECE_LENGTH: u64 = BLOCK_SIZE as u64;
/// The highest `piece length` accepted (1 GiB), shared with v1. BEP 52 only asks for a power
/// of two.
pub use crate::lengths::MAX_PIECE_LENGTH;
/// How deep the bencoding of an info dict may nest.
pub const MAX_INFO_DEPTH: usize = 256;
/// How deep the bencoding of a whole `.torrent` may nest.
pub const MAX_TORRENT_DEPTH: usize = MAX_INFO_DEPTH + 8;
/// How many directories a path in the `file tree` may have.
pub const MAX_PATH_DEPTH: usize = 100;
/// A file's piece-aligned span (its length rounded up to whole pieces) must stay under 16 TiB,
/// the biggest file common filesystems hold.
pub const MAX_FILE_SPAN: u128 = 1 << 44;
/// How many pieces a torrent may have: what a signed 32-bit piece index holds, like libtorrent.
pub const MAX_TOTAL_PIECES: u128 = i32::MAX as u128;

#[derive(thiserror::Error, Debug, PartialEq, Eq, Clone)]
pub enum MetaV2Error {
    #[error("malformed torrent: {0}")]
    Malformed(String),
    #[error("invalid bencoding: {0}")]
    Bencode(#[from] CanonicalError),

    #[error("missing `meta version`")]
    MissingMetaVersion,
    #[error("`meta version` is {0}, only 2 is supported")]
    UnsupportedMetaVersion(i64),
    #[error("missing `name`")]
    MissingName,
    #[error("missing `piece length`")]
    MissingPieceLength,
    #[error("invalid `piece length` {0}: must be a power of two between 16 KiB and 1 GiB")]
    InvalidPieceLength(i64),

    #[error("missing `file tree`")]
    MissingFileTree,
    #[error("`file tree` has no files")]
    NoFiles,
    #[error("`file tree` nests more than {0} directories")]
    FileTreeTooDeep(usize),
    #[error("`file tree` root is a file, it must be a directory")]
    FileTreeRootIsFile,
    #[error("`file tree` has an empty path component")]
    EmptyPathComponent,
    #[error("invalid `file tree` entry at {path:?}: {reason}")]
    InvalidFileTreeEntry { path: String, reason: &'static str },
    #[error("file node {path:?} has siblings, a file's node must hold nothing but the file")]
    FileNodeHasSiblings { path: String },

    #[error("file {path:?} has no valid `length`")]
    InvalidFileLength { path: String },
    #[error("file {path:?} of {length} bytes is too large for piece length {piece_length}")]
    FileTooLarge {
        path: String,
        length: u64,
        piece_length: u64,
    },
    #[error("torrent has {0} pieces, more than the {max} allowed", max = i32::MAX)]
    TooManyPieces(u128),
    #[error("file {path:?} has no `pieces root`")]
    MissingPiecesRoot { path: String },
    #[error("file {path:?} has a `pieces root` of {len} bytes, it must be 32")]
    InvalidPiecesRoot { path: String, len: usize },
    #[error("file {path:?} has an all-zero `pieces root`")]
    ZeroPiecesRoot { path: String },
    #[error("file {path:?} is a padding file, which a v2 `file tree` must not have")]
    PadFileInTree { path: String },
    #[error("symlink {path:?} has data, a symlink's length must be 0")]
    SymlinkWithData { path: String },
    #[error("symlink {path:?} has no `symlink path`")]
    SymlinkWithoutTarget { path: String },
    #[error("symlink {path:?} points outside of the torrent (`..` in its target)")]
    SymlinkTargetTraversal { path: String },
    #[error("symlink {path:?} has a separator inside a component of its target")]
    SymlinkTargetSeparator { path: String },
    #[error("files {first:?} and {second:?} have the same `pieces root` but different lengths")]
    SameRootDifferentLength { first: String, second: String },

    #[error("`piece layers` is not a dictionary")]
    PieceLayersNotADictionary,
    #[error("a `piece layers` key is {len} bytes, it must be a 32-byte `pieces root`")]
    PieceLayerInvalidKey { len: usize },
    #[error("a `piece layers` value is not a byte string")]
    PieceLayerNotBytes,
    #[error("`piece layers` has an entry for {root}, which no file longer than a piece has")]
    UnknownPieceLayerEntry { root: String },
    #[error("piece layer of {path:?} is {len} bytes, not a multiple of 32")]
    PieceLayerNotMultipleOf32 { path: String, len: usize },
    #[error("piece layer of {path:?} has {actual} hashes, expected {expected}")]
    InvalidPieceLayerSize {
        path: String,
        expected: u64,
        actual: u64,
    },
    #[error("piece layer of {path:?} does not hash to its `pieces root`")]
    PieceLayerRootMismatch { path: String },

    #[error("hybrid torrent: v1 lists {v1} files, v2 lists {v2}")]
    HybridFileCountMismatch { v1: usize, v2: usize },
    #[error("hybrid torrent: file {index} is {v1:?} in v1 but {v2:?} in v2")]
    HybridPathMismatch {
        index: usize,
        v1: String,
        v2: String,
    },
    #[error("hybrid torrent: file {path:?} is {v1} bytes in v1 but {v2} in v2")]
    HybridLengthMismatch { path: String, v1: u64, v2: u64 },
    #[error("hybrid torrent: v1 padding does not align {path:?} to a piece boundary like v2 does")]
    HybridBadAlignment { path: String },
    #[error("hybrid torrent: its v1 half is not usable: {0}")]
    HybridV1Unusable(String),
}

/// A file of the v2 `file tree`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2File {
    /// The path components exactly as in the `file tree`.
    pub raw_path: Vec<Vec<u8>>,
    /// The path components made safe for a filesystem (see [`sanitize_component`]), unique in
    /// the torrent.
    pub path: Vec<String>,
    pub length: u64,
    /// `Some` for every file with data (not for empty files and symlinks).
    pub pieces_root: Option<Hash>,
    pub attrs: FileDetailsAttrs,
    /// The target of a symlink, components validated like v1's.
    pub symlink_path: Option<Vec<String>>,
}

impl V2File {
    /// Whether the file has data in the piece space: it is not empty and not a symlink.
    pub fn has_data(&self) -> bool {
        return self.length > 0 && !self.attrs.symlink;
    }

    pub fn display_path(&self) -> String {
        return self.path.join("/");
    }
}

/// The validated v2 half of a torrent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTorrentMetaV2Info {
    /// `name` made safe for a filesystem.
    pub name: String,
    /// `name` as it is in the info dict.
    pub raw_name: Vec<u8>,
    pub piece_length: u32,
    /// BEP 27 `private` flag of the info dict.
    pub private: bool,
    /// The files in `file tree` order, which is sorted by path bytes.
    pub files: Vec<V2File>,
    /// Per file (same indices as `files`): the piece layer, for files longer than a piece when
    /// the torrent carries it.
    pub piece_layers: Vec<Option<Vec<Hash>>>,
    /// How many pieces the piece-aligned space has.
    pub total_pieces: u64,
}

impl ValidatedTorrentMetaV2Info {
    /// Whether every file that needs a piece layer (longer than a piece) has one. A `.torrent`
    /// may omit them, and metadata fetched through a magnet link always does.
    pub fn piece_layers_complete(&self) -> bool {
        return self
            .files
            .iter()
            .zip(&self.piece_layers)
            .all(|(file, layer)| !self.needs_layer(file) || layer.is_some());
    }

    /// Whether the file has a piece layer in a torrent that carries them all.
    pub fn needs_layer(&self, file: &V2File) -> bool {
        return file.has_data() && file.length > self.piece_length as u64;
    }
}

/// The `piece layers` of a `.torrent`: layer bytes by `pieces root`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PieceLayers<'a> {
    entries: HashMap<Hash, &'a [u8]>,
}

impl<'a> PieceLayers<'a> {
    pub fn len(&self) -> usize {
        return self.entries.len();
    }

    pub fn is_empty(&self) -> bool {
        return self.entries.is_empty();
    }

    pub fn get(&self, root: &Hash) -> Option<&'a [u8]> {
        return self.entries.get(root).copied();
    }
}

/// The parts of a v2 or hybrid `.torrent` that the v2 validation needs.
#[derive(Debug)]
pub struct TorrentFileV2<'a> {
    /// The raw bytes of the info dict. They are what both info hashes are over.
    pub info_bytes: &'a [u8],
    /// `None` when the `.torrent` has no `piece layers` at all.
    pub piece_layers: Option<PieceLayers<'a>>,
}

type Value<'a> = BencodeValue<ByteBuf<'a>>;
type Dict<'a> = HashMap<ByteBuf<'a>, Value<'a>>;

fn dict_get<'x, 'a>(dict: &'x Dict<'a>, key: &[u8]) -> Option<&'x Value<'a>> {
    return dict
        .iter()
        .find(|(candidate, _)| candidate.as_ref() == key)
        .map(|(_, value)| value);
}

fn malformed(error: impl std::fmt::Display) -> MetaV2Error {
    return MetaV2Error::Malformed(error.to_string());
}

/// Trailing ASCII whitespace of a `.torrent` file, which some tools append after the final
/// `e`.
pub fn trim_trailing_whitespace(buf: &[u8]) -> &[u8] {
    let end = buf
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map_or(0, |last| last + 1);
    return &buf[..end];
}

/// Split a v2 or hybrid `.torrent` into its info dict bytes and its `piece layers`.
///
/// Trailing whitespace after the top-level dictionary is tolerated. Nothing else is checked
/// about the info dict here: see [`validate_v2_info`].
pub fn split_torrent_file(buf: &[u8]) -> Result<TorrentFileV2<'_>, MetaV2Error> {
    #[derive(Deserialize)]
    #[serde(bound(
        deserialize = "Buf: serde::Deserialize<'de> + From<&'de [u8]> + std::hash::Hash + Eq"
    ))]
    struct Top<Buf: std::hash::Hash + Eq> {
        info: WithRawBytes<IgnoredAny, Buf>,
        #[serde(default, rename = "piece layers")]
        piece_layers: Option<BencodeValue<Buf>>,
    }

    let buf = trim_trailing_whitespace(buf);
    // Bounds the recursion of everything that follows. The top level is not required to be
    // canonical: only the info dict is.
    let consumed = bencode::canonical::check_well_formed(buf, MAX_TORRENT_DEPTH)?;
    if consumed != buf.len() {
        return Err(malformed("data after the top-level dictionary"));
    }
    let top: Top<ByteBuf<'_>> = bencode::from_bytes(buf).map_err(malformed)?;

    let piece_layers = match top.piece_layers {
        None => None,
        Some(Value::Dict(dict)) => {
            let mut entries = HashMap::with_capacity(dict.len());
            for (key, value) in dict {
                let key: Hash =
                    key.as_ref()
                        .try_into()
                        .map_err(|_| MetaV2Error::PieceLayerInvalidKey {
                            len: key.as_ref().len(),
                        })?;
                let Value::Bytes(layer) = value else {
                    return Err(MetaV2Error::PieceLayerNotBytes);
                };
                // The bytes live as long as `buf`: ByteBuf here borrows from it.
                entries.insert(key, layer.0);
            }
            Some(PieceLayers { entries })
        }
        Some(_) => return Err(MetaV2Error::PieceLayersNotADictionary),
    };
    return Ok(TorrentFileV2 {
        info_bytes: top.info.raw_bytes.0,
        piece_layers,
    });
}

/// A file of the tree, before the checks that need the whole tree.
struct RawFile {
    raw_path: Vec<Vec<u8>>,
    length: u64,
    pieces_root: Option<Hash>,
    attrs: FileDetailsAttrs,
    symlink_path: Option<Vec<String>>,
}

fn display_raw_path(raw: &[Vec<u8>]) -> String {
    return raw
        .iter()
        .map(|component| String::from_utf8_lossy(component).into_owned())
        .collect::<Vec<_>>()
        .join("/");
}

fn parse_attrs(attr: &[u8]) -> FileDetailsAttrs {
    let mut attrs = FileDetailsAttrs::default();
    for byte in attr {
        match byte {
            b'l' => attrs.symlink = true,
            b'h' => attrs.hidden = true,
            b'p' => attrs.padding = true,
            b'x' => attrs.executable = true,
            _ => {}
        }
    }
    return attrs;
}

/// Make one path component safe to use on a filesystem, the way libtorrent does: path
/// separators are dropped, invalid UTF-8 and control characters become `_`, and a component
/// that ends up empty, `.` or `..` becomes `_`. A component never escapes its directory.
pub fn sanitize_component(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len());
    for chunk in raw.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '/' | '\\' => {}
                c if c.is_control() => out.push('_'),
                c => out.push(c),
            }
        }
        for _ in chunk.invalid() {
            out.push('_');
        }
    }
    if out.is_empty() || out == "." || out == ".." {
        return "_".to_owned();
    }
    return out;
}

fn parse_symlink_target(
    list: &[Value<'_>],
    display_path: &str,
) -> Result<Vec<String>, MetaV2Error> {
    if list.is_empty() {
        return Err(MetaV2Error::SymlinkWithoutTarget {
            path: display_path.to_owned(),
        });
    }
    let mut target = Vec::with_capacity(list.len());
    for component in list {
        let Value::Bytes(component) = component else {
            return Err(MetaV2Error::SymlinkWithoutTarget {
                path: display_path.to_owned(),
            });
        };
        let component = component.as_ref();
        if component == b".." {
            return Err(MetaV2Error::SymlinkTargetTraversal {
                path: display_path.to_owned(),
            });
        }
        if component.contains(&b'/') || component.contains(&b'\\') {
            return Err(MetaV2Error::SymlinkTargetSeparator {
                path: display_path.to_owned(),
            });
        }
        // Like the name of the file it points at (see `make_safe_files`).
        target.push(sanitize_component(component));
    }
    return Ok(target);
}

fn parse_file_node(raw_path: &[Vec<u8>], node: &Value<'_>) -> Result<RawFile, MetaV2Error> {
    let display = display_raw_path(raw_path);
    let Value::Dict(file) = node else {
        return Err(MetaV2Error::InvalidFileTreeEntry {
            path: display,
            reason: "the file's entry is not a dictionary",
        });
    };
    let length = match dict_get(file, b"length") {
        Some(Value::Integer(length)) => {
            u64::try_from(*length).map_err(|_| MetaV2Error::InvalidFileLength {
                path: display.clone(),
            })?
        }
        _ => return Err(MetaV2Error::InvalidFileLength { path: display }),
    };
    let attrs = match dict_get(file, b"attr") {
        None => FileDetailsAttrs::default(),
        Some(Value::Bytes(attr)) => parse_attrs(attr.as_ref()),
        Some(_) => {
            return Err(MetaV2Error::InvalidFileTreeEntry {
                path: display,
                reason: "`attr` is not a string",
            });
        }
    };
    if attrs.padding {
        return Err(MetaV2Error::PadFileInTree { path: display });
    }

    if attrs.symlink {
        // BEP 47 symlinks, under v1's rules: no data, and a target that stays inside.
        if length != 0 {
            return Err(MetaV2Error::SymlinkWithData { path: display });
        }
        let target = match dict_get(file, b"symlink path") {
            Some(Value::List(list)) => parse_symlink_target(list, &display)?,
            _ => return Err(MetaV2Error::SymlinkWithoutTarget { path: display }),
        };
        return Ok(RawFile {
            raw_path: raw_path.to_vec(),
            length,
            pieces_root: None,
            attrs,
            symlink_path: Some(target),
        });
    }

    // Empty files have no root, and one that has it is not looked at.
    let pieces_root = if length == 0 {
        None
    } else {
        let root = match dict_get(file, b"pieces root") {
            None => return Err(MetaV2Error::MissingPiecesRoot { path: display }),
            Some(Value::Bytes(root)) => root.as_ref(),
            Some(_) => {
                return Err(MetaV2Error::InvalidFileTreeEntry {
                    path: display,
                    reason: "`pieces root` is not a string",
                });
            }
        };
        let root: Hash = root
            .try_into()
            .map_err(|_| MetaV2Error::InvalidPiecesRoot {
                path: display.clone(),
                len: root.len(),
            })?;
        if root == ZERO_HASH {
            return Err(MetaV2Error::ZeroPiecesRoot { path: display });
        }
        Some(root)
    };
    return Ok(RawFile {
        raw_path: raw_path.to_vec(),
        length,
        pieces_root,
        attrs,
        symlink_path: None,
    });
}

fn walk_file_tree(
    node: &Value<'_>,
    path: &mut Vec<Vec<u8>>,
    out: &mut Vec<RawFile>,
) -> Result<(), MetaV2Error> {
    let Value::Dict(dict) = node else {
        return Err(MetaV2Error::InvalidFileTreeEntry {
            path: display_raw_path(path),
            reason: "not a dictionary",
        });
    };
    let file = dict_get(dict, b"");
    if path.is_empty() {
        // The root is a directory: a file cannot be it, and nothing can have an empty name.
        if file.is_some() {
            return Err(if dict.len() == 1 {
                MetaV2Error::FileTreeRootIsFile
            } else {
                MetaV2Error::EmptyPathComponent
            });
        }
    } else if let Some(file) = file {
        if dict.len() > 1 {
            return Err(MetaV2Error::FileNodeHasSiblings {
                path: display_raw_path(path),
            });
        }
        out.push(parse_file_node(path, file)?);
        return Ok(());
    }

    if path.len() >= MAX_PATH_DEPTH {
        return Err(MetaV2Error::FileTreeTooDeep(MAX_PATH_DEPTH));
    }
    // Canonical bencoding has the keys sorted already, but a HashMap forgot the order.
    let mut entries: Vec<_> = dict.iter().collect();
    entries.sort_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
    for (key, child) in entries {
        path.push(key.as_ref().to_vec());
        walk_file_tree(child, path, out)?;
        path.pop();
    }
    return Ok(());
}

/// Make the path unique among the paths already taken, by adding `.1`, `.2`, ... to its last
/// component, like libtorrent does for names that collide after sanitizing. A file may not
/// also be a directory of another.
///
/// The sets hold the paths as the platform compares them ([`name_key`]): on Windows, `A` and
/// `a` are one name.
fn make_unique(
    mut path: Vec<String>,
    files: &mut HashSet<Vec<String>>,
    dirs: &mut HashSet<Vec<String>>,
    windows: bool,
) -> Vec<String> {
    let key = |path: &[String]| -> Vec<String> {
        path.iter()
            .map(|component| name_key(component, windows).into_owned())
            .collect()
    };
    let base = path.last().cloned().unwrap_or_default();
    let mut attempt = 0u32;
    loop {
        let folded = key(&path);
        let taken = files.contains(&folded)
            || dirs.contains(&folded)
            || (1..folded.len()).any(|n| files.contains(&folded[..n]));
        if !taken {
            break;
        }
        attempt += 1;
        let last = path.len() - 1;
        path[last] = format!("{base}.{attempt}");
    }
    let folded = key(&path);
    for n in 1..folded.len() {
        dirs.insert(folded[..n].to_vec());
    }
    files.insert(folded);
    return path;
}

/// Validate the info dict of a v2 or hybrid torrent.
///
/// `info_bytes` is the raw info dict (exactly what the info hashes are over). `piece_layers`
/// is the `.torrent`'s top-level `piece layers`, or `None` for magnet metadata or a
/// `.torrent` without any.
///
/// The names of the files are made for the platform this runs on, see
/// [`validate_v2_info_for`].
pub fn validate_v2_info(
    info_bytes: &[u8],
    piece_layers: Option<&PieceLayers<'_>>,
) -> Result<ValidatedTorrentMetaV2Info, MetaV2Error> {
    return validate_v2_info_for(info_bytes, piece_layers, cfg!(windows));
}

/// Like [`validate_v2_info`], with the names of the files made for Windows or not: what
/// Windows does not allow in a name is rewritten ([`portable_component`]), and names that the
/// platform treats as one are made unique.
pub fn validate_v2_info_for(
    info_bytes: &[u8],
    piece_layers: Option<&PieceLayers<'_>>,
    windows: bool,
) -> Result<ValidatedTorrentMetaV2Info, MetaV2Error> {
    // Bounds the recursion of the parse below.
    let consumed = bencode::canonical::check_well_formed(info_bytes, MAX_INFO_DEPTH)?;
    if consumed != info_bytes.len() {
        return Err(CanonicalError::TrailingBytes(info_bytes.len() - consumed).into());
    }
    let info: Value<'_> = bencode::from_bytes(info_bytes).map_err(malformed)?;
    let Value::Dict(info) = info else {
        return Err(malformed("info is not a dictionary"));
    };

    // 1. `meta version` comes first: other failures may just be a newer format.
    check_meta_version(&info)?;
    // BEP 52: reject, never repair. The info hash is over these exact bytes, so a reader that
    // is more lenient than the others would see a different torrent.
    bencode::canonical::check_canonical(info_bytes, MAX_INFO_DEPTH)?;

    // 2. `name` and `piece length`.
    let raw_name = match dict_get(&info, b"name") {
        Some(Value::Bytes(name)) => name.as_ref().to_vec(),
        Some(_) => return Err(malformed("`name` is not a string")),
        None => return Err(MetaV2Error::MissingName),
    };
    let piece_length_u64 = parse_piece_length(&info)?;
    let piece_length_u32 = piece_length_u64 as u32;
    let private = match dict_get(&info, b"private") {
        Some(Value::Integer(flag)) => *flag != 0,
        Some(_) => return Err(malformed("`private` is not an integer")),
        None => false,
    };

    // 3. The `file tree`.
    let tree = dict_get(&info, b"file tree").ok_or(MetaV2Error::MissingFileTree)?;
    let mut raw_files = Vec::new();
    walk_file_tree(tree, &mut Vec::new(), &mut raw_files)?;
    if raw_files.is_empty() {
        return Err(MetaV2Error::NoFiles);
    }

    let total_pieces = check_file_sizes(&raw_files, piece_length_u64)?;
    check_same_root_same_length(&raw_files)?;
    let files = make_safe_files(raw_files, windows);

    // 4. `piece layers`.
    let layers = match piece_layers {
        Some(piece_layers) => check_piece_layers(&files, piece_layers, piece_length_u64)?,
        None => vec![None; files.len()],
    };

    return Ok(ValidatedTorrentMetaV2Info {
        name: portable_component(&sanitize_component(&raw_name), windows).into_owned(),
        raw_name,
        piece_length: piece_length_u32,
        private,
        files,
        piece_layers: layers,
        total_pieces: total_pieces as u64,
    });
}

fn check_meta_version(info: &Dict<'_>) -> Result<(), MetaV2Error> {
    match dict_get(info, b"meta version") {
        Some(Value::Integer(2)) => Ok(()),
        Some(Value::Integer(other)) => Err(MetaV2Error::UnsupportedMetaVersion(*other)),
        Some(_) => Err(malformed("`meta version` is not an integer")),
        None => Err(MetaV2Error::MissingMetaVersion),
    }
}

fn parse_piece_length(info: &Dict<'_>) -> Result<u64, MetaV2Error> {
    let piece_length = match dict_get(info, b"piece length") {
        Some(Value::Integer(length)) => *length,
        Some(_) => return Err(malformed("`piece length` is not an integer")),
        None => return Err(MetaV2Error::MissingPieceLength),
    };
    u64::try_from(piece_length)
        .ok()
        .filter(|len| len.is_power_of_two() && (MIN_PIECE_LENGTH..=MAX_PIECE_LENGTH).contains(len))
        .ok_or(MetaV2Error::InvalidPieceLength(piece_length))
}

/// Sizes: how many pieces the aligned space has (returned), and how big a single file may be.
fn check_file_sizes(raw_files: &[RawFile], piece_length_u64: u64) -> Result<u128, MetaV2Error> {
    let mut total_pieces = 0u128;
    for file in raw_files
        .iter()
        .filter(|f| f.length > 0 && !f.attrs.symlink)
    {
        total_pieces += (file.length as u128).div_ceil(piece_length_u64 as u128);
    }
    if total_pieces > MAX_TOTAL_PIECES {
        return Err(MetaV2Error::TooManyPieces(total_pieces));
    }
    for file in raw_files {
        let span =
            (file.length as u128).div_ceil(piece_length_u64 as u128) * piece_length_u64 as u128;
        if span >= MAX_FILE_SPAN {
            return Err(MetaV2Error::FileTooLarge {
                path: display_raw_path(&file.raw_path),
                length: file.length,
                piece_length: piece_length_u64,
            });
        }
    }
    Ok(total_pieces)
}

/// Two files with the same root must be the same file. (Identical files are legitimate, and
/// share one piece layer.)
fn check_same_root_same_length(raw_files: &[RawFile]) -> Result<(), MetaV2Error> {
    let mut by_root: HashMap<Hash, usize> = HashMap::new();
    for (index, file) in raw_files.iter().enumerate() {
        let Some(root) = file.pieces_root else {
            continue;
        };
        match by_root.get(&root) {
            Some(&first) if raw_files[first].length != file.length => {
                return Err(MetaV2Error::SameRootDifferentLength {
                    first: display_raw_path(&raw_files[first].raw_path),
                    second: display_raw_path(&file.raw_path),
                });
            }
            Some(_) => {}
            None => {
                by_root.insert(root, index);
            }
        }
    }
    Ok(())
}

/// Safe, unique paths.
fn make_safe_files(raw_files: Vec<RawFile>, windows: bool) -> Vec<V2File> {
    let mut used_files = HashSet::new();
    let mut used_dirs = HashSet::new();
    let mut files = Vec::with_capacity(raw_files.len());
    for raw in raw_files {
        let sanitized: Vec<String> = raw
            .raw_path
            .iter()
            .map(|component| {
                portable_component(&sanitize_component(component), windows).into_owned()
            })
            .collect();
        // A symlink's target is made like the name of the file it points at.
        let symlink_path = raw.symlink_path.map(|target| {
            target
                .iter()
                .map(|component| portable_component(component, windows).into_owned())
                .collect()
        });
        files.push(V2File {
            path: make_unique(sanitized, &mut used_files, &mut used_dirs, windows),
            raw_path: raw.raw_path,
            length: raw.length,
            pieces_root: raw.pieces_root,
            attrs: raw.attrs,
            symlink_path,
        });
    }
    files
}

/// Check the layer `bytes` of a file against its `root`, and return the layer.
fn verify_piece_layer(
    file: &V2File,
    root: Hash,
    bytes: &[u8],
    piece_length_u64: u64,
) -> Result<Vec<Hash>, MetaV2Error> {
    let path = file.display_path();
    if !bytes.len().is_multiple_of(32) {
        return Err(MetaV2Error::PieceLayerNotMultipleOf32 {
            path,
            len: bytes.len(),
        });
    }
    let layer: Vec<Hash> = bytes.as_chunks::<32>().0.to_vec();
    let expected = merkle::piece_layer_len(file.length, piece_length_u64);
    if layer.len() as u64 != expected {
        return Err(MetaV2Error::InvalidPieceLayerSize {
            path,
            expected,
            actual: layer.len() as u64,
        });
    }
    let computed = merkle::root_from_piece_layer(&layer, file.length, piece_length_u64)
        .map_err(|_| MetaV2Error::PieceLayerRootMismatch { path: path.clone() })?;
    if computed != root {
        return Err(MetaV2Error::PieceLayerRootMismatch { path });
    }
    Ok(layer)
}

/// Check the `piece layers` against the files, and return the layer of each file.
fn check_piece_layers(
    files: &[V2File],
    piece_layers: &PieceLayers<'_>,
    piece_length_u64: u64,
) -> Result<Vec<Option<Vec<Hash>>>, MetaV2Error> {
    let mut layers: Vec<Option<Vec<Hash>>> = vec![None; files.len()];
    // Files that share a root share a layer: check it once.
    let mut checked: HashMap<Hash, Vec<Hash>> = HashMap::new();
    for (file, slot) in files.iter().zip(layers.iter_mut()) {
        let Some(root) = file.pieces_root else {
            continue;
        };
        if file.length <= piece_length_u64 {
            continue;
        }
        let Some(bytes) = piece_layers.get(&root) else {
            continue;
        };
        if let Some(layer) = checked.get(&root) {
            *slot = Some(layer.clone());
            continue;
        }
        let layer = verify_piece_layer(file, root, bytes, piece_length_u64)?;
        checked.insert(root, layer.clone());
        *slot = Some(layer);
    }

    // Every entry has to belong to a file that needs one.
    let mut known: HashSet<Hash> = HashSet::new();
    for file in files {
        if let Some(root) = file.pieces_root
            && file.length > piece_length_u64
        {
            known.insert(root);
        }
    }
    let mut unknown: Vec<&Hash> = piece_layers
        .entries
        .keys()
        .filter(|root| !known.contains(*root))
        .collect();
    unknown.sort();
    if let Some(root) = unknown.first() {
        return Err(MetaV2Error::UnknownPieceLayerEntry {
            root: Id32::new(**root).as_string(),
        });
    }
    Ok(layers)
}

/// Check that the v1 and the v2 half of a hybrid torrent describe the same content.
///
/// The v1 files, with BEP 47 padding files skipped, must be the v2 files: same paths, same
/// lengths, same order. And v1's contiguous layout must be v2's piece-aligned one, so the
/// padding files have to fill every gap before a file with data. A pad after the last file
/// may be missing.
///
/// An inconsistent hybrid is rejected (the spec also allows falling back to one half; we
/// don't, because silently joining one swarm hides a broken torrent).
pub fn check_hybrid_consistency<B: AsRef<[u8]>>(
    v1: &TorrentMetaV1Info<B>,
    v2: &ValidatedTorrentMetaV2Info,
) -> Result<(), MetaV2Error> {
    let piece_length = v2.piece_length as u64;
    let files = v1
        .iter_file_details_raw(encoding_rs::UTF_8)
        .map_err(|e| MetaV2Error::HybridV1Unusable(e.to_string()))?;

    let mut v2_files = v2.files.iter().enumerate();
    let mut v1_files = 0usize;
    // The contiguous v1 offset, padding included, and where the last data ended.
    let mut offset = 0u64;
    let mut data_end = 0u64;
    for details in files {
        let attrs = details.attrs();
        if attrs.padding {
            offset = offset.saturating_add(details.len);
            continue;
        }
        v1_files += 1;
        let Some((index, file)) = v2_files.next() else {
            continue;
        };
        let v1_path: Vec<Vec<u8>> = details
            .filename
            .iter_components_bytes()
            .map(|component| component.into_owned())
            .collect();
        if v1_path != file.raw_path {
            return Err(MetaV2Error::HybridPathMismatch {
                index,
                v1: display_raw_path(&v1_path),
                v2: display_raw_path(&file.raw_path),
            });
        }
        if details.len != file.length {
            return Err(MetaV2Error::HybridLengthMismatch {
                path: file.display_path(),
                v1: details.len,
                v2: file.length,
            });
        }
        if file.has_data() {
            // v2 puts every file with data on a piece boundary: the pads must add up to the
            // gap, and not a byte more.
            let gap = offset - data_end;
            if !offset.is_multiple_of(piece_length) || gap >= piece_length {
                return Err(MetaV2Error::HybridBadAlignment {
                    path: file.display_path(),
                });
            }
            offset = offset.saturating_add(details.len);
            data_end = offset;
        } else {
            offset = offset.saturating_add(details.len);
        }
    }
    if v1_files != v2.files.len() {
        return Err(MetaV2Error::HybridFileCountMismatch {
            v1: v1_files,
            v2: v2.files.len(),
        });
    }
    // A pad after the last file is optional, but one that is there must end on a boundary.
    if offset > data_end
        && (!offset.is_multiple_of(piece_length) || offset - data_end >= piece_length)
    {
        return Err(MetaV2Error::HybridBadAlignment {
            path: "(trailing padding)".to_owned(),
        });
    }
    return Ok(());
}

/// The result of validating a whole `.torrent` file that declares `meta version` 2.
#[derive(Debug)]
pub struct ValidatedTorrentFileV2 {
    pub v2: ValidatedTorrentMetaV2Info,
    /// The torrent also has the v1 fields, and they agree with the v2 half.
    pub hybrid: bool,
}

/// Validate a v2 or hybrid `.torrent` file: its v2 half with its piece layers and, if it has
/// the v1 fields, the consistency of the two halves.
///
/// A v2-only torrent that is valid is returned as such (`hybrid: false`); refusing to
/// transfer it is the caller's decision.
pub fn validate_torrent_file(buf: &[u8]) -> Result<ValidatedTorrentFileV2, MetaV2Error> {
    let buf = trim_trailing_whitespace(buf);
    let parts = split_torrent_file(buf)?;
    let v2 = validate_v2_info(parts.info_bytes, parts.piece_layers.as_ref())?;
    if !info_has_v1_fields(parts.info_bytes) {
        return Ok(ValidatedTorrentFileV2 { v2, hybrid: false });
    }
    let v1: crate::torrent_metainfo::TorrentMetaV1<ByteBuf<'_>> =
        bencode::from_bytes(buf).map_err(|e| MetaV2Error::HybridV1Unusable(e.to_string()))?;
    check_hybrid_consistency(&v1.info.data, &v2)?;
    return Ok(ValidatedTorrentFileV2 { v2, hybrid: true });
}

/// Validate the v2 half of a hybrid's info dict that arrived without the `.torrent` around it
/// (magnet metadata): no piece layers, and consistency with the already parsed v1 half.
pub fn validate_hybrid_info<B: AsRef<[u8]>>(
    info_bytes: &[u8],
    v1: &TorrentMetaV1Info<B>,
) -> Result<ValidatedTorrentMetaV2Info, MetaV2Error> {
    let v2 = validate_v2_info(info_bytes, None)?;
    check_hybrid_consistency(v1, &v2)?;
    return Ok(v2);
}

/// Whether the info dict has the v1 `pieces` field.
fn info_has_v1_fields(info_bytes: &[u8]) -> bool {
    return match bencode::from_bytes::<Value<'_>>(info_bytes) {
        Ok(Value::Dict(info)) => dict_get(&info, b"pieces").is_some(),
        _ => false,
    };
}

#[cfg(test)]
mod tests;
