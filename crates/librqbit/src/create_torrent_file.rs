#![allow(clippy::needless_return)]
// Lint baseline: nesting predates the limit; remove when refactored.
#![expect(clippy::excessive_nesting)]

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{BufWriter, Read};
use std::path::{Path, PathBuf};

use anyhow::Context;
use bencode::raw_value::RawValue;
use bencode::{ByteBuf, WithRawBytes, bencode_serialize_to_writer};
use buffers::ByteBufOwned;
use bytes::Bytes;
use librqbit_core::Id20;
use librqbit_core::info_hash::{InfoHashes, META_VERSION_V2, TorrentVersion};
use librqbit_core::magnet::Magnet;
use librqbit_core::merkle::{self, BLOCK_SIZE, Hash};
use librqbit_core::torrent_metainfo::{TorrentMetaV1File, TorrentMetaV1Info, TorrentMetaV1Owned};
use librqbit_core::torrent_metainfo_v2::{MAX_PIECE_LENGTH, MIN_PIECE_LENGTH};
use serde_derive::Serialize;
use sha1w::{ISha1, ISha256};
use tracing::warn;

use crate::spawn_utils::BlockingSpawner;

/// Options for creating a torrent.
///
/// All BEP 47 options are off by default, so the produced torrent (and its info hash) is the
/// same as without BEP 47 support.
#[derive(Debug, Clone, Default)]
pub struct CreateTorrentOptions<'a> {
    pub name: Option<&'a str>,
    pub trackers: Vec<String>,
    pub piece_length: Option<u32>,

    /// BEP 47 padding files: in multi-file torrents, insert a padding file (`attr` = `p`,
    /// `path` = `.pad/<len>`) after every file that doesn't end on a piece boundary, so that the
    /// next file starts piece-aligned. The last file is never padded, nor are files followed
    /// only by zero-length entries, and single-file torrents never get padding.
    pub pad_files: bool,

    /// BEP 47 `attr` flags derived from the filesystem: `x` for files with any execute
    /// permission bit set (Unix only) and `h` for files whose name starts with a `.`.
    /// Only the file name is looked at for `h`, not parent directories.
    pub file_attributes: bool,

    /// BEP 47 `sha1` hint: store the SHA-1 of the contents of every regular file (without any
    /// padding).
    pub file_sha1: bool,

    /// BEP 47 symlinks. Symlinks found inside the directory being shared are added to the torrent
    /// (`attr` = `l`, `length` = 0, `symlink path` = target relative to the torrent root), provided
    /// that their fully resolved target is a regular file or directory located inside that
    /// directory. Symlinks pointing outside of it, to something else, or that are broken or
    /// cyclic are skipped with a warning. Symlinks never occupy piece space. When off, all
    /// symlinks are skipped silently.
    pub include_symlinks: bool,

    /// Which protocol version(s) the torrent is for. Default: [`TorrentVersion::V1`], whose
    /// output is the same as without BEP 52 support.
    ///
    /// - `V2` (BEP 52): `meta version` 2, a `file tree` with a `pieces root` per file and the
    ///   `piece layers` of files longer than a piece. Files are in tree order (sorted path
    ///   bytes). No padding files, `pad_files` and `file_sha1` have no effect.
    /// - `Hybrid`: both halves in one info dict, from one pass over the data. The v1 half has
    ///   BEP 47 padding files after every file with data that doesn't end on a piece boundary
    ///   and is followed by more data (like `pad_files`, which is implied), so that it has the
    ///   piece alignment of v2. There is no padding after the last file. Files are in tree
    ///   order in both halves.
    ///
    /// For `V2` and `Hybrid` the piece length must be a power of two between 16 KiB and 1 GiB.
    pub version: TorrentVersion,
}

/// What is wrong with the options of a torrent to create.
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum CreateTorrentError {
    #[error(
        "invalid piece length {0} for a {1} torrent: it must be a power of two between 16 KiB and 1 GiB"
    )]
    InvalidPieceLength(u32, TorrentVersion),
}

enum InputKind {
    File,
    Symlink {
        /// Resolved target, relative to the torrent root.
        target: Vec<ByteBufOwned>,
    },
}

struct InputEntry<'a> {
    path: Cow<'a, Path>,
    kind: InputKind,
}

fn path_to_components(p: &Path) -> Vec<ByteBufOwned> {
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

fn walk_dir_find_paths<'a>(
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

fn compute_info_hash(t: &TorrentMetaV1Info<ByteBufOwned>) -> anyhow::Result<(Id20, Bytes)> {
    let mut writer = BufWriter::new(Vec::new());
    bencode_serialize_to_writer(t, &mut writer)?;
    let bytes: Bytes = writer
        .into_inner()
        .map_err(|_| anyhow::anyhow!("into_inner errored"))?
        .into();
    let hash = Id20::new({
        let mut h = sha1w::Sha1::new();
        h.update(&bytes);
        h.finish()
    });
    Ok((hash, bytes))
}

fn choose_piece_length(_input_files: &[InputEntry<'_>]) -> u32 {
    // TODO: make this smarter or smth
    2 * 1024 * 1024
}

fn osstr_to_bytes(o: &OsStr) -> Vec<u8> {
    o.to_str().unwrap().to_owned().into_bytes()
}

/// Compute BEP 47 `attr` flags for a regular file. Returns `None` if there are none.
fn file_attr(path: &Path) -> Option<ByteBufOwned> {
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

fn hidden_attr(path: &Path) -> bool {
    return path
        .file_name()
        .is_some_and(|n| n.as_encoded_bytes().starts_with(b"."));
}

/// Accumulates data into pieces and their SHA-1 hashes.
struct PieceHasher {
    piece_length: u32,
    filled: u32,
    checksum: sha1w::Sha1,
    hashes: Vec<u8>,
    /// Absolute offset in the torrent's flat byte space.
    offset: u64,
}

impl PieceHasher {
    fn new(piece_length: u32) -> Self {
        return Self {
            piece_length,
            filled: 0,
            checksum: sha1w::Sha1::new(),
            hashes: Vec::new(),
            offset: 0,
        };
    }

    fn update(&mut self, mut data: &[u8]) {
        self.offset += data.len() as u64;
        while !data.is_empty() {
            let room = self.piece_length - self.filled;
            let take = u32::try_from(data.len()).map_or(room, |l| l.min(room));
            let (chunk, rest) = data.split_at(take as usize);
            self.checksum.update(chunk);
            self.filled += take;
            data = rest;
            if self.filled == self.piece_length {
                let checksum = std::mem::replace(&mut self.checksum, sha1w::Sha1::new());
                self.hashes.extend_from_slice(&checksum.finish());
                self.filled = 0;
            }
        }
    }

    /// Feed `len` zero bytes (padding).
    fn update_zeros(&mut self, mut len: u64) {
        const ZEROS: [u8; 8192] = [0; 8192];
        while len > 0 {
            let n = usize::try_from(len).map_or(ZEROS.len(), |l| l.min(ZEROS.len()));
            self.update(&ZEROS[..n]);
            len -= ZEROS[..n].len() as u64;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.filled > 0 {
            self.hashes.extend_from_slice(&self.checksum.finish());
        }
        return self.hashes;
    }
}

/// The BEP 52 hashes of one file, from a single pass over its data.
struct FileMerkle {
    piece_length: u64,
    /// Leaves in a piece.
    width: usize,
    length: u64,
    block: sha1w::Sha256,
    block_filled: usize,
    /// Leaves of the piece being filled.
    pending: Vec<Hash>,
    /// Roots of the full pieces so far.
    layer: Vec<Hash>,
}

/// What [`FileMerkle`] found out about a file.
struct FileMerkleResult {
    /// `None` for an empty file.
    root: Option<Hash>,
    /// The concatenated piece layer, for files longer than a piece.
    layer: Option<Vec<u8>>,
}

impl FileMerkle {
    fn new(piece_length: u32) -> Self {
        return Self {
            piece_length: piece_length as u64,
            width: piece_length as usize / BLOCK_SIZE,
            length: 0,
            block: sha1w::Sha256::new(),
            block_filled: 0,
            pending: Vec::new(),
            layer: Vec::new(),
        };
    }

    fn finish_block(&mut self) {
        let block = std::mem::replace(&mut self.block, sha1w::Sha256::new());
        self.block_filled = 0;
        self.pending.push(block.finish());
        if self.pending.len() == self.width {
            self.layer.push(merkle::root_from_leaves(&self.pending));
            self.pending.clear();
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.length += data.len() as u64;
        while !data.is_empty() {
            let take = data.len().min(BLOCK_SIZE - self.block_filled);
            let (chunk, rest) = data.split_at(take);
            self.block.update(chunk);
            self.block_filled += take;
            data = rest;
            if self.block_filled == BLOCK_SIZE {
                self.finish_block();
            }
        }
    }

    fn finish(mut self) -> anyhow::Result<FileMerkleResult> {
        if self.block_filled > 0 {
            self.finish_block();
        }
        if self.length == 0 {
            return Ok(FileMerkleResult {
                root: None,
                layer: None,
            });
        }
        if self.layer.is_empty() {
            // Shorter than a piece: the tree is only padded to a power of two.
            return Ok(FileMerkleResult {
                root: Some(merkle::root_from_leaves(&self.pending)),
                layer: None,
            });
        }
        if !self.pending.is_empty() {
            // The last piece is partial: its leaves are padded to the width of a piece.
            let last = merkle::piece_layer_from_leaves(&self.pending, self.piece_length)?;
            self.layer.extend(last);
        }
        if self.layer.len() == 1 {
            // Exactly one piece: no layer.
            return Ok(FileMerkleResult {
                root: Some(self.layer[0]),
                layer: None,
            });
        }
        let root = merkle::root_from_piece_layer(&self.layer, self.length, self.piece_length)?;
        return Ok(FileMerkleResult {
            root: Some(root),
            layer: Some(self.layer.concat()),
        });
    }
}

/// A file (or symlink) of the v2 `file tree`.
struct V2Entry {
    path: Vec<ByteBufOwned>,
    length: u64,
    root: Option<Hash>,
    attr: Option<ByteBufOwned>,
    symlink_path: Option<Vec<ByteBufOwned>>,
}

/// What a file's `""` entry holds.
#[derive(Serialize)]
struct V2Leaf {
    #[serde(skip_serializing_if = "Option::is_none")]
    attr: Option<ByteBufOwned>,
    length: u64,
    #[serde(rename = "pieces root", skip_serializing_if = "Option::is_none")]
    pieces_root: Option<ByteBufOwned>,
    #[serde(rename = "symlink path", skip_serializing_if = "Option::is_none")]
    symlink_path: Option<Vec<ByteBufOwned>>,
}

/// The v2 `file tree`. The bencode serializer writes dict keys in sorted order, and this keeps
/// directories in `BTreeMap`s, so the order is the sorted raw path bytes, depth first.
enum FileTreeNode {
    Dir(BTreeMap<ByteBufOwned, FileTreeNode>),
    File(V2Leaf),
}

impl serde::Serialize for FileTreeNode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        match self {
            FileTreeNode::Dir(children) => return serializer.collect_map(children.iter()),
            FileTreeNode::File(leaf) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry(&ByteBufOwned::default(), leaf)?;
                return map.end();
            }
        }
    }
}

fn build_file_tree(entries: &[V2Entry]) -> anyhow::Result<FileTreeNode> {
    let mut root = BTreeMap::new();
    for entry in entries {
        let (name, dirs) = entry
            .path
            .split_last()
            .context("internal error: a file with an empty path")?;
        let mut dir = &mut root;
        for component in dirs {
            let node = dir
                .entry(component.clone())
                .or_insert_with(|| FileTreeNode::Dir(BTreeMap::new()));
            dir = match node {
                FileTreeNode::Dir(children) => children,
                FileTreeNode::File(_) => {
                    anyhow::bail!("{:?} is both a file and a directory", component)
                }
            };
        }
        let leaf = V2Leaf {
            attr: entry.attr.clone(),
            length: entry.length,
            pieces_root: entry.root.map(|r| ByteBufOwned::from(&r[..])),
            symlink_path: entry.symlink_path.clone(),
        };
        if dir.insert(name.clone(), FileTreeNode::File(leaf)).is_some() {
            anyhow::bail!("{:?} is listed twice", name);
        }
    }
    return Ok(FileTreeNode::Dir(root));
}

/// The info dict of a v2 or hybrid torrent. Field order doesn't matter: the serializer sorts
/// the keys.
#[derive(Serialize)]
struct CreatedInfo<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    attr: Option<&'a ByteBufOwned>,
    #[serde(rename = "file tree")]
    file_tree: &'a FileTreeNode,
    #[serde(skip_serializing_if = "Option::is_none")]
    files: Option<&'a Vec<TorrentMetaV1File<ByteBufOwned>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    length: Option<u64>,
    #[serde(rename = "meta version")]
    meta_version: u32,
    name: &'a ByteBufOwned,
    #[serde(rename = "piece length")]
    piece_length: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pieces: Option<&'a ByteBufOwned>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha1: Option<&'a ByteBufOwned>,
}

fn check_piece_length(
    piece_length: u32,
    version: TorrentVersion,
) -> Result<(), CreateTorrentError> {
    if version == TorrentVersion::V1 {
        return Ok(());
    }
    let len = piece_length as u64;
    if !len.is_power_of_two() || !(MIN_PIECE_LENGTH..=MAX_PIECE_LENGTH).contains(&len) {
        return Err(CreateTorrentError::InvalidPieceLength(
            piece_length,
            version,
        ));
    }
    return Ok(());
}

/// The v2 half of what was read.
struct V2Part {
    files: Vec<V2Entry>,
    /// Piece layer per pieces root.
    piece_layers: BTreeMap<Hash, Vec<u8>>,
}

struct CreateTorrentRawResult {
    /// The v1 half. For a v2-only torrent a stub with the name, piece length and
    /// `meta version` only (no `pieces`).
    info: TorrentMetaV1Info<ByteBufOwned>,
    v2: Option<V2Part>,
    version: TorrentVersion,
    output_folder: PathBuf,
}

#[expect(clippy::too_many_lines)]
async fn create_torrent_raw<'a>(
    path: &'a Path,
    options: CreateTorrentOptions<'a>,
    spawner: &BlockingSpawner,
) -> anyhow::Result<CreateTorrentRawResult> {
    path.try_exists()
        .with_context(|| format!("path {path:?} doesn't exist"))?;
    let basename = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("cannot determine basename of {path:?}"))?;
    let is_dir = path.is_dir();
    let single_file_mode = !is_dir;
    let name: ByteBufOwned = match options.name {
        Some(name) => name.as_bytes().into(),
        None => osstr_to_bytes(basename).into(),
    };
    let output_folder: PathBuf;

    let mut input_files: Vec<InputEntry<'a>> = Default::default();
    if is_dir {
        output_folder = path.to_owned();
        walk_dir_find_paths(path, options.include_symlinks, &mut input_files)
            .with_context(|| format!("error walking {path:?}"))?;
    } else {
        output_folder = path
            .canonicalize()?
            .parent()
            .context("single file has no parent")?
            .to_path_buf();
        input_files.push(InputEntry {
            path: Cow::Borrowed(path),
            kind: InputKind::File,
        });
    }

    let piece_length = options
        .piece_length
        .unwrap_or_else(|| choose_piece_length(&input_files));
    let version = options.version;
    check_piece_length(piece_length, version)?;
    let with_v1 = version != TorrentVersion::V2;
    let with_v2 = version != TorrentVersion::V1;
    // A hybrid needs the padding for v2's piece alignment. A v2 tree has no padding.
    let pad_files = with_v1 && (options.pad_files || version == TorrentVersion::Hybrid);
    let file_sha1_enabled = with_v1 && options.file_sha1;
    if with_v2 {
        // Tree order: sorted raw path bytes, depth first, in both halves of a hybrid. This is
        // not the order of the joined paths ("a/b" comes before "a.txt").
        let mut keyed = input_files
            .into_iter()
            .map(|entry| {
                let key = if single_file_mode {
                    Vec::new()
                } else {
                    let rel = entry
                        .path
                        .strip_prefix(path)
                        .context("internal error, can't strip prefix")?;
                    path_to_components(rel)
                };
                Ok((key, entry))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        keyed.sort_by(|a, b| a.0.cmp(&b.0));
        input_files = keyed.into_iter().map(|(_, entry)| entry).collect();
    }

    // Calculate hashes etc.
    const READ_SIZE: u32 = 8192; // todo: twea
    let mut read_buf = vec![0; READ_SIZE as usize];

    let _permit = spawner.semaphore().acquire_owned().await?;

    let mut length = 0;
    let mut hasher = with_v1.then(|| PieceHasher::new(piece_length));
    let mut v2_files: Vec<V2Entry> = Vec::new();
    let mut piece_layers: BTreeMap<Hash, Vec<u8>> = BTreeMap::new();
    let mut output_files: Vec<TorrentMetaV1File<ByteBufOwned>> = Vec::new();
    let mut single_file_attr: Option<ByteBufOwned> = None;
    let mut single_file_sha1: Option<ByteBufOwned> = None;
    // Padding to insert at (index in output_files, length), if more data follows.
    let mut pending_padding: Option<(usize, u64)> = None;

    'outer: for entry in input_files {
        let filename = &*entry.path;
        let rel_path = if single_file_mode {
            Vec::new()
        } else {
            let rel = filename
                .strip_prefix(path)
                .context("internal error, can't strip prefix")?;
            path_to_components(rel)
        };

        let target = match entry.kind {
            InputKind::File => None,
            InputKind::Symlink { target } => Some(target),
        };
        if let Some(target) = target {
            // Symlinks take no piece space.
            let attr = if options.file_attributes && hidden_attr(filename) {
                b"lh".to_vec()
            } else {
                b"l".to_vec()
            };
            if with_v2 {
                v2_files.push(V2Entry {
                    path: rel_path.clone(),
                    length: 0,
                    root: None,
                    attr: Some(attr.clone().into()),
                    symlink_path: Some(target.clone()),
                });
            }
            if with_v1 {
                output_files.push(TorrentMetaV1File {
                    length: 0,
                    path: Some(rel_path),
                    attr: Some(attr.into()),
                    sha1: None,
                    symlink_path: Some(target),
                });
            }
            continue 'outer;
        }

        length = 0;
        let mut file_sha1 = file_sha1_enabled.then(sha1w::Sha1::new);
        let mut file_merkle = with_v2.then(|| FileMerkle::new(piece_length));
        let mut fd = std::io::BufReader::new(
            std::fs::File::open(filename).with_context(|| format!("error opening {filename:?}"))?,
        );

        loop {
            // NOTE: we can't use the semaphore as Sha1 isn't Send at least on OSX.
            let size = spawner
                .block_in_place(|| fd.read(&mut read_buf))
                .with_context(|| format!("error reading {filename:?}"))?;

            // EOF: swap file
            if size == 0 {
                let attr = if options.file_attributes {
                    file_attr(filename)
                } else {
                    None
                };
                let sha1 = file_sha1.map(|h| ByteBufOwned::from(h.finish().to_vec()));
                if let Some(file_merkle) = file_merkle.take() {
                    let merkle = file_merkle
                        .finish()
                        .with_context(|| format!("error hashing {filename:?}"))?;
                    if let (Some(root), Some(layer)) = (merkle.root, merkle.layer) {
                        piece_layers.insert(root, layer);
                    }
                    v2_files.push(V2Entry {
                        path: if single_file_mode {
                            vec![name.clone()]
                        } else {
                            rel_path.clone()
                        },
                        length,
                        root: merkle.root,
                        attr: attr.clone(),
                        symlink_path: None,
                    });
                }
                if single_file_mode {
                    single_file_attr = attr;
                    single_file_sha1 = sha1;
                } else if with_v1 {
                    if pad_files
                        && length > 0
                        && let Some(hasher) = hasher.as_ref()
                    {
                        let rem = hasher.offset % piece_length as u64;
                        if rem != 0 {
                            pending_padding =
                                Some((output_files.len() + 1, piece_length as u64 - rem));
                        }
                    }
                    output_files.push(TorrentMetaV1File {
                        length,
                        path: Some(rel_path),
                        attr,
                        sha1,
                        symlink_path: None,
                    });
                }
                continue 'outer;
            }

            // Real data follows the pending padding, so materialize it now.
            if let Some((idx, pad_len)) = pending_padding.take() {
                output_files.insert(
                    idx,
                    TorrentMetaV1File {
                        length: pad_len,
                        path: Some(vec![
                            b".pad"[..].into(),
                            pad_len.to_string().into_bytes().into(),
                        ]),
                        attr: Some(b"p"[..].into()),
                        sha1: None,
                        symlink_path: None,
                    },
                );
                if let Some(hasher) = hasher.as_mut() {
                    hasher.update_zeros(pad_len);
                }
            }

            length += size as u64;
            if let Some(hasher) = hasher.as_mut() {
                hasher.update(&read_buf[..size]);
            }
            if let Some(file_merkle) = file_merkle.as_mut() {
                file_merkle.update(&read_buf[..size]);
            }
            if let Some(h) = file_sha1.as_mut() {
                h.update(&read_buf[..size]);
            }
        }
    }

    let v2 = with_v2.then_some(V2Part {
        files: v2_files,
        piece_layers,
    });
    return Ok(CreateTorrentRawResult {
        info: TorrentMetaV1Info {
            name: Some(name),
            pieces: hasher.map(|h| h.finish()).unwrap_or_default().into(),
            piece_length,
            length: if with_v1 && single_file_mode {
                Some(length)
            } else {
                None
            },
            md5sum: None,
            files: if with_v1 && !single_file_mode {
                Some(output_files)
            } else {
                None
            },
            attr: single_file_attr,
            sha1: single_file_sha1,
            symlink_path: None,
            private: false,
            meta_version: with_v2.then_some(META_VERSION_V2),
        },
        v2,
        version,
        output_folder,
    });
}

pub struct CreateTorrentResult {
    /// The torrent. For a v2-only torrent, `info.data` is a stub that has no v1 fields (an
    /// empty `pieces`, no files), `info.raw_bytes` is always the exact info dict and
    /// `info_hash` is [`InfoHashes::primary`].
    pub meta: TorrentMetaV1Owned,
    pub output_folder: PathBuf,
    info_hashes: InfoHashes,
    /// The `piece layers` of a v2 or hybrid torrent, by pieces root.
    piece_layers: BTreeMap<Hash, Vec<u8>>,
}

impl std::fmt::Debug for CreateTorrentResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        return f
            .debug_struct("CreateTorrentResult")
            .field("info_hashes", &self.info_hashes)
            .field("output_folder", &self.output_folder)
            .field("meta", &self.meta)
            .finish_non_exhaustive();
    }
}

#[derive(Serialize)]
struct TorrentFileV2Out<'a> {
    #[serde(rename = "announce-list", skip_serializing_if = "Vec::is_empty")]
    announce_list: Vec<Vec<ByteBufOwned>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    encoding: Option<&'a ByteBufOwned>,
    info: RawValue<&'a [u8]>,
    #[serde(rename = "piece layers")]
    piece_layers: PieceLayersOut<'a>,
}

struct PieceLayersOut<'a>(&'a BTreeMap<Hash, Vec<u8>>);

impl serde::Serialize for PieceLayersOut<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        return serializer.collect_map(
            self.0
                .iter()
                .map(|(root, layer)| (ByteBuf(root), ByteBuf(layer))),
        );
    }
}

impl CreateTorrentResult {
    pub fn as_info(&self) -> &TorrentMetaV1Owned {
        &self.meta
    }

    /// The 20 byte key of the torrent: the v1 info hash, or for a v2-only torrent the truncated
    /// v2 one. See [`InfoHashes::primary`].
    pub fn info_hash(&self) -> Id20 {
        self.meta.info_hash
    }

    pub fn info_hashes(&self) -> InfoHashes {
        self.info_hashes
    }

    pub fn version(&self) -> TorrentVersion {
        self.info_hashes.version()
    }

    /// `btih` for v1 and hybrid, `btmh` for v2 and hybrid.
    pub fn as_magnet(&self) -> Magnet {
        let trackers = self
            .meta
            .iter_announce()
            .map(|i| std::str::from_utf8(i.as_ref()).unwrap().to_owned())
            .collect();
        return Magnet::new(self.info_hashes.v1(), self.info_hashes.v2(), trackers, None)
            .expect("InfoHashes has at least one hash");
    }

    /// The `.torrent` file. For v2 and hybrid torrents it has the `piece layers`.
    pub fn as_bytes(&self) -> anyhow::Result<Bytes> {
        let mut b = Vec::new();
        if self.info_hashes.v2().is_some() {
            let out = TorrentFileV2Out {
                announce_list: self.meta.announce_list.clone(),
                encoding: self.meta.encoding.as_ref(),
                info: RawValue(self.meta.info.raw_bytes.as_ref()),
                piece_layers: PieceLayersOut(&self.piece_layers),
            };
            bencode_serialize_to_writer(&out, &mut b).context("error serializing torrent")?;
        } else {
            bencode_serialize_to_writer(&self.meta, &mut b).context("error serializing torrent")?;
        }
        Ok(b.into())
    }
}

/// The exact bytes of the info dict and its hashes.
fn serialize_created_info(
    res: &CreateTorrentRawResult,
) -> anyhow::Result<(InfoHashes, Bytes, BTreeMap<Hash, Vec<u8>>)> {
    let Some(v2) = res.v2.as_ref() else {
        let (hash, bytes) = compute_info_hash(&res.info)?;
        return Ok((InfoHashes::from_v1(hash), bytes, BTreeMap::new()));
    };
    let info = &res.info;
    let hybrid = res.version == TorrentVersion::Hybrid;
    let file_tree = build_file_tree(&v2.files)?;
    let created = CreatedInfo {
        attr: info.attr.as_ref().filter(|_| hybrid),
        file_tree: &file_tree,
        files: info.files.as_ref().filter(|_| hybrid),
        length: info.length.filter(|_| hybrid),
        meta_version: META_VERSION_V2,
        name: info.name.as_ref().context("internal error: no name")?,
        piece_length: info.piece_length,
        pieces: hybrid.then_some(&info.pieces),
        sha1: info.sha1.as_ref().filter(|_| hybrid),
    };
    let mut bytes = Vec::new();
    bencode_serialize_to_writer(&created, &mut bytes)?;
    let hashes = InfoHashes::from_info_bytes(&bytes, hybrid, Some(META_VERSION_V2))?;
    return Ok((hashes, bytes.into(), v2.piece_layers.clone()));
}

pub async fn create_torrent<'a>(
    path: &'a Path,
    options: CreateTorrentOptions<'a>,
    spawner: &BlockingSpawner,
) -> anyhow::Result<CreateTorrentResult> {
    let trackers = options
        .trackers
        .iter()
        .map(|t| ByteBufOwned::from(t.as_bytes()))
        .collect();
    let res = create_torrent_raw(path, options, spawner).await?;
    let (info_hashes, bytes, piece_layers) =
        serialize_created_info(&res).context("error computing info hash")?;
    Ok(CreateTorrentResult {
        meta: TorrentMetaV1Owned {
            nodes: Vec::new(),
            announce: None,
            announce_list: vec![trackers],
            info: WithRawBytes {
                data: res.info,
                raw_bytes: ByteBufOwned(bytes),
            },
            comment: None,
            created_by: None,
            encoding: Some(b"utf-8"[..].into()),
            publisher: None,
            publisher_url: None,
            creation_date: None,
            info_hash: info_hashes.primary(),
        },
        output_folder: res.output_folder,
        info_hashes,
        piece_layers,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::cast_possible_truncation)]

    use std::path::Path;

    use clone_to_owned::CloneToOwned;
    use librqbit_core::info_hash::TorrentVersion;
    use librqbit_core::merkle::{self, Hash};
    use librqbit_core::torrent_metainfo::{TorrentMetaV1Owned, torrent_from_bytes};
    use librqbit_core::torrent_metainfo_v2::{ValidatedTorrentFileV2, validate_torrent_file};
    use sha1w::ISha1;
    use tempfile::TempDir;

    use crate::{
        AddTorrent, AddTorrentOptions, CreateTorrentOptions, CreateTorrentResult, Session,
        create_torrent, spawn_utils::BlockingSpawner,
    };

    async fn create(
        dir: &Path,
        piece_length: u32,
        f: impl FnOnce(&mut CreateTorrentOptions<'_>),
    ) -> CreateTorrentResult {
        let mut opts = CreateTorrentOptions {
            name: Some("t"),
            piece_length: Some(piece_length),
            ..Default::default()
        };
        f(&mut opts);
        return create_torrent(dir, opts, &BlockingSpawner::new(1))
            .await
            .unwrap();
    }

    fn content(len: usize, seed: u32) -> Vec<u8> {
        return (0..len as u32)
            .map(|i| (i.wrapping_mul(7).wrapping_add(seed) % 251) as u8)
            .collect();
    }

    fn sha1(data: &[u8]) -> [u8; 20] {
        let mut h = sha1w::Sha1::new();
        h.update(data);
        return h.finish();
    }

    /// Parse and validate, returning (path, len, attr) per entry.
    fn entries(t: &CreateTorrentResult) -> Vec<(String, u64, String)> {
        let bytes = t.as_bytes().unwrap();
        let parsed: TorrentMetaV1Owned = torrent_from_bytes(&bytes).unwrap().clone_to_owned(None);
        assert_eq!(parsed.info_hash, t.info_hash());
        let validated = parsed.info.data.validate().unwrap();
        return validated
            .iter_file_details()
            .map(|d| {
                let a = d.attrs();
                let mut attr = String::new();
                if a.executable {
                    attr.push('x');
                }
                if a.hidden {
                    attr.push('h');
                }
                if a.symlink {
                    attr.push('l');
                }
                if a.padding {
                    attr.push('p');
                }
                (d.filename.to_string(), d.len, attr)
            })
            .collect();
    }

    #[tokio::test]
    async fn test_create_torrent() {
        use crate::tests::test_util;

        let dir = test_util::create_default_random_dir_with_torrents(
            3,
            1000 * 1000,
            Some("rqbit_test_create_torrent"),
        );
        let torrent = create_torrent(dir.path(), Default::default(), &BlockingSpawner::new(1))
            .await
            .unwrap();

        let bytes = torrent.as_bytes().unwrap();

        let deserialized = torrent_from_bytes(&bytes).unwrap();
        assert_eq!(torrent.info_hash(), deserialized.info_hash);
    }

    /// Info hash computed with the code before BEP 47 options were added.
    #[tokio::test]
    async fn test_default_options_info_hash_is_stable() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.bin"), content(100_000, 3)).unwrap();
        let t = create(dir.path(), 16384, |o| o.name = Some("golden")).await;
        assert_eq!(
            t.info_hash().as_string(),
            "943cc223d287e3ebd1b9028dd50ae217d1b6687e"
        );
    }

    /// Multi-file defaults, checked against an independently constructed bencoded info dict.
    #[tokio::test]
    async fn test_default_options_multi_file_bytes() {
        let dir = TempDir::new().unwrap();
        let files: [(&str, Vec<u8>); 3] = [
            ("a.bin", content(5000, 1)),
            ("sub/b.bin", content(1234, 2)),
            ("empty", Vec::new()),
        ];
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        for (n, c) in &files {
            std::fs::write(dir.path().join(n), c).unwrap();
        }
        let t = create(dir.path(), 1024, |_| {}).await;
        let info = &t.as_info().info.data;

        // Rebuild what the info dict has to look like, in the order the files were emitted.
        let mut flat = Vec::new();
        let mut files_bencode = Vec::new();
        for f in info.files.as_ref().unwrap() {
            let comps = f.path.as_ref().unwrap();
            let name: Vec<u8> = comps
                .iter()
                .flat_map(|c| {
                    format!("{}:", c.0.len())
                        .into_bytes()
                        .into_iter()
                        .chain(c.0.to_vec())
                })
                .collect();
            let content = std::fs::read(
                dir.path().join(
                    comps
                        .iter()
                        .map(|c| String::from_utf8(c.0.to_vec()).unwrap())
                        .collect::<Vec<_>>()
                        .join("/"),
                ),
            )
            .unwrap();
            assert_eq!(f.length, content.len() as u64);
            assert!(f.attr.is_none() && f.sha1.is_none() && f.symlink_path.is_none());
            flat.extend_from_slice(&content);
            files_bencode
                .extend_from_slice(format!("d6:lengthi{}e4:pathl", content.len()).as_bytes());
            files_bencode.extend_from_slice(&name);
            files_bencode.extend_from_slice(b"ee");
        }
        assert_eq!(info.files.as_ref().unwrap().len(), 3);
        let pieces: Vec<u8> = flat.chunks(1024).flat_map(sha1).collect();
        let mut expected = b"d5:filesl".to_vec();
        expected.extend_from_slice(&files_bencode);
        expected.extend_from_slice(b"e4:name1:t12:piece lengthi1024e6:pieces");
        expected.extend_from_slice(format!("{}:", pieces.len()).as_bytes());
        expected.extend_from_slice(&pieces);
        expected.extend_from_slice(b"e");
        assert_eq!(t.as_info().info.raw_bytes.as_ref(), &expected[..]);
        assert_eq!(t.info_hash().0, sha1(&expected));
    }

    #[tokio::test]
    async fn test_piece_aligned_total_has_no_extra_piece() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.bin"), content(2048, 1)).unwrap();
        let t = create(dir.path(), 1024, |_| {}).await;
        assert_eq!(t.as_info().info.data.pieces.as_ref().len(), 40);
    }

    fn padded_tree() -> TempDir {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("a.bin"), content(2500, 1)).unwrap(); // 2500 % 1024 = 452
        std::fs::write(dir.path().join("sub/b.bin"), content(2048, 2)).unwrap(); // aligned, no pad
        std::fs::write(dir.path().join("empty"), []).unwrap();
        std::fs::write(dir.path().join("c.bin"), content(100, 3)).unwrap();
        std::fs::write(dir.path().join("last.bin"), content(777, 4)).unwrap(); // last, no pad
        return dir;
    }

    #[tokio::test]
    async fn test_padding_files() {
        const PL: u32 = 1024;
        let dir = padded_tree();
        let t = create(dir.path(), PL, |o| o.pad_files = true).await;
        let info = &t.as_info().info.data;
        let files = info.files.as_ref().unwrap();

        // Walk the entries, rebuilding the byte stream with zero-filled gaps.
        let mut stream = Vec::new();
        let mut real_files = 0;
        for (i, f) in files.iter().enumerate() {
            let comps: Vec<String> = f
                .path
                .as_ref()
                .unwrap()
                .iter()
                .map(|c| String::from_utf8(c.0.to_vec()).unwrap())
                .collect();
            if f.attr.as_ref().is_some_and(|a| a.0.as_ref() == b"p") {
                assert_eq!(comps[0], ".pad");
                assert_eq!(comps[1], f.length.to_string());
                // Padding fills the previous file up to a piece boundary.
                assert_eq!(stream.len() as u64 % PL as u64, PL as u64 - f.length);
                stream.extend(std::iter::repeat_n(0u8, f.length as usize));
                assert_eq!(stream.len() % PL as usize, 0);
                assert!(i + 1 < files.len(), "no padding after the last file");
            } else {
                real_files += 1;
                if real_files > 1 && f.length > 0 {
                    assert_eq!(stream.len() % PL as usize, 0, "{comps:?} not aligned");
                }
                let c = std::fs::read(dir.path().join(comps.join("/"))).unwrap();
                assert_eq!(c.len() as u64, f.length);
                stream.extend_from_slice(&c);
            }
        }
        assert_eq!(real_files, 5);
        // a.bin (2500) and c.bin (100) are followed by data and unaligned, so they get padded
        // (unless they're last in walk order); only one of 2 pads might be absent.
        assert!(files.iter().filter(|f| f.attr.is_some()).count() >= 1);
        for f in files.iter().filter(|f| f.attr.is_some()) {
            assert_eq!(f.attr.as_ref().unwrap().0.as_ref(), b"p");
            assert!(f.length > 0 && f.length < PL as u64);
        }

        let expected_pieces: Vec<u8> = stream.chunks(PL as usize).flat_map(sha1).collect();
        assert_eq!(info.pieces.as_ref(), &expected_pieces[..]);

        // Round trip + validation.
        let e = entries(&t);
        assert_eq!(e.len(), files.len());
    }

    #[tokio::test]
    async fn test_padding_goes_right_after_the_padded_file() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("a"), content(1500, 1)).unwrap();
        std::fs::write(dir.path().join("b"), content(10, 2)).unwrap();
        let t = create(dir.path(), 1024, |o| o.pad_files = true).await;
        let e = entries(&t);
        assert_eq!(e.len(), 3);
        let p = e.iter().position(|(_, _, a)| a == "p").unwrap();
        assert_eq!(e[p].1, 2048 - 1500);
        assert!(e[p - 1].1 == 1500 || e[p - 1].1 == 10);
    }

    #[tokio::test]
    async fn test_padding_skipped_for_single_file_and_trailing_files() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("a"), content(1500, 1)).unwrap();
        // Single file mode.
        let t = create(&dir.path().join("a"), 1024, |o| o.pad_files = true).await;
        assert!(t.as_info().info.data.files.is_none());
        assert_eq!(t.as_info().info.data.length, Some(1500));
        // Single file in a directory: nothing follows it, so no padding.
        let t = create(dir.path(), 1024, |o| o.pad_files = true).await;
        assert_eq!(t.as_info().info.data.files.as_ref().unwrap().len(), 1);
        // Followed only by an empty file: no padding.
        std::fs::write(dir.path().join("z_empty"), []).unwrap();
        let t = create(dir.path(), 1024, |o| o.pad_files = true).await;
        assert_eq!(entries(&t).len(), 2);
        assert!(entries(&t).iter().all(|(_, _, a)| a != "p"));
        assert_eq!(t.as_info().info.data.pieces.as_ref().len(), 40);
    }

    #[tokio::test]
    async fn test_file_sha1() {
        let dir = padded_tree();
        let t = create(dir.path(), 1024, |o| {
            o.pad_files = true;
            o.file_sha1 = true;
        })
        .await;
        let mut seen = 0;
        for f in t.as_info().info.data.files.as_ref().unwrap() {
            if f.attr.is_some() {
                assert!(f.sha1.is_none(), "padding has no sha1");
                continue;
            }
            let comps: Vec<String> = f
                .path
                .as_ref()
                .unwrap()
                .iter()
                .map(|c| String::from_utf8(c.0.to_vec()).unwrap())
                .collect();
            let c = std::fs::read(dir.path().join(comps.join("/"))).unwrap();
            assert_eq!(f.sha1.as_ref().unwrap().0.as_ref(), &sha1(&c)[..]);
            seen += 1;
        }
        assert_eq!(seen, 5);
        entries(&t);

        // Single-file mode puts it in the info dict.
        let t = create(&dir.path().join("c.bin"), 1024, |o| o.file_sha1 = true).await;
        assert_eq!(
            t.as_info().info.data.sha1.as_ref().unwrap().0.as_ref(),
            &sha1(&content(100, 3))[..]
        );
        entries(&t);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_executable_and_hidden_attributes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let run = dir.path().join("run.sh");
        std::fs::write(&run, content(10, 1)).unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
        let plain = dir.path().join("plain");
        std::fs::write(&plain, content(10, 2)).unwrap();
        std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o644)).unwrap();
        let hidden = dir.path().join(".hidden");
        std::fs::write(&hidden, content(10, 3)).unwrap();
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o744)).unwrap();

        // Off by default.
        let t = create(dir.path(), 1024, |_| {}).await;
        assert!(entries(&t).iter().all(|(_, _, a)| a.is_empty()));

        let t = create(dir.path(), 1024, |o| o.file_attributes = true).await;
        for (name, _, attr) in entries(&t) {
            match name.as_str() {
                "run.sh" => assert_eq!(attr, "x"),
                "plain" => assert_eq!(attr, ""),
                ".hidden" => assert_eq!(attr, "xh"),
                other => panic!("unexpected {other}"),
            }
        }

        let t = create(&run, 1024, |o| o.file_attributes = true).await;
        assert_eq!(
            t.as_info().info.data.attr.as_ref().unwrap().0.as_ref(),
            b"x"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_symlinks() {
        use std::os::unix::fs::symlink;
        let outside = TempDir::new().unwrap();
        std::fs::write(outside.path().join("secret"), content(10, 9)).unwrap();

        let dir = TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join("d")).unwrap();
        std::fs::write(dir.path().join("d/target.bin"), content(1500, 1)).unwrap();
        std::fs::write(dir.path().join("other.bin"), content(300, 2)).unwrap();
        symlink("d/target.bin", dir.path().join("link_rel")).unwrap();
        symlink(dir.path().join("d/target.bin"), dir.path().join("link_abs")).unwrap();
        symlink("d", dir.path().join("link_dir")).unwrap();
        symlink("link_rel", dir.path().join("link_chain")).unwrap();
        symlink("../d/target.bin", dir.path().join("d/.link_up")).unwrap();
        symlink(outside.path().join("secret"), dir.path().join("link_out")).unwrap();
        symlink("nonexistent", dir.path().join("link_broken")).unwrap();
        symlink("link_self", dir.path().join("link_self")).unwrap();
        symlink(".", dir.path().join("link_root")).unwrap();

        // Off: symlinks are ignored.
        let t = create(dir.path(), 1024, |_| {}).await;
        assert_eq!(entries(&t).len(), 2);

        let t = create(dir.path(), 1024, |o| {
            o.include_symlinks = true;
            o.pad_files = true;
            o.file_attributes = true;
        })
        .await;
        let info = &t.as_info().info.data;
        let files = info.files.as_ref().unwrap();
        let mut links = std::collections::BTreeMap::new();
        for f in files {
            if let Some(target) = &f.symlink_path {
                assert_eq!(f.length, 0);
                let name = f
                    .path
                    .as_ref()
                    .unwrap()
                    .iter()
                    .map(|c| String::from_utf8(c.0.to_vec()).unwrap())
                    .collect::<Vec<_>>()
                    .join("/");
                let target = target
                    .iter()
                    .map(|c| String::from_utf8(c.0.to_vec()).unwrap())
                    .collect::<Vec<_>>();
                assert!(!target.iter().any(|c| c == ".." || c == "."));
                links.insert(
                    name,
                    (
                        target,
                        String::from_utf8(f.attr.clone().unwrap().0.to_vec()).unwrap(),
                    ),
                );
            }
        }
        let tb = vec!["d".to_owned(), "target.bin".to_owned()];
        let expected: Vec<(&str, Vec<String>, &str)> = vec![
            ("d/.link_up", tb.clone(), "lh"),
            ("link_abs", tb.clone(), "l"),
            ("link_chain", tb.clone(), "l"),
            ("link_dir", vec!["d".to_owned()], "l"),
            ("link_rel", tb.clone(), "l"),
        ];
        let got: Vec<_> = links
            .iter()
            .map(|(k, (t, a))| (k.as_str(), t.clone(), a.as_str()))
            .collect();
        assert_eq!(got, expected);

        // Symlinks take no piece space: pieces are those of the two regular files (padded).
        let e = entries(&t);
        let total: u64 = e.iter().map(|(_, l, _)| l).sum();
        assert_eq!(
            info.pieces.as_ref().len() / 20,
            total.div_ceil(1024) as usize
        );
        // 1500 + 548 padding + 300.
        assert_eq!(info.pieces.as_ref().len() / 20, 3);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_symlink_between_files_does_not_break_padding() {
        use std::os::unix::fs::symlink;
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("a"), content(1500, 1)).unwrap();
        std::fs::write(dir.path().join("b"), content(10, 2)).unwrap();
        symlink("a", dir.path().join("l")).unwrap();
        let t = create(dir.path(), 1024, |o| {
            o.include_symlinks = true;
            o.pad_files = true;
        })
        .await;
        // Hash check against the stream built from the real files only.
        let mut stream = Vec::new();
        for f in t.as_info().info.data.files.as_ref().unwrap() {
            if f.symlink_path.is_some() {
                continue;
            }
            if f.attr.is_some() {
                stream.extend(std::iter::repeat_n(0u8, f.length as usize));
                continue;
            }
            let name = String::from_utf8(f.path.as_ref().unwrap()[0].0.to_vec()).unwrap();
            stream.extend(std::fs::read(dir.path().join(name)).unwrap());
        }
        let expected: Vec<u8> = stream.chunks(1024).flat_map(sha1).collect();
        assert_eq!(t.as_info().info.data.pieces.as_ref(), &expected[..]);
        let e = entries(&t);
        assert_eq!(e.iter().filter(|(_, _, a)| a == "p").count(), 1);
        assert_eq!(e.iter().filter(|(_, _, a)| a == "l").count(), 1);
    }

    /// A session that already has all the data (padding files are not on disk) must see the
    /// created torrent as complete after the initial check.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_padded_torrent_initial_check_is_complete() {
        crate::tests::test_util::setup_test_logging();
        let dir = padded_tree();
        let t = create(dir.path(), 1024, |o| {
            o.pad_files = true;
            o.file_attributes = true;
            o.file_sha1 = true;
        })
        .await;
        let session = Session::new_with_opts(
            dir.path().into(),
            crate::SessionOptions {
                dht: None,
                persistence: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let handle = session
            .add_torrent(
                AddTorrent::from_bytes(t.as_bytes().unwrap()),
                Some(AddTorrentOptions {
                    paused: false,
                    overwrite: true,
                    output_folder: Some(dir.path().to_str().unwrap().to_owned()),
                    ..Default::default()
                }),
            )
            .await
            .unwrap()
            .into_handle()
            .unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(20),
            handle.wait_until_completed(),
        )
        .await
        .unwrap()
        .unwrap();
        let stats = handle.stats();
        assert!(stats.finished, "{stats:?}");
        assert_eq!(stats.progress_bytes, stats.total_bytes);
        // Padding must not have been written to disk.
        assert!(!dir.path().join(".pad").exists());
    }

    // BEP 52 creation.

    const V2_PL: u32 = 32768;

    /// (path in the tree, length, seed): the files of `v2_tree`, in tree order.
    const V2_FILES: [(&str, usize, u32); 6] = [
        ("a.bin", 1000, 1),
        ("empty", 0, 4),
        ("exact.bin", 32768, 2),
        ("multi.bin", 151072, 3),
        ("sub/inner.bin", 40000, 5),
        ("sub.txt", 777, 6),
    ];

    /// `pieces root` and piece layer (hex) of the files above (with a piece length of 32768,
    /// which is also what `v2_tree` uses), computed by the BEP 52 reference torrent creator from
    /// bittorrent.org over files with this content.
    fn reference(name: &str) -> (Option<&'static str>, Option<&'static str>) {
        return match name {
            "a.bin" => (
                Some("67a8f5c74b034d617fec2807aa1d5591a50459cd923b577614ad725226c4b092"),
                None,
            ),
            "empty" => (None, None),
            "exact.bin" => (
                Some("aef4b1f68e942463ba29dc9b42a6cb388c1990fe3a07bc5de3e650e22bf98542"),
                None,
            ),
            "multi.bin" => (
                Some("c7b0ba1467626e55332099c3c2463aae0714075e9a4664e7e780aa1d93eb70a5"),
                Some(
                    "6b7702ec93fd7bde4fccf7123b679a0703843fe9d838e7bc9ac4eee2c26e3923\
                     aa998194bca61ba064c9766803e08a07ae1db27d8dec9a3026c5fb683276a939\
                     6f77e2f5925abe4641778276baea83c1725a7e63cd8801cf5f4db591b89a7a59\
                     e012093728db3e4d3e6f1ebe371e75a34fc4d246cbc35637577d07370e8aa7ca\
                     930900e9100b4f906da6bbbfbacc3a8db41930285ec8d1faa53dbfce5d915ed0",
                ),
            ),
            "sub/inner.bin" => (
                Some("1c137ee951b857352bf0af3fb2ae6b7fa5d8ad33170fb1b0f0f76cc3b90f9641"),
                Some(
                    "d7bcf0786095f75148d1d5895d64d5fb025deca0a1a9a54e512ec41f8cc67038\
                     e1a01a3b9802eeaeae8326a7d0465b663a304b15f51816706c09c9bc9dbd90ab",
                ),
            ),
            "sub.txt" => (
                Some("c3e402f92458f0b36d92160a87858662cb89a3726083d968e53641dd61d7d8dc"),
                None,
            ),
            other => panic!("no reference for {other}"),
        };
    }

    fn hex(b: &[u8]) -> String {
        return b.iter().map(|b| format!("{b:02x}")).collect();
    }

    fn v2_tree() -> TempDir {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        for (name, len, seed) in V2_FILES {
            std::fs::write(dir.path().join(name), content(len, seed)).unwrap();
        }
        return dir;
    }

    fn display_path(f: &librqbit_core::torrent_metainfo_v2::V2File) -> String {
        return f.display_path();
    }

    /// Check a validated torrent against the reference creator's output.
    fn assert_matches_reference(v: &ValidatedTorrentFileV2, names: &[&str]) {
        assert_eq!(v.v2.piece_length, V2_PL);
        assert_eq!(v.v2.files.len(), names.len());
        assert!(v.v2.piece_layers_complete());
        for (i, (file, name)) in v.v2.files.iter().zip(names).enumerate() {
            let (root, layer) = reference(name);
            assert_eq!(
                file.pieces_root.map(|r| hex(&r)).as_deref(),
                root,
                "root of {name}"
            );
            let got_layer = v.v2.piece_layers[i].as_ref().map(|l| hex(&l.concat()));
            assert_eq!(got_layer.as_deref(), layer, "layer of {name}");
        }
    }

    fn assert_info_canonical(t: &CreateTorrentResult) {
        let info = t.as_info().info.raw_bytes.as_ref();
        bencode::canonical::check_canonical(info, 64).unwrap();
    }

    fn sha256(data: &[u8]) -> Hash {
        return merkle::sha256(data);
    }

    #[tokio::test]
    async fn test_v2_directory_matches_reference_creator() {
        let dir = v2_tree();
        let t = create(dir.path(), V2_PL, |o| o.version = TorrentVersion::V2).await;

        assert_info_canonical(&t);
        let bytes = t.as_bytes().unwrap();
        let v = validate_torrent_file(&bytes).unwrap();
        assert!(!v.hybrid);
        assert_eq!(v.v2.name, "t");
        let names: Vec<&str> = V2_FILES.iter().map(|f| f.0).collect();
        assert_eq!(
            v.v2.files.iter().map(display_path).collect::<Vec<_>>(),
            names
        );
        assert_matches_reference(&v, &names);
        for (file, (_, len, _)) in v.v2.files.iter().zip(V2_FILES) {
            assert_eq!(file.length, len as u64);
        }

        // Identity: SHA-256 of the exact info bytes, no v1 hash.
        let info = t.as_info().info.raw_bytes.as_ref();
        let hashes = t.info_hashes();
        assert_eq!(hashes.version(), TorrentVersion::V2);
        assert_eq!(hashes.v1(), None);
        assert_eq!(hashes.v2().unwrap().0, sha256(info));
        assert_eq!(t.info_hash(), hashes.primary());
        let magnet = t.as_magnet().to_string();
        assert!(
            magnet.contains("btmh:1220") && !magnet.contains("btih"),
            "{magnet}"
        );

        // The v1 fields are absent and padding is never used, even when asked for.
        let t2 = create(dir.path(), V2_PL, |o| {
            o.version = TorrentVersion::V2;
            o.pad_files = true;
            o.file_sha1 = true;
        })
        .await;
        assert_eq!(t2.as_info().info.raw_bytes, t.as_info().info.raw_bytes);
    }

    #[tokio::test]
    async fn test_v2_single_files_match_reference_creator() {
        let dir = v2_tree();
        for (name, len, _) in V2_FILES.iter().filter(|f| !f.0.contains('/')) {
            let t = create(&dir.path().join(name), V2_PL, |o| {
                o.version = TorrentVersion::V2;
            })
            .await;
            assert_info_canonical(&t);
            let v = validate_torrent_file(&t.as_bytes().unwrap()).unwrap();
            assert!(!v.hybrid);
            assert_eq!(v.v2.files.len(), 1, "{name}");
            // The tree is `{name: {"": ...}}`, and the name is the one of the torrent.
            assert_eq!(v.v2.files[0].raw_path, vec![b"t".to_vec()]);
            assert_eq!(v.v2.files[0].length, *len as u64);
            let (root, layer) = reference(name);
            assert_eq!(
                v.v2.files[0].pieces_root.map(|r| hex(&r)).as_deref(),
                root,
                "{name}"
            );
            assert_eq!(
                v.v2.piece_layers[0]
                    .as_ref()
                    .map(|l| hex(&l.concat()))
                    .as_deref(),
                layer,
                "{name}"
            );
            assert!(v.v2.piece_layers_complete());
        }
    }

    #[tokio::test]
    async fn test_v2_roots_for_other_piece_lengths() {
        // The merkle code against a direct implementation, over the piece lengths and sizes
        // where the tree shapes change.
        for piece_length in [16384u32, 32768, 65536] {
            for len in [
                1usize, 16383, 16384, 16385, 32768, 65536, 65537, 100_000, 300_000,
            ] {
                let dir = TempDir::new().unwrap();
                let data = content(len, 9);
                std::fs::write(dir.path().join("f"), &data).unwrap();
                let t = create(&dir.path().join("f"), piece_length, |o| {
                    o.version = TorrentVersion::V2;
                })
                .await;
                let v = validate_torrent_file(&t.as_bytes().unwrap()).unwrap();
                let leaves = merkle::leaves_from_data(&data);
                let expected = merkle::root_from_file_leaves(&leaves, piece_length as u64).unwrap();
                assert_eq!(
                    v.v2.files[0].pieces_root,
                    Some(expected),
                    "{piece_length} {len}"
                );
                assert!(v.v2.piece_layers_complete());
                let layer = merkle::piece_layer_from_leaves(&leaves, piece_length as u64).unwrap();
                assert_eq!(
                    v.v2.piece_layers[0].is_some(),
                    len > piece_length as usize,
                    "{piece_length} {len}"
                );
                if let Some(got) = &v.v2.piece_layers[0] {
                    assert_eq!(got, &layer);
                }
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_v2_symlinks_and_attributes() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join("d")).unwrap();
        std::fs::write(dir.path().join("d/target.bin"), content(1500, 1)).unwrap();
        std::fs::set_permissions(
            dir.path().join("d/target.bin"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::write(dir.path().join(".hidden"), content(300, 2)).unwrap();
        symlink("d/target.bin", dir.path().join("link")).unwrap();
        let t = create(dir.path(), 16384, |o| {
            o.version = TorrentVersion::V2;
            o.include_symlinks = true;
            o.file_attributes = true;
        })
        .await;
        assert_info_canonical(&t);
        let v = validate_torrent_file(&t.as_bytes().unwrap()).unwrap();
        let got: Vec<_> =
            v.v2.files
                .iter()
                .map(|f| {
                    (
                        f.display_path(),
                        f.length,
                        f.attrs.executable,
                        f.attrs.hidden,
                        f.attrs.symlink,
                        f.symlink_path.clone(),
                    )
                })
                .collect();
        assert_eq!(
            got,
            vec![
                (".hidden".to_owned(), 300, false, true, false, None),
                ("d/target.bin".to_owned(), 1500, true, false, false, None),
                (
                    "link".to_owned(),
                    0,
                    false,
                    false,
                    true,
                    Some(vec!["d".to_owned(), "target.bin".to_owned()])
                ),
            ]
        );
    }

    /// The v1 half of a hybrid as the stream a downloader sees: files in order with the
    /// padding as zeros.
    fn hybrid_stream(root: &Path, t: &CreateTorrentResult) -> (Vec<u8>, Vec<String>) {
        let info = &t.as_info().info.data;
        let mut stream = Vec::new();
        let mut names = Vec::new();
        let files = info.files.as_ref().unwrap();
        for (i, f) in files.iter().enumerate() {
            if f.attr.as_ref().is_some_and(|a| a.0.as_ref() == b"p") {
                assert!(i + 1 < files.len(), "no padding after the last file");
                assert_eq!(f.sha1, None);
                stream.extend(std::iter::repeat_n(0u8, f.length as usize));
                assert_eq!(stream.len() % V2_PL as usize, 0);
                continue;
            }
            let comps: Vec<String> = f
                .path
                .as_ref()
                .unwrap()
                .iter()
                .map(|c| String::from_utf8(c.0.to_vec()).unwrap())
                .collect();
            let data = std::fs::read(root.join(comps.join("/"))).unwrap();
            assert_eq!(data.len() as u64, f.length);
            names.push(comps.join("/"));
            stream.extend(data);
        }
        return (stream, names);
    }

    #[tokio::test]
    async fn test_hybrid_directory() {
        let dir = v2_tree();
        let t = create(dir.path(), V2_PL, |o| {
            o.version = TorrentVersion::Hybrid;
            o.file_sha1 = true;
        })
        .await;
        assert_info_canonical(&t);

        // Both halves are valid and agree (`validate_torrent_file` checks the consistency).
        let bytes = t.as_bytes().unwrap();
        let v = validate_torrent_file(&bytes).unwrap();
        assert!(v.hybrid);
        let names: Vec<&str> = V2_FILES.iter().map(|f| f.0).collect();
        assert_matches_reference(&v, &names);

        // v1: files in tree order, padding after the files that end off a boundary (not
        // after the last one), pieces over the zero-padded stream.
        let (stream, v1_names) = hybrid_stream(dir.path(), &t);
        assert_eq!(v1_names, names);
        let info = &t.as_info().info.data;
        let pads: Vec<u64> = info
            .files
            .as_ref()
            .unwrap()
            .iter()
            .filter(|f| f.attr.is_some())
            .map(|f| f.length)
            .collect();
        // a.bin: 1000, multi.bin: 151072 % 32768 = 20000, inner.bin: 40000 % 32768 = 7232.
        assert_eq!(pads, vec![32768 - 1000, 32768 - 20000, 32768 - 7232]);
        let expected_pieces: Vec<u8> = stream.chunks(V2_PL as usize).flat_map(sha1).collect();
        assert_eq!(info.pieces.as_ref(), &expected_pieces[..]);
        assert_eq!(info.meta_version, Some(2));
        // sha1 hints are in the v1 files.
        for f in info
            .files
            .as_ref()
            .unwrap()
            .iter()
            .filter(|f| f.attr.is_none())
        {
            assert!(f.sha1.is_some());
        }

        // Identity: SHA-1 and SHA-256 of the exact info bytes.
        let raw = t.as_info().info.raw_bytes.as_ref();
        let hashes = t.info_hashes();
        assert_eq!(hashes.version(), TorrentVersion::Hybrid);
        assert_eq!(hashes.v1().unwrap().0, sha1(raw));
        assert_eq!(hashes.v2().unwrap().0, sha256(raw));
        assert_eq!(t.info_hash(), hashes.v1().unwrap());
        let magnet = t.as_magnet().to_string();
        assert!(
            magnet.contains("btih") && magnet.contains("btmh:1220"),
            "{magnet}"
        );
        // And a parser agrees.
        let parsed = torrent_from_bytes(&bytes).unwrap();
        assert_eq!(parsed.info_hash, t.info_hash());
        assert_eq!(parsed.info.raw_bytes.as_ref(), raw);
    }

    #[tokio::test]
    async fn test_hybrid_single_file() {
        let dir = v2_tree();
        for name in ["a.bin", "exact.bin", "multi.bin", "empty"] {
            let t = create(&dir.path().join(name), V2_PL, |o| {
                o.version = TorrentVersion::Hybrid;
            })
            .await;
            assert_info_canonical(&t);
            let v = validate_torrent_file(&t.as_bytes().unwrap()).unwrap();
            assert!(v.hybrid, "{name}");
            let info = &t.as_info().info.data;
            assert!(info.files.is_none());
            let data = std::fs::read(dir.path().join(name)).unwrap();
            assert_eq!(info.length, Some(data.len() as u64));
            let pieces: Vec<u8> = data.chunks(V2_PL as usize).flat_map(sha1).collect();
            assert_eq!(info.pieces.as_ref(), &pieces[..], "{name}");
        }
    }

    #[tokio::test]
    async fn test_hybrid_forces_padding_and_orders_like_v2() {
        // "a/b" sorts before "a.txt" in a file tree, though not as a joined path.
        let dir = TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join("a")).unwrap();
        std::fs::write(dir.path().join("a/b"), content(100, 1)).unwrap();
        std::fs::write(dir.path().join("a.txt"), content(100, 2)).unwrap();
        std::fs::write(dir.path().join("z"), content(100, 3)).unwrap();
        let t = create(dir.path(), 16384, |o| o.version = TorrentVersion::Hybrid).await;
        let e = entries(&t);
        let names: Vec<_> = e.iter().map(|(n, _, a)| (n.as_str(), a.as_str())).collect();
        assert_eq!(
            names,
            vec![
                ("a/b", ""),
                (".pad/16284", "p"),
                ("a.txt", ""),
                (".pad/16284", "p"),
                ("z", "")
            ]
        );
        validate_torrent_file(&t.as_bytes().unwrap()).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_hybrid_with_symlinks_and_attributes() {
        use std::os::unix::fs::symlink;
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("a"), content(1500, 1)).unwrap();
        std::fs::write(dir.path().join(".b"), content(10, 2)).unwrap();
        std::fs::write(dir.path().join("c"), []).unwrap();
        symlink("a", dir.path().join("l")).unwrap();
        let t = create(dir.path(), 16384, |o| {
            o.version = TorrentVersion::Hybrid;
            o.include_symlinks = true;
            o.file_attributes = true;
        })
        .await;
        assert_info_canonical(&t);
        let v = validate_torrent_file(&t.as_bytes().unwrap()).unwrap();
        assert!(v.hybrid);
        assert_eq!(v.v2.files.len(), 4);
    }

    #[tokio::test]
    async fn test_default_version_is_v1() {
        let dir = v2_tree();
        let t = create(dir.path(), 1024, |_| {}).await;
        assert_eq!(t.info_hashes().version(), TorrentVersion::V1);
        assert_eq!(t.info_hashes().v1(), Some(t.info_hash()));
        assert_eq!(t.as_info().info.data.meta_version, None);
        let bytes = t.as_bytes().unwrap();
        assert!(!bytes.windows(12).any(|w| w == b"piece layers"));
        assert!(!t.as_magnet().to_string().contains("btmh"));
        assert_eq!(CreateTorrentOptions::default().version, TorrentVersion::V1);
    }

    #[tokio::test]
    async fn test_bad_piece_length_is_rejected_for_v2_and_hybrid() {
        let dir = v2_tree();
        for version in [TorrentVersion::V2, TorrentVersion::Hybrid] {
            for piece_length in [0u32, 1000, 8192, 24576, 16384 * 3, (1 << 30) + (1 << 30)] {
                let opts = CreateTorrentOptions {
                    piece_length: Some(piece_length),
                    version,
                    ..Default::default()
                };
                let err = create_torrent(dir.path(), opts, &BlockingSpawner::new(1))
                    .await
                    .unwrap_err();
                assert_eq!(
                    err.downcast_ref::<super::CreateTorrentError>(),
                    Some(&super::CreateTorrentError::InvalidPieceLength(
                        piece_length,
                        version
                    ))
                );
                assert!(err.to_string().contains("power of two"), "{err:#}");
            }
        }
        // V1 is as lenient as before.
        create(dir.path(), 1000, |_| {}).await;
    }

    /// A hybrid created by rqbit is seen as complete by a session that has the data (the
    /// padding files are not on disk), and keeps its hybrid identity.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_hybrid_torrent_initial_check_is_complete() {
        crate::tests::test_util::setup_test_logging();
        let dir = v2_tree();
        let t = create(dir.path(), V2_PL, |o| {
            o.version = TorrentVersion::Hybrid;
            o.file_attributes = true;
            o.file_sha1 = true;
        })
        .await;
        let session = Session::new_with_opts(
            dir.path().into(),
            crate::SessionOptions {
                dht: None,
                persistence: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let handle = session
            .add_torrent(
                AddTorrent::from_bytes(t.as_bytes().unwrap()),
                Some(AddTorrentOptions {
                    paused: false,
                    overwrite: true,
                    output_folder: Some(dir.path().to_str().unwrap().to_owned()),
                    ..Default::default()
                }),
            )
            .await
            .unwrap()
            .into_handle()
            .unwrap();
        assert_eq!(handle.version(), TorrentVersion::Hybrid);
        assert_eq!(handle.info_hashes(), t.info_hashes());
        tokio::time::timeout(
            std::time::Duration::from_secs(20),
            handle.wait_until_completed(),
        )
        .await
        .unwrap()
        .unwrap();
        let stats = handle.stats();
        assert!(stats.finished, "{stats:?}");
        assert_eq!(stats.progress_bytes, stats.total_bytes);
        assert!(!dir.path().join(".pad").exists());
    }

    /// A v2-only torrent created by rqbit is complete over its data on disk: its gaps are
    /// virtual (nothing is written), the empty file is there, and the identity is v2-only.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_v2_only_initial_check_is_complete() {
        crate::tests::test_util::setup_test_logging();
        let dir = v2_tree();
        let session = Session::new_with_opts(
            dir.path().into(),
            crate::SessionOptions {
                dht: None,
                persistence: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let (t, handle) = session
            .create_and_serve_torrent(
                dir.path(),
                CreateTorrentOptions {
                    piece_length: Some(V2_PL),
                    version: TorrentVersion::V2,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(handle.version(), TorrentVersion::V2);
        assert_eq!(handle.info_hashes(), t.info_hashes());
        tokio::time::timeout(
            std::time::Duration::from_secs(20),
            handle.wait_until_completed(),
        )
        .await
        .unwrap()
        .unwrap();
        let stats = handle.stats();
        assert!(stats.finished, "{stats:?}");
        assert_eq!(stats.progress_bytes, stats.total_bytes);
        assert!(!dir.path().join(".pad").exists());
    }
}
