use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::Context;
use buffers::ByteBufOwned;
use librqbit_core::info_hash::{META_VERSION_V2, TorrentVersion};
use librqbit_core::merkle::Hash;
use librqbit_core::torrent_metainfo::{TorrentMetaV1File, TorrentMetaV1Info};
use sha1w::ISha1;

use super::options::{CreateTorrentOptions, check_piece_length};
use super::v1::PieceHasher;
use super::v2::{FileMerkle, V2Entry, V2Part};
use super::walk::{
    InputEntry, InputKind, choose_piece_length, file_attr, hidden_attr, osstr_to_bytes,
    path_to_components, walk_dir_find_paths,
};
use crate::spawn_utils::BlockingSpawner;

pub(super) struct CreateTorrentRawResult {
    /// The v1 half. For a v2-only torrent a stub with the name, piece length and
    /// `meta version` only (no `pieces`).
    pub(super) info: TorrentMetaV1Info<ByteBufOwned>,
    pub(super) v2: Option<V2Part>,
    pub(super) version: TorrentVersion,
    pub(super) output_folder: PathBuf,
}

/// Everything collected while reading one file.
struct FileState {
    length: u64,
    sha1: Option<sha1w::Sha1>,
    merkle: Option<FileMerkle>,
}

/// One pass over the data of all files, filling in both halves of the torrent.
struct HashingPass<'o> {
    name: ByteBufOwned,
    root: &'o Path,
    single_file_mode: bool,
    file_attributes: bool,
    piece_length: u32,
    with_v1: bool,
    with_v2: bool,
    pad_files: bool,
    file_sha1_enabled: bool,

    length: u64,
    hasher: Option<PieceHasher>,
    v2_files: Vec<V2Entry>,
    piece_layers: BTreeMap<Hash, Vec<u8>>,
    output_files: Vec<TorrentMetaV1File<ByteBufOwned>>,
    single_file_attr: Option<ByteBufOwned>,
    single_file_sha1: Option<ByteBufOwned>,
    /// Padding to insert at (index in output_files, length), if more data follows.
    pending_padding: Option<(usize, u64)>,
}

impl<'o> HashingPass<'o> {
    fn new(
        root: &'o Path,
        name: ByteBufOwned,
        single_file_mode: bool,
        piece_length: u32,
        version: TorrentVersion,
        options: &CreateTorrentOptions<'_>,
    ) -> Self {
        let with_v1 = version != TorrentVersion::V2;
        let with_v2 = version != TorrentVersion::V1;
        return Self {
            name,
            root,
            single_file_mode,
            file_attributes: options.file_attributes,
            piece_length,
            with_v1,
            with_v2,
            // A hybrid needs the padding for v2's piece alignment. A v2 tree has no padding.
            pad_files: with_v1 && (options.pad_files || version == TorrentVersion::Hybrid),
            file_sha1_enabled: with_v1 && options.file_sha1,
            length: 0,
            hasher: with_v1.then(|| PieceHasher::new(piece_length)),
            v2_files: Vec::new(),
            piece_layers: BTreeMap::new(),
            output_files: Vec::new(),
            single_file_attr: None,
            single_file_sha1: None,
            pending_padding: None,
        };
    }

    fn rel_path(&self, filename: &Path) -> anyhow::Result<Vec<ByteBufOwned>> {
        if self.single_file_mode {
            return Ok(Vec::new());
        }
        let rel = filename
            .strip_prefix(self.root)
            .context("internal error, can't strip prefix")?;
        return Ok(path_to_components(rel));
    }

    fn add_entry(
        &mut self,
        entry: InputEntry<'_>,
        read_buf: &mut [u8],
        spawner: &BlockingSpawner,
    ) -> anyhow::Result<()> {
        let filename = &*entry.path;
        let rel_path = self.rel_path(filename)?;
        return match entry.kind {
            InputKind::File => self.add_file(filename, rel_path, read_buf, spawner),
            InputKind::Symlink { target } => {
                self.add_symlink(filename, rel_path, target);
                Ok(())
            }
        };
    }

    /// Symlinks take no piece space.
    fn add_symlink(
        &mut self,
        filename: &Path,
        rel_path: Vec<ByteBufOwned>,
        target: Vec<ByteBufOwned>,
    ) {
        let attr = if self.file_attributes && hidden_attr(filename) {
            b"lh".to_vec()
        } else {
            b"l".to_vec()
        };
        if self.with_v2 {
            self.v2_files.push(V2Entry {
                path: rel_path.clone(),
                length: 0,
                root: None,
                attr: Some(attr.clone().into()),
                symlink_path: Some(target.clone()),
            });
        }
        if self.with_v1 {
            self.output_files.push(TorrentMetaV1File {
                length: 0,
                path: Some(rel_path),
                attr: Some(attr.into()),
                sha1: None,
                symlink_path: Some(target),
            });
        }
    }

    fn add_file(
        &mut self,
        filename: &Path,
        rel_path: Vec<ByteBufOwned>,
        read_buf: &mut [u8],
        spawner: &BlockingSpawner,
    ) -> anyhow::Result<()> {
        let mut file = FileState {
            length: 0,
            sha1: self.file_sha1_enabled.then(sha1w::Sha1::new),
            merkle: self.with_v2.then(|| FileMerkle::new(self.piece_length)),
        };
        let mut fd = std::io::BufReader::new(
            std::fs::File::open(filename).with_context(|| format!("error opening {filename:?}"))?,
        );
        loop {
            // NOTE: we can't use the semaphore as Sha1 isn't Send at least on OSX.
            let size = spawner
                .block_in_place(|| fd.read(read_buf))
                .with_context(|| format!("error reading {filename:?}"))?;
            if size == 0 {
                return self.finish_file(filename, rel_path, file);
            }
            self.materialize_padding();
            self.feed(&mut file, &read_buf[..size]);
        }
    }

    /// Real data follows the pending padding, so materialize it now.
    fn materialize_padding(&mut self) {
        let Some((idx, pad_len)) = self.pending_padding.take() else {
            return;
        };
        self.output_files.insert(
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
        if let Some(hasher) = self.hasher.as_mut() {
            hasher.update_zeros(pad_len);
        }
    }

    fn feed(&mut self, file: &mut FileState, data: &[u8]) {
        file.length += data.len() as u64;
        if let Some(hasher) = self.hasher.as_mut() {
            hasher.update(data);
        }
        if let Some(merkle) = file.merkle.as_mut() {
            merkle.update(data);
        }
        if let Some(h) = file.sha1.as_mut() {
            h.update(data);
        }
    }

    /// EOF: record the file in the torrent.
    fn finish_file(
        &mut self,
        filename: &Path,
        rel_path: Vec<ByteBufOwned>,
        file: FileState,
    ) -> anyhow::Result<()> {
        let length = file.length;
        self.length = length;
        let attr = if self.file_attributes {
            file_attr(filename)
        } else {
            None
        };
        let sha1 = file.sha1.map(|h| ByteBufOwned::from(h.finish().to_vec()));
        if let Some(merkle) = file.merkle {
            self.add_v2_file(filename, &rel_path, length, attr.clone(), merkle)?;
        }
        if self.single_file_mode {
            self.single_file_attr = attr;
            self.single_file_sha1 = sha1;
        } else if self.with_v1 {
            self.add_v1_file(length, rel_path, attr, sha1);
        }
        return Ok(());
    }

    fn add_v2_file(
        &mut self,
        filename: &Path,
        rel_path: &[ByteBufOwned],
        length: u64,
        attr: Option<ByteBufOwned>,
        merkle: FileMerkle,
    ) -> anyhow::Result<()> {
        let merkle = merkle
            .finish()
            .with_context(|| format!("error hashing {filename:?}"))?;
        if let (Some(root), Some(layer)) = (merkle.root, merkle.layer) {
            self.piece_layers.insert(root, layer);
        }
        self.v2_files.push(V2Entry {
            path: if self.single_file_mode {
                vec![self.name.clone()]
            } else {
                rel_path.to_vec()
            },
            length,
            root: merkle.root,
            attr,
            symlink_path: None,
        });
        return Ok(());
    }

    fn add_v1_file(
        &mut self,
        length: u64,
        rel_path: Vec<ByteBufOwned>,
        attr: Option<ByteBufOwned>,
        sha1: Option<ByteBufOwned>,
    ) {
        self.schedule_padding(length);
        self.output_files.push(TorrentMetaV1File {
            length,
            path: Some(rel_path),
            attr,
            sha1,
            symlink_path: None,
        });
    }

    /// If the file just read doesn't end on a piece boundary, queue padding to go right after it.
    fn schedule_padding(&mut self, length: u64) {
        if !self.pad_files || length == 0 {
            return;
        }
        let Some(hasher) = self.hasher.as_ref() else {
            return;
        };
        let rem = hasher.offset % self.piece_length as u64;
        if rem != 0 {
            self.pending_padding =
                Some((self.output_files.len() + 1, self.piece_length as u64 - rem));
        }
    }

    fn into_result(
        self,
        output_folder: PathBuf,
        version: TorrentVersion,
    ) -> CreateTorrentRawResult {
        let v2 = self.with_v2.then_some(V2Part {
            files: self.v2_files,
            piece_layers: self.piece_layers,
        });
        return CreateTorrentRawResult {
            info: TorrentMetaV1Info {
                name: Some(self.name),
                pieces: self.hasher.map(|h| h.finish()).unwrap_or_default().into(),
                piece_length: self.piece_length,
                length: if self.with_v1 && self.single_file_mode {
                    Some(self.length)
                } else {
                    None
                },
                md5sum: None,
                files: if self.with_v1 && !self.single_file_mode {
                    Some(self.output_files)
                } else {
                    None
                },
                attr: self.single_file_attr,
                sha1: self.single_file_sha1,
                symlink_path: None,
                private: false,
                meta_version: self.with_v2.then_some(META_VERSION_V2),
            },
            v2,
            version,
            output_folder,
        };
    }
}

fn find_input_files<'a>(
    path: &'a Path,
    include_symlinks: bool,
) -> anyhow::Result<(Vec<InputEntry<'a>>, PathBuf)> {
    let mut input_files: Vec<InputEntry<'a>> = Vec::new();
    if path.is_dir() {
        walk_dir_find_paths(path, include_symlinks, &mut input_files)
            .with_context(|| format!("error walking {path:?}"))?;
        return Ok((input_files, path.to_owned()));
    }
    let output_folder = path
        .canonicalize()?
        .parent()
        .context("single file has no parent")?
        .to_path_buf();
    input_files.push(InputEntry {
        path: Cow::Borrowed(path),
        kind: InputKind::File,
    });
    return Ok((input_files, output_folder));
}

/// Tree order: sorted raw path bytes, depth first, in both halves of a hybrid. This is not the
/// order of the joined paths ("a/b" comes before "a.txt").
fn sort_in_tree_order<'a>(
    input_files: Vec<InputEntry<'a>>,
    path: &Path,
    single_file_mode: bool,
) -> anyhow::Result<Vec<InputEntry<'a>>> {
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
    return Ok(keyed.into_iter().map(|(_, entry)| entry).collect());
}

pub(super) async fn create_torrent_raw<'a>(
    path: &'a Path,
    options: CreateTorrentOptions<'a>,
    spawner: &BlockingSpawner,
) -> anyhow::Result<CreateTorrentRawResult> {
    path.try_exists()
        .with_context(|| format!("path {path:?} doesn't exist"))?;
    let basename = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("cannot determine basename of {path:?}"))?;
    let single_file_mode = !path.is_dir();
    let name: ByteBufOwned = match options.name {
        Some(name) => name.as_bytes().into(),
        None => osstr_to_bytes(basename).into(),
    };
    let (mut input_files, output_folder) = find_input_files(path, options.include_symlinks)?;

    let piece_length = options
        .piece_length
        .unwrap_or_else(|| choose_piece_length(&input_files));
    let version = options.version;
    check_piece_length(piece_length, version)?;
    if version != TorrentVersion::V1 {
        input_files = sort_in_tree_order(input_files, path, single_file_mode)?;
    }

    // Calculate hashes etc.
    const READ_SIZE: u32 = 8192; // todo: twea
    let mut read_buf = vec![0; READ_SIZE as usize];

    let _permit = spawner.semaphore().acquire_owned().await?;

    let mut pass = HashingPass::new(
        path,
        name,
        single_file_mode,
        piece_length,
        version,
        &options,
    );
    for entry in input_files {
        pass.add_entry(entry, &mut read_buf, spawner)?;
    }
    return Ok(pass.into_result(output_folder, version));
}
