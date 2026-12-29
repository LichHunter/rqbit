#![allow(clippy::needless_return)]

use std::borrow::Cow;
use std::ffi::OsStr;
use std::io::{BufWriter, Read};
use std::path::{Path, PathBuf};

use anyhow::Context;
use bencode::{WithRawBytes, bencode_serialize_to_writer};
use buffers::ByteBufOwned;
use bytes::Bytes;
use librqbit_core::Id20;
use librqbit_core::magnet::Magnet;
use librqbit_core::torrent_metainfo::{TorrentMetaV1File, TorrentMetaV1Info, TorrentMetaV1Owned};
use sha1w::ISha1;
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

struct CreateTorrentRawResult {
    info: TorrentMetaV1Info<ByteBufOwned>,
    output_folder: PathBuf,
}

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

    // Calculate hashes etc.
    const READ_SIZE: u32 = 8192; // todo: twea
    let mut read_buf = vec![0; READ_SIZE as usize];

    let _permit = spawner.semaphore().acquire_owned().await?;

    let mut length = 0;
    let mut hasher = PieceHasher::new(piece_length);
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
            output_files.push(TorrentMetaV1File {
                length: 0,
                path: Some(rel_path),
                attr: Some(attr.into()),
                sha1: None,
                symlink_path: Some(target),
            });
            continue 'outer;
        }

        length = 0;
        let mut file_sha1 = options.file_sha1.then(sha1w::Sha1::new);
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
                if single_file_mode {
                    single_file_attr = attr;
                    single_file_sha1 = sha1;
                } else {
                    if options.pad_files && length > 0 {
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
                hasher.update_zeros(pad_len);
            }

            length += size as u64;
            hasher.update(&read_buf[..size]);
            if let Some(h) = file_sha1.as_mut() {
                h.update(&read_buf[..size]);
            }
        }
    }

    Ok(CreateTorrentRawResult {
        info: TorrentMetaV1Info {
            name: Some(name),
            pieces: hasher.finish().into(),
            piece_length,
            length: if single_file_mode { Some(length) } else { None },
            md5sum: None,
            files: if single_file_mode {
                None
            } else {
                Some(output_files)
            },
            attr: single_file_attr,
            sha1: single_file_sha1,
            symlink_path: None,
            private: false,
            meta_version: None,
        },
        output_folder,
    })
}

#[derive(Debug)]
pub struct CreateTorrentResult {
    pub meta: TorrentMetaV1Owned,
    pub output_folder: PathBuf,
}

impl CreateTorrentResult {
    pub fn as_info(&self) -> &TorrentMetaV1Owned {
        &self.meta
    }

    pub fn info_hash(&self) -> Id20 {
        self.meta.info_hash
    }

    pub fn as_magnet(&self) -> Magnet {
        let trackers = self
            .meta
            .iter_announce()
            .map(|i| std::str::from_utf8(i.as_ref()).unwrap().to_owned())
            .collect();
        Magnet::from_id20(self.info_hash(), trackers, None)
    }

    pub fn as_bytes(&self) -> anyhow::Result<Bytes> {
        let mut b = Vec::new();
        bencode_serialize_to_writer(&self.meta, &mut b).context("error serializing torrent")?;
        Ok(b.into())
    }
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
    let (info_hash, bytes) = compute_info_hash(&res.info).context("error computing info hash")?;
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
            info_hash,
        },
        output_folder: res.output_folder,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::cast_possible_truncation)]

    use std::path::Path;

    use clone_to_owned::CloneToOwned;
    use librqbit_core::torrent_metainfo::{TorrentMetaV1Owned, torrent_from_bytes};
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
}
