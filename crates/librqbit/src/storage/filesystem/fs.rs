use std::{
    fs::OpenOptions,
    io::IoSlice,
    path::{Path, PathBuf},
};

use anyhow::Context;
use tracing::warn;

use crate::{
    file_info::{FileInfo, join_below_root},
    storage::{StorageFactoryExt, filesystem::opened_file::OurFileExt},
    torrent_state::{ManagedTorrentShared, TorrentMetadata},
};

use crate::storage::{StorageFactory, TorrentStorage};

use super::{bep47, opened_file::OpenedFile};

#[derive(Default, Clone, Copy)]
pub struct FilesystemStorageFactory {}

impl StorageFactory for FilesystemStorageFactory {
    type Storage = FilesystemStorage;

    fn create(
        &self,
        shared: &ManagedTorrentShared,
        _metadata: &TorrentMetadata,
    ) -> anyhow::Result<FilesystemStorage> {
        Ok(FilesystemStorage {
            output_folder: shared.options.output_folder.clone(),
            opened_files: Default::default(),
        })
    }

    fn clone_box(&self) -> crate::storage::BoxStorageFactory {
        self.boxed()
    }
}

pub struct FilesystemStorage {
    pub(crate) output_folder: PathBuf,
    pub(crate) opened_files: Vec<OpenedFile>,
}

impl FilesystemStorage {
    /// The path of a file of the torrent on disk, if its name is a plain relative path that
    /// stays below the output folder (lexically, see `librqbit_core::path_safety`).
    pub(crate) fn path_below_output_folder(&self, relative: &Path) -> anyhow::Result<PathBuf> {
        join_below_root(&self.output_folder, relative)
            .with_context(|| format!("refusing {relative:?}: not a path below the output folder"))
    }

    #[allow(dead_code)]
    pub(crate) fn take_fs(&self) -> anyhow::Result<Self> {
        Ok(Self {
            opened_files: self
                .opened_files
                .iter()
                .map(|f| f.take_clone())
                .collect::<anyhow::Result<Vec<_>>>()?,
            output_folder: self.output_folder.clone(),
        })
    }
}

impl TorrentStorage for FilesystemStorage {
    fn pread_exact(&self, file_id: usize, offset: u64, buf: &mut [u8]) -> anyhow::Result<()> {
        self.opened_files
            .get(file_id)
            .context("no such file")?
            .lock_read()?
            .pread_exact(offset, buf)
    }

    fn pwrite_all(&self, file_id: usize, offset: u64, buf: &[u8]) -> anyhow::Result<()> {
        let of = self.opened_files.get(file_id).context("no such file")?;
        #[cfg(windows)]
        return of.try_mark_sparse()?.pwrite_all(offset, buf);
        #[cfg(not(windows))]
        return of.lock_read()?.pwrite_all(offset, buf);
    }

    fn pwrite_all_vectored(
        &self,
        file_id: usize,
        offset: u64,
        bufs: [IoSlice<'_>; 2],
    ) -> anyhow::Result<usize> {
        let of = self.opened_files.get(file_id).context("no such file")?;
        #[cfg(windows)]
        return of.try_mark_sparse()?.pwrite_all_vectored(offset, bufs);
        #[cfg(not(windows))]
        return of.lock_read()?.pwrite_all_vectored(offset, bufs);
    }

    fn remove_file(&self, _file_id: usize, filename: &Path) -> anyhow::Result<()> {
        let full_path = self.path_below_output_folder(filename)?;
        Ok(std::fs::remove_file(full_path)?)
    }

    fn remove_symlink(&self, _file_id: usize, filename: &Path) -> anyhow::Result<()> {
        bep47::remove_symlink(&self.output_folder, filename)
    }

    fn ensure_file_length(&self, file_id: usize, len: u64) -> anyhow::Result<()> {
        let f = &self.opened_files.get(file_id).context("no such file")?;
        #[cfg(windows)]
        f.try_mark_sparse()?;
        Ok(f.lock_read()?.set_len(len)?)
    }

    fn take(&self) -> anyhow::Result<Box<dyn TorrentStorage>> {
        Ok(Box::new(Self {
            opened_files: self
                .opened_files
                .iter()
                .map(|f| f.take_clone())
                .collect::<anyhow::Result<Vec<_>>>()?,
            output_folder: self.output_folder.clone(),
        }))
    }

    fn remove_directory_if_empty(&self, path: &Path) -> anyhow::Result<()> {
        // The empty path is the output folder itself, which a torrent in a folder of its own
        // removes when it is deleted.
        let path = if path.as_os_str().is_empty() {
            self.output_folder.clone()
        } else {
            self.path_below_output_folder(path)?
        };
        if !path.is_dir() {
            anyhow::bail!("cannot remove dir: {path:?} is not a directory")
        }
        if std::fs::read_dir(&path)?.count() == 0 {
            std::fs::remove_dir(&path).with_context(|| format!("error removing {path:?}"))
        } else {
            warn!("did not remove {path:?} as it was not empty");
            Ok(())
        }
    }

    fn init(
        &mut self,
        shared: &ManagedTorrentShared,
        metadata: &TorrentMetadata,
    ) -> anyhow::Result<()> {
        self.open_files(shared.options.allow_overwrite, &metadata.file_infos)
    }
}

impl FilesystemStorage {
    /// Create (or open) the files of a torrent below the output folder, then its symlinks.
    pub(crate) fn open_files(
        &mut self,
        allow_overwrite: bool,
        file_infos: &[FileInfo],
    ) -> anyhow::Result<()> {
        let mut files = Vec::<OpenedFile>::new();
        for file_details in file_infos.iter() {
            // The names were checked when the metadata was made; this is for storages that get
            // file infos from anywhere else, and for the day that check is not enough.
            let full_path = self.path_below_output_folder(&file_details.relative_filename)?;

            // Padding files and symlinks (BEP 47) never get a regular file of their own.
            if file_details.is_virtual() {
                files.push(OpenedFile::new_dummy());
                continue;
            };
            std::fs::create_dir_all(full_path.parent().context("bug: no parent")?)?;
            let f = if allow_overwrite {
                OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .read(true)
                    .write(true)
                    .open(&full_path)
                    .with_context(|| format!("error opening {full_path:?} in read/write mode"))?
            } else {
                // create_new does not seem to work with read(true), so calling this twice.
                OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&full_path)
                    .with_context(|| {
                        format!(
                            "error creating a new file (because allow_overwrite = false) {:?}",
                            full_path
                        )
                    })?;
                OpenOptions::new().read(true).write(true).open(&full_path)?
            };
            if file_details.attrs.executable {
                bep47::apply_executable(&f, &full_path);
            }
            files.push(OpenedFile::new(full_path.clone(), f));
        }

        self.opened_files = files;
        // Only after all regular files are open: symlinks are never parents of other files, so
        // writes to regular files can't traverse them.
        bep47::create_symlinks(&self.output_folder, file_infos);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use librqbit_core::torrent_metainfo::FileDetailsAttrs;

    use super::*;

    fn regular(path: &str) -> FileInfo {
        FileInfo {
            relative_filename: PathBuf::from(path),
            offset_in_torrent: 0,
            piece_range: 0..0,
            attrs: FileDetailsAttrs::default(),
            len: 0,
            symlink_target: None,
            sha1_hint: None,
        }
    }

    fn symlink(path: &str, target: impl Into<PathBuf>) -> FileInfo {
        return FileInfo {
            attrs: FileDetailsAttrs {
                symlink: true,
                ..Default::default()
            },
            symlink_target: Some(target.into()),
            ..regular(path)
        };
    }

    /// `base/out` is the output folder, `base/outside` is somewhere no torrent may touch.
    struct Dirs {
        base: tempfile::TempDir,
        storage: FilesystemStorage,
    }

    impl Dirs {
        fn new() -> Self {
            let base = tempfile::tempdir().unwrap();
            std::fs::create_dir(base.path().join("out")).unwrap();
            std::fs::create_dir(base.path().join("outside")).unwrap();
            let storage = FilesystemStorage {
                output_folder: base.path().join("out"),
                opened_files: Vec::new(),
            };
            return Self { base, storage };
        }

        fn outside(&self) -> PathBuf {
            return self.base.path().join("outside");
        }

        fn root(&self) -> PathBuf {
            return self.base.path().join("out");
        }

        /// Everything below `base` but the output folder.
        fn outside_entries(&self) -> Vec<String> {
            let mut found = Vec::new();
            fn walk(dir: &Path, base: &Path, found: &mut Vec<String>) {
                for entry in std::fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    let name = path.strip_prefix(base).unwrap();
                    if name == Path::new("out") {
                        continue;
                    }
                    found.push(name.display().to_string());
                    if path.is_dir() {
                        walk(&path, base, found);
                    }
                }
            }
            walk(self.base.path(), self.base.path(), &mut found);
            found.sort();
            return found;
        }
    }

    #[test]
    fn a_name_that_leaves_the_output_folder_creates_nothing() {
        let dirs = Dirs::new();
        let absolute = dirs.outside().join("absolute").display().to_string();
        let bad = [
            "../escape".to_owned(),
            "../../escape".to_owned(),
            "a/../../escape".to_owned(),
            "a/../escape".to_owned(),
            "..".to_owned(),
            absolute,
            "/escape".to_owned(),
            String::new(),
            "a//b".to_owned(),
            "./x".to_owned(),
            "a/./b".to_owned(),
            "a\0b".to_owned(),
            "a/".to_owned(),
        ];
        for allow_overwrite in [false, true] {
            for name in &bad {
                let mut storage = FilesystemStorage {
                    output_folder: dirs.root(),
                    opened_files: Vec::new(),
                };
                let error = storage
                    .open_files(allow_overwrite, &[regular(name)])
                    .expect_err(&format!("{name:?} was accepted"));
                assert!(
                    format!("{error:#}").contains("not a path below the output folder"),
                    "{name:?}: {error:#}"
                );
                assert_eq!(dirs.outside_entries(), ["outside"], "{name:?}");
            }
        }
    }

    #[test]
    fn a_good_name_is_created_below_the_output_folder() {
        let mut dirs = Dirs::new();
        dirs.storage
            .open_files(false, &[regular("a/b.txt"), regular("c:d"), regular("CON")])
            .unwrap();
        for name in ["a/b.txt", "c:d", "CON"] {
            assert!(dirs.root().join(name).is_file(), "{name}");
        }
        assert_eq!(dirs.outside_entries(), ["outside"]);
    }

    #[test]
    fn removing_refuses_what_is_not_below_the_output_folder() {
        let dirs = Dirs::new();
        let victim = dirs.outside().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        let other_dir = dirs.outside().join("dir");
        std::fs::create_dir(&other_dir).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("victim", dirs.outside().join("vlink")).unwrap();

        for name in [
            "../outside/victim".to_owned(),
            victim.display().to_string(),
            "a/../../outside/victim".to_owned(),
            String::new(),
        ] {
            let name = Path::new(&name);
            assert!(dirs.storage.remove_file(0, name).is_err(), "{name:?}");
            assert!(dirs.storage.remove_symlink(0, name).is_err(), "{name:?}");
        }
        for name in ["../outside/dir".to_owned(), other_dir.display().to_string()] {
            let name = Path::new(&name);
            assert!(
                dirs.storage.remove_directory_if_empty(name).is_err(),
                "{name:?}"
            );
        }
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        assert!(other_dir.is_dir());
        #[cfg(unix)]
        {
            assert!(
                dirs.storage
                    .remove_symlink(0, Path::new("../outside/vlink"))
                    .is_err()
            );
            assert!(
                std::fs::symlink_metadata(dirs.outside().join("vlink"))
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
        }
    }

    #[test]
    fn removing_a_good_name_works_and_the_output_folder_itself_can_go() {
        let mut dirs = Dirs::new();
        dirs.storage.open_files(false, &[regular("d/f")]).unwrap();
        dirs.storage.remove_file(0, Path::new("d/f")).unwrap();
        dirs.storage
            .remove_directory_if_empty(Path::new("d"))
            .unwrap();
        assert!(!dirs.root().join("d").exists());
        dirs.storage
            .remove_directory_if_empty(Path::new(""))
            .unwrap();
        assert!(!dirs.root().exists());
    }

    /// BEP 47: a torrent may have a symlink `a`, and a file `a/passwd`. If `a` pointed outside
    /// the output folder, the file would be written through it.
    #[cfg(unix)]
    mod symlinks {
        use super::*;

        fn is_symlink(path: &Path) -> bool {
            return std::fs::symlink_metadata(path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false);
        }

        /// The torrent is opened with each order of its entries; the file ends up in a real
        /// directory of the output folder, and `outside` is never touched.
        fn assert_never_written_through(name: &str, entries: Vec<FileInfo>, written: &str) {
            let mut reversed = entries.clone();
            reversed.reverse();
            for (order, entries) in [("as listed", entries), ("reversed", reversed)] {
                let mut dirs = Dirs::new();
                let canary = dirs.outside().join("canary");
                std::fs::write(&canary, b"keep").unwrap();
                dirs.storage.open_files(true, &entries).unwrap();
                assert_eq!(
                    dirs.outside_entries(),
                    ["outside", "outside/canary"],
                    "{name} ({order}): something was created outside"
                );
                assert_eq!(std::fs::read(&canary).unwrap(), b"keep", "{name} ({order})");
                let file = dirs.root().join(written);
                assert!(file.is_file(), "{name} ({order}): {written} is not a file");
                for ancestor in file.ancestors().skip(1) {
                    if ancestor == dirs.root() {
                        break;
                    }
                    assert!(
                        ancestor.is_dir() && !is_symlink(ancestor),
                        "{name} ({order}): {ancestor:?} is a link"
                    );
                }
            }
        }

        #[test]
        fn a_link_to_an_absolute_path_is_not_followed_by_the_files_below_it() {
            let dirs = Dirs::new();
            let outside = dirs.outside();
            assert_never_written_through(
                "a -> /absolute/outside",
                vec![symlink("a", &outside), regular("a/passwd")],
                "a/passwd",
            );
            assert_never_written_through(
                "a -> /etc",
                vec![symlink("a", "/etc"), regular("a/passwd")],
                "a/passwd",
            );
        }

        #[test]
        fn a_link_that_climbs_out_is_not_followed_by_the_files_below_it() {
            assert_never_written_through(
                "a -> ../outside",
                vec![symlink("a", "../outside"), regular("a/passwd")],
                "a/passwd",
            );
            assert_never_written_through(
                "d/a -> ../../outside",
                vec![symlink("d/a", "../../outside"), regular("d/a/passwd")],
                "d/a/passwd",
            );
        }

        #[test]
        fn a_link_inside_is_not_a_parent_of_a_file_either() {
            // Not an escape, but the file has to be where the torrent says it is.
            assert_never_written_through(
                "a -> data",
                vec![symlink("a", "data"), regular("a/passwd"), regular("data")],
                "a/passwd",
            );
        }

        #[test]
        fn chains_of_links_are_not_followed_by_the_files_below_them() {
            assert_never_written_through(
                "l1 -> l2 -> ../outside",
                vec![
                    symlink("l1", "l2"),
                    symlink("l2", "../outside"),
                    regular("l1/x"),
                ],
                "l1/x",
            );
            assert_never_written_through(
                "l1 -> l2 -> /absolute",
                vec![
                    symlink("l1", "l2"),
                    symlink("l2", "/tmp"),
                    regular("l2/x"),
                    regular("l1/y"),
                ],
                "l1/y",
            );
        }

        #[test]
        fn links_to_outside_are_not_created_at_all() {
            let dirs = Dirs::new();
            let outside = dirs.outside();
            let mut dirs = dirs;
            dirs.storage
                .open_files(
                    true,
                    &[
                        symlink("abs", &outside),
                        symlink("up", "../outside"),
                        symlink("deep/up", "../../outside"),
                        symlink("etc", "/etc/passwd"),
                        regular("data"),
                        symlink("fine", "data"),
                    ],
                )
                .unwrap();
            for name in ["abs", "up", "deep/up", "etc"] {
                assert!(
                    std::fs::symlink_metadata(dirs.root().join(name)).is_err(),
                    "{name} was created"
                );
            }
            // The link that stays inside is made, so the test above does not pass for nothing.
            assert_eq!(
                std::fs::read_link(dirs.root().join("fine")).unwrap(),
                PathBuf::from("data")
            );
        }
    }
}
