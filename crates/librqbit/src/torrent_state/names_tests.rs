//! The on-disk names of a torrent's files are one thing, whoever asks: the metadata, the file
//! list, the storage that creates the files, the symlinks, and the deletion.

use std::path::{Path, PathBuf};

use bytes::Bytes;
use clone_to_owned::CloneToOwned;
use librqbit_core::{
    torrent_metainfo::{TorrentMetaV1Borrowed, torrent_from_bytes},
    torrent_metainfo_v2::{split_torrent_file, validate_v2_info_for},
};

use crate::{
    file_info::UnsafeFileName, session::delete::remove_files_and_dirs,
    storage::filesystem::FilesystemStorage, torrent_state::TorrentMetadata,
};

fn storage_in(dir: &Path) -> FilesystemStorage {
    return FilesystemStorage {
        output_folder: dir.to_owned(),
        opened_files: Vec::new(),
    };
}

fn bencode_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(bytes);
}

fn bencode_list(out: &mut Vec<u8>, items: &[&[u8]]) {
    out.push(b'l');
    for item in items {
        bencode_bytes(out, item);
    }
    out.push(b'e');
}

/// A file of a multi-file torrent, `link_to` makes it a symlink.
fn entry(path: &[&[u8]], length: u64, link_to: Option<&[&[u8]]>) -> Vec<u8> {
    let mut out = b"d".to_vec();
    if link_to.is_some() {
        out.extend_from_slice(b"4:attr1:l");
    }
    out.extend_from_slice(format!("6:lengthi{length}e4:path").as_bytes());
    bencode_list(&mut out, path);
    if let Some(target) = link_to {
        out.extend_from_slice(b"12:symlink path");
        bencode_list(&mut out, target);
    }
    out.push(b'e');
    return out;
}

/// A multi-file torrent with one piece per file, and a hash for each (all zeros).
fn torrent(files: &[Vec<u8>], lengths_sum: usize) -> (Vec<u8>, Vec<u8>) {
    let mut info = b"d5:filesl".to_vec();
    for file in files {
        info.extend_from_slice(file);
    }
    info.extend_from_slice(b"e4:name5:nasty12:piece lengthi16384e6:pieces");
    let pieces = lengths_sum.div_ceil(16384).max(1);
    info.extend_from_slice(format!("{}:", pieces * 20).as_bytes());
    info.extend_from_slice(&vec![0u8; pieces * 20]);
    info.push(b'e');
    let mut torrent = b"d4:info".to_vec();
    torrent.extend_from_slice(&info);
    torrent.push(b'e');
    return (torrent, info);
}

fn metadata(torrent_bytes: &[u8], info: &[u8], windows: bool) -> TorrentMetadata {
    let parsed: TorrentMetaV1Borrowed<'_> = torrent_from_bytes(torrent_bytes).unwrap();
    let owned = parsed.clone_to_owned(None);
    let v1 = owned.info.data.validate_for(windows).unwrap();
    return TorrentMetadata::new(
        Some(v1),
        None,
        Bytes::copy_from_slice(torrent_bytes),
        Bytes::copy_from_slice(info),
    )
    .unwrap();
}

/// What a nasty torrent has: Windows devices, drives, streams, control characters, trailing
/// dots, names that only differ in what the platform rewrites, and links to all of them.
fn nasty() -> (Vec<u8>, Vec<u8>) {
    let files = [
        entry(&[b"d", b"CON"], 10, None),
        entry(&[b"a:b"], 10, None),
        entry(&[b"x."], 10, None),
        entry(&[b"t\x01c", b"Q:"], 10, None),
        entry(&[b"n", b"nul.txt"], 10, None),
        entry(&[b"l1"], 0, Some(&[b"d", b"CON"])),
        entry(&[b"l2"], 0, Some(&[b"a:b"])),
        entry(&[b"deep", b"l3"], 0, Some(&[b"t\x01c", b"Q:"])),
        entry(&[b"l4"], 0, Some(&[b"x."])),
    ];
    return torrent(&files, 50);
}

#[test]
fn every_consumer_sees_the_same_names() {
    let (torrent_bytes, info) = nasty();
    for windows in [true, false] {
        let metadata = metadata(&torrent_bytes, &info, windows);
        let infos = &metadata.file_infos;
        let regular: Vec<_> = infos.iter().filter(|fi| !fi.is_virtual()).collect();
        assert_eq!(regular.len(), 5);

        // The file list, the display of it, and the metainfo's own iterator all agree.
        let v1 = metadata.v1.as_ref().unwrap();
        for (fi, details) in infos.iter().zip(v1.iter_file_details()) {
            assert_eq!(fi.relative_filename, details.filename.to_pathbuf());
            assert_eq!(fi.path_components(), details.filename.to_vec());
            assert_eq!(fi.symlink_target, details.symlink_target());
        }

        // The storage makes the files exactly there.
        let dir = tempfile::tempdir().unwrap();
        let mut storage = storage_in(dir.path());
        storage.open_files(false, infos).unwrap();
        for fi in &regular {
            assert!(
                dir.path().join(&fi.relative_filename).is_file(),
                "windows={windows}: {:?}",
                fi.relative_filename
            );
        }
        // Nothing else was made: no file with another name, no escape.
        assert_eq!(
            files_below(dir.path()).len(),
            regular.len() + symlinks(infos)
        );

        // A symlink points at the name that its file got.
        #[cfg(unix)]
        for fi in infos.iter().filter(|fi| fi.attrs.symlink) {
            let target = fi.symlink_target.as_ref().unwrap();
            assert!(
                regular.iter().any(|r| &r.relative_filename == target),
                "windows={windows}: {:?} -> {target:?} names no file",
                fi.relative_filename
            );
            let link = dir.path().join(&fi.relative_filename);
            assert!(
                std::fs::metadata(&link).unwrap().is_file(),
                "windows={windows}: {link:?} does not lead to a file"
            );
        }

        // And the deletion removes those, and only those.
        let canary = dir.path().join("canary");
        std::fs::write(&canary, b"mine").unwrap();
        remove_files_and_dirs(infos, &storage);
        assert_eq!(files_below(dir.path()), ["canary"], "windows={windows}");
        assert_eq!(std::fs::read(&canary).unwrap(), b"mine");
    }
}

fn symlinks(infos: &[crate::file_info::FileInfo]) -> usize {
    return if cfg!(unix) {
        infos.iter().filter(|fi| fi.attrs.symlink).count()
    } else {
        0
    };
}

/// All files and links below `root`, relative, sorted. Directories are not listed.
fn files_below(root: &Path) -> Vec<String> {
    fn walk(dir: &Path, root: &Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                walk(&path, root, found);
            } else {
                found.push(path.strip_prefix(root).unwrap().display().to_string());
            }
        }
    }
    let mut found = Vec::new();
    walk(root, root, &mut found);
    found.sort();
    return found;
}

#[test]
fn windows_names_have_no_windows_problem_when_they_reach_the_storage() {
    let (torrent_bytes, info) = nasty();
    let metadata = metadata(&torrent_bytes, &info, true);
    let names: Vec<String> = metadata
        .file_infos
        .iter()
        .map(|fi| fi.path_components().join("/"))
        .collect();
    assert_eq!(
        names,
        [
            "d/_CON",
            "a_b",
            "x_",
            "t_c/Q_",
            "n/_nul.txt",
            "l1",
            "l2",
            "deep/l3",
            "l4"
        ]
    );
    let targets: Vec<Option<String>> = metadata
        .file_infos
        .iter()
        .map(|fi| fi.symlink_target.as_ref().map(|t| t.display().to_string()))
        .collect();
    assert_eq!(
        targets[5..],
        [
            Some("d/_CON".to_owned()),
            Some("a_b".to_owned()),
            Some("t_c/Q_".to_owned()),
            Some("x_".to_owned())
        ]
    );
    // On Linux nothing is rewritten, except the control character that v1 has always kept.
    let linux = self::metadata(&torrent_bytes, &info, false);
    assert_eq!(
        linux.file_infos[0].relative_filename,
        PathBuf::from("d/CON")
    );
    assert_eq!(linux.file_infos[1].relative_filename, PathBuf::from("a:b"));
    assert_eq!(linux.file_infos[2].relative_filename, PathBuf::from("x."));
}

// A v2-only torrent, whose paths are made when it is validated.

const V2_NASTY_NAMES: &[u8] = include_bytes!(
    "../../../librqbit_core/src/resources/test/libtorrent_v2/v2_invalid_filename2.torrent"
);

fn v2_metadata(windows: bool) -> anyhow::Result<TorrentMetadata> {
    let parts = split_torrent_file(V2_NASTY_NAMES).unwrap();
    let info_bytes = Bytes::copy_from_slice(parts.info_bytes);
    let v2 = validate_v2_info_for(parts.info_bytes, parts.piece_layers.as_ref(), windows).unwrap();
    return TorrentMetadata::new(None, Some(v2), Bytes::new(), info_bytes);
}

#[test]
fn every_consumer_sees_the_same_names_of_a_v2_torrent() {
    for windows in [true, false] {
        let metadata = v2_metadata(windows).unwrap();
        let v2 = metadata.v2.as_ref().unwrap();
        let real: Vec<_> = metadata
            .file_infos
            .iter()
            .filter(|fi| !fi.is_virtual())
            .collect();
        assert_eq!(real.len(), v2.files.len());
        for (fi, file) in real.iter().zip(&v2.files) {
            assert_eq!(fi.path_components(), file.path, "windows={windows}");
        }
        let dir = tempfile::tempdir().unwrap();
        let mut storage = storage_in(dir.path());
        storage.open_files(false, &metadata.file_infos).unwrap();
        for fi in &real {
            assert!(dir.path().join(&fi.relative_filename).is_file());
        }
        remove_files_and_dirs(&metadata.file_infos, &storage);
        assert_eq!(files_below(dir.path()), Vec::<String>::new());
    }
}

#[test]
fn metadata_with_a_name_that_leaves_the_folder_is_refused() {
    let parts = split_torrent_file(V2_NASTY_NAMES).unwrap();
    let info_bytes = Bytes::copy_from_slice(parts.info_bytes);
    let valid = validate_v2_info_for(parts.info_bytes, parts.piece_layers.as_ref(), false).unwrap();
    let make =
        |edit: &dyn Fn(&mut librqbit_core::torrent_metainfo_v2::ValidatedTorrentMetaV2Info)| {
            let mut v2 = valid.clone();
            edit(&mut v2);
            return TorrentMetadata::new(None, Some(v2), Bytes::new(), info_bytes.clone());
        };
    // What the validation makes is accepted.
    assert!(make(&|_| {}).is_ok());

    let bad_paths: &[&[&str]] = &[
        &["..", "evil"],
        &["a", "..", "..", "evil"],
        &[".", "evil"],
        // (An empty component is lost when the path is made: `["", "evil"]` is `evil`.)
        &["/etc", "passwd"],
        &["a\0b"],
        &[],
    ];
    for bad in bad_paths {
        let error = make(&|v2| {
            v2.files[0].path = bad.iter().map(|c| (*c).to_owned()).collect();
        })
        .err()
        .unwrap_or_else(|| panic!("{bad:?} was accepted"));
        assert!(
            matches!(
                error.downcast_ref::<UnsafeFileName>(),
                Some(UnsafeFileName::Path { index: 0, .. })
            ),
            "{bad:?}: {error:#}"
        );
    }
    // A link target too.
    let link = valid.files.iter().position(|f| f.attrs.symlink);
    if let Some(link) = link {
        let error = make(&|v2| v2.files[link].symlink_path = Some(vec!["..".into(), "x".into()]))
            .err()
            .unwrap();
        assert!(matches!(
            error.downcast_ref::<UnsafeFileName>(),
            Some(UnsafeFileName::SymlinkTarget { .. })
        ));
    }
}
