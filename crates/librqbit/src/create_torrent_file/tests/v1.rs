use librqbit_core::torrent_metainfo::torrent_from_bytes;
use tempfile::TempDir;

use super::{content, create, entries, sha1};
use crate::{AddTorrent, AddTorrentOptions, Session, create_torrent, spawn_utils::BlockingSpawner};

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
        files_bencode.extend_from_slice(format!("d6:lengthi{}e4:pathl", content.len()).as_bytes());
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

/// A v1 piece length is anything from 1 byte to 1 GiB (not necessarily a power of two): the
/// bounds that loading a torrent applies, so that nothing is created that can't be loaded.
#[tokio::test]
async fn test_v1_piece_length_bounds_are_the_ones_of_loading() {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("a.bin"), content(5000, 1)).unwrap();
    let create_with = |piece_length: u32| {
        let opts = crate::CreateTorrentOptions {
            name: Some("t"),
            piece_length: Some(piece_length),
            ..Default::default()
        };
        let path = dir.path().to_owned();
        async move { create_torrent(&path, opts, &BlockingSpawner::new(1)).await }
    };

    for piece_length in [0, (1 << 30) + 1, 3 << 29, u32::MAX] {
        let err = create_with(piece_length).await.unwrap_err();
        assert_eq!(
            err.downcast_ref::<crate::CreateTorrentError>(),
            Some(&crate::CreateTorrentError::InvalidPieceLength(
                piece_length,
                librqbit_core::info_hash::TorrentVersion::V1
            )),
            "{piece_length}: {err:#}"
        );
        assert!(
            err.to_string().contains("between 1 byte and 1 GiB"),
            "{err:#}"
        );
    }

    // Every piece length that is allowed makes a torrent that loads.
    for piece_length in [1, 1000, 16384, 20000, 1 << 30] {
        let created = create_with(piece_length).await.unwrap();
        let bytes = created.as_bytes().unwrap();
        let parsed = torrent_from_bytes(&bytes).unwrap();
        assert_eq!(parsed.info.data.piece_length, piece_length);
        parsed.info.data.validate().unwrap();
    }
}
