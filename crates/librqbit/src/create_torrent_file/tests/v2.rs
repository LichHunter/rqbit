use std::path::Path;

use librqbit_core::info_hash::TorrentVersion;
use librqbit_core::merkle::{self, Hash};
use librqbit_core::torrent_metainfo::torrent_from_bytes;
use librqbit_core::torrent_metainfo_v2::{ValidatedTorrentFileV2, validate_torrent_file};
use tempfile::TempDir;

use super::{content, create, entries, sha1};
use crate::{
    AddTorrent, AddTorrentOptions, CreateTorrentOptions, CreateTorrentResult, Session,
    create_torrent, spawn_utils::BlockingSpawner,
};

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
                err.downcast_ref::<crate::CreateTorrentError>(),
                Some(&crate::CreateTorrentError::InvalidPieceLength(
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
