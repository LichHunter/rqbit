use std::collections::BTreeMap;

use super::*;
use crate::{
    info_hash::InfoHashes,
    merkle::{leaves_from_data, piece_layer_from_leaves, root_from_file_leaves, sha256},
};

// ---------------------------------------------------------------------------------------
// A minimal canonical bencoder, to build info dicts by hand.
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum B {
    I(i64),
    S(Vec<u8>),
    L(Vec<B>),
    /// Encoded with sorted keys (and duplicates, if given).
    D(Vec<(Vec<u8>, B)>),
}

fn s(x: impl AsRef<[u8]>) -> B {
    return B::S(x.as_ref().to_vec());
}

fn dict(items: Vec<(&str, B)>) -> B {
    return B::D(
        items
            .into_iter()
            .map(|(k, v)| (k.as_bytes().to_vec(), v))
            .collect(),
    );
}

fn enc(value: &B) -> Vec<u8> {
    let mut out = Vec::new();
    enc_into(value, &mut out);
    return out;
}

fn enc_into(value: &B, out: &mut Vec<u8>) {
    match value {
        B::I(i) => out.extend(format!("i{i}e").bytes()),
        B::S(bytes) => {
            out.extend(format!("{}:", bytes.len()).bytes());
            out.extend(bytes);
        }
        B::L(list) => {
            out.push(b'l');
            for item in list {
                enc_into(item, out);
            }
            out.push(b'e');
        }
        B::D(items) => {
            let mut sorted: Vec<_> = items.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            out.push(b'd');
            for (key, value) in sorted {
                enc_into(&B::S(key.clone()), out);
                enc_into(value, out);
            }
            out.push(b'e');
        }
    }
}

enum Node {
    Dir(BTreeMap<Vec<u8>, Node>),
    Leaf(B),
}

fn node_to_b(node: Node) -> B {
    return match node {
        Node::Leaf(b) => b,
        Node::Dir(children) => B::D(
            children
                .into_iter()
                .map(|(k, v)| (k, node_to_b(v)))
                .collect(),
        ),
    };
}

/// A `file tree` from `(path, file node)`, with `/` separating components.
fn tree(files: Vec<(&str, B)>) -> B {
    let mut root = BTreeMap::new();
    for (path, leaf) in files {
        let components: Vec<&str> = path.split('/').collect();
        insert(&mut root, &components, leaf);
    }
    return node_to_b(Node::Dir(root));
}

fn insert(dir: &mut BTreeMap<Vec<u8>, Node>, path: &[&str], leaf: B) {
    if path.len() == 1 {
        dir.insert(path[0].as_bytes().to_vec(), Node::Leaf(leaf));
        return;
    }
    let child = dir
        .entry(path[0].as_bytes().to_vec())
        .or_insert_with(|| Node::Dir(BTreeMap::new()));
    let Node::Dir(child) = child else {
        panic!("path through a file");
    };
    insert(child, &path[1..], leaf);
}

/// A distinct, non-zero root for tests that don't look at piece layers.
fn root_for(seed: &str) -> Hash {
    return sha256(seed.as_bytes());
}

/// A file node: `{"": {length, pieces root}}`.
fn file(length: i64, root: Option<Hash>) -> B {
    let mut inner = vec![("length", B::I(length))];
    if let Some(root) = root {
        inner.push(("pieces root", s(root)));
    }
    return dict(vec![("", dict(inner))]);
}

fn file_with(length: i64, root: Option<Hash>, extra: Vec<(&str, B)>) -> B {
    let mut inner = vec![("length", B::I(length))];
    if let Some(root) = root {
        inner.push(("pieces root", s(root)));
    }
    inner.extend(extra);
    return dict(vec![("", dict(inner))]);
}

fn info_with(tree: B, piece_length: i64) -> Vec<u8> {
    return enc(&dict(vec![
        ("file tree", tree),
        ("meta version", B::I(2)),
        ("name", s("t")),
        ("piece length", B::I(piece_length)),
    ]));
}

fn info_of(files: Vec<(&str, B)>) -> Vec<u8> {
    return info_with(tree(files), 16384);
}

fn validate(info: &[u8]) -> Result<ValidatedTorrentMetaV2Info, MetaV2Error> {
    return validate_v2_info(info, None);
}

fn one_file(length: i64, root: Option<Hash>) -> Vec<u8> {
    return info_of(vec![("a", file(length, root))]);
}

// ---------------------------------------------------------------------------------------
// Rules of the info dict.
// ---------------------------------------------------------------------------------------

#[test]
fn valid_single_file() {
    let root = root_for("a");
    let v2 = validate(&one_file(100, Some(root))).unwrap();
    assert_eq!(v2.name, "t");
    assert_eq!(v2.piece_length, 16384);
    assert_eq!(v2.files.len(), 1);
    assert_eq!(v2.files[0].path, vec!["a"]);
    assert_eq!(v2.files[0].length, 100);
    assert_eq!(v2.files[0].pieces_root, Some(root));
    assert_eq!(v2.total_pieces, 1);
    assert!(v2.piece_layers_complete(), "no file needs a layer");
}

#[test]
fn meta_version_rules() {
    let with = |version: Option<B>| {
        let mut items = vec![
            ("file tree", tree(vec![("a", file(1, Some(root_for("a"))))])),
            ("name", s("t")),
            ("piece length", B::I(16384)),
        ];
        if let Some(version) = version {
            items.push(("meta version", version));
        }
        return enc(&dict(items));
    };
    assert_eq!(validate(&with(None)), Err(MetaV2Error::MissingMetaVersion));
    assert_eq!(
        validate(&with(Some(B::I(1)))),
        Err(MetaV2Error::UnsupportedMetaVersion(1))
    );
    assert_eq!(
        validate(&with(Some(B::I(3)))),
        Err(MetaV2Error::UnsupportedMetaVersion(3))
    );
    assert!(matches!(
        validate(&with(Some(s("2")))),
        Err(MetaV2Error::Malformed(_))
    ));
    assert!(validate(&with(Some(B::I(2)))).is_ok());
}

#[test]
fn meta_version_is_checked_before_other_rules() {
    // A newer format may well have a different file tree and piece length.
    let info = enc(&dict(vec![
        ("file tree", B::I(5)),
        ("meta version", B::I(3)),
        ("name", s("t")),
        ("piece length", B::I(7)),
    ]));
    assert_eq!(validate(&info), Err(MetaV2Error::UnsupportedMetaVersion(3)));
}

#[test]
fn piece_length_rules() {
    let t = || tree(vec![("a", file(1, Some(root_for("a"))))]);
    for bad in [
        0i64, 1, 8192, 16383, 16385, 24576, 32767, 65537, 2147483647, -16384,
    ] {
        assert_eq!(
            validate(&info_with(t(), bad)),
            Err(MetaV2Error::InvalidPieceLength(bad)),
            "piece length {bad}"
        );
    }
    for good in [16384i64, 32768, 65536, 1 << 20, 1 << 30] {
        assert!(
            validate(&info_with(t(), good)).is_ok(),
            "piece length {good}"
        );
    }
    assert_eq!(
        validate(&info_with(t(), 1 << 31)),
        Err(MetaV2Error::InvalidPieceLength(1 << 31))
    );

    let missing = enc(&dict(vec![
        ("file tree", t()),
        ("meta version", B::I(2)),
        ("name", s("t")),
    ]));
    assert_eq!(validate(&missing), Err(MetaV2Error::MissingPieceLength));
}

#[test]
fn name_and_tree_are_required() {
    let no_name = enc(&dict(vec![
        ("file tree", tree(vec![("a", file(1, Some(root_for("a"))))])),
        ("meta version", B::I(2)),
        ("piece length", B::I(16384)),
    ]));
    assert_eq!(validate(&no_name), Err(MetaV2Error::MissingName));
    let no_tree = enc(&dict(vec![
        ("meta version", B::I(2)),
        ("name", s("t")),
        ("piece length", B::I(16384)),
    ]));
    assert_eq!(validate(&no_tree), Err(MetaV2Error::MissingFileTree));
    assert_eq!(
        validate(&info_with(B::D(vec![]), 16384)),
        Err(MetaV2Error::NoFiles)
    );
}

#[test]
fn file_tree_structure() {
    // The root is a file.
    let root_is_file = info_with(file(1, Some(root_for("a"))), 16384);
    assert_eq!(
        validate(&root_is_file),
        Err(MetaV2Error::FileTreeRootIsFile)
    );

    // A file with an empty name, at the root or deeper.
    let empty_name = info_with(
        dict(vec![
            ("", dict(vec![("", dict(vec![("length", B::I(1))]))])),
            ("x", file(1, Some(root_for("x")))),
        ]),
        16384,
    );
    assert_eq!(validate(&empty_name), Err(MetaV2Error::EmptyPathComponent));

    // A file's node holds nothing else.
    let siblings = info_with(
        dict(vec![(
            "d",
            dict(vec![
                ("", dict(vec![("length", B::I(1))])),
                ("other", file(1, Some(root_for("o")))),
            ]),
        )]),
        16384,
    );
    assert_eq!(
        validate(&siblings),
        Err(MetaV2Error::FileNodeHasSiblings { path: "d".into() })
    );

    // A node that isn't a dictionary.
    let leaf_int = info_with(dict(vec![("a", B::I(5))]), 16384);
    assert!(matches!(
        validate(&leaf_int),
        Err(MetaV2Error::InvalidFileTreeEntry { .. })
    ));
    let file_not_dict = info_with(dict(vec![("a", dict(vec![("", B::I(5))]))]), 16384);
    assert!(matches!(
        validate(&file_not_dict),
        Err(MetaV2Error::InvalidFileTreeEntry { .. })
    ));
}

#[test]
fn file_tree_depth_is_limited() {
    let nested = |depth: usize| {
        let path = vec!["d"; depth].join("/") + "/f";
        return info_of(vec![(path.as_str(), file(1, Some(root_for("f"))))]);
    };
    assert!(validate(&nested(10)).is_ok());
    assert!(validate(&nested(MAX_PATH_DEPTH - 1)).is_ok());
    assert_eq!(
        validate(&nested(MAX_PATH_DEPTH + 20)),
        Err(MetaV2Error::FileTreeTooDeep(MAX_PATH_DEPTH))
    );
}

#[test]
fn file_length_rules() {
    let no_length = info_of(vec![(
        "a",
        dict(vec![("", dict(vec![("pieces root", s(root_for("a")))]))]),
    )]);
    assert!(matches!(
        validate(&no_length),
        Err(MetaV2Error::InvalidFileLength { .. })
    ));
    assert!(matches!(
        validate(&one_file(-1, Some(root_for("a")))),
        Err(MetaV2Error::InvalidFileLength { .. })
    ));
}

#[test]
fn pieces_root_rules() {
    assert_eq!(
        validate(&one_file(100, None)),
        Err(MetaV2Error::MissingPiecesRoot { path: "a".into() })
    );
    let short = info_of(vec![(
        "a",
        dict(vec![(
            "",
            dict(vec![("length", B::I(100)), ("pieces root", s([1u8; 31]))]),
        )]),
    )]);
    assert_eq!(
        validate(&short),
        Err(MetaV2Error::InvalidPiecesRoot {
            path: "a".into(),
            len: 31
        })
    );
    assert_eq!(
        validate(&one_file(100, Some(ZERO_HASH))),
        Err(MetaV2Error::ZeroPiecesRoot { path: "a".into() })
    );
    // Also for a file within one piece.
    assert_eq!(
        validate(&one_file(1, Some(ZERO_HASH))),
        Err(MetaV2Error::ZeroPiecesRoot { path: "a".into() })
    );
}

#[test]
fn empty_files_have_no_root() {
    let v2 = validate(&info_of(vec![
        ("empty", file(0, None)),
        ("full", file(5, Some(root_for("f")))),
    ]))
    .unwrap();
    assert_eq!(v2.files[0].pieces_root, None);
    assert!(!v2.files[0].has_data());
    // A root on an empty file is not looked at, not even a zero one.
    let v2 = validate(&info_of(vec![("empty", file(0, Some(ZERO_HASH)))])).unwrap();
    assert_eq!(v2.files[0].pieces_root, None);
    assert_eq!(v2.total_pieces, 0);
}

#[test]
fn padding_files_are_invalid_in_v2() {
    let pad = info_of(vec![(
        "a",
        file_with(100, Some(root_for("a")), vec![("attr", s("p"))]),
    )]);
    assert_eq!(
        validate(&pad),
        Err(MetaV2Error::PadFileInTree { path: "a".into() })
    );
}

#[test]
fn attributes_other_than_padding_are_kept() {
    let v2 = validate(&info_of(vec![(
        "a",
        file_with(100, Some(root_for("a")), vec![("attr", s("xh"))]),
    )]))
    .unwrap();
    assert!(v2.files[0].attrs.executable);
    assert!(v2.files[0].attrs.hidden);
    assert!(!v2.files[0].attrs.symlink);
}

#[test]
fn symlink_rules() {
    let link = |length: i64, target: Option<B>| {
        let mut extra = vec![("attr", s("l"))];
        if let Some(target) = target {
            extra.push(("symlink path", target));
        }
        return info_of(vec![("a", file_with(length, None, extra))]);
    };
    let ok = validate(&link(0, Some(B::L(vec![s("x"), s("y")])))).unwrap();
    assert!(ok.files[0].attrs.symlink);
    assert_eq!(ok.files[0].symlink_path, Some(vec!["x".into(), "y".into()]));
    assert_eq!(ok.files[0].pieces_root, None);
    assert!(!ok.files[0].has_data());

    assert_eq!(
        validate(&link(5, Some(B::L(vec![s("x")])))),
        Err(MetaV2Error::SymlinkWithData { path: "a".into() })
    );
    assert_eq!(
        validate(&link(0, None)),
        Err(MetaV2Error::SymlinkWithoutTarget { path: "a".into() })
    );
    assert_eq!(
        validate(&link(0, Some(B::L(vec![])))),
        Err(MetaV2Error::SymlinkWithoutTarget { path: "a".into() })
    );
    assert_eq!(
        validate(&link(0, Some(B::L(vec![s("x"), s("..")])))),
        Err(MetaV2Error::SymlinkTargetTraversal { path: "a".into() })
    );
    assert_eq!(
        validate(&link(0, Some(B::L(vec![s("x/y")])))),
        Err(MetaV2Error::SymlinkTargetSeparator { path: "a".into() })
    );
    assert_eq!(
        validate(&link(0, Some(B::L(vec![s("x\\y")])))),
        Err(MetaV2Error::SymlinkTargetSeparator { path: "a".into() })
    );
}

#[test]
fn files_come_in_sorted_tree_order() {
    let v2 = validate(&info_of(vec![
        ("z", file(1, Some(root_for("z")))),
        ("a/b", file(1, Some(root_for("ab")))),
        ("a/a", file(1, Some(root_for("aa")))),
        ("m", file(1, Some(root_for("m")))),
    ]))
    .unwrap();
    let paths: Vec<_> = v2.files.iter().map(|f| f.display_path()).collect();
    assert_eq!(paths, ["a/a", "a/b", "m", "z"]);
}

#[test]
fn sanitizing_components() {
    assert_eq!(sanitize_component(b"file.txt"), "file.txt");
    assert_eq!(sanitize_component("héllo".as_bytes()), "héllo");
    assert_eq!(sanitize_component(b"a/b"), "ab");
    assert_eq!(sanitize_component(b"a\\b"), "ab");
    assert_eq!(sanitize_component(b"a\x00b\x1fc"), "a_b_c");
    assert_eq!(sanitize_component(b"\x82est"), "_est");
    assert_eq!(sanitize_component(b"\x82est/MB"), "_estMB");
    assert_eq!(sanitize_component(b"/"), "_");
    assert_eq!(sanitize_component(b""), "_");
    assert_eq!(sanitize_component(b"."), "_");
    assert_eq!(sanitize_component(b".."), "_");
    assert_eq!(sanitize_component(b"..."), "...");
    // Dropping the separator out of `../` leaves `..`, which is replaced, not kept.
    assert_eq!(sanitize_component(b"../"), "_");
    assert_eq!(sanitize_component(b"./."), "_");
}

#[test]
fn sanitized_paths_never_escape() {
    let v2 = validate(&info_of(vec![
        ("..", file(1, Some(root_for("1")))),
        ("d/..", file(1, Some(root_for("2")))),
        (".", file(1, Some(root_for("3")))),
    ]))
    .unwrap();
    for file in &v2.files {
        assert!(
            file.path
                .iter()
                .all(|c| c != ".." && c != "." && !c.contains(['/', '\\'])),
            "{:?}",
            file.path
        );
    }
}

#[test]
fn colliding_sanitized_paths_are_made_unique() {
    // "a", "a/" and "a\" are three different keys that all sanitize to "a".
    let v2 = validate(&info_of(vec![
        ("a", file(1, Some(root_for("1")))),
        ("a\\", file(1, Some(root_for("2")))),
    ]))
    .unwrap();
    let paths: Vec<_> = v2.files.iter().map(|f| f.display_path()).collect();
    assert_eq!(paths, ["a", "a.1"]);
    // The raw path is untouched, for the hybrid comparison.
    assert_eq!(v2.files[1].raw_path, vec![b"a\\".to_vec()]);

    // A sanitized file name can't take the place of a directory either.
    let v2 = validate(&info_of(vec![
        ("d/f", file(1, Some(root_for("1")))),
        ("d\\", file(1, Some(root_for("2")))),
    ]))
    .unwrap();
    let paths: Vec<_> = v2.files.iter().map(|f| f.display_path()).collect();
    assert_eq!(paths, ["d/f", "d.1"]);
}

#[test]
fn same_root_rule() {
    // Identical files are fine.
    let same = validate(&info_of(vec![
        ("a", file(100, Some(root_for("x")))),
        ("b", file(100, Some(root_for("x")))),
    ]))
    .unwrap();
    assert_eq!(same.files.len(), 2);
    // The same root with another length cannot be the same content.
    assert_eq!(
        validate(&info_of(vec![
            ("a", file(100, Some(root_for("x")))),
            ("b", file(64, Some(root_for("x")))),
        ])),
        Err(MetaV2Error::SameRootDifferentLength {
            first: "a".into(),
            second: "b".into()
        })
    );
}

#[test]
fn size_limits() {
    // 2^33 pieces.
    let big = 1i64 << 45;
    let files: Vec<_> = (0..4)
        .map(|n| {
            let name = format!("f{n}");
            let root = root_for(&name);
            return (name, root);
        })
        .collect();
    let info = info_of(
        files
            .iter()
            .map(|(name, root)| (name.as_str(), file(big, Some(*root))))
            .collect(),
    );
    // 4 files of 2^31 pieces are too many.
    assert!(matches!(
        validate(&info),
        Err(MetaV2Error::TooManyPieces(n)) if n > i32::MAX as u128
    ));
    // A file that spans 16 TiB or more.
    let huge = info_with(
        tree(vec![("a", file((1i64 << 44) - 1, Some(root_for("a"))))]),
        1 << 20,
    );
    assert!(matches!(
        validate(&huge),
        Err(MetaV2Error::FileTooLarge { .. })
    ));
    // Just below is fine.
    let ok = info_with(
        tree(vec![(
            "a",
            file((1i64 << 44) - (1 << 20), Some(root_for("a"))),
        )]),
        1 << 20,
    );
    assert!(validate(&ok).is_ok());
}

// ---------------------------------------------------------------------------------------
// Strict bencoding of the info dict.
// ---------------------------------------------------------------------------------------

#[test]
fn info_must_be_canonical() {
    let good = one_file(100, Some(root_for("a")));
    assert!(validate(&good).is_ok());

    // Unsorted keys: `name` before `meta version`.
    let mut unsorted = Vec::new();
    unsorted.extend(b"d4:name1:t12:meta versioni2e9:file tree");
    unsorted.extend(enc(&tree(vec![("a", file(1, Some(root_for("a"))))])));
    unsorted.extend(b"12:piece lengthi16384ee");
    assert!(matches!(
        validate(&unsorted),
        Err(MetaV2Error::Bencode(CanonicalError::UnsortedKeys(_)))
    ));

    // A duplicate key.
    let mut duplicate = Vec::new();
    duplicate.extend(b"d9:file tree");
    duplicate.extend(enc(&tree(vec![("a", file(1, Some(root_for("a"))))])));
    duplicate.extend(b"12:meta versioni2e12:meta versioni2e4:name1:t12:piece lengthi16384ee");
    assert!(matches!(
        validate(&duplicate),
        Err(MetaV2Error::Bencode(CanonicalError::DuplicateKey(_)))
    ));

    // An integer with a leading zero.
    let mut leading_zero = Vec::new();
    leading_zero.extend(b"d9:file tree");
    leading_zero.extend(enc(&tree(vec![("a", file(1, Some(root_for("a"))))])));
    leading_zero.extend(b"12:meta versioni2e4:name1:t12:piece lengthi016384ee");
    assert!(matches!(
        validate(&leading_zero),
        Err(MetaV2Error::Bencode(CanonicalError::NonCanonicalInteger(_)))
    ));

    // Trailing garbage.
    let mut trailing = good.clone();
    trailing.push(b'x');
    assert!(matches!(
        validate(&trailing),
        Err(MetaV2Error::Bencode(CanonicalError::TrailingBytes(1)))
    ));
}

#[test]
fn deeply_nested_info_is_rejected_without_recursing() {
    let mut info = b"d9:file tree".to_vec();
    info.extend(std::iter::repeat_n(b'l', 200_000));
    info.extend(std::iter::repeat_n(b'e', 200_000));
    info.push(b'e');
    assert!(matches!(
        validate(&info),
        Err(MetaV2Error::Bencode(CanonicalError::DepthExceeded(_)))
    ));
}

// ---------------------------------------------------------------------------------------
// Piece layers, with real merkle trees.
// ---------------------------------------------------------------------------------------

/// Deterministic content, same as in the merkle tests.
fn content(len: usize) -> Vec<u8> {
    return (0..len)
        .map(|i| ((i * 7 + (i >> 8) * 13 + 5) % 256) as u8)
        .collect();
}

struct RealFile {
    len: usize,
    root: Hash,
    layer: Vec<Hash>,
}

fn real_file(len: usize, piece_length: u64) -> RealFile {
    let data = content(len);
    let leaves = leaves_from_data(&data);
    return RealFile {
        len,
        root: root_from_file_leaves(&leaves, piece_length).unwrap(),
        layer: piece_layer_from_leaves(&leaves, piece_length).unwrap(),
    };
}

fn flat(layer: &[Hash]) -> Vec<u8> {
    return layer.iter().flatten().copied().collect();
}

/// A `.torrent` with the given info dict and piece layers.
fn torrent_with_layers(info: &[u8], layers: Option<B>) -> Vec<u8> {
    let mut out = b"d4:info".to_vec();
    out.extend(info);
    if let Some(layers) = layers {
        out.extend(b"12:piece layers");
        out.extend(enc(&layers));
    }
    out.push(b'e');
    return out;
}

fn layers_dict(entries: Vec<(Hash, Vec<u8>)>) -> B {
    return B::D(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_vec(), s(v)))
            .collect(),
    );
}

const PIECE: u64 = 32768;

fn layered_info(files: &[(&str, &RealFile)]) -> Vec<u8> {
    return info_with(
        tree(
            files
                .iter()
                .map(|(name, f)| (*name, file(f.len as i64, Some(f.root))))
                .collect(),
        ),
        PIECE as i64,
    );
}

fn validate_torrent(
    info: &[u8],
    layers: Option<B>,
) -> Result<ValidatedTorrentMetaV2Info, MetaV2Error> {
    let torrent = torrent_with_layers(info, layers);
    let parts = split_torrent_file(&torrent)?;
    assert_eq!(parts.info_bytes, info, "info bytes are returned verbatim");
    return validate_v2_info(parts.info_bytes, parts.piece_layers.as_ref());
}

#[test]
fn valid_piece_layers() {
    // 6 pieces (not a power of two), and a file within one piece (needs no layer).
    let big = real_file(5 * 32768 + 10, PIECE);
    let small = real_file(1000, PIECE);
    assert_eq!(big.layer.len(), 6);
    let info = layered_info(&[("big", &big), ("small", &small)]);
    let v2 =
        validate_torrent(&info, Some(layers_dict(vec![(big.root, flat(&big.layer))]))).unwrap();
    assert!(v2.piece_layers_complete());
    assert_eq!(v2.piece_layers[0].as_deref(), Some(&big.layer[..]));
    assert_eq!(v2.piece_layers[1], None);
}

#[test]
fn piece_layers_may_be_absent_or_partial() {
    let a = real_file(3 * 32768, PIECE);
    let b = real_file(4 * 32768 + 1, PIECE);
    let info = layered_info(&[("a", &a), ("b", &b)]);

    // The whole field is absent (like magnet metadata).
    let none = validate_torrent(&info, None).unwrap();
    assert!(!none.piece_layers_complete());
    assert_eq!(none.piece_layers, vec![None, None]);
    assert_eq!(validate_v2_info(&info, None).unwrap(), none);

    // Present, but empty.
    let empty = validate_torrent(&info, Some(layers_dict(vec![]))).unwrap();
    assert!(!empty.piece_layers_complete());

    // One of two.
    let partial =
        validate_torrent(&info, Some(layers_dict(vec![(b.root, flat(&b.layer))]))).unwrap();
    assert!(!partial.piece_layers_complete());
    assert_eq!(partial.piece_layers[0], None);
    assert!(partial.piece_layers[1].is_some());

    // All.
    let all = validate_torrent(
        &info,
        Some(layers_dict(vec![
            (a.root, flat(&a.layer)),
            (b.root, flat(&b.layer)),
        ])),
    )
    .unwrap();
    assert!(all.piece_layers_complete());
}

#[test]
fn identical_files_share_a_layer() {
    let a = real_file(3 * 32768, PIECE);
    let info = layered_info(&[("a", &a), ("b", &a)]);
    let v2 = validate_torrent(&info, Some(layers_dict(vec![(a.root, flat(&a.layer))]))).unwrap();
    assert!(v2.piece_layers_complete());
    assert_eq!(v2.piece_layers[0], v2.piece_layers[1]);
}

#[test]
fn invalid_piece_layers() {
    let a = real_file(3 * 32768 + 5, PIECE);
    let info = layered_info(&[("a", &a)]);
    let good = flat(&a.layer);

    // Not a multiple of 32 bytes.
    let mut odd = good.clone();
    odd.push(0);
    assert_eq!(
        validate_torrent(&info, Some(layers_dict(vec![(a.root, odd)]))),
        Err(MetaV2Error::PieceLayerNotMultipleOf32 {
            path: "a".into(),
            len: good.len() + 1
        })
    );

    // Wrong number of hashes, either way.
    let mut longer = good.clone();
    longer.extend([7u8; 32]);
    assert_eq!(
        validate_torrent(&info, Some(layers_dict(vec![(a.root, longer)]))),
        Err(MetaV2Error::InvalidPieceLayerSize {
            path: "a".into(),
            expected: 4,
            actual: 5
        })
    );
    assert_eq!(
        validate_torrent(
            &info,
            Some(layers_dict(vec![(a.root, good[..96].to_vec())]))
        ),
        Err(MetaV2Error::InvalidPieceLayerSize {
            path: "a".into(),
            expected: 4,
            actual: 3
        })
    );

    // Right size, wrong content.
    let mut tampered = good.clone();
    tampered[40] ^= 1;
    assert_eq!(
        validate_torrent(&info, Some(layers_dict(vec![(a.root, tampered)]))),
        Err(MetaV2Error::PieceLayerRootMismatch { path: "a".into() })
    );
    // The hashes in another order.
    let mut swapped = a.layer.clone();
    swapped.swap(0, 1);
    assert_eq!(
        validate_torrent(&info, Some(layers_dict(vec![(a.root, flat(&swapped))]))),
        Err(MetaV2Error::PieceLayerRootMismatch { path: "a".into() })
    );
}

#[test]
fn piece_layer_entries_must_belong_to_a_file() {
    let a = real_file(3 * 32768, PIECE);
    let small = real_file(1000, PIECE);
    let info = layered_info(&[("a", &a), ("small", &small)]);

    // A root that is not a file's.
    let stranger = root_for("stranger");
    assert_eq!(
        validate_torrent(
            &info,
            Some(layers_dict(vec![
                (a.root, flat(&a.layer)),
                (stranger, vec![0; 64])
            ]))
        ),
        Err(MetaV2Error::UnknownPieceLayerEntry {
            root: Id32::new(stranger).as_string()
        })
    );
    // The root of a file that fits in one piece has no layer.
    assert_eq!(
        validate_torrent(
            &info,
            Some(layers_dict(vec![(small.root, flat(&small.layer))]))
        ),
        Err(MetaV2Error::UnknownPieceLayerEntry {
            root: Id32::new(small.root).as_string()
        })
    );
}

#[test]
fn piece_layer_structure() {
    let a = real_file(3 * 32768, PIECE);
    let info = layered_info(&[("a", &a)]);

    // A key that isn't a 32-byte root.
    let bad_key = B::D(vec![(vec![1u8; 33], s(flat(&a.layer)))]);
    assert_eq!(
        validate_torrent(&info, Some(bad_key)),
        Err(MetaV2Error::PieceLayerInvalidKey { len: 33 })
    );
    // A value that isn't a string.
    let bad_value = B::D(vec![(a.root.to_vec(), B::I(512))]);
    assert_eq!(
        validate_torrent(&info, Some(bad_value)),
        Err(MetaV2Error::PieceLayerNotBytes)
    );
    // Not a dictionary.
    assert_eq!(
        validate_torrent(&info, Some(B::L(vec![]))),
        Err(MetaV2Error::PieceLayersNotADictionary)
    );
}

#[test]
fn torrent_file_trailing_whitespace_is_tolerated() {
    let a = real_file(1000, PIECE);
    let info = layered_info(&[("a", &a)]);
    let mut torrent = torrent_with_layers(&info, None);
    torrent.extend(b"\n\r\n ");
    let parts = split_torrent_file(&torrent).unwrap();
    assert_eq!(parts.info_bytes, &info[..]);
    // But not other trailing data.
    torrent.extend(b"x");
    assert!(matches!(
        split_torrent_file(&torrent),
        Err(MetaV2Error::Malformed(_))
    ));
    // The info dict is not looked at when splitting.
    let odd = split_torrent_file(b"d4:infoi5ee").unwrap();
    assert_eq!(odd.info_bytes, b"i5e");
    assert!(matches!(
        validate_v2_info(odd.info_bytes, None),
        Err(MetaV2Error::Malformed(_))
    ));
}

#[test]
fn torrent_file_without_info_is_malformed() {
    assert!(matches!(
        split_torrent_file(b"d8:announce1:xe"),
        Err(MetaV2Error::Malformed(_))
    ));
    assert!(matches!(
        split_torrent_file(b"i5e"),
        Err(MetaV2Error::Malformed(_))
    ));
}

// ---------------------------------------------------------------------------------------
// Hybrid consistency.
// ---------------------------------------------------------------------------------------

const HYBRID_PIECE: i64 = 16384;

/// A hybrid info dict. `v2_files` is `(path, length)`, `v1_files` is `(path, length, is pad)`.
fn hybrid_info(v2_files: &[(&str, i64)], v1_files: &[(&str, i64, bool)]) -> Vec<u8> {
    let tree = tree(
        v2_files
            .iter()
            .map(|(path, len)| (*path, file(*len, (*len > 0).then(|| root_for(path)))))
            .collect(),
    );
    let files = B::L(
        v1_files
            .iter()
            .map(|(path, len, pad)| {
                let mut items = vec![
                    ("length", B::I(*len)),
                    ("path", B::L(path.split('/').map(s).collect())),
                ];
                if *pad {
                    items.push(("attr", s("p")));
                }
                return dict(items);
            })
            .collect(),
    );
    return enc(&dict(vec![
        ("file tree", tree),
        ("files", files),
        ("meta version", B::I(2)),
        ("name", s("t")),
        ("piece length", B::I(HYBRID_PIECE)),
        ("pieces", s([9u8; 20])),
    ]));
}

fn check(info: &[u8]) -> Result<(), MetaV2Error> {
    let v2 = validate(info)?;
    let v1: TorrentMetaV1Info<ByteBuf<'_>> = bencode::from_bytes(info).unwrap();
    return check_hybrid_consistency(&v1, &v2);
}

#[test]
fn consistent_hybrid() {
    // a: 20000 bytes (2 pieces, 12768 of padding), b: exactly one piece, c: 100 bytes.
    let info = hybrid_info(
        &[("a", 20000), ("b", 16384), ("c", 100)],
        &[
            ("a", 20000, false),
            (".pad/12768", 12768, true),
            ("b", 16384, false),
            ("c", 100, false),
        ],
    );
    assert_eq!(check(&info), Ok(()));
    // With a tail pad (to the end of the last piece) too.
    let info = hybrid_info(
        &[("a", 20000), ("b", 16384), ("c", 100)],
        &[
            ("a", 20000, false),
            (".pad/12768", 12768, true),
            ("b", 16384, false),
            ("c", 100, false),
            (".pad/16284", 16284, true),
        ],
    );
    assert_eq!(check(&info), Ok(()));
}

#[test]
fn missing_tail_pad_is_accepted() {
    let info = hybrid_info(
        &[("a", 20000), ("b", 100)],
        &[
            ("a", 20000, false),
            (".pad/12768", 12768, true),
            ("b", 100, false),
        ],
    );
    assert_eq!(check(&info), Ok(()));
}

#[test]
fn missing_middle_pad() {
    let info = hybrid_info(
        &[("a", 20000), ("b", 100)],
        &[("a", 20000, false), ("b", 100, false)],
    );
    assert_eq!(
        check(&info),
        Err(MetaV2Error::HybridBadAlignment { path: "b".into() })
    );
}

#[test]
fn wrong_pad_length() {
    // 1 byte short, and 1 byte too long.
    for pad in [12767, 12769] {
        let info = hybrid_info(
            &[("a", 20000), ("b", 100)],
            &[
                ("a", 20000, false),
                (".pad/x", pad, true),
                ("b", 100, false),
            ],
        );
        assert_eq!(
            check(&info),
            Err(MetaV2Error::HybridBadAlignment { path: "b".into() }),
            "pad of {pad}"
        );
    }
    // A pad of a whole piece more than needed is aligned, but it isn't the gap.
    let info = hybrid_info(
        &[("a", 20000), ("b", 100)],
        &[
            ("a", 20000, false),
            (".pad/x", 12768 + 16384, true),
            ("b", 100, false),
        ],
    );
    assert_eq!(
        check(&info),
        Err(MetaV2Error::HybridBadAlignment { path: "b".into() })
    );
    // A tail pad that doesn't end on a boundary.
    let info = hybrid_info(&[("a", 20000)], &[("a", 20000, false), (".pad/x", 5, true)]);
    assert_eq!(
        check(&info),
        Err(MetaV2Error::HybridBadAlignment {
            path: "(trailing padding)".into()
        })
    );
}

#[test]
fn wrong_order() {
    // v1 lists b before a, v2 (sorted) has a first.
    let info = hybrid_info(
        &[("a", 16384), ("b", 16384)],
        &[("b", 16384, false), ("a", 16384, false)],
    );
    assert_eq!(
        check(&info),
        Err(MetaV2Error::HybridPathMismatch {
            index: 0,
            v1: "b".into(),
            v2: "a".into()
        })
    );
}

#[test]
fn wrong_length() {
    let info = hybrid_info(
        &[("a", 16384), ("b", 16384)],
        &[("a", 16384, false), ("b", 16383, false)],
    );
    assert_eq!(
        check(&info),
        Err(MetaV2Error::HybridLengthMismatch {
            path: "b".into(),
            v1: 16383,
            v2: 16384
        })
    );
}

#[test]
fn wrong_path_and_count() {
    let info = hybrid_info(&[("a", 16384)], &[("x", 16384, false)]);
    assert!(matches!(
        check(&info),
        Err(MetaV2Error::HybridPathMismatch { index: 0, .. })
    ));
    // v1 has a file v2 does not have, and the other way around.
    let info = hybrid_info(&[("a", 16384)], &[("a", 16384, false), ("b", 16384, false)]);
    assert_eq!(
        check(&info),
        Err(MetaV2Error::HybridFileCountMismatch { v1: 2, v2: 1 })
    );
    let info = hybrid_info(&[("a", 16384), ("b", 16384)], &[("a", 16384, false)]);
    assert_eq!(
        check(&info),
        Err(MetaV2Error::HybridFileCountMismatch { v1: 1, v2: 2 })
    );
}

#[test]
fn empty_files_take_no_alignment() {
    // Empty files may be anywhere, a pad that is before one still counts for the next file.
    let info = hybrid_info(
        &[("a", 100), ("b", 0), ("c", 100), ("d", 0)],
        &[
            ("a", 100, false),
            ("b", 0, false),
            (".pad/16284", 16284, true),
            ("c", 100, false),
            ("d", 0, false),
        ],
    );
    assert_eq!(check(&info), Ok(()));
    let info = hybrid_info(
        &[("a", 100), ("b", 0), ("c", 100)],
        &[
            ("a", 100, false),
            (".pad/16284", 16284, true),
            ("b", 0, false),
            ("c", 100, false),
        ],
    );
    assert_eq!(check(&info), Ok(()));
}

#[test]
fn single_file_hybrid_uses_the_name() {
    // v1 single-file mode: `length` and `name`. v2: the same name in the tree.
    let tree = tree(vec![("t", file(100, Some(root_for("t"))))]);
    let info = enc(&dict(vec![
        ("file tree", tree),
        ("length", B::I(100)),
        ("meta version", B::I(2)),
        ("name", s("t")),
        ("piece length", B::I(HYBRID_PIECE)),
        ("pieces", s([9u8; 20])),
    ]));
    assert_eq!(check(&info), Ok(()));

    let tree = tree_named("other");
    let info = enc(&dict(vec![
        ("file tree", tree),
        ("length", B::I(100)),
        ("meta version", B::I(2)),
        ("name", s("t")),
        ("piece length", B::I(HYBRID_PIECE)),
        ("pieces", s([9u8; 20])),
    ]));
    assert!(matches!(
        check(&info),
        Err(MetaV2Error::HybridPathMismatch { .. })
    ));
}

fn tree_named(name: &str) -> B {
    return tree(vec![(name, file(100, Some(root_for("t"))))]);
}

// ---------------------------------------------------------------------------------------
// The libtorrent conformance corpus (`src/resources/test/libtorrent_v2/`, see its README).
// ---------------------------------------------------------------------------------------

macro_rules! corpus {
    ($($name:literal),* $(,)?) => {
        const CORPUS: &[(&str, &[u8])] = &[
            $(($name, include_bytes!(concat!("../resources/test/libtorrent_v2/", $name)))),*
        ];
    };
}

corpus!(
    "empty-files-1.torrent",
    "empty-files-2.torrent",
    "empty-files-3.torrent",
    "empty-files-4.torrent",
    "empty-files-5.torrent",
    "v2.torrent",
    "v2_bad_file_alignment.torrent",
    "v2_deep_recursion.torrent",
    "v2_empty_file.torrent",
    "v2_empty_filename.torrent",
    "v2_hybrid-missing-tailpad.torrent",
    "v2_hybrid.torrent",
    "v2_identical_files.torrent",
    "v2_incomplete_piece_layer.torrent",
    "v2_invalid_file.torrent",
    "v2_invalid_filename.torrent",
    "v2_invalid_filename2.torrent",
    "v2_invalid_pad_file.torrent",
    "v2_invalid_piece_layer.torrent",
    "v2_invalid_piece_layer_root.torrent",
    "v2_invalid_piece_layer_size.torrent",
    "v2_invalid_root_hash.torrent",
    "v2_large_file.torrent",
    "v2_large_offset.torrent",
    "v2_mismatching_metadata.torrent",
    "v2_missing_file_root_invalid_symlink.torrent",
    "v2_multipiece_file.torrent",
    "v2_multiple_files.torrent",
    "v2_no_piece_layers.torrent",
    "v2_no_power2_piece.torrent",
    "v2_non_multiple_piece_layer.torrent",
    "v2_only.torrent",
    "v2_overlong_integer.torrent",
    "v2_piece_layer_invalid_file_hash.torrent",
    "v2_piece_size.torrent",
    "v2_same_root_multi_piece.torrent",
    "v2_same_root_single_piece.torrent",
    "v2_symlinks.torrent",
    "v2_unknown_piece_layer_entry.torrent",
    "v2_unordered_files.torrent",
    "v2_zero_root.torrent",
    "v2_zero_root_small.torrent",
);

fn fixture(name: &str) -> &'static [u8] {
    return CORPUS
        .iter()
        .find(|(candidate, _)| *candidate == name)
        .unwrap_or_else(|| panic!("{name} is not in the corpus table"))
        .1;
}

fn load(name: &str) -> Result<ValidatedTorrentFileV2, MetaV2Error> {
    return validate_torrent_file(fixture(name));
}

fn hex_hash(h: &Hash) -> String {
    return Id32::new(*h).as_string();
}

/// The v2 info hash of a fixture.
fn v2_info_hash(name: &str) -> String {
    let trimmed = trim_trailing_whitespace(fixture(name));
    let parts = split_torrent_file(trimmed).unwrap();
    let hashes = InfoHashes::from_info_bytes(parts.info_bytes, false, Some(2)).unwrap();
    return hashes.v2().unwrap().as_string();
}

/// Every file of the corpus has a test, and no test is for a file that isn't there.
#[test]
fn corpus_table_covers_the_directory() {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/resources/test/libtorrent_v2"
    );
    let mut on_disk: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".torrent"))
        .collect();
    on_disk.sort();
    let listed: Vec<String> = CORPUS.iter().map(|(name, _)| name.to_string()).collect();
    assert_eq!(on_disk, listed);
    // And each of them is judged below.
    let mut judged: Vec<&str> = CORPUS_OUTCOMES.iter().map(|(name, _)| *name).collect();
    judged.sort();
    assert_eq!(
        judged,
        listed.iter().map(String::as_str).collect::<Vec<_>>(),
        "every fixture needs an expected outcome"
    );
}

enum Outcome {
    /// Loads as a hybrid (v1 and v2 halves, consistent).
    Hybrid,
    /// Loads as v2 only.
    V2Only,
    /// Rejected with this error.
    Rejected(fn(&MetaV2Error) -> bool),
}
use Outcome::*;

const CORPUS_OUTCOMES: &[(&str, Outcome)] = &[
    // Must load.
    ("v2.torrent", Hybrid),
    ("v2_multipiece_file.torrent", Hybrid),
    ("v2_only.torrent", V2Only),
    ("v2_invalid_filename.torrent", V2Only),
    ("v2_invalid_filename2.torrent", V2Only),
    ("v2_multiple_files.torrent", V2Only),
    ("v2_symlinks.torrent", V2Only),
    ("v2_hybrid.torrent", Hybrid),
    ("empty-files-1.torrent", Hybrid),
    ("empty-files-2.torrent", Hybrid),
    ("empty-files-3.torrent", Hybrid),
    ("empty-files-4.torrent", Hybrid),
    ("empty-files-5.torrent", Hybrid),
    ("v2_no_piece_layers.torrent", V2Only),
    ("v2_incomplete_piece_layer.torrent", V2Only),
    ("v2_identical_files.torrent", Hybrid),
    // Decided, see the corpus README.
    ("v2_empty_file.torrent", Hybrid),
    ("v2_hybrid-missing-tailpad.torrent", Hybrid),
    (
        "v2_invalid_root_hash.torrent",
        Rejected(|e| matches!(e, MetaV2Error::PieceLayerRootMismatch { .. })),
    ),
    // Must be rejected.
    (
        "v2_mismatching_metadata.torrent",
        Rejected(|e| matches!(e, MetaV2Error::HybridPathMismatch { .. })),
    ),
    (
        "v2_no_power2_piece.torrent",
        Rejected(|e| matches!(e, MetaV2Error::InvalidPieceLength(32767))),
    ),
    (
        "v2_invalid_file.torrent",
        Rejected(|e| matches!(e, MetaV2Error::InvalidFileTreeEntry { .. })),
    ),
    (
        "v2_deep_recursion.torrent",
        Rejected(|e| matches!(e, MetaV2Error::Bencode(CanonicalError::DepthExceeded(_)))),
    ),
    (
        "v2_non_multiple_piece_layer.torrent",
        Rejected(|e| matches!(e, MetaV2Error::PieceLayerNotMultipleOf32 { len: 513, .. })),
    ),
    (
        "v2_piece_layer_invalid_file_hash.torrent",
        Rejected(|e| matches!(e, MetaV2Error::PieceLayerInvalidKey { len: 33 })),
    ),
    (
        "v2_invalid_piece_layer.torrent",
        Rejected(|e| matches!(e, MetaV2Error::PieceLayerNotBytes)),
    ),
    (
        "v2_invalid_piece_layer_root.torrent",
        Rejected(|e| matches!(e, MetaV2Error::PieceLayerRootMismatch { .. })),
    ),
    (
        "v2_unknown_piece_layer_entry.torrent",
        Rejected(|e| matches!(e, MetaV2Error::UnknownPieceLayerEntry { .. })),
    ),
    (
        "v2_invalid_piece_layer_size.torrent",
        Rejected(|e| {
            matches!(
                e,
                MetaV2Error::InvalidPieceLayerSize {
                    expected: 16,
                    actual: 32,
                    ..
                }
            )
        }),
    ),
    (
        "v2_same_root_single_piece.torrent",
        Rejected(|e| matches!(e, MetaV2Error::SameRootDifferentLength { .. })),
    ),
    (
        "v2_same_root_multi_piece.torrent",
        Rejected(|e| matches!(e, MetaV2Error::SameRootDifferentLength { .. })),
    ),
    (
        "v2_bad_file_alignment.torrent",
        Rejected(|e| matches!(e, MetaV2Error::HybridBadAlignment { .. })),
    ),
    (
        "v2_unordered_files.torrent",
        Rejected(|e| matches!(e, MetaV2Error::Bencode(CanonicalError::UnsortedKeys(_)))),
    ),
    (
        "v2_overlong_integer.torrent",
        Rejected(|e| {
            matches!(
                e,
                MetaV2Error::Bencode(CanonicalError::NonCanonicalInteger(_))
            )
        }),
    ),
    (
        "v2_missing_file_root_invalid_symlink.torrent",
        Rejected(|e| matches!(e, MetaV2Error::MissingPiecesRoot { .. })),
    ),
    (
        "v2_large_file.torrent",
        Rejected(|e| matches!(e, MetaV2Error::FileTooLarge { .. })),
    ),
    (
        "v2_large_offset.torrent",
        Rejected(|e| matches!(e, MetaV2Error::TooManyPieces(_))),
    ),
    (
        "v2_piece_size.torrent",
        Rejected(|e| matches!(e, MetaV2Error::InvalidPieceLength(2147483647))),
    ),
    (
        "v2_invalid_pad_file.torrent",
        Rejected(|e| matches!(e, MetaV2Error::PadFileInTree { .. })),
    ),
    (
        "v2_zero_root.torrent",
        Rejected(|e| matches!(e, MetaV2Error::ZeroPiecesRoot { .. })),
    ),
    (
        "v2_zero_root_small.torrent",
        Rejected(|e| matches!(e, MetaV2Error::ZeroPiecesRoot { .. })),
    ),
    (
        // The fixture is structurally broken: the `file tree` is never closed, so the
        // top-level dictionary ends one `e` early and an extra one is left over. That is
        // libtorrent's "parse failed". Empty path components are covered by
        // `file_tree_structure`.
        "v2_empty_filename.torrent",
        Rejected(|e| matches!(e, MetaV2Error::Malformed(_))),
    ),
];

#[test]
fn corpus_outcomes() {
    for (name, outcome) in CORPUS_OUTCOMES {
        let result = load(name);
        match (outcome, result) {
            (Hybrid, Ok(loaded)) => assert!(loaded.hybrid, "{name} should be a hybrid"),
            (V2Only, Ok(loaded)) => assert!(!loaded.hybrid, "{name} should be v2 only"),
            (Rejected(matches), Err(error)) => {
                assert!(matches(&error), "{name} was rejected with {error:?}")
            }
            (Hybrid | V2Only, Err(error)) => panic!("{name} should load, got {error:?}"),
            (Rejected(_), Ok(_)) => panic!("{name} should be rejected"),
        }
    }
}

#[test]
fn corpus_v2_torrent() {
    let loaded = load("v2.torrent").unwrap();
    assert!(loaded.hybrid);
    let v2 = loaded.v2;
    assert_eq!(v2.files.len(), 1);
    assert_eq!(v2.files[0].path, vec!["test64K"]);
    assert_eq!(v2.files[0].length, 65536);
    assert_eq!(
        hex_hash(&v2.files[0].pieces_root.unwrap()),
        "60aae9c7b428f87e0713e88229e18f0adf12cd7b22a0dd8a92bb2485eb7af242"
    );
    assert!(v2.piece_layers_complete());
    assert_eq!(
        v2_info_hash("v2.torrent"),
        "597b180c1a170a585dfc5e85d834d69013ceda174b8f357d5bb1a0ca509faf0a"
    );
}

#[test]
fn corpus_multipiece_and_v2_only() {
    for (name, hybrid, info_hash) in [
        (
            "v2_multipiece_file.torrent",
            true,
            "108ac2c3718ce722e6896edc56c4afa98f1d711ecaace7aad74fca418ebd03de",
        ),
        (
            "v2_only.torrent",
            false,
            "95e04d0c4bad94ab206efa884666fd89777dbe4f7bd9945af1829037a85c6192",
        ),
    ] {
        let loaded = load(name).unwrap();
        assert_eq!(loaded.hybrid, hybrid, "{name}");
        let v2 = &loaded.v2;
        assert_eq!(v2.files.len(), 1);
        assert_eq!(v2.files[0].path, vec!["test1MB"]);
        assert_eq!(v2.files[0].length, 1_048_576);
        assert_eq!(
            hex_hash(&v2.files[0].pieces_root.unwrap()),
            "515ea9181744b817744ded9d2e8e9dc6a8450c0b0c52e24b5077f302ffbd9008"
        );
        // 16 pieces of 64 KiB, and the layer hashes up to the root.
        assert_eq!(v2.piece_layers[0].as_ref().unwrap().len(), 16);
        assert!(v2.piece_layers_complete());
        assert_eq!(v2_info_hash(name), info_hash, "{name}");
    }
}

#[test]
fn corpus_invalid_filenames_are_sanitized_like_libtorrent() {
    // libtorrent: `_estMB`.
    let one = load("v2_invalid_filename.torrent").unwrap().v2;
    assert_eq!(one.files.len(), 1);
    assert_eq!(one.files[0].path, vec!["_estMB"]);
    assert_eq!(one.name, "_estMB");
    assert_eq!(one.files[0].raw_path, vec![b"\x82est/MB".to_vec()]);

    // libtorrent: `test/_`, `test/_.1`, `test/stress_test2`.
    let three = load("v2_invalid_filename2.torrent").unwrap().v2;
    let paths: Vec<_> = three.files.iter().map(|f| f.display_path()).collect();
    assert_eq!(paths, ["_", "_.1", "stress_test2"]);
    assert_eq!(three.name, "test");
}

#[test]
fn corpus_multiple_files() {
    // libtorrent counts 5 files, which includes the 2 padding files of its file storage.
    let v2 = load("v2_multiple_files.torrent").unwrap().v2;
    let paths: Vec<_> = v2.files.iter().map(|f| f.display_path()).collect();
    assert_eq!(paths, ["stress_test0", "stress_test1", "stress_test2"]);
    assert!(v2.piece_layers_complete());
    assert_eq!(v2.piece_length, 1 << 20);
    // 1000, 1000.0002 and 1000.0004 MiB-ish files: 1000, 1001 and 1001 pieces.
    assert_eq!(v2.total_pieces, 1000 + 1001 + 1001);
}

#[test]
fn corpus_symlinks() {
    let v2 = load("v2_symlinks.torrent").unwrap().v2;
    assert_eq!(v2.name, "SDL2.framework");
    assert!(v2.files.len() > 3);
    let targets = ["Headers", "Resources", "SDL2"];
    for (file, target) in v2.files.iter().zip(targets) {
        assert!(file.attrs.symlink, "{:?}", file.path);
        assert_eq!(file.length, 0);
        assert_eq!(
            file.symlink_path,
            Some(vec!["Versions".into(), "Current".into(), target.into()])
        );
    }
    assert!(!v2.files[3].attrs.symlink);
    assert_eq!(v2.files[3].display_path(), "Versions/Current/Headers/SDL.h");
    assert!(v2.files[5].attrs.executable);
    assert!(v2.piece_layers_complete());
}

#[test]
fn corpus_layers_may_be_missing() {
    let none = load("v2_no_piece_layers.torrent").unwrap().v2;
    assert!(!none.piece_layers_complete());
    assert_eq!(none.piece_layers, vec![None]);

    let partial = load("v2_incomplete_piece_layer.torrent").unwrap().v2;
    assert!(!partial.piece_layers_complete());
    assert!(partial.piece_layers[0].is_some());
    assert!(partial.piece_layers[1].is_none());
    assert!(partial.piece_layers[2].is_some());
}

#[test]
fn corpus_identical_files() {
    let v2 = load("v2_identical_files.torrent").unwrap().v2;
    assert_eq!(v2.files.len(), 3);
    assert_eq!(v2.files[0].pieces_root, v2.files[1].pieces_root);
    assert_eq!(v2.files[1].pieces_root, v2.files[2].pieces_root);
    assert!(v2.piece_layers_complete());
    assert_eq!(v2.piece_layers[0], v2.piece_layers[2]);
}

#[test]
fn corpus_hybrids_with_padding() {
    let v2 = load("v2_hybrid.torrent").unwrap().v2;
    assert_eq!(v2.name, "bittorrent-v1-v2-hybrid-test");
    assert_eq!(v2.files.len(), 9);
    assert!(v2.piece_layers_complete());
    assert!(v2.files[1].attrs.executable);

    // The same torrent without the pad after the last file is as valid.
    let missing_tail = load("v2_hybrid-missing-tailpad.torrent").unwrap();
    assert!(missing_tail.hybrid);
    assert_eq!(missing_tail.v2.files.len(), 9);

    // Empty files in between, with their pads.
    for n in 1..=5 {
        let v2 = load(&format!("empty-files-{n}.torrent")).unwrap().v2;
        assert_eq!(v2.files.len(), 6, "empty-files-{n}");
        assert_eq!(
            v2.files.iter().filter(|f| f.length == 0).count(),
            4,
            "empty-files-{n}"
        );
    }
}

#[test]
fn corpus_empty_file_hybrid() {
    let loaded = load("v2_empty_file.torrent").unwrap();
    assert!(loaded.hybrid);
    let v2 = loaded.v2;
    assert_eq!(v2.files.len(), 3);
    assert_eq!(v2.files[1].length, 0);
    assert_eq!(v2.files[1].pieces_root, None);
}

#[test]
fn corpus_invalid_root_hash_is_a_layer_that_does_not_hash_to_the_root() {
    assert!(matches!(
        load("v2_invalid_root_hash.torrent"),
        Err(MetaV2Error::PieceLayerRootMismatch { path }) if path == "make_torrent.o"
    ));
}

/// `v2_invalid_root_hash.torrent` is the one fixture libtorrent's tests don't list. Check it
/// against a naive merkle computation that shares no code with `merkle`: the layer, padded to
/// a power of two with zero hashes (the piece length is one block, so the layer is the leaf
/// level), does not hash to the declared root.
#[test]
fn corpus_invalid_root_hash_is_wrong_by_a_naive_computation() {
    use sha1w::{ISha256, Sha256};
    fn hash_pair(l: &[u8], r: &[u8]) -> Vec<u8> {
        let mut h = Sha256::new();
        h.update(l);
        h.update(r);
        return h.finish().to_vec();
    }

    let torrent = trim_trailing_whitespace(fixture("v2_invalid_root_hash.torrent"));
    let parts = split_torrent_file(torrent).unwrap();
    let layers = parts.piece_layers.unwrap();
    assert_eq!(layers.len(), 1);
    let v2 = validate_v2_info(parts.info_bytes, None).unwrap();
    let root = v2.files[0].pieces_root.unwrap();
    assert_eq!(v2.piece_length, 16384);
    let layer = layers
        .get(&root)
        .expect("the layer is under the declared root");

    let mut level: Vec<Vec<u8>> = layer.chunks(32).map(<[u8]>::to_vec).collect();
    assert_eq!(level.len() as u64, v2.files[0].length.div_ceil(16384));
    level.resize(level.len().next_power_of_two(), vec![0u8; 32]);
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| hash_pair(&pair[0], &pair[1]))
            .collect();
    }
    assert_ne!(level[0], root.to_vec());
}

// ---------------------------------------------------------------------------------------
// Names on Windows and on Linux.
// ---------------------------------------------------------------------------------------

fn validate_for(info: &[u8], windows: bool) -> ValidatedTorrentMetaV2Info {
    return validate_v2_info_for(info, None, windows).unwrap();
}

fn paths(v2: &ValidatedTorrentMetaV2Info) -> Vec<String> {
    return v2.files.iter().map(|f| f.display_path()).collect();
}

#[test]
fn windows_names_are_rewritten_and_linux_names_are_not() {
    let info = info_of(vec![
        ("d/CON", file(1, Some(root_for("1")))),
        ("a:b", file(1, Some(root_for("2")))),
        ("x.", file(1, Some(root_for("3")))),
        ("C:", file(1, Some(root_for("4")))),
        ("n/nul.txt", file(1, Some(root_for("5")))),
        ("ok.txt", file(1, Some(root_for("6")))),
    ]);
    // Sorted by key: "C:", "a:b", "d/CON", "n/nul.txt", "ok.txt", "x."
    assert_eq!(
        paths(&validate_for(&info, true)),
        ["C_", "a_b", "d/_CON", "n/_nul.txt", "ok.txt", "x_"]
    );
    assert_eq!(
        paths(&validate_for(&info, false)),
        ["C:", "a:b", "d/CON", "n/nul.txt", "ok.txt", "x."]
    );
    // What the torrent said is kept, for the comparison with the v1 half of a hybrid.
    assert_eq!(
        validate_for(&info, true).files[0].raw_path,
        vec![b"C:".to_vec()]
    );
}

#[test]
fn names_that_are_one_file_on_windows_are_made_unique() {
    for (a, b, expected) in [
        ("a:b", "a_b", ["a_b", "a_b.1"]),
        ("CON", "_CON", ["_CON", "_CON.1"]),
        ("x.", "x_", ["x_", "x_.1"]),
        ("File.TXT", "file.txt", ["File.TXT", "file.txt.1"]),
    ] {
        let info = info_of(vec![
            (a, file(1, Some(root_for("1")))),
            (b, file(1, Some(root_for("2")))),
        ]);
        // The names are taken in the order of their keys; the later one gets the suffix.
        assert_eq!(paths(&validate_for(&info, true)), expected, "{a:?} {b:?}");
    }
    // A name that is a directory on Windows can't be a file with other letter case.
    let info = info_of(vec![
        ("D/f", file(1, Some(root_for("1")))),
        ("d", file(1, Some(root_for("2")))),
    ]);
    let got = paths(&validate_for(&info, true));
    assert_eq!(got, ["D/f", "d.1"]);
    // On Linux they are different names.
    assert_eq!(paths(&validate_for(&info, false)), ["D/f", "d"]);
    let info = info_of(vec![
        ("a:b", file(1, Some(root_for("1")))),
        ("a_b", file(1, Some(root_for("2")))),
    ]);
    assert_eq!(paths(&validate_for(&info, false)), ["a:b", "a_b"]);
}

#[test]
fn a_symlink_target_is_the_name_the_file_got() {
    let link = |target: Vec<B>| {
        file_with(
            0,
            None,
            vec![("attr", s("l")), ("symlink path", B::L(target))],
        )
    };
    let info = info_of(vec![
        ("d/CON", file(1, Some(root_for("1")))),
        ("l1", link(vec![s("d"), s("CON")])),
        ("a:b", file(1, Some(root_for("2")))),
        ("l2", link(vec![s("a:b")])),
        ("l3", link(vec![s("t\u{1}c"), s("x.")])),
    ]);
    for windows in [true, false] {
        let v2 = validate_for(&info, windows);
        let by_name = |name: &str| v2.files.iter().find(|f| f.raw_path == [name.as_bytes()]);
        let con = v2
            .files
            .iter()
            .find(|f| f.raw_path.last().unwrap() == b"CON")
            .unwrap();
        assert_eq!(
            by_name("l1").unwrap().symlink_path.as_ref().unwrap(),
            &con.path,
            "windows={windows}"
        );
        assert_eq!(
            by_name("l2").unwrap().symlink_path.as_ref().unwrap(),
            &by_name("a:b").unwrap().path,
            "windows={windows}"
        );
    }
    // Control characters and a trailing dot, in a target, as in a name.
    let v2 = validate_for(&info, true);
    let l3 = v2
        .files
        .iter()
        .find(|f| f.raw_path == [b"l3".to_vec()])
        .unwrap();
    assert_eq!(
        l3.symlink_path,
        Some(vec!["t_c".to_owned(), "x_".to_owned()])
    );
}

#[test]
fn the_name_of_a_v2_torrent_is_a_name_on_windows() {
    let info = |name: &str| {
        enc(&dict(vec![
            ("file tree", tree(vec![("a", file(1, Some(root_for("a"))))])),
            ("meta version", B::I(2)),
            ("name", s(name)),
            ("piece length", B::I(16384)),
        ]))
    };
    assert_eq!(validate_for(&info("CON"), true).name, "_CON");
    assert_eq!(validate_for(&info("CON"), false).name, "CON");
    assert_eq!(validate_for(&info("a:b"), true).name, "a_b");
    assert_eq!(validate_for(&info("a:b"), false).name, "a:b");
    assert_eq!(validate_for(&info("dir."), true).name, "dir_");
}

#[test]
fn a_byte_order_mark_in_a_v2_name_stays_in_the_name() {
    // A v2 name is read as UTF-8 text, a mark included: there is no other encoding to switch to.
    let info = info_of(vec![
        ("\u{feff}..", file(1, Some(root_for("1")))),
        ("\u{feff}a", file(1, Some(root_for("2")))),
    ]);
    let v2 = validate_for(&info, false);
    for file in &v2.files {
        assert!(
            file.path.iter().all(|c| c != ".." && c != "."),
            "{:?}",
            file.path
        );
    }
}
