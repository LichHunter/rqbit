//! What a torrent's file names become, on both platforms, whatever bytes they are made of.

use bencode::from_bytes;
use buffers::ByteBuf;

use super::*;

const UNIX: bool = false;
const WINDOWS: bool = true;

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

/// One file of a multi-file torrent.
struct Entry<'a> {
    path: &'a [&'a [u8]],
    length: u64,
    /// `Some` makes the file a symlink to this.
    link_to: Option<&'a [&'a [u8]]>,
}

fn file<'a>(path: &'a [&'a [u8]]) -> Entry<'a> {
    return Entry {
        path,
        length: 10,
        link_to: None,
    };
}

fn link<'a>(path: &'a [&'a [u8]], target: &'a [&'a [u8]]) -> Entry<'a> {
    return Entry {
        path,
        length: 0,
        link_to: Some(target),
    };
}

/// The bytes of a multi-file torrent with one 16 KiB piece, that has these files.
fn multi_file_torrent(entries: &[Entry<'_>]) -> Vec<u8> {
    let mut info = b"d5:filesl".to_vec();
    for entry in entries {
        info.push(b'd');
        if entry.link_to.is_some() {
            info.extend_from_slice(b"4:attr1:l");
        }
        info.extend_from_slice(format!("6:lengthi{}e4:path", entry.length).as_bytes());
        bencode_list(&mut info, entry.path);
        if let Some(target) = entry.link_to {
            info.extend_from_slice(b"12:symlink path");
            bencode_list(&mut info, target);
        }
        info.push(b'e');
    }
    info.extend_from_slice(b"e4:name1:t12:piece lengthi16384e6:pieces20:");
    info.extend_from_slice(&[0u8; 20]);
    info.push(b'e');
    let mut torrent = b"d4:info".to_vec();
    torrent.extend_from_slice(&info);
    torrent.push(b'e');
    return torrent;
}

/// The bytes of a single-file torrent called `name`.
fn single_file_torrent(name: &[u8]) -> Vec<u8> {
    let mut info = b"d6:lengthi10e4:name".to_vec();
    bencode_bytes(&mut info, name);
    info.extend_from_slice(b"12:piece lengthi16384e6:pieces20:");
    info.extend_from_slice(&[0u8; 20]);
    info.push(b'e');
    let mut torrent = b"d4:info".to_vec();
    torrent.extend_from_slice(&info);
    torrent.push(b'e');
    return torrent;
}

fn validate(
    torrent: &[u8],
    windows: bool,
) -> crate::Result<ValidatedTorrentMetaV1Info<ByteBuf<'_>>> {
    let parsed = from_bytes::<TorrentMetaV1<ByteBuf>>(torrent).unwrap();
    return parsed.info.data.validate_for(windows);
}

fn refusal(torrent: &[u8]) -> Error {
    let unix = validate(torrent, UNIX).map(|_| ()).unwrap_err();
    let windows = validate(torrent, WINDOWS).map(|_| ()).unwrap_err();
    assert_eq!(
        unix.to_string(),
        windows.to_string(),
        "what is refused does not depend on the platform"
    );
    return unix;
}

/// The names that the files of a torrent are put on disk as, with every way to ask for them.
fn names(torrent: &[u8], windows: bool) -> Vec<String> {
    let info = validate(torrent, windows).unwrap();
    let mut all = Vec::new();
    for details in info.iter_file_details() {
        let from_components: Vec<String> = details
            .filename
            .iter_components()
            .map(Cow::into_owned)
            .collect();
        // Every way to read the name agrees.
        assert_eq!(details.filename.to_vec(), from_components);
        let path = details.filename.to_pathbuf();
        assert_eq!(
            path.components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            from_components
        );
        assert_eq!(
            details.filename.to_string(),
            from_components.join(std::path::MAIN_SEPARATOR_STR)
        );
        all.push(from_components.join("/"));
    }
    return all;
}

fn first_name(torrent: &[u8], windows: bool) -> String {
    return names(torrent, windows).remove(0);
}

// Bytes that pass the checks of the raw name and decode to something else.

/// Raw names that `Encoding::decode` reads as `..`: it looks at a byte order mark first and,
/// if there is one, reads the rest in the encoding of the mark instead of the detected one.
/// (UTF-16 names have NUL bytes in them, which are refused by themselves.)
const DOTDOT_BEHIND_A_BOM: &[(&str, &[u8])] = &[
    ("UTF-16LE BOM", b"\xff\xfe.\x00.\x00"),
    ("UTF-16BE BOM", b"\xfe\xff\x00.\x00."),
    ("UTF-8 BOM", b"\xef\xbb\xbf.."),
];

/// The escape sequence that switches ISO-2022-JP to ASCII is part of that encoding, and
/// stays decoded to `..` however it is read.
const DOTDOT_BEHIND_AN_ESCAPE: &[u8] = b"\x1b(B..";

/// "konnichiwa" in ISO-2022-JP.
const JAPANESE: &[u8] = b"\x1b$B$3$s$K$A$O\x1b(B";

/// Every shape of path that has the raw component `raw` somewhere a name is read.
fn torrents_with(raw: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    return vec![
        (
            "file at the start of the path",
            multi_file_torrent(&[file(&[raw, b"evil"])]),
        ),
        (
            "file below a directory",
            multi_file_torrent(&[file(&[b"d", raw, b"evil"])]),
        ),
        ("the file itself", multi_file_torrent(&[file(&[b"d", raw])])),
        ("single file", single_file_torrent(raw)),
        // The encoding of a torrent is detected from the names of its files, so a file in
        // ISO-2022-JP makes the escape sequences of that encoding work in the link's target.
        (
            "target of a symlink",
            multi_file_torrent(&[file(&[JAPANESE]), link(&[b"l"], &[raw, b"evil"])]),
        ),
        (
            "last component of a symlink target",
            multi_file_torrent(&[file(&[JAPANESE]), link(&[b"l"], &[b"d", raw])]),
        ),
    ];
}

#[test]
fn a_name_that_decodes_to_dotdot_is_refused_wherever_a_name_is_read() {
    for (what, torrent) in torrents_with(DOTDOT_BEHIND_AN_ESCAPE) {
        assert!(
            matches!(refusal(&torrent), Error::BadTorrentPathTraversal),
            "{what}"
        );
    }
}

#[test]
fn a_byte_order_mark_never_turns_a_name_into_dotdot() {
    for (bom, raw) in DOTDOT_BEHIND_A_BOM {
        for (what, torrent) in torrents_with(raw) {
            // Either refused (the UTF-16 ones have NUL bytes) or kept as a harmless name:
            // never `..`, and the on-disk name does not depend on who reads it.
            for windows in [UNIX, WINDOWS] {
                let Ok(info) = validate(&torrent, windows) else {
                    continue;
                };
                for details in info.iter_file_details() {
                    for component in details.filename.iter_components() {
                        assert_ne!(component, "..", "{bom}: {what}");
                    }
                    if let Some(target) = details.symlink_target() {
                        assert!(
                            target
                                .components()
                                .all(|c| matches!(c, std::path::Component::Normal(_))),
                            "{bom}: {what}: {target:?}"
                        );
                    }
                }
            }
        }
    }
    // The UTF-8 mark is part of the name: it is not dropped (`Encoding::decode` would).
    let torrent = multi_file_torrent(&[file(&[b"\xef\xbb\xbf.."])]);
    let name = first_name(&torrent, UNIX);
    assert_ne!(name, "..");
    assert!(name.ends_with(".."), "{name:?}");
    assert!(name.chars().count() > 2, "{name:?}");
    // UTF-16 names have NUL bytes, which no filesystem has in a name.
    let torrent = multi_file_torrent(&[file(&[b"\xff\xfea\x00"])]);
    assert!(matches!(refusal(&torrent), Error::BadTorrentNulInName));
}

#[test]
fn bytes_that_decode_to_nothing_or_to_dot_are_refused_too() {
    // The escape sequence alone is an empty name, the escape and a dot is `.`.
    let torrent = multi_file_torrent(&[file(&[b"\x1b(B"])]);
    assert!(matches!(refusal(&torrent), Error::BadTorrentEmptyFilename));
    let torrent = multi_file_torrent(&[file(&[b"\x1b(B."])]);
    assert!(matches!(refusal(&torrent), Error::BadTorrentDotComponent));
}

#[test]
fn the_name_of_the_torrent_is_not_read_through_a_byte_order_mark() {
    let mut info = b"d5:filesld6:lengthi10e4:pathl1:aeee4:name6:".to_vec();
    info.extend_from_slice(b"\xff\xfe.\x00.\x00");
    info.extend_from_slice(b"12:piece lengthi16384e6:pieces20:");
    info.extend_from_slice(&[0u8; 20]);
    info.push(b'e');
    let mut torrent = b"d4:info".to_vec();
    torrent.extend_from_slice(&info);
    torrent.push(b'e');
    let parsed = validate(&torrent, UNIX).unwrap();
    assert_ne!(parsed.name().as_deref(), Some(".."));
}

#[test]
fn a_nul_in_a_name_is_refused() {
    for raw in [&b"a\x00b"[..], b"\x00", b"a\x00"] {
        let torrent = multi_file_torrent(&[file(&[raw])]);
        assert!(matches!(refusal(&torrent), Error::BadTorrentNulInName));
        assert!(matches!(
            refusal(&single_file_torrent(raw)),
            Error::BadTorrentNulInName
        ));
        let torrent = multi_file_torrent(&[file(&[b"a"]), link(&[b"l"], &[raw])]);
        assert!(matches!(refusal(&torrent), Error::BadTorrentNulInName));
    }
}

#[test]
fn linux_names_are_not_rewritten() {
    for name in [
        "a:b",
        "C:",
        "C:foo",
        "CON",
        "con.txt",
        "NUL",
        "lpt1.log",
        "a.",
        "a ",
        "a<b>c",
        "a|b?",
        "tab\there",
    ] {
        let torrent = multi_file_torrent(&[file(&[b"d", name.as_bytes()])]);
        assert_eq!(first_name(&torrent, UNIX), format!("d/{name}"), "{name:?}");
        let torrent = single_file_torrent(name.as_bytes());
        assert_eq!(first_name(&torrent, UNIX), name, "{name:?}");
    }
}

#[test]
fn windows_names_are_rewritten_wherever_they_are() {
    let cases: &[(&str, &str)] = &[
        ("C:", "C_"),
        ("C:foo", "C_foo"),
        ("name:stream", "name_stream"),
        ("a<b>c", "a_b_c"),
        ("a|b?c*d\"e", "a_b_c_d_e"),
        ("tab\there", "tab_here"),
        ("CON", "_CON"),
        ("con.txt", "_con.txt"),
        ("Aux.tar.gz", "_Aux.tar.gz"),
        ("NUL", "_NUL"),
        ("COM1", "_COM1"),
        ("lpt9.log", "_lpt9.log"),
        ("trailing.", "trailing_"),
        ("trailing ", "trailing_"),
        ("...", "___"),
        ("fine.txt", "fine.txt"),
    ];
    for (raw, expected) in cases {
        // In a directory, as a file, as the only file, and as a directory of a file.
        let torrent = multi_file_torrent(&[file(&[b"d", raw.as_bytes()])]);
        assert_eq!(
            first_name(&torrent, WINDOWS),
            format!("d/{expected}"),
            "{raw:?}"
        );
        let torrent = multi_file_torrent(&[file(&[raw.as_bytes(), b"f"])]);
        assert_eq!(
            first_name(&torrent, WINDOWS),
            format!("{expected}/f"),
            "{raw:?}"
        );
        let torrent = single_file_torrent(raw.as_bytes());
        assert_eq!(first_name(&torrent, WINDOWS), *expected, "{raw:?}");
    }
}

#[test]
fn a_symlink_points_at_the_name_the_file_got() {
    let torrent = multi_file_torrent(&[
        file(&[b"d", b"CON"]),
        file(&[b"x:y"]),
        link(&[b"l1"], &[b"d", b"CON"]),
        link(&[b"l2"], &[b"x:y"]),
        link(&[b"l3"], &[b"trailing."]),
    ]);
    for windows in [UNIX, WINDOWS] {
        let info = validate(&torrent, windows).unwrap();
        let details: Vec<_> = info.iter_file_details().collect();
        for (file, link) in [(0usize, 2usize), (1, 3)] {
            assert_eq!(
                details[link].symlink_target(),
                Some(details[file].filename.to_pathbuf()),
                "windows={windows}"
            );
        }
    }
    let info = validate(&torrent, WINDOWS).unwrap();
    let details: Vec<_> = info.iter_file_details().collect();
    assert_eq!(
        details[2].symlink_target(),
        Some(PathBuf::from("d").join("_CON"))
    );
    assert_eq!(details[3].symlink_target(), Some(PathBuf::from("x_y")));
    assert_eq!(
        details[4].symlink_target(),
        Some(PathBuf::from("trailing_"))
    );
    // Where `:` is a name, nothing changed.
    let info = validate(&torrent, UNIX).unwrap();
    let details: Vec<_> = info.iter_file_details().collect();
    assert_eq!(details[3].symlink_target(), Some(PathBuf::from("x:y")));
}

#[test]
fn names_that_become_one_file_are_duplicates_on_windows() {
    for (a, b) in [
        ("a:b", "a_b"),
        ("CON", "_CON"),
        ("x.", "x_"),
        ("x", "X"),
        ("File.TXT", "file.txt"),
    ] {
        let torrent = multi_file_torrent(&[file(&[a.as_bytes()]), file(&[b.as_bytes()])]);
        assert!(
            matches!(
                validate(&torrent, WINDOWS).map(|_| ()).unwrap_err(),
                Error::BadTorrentDuplicateFilenames
            ),
            "{a:?} and {b:?}"
        );
    }
    // On Linux, those are different files, except where the names are the same.
    for (a, b) in [("a:b", "a_b"), ("CON", "_CON"), ("x.", "x_"), ("x", "X")] {
        let torrent = multi_file_torrent(&[file(&[a.as_bytes()]), file(&[b.as_bytes()])]);
        validate(&torrent, UNIX).unwrap();
    }
    let torrent = multi_file_torrent(&[file(&[b"a"]), file(&[b"a"])]);
    assert!(matches!(
        refusal(&torrent),
        Error::BadTorrentDuplicateFilenames
    ));
}

#[test]
fn what_is_refused_does_not_depend_on_the_platform() {
    type Case<'a> = (&'a [&'a [u8]], fn(&Error) -> bool);
    let cases: Vec<Case<'_>> = vec![
        (&[b".."], |e| matches!(e, Error::BadTorrentPathTraversal)),
        (&[b"."], |e| matches!(e, Error::BadTorrentDotComponent)),
        (&[b"a", b""], |e| {
            matches!(e, Error::BadTorrentEmptyFilename)
        }),
        (&[b"a/b"], |e| matches!(e, Error::BadTorrentSeparatorInName)),
        (&[b"a\\b"], |e| {
            matches!(e, Error::BadTorrentSeparatorInName)
        }),
        (&[b"C:\\x"], |e| {
            matches!(e, Error::BadTorrentSeparatorInName)
        }),
        (&[b"\\\\?\\C:\\x"], |e| {
            matches!(e, Error::BadTorrentSeparatorInName)
        }),
        (&[b"/etc/passwd"], |e| {
            matches!(e, Error::BadTorrentSeparatorInName)
        }),
        (&[b"a\0"], |e| matches!(e, Error::BadTorrentNulInName)),
    ];
    for (path, check) in cases {
        let torrent = multi_file_torrent(&[file(path)]);
        let error = refusal(&torrent);
        assert!(check(&error), "{path:?}: {error}");
    }
}

#[test]
fn a_decoded_component_is_refused_for_what_is_wrong_on_every_platform_only() {
    let error = |component: &str| check_decoded_component(component).unwrap_err().to_string();
    assert_eq!(error(""), Error::BadTorrentEmptyFilename.to_string());
    assert_eq!(error("."), Error::BadTorrentDotComponent.to_string());
    assert_eq!(error(".."), Error::BadTorrentPathTraversal.to_string());
    assert_eq!(error("a/b"), Error::BadTorrentSeparatorInName.to_string());
    assert_eq!(error("a\\b"), Error::BadTorrentSeparatorInName.to_string());
    assert_eq!(error("a\0b"), Error::BadTorrentNulInName.to_string());
    // What only Windows does not like is rewritten, not refused.
    for name in ["C:", "a:b", "CON", "x.", "a<b", "tab\t"] {
        assert!(check_decoded_component(name).is_ok(), "{name:?}");
    }
}
