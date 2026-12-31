//! Hand-built hostile and boundary v1 `.torrent` files, shared by the `librqbit_core` parsing
//! tests and the `librqbit` `Session::add_torrent` tests (which include this file by path).
//!
//! The bencode is written out by hand on purpose: the builders never go through the
//! serializer or the validation that is being tested.

#![allow(dead_code, clippy::needless_return)]

use librqbit_core::Error;

/// Where in the load path a malformed torrent must be refused.
pub enum Refusal {
    /// Already by the bencode deserializer (a field of the wrong type or range).
    Parse,
    /// By `TorrentMetaV1Info::validate`, with this error.
    Validate(fn(&Error) -> bool, &'static str),
}

pub struct Malformed {
    pub name: &'static str,
    pub torrent: Vec<u8>,
    pub refusal: Refusal,
}

pub struct Accepted {
    pub name: &'static str,
    pub torrent: Vec<u8>,
}

/// `n` made-up piece hashes.
pub fn hashes(n: usize) -> Vec<u8> {
    return vec![0xAB; n * 20];
}

fn bytes_field(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(value.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(value);
}

/// A torrent with a single-file info dict. `piece_length` and `length` are bencode integer
/// bodies as written on the wire (`"16384"`, `"-1"`), `pieces` the raw hash string.
pub fn single(piece_length: &str, length: &str, pieces: &[u8]) -> Vec<u8> {
    let mut out = b"d4:infod6:lengthi".to_vec();
    out.extend_from_slice(length.as_bytes());
    out.extend_from_slice(b"e4:name1:a12:piece lengthi");
    out.extend_from_slice(piece_length.as_bytes());
    out.extend_from_slice(b"e6:pieces");
    bytes_field(&mut out, pieces);
    out.extend_from_slice(b"ee");
    return out;
}

/// A single-file torrent with an arbitrary `name`.
pub fn single_named(name: &[u8], piece_length: &str, length: &str, pieces: &[u8]) -> Vec<u8> {
    let mut out = b"d4:infod6:lengthi".to_vec();
    out.extend_from_slice(length.as_bytes());
    out.extend_from_slice(b"e4:name");
    bytes_field(&mut out, name);
    out.extend_from_slice(b"12:piece lengthi");
    out.extend_from_slice(piece_length.as_bytes());
    out.extend_from_slice(b"e6:pieces");
    bytes_field(&mut out, pieces);
    out.extend_from_slice(b"ee");
    return out;
}

/// A torrent with a multi-file info dict: `(length, path components)` per file.
pub fn multi(piece_length: &str, files: &[(&str, &[&[u8]])], pieces: &[u8]) -> Vec<u8> {
    let mut out = b"d4:infod5:filesl".to_vec();
    for (length, path) in files {
        out.extend_from_slice(b"d6:lengthi");
        out.extend_from_slice(length.as_bytes());
        out.extend_from_slice(b"e4:pathl");
        for component in *path {
            bytes_field(&mut out, component);
        }
        out.extend_from_slice(b"ee");
    }
    out.extend_from_slice(b"e4:name1:t12:piece lengthi");
    out.extend_from_slice(piece_length.as_bytes());
    out.extend_from_slice(b"e6:pieces");
    bytes_field(&mut out, pieces);
    out.extend_from_slice(b"ee");
    return out;
}

const MAX: u64 = 1 << 30;

fn is_zero_piece_length(e: &Error) -> bool {
    return matches!(e, Error::BadTorrentZeroPieceLength);
}
fn is_piece_length_too_large(e: &Error) -> bool {
    return matches!(e, Error::BadTorrentPieceLengthTooLarge { .. });
}
fn is_pieces_mismatch(e: &Error) -> bool {
    return matches!(e, Error::BadTorrentPiecesLength { .. });
}
fn is_length_overflow(e: &Error) -> bool {
    return matches!(e, Error::BadTorrentLengthOverflow);
}
fn is_too_many_pieces(e: &Error) -> bool {
    return matches!(e, Error::BadTorrentTooManyPieces { .. });
}
fn is_too_many_chunks(e: &Error) -> bool {
    return matches!(e, Error::BadTorrentTooManyChunks { .. });
}
fn is_zero_length(e: &Error) -> bool {
    return matches!(e, Error::BadTorrentZeroLength);
}
fn is_no_name(e: &Error) -> bool {
    return matches!(e, Error::BadTorrentFileNoName);
}
fn is_empty_component(e: &Error) -> bool {
    return matches!(e, Error::BadTorrentEmptyFilename);
}
fn is_dot_component(e: &Error) -> bool {
    return matches!(e, Error::BadTorrentDotComponent);
}
fn is_traversal(e: &Error) -> bool {
    return matches!(e, Error::BadTorrentPathTraversal);
}
fn is_separator(e: &Error) -> bool {
    return matches!(e, Error::BadTorrentSeparatorInName);
}
fn is_duplicate(e: &Error) -> bool {
    return matches!(e, Error::BadTorrentDuplicateFilenames);
}

/// Every way a v1 info dict is known to be hostile or broken. Each one must be refused with an
/// error, never a panic, an overflow or a huge allocation.
#[allow(clippy::too_many_lines)]
pub fn malformed() -> Vec<Malformed> {
    let v = |name, torrent, check, what| Malformed {
        name,
        torrent,
        refusal: Refusal::Validate(check, what),
    };
    let p = |name, torrent| Malformed {
        name,
        torrent,
        refusal: Refusal::Parse,
    };
    let big = (3u64 << 30).to_string();
    return vec![
        // The piece length.
        v(
            "piece length 0",
            single("0", "1", &hashes(1)),
            is_zero_piece_length,
            "BadTorrentZeroPieceLength",
        ),
        v(
            "one 3 GiB piece",
            single(&big, &big, &hashes(1)),
            is_piece_length_too_large,
            "BadTorrentPieceLengthTooLarge",
        ),
        v(
            "piece length 1 GiB + 1",
            single(&(MAX + 1).to_string(), "1", &hashes(1)),
            is_piece_length_too_large,
            "BadTorrentPieceLengthTooLarge",
        ),
        v(
            "piece length u32::MAX",
            single(&u32::MAX.to_string(), "1", &hashes(1)),
            is_piece_length_too_large,
            "BadTorrentPieceLengthTooLarge",
        ),
        p(
            "piece length u32::MAX + 1",
            single(&(u32::MAX as u64 + 1).to_string(), "1", &hashes(1)),
        ),
        p(
            "piece length u64::MAX",
            single(&u64::MAX.to_string(), "1", &hashes(1)),
        ),
        p("piece length -1", single("-1", "1", &hashes(1))),
        p(
            "piece length beyond any integer",
            single("99999999999999999999999999", "1", &hashes(1)),
        ),
        // The `pieces` string.
        v(
            "pieces empty",
            single("16384", "1", b""),
            is_pieces_mismatch,
            "BadTorrentPiecesLength",
        ),
        v(
            "pieces 19 bytes",
            single("16384", "1", &hashes(1)[..19]),
            is_pieces_mismatch,
            "BadTorrentPiecesLength",
        ),
        v(
            "pieces 21 bytes",
            single("16384", "1", &hashes(2)[..21]),
            is_pieces_mismatch,
            "BadTorrentPiecesLength",
        ),
        v(
            "pieces has a hash too many",
            single("16384", "1", &hashes(2)),
            is_pieces_mismatch,
            "BadTorrentPiecesLength",
        ),
        v(
            "pieces has a hash too few",
            single("16384", "16385", &hashes(1)),
            is_pieces_mismatch,
            "BadTorrentPiecesLength",
        ),
        // The lengths.
        v(
            "single file of length 0",
            single("16384", "0", &hashes(1)),
            is_zero_length,
            "BadTorrentZeroLength",
        ),
        v(
            "multi file, all of length 0",
            multi("16384", &[("0", &[b"a"]), ("0", &[b"b"])], &hashes(1)),
            is_zero_length,
            "BadTorrentZeroLength",
        ),
        p("negative file length", single("16384", "-1", &hashes(1))),
        p(
            "file length beyond u64",
            single("16384", "18446744073709551616", &hashes(1)),
        ),
        v(
            "file lengths overflow u64",
            multi(
                "16384",
                &[("18446744073709551615", &[b"a"]), ("1", &[b"b"])],
                &hashes(1),
            ),
            is_length_overflow,
            "BadTorrentLengthOverflow",
        ),
        v(
            "three files that wrap around u64 to a small total",
            multi(
                "16384",
                &[
                    ("9223372036854775808", &[b"a"]),
                    ("9223372036854775808", &[b"b"]),
                    ("1", &[b"c"]),
                ],
                &hashes(1),
            ),
            is_length_overflow,
            "BadTorrentLengthOverflow",
        ),
        v(
            "a file of u64::MAX bytes has more than u32::MAX pieces",
            single("16384", "18446744073709551615", &hashes(1)),
            is_too_many_pieces,
            "BadTorrentTooManyPieces",
        ),
        v(
            "2^33 one-byte pieces",
            single("1", "8589934592", &hashes(1)),
            is_too_many_pieces,
            "BadTorrentTooManyPieces",
        ),
        v(
            "2^32 + 5 one-byte pieces would wrap to 5",
            single("1", "4294967301", &hashes(5)),
            is_too_many_pieces,
            "BadTorrentTooManyPieces",
        ),
        v(
            "more than u32::MAX chunks in 65537 pieces of 1 GiB",
            single("1073741824", &((MAX * 65537).to_string()), &hashes(65537)),
            is_too_many_chunks,
            "BadTorrentTooManyChunks",
        ),
        // The file names.
        v(
            "single file with an empty name",
            single_named(b"", "16384", "1", &hashes(1)),
            is_no_name,
            "BadTorrentFileNoName",
        ),
        v(
            "single file named ..",
            single_named(b"..", "16384", "1", &hashes(1)),
            is_traversal,
            "BadTorrentPathTraversal",
        ),
        v(
            "single file named .",
            single_named(b".", "16384", "1", &hashes(1)),
            is_dot_component,
            "BadTorrentDotComponent",
        ),
        v(
            "single file name with a slash",
            single_named(b"a/b", "16384", "1", &hashes(1)),
            is_separator,
            "BadTorrentSeparatorInName",
        ),
        v(
            "absolute file name",
            single_named(b"/etc/passwd", "16384", "1", &hashes(1)),
            is_separator,
            "BadTorrentSeparatorInName",
        ),
        v(
            "multi file with an empty path",
            multi("16384", &[("1", &[])], &hashes(1)),
            is_no_name,
            "BadTorrentFileNoName",
        ),
        v(
            "multi file with an empty component",
            multi("16384", &[("1", &[b"a", b"", b"b"])], &hashes(1)),
            is_empty_component,
            "BadTorrentEmptyFilename",
        ),
        v(
            "multi file with only an empty component",
            multi("16384", &[("1", &[b""])], &hashes(1)),
            is_no_name,
            "BadTorrentFileNoName",
        ),
        v(
            "multi file with a . component",
            multi("16384", &[("1", &[b"a", b".", b"b"])], &hashes(1)),
            is_dot_component,
            "BadTorrentDotComponent",
        ),
        v(
            "multi file with a trailing . component",
            multi("16384", &[("1", &[b"a", b"."])], &hashes(1)),
            is_dot_component,
            "BadTorrentDotComponent",
        ),
        v(
            "multi file with a .. component",
            multi("16384", &[("1", &[b"a", b"..", b"b"])], &hashes(1)),
            is_traversal,
            "BadTorrentPathTraversal",
        ),
        v(
            "multi file with an absolute component",
            multi("16384", &[("1", &[b"/etc", b"passwd"])], &hashes(1)),
            is_separator,
            "BadTorrentSeparatorInName",
        ),
        v(
            "multi file with a backslash component",
            multi("16384", &[("1", &[b"..\\x"])], &hashes(1)),
            is_separator,
            "BadTorrentSeparatorInName",
        ),
        v(
            "the same file twice",
            multi(
                "16384",
                &[("1", &[b"a", b"b"]), ("1", &[b"a", b"b"])],
                &hashes(1),
            ),
            is_duplicate,
            "BadTorrentDuplicateFilenames",
        ),
    ];
}

/// Boundary torrents that must keep loading. They are tiny (one byte of content) so adding
/// them to a session costs nothing whatever the piece length is.
pub fn accepted() -> Vec<Accepted> {
    let a = |name, torrent| Accepted { name, torrent };
    return vec![
        a("piece length 1", single("1", "1", &hashes(1))),
        a(
            "piece length 3 (not a power of two)",
            single("3", "7", &hashes(3)),
        ),
        a("piece length 16384", single("16384", "1", &hashes(1))),
        a(
            "piece length 20000 (not a power of two)",
            single("20000", "40001", &hashes(3)),
        ),
        a("piece length 1 GiB", single("1073741824", "1", &hashes(1))),
        a(
            "piece length 1 GiB - 1 (not a power of two)",
            single("1073741823", "1", &hashes(1)),
        ),
        a(
            "multi file torrent spanning pieces",
            multi(
                "16384",
                &[("10000", &[b"d", b"a"]), ("10000", &[b"d", b"b"])],
                &hashes(2),
            ),
        ),
        a(
            "files of length 0 next to real ones",
            multi("16384", &[("0", &[b"a"]), ("1", &[b"b"])], &hashes(1)),
        ),
        a(
            "a name with spaces and dots inside",
            single_named(b"a b.c..d", "16384", "1", &hashes(1)),
        ),
    ];
}
