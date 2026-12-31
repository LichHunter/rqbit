//! BEP 19 web seeds: which URLs a torrent lists, the URL of each of its files, and which bytes
//! of which URL make up a range of the torrent.
//!
//! Everything here is pure. Fetching is somewhere else.

// Nothing calls this yet: the worker that fetches from web seeds comes next.
#![allow(dead_code)]

use std::ops::Range;

use librqbit_core::torrent_metainfo::MAX_WEB_SEEDS;
use url::Url;

use crate::file_info::FileInfo;

/// A `url-list` entry longer than this is not used.
pub(crate) const MAX_WEB_SEED_URL_LEN: usize = 2048;

/// The web seeds out of the raw `url-list` entries: absolute `http` and `https` URLs with a
/// host and no credentials, without their fragment, each once, in order, at most
/// [`MAX_WEB_SEEDS`].
///
/// Anything else is skipped. A `.torrent` is not rejected for a bad entry: it still works
/// without that web seed.
pub(crate) fn parse_web_seeds<'a>(entries: impl IntoIterator<Item = &'a [u8]>) -> Vec<Url> {
    let mut seeds: Vec<Url> = Vec::new();
    for entry in entries {
        if seeds.len() == MAX_WEB_SEEDS {
            break;
        }
        let Some(url) = parse_web_seed(entry) else {
            continue;
        };
        if !seeds.contains(&url) {
            seeds.push(url);
        }
    }
    seeds
}

/// One web seed URL, as in [`parse_web_seeds`].
pub(crate) fn parse_web_seed(entry: &[u8]) -> Option<Url> {
    if entry.len() > MAX_WEB_SEED_URL_LEN {
        return None;
    }
    let mut url = Url::parse(std::str::from_utf8(entry).ok()?.trim()).ok()?;
    let usable = matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some_and(|host| !host.is_empty())
        && url.username().is_empty()
        && url.password().is_none();
    if !usable {
        return None;
    }
    url.set_fragment(None);
    Some(url)
}

/// The URL of a file of the torrent, from the web seed's URL (BEP 19).
///
/// - A single-file torrent: the URL itself, or, when it ends in `/`, the URL with the torrent's
///   name.
/// - A torrent with a folder: the URL, then the torrent's name, then the components of the
///   file's path. A `/` is added after the URL if it has none.
///
/// Each component is percent-encoded. A query of the web seed's URL stays where it is.
///
/// `None` if there is no way to name the file: a folder torrent without a name, or a component
/// that is empty, `.` or `..`.
pub(crate) fn file_url(
    web_seed: &Url,
    torrent_name: Option<&str>,
    single_file: bool,
    path: &[String],
) -> Option<Url> {
    let mut url = web_seed.clone();
    if single_file {
        if !web_seed.path().ends_with('/') {
            return Some(url);
        }
        let name = torrent_name.or(path.last().map(String::as_str))?;
        push_segments(&mut url, [name])?;
        return Some(url);
    }
    push_segments(
        &mut url,
        std::iter::once(torrent_name?).chain(path.iter().map(String::as_str)),
    )?;
    Some(url)
}

fn push_segments<'a>(url: &mut Url, segments: impl IntoIterator<Item = &'a str>) -> Option<()> {
    let mut path = url.path_segments_mut().ok()?;
    // The empty last segment of a path that ends in `/` is not a name.
    path.pop_if_empty();
    for segment in segments {
        if segment.is_empty() || segment == "." || segment == ".." || segment.contains('\0') {
            return None;
        }
        path.push(segment);
    }
    Some(())
}

/// Bytes of the torrent that a request covers, or that need no request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Segment {
    /// These bytes of the file with this index in the torrent's file list.
    File {
        file_index: usize,
        range_in_file: Range<u64>,
    },
    /// Padding (BEP 47, or the gap of a v2 layout): `len` zero bytes, which are never asked of
    /// a server.
    Zeros { len: u64 },
}

impl Segment {
    pub(crate) fn len(&self) -> u64 {
        match self {
            Segment::File { range_in_file, .. } => range_in_file.end - range_in_file.start,
            Segment::Zeros { len } => *len,
        }
    }
}

/// The files and padding that make up `range` of the torrent's bytes, in order.
///
/// `file_infos` is the torrent's file list (contiguous, in order of `offset_in_torrent`). Empty
/// files and symlinks have no bytes and are left out. `None` if the range is empty or ends
/// after the last byte.
pub(crate) fn segments(file_infos: &[FileInfo], range: Range<u64>) -> Option<Vec<Segment>> {
    if range.start >= range.end {
        return None;
    }
    let total = file_infos
        .last()
        .map(|file| file.offset_in_torrent + file.len)?;
    if range.end > total {
        return None;
    }
    // The first file that ends after the range starts.
    let first = file_infos.partition_point(|file| file.offset_in_torrent + file.len <= range.start);
    let mut found = Vec::new();
    let mut position = range.start;
    for (file_index, file) in file_infos.iter().enumerate().skip(first) {
        if position >= range.end {
            break;
        }
        if file.len == 0 {
            continue;
        }
        // Files are contiguous, so the position is inside this one: in the middle of it for
        // the first, at its start for the others.
        debug_assert!(
            file.offset_in_torrent <= position && position < file.offset_in_torrent + file.len
        );
        let end = range.end.min(file.offset_in_torrent + file.len);
        if file.attrs.padding {
            found.push(Segment::Zeros {
                len: end - position,
            });
        } else {
            found.push(Segment::File {
                file_index,
                range_in_file: position - file.offset_in_torrent..end - file.offset_in_torrent,
            });
        }
        position = end;
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::needless_return)]

    use librqbit_core::torrent_metainfo::FileDetailsAttrs;

    use super::*;

    fn url(s: &str) -> Url {
        return Url::parse(s).unwrap();
    }

    fn components(path: &str) -> Vec<String> {
        return path.split('/').map(str::to_owned).collect();
    }

    #[test]
    fn only_http_and_https_urls_with_a_host_are_web_seeds() {
        let entries: &[&[u8]] = &[
            b"http://a.test/x",
            b"https://b.test/dir/",
            b"ftp://c.test/x",
            b"/relative/path",
            b"javascript:alert(1)",
            b"file:///etc/passwd",
            b"http://",
            b"not a url",
            b"http://user:pw@d.test/x",
            b"http://user@d.test/x",
            &[0xff, 0xfe],
            b"",
        ];
        let seeds = parse_web_seeds(entries.iter().copied());
        assert_eq!(seeds, [url("http://a.test/x"), url("https://b.test/dir/")]);
    }

    #[test]
    fn web_seeds_lose_their_fragment_and_are_not_repeated() {
        let entries: &[&[u8]] = &[
            b"http://a.test/x#frag",
            b"http://a.test/x",
            b"  http://b.test/y  ",
        ];
        let seeds = parse_web_seeds(entries.iter().copied());
        assert_eq!(seeds, [url("http://a.test/x"), url("http://b.test/y")]);
    }

    #[test]
    fn web_seeds_are_limited_in_number_and_url_length() {
        let long = format!("http://a.test/{}", "x".repeat(MAX_WEB_SEED_URL_LEN));
        assert!(parse_web_seeds([long.as_bytes()]).is_empty());
        let exact = format!(
            "http://a.test/{}",
            "x".repeat(MAX_WEB_SEED_URL_LEN - "http://a.test/".len())
        );
        assert_eq!(parse_web_seeds([exact.as_bytes()]).len(), 1);

        let many: Vec<String> = (0..MAX_WEB_SEEDS + 10)
            .map(|i| format!("http://h{i}.test/"))
            .collect();
        let seeds = parse_web_seeds(many.iter().map(String::as_bytes));
        assert_eq!(seeds.len(), MAX_WEB_SEEDS);
        assert_eq!(seeds[0], url("http://h0.test/"));
    }

    #[test]
    fn a_single_file_is_the_url_or_the_url_with_the_name_after_a_slash() {
        let name = Some("movie.mkv");
        assert_eq!(
            file_url(
                &url("http://a.test/files/movie.mkv"),
                name,
                true,
                &components("movie.mkv")
            ),
            Some(url("http://a.test/files/movie.mkv"))
        );
        // The URL is used as it is, whatever its name.
        assert_eq!(
            file_url(
                &url("http://a.test/files/other.bin"),
                name,
                true,
                &components("movie.mkv")
            ),
            Some(url("http://a.test/files/other.bin"))
        );
        assert_eq!(
            file_url(
                &url("http://a.test/files/"),
                name,
                true,
                &components("movie.mkv")
            ),
            Some(url("http://a.test/files/movie.mkv"))
        );
        assert_eq!(
            file_url(&url("http://a.test/"), name, true, &components("movie.mkv")),
            Some(url("http://a.test/movie.mkv"))
        );
        // A URL with no path is the root, which ends in a slash.
        assert_eq!(
            file_url(&url("http://a.test"), name, true, &components("movie.mkv")),
            Some(url("http://a.test/movie.mkv"))
        );
    }

    #[test]
    fn a_file_of_a_folder_torrent_is_the_url_the_name_and_the_path() {
        let name = Some("album");
        let path = components("cd 1/track 01.flac");
        let expected = url("http://a.test/music/album/cd%201/track%2001.flac");
        // With and without the slash after the URL.
        assert_eq!(
            file_url(&url("http://a.test/music/"), name, false, &path),
            Some(expected.clone())
        );
        assert_eq!(
            file_url(&url("http://a.test/music"), name, false, &path),
            Some(expected)
        );
        assert_eq!(
            file_url(&url("http://a.test"), name, false, &components("a.bin")),
            Some(url("http://a.test/album/a.bin"))
        );
        // A one-file torrent that has a folder is still a folder torrent.
        assert_eq!(
            file_url(
                &url("http://a.test/music/"),
                name,
                false,
                &components("only.bin")
            ),
            Some(url("http://a.test/music/album/only.bin"))
        );
    }

    #[test]
    fn names_are_percent_encoded_as_utf8_and_separators_stay_inside_a_component() {
        let path = vec!["b\u{fc}cher & more".to_owned(), "100% #1?.txt".to_owned()];
        let got = file_url(&url("http://a.test/"), Some("na/me"), false, &path).unwrap();
        assert_eq!(
            got.as_str(),
            "http://a.test/na%2Fme/b%C3%BCcher%20&%20more/100%25%20%231%3F.txt"
        );
        // And a server that decodes gets the names back.
        let decoded: Vec<String> = got
            .path_segments()
            .unwrap()
            .map(|s| urlencoding::decode(s).unwrap().into_owned())
            .collect();
        assert_eq!(decoded, ["na/me", "b\u{fc}cher & more", "100% #1?.txt"]);
    }

    #[test]
    fn the_query_of_the_web_seed_stays_a_query() {
        let got = file_url(
            &url("http://a.test/dir?token=abc"),
            Some("t"),
            false,
            &components("f.bin"),
        )
        .unwrap();
        assert_eq!(got.as_str(), "http://a.test/dir/t/f.bin?token=abc");
    }

    #[test]
    fn a_file_that_cannot_be_named_has_no_url() {
        let seed = url("http://a.test/");
        for bad in ["", ".", ".."] {
            assert_eq!(
                file_url(&seed, Some("t"), false, &[bad.to_owned()]),
                None,
                "{bad:?}"
            );
            assert_eq!(
                file_url(&seed, Some(bad), false, &components("f")),
                None,
                "{bad:?}"
            );
        }
        assert_eq!(
            file_url(&seed, Some("t"), false, &["a\0b".to_owned()]),
            None
        );
        assert_eq!(file_url(&seed, None, false, &components("f")), None);
    }

    fn file(offset: u64, len: u64, padding: bool) -> FileInfo {
        return FileInfo {
            relative_filename: format!("f{offset}").into(),
            offset_in_torrent: offset,
            piece_range: 0..0,
            attrs: FileDetailsAttrs {
                padding,
                ..Default::default()
            },
            len,
            symlink_target: None,
            sha1_hint: None,
        };
    }

    fn data(file_index: usize, range: Range<u64>) -> Segment {
        return Segment::File {
            file_index,
            range_in_file: range,
        };
    }

    #[test]
    fn a_range_inside_one_file_is_one_segment() {
        // Files: 0..100, 100..250, 250..300.
        let files = [
            file(0, 100, false),
            file(100, 150, false),
            file(250, 50, false),
        ];
        assert_eq!(segments(&files, 10..20), Some(vec![data(0, 10..20)]));
        assert_eq!(segments(&files, 100..250), Some(vec![data(1, 0..150)]));
        assert_eq!(segments(&files, 299..300), Some(vec![data(2, 49..50)]));
    }

    #[test]
    fn a_range_over_several_files_is_a_segment_per_file() {
        let files = [
            file(0, 100, false),
            file(100, 150, false),
            file(250, 50, false),
        ];
        assert_eq!(
            segments(&files, 90..260),
            Some(vec![data(0, 90..100), data(1, 0..150), data(2, 0..10)])
        );
        assert_eq!(
            segments(&files, 0..300).map(|s| s.iter().map(Segment::len).sum()),
            Some(300)
        );
    }

    #[test]
    fn padding_is_zeros_and_empty_files_are_skipped() {
        // 0..100 data, 100..128 padding, an empty file at 128, 128..200 data.
        let files = [
            file(0, 100, false),
            file(100, 28, true),
            file(128, 0, false),
            file(128, 72, false),
        ];
        assert_eq!(
            segments(&files, 96..140),
            Some(vec![
                data(0, 96..100),
                Segment::Zeros { len: 28 },
                data(3, 0..12)
            ])
        );
        // Only padding.
        assert_eq!(
            segments(&files, 110..120),
            Some(vec![Segment::Zeros { len: 10 }])
        );
        // Starting on the empty file's offset.
        assert_eq!(segments(&files, 128..130), Some(vec![data(3, 0..2)]));
    }

    #[test]
    fn a_range_that_is_empty_or_past_the_end_has_no_segments() {
        let files = [file(0, 100, false)];
        assert_eq!(segments(&files, 5..5), None);
        let reversed = Range { start: 6, end: 5 };
        assert_eq!(segments(&files, reversed), None);
        assert_eq!(segments(&files, 90..101), None);
        assert_eq!(segments(&files, 100..110), None);
        assert_eq!(segments(&[], 0..1), None);
        assert_eq!(segments(&files, 90..100), Some(vec![data(0, 90..100)]));
    }
}
