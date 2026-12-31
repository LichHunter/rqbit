//! BEP 19 web seeds: which URLs a torrent lists, the URL of each of its files, and which bytes
//! of which URL make up a range of the torrent.
//!
//! Everything here is pure. Fetching is somewhere else.

use std::ops::Range;

use librqbit_core::torrent_metainfo::MAX_WEB_SEEDS;
use url::Url;

use crate::{file_info::FileInfo, torrent_state::TorrentMetadata};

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
/// The name and the path are the torrent's own bytes, not the names made safe for a filesystem.
///
/// - A single-file torrent: the URL itself, or, when its path ends in `/`, the URL with the
///   torrent's name.
/// - A torrent with a folder: the URL, then the torrent's name, then the components of the
///   file's path. A `/` is added after the URL if it has none.
///
/// Each component is percent-encoded, every byte but the unreserved characters of RFC 3986. A
/// query of the web seed's URL stays where it is.
///
/// `None` if there is no way to name the file: a folder torrent without a name, or a component
/// that is empty, `.`, `..` or holds a NUL.
pub(crate) fn file_url(
    web_seed: &Url,
    torrent_name: Option<&[u8]>,
    single_file: bool,
    path: &[&[u8]],
) -> Option<Url> {
    let mut components: Vec<&[u8]> = Vec::new();
    if single_file {
        if !web_seed.path().ends_with('/') {
            return Some(web_seed.clone());
        }
        components.push(torrent_name.or(path.last().copied())?);
    } else {
        components.push(torrent_name?);
        components.extend_from_slice(path);
    }
    let mut new_path = web_seed.path().trim_end_matches('/').to_owned();
    for component in components {
        if component.is_empty() || component == b"." || component == b".." || component.contains(&0)
        {
            return None;
        }
        new_path.push('/');
        new_path.push_str(&urlencoding::encode_binary(component));
    }
    let mut url = web_seed.clone();
    url.set_path(&new_path);
    Some(url)
}

/// The torrent's own names, which the URLs of its files are made of: [`file_url`] for each file
/// of the torrent.
pub(crate) struct WebSeedLayout {
    name: Option<Vec<u8>>,
    single_file: bool,
    /// For each entry of the file list, the components of its path as the `.torrent` has them.
    /// `None` for padding that the `.torrent` does not name.
    paths: Vec<Option<Vec<Vec<u8>>>>,
}

impl WebSeedLayout {
    /// The layout of a torrent. A hybrid is read as the v1 torrent it also is.
    pub(crate) fn new(metadata: &TorrentMetadata) -> Self {
        if let Some(v1) = &metadata.v1 {
            let info = v1.info();
            let name = info
                .name
                .as_ref()
                .map(|name| name.as_ref().to_vec())
                .filter(|name| !name.is_empty());
            let (single_file, paths) = match &info.files {
                None => (true, vec![name.clone().map(|name| vec![name])]),
                Some(files) => (
                    false,
                    files
                        .iter()
                        .map(|file| {
                            file.path.as_ref().map(|path| {
                                path.iter().map(|part| part.as_ref().to_vec()).collect()
                            })
                        })
                        .collect(),
                ),
            };
            return Self {
                name,
                single_file,
                paths,
            };
        }
        let Some(v2) = &metadata.v2 else {
            return Self {
                name: None,
                single_file: false,
                paths: Vec::new(),
            };
        };
        // The file list of a v2 torrent has a padding entry (that no `.torrent` names) in front
        // of each file that starts after a gap.
        let mut files = v2.files.iter();
        let paths = metadata
            .file_infos
            .iter()
            .map(|info| {
                if info.attrs.padding {
                    return None;
                }
                files.next().map(|file| file.raw_path.clone())
            })
            .collect();
        let name = Some(v2.raw_name.clone()).filter(|name| !name.is_empty());
        let single_file = v2.files.len() == 1 && v2.files[0].raw_path == [v2.raw_name.clone()];
        Self {
            name,
            single_file,
            paths,
        }
    }

    /// The URL of the file with this index in the file list, on this web seed.
    pub(crate) fn url(&self, web_seed: &Url, file_index: usize) -> Option<Url> {
        let path = self.paths.get(file_index)?.as_ref()?;
        let path: Vec<&[u8]> = path.iter().map(Vec::as_slice).collect();
        file_url(web_seed, self.name.as_deref(), self.single_file, &path)
    }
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
    #[cfg(test)]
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

/// How far a run of consecutive pieces may reach if it is to be got with one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BatchSpan {
    /// The one file of the torrent's file list that the run takes its bytes from.
    pub file_index: usize,
    /// The run may not start before this byte of the torrent: it is the end of the last file
    /// before this one that holds bytes of its own, or 0. What lies between that and the start of
    /// the file is padding, which no request is made for.
    pub start_limit: u64,
    /// The run may not end after this byte of the torrent: it is the start of the next file that
    /// holds bytes of its own, or the end of the torrent. What lies between the end of the file
    /// and this is padding, which no request is made for.
    pub end_limit: u64,
}

/// The limit of a run of pieces that starts with the piece at `first` (a range of the torrent's
/// bytes) and is got with a single request.
///
/// A run is got with one request when all of its bytes that a server has are one range of one
/// file. A piece that holds the end of one file and the start of another (with or without empty
/// files between them) ends the run before it, and is got on its own. Padding before the file's
/// first byte and after its last is fine: it is made up locally.
///
/// `None` if `first` is no such piece itself: it holds bytes of two files or none, or it is not
/// in the file list. A piece like that is got on its own.
pub(crate) fn batch_span(file_infos: &[FileInfo], first: Range<u64>) -> Option<BatchSpan> {
    let mut files = segments(file_infos, first)?
        .into_iter()
        .filter_map(|segment| match segment {
            Segment::File { file_index, .. } => Some(file_index),
            Segment::Zeros { .. } => None,
        });
    let file_index = files.next()?;
    if files.next().is_some() {
        return None;
    }
    let end_limit = file_infos
        .iter()
        .skip(file_index + 1)
        .find(|file| file.len > 0 && !file.attrs.padding)
        .map_or_else(
            || {
                file_infos
                    .last()
                    .map_or(0, |last| last.offset_in_torrent + last.len)
            },
            |next| next.offset_in_torrent,
        );
    let start_limit = file_infos[..file_index]
        .iter()
        .rev()
        .find(|file| file.len > 0 && !file.attrs.padding)
        .map_or(0, |previous| previous.offset_in_torrent + previous.len);
    Some(BatchSpan {
        file_index,
        start_limit,
        end_limit,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::needless_return)]

    use librqbit_core::torrent_metainfo::FileDetailsAttrs;

    use super::*;

    fn url(s: &str) -> Url {
        return Url::parse(s).unwrap();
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

    fn file_url_of(seed: &str, name: Option<&str>, single_file: bool, path: &str) -> Option<Url> {
        let path: Vec<&[u8]> = path.split('/').map(str::as_bytes).collect();
        return file_url(&url(seed), name.map(str::as_bytes), single_file, &path);
    }

    #[test]
    fn a_single_file_is_the_url_or_the_url_with_the_name_after_a_slash() {
        let single = |seed: &str| file_url_of(seed, Some("movie.mkv"), true, "movie.mkv");
        assert_eq!(
            single("http://a.test/files/movie.mkv"),
            Some(url("http://a.test/files/movie.mkv"))
        );
        // The URL is used as it is, whatever its name.
        assert_eq!(
            single("http://a.test/files/other.bin"),
            Some(url("http://a.test/files/other.bin"))
        );
        assert_eq!(
            single("http://a.test/files/"),
            Some(url("http://a.test/files/movie.mkv"))
        );
        assert_eq!(
            single("http://a.test/"),
            Some(url("http://a.test/movie.mkv"))
        );
        // A URL with no path is the root, which ends in a slash.
        assert_eq!(
            single("http://a.test"),
            Some(url("http://a.test/movie.mkv"))
        );
    }

    #[test]
    fn a_file_of_a_folder_torrent_is_the_url_the_name_and_the_path() {
        let folder = |seed: &str, path: &str| file_url_of(seed, Some("album"), false, path);
        let expected = Some(url("http://a.test/music/album/cd%201/track%2001.flac"));
        // With and without the slash after the URL.
        assert_eq!(
            folder("http://a.test/music/", "cd 1/track 01.flac"),
            expected
        );
        assert_eq!(
            folder("http://a.test/music", "cd 1/track 01.flac"),
            expected
        );
        assert_eq!(
            folder("http://a.test", "a.bin"),
            Some(url("http://a.test/album/a.bin"))
        );
        // A one-file torrent that has a folder is still a folder torrent.
        assert_eq!(
            folder("http://a.test/music/", "only.bin"),
            Some(url("http://a.test/music/album/only.bin"))
        );
    }

    #[test]
    fn components_are_percent_encoded_byte_by_byte_and_separators_stay_inside_a_component() {
        let got = file_url_of(
            "http://a.test/",
            Some("na/me"),
            false,
            "b\u{fc}cher & more/100% #1?.txt",
        )
        .unwrap();
        assert_eq!(
            got.as_str(),
            "http://a.test/na%2Fme/b%C3%BCcher%20%26%20more/100%25%20%231%3F.txt"
        );
        // And a server that decodes gets the names back.
        let decoded: Vec<String> = got
            .path_segments()
            .unwrap()
            .map(|s| urlencoding::decode(s).unwrap().into_owned())
            .collect();
        assert_eq!(decoded, ["na/me", "b\u{fc}cher & more", "100% #1?.txt"]);
        // Names that are not UTF-8 (the torrent has an `encoding`) are sent as the bytes they are.
        let latin1: &[&[u8]] = &[b"caf\xe9.txt"];
        let got = file_url(&url("http://a.test/"), Some(b"d"), false, latin1).unwrap();
        assert_eq!(got.as_str(), "http://a.test/d/caf%E9.txt");
    }

    #[test]
    fn the_query_of_the_web_seed_stays_a_query() {
        let got = file_url_of("http://a.test/dir?token=abc", Some("t"), false, "f.bin").unwrap();
        assert_eq!(got.as_str(), "http://a.test/dir/t/f.bin?token=abc");
    }

    #[test]
    fn a_file_that_cannot_be_named_has_no_url() {
        let seed = "http://a.test/";
        for bad in ["", ".", ".."] {
            assert_eq!(file_url_of(seed, Some("t"), false, bad), None, "{bad:?}");
            assert_eq!(file_url_of(seed, Some(bad), false, "f"), None, "{bad:?}");
        }
        assert_eq!(file_url_of(seed, Some("t"), false, "a\0b"), None);
        assert_eq!(file_url_of(seed, None, false, "f"), None);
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

    fn span(file_index: usize, start_limit: u64, end_limit: u64) -> Option<BatchSpan> {
        return Some(BatchSpan {
            file_index,
            start_limit,
            end_limit,
        });
    }

    #[test]
    fn a_run_may_reach_the_files_neighbours() {
        // Files: 0..100, 100..250, 250..300.
        let files = [
            file(0, 100, false),
            file(100, 150, false),
            file(250, 50, false),
        ];
        // The first piece of a file inside it: the run may go to the ends of the file.
        assert_eq!(batch_span(&files, 100..150), span(1, 100, 250));
        assert_eq!(batch_span(&files, 0..50), span(0, 0, 100));
        assert_eq!(batch_span(&files, 250..300), span(2, 250, 300));
    }

    #[test]
    fn a_piece_of_two_files_is_a_run_of_its_own() {
        let files = [file(0, 100, false), file(100, 150, false)];
        // The end of the first file and the start of the second.
        assert_eq!(batch_span(&files, 90..110), None);
        // Nothing but zeros, and past the end.
        let padded = [file(0, 100, false), file(100, 28, true)];
        assert_eq!(batch_span(&padded, 100..128), None);
        assert_eq!(batch_span(&files, 240..260), None);
        assert_eq!(batch_span(&[], 0..1), None);
    }

    #[test]
    fn padding_and_empty_files_are_between_runs_not_in_them() {
        // 0..100 data, 100..128 padding, an empty file at 128, 128..200 data, empty file at the
        // end.
        let files = [
            file(0, 100, false),
            file(100, 28, true),
            file(128, 0, false),
            file(128, 72, false),
            file(200, 0, false),
        ];
        // The first file ends where its data does: the padding is not a part of the run.
        assert_eq!(batch_span(&files, 0..50), span(0, 0, 128));
        // A piece that holds the end of the first file and the padding is still of that file.
        assert_eq!(batch_span(&files, 90..128), span(0, 0, 128));
        // The next file starts where the padding ends, not at the end of the first file's data.
        assert_eq!(batch_span(&files, 128..160), span(3, 100, 200));
        assert_eq!(batch_span(&files, 190..200), span(3, 100, 200));
    }

    /// The layout of a v1 torrent whose info dictionary (without `pieces`, `piece length` and
    /// the closing `e`) is given.
    fn layout_of(info_fields: &[u8]) -> WebSeedLayout {
        let mut bytes = b"d4:infod".to_vec();
        bytes.extend_from_slice(info_fields);
        bytes.extend_from_slice(b"12:piece lengthi16384e6:pieces20:");
        bytes.extend_from_slice(&[0; 20]);
        bytes.extend_from_slice(b"ee");
        let parsed = crate::session::torrent_file::torrent_from_bytes(bytes.into()).unwrap();
        let (metadata, _) = parsed.into_metadata().unwrap();
        return WebSeedLayout::new(&metadata);
    }

    #[test]
    fn the_layout_of_a_single_file_torrent() {
        let layout = layout_of(b"6:lengthi5e4:name7:x y.bin");
        assert_eq!(
            layout.url(&url("http://h.test/dir/"), 0),
            Some(url("http://h.test/dir/x%20y.bin"))
        );
        assert_eq!(
            layout.url(&url("http://h.test/dir/file"), 0),
            Some(url("http://h.test/dir/file"))
        );
        assert_eq!(layout.url(&url("http://h.test/"), 1), None);
    }

    #[test]
    fn the_layout_of_a_folder_with_padding_the_torrent_does_not_name() {
        // a/b c (100 bytes), padding (28, no path), c (72).
        let layout = layout_of(
            b"5:filesld6:lengthi100e4:pathl1:a3:b cee\
              d4:attr1:p6:lengthi28eed6:lengthi72e4:pathl1:ceee4:name5:album",
        );
        let seed = url("http://h.test/m");
        assert_eq!(
            layout.url(&seed, 0),
            Some(url("http://h.test/m/album/a/b%20c"))
        );
        assert_eq!(layout.url(&seed, 1), None);
        assert_eq!(layout.url(&seed, 2), Some(url("http://h.test/m/album/c")));
        assert_eq!(layout.url(&seed, 3), None);
    }
}
