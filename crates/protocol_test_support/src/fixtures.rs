use std::io::Write;
use std::path::{Component, Path};

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};

use crate::content::deterministic_bytes;

#[derive(Clone, Debug)]
pub struct TorrentFixture {
    pub name: String,
    pub content: Vec<u8>,
    pub metainfo: Vec<u8>,
    pub info_hash: [u8; 20],
    pub piece_length: usize,
    info: Vec<u8>,
    announce: Option<String>,
    announce_tiers: Vec<Vec<String>>,
    url_list: Vec<String>,
}

impl TorrentFixture {
    pub fn single_file(name: &str, seed: u64, length: usize, piece_length: usize) -> Result<Self> {
        validate_name(name)?;
        ensure!(piece_length > 0, "piece length must be greater than zero");
        let content = deterministic_bytes(seed, length);
        let info = encode_info(name, &content, piece_length, false);
        let info_hash = sha1(&info);
        let metainfo = encode_metainfo(&info, None, &[], &[]);
        return Ok(Self {
            name: name.to_owned(),
            content,
            metainfo,
            info_hash,
            piece_length,
            info,
            announce: None,
            announce_tiers: Vec::new(),
            url_list: Vec::new(),
        });
    }

    pub fn with_announce(mut self, url: &str) -> Self {
        self.announce = Some(url.to_owned());
        self.refresh_metainfo();
        return self;
    }

    pub fn with_announce_tiers(
        mut self,
        tiers: impl IntoIterator<Item = impl IntoIterator<Item = impl AsRef<str>>>,
    ) -> Self {
        self.announce_tiers = tiers
            .into_iter()
            .map(|tier| {
                return tier
                    .into_iter()
                    .map(|url| url.as_ref().to_owned())
                    .collect::<Vec<_>>();
            })
            .filter(|tier| !tier.is_empty())
            .collect();
        self.announce = self
            .announce_tiers
            .first()
            .and_then(|tier| tier.first())
            .cloned();
        self.refresh_metainfo();
        return self;
    }

    /// Lists BEP 19 web seeds: a `url-list` key outside the info dict, so the info hash is
    /// unchanged. One entry is encoded as a string, several as a list, as BEP 19 allows. An
    /// empty list removes the key.
    pub fn with_url_list(mut self, urls: Vec<String>) -> Self {
        self.url_list = urls;
        self.refresh_metainfo();
        return self;
    }

    pub fn with_private(mut self, private: bool) -> Self {
        self.info = encode_info(&self.name, &self.content, self.piece_length, private);
        self.info_hash = sha1(&self.info);
        self.refresh_metainfo();
        return self;
    }

    fn refresh_metainfo(&mut self) {
        self.metainfo = encode_metainfo(
            &self.info,
            self.announce.as_deref(),
            &self.announce_tiers,
            &self.url_list,
        );
    }

    pub fn write_seed(&self, root: &Path) -> Result<()> {
        validate_name(&self.name)?;
        ensure!(
            self.piece_length > 0,
            "piece length must be greater than zero"
        );
        return write_content(root, &self.name, &self.content);
    }

    pub fn verify(&self, bytes: &[u8]) -> Result<()> {
        return verify_content(&self.name, &self.content, bytes);
    }
}

#[derive(Clone, Debug)]
pub struct TorrentFixtureFile {
    pub name: String,
    pub content: Vec<u8>,
}

impl TorrentFixtureFile {
    pub fn verify(&self, bytes: &[u8]) -> Result<()> {
        return verify_content(&self.name, &self.content, bytes);
    }
}

#[derive(Clone, Debug)]
pub struct MultiFileTorrentFixture {
    pub name: String,
    pub files: Vec<TorrentFixtureFile>,
    pub metainfo: Vec<u8>,
    pub info_hash: [u8; 20],
    pub piece_length: usize,
    info: Vec<u8>,
}

impl MultiFileTorrentFixture {
    pub fn new(
        name: &str,
        seed: u64,
        pieces_per_file: &[usize],
        piece_length: usize,
    ) -> Result<Self> {
        validate_name(name)?;
        ensure!(piece_length > 0, "piece length must be greater than zero");
        ensure!(!pieces_per_file.is_empty(), "fixture must contain files");
        let mut files = Vec::with_capacity(pieces_per_file.len());
        for (index, pieces) in pieces_per_file.iter().copied().enumerate() {
            ensure!(pieces > 0, "each file must contain at least one piece");
            let length = pieces
                .checked_mul(piece_length)
                .context("file length overflow")?;
            files.push(TorrentFixtureFile {
                name: format!("file-{index}.bin"),
                content: deterministic_bytes(seed.wrapping_add(index as u64), length),
            });
        }
        let info = encode_multi_file_info(name, &files, piece_length);
        return Ok(Self {
            name: name.to_owned(),
            files,
            metainfo: encode_metainfo(&info, None, &[], &[]),
            info_hash: sha1(&info),
            piece_length,
            info,
        });
    }

    /// Lists BEP 19 web seeds, see [`TorrentFixture::with_url_list`].
    pub fn with_url_list(mut self, urls: Vec<String>) -> Self {
        self.metainfo = encode_metainfo(&self.info, None, &[], &urls);
        return self;
    }

    pub fn write_seed(&self, root: &Path) -> Result<()> {
        validate_name(&self.name)?;
        ensure!(
            self.piece_length > 0,
            "piece length must be greater than zero"
        );
        let directory = root.join(&self.name);
        for file in &self.files {
            validate_name(&file.name)?;
            write_content(&directory, &file.name, &file.content)?;
        }
        return Ok(());
    }

    pub fn verify(&self, root: &Path) -> Result<()> {
        validate_name(&self.name)?;
        for file in &self.files {
            validate_name(&file.name)?;
            let path = root.join(&self.name).join(&file.name);
            let bytes = std::fs::read(&path)
                .with_context(|| format!("read fixture file {}", path.display()))?;
            file.verify(&bytes)?;
        }
        return Ok(());
    }
}

/// One entry of a [`Bep47TorrentFixture`] file list.
#[derive(Clone, Debug)]
pub enum Bep47Entry {
    /// A regular file. Carries a valid BEP 47 `sha1` hint, and `attr: x` if `executable`.
    File {
        path: Vec<String>,
        content: Vec<u8>,
        executable: bool,
    },
    /// A padding file of zeros (`attr: p`). `with_path: false` omits `path`, which BEP 47 allows.
    Padding { length: usize, with_path: bool },
    /// A symlink (`attr: l`) pointing at `target`, relative to the torrent root.
    /// `with_length: false` omits `length`, which BEP 47 allows.
    Symlink {
        path: Vec<String>,
        target: Vec<String>,
        with_length: bool,
    },
}

/// A multi-file torrent using BEP 47 padding files, symlinks and executable attributes.
///
/// `stream` is the torrent's flat byte space (padding as zeros, symlinks owning no bytes).
#[derive(Clone, Debug)]
pub struct Bep47TorrentFixture {
    pub name: String,
    pub entries: Vec<Bep47Entry>,
    pub stream: Vec<u8>,
    pub metainfo: Vec<u8>,
    pub info_hash: [u8; 20],
    pub piece_length: usize,
    info: Vec<u8>,
}

impl Bep47TorrentFixture {
    pub fn new(name: &str, entries: Vec<Bep47Entry>, piece_length: usize) -> Result<Self> {
        validate_name(name)?;
        ensure!(piece_length > 0, "piece length must be greater than zero");
        ensure!(!entries.is_empty(), "fixture must contain files");
        let mut stream = Vec::new();
        let mut info = b"d5:filesl".to_vec();
        for entry in &entries {
            info.push(b'd');
            match entry {
                Bep47Entry::File {
                    path,
                    content,
                    executable,
                } => {
                    if *executable {
                        encode_bytes(&mut info, b"attr");
                        encode_bytes(&mut info, b"x");
                    }
                    encode_bytes(&mut info, b"length");
                    encode_integer(&mut info, content.len());
                    encode_path(&mut info, path)?;
                    encode_bytes(&mut info, b"sha1");
                    encode_bytes(&mut info, &sha1(content));
                    stream.extend_from_slice(content);
                }
                Bep47Entry::Padding { length, with_path } => {
                    encode_bytes(&mut info, b"attr");
                    encode_bytes(&mut info, b"p");
                    encode_bytes(&mut info, b"length");
                    encode_integer(&mut info, *length);
                    if *with_path {
                        encode_path(&mut info, &[".pad".to_owned(), length.to_string()])?;
                    }
                    stream.resize(stream.len() + length, 0);
                }
                Bep47Entry::Symlink {
                    path,
                    target,
                    with_length,
                } => {
                    encode_bytes(&mut info, b"attr");
                    encode_bytes(&mut info, b"l");
                    if *with_length {
                        encode_bytes(&mut info, b"length");
                        encode_integer(&mut info, 0);
                    }
                    encode_path(&mut info, path)?;
                    encode_bytes(&mut info, b"symlink path");
                    encode_path_list(&mut info, target)?;
                }
            }
            info.push(b'e');
        }
        info.push(b'e');
        let mut pieces = Vec::new();
        for piece in stream.chunks(piece_length) {
            pieces.extend_from_slice(&sha1(piece));
        }
        encode_bytes(&mut info, b"name");
        encode_bytes(&mut info, name.as_bytes());
        encode_bytes(&mut info, b"piece length");
        encode_integer(&mut info, piece_length);
        encode_bytes(&mut info, b"pieces");
        encode_bytes(&mut info, &pieces);
        info.push(b'e');
        let info_hash = sha1(&info);
        let metainfo = encode_metainfo(&info, None, &[], &[]);
        return Ok(Self {
            name: name.to_owned(),
            entries,
            stream,
            metainfo,
            info_hash,
            piece_length,
            info,
        });
    }

    /// Lists BEP 19 web seeds, see [`TorrentFixture::with_url_list`].
    pub fn with_url_list(mut self, urls: Vec<String>) -> Self {
        self.metainfo = encode_metainfo(&self.info, None, &[], &urls);
        return self;
    }

    /// Byte ranges (in `stream`) that are padding.
    pub fn padding_ranges(&self) -> Vec<std::ops::Range<usize>> {
        let mut offset = 0;
        let mut ranges = Vec::new();
        for entry in &self.entries {
            match entry {
                Bep47Entry::File { content, .. } => offset += content.len(),
                Bep47Entry::Padding { length, .. } => {
                    ranges.push(offset..offset + length);
                    offset += length;
                }
                Bep47Entry::Symlink { .. } => {}
            }
        }
        return ranges;
    }
}

fn encode_path_list(output: &mut Vec<u8>, path: &[String]) -> Result<()> {
    ensure!(!path.is_empty(), "empty fixture path");
    output.push(b'l');
    for component in path {
        encode_bytes(output, component.as_bytes());
    }
    output.push(b'e');
    return Ok(());
}

fn encode_path(output: &mut Vec<u8>, path: &[String]) -> Result<()> {
    encode_bytes(output, b"path");
    return encode_path_list(output, path);
}

fn write_content(root: &Path, name: &str, content: &[u8]) -> Result<()> {
    std::fs::create_dir_all(root)
        .with_context(|| format!("create seed directory {}", root.display()))?;
    let destination = root.join(name);
    let mut seed = tempfile::NamedTempFile::new_in(root)
        .with_context(|| format!("create temporary seed in {}", root.display()))?;
    seed.write_all(content)
        .with_context(|| format!("write seed content for {}", destination.display()))?;
    seed.persist(&destination)
        .map_err(|error| error.error)
        .with_context(|| format!("persist seed at {}", destination.display()))?;
    return Ok(());
}

fn verify_content(name: &str, content: &[u8], bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.len() == content.len(),
        "content length mismatch for {:?}: expected {} bytes, received {}",
        name,
        content.len(),
        bytes.len()
    );
    if let Some(offset) = content
        .iter()
        .zip(bytes)
        .position(|(expected, actual)| expected != actual)
    {
        bail!(
            "content mismatch for {:?} at byte {}: expected {:#04x}, received {:#04x}",
            name,
            offset,
            content[offset],
            bytes[offset]
        );
    }
    return Ok(());
}

fn validate_name(name: &str) -> Result<()> {
    let mut components = Path::new(name).components();
    ensure!(
        matches!(components.next(), Some(Component::Normal(_)))
            && components.next().is_none()
            && !name.ends_with('.')
            && !name.ends_with(' ')
            && !name.chars().any(|character| {
                return character.is_control()
                    || matches!(
                        character,
                        '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*'
                    );
            }),
        "unsafe single-file fixture name: {name:?}"
    );
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    ensure!(
        !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            && !(stem.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && matches!(stem.as_bytes()[3], b'1'..=b'9')),
        "unsafe reserved fixture name: {name:?}"
    );
    return Ok(());
}

fn sha1(bytes: &[u8]) -> [u8; 20] {
    let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, bytes);
    let mut output = [0; 20];
    output.copy_from_slice(hash.as_ref());
    return output;
}

fn encode_bytes(output: &mut Vec<u8>, bytes: &[u8]) {
    output.extend_from_slice(bytes.len().to_string().as_bytes());
    output.push(b':');
    output.extend_from_slice(bytes);
}

fn encode_integer(output: &mut Vec<u8>, value: usize) {
    output.push(b'i');
    output.extend_from_slice(value.to_string().as_bytes());
    output.push(b'e');
}

fn encode_info(name: &str, content: &[u8], piece_length: usize, private: bool) -> Vec<u8> {
    let mut pieces = Vec::new();
    for piece in content.chunks(piece_length) {
        pieces.extend_from_slice(&sha1(piece));
    }
    let mut info = Vec::new();
    info.push(b'd');
    encode_bytes(&mut info, b"length");
    encode_integer(&mut info, content.len());
    encode_bytes(&mut info, b"name");
    encode_bytes(&mut info, name.as_bytes());
    encode_bytes(&mut info, b"piece length");
    encode_integer(&mut info, piece_length);
    encode_bytes(&mut info, b"pieces");
    encode_bytes(&mut info, &pieces);
    if private {
        encode_bytes(&mut info, b"private");
        encode_integer(&mut info, 1);
    }
    info.push(b'e');
    return info;
}

fn encode_multi_file_info(
    name: &str,
    files: &[TorrentFixtureFile],
    piece_length: usize,
) -> Vec<u8> {
    let mut pieces = Vec::new();
    let mut info = b"d5:filesl".to_vec();
    for file in files {
        info.push(b'd');
        encode_bytes(&mut info, b"length");
        encode_integer(&mut info, file.content.len());
        encode_bytes(&mut info, b"path");
        info.push(b'l');
        encode_bytes(&mut info, file.name.as_bytes());
        info.extend_from_slice(b"ee");
        for piece in file.content.chunks(piece_length) {
            pieces.extend_from_slice(&sha1(piece));
        }
    }
    info.push(b'e');
    encode_bytes(&mut info, b"name");
    encode_bytes(&mut info, name.as_bytes());
    encode_bytes(&mut info, b"piece length");
    encode_integer(&mut info, piece_length);
    encode_bytes(&mut info, b"pieces");
    encode_bytes(&mut info, &pieces);
    info.push(b'e');
    return info;
}

fn encode_metainfo(
    info: &[u8],
    announce: Option<&str>,
    tiers: &[Vec<String>],
    url_list: &[String],
) -> Vec<u8> {
    let mut metainfo = Vec::new();
    metainfo.push(b'd');
    if let Some(url) = announce {
        encode_bytes(&mut metainfo, b"announce");
        encode_bytes(&mut metainfo, url.as_bytes());
    }
    if !tiers.is_empty() {
        encode_bytes(&mut metainfo, b"announce-list");
        metainfo.push(b'l');
        for tier in tiers {
            metainfo.push(b'l');
            for url in tier {
                encode_bytes(&mut metainfo, url.as_bytes());
            }
            metainfo.push(b'e');
        }
        metainfo.push(b'e');
    }
    encode_bytes(&mut metainfo, b"info");
    metainfo.extend_from_slice(info);
    // Keys are sorted: `url-list` follows `info`.
    match url_list {
        [] => {}
        [url] => {
            encode_bytes(&mut metainfo, b"url-list");
            encode_bytes(&mut metainfo, url.as_bytes());
        }
        urls => {
            encode_bytes(&mut metainfo, b"url-list");
            metainfo.push(b'l');
            for url in urls {
                encode_bytes(&mut metainfo, url.as_bytes());
            }
            metainfo.push(b'e');
        }
    }
    metainfo.push(b'e');
    return metainfo;
}

#[cfg(test)]
mod tests {
    use anyhow::Result;

    use super::{MultiFileTorrentFixture, TorrentFixture, sha1};

    #[test]
    fn published_sha1_abc_vector() {
        assert_eq!(
            sha1(b"abc"),
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
                0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
            ]
        );
    }

    #[test]
    fn identical_inputs_produce_identical_fixtures() -> Result<()> {
        let first = TorrentFixture::single_file("fixture.bin", 17, 65_537, 16_384)?;
        let second = TorrentFixture::single_file("fixture.bin", 17, 65_537, 16_384)?;
        assert_eq!(first.name, second.name);
        assert_eq!(first.content, second.content);
        assert_eq!(first.metainfo, second.metainfo);
        assert_eq!(first.info_hash, second.info_hash);
        assert_eq!(first.piece_length, second.piece_length);
        return Ok(());
    }

    #[test]
    fn canonical_metainfo_and_partial_piece_reference() -> Result<()> {
        let fixture = TorrentFixture::single_file("sample.bin", 42, 5, 3)?;
        let mut expected =
            b"d4:infod6:lengthi5e4:name10:sample.bin12:piece lengthi3e6:pieces40:".to_vec();
        expected.extend_from_slice(&[
            0x1a, 0xfc, 0x26, 0x75, 0xb6, 0xea, 0x2d, 0x3e, 0x50, 0x6d, 0x94, 0x84, 0xd3, 0xe8,
            0x36, 0xcb, 0x69, 0xa9, 0x93, 0x26, 0x75, 0x6a, 0xf0, 0xa4, 0x57, 0x05, 0x0d, 0x31,
            0xc9, 0xfe, 0x0a, 0x96, 0x25, 0x54, 0x40, 0x4c, 0x95, 0xc8, 0xab, 0xa7,
        ]);
        expected.extend_from_slice(b"ee");
        assert_eq!(fixture.content, [145, 57, 105, 161, 174]);
        assert_eq!(fixture.metainfo, expected);
        assert_eq!(
            fixture.info_hash,
            [
                0x0e, 0x84, 0x21, 0xd0, 0x3a, 0x01, 0xbb, 0xe1, 0x52, 0x22, 0x3b, 0x5b, 0x75, 0x02,
                0xa6, 0x9f, 0xdd, 0x71, 0xce, 0x7e,
            ]
        );
        return Ok(());
    }

    #[test]
    fn empty_torrent_has_no_piece_hashes() -> Result<()> {
        let fixture = TorrentFixture::single_file("empty", 0, 0, 16_384)?;
        assert_eq!(
            fixture.metainfo,
            b"d4:infod6:lengthi0e4:name5:empty12:piece lengthi16384e6:pieces0:ee"
        );
        assert_eq!(
            fixture.info_hash,
            [
                0x1c, 0xe8, 0x63, 0x7c, 0x5f, 0x73, 0xf5, 0xad, 0xa1, 0xa2, 0x88, 0x43, 0xe0, 0x62,
                0x9b, 0x30, 0x0f, 0xd8, 0xa7, 0xd6,
            ]
        );
        fixture.verify(&[])?;
        return Ok(());
    }

    #[test]
    fn announce_is_canonical_and_preserves_info_hash() -> Result<()> {
        let original = TorrentFixture::single_file("café.bin", 2, 13, 8)?;
        let announced = original.clone().with_announce("http://localhost/announce");
        let mut expected = b"d8:announce25:http://localhost/announce".to_vec();
        expected.extend_from_slice(&original.metainfo[1..]);
        assert_eq!(announced.metainfo, expected);
        assert_eq!(announced.info_hash, original.info_hash);
        assert_eq!(announced.content, original.content);
        assert!(
            original
                .info
                .windows(11)
                .any(|window| window == b"9:caf\xc3\xa9.bin")
        );
        let replaced = announced.with_announce("udp://tracker");
        let mut expected = b"d8:announce13:udp://tracker".to_vec();
        expected.extend_from_slice(&original.metainfo[1..]);
        assert_eq!(replaced.metainfo, expected);
        assert_eq!(replaced.info_hash, original.info_hash);
        return Ok(());
    }

    #[test]
    fn private_flag_changes_only_info_identity_and_preserves_trackers() -> Result<()> {
        let original = TorrentFixture::single_file("private.bin", 4, 16, 8)?.with_announce_tiers([
            ["http://first", "udp://backup"],
            ["http://second", "udp://last"],
        ]);
        let private = original.clone().with_private(true);
        let mut expected_info = original.info[..original.info.len() - 1].to_vec();
        expected_info.extend_from_slice(b"7:privatei1ee");
        assert_eq!(private.info, expected_info);
        assert_eq!(private.info_hash, sha1(&expected_info));
        assert_ne!(private.info_hash, original.info_hash);
        assert_eq!(private.content, original.content);
        assert_eq!(private.announce, original.announce);
        assert_eq!(private.announce_tiers, original.announce_tiers);
        assert_eq!(
            private.clone().with_private(true).metainfo,
            private.metainfo
        );
        let public = private.with_private(false);
        assert_eq!(public.info_hash, original.info_hash);
        assert_eq!(public.metainfo, original.metainfo);
        return Ok(());
    }

    #[test]
    fn url_list_is_a_string_for_one_entry_a_list_for_several_and_keeps_the_info_hash() -> Result<()>
    {
        let original = TorrentFixture::single_file("seed.bin", 3, 16, 8)?;
        let one = original
            .clone()
            .with_url_list(vec!["http://127.0.0.1:1/".to_owned()]);
        let mut expected = original.metainfo[..original.metainfo.len() - 1].to_vec();
        expected.extend_from_slice(b"8:url-list19:http://127.0.0.1:1/e");
        assert_eq!(one.metainfo, expected);
        assert_eq!(one.info_hash, original.info_hash);
        assert_eq!(one.info, original.info);

        let several = original
            .clone()
            .with_url_list(vec!["http://a/".to_owned(), "https://b/x y".to_owned()]);
        let mut expected = original.metainfo[..original.metainfo.len() - 1].to_vec();
        expected.extend_from_slice(b"8:url-listl9:http://a/13:https://b/x ye");
        expected.push(b'e');
        assert_eq!(several.metainfo, expected);
        assert_eq!(several.info_hash, original.info_hash);

        // It sorts after `info` and `announce-list`, and an empty list removes it again.
        let announced = several.clone().with_announce("http://t/a");
        assert!(
            announced
                .metainfo
                .starts_with(b"d8:announce10:http://t/a4:info")
        );
        assert!(
            announced
                .metainfo
                .ends_with(b"8:url-listl9:http://a/13:https://b/x yee")
        );
        assert_eq!(
            several.with_url_list(Vec::new()).metainfo,
            original.metainfo
        );
        return Ok(());
    }

    #[test]
    fn url_list_on_multi_file_and_bep47_fixtures_keeps_their_info_hashes() -> Result<()> {
        let multi = MultiFileTorrentFixture::new("collection", 5, &[1, 1], 8)?;
        let listed = multi
            .clone()
            .with_url_list(vec!["http://127.0.0.1:2/base/".to_owned()]);
        let mut expected = multi.metainfo[..multi.metainfo.len() - 1].to_vec();
        expected.extend_from_slice(b"8:url-list24:http://127.0.0.1:2/base/e");
        assert_eq!(listed.metainfo, expected);
        assert_eq!(listed.info_hash, multi.info_hash);

        let bep47 = super::Bep47TorrentFixture::new(
            "padded",
            vec![
                super::Bep47Entry::File {
                    path: vec!["a b".to_owned(), "é.bin".to_owned()],
                    content: vec![1; 5],
                    executable: false,
                },
                super::Bep47Entry::Padding {
                    length: 3,
                    with_path: true,
                },
            ],
            8,
        )?;
        let listed = bep47.clone().with_url_list(vec!["http://x/".to_owned()]);
        let mut expected = bep47.metainfo[..bep47.metainfo.len() - 1].to_vec();
        expected.extend_from_slice(b"8:url-list9:http://x/e");
        assert_eq!(listed.metainfo, expected);
        assert_eq!(listed.info_hash, bep47.info_hash);
        assert_eq!(listed.stream, bep47.stream);
        return Ok(());
    }

    #[test]
    fn announce_tiers_are_canonical_and_embed_original_info_bytes() -> Result<()> {
        let original = TorrentFixture::single_file("tiers.bin", 7, 16, 8)?.with_private(true);
        let announced = original.clone().with_announce_tiers([
            vec!["http://one", "udp://two"],
            vec![],
            vec!["http://three"],
        ]);
        let mut expected = b"d8:announce10:http://one13:announce-listll10:http://one9:udp://twoel12:http://threeee4:info".to_vec();
        expected.extend_from_slice(&original.info);
        expected.push(b'e');
        assert_eq!(announced.metainfo, expected);
        assert_eq!(announced.info, original.info);
        assert_eq!(announced.info_hash, original.info_hash);
        let replaced = announced.with_announce("http://override");
        assert_eq!(replaced.announce_tiers.len(), 2);
        assert_eq!(replaced.info, original.info);
        assert_eq!(replaced.info_hash, original.info_hash);
        let cleared = replaced.with_announce_tiers(Vec::<Vec<String>>::new());
        assert_eq!(cleared.metainfo, original.metainfo);
        let reversed = TorrentFixture::single_file("tiers.bin", 7, 16, 8)?
            .with_announce_tiers([["http://one"]])
            .with_private(true);
        assert_eq!(reversed.info, original.info);
        assert_eq!(reversed.info_hash, original.info_hash);
        return Ok(());
    }

    #[test]
    fn multi_file_fixture_is_deterministic_and_piece_aligned() -> Result<()> {
        let first = MultiFileTorrentFixture::new("collection", 17, &[1, 2, 3], 8)?;
        let second = MultiFileTorrentFixture::new("collection", 17, &[1, 2, 3], 8)?;
        assert_eq!(first.metainfo, second.metainfo);
        assert_eq!(first.info_hash, second.info_hash);
        for (index, file) in first.files.iter().enumerate() {
            assert_eq!(file.name, format!("file-{index}.bin"));
            assert_eq!(file.content, second.files[index].content);
            assert_eq!(file.content.len(), (index + 1) * first.piece_length);
            assert_ne!(
                &file.content[..8],
                &first.files[(index + 1) % 3].content[..8]
            );
        }
        let mut expected_info = b"d5:filesld6:lengthi8e4:pathl10:file-0.bineed6:lengthi16e4:pathl10:file-1.bineed6:lengthi24e4:pathl10:file-2.bineee4:name10:collection12:piece lengthi8e6:pieces120:".to_vec();
        for file in &first.files {
            for piece in file.content.chunks(first.piece_length) {
                expected_info.extend_from_slice(&sha1(piece));
            }
        }
        expected_info.push(b'e');
        let mut expected_metainfo = b"d4:info".to_vec();
        expected_metainfo.extend_from_slice(&expected_info);
        expected_metainfo.push(b'e');
        assert_eq!(first.metainfo, expected_metainfo);
        assert_eq!(first.info_hash, sha1(&expected_info));
        return Ok(());
    }

    #[test]
    fn multi_file_seed_uses_named_subdirectory_and_verifies_every_file() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path().join("nested/seed");
        let fixture = MultiFileTorrentFixture::new("collection", 42, &[1, 2, 3], 256)?;
        fixture.write_seed(&root)?;
        fixture.write_seed(&root)?;
        fixture.verify(&root)?;
        assert_eq!(std::fs::read_dir(&root)?.count(), 1);
        assert_eq!(std::fs::read_dir(root.join(&fixture.name))?.count(), 3);
        let file = &fixture.files[1];
        let mut corrupt = file.content.clone();
        corrupt[7] ^= 1;
        assert!(file.verify(&corrupt).is_err());
        assert!(file.verify(&corrupt[..corrupt.len() - 1]).is_err());
        std::fs::write(root.join(&fixture.name).join(&file.name), corrupt)?;
        assert!(fixture.verify(&root).is_err());
        return Ok(());
    }

    #[test]
    fn multi_file_fixture_rejects_unsafe_or_unaligned_layouts() {
        assert!(MultiFileTorrentFixture::new("../escape", 0, &[1], 8).is_err());
        assert!(MultiFileTorrentFixture::new("collection", 0, &[], 8).is_err());
        assert!(MultiFileTorrentFixture::new("collection", 0, &[1], 0).is_err());
        assert!(MultiFileTorrentFixture::new("collection", 0, &[1, 0], 8).is_err());
        assert!(MultiFileTorrentFixture::new("collection", 0, &[usize::MAX], 2).is_err());
    }

    #[test]
    fn unsafe_names_and_zero_piece_lengths_are_rejected() {
        for name in [
            "",
            ".",
            "..",
            "../escape",
            "/absolute",
            "nested/file",
            "nested\\file",
            "C:drive",
            "C:\\absolute",
            "trailing/",
            "nul\0byte",
            "line\nbreak",
            "file.",
            "file ",
            "CON",
            "nul.txt",
            "COM1.bin",
            "LPT9",
            "bad?name",
        ] {
            assert!(
                TorrentFixture::single_file(name, 0, 1, 1).is_err(),
                "accepted unsafe name {name:?}"
            );
        }
        assert!(TorrentFixture::single_file("safe.bin", 0, 1, 0).is_err());
        assert!(TorrentFixture::single_file("safe.bin", 0, 0, 0).is_err());
    }

    #[test]
    fn invalid_public_fields_are_rejected_before_writing() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path().join("not-created");
        let mut fixture = TorrentFixture::single_file("safe.bin", 0, 1, 1)?;
        fixture.name = "../escape".to_owned();
        assert!(fixture.write_seed(&root).is_err());
        assert!(!root.exists());
        assert!(!temporary.path().join("escape").exists());
        fixture.name = "safe.bin".to_owned();
        fixture.piece_length = 0;
        assert!(fixture.write_seed(&root).is_err());
        assert!(!root.exists());
        return Ok(());
    }

    #[test]
    fn seed_round_trip_and_temporary_cleanup() -> Result<()> {
        let temporary_path;
        {
            let temporary = tempfile::tempdir()?;
            temporary_path = temporary.path().to_owned();
            let root = temporary.path().join("nested/seed");
            let fixture = TorrentFixture::single_file("seed.bin", 42, 1025, 256)?;
            fixture.write_seed(&root)?;
            fixture.write_seed(&root)?;
            fixture.verify(&std::fs::read(root.join(&fixture.name))?)?;
            assert_eq!(std::fs::read_dir(&root)?.count(), 1);
        }
        assert!(!temporary_path.exists());
        return Ok(());
    }

    #[test]
    fn failed_persist_cleans_temporary_file() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let fixture = TorrentFixture::single_file("occupied", 1, 64, 32)?;
        std::fs::create_dir(temporary.path().join(&fixture.name))?;
        assert!(fixture.write_seed(temporary.path()).is_err());
        assert_eq!(std::fs::read_dir(temporary.path())?.count(), 1);
        return Ok(());
    }

    #[cfg(unix)]
    #[test]
    fn seed_does_not_follow_destination_symlink() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path().join("seed");
        std::fs::create_dir(&root)?;
        let outside = temporary.path().join("outside");
        std::fs::write(&outside, b"untouched")?;
        let fixture = TorrentFixture::single_file("seed.bin", 1, 64, 32)?;
        std::os::unix::fs::symlink(&outside, root.join(&fixture.name))?;
        fixture.write_seed(&root)?;
        assert_eq!(std::fs::read(&outside)?, b"untouched");
        fixture.verify(&std::fs::read(root.join(&fixture.name))?)?;
        return Ok(());
    }

    #[test]
    fn verification_rejects_length_and_same_length_corruption() -> Result<()> {
        let fixture = TorrentFixture::single_file("seed.bin", 1, 16, 8)?;
        fixture.verify(&fixture.content)?;
        let short = fixture.verify(&fixture.content[..15]).unwrap_err();
        assert!(short.to_string().contains("length mismatch"));
        let mut extra = fixture.content.clone();
        extra.push(0);
        assert!(fixture.verify(&extra).is_err());
        let mut corrupt = fixture.content.clone();
        corrupt[7] ^= 1;
        let error = fixture.verify(&corrupt).unwrap_err();
        assert!(error.to_string().contains("at byte 7"));
        return Ok(());
    }
}
