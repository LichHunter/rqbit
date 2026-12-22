use bencode::WithRawBytes;
use buffers::{ByteBuf, ByteBufOwned};
use bytes::Bytes;
use clone_to_owned::CloneToOwned;
use encoding_rs::Encoding;
use itertools::Either;
use serde_derive::{Deserialize, Serialize};
use std::{borrow::Cow, collections::HashSet, iter::once, path::PathBuf};
use tracing::debug;

use crate::{Error, hash_id::Id20, lengths::Lengths};

pub type TorrentMetaV1Borrowed<'a> = TorrentMetaV1<ByteBuf<'a>>;
pub type TorrentMetaV1Owned = TorrentMetaV1<ByteBufOwned>;

pub struct ParsedTorrent<BufType> {
    /// The parsed torrent.
    pub meta: TorrentMetaV1<BufType>,

    /// The raw bytes of the torrent's "info" dict.
    pub info_bytes: BufType,
}

/// Parse torrent metainfo from bytes (includes info_hash).
#[cfg(any(feature = "sha1-ring", feature = "sha1-crypto-hash"))]
pub fn torrent_from_bytes<'de>(
    buf: &'de [u8],
) -> Result<TorrentMetaV1<ByteBuf<'de>>, bencode::DeserializeError> {
    let mut t: TorrentMetaV1<ByteBuf<'_>> = bencode::from_bytes(buf)
        .inspect_err(|e| tracing::trace!("error deserializing torrent: {e:#}"))
        .map_err(|e| e.into_kind())?;

    use sha1w::ISha1;

    let mut digest = sha1w::Sha1::new();
    digest.update(t.info.raw_bytes.as_ref());
    t.info_hash = Id20::new(digest.finish());
    Ok(t)
}

fn is_false(b: &bool) -> bool {
    !*b
}

const MAX_BOOTSTRAP_NODES: usize = 64;

#[allow(clippy::needless_return)]
fn serialize_bootstrap_nodes<Serializer, BufType>(
    nodes: &[(BufType, u16)],
    serializer: Serializer,
) -> Result<Serializer::Ok, Serializer::Error>
where
    Serializer: serde::Serializer,
    BufType: serde::Serialize,
{
    use serde::ser::SerializeSeq;

    struct Node<'a, BufType>(&'a BufType, u16);

    impl<BufType: serde::Serialize> serde::Serialize for Node<'_, BufType> {
        fn serialize<Serializer>(
            &self,
            serializer: Serializer,
        ) -> Result<Serializer::Ok, Serializer::Error>
        where
            Serializer: serde::Serializer,
        {
            let mut sequence = serializer.serialize_seq(Some(2))?;
            sequence.serialize_element(self.0)?;
            sequence.serialize_element(&self.1)?;
            return sequence.end();
        }
    }

    let mut sequence = serializer.serialize_seq(Some(nodes.len()))?;
    for (host, port) in nodes {
        sequence.serialize_element(&Node(host, *port))?;
    }
    return sequence.end();
}

#[allow(clippy::needless_return)]
fn valid_bootstrap_host(bytes: &[u8]) -> bool {
    let Ok(host) = std::str::from_utf8(bytes) else {
        return false;
    };
    if host.is_empty()
        || host.len() > 254
        || host
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return false;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if host.contains(['@', '/', '\\', ':', '?', '#', '[', ']', '%']) {
        return false;
    }
    let Ok(url::Host::Domain(domain)) = url::Host::parse(host) else {
        return false;
    };
    let domain = domain.strip_suffix('.').unwrap_or(&domain);
    return !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            return !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
        });
}

#[allow(clippy::needless_return)]
fn deserialize_bootstrap_nodes<'de, Deserializer, BufType>(
    deserializer: Deserializer,
) -> Result<Vec<(BufType, u16)>, Deserializer::Error>
where
    Deserializer: serde::Deserializer<'de>,
    BufType: serde::Deserialize<'de> + AsRef<[u8]>,
{
    use serde::de::{Error, IgnoredAny, SeqAccess, Visitor};
    use std::marker::PhantomData;

    struct Node<BufType>(BufType, u16);
    struct NodeVisitor<BufType>(PhantomData<BufType>);
    struct NodesVisitor<BufType>(PhantomData<BufType>);

    impl<'de, BufType> serde::Deserialize<'de> for Node<BufType>
    where
        BufType: serde::Deserialize<'de> + AsRef<[u8]>,
    {
        fn deserialize<Deserializer>(
            deserializer: Deserializer,
        ) -> Result<Self, Deserializer::Error>
        where
            Deserializer: serde::Deserializer<'de>,
        {
            return deserializer.deserialize_seq(NodeVisitor(PhantomData));
        }
    }

    impl<'de, BufType> Visitor<'de> for NodeVisitor<BufType>
    where
        BufType: serde::Deserialize<'de> + AsRef<[u8]>,
    {
        type Value = Node<BufType>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            return formatter.write_str("a bootstrap node [hostname or IP, nonzero port]");
        }

        fn visit_seq<Sequence>(self, mut sequence: Sequence) -> Result<Self::Value, Sequence::Error>
        where
            Sequence: SeqAccess<'de>,
        {
            let host: BufType = sequence
                .next_element()?
                .ok_or_else(|| Sequence::Error::custom("missing bootstrap host"))?;
            let port: u16 = sequence
                .next_element()?
                .ok_or_else(|| Sequence::Error::custom("missing bootstrap port"))?;
            if sequence.next_element::<IgnoredAny>()?.is_some() {
                return Err(Sequence::Error::custom(
                    "bootstrap node must contain exactly two elements",
                ));
            }
            if port == 0 || !valid_bootstrap_host(host.as_ref()) {
                return Err(Sequence::Error::custom(
                    "invalid bootstrap node host or port",
                ));
            }
            return Ok(Node(host, port));
        }
    }

    impl<'de, BufType> Visitor<'de> for NodesVisitor<BufType>
    where
        BufType: serde::Deserialize<'de> + AsRef<[u8]>,
    {
        type Value = Vec<(BufType, u16)>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            return formatter.write_str("a list of at most 64 bootstrap nodes");
        }

        fn visit_seq<Sequence>(self, mut sequence: Sequence) -> Result<Self::Value, Sequence::Error>
        where
            Sequence: SeqAccess<'de>,
        {
            let mut nodes = Vec::new();
            while let Some(Node(host, port)) = sequence.next_element::<Node<BufType>>()? {
                if nodes.len() == MAX_BOOTSTRAP_NODES {
                    return Err(Sequence::Error::custom("bootstrap node limit exceeded"));
                }
                nodes.push((host, port));
            }
            return Ok(nodes);
        }
    }

    return deserializer.deserialize_seq(NodesVisitor(PhantomData));
}

/// A parsed .torrent file.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(bound(deserialize = "BufType: serde::Deserialize<'de> + AsRef<[u8]>"))]
pub struct TorrentMetaV1<BufType> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub announce: Option<BufType>,
    #[serde(
        rename = "announce-list",
        default = "Vec::new",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub announce_list: Vec<Vec<BufType>>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_bootstrap_nodes",
        serialize_with = "serialize_bootstrap_nodes"
    )]
    pub nodes: Vec<(BufType, u16)>,
    pub info: WithRawBytes<TorrentMetaV1Info<BufType>, BufType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<BufType>,
    #[serde(rename = "created by", skip_serializing_if = "Option::is_none")]
    pub created_by: Option<BufType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encoding: Option<BufType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<BufType>,
    #[serde(rename = "publisher-url", skip_serializing_if = "Option::is_none")]
    pub publisher_url: Option<BufType>,
    #[serde(rename = "creation date", skip_serializing_if = "Option::is_none")]
    pub creation_date: Option<usize>,

    #[serde(skip)]
    pub info_hash: Id20,
}

impl<BufType> TorrentMetaV1<BufType> {
    pub fn iter_announce(&self) -> impl Iterator<Item = &BufType> {
        if self.announce_list.iter().flatten().next().is_some() {
            return itertools::Either::Left(self.announce_list.iter().flatten());
        }
        itertools::Either::Right(self.announce.iter())
    }
}

/// Main torrent information, shared by .torrent files and magnet link contents.
#[derive(Default, Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct TorrentMetaV1Info<BufType> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<BufType>,
    pub pieces: BufType,
    #[serde(rename = "piece length")]
    pub piece_length: u32,

    // Single-file mode
    #[serde(skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
    #[serde(default = "none", skip_serializing_if = "Option::is_none")]
    pub attr: Option<BufType>,
    #[serde(default = "none", skip_serializing_if = "Option::is_none")]
    pub sha1: Option<BufType>,
    #[serde(
        default = "none",
        rename = "symlink path",
        skip_serializing_if = "Option::is_none"
    )]
    pub symlink_path: Option<Vec<BufType>>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub md5sum: Option<BufType>,

    // Multi-file mode
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<TorrentMetaV1File<BufType>>>,

    #[serde(skip_serializing_if = "is_false", default)]
    pub private: bool,
}

#[derive(Clone, Copy)]
pub struct FileIteratorName<'a, BufType> {
    encoding: &'static Encoding,
    data: FileIteratorNameData<'a, BufType>,
}

#[derive(Clone, Copy)]
pub enum FileIteratorNameData<'a, BufType> {
    Single(Option<&'a BufType>),
    Tree(&'a [BufType]),
}

impl<BufType> std::fmt::Debug for FileIteratorName<'_, BufType>
where
    BufType: AsRef<[u8]>,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        <Self as std::fmt::Display>::fmt(self, f)
    }
}

impl<BufType> std::fmt::Display for FileIteratorName<'_, BufType>
where
    BufType: AsRef<[u8]>,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (idx, bit) in self.iter_components().enumerate() {
            if idx > 0 {
                write!(f, "{}", std::path::MAIN_SEPARATOR)?;
            }
            write!(f, "{bit}")?;
        }
        Ok(())
    }
}

impl<'a, BufType> FileIteratorName<'a, BufType>
where
    BufType: AsRef<[u8]>,
{
    /// Convert path components into a vector.
    pub fn to_vec(&self) -> Vec<String> {
        self.iter_components().map(|c| c.into_owned()).collect()
    }

    /// Convert path components into a PathBuf, for use with local FS.
    pub fn to_pathbuf(&self) -> PathBuf {
        let mut buf = PathBuf::new();
        for bit in self.iter_components() {
            buf.push(&*bit)
        }
        buf
    }

    /// Iterate path components as strings. Will decode using the detected encoding, replacing
    /// unknown characters with a placeholder.
    pub fn iter_components(&self) -> impl Iterator<Item = Cow<'a, str>> + use<'a, BufType> {
        let encoding = self.encoding;
        self.iter_components_bytes()
            .map(move |part| encoding.decode(part).0)
    }

    /// Iterate path components as bytes.
    pub fn iter_components_bytes(&self) -> impl Iterator<Item = &'a [u8]> + use<'a, BufType> {
        let it = match self.data {
            FileIteratorNameData::Single(None) => {
                return Either::Left(once(&b"torrent-content"[..]));
            }
            FileIteratorNameData::Single(Some(name)) => Either::Left(once((*name).as_ref())),
            FileIteratorNameData::Tree(t) => Either::Right(t.iter().map(|bb| bb.as_ref())),
        };
        Either::Right(it)
    }
}

#[derive(Serialize, Deserialize, Default, Debug, Clone, Copy)]
pub struct FileDetailsAttrs {
    pub symlink: bool,
    pub hidden: bool,
    pub padding: bool,
    pub executable: bool,
}

pub struct FileDetails<'a, BufType> {
    pub filename: FileIteratorName<'a, BufType>,
    pub len: u64,

    // bep-47
    attr: Option<&'a BufType>,
    pub sha1: Option<&'a BufType>,
    pub symlink_path: Option<&'a [BufType]>,
}

impl<BufType> FileDetails<'_, BufType>
where
    BufType: AsRef<[u8]>,
{
    pub fn attrs(&self) -> FileDetailsAttrs {
        let attrs = match self.attr {
            Some(attrs) => attrs,
            None => return FileDetailsAttrs::default(),
        };
        let mut result = FileDetailsAttrs::default();
        for byte in attrs.as_ref().iter().copied() {
            match byte {
                b'l' => result.symlink = true,
                b'h' => result.hidden = true,
                b'p' => result.padding = true,
                b'x' => result.executable = true,
                other => debug!(attr = other, "unknown file attribute"),
            }
        }
        result
    }
}

pub struct FileDetailsExt<'a, BufType> {
    pub details: FileDetails<'a, BufType>,
    // absolute offset in torrent if it was a flat blob of bytes
    pub offset: u64,

    // the pieces that contain this file
    pub pieces: std::ops::Range<u32>,
}

impl<BufType> FileDetailsExt<'_, BufType> {
    pub fn pieces_usize(&self) -> std::ops::Range<usize> {
        self.pieces.start as usize..self.pieces.end as usize
    }
}

#[derive(Clone, Debug)]
pub struct ValidatedTorrentMetaV1Info<BufType> {
    encoding: &'static Encoding,
    lengths: Lengths,
    info: TorrentMetaV1Info<BufType>,
}

impl<BufType: AsRef<[u8]>> ValidatedTorrentMetaV1Info<BufType> {
    pub fn name(&self) -> Option<Cow<'_, str>> {
        self.info
            .name
            .as_ref()
            .map(|n| self.encoding.decode(n.as_ref()).0)
            .filter(|n| !n.is_empty())
    }

    pub fn info(&self) -> &TorrentMetaV1Info<BufType> {
        &self.info
    }

    pub fn lengths(&self) -> &Lengths {
        &self.lengths
    }

    pub fn name_or_else<'a, DefaultT: Into<Cow<'a, str>>>(
        &'a self,
        default: impl Fn() -> DefaultT,
    ) -> Cow<'a, str> {
        self.name().unwrap_or_else(|| default().into())
    }

    /// Guaranteed to produce at least one file.
    pub fn iter_file_details(&self) -> impl Iterator<Item = FileDetails<'_, BufType>> {
        // .unwrap is ok here() as we checked errors at creation time.
        self.info.iter_file_details_raw(self.encoding).unwrap()
    }

    pub fn iter_file_lengths(&self) -> impl Iterator<Item = u64> + '_ {
        self.iter_file_details().map(|d| d.len)
    }

    // Iterate file details with additional computations for offsets.
    pub fn iter_file_details_ext<'a>(
        &'a self,
    ) -> impl Iterator<Item = FileDetailsExt<'a, BufType>> + 'a {
        self.iter_file_details()
            .scan(0u64, move |acc_offset, details| {
                let offset = *acc_offset;
                *acc_offset += details.len;
                Some(FileDetailsExt {
                    pieces: self.lengths.iter_pieces_within_offset(offset, details.len),
                    details,
                    offset,
                })
            })
    }
}

impl<BufType: AsRef<[u8]>> TorrentMetaV1Info<BufType> {
    pub fn validate(self) -> crate::Result<ValidatedTorrentMetaV1Info<BufType>> {
        let lengths = Lengths::from_torrent(&self)?;
        let encoding = self.detect_encoding();
        let validated = ValidatedTorrentMetaV1Info {
            encoding,
            lengths,
            info: self,
        };

        // Ensure:
        // - there's at least one file
        // - each filename has at least one path component
        // - there's no path traversal
        // - all filenames are unique
        let mut seen_files = 0;
        for file in validated.info.iter_file_details_raw(encoding)? {
            seen_files += 1;
            let mut seen_a_bit = false;
            for bit in file.filename.iter_components_bytes() {
                seen_a_bit = true;
                if bit == b".." {
                    return Err(Error::BadTorrentPathTraversal);
                }
                use memchr::memchr;
                if memchr(b'/', bit).is_some() || memchr(b'\\', bit).is_some() {
                    return Err(Error::BadTorrentSeparatorInName);
                }
            }
            if !seen_a_bit {
                return Err(Error::BadTorrentFileNoName);
            }
        }
        if seen_files == 0 {
            return Err(Error::BadTorrentNoFiles);
        }

        let mut unique_filenames = HashSet::<PathBuf>::new();
        for fd in validated.iter_file_details() {
            let pb = fd.filename.to_pathbuf();
            if pb.as_os_str().is_empty() {
                return Err(Error::BadTorrentFileNoName);
            }
            unique_filenames.insert(pb);
        }
        if unique_filenames.len() != seen_files {
            return Err(Error::BadTorrentDuplicateFilenames);
        }

        Ok(validated)
    }

    pub fn get_hash(&self, piece: u32) -> Option<&[u8]> {
        let start = piece as usize * 20;
        let end = start + 20;
        let expected_hash = self.pieces.as_ref().get(start..end)?;
        Some(expected_hash)
    }

    pub fn compare_hash(&self, piece: u32, hash: [u8; 20]) -> Option<bool> {
        let start = piece as usize * 20;
        let end = start + 20;
        let expected_hash = self.pieces.as_ref().get(start..end)?;
        Some(expected_hash == hash)
    }

    pub fn detect_encoding(&self) -> &'static Encoding {
        let mut encdetect = chardetng::EncodingDetector::new();
        if let Some(name) = self.name.as_ref() {
            encdetect.feed(name.as_ref(), false);
        }

        for file in self.files.iter().flat_map(|f| f.iter()) {
            for component in file.path.iter() {
                encdetect.feed(component.as_ref(), false);
            }
        }

        encdetect.guess(None, true)
    }

    pub(crate) fn iter_file_details_raw(
        &self,
        encoding: &'static Encoding,
    ) -> crate::Result<impl Iterator<Item = FileDetails<'_, BufType>>> {
        match (self.length, self.files.as_ref()) {
            // Single-file
            (Some(length), None) => Ok(Either::Left(once(FileDetails {
                filename: FileIteratorName {
                    encoding,
                    data: FileIteratorNameData::Single(self.name.as_ref()),
                },
                len: length,
                attr: self.attr.as_ref(),
                sha1: self.sha1.as_ref(),
                symlink_path: self.symlink_path.as_deref(),
            }))),

            // Multi-file
            (None, Some(files)) => {
                if files.is_empty() {
                    return Err(Error::BadTorrentMultiFileEmpty);
                }
                Ok(Either::Right(files.iter().map(move |f| FileDetails {
                    filename: FileIteratorName {
                        encoding,
                        data: FileIteratorNameData::Tree(&f.path),
                    },
                    len: f.length,
                    attr: f.attr.as_ref(),
                    sha1: f.sha1.as_ref(),
                    symlink_path: f.symlink_path.as_deref(),
                })))
            }
            _ => Err(Error::BadTorrentBothSingleAndMultiFile),
        }
    }
}

const fn none<T>() -> Option<T> {
    None
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct TorrentMetaV1File<BufType> {
    pub length: u64,
    pub path: Vec<BufType>,

    #[serde(default = "none", skip_serializing_if = "Option::is_none")]
    pub attr: Option<BufType>,
    #[serde(default = "none", skip_serializing_if = "Option::is_none")]
    pub sha1: Option<BufType>,
    #[serde(
        default = "none",
        rename = "symlink path",
        skip_serializing_if = "Option::is_none"
    )]
    pub symlink_path: Option<Vec<BufType>>,
}

impl<BufType> CloneToOwned for TorrentMetaV1File<BufType>
where
    BufType: CloneToOwned,
{
    type Target = TorrentMetaV1File<<BufType as CloneToOwned>::Target>;

    fn clone_to_owned(&self, within_buffer: Option<&Bytes>) -> Self::Target {
        TorrentMetaV1File {
            length: self.length,
            path: self.path.clone_to_owned(within_buffer),
            attr: self.attr.clone_to_owned(within_buffer),
            sha1: self.sha1.clone_to_owned(within_buffer),
            symlink_path: self.symlink_path.clone_to_owned(within_buffer),
        }
    }
}

impl<BufType> CloneToOwned for TorrentMetaV1Info<BufType>
where
    BufType: CloneToOwned,
{
    type Target = TorrentMetaV1Info<<BufType as CloneToOwned>::Target>;

    fn clone_to_owned(&self, within_buffer: Option<&Bytes>) -> Self::Target {
        TorrentMetaV1Info {
            name: self.name.clone_to_owned(within_buffer),
            pieces: self.pieces.clone_to_owned(within_buffer),
            piece_length: self.piece_length,
            length: self.length,
            md5sum: self.md5sum.clone_to_owned(within_buffer),
            files: self.files.clone_to_owned(within_buffer),
            attr: self.attr.clone_to_owned(within_buffer),
            sha1: self.sha1.clone_to_owned(within_buffer),
            symlink_path: self.symlink_path.clone_to_owned(within_buffer),
            private: self.private,
        }
    }
}

impl<BufType> CloneToOwned for TorrentMetaV1<BufType>
where
    BufType: CloneToOwned,
{
    type Target = TorrentMetaV1<<BufType as CloneToOwned>::Target>;

    fn clone_to_owned(&self, within_buffer: Option<&Bytes>) -> Self::Target {
        TorrentMetaV1 {
            announce: self.announce.clone_to_owned(within_buffer),
            announce_list: self.announce_list.clone_to_owned(within_buffer),
            nodes: self
                .nodes
                .iter()
                .map(|(host, port)| (host.clone_to_owned(within_buffer), *port))
                .collect(),
            info: self.info.clone_to_owned(within_buffer),
            comment: self.comment.clone_to_owned(within_buffer),
            created_by: self.created_by.clone_to_owned(within_buffer),
            encoding: self.encoding.clone_to_owned(within_buffer),
            publisher: self.publisher.clone_to_owned(within_buffer),
            publisher_url: self.publisher_url.clone_to_owned(within_buffer),
            creation_date: self.creation_date,
            info_hash: self.info_hash,
        }
    }
}

#[cfg(test)]
mod tests {
    use bencode::{BencodeValue, from_bytes};

    use super::*;

    const TORRENT_BYTES: &[u8] =
        include_bytes!("../../librqbit/resources/ubuntu-21.04-desktop-amd64.iso.torrent");

    const NODES_INFO_BYTES: &[u8] =
        b"d6:lengthi0e4:name8:seed.bin12:piece lengthi16384e6:pieces0:e";

    #[allow(clippy::needless_return)]
    fn nodes_metainfo(info: &[u8], nodes: Option<&[u8]>) -> Vec<u8> {
        let mut bytes = b"d4:info".to_vec();
        bytes.extend_from_slice(info);
        if let Some(nodes) = nodes {
            bytes.extend_from_slice(b"5:nodes");
            bytes.extend_from_slice(nodes);
        }
        bytes.push(b'e');
        return bytes;
    }

    #[allow(clippy::needless_return)]
    fn nodes_encoding(nodes: &[(&[u8], u16)]) -> Vec<u8> {
        let mut encoded = b"l".to_vec();
        for (host, port) in nodes {
            encoded.push(b'l');
            encoded.extend_from_slice(format!("{}:", host.len()).as_bytes());
            encoded.extend_from_slice(host);
            encoded.extend_from_slice(format!("i{port}ee").as_bytes());
        }
        encoded.push(b'e');
        return encoded;
    }

    #[test]
    fn nodes_default_empty_and_empty_list_omitted() {
        for nodes in [None, Some(&b"le"[..])] {
            let bytes = nodes_metainfo(NODES_INFO_BYTES, nodes);
            let parsed: TorrentMetaV1Borrowed = from_bytes(&bytes).unwrap();
            assert!(parsed.nodes.is_empty());
            assert_eq!(parsed.info.raw_bytes.as_ref(), NODES_INFO_BYTES);
            let mut serialized = Vec::new();
            bencode::bencode_serialize_to_writer(&parsed, &mut serialized).unwrap();
            let BencodeValue::Dict(fields) =
                bencode::dyn_from_bytes::<ByteBuf>(&serialized).unwrap()
            else {
                panic!("expected metainfo dictionary");
            };
            assert!(!fields.contains_key(&ByteBuf(b"nodes")));
            let reparsed: TorrentMetaV1Borrowed = from_bytes(&serialized).unwrap();
            assert!(reparsed.nodes.is_empty());
            assert_eq!(reparsed.info.raw_bytes.as_ref(), NODES_INFO_BYTES);
        }
    }

    #[test]
    fn nodes_valid_ipv4_ipv6_hostname_and_idna_preserve_original_bytes() {
        let nodes: &[(&[u8], u16)] = &[
            (b"127.0.0.1", 1),
            (b"2001:db8::1", 65535),
            (b"::1", 6881),
            (b"router.example", 6882),
            (b"router.example.", 6883),
            (b"localhost", 6884),
            ("b\u{fc}cher.example".as_bytes(), 6885),
        ];
        let encoded = nodes_encoding(nodes);
        let bytes = nodes_metainfo(NODES_INFO_BYTES, Some(&encoded));
        let borrowed: TorrentMetaV1Borrowed = from_bytes(&bytes).unwrap();
        let owned: TorrentMetaV1Owned = from_bytes(&bytes).unwrap();
        assert_eq!(borrowed.nodes.len(), nodes.len());
        for ((borrowed_host, borrowed_port), (expected_host, expected_port)) in
            borrowed.nodes.iter().zip(nodes)
        {
            assert_eq!(borrowed_host.as_ref(), *expected_host);
            assert_eq!(*borrowed_port, *expected_port);
        }
        for ((owned_host, owned_port), (expected_host, expected_port)) in
            owned.nodes.iter().zip(nodes)
        {
            assert_eq!(owned_host.as_ref(), *expected_host);
            assert_eq!(*owned_port, *expected_port);
        }
    }

    #[test]
    fn nodes_reject_malformed_hosts_instead_of_ignoring() {
        let mut invalid: Vec<Vec<u8>> = [
            "",
            " ",
            "router example",
            "router\texample",
            "router\nexample",
            "router\0example",
            "router\u{a0}example",
            "user@router.example",
            "router.example/path",
            "router.example\\path",
            "http://router.example",
            "router.example:6881",
            "router.example#fragment",
            "router.example?query",
            "%72outer.example",
            "[::1]",
            ".",
            "example..com",
            "-router.example",
            "router-.example",
            "router_example",
            "127.0.0.999",
            "127.1",
        ]
        .into_iter()
        .map(|host| host.as_bytes().to_vec())
        .collect();
        invalid.push(vec![0xff]);
        invalid.push(format!("{}.example", "a".repeat(64)).into_bytes());
        invalid.push(
            format!(
                "{}.{}.{}.{}",
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(62)
            )
            .into_bytes(),
        );
        for host in invalid {
            let encoded = nodes_encoding(&[(&host, 6881)]);
            let bytes = nodes_metainfo(NODES_INFO_BYTES, Some(&encoded));
            assert!(
                from_bytes::<TorrentMetaV1Borrowed>(&bytes).is_err(),
                "accepted malformed host {host:?}"
            );
            assert!(
                from_bytes::<TorrentMetaV1Owned>(&bytes).is_err(),
                "accepted malformed owned host {host:?}"
            );
        }
    }

    #[test]
    fn nodes_reject_zero_negative_overflow_and_noninteger_ports() {
        for port in [
            &b"i0e"[..],
            &b"i-1e"[..],
            &b"i65536e"[..],
            &b"i18446744073709551616e"[..],
            &b"1:1"[..],
            &b"le"[..],
        ] {
            let mut encoded = b"ll9:127.0.0.1".to_vec();
            encoded.extend_from_slice(port);
            encoded.extend_from_slice(b"ee");
            let bytes = nodes_metainfo(NODES_INFO_BYTES, Some(&encoded));
            assert!(
                from_bytes::<TorrentMetaV1Borrowed>(&bytes).is_err(),
                "accepted malformed port {port:?}"
            );
            assert!(
                from_bytes::<TorrentMetaV1Owned>(&bytes).is_err(),
                "accepted malformed owned port {port:?}"
            );
        }
    }

    #[test]
    fn nodes_require_exact_host_port_pairs_inside_a_list() {
        for encoded in [
            &b"0:"[..],
            &b"i1e"[..],
            &b"de"[..],
            &b"llee"[..],
            &b"ll9:127.0.0.1ee"[..],
            &b"lli1ei6881eee"[..],
            &b"ll9:127.0.0.1i6881ei2eee"[..],
            &b"l9:127.0.0.1i6881ee"[..],
        ] {
            let bytes = nodes_metainfo(NODES_INFO_BYTES, Some(encoded));
            assert!(
                from_bytes::<TorrentMetaV1Borrowed>(&bytes).is_err(),
                "accepted malformed nodes {encoded:?}"
            );
            assert!(
                from_bytes::<TorrentMetaV1Owned>(&bytes).is_err(),
                "accepted malformed owned nodes {encoded:?}"
            );
        }
    }

    #[test]
    fn nodes_bound_accepts_64_and_rejects_65_without_truncation() {
        for count in [64, 65] {
            let nodes = vec![(&b"127.0.0.1"[..], 6881); count];
            let encoded = nodes_encoding(&nodes);
            let bytes = nodes_metainfo(NODES_INFO_BYTES, Some(&encoded));
            let parsed = from_bytes::<TorrentMetaV1Borrowed>(&bytes);
            let owned = from_bytes::<TorrentMetaV1Owned>(&bytes);
            if count == 64 {
                assert_eq!(parsed.unwrap().nodes.len(), 64);
                assert_eq!(owned.unwrap().nodes.len(), 64);
            } else {
                assert!(parsed.is_err());
                assert!(owned.is_err());
            }
        }
    }

    #[test]
    fn nodes_clone_to_owned_preserves_nodes_and_raw_info() {
        let encoded = nodes_encoding(&[(&b"router.example"[..], 6881), (&b"::1"[..], 65535)]);
        let bytes = Bytes::from(nodes_metainfo(NODES_INFO_BYTES, Some(&encoded)));
        let borrowed: TorrentMetaV1Borrowed = from_bytes(&bytes).unwrap();
        let owned: TorrentMetaV1Owned = borrowed.clone_to_owned(Some(&bytes));
        assert_eq!(owned.nodes[0].0.as_ref(), b"router.example");
        assert_eq!(owned.nodes[0].1, 6881);
        assert_eq!(owned.nodes[1].0.as_ref(), b"::1");
        assert_eq!(owned.nodes[1].1, 65535);
        assert_eq!(
            owned.info.raw_bytes.as_ref(),
            borrowed.info.raw_bytes.as_ref()
        );
    }

    #[test]
    #[cfg(any(feature = "sha1-ring", feature = "sha1-crypto-hash"))]
    fn nodes_parse_and_roundtrip_do_not_change_info_hash_or_raw_info() {
        let nodes = nodes_encoding(&[(&b"127.0.0.1"[..], 6881), (&b"::1"[..], 6882)]);
        for private in [false, true] {
            let mut info = NODES_INFO_BYTES.to_vec();
            if private {
                info.pop();
                info.extend_from_slice(b"7:privatei1ee");
            }
            let baseline_bytes = nodes_metainfo(&info, None);
            let bytes = nodes_metainfo(&info, Some(&nodes));
            let baseline = torrent_from_bytes(&baseline_bytes).unwrap();
            let parsed = torrent_from_bytes(&bytes).unwrap();
            assert_eq!(parsed.nodes.len(), 2);
            assert_eq!(parsed.info_hash, baseline.info_hash);
            assert_eq!(parsed.info.raw_bytes.as_ref(), &info);
            assert_eq!(parsed.info.data.private, private);
            let owned: TorrentMetaV1Owned = parsed.clone_to_owned(None);
            assert_eq!(owned.info_hash, baseline.info_hash);
            let mut roundtrip = Vec::new();
            bencode::bencode_serialize_to_writer(&owned, &mut roundtrip).unwrap();
            let reparsed = torrent_from_bytes(&roundtrip).unwrap();
            assert_eq!(reparsed.info_hash, baseline.info_hash);
            assert_eq!(reparsed.info.raw_bytes.as_ref(), &info);
            assert_eq!(reparsed.info.data.private, private);
            assert_eq!(reparsed.nodes, parsed.nodes);
        }
    }

    #[test]
    #[cfg(any(feature = "sha1-ring", feature = "sha1-crypto-hash"))]
    fn nodes_parse_preserves_unrecognized_raw_info_fields() {
        let mut info = NODES_INFO_BYTES.to_vec();
        info.pop();
        info.extend_from_slice(b"7:unknown6:opaquee");
        let nodes = nodes_encoding(&[(&b"router.example"[..], 6881)]);
        let baseline_bytes = nodes_metainfo(&info, None);
        let bytes = nodes_metainfo(&info, Some(&nodes));
        let baseline = torrent_from_bytes(&baseline_bytes).unwrap();
        let parsed = torrent_from_bytes(&bytes).unwrap();
        assert_eq!(parsed.info_hash, baseline.info_hash);
        assert_eq!(parsed.info.raw_bytes.as_ref(), &info);
    }

    #[test]
    fn test_deserialize_torrent_borrowed() {
        let torrent: TorrentMetaV1Borrowed = from_bytes(TORRENT_BYTES).unwrap();
        dbg!(torrent);
    }

    #[test]
    #[cfg(any(feature = "sha1-ring", feature = "sha1-crypto-hash"))]
    fn test_deserialize_torrent_with_info_hash() {
        let torrent: TorrentMetaV1Borrowed = torrent_from_bytes(TORRENT_BYTES).unwrap();
        assert_eq!(
            torrent.info_hash.as_string(),
            "64a980abe6e448226bb930ba061592e44c3781a1"
        );
    }

    #[test]
    fn test_serialize_then_deserialize_bencode() {
        let torrent = from_bytes::<TorrentMetaV1<ByteBuf>>(TORRENT_BYTES)
            .unwrap()
            .info
            .data;
        let mut writer = Vec::new();
        bencode::bencode_serialize_to_writer(&torrent, &mut writer).unwrap();
        let deserialized = from_bytes::<TorrentMetaV1Info<ByteBuf>>(&writer).unwrap();

        assert_eq!(torrent, deserialized);
    }

    #[test]
    fn test_private_serialize_deserialize() {
        for private in [false, true] {
            let info: TorrentMetaV1Info<ByteBufOwned> = TorrentMetaV1Info {
                private,
                ..Default::default()
            };
            let mut buf = Vec::new();
            bencode::bencode_serialize_to_writer(&info, &mut buf).unwrap();

            let deserialized = from_bytes::<TorrentMetaV1Info<ByteBuf>>(&buf).unwrap();
            assert_eq!(info.private, deserialized.private);

            let deserialized_dyn = ::bencode::dyn_from_bytes::<ByteBuf>(&buf).unwrap();
            let hm = match deserialized_dyn {
                bencode::BencodeValue::Dict(hm) => hm,
                _ => panic!("expected dict"),
            };
            match (private, hm.get(&ByteBuf(b"private"))) {
                (true, Some(BencodeValue::Integer(1))) => {}
                (false, None) => {}
                (_, v) => {
                    panic!("unexpected value for \"private\": {v:?}")
                }
            }
        }
    }

    #[test]
    #[cfg(any(feature = "sha1-ring", feature = "sha1-crypto-hash"))]
    fn test_private_real_torrent() {
        let buf = include_bytes!("resources/test/private.torrent");
        let torrent: TorrentMetaV1Borrowed = from_bytes(buf).unwrap();
        assert!(torrent.info.data.private);
    }
}
