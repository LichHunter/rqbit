use bencode::WithRawBytes;
use buffers::{ByteBuf, ByteBufOwned};
use bytes::Bytes;
use clone_to_owned::CloneToOwned;
use encoding_rs::Encoding;
use itertools::Either;
use serde_derive::{Deserialize, Serialize};
use std::{borrow::Cow, collections::HashSet, iter::once, path::PathBuf};
use tracing::debug;

use crate::{
    Error,
    hash_id::Id20,
    lengths::Lengths,
    path_safety::{PathProblem, component_problem, name_key, portable_component},
};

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

/// Whether `buf` is a BEP 52 torrent without the v1 fields: its info dict declares
/// `meta version` 2 and has no `pieces`. Such a torrent can't be parsed as a
/// [`TorrentMetaV1`], this tells a v2-only torrent apart from a corrupt one.
#[allow(clippy::needless_return)]
pub fn is_v2_only_torrent(buf: &[u8]) -> bool {
    return match probe_info(buf) {
        Some((meta_version, has_pieces)) => {
            meta_version == Some(crate::info_hash::META_VERSION_V2) && !has_pieces
        }
        None => false,
    };
}

/// The info dict's `meta version`, if `buf` is a metainfo file that declares one.
///
/// BEP 52: implementations must check this field first and say that a torrent is of a
/// newer version than they can handle, before other validations produce more general
/// errors. This probe only needs `info` to be a dictionary.
#[allow(clippy::needless_return)]
pub fn info_meta_version(buf: &[u8]) -> Option<u32> {
    return probe_info(buf).and_then(|(meta_version, _)| meta_version);
}

/// What the identity of an info dict depends on.
#[derive(Deserialize)]
struct ProbeInfo<'a> {
    #[serde(default = "none", rename = "meta version")]
    meta_version: Option<u32>,
    #[serde(default = "none", borrow)]
    pieces: Option<ByteBuf<'a>>,
}

/// `(meta version, has pieces)` of the info dict in `buf`, or `None` if it can't be read.
#[allow(clippy::needless_return)]
fn probe_info(buf: &[u8]) -> Option<(Option<u32>, bool)> {
    #[derive(Deserialize)]
    struct Probe<'a> {
        #[serde(borrow)]
        info: ProbeInfo<'a>,
    }
    let probe = bencode::from_bytes::<Probe<'_>>(buf).ok()?;
    return Some((probe.info.meta_version, probe.info.pieces.is_some()));
}

/// `(meta version, has pieces)` of the bare bencoded info dict `info_bytes` (magnet metadata),
/// or `None` if it can't be read. `meta version` is the declared one, not a validated one.
#[allow(clippy::needless_return)]
pub fn probe_info_dict(info_bytes: &[u8]) -> Option<(Option<u32>, bool)> {
    let probe = bencode::from_bytes::<ProbeInfo<'_>>(info_bytes).ok()?;
    return Some((probe.meta_version, probe.pieces.is_some()));
}

#[allow(clippy::needless_return)]
fn validate_path_component(bit: &[u8]) -> crate::Result<()> {
    if bit == b".." {
        return Err(Error::BadTorrentPathTraversal);
    }
    // `.` and an empty component name no file: they would resolve to the directory they are in
    // (or to the next component), which is not what the torrent's other peers would see.
    if bit == b"." {
        return Err(Error::BadTorrentDotComponent);
    }
    if bit.is_empty() {
        return Err(Error::BadTorrentEmptyFilename);
    }
    use memchr::memchr;
    if memchr(b'/', bit).is_some() || memchr(b'\\', bit).is_some() {
        return Err(Error::BadTorrentSeparatorInName);
    }
    if memchr(0, bit).is_some() {
        return Err(Error::BadTorrentNulInName);
    }
    return Ok(());
}

/// The error for a structural problem of a component. Platform problems are not errors, they
/// are rewritten (see [`portable_component`]).
#[allow(clippy::needless_return)]
fn structural_error(problem: PathProblem) -> Option<Error> {
    return match problem {
        PathProblem::Empty => Some(Error::BadTorrentEmptyFilename),
        PathProblem::CurrentDir => Some(Error::BadTorrentDotComponent),
        PathProblem::ParentDir => Some(Error::BadTorrentPathTraversal),
        PathProblem::Separator => Some(Error::BadTorrentSeparatorInName),
        PathProblem::Nul => Some(Error::BadTorrentNulInName),
        PathProblem::DrivePrefix
        | PathProblem::ForbiddenChar
        | PathProblem::ReservedDeviceName
        | PathProblem::TrailingDotOrSpace => None,
    };
}

/// Refuse a decoded component that names another place than the raw bytes seemed to
/// (see [`decode_component`]). The structural rules are the same for every platform.
#[allow(clippy::needless_return)]
fn check_decoded_component(component: &str) -> crate::Result<()> {
    return match component_problem(component, false).and_then(structural_error) {
        Some(error) => Err(error),
        None => Ok(()),
    };
}

/// A name, decoded the way every consumer sees it.
///
/// A byte order mark is NOT looked at: `Encoding::decode` would switch to UTF-16 (or UTF-8)
/// when the bytes start with one, whatever encoding was detected for the torrent. That lets
/// bytes that pass the checks for the raw name (`FF FE 2E 00 2E 00` has no `/`, `\` or `..`)
/// decode to `..`. Invalid bytes become U+FFFD.
fn decode_component<'a>(encoding: &'static Encoding, bytes: &'a [u8]) -> Cow<'a, str> {
    return encoding.decode_without_bom_handling(bytes).0;
}

/// A decoded component, made portable for the platform (see [`portable_component`]).
fn portable<'a>(component: Cow<'a, str>, windows: bool) -> Cow<'a, str> {
    return match portable_component(&component, windows) {
        Cow::Borrowed(_) => component,
        Cow::Owned(rewritten) => Cow::Owned(rewritten),
    };
}

/// Whether a BEP 47 `attr` string contains the given flag.
#[allow(clippy::needless_return)]
fn attr_has<BufType: AsRef<[u8]>>(attr: Option<&BufType>, flag: u8) -> bool {
    return attr.is_some_and(|attr| attr.as_ref().contains(&flag));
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

/// How many web seeds (BEP 19 `url-list` entries) of a `.torrent` are kept. More are dropped,
/// not an error: the file is still a good torrent.
pub const MAX_WEB_SEEDS: usize = 32;

/// BEP 19 `url-list`: a single URL, or a list of them. Lenient: an entry that is not a byte
/// string is skipped, a value that is neither a string nor a list is an empty list, and only
/// the first [`MAX_WEB_SEEDS`] entries are kept. Whether an entry is a usable URL is for the
/// caller to decide.
#[allow(clippy::needless_return)]
fn deserialize_url_list<'de, Deserializer, BufType>(
    deserializer: Deserializer,
) -> Result<Vec<BufType>, Deserializer::Error>
where
    Deserializer: serde::Deserializer<'de>,
    BufType: serde::Deserialize<'de> + AsRef<[u8]>,
{
    use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor, value::BorrowedBytesDeserializer};
    use std::marker::PhantomData;

    /// An element of the list: its bytes if it is a byte string.
    struct Entry<BufType>(Option<BufType>);
    struct EntryVisitor<BufType>(PhantomData<BufType>);
    struct ListVisitor<BufType>(PhantomData<BufType>);

    impl<'de, BufType> Visitor<'de> for EntryVisitor<BufType>
    where
        BufType: serde::Deserialize<'de> + AsRef<[u8]>,
    {
        type Value = Entry<BufType>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            return formatter.write_str("any bencode value");
        }

        fn visit_borrowed_bytes<E: serde::de::Error>(
            self,
            value: &'de [u8],
        ) -> Result<Self::Value, E> {
            return Ok(Entry(Some(BufType::deserialize(
                BorrowedBytesDeserializer::<E>::new(value),
            )?)));
        }

        fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
            return Ok(Entry(None));
        }

        fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
            return Ok(Entry(None));
        }

        fn visit_seq<Sequence: SeqAccess<'de>>(
            self,
            mut sequence: Sequence,
        ) -> Result<Self::Value, Sequence::Error> {
            while sequence.next_element::<IgnoredAny>()?.is_some() {}
            return Ok(Entry(None));
        }

        fn visit_map<Map: MapAccess<'de>>(self, mut map: Map) -> Result<Self::Value, Map::Error> {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            return Ok(Entry(None));
        }
    }

    impl<'de, BufType> serde::Deserialize<'de> for Entry<BufType>
    where
        BufType: serde::Deserialize<'de> + AsRef<[u8]>,
    {
        fn deserialize<Deserializer>(
            deserializer: Deserializer,
        ) -> Result<Self, Deserializer::Error>
        where
            Deserializer: serde::Deserializer<'de>,
        {
            return deserializer.deserialize_any(EntryVisitor(PhantomData));
        }
    }

    impl<'de, BufType> Visitor<'de> for ListVisitor<BufType>
    where
        BufType: serde::Deserialize<'de> + AsRef<[u8]>,
    {
        type Value = Vec<BufType>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            return formatter.write_str("a URL or a list of URLs");
        }

        fn visit_borrowed_bytes<E: serde::de::Error>(
            self,
            value: &'de [u8],
        ) -> Result<Self::Value, E> {
            return Ok(vec![BufType::deserialize(
                BorrowedBytesDeserializer::<E>::new(value),
            )?]);
        }

        fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
            return Ok(Vec::new());
        }

        fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
            return Ok(Vec::new());
        }

        fn visit_map<Map: MapAccess<'de>>(self, mut map: Map) -> Result<Self::Value, Map::Error> {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            return Ok(Vec::new());
        }

        fn visit_seq<Sequence: SeqAccess<'de>>(
            self,
            mut sequence: Sequence,
        ) -> Result<Self::Value, Sequence::Error> {
            let mut urls = Vec::new();
            while let Some(Entry(entry)) = sequence.next_element::<Entry<BufType>>()? {
                if let Some(url) = entry
                    && urls.len() < MAX_WEB_SEEDS
                {
                    urls.push(url);
                }
            }
            return Ok(urls);
        }
    }

    return deserializer.deserialize_any(ListVisitor(PhantomData));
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
    /// BEP 19 web seeds. A single URL is read as a list of one, and written as a list.
    #[serde(
        rename = "url-list",
        default = "Vec::new",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_url_list"
    )]
    pub url_list: Vec<BufType>,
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

/// The top-level fields of a `.torrent` file that don't depend on the info dict: where to
/// announce, and DHT bootstrap nodes. Parses a v2-only file, which [`TorrentMetaV1`] can't.
#[derive(Deserialize, Debug, Clone)]
#[serde(bound(deserialize = "BufType: serde::Deserialize<'de> + AsRef<[u8]>"))]
pub struct TorrentTopLevel<BufType> {
    #[serde(default = "none")]
    pub announce: Option<BufType>,
    #[serde(rename = "announce-list", default = "Vec::new")]
    pub announce_list: Vec<Vec<BufType>>,
    #[serde(default, deserialize_with = "deserialize_bootstrap_nodes")]
    pub nodes: Vec<(BufType, u16)>,
    /// BEP 19 web seeds.
    #[serde(
        rename = "url-list",
        default = "Vec::new",
        deserialize_with = "deserialize_url_list"
    )]
    pub url_list: Vec<BufType>,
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
#[serde(bound(deserialize = "BufType: serde::Deserialize<'de> + AsRef<[u8]>"))]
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

    /// BEP 52 `meta version`. Parsed so the identity of a hybrid torrent can be told apart, and
    /// serialized back only when present, so the bytes (and hashes) of v1 info dicts don't change.
    ///
    /// Declared, not validated: `file tree` and `piece layers` are not looked at (yet).
    #[serde(
        default = "none",
        rename = "meta version",
        skip_serializing_if = "Option::is_none"
    )]
    pub meta_version: Option<u32>,
}

#[derive(Clone, Copy)]
pub struct FileIteratorName<'a, BufType> {
    encoding: &'static Encoding,
    /// Whether the names are made for Windows (see [`portable_component`]).
    windows: bool,
    data: FileIteratorNameData<'a, BufType>,
}

#[derive(Clone, Copy)]
pub enum FileIteratorNameData<'a, BufType> {
    Single(Option<&'a BufType>),
    Tree(&'a [BufType]),
    /// BEP 47 padding file with the `path` omitted: synthetic name `.pad/<length>`.
    /// For internal use only, never serialised and never used for the info hash.
    Padding(u64),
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

    /// Iterate path components as strings, as they are put on the filesystem: decoded using the
    /// detected encoding (unknown characters become a placeholder), and made portable for the
    /// platform (see [`portable_component`]).
    ///
    /// This is what every consumer of a file's name gets: the file list, the storage, the
    /// symlink targets, the display. A torrent whose components have a structural problem
    /// (see [`PathProblem::is_structural`]) is refused by `validate`, so a validated torrent
    /// never has one.
    pub fn iter_components(&self) -> impl Iterator<Item = Cow<'a, str>> + use<'a, BufType> {
        let windows = self.windows;
        self.iter_components_decoded()
            .map(move |component| portable(component, windows))
    }

    /// The components as they are decoded, before they are made portable.
    fn iter_components_decoded(&self) -> impl Iterator<Item = Cow<'a, str>> + use<'a, BufType> {
        let encoding = self.encoding;
        self.iter_components_bytes().map(move |part| match part {
            Cow::Borrowed(part) => decode_component(encoding, part),
            Cow::Owned(part) => Cow::Owned(decode_component(encoding, &part).into_owned()),
        })
    }

    /// True if the name was synthesised because the torrent omitted `path` on a padding file.
    pub fn is_synthetic(&self) -> bool {
        matches!(self.data, FileIteratorNameData::Padding(_))
    }

    /// Iterate path components as bytes.
    pub fn iter_components_bytes(&self) -> impl Iterator<Item = Cow<'a, [u8]>> + use<'a, BufType> {
        let it = match self.data {
            FileIteratorNameData::Single(None) => {
                return Either::Left(once(Cow::Borrowed(&b"torrent-content"[..])));
            }
            FileIteratorNameData::Single(Some(name)) => {
                Either::Left(once(Cow::Borrowed((*name).as_ref())))
            }
            FileIteratorNameData::Tree(t) => {
                Either::Right(Either::Left(t.iter().map(|bb| Cow::Borrowed(bb.as_ref()))))
            }
            FileIteratorNameData::Padding(len) => Either::Right(Either::Right(
                [
                    Cow::Borrowed(&b".pad"[..]),
                    Cow::Owned(len.to_string().into_bytes()),
                ]
                .into_iter(),
            )),
        };
        Either::Right(it)
    }
}

#[derive(Serialize, Deserialize, Default, Debug, Clone, Copy, PartialEq, Eq)]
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

    /// The BEP 47 `sha1` hint, if present and exactly 20 bytes long.
    ///
    /// This is only a hint (for deduplication, BEP 38): piece hashes stay the canonical
    /// integrity reference. A malformed value is ignored (debug log), it never fails the torrent.
    #[allow(clippy::needless_return)]
    pub fn sha1_hint(&self) -> Option<Id20> {
        let raw: &[u8] = self.sha1?.as_ref();
        match Id20::from_bytes(raw) {
            Ok(id) => return Some(id),
            Err(_) => {
                debug!(
                    len = raw.len(),
                    "ignoring BEP 47 sha1 hint of invalid length"
                );
                return None;
            }
        }
    }

    /// The BEP 47 `symlink path` as a relative path, decoded like the file's own name.
    /// `None` unless the file has the `l` attribute and a non-empty `symlink path`.
    #[allow(clippy::needless_return)]
    pub fn symlink_target(&self) -> Option<PathBuf> {
        if !self.attrs().symlink {
            return None;
        }
        let components = self.symlink_path.filter(|c| !c.is_empty())?;
        // Like the file's own name, so a link to `CON` points at the file that `CON` became.
        let mut buf = PathBuf::new();
        for component in components {
            let decoded = decode_component(self.filename.encoding, component.as_ref());
            buf.push(&*portable(decoded, self.filename.windows));
        }
        return Some(buf);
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
    /// Whether the file names are made for Windows (see [`portable_component`]).
    windows: bool,
    lengths: Lengths,
    info: TorrentMetaV1Info<BufType>,
}

impl<BufType: AsRef<[u8]>> ValidatedTorrentMetaV1Info<BufType> {
    pub fn name(&self) -> Option<Cow<'_, str>> {
        self.info
            .name
            .as_ref()
            .map(|n| decode_component(self.encoding, n.as_ref()))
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
        self.info
            .iter_file_details_raw_for(self.encoding, self.windows)
            .unwrap()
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
    /// Validate for the platform this runs on: the names of the files are made for Windows
    /// there (see [`portable_component`]).
    pub fn validate(self) -> crate::Result<ValidatedTorrentMetaV1Info<BufType>> {
        return self.validate_for(cfg!(windows));
    }

    /// Validate, with the names of the files made for Windows or not. What names are refused
    /// does not depend on the platform (see [`PathProblem::is_structural`]), only how the
    /// others are rewritten does.
    #[allow(clippy::needless_return)]
    pub fn validate_for(self, windows: bool) -> crate::Result<ValidatedTorrentMetaV1Info<BufType>> {
        let lengths = Lengths::from_torrent(&self)?;
        let encoding = self.detect_encoding();
        // One 20-byte SHA-1 per piece, exactly. This is what bounds the size of the piece space
        // by the size of the metainfo, and it makes every piece index of `lengths` have a hash.
        let expected_pieces_len = lengths.total_pieces() as u64 * 20;
        if self.pieces.as_ref().len() as u64 != expected_pieces_len {
            return Err(Error::BadTorrentPiecesLength {
                total_pieces: lengths.total_pieces(),
                expected: expected_pieces_len,
                actual: self.pieces.as_ref().len(),
            });
        }
        let validated = ValidatedTorrentMetaV1Info {
            encoding,
            windows,
            lengths,
            info: self,
        };

        // Ensure:
        // - there's at least one file
        // - each filename has at least one path component
        // - there's no path traversal
        // - all filenames are unique
        let mut seen_files = 0;
        for file in validated
            .info
            .iter_file_details_raw_for(encoding, windows)?
        {
            seen_files += 1;
            let bits: Vec<_> = file.filename.iter_components_bytes().collect();
            // No components, or a single empty one: the file has no name.
            if bits.iter().all(|bit| bit.is_empty()) && bits.len() <= 1 {
                return Err(Error::BadTorrentFileNoName);
            }
            for bit in &bits {
                validate_path_component(bit)?;
            }
            // And again once decoded: the decoding of bytes that pass is what is put on disk.
            for component in file.filename.iter_components_decoded() {
                check_decoded_component(&component)?;
            }

            // BEP 47: a symlink must say where it points to, under the same path policy.
            if file.attrs().symlink {
                let target = file
                    .symlink_path
                    .filter(|target| !target.is_empty())
                    .ok_or(Error::BadTorrentSymlinkNoTarget)?;
                for bit in target {
                    validate_path_component(bit.as_ref())?;
                    check_decoded_component(&decode_component(encoding, bit.as_ref()))?;
                }
            }
        }
        if seen_files == 0 {
            return Err(Error::BadTorrentNoFiles);
        }

        // Padding files are named `.pad/<length>` (BEP 47), which legitimately repeats, whether
        // the name is synthetic (the `path` was omitted) or explicit. They are never written to
        // disk, so they don't take part in the uniqueness check.
        // Names are compared as the platform does, after they are made portable: two names that
        // end up the same file are duplicates.
        let mut unique_filenames = HashSet::<PathBuf>::new();
        let mut checked_files = 0;
        for fd in validated.iter_file_details() {
            if fd.filename.is_synthetic() || fd.attrs().padding {
                continue;
            }
            checked_files += 1;
            let pb = fd.filename.to_pathbuf();
            if pb.as_os_str().is_empty() {
                return Err(Error::BadTorrentFileNoName);
            }
            unique_filenames.insert(
                fd.filename
                    .iter_components()
                    .map(|component| name_key(&component, windows).into_owned())
                    .collect(),
            );
        }
        if unique_filenames.len() != checked_files {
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
            for component in file.path.iter().flatten() {
                encdetect.feed(component.as_ref(), false);
            }
        }

        encdetect.guess(None, true)
    }

    pub(crate) fn iter_file_details_raw(
        &self,
        encoding: &'static Encoding,
    ) -> crate::Result<impl Iterator<Item = FileDetails<'_, BufType>>> {
        return self.iter_file_details_raw_for(encoding, cfg!(windows));
    }

    pub(crate) fn iter_file_details_raw_for(
        &self,
        encoding: &'static Encoding,
        windows: bool,
    ) -> crate::Result<impl Iterator<Item = FileDetails<'_, BufType>>> {
        match (self.length, self.files.as_ref()) {
            // Single-file
            (Some(length), None) => Ok(Either::Left(once(FileDetails {
                filename: FileIteratorName {
                    encoding,
                    windows,
                    data: FileIteratorNameData::Single(self.name.as_ref()),
                },
                len: length,
                attr: self.attr.as_ref(),
                sha1: self.sha1.as_ref(),
                symlink_path: self.symlink_path.as_deref(),
            }))),

            // Single-file symlink: BEP 47 says `length` is always zero and may be omitted.
            (None, None) if attr_has(self.attr.as_ref(), b'l') => {
                Ok(Either::Left(once(FileDetails {
                    filename: FileIteratorName {
                        encoding,
                        windows,
                        data: FileIteratorNameData::Single(self.name.as_ref()),
                    },
                    len: 0,
                    attr: self.attr.as_ref(),
                    sha1: self.sha1.as_ref(),
                    symlink_path: self.symlink_path.as_deref(),
                })))
            }

            // Multi-file
            (None, Some(files)) => {
                if files.is_empty() {
                    return Err(Error::BadTorrentMultiFileEmpty);
                }
                Ok(Either::Right(files.iter().map(move |f| FileDetails {
                    filename: FileIteratorName {
                        encoding,
                        windows,
                        data: match &f.path {
                            Some(path) => FileIteratorNameData::Tree(path),
                            None => FileIteratorNameData::Padding(f.length),
                        },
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

/// A file entry of a multi-file torrent.
///
/// BEP 47 relaxations on parsing: `length` may be omitted on symlinks (`attr` contains `l`,
/// treated as 0) and `path` may be omitted on padding files (`attr` contains `p`, `None` here;
/// a synthetic `.pad/<length>` name is used by [`FileIteratorName`]). Both are still emitted
/// when creating torrents, as BEP 47 recommends.
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(
    try_from = "TorrentMetaV1FileRaw<BufType>",
    bound(deserialize = "BufType: serde::Deserialize<'de> + AsRef<[u8]>")
)]
pub struct TorrentMetaV1File<BufType> {
    pub length: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<Vec<BufType>>,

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

/// Wire representation of [`TorrentMetaV1File`], before the BEP 47 omissions are resolved.
#[derive(Deserialize)]
struct TorrentMetaV1FileRaw<BufType> {
    length: Option<u64>,
    path: Option<Vec<BufType>>,
    #[serde(default = "none")]
    attr: Option<BufType>,
    #[serde(default = "none")]
    sha1: Option<BufType>,
    #[serde(default = "none", rename = "symlink path")]
    symlink_path: Option<Vec<BufType>>,
}

impl<BufType: AsRef<[u8]>> TryFrom<TorrentMetaV1FileRaw<BufType>> for TorrentMetaV1File<BufType> {
    type Error = &'static str;

    #[allow(clippy::needless_return)]
    fn try_from(raw: TorrentMetaV1FileRaw<BufType>) -> Result<Self, Self::Error> {
        let length = match raw.length {
            Some(length) => length,
            None if attr_has(raw.attr.as_ref(), b'l') => 0,
            None => return Err("file is missing `length`"),
        };
        if raw.path.is_none() && !attr_has(raw.attr.as_ref(), b'p') {
            return Err("file is missing `path`");
        }
        return Ok(TorrentMetaV1File {
            length,
            path: raw.path,
            attr: raw.attr,
            sha1: raw.sha1,
            symlink_path: raw.symlink_path,
        });
    }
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
            meta_version: self.meta_version,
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
            url_list: self.url_list.clone_to_owned(within_buffer),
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

    // BEP 47 omissions.

    /// Builds a multi-file info dict (single piece, 20 zero bytes of "hashes") from the given
    /// pre-encoded file entries.
    #[allow(clippy::needless_return)]
    fn bep47_info(files: &[&str]) -> Vec<u8> {
        let mut info = b"d5:filesl".to_vec();
        for file in files {
            info.extend_from_slice(file.as_bytes());
        }
        info.extend_from_slice(b"e4:name1:t12:piece lengthi16384e6:pieces20:");
        info.extend_from_slice(&[0u8; 20]);
        info.push(b'e');
        return info;
    }

    #[allow(clippy::needless_return)]
    fn bep47_torrent(info: &[u8]) -> Vec<u8> {
        let mut torrent = b"d4:info".to_vec();
        torrent.extend_from_slice(info);
        torrent.push(b'e');
        return torrent;
    }

    const NORMAL_FILE: &str = "d6:lengthi10e4:pathl1:aee";

    #[allow(clippy::needless_return)]
    fn bep47_validate(
        files: &[&str],
    ) -> Result<ValidatedTorrentMetaV1Info<ByteBuf<'static>>, String> {
        // Leak: tests only, keeps the borrowed ByteBuf lifetime simple.
        let torrent = Box::leak(bep47_torrent(&bep47_info(files)).into_boxed_slice());
        let parsed = from_bytes::<TorrentMetaV1<ByteBuf>>(torrent).map_err(|e| e.to_string())?;
        return parsed.info.data.validate().map_err(|e| e.to_string());
    }

    #[test]
    fn test_bep47_symlink_without_length() {
        let info = bep47_validate(&[NORMAL_FILE, "d4:attr1:l4:pathl4:linke12:symlink pathl1:aee"])
            .unwrap();
        let lens: Vec<u64> = info.iter_file_lengths().collect();
        assert_eq!(lens, vec![10, 0]);
        let details: Vec<_> = info.iter_file_details().collect();
        assert!(details[1].attrs().symlink);
        assert_eq!(details[1].filename.to_vec(), vec!["link".to_owned()]);
        assert_eq!(info.lengths().total_length(), 10);
    }

    #[test]
    fn test_bep47_non_symlink_without_length_fails() {
        for file in [
            "d4:pathl1:be",
            "d4:attr1:x4:pathl1:be",
            // `p` and `x` don't excuse a missing length.
            "d4:attr1:p4:pathl1:be",
        ] {
            let err = bep47_validate(&[NORMAL_FILE, file]).unwrap_err();
            assert!(err.contains("length"), "{file}: {err}");
        }
    }

    #[test]
    fn test_bep47_padding_without_path() {
        let info = bep47_validate(&[
            NORMAL_FILE,
            "d4:attr1:p6:lengthi5ee",
            // Same length twice: synthetic names must not trip the duplicate check.
            "d4:attr1:p6:lengthi5ee",
        ])
        .unwrap();
        let details: Vec<_> = info.iter_file_details().collect();
        assert_eq!(details.len(), 3);
        for padding in &details[1..] {
            assert!(padding.attrs().padding);
            assert_eq!(
                padding.filename.to_vec(),
                vec![".pad".to_owned(), "5".to_owned()]
            );
        }
        assert_eq!(info.lengths().total_length(), 20);
    }

    #[test]
    fn test_bep47_explicit_padding_names_may_repeat() {
        let pad = "d4:attr1:p6:lengthi5e4:pathl4:.pad1:5ee";
        let info = bep47_validate(&[NORMAL_FILE, pad, pad]).unwrap();
        assert_eq!(info.iter_file_details().count(), 3);
        // Regular files still may not.
        let err = bep47_validate(&[NORMAL_FILE, NORMAL_FILE]).unwrap_err();
        assert!(err.to_lowercase().contains("duplicate"), "{err}");
    }

    #[test]
    fn test_bep47_non_padding_without_path_fails() {
        for file in [
            "d6:lengthi5ee",
            "d4:attr1:x6:lengthi5ee",
            "d4:attr1:l6:lengthi0ee",
        ] {
            let err = bep47_validate(&[NORMAL_FILE, file]).unwrap_err();
            assert!(err.contains("path"), "{file}: {err}");
        }
    }

    #[test]
    fn test_bep47_padding_with_explicit_path_still_works() {
        let info =
            bep47_validate(&[NORMAL_FILE, "d4:attr1:p6:lengthi5e4:pathl4:.pad1:5ee"]).unwrap();
        let details: Vec<_> = info.iter_file_details().collect();
        assert!(!details[1].filename.is_synthetic());
        assert_eq!(
            details[1].filename.to_vec(),
            vec![".pad".to_owned(), "5".to_owned()]
        );
    }

    #[test]
    fn test_bep47_sha1_hint_validated() {
        let good = format!("d6:lengthi10e4:pathl1:be4:sha120:{}e", "a".repeat(20));
        let short = "d6:lengthi10e4:pathl1:ce4:sha15:tooshe";
        let long = format!("d6:lengthi10e4:pathl1:de4:sha121:{}e", "a".repeat(21));
        let info = bep47_validate(&[NORMAL_FILE, &good, short, &long]).unwrap();
        let hints: Vec<_> = info.iter_file_details().map(|d| d.sha1_hint()).collect();
        assert_eq!(hints[0], None);
        assert_eq!(hints[1], Some(Id20::new([b'a'; 20])));
        // Malformed hints are ignored, they never fail the torrent.
        assert_eq!(hints[2], None);
        assert_eq!(hints[3], None);
    }

    #[test]
    fn test_bep47_symlink_target_accessor() {
        let info = bep47_validate(&[
            NORMAL_FILE,
            "d4:attr1:l6:lengthi0e4:pathl1:le12:symlink pathl3:dir1:aee",
            // Not a symlink: target ignored.
            "d6:lengthi1e4:pathl1:zee",
        ])
        .unwrap();
        let details: Vec<_> = info.iter_file_details().collect();
        assert_eq!(details[0].symlink_target(), None);
        assert_eq!(
            details[1].symlink_target(),
            Some(PathBuf::from("dir").join("a"))
        );
        assert_eq!(details[2].symlink_target(), None);
    }

    #[test]
    fn test_bep47_symlink_path_validation() {
        // Valid target.
        bep47_validate(&[
            NORMAL_FILE,
            "d4:attr1:l6:lengthi0e4:pathl1:le12:symlink pathl1:aee",
        ])
        .unwrap();
        // Traversal.
        let err = bep47_validate(&[
            NORMAL_FILE,
            "d4:attr1:l6:lengthi0e4:pathl1:le12:symlink pathl2:..1:aee",
        ])
        .unwrap_err();
        assert_eq!(err, Error::BadTorrentPathTraversal.to_string());
        // Separator inside a component.
        let err = bep47_validate(&[
            NORMAL_FILE,
            "d4:attr1:l6:lengthi0e4:pathl1:le12:symlink pathl3:a/bee",
        ])
        .unwrap_err();
        assert_eq!(err, Error::BadTorrentSeparatorInName.to_string());
        // `.` and empty components name nothing, as in the file's own path.
        let err = bep47_validate(&[
            NORMAL_FILE,
            "d4:attr1:l6:lengthi0e4:pathl1:le12:symlink pathl1:.1:aee",
        ])
        .unwrap_err();
        assert_eq!(err, Error::BadTorrentDotComponent.to_string());
        let err = bep47_validate(&[
            NORMAL_FILE,
            "d4:attr1:l6:lengthi0e4:pathl1:le12:symlink pathl1:a0:ee",
        ])
        .unwrap_err();
        assert_eq!(err, Error::BadTorrentEmptyFilename.to_string());
        // Missing and empty targets.
        for file in [
            "d4:attr1:l6:lengthi0e4:pathl1:lee",
            "d4:attr1:l6:lengthi0e4:pathl1:le12:symlink pathlee",
        ] {
            let err = bep47_validate(&[NORMAL_FILE, file]).unwrap_err();
            assert_eq!(err, Error::BadTorrentSymlinkNoTarget.to_string(), "{file}");
        }
    }

    #[test]
    fn test_bep47_single_file_symlink_without_length() {
        let mut info = b"d4:attr1:l4:name1:l12:piece lengthi16384e6:pieces20:".to_vec();
        info.extend_from_slice(&[0u8; 20]);
        info.extend_from_slice(b"12:symlink pathl1:aee");
        let torrent = bep47_torrent(&info);
        let parsed = from_bytes::<TorrentMetaV1<ByteBuf>>(&torrent).unwrap();
        // A lone zero-length symlink is a useless torrent, but parsing must get as far as
        // length validation instead of tripping on the missing `length`.
        let err = parsed.info.data.validate().unwrap_err();
        assert!(matches!(err, Error::BadTorrentZeroLength), "{err}");
    }

    #[test]
    #[cfg(any(feature = "sha1-ring", feature = "sha1-crypto-hash"))]
    fn test_bep47_info_hash_is_of_raw_bytes() {
        use sha1w::ISha1;

        let info = bep47_info(&[
            NORMAL_FILE,
            "d4:attr1:l4:pathl4:linke12:symlink pathl1:aee",
            "d4:attr1:p6:lengthi5ee",
        ]);
        let torrent = bep47_torrent(&info);
        let parsed = torrent_from_bytes(&torrent).unwrap();

        let mut digest = sha1w::Sha1::new();
        digest.update(&info);
        assert_eq!(parsed.info_hash, Id20::new(digest.finish()));
        assert_eq!(parsed.info.raw_bytes.as_ref(), &info[..]);

        // Re-serialising the parsed info dict adds `length: 0` to the symlink, so it would hash
        // differently; the info hash must (and does) come from the original bytes.
        let mut reserialized = Vec::new();
        bencode::bencode_serialize_to_writer(&parsed.info.data, &mut reserialized).unwrap();
        assert_ne!(reserialized, info);
    }

    #[cfg(any(feature = "sha1-ring", feature = "sha1-crypto-hash"))]
    mod bep52_identity {
        #![allow(clippy::needless_return)]

        use sha1w::{ISha1, ISha256};

        use super::*;
        use crate::{
            hash_id::Id32,
            info_hash::{InfoHashes, TorrentVersion},
        };

        const V1_INFO: &[u8] =
            b"d6:lengthi5e4:name1:a12:piece lengthi16384e6:pieces20:aaaaaaaaaaaaaaaaaaaae";
        // The same dict plus `meta version`, keys sorted: "length" < "meta version" < "name".
        const HYBRID_INFO: &[u8] = b"d6:lengthi5e12:meta versioni2e4:name1:a12:piece lengthi16384e6:pieces20:aaaaaaaaaaaaaaaaaaaae";
        // `file tree` is a dict the v1 parser doesn't know, it must be ignored.
        const HYBRID_INFO_WITH_TREE: &[u8] = b"d9:file treed1:ad0:d6:lengthi5eeee6:lengthi5e12:meta versioni2e4:name1:a12:piece lengthi16384e6:pieces20:aaaaaaaaaaaaaaaaaaaae";
        const V2_ONLY_INFO: &[u8] =
            b"d9:file treed1:ad0:d6:lengthi5eeee12:meta versioni2e4:name1:a12:piece lengthi16384ee";

        fn torrent_with_info(info: &[u8]) -> Vec<u8> {
            let mut torrent = b"d4:info".to_vec();
            torrent.extend_from_slice(info);
            torrent.push(b'e');
            return torrent;
        }

        fn sha1(bytes: &[u8]) -> Id20 {
            let mut digest = sha1w::Sha1::new();
            digest.update(bytes);
            return Id20::new(digest.finish());
        }

        fn sha256(bytes: &[u8]) -> Id32 {
            let mut digest = sha1w::Sha256::new();
            digest.update(bytes);
            return Id32::new(digest.finish());
        }

        fn hashes_of(torrent: &TorrentMetaV1Borrowed<'_>) -> InfoHashes {
            return InfoHashes::from_info_bytes(
                torrent.info.raw_bytes.as_ref(),
                true,
                torrent.info.data.meta_version,
            )
            .unwrap();
        }

        #[test]
        fn v1_torrent_has_no_meta_version_and_keeps_its_hash() {
            let parsed = torrent_from_bytes(TORRENT_BYTES).unwrap();
            assert_eq!(parsed.info.data.meta_version, None);
            assert_eq!(
                parsed.info_hash.as_string(),
                "64a980abe6e448226bb930ba061592e44c3781a1"
            );

            let hashes = hashes_of(&parsed);
            assert_eq!(hashes, InfoHashes::from_v1(parsed.info_hash));
            assert_eq!(hashes.version(), TorrentVersion::V1);

            // `meta version` isn't serialised when absent: the info dict round-trips to the
            // exact original bytes, so the v1 hash can't change.
            let mut reserialized = Vec::new();
            bencode::bencode_serialize_to_writer(&parsed.info.data, &mut reserialized).unwrap();
            assert_eq!(reserialized, parsed.info.raw_bytes.as_ref());
        }

        #[test]
        fn hand_built_v1_info_is_v1_only() {
            let torrent = torrent_with_info(V1_INFO);
            let parsed = torrent_from_bytes(&torrent).unwrap();
            assert_eq!(parsed.info.data.meta_version, None);
            assert_eq!(parsed.info_hash, sha1(V1_INFO));
            assert_eq!(hashes_of(&parsed), InfoHashes::from_v1(sha1(V1_INFO)));
        }

        #[test]
        fn hand_built_hybrid_info_has_both_hashes_of_the_exact_bytes() {
            for info in [HYBRID_INFO, HYBRID_INFO_WITH_TREE] {
                let torrent = torrent_with_info(info);
                let parsed = torrent_from_bytes(&torrent).unwrap();
                assert_eq!(parsed.info.data.meta_version, Some(2));
                assert_eq!(parsed.info.raw_bytes.as_ref(), info);
                // The v1 hash is unchanged by the declaration: still SHA-1 of the bytes.
                assert_eq!(parsed.info_hash, sha1(info));

                let hashes = hashes_of(&parsed);
                assert_eq!(hashes.version(), TorrentVersion::Hybrid);
                assert_eq!(hashes, InfoHashes::hybrid(sha1(info), sha256(info)));
                assert_eq!(hashes.primary(), parsed.info_hash);
            }
        }

        #[test]
        fn meta_version_is_serialized_only_when_present() {
            let mut info = from_bytes::<TorrentMetaV1Info<ByteBuf>>(V1_INFO).unwrap();
            let mut buf = Vec::new();
            bencode::bencode_serialize_to_writer(&info, &mut buf).unwrap();
            assert_eq!(buf, V1_INFO);

            info.meta_version = Some(2);
            buf.clear();
            bencode::bencode_serialize_to_writer(&info, &mut buf).unwrap();
            assert_eq!(buf, HYBRID_INFO);
        }

        #[test]
        fn clone_to_owned_keeps_meta_version() {
            let info = from_bytes::<TorrentMetaV1Info<ByteBuf>>(HYBRID_INFO).unwrap();
            let owned = info.clone_to_owned(None);
            assert_eq!(owned.meta_version, Some(2));
        }

        #[test]
        fn v2_only_torrent_is_detected_and_does_not_parse_as_v1() {
            let torrent = torrent_with_info(V2_ONLY_INFO);
            assert!(torrent_from_bytes(&torrent).is_err());
            assert!(is_v2_only_torrent(&torrent));

            assert!(!is_v2_only_torrent(&torrent_with_info(V1_INFO)));
            assert!(!is_v2_only_torrent(&torrent_with_info(HYBRID_INFO)));
            assert!(!is_v2_only_torrent(TORRENT_BYTES));
            assert!(!is_v2_only_torrent(b"not bencode"));
        }

        #[test]
        fn info_meta_version_is_probed_without_full_validation() {
            assert_eq!(info_meta_version(&torrent_with_info(V1_INFO)), None);
            assert_eq!(info_meta_version(&torrent_with_info(HYBRID_INFO)), Some(2));
            assert_eq!(info_meta_version(&torrent_with_info(V2_ONLY_INFO)), Some(2));
            assert_eq!(
                info_meta_version(&torrent_with_info(b"d12:meta versioni3ee")),
                Some(3)
            );
            assert_eq!(info_meta_version(b"not bencode"), None);
        }
    }

    /// A metainfo with a `url-list` whose bencoded value is given.
    #[allow(clippy::needless_return)]
    fn url_list_metainfo(value: &[u8]) -> Vec<u8> {
        let mut bytes = b"d4:info".to_vec();
        bytes.extend_from_slice(NODES_INFO_BYTES);
        bytes.extend_from_slice(b"8:url-list");
        bytes.extend_from_slice(value);
        bytes.push(b'e');
        return bytes;
    }

    #[allow(clippy::needless_return)]
    fn url_list_of(value: &[u8]) -> Vec<Vec<u8>> {
        let bytes = url_list_metainfo(value);
        let borrowed: TorrentMetaV1Borrowed = from_bytes(&bytes).unwrap();
        let owned: TorrentMetaV1Owned = from_bytes(&bytes).unwrap();
        let borrowed: Vec<Vec<u8>> = borrowed.url_list.iter().map(|u| u.0.to_vec()).collect();
        let owned: Vec<Vec<u8>> = owned.url_list.iter().map(|u| u.as_ref().to_vec()).collect();
        assert_eq!(borrowed, owned);
        return owned;
    }

    #[test]
    fn url_list_is_a_string_or_a_list() {
        assert_eq!(
            url_list_of(b"15:http://a.test/x"),
            [b"http://a.test/x".to_vec()]
        );
        assert_eq!(
            url_list_of(b"l15:http://a.test/x15:http://b.test/ye"),
            [b"http://a.test/x".to_vec(), b"http://b.test/y".to_vec()]
        );
        assert!(url_list_of(b"le").is_empty());
    }

    #[test]
    fn url_list_skips_what_is_not_a_string_and_keeps_the_torrent() {
        // An integer or a dictionary instead of the list: no web seeds, a good torrent.
        assert!(url_list_of(b"i7e").is_empty());
        assert!(url_list_of(b"d1:a1:be").is_empty());
        // Entries that are not strings (an integer, a list, a dictionary) are skipped.
        assert_eq!(
            url_list_of(b"li1el1:xed1:a1:be15:http://a.test/xe"),
            [b"http://a.test/x".to_vec()]
        );
    }

    #[test]
    fn url_list_keeps_the_first_entries_up_to_the_limit() {
        let mut value = b"l".to_vec();
        for i in 0..MAX_WEB_SEEDS + 5 {
            let url = format!("http://h{i}.test/");
            value.extend_from_slice(format!("{}:{url}", url.len()).as_bytes());
        }
        value.push(b'e');
        let urls = url_list_of(&value);
        assert_eq!(urls.len(), MAX_WEB_SEEDS);
        assert_eq!(urls[0], b"http://h0.test/");
        assert_eq!(
            urls[MAX_WEB_SEEDS - 1],
            format!("http://h{}.test/", MAX_WEB_SEEDS - 1).as_bytes()
        );
    }

    #[test]
    fn url_list_is_absent_by_default_and_round_trips_as_a_list() {
        let bytes = nodes_metainfo(NODES_INFO_BYTES, None);
        let parsed: TorrentMetaV1Borrowed = from_bytes(&bytes).unwrap();
        assert!(parsed.url_list.is_empty());
        let mut serialized = Vec::new();
        bencode::bencode_serialize_to_writer(&parsed, &mut serialized).unwrap();
        assert!(!serialized.windows(8).any(|w| w == b"url-list"));

        let bytes = url_list_metainfo(b"15:http://a.test/x");
        let parsed: TorrentMetaV1Borrowed = from_bytes(&bytes).unwrap();
        let mut serialized = Vec::new();
        bencode::bencode_serialize_to_writer(&parsed, &mut serialized).unwrap();
        let reparsed: TorrentMetaV1Borrowed = from_bytes(&serialized).unwrap();
        assert_eq!(reparsed.url_list.len(), 1);
        assert_eq!(reparsed.url_list[0].as_ref(), b"http://a.test/x");
        assert_eq!(reparsed.info.raw_bytes.as_ref(), NODES_INFO_BYTES);
        // The info dictionary is untouched by the web seeds, so the info hash is the same.
        assert_eq!(parsed.info.raw_bytes.as_ref(), NODES_INFO_BYTES);
    }

    #[test]
    fn the_top_level_fields_of_a_torrent_include_its_web_seeds() {
        // What a v2-only torrent is read with: the info dictionary is not looked at.
        let bytes = b"d4:infod4:name1:xe8:url-listl15:http://a.test/x15:http://b.test/yee";
        let top: TorrentTopLevel<ByteBuf> = from_bytes(bytes).unwrap();
        let urls: Vec<&[u8]> = top.url_list.iter().map(|u| u.as_ref()).collect();
        assert_eq!(urls, [&b"http://a.test/x"[..], b"http://b.test/y"]);

        let top: TorrentTopLevel<ByteBuf> = from_bytes(b"d4:infod4:name1:xee").unwrap();
        assert!(top.url_list.is_empty());
        let top: TorrentTopLevel<ByteBuf> =
            from_bytes(b"d4:infod4:name1:xe8:url-list15:http://a.test/xe").unwrap();
        assert_eq!(top.url_list.len(), 1);
    }
}

#[cfg(test)]
mod path_tests;
