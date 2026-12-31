#![allow(clippy::needless_return)]

//! What the end-to-end web seed tests share: torrents made from real files with
//! `librqbit::create_torrent`, `.torrent` bytes edited with the repo's bencode crate, the
//! servers that hold the files, and the checks on what a server was asked.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use bencode::BencodeValue;
use buffers::ByteBuf;
use bytes::Bytes;
use librqbit::{
    AddTorrent, AddTorrentOptions, CreateTorrentOptions, ListenerMode, ManagedTorrent,
    create_torrent, spawn_utils::BlockingSpawner,
};
use librqbit_core::{info_hash::TorrentVersion, torrent_metainfo_v2::split_torrent_file};
use librqbit_protocol_test_support::web_seed::{WebSeedFile, WebSeedRequest, WebSeedServer};
use tempfile::TempDir;

use crate::common::LocalSession;

pub const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// One file of the data that a torrent is made from: its path inside the torrent (one component
/// for a single-file torrent: its name) and its bytes.
#[derive(Clone, Debug)]
pub struct DataFile {
    pub path: Vec<String>,
    pub content: Vec<u8>,
}

impl DataFile {
    pub fn new(path: &[&str], content: Vec<u8>) -> Self {
        return Self {
            path: path.iter().map(|part| (*part).to_owned()).collect(),
            content,
        };
    }
}

/// The files of a torrent. `single_file` torrents have exactly one file whose path is its name.
#[derive(Clone, Debug)]
pub struct Dataset {
    pub name: String,
    pub single_file: bool,
    pub files: Vec<DataFile>,
}

impl Dataset {
    pub fn single(name: &str, content: Vec<u8>) -> Self {
        return Self {
            name: name.to_owned(),
            single_file: true,
            files: vec![DataFile::new(&[name], content)],
        };
    }

    pub fn folder(name: &str, files: Vec<DataFile>) -> Self {
        return Self {
            name: name.to_owned(),
            single_file: false,
            files,
        };
    }

    /// Where the server has `file`: `prefix`, then for a folder the torrent's name, then the
    /// file's path (BEP 19).
    pub fn url_path(&self, prefix: &[&str], file: &DataFile) -> Vec<String> {
        let mut path: Vec<String> = prefix.iter().map(|part| (*part).to_owned()).collect();
        if !self.single_file {
            path.push(self.name.clone());
        }
        path.extend(file.path.iter().cloned());
        return path;
    }

    /// The files as a loopback server has them, laid out as BEP 19 says for a base URL that
    /// ends in `/` (so the single-file name is part of the URL path).
    pub fn server_files(&self, prefix: &[&str]) -> Vec<WebSeedFile> {
        return self
            .files
            .iter()
            .map(|file| {
                let path = self.url_path(prefix, file);
                let path: Vec<&str> = path.iter().map(String::as_str).collect();
                return WebSeedFile::new(&path, file.content.clone());
            })
            .collect();
    }

    pub async fn server(&self, prefix: &[&str]) -> Result<WebSeedServer> {
        return WebSeedServer::bind(LOCALHOST, self.server_files(prefix)).await;
    }

    pub fn total_len(&self) -> usize {
        return self.files.iter().map(|file| file.content.len()).sum();
    }

    /// Writes the files below `dir` and returns the path to hand to `create_torrent`.
    pub fn write(&self, dir: &Path) -> Result<PathBuf> {
        let top = dir.join(&self.name);
        if self.single_file {
            std::fs::create_dir_all(dir)?;
            std::fs::write(&top, &self.files[0].content)?;
            return Ok(top);
        }
        for file in &self.files {
            let mut path = top.clone();
            path.extend(&file.path);
            std::fs::create_dir_all(path.parent().context("a file without a folder")?)?;
            std::fs::write(&path, &file.content)?;
        }
        return Ok(top);
    }

    /// Where the downloader puts `file` below its download folder.
    pub fn downloaded_path(&self, root: &Path, file: &DataFile) -> PathBuf {
        let mut path = root.join(&self.name);
        if !self.single_file {
            path.extend(&file.path);
        }
        return path;
    }

    /// Every file of the torrent is in `root` with the right bytes, empty ones included.
    pub fn verify(&self, root: &Path) -> Result<()> {
        for file in &self.files {
            let path = self.downloaded_path(root, file);
            let bytes = std::fs::read(&path).with_context(|| format!("reading {path:?}"))?;
            ensure!(
                bytes == file.content,
                "{path:?} has {} bytes that differ from the {} of the torrent",
                bytes.len(),
                file.content.len()
            );
        }
        return Ok(());
    }
}

/// A torrent that `create_torrent` made.
pub struct Built {
    /// The `.torrent` file.
    pub torrent: Bytes,
    pub version: TorrentVersion,
    /// Where the data is, as `create_torrent` read it. Kept so that it outlives the torrent.
    pub source: TempDir,
}

/// Makes a torrent of `version` from the files of `dataset`, and checks that it is what was
/// asked for.
pub async fn build(dataset: &Dataset, version: TorrentVersion, piece_length: u32) -> Result<Built> {
    let source = TempDir::new()?;
    let path = dataset.write(source.path())?;
    let created = create_torrent(
        &path,
        CreateTorrentOptions {
            name: Some(&dataset.name),
            piece_length: Some(piece_length),
            version,
            ..Default::default()
        },
        &BlockingSpawner::new(1),
    )
    .await?;
    ensure!(created.version() == version);
    let torrent = created.as_bytes()?;
    if version != TorrentVersion::V1 {
        // The data of a v2 torrent is checked against its layers, which a web seed cannot
        // provide: the `.torrent` has to carry them (unless every file fits in a piece).
        let parts = split_torrent_file(&torrent)?;
        let needs_layers = dataset
            .files
            .iter()
            .any(|file| file.content.len() as u64 > u64::from(piece_length));
        ensure!(
            !needs_layers || parts.piece_layers.is_some_and(|layers| !layers.is_empty()),
            "the torrent has no piece layers"
        );
    }
    return Ok(Built {
        torrent,
        version,
        source,
    });
}

fn encode_value(out: &mut Vec<u8>, value: &BencodeValue<ByteBuf<'_>>) {
    fn bytes(out: &mut Vec<u8>, value: &[u8]) {
        out.extend_from_slice(value.len().to_string().as_bytes());
        out.push(b':');
        out.extend_from_slice(value);
    }
    match value {
        BencodeValue::Bytes(value) => bytes(out, value.0),
        BencodeValue::Integer(value) => {
            out.push(b'i');
            out.extend_from_slice(value.to_string().as_bytes());
            out.push(b'e');
        }
        BencodeValue::List(items) => {
            out.push(b'l');
            for item in items {
                encode_value(out, item);
            }
            out.push(b'e');
        }
        BencodeValue::Dict(entries) => {
            let mut entries: Vec<_> = entries.iter().collect();
            entries.sort_by_key(|(key, _)| key.0);
            out.push(b'd');
            for (key, value) in entries {
                bytes(out, key.0);
                encode_value(out, value);
            }
            out.push(b'e');
        }
    }
}

/// Decodes `torrent`, lets `edit` change its top-level dictionary, and encodes it again with
/// sorted keys, with `info` (raw bytes, if given) as the value of `info`. The decode and encode
/// of an unedited torrent must give its bytes back, which is checked first, so that an edit is
/// the only difference.
fn edit_top_level<'a>(
    torrent: &'a [u8],
    info: Option<&[u8]>,
    edit: impl FnOnce(&mut std::collections::HashMap<ByteBuf<'a>, BencodeValue<ByteBuf<'a>>>),
) -> Result<Bytes> {
    let decoded: BencodeValue<ByteBuf<'a>> =
        bencode::dyn_from_bytes(torrent).map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let mut again = Vec::new();
    encode_value(&mut again, &decoded);
    ensure!(
        again == torrent,
        "the bencode round trip changed the torrent"
    );
    let BencodeValue::Dict(mut top) = decoded else {
        anyhow::bail!("the torrent is not a dictionary");
    };
    edit(&mut top);
    let mut keys: Vec<&ByteBuf<'_>> = top.keys().collect();
    keys.sort_by_key(|key| key.0);
    let mut out = vec![b'd'];
    for key in keys {
        out.extend_from_slice(key.0.len().to_string().as_bytes());
        out.push(b':');
        out.extend_from_slice(key.0);
        match info {
            Some(info) if key.0 == b"info" => out.extend_from_slice(info),
            _ => encode_value(&mut out, &top[key]),
        }
    }
    out.push(b'e');
    return Ok(out.into());
}

/// The `.torrent` with a `url-list` of `urls` (a list, as BEP 19 allows for any number of
/// entries; a single entry is written as a list as well). Its info dict is the same bytes.
pub fn with_url_list<'a>(torrent: &'a [u8], urls: &'a [String]) -> Result<Bytes> {
    let edited = edit_top_level(torrent, None, |top| {
        top.insert(
            ByteBuf(b"url-list"),
            BencodeValue::List(
                urls.iter()
                    .map(|url| BencodeValue::Bytes(ByteBuf(url.as_bytes())))
                    .collect(),
            ),
        );
    })?;
    ensure!(
        split_torrent_file(&edited)?.info_bytes == split_torrent_file(torrent)?.info_bytes,
        "the info dict changed"
    );
    return Ok(edited);
}

/// The `.torrent` with `private` set in its info dict (a different torrent: another info
/// hash). The piece layers stay.
pub fn with_private(torrent: &[u8]) -> Result<Bytes> {
    let info_bytes = split_torrent_file(torrent)?.info_bytes.to_vec();
    let decoded_info: BencodeValue<ByteBuf<'_>> =
        bencode::dyn_from_bytes(&info_bytes).map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let BencodeValue::Dict(mut info) = decoded_info else {
        anyhow::bail!("the info dict is not a dictionary");
    };
    ensure!(
        info.insert(ByteBuf(b"private"), BencodeValue::Integer(1))
            .is_none(),
        "the torrent is private already"
    );
    let mut edited_info = Vec::new();
    encode_value(&mut edited_info, &BencodeValue::Dict(info));
    let edited = edit_top_level(torrent, Some(&edited_info), |_| {})?;
    ensure!(
        split_torrent_file(&edited)?.info_bytes == edited_info,
        "the edited info dict was not kept as it is"
    );
    return Ok(edited);
}

/// A session with no tracker, no DHT and no peers, and a torrent added to it.
pub struct Download {
    pub session: LocalSession,
    pub root: TempDir,
    pub handle: Arc<ManagedTorrent>,
}

pub async fn add(torrent: Bytes, options: AddTorrentOptions) -> Result<Download> {
    let root = TempDir::new()?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = add_to(&session, torrent, options).await?;
    return Ok(Download {
        session,
        root,
        handle,
    });
}

/// Like [`add`], in a session with these web seed options (`add` is for one request per piece).
pub async fn add_with(
    torrent: Bytes,
    options: AddTorrentOptions,
    web_seed: librqbit::WebSeedOptions,
) -> Result<Download> {
    let root = TempDir::new()?;
    let session = LocalSession::new_with_web_seeds(
        root.path(),
        ListenerMode::TcpOnly,
        false,
        (LOCALHOST, 0).into(),
        web_seed,
    )
    .await?;
    let handle = add_to(&session, torrent, options).await?;
    return Ok(Download {
        session,
        root,
        handle,
    });
}

pub async fn add_to(
    session: &LocalSession,
    torrent: Bytes,
    options: AddTorrentOptions,
) -> Result<Arc<ManagedTorrent>> {
    return session
        .add_torrent(
            AddTorrent::from_bytes(torrent),
            Some(AddTorrentOptions {
                disable_trackers: true,
                ..options
            }),
        )
        .await?
        .into_handle()
        .context("the torrent was not added");
}

pub fn web_seeds(urls: Vec<String>) -> AddTorrentOptions {
    return AddTorrentOptions {
        web_seeds: Some(urls),
        ..Default::default()
    };
}

/// Waits until `count` requests have reached the server. A server that is never asked fails the
/// test after the usual deadline instead of hanging it.
pub async fn arrived(server: &WebSeedServer, count: usize) -> Result<()> {
    return tokio::time::timeout(crate::common::DEADLINE, server.wait_for_requests(count))
        .await
        .with_context(|| {
            format!(
                "timed out waiting for {count} requests, there are {:?}",
                server.requests()
            )
        })?;
}

/// Waits until the server has answered `count` requests, or fails the test after the deadline.
pub async fn answered(server: &WebSeedServer, count: usize) -> Result<()> {
    return tokio::time::timeout(crate::common::DEADLINE, server.wait_for_answered(count))
        .await
        .with_context(|| {
            format!(
                "timed out waiting for {count} answers, there are {:?}",
                server.requests()
            )
        })?;
}

/// The requests of a server whose requests have all been answered: the server records an
/// answer's status after it has written it, which the client may have seen (and the torrent
/// completed on) before. Only for servers that are not holding answers.
pub async fn settled(server: &WebSeedServer) -> Result<Vec<WebSeedRequest>> {
    answered(server, server.request_count()).await?;
    return Ok(server.requests());
}

/// How many entries of the torrent's file list are padding.
pub fn padding_entries(handle: &ManagedTorrent) -> Result<usize> {
    return handle.with_metadata(|m| m.file_infos.iter().filter(|f| f.attrs.padding).count());
}

/// The first and last byte of a `Range: bytes=a-b` header.
pub fn parse_range(range: &str) -> Result<(u64, u64)> {
    let spec = range
        .strip_prefix("bytes=")
        .with_context(|| format!("not a bytes range: {range}"))?;
    let (first, last) = spec
        .split_once('-')
        .with_context(|| format!("not a closed range: {range}"))?;
    return Ok((first.parse()?, last.parse()?));
}

/// What the requests of one server say about a download of `dataset` from it:
///
/// - every request is a ranged read of a file the torrent has, answered with 206, and none is
///   for padding (the server has no padding file, so one would be a 404 as well), nor for an
///   empty file;
/// - the ranges of each file do not overlap and add up to its length: each byte of each file was
///   fetched exactly once.
pub fn ensure_each_byte_fetched_once(
    requests: &[WebSeedRequest],
    dataset: &Dataset,
    prefix: &[&str],
) -> Result<()> {
    let mut per_file: BTreeMap<Vec<String>, Vec<(u64, u64)>> = BTreeMap::new();
    for request in requests {
        ensure!(request.method == "GET", "{request:?}");
        ensure!(request.fault.is_none(), "{request:?}");
        ensure!(!request.padding, "padding was asked for: {request:?}");
        ensure!(
            request
                .path
                .iter()
                .all(|part| part != ".pad" && !part.starts_with(".pad")),
            "a padding path was asked for: {request:?}"
        );
        ensure!(request.status == Some(206), "not answered 206: {request:?}");
        // Every byte of a name is escaped but the unreserved characters of RFC 3986: no raw
        // space, `?`, `#`, `+` or non-ASCII byte reached the server, and there is no query.
        ensure!(
            request
                .target
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/-._~%".contains(&byte)),
            "the request target is not fully escaped: {request:?}"
        );
        let range = request
            .range
            .as_deref()
            .with_context(|| format!("no Range: {request:?}"))?;
        per_file
            .entry(request.path.clone())
            .or_default()
            .push(parse_range(range)?);
    }
    let known: BTreeSet<Vec<String>> = dataset
        .files
        .iter()
        .map(|file| dataset.url_path(prefix, file))
        .collect();
    for path in per_file.keys() {
        ensure!(known.contains(path), "asked for {path:?}, which is no file");
    }
    for file in &dataset.files {
        let path = dataset.url_path(prefix, file);
        let len = file.content.len() as u64;
        let mut ranges = per_file.remove(&path).unwrap_or_default();
        if len == 0 {
            ensure!(ranges.is_empty(), "the empty file {path:?} was asked for");
            continue;
        }
        ranges.sort_unstable();
        let mut next = 0;
        for (first, last) in ranges {
            ensure!(
                first == next,
                "{path:?}: a range starts at {first}, the bytes before {next} are missing or doubled"
            );
            ensure!(last >= first, "{path:?}: range {first}-{last}");
            next = last + 1;
        }
        ensure!(next == len, "{path:?}: {next} of {len} bytes were fetched");
    }
    return Ok(());
}

mod raw_server;
#[allow(unused_imports)]
pub use raw_server::RawBytesServer;
