#![allow(clippy::needless_return)]

//! BEP 19 web seeds for BEP 52 torrents (v2-only and hybrid), end to end: the torrents are made
//! from real files by `create_torrent`, the files are served by a loopback web server that records
//! every request, and a real session downloads them.
//!
//! What these tests are about:
//!
//! - The URL of a file. A single-file torrent: the web seed's URL as it is, or with the torrent's
//!   name when it ends in `/`. A folder: the URL, the name, the path. Every component is
//!   percent-encoded, and the names are the torrent's own bytes.
//! - Padding. A v2 torrent has gaps between files that make every file start on a piece boundary
//!   (a hybrid has `.pad` files for them). Their bytes are zeros and are never asked of a server.
//! - Where the web seed comes from: `AddTorrentOptions::web_seeds`, or the `url-list` of the
//!   `.torrent` (which is a different code path for a v2-only torrent than for any other).
//! - The pieces are checked as the torrent says: for a hybrid the v2 hashes as well.

#[allow(dead_code)]
mod common;
#[allow(dead_code)]
mod web_seed_support;

use std::{collections::BTreeMap, ffi::OsStr, os::unix::ffi::OsStrExt, path::PathBuf};

use anyhow::{Context, Result, ensure};
use common::completed;
use librqbit::{AddTorrentOptions, ManagedTorrent};
use librqbit_core::info_hash::TorrentVersion;
use librqbit_protocol_test_support::{
    content::deterministic_bytes,
    fixtures::TorrentFixture,
    web_seed::{WebSeedFile, WebSeedServer},
};
use tempfile::TempDir;
use web_seed_support::{
    DataFile, Dataset, RawBytesServer, add, build, ensure_each_byte_fetched_once, padding_entries,
    settled, web_seeds, with_private, with_url_list,
};

const PIECE_LENGTH: u32 = 16384;

/// The folders that the web seed's URL has in front of the torrent, so that a wrong base would
/// show.
const PREFIX: [&str; 2] = ["mirror", "files"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Given {
    /// `AddTorrentOptions::web_seeds`.
    Options,
    /// The `url-list` of the `.torrent`.
    UrlList,
}

fn web_seeds_of(handle: &ManagedTorrent) -> Vec<String> {
    return handle
        .shared()
        .web_seeds
        .iter()
        .map(ToString::to_string)
        .collect();
}

/// One file of every kind that matters to a v2 layout: smaller than a piece, exactly a piece,
/// many pieces with a short last one, nested, empty (first and last in the tree), and a few
/// bytes.
fn folder_dataset() -> Dataset {
    return Dataset::folder(
        "layout",
        vec![
            DataFile::new(&["aa-empty.bin"], Vec::new()),
            DataFile::new(&["small.bin"], deterministic_bytes(1, 1000)),
            DataFile::new(
                &["exact.bin"],
                deterministic_bytes(2, PIECE_LENGTH as usize),
            ),
            DataFile::new(
                &["many", "pieces.bin"],
                deterministic_bytes(3, 10 * PIECE_LENGTH as usize + 123),
            ),
            DataFile::new(&["sub", "dir", "inner.bin"], deterministic_bytes(4, 20_000)),
            DataFile::new(&["tail.bin"], deterministic_bytes(5, 5)),
            DataFile::new(&["zz-empty.bin"], Vec::new()),
        ],
    );
}

/// Builds the torrent, serves its files, adds it with the web seed given the way `given` says,
/// downloads it, and checks the bytes, what the server was asked, and the hash formats.
///
/// Returns what the test may want to look at further.
async fn download(
    dataset: &Dataset,
    version: TorrentVersion,
    given: Given,
    private: bool,
) -> Result<(web_seed_support::Download, WebSeedServer)> {
    let built = build(dataset, version, PIECE_LENGTH).await?;
    let mut torrent = built.torrent.clone();
    if private {
        torrent = with_private(&torrent)?;
    }
    let server = dataset.server(&PREFIX).await?;
    let url = server.base_url(&PREFIX);
    let (torrent, options) = match given {
        Given::Options => (torrent, web_seeds(vec![url.clone()])),
        Given::UrlList => (
            with_url_list(&torrent, std::slice::from_ref(&url))?,
            AddTorrentOptions::default(),
        ),
    };
    let download = add(torrent, options).await?;
    // However it was given, it is the torrent's web seed: with `UrlList` nothing else could
    // have named it.
    ensure!(
        web_seeds_of(&download.handle) == [url],
        "{:?}",
        web_seeds_of(&download.handle)
    );
    completed(&download.handle).await?;

    dataset.verify(download.root.path())?;
    let requests = settled(&server).await?;
    ensure!(!requests.is_empty(), "the web seed was never asked");
    ensure_each_byte_fetched_once(&requests, dataset, &PREFIX)?;
    let stats = download.handle.stats();
    ensure!(stats.finished, "{stats}");
    match version {
        TorrentVersion::V1 => ensure!(stats.v2_verified.is_none()),
        // Both hash formats were checked: the torrent came with its piece layers.
        _ => ensure!(
            stats.v2_verified == Some(true),
            "v2_verified: {:?}",
            stats.v2_verified
        ),
    }
    return Ok((download, server));
}

/// What the torrent counts as downloaded is what came over the network: not the zeros of the
/// padding, which nobody sent.
async fn ensure_counted_what_was_sent(
    download: &web_seed_support::Download,
    server: &WebSeedServer,
) -> Result<()> {
    let sent: u64 = settled(server).await?.iter().map(|r| r.bytes_sent).sum();
    let fetched = download
        .handle
        .stats()
        .live
        .context("not live")?
        .snapshot
        .fetched_bytes;
    ensure!(
        fetched == sent,
        "the torrent counts {fetched} bytes as fetched, the server sent {sent}"
    );
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Single file
// -------------------------------------------------------------------------------------------

fn single_dataset() -> Dataset {
    // Three pieces and a half.
    return Dataset::single(
        "single.bin",
        deterministic_bytes(10, 3 * PIECE_LENGTH as usize + 8000),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_v2_only_single_file_downloads_from_a_web_seed_given_as_an_option() -> Result<()> {
    let (download, _server) =
        download(&single_dataset(), TorrentVersion::V2, Given::Options, false).await?;
    download.session.shutdown().await?;
    return Ok(());
}

/// The `url-list` of a v2-only `.torrent` is read by a path of its own (there is no v1 info to
/// read the top-level fields from).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_v2_only_single_file_downloads_from_the_url_list_of_the_torrent() -> Result<()> {
    let (download, _server) =
        download(&single_dataset(), TorrentVersion::V2, Given::UrlList, false).await?;
    download.session.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hybrid_single_file_downloads_from_a_web_seed_given_as_an_option() -> Result<()> {
    let (download, _server) = download(
        &single_dataset(),
        TorrentVersion::Hybrid,
        Given::Options,
        false,
    )
    .await?;
    download.session.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hybrid_single_file_downloads_from_the_url_list_of_the_torrent() -> Result<()> {
    let (download, _server) = download(
        &single_dataset(),
        TorrentVersion::Hybrid,
        Given::UrlList,
        false,
    )
    .await?;
    download.session.shutdown().await?;
    return Ok(());
}

/// A web seed URL of a single-file torrent that does not end in `/` is the file's URL, whatever
/// its path is: the torrent's name is not added.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_single_file_url_without_a_trailing_slash_is_used_as_it_is() -> Result<()> {
    for version in [TorrentVersion::V2, TorrentVersion::Hybrid] {
        for given in [Given::Options, Given::UrlList] {
            let dataset = single_dataset();
            let built = build(&dataset, version, PIECE_LENGTH).await?;
            let server = WebSeedServer::bind(
                web_seed_support::LOCALHOST,
                vec![WebSeedFile::new(
                    &["objects", "4f2a9c"],
                    dataset.files[0].content.clone(),
                )],
            )
            .await?;
            let url = server.file_url(&["objects", "4f2a9c"]);
            let (torrent, options) = match given {
                Given::Options => (built.torrent.clone(), web_seeds(vec![url.clone()])),
                Given::UrlList => (
                    with_url_list(&built.torrent, std::slice::from_ref(&url))?,
                    AddTorrentOptions::default(),
                ),
            };
            let download = add(torrent, options).await?;
            completed(&download.handle).await?;
            dataset.verify(download.root.path())?;
            let requests = settled(&server).await?;
            ensure!(!requests.is_empty());
            ensure!(
                requests.iter().all(|r| r.path == ["objects", "4f2a9c"]
                    && r.status == Some(206)
                    && r.target == "/objects/4f2a9c"),
                "{version:?} {given:?}: {requests:?}"
            );
            download.session.shutdown().await?;
        }
    }
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Folders, padding, empty files
// -------------------------------------------------------------------------------------------

/// Padding is in the file list, and no request names it: every byte of every file is fetched
/// once, and the gaps cost no request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_v2_only_folder_downloads_file_by_file_and_never_asks_for_the_gaps() -> Result<()> {
    let (download, server) =
        download(&folder_dataset(), TorrentVersion::V2, Given::Options, false).await?;
    // The gaps are virtual padding entries of the file list: the test would prove nothing
    // without them.
    let padding = padding_entries(&download.handle)?;
    ensure!(padding >= 3, "{padding} padding entries: no gaps to test");
    // 11 + 1 + 2 + 1 + 1 pieces hold files, the rest of the pieces' bytes are padding: the
    // server was asked for the files' bytes and for nothing else.
    let asked: u64 = server.requests().iter().map(|r| r.bytes_sent).sum();
    ensure!(asked == folder_dataset().total_len() as u64, "{asked}");
    // An empty file was created on disk without being asked for.
    ensure!(
        std::fs::metadata(download.root.path().join("layout").join("aa-empty.bin"))?.len() == 0
    );
    download.session.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_v2_only_folder_downloads_from_the_url_list_of_the_torrent() -> Result<()> {
    let (download, _server) =
        download(&folder_dataset(), TorrentVersion::V2, Given::UrlList, false).await?;
    ensure!(padding_entries(&download.handle)? >= 3);
    download.session.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hybrid_folder_downloads_file_by_file_and_never_asks_for_padding_files() -> Result<()> {
    let (download, server) = download(
        &folder_dataset(),
        TorrentVersion::Hybrid,
        Given::Options,
        false,
    )
    .await?;
    // A hybrid's padding files are `.pad/<length>` entries of its v1 file list.
    let padding = padding_entries(&download.handle)?;
    ensure!(padding >= 3, "{padding} padding entries: no gaps to test");
    let asked: u64 = server.requests().iter().map(|r| r.bytes_sent).sum();
    ensure!(asked == folder_dataset().total_len() as u64, "{asked}");
    download.session.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hybrid_folder_downloads_from_the_url_list_of_the_torrent() -> Result<()> {
    let (download, _server) = download(
        &folder_dataset(),
        TorrentVersion::Hybrid,
        Given::UrlList,
        false,
    )
    .await?;
    ensure!(padding_entries(&download.handle)? >= 3);
    download.session.shutdown().await?;
    return Ok(());
}

/// BUG (torrent_state/live/web_seed.rs, `get_piece_from_web_seed`): the counters of the torrent and
/// of the session add the whole length of each piece, the zero-filled padding in it included, so
/// that a v2 or hybrid folder counts more bytes (and a faster speed) than came over the network.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "bug: web seed pieces count their padding as fetched bytes (live/web_seed.rs)"]
async fn padding_is_not_counted_as_fetched_bytes_for_a_v2_only_folder() -> Result<()> {
    let (download, server) =
        download(&folder_dataset(), TorrentVersion::V2, Given::Options, false).await?;
    ensure_counted_what_was_sent(&download, &server).await?;
    download.session.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "bug: web seed pieces count their padding as fetched bytes (live/web_seed.rs)"]
async fn padding_is_not_counted_as_fetched_bytes_for_a_hybrid_folder() -> Result<()> {
    let (download, server) = download(
        &folder_dataset(),
        TorrentVersion::Hybrid,
        Given::Options,
        false,
    )
    .await?;
    ensure_counted_what_was_sent(&download, &server).await?;
    download.session.shutdown().await?;
    return Ok(());
}

/// Empty files between files with bytes are created and not asked for. In a v1 torrent they sit in
/// the middle of a piece (here all of the torrent is one piece, with an empty file after the
/// first, after the second and at the end); in v2 and hybrid torrents they sit at a piece
/// boundary, as everything does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_files_between_other_files_are_created_and_not_asked_for() -> Result<()> {
    let dataset = Dataset::folder(
        "mostly empty",
        vec![
            DataFile::new(&["a"], Vec::new()),
            DataFile::new(&["b"], deterministic_bytes(7, 77)),
            DataFile::new(&["c", "d"], Vec::new()),
            DataFile::new(&["e"], deterministic_bytes(8, 500)),
            DataFile::new(&["f"], Vec::new()),
        ],
    );
    for version in [
        TorrentVersion::V1,
        TorrentVersion::V2,
        TorrentVersion::Hybrid,
    ] {
        let (download, server) = download(&dataset, version, Given::Options, false).await?;
        // `b` and `e`, one request each.
        let requests = settled(&server).await?;
        ensure!(requests.len() == 2, "{version:?}: {requests:?}");
        download.session.shutdown().await?;
    }
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Names
// -------------------------------------------------------------------------------------------

/// Names with everything that a URL treats specially: each byte of the name is sent as the
/// torrent has it, and the server (which decodes on its own) finds the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_that_need_percent_encoding_are_found_on_the_server() -> Result<()> {
    let names = [
        "sp ace.bin",
        "100%.bin",
        "%41.bin",
        "a%2Fb.bin",
        "h#sh.bin",
        "q?uery=1&x.bin",
        "plus+sign.bin",
        "semi;colon,comma.bin",
        "\u{fc}n\u{ef}-c\u{f8}d\u{e9} \u{65e5}\u{672c}\u{8a9e} \u{1f600}.bin",
        "[brackets] (parens) {braces}.bin",
        "'quote\".bin",
        "~tilde_under-dash.bin",
    ];
    let mut files = Vec::new();
    for (seed, name) in names.iter().enumerate() {
        files.push(DataFile::new(
            &[name],
            deterministic_bytes(100 + seed as u64, 700 + 300 * seed),
        ));
        files.push(DataFile::new(
            &["dir with space # ? + %", "\u{fc}ber", name],
            deterministic_bytes(200 + seed as u64, 900 + 100 * seed),
        ));
    }
    let folder = Dataset::folder("album #1 ? + % \u{e9}", files);
    for version in [TorrentVersion::V2, TorrentVersion::Hybrid] {
        for given in [Given::Options, Given::UrlList] {
            let (download, _server) = download(&folder, version, given, false).await?;
            download.session.shutdown().await?;
        }
        // And the name of a single-file torrent, which is the last component of the URL when the
        // web seed ends in a slash.
        for name in names {
            let single = Dataset::single(name, deterministic_bytes(300, 20_000));
            let (download, _server) = download(&single, version, Given::Options, false).await?;
            download.session.shutdown().await?;
        }
    }
    return Ok(());
}

/// A torrent whose names are not UTF-8 (BEP 3 only says "string"): v2 and hybrid keep the bytes,
/// and the URL has them percent-encoded as they are.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_that_are_not_utf8_are_asked_for_by_their_bytes() -> Result<()> {
    // (path components as bytes, content)
    let files: Vec<(Vec<Vec<u8>>, Vec<u8>)> = vec![
        (vec![b"plain.bin".to_vec()], deterministic_bytes(1, 2000)),
        (
            vec![b"caf\xe9.bin".to_vec()],
            deterministic_bytes(2, 17_000),
        ),
        (
            vec![b"d\xff\xfe".to_vec(), b"in\x80side.bin".to_vec()],
            deterministic_bytes(3, 34_000),
        ),
    ];
    for version in [TorrentVersion::V2, TorrentVersion::Hybrid] {
        let source = TempDir::new()?;
        let root = source.path().join("rawnames");
        for (path, content) in &files {
            let mut file = root.clone();
            for component in path {
                file.push(OsStr::from_bytes(component));
            }
            std::fs::create_dir_all(file.parent().context("no parent")?)?;
            std::fs::write(&file, content)?;
        }
        let created = librqbit::create_torrent(
            &root,
            librqbit::CreateTorrentOptions {
                name: Some("rawnames"),
                piece_length: Some(PIECE_LENGTH),
                version,
                ..Default::default()
            },
            &librqbit::spawn_utils::BlockingSpawner::new(1),
        )
        .await?;

        let server = RawBytesServer::bind(
            files
                .iter()
                .map(|(path, content)| {
                    let mut full = vec![b"rawnames".to_vec()];
                    full.extend(path.iter().cloned());
                    return (full, content.clone());
                })
                .collect(),
        )
        .await?;
        let download = add(created.as_bytes()?, web_seeds(vec![server.base_url()])).await?;
        completed(&download.handle).await?;

        // On disk the names are made safe, so the files are found by their content.
        let mut found: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
        let mut stack = vec![download.root.path().join("rawnames")];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir)? {
                let path: PathBuf = entry?.path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    let bytes = std::fs::read(&path)?;
                    found.insert(bytes.len(), bytes);
                }
            }
        }
        for (_, content) in &files {
            ensure!(
                found.get(&content.len()) == Some(content),
                "{version:?}: no downloaded file has the {} bytes of a file",
                content.len()
            );
        }
        // Each file was asked for under its own bytes, once per piece it needs.
        let asked = server.requests();
        for (path, content) in &files {
            let mut full = vec![b"rawnames".to_vec()];
            full.extend(path.iter().cloned());
            let for_file = asked.iter().filter(|(asked, _)| *asked == full).count();
            ensure!(
                for_file == content.len().div_ceil(PIECE_LENGTH as usize),
                "{version:?}: {path:?} was asked for {for_file} times: {asked:?}"
            );
        }
        ensure!(
            asked.iter().all(|(path, _)| files
                .iter()
                .any(|(file, _)| path[1..] == file[..] && path[0] == b"rawnames")),
            "{asked:?}"
        );
        download.session.shutdown().await?;
    }
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Private torrents
// -------------------------------------------------------------------------------------------

/// A private torrent has no trackers and no peers here, only a web seed, which the owner decided
/// it may use (BEP 27 is about peer discovery).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_torrents_use_web_seeds() -> Result<()> {
    for version in [TorrentVersion::V2, TorrentVersion::Hybrid] {
        for dataset in [single_dataset(), folder_dataset()] {
            for given in [Given::Options, Given::UrlList] {
                let (download, _server) = download(&dataset, version, given, true).await?;
                ensure!(
                    download.handle.with_metadata(|m| m.private)?,
                    "{version:?}: the torrent is not private"
                );
                download.session.shutdown().await?;
            }
        }
    }
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_v1_torrent_uses_web_seeds() -> Result<()> {
    let fixture =
        TorrentFixture::single_file("private.bin", 61, 5 * 16384 + 9, 16384)?.with_private(true);
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let fixture = fixture.with_url_list(vec![server.base_url(&[])]);
    let download = add(
        fixture.metainfo.clone().into(),
        AddTorrentOptions::default(),
    )
    .await?;
    ensure!(download.handle.with_metadata(|m| m.private)?);
    completed(&download.handle).await?;
    fixture.verify(&std::fs::read(download.root.path().join(&fixture.name))?)?;
    ensure!(!server.requests().is_empty());
    download.session.shutdown().await?;
    return Ok(());
}
