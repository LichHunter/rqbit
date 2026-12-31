//! BEP 19 web seeds, from the point of view of an independent client.
//!
//! The pinned libtorrent downloads a torrent that has only a `url-list`, with no peers and no
//! trackers, from the local web seed server of the support crate. That the download completes
//! with verified bytes shows that the URL layout and the range requests the server understands
//! are the ones an independent implementation of BEP 19 produces; the server's record of
//! requests shows what it asked for.
//!
//! What libtorrent 2.1.2 was observed to do (the assertions below keep to this):
//! - one `GET` per file, with `Range: bytes=0-<last>` for the whole file, over one keep-alive
//!   connection, answered 206;
//! - a base URL ending in `/` gets the torrent name (single file) or the name and the file's
//!   path (multi-file) appended; a single-file URL without the slash is requested as it is;
//! - path components are percent-encoded with lower-case hex (`%c3%a9`), `+` as `%2b`, `%` as
//!   `%25`, a space as `%20`;
//! - BEP 47 padding files are never requested;
//! - it names itself (`User-Agent: libtorrent/2.1.2.0`) on the first request of a connection
//!   only, and which piece fails first against corrupt data is not fixed.

use std::{
    collections::BTreeSet,
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use librqbit_protocol_test_support::{
    fixtures::{Bep47Entry, Bep47TorrentFixture, TorrentFixture},
    web_seed::{WebSeedFault, WebSeedFile, WebSeedRequest, WebSeedServer},
};
use serde_json::json;
use tempfile::TempDir;
use tokio::{process::Command, time::timeout};

use super::{Oracle, OracleOptions, common::DEADLINE};

/// A libtorrent that downloaded a torrent from its web seeds alone.
struct Downloaded {
    _root: TempDir,
    download_root: PathBuf,
    oracle: Oracle,
}

async fn libtorrent_downloads(
    metainfo: &[u8],
    expected_web_seeds: &[String],
) -> Result<Downloaded> {
    let root = TempDir::new()?;
    let torrent_file = root.path().join("web-seed.torrent");
    tokio::fs::write(&torrent_file, metainfo).await?;
    let download_root = root.path().join("download");
    let mut oracle = Oracle::start_with_options(
        &torrent_file,
        &download_root,
        "download",
        "tcp",
        None,
        OracleOptions {
            allow_web_seeds: true,
            ..Default::default()
        },
    )
    .await?;
    // libtorrent's own view: the web seeds of the torrent, and no other source.
    ensure!(
        oracle.ready["web_seeds"] == json!(expected_web_seeds),
        "libtorrent's web seeds: {}",
        oracle.ready
    );
    ensure!(oracle.trackers.is_empty(), "the oracle has trackers");
    let completed = oracle.message().await?;
    ensure!(
        completed["completed"] == true,
        "libtorrent did not complete from the web seed: {completed}"
    );
    return Ok(Downloaded {
        _root: root,
        download_root,
        oracle,
    });
}

/// `bytes=a-b` as `(a, b)`.
fn range_of(request: &WebSeedRequest) -> Result<(usize, usize)> {
    let range = request
        .range
        .as_deref()
        .context("a request without Range")?;
    let (first, last) = range
        .strip_prefix("bytes=")
        .and_then(|spec| spec.split_once('-'))
        .with_context(|| format!("unexpected Range {range:?}"))?;
    return Ok((first.parse()?, last.parse()?));
}

/// The requests of the server once all of them were answered. The server notes the status of an
/// answer after it wrote it, and the oracle can have finished by then: read the requests this way
/// to look at the answers, not with `requests()`.
async fn settled(server: &WebSeedServer) -> Result<Vec<WebSeedRequest>> {
    return timeout(DEADLINE, server.settled_requests())
        .await
        .context("the server did not answer every request")?;
}

/// What libtorrent asked the server for: only `GET`s with a `Range`, all answered 206, and
/// between them every byte of each of `files` (path, length) and nothing else.
fn assert_ranges_cover(requests: &[WebSeedRequest], files: &[(Vec<&str>, usize)]) -> Result<()> {
    ensure!(
        requests
            .iter()
            .all(|request| request.method == "GET" && request.status == Some(206)),
        "unexpected requests: {requests:#?}"
    );
    let asked: BTreeSet<Vec<String>> = requests.iter().map(|r| r.path.clone()).collect();
    let expected: BTreeSet<Vec<String>> = files
        .iter()
        .map(|(path, _)| path.iter().map(|part| (*part).to_owned()).collect())
        .collect();
    ensure!(
        asked == expected,
        "asked for {asked:?}, expected {expected:?}"
    );
    ensure!(
        requests.iter().all(|request| !request.padding),
        "libtorrent asked for a padding file"
    );
    // libtorrent names itself on the first request of each connection only.
    let mut connections = BTreeSet::new();
    for request in requests {
        if connections.insert(request.connection) {
            ensure!(
                request
                    .headers
                    .iter()
                    .any(|(name, value)| name == "user-agent" && value.starts_with("libtorrent/")),
                "not libtorrent: {request:#?}"
            );
        }
    }
    for (path, length) in files {
        let mut covered = vec![false; *length];
        for request in requests.iter().filter(|request| request.path == *path) {
            let (first, last) = range_of(request)?;
            ensure!(
                last < *length,
                "{path:?}: range {first}-{last} beyond {length}"
            );
            covered[first..=last].fill(true);
        }
        let missing = covered.iter().filter(|covered| !**covered).count();
        ensure!(
            missing == 0,
            "{path:?}: {missing} bytes were never requested"
        );
    }
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_downloads_a_single_file_from_a_web_seed_base_url() -> Result<()> {
    let fixture = TorrentFixture::single_file("single.bin", 31, 5 * 16 * 1024 + 17, 16 * 1024)?;
    let server = WebSeedServer::single_file(&fixture, &["mirror dir"]).await?;
    let url = server.base_url(&["mirror dir"]);
    let fixture = fixture.with_url_list(vec![url.clone()]);

    let downloaded = libtorrent_downloads(&fixture.metainfo, &[url]).await?;
    fixture.verify(&tokio::fs::read(downloaded.download_root.join(&fixture.name)).await?)?;

    // The trailing slash made it append the torrent name; the space went out as `%20`.
    let requests = server.requests();
    ensure!(
        requests[0].target == "/mirror%20dir/single.bin",
        "{:?}",
        requests[0].target
    );
    assert_ranges_cover(
        &requests,
        &[(vec!["mirror dir", "single.bin"], fixture.content.len())],
    )?;
    downloaded.oracle.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_downloads_a_single_file_from_a_web_seed_file_url() -> Result<()> {
    // The URL names the file itself, and the file is not called like the torrent.
    let fixture = TorrentFixture::single_file("torrent name.bin", 32, 3 * 16 * 1024, 16 * 1024)?;
    let server = WebSeedServer::bind(
        Ipv4Addr::LOCALHOST.into(),
        vec![WebSeedFile::new(
            &["files", "other name.bin"],
            fixture.content.clone(),
        )],
    )
    .await?;
    let url = server.file_url(&["files", "other name.bin"]);
    let fixture = fixture.with_url_list(vec![url.clone()]);

    let downloaded = libtorrent_downloads(&fixture.metainfo, &[url]).await?;
    fixture.verify(&tokio::fs::read(downloaded.download_root.join(&fixture.name)).await?)?;

    assert_ranges_cover(
        &settled(&server).await?,
        &[(vec!["files", "other name.bin"], fixture.content.len())],
    )?;
    downloaded.oracle.shutdown().await?;
    return Ok(());
}

fn nested_fixture(padding: bool) -> Result<Bep47TorrentFixture> {
    let mut entries = vec![Bep47Entry::File {
        path: vec!["first dir".to_owned(), "é ü ñ.bin".to_owned()],
        content: (0..40_000u32).map(|i| (i % 251) as u8).collect(),
        executable: false,
    }];
    if padding {
        entries.push(Bep47Entry::Padding {
            length: 16 * 1024 * 3 - 40_000,
            with_path: true,
        });
    }
    entries.push(Bep47Entry::File {
        path: vec!["plus+percent%.bin".to_owned()],
        content: (0..20_000u32).map(|i| (i % 241) as u8).collect(),
        executable: false,
    });
    entries.push(Bep47Entry::File {
        path: vec!["a".to_owned(), "b c".to_owned(), "deep.bin".to_owned()],
        content: (0..33_333u32).map(|i| (i % 239) as u8).collect(),
        executable: false,
    });
    return Bep47TorrentFixture::new("multi torrent é", entries, 16 * 1024);
}

async fn multi_file_download(padding: bool) -> Result<()> {
    let fixture = nested_fixture(padding)?;
    let server = WebSeedServer::bep47(&fixture, &["base dir", "sub"]).await?;
    let url = server.base_url(&["base dir", "sub"]);
    let fixture = fixture.with_url_list(vec![url.clone()]);

    let downloaded = libtorrent_downloads(&fixture.metainfo, &[url]).await?;
    let mut files = Vec::new();
    for entry in &fixture.entries {
        if let Bep47Entry::File { path, content, .. } = entry {
            let mut on_disk = downloaded.download_root.join(&fixture.name);
            on_disk.extend(path);
            let bytes =
                std::fs::read(&on_disk).with_context(|| format!("read {}", on_disk.display()))?;
            ensure!(&bytes == content, "{path:?} differs");
            let mut served = vec!["base dir", "sub", fixture.name.as_str()];
            served.extend(path.iter().map(String::as_str));
            files.push((served, content.len()));
        }
    }
    let requests = server.requests();
    // The encodings, as libtorrent wrote them.
    let targets: BTreeSet<&str> = requests.iter().map(|r| r.target.as_str()).collect();
    ensure!(
        targets.contains(
            "/base%20dir/sub/multi%20torrent%20%c3%a9/first%20dir/%c3%a9%20%c3%bc%20%c3%b1.bin"
        ) && targets.contains("/base%20dir/sub/multi%20torrent%20%c3%a9/plus%2bpercent%25.bin")
            && targets.contains("/base%20dir/sub/multi%20torrent%20%c3%a9/a/b%20c/deep.bin"),
        "{targets:?}"
    );
    assert_ranges_cover(&requests, &files)?;
    downloaded.oracle.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_downloads_a_multi_file_torrent_from_a_web_seed() -> Result<()> {
    return multi_file_download(false).await;
}

/// The padding file sits between two files and a piece spans it: libtorrent has to fill it
/// with zeros itself, which the verified download shows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_downloads_a_padded_torrent_from_a_web_seed_without_requesting_padding()
-> Result<()> {
    return multi_file_download(true).await;
}

/// Runs the oracle script itself, for the cases where it must refuse to start or to finish.
async fn run_oracle(
    torrent: &Path,
    root: &Path,
    arguments: &[&str],
) -> Result<std::process::Output> {
    let python = std::env::var_os("RQBIT_ORACLE_PYTHON")
        .context("set RQBIT_ORACLE_PYTHON to the pinned protocol-oracle.nix interpreter")?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/protocol_oracle.py");
    return Ok(timeout(
        DEADLINE,
        Command::new(python)
            .arg(script)
            .arg("--torrent")
            .arg(torrent)
            .arg("--root")
            .arg(root)
            .args(arguments)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .context("the oracle did not exit")??);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_does_not_accept_corrupt_web_seed_data() -> Result<()> {
    let fixture = TorrentFixture::single_file("corrupt.bin", 33, 3 * 16 * 1024, 16 * 1024)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    server.set_fault(WebSeedFault::WrongBytes);
    let fixture = fixture.with_url_list(vec![server.base_url(&[])]);
    let root = TempDir::new()?;
    let torrent_file = root.path().join("corrupt.torrent");
    tokio::fs::write(&torrent_file, &fixture.metainfo).await?;

    let output = run_oracle(
        &torrent_file,
        &root.path().join("download"),
        &["--mode", "download", "--allow-web-seeds", "--timeout", "20"],
    )
    .await?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    // Whether the oracle got as far as saying it was ready before the failure depends on timing;
    // that it never completes does not.
    ensure!(
        !stdout.contains("completed"),
        "libtorrent completed: {stdout}"
    );
    ensure!(!output.status.success(), "the oracle succeeded: {stdout}");
    ensure!(
        stderr.contains("hash_failed_alert") && stderr.contains("hash for piece"),
        "libtorrent failed for another reason: {stderr}"
    );
    // The data it rejected is what the server flipped.
    let requests = server.requests();
    ensure!(
        !requests.is_empty()
            && requests
                .iter()
                .all(|request| request.fault == Some(WebSeedFault::WrongBytes)),
        "{requests:#?}"
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_oracle_ignores_web_seeds_without_opt_in() -> Result<()> {
    let fixture = TorrentFixture::single_file("opt-in.bin", 34, 2 * 16 * 1024, 16 * 1024)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let fixture = fixture.with_url_list(vec![server.base_url(&[])]);
    let root = TempDir::new()?;
    let torrent_file = root.path().join("opt-in.torrent");
    tokio::fs::write(&torrent_file, &fixture.metainfo).await?;

    // A download with no source at all: it can only become ready, and then it waits.
    let oracle = Oracle::start(
        &torrent_file,
        &root.path().join("download"),
        "download",
        "tcp",
        None,
    )
    .await?;
    ensure!(
        oracle.ready["web_seeds"] == json!([]),
        "libtorrent has web seeds without the opt-in: {}",
        oracle.ready
    );
    oracle.shutdown().await?;
    ensure!(
        server.requests().is_empty(),
        "the oracle contacted a web seed without the opt-in"
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_oracle_rejects_unsafe_web_seeds_and_combinations() -> Result<()> {
    let fixture = TorrentFixture::single_file("rejected.bin", 35, 16 * 1024 + 3, 16 * 1024)?;
    let root = TempDir::new()?;
    let torrent_file = root.path().join("rejected.torrent");
    let download = root.path().join("download");
    for url in [
        "http://localhost:12345/",
        "http://192.0.2.1:12345/",
        "http://[::1]:12345/",
        "http://127.0.0.1/",
        "http://127.0.0.1:0/",
        "http://127.0.0.1:65536/",
        "https://127.0.0.1:12345/",
        "http://user@127.0.0.1:12345/",
        "http://127.0.0.1:12345/a b",
    ] {
        let rejected = fixture.clone().with_url_list(vec![url.to_owned()]);
        tokio::fs::write(&torrent_file, &rejected.metainfo).await?;
        let output = run_oracle(
            &torrent_file,
            &download,
            &["--mode", "download", "--allow-web-seeds", "--timeout", "5"],
        )
        .await?;
        let error = String::from_utf8_lossy(&output.stderr);
        ensure!(
            !output.status.success(),
            "oracle accepted unsafe web seed {url}"
        );
        ensure!(
            error.contains("web seed must be an HTTP numeric IPv4 loopback URL")
                || error.contains("web seed URL must contain printable ASCII"),
            "oracle failed for a reason other than web seed validation for {url}: {error}"
        );
        ensure!(
            output.stdout.is_empty(),
            "oracle became ready with unsafe web seed {url}"
        );
    }
    // The opt-in on a torrent without a url-list, and combined with other sources.
    tokio::fs::write(&torrent_file, &fixture.metainfo).await?;
    for (arguments, message) in [
        (
            vec!["--mode", "download", "--allow-web-seeds"],
            "requires a torrent with a url-list",
        ),
        (
            vec!["--mode", "seed", "--allow-web-seeds"],
            "requires a TCP torrent download without peers",
        ),
        (
            vec![
                "--mode",
                "download",
                "--allow-web-seeds",
                "--peer",
                "127.0.0.1:1",
            ],
            "requires a TCP torrent download without peers",
        ),
        (
            vec![
                "--mode",
                "download",
                "--allow-web-seeds",
                "--allow-local-trackers",
            ],
            "requires a TCP torrent download without peers",
        ),
    ] {
        let output = run_oracle(&torrent_file, &download, &arguments).await?;
        let error = String::from_utf8_lossy(&output.stderr);
        ensure!(
            !output.status.success() && error.contains(message) && output.stdout.is_empty(),
            "{arguments:?}: {error}"
        );
    }
    return Ok(());
}

/// Torrents that rqbit creates with `CreateTorrentOptions::web_seeds` (v1, v2 and hybrid; the
/// `url-list` as a byte string for one URL and as a list for two) are read by libtorrent, which
/// downloads them from the web seed alone: the `url-list` rqbit writes is one an independent
/// client understands in both forms, and the layout of the files is the one it requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_downloads_rqbit_created_torrents_from_their_web_seeds() -> Result<()> {
    use librqbit::{
        CreateTorrentOptions, TorrentVersion, create_torrent, spawn_utils::BlockingSpawner,
    };

    let name = "created é torrent";
    let files: [(&[&str], usize); 3] = [
        (&["first dir", "é ü ñ.bin"], 40_000),
        (&["plus+percent%.bin"], 20_000),
        (&["a", "b c", "deep.bin"], 33_333),
    ];
    let source = TempDir::new()?;
    let tree = source.path().join(name);
    let mut served = Vec::new();
    for (path, length) in files {
        let bytes: Vec<u8> = (0..length as u32).map(|i| (i % 251) as u8).collect();
        let mut on_disk = tree.clone();
        on_disk.extend(path);
        std::fs::create_dir_all(on_disk.parent().context("no parent")?)?;
        std::fs::write(&on_disk, &bytes)?;
        let mut url_path = vec!["base dir", name];
        url_path.extend(path);
        served.push(WebSeedFile::new(&url_path, bytes));
    }

    for version in [
        TorrentVersion::V1,
        TorrentVersion::V2,
        TorrentVersion::Hybrid,
    ] {
        for second_seed in [false, true] {
            let server = WebSeedServer::bind(Ipv4Addr::LOCALHOST.into(), served.clone()).await?;
            // The second web seed has nothing: it only has to be read.
            let nothing = WebSeedServer::bind(Ipv4Addr::LOCALHOST.into(), Vec::new()).await?;
            let mut urls = vec![server.base_url(&["base dir"])];
            if second_seed {
                urls.push(nothing.base_url(&[]));
            }
            let created = create_torrent(
                &tree,
                CreateTorrentOptions {
                    piece_length: Some(16 * 1024),
                    version,
                    web_seeds: urls.clone(),
                    ..Default::default()
                },
                &BlockingSpawner::new(1),
            )
            .await?;
            let metainfo = created.as_bytes()?;
            ensure!(
                metainfo.windows(8).any(|window| window == b"url-list")
                    && (urls.len() == 1)
                        == metainfo.ends_with(
                            format!("8:url-list{}:{}e", urls[0].len(), urls[0]).as_bytes()
                        ),
                "{version:?}: not the expected form of url-list"
            );

            let mut expected = urls.clone();
            expected.sort();
            let downloaded = libtorrent_downloads(&metainfo, &expected)
                .await
                .with_context(|| format!("{version:?}, {} web seeds", urls.len()))?;
            for (path, length) in files {
                let mut on_disk = downloaded.download_root.join(name);
                on_disk.extend(path);
                let bytes = std::fs::read(&on_disk)
                    .with_context(|| format!("read {}", on_disk.display()))?;
                let expected: Vec<u8> = (0..length as u32).map(|i| (i % 251) as u8).collect();
                ensure!(bytes == expected, "{version:?}: {path:?} differs");
            }
            // What it asked this server for is real files only, and every byte of them.
            let covered: Vec<(Vec<&str>, usize)> = files
                .iter()
                .map(|(path, length)| {
                    let mut full = vec!["base dir", name];
                    full.extend(*path);
                    (full, *length)
                })
                .collect();
            let requests = settled(&server).await?;
            assert_ranges_cover(&requests, &covered)
                .with_context(|| format!("{version:?}, {} web seeds", urls.len()))?;
            downloaded.oracle.shutdown().await?;
        }
    }
    return Ok(());
}
