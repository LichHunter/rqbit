#![allow(clippy::needless_return)]

//! BEP 19 web seeds on the creating side: a torrent that `create_torrent` makes with
//! `CreateTorrentOptions::web_seeds` is downloaded from those web seeds alone, by a client that
//! has no peers and no trackers, for v1, v2 and hybrid torrents, single files and folders.
//! The same options through the HTTP API.
//!
//! What the created bytes look like (string or list, key order, info hash) is checked next to
//! the creation code; here the torrent is used.

#[allow(dead_code)]
mod common;

use std::{path::Path, sync::Arc};

use anyhow::{Context, Result, ensure};
use common::{LocalSession, completed};
use librqbit::{
    AddTorrent, AddTorrentOptions, CreateTorrentOptions, ListenerMode, ManagedTorrent,
    TorrentVersion, create_torrent, spawn_utils::BlockingSpawner, torrent_from_bytes,
};
use librqbit_protocol_test_support::{
    content::deterministic_bytes,
    web_seed::{WebSeedFile, WebSeedServer},
};
use tempfile::TempDir;

const PIECE_LENGTH: u32 = 16384;
const VERSIONS: [TorrentVersion; 3] = [
    TorrentVersion::V1,
    TorrentVersion::V2,
    TorrentVersion::Hybrid,
];

/// The files a test creates a torrent from: the path under the torrent's name and the bytes.
struct Dataset {
    /// The directory that holds the torrent's root (a folder, or the single file).
    parent: TempDir,
    name: &'static str,
    single_file: bool,
    files: Vec<(Vec<&'static str>, Vec<u8>)>,
}

impl Dataset {
    /// A folder: files that start and end inside pieces, a name that needs percent-encoding, a
    /// non-ASCII one, a nested one, and an empty one.
    fn folder() -> Result<Self> {
        let files = vec![
            (vec!["a.bin"], deterministic_bytes(1, 40_000)),
            (vec!["sub dir", "b c.bin"], deterministic_bytes(2, 20_011)),
            (vec!["é+%.bin"], deterministic_bytes(3, 3_000)),
            (vec!["empty.bin"], Vec::new()),
            (vec!["z", "y", "deep.bin"], deterministic_bytes(4, 33_333)),
        ];
        return Self::write("folder torrent", false, files);
    }

    fn single_file() -> Result<Self> {
        let files = vec![(vec!["single.bin"], deterministic_bytes(5, 3 * 16384 + 700))];
        return Self::write("single.bin", true, files);
    }

    fn write(
        name: &'static str,
        single_file: bool,
        files: Vec<(Vec<&'static str>, Vec<u8>)>,
    ) -> Result<Self> {
        let parent = TempDir::new()?;
        for (path, bytes) in &files {
            let mut on_disk = if single_file {
                parent.path().to_owned()
            } else {
                parent.path().join(name)
            };
            on_disk.extend(path);
            std::fs::create_dir_all(on_disk.parent().context("no parent")?)?;
            std::fs::write(on_disk, bytes)?;
        }
        return Ok(Self {
            parent,
            name,
            single_file,
            files,
        });
    }

    /// What `create_torrent` is given.
    fn path(&self) -> std::path::PathBuf {
        return self.parent.path().join(self.name);
    }

    /// A web server that has the files at `prefix`, like a mirror of the torrent.
    async fn serve(&self, prefix: &[&str]) -> Result<WebSeedServer> {
        let files = self
            .files
            .iter()
            .map(|(path, bytes)| {
                let mut url_path: Vec<&str> = prefix.to_vec();
                if !self.single_file {
                    url_path.push(self.name);
                }
                url_path.extend(path);
                return WebSeedFile::new(&url_path, bytes.clone());
            })
            .collect();
        return WebSeedServer::bind(std::net::Ipv4Addr::LOCALHOST.into(), files).await;
    }
}

async fn create(
    dataset: &Dataset,
    version: TorrentVersion,
    web_seeds: Vec<String>,
) -> Result<librqbit::CreateTorrentResult> {
    return create_torrent(
        &dataset.path(),
        CreateTorrentOptions {
            piece_length: Some(PIECE_LENGTH),
            version,
            web_seeds,
            ..Default::default()
        },
        &BlockingSpawner::new(1),
    )
    .await;
}

fn web_seeds_of(handle: &ManagedTorrent) -> Vec<String> {
    return handle
        .shared()
        .web_seeds
        .iter()
        .map(ToString::to_string)
        .collect();
}

/// A fresh session with no tracker, DHT or peer, and the torrent added to it.
async fn add(
    torrent: bytes::Bytes,
    paused: bool,
) -> Result<(LocalSession, TempDir, Arc<ManagedTorrent>)> {
    let root = TempDir::new()?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(torrent),
            Some(AddTorrentOptions {
                disable_trackers: true,
                paused,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("the torrent was not added")?;
    return Ok((session, root, handle));
}

fn verify(dataset: &Dataset, downloaded_root: &Path) -> Result<()> {
    for (path, bytes) in &dataset.files {
        let mut on_disk = downloaded_root.join(dataset.name);
        if !dataset.single_file {
            on_disk.extend(path);
        }
        let got = std::fs::read(&on_disk).with_context(|| format!("reading {on_disk:?}"))?;
        ensure!(&got == bytes, "{path:?} differs");
    }
    return Ok(());
}

/// Creates the torrent with the server's URL, and downloads it in another session that knows
/// nothing else about it.
async fn create_and_download(
    dataset: &Dataset,
    version: TorrentVersion,
    url: impl FnOnce(&WebSeedServer) -> String,
    prefix: &[&str],
) -> Result<()> {
    let server = dataset.serve(prefix).await?;
    let url = url(&server);
    let created = create(dataset, version, vec![url.clone()]).await?;
    let (session, root, handle) = add(created.as_bytes()?, false).await?;
    ensure!(web_seeds_of(&handle) == [url]);
    completed(&handle).await?;
    verify(dataset, root.path())?;

    // Everything came from the web seed, in ranged reads of real content.
    let requests = server.requests();
    ensure!(!requests.is_empty(), "the web seed was never asked");
    for request in &requests {
        ensure!(
            request.method == "GET" && request.status == Some(206),
            "{request:?}"
        );
        ensure!(request.range.is_some() && !request.padding, "{request:?}");
    }
    let received: u64 = requests.iter().map(|request| request.bytes_sent).sum();
    let total: usize = dataset.files.iter().map(|(_, bytes)| bytes.len()).sum();
    ensure!(
        received == total as u64,
        "{received} bytes sent for {total}"
    );
    session.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_created_v1_folder_torrent_downloads_from_its_web_seed_alone() -> Result<()> {
    let dataset = Dataset::folder()?;
    return create_and_download(
        &dataset,
        TorrentVersion::V1,
        |server| server.base_url(&["mirror dir"]),
        &["mirror dir"],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_created_v2_folder_torrent_downloads_from_its_web_seed_alone() -> Result<()> {
    let dataset = Dataset::folder()?;
    return create_and_download(
        &dataset,
        TorrentVersion::V2,
        |server| server.base_url(&["mirror dir"]),
        &["mirror dir"],
    )
    .await;
}

/// The v1 half has padding files after files that end inside a piece: they are not requested
/// (the server counts them), and the bytes around them are right.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_created_hybrid_folder_torrent_downloads_from_its_web_seed_alone() -> Result<()> {
    let dataset = Dataset::folder()?;
    return create_and_download(
        &dataset,
        TorrentVersion::Hybrid,
        |server| server.base_url(&["mirror dir"]),
        &["mirror dir"],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_created_v1_single_file_torrent_downloads_from_its_web_seed_alone() -> Result<()> {
    let dataset = Dataset::single_file()?;
    return create_and_download(
        &dataset,
        TorrentVersion::V1,
        |server| server.base_url(&["m"]),
        &["m"],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_created_v2_single_file_torrent_downloads_from_its_web_seed_alone() -> Result<()> {
    let dataset = Dataset::single_file()?;
    return create_and_download(
        &dataset,
        TorrentVersion::V2,
        |server| server.base_url(&["m"]),
        &["m"],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_created_hybrid_single_file_torrent_downloads_from_its_web_seed_alone() -> Result<()> {
    let dataset = Dataset::single_file()?;
    return create_and_download(
        &dataset,
        TorrentVersion::Hybrid,
        |server| server.base_url(&["m"]),
        &["m"],
    )
    .await;
}

/// A web seed URL without a trailing slash is the file itself, whatever it is called.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_created_single_file_torrent_can_name_the_file_in_its_web_seed() -> Result<()> {
    let dataset = Dataset::single_file()?;
    let server = WebSeedServer::bind(
        std::net::Ipv4Addr::LOCALHOST.into(),
        vec![WebSeedFile::new(
            &["files", "other name.bin"],
            dataset.files[0].1.clone(),
        )],
    )
    .await?;
    let url = server.file_url(&["files", "other name.bin"]);
    for version in VERSIONS {
        server.clear_requests();
        let created = create(&dataset, version, vec![url.clone()]).await?;
        let (session, root, handle) = add(created.as_bytes()?, false).await?;
        ensure!(web_seeds_of(&handle) == std::slice::from_ref(&url));
        completed(&handle).await?;
        verify(&dataset, root.path())?;
        ensure!(server.request_count() > 0);
        session.shutdown().await?;
    }
    return Ok(());
}

/// Several web seeds written as a list: each is in the session's list, and a seed that fails
/// does not stop the download from the one that works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_created_torrent_with_several_web_seeds_uses_the_one_that_works() -> Result<()> {
    let dataset = Dataset::folder()?;
    let working = dataset.serve(&["good"]).await?;
    let broken = WebSeedServer::bind(std::net::Ipv4Addr::LOCALHOST.into(), Vec::new()).await?;
    let urls = vec![broken.base_url(&["nothing"]), working.base_url(&["good"])];
    for version in VERSIONS {
        let created = create(&dataset, version, urls.clone()).await?;
        let (session, root, handle) = add(created.as_bytes()?, false).await?;
        ensure!(web_seeds_of(&handle) == urls);
        completed(&handle).await?;
        verify(&dataset, root.path())?;
        session.shutdown().await?;
    }
    ensure!(working.request_count() > 0);
    return Ok(());
}

/// What a session makes of the created file: the same web seeds, the same info hashes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_lists_the_web_seeds_of_a_created_torrent() -> Result<()> {
    let dataset = Dataset::folder()?;
    let given = [
        "http://127.0.0.1:1/pub/#fragment",
        "https://127.0.0.1:2/files/",
        "http://127.0.0.1:1/pub/",
    ];
    let expected = ["http://127.0.0.1:1/pub/", "https://127.0.0.1:2/files/"];
    for version in VERSIONS {
        let plain = create(&dataset, version, vec![]).await?;
        let created = create(
            &dataset,
            version,
            given.iter().map(|url| (*url).to_owned()).collect(),
        )
        .await?;
        ensure!(created.info_hashes() == plain.info_hashes());
        let (_session, _root, handle) = add(created.as_bytes()?, true).await?;
        ensure!(
            web_seeds_of(&handle) == expected,
            "{:?}",
            web_seeds_of(&handle)
        );
        ensure!(handle.shared().info_hashes == created.info_hashes());
        if version != TorrentVersion::V2 {
            let bytes = created.as_bytes()?;
            let parsed = torrent_from_bytes(&bytes)?;
            ensure!(parsed.url_list.len() == expected.len());
        }
    }
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_web_seed_creates_nothing() -> Result<()> {
    let dataset = Dataset::single_file()?;
    for bad in [
        "ftp://mirror.example/",
        "http://user:pw@mirror.example/",
        "",
    ] {
        let error = create(&dataset, TorrentVersion::V1, vec![bad.to_owned()])
            .await
            .expect_err(bad);
        ensure!(
            error
                .downcast_ref::<librqbit::CreateTorrentError>()
                .is_some(),
            "{bad:?}: {error:#}"
        );
    }
    return Ok(());
}

#[cfg(feature = "http-api")]
mod http_api {
    use std::net::SocketAddr;

    use anyhow::{Context, Result, ensure};
    use librqbit::{
        Session, SessionOptions, TorrentVersion,
        api::Api,
        http_api::{HttpApi, HttpApiOptions},
        torrent_from_bytes,
    };
    use librqbit_dualstack_sockets::TcpListener;
    use reqwest::StatusCode;

    use super::Dataset;

    struct Server {
        addr: SocketAddr,
        task: tokio::task::JoinHandle<()>,
        session: Arc<Session>,
    }

    use std::sync::Arc;

    impl Drop for Server {
        fn drop(&mut self) {
            self.task.abort();
            self.session.cancellation_token().cancel();
        }
    }

    async fn start(allow_create: bool) -> Result<Server> {
        let session = Session::new_with_opts(
            std::env::temp_dir().join("does_not_exist"),
            SessionOptions {
                dht: None,
                persistence: None,
                listen: None,
                disable_local_service_discovery: true,
                disable_trackers: true,
                ..Default::default()
            },
        )
        .await?;
        let api = Api::new(
            session.clone(),
            None,
            #[cfg(feature = "tracing-subscriber-utils")]
            None,
        );
        let http_api = HttpApi::new(
            api,
            Some(HttpApiOptions {
                allow_create,
                ..Default::default()
            }),
        );
        let listener = TcpListener::bind_tcp("127.0.0.1:0".parse()?, Default::default())
            .context("bind the HTTP API listener")?;
        let addr = listener.bind_addr();
        let task = tokio::spawn(async move {
            let _ = http_api.make_http_api_and_run(listener, None).await;
        });
        return Ok(Server {
            addr,
            task,
            session,
        });
    }

    async fn post_create(
        server: &Server,
        path: &std::path::Path,
        query: &[(&str, &str)],
    ) -> Result<reqwest::Response> {
        return Ok(reqwest::Client::new()
            .post(format!("http://{}/torrents/create", server.addr))
            .query(query)
            .body(path.to_str().context("utf-8 path")?.to_owned())
            .send()
            .await?);
    }

    async fn torrent_count(server: &Server) -> Result<usize> {
        let listing: serde_json::Value = reqwest::get(format!("http://{}/torrents", server.addr))
            .await?
            .json()
            .await?;
        return Ok(listing["torrents"]
            .as_array()
            .context("no torrents array")?
            .len());
    }

    fn url_list(torrent: &[u8]) -> Result<Vec<String>> {
        return Ok(torrent_from_bytes(torrent)?
            .url_list
            .iter()
            .map(|url| String::from_utf8_lossy(url.as_ref()).into_owned())
            .collect());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_accepts_repeated_web_seeds_for_every_version() -> Result<()> {
        let dataset = Dataset::folder()?;
        let server = start(true).await?;
        for version in [
            TorrentVersion::V1,
            // The v1 half of a hybrid is what `torrent_from_bytes` reads.
            TorrentVersion::Hybrid,
        ] {
            let version_name = match version {
                TorrentVersion::Hybrid => "hybrid",
                _ => "v1",
            };
            // One URL: written as a byte string.
            let response = post_create(
                &server,
                &dataset.path(),
                &[
                    ("output", "torrent"),
                    ("version", version_name),
                    ("web_seeds", "http://mirror.example/pub/"),
                ],
            )
            .await?;
            ensure!(response.status() == StatusCode::OK, "{}", response.status());
            let one = response.bytes().await?;
            ensure!(url_list(&one)? == ["http://mirror.example/pub/"]);
            ensure!(
                one.ends_with(b"8:url-list26:http://mirror.example/pub/e"),
                "{:?}",
                String::from_utf8_lossy(&one)
            );

            // Two, with a repeat and a fragment: a list of the two different ones.
            let response = post_create(
                &server,
                &dataset.path(),
                &[
                    ("output", "torrent"),
                    ("version", version_name),
                    ("web_seeds", "http://mirror.example/pub/#x"),
                    ("web_seeds", "https://other.example:8443/f/"),
                    ("web_seeds", "http://mirror.example/pub/"),
                ],
            )
            .await?;
            ensure!(response.status() == StatusCode::OK, "{}", response.status());
            let two = response.bytes().await?;
            ensure!(
                url_list(&two)?
                    == [
                        "http://mirror.example/pub/",
                        "https://other.example:8443/f/"
                    ]
            );
        }

        // None: no key, as before.
        let response = post_create(&server, &dataset.path(), &[("output", "torrent")]).await?;
        ensure!(response.status() == StatusCode::OK);
        ensure!(url_list(&response.bytes().await?)?.is_empty());
        return Ok(());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_answers_400_and_names_the_url_and_the_rule_for_a_bad_web_seed() -> Result<()> {
        let dataset = Dataset::folder()?;
        let server = start(true).await?;
        for (url, rule) in [
            ("ftp://mirror.example/", "only http and https"),
            (
                "http://alice:hunter2@mirror.example/",
                "user name or a password",
            ),
            ("", "empty"),
            ("not a url", "not an absolute URL"),
        ] {
            let response = post_create(
                &server,
                &dataset.path(),
                &[("web_seeds", "http://fine.example/"), ("web_seeds", url)],
            )
            .await?;
            ensure!(
                response.status() == StatusCode::BAD_REQUEST,
                "{url:?}: {}",
                response.status()
            );
            let body = response.text().await?;
            ensure!(body.contains("invalid web seed"), "{url:?}: {body}");
            ensure!(body.contains(rule), "{url:?}: {body}");
            ensure!(
                !body.contains("hunter2") && !body.contains("alice"),
                "the password is in the answer: {body}"
            );
        }
        // Too long, and too many.
        let long = format!("http://mirror.example/{}", "a".repeat(3000));
        let response = post_create(&server, &dataset.path(), &[("web_seeds", &long)]).await?;
        ensure!(response.status() == StatusCode::BAD_REQUEST);
        let body = response.text().await?;
        ensure!(body.contains("bytes long") && body.len() < 1000, "{body}");

        let many: Vec<(String, String)> = (0..33)
            .map(|i| ("web_seeds".to_owned(), format!("http://m{i}.example/")))
            .collect();
        let query: Vec<(&str, &str)> = many.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let response = post_create(&server, &dataset.path(), &query).await?;
        ensure!(response.status() == StatusCode::BAD_REQUEST);
        ensure!(response.text().await?.contains("too many web seeds"));

        // Nothing was added by any of it.
        ensure!(torrent_count(&server).await? == 0);
        return Ok(());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_with_web_seeds_serves_the_torrent_with_them() -> Result<()> {
        let dataset = Dataset::single_file()?;
        let server = start(true).await?;
        let response = post_create(
            &server,
            &dataset.path(),
            &[("web_seeds", "http://mirror.example/files/")],
        )
        .await?;
        ensure!(response.status() == StatusCode::OK);
        let info_hash = response
            .headers()
            .get("torrent-info-hash")
            .context("no info hash header")?
            .to_str()?
            .to_owned();
        // The default output is the magnet link, and the torrent the session serves has the
        // web seed.
        ensure!(response.text().await?.contains(&info_hash));
        let served = reqwest::get(format!("http://{}/torrents/0/metadata", server.addr))
            .await?
            .bytes()
            .await?;
        ensure!(url_list(&served)? == ["http://mirror.example/files/"]);
        ensure!(torrent_count(&server).await? == 1);
        return Ok(());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_stays_forbidden_when_not_allowed_whatever_the_web_seeds() -> Result<()> {
        let dataset = Dataset::single_file()?;
        let server = start(false).await?;
        let response = post_create(
            &server,
            &dataset.path(),
            &[("web_seeds", "http://mirror.example/")],
        )
        .await?;
        ensure!(response.status() == StatusCode::FORBIDDEN);
        return Ok(());
    }
}
