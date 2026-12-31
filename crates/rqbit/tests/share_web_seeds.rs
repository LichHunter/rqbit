//! `rqbit share --web-seed`, through the real binary: the torrent it creates and serves has the
//! web seeds in its `url-list` and the info hash it has without them, and a bad web seed stops
//! it before anything is started.

use std::{path::Path, process::Stdio, time::Duration};

use anyhow::{Context, Result, ensure};
use librqbit::torrent_from_bytes;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, ChildStdout, Command},
    time::timeout,
};

/// A safety net for a hang, not something the tests wait for.
const DEADLINE: Duration = Duration::from_secs(60);

/// A running `rqbit share`, stopped when dropped.
struct Share {
    _child: Child,
    _lines: tokio::io::Lines<BufReader<ChildStdout>>,
    api: String,
    info_hash: String,
}

async fn share(path: &Path, arguments: &[&str]) -> Result<Share> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rqbit"))
        .args([
            "--disable-dht",
            "--disable-upnp-port-forward",
            "--listen-ip",
            "127.0.0.1",
            "-v",
            "info",
            "--http-api-listen-addr",
            "127.0.0.1:0",
            "share",
        ])
        .arg(path)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stdout.take().context("no stdout")?).lines();
    let mut api = None;
    let info_hash = timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if let Some((_, rest)) = line.split_once("started HTTP API at ") {
                api = Some(
                    rest.chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || ":/.[]".contains(*c))
                        .collect::<String>(),
                );
            }
            if let Some((_, magnet)) = line.split_once("share this magnet link: ") {
                let (_, hash) = magnet
                    .split_once("btih:")
                    .context("a magnet without btih")?;
                return Ok(hash.chars().take(40).collect::<String>());
            }
        }
        anyhow::bail!("rqbit exited before it printed the magnet link")
    })
    .await
    .context("rqbit did not print the magnet link")??;
    Ok(Share {
        _child: child,
        _lines: lines,
        api: api.context("rqbit did not say where its API is")?,
        info_hash,
    })
}

impl Share {
    /// The `.torrent` that the running rqbit has for the torrent it created.
    async fn torrent_file(&self) -> Result<Vec<u8>> {
        let response = reqwest::get(format!("{}/torrents/0/metadata", self.api)).await?;
        ensure!(response.status().is_success(), "{}", response.status());
        Ok(response.bytes().await?.to_vec())
    }
}

fn web_seeds_of(torrent_file: &[u8]) -> Result<Vec<String>> {
    Ok(torrent_from_bytes(torrent_file)?
        .url_list
        .iter()
        .map(|url| String::from_utf8_lossy(url.as_ref()).into_owned())
        .collect())
}

fn dataset() -> Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("dataset");
    std::fs::create_dir_all(root.join("sub"))?;
    std::fs::write(root.join("a.bin"), vec![7u8; 40_000])?;
    std::fs::write(root.join("sub/b.bin"), vec![9u8; 3_000])?;
    Ok(dir)
}

#[tokio::test]
async fn share_writes_the_web_seeds_into_the_url_list_and_keeps_the_info_hash() -> Result<()> {
    let dir = dataset()?;
    let root = dir.path().join("dataset");

    let plain = share(&root, &[]).await?;
    assert!(web_seeds_of(&plain.torrent_file().await?)?.is_empty());

    let one = share(&root, &["--web-seed", "http://mirror.example/pub/"]).await?;
    assert_eq!(one.info_hash, plain.info_hash);
    let file = one.torrent_file().await?;
    assert_eq!(web_seeds_of(&file)?, ["http://mirror.example/pub/"]);
    // One web seed is the byte string form of BEP 19.
    let key = b"8:url-list26:http://mirror.example/pub/e";
    assert!(file.ends_with(key), "{:?}", String::from_utf8_lossy(&file));

    let two = share(
        &root,
        &[
            "--web-seed",
            "http://mirror.example/pub/#ignored",
            "--web-seed",
            "https://other.example:8443/files/",
            "--web-seed",
            "http://mirror.example/pub/",
        ],
    )
    .await?;
    assert_eq!(two.info_hash, plain.info_hash);
    assert_eq!(
        web_seeds_of(&two.torrent_file().await?)?,
        [
            "http://mirror.example/pub/",
            "https://other.example:8443/files/"
        ]
    );
    Ok(())
}

#[tokio::test]
async fn share_writes_the_web_seeds_of_a_hybrid_torrent_and_a_single_file() -> Result<()> {
    let dir = dataset()?;
    let root = dir.path().join("dataset");
    let hybrid = share(&root, &["--hybrid", "--web-seed", "http://mirror.example/"]).await?;
    assert_eq!(
        web_seeds_of(&hybrid.torrent_file().await?)?,
        ["http://mirror.example/"]
    );

    let single = share(
        &root.join("a.bin"),
        &["--web-seed", "http://mirror.example/a.bin"],
    )
    .await?;
    assert_eq!(
        web_seeds_of(&single.torrent_file().await?)?,
        ["http://mirror.example/a.bin"]
    );
    Ok(())
}

/// What the binary prints and how it exits, run to the end.
async fn share_fails(arguments: &[&str]) -> Result<(Option<i32>, String, String)> {
    let dir = dataset()?;
    let output = timeout(
        DEADLINE,
        Command::new(env!("CARGO_BIN_EXE_rqbit"))
            .args(["--disable-dht", "share"])
            .arg(dir.path().join("dataset"))
            .args(arguments)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .context("rqbit did not exit")??;
    ensure!(!output.status.success(), "rqbit shared with {arguments:?}");
    Ok((
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

#[tokio::test]
async fn share_refuses_a_bad_web_seed_before_it_starts_anything() -> Result<()> {
    for (value, rule) in [
        ("ftp://mirror.example/", "only http and https"),
        (
            "http://user:secret@mirror.example/",
            "user name or a password",
        ),
        ("", "empty"),
    ] {
        let (code, stdout, stderr) = share_fails(&["--web-seed", value]).await?;
        // clap's own exit code for an invalid argument.
        assert_eq!(code, Some(2), "{value:?}: {stderr}");
        assert!(stderr.contains("--web-seed"), "{value:?}: {stderr}");
        assert!(stderr.contains(rule), "{value:?}: {stderr}");
        assert!(stdout.is_empty(), "{value:?}: started: {stdout}");
    }
    Ok(())
}

#[tokio::test]
async fn share_refuses_too_many_web_seeds_before_it_starts_a_session() -> Result<()> {
    let urls: Vec<String> = (0..33)
        .map(|i| format!("http://mirror{i}.example/"))
        .collect();
    let mut arguments = Vec::new();
    for url in &urls {
        arguments.push("--web-seed");
        arguments.push(url.as_str());
    }
    let (code, stdout, stderr) = share_fails(&arguments).await?;
    // rqbit logs its fatal error, to stdout like the rest of its log.
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        stdout.contains("invalid --web-seed") && stdout.contains("too many web seeds"),
        "{stdout}{stderr}"
    );
    assert!(
        !stdout.contains("Listening on") && !stdout.contains("share this magnet link"),
        "started anyway: {stdout}"
    );
    Ok(())
}
