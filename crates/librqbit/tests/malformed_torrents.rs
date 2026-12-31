#![allow(clippy::needless_return)]

//! Hostile `.torrent` files through `Session::add_torrent`: each must be refused with an error
//! (not a panic, not an abort, not a huge allocation), leave nothing in the session, and leave
//! the session able to add and finish a good torrent afterwards.
//!
//! The v1 table is the one the `librqbit_core` tests run through its parser, here through the
//! whole add path. Hybrid and v2 torrents are made with `create_torrent` and then broken.

#[path = "../../librqbit_core/tests/malformed_v1/cases.rs"]
mod cases;
#[allow(dead_code)]
mod common;

use std::{path::Path, sync::Arc};

use anyhow::{Context, Result, bail, ensure};
use cases::{Refusal, accepted, malformed};
use common::{LocalSession, completed};
use librqbit::{
    AddTorrent, AddTorrentOptions, CreateTorrentOptions, ListenerMode, create_torrent,
    spawn_utils::BlockingSpawner,
};
use librqbit_core::info_hash::TorrentVersion;
use librqbit_protocol_test_support::fixtures::TorrentFixture;
use tempfile::TempDir;

fn options(list_only: bool) -> AddTorrentOptions {
    return AddTorrentOptions {
        disable_trackers: true,
        paused: true,
        list_only,
        ..Default::default()
    };
}

/// `Session::add_torrent` in its own task, so that a panic in it is a result here and not an
/// unwind through the test.
async fn add(
    session: &LocalSession,
    torrent: Vec<u8>,
    list_only: bool,
) -> Result<librqbit::AddTorrentResponse> {
    let session = Arc::clone(session);
    let joined = tokio::spawn(async move {
        session
            .add_torrent(AddTorrent::from_bytes(torrent), Some(options(list_only)))
            .await
    })
    .await;
    return match joined {
        Ok(result) => result,
        Err(e) if e.is_panic() => bail!("add_torrent PANICKED"),
        Err(e) => bail!("add_torrent task failed: {e}"),
    };
}

fn torrent_count(session: &LocalSession) -> usize {
    return session.with_torrents(|torrents| torrents.count());
}

/// The session still works: a good torrent is added and downloads (it is complete already, the
/// data is on disk).
async fn assert_session_still_works(session: &LocalSession, root: &Path) -> Result<()> {
    let fixture = TorrentFixture::single_file("still-works.bin", 7, 40_000, 16384)?;
    fixture.write_seed(root)?;
    let handle = session.seed(&fixture).await?;
    completed(&handle).await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread")]
async fn every_malformed_v1_torrent_is_refused_and_the_session_survives() -> Result<()> {
    let root = TempDir::new()?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;

    let mut failures = Vec::new();
    for case in malformed() {
        for list_only in [false, true] {
            match add(&session, case.torrent.clone(), list_only).await {
                Ok(_) => failures.push(format!("{} (list_only={list_only}): added", case.name)),
                Err(e) => match case.refusal {
                    Refusal::Validate(check, what) => {
                        let matches = e.chain().any(|source| {
                            source
                                .downcast_ref::<librqbit_core::Error>()
                                .is_some_and(check)
                        });
                        if !matches {
                            failures.push(format!(
                                "{} (list_only={list_only}): expected {what}, got {e:#}",
                                case.name
                            ));
                        }
                    }
                    Refusal::Parse => {}
                },
            }
        }
    }
    ensure!(failures.is_empty(), "\n{}", failures.join("\n"));
    ensure!(
        torrent_count(&session) == 0,
        "a refused torrent was registered"
    );

    assert_session_still_works(&session, root.path()).await?;
    session.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread")]
async fn v1_torrents_on_the_boundary_are_added() -> Result<()> {
    let root = TempDir::new()?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let cases = accepted();
    for (index, case) in cases.iter().enumerate() {
        // They all hold a file called `a`: each gets a folder of its own.
        let output_folder = root.path().join(format!("case-{index}"));
        session
            .add_torrent(
                AddTorrent::from_bytes(case.torrent.clone()),
                Some(AddTorrentOptions {
                    output_folder: Some(output_folder.to_string_lossy().into_owned()),
                    ..options(false)
                }),
            )
            .await
            .with_context(|| format!("{}: refused", case.name))?;
    }
    ensure!(
        torrent_count(&session) == cases.len(),
        "{} torrents added, {} expected",
        torrent_count(&session),
        cases.len()
    );
    session.shutdown().await?;
    return Ok(());
}

// Hybrid and v2 torrents.

const NAME: &str = "broken";

/// A torrent of three files (100 KB, four 32 KiB pieces) in `version`.
async fn created(root: &Path, version: TorrentVersion) -> Result<Vec<u8>> {
    let dir = root.join(NAME);
    std::fs::create_dir_all(&dir)?;
    for (name, len) in [("a.bin", 40_000usize), ("b.bin", 35_000), ("c.bin", 25_000)] {
        std::fs::write(dir.join(name), vec![len as u8; len])?;
    }
    let created = create_torrent(
        &dir,
        CreateTorrentOptions {
            name: Some(NAME),
            piece_length: Some(32768),
            version,
            ..Default::default()
        },
        &BlockingSpawner::new(1),
    )
    .await?;
    return Ok(created.as_bytes()?.to_vec());
}

fn find(haystack: &[u8], needle: &[u8]) -> Result<usize> {
    return haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .with_context(|| {
            format!(
                "{:?} is not in the torrent",
                String::from_utf8_lossy(needle)
            )
        });
}

/// The torrent with its `piece length` written as `piece_length`.
fn with_piece_length(torrent: &[u8], piece_length: &str) -> Result<Vec<u8>> {
    let key = b"12:piece lengthi32768e";
    let at = find(torrent, key)?;
    let mut out = torrent[..at].to_vec();
    out.extend_from_slice(format!("12:piece lengthi{piece_length}e").as_bytes());
    out.extend_from_slice(&torrent[at + key.len()..]);
    return Ok(out);
}

/// Where the v1 `pieces` string is: the offset of its length prefix, its length, the offset of
/// its first byte.
fn pieces_at(torrent: &[u8]) -> Result<(usize, usize, usize)> {
    let at = find(torrent, b"6:pieces")? + b"6:pieces".len();
    let colon = at
        + torrent[at..]
            .iter()
            .position(|b| *b == b':')
            .context("no colon")?;
    let len: usize = std::str::from_utf8(&torrent[at..colon])?.parse()?;
    return Ok((at, len, colon + 1));
}

fn pieces_len(torrent: &[u8]) -> Result<usize> {
    return Ok(pieces_at(torrent)?.1);
}

/// The torrent with its v1 `pieces` string made `len` bytes long: cut, or padded with zeros.
fn with_pieces_len(torrent: &[u8], len: usize) -> Result<Vec<u8>> {
    let (at, old_len, start) = pieces_at(torrent)?;
    let mut pieces = torrent[start..start + old_len].to_vec();
    pieces.resize(len, 0);
    let mut out = torrent[..at].to_vec();
    out.extend_from_slice(format!("{len}:").as_bytes());
    out.extend_from_slice(&pieces);
    out.extend_from_slice(&torrent[start + old_len..]);
    return Ok(out);
}

#[tokio::test(flavor = "multi_thread")]
async fn broken_hybrid_torrents_are_refused() -> Result<()> {
    let root = TempDir::new()?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let data = TempDir::new()?;
    let good = created(data.path(), TorrentVersion::Hybrid).await?;
    let hashes_len = pieces_len(&good)?;
    ensure!(
        hashes_len >= 4 * 20 && hashes_len % 20 == 0,
        "unexpected hybrid layout: {hashes_len} bytes of hashes"
    );

    let cases = [
        ("piece length 0", with_piece_length(&good, "0")?),
        ("piece length 20000", with_piece_length(&good, "20000")?),
        (
            "piece length 3 GiB",
            with_piece_length(&good, "3221225472")?,
        ),
        (
            "piece length 2 GiB",
            with_piece_length(&good, "2147483648")?,
        ),
        ("piece length -1", with_piece_length(&good, "-1")?),
        ("a hash too few", with_pieces_len(&good, hashes_len - 20)?),
        ("a hash too many", with_pieces_len(&good, hashes_len + 20)?),
        ("a byte too many", with_pieces_len(&good, hashes_len + 1)?),
        ("a byte too few", with_pieces_len(&good, hashes_len - 1)?),
        ("no hashes", with_pieces_len(&good, 0)?),
    ];
    for (name, torrent) in cases {
        if add(&session, torrent, false).await.is_ok() {
            bail!("{name}: the hybrid torrent was added");
        }
    }
    ensure!(torrent_count(&session) == 0);

    // The untouched torrent is fine, so it is the breakage that is refused.
    add(&session, good, false)
        .await
        .context("the unbroken hybrid torrent")?;
    assert_session_still_works(&session, root.path()).await?;
    session.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread")]
async fn broken_v2_torrents_are_refused() -> Result<()> {
    let root = TempDir::new()?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let data = TempDir::new()?;
    let good = created(data.path(), TorrentVersion::V2).await?;
    for (name, torrent) in [
        ("piece length 0", with_piece_length(&good, "0")?),
        ("piece length 20000", with_piece_length(&good, "20000")?),
        (
            "piece length 2 GiB",
            with_piece_length(&good, "2147483648")?,
        ),
        ("piece length -1", with_piece_length(&good, "-1")?),
    ] {
        if add(&session, torrent, false).await.is_ok() {
            bail!("{name}: the v2 torrent was added");
        }
    }
    ensure!(torrent_count(&session) == 0);
    add(&session, good, false)
        .await
        .context("the unbroken v2 torrent")?;
    session.shutdown().await?;
    return Ok(());
}

/// A v2-only torrent of `files` files of `length` bytes each, 1 GiB pieces, no piece layers.
fn v2_torrent(files: usize, length: u64) -> Vec<u8> {
    let mut tree = Vec::new();
    for index in 0..files {
        let name = format!("f{index:02}");
        tree.extend_from_slice(
            format!(
                "{}:{name}d0:d6:lengthi{length}e11:pieces root32:",
                name.len()
            )
            .as_bytes(),
        );
        tree.extend_from_slice(&[index as u8 + 1; 32]);
        tree.extend_from_slice(b"ee");
    }
    let mut out = b"d4:infod9:file treed".to_vec();
    out.extend_from_slice(&tree);
    out.extend_from_slice(b"e12:meta versioni2e4:name1:t12:piece lengthi1073741824eee");
    return out;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_v2_torrent_with_more_than_u32_max_chunks_is_refused() -> Result<()> {
    let root = TempDir::new()?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    // 16383 pieces of 1 GiB in each file, the most a file may span, are 2^30 chunks. Four files
    // are just under u32::MAX chunks, five are over.
    let length = 16383u64 << 30;
    // Only listed: a torrent this size takes a bitfield of 512 MiB for its chunks.
    add(&session, v2_torrent(4, length), true)
        .await
        .context("four files of 16 TiB fit")?;
    let err = add(&session, v2_torrent(5, length), true)
        .await
        .err()
        .context("five files were accepted")?;
    ensure!(
        err.chain().any(|source| matches!(
            source.downcast_ref::<librqbit_core::Error>(),
            Some(librqbit_core::Error::BadTorrentTooManyChunks { .. })
        )),
        "unexpected error: {err:#}"
    );
    ensure!(torrent_count(&session) == 0);
    session.shutdown().await?;
    return Ok(());
}

/// A saved `.torrent` file that has become hostile (the disk is not trusted either) is listed
/// with the reason when the session restarts, and does not stop it from starting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_torrent_with_a_piece_length_of_zero_is_listed_with_the_reason() -> Result<()> {
    use librqbit::{Session, SessionOptions, SessionPersistenceConfig, TorrentStatsState};

    async fn session(downloads: &Path, persistence: &Path) -> Result<Arc<Session>> {
        return Session::new_with_opts(
            downloads.to_owned(),
            SessionOptions {
                dht: None,
                persistence: Some(SessionPersistenceConfig::Json {
                    folder: Some(persistence.to_owned()),
                }),
                listen: None,
                disable_trackers: true,
                disable_local_service_discovery: true,
                ..Default::default()
            },
        )
        .await;
    }

    let root = TempDir::new()?;
    let downloads = root.path().join("downloads");
    let persistence = root.path().join("session");
    std::fs::create_dir_all(&downloads)?;
    std::fs::create_dir_all(&persistence)?;
    let fixture = TorrentFixture::single_file("saved.bin", 5, 4 * 16384, 16384)?;
    let first = session(&downloads, &persistence).await?;
    let handle = first
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(options(false)),
        )
        .await?
        .into_handle()
        .context("missing torrent handle")?;
    let file = persistence.join(format!("{:?}.torrent", handle.info_hash()));
    first.stop().await;

    std::fs::write(&file, cases::single("0", "65536", &cases::hashes(4)))?;
    let second = session(&downloads, &persistence).await?;
    second.wait_for_restore().await;
    let torrents: Vec<_> =
        second.with_torrents(|torrents| torrents.map(|(_, t)| t.clone()).collect());
    ensure!(torrents.len() == 1, "{} torrents listed", torrents.len());
    let stats = torrents[0].stats();
    ensure!(
        matches!(stats.state, TorrentStatsState::Error),
        "state {:?}",
        stats.state
    );
    let error = stats.error.context("an error state without a reason")?;
    ensure!(
        error.contains("piece length of 0"),
        "unexpected reason: {error}"
    );
    second.stop().await;
    return Ok(());
}
