//! A persisted torrent that cannot be restored stays in the list, in the error state, with the
//! reason, instead of vanishing with a line in the log.

#![allow(clippy::needless_return)]

use std::{path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use librqbit::{
    AddTorrent, AddTorrentOptions, ManagedTorrent, Session, SessionOptions,
    SessionPersistenceConfig, TorrentStatsState, api::TorrentIdOrHash,
};
use librqbit_protocol_test_support::fixtures::TorrentFixture;
use tempfile::TempDir;
use tokio::time::timeout;

async fn session(downloads: &Path, persistence: &Path) -> Result<Arc<Session>> {
    return timeout(
        Duration::from_secs(30),
        Session::new_with_opts(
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
        ),
    )
    .await
    .context("session initialization timed out")?;
}

struct Saved {
    _root: TempDir,
    downloads: std::path::PathBuf,
    persistence: std::path::PathBuf,
    id: usize,
    /// The saved `.torrent` file, and what it held.
    file: std::path::PathBuf,
    original: Vec<u8>,
}

/// A session that adds one torrent (paused) and stops, so that it is persisted with its file.
async fn saved_torrent() -> Result<Saved> {
    let root = TempDir::new()?;
    let downloads = root.path().join("downloads");
    let persistence = root.path().join("session");
    std::fs::create_dir_all(&downloads)?;
    std::fs::create_dir_all(&persistence)?;
    let fixture = TorrentFixture::single_file("saved.bin", 77, 4 * 16384, 16384)?;
    let session = session(&downloads, &persistence).await?;
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                paused: true,
                disable_trackers: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("missing torrent handle")?;
    let id = handle.id();
    let file = persistence.join(format!("{:?}.torrent", handle.info_hash()));
    session.stop().await;
    let original = std::fs::read(&file).context("the torrent file was not saved")?;
    ensure!(!original.is_empty(), "the saved torrent file is empty");
    return Ok(Saved {
        _root: root,
        downloads,
        persistence,
        id,
        file,
        original,
    });
}

fn listed(session: &Session) -> Vec<(usize, Arc<ManagedTorrent>)> {
    return session.with_torrents(|torrents| {
        return torrents.map(|(id, t)| (id, t.clone())).collect();
    });
}

async fn restart(saved: &Saved) -> Result<Arc<Session>> {
    return session(&saved.downloads, &saved.persistence).await;
}

fn the_error_of(handle: &Arc<ManagedTorrent>) -> Result<String> {
    let stats = handle.stats();
    ensure!(
        matches!(stats.state, TorrentStatsState::Error),
        "state {:?}",
        stats.state
    );
    return stats.error.context("an error state without a reason");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_empty_torrent_file_leaves_the_torrent_listed_with_the_reason() -> Result<()> {
    let saved = saved_torrent().await?;
    std::fs::write(&saved.file, b"")?;

    let session = restart(&saved).await?;
    let torrents = listed(&session);
    ensure!(torrents.len() == 1, "{} torrents listed", torrents.len());
    ensure!(torrents[0].0 == saved.id, "id {}", torrents[0].0);
    let error = the_error_of(&torrents[0].1)?;
    ensure!(
        error.contains("is empty"),
        "the reason does not name the empty file: {error}"
    );
    session.stop().await;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_corrupt_torrent_file_leaves_the_torrent_listed_with_the_reason() -> Result<()> {
    let saved = saved_torrent().await?;
    std::fs::write(&saved.file, b"this is not a torrent")?;

    let session = restart(&saved).await?;
    let torrents = listed(&session);
    ensure!(torrents.len() == 1, "{} torrents listed", torrents.len());
    let error = the_error_of(&torrents[0].1)?;
    ensure!(
        error.contains("error decoding torrent"),
        "the reason does not say that the torrent could not be decoded: {error}"
    );
    session.stop().await;
    return Ok(());
}

/// Listing the failure must not touch what is stored: once the file is back, the next start
/// restores the torrent as if nothing had happened.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stored_entry_survives_so_a_repaired_file_restores_the_torrent() -> Result<()> {
    let saved = saved_torrent().await?;
    std::fs::write(&saved.file, b"")?;
    let session = restart(&saved).await?;
    ensure!(listed(&session).len() == 1);
    session.stop().await;

    std::fs::write(&saved.file, &saved.original)?;
    let session = restart(&saved).await?;
    let torrents = listed(&session);
    ensure!(torrents.len() == 1, "{} torrents listed", torrents.len());
    ensure!(torrents[0].0 == saved.id);
    let stats = torrents[0].1.stats();
    ensure!(
        !matches!(stats.state, TorrentStatsState::Error),
        "still failed: {:?}",
        stats.error
    );
    session.stop().await;
    return Ok(());
}

/// The user's ways out of a listed failure: starting it says why it cannot, and deleting it
/// removes it, with what was stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listed_failure_cannot_be_started_and_can_be_deleted() -> Result<()> {
    let saved = saved_torrent().await?;
    std::fs::write(&saved.file, b"")?;
    let session = restart(&saved).await?;
    let handle = listed(&session).remove(0).1;

    let started = session.unpause(&handle).await;
    ensure!(started.is_err(), "a torrent without metadata was started");
    ensure!(
        the_error_of(&handle).is_ok(),
        "starting it changed its state"
    );

    session
        .delete(TorrentIdOrHash::Id(saved.id), true)
        .await
        .context("deleting the listed failure")?;
    ensure!(listed(&session).is_empty());
    session.stop().await;

    let session = restart(&saved).await?;
    ensure!(
        listed(&session).is_empty(),
        "the deleted torrent came back after a restart"
    );
    session.stop().await;
    return Ok(());
}
