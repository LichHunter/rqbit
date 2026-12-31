//! A persisted torrent that cannot be restored stays in the list, in the error state, with the
//! reason, instead of vanishing with a line in the log.

#![allow(clippy::needless_return)]

mod common;

use std::{path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use common::LocalSession;
use librqbit::{
    AddTorrent, AddTorrentOptions, ListenerMode, ManagedTorrent, Session, SessionOptions,
    SessionPersistenceConfig, TorrentStatsState, api::TorrentIdOrHash,
};
use librqbit_protocol_test_support::{fixtures::TorrentFixture, tracker_phase3::Phase3HttpTracker};
use tempfile::TempDir;
use tokio::time::timeout;

async fn session(
    downloads: &Path,
    persistence: &Path,
    disable_trackers: bool,
) -> Result<Arc<Session>> {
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
                disable_trackers,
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
    fixture: TorrentFixture,
}

/// A session that adds one torrent (paused) and stops, so that it is persisted with its file.
async fn saved_torrent(trackers: Vec<String>) -> Result<Saved> {
    let root = TempDir::new()?;
    let downloads = root.path().join("downloads");
    let persistence = root.path().join("session");
    std::fs::create_dir_all(&downloads)?;
    std::fs::create_dir_all(&persistence)?;
    let fixture = TorrentFixture::single_file("saved.bin", 77, 4 * 16384, 16384)?;
    let session = session(&downloads, &persistence, true).await?;
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                paused: true,
                disable_trackers: true,
                trackers: (!trackers.is_empty()).then_some(trackers),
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
        fixture,
    });
}

fn listed(session: &Session) -> Vec<(usize, Arc<ManagedTorrent>)> {
    return session.with_torrents(|torrents| {
        return torrents.map(|(id, t)| (id, t.clone())).collect();
    });
}

/// Restarts, and waits for the torrents restored from a magnet link to be added or listed.
async fn restart(saved: &Saved) -> Result<Arc<Session>> {
    let session = session(&saved.downloads, &saved.persistence, true).await?;
    session.wait_for_restore().await;
    return Ok(session);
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
    let saved = saved_torrent(Vec::new()).await?;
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
    let saved = saved_torrent(Vec::new()).await?;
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
    let saved = saved_torrent(Vec::new()).await?;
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
    let saved = saved_torrent(Vec::new()).await?;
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

/// A torrent that has a tracker, whose saved file is empty: restoring falls back to a magnet,
/// and a magnet is added only once its metadata is found. The tracker is up and has no peers,
/// so it is never found. Starting the session must not wait for that.
///
/// Reproduces i-tl45fyg3: the start is still pending when the tracker has been asked for
/// peers, and it stays so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_does_not_wait_for_a_magnet_that_cannot_resolve() -> Result<()> {
    let tracker = Phase3HttpTracker::bind(std::net::Ipv4Addr::LOCALHOST.into(), Vec::new()).await?;
    let saved = saved_torrent(vec![tracker.url()]).await?;

    // Control: with the file intact the same restart, tracker on, is not held up by anything.
    // It runs on a copy: a restart rewrites what is stored.
    let copy = saved.persistence.with_file_name("session-copy");
    std::fs::create_dir_all(&copy)?;
    for entry in std::fs::read_dir(&saved.persistence)? {
        let entry = entry?;
        std::fs::copy(entry.path(), copy.join(entry.file_name()))?;
    }
    let control = timeout(
        Duration::from_secs(10),
        session(&saved.downloads, &copy, false),
    )
    .await
    .context("the control start, with the file intact, did not finish")??;
    ensure!(listed(&control).len() == 1);
    control.stop().await;

    std::fs::write(&saved.file, b"")?;

    let mut starting = tokio::spawn({
        let (downloads, persistence) = (saved.downloads.clone(), saved.persistence.clone());
        async move { session(&downloads, &persistence, false).await }
    });
    match timeout(Duration::from_secs(10), &mut starting).await {
        Ok(started) => {
            started??.stop().await;
            return Ok(());
        }
        Err(_) => {
            starting.abort();
            anyhow::bail!(
                "the session was still starting after 10 s; its tracker had been asked for peers {} times",
                tracker.announce_count()
            );
        }
    }
}

/// Trackers given when a torrent is added (they are not in its metainfo) are part of it: they
/// must still be there after a restart that restores it from its saved file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trackers_added_with_a_torrent_survive_a_restart() -> Result<()> {
    let tracker_url = "http://127.0.0.1:9/announce".to_owned();
    let saved = saved_torrent(vec![tracker_url.clone()]).await?;
    let session = restart(&saved).await?;
    let torrents = listed(&session);
    ensure!(torrents.len() == 1, "{} torrents listed", torrents.len());
    let trackers: Vec<String> = torrents[0]
        .1
        .shared()
        .trackers
        .iter()
        .map(|tracker| tracker.to_string())
        .collect();
    session.stop().await;
    ensure!(
        trackers.contains(&tracker_url),
        "after the restart its trackers are {trackers:?}"
    );
    return Ok(());
}

/// The other half of not waiting: when the metadata does arrive, the torrent is added under the
/// id it has in the store, from the magnet, with the trackers it had.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_magnet_that_resolves_after_the_start_is_added_under_its_stored_id() -> Result<()> {
    let tracker = Phase3HttpTracker::bind(std::net::Ipv4Addr::LOCALHOST.into(), Vec::new()).await?;
    let saved = saved_torrent(vec![tracker.url()]).await?;
    std::fs::write(&saved.file, b"")?;

    let seed_root = TempDir::new()?;
    saved.fixture.write_seed(seed_root.path())?;
    let seed_session = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
    seed_session.seed(&saved.fixture).await?;
    tracker.set_peers(vec![
        seed_session
            .listen_addr()
            .context("the seed is not listening")?,
    ])?;

    let session = session(&saved.downloads, &saved.persistence, false).await?;
    timeout(Duration::from_secs(30), session.wait_for_restore())
        .await
        .context("the magnet was not resolved from the seed")?;

    let torrents = listed(&session);
    ensure!(torrents.len() == 1, "{} torrents listed", torrents.len());
    let (id, handle) = &torrents[0];
    ensure!(*id == saved.id, "added as {id}, stored as {}", saved.id);
    ensure!(
        handle
            .with_metadata(|metadata| metadata.name.is_some())
            .is_ok(),
        "no metadata"
    );
    ensure!(
        !matches!(handle.stats().state, TorrentStatsState::Error),
        "in the error state: {:?}",
        handle.stats().error
    );
    session.stop().await;
    seed_session.shutdown().await?;
    return Ok(());
}
