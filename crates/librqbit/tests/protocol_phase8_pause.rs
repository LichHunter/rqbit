#![allow(clippy::needless_return)]

//! A torrent added paused with all its data on disk, and then unpaused.
//!
//! Reported against a session in another project: a torrent added from a `.torrent` with
//! `AddTorrentOptions { paused: true, overwrite: true, .. }` and then `session.unpause(&handle)`
//! never reached completed.

#[allow(dead_code)]
mod common;

use std::{path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, LocalSession};
use librqbit::{
    AddTorrent, AddTorrentOptions, CreateTorrentOptions, ListenerMode, ManagedTorrent,
    create_torrent, spawn_utils::BlockingSpawner,
};
use librqbit_core::info_hash::TorrentVersion;
use tempfile::TempDir;
use tokio::time::{sleep, timeout};

const NAME: &str = "pauseset";

fn content(len: usize, seed: u32) -> Vec<u8> {
    return (0..len as u32)
        .map(|i| (i.wrapping_mul(7).wrapping_add(seed) % 251) as u8)
        .collect();
}

/// A `.torrent` of a few files with their data in `root`.
async fn make(root: &Path, version: TorrentVersion) -> Result<bytes::Bytes> {
    let dir = root.join(NAME);
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("a.bin"), content(100_000, 1))?;
    std::fs::write(dir.join("b.bin"), content(40_000, 2))?;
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
    return created.as_bytes();
}

async fn add_paused(session: &LocalSession, torrent: bytes::Bytes) -> Result<Arc<ManagedTorrent>> {
    return session
        .add_torrent(
            AddTorrent::from_bytes(torrent),
            Some(AddTorrentOptions {
                paused: true,
                overwrite: true,
                disable_trackers: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("no handle");
}

/// `after_check`: wait for the initial check to end before unpausing. Otherwise unpause as soon as
/// the torrent was added, while it is still being checked.
async fn paused_then_unpaused(version: TorrentVersion, after_check: bool) -> Result<()> {
    let root = TempDir::new()?;
    let torrent = make(root.path(), version).await?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = add_paused(&session, torrent).await?;
    if after_check {
        // The initial check runs, and the torrent stays paused.
        sleep(Duration::from_millis(1000)).await;
        ensure!(
            handle.is_paused() && handle.live().is_none(),
            "{:?}",
            handle.stats()
        );
    }
    session.unpause(&handle).await?;
    timeout(DEADLINE, handle.wait_until_completed())
        .await
        .with_context(|| format!("never completed: {:?}", handle.stats()))??;
    let stats = handle.stats();
    ensure!(
        stats.finished && stats.progress_bytes == stats.total_bytes,
        "{stats:?}"
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v1_paused_with_complete_data_finishes_after_unpause() -> Result<()> {
    return paused_then_unpaused(TorrentVersion::V1, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_paused_with_complete_data_finishes_after_unpause() -> Result<()> {
    return paused_then_unpaused(TorrentVersion::V2, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_paused_with_complete_data_finishes_after_unpause() -> Result<()> {
    return paused_then_unpaused(TorrentVersion::Hybrid, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v1_unpaused_while_still_being_checked_finishes() -> Result<()> {
    return paused_then_unpaused(TorrentVersion::V1, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_unpaused_while_still_being_checked_finishes() -> Result<()> {
    return paused_then_unpaused(TorrentVersion::V2, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_unpaused_while_still_being_checked_finishes() -> Result<()> {
    return paused_then_unpaused(TorrentVersion::Hybrid, false).await;
}
