#![allow(clippy::needless_return)]

//! A torrent added paused and then unpaused must announce to its trackers. For a session
//! with no listener and no DHT that announce is the only way to find a peer.

use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use librqbit::{AddTorrent, AddTorrentOptions, Session, SessionOptions};
use librqbit_protocol_test_support::{
    fixtures::TorrentFixture,
    tracker_phase3::{AnnounceEvent, Phase3HttpTracker},
};
use tempfile::TempDir;
use tokio::time::{sleep, timeout};

const DEADLINE: Duration = Duration::from_secs(20);

async fn outbound_only_session(root: &std::path::Path) -> Result<Arc<Session>> {
    return Session::new_with_opts(
        root.to_owned(),
        SessionOptions {
            dht: None,
            persistence: None,
            disable_local_service_discovery: true,
            ipv4_only: true,
            listen: None,
            ..Default::default()
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unpaused_outbound_only_torrent_announces() -> Result<()> {
    let root = TempDir::new()?;
    let tracker = Phase3HttpTracker::bind(Ipv4Addr::LOCALHOST.into(), vec![]).await?;
    let fixture =
        TorrentFixture::single_file("unpause-announce.bin", 77, 256 * 1024 + 13, 16 * 1024)?
            .with_announce(&tracker.url());

    let session = outbound_only_session(root.path()).await?;
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                paused: true,
                overwrite: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("torrent handle")?;

    // Let the initial check finish so that unpause starts from a settled paused torrent.
    sleep(Duration::from_millis(500)).await;
    ensure!(
        handle.is_paused() && handle.live().is_none(),
        "torrent should still be paused: {:?}",
        handle.stats()
    );
    ensure!(
        tracker.announces().is_empty(),
        "a paused torrent must not announce, got {}",
        tracker.announces().len()
    );

    session.unpause(&handle).await?;

    timeout(DEADLINE, async {
        while !tracker
            .announces()
            .iter()
            .any(|a| a.event == AnnounceEvent::Started)
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .with_context(|| {
        format!(
            "unpaused torrent never announced; announces={} stats={:?}",
            tracker.announces().len(),
            handle.stats()
        )
    })?;

    session.stop().await;
    tracker.shutdown().await?;
    return Ok(());
}
