#![allow(clippy::needless_return)]

mod common;

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, LocalSession, completed};
use librqbit::{AddTorrent, AddTorrentOptions, ListenerMode};
use librqbit_protocol_test_support::{
    fixtures::TorrentFixture,
    tracker::{AnnounceEvent, HttpTracker, UdpTracker},
};
use tempfile::TempDir;
use tokio::time::timeout;

async fn transfer(mode: ListenerMode, metadata_exchange: bool) -> Result<()> {
    let fixture = TorrentFixture::single_file("payload.bin", 7, 96 * 1024 + 13, 16 * 1024)?;
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    fixture.write_seed(seed_root.path())?;
    let seeder = LocalSession::new(seed_root.path(), mode, false).await?;
    let seed = seeder.seed(&fixture).await?;
    let seed_address = seeder.listen_addr().context("missing seed listener")?;
    let downloader = LocalSession::new(download_root.path(), mode, false).await?;
    let torrent = if metadata_exchange {
        AddTorrent::from_url(format!(
            "magnet:?xt=urn:btih:{}",
            hex::encode(fixture.info_hash)
        ))
    } else {
        AddTorrent::from_bytes(fixture.metainfo.clone())
    };
    let download = timeout(
        DEADLINE,
        downloader.add_torrent(
            torrent,
            Some(AddTorrentOptions {
                initial_peers: Some(vec![seed_address]),
                ..Default::default()
            }),
        ),
    )
    .await
    .context("adding local torrent timed out")??
    .into_handle()
    .context("missing download handle")?;
    completed(&download).await?;
    fixture.verify(&tokio::fs::read(download_root.path().join(&fixture.name)).await?)?;
    ensure!(download.info_hash().0 == fixture.info_hash);
    ensure!(seed.info_hash() == download.info_hash());
    downloader.shutdown().await?;
    seeder.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_transfer_verifies_content() -> Result<()> {
    return transfer(ListenerMode::TcpOnly, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn utp_transfer_verifies_content() -> Result<()> {
    return transfer(ListenerMode::UtpOnly, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_metadata_exchange_verifies_content() -> Result<()> {
    return transfer(ListenerMode::TcpOnly, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn utp_metadata_exchange_verifies_content() -> Result<()> {
    return transfer(ListenerMode::UtpOnly, true).await;
}

/// A magnet with `x.pe` as the only peer source (no trackers, no DHT, no `initial_peers`):
/// metadata is fetched from that peer, then the payload is downloaded.
async fn x_pe_transfer(x_pe_host: &str) -> Result<()> {
    let fixture = TorrentFixture::single_file("payload.bin", 9, 96 * 1024 + 7, 16 * 1024)?;
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    fixture.write_seed(seed_root.path())?;
    let seeder = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
    seeder.seed(&fixture).await?;
    let seed_address = seeder.listen_addr().context("missing seed listener")?;
    let downloader = LocalSession::new(download_root.path(), ListenerMode::TcpOnly, false).await?;
    let magnet = format!(
        "magnet:?xt=urn:btih:{}&x.pe={x_pe_host}:{}",
        hex::encode(fixture.info_hash),
        seed_address.port()
    );
    let download = timeout(
        DEADLINE,
        downloader.add_torrent(AddTorrent::from_url(magnet), None),
    )
    .await
    .context("adding x.pe magnet timed out")??
    .into_handle()
    .context("missing download handle")?;
    completed(&download).await?;
    fixture.verify(&tokio::fs::read(download_root.path().join(&fixture.name)).await?)?;
    downloader.shutdown().await?;
    seeder.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn magnet_x_pe_ip_literal_is_the_only_peer_source() -> Result<()> {
    return x_pe_transfer("127.0.0.1").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn magnet_x_pe_hostname_is_resolved_and_used() -> Result<()> {
    return x_pe_transfer("localhost").await;
}

async fn tracker_transfer(udp: bool) -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let fixture = TorrentFixture::single_file("tracked.bin", 12, 48 * 1024 + 7, 16 * 1024)?;
    fixture.write_seed(seed_root.path())?;
    let seeder = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
    let seed = seeder.seed(&fixture).await?;
    let seed_address = seeder.listen_addr().context("missing seed listener")?;
    let http_tracker;
    let udp_tracker;
    let tracker_url = if udp {
        udp_tracker = Some(UdpTracker::bind(vec![seed_address])?);
        http_tracker = None;
        udp_tracker.as_ref().unwrap().url()
    } else {
        http_tracker = Some(HttpTracker::bind(vec![seed_address])?);
        udp_tracker = None;
        http_tracker.as_ref().unwrap().url()
    };
    if let Some(tracker) = &http_tracker {
        tracker.expect_info_hash(fixture.info_hash)?;
    }
    if let Some(tracker) = &udp_tracker {
        tracker.expect_info_hash(fixture.info_hash)?;
    }
    let fixture = fixture.with_announce(&tracker_url);
    let downloader = LocalSession::new(download_root.path(), ListenerMode::TcpOnly, true).await?;
    let download = timeout(
        DEADLINE,
        downloader.add_torrent(AddTorrent::from_bytes(fixture.metainfo.clone()), None),
    )
    .await
    .context("adding tracked torrent timed out")??
    .into_handle()
    .context("missing tracked download handle")?;
    completed(&download).await?;
    fixture.verify(&tokio::fs::read(download_root.path().join(&fixture.name)).await?)?;
    ensure!(seed.info_hash() == download.info_hash());
    let announces = if let Some(tracker) = &http_tracker {
        tracker.wait_for_announces(1, DEADLINE).await?
    } else {
        udp_tracker
            .as_ref()
            .unwrap()
            .wait_for_announces(1, DEADLINE)
            .await?
    };
    let started = announces.first().context("tracker saw no announces")?;
    ensure!(started.info_hash == fixture.info_hash);
    ensure!(started.event == AnnounceEvent::Started);
    ensure!(started.source.ip().is_loopback());
    ensure!(downloader.announce_port().is_none());
    ensure!(
        started.port
            == downloader
                .listen_addr()
                .context("missing downloader listener")?
                .port(),
        "tracker announce did not use the actual loopback listener port"
    );
    ensure!(started.left == fixture.content.len() as u64);
    downloader.shutdown().await?;
    seeder.shutdown().await?;
    if let Some(tracker) = http_tracker {
        tracker.shutdown().await?;
    }
    if let Some(tracker) = udp_tracker {
        tracker.shutdown().await?;
    }
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_compact_tracker_is_the_only_discovery_path() -> Result<()> {
    return tracker_transfer(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_compact_tracker_is_the_only_discovery_path() -> Result<()> {
    return tracker_transfer(true).await;
}
