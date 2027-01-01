#![allow(clippy::needless_return)]

//! Message stream encryption between two real sessions: a seeder and a downloader that dial
//! each other over loopback TCP with every pairing of policies that matters, and what each side
//! counts afterwards.
//!
//! The wire format, the policies and the fallback are tested in detail next to their code
//! (`protocol_mse_incoming`, `protocol_mse_outgoing`, the `librqbit-mse` crate). This file is
//! the proof that the two halves fit together in a full download, for every torrent version.
//! What a peer's stats say about its encryption is read in those files, where the test owns one
//! end of the connection and so can hold it open: the connection of two sessions that both have
//! everything ends when the download is done.

#[allow(dead_code)]
mod common;

use std::{path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, completed};
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, CreateTorrentOptions, EncryptionLevel,
    EncryptionOptions, EncryptionPolicy, ListenerMode, ListenerOptions, PeerConnectionOptions,
    Session, SessionOptions, create_torrent, spawn_utils::BlockingSpawner,
};
use librqbit_core::info_hash::TorrentVersion;
use tempfile::TempDir;
use tokio::time::timeout;

const PIECE_LENGTH: u32 = 32768;
const CONTENT: usize = 5 * PIECE_LENGTH as usize - 101;
/// What a side that has to give up an MSE attempt waits for: only reached by a peer that goes
/// silent, which none of these does (a refusing listener closes at once).
const MSE_TIMEOUT: Duration = Duration::from_secs(5);

fn encryption(policy: EncryptionPolicy, level: EncryptionLevel) -> EncryptionOptions {
    return EncryptionOptions {
        policy,
        level,
        handshake_timeout: MSE_TIMEOUT,
        ..Default::default()
    };
}

async fn session(root: &Path, encryption: EncryptionOptions) -> Result<Arc<Session>> {
    return timeout(
        DEADLINE,
        Session::new_with_opts(
            root.to_owned(),
            SessionOptions {
                dht: None,
                persistence: None,
                disable_trackers: true,
                disable_local_service_discovery: true,
                ipv4_only: true,
                listen: Some(ListenerOptions {
                    mode: ListenerMode::TcpOnly,
                    listen_addr: ([127, 0, 0, 1], 0).into(),
                    ipv4_only: true,
                    enable_upnp_port_forwarding: false,
                    ..Default::default()
                }),
                connect: Some(ConnectionOptions {
                    peer_opts: Some(PeerConnectionOptions {
                        encryption: Some(encryption),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
    )
    .await
    .context("session initialization timed out")?;
}

/// What one side of a transfer counted.
#[derive(Debug, PartialEq, Eq, Default)]
struct Side {
    /// MSE handshakes this side completed as the listener.
    incoming: u64,
    /// MSE handshakes this side completed as the dialer.
    outgoing: u64,
    /// MSE attempts that failed and ended in a plain connection.
    fallbacks: u64,
    /// MSE attempts that failed and ended in no connection.
    outgoing_failed: u64,
}

fn side(session: &Session) -> Side {
    let stats = session.stats_snapshot();
    return Side {
        incoming: stats.counters.mse_incoming,
        outgoing: stats.connections.mse.outgoing,
        fallbacks: stats.connections.mse.fallbacks,
        outgoing_failed: stats.connections.mse.outgoing_failed,
    };
}

/// The seeder's and the downloader's counters after the downloader has the whole torrent, with
/// the right bytes.
async fn transfer(
    version: TorrentVersion,
    seeder_encryption: EncryptionOptions,
    downloader_encryption: EncryptionOptions,
) -> Result<(Side, Side)> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let content: Vec<u8> = (0..CONTENT)
        .map(|i| (i.wrapping_mul(13) % 251) as u8)
        .collect();
    let path = seed_root.path().join("payload.bin");
    std::fs::write(&path, &content)?;
    let torrent = create_torrent(
        &path,
        CreateTorrentOptions {
            name: Some("payload.bin"),
            piece_length: Some(PIECE_LENGTH),
            version,
            ..Default::default()
        },
        &BlockingSpawner::new(1),
    )
    .await?
    .as_bytes()?
    .to_vec();

    let seeder = session(seed_root.path(), seeder_encryption).await?;
    let seed = seeder
        .add_torrent(
            AddTorrent::from_bytes(torrent.clone()),
            Some(AddTorrentOptions {
                overwrite: true,
                disable_trackers: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("the seeder has no handle")?;
    completed(&seed).await?;

    let downloader = session(download_root.path(), downloader_encryption).await?;
    let download = timeout(
        DEADLINE,
        downloader.add_torrent(
            AddTorrent::from_bytes(torrent),
            Some(AddTorrentOptions {
                disable_trackers: true,
                initial_peers: Some(vec![seeder.listen_addr().context("no seed listener")?]),
                ..Default::default()
            }),
        ),
    )
    .await
    .context("adding the torrent timed out")??
    .into_handle()
    .context("the downloader has no handle")?;
    completed(&download).await?;
    ensure!(
        std::fs::read(download_root.path().join("payload.bin"))? == content,
        "the downloaded bytes differ"
    );

    let counted = (side(&seeder), side(&downloader));
    timeout(Duration::from_secs(5), downloader.stop())
        .await
        .context("downloader shutdown timed out")?;
    timeout(Duration::from_secs(5), seeder.stop())
        .await
        .context("seeder shutdown timed out")?;
    return Ok(counted);
}

const VERSIONS: [TorrentVersion; 3] = [
    TorrentVersion::V1,
    TorrentVersion::V2,
    TorrentVersion::Hybrid,
];

/// With the defaults on both sides the dialer uses MSE, for every torrent version.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_download_between_default_sessions_is_encrypted() -> Result<()> {
    for version in VERSIONS {
        let default = encryption(EncryptionPolicy::Enabled, EncryptionLevel::Both);
        let (seed, download) = transfer(version, default, default).await?;
        ensure!(
            seed == Side {
                incoming: 1,
                ..Default::default()
            },
            "{version:?}: seeder {seed:?}"
        );
        ensure!(
            download
                == Side {
                    outgoing: 1,
                    ..Default::default()
                },
            "{version:?}: downloader {download:?}"
        );
    }
    return Ok(());
}

/// A downloader that offers plain data only still makes an MSE handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_downloader_that_offers_plain_data_only_still_makes_an_mse_handshake() -> Result<()> {
    let (seed, download) = transfer(
        TorrentVersion::V1,
        encryption(EncryptionPolicy::Enabled, EncryptionLevel::Both),
        encryption(EncryptionPolicy::Enabled, EncryptionLevel::Plaintext),
    )
    .await?;
    ensure!(seed.incoming == 1 && seed.outgoing == 0, "{seed:?}");
    ensure!(
        download.outgoing == 1 && download.fallbacks == 0,
        "{download:?}"
    );
    return Ok(());
}

/// A downloader with encryption disabled makes a plain connection, and nobody counts an MSE
/// handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_downloader_with_encryption_disabled_connects_plain() -> Result<()> {
    let (seed, download) = transfer(
        TorrentVersion::V1,
        encryption(EncryptionPolicy::Enabled, EncryptionLevel::Both),
        encryption(EncryptionPolicy::Disabled, EncryptionLevel::Both),
    )
    .await?;
    ensure!(seed == Side::default(), "{seed:?}");
    ensure!(download == Side::default(), "{download:?}");
    return Ok(());
}

/// A seeder that refuses MSE closes the downloader's first connection, and the downloader
/// connects again, plain, and counts the fallback.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_downloader_falls_back_to_plain_when_the_seeder_refuses_mse() -> Result<()> {
    let (seed, download) = transfer(
        TorrentVersion::V1,
        encryption(EncryptionPolicy::Disabled, EncryptionLevel::Both),
        encryption(EncryptionPolicy::Enabled, EncryptionLevel::Both),
    )
    .await?;
    ensure!(seed == Side::default(), "{seed:?}");
    ensure!(
        download
            == Side {
                fallbacks: 1,
                ..Default::default()
            },
        "{download:?}"
    );
    return Ok(());
}

/// A seeder that requires MSE takes a downloader that requires it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn required_on_both_sides_is_encrypted() -> Result<()> {
    let required = encryption(EncryptionPolicy::Required, EncryptionLevel::Rc4);
    let (seed, download) = transfer(TorrentVersion::Hybrid, required, required).await?;
    ensure!(seed.incoming == 1, "{seed:?}");
    ensure!(
        download.outgoing == 1 && download.fallbacks == 0,
        "{download:?}"
    );
    return Ok(());
}
