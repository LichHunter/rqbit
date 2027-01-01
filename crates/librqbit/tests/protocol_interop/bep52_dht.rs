//! BEP 52 over the DHT alone against libtorrent 2.1.2 (slice 8a).
//!
//! No trackers, no local discovery, no explicit peers: the only way the two clients find each
//! other is a local DHT node, which writes down every `get_peers` and `announce_peer` it gets.
//! So what each client announces and searches for is evidence: a v2-only torrent under the first
//! 20 bytes of its SHA-256 hash, and a hybrid under that and its v1 hash. (libtorrent also sends
//! `get_peers` for random targets to refresh its routing table, so its searches are checked to
//! include the torrent's ids, while its announces are checked to be exactly them.)

use std::{collections::BTreeSet, net::SocketAddr};

use anyhow::{Context, Result, ensure};
use librqbit::{AddTorrent, AddTorrentOptions};
use librqbit_core::info_hash::{InfoHashes, TorrentVersion};
use tempfile::TempDir;
use tokio::time::timeout;

use super::{Magnet, Maker, PeerWatch, add, assert_rqbit_view, hashes_of, make, verify_dataset};
use crate::{
    DhtOnlyOracleSession, Oracle, OracleOptions,
    common::{
        DEADLINE, completed,
        dht_root::{DhtQueryKind, RecordingDhtRoot},
    },
};

/// Every id a torrent is known by on the DHT: the v1 hash, and the truncated v2 hash.
fn dht_ids(hashes: &InfoHashes) -> BTreeSet<[u8; 20]> {
    return hashes.protocol_ids().into_iter().map(|id| id.0).collect();
}

fn hex_set(ids: &BTreeSet<[u8; 20]>) -> Vec<String> {
    return ids.iter().map(hex::encode).collect();
}

fn magnet_for(hashes: &InfoHashes, magnet: Magnet) -> Result<String> {
    return Ok(match magnet {
        Magnet::Btmh => format!(
            "magnet:?xt=urn:btmh:1220{}",
            hashes.v2().context("no v2 hash")?.as_string()
        ),
        Magnet::Btih => format!(
            "magnet:?xt=urn:btih:{}",
            hashes.v1().context("no v1 hash")?.as_string()
        ),
    });
}

/// Who asked the root for peers of what, apart from `except` (the other client's DHT node).
fn searched_by_others(root: &RecordingDhtRoot, except: SocketAddr) -> BTreeSet<[u8; 20]> {
    return root
        .queries()
        .into_iter()
        .filter(|query| query.kind == DhtQueryKind::GetPeers && query.from != except)
        .filter(|query| query.info_hash != query.sender)
        .filter_map(|query| query.info_hash)
        .collect();
}

/// libtorrent seeds and announces. rqbit has only a magnet and the DHT: it searches for the id of
/// its magnet, finds libtorrent, gets the metadata (and for v2 the layers) and downloads.
async fn rqbit_downloads_over_dht(version: TorrentVersion, magnet: Magnet) -> Result<()> {
    let root = RecordingDhtRoot::start().await?;
    let directory = TempDir::new()?;
    let seed_root = directory.path().join("seed");
    let download_root = directory.path().join("download");
    let made = make(&seed_root, version, Maker::Libtorrent, Vec::new()).await?;
    let hashes = hashes_of(&made)?;
    let ids = dht_ids(&hashes);
    let oracle = Oracle::start_with_options(
        &made.file,
        &seed_root,
        "seed",
        "tcp",
        None,
        OracleOptions {
            dht_bootstrap: vec![root.address()],
            ..Default::default()
        },
    )
    .await?;
    ensure!(oracle.info_hashes == made.hex);
    root.wait_for(
        "libtorrent to announce every id of the torrent",
        DEADLINE,
        |root| return root.announced(Some(oracle.address.port())) == ids,
    )
    .await?;
    // Nothing else was announced, and the root can hand libtorrent out under each id.
    ensure!(
        root.announced(None) == ids,
        "announced {:?}, expected {:?}",
        hex_set(&root.announced(None)),
        hex_set(&ids)
    );
    for id in &ids {
        ensure!(root.peers_of(*id).contains(&oracle.address));
    }

    let downloader = DhtOnlyOracleSession::new(
        &download_root,
        root.address(),
        crate::peer_opts_for(version),
    )
    .await?;
    let rqbit_dht = downloader.0.get_dht_nodes()[0].listen_addr();
    let handle = timeout(
        DEADLINE,
        downloader.0.add_torrent(
            AddTorrent::from_url(magnet_for(&hashes, magnet)?),
            Some(AddTorrentOptions {
                disable_trackers: true,
                ..Default::default()
            }),
        ),
    )
    .await
    .context("the magnet was not resolved over the DHT")??
    .into_handle()
    .context("no handle")?;
    let watch = PeerWatch::start(handle.clone());
    completed(&handle).await?;
    assert_rqbit_view(&handle, &made, version)?;
    verify_dataset(&download_root, None)?;
    ensure!(
        watch.seen().all_v2(),
        "a connection found over the DHT was not v2: {:?}",
        watch.seen()
    );
    let searched = root.searched(Some(rqbit_dht));
    let first: [u8; 20] = match magnet {
        Magnet::Btmh => hashes.v2_truncated().context("no v2 id")?.0,
        Magnet::Btih => hashes.v1().context("no v1 id")?.0,
    };
    eprintln!(
        "{version:?} {magnet:?} over the DHT: rqbit searched {:?}, libtorrent announced {:?}",
        hex_set(&searched),
        hex_set(&ids)
    );
    ensure!(
        searched.contains(&first),
        "rqbit never searched for the id of its magnet: {:?}",
        hex_set(&searched)
    );
    ensure!(
        searched.is_subset(&ids),
        "rqbit searched for an id that is not the torrent's: {:?}",
        hex_set(&searched)
    );
    if version == TorrentVersion::V2 {
        ensure!(searched == ids, "{:?}", hex_set(&searched));
    }
    oracle.shutdown().await?;
    downloader.0.stop().await;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dht_v2_rqbit_finds_libtorrent_by_a_btmh_magnet() -> Result<()> {
    return rqbit_downloads_over_dht(TorrentVersion::V2, Magnet::Btmh).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dht_hybrid_rqbit_finds_libtorrent_by_a_btmh_magnet() -> Result<()> {
    return rqbit_downloads_over_dht(TorrentVersion::Hybrid, Magnet::Btmh).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dht_hybrid_rqbit_finds_libtorrent_by_a_v1_magnet() -> Result<()> {
    return rqbit_downloads_over_dht(TorrentVersion::Hybrid, Magnet::Btih).await;
}

/// rqbit seeds and announces to the DHT. libtorrent has the `.torrent` and the DHT only.
async fn libtorrent_downloads_over_dht(version: TorrentVersion) -> Result<()> {
    let root = RecordingDhtRoot::start().await?;
    let directory = TempDir::new()?;
    let seed_root = directory.path().join("seed");
    let download_root = directory.path().join("download");
    tokio::fs::create_dir_all(&download_root).await?;
    let made = make(&seed_root, version, Maker::Rqbit, Vec::new()).await?;
    let hashes = hashes_of(&made)?;
    let ids = dht_ids(&hashes);
    let seeder = DhtOnlyOracleSession::new(&seed_root, root.address(), None).await?;
    let rqbit_dht = seeder.0.get_dht_nodes()[0].listen_addr();
    let seed = add(
        &seeder.0,
        AddTorrent::from_bytes(made.bytes.clone()),
        AddTorrentOptions {
            overwrite: true,
            disable_trackers: true,
            ..Default::default()
        },
    )
    .await?;
    completed(&seed).await?;
    let seed_address = seeder.0.listen_addr().context("no seed listener")?;
    root.wait_for(
        "rqbit to announce every id of the torrent",
        DEADLINE,
        |root| return root.announced(Some(seed_address.port())) == ids,
    )
    .await?;
    ensure!(
        root.announced(None) == ids,
        "rqbit announced {:?}, expected {:?}",
        hex_set(&root.announced(None)),
        hex_set(&ids)
    );
    for id in &ids {
        ensure!(root.peers_of(*id).contains(&seed_address));
    }

    let mut oracle = Oracle::start_with_options(
        &made.file,
        &download_root,
        "download",
        "tcp",
        None,
        OracleOptions {
            dht_bootstrap: vec![root.address()],
            ..Default::default()
        },
    )
    .await?;
    ensure!(oracle.info_hashes == made.hex);
    let result = oracle.message().await?;
    ensure!(result["completed"] == true, "libtorrent failed: {result}");
    ensure!(result["seeding"] == true, "{result}");
    ensure!(
        (&result["info_hash_v1"], &result["info_hash_v2"])
            == (
                &made
                    .hex
                    .0
                    .clone()
                    .map_or(serde_json::Value::Null, serde_json::Value::String),
                &made
                    .hex
                    .1
                    .clone()
                    .map_or(serde_json::Value::Null, serde_json::Value::String)
            ),
        "libtorrent reports another identity at completion: {result}"
    );
    verify_dataset(&download_root, None)?;
    assert_rqbit_view(&seed, &made, version)?;
    let searched = searched_by_others(&root, rqbit_dht);
    eprintln!(
        "{version:?} over the DHT: libtorrent searched {:?}, rqbit announced {:?}",
        hex_set(&searched),
        hex_set(&ids)
    );
    // libtorrent also sends `get_peers` for random targets, to refresh its routing table, so
    // what it searched for is a superset of the torrent's ids. It does search for every one.
    ensure!(
        ids.is_subset(&searched),
        "libtorrent searched {:?}, which lacks some of {:?}",
        hex_set(&searched),
        hex_set(&ids)
    );
    oracle.shutdown().await?;
    seeder.0.stop().await;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dht_v2_libtorrent_finds_rqbit_by_the_truncated_v2_hash() -> Result<()> {
    return libtorrent_downloads_over_dht(TorrentVersion::V2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dht_hybrid_libtorrent_finds_rqbit_under_both_ids() -> Result<()> {
    return libtorrent_downloads_over_dht(TorrentVersion::Hybrid).await;
}
