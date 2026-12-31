#![allow(clippy::needless_return)]

//! BEP 19 web seeds named by a magnet link (`ws=`), end to end: the magnet finds the metadata
//! from a peer that has no data, and the pieces come only from the web seed. The web seeds also
//! survive a restart, before and after the metadata is found, which the magnet does not carry
//! (the saved `.torrent` of a resolved magnet lists none).
//!
//! The only source of data is a `WebSeedServer`, which records every request. The peer is a
//! real rqbit session that has the `.torrent` and none of the data: it can send the metadata and
//! has no piece to send.

#[allow(dead_code)]
mod common;

use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, LocalSession, completed, settled_requests};
use librqbit::{
    AddTorrent, AddTorrentOptions, ListenerMode, ManagedTorrent, Session, SessionOptions,
    SessionPersistenceConfig, api::TorrentIdOrHash,
};
use librqbit_core::magnet::Magnet;
use librqbit_protocol_test_support::{
    fixtures::TorrentFixture,
    tracker_phase3::Phase3HttpTracker,
    web_seed::{WebSeedFile, WebSeedRequest, WebSeedServer},
};
use tempfile::TempDir;
use tokio::time::timeout;

const PIECE_LENGTH: usize = 16384;

/// A magnet query value, escaped by an encoder that is not the one under test.
fn encoded(value: &str) -> String {
    return url::form_urlencoded::byte_serialize(value.as_bytes()).collect();
}

fn web_seeds_of(handle: &ManagedTorrent) -> Vec<String> {
    return handle.web_seeds().iter().map(ToString::to_string).collect();
}

fn ensure_only_ranged_reads(requests: &[WebSeedRequest]) -> Result<()> {
    ensure!(!requests.is_empty(), "the web seed was never asked");
    for request in requests {
        ensure!(request.method == "GET", "{request:?}");
        ensure!(request.range.is_some(), "no Range: {request:?}");
        ensure!(request.status == Some(206), "not 206: {request:?}");
        ensure!(!request.padding, "padding was asked for: {request:?}");
    }
    return Ok(());
}

/// A session that has the torrent file and no data, so it can send the metadata and no pieces.
struct MetadataPeer {
    session: LocalSession,
    address: SocketAddr,
    _root: TempDir,
}

impl MetadataPeer {
    async fn shutdown(&self) -> Result<()> {
        return self.session.shutdown().await;
    }
}

async fn metadata_only_peer(metainfo: Vec<u8>) -> Result<MetadataPeer> {
    let root = TempDir::new()?;
    let peer = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = peer
        .add_torrent(
            AddTorrent::from_bytes(metainfo),
            Some(AddTorrentOptions {
                overwrite: true,
                disable_trackers: true,
                // Nothing is wanted: it never asks the downloader for a piece, so it never has
                // one to announce, and (as BEP 3 lets a peer with no pieces do) sends no bitfield.
                only_files: Some(Vec::new()),
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("the peer did not return a handle")?;
    timeout(DEADLINE, handle.wait_until_initialized())
        .await
        .context("the peer did not initialize")??;
    ensure!(
        handle.stats().progress_bytes == 0,
        "the peer has data: {:?}",
        handle.stats()
    );
    let address = peer.listen_addr().context("the peer is not listening")?;
    return Ok(MetadataPeer {
        session: peer,
        address,
        _root: root,
    });
}

struct Persistent {
    downloads: PathBuf,
    persistence: PathBuf,
    _root: TempDir,
}

impl Persistent {
    fn new() -> Result<Self> {
        let root = TempDir::new()?;
        let downloads = root.path().join("downloads");
        let persistence = root.path().join("session");
        std::fs::create_dir_all(&downloads)?;
        std::fs::create_dir_all(&persistence)?;
        return Ok(Self {
            downloads,
            persistence,
            _root: root,
        });
    }

    async fn start(&self) -> Result<Arc<Session>> {
        let session = timeout(
            DEADLINE,
            Session::new_with_opts(
                self.downloads.clone(),
                SessionOptions {
                    dht: None,
                    persistence: Some(SessionPersistenceConfig::Json {
                        folder: Some(self.persistence.clone()),
                    }),
                    listen: None,
                    disable_local_service_discovery: true,
                    // The web seed is a server on loopback.
                    allow_local_web_seeds: true,
                    ..Default::default()
                },
            ),
        )
        .await
        .context("session initialization timed out")??;
        timeout(DEADLINE, session.wait_for_restore())
            .await
            .context("the restore did not finish")?;
        return Ok(session);
    }
}

fn the_only_torrent(session: &Session) -> Result<(usize, Arc<ManagedTorrent>)> {
    return session
        .with_torrents(|torrents| {
            let mut all: Vec<_> = torrents.map(|(id, t)| (id, t.clone())).collect();
            (all.len() == 1).then(|| all.remove(0))
        })
        .context("the session does not have exactly one torrent");
}

/// A magnet that is resolved by a peer with no data and stored with its web seeds. After a
/// restart (its saved `.torrent` has no `url-list`) the web seeds are still there, and are the
/// only source of the pieces.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_web_seeds_of_a_resolved_magnet_survive_a_restart_and_are_used() -> Result<()> {
    let fixture =
        TorrentFixture::single_file("resolved.bin", 41, 6 * PIECE_LENGTH + 5, PIECE_LENGTH)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let web_seed = server.base_url(&[]);
    let peer = metadata_only_peer(fixture.metainfo.clone()).await?;
    let peer_address = peer.address;
    let magnet = format!(
        "magnet:?xt=urn:btih:{}&ws={}",
        hex::encode(fixture.info_hash),
        encoded(&web_seed)
    );

    let saved = Persistent::new()?;
    let first = saved.start().await?;
    let handle = first
        .add_torrent(
            AddTorrent::from_url(magnet),
            Some(AddTorrentOptions {
                paused: true,
                disable_trackers: true,
                initial_peers: Some(vec![peer_address]),
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("the magnet was not added")?;
    let id = handle.id();
    ensure!(
        web_seeds_of(&handle) == [web_seed.clone()],
        "before the restart: {:?}",
        web_seeds_of(&handle)
    );
    first.stop().await;

    let second = saved.start().await?;
    let handle = second
        .get(TorrentIdOrHash::Id(id))
        .context("the torrent is not listed after the restart")?;
    ensure!(
        web_seeds_of(&handle) == [web_seed.clone()],
        "after the restart: {:?}",
        web_seeds_of(&handle)
    );

    second.unpause(&handle).await?;
    completed(&handle).await?;
    fixture.verify(&std::fs::read(saved.downloads.join(&fixture.name))?)?;
    ensure_only_ranged_reads(&settled_requests(&server).await?)?;
    second.stop().await;
    peer.shutdown().await?;
    return Ok(());
}

/// The harder restart: the saved `.torrent` is gone, so the torrent is restored from a magnet
/// link that must find its metadata again. The web seeds are not in that link (the stored ones
/// are given as options), are not lost, and are not listed twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_web_seeds_of_a_magnet_restored_without_its_file_are_kept_once() -> Result<()> {
    let fixture =
        TorrentFixture::single_file("unresolved.bin", 42, 5 * PIECE_LENGTH + 9, PIECE_LENGTH)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let web_seed = server.base_url(&[]);
    let peer = metadata_only_peer(fixture.metainfo.clone()).await?;
    let peer_address = peer.address;
    let tracker = Phase3HttpTracker::bind(std::net::Ipv4Addr::LOCALHOST.into(), Vec::new()).await?;
    let magnet = format!(
        "magnet:?xt=urn:btih:{}&tr={}&ws={}",
        hex::encode(fixture.info_hash),
        encoded(&tracker.url()),
        encoded(&web_seed)
    );

    let saved = Persistent::new()?;
    let first = saved.start().await?;
    let handle = first
        .add_torrent(
            AddTorrent::from_url(magnet),
            Some(AddTorrentOptions {
                paused: true,
                // The tracker is in the torrent, and not asked while it is added.
                disable_trackers: true,
                initial_peers: Some(vec![peer_address]),
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("the magnet was not added")?;
    let id = handle.id();
    let file = saved
        .persistence
        .join(format!("{:?}.torrent", handle.info_hash()));
    first.stop().await;
    std::fs::write(&file, b"").context("emptying the saved torrent file")?;

    // Now the only way to the metadata is the tracker, which knows the peer.
    tracker.set_peers(vec![peer_address])?;
    let second = saved.start().await?;
    let (restored_id, handle) = the_only_torrent(&second)?;
    ensure!(
        restored_id == id,
        "restored as {restored_id}, stored as {id}"
    );
    ensure!(
        web_seeds_of(&handle) == [web_seed.clone()],
        "after the restart: {:?}",
        web_seeds_of(&handle)
    );

    second.unpause(&handle).await?;
    completed(&handle).await?;
    fixture.verify(&std::fs::read(saved.downloads.join(&fixture.name))?)?;
    ensure_only_ranged_reads(&settled_requests(&server).await?)?;
    second.stop().await;
    peer.shutdown().await?;
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Downloading from a magnet's web seed alone
// -------------------------------------------------------------------------------------------

/// Adds `magnet` to a fresh session whose only peer has the metadata and no data.
async fn download_magnet(
    magnet: String,
    peer: &MetadataPeer,
    opts: AddTorrentOptions,
) -> Result<(LocalSession, TempDir, Arc<ManagedTorrent>)> {
    let root = TempDir::new()?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = timeout(
        DEADLINE,
        session.add_torrent(
            AddTorrent::from_url(magnet),
            Some(AddTorrentOptions {
                disable_trackers: true,
                initial_peers: Some(vec![peer.address]),
                ..opts
            }),
        ),
    )
    .await
    .context("adding the magnet timed out")??
    .into_handle()
    .context("the magnet was not added")?;
    return Ok((session, root, handle));
}

/// A `btih` magnet with `ws`: the metadata (BEP 9) comes from a peer that has no pieces, every
/// piece from the web seed with a `Range` request. The web seed's URL has characters that need
/// escaping twice (in the path, then in the magnet).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_btih_magnet_downloads_from_its_ws_web_seed_alone() -> Result<()> {
    let fixture =
        TorrentFixture::single_file("magnet.bin", 43, 7 * PIECE_LENGTH + 123, PIECE_LENGTH)?;
    let prefix = ["my files", "a&b=c%d#e+f"];
    let server = WebSeedServer::single_file(&fixture, &prefix).await?;
    let web_seed = server.base_url(&prefix);
    let peer = metadata_only_peer(fixture.metainfo.clone()).await?;

    let info_hash = librqbit_core::Id20::from_bytes(&fixture.info_hash)?;
    let magnet = Magnet::from_id20(info_hash, Vec::new(), None)
        .with_web_seeds([web_seed.clone()])
        .to_string();
    let (session, root, handle) = download_magnet(magnet, &peer, Default::default()).await?;

    ensure!(
        web_seeds_of(&handle) == [web_seed],
        "{:?}",
        web_seeds_of(&handle)
    );
    completed(&handle).await?;
    fixture.verify(&std::fs::read(root.path().join(&fixture.name))?)?;
    let requests = settled_requests(&server).await?;
    ensure_only_ranged_reads(&requests)?;
    let sent: u64 = requests.iter().map(|request| request.bytes_sent).sum();
    ensure!(
        sent == fixture.content.len() as u64,
        "the web seed sent {sent} bytes, the file has {}: {requests:?}",
        fixture.content.len()
    );
    // The peer had nothing to send: all the data came from the web seed.
    ensure!(
        handle
            .stats()
            .live
            .context("not live")?
            .snapshot
            .fetched_bytes
            == fixture.content.len() as u64
    );
    session.shutdown().await?;
    peer.shutdown().await?;
    return Ok(());
}

/// Web seeds that the caller gives are used with those of the link: the link's first, each once,
/// and what is not a usable `http(s)` URL is dropped (the link keeps it as text, the downloader
/// decides).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_and_given_web_seeds_are_merged_in_order_without_repeats() -> Result<()> {
    let fixture = TorrentFixture::single_file("merged.bin", 44, 2 * PIECE_LENGTH, PIECE_LENGTH)?;
    let peer = metadata_only_peer(fixture.metainfo.clone()).await?;
    let magnet = format!(
        "magnet:?xt=urn:btih:{}&ws={}&ws={}&ws={}&ws={}&ws=&ws={}",
        hex::encode(fixture.info_hash),
        encoded("http://one.example/files/"),
        encoded("ftp://ftp.example/"),
        encoded("https://two.example/"),
        encoded("not a url"),
        encoded("http://user:secret@creds.example/"),
    );
    let (session, _root, handle) = download_magnet(
        magnet,
        &peer,
        AddTorrentOptions {
            paused: true,
            web_seeds: Some(vec![
                "https://two.example/".to_owned(),
                "http://three.example/".to_owned(),
                "http://one.example/files/".to_owned(),
            ]),
            ..Default::default()
        },
    )
    .await?;

    ensure!(
        web_seeds_of(&handle)
            == [
                "http://one.example/files/",
                "https://two.example/",
                "http://three.example/"
            ],
        "{:?}",
        web_seeds_of(&handle)
    );
    session.shutdown().await?;
    peer.shutdown().await?;
    return Ok(());
}

/// A magnet with more `ws` than a torrent may list keeps the first ones, as a `.torrent` does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_magnet_with_a_thousand_ws_uses_the_first_ones_only() -> Result<()> {
    let fixture = TorrentFixture::single_file("many.bin", 45, PIECE_LENGTH, PIECE_LENGTH)?;
    let peer = metadata_only_peer(fixture.metainfo.clone()).await?;
    let mut magnet = format!("magnet:?xt=urn:btih:{}", hex::encode(fixture.info_hash));
    for i in 0..1000 {
        magnet.push_str(&format!("&ws=http://h{i}.example/"));
    }
    let (session, _root, handle) = download_magnet(
        magnet,
        &peer,
        AddTorrentOptions {
            paused: true,
            ..Default::default()
        },
    )
    .await?;
    let web_seeds = web_seeds_of(&handle);
    ensure!(web_seeds.len() == 32, "{} web seeds", web_seeds.len());
    ensure!(web_seeds[0] == "http://h0.example/" && web_seeds[31] == "http://h31.example/");
    session.shutdown().await?;
    peer.shutdown().await?;
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// v2 and hybrid torrents
// -------------------------------------------------------------------------------------------

const V2_NAME: &str = "v2set";
const V2_PIECE_LENGTH: u32 = 16384;

/// (path, length, seed): a file that ends inside a piece, one in a folder, a one-piece file.
const V2_FILES: [(&[&str], usize, u64); 3] = [
    (&["a.bin"], 40_000, 1),
    (&["sub", "inner.bin"], 20_000, 2),
    (&["small.bin"], 100, 3),
];

/// Creates a v2 or hybrid torrent, and a web seed server with its files.
async fn v2_torrent(
    version: librqbit_core::info_hash::TorrentVersion,
) -> Result<(
    bytes::Bytes,
    librqbit_core::info_hash::InfoHashes,
    WebSeedServer,
)> {
    let root = TempDir::new()?;
    let dir = root.path().join(V2_NAME);
    let mut files = Vec::new();
    for (path, length, seed) in V2_FILES {
        let content = librqbit_protocol_test_support::content::deterministic_bytes(seed, length);
        let target = path.iter().fold(dir.clone(), |dir, part| dir.join(part));
        std::fs::create_dir_all(target.parent().context("no parent")?)?;
        std::fs::write(&target, &content)?;
        let mut url_path = vec![V2_NAME];
        url_path.extend(path.iter().copied());
        files.push(WebSeedFile::new(&url_path, content));
    }
    let created = librqbit::create_torrent(
        &dir,
        librqbit::CreateTorrentOptions {
            name: Some(V2_NAME),
            piece_length: Some(V2_PIECE_LENGTH),
            version,
            ..Default::default()
        },
        &librqbit::spawn_utils::BlockingSpawner::new(1),
    )
    .await?;
    ensure!(created.version() == version);
    let server = WebSeedServer::bind(std::net::Ipv4Addr::LOCALHOST.into(), files).await?;
    return Ok((created.as_bytes()?, created.info_hashes(), server));
}

fn ensure_v2_files(root: &std::path::Path) -> Result<()> {
    for (path, length, seed) in V2_FILES {
        let target = path
            .iter()
            .fold(root.join(V2_NAME), |dir, part| dir.join(part));
        let bytes = std::fs::read(&target).with_context(|| format!("reading {target:?}"))?;
        ensure!(
            bytes == librqbit_protocol_test_support::content::deterministic_bytes(seed, length),
            "wrong content in {path:?}"
        );
    }
    return Ok(());
}

async fn v2_magnet_downloads_from_ws(
    version: librqbit_core::info_hash::TorrentVersion,
    magnet_of: impl Fn(&librqbit_core::info_hash::InfoHashes, String) -> Result<String>,
) -> Result<()> {
    let (metainfo, info_hashes, server) = v2_torrent(version).await?;
    let peer = metadata_only_peer(metainfo.to_vec()).await?;
    let web_seed = server.base_url(&[]);
    let magnet = magnet_of(&info_hashes, web_seed.clone())?;
    let (session, root, handle) = download_magnet(magnet, &peer, Default::default()).await?;

    ensure!(handle.info_hashes() == info_hashes);
    ensure!(
        web_seeds_of(&handle) == [web_seed],
        "{:?}",
        web_seeds_of(&handle)
    );
    completed(&handle).await?;
    ensure_v2_files(root.path())?;
    let requests = settled_requests(&server).await?;
    ensure_only_ranged_reads(&requests)?;
    let sent: u64 = requests.iter().map(|request| request.bytes_sent).sum();
    let total: usize = V2_FILES.iter().map(|(_, length, _)| length).sum();
    ensure!(sent == total as u64, "sent {sent} of {total}: {requests:?}");
    session.shutdown().await?;
    peer.shutdown().await?;
    return Ok(());
}

/// A hybrid torrent from a magnet with both hashes: the padding of its v1 layout is zero-filled
/// and never requested.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hybrid_magnet_with_both_hashes_downloads_from_its_ws_web_seed_alone() -> Result<()> {
    return v2_magnet_downloads_from_ws(
        librqbit_core::info_hash::TorrentVersion::Hybrid,
        |info_hashes, web_seed| {
            Ok(
                Magnet::new(info_hashes.v1(), info_hashes.v2(), Vec::new(), None)?
                    .with_web_seeds([web_seed])
                    .to_string(),
            )
        },
    )
    .await;
}

/// A `btmh`-only magnet of a v2 torrent: its metadata is checked against SHA-256 and the piece
/// layers are fetched from the peer before the web seed's pieces can be verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_btmh_magnet_downloads_from_its_ws_web_seed_alone() -> Result<()> {
    return v2_magnet_downloads_from_ws(
        librqbit_core::info_hash::TorrentVersion::V2,
        |info_hashes, web_seed| {
            Ok(Magnet::new(None, info_hashes.v2(), Vec::new(), None)?
                .with_web_seeds([web_seed])
                .to_string())
        },
    )
    .await;
}

/// A `btmh`-only magnet of a hybrid torrent (it resolves to the v1 hash as its key).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_btmh_only_magnet_of_a_hybrid_downloads_from_its_ws_web_seed_alone() -> Result<()> {
    return v2_magnet_downloads_from_ws(
        librqbit_core::info_hash::TorrentVersion::Hybrid,
        |info_hashes, web_seed| {
            Ok(Magnet::new(None, info_hashes.v2(), Vec::new(), None)?
                .with_web_seeds([web_seed])
                .to_string())
        },
    )
    .await;
}
