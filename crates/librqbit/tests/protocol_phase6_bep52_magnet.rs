#![allow(clippy::needless_return)]

//! BEP 52 slice 5: `btmh` magnets, v2 metadata fetching and incoming handshakes on any of a
//! torrent's protocol ids.
//!
//! The seeders are real rqbit sessions, the downloaders real rqbit sessions that only have a
//! magnet link and the seeder's address. A fake peer serves tampered metadata, and a gate in
//! front of the honest seeder makes sure the fake peer is heard first.

#[allow(dead_code)]
mod common;

use std::{
    net::SocketAddr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, LocalSession, completed};
use librqbit::{
    AddTorrent, AddTorrentOptions, AddTorrentResponse, CreateTorrentOptions, ListenerMode,
    ManagedTorrent, Session, SessionOptions, SessionPersistenceConfig, api::TorrentIdOrHash,
    create_torrent, spawn_utils::BlockingSpawner,
};
use librqbit_core::{
    hash_id::Id20,
    info_hash::{InfoHashes, TorrentVersion},
    torrent_metainfo_v2::split_torrent_file,
};
use librqbit_protocol_test_support::peer::{handshake, wire_message};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::{sleep, timeout},
};

const PIECE_LENGTH: u32 = 32768;
const NAME: &str = "magnetset";

/// The extension bit of the handshake.
const EXTENDED_BIT: [u8; 8] = [0, 0, 0, 0, 0, 0x10, 0, 0];

/// (path, length, seed). In `file tree` order, which is what a magnet's `so` counts in.
const FILES: [(&str, usize, u32); 6] = [
    ("a.bin", 1000, 1),
    ("empty", 0, 4),
    ("exact.bin", 32768, 2),
    ("multi.bin", 151072, 3),
    ("sub/inner.bin", 40000, 5),
    ("tail.bin", 777, 6),
];

fn content(len: usize, seed: u32) -> Vec<u8> {
    return (0..len as u32)
        .map(|i| (i.wrapping_mul(7).wrapping_add(seed) % 251) as u8)
        .collect();
}

fn write_dataset(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir.join("sub"))?;
    for (name, len, seed) in FILES {
        std::fs::write(dir.join(name), content(len, seed))?;
    }
    return Ok(());
}

/// Check the files of the torrent that are in `names`.
fn verify_files(root: &Path, names: &[&str]) -> Result<()> {
    let dir = root.join(NAME);
    for (name, len, seed) in FILES {
        if !names.contains(&name) {
            continue;
        }
        let bytes = std::fs::read(dir.join(name)).with_context(|| format!("reading {name}"))?;
        ensure!(bytes == content(len, seed), "wrong content in {name}");
    }
    return Ok(());
}

fn verify_dataset(root: &Path) -> Result<()> {
    let names: Vec<&str> = FILES.iter().map(|(name, _, _)| *name).collect();
    return verify_files(root, &names);
}

struct Created {
    torrent: bytes::Bytes,
    info_hashes: InfoHashes,
}

async fn create(root: &Path, version: TorrentVersion) -> Result<Created> {
    let dir = root.join(NAME);
    write_dataset(&dir)?;
    let created = create_torrent(
        &dir,
        CreateTorrentOptions {
            name: Some(NAME),
            piece_length: Some(PIECE_LENGTH),
            version,
            ..Default::default()
        },
        &BlockingSpawner::new(1),
    )
    .await?;
    ensure!(created.version() == version);
    return Ok(Created {
        torrent: created.as_bytes()?,
        info_hashes: created.info_hashes(),
    });
}

async fn seed(root: &Path, torrent: bytes::Bytes) -> Result<(LocalSession, Arc<ManagedTorrent>)> {
    let seeder = LocalSession::new(root, ListenerMode::TcpOnly, false).await?;
    let handle = timeout(
        DEADLINE,
        seeder.add_torrent(
            AddTorrent::from_bytes(torrent),
            Some(AddTorrentOptions {
                overwrite: true,
                disable_trackers: true,
                ..Default::default()
            }),
        ),
    )
    .await
    .context("adding the torrent timed out")??
    .into_handle()
    .context("no handle")?;
    completed(&handle).await?;
    return Ok((seeder, handle));
}

fn btmh_magnet(info_hashes: &InfoHashes) -> Result<String> {
    let v2 = info_hashes.v2().context("no v2 hash")?;
    return Ok(format!("magnet:?xt=urn:btmh:1220{}", v2.as_string()));
}

async fn add_magnet(
    session: &Arc<Session>,
    magnet: String,
    peers: Vec<SocketAddr>,
) -> Result<AddTorrentResponse> {
    return timeout(
        DEADLINE,
        session.add_torrent(
            AddTorrent::from_url(magnet),
            Some(AddTorrentOptions {
                disable_trackers: true,
                initial_peers: Some(peers),
                ..Default::default()
            }),
        ),
    )
    .await
    .context("adding the magnet timed out")?;
}

async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) -> Result<()> {
    return timeout(DEADLINE, async {
        while !condition() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .with_context(|| format!("timed out waiting for {what}"));
}

fn persistent_options(persistence: &Path) -> SessionOptions {
    return SessionOptions {
        dht: None,
        persistence: Some(SessionPersistenceConfig::Json {
            folder: Some(persistence.to_owned()),
        }),
        disable_trackers: true,
        disable_local_service_discovery: true,
        ipv4_only: true,
        listen: None,
        // The peers are scripted: no MSE key exchange before their handshake.
        connect: Some(librqbit::ConnectionOptions {
            peer_opts: Some(common::plain_peer_opts()),
            ..Default::default()
        }),
        ..Default::default()
    };
}

async fn persistent_session(root: &Path, persistence: &Path) -> Result<Arc<Session>> {
    let session = timeout(
        DEADLINE,
        Session::new_with_opts(root.to_owned(), persistent_options(persistence)),
    )
    .await
    .context("session initialization timed out")??;
    return Ok(session);
}

async fn restored_handle(session: &Arc<Session>) -> Result<Arc<ManagedTorrent>> {
    return timeout(DEADLINE, async {
        loop {
            if let Some(handle) = session.with_torrents(|t| t.map(|(_, t)| t.clone()).next()) {
                return handle;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("the torrent was not restored");
}

fn missing_layers(handle: &ManagedTorrent) -> Option<usize> {
    return handle
        .with_metadata(|m| m.piece_layers().map(|layers| layers.missing()))
        .ok()
        .flatten();
}

// -------------------------------------------------------------------------------------------
// btmh-only magnets
// -------------------------------------------------------------------------------------------

/// A v2-only torrent from a `btmh`: metadata by `ut_metadata` (verified with SHA-256), the piece
/// layers by hash requests, then the download. A restart restores the resolved torrent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_only_btmh_magnet_resolves_downloads_and_survives_a_restart() -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let persistence = TempDir::new()?;
    let created = create(seed_root.path(), TorrentVersion::V2).await?;
    let (seeder, seeded) = seed(seed_root.path(), created.torrent).await?;
    ensure!(seeded.info_hashes() == created.info_hashes);
    let magnet = btmh_magnet(&created.info_hashes)?;
    let v2 = created.info_hashes.v2().context("no v2 hash")?;

    {
        let session = persistent_session(download_root.path(), persistence.path()).await?;
        let AddTorrentResponse::Added(_, handle) = add_magnet(
            &session,
            magnet,
            vec![seeder.listen_addr().context("no listener")?],
        )
        .await?
        else {
            anyhow::bail!("expected the torrent to be added");
        };
        ensure!(handle.version() == TorrentVersion::V2);
        ensure!(handle.info_hashes() == created.info_hashes);
        // The session key of a v2-only torrent is the truncated v2 hash.
        ensure!(handle.info_hash() == v2.truncate_for_dht());
        completed(&handle).await?;
        let stats = handle.stats();
        ensure!(
            stats.finished && stats.progress_bytes == stats.total_bytes,
            "{stats:?}"
        );
        ensure!(stats.v2_verified == Some(true), "{stats:?}");
        ensure!(
            missing_layers(&handle) == Some(0),
            "the layers were not fetched"
        );
        verify_dataset(download_root.path())?;
        // Adding it again by any of its ids is a no-op.
        for again in [
            btmh_magnet(&created.info_hashes)?,
            v2.as_string(),
            v2.truncate_for_dht().as_string(),
        ] {
            ensure!(matches!(
                add_magnet(&session, again, Vec::new()).await?,
                AddTorrentResponse::AlreadyManaged(..)
            ));
        }
        // Once resolved, the `.torrent` is persisted.
        wait_until("the torrent to be persisted", || {
            std::fs::read_dir(persistence.path())
                .map(|entries| {
                    entries
                        .flatten()
                        .any(|e| e.path().extension().is_some_and(|ext| ext == "torrent"))
                })
                .unwrap_or(false)
        })
        .await?;
        session.stop().await;
    }
    drop(seeded);
    seeder.shutdown().await?;

    // No seeder any more: what is restored is complete on its own.
    let session = persistent_session(download_root.path(), persistence.path()).await?;
    let handle = restored_handle(&session).await?;
    ensure!(handle.version() == TorrentVersion::V2);
    ensure!(handle.info_hashes() == created.info_hashes);
    completed(&handle).await?;
    ensure!(missing_layers(&handle) == Some(0));
    verify_dataset(download_root.path())?;
    session.stop().await;
    return Ok(());
}

/// A hybrid from a `btmh`: the info dict says it is a hybrid, so the torrent is keyed by its v1
/// hash from then on, as if its `.torrent` had been added. The seeder, a hybrid, has to answer
/// the handshake with the truncated v2 hash the magnet was dialed with.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_btmh_magnet_becomes_a_hybrid_keyed_by_its_v1_hash() -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let persistence = TempDir::new()?;
    let created = create(seed_root.path(), TorrentVersion::Hybrid).await?;
    let (seeder, _seeded) = seed(seed_root.path(), created.torrent).await?;
    let v1 = created.info_hashes.v1().context("no v1 hash")?;
    let v2 = created.info_hashes.v2().context("no v2 hash")?;
    let magnet = btmh_magnet(&created.info_hashes)?;

    let session = persistent_session(download_root.path(), persistence.path()).await?;
    let AddTorrentResponse::Added(_, handle) = add_magnet(
        &session,
        magnet.clone(),
        vec![seeder.listen_addr().context("no listener")?],
    )
    .await?
    else {
        anyhow::bail!("expected the torrent to be added");
    };
    ensure!(handle.version() == TorrentVersion::Hybrid);
    ensure!(handle.info_hashes() == created.info_hashes);
    ensure!(
        handle.info_hash() == v1,
        "the v1 hash is the key of a hybrid"
    );
    completed(&handle).await?;
    verify_dataset(download_root.path())?;

    // Found by either id.
    for key in [
        TorrentIdOrHash::Hash(v1),
        TorrentIdOrHash::Hash(v2.truncate_for_dht()),
        TorrentIdOrHash::HashV2(v2),
    ] {
        ensure!(session.get(key).is_some_and(|t| t.id() == handle.id()));
    }
    ensure!(session.with_torrents(|t| t.count()) == 1);
    ensure!(matches!(
        add_magnet(&session, magnet, Vec::new()).await?,
        AddTorrentResponse::AlreadyManaged(..)
    ));

    // The persisted files are keyed by the v1 hash, like for any hybrid.
    wait_until("the torrent to be persisted", || {
        persistence
            .path()
            .join(format!("{}.torrent", v1.as_string()))
            .exists()
    })
    .await?;
    session.stop().await;
    drop(seeder);

    let session = persistent_session(download_root.path(), persistence.path()).await?;
    let handle = restored_handle(&session).await?;
    ensure!(handle.version() == TorrentVersion::Hybrid);
    ensure!(handle.info_hash() == v1);
    ensure!(handle.info_hashes() == created.info_hashes);
    session.stop().await;
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Metadata that doesn't match
// -------------------------------------------------------------------------------------------

/// A peer that serves `info` as the metadata of the torrent it is dialed for, whether it is
/// right or not.
struct FakeMetadataPeer {
    address: SocketAddr,
    delivered: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl FakeMetadataPeer {
    async fn start(expected_hash: Id20, info: Vec<u8>) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let address = listener.local_addr()?;
        let delivered = Arc::new(AtomicBool::new(false));
        let flag = delivered.clone();
        let task = tokio::spawn(async move {
            if let Err(error) = Self::serve(listener, expected_hash, info, flag).await {
                eprintln!("fake metadata peer: {error:#}");
            }
        });
        return Ok(Self {
            address,
            delivered,
            task,
        });
    }

    async fn serve(
        listener: TcpListener,
        expected_hash: Id20,
        info: Vec<u8>,
        delivered: Arc<AtomicBool>,
    ) -> Result<()> {
        const UT_METADATA: u8 = 37;
        let (mut stream, _) = listener.accept().await?;
        let mut theirs = [0u8; 68];
        stream.read_exact(&mut theirs).await?;
        ensure!(
            theirs[28..48] == expected_hash.0,
            "dialed for another hash: {:?}",
            &theirs[28..48]
        );
        stream
            .write_all(&handshake(expected_hash.0, [0x42; 20], EXTENDED_BIT))
            .await?;
        let mut extended = vec![0u8];
        extended.extend_from_slice(
            format!(
                "d1:md11:ut_metadatai{UT_METADATA}ee13:metadata_sizei{}ee",
                info.len()
            )
            .as_bytes(),
        );
        stream.write_all(&wire_message(20, &extended)).await?;
        loop {
            let mut length = [0u8; 4];
            stream.read_exact(&mut length).await?;
            let length = u32::from_be_bytes(length) as usize;
            let mut frame = vec![0u8; length];
            stream.read_exact(&mut frame).await?;
            // A request for a metadata piece, to the id we declared.
            if frame.len() >= 2 && frame[0] == 20 && frame[1] == UT_METADATA {
                // Their ut_metadata id, from their extended handshake, is 3 in rqbit.
                let mut data = vec![3u8];
                data.extend_from_slice(
                    format!("d8:msg_typei1e5:piecei0e10:total_sizei{}ee", info.len()).as_bytes(),
                );
                data.extend_from_slice(&info);
                stream.write_all(&wire_message(20, &data)).await?;
                delivered.store(true, Ordering::SeqCst);
            }
        }
    }
}

impl Drop for FakeMetadataPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A TCP forwarder to `target` that keeps connections waiting until it is opened.
struct GatedForwarder {
    address: SocketAddr,
    open: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl GatedForwarder {
    async fn start(target: SocketAddr) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let address = listener.local_addr()?;
        let open = Arc::new(AtomicBool::new(false));
        let gate = open.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    return;
                };
                let gate = gate.clone();
                tokio::spawn(async move {
                    while !gate.load(Ordering::SeqCst) {
                        sleep(Duration::from_millis(10)).await;
                    }
                    if let Ok(mut upstream) = TcpStream::connect(target).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                });
            }
        });
        return Ok(Self {
            address,
            open,
            task,
        });
    }

    fn open(&self) {
        self.open.store(true, Ordering::SeqCst);
    }
}

impl Drop for GatedForwarder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Metadata whose SHA-256 is not the `btmh` is dropped, the peer that served it is not
/// believed, and a later, honest peer resolves the magnet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_that_does_not_match_the_btmh_is_dropped_and_another_peer_is_tried() -> Result<()>
{
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let created = create(seed_root.path(), TorrentVersion::V2).await?;
    let info = split_torrent_file(&created.torrent)?.info_bytes.to_vec();
    let (seeder, _seeded) = seed(seed_root.path(), created.torrent.clone()).await?;
    let magnet = btmh_magnet(&created.info_hashes)?;

    // The same info dict with another name: a different torrent.
    let mut tampered = info.clone();
    let at = tampered
        .windows(NAME.len())
        .position(|w| w == NAME.as_bytes())
        .context("the name is in the info dict")?;
    tampered[at] = b'X';
    ensure!(tampered != info && tampered.len() == info.len());

    let primary = created.info_hashes.primary();
    let fake = FakeMetadataPeer::start(primary, tampered).await?;
    let gate = GatedForwarder::start(seeder.listen_addr().context("no listener")?).await?;

    let downloader = LocalSession::new(download_root.path(), ListenerMode::TcpOnly, false).await?;
    let adding = tokio::spawn({
        let session: Arc<Session> = (*downloader).clone();
        let peers = vec![fake.address, gate.address];
        async move { add_magnet(&session, magnet, peers).await.map(|_| ()) }
    });

    wait_until("the fake peer to serve its metadata", || {
        fake.delivered.load(Ordering::SeqCst)
    })
    .await?;
    // It had its chance: the torrent must not exist, and the add is still waiting for a peer.
    sleep(Duration::from_millis(300)).await;
    ensure!(!adding.is_finished(), "the tampered metadata was accepted");
    ensure!(downloader.with_torrents(|t| t.count()) == 0);

    gate.open();
    adding.await??;
    let handle = downloader
        .get(TorrentIdOrHash::Hash(primary))
        .context("the torrent is not in the session")?;
    ensure!(handle.info_hashes() == created.info_hashes);
    completed(&handle).await?;
    verify_dataset(download_root.path())?;
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Incoming handshakes
// -------------------------------------------------------------------------------------------

/// Handshake with `info_hash` and return the id the other side answered with, if it answered.
async fn handshake_answer(address: SocketAddr, info_hash: [u8; 20]) -> Result<Option<[u8; 20]>> {
    let mut stream = TcpStream::connect(address).await?;
    stream
        .write_all(&handshake(info_hash, [7; 20], EXTENDED_BIT))
        .await?;
    let mut reply = [0u8; 68];
    return match timeout(DEADLINE, stream.read_exact(&mut reply)).await? {
        Ok(_) => {
            let mut id = [0u8; 20];
            id.copy_from_slice(&reply[28..48]);
            Ok(Some(id))
        }
        // Hung up without a handshake: not our torrent.
        Err(_) => Ok(None),
    };
}

/// A seeding hybrid answers to its v1 hash and to the truncated v2 hash, with the id the peer
/// used. A v2-only one answers to its truncated v2 hash. An id that is not theirs is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incoming_handshake_on_any_protocol_id_is_answered_with_the_same_id() -> Result<()> {
    for version in [TorrentVersion::Hybrid, TorrentVersion::V2] {
        let root = TempDir::new()?;
        let created = create(root.path(), version).await?;
        let (seeder, _seeded) = seed(root.path(), created.torrent).await?;
        let address = seeder.listen_addr().context("no listener")?;
        let truncated = created.info_hashes.v2_truncated().context("no v2")?;

        for id in created.info_hashes.protocol_ids() {
            let answer = handshake_answer(address, id.0).await?;
            ensure!(answer == Some(id.0), "{version}: {id:?} got {answer:?}");
        }
        ensure!(handshake_answer(address, truncated.0).await? == Some(truncated.0));
        ensure!(
            handshake_answer(address, [0x5a; 20]).await?.is_none(),
            "{version}: an unknown id must be refused"
        );
        // The full 32 bytes of the v2 hash are not a protocol id: the first 20 are.
        let v2 = created.info_hashes.v2().context("no v2")?;
        ensure!(
            handshake_answer(address, <[u8; 20]>::try_from(&v2.0[12..])?)
                .await?
                .is_none(),
            "{version}: the last 20 bytes of the v2 hash are not an id"
        );
    }
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// BEP 53 `so`
// -------------------------------------------------------------------------------------------

/// The names of the files that a handle selects, in `file_infos` order.
fn selected_names(handle: &ManagedTorrent) -> Result<Vec<String>> {
    let only_files = handle.only_files().context("all files are selected")?;
    let names = handle.with_metadata(|m| {
        only_files
            .iter()
            .map(|index| {
                m.file_infos[*index]
                    .relative_filename
                    .to_string_lossy()
                    .into_owned()
            })
            .collect()
    })?;
    return Ok(names);
}

/// `so` counts the files of the `file tree`: the gaps that rqbit makes into virtual padding
/// files between the files of a v2-only torrent are not counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn select_only_on_a_v2_only_magnet_counts_the_files_of_the_file_tree() -> Result<()> {
    let seed_root = TempDir::new()?;
    let created = create(seed_root.path(), TorrentVersion::V2).await?;
    let (seeder, _seeded) = seed(seed_root.path(), created.torrent).await?;
    let peers = vec![seeder.listen_addr().context("no listener")?];
    let magnet = btmh_magnet(&created.info_hashes)?;

    // The tree: 0 a.bin, 1 empty, 2 exact.bin, 3 multi.bin, 4 sub/inner.bin, 5 tail.bin. Not
    // the positions in rqbit's file list, which has the virtual pads between them.
    let download_root = TempDir::new()?;
    let downloader = LocalSession::new(download_root.path(), ListenerMode::TcpOnly, false).await?;
    let AddTorrentResponse::Added(_, handle) =
        add_magnet(&downloader, format!("{magnet}&so=3,4"), peers.clone()).await?
    else {
        anyhow::bail!("expected the torrent to be added");
    };
    ensure!(
        handle.with_metadata(|m| m.file_infos.len())? > FILES.len(),
        "the torrent has virtual padding files"
    );
    ensure!(
        selected_names(&handle)? == ["multi.bin", "sub/inner.bin"],
        "selected: {:?}",
        selected_names(&handle)?
    );
    completed(&handle).await?;
    verify_files(download_root.path(), &["multi.bin", "sub/inner.bin"])?;
    // Nothing else was wanted.
    let dir = download_root.path().join(NAME);
    for (name, len, seed) in FILES {
        if name == "multi.bin" || name == "sub/inner.bin" || len == 0 {
            continue;
        }
        let present = std::fs::read(dir.join(name)).ok();
        ensure!(
            present != Some(content(len, seed)),
            "{name} was downloaded, it was not selected"
        );
    }

    // Out of range is an error, by the file count of the tree.
    let other_root = TempDir::new()?;
    let other = LocalSession::new(other_root.path(), ListenerMode::TcpOnly, false).await?;
    let error = match add_magnet(&other, format!("{magnet}&so=6"), peers).await {
        Ok(_) => anyhow::bail!("file 6 doesn't exist"),
        Err(error) => error,
    };
    let text = format!("{error:#}");
    ensure!(text.contains("out of range"), "{text}");
    return Ok(());
}
