#![allow(clippy::needless_return)]

//! BEP 52 slice 3: v2 piece verification and storage, end to end.
//!
//! A v2-only (or hybrid) multi-file torrent, with several sizes, gaps between files and an
//! empty file, travels between two rqbit sessions on loopback. The downloader's requests are
//! recorded by a proxy, to check that it never asks for a block that lies entirely in a gap.

#[allow(dead_code)]
mod common;

use std::{
    collections::BTreeSet,
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, LocalSession, completed};
use librqbit::{
    AddTorrent, AddTorrentOptions, CreateTorrentOptions, ListenerMode, ManagedTorrent, Session,
    SessionOptions, SessionPersistenceConfig, TorrentStatsState, create_torrent,
    spawn_utils::BlockingSpawner,
};
use librqbit_core::{info_hash::TorrentVersion, merkle};
use librqbit_protocol_test_support::peer::{handshake, wire_message};
use sha1w::ISha1;
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};

const PIECE_LENGTH: u32 = 32768;
const CHUNK: usize = 16384;
const NAME: &str = "v2set";

const ID_UNCHOKE: u8 = 1;
const ID_BITFIELD: u8 = 5;
const ID_REQUEST: u8 = 6;
const ID_PIECE: u8 = 7;

/// (path, length, seed), in the order of the `file tree`.
///
/// Pieces of 32 KiB: `a.bin` is one piece with a 31 KiB gap after it, `exact.bin` fills a piece,
/// `multi.bin` has 5 pieces and a short last one, `inner.bin` leaves a gap that holds a whole
/// chunk, `tail.bin` is the short last piece of the torrent.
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

/// Create the torrent of the dataset, written under `root/NAME`.
async fn create(root: &Path, version: TorrentVersion) -> Result<bytes::Bytes> {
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
    return created.as_bytes();
}

type Requests = Arc<Mutex<Vec<(u32, u32, u32)>>>;

/// Forwards connections to `target` and records the `request` messages of the connecting side.
struct RecordingProxy {
    address: SocketAddr,
    requests: Requests,
    task: JoinHandle<()>,
}

impl RecordingProxy {
    async fn start(target: SocketAddr) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let address = listener.local_addr()?;
        let requests = Requests::default();
        let task = tokio::spawn({
            let requests = requests.clone();
            async move {
                loop {
                    let Ok((client, _)) = listener.accept().await else {
                        return;
                    };
                    let requests = requests.clone();
                    tokio::spawn(async move {
                        let _ = Self::forward(client, target, &requests).await;
                    });
                }
            }
        });
        return Ok(Self {
            address,
            requests,
            task,
        });
    }

    async fn forward(client: TcpStream, target: SocketAddr, requests: &Requests) -> Result<()> {
        let server = TcpStream::connect(target).await?;
        let (mut client_read, mut client_write) = client.into_split();
        let (mut server_read, mut server_write) = server.into_split();
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut server_read, &mut client_write).await;
        });
        let mut greeting = [0u8; 68];
        client_read.read_exact(&mut greeting).await?;
        server_write.write_all(&greeting).await?;
        loop {
            let mut length = [0u8; 4];
            client_read.read_exact(&mut length).await?;
            let mut frame = vec![0u8; u32::from_be_bytes(length) as usize];
            client_read.read_exact(&mut frame).await?;
            if frame.first() == Some(&ID_REQUEST) && frame.len() >= 13 {
                requests.lock().unwrap().push((
                    u32::from_be_bytes(frame[1..5].try_into()?),
                    u32::from_be_bytes(frame[5..9].try_into()?),
                    u32::from_be_bytes(frame[9..13].try_into()?),
                ));
            }
            server_write.write_all(&length).await?;
            server_write.write_all(&frame).await?;
        }
    }

    fn requests(&self) -> Vec<(u32, u32, u32)> {
        return self.requests.lock().unwrap().clone();
    }
}

impl Drop for RecordingProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Every chunk of every piece, except the chunks that lie entirely in a gap.
fn expected_requests(handle: &ManagedTorrent) -> Result<BTreeSet<(u32, u32, u32)>> {
    let (file_infos, total) = handle
        .with_metadata(|m| (m.file_infos.clone(), m.lengths().total_length()))
        .context("no metadata")?;
    let gaps: Vec<_> = file_infos
        .iter()
        .filter(|fi| fi.attrs.padding)
        .map(|fi| fi.offset_in_torrent..fi.offset_in_torrent + fi.len)
        .collect();
    let piece_length = PIECE_LENGTH as u64;
    let mut expected = BTreeSet::new();
    for piece in 0..total.div_ceil(piece_length) {
        let piece_start = piece * piece_length;
        let piece_end = (piece_start + piece_length).min(total);
        let mut begin = piece_start;
        while begin < piece_end {
            let end = (begin + CHUNK as u64).min(piece_end);
            if !gaps.iter().any(|gap| gap.start <= begin && end <= gap.end) {
                expected.insert((
                    piece as u32,
                    (begin - piece_start) as u32,
                    (end - begin) as u32,
                ));
            }
            begin = end;
        }
    }
    return Ok(expected);
}

fn verify_dataset(root: &Path) -> Result<()> {
    let dir = root.join(NAME);
    for (name, len, seed) in FILES {
        let bytes = std::fs::read(dir.join(name)).with_context(|| format!("reading {name}"))?;
        ensure!(bytes == content(len, seed), "wrong content in {name}");
    }
    // Gaps are never stored, not even as the synthetic `.pad` files of BEP 47.
    let mut stack = vec![dir];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d)? {
            let entry = entry?;
            ensure!(
                entry.file_name() != ".pad",
                "gap written at {:?}",
                entry.path()
            );
            if entry.file_type()?.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    return Ok(());
}

async fn transfer(version: TorrentVersion) -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let torrent = create(seed_root.path(), version).await?;

    let seeder = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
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
    ensure!(seed.version() == version);
    let seed_stats = seed.stats();
    ensure!(seed_stats.finished, "{seed_stats:?}");
    ensure!(seed_stats.v2_verified == Some(true), "{seed_stats:?}");

    let proxy = RecordingProxy::start(seeder.listen_addr().context("no seed listener")?).await?;
    let downloader = LocalSession::new(download_root.path(), ListenerMode::TcpOnly, false).await?;
    let download = timeout(
        DEADLINE,
        downloader.add_torrent(
            AddTorrent::from_bytes(torrent),
            Some(AddTorrentOptions {
                disable_trackers: true,
                initial_peers: Some(vec![proxy.address]),
                ..Default::default()
            }),
        ),
    )
    .await
    .context("adding the torrent timed out")??
    .into_handle()
    .context("the downloader has no handle")?;
    completed(&download).await?;
    ensure!(download.version() == version);
    ensure!(download.info_hashes() == seed.info_hashes());
    let stats = download.stats();
    ensure!(
        stats.finished && stats.progress_bytes == stats.total_bytes,
        "{stats:?}"
    );
    ensure!(stats.v2_verified == Some(true), "{stats:?}");

    verify_dataset(download_root.path())?;

    // The downloader never asked for a block lying entirely in a gap, and asked for the rest.
    let requests = proxy.requests();
    let requested: BTreeSet<_> = requests.iter().copied().collect();
    ensure!(
        requested.len() == requests.len(),
        "some chunk was requested twice: {requests:?}"
    );
    let expected = expected_requests(&download)?;
    ensure!(
        requested == expected,
        "requests differ from the gap-aware expectation.\nrequested: {requested:?}\nexpected: {expected:?}"
    );
    // The gaps are really there to avoid: a whole chunk of one is missing from the requests.
    let all_chunks =
        download.with_metadata(|m| m.lengths().total_length().div_ceil(CHUNK as u64))?;
    ensure!(
        (requested.len() as u64) < all_chunks,
        "the test dataset has no whole-chunk gap"
    );

    downloader.shutdown().await?;
    seeder.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_only_multi_file_torrent_transfers_between_sessions() -> Result<()> {
    return transfer(TorrentVersion::V2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_multi_file_torrent_transfers_between_sessions() -> Result<()> {
    return transfer(TorrentVersion::Hybrid).await;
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
        ..Default::default()
    };
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_only_download_resumes_from_persistence() -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let persistence = TempDir::new()?;
    let torrent = create(seed_root.path(), TorrentVersion::V2).await?;
    let seeder = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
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
    let seed_address = seeder.listen_addr().context("no seed listener")?;

    let info_hashes = {
        let session = timeout(
            DEADLINE,
            Session::new_with_opts(
                download_root.path().to_owned(),
                persistent_options(persistence.path()),
            ),
        )
        .await??;
        let handle = session
            .add_torrent(
                AddTorrent::from_bytes(torrent),
                Some(AddTorrentOptions {
                    disable_trackers: true,
                    initial_peers: Some(vec![seed_address]),
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .context("no handle")?;
        completed(&handle).await?;
        ensure!(handle.version() == TorrentVersion::V2);
        session.stop().await;
        handle.info_hashes()
    };
    // Nobody to download from any more: what comes back is what is on disk.
    seeder.shutdown().await?;
    drop(seed);

    let session = timeout(
        DEADLINE,
        Session::new_with_opts(
            download_root.path().to_owned(),
            persistent_options(persistence.path()),
        ),
    )
    .await??;
    let handle = timeout(DEADLINE, async {
        loop {
            if let Some(handle) = session.with_torrents(|t| t.map(|(_, t)| t.clone()).next()) {
                return handle;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("the torrent was not restored")?;
    ensure!(handle.version() == TorrentVersion::V2);
    ensure!(handle.info_hashes() == info_hashes);
    completed(&handle).await?;
    let stats = handle.stats();
    ensure!(
        stats.finished && stats.progress_bytes == stats.total_bytes,
        "{stats:?}"
    );
    verify_dataset(download_root.path())?;
    session.stop().await;
    return Ok(());
}

/// A flipped byte on disk makes exactly the pieces of that block missing, not more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_initial_check_finds_exactly_the_corrupted_piece() -> Result<()> {
    let root = TempDir::new()?;
    let torrent = create(root.path(), TorrentVersion::V2).await?;
    // Flip a byte in the third piece of multi.bin.
    let path = root.path().join(NAME).join("multi.bin");
    let mut data = std::fs::read(&path)?;
    data[2 * PIECE_LENGTH as usize + 5] ^= 0xff;
    std::fs::write(&path, data)?;

    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(torrent),
            Some(AddTorrentOptions {
                overwrite: true,
                paused: true,
                disable_trackers: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("no handle")?;
    handle.wait_until_initialized().await?;
    let stats = handle.stats();
    ensure!(!stats.finished, "{stats:?}");
    ensure!(
        stats.progress_bytes == stats.total_bytes - PIECE_LENGTH as u64,
        "exactly one piece (of {PIECE_LENGTH} bytes) must be missing: {stats:?}"
    );
    return Ok(());
}

/// A hybrid `.torrent` that contradicts itself: the SHA-1 hashes of v1 are over content `a`, the
/// merkle tree of v2 over content `b`. Both halves are valid and agree on the file list.
fn inconsistent_hybrid(name: &str, a: &[u8], b: &[u8]) -> (Vec<u8>, [u8; 20]) {
    fn sha1(bytes: &[u8]) -> [u8; 20] {
        let mut digest = sha1w::Sha1::new();
        digest.update(bytes);
        return digest.finish();
    }
    let pl = 16384usize;
    let leaves = merkle::leaves_from_data(b);
    let layer = merkle::piece_layer_from_leaves(&leaves, pl as u64).unwrap();
    let root = merkle::root_from_file_leaves(&leaves, pl as u64).unwrap();

    let mut info = b"d9:file treed".to_vec();
    info.extend_from_slice(
        format!(
            "{}:{name}d0:d6:lengthi{}e11:pieces root32:",
            name.len(),
            a.len()
        )
        .as_bytes(),
    );
    info.extend_from_slice(&root);
    info.extend_from_slice(b"eee");
    info.extend_from_slice(format!("6:lengthi{}e12:meta versioni2e", a.len()).as_bytes());
    info.extend_from_slice(format!("4:name{}:{name}12:piece lengthi{pl}e", name.len()).as_bytes());
    let pieces: Vec<u8> = a.chunks(pl).flat_map(sha1).collect();
    info.extend_from_slice(format!("6:pieces{}:", pieces.len()).as_bytes());
    info.extend_from_slice(&pieces);
    info.push(b'e');

    let mut torrent = b"d4:info".to_vec();
    torrent.extend_from_slice(&info);
    let layer: Vec<u8> = layer.iter().flatten().copied().collect();
    torrent.extend_from_slice(b"12:piece layersd32:");
    torrent.extend_from_slice(&root);
    torrent.extend_from_slice(format!("{}:", layer.len()).as_bytes());
    torrent.extend_from_slice(&layer);
    torrent.extend_from_slice(b"ee");
    return (torrent, sha1(&info));
}

async fn wait_for_error(handle: &Arc<ManagedTorrent>) -> Result<String> {
    return timeout(DEADLINE, async {
        loop {
            let stats = handle.stats();
            if matches!(stats.state, TorrentStatsState::Error) {
                return stats.error.unwrap_or_default();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("the torrent never went to the error state");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_inconsistency_found_by_the_initial_check_is_an_error() -> Result<()> {
    let a = content(3 * 16384 / 2, 1);
    let b = content(3 * 16384 / 2, 2);
    let (torrent, _) = inconsistent_hybrid("liar.bin", &a, &b);
    let root = TempDir::new()?;
    std::fs::write(root.path().join("liar.bin"), &a)?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(torrent),
            Some(AddTorrentOptions {
                overwrite: true,
                disable_trackers: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("no handle")?;
    let error = wait_for_error(&handle).await?;
    ensure!(error.contains("inconsistent"), "{error}");
    ensure!(error.contains("piece 0"), "{error}");
    return Ok(());
}

/// Serves `stream` as a seed of `info_hash`, with pieces of 16 KiB.
async fn scripted_seed(
    info_hash: [u8; 20],
    stream: Vec<u8>,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let address = listener.local_addr()?;
    let pieces = stream.len().div_ceil(CHUNK);
    let stream = Arc::new(stream);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let stream = stream.clone();
            tokio::spawn(async move {
                let _: Result<()> = async {
                    let mut greeting = [0u8; 68];
                    socket.read_exact(&mut greeting).await?;
                    socket
                        .write_all(&handshake(info_hash, [9; 20], [0; 8]))
                        .await?;
                    let mut bitfield = vec![0u8; pieces.div_ceil(8)];
                    for piece in 0..pieces {
                        bitfield[piece / 8] |= 0x80 >> (piece % 8);
                    }
                    socket
                        .write_all(&wire_message(ID_BITFIELD, &bitfield))
                        .await?;
                    socket.write_all(&wire_message(ID_UNCHOKE, &[])).await?;
                    loop {
                        let mut length = [0u8; 4];
                        socket.read_exact(&mut length).await?;
                        let length = u32::from_be_bytes(length) as usize;
                        if length == 0 {
                            continue;
                        }
                        let mut frame = vec![0u8; length];
                        socket.read_exact(&mut frame).await?;
                        if frame[0] != ID_REQUEST {
                            continue;
                        }
                        let index = u32::from_be_bytes(frame[1..5].try_into()?);
                        let begin = u32::from_be_bytes(frame[5..9].try_into()?);
                        let len = u32::from_be_bytes(frame[9..13].try_into()?);
                        let start = index as usize * CHUNK + begin as usize;
                        let mut payload = Vec::new();
                        payload.extend_from_slice(&index.to_be_bytes());
                        payload.extend_from_slice(&begin.to_be_bytes());
                        payload.extend_from_slice(&stream[start..start + len as usize]);
                        socket.write_all(&wire_message(ID_PIECE, &payload)).await?;
                    }
                }
                .await;
            });
        }
    });
    return Ok((address, task));
}

/// The data satisfies the v1 hashes of the contradicting torrent and not its v2 ones: the
/// downloader must stop with the inconsistency, not throw the piece away and ask again forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_inconsistency_found_while_downloading_stops_the_torrent() -> Result<()> {
    let a = content(3 * 16384 / 2, 1);
    let b = content(3 * 16384 / 2, 2);
    let (torrent, info_hash) = inconsistent_hybrid("liar.bin", &a, &b);
    let (address, task) = scripted_seed(info_hash, a).await?;
    let root = TempDir::new()?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(torrent),
            Some(AddTorrentOptions {
                disable_trackers: true,
                initial_peers: Some(vec![address]),
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("no handle")?;
    let error = wait_for_error(&handle).await?;
    task.abort();
    ensure!(error.contains("inconsistent"), "{error}");
    // The SHA-256 of the data it got is not in the file, and it is the v2 side that failed.
    ensure!(error.contains("doesn't match its v2"), "{error}");
    return Ok(());
}
