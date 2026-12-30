#![allow(clippy::needless_return)]

//! BEP 52 slice 6: the v2 bit, the upgrade of hybrid connections, and the two swarms of a hybrid
//! torrent.
//!
//! - Handshakes: scripted peers see what a real rqbit sends, and answer with what they like.
//!   Scripted dialers see what a real rqbit seeder answers.
//! - Dual swarm: fake HTTP and UDP trackers record the announces of a real rqbit, and answer
//!   with different peers per id. A gate in front of a real seeder only lets the dialler in
//!   with the id it likes.
//! - DHT: a local DHT cluster, a hybrid seeder and a downloader with a `btmh` magnet.

#[allow(dead_code)]
mod common;

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, LocalSession, completed};
use dht::{Dht, DhtBuilder, DhtConfig};
use futures::StreamExt;
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, CreateTorrentOptions, DhtNodeConfig,
    ListenerMode, ListenerOptions, ManagedTorrent, Session, SessionOptions, create_torrent,
    piece_layers::torrent_bytes_with_layers, spawn_utils::BlockingSpawner,
};
use librqbit_core::{
    hash_id::Id20,
    info_hash::{InfoHashes, TorrentVersion},
    torrent_metainfo_v2::split_torrent_file,
};
use librqbit_protocol_test_support::{
    peer::{handshake, wire_message},
    tracker_phase3::{AnnounceEvent, AnnounceObservation, Phase3HttpTracker, Phase3UdpTracker},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::{sleep, timeout},
};

const PIECE_LENGTH: u32 = 32768;
const NAME: &str = "swarmset";
const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

const ID_HAVE_NONE: u8 = 15;
const ID_ALLOWED_FAST: u8 = 17;
const ID_HASH_REQUEST: u8 = 21;

/// The v2 bit of the handshake: `0x10` of the last reserved byte.
const V2_BIT: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 0x10];
/// The Fast bit.
const FAST_BIT: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 0x04];
/// The extension bit.
const EXTENDED_BIT: [u8; 8] = [0, 0, 0, 0, 0, 0x10, 0, 0];

/// (path, length, seed). Pieces of 32 KiB: `multi.bin` has 5 pieces and `inner.bin` 2, so those
/// two need a piece layer. The others fit in a piece.
const FILES: [(&str, usize, u32); 6] = [
    ("a.bin", 1000, 1),
    ("empty", 0, 4),
    ("exact.bin", 32768, 2),
    ("multi.bin", 151072, 3),
    ("sub/inner.bin", 40000, 5),
    ("tail.bin", 777, 6),
];

/// A dataset of files that all fit in a piece, so that its torrent has no piece layers.
const SMALL_FILES: [(&str, usize, u32); 3] =
    [("a.bin", 1000, 1), ("b.bin", 5000, 7), ("c.bin", 2222, 9)];

fn content(len: usize, seed: u32) -> Vec<u8> {
    return (0..len as u32)
        .map(|i| (i.wrapping_mul(7).wrapping_add(seed) % 251) as u8)
        .collect();
}

fn write_dataset(dir: &Path, files: &[(&str, usize, u32)]) -> Result<()> {
    std::fs::create_dir_all(dir.join("sub"))?;
    for (name, len, seed) in files {
        std::fs::write(dir.join(name), content(*len, *seed))?;
    }
    return Ok(());
}

fn verify_dataset(root: &Path, files: &[(&str, usize, u32)]) -> Result<()> {
    let dir = root.join(NAME);
    for (name, len, seed) in files {
        let bytes = std::fs::read(dir.join(name)).with_context(|| format!("reading {name}"))?;
        ensure!(bytes == content(*len, *seed), "wrong content in {name}");
    }
    return Ok(());
}

struct Created {
    torrent: bytes::Bytes,
    info_hashes: InfoHashes,
}

impl Created {
    fn v1(&self) -> [u8; 20] {
        return self.info_hashes.v1().expect("no v1 hash").0;
    }

    fn v2_id(&self) -> [u8; 20] {
        return self.info_hashes.v2_truncated().expect("no v2 hash").0;
    }
}

async fn create_with(
    root: &Path,
    version: TorrentVersion,
    files: &[(&str, usize, u32)],
    trackers: Vec<String>,
) -> Result<Created> {
    let dir = root.join(NAME);
    write_dataset(&dir, files)?;
    let created = create_torrent(
        &dir,
        CreateTorrentOptions {
            name: Some(NAME),
            piece_length: Some(PIECE_LENGTH),
            version,
            trackers,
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

async fn create(root: &Path, version: TorrentVersion) -> Result<Created> {
    return create_with(root, version, &FILES, Vec::new()).await;
}

/// A hybrid torrent of small files, with `private` in its info dict.
async fn create_private_hybrid(root: &Path, trackers: Vec<String>) -> Result<Created> {
    let public = create_with(root, TorrentVersion::Hybrid, &SMALL_FILES, trackers).await?;
    let parts = split_torrent_file(&public.torrent)?;
    ensure!(parts.piece_layers.as_ref().is_none_or(|l| l.is_empty()));
    // `private` sorts after every key of the info dict.
    let mut info = parts.info_bytes.to_vec();
    ensure!(info.pop() == Some(b'e'));
    info.extend_from_slice(b"7:privatei1ee");
    let torrent = bytes::Bytes::from(torrent_bytes_with_layers(
        &public.torrent,
        &info,
        &Default::default(),
    )?);
    let parts = split_torrent_file(&torrent)?;
    let hashes = librqbit_core::info_hash::InfoHashes::from_info_bytes(
        parts.info_bytes,
        true,
        Some(librqbit_core::info_hash::META_VERSION_V2),
    )?;
    ensure!(hashes != public.info_hashes);
    return Ok(Created {
        torrent,
        info_hashes: hashes,
    });
}

/// The same `.torrent`, without its `piece layers`.
fn strip_layers(torrent: &[u8]) -> Result<bytes::Bytes> {
    let parts = split_torrent_file(torrent)?;
    ensure!(parts.piece_layers.is_some(), "the torrent had no layers");
    let stripped = torrent_bytes_with_layers(torrent, parts.info_bytes, &Default::default())?;
    ensure!(split_torrent_file(&stripped)?.piece_layers.is_none());
    return Ok(stripped.into());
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

fn missing_layers(handle: &ManagedTorrent) -> Option<usize> {
    return handle
        .with_metadata(|m| m.piece_layers().map(|layers| layers.missing()))
        .ok()
        .flatten();
}

async fn add(
    session: &Arc<Session>,
    torrent: bytes::Bytes,
    peers: Vec<SocketAddr>,
    overwrite: bool,
    trackers: bool,
) -> Result<Arc<ManagedTorrent>> {
    return timeout(
        DEADLINE,
        session.add_torrent(
            AddTorrent::from_bytes(torrent),
            Some(AddTorrentOptions {
                overwrite,
                enable_fast: true,
                disable_trackers: !trackers,
                initial_peers: Some(peers),
                ..Default::default()
            }),
        ),
    )
    .await
    .context("adding the torrent timed out")??
    .into_handle()
    .context("no handle");
}

async fn seed(root: &Path, torrent: bytes::Bytes) -> Result<(LocalSession, Arc<ManagedTorrent>)> {
    let seeder = LocalSession::new(root, ListenerMode::TcpOnly, false).await?;
    let handle = add(&seeder, torrent, Vec::new(), true, false).await?;
    completed(&handle).await?;
    return Ok((seeder, handle));
}

fn peer_stats(handle: &ManagedTorrent) -> Vec<(Option<bool>, Option<bool>)> {
    let Some(live) = handle.live() else {
        return Vec::new();
    };
    return live
        .per_peer_stats_snapshot(Default::default())
        .peers
        .values()
        .map(|p| (p.supports_v2, p.protocol_v2))
        .collect();
}

// -------------------------------------------------------------------------------------------
// Handshakes: a scripted peer that is dialled
// -------------------------------------------------------------------------------------------

/// The info hash and reserved bytes of the handshakes a fake peer got.
type Greetings = Arc<Mutex<Vec<([u8; 20], [u8; 8])>>>;

/// A peer that answers every handshake with the info hash `reply`, says it speaks v2 and Fast,
/// and then has no pieces. It records what it was sent.
struct Scripted {
    address: SocketAddr,
    /// The info hash and reserved bytes of every handshake it got.
    greetings: Greetings,
    /// The ids of the messages it got, in order.
    messages: Arc<Mutex<Vec<u8>>>,
    /// The connections that ended.
    closed: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Scripted {
    async fn start(reply: [u8; 20]) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let greetings = Arc::new(Mutex::new(Vec::new()));
        let messages = Arc::new(Mutex::new(Vec::new()));
        let closed = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn({
            let (greetings, messages, closed) =
                (greetings.clone(), messages.clone(), closed.clone());
            async move {
                loop {
                    let Ok((mut socket, _)) = listener.accept().await else {
                        return;
                    };
                    let (greetings, messages, closed) =
                        (greetings.clone(), messages.clone(), closed.clone());
                    tokio::spawn(async move {
                        let _: Result<()> = async {
                            let mut greeting = [0u8; 68];
                            socket.read_exact(&mut greeting).await?;
                            greetings
                                .lock()
                                .unwrap()
                                .push((greeting[28..48].try_into()?, greeting[20..28].try_into()?));
                            let mut reserved = V2_BIT;
                            for (byte, fast) in reserved.iter_mut().zip(FAST_BIT) {
                                *byte |= fast;
                            }
                            socket
                                .write_all(&handshake(reply, [9; 20], reserved))
                                .await?;
                            socket.write_all(&wire_message(ID_HAVE_NONE, &[])).await?;
                            loop {
                                let mut length = [0u8; 4];
                                socket.read_exact(&mut length).await?;
                                let length = u32::from_be_bytes(length) as usize;
                                if length == 0 {
                                    continue;
                                }
                                let mut frame = vec![0u8; length];
                                socket.read_exact(&mut frame).await?;
                                messages.lock().unwrap().push(frame[0]);
                            }
                        }
                        .await;
                        closed.fetch_add(1, Ordering::SeqCst);
                    });
                }
            }
        });
        return Ok(Self {
            address,
            greetings,
            messages,
            closed,
            task,
        });
    }

    fn greetings(&self) -> Vec<([u8; 20], [u8; 8])> {
        return self.greetings.lock().unwrap().clone();
    }

    fn got_message(&self, id: u8) -> bool {
        return self.messages.lock().unwrap().contains(&id);
    }
}

impl Drop for Scripted {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Whether a handshake's reserved bytes have the v2 bit, and the extension bit.
fn bits(reserved: [u8; 8]) -> (bool, bool) {
    return (
        reserved[7] & V2_BIT[7] != 0,
        reserved[5] & EXTENDED_BIT[5] != 0,
    );
}

/// Outgoing on a hybrid: rqbit sends the v1 hash with the v2 bit, and the connection is what the
/// answer makes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outgoing_on_a_hybrid_offers_the_upgrade_and_follows_the_answer() -> Result<()> {
    #[derive(Debug, Clone, Copy)]
    enum Answer {
        TruncatedV2,
        V1WithTheBit,
        UnknownHash,
    }
    for answer in [
        Answer::TruncatedV2,
        Answer::V1WithTheBit,
        Answer::UnknownHash,
    ] {
        let seed_root = TempDir::new()?;
        let download_root = TempDir::new()?;
        let created = create(seed_root.path(), TorrentVersion::Hybrid).await?;
        let stripped = strip_layers(&created.torrent)?;
        let reply = match answer {
            Answer::TruncatedV2 => created.v2_id(),
            Answer::V1WithTheBit => created.v1(),
            Answer::UnknownHash => [0xab; 20],
        };
        let peer = Scripted::start(reply).await?;
        let downloader =
            LocalSession::new(download_root.path(), ListenerMode::TcpOnly, false).await?;
        let handle = add(&downloader, stripped, vec![peer.address], false, false).await?;
        ensure!(handle.version() == TorrentVersion::Hybrid);

        wait_until("the handshake", || !peer.greetings().is_empty()).await?;
        let (hash, reserved) = peer.greetings()[0];
        ensure!(hash == created.v1(), "{answer:?}: dialled with {hash:?}");
        ensure!(bits(reserved) == (true, true), "{answer:?}: {reserved:?}");

        match answer {
            Answer::TruncatedV2 => {
                // A v2 connection: hash requests flow, and it says so.
                wait_until("a hash request", || peer.got_message(ID_HASH_REQUEST)).await?;
                wait_until("the connection to be a v2 one", || {
                    peer_stats(&handle).contains(&(Some(true), Some(true)))
                })
                .await?;
            }
            Answer::V1WithTheBit => {
                // The bit the peer sets does not make it a v2 connection.
                wait_until("the v2 bit of the peer", || !peer_stats(&handle).is_empty()).await?;
                sleep(Duration::from_secs(2)).await;
                ensure!(
                    !peer.got_message(ID_HASH_REQUEST),
                    "asked a v1 connection for hashes"
                );
                let stats = peer_stats(&handle);
                ensure!(
                    stats.iter().all(|s| *s == (Some(true), Some(false))),
                    "{stats:?}"
                );
                ensure!(missing_layers(&handle) == Some(2));
            }
            Answer::UnknownHash => {
                wait_until("the connection to be dropped", || {
                    peer.closed.load(Ordering::SeqCst) >= 1
                })
                .await?;
                ensure!(peer_stats(&handle).is_empty());
                ensure!(!peer.got_message(ID_HASH_REQUEST));
            }
        }
    }
    return Ok(());
}

/// A v1 torrent and a v2-only one never set the bit: it offers an upgrade, and only hybrids can.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v1_and_v2_only_torrents_never_set_the_v2_bit() -> Result<()> {
    for version in [TorrentVersion::V1, TorrentVersion::V2] {
        let seed_root = TempDir::new()?;
        let download_root = TempDir::new()?;
        let created = create(seed_root.path(), version).await?;
        let id = match version {
            TorrentVersion::V1 => created.v1(),
            _ => created.v2_id(),
        };
        let peer = Scripted::start(id).await?;
        let downloader =
            LocalSession::new(download_root.path(), ListenerMode::TcpOnly, false).await?;
        let handle = add(
            &downloader,
            created.torrent,
            vec![peer.address],
            false,
            false,
        )
        .await?;
        wait_until("the handshake", || !peer.greetings().is_empty()).await?;
        let (hash, reserved) = peer.greetings()[0];
        ensure!(hash == id, "{version:?}: dialled with {hash:?}");
        ensure!(bits(reserved) == (false, true), "{version:?}: {reserved:?}");
        if version == TorrentVersion::V2 {
            // Every connection of a v2-only torrent is a v2 one, bit or not.
            wait_until("the connection to be a v2 one", || {
                peer_stats(&handle).contains(&(Some(true), Some(true)))
            })
            .await?;
        } else {
            wait_until("a live peer", || !peer_stats(&handle).is_empty()).await?;
            ensure!(peer_stats(&handle).iter().all(|s| s.1 == Some(false)));
        }
    }
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Handshakes: a scripted dialler
// -------------------------------------------------------------------------------------------

/// Dial `address` with `hash` and `bit`, and return the hash and the reserved bytes it answers
/// with. `None` if it hangs up.
async fn dial(
    address: SocketAddr,
    hash: [u8; 20],
    bit: bool,
) -> Result<Option<([u8; 20], [u8; 8])>> {
    let mut stream = TcpStream::connect(address).await?;
    let mut reserved = EXTENDED_BIT;
    if bit {
        reserved[7] |= V2_BIT[7];
    }
    stream
        .write_all(&handshake(hash, [7; 20], reserved))
        .await?;
    let mut reply = [0u8; 68];
    return match timeout(DEADLINE, stream.read_exact(&mut reply)).await? {
        Ok(_) => Ok(Some((reply[28..48].try_into()?, reply[20..28].try_into()?))),
        Err(_) => Ok(None),
    };
}

/// Incoming on a seeding hybrid: v1 with the bit is answered with the truncated v2 hash, the
/// other ids with themselves. An answer never sets the bit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incoming_on_a_seeding_hybrid_answers_with_the_id_it_upgrades_to() -> Result<()> {
    let root = TempDir::new()?;
    let created = create(root.path(), TorrentVersion::Hybrid).await?;
    let (seeder, _handle) = seed(root.path(), created.torrent.clone()).await?;
    let address = seeder.listen_addr().context("no listener")?;
    let (v1, v2) = (created.v1(), created.v2_id());

    for (sent, bit, expected) in [
        (v1, true, v2),
        (v1, false, v1),
        (v2, false, v2),
        (v2, true, v2),
    ] {
        let (answer, reserved) = dial(address, sent, bit)
            .await?
            .with_context(|| format!("no answer to {sent:?} with the bit {bit}"))?;
        ensure!(
            answer == expected,
            "sent {sent:?} with the bit {bit}, got {answer:?}"
        );
        ensure!(!bits(reserved).0, "the answer set the v2 bit");
    }
    // Another torrent's hash is not answered.
    ensure!(dial(address, [0xcd; 20], true).await?.is_none());
    return Ok(());
}

/// Dial a Fast-capable `address` with `hash` and `bit`, and return the hash it answers with and
/// the pieces it sends as `AllowedFast`.
async fn dial_for_allowed_fast(
    address: SocketAddr,
    hash: [u8; 20],
    bit: bool,
) -> Result<([u8; 20], Vec<u32>)> {
    let mut stream = TcpStream::connect(address).await?;
    let mut reserved = EXTENDED_BIT;
    for (byte, fast) in reserved.iter_mut().zip(FAST_BIT) {
        *byte |= fast;
    }
    if bit {
        reserved[7] |= V2_BIT[7];
    }
    stream
        .write_all(&handshake(hash, [7; 20], reserved))
        .await?;
    stream.write_all(&wire_message(ID_HAVE_NONE, &[])).await?;
    let mut reply = [0u8; 68];
    timeout(DEADLINE, stream.read_exact(&mut reply)).await??;
    let mut allowed = Vec::new();
    timeout(DEADLINE, async {
        // The seeder sends its whole set right after the handshake.
        while allowed.len() < 10 {
            let mut length = [0u8; 4];
            stream.read_exact(&mut length).await?;
            let mut frame = vec![0u8; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut frame).await?;
            if frame.first() == Some(&ID_ALLOWED_FAST) {
                allowed.push(u32::from_be_bytes(frame[1..5].try_into()?));
            }
        }
        return anyhow::Ok(());
    })
    .await
    .context("the AllowedFast set did not arrive")??;
    return Ok((reply[28..48].try_into()?, allowed));
}

/// BEP 6: the allowed-fast set is made from the info hash the connection runs on. libtorrent 2.1.2
/// does the same (probed in `protocol_interop`): the v1 hash on a v1 connection, the truncated v2
/// hash on a v2 one, whether dialled directly or reached by an upgrade.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allowed_fast_set_is_made_from_the_hash_of_the_connection() -> Result<()> {
    let root = TempDir::new()?;
    let created = create(root.path(), TorrentVersion::Hybrid).await?;
    let (seeder, handle) = seed(root.path(), created.torrent.clone()).await?;
    let address = seeder.listen_addr().context("no listener")?;
    let (v1, v2) = (created.v1(), created.v2_id());
    let pieces = handle.with_metadata(|m| m.lengths.total_pieces())?;
    let expected = |hash: [u8; 20]| {
        return peer_binary_protocol::allowed_fast_set(Id20::new(hash), LOCALHOST, pieces, 10);
    };
    ensure!(
        expected(v1) != expected(v2),
        "the fixture cannot tell the two ids apart"
    );
    for (sent, bit, answered) in [(v1, false, v1), (v1, true, v2), (v2, false, v2)] {
        let (answer, allowed) = dial_for_allowed_fast(address, sent, bit).await?;
        ensure!(answer == answered, "sent {sent:?} with the bit {bit}");
        ensure!(
            allowed == expected(answered),
            "sent {sent:?} with the bit {bit}: got {allowed:?}, the connection's id gives {:?}",
            expected(answered)
        );
    }
    return Ok(());
}

/// A v1 seeder ignores the bit, a v2-only one answers with its only id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incoming_on_v1_and_v2_only_seeders_ignores_the_bit() -> Result<()> {
    {
        let root = TempDir::new()?;
        let created = create(root.path(), TorrentVersion::V1).await?;
        let (seeder, _handle) = seed(root.path(), created.torrent.clone()).await?;
        let address = seeder.listen_addr().context("no listener")?;
        for bit in [false, true] {
            let (answer, reserved) = dial(address, created.v1(), bit)
                .await?
                .context("no answer")?;
            ensure!(answer == created.v1() && !bits(reserved).0);
        }
    }
    {
        let root = TempDir::new()?;
        let created = create(root.path(), TorrentVersion::V2).await?;
        let (seeder, handle) = seed(root.path(), created.torrent.clone()).await?;
        let address = seeder.listen_addr().context("no listener")?;
        for bit in [false, true] {
            let (answer, reserved) = dial(address, created.v2_id(), bit)
                .await?
                .context("no answer")?;
            ensure!(answer == created.v2_id() && !bits(reserved).0);
        }
        ensure!(handle.info_hashes().v1().is_none());
    }
    return Ok(());
}

/// Two rqbits: a hybrid seeder has everything, a hybrid downloader has the `.torrent` without its
/// `piece layers`. The connection upgrades, the downloader fetches the layers from the seeder
/// and ends up verified over v2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rqbit_hybrids_upgrade_and_the_downloader_fetches_the_layers() -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let created = create(seed_root.path(), TorrentVersion::Hybrid).await?;
    let stripped = strip_layers(&created.torrent)?;
    let (seeder, _seed) = seed(seed_root.path(), created.torrent.clone()).await?;
    let downloader = LocalSession::new(download_root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = add(
        &downloader,
        stripped,
        vec![seeder.listen_addr().context("no listener")?],
        false,
        false,
    )
    .await?;
    ensure!(handle.version() == TorrentVersion::Hybrid);
    ensure!(handle.stats().v2_verified == Some(false));
    completed(&handle).await?;
    // Hash requests only go to v2 connections: this was one.
    wait_until("v2 verification", || {
        handle.stats().v2_verified == Some(true)
    })
    .await?;
    ensure!(missing_layers(&handle) == Some(0));
    verify_dataset(download_root.path(), &FILES)?;
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Dual swarm: trackers
// -------------------------------------------------------------------------------------------

enum Tracker {
    Http(Phase3HttpTracker),
    Udp(Phase3UdpTracker),
}

impl Tracker {
    async fn bind(udp: bool) -> Result<Self> {
        return if udp {
            Ok(Self::Udp(
                Phase3UdpTracker::bind(LOCALHOST, Vec::new()).await?,
            ))
        } else {
            Ok(Self::Http(
                Phase3HttpTracker::bind(LOCALHOST, Vec::new()).await?,
            ))
        };
    }

    fn url(&self) -> String {
        return match self {
            Self::Http(tracker) => tracker.url(),
            Self::Udp(tracker) => tracker.url(),
        };
    }

    fn announces(&self) -> Vec<AnnounceObservation> {
        return match self {
            Self::Http(tracker) => tracker.announces(),
            Self::Udp(tracker) => tracker.announces(),
        };
    }

    fn set_peers_for_hash(&self, hash: [u8; 20], peers: Vec<SocketAddr>) -> Result<()> {
        return match self {
            Self::Http(tracker) => tracker.set_peers_for_hash(hash, peers),
            Self::Udp(tracker) => tracker.set_peers_for_hash(hash, peers),
        };
    }

    fn announces_for(&self, hash: [u8; 20]) -> Vec<AnnounceObservation> {
        return self
            .announces()
            .into_iter()
            .filter(|announce| announce.info_hash == hash)
            .collect();
    }

    fn events_for(&self, hash: [u8; 20]) -> Vec<AnnounceEvent> {
        return self
            .announces_for(hash)
            .into_iter()
            .map(|announce| announce.event)
            .collect();
    }

    async fn shutdown(self) -> Result<()> {
        return match self {
            Self::Http(tracker) => tracker.shutdown().await,
            Self::Udp(tracker) => tracker.shutdown().await,
        };
    }
}

/// A hybrid announces under both of its ids, with the whole lifecycle under each: `started`,
/// `completed`, and `stopped` at shutdown. They share the stats.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_announces_both_ids_with_the_full_lifecycle() -> Result<()> {
    for udp in [false, true] {
        let seed_root = TempDir::new()?;
        let download_root = TempDir::new()?;
        let tracker = Tracker::bind(udp).await?;
        let created = create_with(
            seed_root.path(),
            TorrentVersion::Hybrid,
            &FILES,
            vec![tracker.url()],
        )
        .await?;
        let (v1, v2) = (created.v1(), created.v2_id());
        let (seeder, _seed) = seed(seed_root.path(), created.torrent.clone()).await?;
        // The v1 swarm has the seeder. The v2 swarm has nobody.
        tracker.set_peers_for_hash(v1, vec![seeder.listen_addr().context("no listener")?])?;

        let downloader =
            LocalSession::new(download_root.path(), ListenerMode::TcpOnly, true).await?;
        let handle = add(
            &downloader,
            created.torrent.clone(),
            Vec::new(),
            false,
            true,
        )
        .await?;
        completed(&handle).await?;
        verify_dataset(download_root.path(), &FILES)?;
        wait_until("`completed` under both ids", || {
            [v1, v2]
                .iter()
                .all(|id| tracker.events_for(*id).contains(&AnnounceEvent::Completed))
        })
        .await
        .with_context(|| {
            format!(
                "udp={udp}, v1: {:?}, v2: {:?}",
                tracker.events_for(v1),
                tracker.events_for(v2)
            )
        })?;
        downloader.shutdown().await?;
        wait_until("`stopped` under both ids", || {
            [v1, v2]
                .iter()
                .all(|id| tracker.events_for(*id).contains(&AnnounceEvent::Stopped))
        })
        .await?;

        let mut started_left = Vec::new();
        let mut completed_stats = Vec::new();
        for id in [v1, v2] {
            let events = tracker.events_for(id);
            ensure!(
                events.first() == Some(&AnnounceEvent::Started),
                "udp={udp}, {id:?}: {events:?}"
            );
            ensure!(
                events.last() == Some(&AnnounceEvent::Stopped),
                "udp={udp}, {id:?}: {events:?}"
            );
            let count = |event| events.iter().filter(|e| **e == event).count();
            ensure!(count(AnnounceEvent::Started) == 1, "{events:?}");
            ensure!(count(AnnounceEvent::Completed) == 1, "{events:?}");
            ensure!(count(AnnounceEvent::Stopped) == 1, "{events:?}");
            let announces = tracker.announces_for(id);
            started_left.push(announces[0].left);
            let done = announces
                .iter()
                .find(|a| a.event == AnnounceEvent::Completed)
                .context("no completed announce")?;
            completed_stats.push((done.left, done.downloaded, done.uploaded));
        }
        // The same stats under both ids.
        ensure!(started_left[0] == started_left[1] && started_left[0] > 0);
        ensure!(
            completed_stats[0] == completed_stats[1],
            "{completed_stats:?}"
        );
        ensure!(completed_stats[0].0 == 0 && completed_stats[0].1 > 0);
        // Nothing is announced under any other id.
        ensure!(
            tracker
                .announces()
                .iter()
                .all(|a| a.info_hash == v1 || a.info_hash == v2)
        );
        tracker.shutdown().await?;
    }
    return Ok(());
}

/// What sits in front of a real seeder: it lets a connection through, unless it dials with the
/// v1 hash and `refuse_v1` is set, which is what a v2-only peer does. It records the handshakes.
struct Gate {
    address: SocketAddr,
    greetings: Greetings,
    refused: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Gate {
    async fn start(target: SocketAddr, v1: [u8; 20], refuse_v1: bool) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let greetings = Arc::new(Mutex::new(Vec::new()));
        let refused = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn({
            let (greetings, refused) = (greetings.clone(), refused.clone());
            async move {
                loop {
                    let Ok((mut client, _)) = listener.accept().await else {
                        return;
                    };
                    let (greetings, refused) = (greetings.clone(), refused.clone());
                    tokio::spawn(async move {
                        let _: Result<()> = async {
                            let mut greeting = [0u8; 68];
                            client.read_exact(&mut greeting).await?;
                            let hash: [u8; 20] = greeting[28..48].try_into()?;
                            greetings
                                .lock()
                                .unwrap()
                                .push((hash, greeting[20..28].try_into()?));
                            if refuse_v1 && hash == v1 {
                                refused.fetch_add(1, Ordering::SeqCst);
                                return Ok(());
                            }
                            let mut server = TcpStream::connect(target).await?;
                            server.write_all(&greeting).await?;
                            tokio::io::copy_bidirectional(&mut client, &mut server).await?;
                            return Ok(());
                        }
                        .await;
                    });
                }
            }
        });
        return Ok(Self {
            address,
            greetings,
            refused,
            task,
        });
    }

    fn greetings(&self) -> Vec<([u8; 20], [u8; 8])> {
        return self.greetings.lock().unwrap().clone();
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Peers the tracker returns for the truncated v2 id are dialled with it. The only peer there is
/// one that refuses the v1 hash, and the download uses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peers_of_the_v2_swarm_are_dialled_with_the_truncated_v2_hash() -> Result<()> {
    for private in [false, true] {
        let seed_root = TempDir::new()?;
        let download_root = TempDir::new()?;
        let tracker = Tracker::bind(false).await?;
        let created = if private {
            create_private_hybrid(seed_root.path(), vec![tracker.url()]).await?
        } else {
            create_with(
                seed_root.path(),
                TorrentVersion::Hybrid,
                &FILES,
                vec![tracker.url()],
            )
            .await?
        };
        let (v1, v2) = (created.v1(), created.v2_id());
        let (seeder, seed_handle) = seed(seed_root.path(), created.torrent.clone()).await?;
        ensure!(seed_handle.with_metadata(|m| m.private)? == private);
        let gate = Gate::start(seeder.listen_addr().context("no listener")?, v1, true).await?;
        tracker.set_peers_for_hash(v2, vec![gate.address])?;

        let downloader =
            LocalSession::new(download_root.path(), ListenerMode::TcpOnly, true).await?;
        let handle = add(
            &downloader,
            created.torrent.clone(),
            Vec::new(),
            false,
            true,
        )
        .await?;
        completed(&handle).await?;
        verify_dataset(
            download_root.path(),
            if private {
                &SMALL_FILES[..]
            } else {
                &FILES[..]
            },
        )?;

        let greetings = gate.greetings();
        ensure!(!greetings.is_empty());
        for (hash, reserved) in &greetings {
            ensure!(
                *hash == v2,
                "private={private}: dialled the v2 swarm's peer with {hash:?}"
            );
            // A v2 dial offers nothing to upgrade.
            ensure!(!bits(*reserved).0, "private={private}: the bit was set");
        }
        ensure!(gate.refused.load(Ordering::SeqCst) == 0);
        // Both ids were announced, also under BEP 27.
        wait_until("both ids to be announced", || {
            !tracker.events_for(v1).is_empty() && !tracker.events_for(v2).is_empty()
        })
        .await?;
        downloader.shutdown().await?;
        tracker.shutdown().await?;
    }
    return Ok(());
}

/// The v1 swarm knows a peer: it is dialled with the v1 hash and the bit. The v2 swarm finding it
/// later does not change that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_of_both_swarms_is_dialled_with_v1_and_the_bit() -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let tracker = Tracker::bind(false).await?;
    let created = create_with(
        seed_root.path(),
        TorrentVersion::Hybrid,
        &FILES,
        vec![tracker.url()],
    )
    .await?;
    let (v1, v2) = (created.v1(), created.v2_id());
    let (seeder, _seed) = seed(seed_root.path(), created.torrent.clone()).await?;
    let gate = Gate::start(seeder.listen_addr().context("no listener")?, v1, false).await?;
    tracker.set_peers_for_hash(v1, vec![gate.address])?;

    let downloader = LocalSession::new(download_root.path(), ListenerMode::TcpOnly, true).await?;
    let handle = add(
        &downloader,
        created.torrent.clone(),
        Vec::new(),
        false,
        true,
    )
    .await?;
    wait_until("the first dial", || !gate.greetings().is_empty()).await?;
    tracker.set_peers_for_hash(v2, vec![gate.address])?;
    completed(&handle).await?;
    // A few more announces, which now return the peer under both ids.
    let announces = tracker.announces().len();
    wait_until("more announces", || {
        tracker.announces().len() >= announces + 2
    })
    .await?;
    for (hash, reserved) in gate.greetings() {
        ensure!(hash == v1, "dialled with {hash:?}");
        ensure!(bits(reserved).0, "the bit was not set");
    }
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Dual swarm: DHT
// -------------------------------------------------------------------------------------------

struct LocalDht(Dht);

impl LocalDht {
    async fn new() -> Result<Self> {
        let node = timeout(
            DEADLINE,
            DhtBuilder::with_config(DhtConfig {
                listen_addr: Some(SocketAddr::new(LOCALHOST, 0)),
                bootstrap_addrs: Some(Vec::new()),
                ..Default::default()
            }),
        )
        .await
        .context("local DHT construction timed out")??;
        return Ok(Self(node));
    }

    fn config(&self) -> DhtNodeConfig {
        return DhtNodeConfig {
            listen_addr: SocketAddr::new(self.0.listen_addr().ip(), 0),
            bootstrap_addrs: vec![self.0.listen_addr().to_string()],
            read_only: false,
            node_id: None,
        };
    }
}

impl Drop for LocalDht {
    fn drop(&mut self) {
        self.0.cancellation_token().cancel();
    }
}

async fn dht_session(root: &Path, root_node: &LocalDht) -> Result<Arc<Session>> {
    let reservation = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let listen_addr = reservation.local_addr()?;
    drop(reservation);
    let session = timeout(
        DEADLINE,
        Session::new_with_opts(
            root.to_owned(),
            SessionOptions {
                dht: None,
                dht_nodes: Some(vec![root_node.config()]),
                persistence: None,
                disable_trackers: true,
                disable_local_service_discovery: true,
                ipv4_only: true,
                listen: Some(ListenerOptions {
                    mode: ListenerMode::TcpOnly,
                    listen_addr,
                    announce_port: Some(listen_addr.port()),
                    ipv4_only: true,
                    enable_upnp_port_forwarding: false,
                    ..Default::default()
                }),
                connect: Some(ConnectionOptions {
                    enable_tcp: true,
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
    )
    .await
    .context("DHT session initialization timed out")??;
    return Ok(session);
}

/// Whether a `get_peers` lookup of `hash` on the local DHT finds `peer`, within `within`.
async fn dht_finds(root: &LocalDht, hash: [u8; 20], peer: SocketAddr, within: Duration) -> bool {
    let Ok(probe) = DhtBuilder::with_config(DhtConfig {
        listen_addr: Some(SocketAddr::new(LOCALHOST, 0)),
        bootstrap_addrs: Some(vec![root.0.listen_addr().to_string()]),
        ..Default::default()
    })
    .await
    else {
        return false;
    };
    let found = timeout(within, async {
        loop {
            let mut peers = probe.get_peers(Id20::new(hash), None);
            let round = timeout(Duration::from_millis(200), async {
                while let Some(found) = peers.next().await {
                    if found == peer {
                        return true;
                    }
                }
                return false;
            })
            .await;
            if round == Ok(true) {
                return;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok();
    probe.cancellation_token().cancel();
    return found;
}

/// A hybrid seeder announces to the DHT under both ids, so a downloader with only a `btmh`
/// magnet (it can only search the truncated v2 hash) finds it and downloads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn btmh_magnet_finds_a_hybrid_seeder_over_the_dht() -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let root_node = LocalDht::new().await?;
    let created = create(seed_root.path(), TorrentVersion::Hybrid).await?;
    let seeder = dht_session(seed_root.path(), &root_node).await?;
    let _seeder_guard = seeder.cancellation_token().clone().drop_guard();
    let seed = add(&seeder, created.torrent.clone(), Vec::new(), true, false).await?;
    completed(&seed).await?;
    let seeder_addr = SocketAddr::new(
        LOCALHOST,
        seeder.listen_addr().context("no listener")?.port(),
    );
    ensure!(dht_finds(&root_node, created.v1(), seeder_addr, DEADLINE).await);
    ensure!(
        dht_finds(&root_node, created.v2_id(), seeder_addr, DEADLINE).await,
        "the seeder is not announced under the truncated v2 hash"
    );

    let downloader = dht_session(download_root.path(), &root_node).await?;
    let _download_guard = downloader.cancellation_token().clone().drop_guard();
    let magnet = format!(
        "magnet:?xt=urn:btmh:1220{}",
        created.info_hashes.v2().context("no v2 hash")?.as_string()
    );
    let handle = timeout(
        DEADLINE,
        downloader.add_torrent(
            AddTorrent::from_url(magnet),
            Some(AddTorrentOptions {
                disable_trackers: true,
                ..Default::default()
            }),
        ),
    )
    .await
    .context("the btmh magnet was not resolved")??
    .into_handle()
    .context("no handle")?;
    ensure!(handle.info_hashes() == created.info_hashes);
    completed(&handle).await?;
    verify_dataset(download_root.path(), &FILES)?;
    ensure!(handle.stats().v2_verified == Some(true));
    return Ok(());
}

/// A private hybrid is not announced to the DHT under any of its ids.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_hybrid_is_not_announced_to_the_dht_under_either_id() -> Result<()> {
    let seed_root = TempDir::new()?;
    let root_node = LocalDht::new().await?;
    let created = create_private_hybrid(seed_root.path(), Vec::new()).await?;
    let seeder = dht_session(seed_root.path(), &root_node).await?;
    let _seeder_guard = seeder.cancellation_token().clone().drop_guard();
    let seed = add(&seeder, created.torrent.clone(), Vec::new(), true, false).await?;
    completed(&seed).await?;
    ensure!(seed.with_metadata(|m| m.private)?);
    let seeder_addr = SocketAddr::new(
        LOCALHOST,
        seeder.listen_addr().context("no listener")?.port(),
    );
    for hash in [created.v1(), created.v2_id()] {
        ensure!(
            !dht_finds(&root_node, hash, seeder_addr, Duration::from_secs(3)).await,
            "a private torrent was announced to the DHT under {hash:?}"
        );
    }
    return Ok(());
}

#[test]
fn the_v2_bit_is_the_one_of_the_spec() {
    // 0x10 of the last reserved byte, the 4th most significant bit.
    assert_eq!(V2_BIT[7], 0x10);
}
