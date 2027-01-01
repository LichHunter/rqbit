#![allow(clippy::needless_return)]

//! BEP 52 slice 4: `hash request` (21), `hashes` (22) and `hash reject` (23), and fetching the
//! piece layers that a `.torrent` lacks.
//!
//! - The responder is driven by a scripted peer that speaks the wire protocol itself, against a
//!   real rqbit seeder.
//! - The requester is a real rqbit downloader with a `.torrent` stripped of its `piece layers`.
//!   A proxy sits between it and a real seeder, to see what is asked, and to make the seeder
//!   lie, reject or look like a v2 peer.

#[allow(dead_code)]
mod common;

use std::{
    net::SocketAddr,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, LocalSession, completed};
use librqbit::{
    AddTorrent, AddTorrentOptions, CreateTorrentOptions, ListenerMode, ManagedTorrent, Session,
    SessionOptions, SessionPersistenceConfig, TorrentStatsState, create_torrent,
    piece_layers::torrent_bytes_with_layers, spawn_utils::BlockingSpawner,
};
use librqbit_core::{
    info_hash::TorrentVersion,
    merkle::{self, Hash, HashSlice},
    torrent_metainfo_v2::{split_torrent_file, validate_v2_info},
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
const NAME: &str = "v2set";

const ID_UNCHOKE: u8 = 1;
const ID_INTERESTED: u8 = 2;
const ID_BITFIELD: u8 = 5;
const ID_REQUEST: u8 = 6;
const ID_PIECE: u8 = 7;
const ID_HASH_REQUEST: u8 = 21;
const ID_HASHES: u8 = 22;
const ID_HASH_REJECT: u8 = 23;

/// The v2 bit of the handshake: `0x10` of the last reserved byte.
const V2_BIT: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 0x10];

/// (path, length, seed). Pieces of 32 KiB: `multi.bin` has 5 pieces (10 blocks) and `inner.bin`
/// 2, so those two need a piece layer. The others fit in a piece.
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

fn verify_dataset(root: &Path) -> Result<()> {
    let dir = root.join(NAME);
    for (name, len, seed) in FILES {
        let bytes = std::fs::read(dir.join(name)).with_context(|| format!("reading {name}"))?;
        ensure!(bytes == content(len, seed), "wrong content in {name}");
    }
    return Ok(());
}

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
) -> Result<Arc<ManagedTorrent>> {
    return timeout(
        DEADLINE,
        session.add_torrent(
            AddTorrent::from_bytes(torrent),
            Some(AddTorrentOptions {
                overwrite,
                disable_trackers: true,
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
    let handle = add(&seeder, torrent, Vec::new(), true).await?;
    completed(&handle).await?;
    return Ok((seeder, handle));
}

// -------------------------------------------------------------------------------------------
// The wire, by hand
// -------------------------------------------------------------------------------------------

struct Wire {
    stream: TcpStream,
}

impl Wire {
    async fn connect(address: SocketAddr, info_hash: [u8; 20], reserved: [u8; 8]) -> Result<Self> {
        let mut stream = TcpStream::connect(address).await?;
        stream
            .write_all(&handshake(info_hash, [7; 20], reserved))
            .await?;
        let mut reply = [0u8; 68];
        timeout(DEADLINE, stream.read_exact(&mut reply)).await??;
        ensure!(
            reply[28..48] == info_hash,
            "the seeder answered for another torrent"
        );
        return Ok(Self { stream });
    }

    async fn send(&mut self, id: u8, payload: &[u8]) -> Result<()> {
        self.stream.write_all(&wire_message(id, payload)).await?;
        return Ok(());
    }

    /// The next frame, skipping keep-alives.
    async fn recv(&mut self) -> Result<(u8, Vec<u8>)> {
        loop {
            let mut length = [0u8; 4];
            timeout(DEADLINE, self.stream.read_exact(&mut length))
                .await
                .context("no message from the peer")??;
            let length = u32::from_be_bytes(length) as usize;
            if length == 0 {
                continue;
            }
            let mut frame = vec![0u8; length];
            timeout(DEADLINE, self.stream.read_exact(&mut frame)).await??;
            return Ok((frame[0], frame[1..].to_vec()));
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Req {
    root: Hash,
    base: u32,
    index: u32,
    length: u32,
    proof_layers: u32,
}

impl Req {
    fn payload(&self) -> Vec<u8> {
        let mut bytes = self.root.to_vec();
        for integer in [self.base, self.index, self.length, self.proof_layers] {
            bytes.extend_from_slice(&integer.to_be_bytes());
        }
        return bytes;
    }

    fn parse(payload: &[u8]) -> Result<Self> {
        ensure!(payload.len() >= 48, "short hash message");
        let integer = |at: usize| u32::from_be_bytes(payload[at..at + 4].try_into().unwrap());
        return Ok(Self {
            root: payload[..32].try_into()?,
            base: integer(32),
            index: integer(36),
            length: integer(40),
            proof_layers: integer(44),
        });
    }

    fn slice(&self) -> HashSlice {
        return HashSlice {
            base_layer: self.base,
            index: u64::from(self.index),
            length: self.length,
            proof_layers: self.proof_layers,
        };
    }
}

#[derive(Debug)]
enum Answer {
    Hashes(Vec<Hash>),
    Reject,
}

/// Send a hash request and read until it is answered.
async fn ask(wire: &mut Wire, request: Req) -> Result<Answer> {
    wire.send(ID_HASH_REQUEST, &request.payload()).await?;
    return answer_of(wire, request).await;
}

async fn answer_of(wire: &mut Wire, request: Req) -> Result<Answer> {
    loop {
        let (id, payload) = wire.recv().await?;
        match id {
            ID_HASHES | ID_HASH_REJECT => {
                ensure!(
                    Req::parse(&payload)? == request,
                    "answer to another request"
                );
                if id == ID_HASH_REJECT {
                    ensure!(payload.len() == 48, "a hash reject has no hashes");
                    return Ok(Answer::Reject);
                }
                let hashes = payload[48..].as_chunks::<32>().0.to_vec();
                ensure!(
                    payload[48..].len() == hashes.len() * 32,
                    "hashes are not a whole number of 32 bytes"
                );
                return Ok(Answer::Hashes(hashes));
            }
            _ => {}
        }
    }
}

// -------------------------------------------------------------------------------------------
// The responder
// -------------------------------------------------------------------------------------------

struct FileFacts {
    root: Hash,
    len: u64,
    first_piece: u32,
}

fn facts(handle: &ManagedTorrent, name: &str) -> Result<FileFacts> {
    return handle.with_metadata(|m| {
        let v2 = m.v2.as_ref().context("no v2 info")?;
        let index = v2
            .files
            .iter()
            .position(|f| f.display_path() == name)
            .with_context(|| format!("no file {name}"))?;
        let first_piece = m
            .file_infos
            .iter()
            .find(|fi| fi.relative_filename == Path::new(name))
            .context("no file info")?
            .piece_range
            .start;
        return Ok(FileFacts {
            root: v2.files[index].pieces_root.context("no root")?,
            len: v2.files[index].length,
            first_piece,
        });
    })?;
}

fn leaf_count(len: u64) -> u64 {
    return len.div_ceil(merkle::BLOCK_SIZE as u64);
}

/// The request for a whole slice of a tree with the proof up to the root.
fn full_proof(root: Hash, len: u64, base: u32, index: u32, length: u32) -> Req {
    return Req {
        root,
        base,
        index,
        length,
        proof_layers: merkle::tree_height(leaf_count(len)).saturating_sub(base + 1),
    };
}

async fn responder_setup(
    version: TorrentVersion,
) -> Result<(TempDir, LocalSession, Arc<ManagedTorrent>, Wire)> {
    let root = TempDir::new()?;
    let torrent = create(root.path(), version).await?;
    let (seeder, handle) = seed(root.path(), torrent).await?;
    let wire = Wire::connect(
        seeder.listen_addr().context("no listener")?,
        handle.info_hash().0,
        [0; 8],
    )
    .await?;
    return Ok((root, seeder, handle, wire));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn responder_serves_piece_layers_and_leaves_that_verify_against_the_pieces_root() -> Result<()>
{
    for version in [TorrentVersion::V2, TorrentVersion::Hybrid] {
        let (_root, _seeder, handle, mut wire) = responder_setup(version).await?;
        let multi = facts(&handle, "multi.bin")?;
        let layer = handle.with_metadata(|m| {
            let v2 = m.v2.as_ref().unwrap();
            let index = v2
                .files
                .iter()
                .position(|f| f.display_path() == "multi.bin");
            return v2.piece_layers[index.unwrap()].clone().unwrap();
        })?;
        assert_eq!(layer.len(), 5);
        let count = leaf_count(multi.len);
        assert_eq!((count, merkle::tree_height(count)), (10, 4));
        let data = content(151072, 3);
        let leaves = merkle::leaves_from_data(&data);
        let piece_height = 1;

        // Without having said we are interested: hash requests are answered whatever the choke
        // state.
        // The whole layer (5 pieces, padded to 8) with the proof to the root.
        let request = full_proof(multi.root, multi.len, piece_height, 0, 8);
        let Answer::Hashes(hashes) = ask(&mut wire, request).await? else {
            panic!("rejected {request:?}");
        };
        assert_eq!(
            hashes.len(),
            8,
            "the proof layers the length implies are omitted"
        );
        assert_eq!(&hashes[..5], layer.as_slice());
        assert_eq!(&hashes[5..], &[merkle::pad_hash(1); 3]);
        merkle::verify_slice(&request.slice(), count, &hashes, &multi.root)?;

        // Half of it: 4 hashes, and one uncle (the root of the other half).
        let request = full_proof(multi.root, multi.len, piece_height, 4, 4);
        let Answer::Hashes(hashes) = ask(&mut wire, request).await? else {
            panic!("rejected {request:?}");
        };
        assert_eq!(hashes.len(), 5);
        assert_eq!(hashes[0], layer[4]);
        merkle::verify_slice(&request.slice(), count, &hashes, &multi.root)?;

        // Two hashes, and an uncle per layer above them.
        let request = full_proof(multi.root, multi.len, piece_height, 2, 2);
        let Answer::Hashes(hashes) = ask(&mut wire, request).await? else {
            panic!("rejected {request:?}");
        };
        assert_eq!(hashes.len(), 2 + 2);
        assert_eq!(&hashes[..2], &layer[2..4]);
        merkle::verify_slice(&request.slice(), count, &hashes, &multi.root)?;

        // Leaves of the first piece, and of the last (short) one.
        for (first_leaf, piece_leaves) in [(0u32, 2usize), (8, 2)] {
            let request = full_proof(multi.root, multi.len, 0, first_leaf, 2);
            let Answer::Hashes(hashes) = ask(&mut wire, request).await? else {
                panic!("rejected {request:?}");
            };
            assert_eq!(hashes.len(), piece_leaves + 3);
            assert_eq!(
                &hashes[..2],
                &leaves[first_leaf as usize..first_leaf as usize + 2]
            );
            merkle::verify_slice(&request.slice(), count, &hashes, &multi.root)?;
        }
        // Leaves of 8 blocks at once, across 4 pieces.
        let request = full_proof(multi.root, multi.len, 0, 0, 8);
        let Answer::Hashes(hashes) = ask(&mut wire, request).await? else {
            panic!("rejected {request:?}");
        };
        assert_eq!(hashes.len(), 8 + 1);
        assert_eq!(&hashes[..8], &leaves[..8]);
        merkle::verify_slice(&request.slice(), count, &hashes, &multi.root)?;
        // Leaves up to the end of the file: the last two real ones, then zero padding.
        let request = full_proof(multi.root, multi.len, 0, 8, 8);
        let Answer::Hashes(hashes) = ask(&mut wire, request).await? else {
            panic!("rejected {request:?}");
        };
        assert_eq!(&hashes[..2], &leaves[8..10]);
        assert_eq!(&hashes[2..8], &[merkle::ZERO_HASH; 6]);
        merkle::verify_slice(&request.slice(), count, &hashes, &multi.root)?;
        // A proof that stops short is allowed: the requester wanted only that much.
        let request = Req {
            proof_layers: 1,
            ..full_proof(multi.root, multi.len, 0, 0, 2)
        };
        let Answer::Hashes(hashes) = ask(&mut wire, request).await? else {
            panic!("rejected {request:?}");
        };
        assert_eq!(hashes.len(), 2 + 1);

        // Files of at most one piece have no layer, their leaves are served.
        let exact = facts(&handle, "exact.bin")?;
        let request = full_proof(exact.root, exact.len, 0, 0, 2);
        assert_eq!(request.proof_layers, 0);
        let Answer::Hashes(hashes) = ask(&mut wire, request).await? else {
            panic!("rejected {request:?}");
        };
        assert_eq!(hashes, merkle::leaves_from_data(&content(32768, 2)));
        merkle::verify_slice(
            &request.slice(),
            leaf_count(exact.len),
            &hashes,
            &exact.root,
        )?;
    }
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn responder_rejects_what_it_cannot_or_should_not_answer() -> Result<()> {
    let (_root, _seeder, handle, mut wire) = responder_setup(TorrentVersion::V2).await?;
    let multi = facts(&handle, "multi.bin")?;
    let small = facts(&handle, "a.bin")?;
    let valid = full_proof(multi.root, multi.len, 1, 0, 8);
    let rejected = [
        // A length that is not a power of two, or is 1.
        ("length 3", Req { length: 3, ..valid }),
        ("length 1", Req { length: 1, ..valid }),
        ("length 0", Req { length: 0, ..valid }),
        // Not aligned to its length.
        (
            "index 1",
            Req {
                index: 1,
                length: 2,
                ..valid
            },
        ),
        (
            "index 2 length 4",
            Req {
                index: 2,
                length: 4,
                ..valid
            },
        ),
        // More hashes than a request may ask for, and than the layer has.
        (
            "length 1024",
            Req {
                length: 1024,
                ..valid
            },
        ),
        (
            "past the end",
            Req {
                index: 8,
                length: 8,
                ..valid
            },
        ),
        // Proof layers above the root.
        (
            "too many proof layers",
            Req {
                proof_layers: 3,
                ..valid
            },
        ),
        (
            "absurd proof layers",
            Req {
                proof_layers: 1000,
                ..valid
            },
        ),
        // No such file.
        (
            "unknown root",
            Req {
                root: [9; 32],
                ..valid
            },
        ),
        // A layer that is neither the leaves nor the pieces.
        (
            "base layer 3",
            Req {
                base: 3,
                index: 0,
                length: 2,
                proof_layers: 0,
                ..valid
            },
        ),
        (
            "base layer 2",
            Req {
                base: 2,
                index: 0,
                length: 4,
                proof_layers: 1,
                ..valid
            },
        ),
        ("base layer above the tree", Req { base: 9, ..valid }),
        // A single block has no layer to ask for.
        (
            "a file of one block",
            full_proof(small.root, small.len, 0, 0, 2),
        ),
        // Only padding.
        (
            "only padding",
            Req {
                base: 0,
                index: 12,
                length: 4,
                proof_layers: 0,
                ..valid
            },
        ),
    ];
    for (what, request) in rejected {
        match ask(&mut wire, request).await? {
            Answer::Reject => {}
            Answer::Hashes(hashes) => panic!("{what}: answered with {} hashes", hashes.len()),
        }
    }
    // Rejecting is not a protocol violation: the connection works.
    assert!(matches!(ask(&mut wire, valid).await?, Answer::Hashes(_)));
    return Ok(());
}

/// A request for leaf hashes of a piece we do not have is rejected, and so is one for a file of
/// a hybrid torrent whose layers are unknown (a hybrid with layers answers).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn responder_rejects_leaves_of_pieces_it_does_not_have() -> Result<()> {
    let seed_root = TempDir::new()?;
    let torrent = create(seed_root.path(), TorrentVersion::V2).await?;
    // A seeder that has nothing: empty folder, and no peers to get anything from.
    let root = TempDir::new()?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = add(&session, torrent, Vec::new(), false).await?;
    handle.wait_until_initialized().await?;
    wait_until("the torrent to be live", || handle.live().is_some()).await?;
    let mut wire = Wire::connect(
        session.listen_addr().context("no listener")?,
        handle.info_hash().0,
        [0; 8],
    )
    .await?;
    let multi = facts(&handle, "multi.bin")?;
    // The piece layer is in the `.torrent`: served without having a single piece.
    let request = full_proof(multi.root, multi.len, 1, 0, 8);
    assert!(matches!(ask(&mut wire, request).await?, Answer::Hashes(_)));
    // The leaves are computed from the data, which is not there.
    let request = full_proof(multi.root, multi.len, 0, 0, 2);
    assert!(matches!(ask(&mut wire, request).await?, Answer::Reject));
    return Ok(());
}

/// BEP 52: a request for leaf hashes right after a request for one of their chunks, which is
/// served, must not be rejected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn responder_never_rejects_leaves_right_after_serving_the_chunk() -> Result<()> {
    let (_root, _seeder, handle, mut wire) = responder_setup(TorrentVersion::V2).await?;
    let multi = facts(&handle, "multi.bin")?;
    let data = content(151072, 3);
    let leaves = merkle::leaves_from_data(&data);

    wire.send(ID_INTERESTED, &[]).await?;
    loop {
        let (id, _) = wire.recv().await?;
        if id == ID_UNCHOKE {
            break;
        }
    }
    for piece in 0..5u32 {
        let mut request = (multi.first_piece + piece).to_be_bytes().to_vec();
        request.extend_from_slice(&0u32.to_be_bytes());
        request.extend_from_slice(&16384u32.to_be_bytes());
        wire.send(ID_REQUEST, &request).await?;
        let hash_request = full_proof(multi.root, multi.len, 0, piece * 2, 2);
        wire.send(ID_HASH_REQUEST, &hash_request.payload()).await?;
        let (mut got_piece, mut got_hashes) = (false, None);
        while !(got_piece && got_hashes.is_some()) {
            let (id, payload) = wire.recv().await?;
            match id {
                ID_PIECE => {
                    assert_eq!(
                        &payload[8..],
                        &data[piece as usize * 32768..piece as usize * 32768 + 16384]
                    );
                    got_piece = true;
                }
                ID_HASHES => got_hashes = Some(payload),
                ID_HASH_REJECT => panic!("rejected the leaves of piece {piece}, which was served"),
                _ => {}
            }
        }
        let payload = got_hashes.unwrap();
        let hashes: Vec<Hash> = payload[48..].as_chunks::<32>().0.to_vec();
        assert_eq!(
            &hashes[..2],
            &leaves[piece as usize * 2..piece as usize * 2 + 2]
        );
        merkle::verify_slice(
            &hash_request.slice(),
            leaf_count(multi.len),
            &hashes,
            &multi.root,
        )?;
    }
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_torrent_without_a_v2_part_does_not_take_hash_messages() -> Result<()> {
    // A v1 torrent has no merkle trees: a hash request is a protocol violation.
    let root = TempDir::new()?;
    let torrent = create(root.path(), TorrentVersion::V1).await?;
    let (seeder, handle) = seed(root.path(), torrent).await?;
    let mut wire = Wire::connect(
        seeder.listen_addr().context("no listener")?,
        handle.info_hash().0,
        [0; 8],
    )
    .await?;
    wire.send(
        ID_HASH_REQUEST,
        &Req {
            root: [1; 32],
            base: 0,
            index: 0,
            length: 2,
            proof_layers: 0,
        }
        .payload(),
    )
    .await?;
    // The connection is closed.
    closed_by_peer(&mut wire).await?;
    return Ok(());
}

async fn closed_by_peer(wire: &mut Wire) -> Result<()> {
    return timeout(DEADLINE, async {
        loop {
            let mut buf = [0u8; 4096];
            match wire.stream.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await
    .context("the connection was not closed");
}

/// `hashes` that answer nothing we asked, and malformed ones, are protocol violations.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsolicited_and_malformed_hashes_close_the_connection() -> Result<()> {
    let root = TempDir::new()?;
    let torrent = create(root.path(), TorrentVersion::V2).await?;
    let (seeder, handle) = seed(root.path(), torrent).await?;
    let multi = facts(&handle, "multi.bin")?;
    let request = full_proof(multi.root, multi.len, 1, 0, 8);
    let address = seeder.listen_addr().context("no listener")?;

    // Well formed, and correct, but nobody asked.
    let mut wire = Wire::connect(address, handle.info_hash().0, [0; 8]).await?;
    let Answer::Hashes(hashes) = ask(&mut wire, request).await? else {
        panic!("rejected {request:?}");
    };
    let mut payload = request.payload();
    payload.extend(hashes.iter().flatten());
    wire.send(ID_HASHES, &payload).await?;
    closed_by_peer(&mut wire).await?;

    // The wrong number of hashes for its request.
    let mut wire = Wire::connect(address, handle.info_hash().0, [0; 8]).await?;
    let mut short = request.payload();
    short.extend(hashes[..hashes.len() - 1].iter().flatten());
    wire.send(ID_HASHES, &short).await?;
    closed_by_peer(&mut wire).await?;

    // A request that makes no sense to even ask: not a power of two.
    let mut wire = Wire::connect(address, handle.info_hash().0, [0; 8]).await?;
    let mut odd = Req {
        length: 3,
        ..request
    }
    .payload();
    odd.extend(hashes.iter().flatten());
    wire.send(ID_HASHES, &odd).await?;
    closed_by_peer(&mut wire).await?;

    // The seeder is fine and still answers others.
    let mut wire = Wire::connect(address, handle.info_hash().0, [0; 8]).await?;
    assert!(matches!(ask(&mut wire, request).await?, Answer::Hashes(_)));
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// The requester
// -------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// Forward everything.
    Honest,
    /// Flip a bit in the first hash of every `hashes` message.
    Lie,
    /// Turn every `hashes` message into a `hash reject`.
    Reject,
    /// A v1 connection to a seeder that says, in its handshake, that it speaks v2: the offer
    /// of an upgrade never reaches it, and its answer has the v2 bit set.
    ClaimV2,
    /// A v1 connection: the offer of an upgrade never reaches the seeder.
    StayV1,
}

#[derive(Default)]
struct Observed {
    /// The ids of the messages the downloader sent.
    from_client: Mutex<Vec<u8>>,
    forwarded_hashes: AtomicUsize,
    rejects: AtomicUsize,
    lies: AtomicUsize,
    closed_by_client: AtomicUsize,
}

impl Observed {
    fn count_from_client(&self, id: u8) -> usize {
        return self
            .from_client
            .lock()
            .unwrap()
            .iter()
            .filter(|got| **got == id)
            .count();
    }
}

/// Sits between a downloader and a seeder, and treats the `hashes` messages as told by `mode`.
struct Proxy {
    address: SocketAddr,
    observed: Arc<Observed>,
    task: JoinHandle<()>,
}

impl Proxy {
    /// `wait_for`: do not connect to the seeder before it is set. `open`: set when a reject
    /// is made.
    async fn start(
        target: SocketAddr,
        mode: Mode,
        wait_for: Option<Arc<AtomicBool>>,
        open: Option<Arc<AtomicBool>>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let address = listener.local_addr()?;
        let observed = Arc::new(Observed::default());
        let task = tokio::spawn({
            let observed = observed.clone();
            async move {
                loop {
                    let Ok((client, _)) = listener.accept().await else {
                        return;
                    };
                    let (observed, wait_for, open) =
                        (observed.clone(), wait_for.clone(), open.clone());
                    tokio::spawn(async move {
                        let _ =
                            Self::forward(client, target, mode, &observed, wait_for, open).await;
                    });
                }
            }
        });
        return Ok(Self {
            address,
            observed,
            task,
        });
    }

    async fn forward(
        client: TcpStream,
        target: SocketAddr,
        mode: Mode,
        observed: &Arc<Observed>,
        wait_for: Option<Arc<AtomicBool>>,
        open: Option<Arc<AtomicBool>>,
    ) -> Result<()> {
        if let Some(gate) = wait_for {
            while !gate.load(Ordering::SeqCst) {
                sleep(Duration::from_millis(20)).await;
            }
        }
        let server = TcpStream::connect(target).await?;
        let (mut client_read, mut client_write) = client.into_split();
        let (mut server_read, mut server_write) = server.into_split();
        let mut greeting = [0u8; 68];
        client_read.read_exact(&mut greeting).await?;
        if matches!(mode, Mode::ClaimV2 | Mode::StayV1) {
            greeting[20..28]
                .iter_mut()
                .zip(V2_BIT)
                .for_each(|(b, bit)| *b &= !bit);
        }
        server_write.write_all(&greeting).await?;
        let mut reply = [0u8; 68];
        server_read.read_exact(&mut reply).await?;
        if mode == Mode::ClaimV2 {
            reply[20..28]
                .iter_mut()
                .zip(V2_BIT)
                .for_each(|(b, bit)| *b |= bit);
        }
        client_write.write_all(&reply).await?;

        let from_server = tokio::spawn({
            let observed = observed.clone();
            async move {
                let _: Result<()> = async {
                    loop {
                        let mut length = [0u8; 4];
                        server_read.read_exact(&mut length).await?;
                        let mut frame = vec![0u8; u32::from_be_bytes(length) as usize];
                        server_read.read_exact(&mut frame).await?;
                        match (frame.first().copied(), mode) {
                            (Some(ID_HASHES), Mode::Lie) => {
                                frame[1 + 48] ^= 1;
                                observed.lies.fetch_add(1, Ordering::SeqCst);
                            }
                            (Some(ID_HASHES), Mode::Reject) => {
                                frame.truncate(49);
                                frame[0] = ID_HASH_REJECT;
                                observed.rejects.fetch_add(1, Ordering::SeqCst);
                                if let Some(open) = &open {
                                    open.store(true, Ordering::SeqCst);
                                }
                            }
                            (Some(ID_HASHES), _) => {
                                observed.forwarded_hashes.fetch_add(1, Ordering::SeqCst);
                            }
                            _ => {}
                        }
                        client_write
                            .write_all(&(frame.len() as u32).to_be_bytes())
                            .await?;
                        client_write.write_all(&frame).await?;
                    }
                }
                .await;
            }
        });
        let result: Result<()> = async {
            loop {
                let mut length = [0u8; 4];
                client_read.read_exact(&mut length).await?;
                let mut frame = vec![0u8; u32::from_be_bytes(length) as usize];
                client_read.read_exact(&mut frame).await?;
                if let Some(id) = frame.first() {
                    observed.from_client.lock().unwrap().push(*id);
                }
                server_write.write_all(&length).await?;
                server_write.write_all(&frame).await?;
            }
        }
        .await;
        observed.closed_by_client.fetch_add(1, Ordering::SeqCst);
        from_server.abort();
        return result;
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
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

fn persisted_torrent(persistence: &Path) -> Result<Vec<u8>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(persistence)? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "torrent") {
            found.push(path);
        }
    }
    ensure!(found.len() == 1, "persisted torrents: {found:?}");
    return Ok(std::fs::read(&found[0])?);
}

/// Whether the `.torrent` bytes carry every piece layer.
fn carries_all_layers(torrent: &[u8]) -> Result<bool> {
    let parts = split_torrent_file(torrent)?;
    let v2 = validate_v2_info(parts.info_bytes, parts.piece_layers.as_ref())?;
    return Ok(v2.piece_layers_complete());
}

/// A v2-only downloader whose `.torrent` has no piece layers gets them from the seeder, checks
/// them, downloads, and keeps them in the persisted `.torrent`, so that a restart does not need
/// them again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn downloader_without_layers_fetches_them_completes_and_persists_them() -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let persistence = TempDir::new()?;
    let full = create(seed_root.path(), TorrentVersion::V2).await?;
    let stripped = strip_layers(&full)?;
    assert!(!carries_all_layers(&stripped)?);
    assert!(carries_all_layers(&full)?);
    let (seeder, seed) = seed(seed_root.path(), full).await?;
    let proxy = Proxy::start(
        seeder.listen_addr().context("no listener")?,
        Mode::Honest,
        None,
        None,
    )
    .await?;

    let info_hashes = {
        let session = timeout(
            DEADLINE,
            Session::new_with_opts(
                download_root.path().to_owned(),
                persistent_options(persistence.path()),
            ),
        )
        .await??;
        let handle = add(&session, stripped, vec![proxy.address], false).await?;
        ensure!(handle.version() == TorrentVersion::V2);
        handle.wait_until_initialized().await?;
        completed(&handle).await?;
        ensure!(handle.info_hashes() == seed.info_hashes());
        let stats = handle.stats();
        ensure!(
            stats.finished && stats.progress_bytes == stats.total_bytes,
            "{stats:?}"
        );
        ensure!(stats.v2_verified == Some(true), "{stats:?}");
        ensure!(missing_layers(&handle) == Some(0));
        verify_dataset(download_root.path())?;
        // Two files needed a layer: one run each.
        ensure!(proxy.observed.count_from_client(ID_HASH_REQUEST) >= 2);
        ensure!(proxy.observed.forwarded_hashes.load(Ordering::SeqCst) >= 2);

        // The persisted `.torrent` carries the layers, after a moment.
        wait_until("the layers to be persisted", || {
            persisted_torrent(persistence.path())
                .and_then(|bytes| carries_all_layers(&bytes))
                .unwrap_or(false)
        })
        .await?;
        // The metadata of the running torrent has them too, in its `.torrent` bytes.
        wait_until("the metadata to carry the layers", || {
            handle
                .with_metadata(|m| carries_all_layers(&m.torrent_bytes).unwrap_or(false))
                .unwrap_or(false)
        })
        .await?;
        let info_hashes = handle.info_hashes();
        session.stop().await;
        info_hashes
    };
    // Nobody to ask any more: what is restored has what it needs on its own.
    drop(proxy);
    seeder.shutdown().await?;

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
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("the torrent was not restored")?;
    ensure!(handle.info_hashes() == info_hashes);
    completed(&handle).await?;
    ensure!(
        missing_layers(&handle) == Some(0),
        "the layers were not restored"
    );
    let stats = handle.stats();
    ensure!(
        stats.finished && stats.progress_bytes == stats.total_bytes,
        "{stats:?}"
    );
    ensure!(stats.v2_verified == Some(true), "{stats:?}");
    verify_dataset(download_root.path())?;
    session.stop().await;
    return Ok(());
}

/// Hashes that do not prove the layer cost the peer its connection, and nothing is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_hashes_get_the_peer_dropped_and_nothing_is_stored() -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let full = create(seed_root.path(), TorrentVersion::V2).await?;
    let stripped = strip_layers(&full)?;
    let (seeder, _seed) = seed(seed_root.path(), full).await?;
    let proxy = Proxy::start(
        seeder.listen_addr().context("no listener")?,
        Mode::Lie,
        None,
        None,
    )
    .await?;
    let downloader = LocalSession::new(download_root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = add(&downloader, stripped, vec![proxy.address], false).await?;
    wait_until("the liar to be dropped", || {
        proxy.observed.lies.load(Ordering::SeqCst) >= 1
            && proxy.observed.closed_by_client.load(Ordering::SeqCst) >= 1
    })
    .await?;
    ensure!(missing_layers(&handle) == Some(2), "a wrong layer was kept");
    let stats = handle.stats();
    ensure!(!stats.finished, "{stats:?}");
    ensure!(stats.v2_verified == Some(false), "{stats:?}");
    return Ok(());
}

/// A peer that rejects the request is not asked again for a while, and the run is fetched from
/// another peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hash_reject_leads_to_a_retry_with_another_peer() -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let full = create(seed_root.path(), TorrentVersion::V2).await?;
    let stripped = strip_layers(&full)?;
    let (seeder, _seed) = seed(seed_root.path(), full).await?;
    let target = seeder.listen_addr().context("no listener")?;
    let rejected = Arc::new(AtomicBool::new(false));
    // The first peer rejects everything. The second is held back until it has: it is the one
    // that answers.
    let rejecting = Proxy::start(target, Mode::Reject, None, Some(rejected.clone())).await?;
    let honest = Proxy::start(target, Mode::Honest, Some(rejected.clone()), None).await?;
    let downloader = LocalSession::new(download_root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = add(
        &downloader,
        stripped,
        vec![rejecting.address, honest.address],
        false,
    )
    .await?;
    completed(&handle).await?;
    ensure!(rejecting.observed.rejects.load(Ordering::SeqCst) >= 1);
    ensure!(honest.observed.count_from_client(ID_HASH_REQUEST) >= 1);
    ensure!(honest.observed.forwarded_hashes.load(Ordering::SeqCst) >= 1);
    ensure!(missing_layers(&handle) == Some(0));
    ensure!(handle.stats().v2_verified == Some(true));
    verify_dataset(download_root.path())?;
    return Ok(());
}

/// A hybrid torrent asks for hashes only on v2 connections: the v2 bit a peer sets is not enough,
/// as a peer on a v1 connection may drop us over a message it does not know.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_asks_only_on_v2_connections_and_is_fully_verified_afterwards() -> Result<()> {
    for mode in [Mode::Honest, Mode::ClaimV2, Mode::StayV1] {
        let upgraded = mode == Mode::Honest;
        let seed_root = TempDir::new()?;
        let download_root = TempDir::new()?;
        let full = create(seed_root.path(), TorrentVersion::Hybrid).await?;
        let stripped = strip_layers(&full)?;
        let (seeder, _seed) = seed(seed_root.path(), full).await?;
        let proxy = Proxy::start(
            seeder.listen_addr().context("no listener")?,
            mode,
            None,
            None,
        )
        .await?;
        let downloader =
            LocalSession::new(download_root.path(), ListenerMode::TcpOnly, false).await?;
        let handle = add(&downloader, stripped, vec![proxy.address], false).await?;
        ensure!(handle.version() == TorrentVersion::Hybrid);
        if mode == Mode::ClaimV2 {
            // The bit is exposed per peer, while the connection is there: and it is not a v2
            // connection.
            wait_until("the v2 bit of the peer", || {
                let Some(live) = handle.live() else {
                    return false;
                };
                let peers = live.per_peer_stats_snapshot(Default::default());
                return peers.peers.values().any(|p| p.supports_v2 == Some(true));
            })
            .await?;
        }
        if upgraded {
            // The seeder answered the offer with the truncated v2 hash.
            wait_until("the connection to be upgraded", || {
                let Some(live) = handle.live() else {
                    return false;
                };
                let peers = live.per_peer_stats_snapshot(Default::default());
                return peers.peers.values().any(|p| p.protocol_v2 == Some(true));
            })
            .await?;
        }
        // It downloads either way.
        completed(&handle).await?;
        verify_dataset(download_root.path())?;
        if upgraded {
            wait_until("v2 verification", || {
                handle.stats().v2_verified == Some(true)
            })
            .await?;
            ensure!(missing_layers(&handle) == Some(0));
            ensure!(proxy.observed.count_from_client(ID_HASH_REQUEST) >= 2);
        } else {
            sleep(Duration::from_secs(2)).await;
            ensure!(
                proxy.observed.count_from_client(ID_HASH_REQUEST) == 0,
                "{mode:?}: asked a peer on a v1 connection for hashes"
            );
            ensure!(handle.stats().v2_verified == Some(false));
            ensure!(missing_layers(&handle) == Some(2));
            let live = handle.live().context("not live")?;
            let peers = live.per_peer_stats_snapshot(Default::default());
            ensure!(peers.peers.values().all(|p| p.protocol_v2 == Some(false)));
            ensure!(
                peers
                    .peers
                    .values()
                    .all(|p| p.supports_v2 == Some(mode == Mode::ClaimV2))
            );
        }
    }
    return Ok(());
}

/// A hybrid `.torrent` that contradicts itself: the SHA-1 hashes of v1 are over content `a`, the
/// merkle tree of v2 over content `b`.
fn inconsistent_hybrid(name: &str, a: &[u8], b: &[u8]) -> (Vec<u8>, [u8; 20], [u8; 20]) {
    use sha1w::{ISha1, ISha256};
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
    // The truncated v2 hash, the id of the v2 swarm and of upgraded connections.
    let mut digest = sha1w::Sha256::new();
    digest.update(&info);
    let v2: [u8; 32] = digest.finish();
    return (torrent, sha1(&info), v2[..20].try_into().unwrap());
}

/// A peer that holds the whole of `data`'s tree (pieces of 16 KiB) and answers hash requests
/// from it. It speaks v2: it upgrades a connection that offers it (the v1 hash with the v2 bit)
/// to the truncated v2 hash `v2_id`.
async fn layer_server(
    info_hash: [u8; 20],
    v2_id: [u8; 20],
    data: Vec<u8>,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let leaves = merkle::leaves_from_data(&data);
    let layer = merkle::piece_layer_from_leaves(&leaves, 16384)?;
    let tree = Arc::new(merkle::LayerTree::new(&layer, 16384)?);
    let count = leaves.len() as u64;
    let pieces = data.len().div_ceil(16384);
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let address = listener.local_addr()?;
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let tree = tree.clone();
            tokio::spawn(async move {
                let _: Result<()> = async {
                    let mut greeting = [0u8; 68];
                    socket.read_exact(&mut greeting).await?;
                    let upgrade = greeting[28..48] == info_hash && greeting[27] & V2_BIT[7] != 0;
                    socket
                        .write_all(&handshake(
                            if upgrade { v2_id } else { info_hash },
                            [9; 20],
                            V2_BIT,
                        ))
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
                        if frame[0] != ID_HASH_REQUEST {
                            continue;
                        }
                        let request = Req::parse(&frame[1..])?;
                        let hashes = merkle::hashes_for_slice(&request.slice(), count, |l, i| {
                            return tree.node(l, i);
                        })?;
                        let mut payload = request.payload();
                        payload.extend(hashes.iter().flatten());
                        socket.write_all(&wire_message(ID_HASHES, &payload)).await?;
                    }
                }
                .await;
            });
        }
    });
    return Ok((address, task));
}

/// The pieces a hybrid torrent already has were checked over v1 only. When the layers come, they
/// are checked over v2 too: a torrent whose halves disagree stops with an error, instead of
/// seeding what is wrong under one of its formats.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_pieces_already_had_are_rechecked_when_the_layers_arrive() -> Result<()> {
    let a: Vec<u8> = (0..3 * 16384 / 2).map(|i| (i % 251) as u8).collect();
    let b: Vec<u8> = (0..3 * 16384 / 2).map(|i| (i * 3 % 249) as u8).collect();
    let (torrent, info_hash, v2_id) = inconsistent_hybrid("liar.bin", &a, &b);
    let stripped = strip_layers(&torrent)?;
    let (address, server) = layer_server(info_hash, v2_id, b.clone()).await?;

    // The data is `a`: every piece passes v1, so the torrent starts complete.
    let root = TempDir::new()?;
    std::fs::write(root.path().join("liar.bin"), &a)?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = add(&session, stripped, vec![address], true).await?;
    handle.wait_until_initialized().await?;
    let error = timeout(DEADLINE, async {
        loop {
            let stats = handle.stats();
            if matches!(stats.state, TorrentStatsState::Error) {
                return stats.error.unwrap_or_default();
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("the torrent never found out that it contradicts itself")?;
    server.abort();
    ensure!(error.contains("inconsistent"), "{error}");
    ensure!(error.contains("doesn't match its v2"), "{error}");
    return Ok(());
}

/// A hybrid torrent that is complete and consistent, with layers missing, gets them and ends up
/// fully verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_complete_hybrid_without_layers_becomes_fully_verified() -> Result<()> {
    let root = TempDir::new()?;
    let full = create(root.path(), TorrentVersion::Hybrid).await?;
    let stripped = strip_layers(&full)?;
    // The seeder has the data and the layers. The downloader has the data on disk, not the layers.
    let (seeder, _seed) = seed(root.path(), full).await?;
    let proxy = Proxy::start(
        seeder.listen_addr().context("no listener")?,
        Mode::Honest,
        None,
        None,
    )
    .await?;
    // Everything but the last file is on disk, and passes v1 without the layers. (With all of it
    // there, the seeder would have nothing to talk about with us and hang up.)
    let copy = TempDir::new()?;
    write_dataset(&copy.path().join(NAME))?;
    std::fs::remove_file(copy.path().join(NAME).join("tail.bin"))?;
    let downloader = LocalSession::new(copy.path(), ListenerMode::TcpOnly, false).await?;
    let handle = add(&downloader, stripped, vec![proxy.address], true).await?;
    handle.wait_until_initialized().await?;
    let stats = handle.stats();
    ensure!(
        stats.progress_bytes > stats.total_bytes / 2 && stats.v2_verified == Some(false),
        "{stats:?}"
    );
    completed(&handle).await?;
    wait_until("v2 verification", || {
        handle.stats().v2_verified == Some(true)
    })
    .await?;
    ensure!(missing_layers(&handle) == Some(0));
    verify_dataset(copy.path())?;
    // The pieces that were there are fine under v2: the torrent did not stop.
    sleep(Duration::from_millis(500)).await;
    ensure!(!matches!(handle.stats().state, TorrentStatsState::Error));
    return Ok(());
}

#[test]
fn hash_message_ids_are_the_ones_of_the_spec() {
    assert_eq!((ID_HASH_REQUEST, ID_HASHES, ID_HASH_REJECT), (21, 22, 23));
    assert_eq!(V2_BIT[7], 0x10);
}
