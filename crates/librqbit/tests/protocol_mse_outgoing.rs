#![allow(clippy::needless_return)]

//! Dialing with message stream encryption, through a real session: a magnet link with no
//! metadata and one peer, which serves the metadata (BEP 9), over MSE or over a plain connection
//! after the MSE attempt failed.
//!
//! What the dial does per policy is tested on the connection itself
//! (`peer_connection/tests/mse_outgoing.rs`); this is about the session's use of it: the metadata
//! fetch and the counters of the session's stats.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use librqbit::{
    AddTorrent, AddTorrentOptions, AddTorrentResponse, ConnectionOptions, CreateTorrentOptions,
    PeerEncryption, Session, SessionOptions, create_torrent, spawn_utils::BlockingSpawner,
};
use librqbit_core::hash_id::Id20;
use librqbit_protocol_test_support::peer::{handshake, wire_message};
use sha1w::ISha1;
use tempfile::TempDir;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(30);
/// The extension bit of the handshake.
const EXTENDED_BIT: [u8; 8] = [0, 0, 0, 0, 0, 0x10, 0, 0];
const HEADER: &[u8] = b"\x13BitTorrent protocol";
/// The id the peer declares for `ut_metadata`, and the one rqbit declares.
const THEIR_UT_METADATA: u8 = 37;
const OUR_UT_METADATA: u8 = 3;

/// An info dict of a single file of a single piece.
fn info_dict() -> Vec<u8> {
    let mut info = b"d6:lengthi1e4:name1:a12:piece lengthi16384e6:pieces20:".to_vec();
    info.extend_from_slice(&[0x5a; 20]);
    info.push(b'e');
    return info;
}

fn info_hash(info: &[u8]) -> Id20 {
    let mut digest = sha1w::Sha1::new();
    digest.update(info);
    return Id20::new(digest.finish());
}

/// A peer that serves the metadata of the torrent `id`, on every connection it gets: over MSE, or
/// (`mse: false`) as a plain peer that closes a connection that starts with anything else than the
/// BitTorrent handshake.
struct MetadataPeer {
    address: SocketAddr,
    task: JoinHandle<()>,
}

impl MetadataPeer {
    async fn start(info: Vec<u8>, mse: bool) -> Result<Self> {
        let id = info_hash(&info);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let address = listener.local_addr()?;
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let info = info.clone();
                tokio::spawn(async move {
                    // A connection that fails is a peer that did not like what it got; the test
                    // reads what that did from the session.
                    let _ = serve(stream, id, info, mse).await;
                });
            }
        });
        return Ok(Self { address, task });
    }
}

impl Drop for MetadataPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

type Reader = Box<dyn AsyncRead + Unpin + Send>;
type Writer = Box<dyn AsyncWrite + Unpin + Send>;

/// Take a connection of a dialer: the halves, with the dialer's handshake read and checked. `mse`
/// is a peer that speaks MSE (and only that, it takes a plain handshake for an error), otherwise
/// a plain peer that closes a connection that starts with anything else than the handshake.
async fn open(stream: TcpStream, id: Id20, mse: bool) -> Result<(Reader, Writer)> {
    let (mut reader, mut writer) = stream.into_split();
    let mut head = [0u8; 20];
    reader.read_exact(&mut head).await?;
    if head == HEADER {
        ensure!(!mse, "a plain handshake");
        let mut rest = [0u8; 48];
        reader.read_exact(&mut rest).await?;
        return Ok((Box::new(reader), Box::new(writer)));
    }
    // Not a handshake: a peer that speaks plain only ends it here.
    ensure!(mse, "not a plain handshake");
    let mut replay = mse::stream::MseReader::replay(head.to_vec(), reader);
    let established = mse::handshake::receive(
        &mut replay,
        &mut writer,
        |is_it| is_it(&id.0).then_some(id.0),
        &Default::default(),
    )
    .await?;
    let mut reader = established.read.wrap(replay);
    let writer = established.write.wrap(writer);
    // What the wrapped reader gives first is the initial payload: the dialer's handshake.
    let mut theirs = [0u8; 68];
    reader.read_exact(&mut theirs).await?;
    ensure!(theirs[28..48] == id.0, "dialed for another torrent");
    return Ok((Box::new(reader), Box::new(writer)));
}

async fn serve(stream: TcpStream, id: Id20, info: Vec<u8>, mse: bool) -> Result<()> {
    let (reader, writer) = open(stream, id, mse).await?;
    return serve_metadata(reader, writer, id, info).await;
}

/// The handshake of the dialer is read: answer it, and serve the metadata.
async fn serve_metadata(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    id: Id20,
    info: Vec<u8>,
) -> Result<()> {
    writer
        .write_all(&handshake(id.0, [0x42; 20], EXTENDED_BIT))
        .await?;
    let mut extended = vec![0u8];
    extended.extend_from_slice(
        format!(
            "d1:md11:ut_metadatai{THEIR_UT_METADATA}ee13:metadata_sizei{}ee",
            info.len()
        )
        .as_bytes(),
    );
    writer.write_all(&wire_message(20, &extended)).await?;
    loop {
        let mut length = [0u8; 4];
        reader.read_exact(&mut length).await?;
        let mut frame = vec![0u8; u32::from_be_bytes(length) as usize];
        reader.read_exact(&mut frame).await?;
        // A request for a metadata piece, to the id we declared.
        if frame.len() >= 2 && frame[0] == 20 && frame[1] == THEIR_UT_METADATA {
            let mut data = vec![OUR_UT_METADATA];
            data.extend_from_slice(
                format!("d8:msg_typei1e5:piecei0e10:total_sizei{}ee", info.len()).as_bytes(),
            );
            data.extend_from_slice(&info);
            writer.write_all(&wire_message(20, &data)).await?;
        }
    }
}

async fn session(
    root: &std::path::Path,
    encryption: Option<mse::EncryptionOptions>,
) -> Result<Arc<Session>> {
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
                listen: None,
                connect: Some(ConnectionOptions {
                    enable_tcp: true,
                    peer_opts: Some(librqbit::PeerConnectionOptions {
                        encryption,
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

/// Add the magnet of `info`'s torrent with the peer as its only source, and wait for its
/// metadata.
async fn resolve_magnet(session: &Arc<Session>, info: &[u8], peer: SocketAddr) -> Result<()> {
    let magnet = format!("magnet:?xt=urn:btih:{}", info_hash(info).as_string());
    let response = timeout(
        DEADLINE,
        session.add_torrent(
            AddTorrent::from_url(magnet),
            Some(AddTorrentOptions {
                disable_trackers: true,
                initial_peers: Some(vec![peer]),
                ..Default::default()
            }),
        ),
    )
    .await
    .context("adding the magnet timed out")??;
    let AddTorrentResponse::Added(_, handle) = response else {
        anyhow::bail!("the magnet was not added");
    };
    let fetched = handle.with_metadata(|m| m.info_bytes.to_vec())?;
    ensure!(fetched == info, "the metadata is not what the peer served");
    return Ok(());
}

/// The metadata of a magnet link is fetched from a peer that speaks MSE, with the defaults: the
/// handshake is counted, and nothing failed or fell back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn magnet_metadata_comes_from_an_mse_peer() -> Result<()> {
    let root = TempDir::new()?;
    let info = info_dict();
    let peer = MetadataPeer::start(info.clone(), true).await?;
    let session = session(root.path(), None).await?;
    resolve_magnet(&session, &info, peer.address).await?;
    let stats = session.stats_snapshot();
    // The torrent goes on to dial the peer as a peer of its own: there may be more than one.
    ensure!(
        stats.connections.mse.outgoing >= 1,
        "no MSE handshake was counted"
    );
    ensure!(stats.connections.mse.fallbacks == 0);
    ensure!(stats.connections.mse.outgoing_failed == 0);
    session.stop().await;
    return Ok(());
}

/// The same from a peer that does not: the MSE attempt fails, the plain connection serves the
/// metadata, and the session counts a fallback and no MSE handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn magnet_metadata_comes_from_a_plain_peer_after_the_mse_attempt_failed() -> Result<()> {
    let root = TempDir::new()?;
    let info = info_dict();
    let peer = MetadataPeer::start(info.clone(), false).await?;
    let session = session(root.path(), None).await?;
    resolve_magnet(&session, &info, peer.address).await?;
    let stats = session.stats_snapshot();
    ensure!(
        stats.connections.mse.fallbacks >= 1,
        "no fallback was counted"
    );
    ensure!(stats.connections.mse.outgoing == 0);
    ensure!(stats.connections.mse.outgoing_failed == 0);
    session.stop().await;
    return Ok(());
}

/// `Disabled` is the plain connection only, and the counters stay where they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabled_sessions_fetch_from_a_plain_peer_without_any_mse_attempt() -> Result<()> {
    let root = TempDir::new()?;
    let info = info_dict();
    let peer = MetadataPeer::start(info.clone(), false).await?;
    let session = session(
        root.path(),
        Some(mse::EncryptionOptions {
            policy: mse::EncryptionPolicy::Disabled,
            ..Default::default()
        }),
    )
    .await?;
    resolve_magnet(&session, &info, peer.address).await?;
    let stats = session.stats_snapshot();
    ensure!(
        (
            stats.connections.mse.outgoing,
            stats.connections.mse.fallbacks,
            stats.connections.mse.outgoing_failed
        ) == (0, 0, 0)
    );
    session.stop().await;
    return Ok(());
}

/// A seeder of the torrent `id` that has every piece and unchokes, and holds each connection open
/// until it is dropped. It says when a dialer sends `interested`: a downloader does that after
/// it has processed the seeder's handshake and bitfield, so from then on the downloader's stats
/// know how the connection is protected.
struct HoldingSeeder {
    address: SocketAddr,
    interested: tokio::sync::mpsc::UnboundedReceiver<()>,
    task: JoinHandle<()>,
}

const ID_INTERESTED: u8 = 2;
const ID_BITFIELD: u8 = 5;
const ID_UNCHOKE: u8 = 1;

impl HoldingSeeder {
    async fn start(id: Id20, pieces: usize, mse: bool) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let address = listener.local_addr()?;
        let (interested_tx, interested) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let interested_tx = interested_tx.clone();
                tokio::spawn(async move {
                    // A connection that fails is a dialer the seeder did not like (an MSE
                    // attempt of a plain seeder): the test reads what became of it from the
                    // downloader.
                    let _ = hold(stream, id, pieces, mse, interested_tx).await;
                });
            }
        });
        return Ok(Self {
            address,
            interested,
            task,
        });
    }

    /// A dialer has sent `interested` (once per call).
    async fn interested(&mut self) -> Result<()> {
        timeout(DEADLINE, self.interested.recv())
            .await
            .context("the downloader never said it was interested")?
            .context("the seeder stopped")?;
        return Ok(());
    }
}

impl Drop for HoldingSeeder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn hold(
    stream: TcpStream,
    id: Id20,
    pieces: usize,
    mse: bool,
    interested: tokio::sync::mpsc::UnboundedSender<()>,
) -> Result<()> {
    let (mut reader, mut writer) = open(stream, id, mse).await?;
    writer
        .write_all(&handshake(id.0, [0x42; 20], [0; 8]))
        .await?;
    let mut bitfield = vec![0u8; pieces.div_ceil(8)];
    for piece in 0..pieces {
        bitfield[piece / 8] |= 0x80 >> (piece % 8);
    }
    writer
        .write_all(&wire_message(ID_BITFIELD, &bitfield))
        .await?;
    writer.write_all(&wire_message(ID_UNCHOKE, &[])).await?;
    loop {
        let mut length = [0u8; 4];
        reader.read_exact(&mut length).await?;
        let mut frame = vec![0u8; u32::from_be_bytes(length) as usize];
        reader.read_exact(&mut frame).await?;
        if frame.first() == Some(&ID_INTERESTED) {
            let _ = interested.send(());
        }
    }
}

/// How a downloader with `encryption` says it protects its connection to a seeder that speaks
/// MSE (`mse`) or does not, read from its per-peer stats once the seeder has the downloader's
/// `interested` and is holding the connection.
async fn downloader_reports(
    encryption: Option<mse::EncryptionOptions>,
    mse: bool,
) -> Result<Option<PeerEncryption>> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    const PIECE: u32 = 16384;
    let path = seed_root.path().join("held.bin");
    std::fs::write(&path, vec![7u8; 3 * PIECE as usize - 5])?;
    let created = create_torrent(
        &path,
        CreateTorrentOptions {
            name: Some("held.bin"),
            piece_length: Some(PIECE),
            ..Default::default()
        },
        &BlockingSpawner::new(1),
    )
    .await?;
    let mut seeder = HoldingSeeder::start(created.info_hash(), 3, mse).await?;
    let session = session(download_root.path(), encryption).await?;
    let handle = timeout(
        DEADLINE,
        session.add_torrent(
            AddTorrent::from_bytes(created.as_bytes()?.to_vec()),
            Some(AddTorrentOptions {
                disable_trackers: true,
                initial_peers: Some(vec![seeder.address]),
                ..Default::default()
            }),
        ),
    )
    .await
    .context("adding the torrent timed out")??
    .into_handle()
    .context("the downloader has no handle")?;
    seeder.interested().await?;
    let snapshot = handle
        .live()
        .context("the torrent is not live")?
        .per_peer_stats_snapshot(Default::default());
    let peer = snapshot
        .peers
        .get(&seeder.address.to_string())
        .with_context(|| format!("no peer {}: {:?}", seeder.address, snapshot.peers.keys()))?;
    let reported = peer.encryption;
    session.stop().await;
    return Ok(reported);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stats_of_a_peer_dialed_with_mse_say_rc4() -> Result<()> {
    ensure!(downloader_reports(None, true).await? == Some(PeerEncryption::Rc4));
    return Ok(());
}

/// The seeder picks what the downloader offered, and a downloader that offers plain data only
/// is given it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stats_of_a_peer_dialed_with_an_offer_of_plain_data_say_plaintext() -> Result<()> {
    let offer = mse::EncryptionOptions {
        level: mse::EncryptionLevel::Plaintext,
        ..Default::default()
    };
    ensure!(downloader_reports(Some(offer), true).await? == Some(PeerEncryption::Plaintext));
    return Ok(());
}

/// A plain seeder closes the MSE attempt, and the plain connection it gets after that is `none`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stats_of_a_peer_that_needed_the_plain_fallback_say_none() -> Result<()> {
    ensure!(downloader_reports(None, false).await? == Some(PeerEncryption::None));
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stats_of_a_peer_dialed_with_encryption_disabled_say_none() -> Result<()> {
    let disabled = mse::EncryptionOptions {
        policy: mse::EncryptionPolicy::Disabled,
        ..Default::default()
    };
    ensure!(downloader_reports(Some(disabled), false).await? == Some(PeerEncryption::None));
    return Ok(());
}
