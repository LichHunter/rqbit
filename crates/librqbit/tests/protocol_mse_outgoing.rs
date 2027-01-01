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
    AddTorrent, AddTorrentOptions, AddTorrentResponse, ConnectionOptions, Session, SessionOptions,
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

async fn serve(stream: TcpStream, id: Id20, info: Vec<u8>, mse: bool) -> Result<()> {
    let (mut reader, mut writer) = stream.into_split();
    let mut head = [0u8; 20];
    reader.read_exact(&mut head).await?;
    if head == HEADER {
        ensure!(!mse, "a plain handshake");
        let mut rest = [0u8; 48];
        reader.read_exact(&mut rest).await?;
        return serve_metadata(reader, writer, id, info).await;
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
