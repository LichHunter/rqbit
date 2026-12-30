//! libtorrent 2.1.2 and rqbit's allowed-fast set (BEP 6) on v2 connections (slice 8a).
//!
//! rqbit seeds and never unchokes libtorrent: its choker has a single upload slot, held by a raw
//! peer that is interested and sits on it. So everything libtorrent gets, it gets as an allowed
//! fast piece. A recording proxy shows what libtorrent requested while it was choked, which
//! pieces rqbit advertised in `AllowedFast` and which it served, on an upgraded hybrid
//! connection and on a v2-only one.

use std::{collections::BTreeSet, net::SocketAddr, time::Duration};

use anyhow::{Context, Result, ensure};
use librqbit::{
    AddTorrent, AddTorrentOptions, ChokeConfig, ConnectionOptions, CreateTorrentOptions,
    ListenerMode, ListenerOptions, Session, SessionOptions, create_torrent,
    spawn_utils::BlockingSpawner,
};
use librqbit_core::info_hash::TorrentVersion;
use librqbit_protocol_test_support::peer::{handshake, wire_message};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};

use super::{
    LOCALHOST, Made, Proxy, Transport, add, allowed_fast_sent, assert_rqbit_view, content,
    hashes_of, hex_of, link_answered_v2, link_is_v2, summary, total_pieces, v1_id, v2_id,
};
use crate::{
    Oracle, OracleOptions, RecordedWire, WireSource,
    common::{DEADLINE, completed},
};

const NAME: &str = "bep52big";
/// Pieces of two blocks each, and more of them than the 10 of an allowed-fast set.
const PIECE_LENGTH: u32 = 32768;
const PIECES: usize = 64;
const TAIL: usize = 777;
const ID_UNCHOKE: u8 = 1;
const ID_INTERESTED: u8 = 2;
const ID_REQUEST: u8 = 6;
const ID_PIECE: u8 = 7;
const ID_REJECT: u8 = 16;
const NEVER: Duration = Duration::from_secs(3600);

async fn make_big(root: &std::path::Path, version: TorrentVersion) -> Result<Made> {
    let dir = root.join(NAME);
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join("big.bin"),
        content(PIECES * PIECE_LENGTH as usize, 11),
    )?;
    // A second file: a directory holding one file becomes a single-file torrent, whose data is
    // not where this dataset puts it.
    std::fs::write(dir.join("tail.bin"), content(TAIL, 12))?;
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
    let bytes = created.as_bytes()?;
    let file = root.join(format!("{NAME}.torrent"));
    tokio::fs::write(&file, &bytes).await?;
    return Ok(Made {
        bytes,
        file,
        hex: hex_of(&created.info_hashes()),
        lt_files: Vec::new(),
    });
}

/// A session with one upload slot that never rotates.
async fn one_slot_session(root: &std::path::Path) -> Result<std::sync::Arc<Session>> {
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
                choke: ChokeConfig {
                    upload_slots: 1,
                    optimistic_unchoke_slots: 0,
                    choke_interval: NEVER,
                    optimistic_unchoke_interval: NEVER,
                    snub_timeout: NEVER,
                },
                listen: Some(ListenerOptions {
                    mode: ListenerMode::TcpOnly,
                    listen_addr: (LOCALHOST, 0).into(),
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
    .context("session initialization timed out")?;
}

/// Reads frames until one has `id`. Returns the stream, for the caller to keep open.
async fn read_until(stream: &mut TcpStream, id: u8) -> Result<()> {
    return timeout(DEADLINE, async {
        loop {
            let mut length = [0u8; 4];
            stream.read_exact(&mut length).await?;
            let mut frame = vec![0u8; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut frame).await?;
            if frame.first() == Some(&id) {
                return anyhow::Ok(());
            }
        }
    })
    .await
    .with_context(|| format!("no message {id} arrived"))?;
}

/// What a request frame asks for: the piece, and the offset and length in it.
fn request_of(frame: &[u8]) -> Option<(u32, u32, u32)> {
    if frame.first() != Some(&ID_REQUEST) || frame.len() != 13 {
        return None;
    }
    let word = |at: usize| u32::from_be_bytes(frame[at..at + 4].try_into().unwrap());
    return Some((word(1), word(5), word(9)));
}

async fn libtorrent_choked_by_rqbit(version: TorrentVersion) -> Result<()> {
    let directory = TempDir::new()?;
    let seed_root = directory.path().join("seed");
    let download_root = directory.path().join("download");
    tokio::fs::create_dir_all(&download_root).await?;
    let made = make_big(&seed_root, version).await?;
    let hashes = hashes_of(&made)?;
    let session = one_slot_session(&seed_root).await?;
    let seed = add(
        &session,
        AddTorrent::from_bytes(made.bytes.clone()),
        AddTorrentOptions {
            overwrite: true,
            enable_fast: true,
            disable_trackers: true,
            ..Default::default()
        },
    )
    .await?;
    completed(&seed).await?;
    assert_rqbit_view(&seed, &made, version)?;
    let listener: SocketAddr = session.listen_addr().context("no listener")?;

    // The raw peer takes the only unchoke slot, and keeps the connection.
    let connection_id = if version == TorrentVersion::V2 {
        v2_id(&hashes)?
    } else {
        v1_id(&hashes)?
    };
    let mut hog = TcpStream::connect(listener).await?;
    hog.write_all(&handshake(
        connection_id,
        *b"-HOG000-slot-holder!",
        [0, 0, 0, 0, 0, 0x10, 0, 0],
    ))
    .await?;
    let mut reply = [0u8; 68];
    hog.read_exact(&mut reply).await?;
    hog.write_all(&wire_message(ID_INTERESTED, &[])).await?;
    read_until(&mut hog, ID_UNCHOKE)
        .await
        .context("rqbit did not unchoke the peer holding the slot")?;

    let proxy = Proxy::start(Transport::Tcp, listener, WireSource::Oracle).await?;
    let oracle = Oracle::start_with_options(
        &made.file,
        &download_root,
        "download",
        "tcp",
        Some(proxy.address()),
        OracleOptions {
            plaintext: true,
            ..Default::default()
        },
    )
    .await?;
    ensure!(oracle.info_hashes == made.hex);

    // libtorrent can only ask for what it was told it may: wait until rqbit served all of it.
    let served = |links: &[RecordedWire]| -> Result<(BTreeSet<u32>, BTreeSet<u32>)> {
        let mut advertised = BTreeSet::new();
        let mut requested = BTreeSet::new();
        for link in links {
            advertised.extend(allowed_fast_sent(&link.rqbit)?);
            requested.extend(link.oracle.frames.iter().filter_map(|frame| {
                return request_of(frame).map(|(piece, _, _)| piece);
            }));
        }
        return Ok((advertised, requested));
    };
    let outcome = timeout(DEADLINE, async {
        loop {
            let links = proxy.links()?;
            let (advertised, _) = served(&links)?;
            let delivered: BTreeSet<u32> = links
                .iter()
                .flat_map(|link| link.rqbit.piece_indexes().unwrap_or_default())
                .collect();
            if !advertised.is_empty() && delivered == advertised {
                return anyhow::Ok(links);
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    match outcome {
        Ok(links) => {
            links?;
        }
        Err(_) => {
            let links = proxy.links()?;
            anyhow::bail!(
                "rqbit did not serve its allowed-fast set to libtorrent: {}",
                summary(&links)
            );
        }
    };
    // Then libtorrent has nothing more to ask for: stay quiet a while and look again.
    sleep(Duration::from_millis(1500)).await;
    let links = proxy.links()?;
    let describe = summary(&links);
    ensure!(links.len() == 1, "{describe}");
    let link = &links[0];
    let (advertised, requested) = served(&links)?;
    eprintln!("{version:?}: advertised {advertised:?}, requested {requested:?}: {describe}");

    // The connection runs on the v2 id, upgraded for a hybrid.
    let v2 = v2_id(&hashes)?;
    if version == TorrentVersion::V2 {
        ensure!(link_is_v2(link, v2)?, "{describe}");
    } else {
        ensure!(link_answered_v2(link, v2)?, "{describe}");
    }
    // rqbit's set is the BEP 6 one of that id.
    let total = total_pieces(&seed)?;
    ensure!(total as usize == PIECES + 1);
    let expected = peer_binary_protocol::allowed_fast_set(
        librqbit_core::hash_id::Id20::new(v2),
        LOCALHOST.into(),
        total,
        10,
    );
    let sent = allowed_fast_sent(&link.rqbit)?;
    ensure!(sent == expected, "{sent:?} against {expected:?}");
    ensure!(advertised.len() == 10 && advertised.len() < total as usize);

    // libtorrent was never unchoked, wanted data, and asked only for pieces of the set.
    ensure!(
        link.rqbit
            .frames
            .iter()
            .all(|frame| frame.first() != Some(&ID_UNCHOKE)),
        "rqbit unchoked libtorrent: {describe}"
    );
    ensure!(
        link.oracle
            .frames
            .iter()
            .any(|frame| frame.first() == Some(&ID_INTERESTED)),
        "libtorrent never said it was interested: {describe}"
    );
    ensure!(
        !requested.is_empty(),
        "libtorrent requested nothing: {describe}"
    );
    ensure!(
        requested.is_subset(&advertised),
        "libtorrent requested pieces outside rqbit's allowed-fast set: {:?} not in {advertised:?}",
        requested.difference(&advertised).collect::<Vec<_>>()
    );
    // rqbit served every request, with the right bytes, and rejected none.
    ensure!(
        link.rqbit
            .frames
            .iter()
            .all(|frame| frame.first() != Some(&ID_REJECT)),
        "rqbit rejected a request: {describe}"
    );
    let delivered = link.rqbit.piece_indexes()?;
    ensure!(
        delivered == requested,
        "served {delivered:?}, requested {requested:?}"
    );
    let mut all = content(PIECES * PIECE_LENGTH as usize, 11);
    all.extend(content(TAIL, 12));
    let verified = link.rqbit.verified_payload(&all, PIECE_LENGTH as usize)?;
    for piece in 0..total as usize {
        let start = piece * PIECE_LENGTH as usize;
        let range = start..(start + PIECE_LENGTH as usize).min(all.len());
        ensure!(
            verified[range].iter().all(|byte| *byte) == requested.contains(&(piece as u32)),
            "piece {piece}: served bytes do not match what was requested"
        );
    }
    // Every Piece message answered a Request.
    ensure!(
        link.rqbit
            .frames
            .iter()
            .filter(|frame| frame.first() == Some(&ID_PIECE))
            .count()
            == link
                .oracle
                .frames
                .iter()
                .filter(|frame| request_of(frame).is_some())
                .count(),
        "{describe}"
    );

    oracle.shutdown().await?;
    drop(hog);
    session.stop().await;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_libtorrent_only_requests_rqbits_allowed_fast_pieces_while_choked() -> Result<()> {
    return libtorrent_choked_by_rqbit(TorrentVersion::Hybrid).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_libtorrent_only_requests_rqbits_allowed_fast_pieces_while_choked() -> Result<()> {
    return libtorrent_choked_by_rqbit(TorrentVersion::V2).await;
}
