#![allow(clippy::needless_return)]

#[allow(dead_code)]
mod common;

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use librqbit::{
    AddTorrent, AddTorrentOptions, AddTorrentResponse, ConnectionOptions, PeerConnectionOptions,
    Session, SessionOptions,
};
use librqbit_protocol_test_support::{
    fixtures::TorrentFixture,
    peer::{Direction, PeerStep, ScriptedPeer, handshake, wire_message},
    tracker::HttpTracker,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(15);
const QUIET_PERIOD: Duration = Duration::from_millis(150);
const METADATA_PIECE_SIZE: usize = 16 * 1024;

struct MetadataSession {
    session: Arc<Session>,
    _root: TempDir,
}

impl MetadataSession {
    async fn new() -> Result<Self> {
        return Self::new_with_trackers(true).await;
    }

    async fn new_with_trackers(disable_trackers: bool) -> Result<Self> {
        let root = TempDir::new()?;
        let session = timeout(
            DEADLINE,
            Session::new_with_opts(
                root.path().to_owned(),
                SessionOptions {
                    dht: None,
                    persistence: None,
                    disable_trackers,
                    disable_local_service_discovery: true,
                    ipv4_only: true,
                    listen: None,
                    connect: Some(ConnectionOptions {
                        enable_tcp: true,
                        peer_opts: Some(PeerConnectionOptions {
                            connect_timeout: Some(Duration::from_secs(3)),
                            read_write_timeout: Some(Duration::from_secs(5)),
                            keep_alive_interval: Some(Duration::from_secs(60)),
                            idle_timeout: None,
                            // The peers are scripted: no MSE key exchange before their handshake.
                            encryption: common::plain_peer_opts().encryption,
                        }),
                        ..Default::default()
                    }),
                    client_name_and_version: Some("b10-test".to_owned()),
                    ..Default::default()
                },
            ),
        )
        .await
        .context("metadata test session initialization timed out")??;
        return Ok(Self {
            session,
            _root: root,
        });
    }

    async fn shutdown(&self) -> Result<()> {
        timeout(Duration::from_secs(5), self.session.stop())
            .await
            .context("metadata test session shutdown timed out")?;
        return Ok(());
    }
}

impl Drop for MetadataSession {
    fn drop(&mut self) {
        self.session.cancellation_token().cancel();
    }
}

fn info_bytes(fixture: &TorrentFixture) -> Result<&[u8]> {
    return fixture
        .metainfo
        .strip_prefix(b"d4:info")
        .and_then(|bytes| bytes.strip_suffix(b"e"))
        .context("single-file fixture has an unexpected metainfo wrapper");
}

fn extended_message(message_id: u8, payload: &[u8]) -> Vec<u8> {
    let mut message = vec![message_id];
    message.extend_from_slice(payload);
    return wire_message(20, &message);
}

fn mapping_update(mappings: &[(&str, u8)], metadata_size: Option<usize>) -> Vec<u8> {
    let mut payload = b"d1:md".to_vec();
    for (name, message_id) in mappings {
        payload.extend_from_slice(format!("{}:{name}i{message_id}e", name.len()).as_bytes());
    }
    payload.push(b'e');
    if let Some(size) = metadata_size {
        payload.extend_from_slice(format!("13:metadata_sizei{size}e").as_bytes());
    }
    payload.push(b'e');
    return extended_message(0, &payload);
}

fn metadata_size_update(size: usize) -> Vec<u8> {
    return extended_message(0, format!("d13:metadata_sizei{size}ee").as_bytes());
}

fn metadata_request(message_id: u8, piece: usize) -> Vec<u8> {
    return extended_message(
        message_id,
        format!("d8:msg_typei0e5:piecei{piece}ee").as_bytes(),
    );
}

fn metadata_data(info: &[u8], piece: usize) -> Vec<u8> {
    let start = piece * METADATA_PIECE_SIZE;
    let end = (start + METADATA_PIECE_SIZE).min(info.len());
    let mut payload = format!(
        "d8:msg_typei1e5:piecei{piece}e10:total_sizei{}ee",
        info.len()
    )
    .into_bytes();
    payload.extend_from_slice(&info[start..end]);
    return extended_message(3, &payload);
}

fn connection_script(fixture: &TorrentFixture) -> Vec<PeerStep> {
    return vec![
        PeerStep::ExpectHandshake {
            info_hash: fixture.info_hash,
        },
        PeerStep::Send(handshake(
            fixture.info_hash,
            [0x42; 20],
            [0, 0, 0, 0, 0, 0x10, 0, 0],
        )),
        PeerStep::Expect(extended_message(
            0,
            b"d1:md11:ut_metadatai3e6:ut_pexi1ee1:v8:b10-test6:yourip4:\x7f\x00\x00\x01e",
        )),
        PeerStep::Expect(wire_message(1, &[])),
    ];
}

fn expect_metadata_requests(script: &mut Vec<PeerStep>, message_id: u8, info: &[u8]) {
    script.push(PeerStep::Expect(wire_message(1, &[])));
    script.push(PeerStep::Expect(wire_message(2, &[])));
    for piece in 0..info.len().div_ceil(METADATA_PIECE_SIZE) {
        script.push(PeerStep::Expect(metadata_request(message_id, piece)));
    }
}

async fn resolve_metadata(
    session: &Arc<Session>,
    fixture: &TorrentFixture,
    peer: &ScriptedPeer,
) -> Result<()> {
    let response = timeout(
        DEADLINE,
        session.add_torrent(
            AddTorrent::from_url(format!(
                "magnet:?xt=urn:btih:{}",
                hex::encode(fixture.info_hash)
            )),
            Some(AddTorrentOptions {
                initial_peers: Some(vec![peer.address()]),
                list_only: true,
                disable_trackers: true,
                ..Default::default()
            }),
        ),
    )
    .await
    .context("scripted metadata resolution timed out")?
    .with_context(|| {
        format!(
            "metadata resolution failed; transcript: {:?}",
            peer.transcript()
        )
    })?;
    let AddTorrentResponse::ListOnly(response) = response else {
        anyhow::bail!("metadata resolution did not return a list-only response");
    };
    ensure!(response.info_hash.0 == fixture.info_hash);
    let info = response
        .metadata
        .v1
        .as_ref()
        .context("a v1 torrent has v1 metadata")?;
    ensure!(info.info().length == Some(fixture.content.len() as u64));
    ensure!(info.info().name.as_ref().map(|name| name.as_ref()) == Some(fixture.name.as_bytes()));
    ensure!(response.seen_peers == vec![peer.address()]);
    peer.release("complete").await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_handshakes_preserve_metadata_mapping_and_received_pieces() -> Result<()> {
    let fixture = TorrentFixture::single_file("repeated.bin", 41, 900 * 1024, 1024)?;
    let info = info_bytes(&fixture)?;
    ensure!(info.len() > METADATA_PIECE_SIZE);
    let mut script = connection_script(&fixture);
    script.extend([
        PeerStep::Send(mapping_update(&[("ut_metadata", 37), ("ut_pex", 38)], None)),
        PeerStep::Send(extended_message(250, b"de")),
        PeerStep::Send(mapping_update(&[("xx_extra", 7)], None)),
        PeerStep::Send(metadata_size_update(info.len())),
    ]);
    expect_metadata_requests(&mut script, 37, info);
    script.extend([
        PeerStep::Send(metadata_data(info, 0)),
        PeerStep::Send(mapping_update(&[("ut_pex", 99)], None)),
        PeerStep::Send(extended_message(0, b"d10:xx_unknownd4:pingi1eee")),
        PeerStep::Send(extended_message(249, b"d4:pingli1e4:testee")),
        PeerStep::ExpectSilence(QUIET_PERIOD),
    ]);
    for piece in 1..info.len().div_ceil(METADATA_PIECE_SIZE) {
        script.push(PeerStep::Send(metadata_data(info, piece)));
    }
    script.push(PeerStep::Barrier("complete".to_owned()));

    let peer = ScriptedPeer::bind(script, DEADLINE)?;
    let session = MetadataSession::new().await?;
    resolve_metadata(&session.session, &fixture, &peer).await?;
    let transcript = peer.finish().await?;
    let request_count = transcript
        .iter()
        .filter(|entry| {
            entry.direction == Direction::Received
                && (0..info.len().div_ceil(METADATA_PIECE_SIZE))
                    .any(|piece| entry.bytes == metadata_request(37, piece))
        })
        .count();
    ensure!(request_count == info.len().div_ceil(METADATA_PIECE_SIZE));
    session.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_disables_metadata_until_explicit_reenable() -> Result<()> {
    let fixture = TorrentFixture::single_file("disabled.bin", 42, 1024, 1024)?;
    let info = info_bytes(&fixture)?;
    let mut script = connection_script(&fixture);
    script.extend([
        PeerStep::Send(mapping_update(&[("ut_metadata", 41)], None)),
        PeerStep::Send(mapping_update(&[("ut_metadata", 0)], Some(info.len()))),
        PeerStep::ExpectSilence(QUIET_PERIOD),
        PeerStep::Send(mapping_update(&[("xx_extra", 7)], None)),
        PeerStep::Send(extended_message(250, b"de")),
        PeerStep::ExpectSilence(QUIET_PERIOD),
        PeerStep::Send(mapping_update(&[("ut_metadata", 73)], None)),
    ]);
    expect_metadata_requests(&mut script, 73, info);
    script.extend([
        PeerStep::Send(metadata_data(info, 0)),
        PeerStep::Barrier("complete".to_owned()),
    ]);

    let peer = ScriptedPeer::bind(script, DEADLINE)?;
    let session = MetadataSession::new().await?;
    resolve_metadata(&session.session, &fixture, &peer).await?;
    let transcript = peer.finish().await?;
    ensure!(transcript.iter().any(|entry| {
        entry.direction == Direction::Received && entry.bytes == metadata_request(73, 0)
    }));
    ensure!(!transcript.iter().any(|entry| {
        entry.direction == Direction::Received && entry.bytes == metadata_request(41, 0)
    }));
    session.shutdown().await?;
    return Ok(());
}

fn independent_peer(fixture: &TorrentFixture, message_id: u8) -> Result<ScriptedPeer> {
    let info = info_bytes(fixture)?;
    let mut script = connection_script(fixture);
    script.extend([
        PeerStep::Send(mapping_update(&[("ut_metadata", message_id)], None)),
        PeerStep::Send(mapping_update(&[("xx_extra", 7)], None)),
        PeerStep::Send(metadata_size_update(info.len())),
    ]);
    expect_metadata_requests(&mut script, message_id, info);
    script.extend([
        PeerStep::Send(metadata_data(info, 0)),
        PeerStep::Barrier("complete".to_owned()),
    ]);
    return ScriptedPeer::bind(script, DEADLINE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_metadata_connections_keep_independent_extension_ids() -> Result<()> {
    let first_fixture = TorrentFixture::single_file("first.bin", 43, 1024, 1024)?;
    let second_fixture = TorrentFixture::single_file("second.bin", 44, 1024, 1024)?;
    let first_peer = independent_peer(&first_fixture, 37)?;
    let second_peer = independent_peer(&second_fixture, 81)?;
    let session = MetadataSession::new().await?;
    tokio::try_join!(
        resolve_metadata(&session.session, &first_fixture, &first_peer),
        resolve_metadata(&session.session, &second_fixture, &second_peer),
    )?;
    for (peer, message_id) in [(first_peer, 37), (second_peer, 81)] {
        let address: SocketAddr = peer.address();
        let transcript = peer.finish().await?;
        ensure!(
            transcript.iter().any(|entry| {
                entry.direction == Direction::Received
                    && entry.bytes == metadata_request(message_id, 0)
            }),
            "peer {address} did not receive its own negotiated metadata ID"
        );
    }
    session.shutdown().await?;
    return Ok(());
}

async fn read_wire_frame(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut length = [0u8; 4];
    stream.read_exact(&mut length).await?;
    let mut body = vec![0u8; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut body).await?;
    return Ok(body);
}

/// Reads frames until an extended message addressed to `message_id` arrives and returns its
/// payload (bencoded header, followed by raw data for msg_type 1).
async fn read_extended_payload(stream: &mut TcpStream, message_id: u8) -> Result<Vec<u8>> {
    loop {
        let body = timeout(DEADLINE, read_wire_frame(stream))
            .await
            .context("timed out waiting for extended message; connection may be dead")??;
        if body.len() > 2 && body[0] == 20 && body[1] == message_id {
            return Ok(body[2..].to_vec());
        }
    }
}

/// BEP 9: a request for a metadata piece we do not have (here: piece == total_pieces, and
/// u32::MAX) must be answered with a reject for the same piece, without dropping the
/// connection. This used to hit a slice out-of-bounds panic.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn out_of_range_metadata_request_gets_reject_and_connection_survives() -> Result<()> {
    let fixture = TorrentFixture::single_file("serve.bin", 45, 1024, 1024)?;
    let info = info_bytes(&fixture)?;
    ensure!(info.len() < METADATA_PIECE_SIZE);
    let total_pieces = info.len().div_ceil(METADATA_PIECE_SIZE);
    let peer_ut_metadata = 41u8;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let session = MetadataSession::new().await?;
    session
        .session
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                initial_peers: Some(vec![address]),
                disable_trackers: true,
                ..Default::default()
            }),
        )
        .await?;

    let (mut stream, _) = timeout(DEADLINE, listener.accept())
        .await
        .context("session did not connect to scripted peer")??;
    let mut theirs = [0u8; 68];
    timeout(DEADLINE, stream.read_exact(&mut theirs)).await??;
    stream
        .write_all(&handshake(
            fixture.info_hash,
            [0x42; 20],
            [0, 0, 0, 0, 0, 0x10, 0, 0],
        ))
        .await?;
    stream
        .write_all(&mapping_update(&[("ut_metadata", peer_ut_metadata)], None))
        .await?;

    let reject = |piece: usize| format!("d8:msg_typei2e5:piecei{piece}ee").into_bytes();

    // Our ut_metadata id as advertised by rqbit is 3, replies use the id we advertised.
    for piece in [total_pieces, u32::MAX as usize] {
        stream.write_all(&metadata_request(3, piece)).await?;
        let payload = read_extended_payload(&mut stream, peer_ut_metadata).await?;
        ensure!(
            payload == reject(piece),
            "expected reject for piece {piece}, got {:?}",
            String::from_utf8_lossy(&payload)
        );
    }

    // The connection is still usable: a valid request is answered with data.
    stream.write_all(&metadata_request(3, 0)).await?;
    let payload = read_extended_payload(&mut stream, peer_ut_metadata).await?;
    ensure!(payload.starts_with(b"d8:msg_typei1e5:piecei0e"));
    ensure!(payload.ends_with(info));

    session.shutdown().await?;
    return Ok(());
}

/// Starts a session that connects to `listener` as a raw scripted peer, completes the BEP 3 /
/// BEP 10 handshakes and advertises `ut_metadata` as `peer_ut_metadata`. The peer is handed out
/// through `initial_peers`, or through `tracker` (which the torrent must announce to) when the
/// torrent is private and therefore only talks to tracker-supplied peers.
async fn connect_raw_peer(
    fixture: &TorrentFixture,
    listener: TcpListener,
    use_tracker: bool,
    peer_ut_metadata: u8,
) -> Result<(MetadataSession, TcpStream)> {
    let address = listener.local_addr()?;
    let session = MetadataSession::new_with_trackers(!use_tracker).await?;
    session
        .session
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                initial_peers: (!use_tracker).then(|| vec![address]),
                disable_trackers: !use_tracker,
                ..Default::default()
            }),
        )
        .await?;

    let (mut stream, _) = timeout(DEADLINE, listener.accept())
        .await
        .context("session did not connect to scripted peer")??;
    let mut theirs = [0u8; 68];
    timeout(DEADLINE, stream.read_exact(&mut theirs)).await??;
    stream
        .write_all(&handshake(
            fixture.info_hash,
            [0x42; 20],
            [0, 0, 0, 0, 0, 0x10, 0, 0],
        ))
        .await?;
    stream
        .write_all(&mapping_update(&[("ut_metadata", peer_ut_metadata)], None))
        .await?;
    return Ok((session, stream));
}

/// BEP 9: "an unrecognized message ID MUST be ignored". An unknown ut_metadata msg_type must
/// neither drop the connection nor be answered; later valid requests keep working.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_metadata_msg_type_is_ignored_and_connection_survives() -> Result<()> {
    let fixture = TorrentFixture::single_file("serve.bin", 46, 1024, 1024)?;
    let info = info_bytes(&fixture)?;
    ensure!(info.len() < METADATA_PIECE_SIZE);
    let peer_ut_metadata = 41u8;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let (session, mut stream) =
        connect_raw_peer(&fixture, listener, false, peer_ut_metadata).await?;

    for msg_type in [3, 99] {
        stream
            .write_all(&extended_message(
                3,
                format!("d8:msg_typei{msg_type}e5:piecei0ee").as_bytes(),
            ))
            .await?;
    }
    stream.write_all(&metadata_request(3, 0)).await?;

    // The first ut_metadata reply is the data for the valid request: nothing was sent back for
    // the unknown types, and the connection is alive.
    let payload = read_extended_payload(&mut stream, peer_ut_metadata).await?;
    ensure!(
        payload.starts_with(b"d8:msg_typei1e5:piecei0e"),
        "expected data for piece 0, got {:?}",
        String::from_utf8_lossy(&payload[..payload.len().min(40)])
    );
    ensure!(payload.ends_with(info));

    session.shutdown().await?;
    return Ok(());
}

/// BEP 9 / BEP 27: a ut_metadata request for a private torrent is answered with a reject for the
/// same piece instead of being silently dropped, and the connection survives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_torrent_metadata_request_gets_reject() -> Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let tracker = HttpTracker::bind(vec![listener.local_addr()?])?;
    let fixture = TorrentFixture::single_file("serve.bin", 47, 1024, 1024)?
        .with_private(true)
        .with_announce(&tracker.url());
    tracker.expect_info_hash(fixture.info_hash)?;
    let peer_ut_metadata = 41u8;
    let (session, mut stream) =
        connect_raw_peer(&fixture, listener, true, peer_ut_metadata).await?;

    for piece in [0usize, 3] {
        stream.write_all(&metadata_request(3, piece)).await?;
        let payload = read_extended_payload(&mut stream, peer_ut_metadata).await?;
        ensure!(
            payload == format!("d8:msg_typei2e5:piecei{piece}ee").into_bytes(),
            "expected reject for piece {piece}, got {:?}",
            String::from_utf8_lossy(&payload[..payload.len().min(40)])
        );
    }

    session.shutdown().await?;
    tracker.shutdown().await?;
    return Ok(());
}
