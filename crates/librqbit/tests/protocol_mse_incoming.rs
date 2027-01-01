#![allow(clippy::needless_return)]

//! Message stream encryption, the listener's side: a peer dials a real session over TCP, does
//! the MSE handshake with the BitTorrent handshake as its initial payload, and then requests a
//! piece through the encrypted connection and gets the right bytes back.
//!
//! The policy, the torrent lookup over every protocol id, the handshake that has to name the
//! torrent MSE asked for, and what is sent to a peer that is refused (nothing) are tested here
//! with real sockets. The timing of the listener (silent peers, the limit of pending checks) is
//! tested with a paused clock next to the listener's code.

#[allow(dead_code)]
mod common;

use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use common::{DEADLINE, completed};
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, CreateTorrentOptions, ListenerMode,
    ListenerOptions, ManagedTorrent, PeerConnectionOptions, PeerEncryption, Session,
    SessionOptions, create_torrent, spawn_utils::BlockingSpawner,
};
use librqbit_core::{hash_id::Id20, info_hash::TorrentVersion};
use librqbit_protocol_test_support::peer::wire_message;
use mse::{
    Crypto, EncryptionLevel, EncryptionOptions, EncryptionPolicy, KeyPair, MseError,
    handshake::initiate,
};
use peer_binary_protocol::Handshake;
use tempfile::TempDir;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

const PIECE_LENGTH: usize = 32768;
const CONTENT_LENGTH: usize = 3 * PIECE_LENGTH - 29;
/// Only a guard: what these tests wait for happens at once or never.
const PEER_DEADLINE: Duration = Duration::from_secs(10);
/// How long the listener waits for a peer that started MSE and went quiet.
const MSE_TIMEOUT: Duration = Duration::from_millis(100);

const ID_UNCHOKE: u8 = 1;
const ID_INTERESTED: u8 = 2;
const ID_BITFIELD: u8 = 5;
const ID_REQUEST: u8 = 6;
const ID_PIECE: u8 = 7;

fn content(seed: u32) -> Vec<u8> {
    return (0..CONTENT_LENGTH as u32)
        .map(|i| (i.wrapping_mul(7).wrapping_add(seed) % 251) as u8)
        .collect();
}

/// A torrent the session seeds.
struct Served {
    handle: Arc<ManagedTorrent>,
    content: Vec<u8>,
}

impl Served {
    /// Every id a peer may name the torrent with: the v1 hash, the truncated v2 hash, both for a
    /// hybrid.
    fn ids(&self) -> Vec<Id20> {
        return self.handle.info_hashes().protocol_ids();
    }
}

struct Server {
    session: Arc<Session>,
    address: SocketAddr,
    served: Vec<Served>,
    _root: TempDir,
}

fn options(policy: EncryptionPolicy) -> EncryptionOptions {
    return EncryptionOptions {
        policy,
        handshake_timeout: MSE_TIMEOUT,
        ..Default::default()
    };
}

async fn create(root: &Path, name: &str, seed: u32, version: TorrentVersion) -> Result<Vec<u8>> {
    let path = root.join(name);
    std::fs::write(&path, content(seed))?;
    let created = create_torrent(
        &path,
        CreateTorrentOptions {
            name: Some(name),
            piece_length: Some(PIECE_LENGTH as u32),
            version,
            ..Default::default()
        },
        &BlockingSpawner::new(1),
    )
    .await?;
    ensure!(created.version() == version);
    return Ok(created.as_bytes()?.to_vec());
}

impl Server {
    /// A session that listens on loopback TCP with `encryption` and seeds one torrent of each of
    /// `versions`.
    async fn start(encryption: EncryptionOptions, versions: &[TorrentVersion]) -> Result<Self> {
        let root = TempDir::new()?;
        let session = timeout(
            DEADLINE,
            Session::new_with_opts(
                root.path().to_owned(),
                SessionOptions {
                    dht: None,
                    persistence: None,
                    disable_trackers: true,
                    disable_local_service_discovery: true,
                    ipv4_only: true,
                    listen: Some(ListenerOptions {
                        mode: ListenerMode::TcpOnly,
                        listen_addr: ([127, 0, 0, 1], 0).into(),
                        ipv4_only: true,
                        enable_upnp_port_forwarding: false,
                        ..Default::default()
                    }),
                    connect: Some(ConnectionOptions {
                        peer_opts: Some(PeerConnectionOptions {
                            read_write_timeout: Some(Duration::from_secs(45)),
                            encryption: Some(encryption),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ),
        )
        .await
        .context("session initialization timed out")??;
        let address = session.listen_addr().context("no listener")?;
        let mut served = Vec::new();
        for (n, version) in versions.iter().enumerate() {
            let seed = n as u32 + 1;
            let torrent = create(root.path(), &format!("mse{n}.bin"), seed, *version).await?;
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
                .context("no torrent handle")?;
            completed(&handle).await?;
            ensure!(handle.stats().finished, "not a seed");
            served.push(Served {
                handle,
                content: content(seed),
            });
        }
        return Ok(Self {
            session,
            address,
            served,
            _root: root,
        });
    }

    /// (MSE handshakes completed, MSE handshakes failed) that the listener counted.
    fn counters(&self) -> (u64, u64) {
        let counters = self.session.stats_snapshot().counters;
        return (counters.mse_incoming, counters.mse_incoming_failed);
    }

    async fn finish(self) -> Result<()> {
        timeout(Duration::from_secs(5), self.session.stop())
            .await
            .context("session shutdown timed out")?;
        return Ok(());
    }
}

fn plain_handshake(id: Id20, v2: bool) -> Vec<u8> {
    return plain_handshake_as(id, v2, 0x77);
}

/// The handshake of the peer whose id is `peer` repeated: connections that are open at the same
/// time need different ones, or the seed takes them for one peer and drops the others.
fn plain_handshake_as(id: Id20, v2: bool, peer: u8) -> Vec<u8> {
    let mut bytes = [0u8; 68];
    let length = Handshake::new(id, Id20::new([peer; 20]))
        .with_v2(v2)
        .serialize_unchecked_len(&mut bytes);
    assert_eq!(length, 68);
    return bytes.to_vec();
}

/// The test's end of a connection to a seed, after the handshakes: what it writes and reads is
/// protected the way the MSE handshake chose.
struct Conn {
    reader: Box<dyn AsyncRead + Unpin + Send>,
    writer: Box<dyn AsyncWrite + Unpin + Send>,
    buffered: Vec<u8>,
    /// The address the seed knows this connection by.
    local: SocketAddr,
}

impl Conn {
    /// A plain connection, with the handshake sent.
    async fn plain(address: SocketAddr, handshake: &[u8]) -> Result<Self> {
        let stream = TcpStream::connect(address).await?;
        let local = stream.local_addr()?;
        let (reader, mut writer) = stream.into_split();
        writer.write_all(handshake).await?;
        return Ok(Self {
            reader: Box::new(reader),
            writer: Box::new(writer),
            buffered: Vec::new(),
            local,
        });
    }

    /// An MSE connection for the torrent `skey`, with `handshake` as the initial payload.
    async fn mse(
        address: SocketAddr,
        skey: Id20,
        handshake: &[u8],
        level: EncryptionLevel,
    ) -> Result<(Self, Crypto), MseError> {
        let stream = TcpStream::connect(address).await?;
        let local = stream.local_addr()?;
        let (mut reader, mut writer) = stream.into_split();
        let established = initiate(
            &mut reader,
            &mut writer,
            &skey.0,
            handshake,
            &EncryptionOptions {
                level,
                ..Default::default()
            },
        )
        .await?;
        let crypto = established.crypto;
        return Ok((
            Self {
                reader: Box::new(established.read.wrap(reader)),
                writer: Box::new(established.write.wrap(writer)),
                buffered: Vec::new(),
                local,
            },
            crypto,
        ));
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<()> {
        timeout(PEER_DEADLINE, async {
            self.writer.write_all(bytes).await?;
            return self.writer.flush().await;
        })
        .await
        .context("write timed out")??;
        return Ok(());
    }

    async fn read_handshake(&mut self) -> Result<Handshake> {
        let mut bytes = [0u8; 68];
        timeout(PEER_DEADLINE, self.reader.read_exact(&mut bytes))
            .await
            .context("no handshake came")??;
        return Ok(Handshake::deserialize(&bytes)?.0);
    }

    /// One frame without its length prefix; `None` at the end of the connection.
    async fn frame(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            if self.buffered.len() >= 4 {
                let length = u32::from_be_bytes(self.buffered[..4].try_into()?) as usize;
                ensure!(length <= 64 * 1024, "oversized frame");
                if self.buffered.len() >= length + 4 {
                    return Ok(Some(self.buffered.drain(..length + 4).skip(4).collect()));
                }
            }
            let mut chunk = [0u8; 16384];
            let n = self.reader.read(&mut chunk).await?;
            if n == 0 {
                return Ok(None);
            }
            self.buffered.extend_from_slice(&chunk[..n]);
        }
    }

    async fn wait_for(&mut self, id: u8) -> Result<Vec<u8>> {
        return timeout(PEER_DEADLINE, async {
            loop {
                let frame = self
                    .frame()
                    .await?
                    .context("the seed closed the connection")?;
                if frame.first() == Some(&id) {
                    return Ok(frame);
                }
            }
        })
        .await
        .with_context(|| format!("timed out waiting for message {id}"))?;
    }

    /// Get the bytes of a block of the torrent from the seed, and check them.
    async fn fetch_and_check(&mut self, served: &Served, index: u32, begin: u32) -> Result<()> {
        const LENGTH: u32 = 16384;
        self.send(&wire_message(ID_BITFIELD, &[0])).await?;
        self.send(&wire_message(ID_INTERESTED, &[])).await?;
        self.wait_for(ID_UNCHOKE).await?;
        let mut payload = Vec::new();
        payload.extend_from_slice(&index.to_be_bytes());
        payload.extend_from_slice(&begin.to_be_bytes());
        payload.extend_from_slice(&LENGTH.to_be_bytes());
        self.send(&wire_message(ID_REQUEST, &payload)).await?;
        let frame = self.wait_for(ID_PIECE).await?;
        ensure!(u32::from_be_bytes(frame[1..5].try_into()?) == index);
        ensure!(u32::from_be_bytes(frame[5..9].try_into()?) == begin);
        let start = index as usize * PIECE_LENGTH + begin as usize;
        ensure!(
            frame[9..] == served.content[start..start + LENGTH as usize],
            "wrong bytes for piece {index} at {begin}"
        );
        return Ok(());
    }

    /// The seed ends the connection and has sent nothing (not even its handshake) since.
    async fn expect_closed_and_silent(&mut self) -> Result<()> {
        let mut chunk = [0u8; 1024];
        let n = timeout(PEER_DEADLINE, self.reader.read(&mut chunk))
            .await
            .context("the seed did not close the connection")?;
        return match n {
            Ok(0) => Ok(()),
            Ok(n) => bail!("the seed sent {n} bytes before closing"),
            Err(error) if is_a_close(&error) => Ok(()),
            Err(error) => Err(error.into()),
        };
    }
}

/// A reset or a broken pipe is the other way for a peer to see that a connection is closed.
fn is_a_close(error: &std::io::Error) -> bool {
    return matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
    );
}

/// Read a raw connection to its end, whatever the way it ends, and return all it gave.
async fn read_until_closed(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut all = Vec::new();
    timeout(PEER_DEADLINE, async {
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) => return Ok(()),
                Ok(n) => all.extend_from_slice(&chunk[..n]),
                Err(error) if is_a_close(&error) => return Ok(()),
                Err(error) => return Err(error),
            }
        }
    })
    .await
    .context("the connection was not closed")??;
    return Ok(all);
}

fn public_key() -> Vec<u8> {
    return KeyPair::from_private(&[0x42; mse::PRIVATE_KEY_LEN])
        .public()
        .to_vec();
}

/// A piece comes through an MSE connection for each of the torrent's ids, and the seed answers
/// with the id it was asked with.
async fn serves_over_mse(server: &Server, which: usize, level: EncryptionLevel) -> Result<Crypto> {
    let served = &server.served[which];
    let mut crypto = None;
    for id in served.ids() {
        let v2 = served.handle.info_hashes().v2_truncated() == Some(id);
        let (mut conn, selected) =
            Conn::mse(server.address, id, &plain_handshake(id, v2), level).await?;
        let reply = conn.read_handshake().await?;
        ensure!(reply.info_hash == id, "answered with {:?}", reply.info_hash);
        conn.fetch_and_check(served, 1, 0).await?;
        crypto = Some(selected);
    }
    return crypto.context("the torrent has no ids");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rc4_and_plaintext_selects_carry_a_piece() -> Result<()> {
    let server = Server::start(options(EncryptionPolicy::Enabled), &[TorrentVersion::V1]).await?;
    // Offering both, the seed chooses, and it prefers RC4 (its default).
    ensure!(serves_over_mse(&server, 0, EncryptionLevel::Both).await? == Crypto::Rc4);
    ensure!(serves_over_mse(&server, 0, EncryptionLevel::Rc4).await? == Crypto::Rc4);
    // Offering only plain data after the handshake, the stream stays plain.
    ensure!(serves_over_mse(&server, 0, EncryptionLevel::Plaintext).await? == Crypto::Plaintext);
    ensure!(server.counters() == (3, 0), "{:?}", server.counters());
    return server.finish().await;
}

/// The seed's stats say how each of the connections that are open at once is protected. A peer
/// gets its encryption when its handshake is processed, before the seed sends it anything, so
/// after a piece has come through each connection it is there, and the connections are still
/// open: the test holds them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_peer_stats_say_how_each_connection_is_protected() -> Result<()> {
    let server = Server::start(options(EncryptionPolicy::Enabled), &[TorrentVersion::V1]).await?;
    let served = &server.served[0];
    let id = served.ids()[0];
    let address = server.address;
    let mut plain = Conn::plain(address, &plain_handshake_as(id, false, 1)).await?;
    let (mut rc4, rc4_chosen) = Conn::mse(
        address,
        id,
        &plain_handshake_as(id, false, 2),
        EncryptionLevel::Both,
    )
    .await?;
    let (mut clear, clear_chosen) = Conn::mse(
        address,
        id,
        &plain_handshake_as(id, false, 3),
        EncryptionLevel::Plaintext,
    )
    .await?;
    ensure!(rc4_chosen == Crypto::Rc4 && clear_chosen == Crypto::Plaintext);
    for conn in [&mut plain, &mut rc4, &mut clear] {
        conn.read_handshake().await?;
        conn.fetch_and_check(served, 1, 0).await?;
    }

    let snapshot = served
        .handle
        .live()
        .context("the torrent is not live")?
        .per_peer_stats_snapshot(Default::default());
    ensure!(
        snapshot.peers.len() == 3,
        "{} live peers",
        snapshot.peers.len()
    );
    for (conn, expected) in [
        (&plain, PeerEncryption::None),
        (&rc4, PeerEncryption::Rc4),
        (&clear, PeerEncryption::Plaintext),
    ] {
        let peer = snapshot
            .peers
            .get(&conn.local.to_string())
            .with_context(|| format!("no peer {}", conn.local))?;
        ensure!(
            peer.encryption == Some(expected),
            "{}: {:?}, expected {expected:?}",
            conn.local,
            peer.encryption
        );
    }
    return server.finish().await;
}

async fn every_id_is_found(version: TorrentVersion, expected_ids: usize) -> Result<()> {
    let server = Server::start(options(EncryptionPolicy::Enabled), &[version]).await?;
    ensure!(server.served[0].ids().len() == expected_ids);
    ensure!(serves_over_mse(&server, 0, EncryptionLevel::Both).await? == Crypto::Rc4);
    ensure!(server.counters() == (expected_ids as u64, 0));
    return server.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_v1_torrent_is_found_by_its_hash() -> Result<()> {
    return every_id_is_found(TorrentVersion::V1, 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_v2_only_torrent_is_found_by_its_truncated_hash() -> Result<()> {
    return every_id_is_found(TorrentVersion::V2, 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hybrid_torrent_is_found_by_both_of_its_ids() -> Result<()> {
    return every_id_is_found(TorrentVersion::Hybrid, 2).await;
}

/// A handshake with the other id of a hybrid torrent is still about the torrent MSE asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hybrid_handshake_may_use_either_id_under_either_mse_request() -> Result<()> {
    let server = Server::start(
        options(EncryptionPolicy::Enabled),
        &[TorrentVersion::Hybrid],
    )
    .await?;
    let served = &server.served[0];
    let hashes = served.handle.info_hashes();
    let v1 = hashes.v1().context("no v1 hash")?;
    let v2 = hashes.v2_truncated().context("no v2 hash")?;
    for (skey, named, v2_bit) in [(v1, v2, true), (v2, v1, false)] {
        let (mut conn, _) = Conn::mse(
            server.address,
            skey,
            &plain_handshake(named, v2_bit),
            EncryptionLevel::Both,
        )
        .await?;
        let reply = conn.read_handshake().await?;
        ensure!(reply.info_hash == named);
        conn.fetch_and_check(served, 2, 0).await?;
    }
    return server.finish().await;
}

/// The BitTorrent handshake of an MSE connection must be about the torrent that MSE asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handshake_for_another_torrent_is_refused_and_nothing_is_sent() -> Result<()> {
    let server = Server::start(
        options(EncryptionPolicy::Enabled),
        &[TorrentVersion::V1, TorrentVersion::V1],
    )
    .await?;
    let (first, second) = (server.served[0].ids()[0], server.served[1].ids()[0]);
    ensure!(first != second);
    // MSE asks for the first torrent, the handshake names the second.
    let (mut conn, _) = Conn::mse(
        server.address,
        first,
        &plain_handshake(second, false),
        EncryptionLevel::Both,
    )
    .await?;
    conn.expect_closed_and_silent().await?;
    // The MSE handshake itself was fine.
    ensure!(server.counters() == (1, 0), "{:?}", server.counters());
    // The listener goes on: the right handshake is served, for either torrent.
    for (n, id) in [first, second].into_iter().enumerate() {
        let (mut conn, _) = Conn::mse(
            server.address,
            id,
            &plain_handshake(id, false),
            EncryptionLevel::Both,
        )
        .await?;
        conn.read_handshake().await?;
        conn.fetch_and_check(&server.served[n], 0, 0).await?;
    }
    return server.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_torrent_is_refused_and_the_listener_goes_on() -> Result<()> {
    let server = Server::start(options(EncryptionPolicy::Enabled), &[TorrentVersion::V1]).await?;
    let unknown = Id20::new([0x5e; 20]);
    let error = Conn::mse(
        server.address,
        unknown,
        &plain_handshake(unknown, false),
        EncryptionLevel::Both,
    )
    .await
    .err()
    .context("a handshake for an unknown torrent finished")?;
    // The connection was closed on it: not a timeout, not a bad answer.
    ensure!(matches!(error, MseError::Io(_)), "{error:?}");
    ensure!(server.counters() == (0, 1), "{:?}", server.counters());
    // Plain and MSE connections for a torrent that exists are served afterwards.
    let id = server.served[0].ids()[0];
    let mut plain = Conn::plain(server.address, &plain_handshake(id, false)).await?;
    plain.read_handshake().await?;
    plain.fetch_and_check(&server.served[0], 0, 0).await?;
    serves_over_mse(&server, 0, EncryptionLevel::Both).await?;
    return server.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn required_refuses_a_plain_handshake_and_sends_nothing() -> Result<()> {
    let server = Server::start(options(EncryptionPolicy::Required), &[TorrentVersion::V1]).await?;
    let id = server.served[0].ids()[0];
    let mut plain = Conn::plain(server.address, &plain_handshake(id, false)).await?;
    // Not even our handshake is answered with.
    plain.expect_closed_and_silent().await?;
    // MSE is what is accepted.
    serves_over_mse(&server, 0, EncryptionLevel::Both).await?;
    ensure!(server.counters() == (1, 0), "{:?}", server.counters());
    return server.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabled_refuses_mse_and_sends_nothing_but_accepts_plain() -> Result<()> {
    let server = Server::start(options(EncryptionPolicy::Disabled), &[TorrentVersion::V1]).await?;
    let id = server.served[0].ids()[0];
    // What an MSE initiator starts with: its key, and then it waits for the answer.
    let mut raw = TcpStream::connect(server.address).await?;
    raw.write_all(&public_key()).await?;
    let got = read_until_closed(&mut raw).await?;
    ensure!(
        got.is_empty(),
        "{} bytes were sent to a refused MSE peer",
        got.len()
    );
    // A real MSE initiator does not get an answer either.
    let error = Conn::mse(
        server.address,
        id,
        &plain_handshake(id, false),
        EncryptionLevel::Both,
    )
    .await
    .err()
    .context("MSE finished with encryption disabled")?;
    ensure!(matches!(error, MseError::Io(_)), "{error:?}");
    // Refusing is not a failed MSE handshake.
    ensure!(server.counters() == (0, 0), "{:?}", server.counters());
    // Plain connections work.
    let mut plain = Conn::plain(server.address, &plain_handshake(id, false)).await?;
    plain.read_handshake().await?;
    plain.fetch_and_check(&server.served[0], 0, 0).await?;
    return server.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enabled_accepts_plain_and_mse_on_the_same_listener() -> Result<()> {
    let server = Server::start(options(EncryptionPolicy::Enabled), &[TorrentVersion::V1]).await?;
    let id = server.served[0].ids()[0];
    for _ in 0..2 {
        let mut plain = Conn::plain(server.address, &plain_handshake(id, false)).await?;
        plain.read_handshake().await?;
        plain.fetch_and_check(&server.served[0], 1, 0).await?;
        serves_over_mse(&server, 0, EncryptionLevel::Both).await?;
    }
    ensure!(server.counters() == (2, 0), "{:?}", server.counters());
    return server.finish().await;
}

/// A stream that is neither a plain handshake nor an MSE one is closed, and no BitTorrent
/// handshake is sent to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_that_is_neither_plain_nor_mse_is_closed() -> Result<()> {
    let server = Server::start(options(EncryptionPolicy::Enabled), &[TorrentVersion::V1]).await?;
    let id = server.served[0].ids()[0];
    let mut almost_plain = plain_handshake(id, false);
    almost_plain[19] ^= 1;
    let long_garbage: Vec<u8> = (0..2000usize)
        .map(|n| u8::try_from((n * 31 + 7) % 256).expect("below 256"))
        .collect();
    let http = b"GET / HTTP/1.1\r\nHost: example\r\n\r\n".to_vec();
    for (name, bytes, ends) in [
        ("http", http, true),
        ("almost a handshake", almost_plain, true),
        ("long garbage", long_garbage, false),
    ] {
        let mut raw = TcpStream::connect(server.address).await?;
        raw.write_all(&bytes).await?;
        if ends {
            raw.shutdown().await?;
        }
        let got = read_until_closed(&mut raw).await?;
        ensure!(
            !got.windows(19).any(|w| w == b"BitTorrent protocol"),
            "{name}: a handshake was sent"
        );
    }
    // The listener goes on.
    serves_over_mse(&server, 0, EncryptionLevel::Both).await?;
    return server.finish().await;
}

/// A peer that sends its key and then nothing is dropped when the MSE timeout passes: the
/// connection is closed although the read timeout of the session is 45 seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_sends_its_key_and_is_then_silent_is_dropped() -> Result<()> {
    let server = Server::start(options(EncryptionPolicy::Enabled), &[TorrentVersion::V1]).await?;
    let mut raw = TcpStream::connect(server.address).await?;
    raw.write_all(&public_key()).await?;
    let got = read_until_closed(&mut raw).await?;
    // Its key was answered, with padding, and nothing else.
    ensure!((96..=96 + 512).contains(&got.len()), "{} bytes", got.len());
    ensure!(server.counters() == (0, 1), "{:?}", server.counters());
    serves_over_mse(&server, 0, EncryptionLevel::Both).await?;
    return server.finish().await;
}
