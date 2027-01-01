//! What the listener does with the start of a connection: plain or MSE, the policy, the torrent
//! the peer asked for, and how long a peer that says nothing may take.
//!
//! The connections are in-memory pipes and the clock is paused once the sessions have their
//! torrents: a timeout is the virtual clock reaching it, nothing here sleeps.

#![allow(clippy::needless_return)]

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use librqbit_protocol_test_support::{fixtures::TorrentFixture, peer::handshake};
use mse::{
    EncryptionLevel, EncryptionOptions, EncryptionPolicy, KeyPair, MseError, handshake::initiate,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf, split},
    sync::{Mutex, mpsc},
    time::Instant,
};

use super::{CheckedIncomingConnection, IncomingError};
use crate::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, PeerConnectionOptions,
    listen::Accept,
    peer_encryption::PeerEncryption,
    session::{Session, SessionOptions, TorrentId},
    stream_connect::ConnectionKind,
    torrent_state::TorrentStateLive,
    type_aliases::{BoxAsyncReadVectored, BoxAsyncWrite},
    vectored_traits::{AsyncReadVectored, AsyncReadVectoredIntoCompat},
};

/// Long enough that no test reaches it unless it is what the test is about.
const RW_TIMEOUT: Duration = Duration::from_secs(60);
const MSE_TIMEOUT: Duration = Duration::from_millis(50);
const PIPE: usize = 1 << 16;

fn mse_options(policy: EncryptionPolicy) -> EncryptionOptions {
    EncryptionOptions {
        policy,
        handshake_timeout: MSE_TIMEOUT,
        ..Default::default()
    }
}

struct Env {
    session: Arc<Session>,
    fixtures: Vec<TorrentFixture>,
    ids: Vec<TorrentId>,
    _directory: TempDir,
}

/// A session (no listener) that has `torrents` seeded, with `options` for incoming encryption.
/// Sessions are made with the real clock; a test calls `tokio::time::pause()` when they all are.
async fn setup(options: EncryptionOptions, torrents: usize) -> Result<Env> {
    let directory = tempfile::tempdir()?;
    let session = Session::new_with_opts(
        directory.path().to_owned(),
        SessionOptions {
            dht: None,
            listen: None,
            disable_trackers: true,
            disable_local_service_discovery: true,
            connect: Some(ConnectionOptions {
                peer_opts: Some(PeerConnectionOptions {
                    read_write_timeout: Some(RW_TIMEOUT),
                    encryption: Some(options),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .await?;
    let mut fixtures = Vec::new();
    let mut ids = Vec::new();
    for n in 0..torrents {
        let fixture = TorrentFixture::single_file(
            &format!("listener-mse-{n}.bin"),
            100 + n as u64,
            16384,
            16384,
        )?;
        fixture.write_seed(directory.path())?;
        let handle = session
            .add_torrent(
                AddTorrent::TorrentFileBytes(fixture.metainfo.clone().into()),
                Some(AddTorrentOptions {
                    overwrite: true,
                    disable_trackers: true,
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .context("missing torrent handle")?;
        handle.wait_until_initialized().await?;
        ids.push(handle.id());
        fixtures.push(fixture);
    }
    Ok(Env {
        session,
        fixtures,
        ids,
        _directory: directory,
    })
}

/// The test's end of a connection.
struct Peer {
    read: ReadHalf<DuplexStream>,
    write: WriteHalf<DuplexStream>,
}

/// A connection: the session's halves, boxed, and the peer's.
fn connection() -> (BoxAsyncReadVectored, BoxAsyncWrite, Peer) {
    let (ours, theirs) = tokio::io::duplex(PIPE);
    let (our_read, our_write) = split(ours);
    let (read, write) = split(theirs);
    (
        Box::new(our_read.into_vectored_compat()),
        Box::new(our_write),
        Peer { read, write },
    )
}

type Checked = Result<(Arc<TorrentStateLive>, CheckedIncomingConnection), IncomingError>;

async fn check(env: &Env, reader: BoxAsyncReadVectored, writer: BoxAsyncWrite) -> Checked {
    env.session
        .clone()
        .check_incoming_connection(
            SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 5000)),
            ConnectionKind::Tcp,
            reader,
            writer,
        )
        .await
}

fn plain_handshake(info_hash: [u8; 20]) -> Vec<u8> {
    handshake(info_hash, [7; 20], [0; 8])
}

/// What an MSE initiator starts with.
fn public_key() -> Vec<u8> {
    KeyPair::from_private(&[0x42; mse::PRIVATE_KEY_LEN])
        .public()
        .to_vec()
}

/// (MSE handshakes completed, MSE handshakes failed).
fn counters(env: &Env) -> (u64, u64) {
    let counters = env.session.stats_snapshot().counters;
    (counters.mse_incoming, counters.mse_incoming_failed)
}

/// Everything the peer still gets until the session has closed its side of the pipe (when the
/// session's halves are dropped).
async fn rest_of(peer: &mut Peer) -> Vec<u8> {
    let mut rest = Vec::new();
    peer.read.read_to_end(&mut rest).await.unwrap_or_default();
    rest
}

/// The peer's side of a plain connection: the handshake, in pieces of `step` bytes.
async fn send_plain(peer: &mut Peer, bytes: &[u8], step: usize) -> Result<()> {
    for piece in bytes.chunks(step) {
        peer.write.write_all(piece).await?;
        // Let the listener read what there is before the next bytes come.
        tokio::task::yield_now().await;
    }
    Ok(())
}

#[tokio::test]
async fn a_plain_connection_gets_back_its_first_bytes() -> Result<()> {
    let env = setup(EncryptionOptions::default(), 1).await?;
    tokio::time::pause();
    for step in [1, 7, 19, 20, 21, 68] {
        let (reader, writer, mut peer) = connection();
        let bytes = plain_handshake(env.fixtures[0].info_hash);
        let sending = send_plain(&mut peer, &bytes, step);
        let (sent, checked) = tokio::join!(sending, check(&env, reader, writer));
        sent?;
        let (_, checked) = checked.map_err(|e| anyhow::anyhow!("step {step}: {e}"))?;
        assert_eq!(checked.encryption, PeerEncryption::None, "step {step}");
        assert_eq!(checked.handshake.info_hash.0, env.fixtures[0].info_hash);
        assert_eq!(counters(&env), (0, 0), "a plain connection is not MSE");
    }
    Ok(())
}

/// The peer's side of an MSE connection for the torrent `skey`, with the plain handshake of
/// `handshake_of` as its initial payload.
async fn mse_peer(
    peer: &mut Peer,
    skey: [u8; 20],
    handshake_of: [u8; 20],
    level: EncryptionLevel,
) -> Result<mse::handshake::Established, MseError> {
    let options = EncryptionOptions {
        level,
        ..Default::default()
    };
    initiate(
        &mut peer.read,
        &mut peer.write,
        &skey,
        &plain_handshake(handshake_of),
        &options,
    )
    .await
}

#[tokio::test]
async fn an_mse_connection_is_accepted_and_carries_bytes_both_ways() -> Result<()> {
    let env = setup(EncryptionOptions::default(), 1).await?;
    tokio::time::pause();
    let hash = env.fixtures[0].info_hash;
    for (n, (level, expected)) in [
        (EncryptionLevel::Both, PeerEncryption::Rc4),
        (EncryptionLevel::Rc4, PeerEncryption::Rc4),
        (EncryptionLevel::Plaintext, PeerEncryption::Plaintext),
    ]
    .into_iter()
    .enumerate()
    {
        let (reader, writer, mut peer) = connection();
        let (established, checked) = tokio::join!(
            mse_peer(&mut peer, hash, hash, level),
            check(&env, reader, writer)
        );
        let established = established?;
        let (_, mut checked) = checked?;
        assert_eq!(checked.encryption, expected, "{level:?}");
        assert_eq!(checked.handshake.info_hash.0, hash);
        assert_eq!(counters(&env), (n as u64 + 1, 0));

        // After the handshake, in both directions, through the wrappers.
        let mut to_peer = established.write.wrap(peer.write);
        let mut from_peer = established.read.wrap(peer.read);
        to_peer.write_all(b"from the peer").await?;
        let mut got = [0u8; 13];
        checked.reader.read_exact(&mut got).await?;
        assert_eq!(&got, b"from the peer", "{level:?}");
        checked.writer.write_all(b"from us").await?;
        let mut got = [0u8; 7];
        from_peer.read_exact(&mut got).await?;
        assert_eq!(&got, b"from us", "{level:?}");
    }
    Ok(())
}

/// What a peer starts a connection with, for the policy table.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Plain,
    Mse,
}

async fn start(env: &Env, kind: Kind) -> (Peer, Checked) {
    let hash = env.fixtures[0].info_hash;
    let (reader, writer, mut peer) = connection();
    let checked = match kind {
        Kind::Plain => {
            peer.write
                .write_all(&plain_handshake(hash))
                .await
                .expect("the pipe is open");
            check(env, reader, writer).await
        }
        Kind::Mse => {
            let (established, checked) = tokio::join!(
                mse_peer(&mut peer, hash, hash, EncryptionLevel::Both),
                check(env, reader, writer)
            );
            if checked.is_ok() {
                established.expect("the handshake that the listener finished");
            }
            checked
        }
    };
    (peer, checked)
}

#[tokio::test]
async fn the_policy_decides_which_starts_are_accepted() -> Result<()> {
    use EncryptionPolicy::{Disabled, Enabled, Required};
    let mut envs = Vec::new();
    for policy in [Disabled, Enabled, Required] {
        envs.push((policy, setup(mse_options(policy), 1).await?));
    }
    tokio::time::pause();
    for (policy, env) in &envs {
        for kind in [Kind::Plain, Kind::Mse] {
            let accepted = !matches!(
                (policy, kind),
                (Disabled, Kind::Mse) | (Required, Kind::Plain)
            );
            let (mut peer, checked) = start(env, kind).await;
            match checked {
                Ok((_, checked)) => {
                    assert!(accepted, "{policy:?} {kind:?} was accepted");
                    assert_eq!(
                        checked.encryption != PeerEncryption::None,
                        kind == Kind::Mse,
                        "{policy:?} {kind:?}"
                    );
                }
                Err(error) => {
                    assert!(!accepted, "{policy:?} {kind:?} was refused: {error}");
                    match (kind, &error) {
                        (Kind::Mse, IncomingError::MseNotAllowed)
                        | (Kind::Plain, IncomingError::PlainNotAllowed) => {}
                        _ => panic!("{policy:?} {kind:?}: {error}"),
                    }
                    // Not even our own handshake, or the start of an MSE one, is sent.
                    assert_eq!(
                        rest_of(&mut peer).await,
                        Vec::<u8>::new(),
                        "{policy:?} {kind:?}: the refused connection got bytes"
                    );
                    // A refusal is not a failed MSE handshake.
                    assert_eq!(counters(env).1, 0);
                }
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_peer_that_sends_the_key_and_goes_silent_is_dropped_by_the_mse_timeout() -> Result<()> {
    let env = setup(mse_options(EncryptionPolicy::Enabled), 1).await?;
    tokio::time::pause();
    let (reader, writer, mut peer) = connection();
    peer.write.write_all(&public_key()).await?;
    let started = Instant::now();
    let checked = check(&env, reader, writer).await;
    let elapsed = started.elapsed();
    match checked.err() {
        Some(IncomingError::Mse(MseError::Timeout(after))) => assert_eq!(after, MSE_TIMEOUT),
        other => panic!("expected the MSE timeout, got {other:?}"),
    }
    assert!(elapsed >= MSE_TIMEOUT, "{elapsed:?}");
    assert!(
        elapsed < RW_TIMEOUT,
        "the MSE timeout applies, not the read timeout: {elapsed:?}"
    );
    assert_eq!(counters(&env), (0, 1));
    // Its key was answered (key and padding), and that is all it got.
    let rest = rest_of(&mut peer).await;
    assert!((96..=96 + 512).contains(&rest.len()), "{}", rest.len());
    Ok(())
}

#[tokio::test]
async fn a_peer_that_says_nothing_of_what_it_is_is_dropped_by_the_read_timeout() -> Result<()> {
    let env = setup(mse_options(EncryptionPolicy::Enabled), 1).await?;
    tokio::time::pause();
    let part_of_a_handshake = plain_handshake([0; 20])[..10].to_vec();
    for start in [vec![], vec![0x13], part_of_a_handshake] {
        let (reader, writer, mut peer) = connection();
        peer.write.write_all(&start).await?;
        let started = Instant::now();
        let checked = check(&env, reader, writer).await;
        assert!(
            matches!(checked.as_ref().err(), Some(IncomingError::StartTimeout)),
            "{} bytes: {:?}",
            start.len(),
            checked.err()
        );
        assert!(started.elapsed() >= RW_TIMEOUT);
        assert_eq!(rest_of(&mut peer).await, Vec::<u8>::new());
        assert_eq!(counters(&env), (0, 0));
    }
    Ok(())
}

#[tokio::test]
async fn a_peer_that_goes_away_before_saying_what_it_is_is_dropped() -> Result<()> {
    let env = setup(mse_options(EncryptionPolicy::Enabled), 1).await?;
    tokio::time::pause();
    let (reader, writer, peer) = connection();
    drop(peer);
    let checked = check(&env, reader, writer).await;
    assert!(
        matches!(
            checked.as_ref().err(),
            Some(IncomingError::DisconnectedAtStart)
        ),
        "{:?}",
        checked.err()
    );
    Ok(())
}

#[tokio::test]
async fn a_stream_that_is_neither_plain_nor_mse_is_closed() -> Result<()> {
    let env = setup(mse_options(EncryptionPolicy::Enabled), 1).await?;
    tokio::time::pause();
    // Long and short, ending or going on, looking like a handshake at the start or not.
    let http = b"GET / HTTP/1.1\r\nHost: example\r\n\r\n".to_vec();
    let almost_plain = {
        let mut bytes = plain_handshake([0; 20]);
        bytes[19] ^= 1;
        bytes
    };
    let long_garbage: Vec<u8> = (0..1500usize)
        .map(|n| u8::try_from((n * 31 + 7) % 256).expect("below 256"))
        .collect();
    for (n, (name, bytes, ends)) in [
        ("http then eof", http, true),
        ("almost a handshake then eof", almost_plain, true),
        ("long garbage", long_garbage, false),
    ]
    .into_iter()
    .enumerate()
    {
        let (reader, writer, mut peer) = connection();
        peer.write.write_all(&bytes).await?;
        if ends {
            peer.write.shutdown().await?;
        }
        let checked = check(&env, reader, writer).await;
        assert!(
            matches!(checked.as_ref().err(), Some(IncomingError::Mse(_))),
            "{name}: {:?}",
            checked.err()
        );
        assert_eq!(counters(&env), (0, n as u64 + 1), "{name}");
        // No BitTorrent handshake is sent to it.
        let rest = rest_of(&mut peer).await;
        assert!(
            !rest.windows(19).any(|w| w == b"BitTorrent protocol"),
            "{name}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn an_mse_request_for_a_torrent_we_do_not_have_is_refused() -> Result<()> {
    let env = setup(EncryptionOptions::default(), 1).await?;
    tokio::time::pause();
    let (reader, writer, mut peer) = connection();
    let unknown = [0x99; 20];
    let (established, checked) = tokio::join!(
        mse_peer(&mut peer, unknown, unknown, EncryptionLevel::Both),
        check(&env, reader, writer)
    );
    assert!(
        matches!(
            checked.as_ref().err(),
            Some(IncomingError::Mse(MseError::UnknownTorrent))
        ),
        "{:?}",
        checked.err()
    );
    assert!(established.is_err(), "the peer finished a handshake");
    assert_eq!(counters(&env), (0, 1));
    Ok(())
}

#[tokio::test]
async fn the_handshake_must_name_the_torrent_the_mse_handshake_asked_for() -> Result<()> {
    let env = setup(EncryptionOptions::default(), 2).await?;
    tokio::time::pause();
    let (a, b) = (env.fixtures[0].info_hash, env.fixtures[1].info_hash);
    for (asked, named, asked_id, accepted) in [
        (a, a, env.ids[0], true),
        (b, b, env.ids[1], true),
        (a, b, env.ids[0], false),
        (b, a, env.ids[1], false),
    ] {
        let (reader, writer, mut peer) = connection();
        let (established, checked) = tokio::join!(
            mse_peer(&mut peer, asked, named, EncryptionLevel::Both),
            check(&env, reader, writer)
        );
        // The MSE handshake itself is fine; what is refused is the BitTorrent handshake.
        let established = established?;
        match (accepted, checked) {
            (true, Ok(_)) => {}
            (false, Err(IncomingError::HandshakeIsNotTheMseTorrent { handshake, torrent })) => {
                assert_eq!(handshake.0, named);
                assert_eq!(torrent, asked_id);
                // Nothing is sent after the MSE handshake: not our handshake, not anything.
                let mut from_us = established.read.wrap(peer.read);
                let mut rest = Vec::new();
                from_us.read_to_end(&mut rest).await?;
                assert_eq!(rest, Vec::<u8>::new());
            }
            (_, other) => panic!(
                "asked for {asked_id}, named {named:?}: accepted={accepted}, got {:?}",
                other.err()
            ),
        }
    }
    Ok(())
}

/// A listener whose connections are handed in by the test.
struct PipeListener {
    connections: Mutex<mpsc::UnboundedReceiver<DuplexStream>>,
    accepted: Arc<AtomicUsize>,
}

impl Accept for PipeListener {
    const KIND: ConnectionKind = ConnectionKind::Tcp;

    async fn accept(
        &self,
    ) -> Result<(
        SocketAddr,
        (
            impl AsyncReadVectored + Send + 'static,
            impl AsyncWrite + Unpin + Send + 'static,
        ),
    )> {
        let stream = self
            .connections
            .lock()
            .await
            .recv()
            .await
            .context("no more connections")?;
        self.accepted.fetch_add(1, Ordering::Relaxed);
        let (read, write) = split(stream);
        Ok((
            SocketAddr::from((Ipv4Addr::new(127, 0, 0, 3), 6000)),
            (read.into_vectored_compat(), write),
        ))
    }
}

/// Silent MSE connections hold the listener's slots for as long as the MSE handshake may take
/// and not longer, and never more of them are being checked than the limit says.
#[tokio::test]
async fn silent_mse_connections_never_take_more_slots_than_the_limit() -> Result<()> {
    const LIMIT: usize = 3;
    const WAVES: usize = 3;
    let env = setup(mse_options(EncryptionPolicy::Enabled), 1).await?;
    tokio::time::pause();
    let (sender, receiver) = mpsc::unbounded_channel();
    let accepted = Arc::new(AtomicUsize::new(0));
    let listener = PipeListener {
        connections: Mutex::new(receiver),
        accepted: accepted.clone(),
    };
    let session = env.session.clone();
    let task = tokio::spawn(async move { session.task_listener(listener, LIMIT).await });

    // Every connection sends its key and is silent afterwards. The peer ends are kept open.
    let mut peers = Vec::new();
    for _ in 0..LIMIT * WAVES {
        let (ours, theirs) = tokio::io::duplex(PIPE);
        let (read, mut write) = split(theirs);
        write.write_all(&public_key()).await?;
        peers.push((read, write));
        sender.send(ours).ok();
    }

    // The middle of the first wave, and then the middle of each one after it: a wave's
    // timeouts are one MSE timeout after it came in.
    tokio::time::sleep(MSE_TIMEOUT / 2).await;
    for wave in 1..=WAVES {
        assert_eq!(
            accepted.load(Ordering::Relaxed),
            LIMIT * wave,
            "wave {wave}: exactly the limit is in"
        );
        assert_eq!(
            counters(&env),
            (0, (LIMIT * (wave - 1)) as u64),
            "wave {wave}"
        );
        tokio::time::sleep(MSE_TIMEOUT).await;
    }
    assert_eq!(counters(&env), (0, (LIMIT * WAVES) as u64));
    ensure!(!task.is_finished(), "the listener stopped");
    task.abort();
    Ok(())
}
