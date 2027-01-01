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
use peer_binary_protocol::Handshake;
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::DropGuard;

use super::{Session, SessionOptions};
use crate::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, PeerConnectionOptions,
    listen::Accept,
    stream_connect::ConnectionKind,
    tests::test_util::{wait_until, wait_until_i_am_the_last_task},
    vectored_traits::AsyncReadVectored,
};

const DEADLINE: Duration = Duration::from_secs(5);

struct ObservedListener {
    listener: TcpListener,
    accepted: Arc<AtomicUsize>,
}

impl Accept for ObservedListener {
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
        let (stream, address) = self.listener.accept().await?;
        self.accepted.fetch_add(1, Ordering::Relaxed);
        return Ok((address, stream.into_split()));
    }
}

struct ListenerHarness {
    session: Arc<Session>,
    address: SocketAddr,
    accepted: Arc<AtomicUsize>,
    listener: JoinHandle<Result<()>>,
    directory: TempDir,
    cleanup: DropGuard,
}

impl ListenerHarness {
    async fn new(limit: usize, read_timeout: Duration) -> Result<Self> {
        return Self::with_encryption(limit, read_timeout, None).await;
    }

    async fn with_encryption(
        limit: usize,
        read_timeout: Duration,
        encryption: Option<mse::EncryptionOptions>,
    ) -> Result<Self> {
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
                        read_write_timeout: Some(read_timeout),
                        encryption,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await?;
        let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = socket.local_addr()?;
        let accepted = Arc::new(AtomicUsize::new(0));
        let observed = ObservedListener {
            listener: socket,
            accepted: accepted.clone(),
        };
        let cancellation = session.cancellation_token().clone();
        let cleanup = cancellation.clone().drop_guard();
        let listener_session = session.clone();
        let listener = tokio::spawn(async move {
            return tokio::select! {
                _ = cancellation.cancelled() => Ok(()),
                result = listener_session.task_listener(observed, limit) => result,
            };
        });
        let harness = Self {
            session,
            address,
            accepted,
            listener,
            directory,
            cleanup,
        };
        harness.wait_for_checks(0).await?;
        return Ok(harness);
    }

    async fn connect(&self) -> Result<TcpStream> {
        return timeout(DEADLINE, TcpStream::connect(self.address))
            .await
            .context("TCP connect timed out")?
            .context("TCP connect failed");
    }

    async fn wait_for_accepts(&self, expected: usize) -> Result<()> {
        return wait_until(
            || {
                ensure!(!self.listener.is_finished(), "listener exited prematurely");
                let actual = self.accepted.load(Ordering::Relaxed);
                ensure!(actual == expected, "accepted {actual}, expected {expected}");
                Ok(())
            },
            DEADLINE,
        )
        .await;
    }

    async fn wait_for_checks(&self, expected: usize) -> Result<()> {
        return wait_until(
            || {
                ensure!(!self.listener.is_finished(), "listener exited prematurely");
                let actual = Arc::strong_count(&self.session);
                ensure!(
                    actual == expected + 1,
                    "session has {actual} references, expected {}",
                    expected + 1
                );
                Ok(())
            },
            DEADLINE,
        )
        .await;
    }

    async fn pending_peers(&self, count: usize) -> Result<Vec<TcpStream>> {
        let mut peers = Vec::new();
        for _ in 0..count {
            peers.push(self.connect().await?);
        }
        self.wait_for_accepts(count).await?;
        self.wait_for_checks(count).await?;
        return Ok(peers);
    }

    async fn finish(self, peers: Vec<TcpStream>) -> Result<()> {
        let Self {
            session,
            listener,
            directory,
            cleanup,
            ..
        } = self;
        let weak = Arc::downgrade(&session);
        drop(session);
        drop(peers);
        wait_until(
            || {
                ensure!(
                    weak.strong_count() == 0,
                    "{} handshake checks still retain the session",
                    weak.strong_count()
                );
                Ok(())
            },
            DEADLINE,
        )
        .await?;
        timeout(DEADLINE, listener)
            .await
            .context("listener cancellation timed out")?
            .context("listener panicked")??;
        wait_until_i_am_the_last_task().await?;
        drop(cleanup);
        drop(directory);
        return Ok(());
    }
}

#[tokio::test]
async fn failed_handshake_does_not_stall_other_eof_checks_or_session_drop() -> Result<()> {
    let harness = ListenerHarness::new(256, Duration::from_secs(30)).await?;
    let mut peers = harness.pending_peers(3).await?;
    drop(peers.remove(0));
    harness.wait_for_checks(2).await?;
    return harness.finish(peers).await;
}

#[tokio::test]
async fn malformed_handshake_does_not_stall_other_eof_checks() -> Result<()> {
    // Encryption is disabled here: with it enabled, 68 zero bytes are the start of an MSE
    // handshake (a key is 96 bytes) and the peer is waited for until the MSE timeout. What is
    // tested is that a plain handshake that is wrong is refused at once.
    let harness = ListenerHarness::with_encryption(
        256,
        Duration::from_secs(30),
        Some(mse::EncryptionOptions {
            policy: mse::EncryptionPolicy::Disabled,
            ..Default::default()
        }),
    )
    .await?;
    let mut peers = harness.pending_peers(3).await?;
    timeout(DEADLINE, peers[0].write_all(&[0; 68]))
        .await
        .context("malformed handshake write timed out")??;
    harness.wait_for_checks(2).await?;
    return harness.finish(peers).await;
}

#[tokio::test]
async fn failed_handshake_does_not_stall_other_handshake_timeouts() -> Result<()> {
    let harness = ListenerHarness::new(256, Duration::from_secs(2)).await?;
    let mut peers = harness.pending_peers(3).await?;
    drop(peers.remove(0));
    harness.wait_for_checks(2).await?;
    harness.wait_for_checks(0).await?;
    return harness.finish(peers).await;
}

async fn failed_check_restores_capacity(limit: usize) -> Result<()> {
    let harness = ListenerHarness::new(limit, Duration::from_secs(30)).await?;
    let mut peers = harness.pending_peers(limit).await?;
    let queued = harness.connect().await?;
    ensure!(harness.accepted.load(Ordering::Relaxed) == limit);
    drop(peers.remove(0));
    harness.wait_for_accepts(limit + 1).await?;
    harness.wait_for_checks(limit).await?;
    peers.push(queued);
    return harness.finish(peers).await;
}

#[tokio::test]
async fn failed_handshake_restores_single_slot_listener_capacity() -> Result<()> {
    return failed_check_restores_capacity(1).await;
}

#[tokio::test]
async fn failed_handshake_restores_full_listener_capacity() -> Result<()> {
    return failed_check_restores_capacity(2).await;
}

#[tokio::test]
async fn valid_pending_handshake_is_handed_over_after_another_check_fails() -> Result<()> {
    let harness = ListenerHarness::new(256, Duration::from_secs(30)).await?;
    let fixture = TorrentFixture::single_file("listener-seed.bin", 71, 16384, 16384)?;
    fixture.write_seed(harness.directory.path())?;
    let torrent = harness
        .session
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
    wait_until(
        || {
            ensure!(torrent.live().is_some(), "seed not live");
            Ok(())
        },
        DEADLINE,
    )
    .await?;
    let mut peers = harness.pending_peers(3).await?;
    drop(peers.remove(0));
    harness.wait_for_checks(2).await?;
    timeout(
        DEADLINE,
        peers[0].write_all(&handshake(fixture.info_hash, [81; 20], [0; 8])),
    )
    .await
    .context("valid handshake write timed out")??;
    let mut response = [0; 68];
    timeout(DEADLINE, peers[0].read_exact(&mut response))
        .await
        .context("valid handshake was not handed over")??;
    let (response, _) = Handshake::deserialize(&response)?;
    ensure!(response.info_hash.0 == fixture.info_hash);
    ensure!(response.peer_id.0 != [81; 20]);
    ensure!(harness.accepted.load(Ordering::Relaxed) == 3);
    drop(torrent);
    return harness.finish(peers).await;
}

#[tokio::test]
async fn explicit_stop_cancels_pending_handshake_checks() -> Result<()> {
    let harness = ListenerHarness::new(2, Duration::from_secs(30)).await?;
    let peers = harness.pending_peers(2).await?;
    timeout(DEADLINE, harness.session.stop())
        .await
        .context("session stop timed out")?;
    wait_until(
        || {
            ensure!(harness.listener.is_finished(), "listener not cancelled");
            ensure!(
                Arc::strong_count(&harness.session) == 1,
                "pending checks retained the stopped session"
            );
            Ok(())
        },
        DEADLINE,
    )
    .await?;
    return harness.finish(peers).await;
}
