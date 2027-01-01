#![allow(clippy::needless_return)]

//! What a stopped session leaves in its persistence store.
//!
//! `Session::stop` pauses every running torrent so that they wind down, and the stores record
//! whether a torrent is paused. The record means what the USER asked for: a torrent that was
//! running when the session stopped must be running again after the restart, and one that the
//! user had paused must stay paused.
//!
//! Nothing waits for time to pass. A write of the store that the test wants "in flight" is held
//! on a gate until the test lets it go.

use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use futures::stream::BoxStream;
use librqbit_protocol_test_support::fixtures::TorrentFixture;
use parking_lot::Mutex;
use tempfile::TempDir;
use tokio::{sync::oneshot, time::timeout};

use crate::{
    AddTorrent, AddTorrentOptions, ManagedTorrent, Session, SessionOptions,
    SessionPersistenceConfig, TorrentStatsState,
    bitv::BitV,
    bitv_factory::BitVFactory,
    session::{TorrentId, TorrentIdOrHash},
    session_persistence::{SerializedTorrent, SessionPersistenceStore},
    torrent_state::{ManagedTorrentHandle, ManagedTorrentState},
    type_aliases::BF,
};

const DEADLINE: Duration = Duration::from_secs(30);
const PIECE: usize = 16384;

/// The two ends of one held write: the store tells that a write has arrived, and the write goes
/// on when it is released.
#[derive(Debug)]
struct Held {
    entered: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

/// What the test keeps of a held write.
struct Hold {
    entered: oneshot::Receiver<()>,
    release: oneshot::Sender<()>,
}

impl Hold {
    /// Waits until a write of the store has arrived at the gate.
    async fn arrived(&mut self) -> Result<()> {
        timeout(DEADLINE, &mut self.entered)
            .await
            .context("no write arrived at the gate")??;
        return Ok(());
    }

    fn release(self) {
        let _ = self.release.send(());
    }
}

/// A persistence store that passes everything on to the real one, and holds the next write
/// (store, update of the metadata, or of the web seeds) on a gate when armed.
#[derive(Debug)]
struct GatedStore {
    inner: Arc<dyn SessionPersistenceStore>,
    gate: Arc<Mutex<Option<Held>>>,
}

#[derive(Clone)]
struct GateControl(Arc<Mutex<Option<Held>>>);

impl GateControl {
    /// The next write is held until the returned `Hold` is released.
    fn arm(&self) -> Hold {
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        *self.0.lock() = Some(Held {
            entered: entered_tx,
            release: release_rx,
        });
        return Hold {
            entered: entered_rx,
            release: release_tx,
        };
    }
}

impl GatedStore {
    async fn pass_gate(&self) {
        let held = self.gate.lock().take();
        if let Some(held) = held {
            let _ = held.entered.send(());
            let _ = held.release.await;
        }
    }
}

#[async_trait]
impl BitVFactory for GatedStore {
    async fn load(&self, id: TorrentIdOrHash) -> Result<Option<Box<dyn BitV>>> {
        return self.inner.load(id).await;
    }

    async fn clear(&self, id: TorrentIdOrHash) -> Result<()> {
        return self.inner.clear(id).await;
    }

    async fn store_initial_check(&self, id: TorrentIdOrHash, b: BF) -> Result<Box<dyn BitV>> {
        return self.inner.store_initial_check(id, b).await;
    }
}

#[async_trait]
impl SessionPersistenceStore for GatedStore {
    async fn next_id(&self) -> Result<TorrentId> {
        return self.inner.next_id().await;
    }

    async fn store(&self, id: TorrentId, torrent: &ManagedTorrentHandle) -> Result<()> {
        self.pass_gate().await;
        return self.inner.store(id, torrent).await;
    }

    async fn delete(&self, id: TorrentId) -> Result<()> {
        return self.inner.delete(id).await;
    }

    async fn get(&self, id: TorrentId) -> Result<SerializedTorrent> {
        return self.inner.get(id).await;
    }

    async fn update_metadata(&self, id: TorrentId, torrent: &ManagedTorrentHandle) -> Result<()> {
        self.pass_gate().await;
        return self.inner.update_metadata(id, torrent).await;
    }

    async fn update_web_seeds(&self, id: TorrentId, torrent: &ManagedTorrentHandle) -> Result<()> {
        self.pass_gate().await;
        return self.inner.update_web_seeds(id, torrent).await;
    }

    async fn stream_all(&self) -> Result<BoxStream<'_, Result<(TorrentId, SerializedTorrent)>>> {
        return self.inner.stream_all().await;
    }
}

fn options(persistence: SessionPersistenceConfig, init_limit: Option<usize>) -> SessionOptions {
    return SessionOptions {
        dht: None,
        persistence: Some(persistence),
        listen: None,
        disable_trackers: true,
        disable_local_service_discovery: true,
        concurrent_init_limit: init_limit,
        ..Default::default()
    };
}

/// Where the torrent's data and the session's store are, and the torrent. The data is on disk,
/// so the torrent is complete as soon as it has been checked.
struct World {
    downloads: TempDir,
    store: Store,
    fixture: TorrentFixture,
}

/// The kind of store a test runs on.
#[derive(Clone)]
pub(crate) enum Store {
    Json(Arc<TempDir>),
    #[cfg(feature = "postgres")]
    Postgres(String),
}

impl Store {
    fn json() -> Result<Self> {
        return Ok(Store::Json(Arc::new(TempDir::new()?)));
    }

    fn config(&self) -> SessionPersistenceConfig {
        return match self {
            Store::Json(dir) => SessionPersistenceConfig::Json {
                folder: Some(dir.path().to_owned()),
            },
            #[cfg(feature = "postgres")]
            Store::Postgres(url) => SessionPersistenceConfig::Postgres {
                connection_string: url.clone(),
            },
        };
    }
}

impl World {
    fn new(store: Store) -> Result<Self> {
        let downloads = TempDir::new()?;
        let fixture = TorrentFixture::single_file("shutdown.bin", 11, 4 * PIECE, PIECE)?;
        fixture.write_seed(downloads.path())?;
        return Ok(Self {
            downloads,
            store,
            fixture,
        });
    }

    /// A session whose store can be held.
    async fn gated_session(
        &self,
        init_limit: Option<usize>,
    ) -> Result<(Arc<Session>, GateControl)> {
        let gate = Arc::new(Mutex::new(None));
        let control = GateControl(gate.clone());
        let session = Session::new_with_wrapped_persistence(
            self.downloads.path().to_owned(),
            options(self.store.config(), init_limit),
            Box::new(move |inner| return Arc::new(GatedStore { inner, gate })),
        )
        .await?;
        session.wait_for_restore().await;
        return Ok((session, control));
    }

    /// A session as an application starts one after a restart.
    async fn restarted_session(&self) -> Result<Arc<Session>> {
        let session = Session::new_with_opts(
            self.downloads.path().to_owned(),
            options(self.store.config(), None),
        )
        .await?;
        session.wait_for_restore().await;
        return Ok(session);
    }

    async fn add(&self, session: &Arc<Session>, paused: bool) -> Result<ManagedTorrentHandle> {
        return session
            .add_torrent(
                AddTorrent::from_bytes(self.fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    paused,
                    overwrite: true,
                    disable_trackers: true,
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .context("the torrent was not added");
    }
}

/// The only torrent of the session.
fn only_torrent(session: &Session) -> Result<ManagedTorrentHandle> {
    return session
        .with_torrents(|torrents| torrents.map(|(_, t)| t.clone()).next())
        .context("the session has no torrent");
}

/// The torrent is running (and complete, its data being there) and was not paused by anyone.
async fn assert_running(handle: &Arc<ManagedTorrent>) -> Result<()> {
    timeout(DEADLINE, handle.wait_until_initialized())
        .await
        .context("the torrent was not initialized")??;
    let stats = handle.stats();
    ensure!(
        matches!(stats.state, TorrentStatsState::Live)
            && handle.live().is_some()
            && !handle.is_paused(),
        "the torrent should be running, it is {:?} (finished: {})",
        stats.state,
        stats.finished
    );
    timeout(DEADLINE, handle.wait_until_completed())
        .await
        .context("the torrent did not complete")??;
    return Ok(());
}

async fn assert_paused(handle: &Arc<ManagedTorrent>) -> Result<()> {
    timeout(DEADLINE, handle.wait_until_initialized())
        .await
        .context("the torrent was not initialized")??;
    let stats = handle.stats();
    ensure!(
        matches!(stats.state, TorrentStatsState::Paused)
            && handle.live().is_none()
            && handle.is_paused(),
        "the torrent should be paused, it is {:?}",
        stats.state
    );
    return Ok(());
}

/// A write that is in flight when the session stops sees the torrent paused by the shutdown. It
/// must not record that: the user never paused the torrent.
async fn write_in_flight_across_stop_is_not_a_pause(store: Store) -> Result<()> {
    let world = World::new(store)?;
    let (session, gate) = world.gated_session(None).await?;
    let handle = world.add(&session, false).await?;
    assert_running(&handle).await?;

    // The write that a hybrid torrent makes when it has all its piece layers.
    let mut write = gate.arm();
    let in_flight = tokio::spawn({
        let session = session.clone();
        let handle = handle.clone();
        async move { session.persist_updated_torrent_bytes(&handle).await }
    });
    write.arrived().await?;
    session.stop().await;
    ensure!(handle.is_paused(), "stop pauses the torrent");
    write.release();
    in_flight.await?;
    drop(handle);
    drop(session);

    let restarted = world.restarted_session().await?;
    let handle = only_torrent(&restarted)?;
    assert_running(&handle).await?;
    restarted.stop().await;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_write_in_flight_across_stop_is_not_a_pause() -> Result<()> {
    return write_in_flight_across_stop_is_not_a_pause(Store::Json(Arc::new(TempDir::new()?)))
        .await;
}

/// The same for the metadata write (what pause, unpause and file selection make).
async fn metadata_write_in_flight_across_stop_is_not_a_pause(store: Store) -> Result<()> {
    let world = World::new(store)?;
    let (session, gate) = world.gated_session(None).await?;
    let handle = world.add(&session, false).await?;
    assert_running(&handle).await?;

    let mut write = gate.arm();
    let in_flight = tokio::spawn({
        let session = session.clone();
        let handle = handle.clone();
        async move {
            let selected = handle
                .only_files()
                .unwrap_or_default()
                .into_iter()
                .collect();
            session.update_only_files(&handle, &selected).await
        }
    });
    write.arrived().await?;
    session.stop().await;
    write.release();
    in_flight.await??;
    drop(handle);
    drop(session);

    let restarted = world.restarted_session().await?;
    assert_running(&only_torrent(&restarted)?).await?;
    restarted.stop().await;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_metadata_write_in_flight_across_stop_is_not_a_pause() -> Result<()> {
    return metadata_write_in_flight_across_stop_is_not_a_pause(Store::Json(Arc::new(
        TempDir::new()?,
    )))
    .await;
}

/// A torrent that the user paused is paused after the restart.
async fn user_pause_survives_stop(store: Store) -> Result<()> {
    let world = World::new(store)?;
    let (session, _gate) = world.gated_session(None).await?;
    let handle = world.add(&session, false).await?;
    assert_running(&handle).await?;
    session.pause(&handle).await?;
    session.stop().await;
    drop(handle);
    drop(session);

    let restarted = world.restarted_session().await?;
    assert_paused(&only_torrent(&restarted)?).await?;
    restarted.stop().await;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_user_pause_survives_stop() -> Result<()> {
    return user_pause_survives_stop(Store::Json(Arc::new(TempDir::new()?))).await;
}

/// The user pauses a torrent that the shutdown has paused already (the call that was waiting
/// for the torrent's lock when `stop` got it): the user's request counts and is stored.
async fn user_pause_after_the_shutdown_pause_counts(store: Store) -> Result<()> {
    let world = World::new(store)?;
    let (session, _gate) = world.gated_session(None).await?;
    let handle = world.add(&session, false).await?;
    assert_running(&handle).await?;
    session.stop().await;
    ensure!(handle.is_paused());
    session
        .pause(&handle)
        .await
        .context("the user's pause of a torrent that the shutdown paused")?;
    drop(handle);
    drop(session);

    let restarted = world.restarted_session().await?;
    assert_paused(&only_torrent(&restarted)?).await?;
    restarted.stop().await;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_user_pause_after_the_shutdown_pause_counts() -> Result<()> {
    return user_pause_after_the_shutdown_pause_counts(Store::Json(Arc::new(TempDir::new()?)))
        .await;
}

/// A torrent that is still being checked when the session stops was not paused by anyone and
/// is not recorded as paused; one added paused is.
async fn torrents_that_are_checked_at_stop(store: Store) -> Result<()> {
    let world = World::new(store)?;
    // No check can start: the torrents stay in the initializing state.
    let (session, _gate) = world.gated_session(Some(0)).await?;
    let handle = world.add(&session, false).await?;
    ensure!(matches!(
        handle.stats().state,
        TorrentStatsState::Initializing
    ));
    session.stop().await;
    ensure!(
        !handle.is_paused(),
        "a torrent that is checked is not paused"
    );
    drop(handle);
    drop(session);

    let restarted = world.restarted_session().await?;
    assert_running(&only_torrent(&restarted)?).await?;
    restarted.stop().await;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_torrents_that_are_checked_at_stop() -> Result<()> {
    return torrents_that_are_checked_at_stop(Store::Json(Arc::new(TempDir::new()?))).await;
}

async fn paused_torrent_that_is_checked_at_stop(store: Store) -> Result<()> {
    let world = World::new(store)?;
    let (session, _gate) = world.gated_session(Some(0)).await?;
    let handle = world.add(&session, true).await?;
    ensure!(matches!(
        handle.stats().state,
        TorrentStatsState::Initializing
    ));
    session.stop().await;
    drop(handle);
    drop(session);

    let restarted = world.restarted_session().await?;
    assert_paused(&only_torrent(&restarted)?).await?;
    restarted.stop().await;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_paused_torrent_that_is_checked_at_stop() -> Result<()> {
    return paused_torrent_that_is_checked_at_stop(Store::json()?).await;
}

/// The user's pause is being written when the session stops: the torrent is paused already, the
/// shutdown leaves it be, and the pause is what is stored.
async fn user_pause_write_in_flight_across_stop(store: Store) -> Result<()> {
    let world = World::new(store)?;
    let (session, gate) = world.gated_session(None).await?;
    let handle = world.add(&session, false).await?;
    assert_running(&handle).await?;

    let mut write = gate.arm();
    let in_flight = tokio::spawn({
        let session = session.clone();
        let handle = handle.clone();
        async move { session.pause(&handle).await }
    });
    write.arrived().await?;
    ensure!(handle.is_paused_by_user());
    session.stop().await;
    ensure!(
        handle.is_paused_by_user(),
        "the shutdown took the pause back"
    );
    write.release();
    in_flight.await??;
    drop(handle);
    drop(session);

    let restarted = world.restarted_session().await?;
    assert_paused(&only_torrent(&restarted)?).await?;
    restarted.stop().await;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_user_pause_write_in_flight_across_stop() -> Result<()> {
    return user_pause_write_in_flight_across_stop(Store::json()?).await;
}

/// The user unpauses a torrent that was paused by them, after the session has stopped: the
/// last word is theirs.
async fn user_unpause_after_stop(store: Store) -> Result<()> {
    let world = World::new(store)?;
    let (session, _gate) = world.gated_session(None).await?;
    let handle = world.add(&session, false).await?;
    assert_running(&handle).await?;
    session.pause(&handle).await?;
    session.stop().await;
    ensure!(handle.is_paused_by_user());
    session
        .unpause(&handle)
        .await
        .context("the user's unpause after the session stopped")?;
    ensure!(!handle.is_paused_by_user());
    drop(handle);
    drop(session);

    let restarted = world.restarted_session().await?;
    assert_running(&only_torrent(&restarted)?).await?;
    restarted.stop().await;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_user_unpause_after_stop() -> Result<()> {
    return user_unpause_after_stop(Store::json()?).await;
}

/// A torrent in the error state is not paused by the shutdown, nor recorded as paused: it is
/// tried again when the application starts the next time.
async fn failed_torrent_at_stop(store: Store) -> Result<()> {
    let world = World::new(store)?;
    let (session, _gate) = world.gated_session(Some(0)).await?;
    let handle = world.add(&session, false).await?;
    handle.with_state_mut(|state| {
        *state = ManagedTorrentState::Error(anyhow::anyhow!("a check that failed"));
    });
    ensure!(!handle.pause_for_shutdown()?);
    ensure!(!handle.is_paused() && !handle.is_paused_by_user());
    // The write of the metadata that the file selection makes, after the shutdown.
    session.stop().await;
    let all_files = std::collections::HashSet::from([0usize]);
    session.update_only_files(&handle, &all_files).await?;
    drop(handle);
    drop(session);

    let restarted = world.restarted_session().await?;
    assert_running(&only_torrent(&restarted)?).await?;
    restarted.stop().await;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_failed_torrent_at_stop() -> Result<()> {
    return failed_torrent_at_stop(Store::json()?).await;
}

/// The two kinds of pause, in the flags of the torrent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_flags_follow_who_paused() -> Result<()> {
    let world = World::new(Store::json()?)?;
    let (session, _gate) = world.gated_session(None).await?;
    let handle = world.add(&session, false).await?;
    assert_running(&handle).await?;
    ensure!(!handle.is_paused() && !handle.is_paused_by_user());

    // The shutdown pauses a running torrent, once.
    ensure!(handle.pause_for_shutdown()?);
    ensure!(handle.is_paused() && !handle.is_paused_by_user());
    ensure!(!handle.pause_for_shutdown()?);
    ensure!(handle.is_paused() && !handle.is_paused_by_user());

    // The user's pause of it is a pause of the user's, and only the first one is allowed.
    handle.pause()?;
    ensure!(handle.is_paused() && handle.is_paused_by_user());
    ensure!(handle.pause().is_err());
    // A torrent that the user paused is left alone by the shutdown.
    ensure!(!handle.pause_for_shutdown()?);
    ensure!(handle.is_paused_by_user());

    // The user's unpause clears the mark of the shutdown too.
    session.unpause(&handle).await?;
    ensure!(!handle.is_paused() && !handle.is_paused_by_user());
    ensure!(handle.pause_for_shutdown()?);
    session.unpause(&handle).await?;
    ensure!(handle.live().is_some());
    ensure!(!handle.is_paused() && !handle.is_paused_by_user());

    // A start that asks for a paused torrent (the user adds it paused, then the application
    // starts it so) is the user's pause, not the shutdown's.
    ensure!(handle.pause_for_shutdown()?);
    handle.start(None, true)?;
    ensure!(handle.is_paused() && handle.is_paused_by_user());
    session.stop().await;
    return Ok(());
}

/// What every store has to do, one fresh store for each of them.
// Only the Postgres store test calls this so far, and that test is feature-gated.
#[allow(dead_code)]
pub(crate) async fn all_scenarios<F, Fut>(mut fresh: F) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Store>>,
{
    write_in_flight_across_stop_is_not_a_pause(fresh().await?)
        .await
        .context("write_in_flight_across_stop_is_not_a_pause")?;
    metadata_write_in_flight_across_stop_is_not_a_pause(fresh().await?)
        .await
        .context("metadata_write_in_flight_across_stop_is_not_a_pause")?;
    user_pause_survives_stop(fresh().await?)
        .await
        .context("user_pause_survives_stop")?;
    user_pause_after_the_shutdown_pause_counts(fresh().await?)
        .await
        .context("user_pause_after_the_shutdown_pause_counts")?;
    user_pause_write_in_flight_across_stop(fresh().await?)
        .await
        .context("user_pause_write_in_flight_across_stop")?;
    user_unpause_after_stop(fresh().await?)
        .await
        .context("user_unpause_after_stop")?;
    torrents_that_are_checked_at_stop(fresh().await?)
        .await
        .context("torrents_that_are_checked_at_stop")?;
    paused_torrent_that_is_checked_at_stop(fresh().await?)
        .await
        .context("paused_torrent_that_is_checked_at_stop")?;
    failed_torrent_at_stop(fresh().await?)
        .await
        .context("failed_torrent_at_stop")?;
    return Ok(());
}
