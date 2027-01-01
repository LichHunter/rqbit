pub mod initializing;
pub mod live;
pub mod paused;
pub mod stats;
mod streaming;
pub mod utils;
pub(crate) mod web_seeds;

pub use web_seeds::{WebSeedError, WebSeeds};

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Weak;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::Context;
use anyhow::bail;
use arc_swap::ArcSwapOption;
use buffers::ByteBufOwned;
use bytes::Bytes;
use futures::FutureExt;
use futures::future::BoxFuture;
use librqbit_core::hash_id::Id20;
use librqbit_core::info_hash::{InfoHashes, TorrentVersion};
use librqbit_core::lengths::Lengths;

use librqbit_core::spawn_utils::spawn_with_cancel;
use librqbit_core::torrent_metainfo::{FileDetailsAttrs, ValidatedTorrentMetaV1Info};
use librqbit_core::torrent_metainfo_v2::{V2File, ValidatedTorrentMetaV2Info};
pub use live::*;
use parking_lot::RwLock;

use tokio::sync::Notify;
use tokio::time::timeout;
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;
use tracing::debug;
use tracing::debug_span;
use tracing::trace;
use tracing::warn;

use crate::PeerConnectionOptions;
use crate::Session;
use crate::chunk_tracker::ChunkTracker;
use crate::file_info::FileInfo;
use crate::layout::{LayoutFile, TorrentLayout};
use crate::limits::LimitsConfig;
use crate::piece_verifier::PieceVerifier;
use crate::session::TorrentId;
use crate::spawn_utils::BlockingSpawner;
use crate::storage::BoxStorageFactory;
use crate::stream_connect::StreamConnector;
use crate::torrent_state::live::choker::ChokeConfig;
use crate::torrent_state::stats::LiveStats;
use crate::type_aliases::FileInfos;
use crate::type_aliases::PeerStream;

use initializing::TorrentStateInitializing;

use self::paused::TorrentStatePaused;
pub use self::stats::{TorrentStats, TorrentStatsState};
pub use self::streaming::FileStream;

// State machine transitions.
//
// - error -> initializing
// - initializing -> paused
// - paused -> live
// - live -> paused
//
// - initializing -> error
// - live -> error
pub enum ManagedTorrentState {
    Initializing(Arc<TorrentStateInitializing>),
    Paused(TorrentStatePaused),
    Live(Arc<TorrentStateLive>),
    Error(anyhow::Error),

    // This is used when swapping between states, outside world should never see it.
    None,
}

impl ManagedTorrentState {
    pub fn name(&self) -> &'static str {
        match self {
            ManagedTorrentState::Initializing(_) => "initializing",
            ManagedTorrentState::Paused(_) => "paused",
            ManagedTorrentState::Live(_) => "live",
            ManagedTorrentState::Error(_) => "error",
            ManagedTorrentState::None => "<invalid: none>",
        }
    }

    fn assert_paused(self) -> TorrentStatePaused {
        match self {
            Self::Paused(paused) => paused,
            _ => panic!("Expected paused state"),
        }
    }

    pub(crate) fn take(&mut self) -> Self {
        std::mem::replace(self, Self::None)
    }
}

pub(crate) struct ManagedTorrentLocked {
    // The torrent might not be in "paused" state technically,
    // but the intention might be for it to stay paused.
    //
    // This should change only on "unpause".
    pub(crate) paused: bool,
    // The session paused the torrent because it is stopping (`pause_for_shutdown`), not the
    // user: `paused` is set then too, but what is persisted is what the user asked for. Set only
    // together with `paused`, and cleared by whatever the user does with the torrent next (a
    // pause, an unpause). It lives with the torrent, so a new session never inherits it.
    pub(crate) paused_by_shutdown: bool,
    pub(crate) state: ManagedTorrentState,
    pub(crate) only_files: Option<Vec<usize>>,
}

#[derive(Default)]
pub(crate) struct ManagedTorrentOptions {
    pub enable_fast: bool,
    pub enable_holepunch: bool,
    pub super_seeding: bool,
    pub choke: ChokeConfig,
    pub force_tracker_interval: Option<Duration>,
    pub peer_connect_timeout: Option<Duration>,
    pub peer_read_write_timeout: Option<Duration>,
    pub peer_keep_alive_interval: Option<Duration>,
    pub peer_idle_timeout: Option<Duration>,
    pub peer_encryption: Option<mse::EncryptionOptions>,
    pub allow_overwrite: bool,
    pub output_folder: PathBuf,
    pub ratelimits: LimitsConfig,
    pub initial_peers: Vec<SocketAddr>,
    pub peer_limit: Option<usize>,
    #[cfg(feature = "disable-upload")]
    pub _disable_upload: bool,
}

impl ManagedTorrentOptions {
    #[allow(clippy::needless_return)]
    pub fn peer_connection_options(&self) -> PeerConnectionOptions {
        return PeerConnectionOptions {
            connect_timeout: self.peer_connect_timeout,
            read_write_timeout: self.peer_read_write_timeout,
            keep_alive_interval: self.peer_keep_alive_interval,
            idle_timeout: self.peer_idle_timeout,
            encryption: self.peer_encryption,
        };
    }

    #[cfg(feature = "disable-upload")]
    pub fn disable_upload(&self) -> bool {
        self._disable_upload
    }

    #[cfg(not(feature = "disable-upload"))]
    pub const fn disable_upload(&self) -> bool {
        false
    }
}

/// Torrent bencode "info" + some precomputed fields based on it for frequent access.
///
/// It is version-neutral: a v1 torrent has `v1`, a v2-only one has `v2` (and no v1 info is
/// made up for it), a hybrid has both. At least one is set. Code that needs the files, the
/// name, the piece space or the verification should go through the fields below, not through
/// a version's own info.
pub struct TorrentMetadata {
    /// The validated v1 info: set for v1 and hybrid torrents.
    pub v1: Option<ValidatedTorrentMetaV1Info<ByteBufOwned>>,
    /// The validated v2 info: set for v2 and hybrid torrents. Its `piece_layers` are the ones the
    /// `.torrent` came with; the layers fetched from peers while the torrent runs are in
    /// [`piece_layers`](Self::piece_layers), and in here once the metadata is remade with all
    /// of them.
    pub v2: Option<Arc<ValidatedTorrentMetaV2Info>>,
    /// The piece space.
    pub lengths: Lengths,
    /// The files in the piece space, with the gaps of a v2-only torrent as virtual padding
    /// files.
    pub file_infos: FileInfos,
    /// The name of the torrent (the name of the folder for a multi-file torrent), if it has a
    /// non-empty one.
    pub name: Option<String>,
    /// BEP 27.
    pub private: bool,
    pub torrent_bytes: Bytes,
    pub info_bytes: Bytes,
    /// How pieces are checked, chosen once for the torrent.
    pub verifier: PieceVerifier,
}

impl TorrentMetadata {
    /// Make the metadata of a torrent from its validated halves: `v1` for a v1 torrent, `v2`
    /// for a v2-only one, both for a hybrid (whose consistency has been checked already).
    #[allow(clippy::needless_return)]
    pub(crate) fn new(
        v1: Option<ValidatedTorrentMetaV1Info<ByteBufOwned>>,
        v2: Option<ValidatedTorrentMetaV2Info>,
        torrent_bytes: Bytes,
        info_bytes: Bytes,
    ) -> anyhow::Result<Self> {
        let v2 = v2.map(Arc::new);
        let (lengths, file_infos) = match (&v1, &v2) {
            // v1 and hybrid torrents lay their files out back to back, a hybrid's padding files
            // are explicit.
            (Some(info), _) => (*info.lengths(), contiguous_file_infos(info)?),
            (None, Some(v2)) => v2_file_infos(v2)?,
            (None, None) => bail!("the torrent has neither v1 nor v2 metadata"),
        };
        // The one place all file names of a torrent come through: from here on, everything
        // that joins one to the output folder can rely on it staying below it.
        crate::file_info::check_file_names(&file_infos, cfg!(windows))?;
        let name = match (&v1, &v2) {
            (Some(info), _) => info.name().map(|n| n.into_owned()),
            (None, Some(v2)) => Some(v2.name.clone()).filter(|n| !n.is_empty()),
            (None, None) => None,
        };
        let private = v1.as_ref().is_some_and(|info| info.info().private)
            || v2.as_ref().is_some_and(|v2| v2.private);
        let verifier = PieceVerifier::new(v1.as_ref(), v2.as_ref(), &file_infos)?;
        return Ok(Self {
            v1,
            v2,
            lengths,
            file_infos,
            name,
            private,
            torrent_bytes,
            info_bytes,
            verifier,
        });
    }

    #[allow(clippy::needless_return)]
    pub fn lengths(&self) -> &Lengths {
        return &self.lengths;
    }

    /// The piece layers of a v2 or hybrid torrent: the ones the `.torrent` carried and the ones
    /// fetched from peers since. They are filled in while the torrent runs, so they are not in
    /// [`v2`](Self::v2), which is as the torrent came.
    #[allow(clippy::needless_return)]
    pub fn piece_layers(&self) -> Option<&Arc<crate::piece_layers::PieceLayerStore>> {
        return self.verifier.layers();
    }

    /// The same torrent once all its piece layers are known: its `.torrent` bytes carry them
    /// (and keep everything else the file had), and `v2` has them. The piece layers themselves
    /// are shared with `self`.
    #[allow(clippy::needless_return)]
    pub(crate) fn with_known_layers(&self) -> anyhow::Result<Self> {
        let layers = self
            .piece_layers()
            .context("the torrent has no v2 piece layers")?;
        anyhow::ensure!(
            layers.is_complete(),
            "the piece layers are not complete yet"
        );
        let v2 = self.v2.as_ref().context("the torrent has no v2 info")?;
        let mut filled = (**v2).clone();
        for (file, slot) in filled.files.iter().zip(filled.piece_layers.iter_mut()) {
            if let Some(layer) = file.pieces_root.and_then(|root| layers.layer(&root)) {
                *slot = Some(layer.to_vec());
            }
        }
        let torrent_bytes = crate::piece_layers::torrent_bytes_with_layers(
            &self.torrent_bytes,
            &self.info_bytes,
            &layers.known_layers(),
        )?;
        return Ok(Self {
            v1: self.v1.clone(),
            v2: Some(Arc::new(filled)),
            lengths: self.lengths,
            file_infos: self.file_infos.clone(),
            name: self.name.clone(),
            private: self.private,
            torrent_bytes: torrent_bytes.into(),
            info_bytes: self.info_bytes.clone(),
            verifier: self.verifier.clone(),
        });
    }

    /// `name`, or `default()` when the torrent has none.
    #[allow(clippy::needless_return)]
    pub fn name_or_else(&self, default: impl FnOnce() -> String) -> String {
        return self.name.clone().unwrap_or_else(default);
    }
}

#[allow(clippy::needless_return)]
fn contiguous_file_infos(
    info: &ValidatedTorrentMetaV1Info<ByteBufOwned>,
) -> anyhow::Result<FileInfos> {
    let details = info.iter_file_details().collect::<Vec<_>>();
    let layout = TorrentLayout::contiguous(
        info.lengths().default_piece_length(),
        details.iter().map(|fd| LayoutFile::new(fd.len, fd.attrs())),
    )?;
    return Ok(details
        .iter()
        .zip(layout.files())
        .map(|(fd, slot)| FileInfo {
            relative_filename: fd.filename.to_pathbuf(),
            offset_in_torrent: slot.offset_in_torrent,
            piece_range: slot.piece_range.clone(),
            len: fd.len,
            attrs: fd.attrs(),
            symlink_target: fd.symlink_target(),
            sha1_hint: fd.sha1_hint(),
        })
        .collect::<FileInfos>());
}

/// The files of a v2-only torrent in its piece space.
///
/// Every file with data starts on a piece boundary (a piece-aligned layout), and the gaps
/// that leaves are made into virtual BEP 47 padding files. That makes the piece space the
/// contiguous space that a hybrid torrent describes with explicit padding files, so everything
/// that handles padding (never stored, never requested, served as zeros) handles the gaps.
#[allow(clippy::needless_return)]
fn v2_file_infos(v2: &ValidatedTorrentMetaV2Info) -> anyhow::Result<(Lengths, FileInfos)> {
    let aligned = TorrentLayout::piece_aligned(
        v2.piece_length,
        v2.files.iter().map(|f| LayoutFile::new(f.length, f.attrs)),
    )?;
    let lengths = Lengths::new(aligned.total_length(), v2.piece_length)
        .context("the piece space of the v2 torrent is not valid")?;

    // The v2 files, with a padding file in front of each file that starts after a gap.
    let mut entries: Vec<(LayoutFile, Option<&V2File>)> = Vec::new();
    let mut gaps = aligned.gaps().iter().peekable();
    for (file, slot) in v2.files.iter().zip(aligned.files()) {
        if file.has_data() {
            while let Some(gap) = gaps.next_if(|gap| gap.end <= slot.offset_in_torrent) {
                entries.push((
                    LayoutFile::new(
                        gap.end - gap.start,
                        FileDetailsAttrs {
                            padding: true,
                            ..Default::default()
                        },
                    ),
                    None,
                ));
            }
        }
        entries.push((LayoutFile::new(file.length, file.attrs), Some(file)));
    }
    let contiguous =
        TorrentLayout::contiguous(v2.piece_length, entries.iter().map(|(layout, _)| *layout))?;
    anyhow::ensure!(
        contiguous.total_length() == aligned.total_length(),
        "bug: the piece space with explicit gaps is {} bytes, the aligned one {}",
        contiguous.total_length(),
        aligned.total_length()
    );

    let file_infos = entries
        .iter()
        .zip(contiguous.files())
        .map(|((layout, file), slot)| match file {
            Some(file) => FileInfo {
                relative_filename: file.path.iter().collect(),
                offset_in_torrent: slot.offset_in_torrent,
                piece_range: slot.piece_range.clone(),
                len: layout.len,
                attrs: file.attrs,
                symlink_target: file.symlink_path.as_ref().map(|t| t.iter().collect()),
                sha1_hint: None,
            },
            None => FileInfo {
                relative_filename: PathBuf::from(".pad").join(layout.len.to_string()),
                offset_in_torrent: slot.offset_in_torrent,
                piece_range: slot.piece_range.clone(),
                len: layout.len,
                attrs: layout.attrs,
                symlink_target: None,
                sha1_hint: None,
            },
        })
        .collect::<FileInfos>();
    return Ok((lengths, file_infos));
}

#[cfg(test)]
mod names_tests;

/// Common information about torrent shared among all possible states.
///
// The reason it's not inlined into ManagedTorrent is to break the Arc cycle:
// ManagedTorrent contains the current torrent state, which in turn needs access to a bunch
// of stuff, but it shouldn't access the state.
pub struct ManagedTorrentShared {
    pub id: TorrentId,
    /// The 20-byte session key of the torrent, always `info_hashes.primary()`: the v1 hash if
    /// there is one, otherwise the truncated v2 hash. Used for the handshake, trackers, DHT
    /// and persistence file names.
    pub info_hash: Id20,
    /// The full (versioned) identity of the torrent.
    pub info_hashes: InfoHashes,
    pub(crate) spawner: BlockingSpawner,
    pub trackers: HashSet<url::Url>,
    /// BEP 19 web seeds: HTTP servers that have the torrent's files, each with what is known
    /// about it (its status, created with it and kept as long as it is listed, whatever state the
    /// torrent is in). They can be added and removed while the torrent runs: see
    /// [`ManagedTorrent::add_web_seed`].
    pub web_seeds: WebSeeds,
    pub peer_id: Id20,
    pub span: tracing::Span,
    pub(crate) options: ManagedTorrentOptions,
    pub(crate) connector: Arc<StreamConnector>,
    pub(crate) storage_factory: BoxStorageFactory,
    pub(crate) session: Weak<Session>,

    // "dn" from magnet link
    pub(crate) magnet_name: Option<String>,

    pub(crate) client_name_and_version: String,
}

impl ManagedTorrentShared {
    pub(crate) fn client_name_and_version(&self) -> &str {
        &self.client_name_and_version
    }
}

/// What the latest `start` call asked for, while the torrent is still being checked.
pub(crate) struct PendingStart {
    peer_rx: Option<PeerStream>,
    start_paused: bool,
}

/// Clears [`ManagedTorrent::pending_start`] when the check task ends in any way, including
/// cancellation or an early error, so a later `start` is never mistaken for one that arrived
/// while a check was still running.
struct ClearPendingStart(Arc<ManagedTorrent>);

impl Drop for ClearPendingStart {
    fn drop(&mut self) {
        self.0.pending_start.lock().take();
    }
}

pub struct ManagedTorrent {
    // Static torrent configuration that doesn't change.
    pub shared: Arc<ManagedTorrentShared>,
    /// Set while the initial check runs after a `start`: the latest request wins when it ends,
    /// so that an `unpause` during the check is not lost to the paused start that began it.
    pub(crate) pending_start: parking_lot::Mutex<Option<PendingStart>>,
    // Torrent metadata. Maybe be None when the magnet is resolving (not implemented yet)
    pub metadata: ArcSwapOption<TorrentMetadata>,
    pub(crate) state_change_notify: Notify,
    pub(crate) locked: RwLock<ManagedTorrentLocked>,
}

impl ManagedTorrent {
    pub fn id(&self) -> TorrentId {
        self.shared.id
    }

    pub fn name(&self) -> Option<String> {
        if let Some(m) = &*self.metadata.load() {
            return m.name.clone().or_else(|| self.shared.magnet_name.clone());
        }
        self.shared.magnet_name.clone()
    }

    pub fn shared(&self) -> &ManagedTorrentShared {
        &self.shared
    }

    pub fn with_metadata<R>(
        &self,
        mut f: impl FnMut(&Arc<TorrentMetadata>) -> R,
    ) -> anyhow::Result<R> {
        let r = self.metadata.load();
        let r = r.as_ref().context("torrent is not resolved")?;
        Ok(f(r))
    }

    /// The 20-byte session key of the torrent, see [`InfoHashes::primary`].
    pub fn info_hash(&self) -> Id20 {
        self.shared.info_hash
    }

    /// The full (v1 and/or v2) identity of the torrent.
    pub fn info_hashes(&self) -> InfoHashes {
        self.shared.info_hashes
    }

    /// Which BitTorrent versions the torrent's identity covers.
    pub fn version(&self) -> TorrentVersion {
        self.shared.info_hashes.version()
    }

    pub fn only_files(&self) -> Option<Vec<usize>> {
        self.locked.read().only_files.clone()
    }

    /// The BEP 19 web seeds of the torrent, in the order they were added.
    pub fn web_seeds(&self) -> Vec<url::Url> {
        self.shared.web_seeds.urls()
    }

    /// The id and full URL of each web seed, in the order they were added. The HTTP API redacts
    /// the URL and answers with the id; the engine and the session store use the full URL.
    pub fn web_seeds_with_ids(&self) -> Vec<(usize, url::Url)> {
        self.shared.web_seeds.ids_and_urls()
    }

    /// Adds a web seed (an `http` or `https` URL, by the rules of a `url-list` entry), and
    /// stores the new list in the session's persistence, if it has any. `Ok(false)` if the
    /// torrent has the web seed already.
    ///
    /// A live torrent starts getting pieces from it at once. Any other (paused, checking its
    /// files, in error) starts doing so when it is live again. At most
    /// [`MAX_WEB_SEEDS`](librqbit_core::torrent_metainfo::MAX_WEB_SEEDS) web seeds are allowed.
    pub async fn add_web_seed(self: &Arc<Self>, url: &str) -> Result<bool, WebSeedError> {
        Ok(self.add_web_seed_with_id(url).await?.0)
    }

    /// Like [`Self::add_web_seed`], also answering the stable id of the web seed (the existing
    /// one if the torrent had the URL already), so a caller that only keeps the redacted URL can
    /// still remove it by id.
    pub async fn add_web_seed_with_id(
        self: &Arc<Self>,
        url: &str,
    ) -> Result<(bool, usize), WebSeedError> {
        let url = web_seeds::check_web_seed(url)?;
        let _changes = self.shared.web_seeds.changes().await;
        let (id, added) = self.add_web_seed_now(url)?;
        if added {
            self.persist_web_seeds().await;
        }
        Ok((added, id))
    }

    /// Removes a web seed, and stores the new list in the session's persistence, if it has any:
    /// a web seed that is removed does not come back at a restart, whether it was added later or
    /// the `.torrent` file (or the magnet link) lists it. `Ok(false)` if the torrent does not
    /// have it.
    ///
    /// Its worker ends before this returns: a request it is waiting for is abandoned, and the
    /// pieces it had reserved can be had by others.
    pub async fn remove_web_seed(self: &Arc<Self>, url: &str) -> Result<bool, WebSeedError> {
        let url = web_seeds::check_web_seed(url)?;
        let _changes = self.shared.web_seeds.changes().await;
        let removed = self.remove_web_seed_now(&url)?;
        self.finish_remove_web_seed(removed).await
    }

    /// Like [`Self::remove_web_seed`], by the stable id rather than the URL: the HTTP API removes
    /// by id, so a client that only ever saw the redacted URL can still take a web seed out.
    pub async fn remove_web_seed_by_id(self: &Arc<Self>, id: usize) -> Result<bool, WebSeedError> {
        let _changes = self.shared.web_seeds.changes().await;
        let removed = self.remove_web_seed_by_id_now(id)?;
        self.finish_remove_web_seed(removed).await
    }

    async fn finish_remove_web_seed(
        self: &Arc<Self>,
        removed: Option<web_seeds::Removed>,
    ) -> Result<bool, WebSeedError> {
        let Some(removed) = removed else {
            return Ok(false);
        };
        self.persist_web_seeds().await;
        removed.stopped().await;
        Ok(true)
    }

    /// The change of the list for [`Self::add_web_seed`], under the state lock so that the state
    /// is not changed meanwhile: see the docs of [`web_seeds`]. Answers the id and whether added.
    pub(crate) fn add_web_seed_now(&self, url: url::Url) -> Result<(usize, bool), WebSeedError> {
        if self.metadata.load().is_none() {
            return Err(WebSeedError::NotResolved);
        }
        let g = self.locked.read();
        let live = match &g.state {
            ManagedTorrentState::Live(live) => Some(live),
            _ => None,
        };
        let (id, added) = self.shared.web_seeds.add(url, live)?;
        Ok((id.get(), added))
    }

    pub(crate) fn remove_web_seed_now(
        &self,
        url: &url::Url,
    ) -> Result<Option<web_seeds::Removed>, WebSeedError> {
        if self.metadata.load().is_none() {
            return Err(WebSeedError::NotResolved);
        }
        let _g = self.locked.read();
        Ok(self.shared.web_seeds.remove(url))
    }

    pub(crate) fn remove_web_seed_by_id_now(
        &self,
        id: usize,
    ) -> Result<Option<web_seeds::Removed>, WebSeedError> {
        if self.metadata.load().is_none() {
            return Err(WebSeedError::NotResolved);
        }
        let _g = self.locked.read();
        Ok(self.shared.web_seeds.remove_by_id(id))
    }

    async fn persist_web_seeds(self: &Arc<Self>) {
        if let Some(session) = self.shared.session.upgrade() {
            session.try_update_persistence_web_seeds(self).await;
        }
    }

    pub fn with_state<R>(&self, f: impl FnOnce(&ManagedTorrentState) -> R) -> R {
        f(&self.locked.read().state)
    }

    pub(crate) fn with_state_mut<R>(&self, f: impl FnOnce(&mut ManagedTorrentState) -> R) -> R {
        f(&mut self.locked.write().state)
    }

    pub(crate) fn with_chunk_tracker<R>(
        &self,
        f: impl FnOnce(&ChunkTracker) -> R,
    ) -> anyhow::Result<R> {
        let g = self.locked.read();
        match &g.state {
            ManagedTorrentState::Paused(p) => Ok(f(&p.chunk_tracker)),
            ManagedTorrentState::Live(l) => Ok(f(l
                .lock_read("chunk_tracker")
                .get_chunks()
                .context("error getting chunks")?)),
            _ => bail!("no chunk tracker, torrent neither paused nor live"),
        }
    }

    /// Get the live state if the torrent is live.
    pub fn live(&self) -> Option<Arc<TorrentStateLive>> {
        let g = self.locked.read();
        match &g.state {
            ManagedTorrentState::Live(live) => Some(live.clone()),
            _ => None,
        }
    }

    // Get live torrent but wait a bit until it's initialized if it is
    pub(crate) async fn live_wait_initializing(
        &self,
        duration: Duration,
    ) -> Option<Arc<TorrentStateLive>> {
        timeout(duration, self.wait_until_initialized())
            .await
            .ok()?
            .ok()?;
        self.live()
    }

    fn stop_with_error(&self, error: anyhow::Error) {
        let mut g = self.locked.write();

        match g.state.take() {
            ManagedTorrentState::Live(live) => {
                if let Err(err) = live.pause() {
                    warn!(
                        id = self.shared.id,
                        info_hash = ?self.shared.info_hash,
                        "error pausing live torrent during fatal error handling: {err:#}",
                    );
                }
            }
            ManagedTorrentState::Error(e) => {
                warn!(
                    id = self.shared.id,
                    info_hash = ?self.shared.info_hash,
                    "bug: torrent already was in error state when trying to stop it. Previous error was: {e:#}",
                );
            }
            ManagedTorrentState::None => {
                warn!(
                    id = self.shared.id,
                    info_hash = ?self.shared.info_hash,
                    "bug: torrent encountered in None state during fatal error handling"
                )
            }
            _ => {}
        };

        self.state_change_notify.notify_waiters();

        g.state = ManagedTorrentState::Error(error)
    }

    /// peer_rx: the peer stream. If start_paused=false, must be set.
    /// start_paused: if set, the torrent will initialize (check file integrity), but will not start
    pub(crate) fn start(
        self: &Arc<Self>,
        peer_rx: Option<PeerStream>,
        start_paused: bool,
    ) -> anyhow::Result<()> {
        let session = self
            .shared
            .session
            .upgrade()
            .context("session is dead, cannot start torrent")?;
        let mut g = self.locked.write();
        g.paused = start_paused;
        g.paused_by_shutdown = false;
        let cancellation_token = session.cancellation_token().child_token();

        start_locked(
            self,
            peer_rx,
            start_paused,
            session,
            Some(g),
            cancellation_token,
        )
    }

    pub fn is_paused(&self) -> bool {
        self.locked.read().paused
    }

    /// Whether the torrent is paused because the user asked for it: what the persistence stores
    /// record, so that a restart brings back what the user left.
    ///
    /// Differs from [`ManagedTorrent::is_paused`] only for a torrent that the session paused
    /// because it is stopping: it is paused, and the user did not pause it, so it runs again
    /// when the application starts the next time.
    pub fn is_paused_by_user(&self) -> bool {
        let g = self.locked.read();
        g.paused && !g.paused_by_shutdown
    }

    /// Pause the torrent if it's live.
    pub(crate) fn pause(&self) -> anyhow::Result<()> {
        let mut g = self.locked.write();
        match &g.state {
            ManagedTorrentState::Live(live) => {
                let paused = live.pause()?;
                g.state = ManagedTorrentState::Paused(paused);
                g.paused = true;
                g.paused_by_shutdown = false;
                self.state_change_notify.notify_waiters();
                Ok(())
            }
            ManagedTorrentState::Initializing(_) => {
                bail!("torrent is initializing, can't pause");
            }
            // The session has paused it for its shutdown, and now the user wants it paused: from
            // here on it is the user's pause.
            ManagedTorrentState::Paused(_) if g.paused_by_shutdown => {
                g.paused_by_shutdown = false;
                Ok(())
            }
            ManagedTorrentState::Paused(_) => {
                bail!("torrent is already paused");
            }
            ManagedTorrentState::Error(_) => {
                bail!("can't pause torrent in error state")
            }
            ManagedTorrentState::None => bail!("bug: torrent is in empty state"),
        }
    }

    /// Pause the torrent because the session is stopping, if it is live: what the user asked for
    /// stays as it was ([`ManagedTorrent::is_paused_by_user`]). Returns whether it paused it.
    ///
    /// A torrent that is paused already stays as the user left it. One that is initializing or
    /// failed is not touched (it can not be paused, and the check ends with the session): it
    /// is not recorded as paused either, unless the user had asked for that.
    pub(crate) fn pause_for_shutdown(&self) -> anyhow::Result<bool> {
        let mut g = self.locked.write();
        match &g.state {
            ManagedTorrentState::Live(live) => {
                let paused = live.pause()?;
                g.state = ManagedTorrentState::Paused(paused);
                g.paused = true;
                g.paused_by_shutdown = true;
                self.state_change_notify.notify_waiters();
                Ok(true)
            }
            ManagedTorrentState::Initializing(_)
            | ManagedTorrentState::Paused(_)
            | ManagedTorrentState::Error(_) => Ok(false),
            ManagedTorrentState::None => bail!("bug: torrent is in empty state"),
        }
    }

    /// Get stats.
    pub fn stats(&self) -> TorrentStats {
        use stats::TorrentStatsState as S;
        let mut resp = TorrentStats {
            total_bytes: self
                .metadata
                .load()
                .as_ref()
                .map(|r| r.lengths.total_length())
                .unwrap_or_default(),
            file_progress: Vec::new(),
            state: S::Error,
            error: None,
            progress_bytes: 0,
            uploaded_bytes: 0,
            finished: false,
            live: None,
            v2_verified: self
                .metadata
                .load()
                .as_ref()
                .and_then(|m| m.v2.is_some().then(|| m.verifier.verifies_v2())),
        };

        self.with_state(|s| {
            match s {
                ManagedTorrentState::Initializing(i) => {
                    resp.state = S::Initializing;
                    resp.progress_bytes = i.checked_bytes.load(Ordering::Relaxed);
                }
                ManagedTorrentState::Paused(p) => {
                    resp.state = S::Paused;
                    let hns = p.hns();
                    resp.total_bytes = hns.total();
                    resp.progress_bytes = hns.progress();
                    resp.finished = hns.finished();
                    resp.file_progress = p.chunk_tracker.per_file_have_bytes().to_owned();
                }
                ManagedTorrentState::Live(l) => {
                    resp.state = S::Live;
                    let live_stats = LiveStats::from(l.as_ref());
                    let hns = l.get_hns().unwrap_or_default();
                    resp.total_bytes = hns.total();
                    resp.progress_bytes = hns.progress();
                    resp.finished = hns.finished();
                    resp.uploaded_bytes = l.get_uploaded_bytes();
                    resp.file_progress = l
                        .lock_read("file_progress")
                        .get_chunks()
                        .ok()
                        .map(|c| c.per_file_have_bytes().to_owned())
                        .unwrap_or_default();
                    resp.live = Some(live_stats);
                }
                ManagedTorrentState::Error(e) => {
                    resp.state = S::Error;
                    resp.error = Some(format!("{e:?}"))
                }
                ManagedTorrentState::None => {
                    resp.state = S::Error;
                    resp.error = Some("bug: torrent in broken \"None\" state".to_string());
                }
            }
            resp
        })
    }

    #[inline(never)]
    pub fn wait_until_initialized(&self) -> BoxFuture<'_, anyhow::Result<()>> {
        async move {
            // TODO: rewrite, this polling is horrible
            loop {
                let done = self.with_state(|s| match s {
                    ManagedTorrentState::Initializing(_) => Ok(false),
                    ManagedTorrentState::Error(e) => bail!("{:?}", e),
                    ManagedTorrentState::None => bail!("bug: torrent state is None"),
                    _ => Ok(true),
                })?;
                if done {
                    return Ok(());
                }
                let _ = timeout(
                    Duration::from_millis(100),
                    self.state_change_notify.notified(),
                )
                .await;
            }
        }
        .boxed()
    }

    #[inline(never)]
    pub fn wait_until_completed(&self) -> BoxFuture<'_, anyhow::Result<()>> {
        async move {
            // TODO: rewrite, this polling is horrible
            let live = loop {
                let live = self.with_state(|s| match s {
                    ManagedTorrentState::Initializing(_) | ManagedTorrentState::Paused(_) => {
                        Ok(None)
                    }
                    ManagedTorrentState::Live(l) => Ok(Some(l.clone())),
                    ManagedTorrentState::Error(e) => bail!("{:?}", e),
                    ManagedTorrentState::None => bail!("bug: torrent state is None"),
                })?;
                if let Some(live) = live {
                    break live;
                }
                let _ = timeout(Duration::from_secs(1), self.state_change_notify.notified()).await;
            };

            live.wait_until_completed().await;
            Ok(())
        }
        .boxed()
    }

    // Returns true if needed to unpause torrent.
    // This is just implementation detail - it's easier to pause/unpause than to tinker with internals.
    pub(crate) fn update_only_files(&self, only_files: &HashSet<usize>) -> anyhow::Result<()> {
        let metadata = self.metadata.load();
        let metadata = metadata.as_ref().context("torrent is not resolved")?;
        let file_count = metadata.file_infos.len();
        for f in only_files.iter().copied() {
            if f >= file_count {
                anyhow::bail!("only_files contains invalid value {f}")
            }
        }

        // if live, need to update chunk tracker
        // - if already finished: need to pause, then unpause (to reopen files etc)
        // if paused, need to update chunk tracker

        let mut g = self.locked.write();
        match &mut g.state {
            ManagedTorrentState::Initializing(_) => bail!("can't update initializing torrent"),
            ManagedTorrentState::Error(_) => {}
            ManagedTorrentState::None => {}
            ManagedTorrentState::Paused(p) => {
                p.update_only_files(only_files)?;
            }
            ManagedTorrentState::Live(l) => {
                l.update_only_files(only_files)?;
            }
        };

        let mut selected: Vec<_> = only_files.iter().copied().collect();
        selected.sort_unstable();
        g.only_files = Some(selected);
        Ok(())
    }
}

pub type ManagedTorrentHandle = Arc<ManagedTorrent>;

type LockedGuard<'a> = parking_lot::RwLockWriteGuard<'a, ManagedTorrentLocked>;

/// Move the torrent towards live (or paused), according to the state it is in. `g` is the
/// write guard of the caller, if it already holds one.
fn start_locked<'a>(
    t: &'a Arc<ManagedTorrent>,
    peer_rx: Option<PeerStream>,
    start_paused: bool,
    session: Arc<Session>,
    g: Option<LockedGuard<'a>>,
    token: CancellationToken,
) -> anyhow::Result<()> {
    let g = g.unwrap_or_else(|| t.locked.write());

    match &g.state {
        ManagedTorrentState::Live(_) => {
            bail!("torrent is already live");
        }
        ManagedTorrentState::Initializing(init) => {
            let init = init.clone();
            start_initializing(t, init, peer_rx, start_paused, session, token);
            Ok(())
        }
        ManagedTorrentState::Paused(_) => start_paused_torrent(t, g, peer_rx, start_paused, token),
        ManagedTorrentState::Error(_) => {
            restart_after_error(t, g, peer_rx, start_paused, session, token)
        }
        ManagedTorrentState::None => bail!("bug: torrent is in empty state"),
    }
}

/// One check runs per initialization. A `start` that arrives while it runs replaces what the
/// one that began it asked for (an `unpause` after an add with `paused`), and the check applies
/// the latest request when it ends.
fn start_initializing(
    t: &Arc<ManagedTorrent>,
    init: Arc<TorrentStateInitializing>,
    peer_rx: Option<PeerStream>,
    start_paused: bool,
    session: Arc<Session>,
    token: CancellationToken,
) {
    {
        let mut pending = t.pending_start.lock();
        let running = pending.is_some();
        *pending = Some(PendingStart {
            peer_rx,
            start_paused,
        });
        if running {
            return;
        }
    }
    let t = t.clone();
    let span = t.shared().span.clone();

    spawn_with_cancel(
        debug_span!(parent: span.clone(), "initialize_and_start"),
        "initialize_and_start",
        token.clone(),
        initialize_and_start(t, init, session, token),
    );
}

async fn initialize_and_start(
    t: Arc<ManagedTorrent>,
    init: Arc<TorrentStateInitializing>,
    session: Arc<Session>,
    token: CancellationToken,
) -> anyhow::Result<()> {
    let _clear_pending = ClearPendingStart(t.clone());
    let concurrent_init_semaphore = session.concurrent_initialize_semaphore.clone();
    let _permit = concurrent_init_semaphore
        .acquire()
        .await
        .context("bug: concurrent init semaphore was closed")?;

    match init.check().await {
        Ok(paused) => start_after_check(&t, paused, session, token),
        Err(err) => {
            let result = anyhow::anyhow!("{:?}", err);
            t.pending_start.lock().take();
            t.locked.write().state = ManagedTorrentState::Error(err);
            t.state_change_notify.notify_waiters();
            Err(result)
        }
    }
}

/// The check succeeded: apply the latest request, unless the torrent has moved on meanwhile.
fn start_after_check(
    t: &Arc<ManagedTorrent>,
    paused: TorrentStatePaused,
    session: Arc<Session>,
    token: CancellationToken,
) -> anyhow::Result<()> {
    let mut g = t.locked.write();
    let request = t.pending_start.lock().take();
    if !matches!(&g.state, ManagedTorrentState::Initializing(_)) {
        debug!("no need to start torrent anymore, as it switched state from initializing");
        return Ok(());
    }

    g.state = ManagedTorrentState::Paused(paused);
    t.state_change_notify.notify_waiters();
    let (peer_rx, start_paused) = match request {
        Some(request) => (request.peer_rx, request.start_paused),
        None => (None, true),
    };
    start_locked(t, peer_rx, start_paused, session, Some(g), token)
}

fn start_paused_torrent(
    t: &Arc<ManagedTorrent>,
    mut g: LockedGuard<'_>,
    peer_rx: Option<PeerStream>,
    start_paused: bool,
    token: CancellationToken,
) -> anyhow::Result<()> {
    if start_paused {
        return Ok(());
    }
    let paused = g.state.take().assert_paused();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let live = match TorrentStateLive::new(paused, tx, token.clone()) {
        Ok(live) => live,
        Err(error) => {
            let result = anyhow::anyhow!("{error:#}");
            g.state = ManagedTorrentState::Error(error);
            t.state_change_notify.notify_waiters();
            return Err(result);
        }
    };
    g.state = ManagedTorrentState::Live(live.clone());
    t.state_change_notify.notify_waiters();

    spawn_fatal_errors_receiver(t, rx, token);
    if let Some(peer_rx) = peer_rx {
        spawn_peer_adder(&live, peer_rx);
    }
    Ok(())
}

fn restart_after_error<'a>(
    t: &'a Arc<ManagedTorrent>,
    mut g: LockedGuard<'a>,
    peer_rx: Option<PeerStream>,
    start_paused: bool,
    session: Arc<Session>,
    token: CancellationToken,
) -> anyhow::Result<()> {
    let metadata = t.metadata.load_full().context(
        "the torrent has no metadata, it could not be restored: remove it and add it again",
    )?;
    let initializing = Arc::new(TorrentStateInitializing::new(
        t.shared.clone(),
        metadata.clone(),
        g.only_files.clone(),
        t.shared
            .storage_factory
            .create_and_init(t.shared(), &metadata)?,
        true,
    ));
    g.state = ManagedTorrentState::Initializing(initializing.clone());
    t.state_change_notify.notify_waiters();

    // Recurse.
    start_locked(t, peer_rx, start_paused, session, Some(g), token)
}

fn spawn_fatal_errors_receiver(
    state: &Arc<ManagedTorrent>,
    rx: tokio::sync::oneshot::Receiver<anyhow::Error>,
    token: CancellationToken,
) {
    let span = state.shared.span.clone();
    let id = state.shared.id;
    let info_hash = state.shared.info_hash;
    let state = Arc::downgrade(state);
    spawn_with_cancel::<&'static str>(
        debug_span!(parent: span, "fatal_errors_receiver"),
        "fatal_errors_receiver",
        token,
        async move {
            let e = match rx.await {
                Ok(e) => e,
                Err(_) => return Ok(()),
            };
            if let Some(state) = state.upgrade() {
                state.stop_with_error(e);
            } else {
                warn!(
                    ?id,
                    ?info_hash,
                    "tried to stop the torrent with error, but couldn't upgrade the arc"
                );
            }
            Ok(())
        },
    );
}

fn spawn_peer_adder(live: &Arc<TorrentStateLive>, mut peer_rx: PeerStream) {
    live.spawn(
        debug_span!(parent: live.torrent().span.clone(), "external_peer_adder"),
        format!("[{}]external_peer_adder", live.shared.id),
        {
            let live = live.clone();
            async move {
                let live = {
                    let weak = Arc::downgrade(&live);
                    drop(live);
                    weak
                };

                loop {
                    match timeout(Duration::from_secs(5), peer_rx.next()).await {
                        Ok(Some(peer)) => {
                            trace!(?peer, "received peer");
                            let live = match live.upgrade() {
                                Some(live) => live,
                                None => return Ok(()),
                            };
                            live.add_swarm_peer(peer)?;
                        }
                        Ok(None) => {
                            debug!("peer_rx closed, closing peer adder");
                            return Ok(());
                        }
                        // If timeout, check if the torrent is live.
                        Err(_) if live.strong_count() == 0 => {
                            debug!("timed out waiting for peers, torrent isn't live, closing peer adder");
                            return Ok(());
                        }
                        Err(_) => continue,
                    }
                }
            }
        },
    );
}
