use std::{
    collections::HashSet,
    net::SocketAddr,
    ops::ControlFlow,
    path::PathBuf,
    sync::{Arc, atomic::Ordering},
};

use anyhow::{Context, bail};
use arc_swap::ArcSwapOption;
use dht::Id20;
use futures::StreamExt;
use librqbit_core::{info_hash::InfoHashes, path_safety::folder_path};
use parking_lot::RwLock;
use tokio::sync::Notify;
use tracing::{debug, debug_span, info, trace, warn};

use super::{
    AddTorrentOptions, AddTorrentResponse, ListOnlyResponse, Session, TorrentId,
    add::InternalAddResult, magnet::magnet_select_only_to_file_indices,
    peers::merge_two_optional_streams,
};
use crate::{
    ManagedTorrent, ManagedTorrentShared,
    file_info::FileInfo,
    merge_streams::merge_streams,
    session_persistence::SerializedTorrent,
    storage::{BoxStorageFactory, StorageFactoryExt, filesystem::FilesystemStorageFactory},
    torrent_state::{
        ManagedTorrentHandle, ManagedTorrentLocked, ManagedTorrentOptions, ManagedTorrentState,
        TorrentMetadata, WebSeeds, initializing::TorrentStateInitializing,
    },
    type_aliases::{PeerStream, SwarmPeer},
};

fn compute_only_files_regex(
    file_infos: &[FileInfo],
    filename_re: &str,
) -> anyhow::Result<Vec<usize>> {
    let filename_re = regex::Regex::new(filename_re).context("filename regex is incorrect")?;
    let mut only_files = Vec::new();
    for (idx, fi) in file_infos.iter().enumerate() {
        if filename_re.is_match(fi.relative_filename.to_str().unwrap()) {
            only_files.push(idx);
        }
    }
    if only_files.is_empty() {
        bail!("none of the filenames match the given regex")
    }
    Ok(only_files)
}

fn compute_only_files(
    file_infos: &[FileInfo],
    only_files: Option<Vec<usize>>,
    only_files_regex: Option<String>,
    list_only: bool,
) -> anyhow::Result<Option<Vec<usize>>> {
    match (only_files, only_files_regex) {
        (Some(_), Some(_)) => {
            bail!("only_files and only_files_regex are mutually exclusive");
        }
        (Some(mut only_files), None) => {
            let total_files = file_infos.len();
            for id in only_files.iter().copied() {
                if id >= total_files {
                    bail!("file id {} is out of range", id);
                }
            }
            only_files.sort_unstable();
            only_files.dedup();
            Ok(Some(only_files))
        }
        (None, Some(filename_re)) => {
            let only_files = compute_only_files_regex(file_infos, &filename_re)?;
            for (idx, fi) in file_infos.iter().enumerate() {
                if !only_files.contains(&idx) {
                    continue;
                }
                if !list_only {
                    info!(filename=?fi.relative_filename, "will download");
                }
            }
            Ok(Some(only_files))
        }
        (None, None) => Ok(None),
    }
}

fn union_file_selection(
    current: Option<Vec<usize>>,
    additional: Option<Vec<usize>>,
    total_files: usize,
) -> Option<HashSet<usize>> {
    let mut selected: HashSet<usize> = current?.into_iter().collect();
    selected.extend(additional.unwrap_or_else(|| (0..total_files).collect()));
    return Some(selected);
}

/// The metadata of a torrent about to be added, and where its peers come from.
struct ResolvedMetadata {
    metadata: TorrentMetadata,
    info_hashes: InfoHashes,
    /// The session key of the torrent. It changes (once) if a magnet with only a `btmh`
    /// resolves to a hybrid torrent: then the v1 hash becomes the key.
    info_hash: Id20,
    peer_rx: Option<PeerStream>,
    seen_peers: Vec<SocketAddr>,
    /// Peers found while resolving a magnet, for a peer stream that has to be made again.
    resolved_peers: Vec<SwarmPeer>,
}

/// A torrent that is about to be put in the session.
struct NewTorrent {
    id: TorrentId,
    info_hash: Id20,
    info_hashes: InfoHashes,
    trackers: Vec<url::Url>,
    web_seeds: Vec<url::Url>,
    storage_factory: BoxStorageFactory,
    magnet_name: Option<String>,
    output_folder: PathBuf,
    only_files: Option<Vec<usize>>,
    metadata: TorrentMetadata,
}

fn select_only_files(
    metadata: &TorrentMetadata,
    only_files: Option<Vec<usize>>,
    only_files_regex: Option<String>,
    only_files_from_magnet_so: bool,
    list_only: bool,
) -> anyhow::Result<Option<Vec<usize>>> {
    let only_files = match only_files {
        Some(so) if only_files_from_magnet_so => {
            Some(magnet_select_only_to_file_indices(metadata, so)?)
        }
        other => other,
    };
    compute_only_files(
        &metadata.file_infos,
        only_files,
        only_files_regex,
        list_only,
    )
}

/// The folder a torrent is put in, from the name of the torrent (or of its magnet link, or
/// of its longest file). The name comes from whoever made the torrent: it is held to the same
/// rules as the names of the files, so it can't leave the download folder, or be a name that
/// the platform can't create.
pub(crate) fn folder_for_name(name: &str) -> anyhow::Result<PathBuf> {
    folder_path(name, cfg!(windows)).context("path traversal in torrent name detected")
}

impl Session {
    pub(super) async fn add_torrent_internal(
        self: &Arc<Self>,
        add_res: InternalAddResult,
        mut opts: AddTorrentOptions,
    ) -> anyhow::Result<AddTorrentResponse> {
        let InternalAddResult {
            info_hashes,
            metadata,
            trackers,
            tracker_tiers,
            web_seeds,
            name,
            only_files_from_magnet_so,
        } = add_res;
        let info_hash = info_hashes.primary();

        let add_lock = self.add_lock_for(info_hash);
        let _add_guard = add_lock.lock().await;
        if !opts.list_only
            && let Some(handle) = self.find_by_info_hashes(&info_hashes)
        {
            return self
                .already_managed_response(
                    handle,
                    opts.only_files,
                    opts.only_files_regex,
                    only_files_from_magnet_so,
                )
                .await;
        }

        let private = metadata.as_ref().is_some_and(|m| m.private);
        self.register_tracker_state(info_hash, tracker_tiers, opts.disable_trackers, private);

        let resolved = match metadata {
            Some(metadata) => ResolvedMetadata {
                metadata,
                info_hashes,
                info_hash,
                peer_rx: None,
                seen_peers: Vec::new(),
                resolved_peers: Vec::new(),
            },
            None => {
                self.resolve_unmanaged_metadata(info_hash, info_hashes, &trackers, &opts)
                    .await?
            }
        };
        let ResolvedMetadata {
            metadata,
            info_hashes,
            info_hash,
            peer_rx,
            seen_peers,
            resolved_peers,
        } = resolved;

        trace!(
            name = ?metadata.name,
            version = ?info_hashes.version(),
            files = metadata.file_infos.len(),
            "Torrent metadata"
        );

        let only_files = select_only_files(
            &metadata,
            opts.only_files.take(),
            opts.only_files_regex.take(),
            only_files_from_magnet_so,
            opts.list_only,
        )?;
        let output_folder = self.resolve_output_folder(
            opts.output_folder.take(),
            opts.sub_folder.take(),
            &metadata,
            name.as_deref(),
        )?;

        if opts.list_only {
            return Ok(AddTorrentResponse::ListOnly(ListOnlyResponse {
                info_hash,
                info_hashes,
                metadata: Arc::new(metadata),
                only_files,
                output_folder,
                seen_peers,
            }));
        }

        let storage_factory = opts
            .storage_factory
            .take()
            .or_else(|| self.default_storage_factory.as_ref().map(|f| f.clone_box()))
            .unwrap_or_else(|| FilesystemStorageFactory::default().boxed());

        let id = self.next_torrent_id(opts.preferred_id).await?;

        let _permit = self.spawner.semaphore().acquire_owned().await?;

        let new_torrent = NewTorrent {
            id,
            info_hash,
            info_hashes,
            trackers,
            web_seeds,
            storage_factory,
            magnet_name: name,
            output_folder,
            only_files,
            metadata,
        };
        self.insert_and_start(new_torrent, &opts, peer_rx, resolved_peers)
            .await
    }

    /// Put the torrent in the session, persist it and start it.
    async fn insert_and_start(
        self: &Arc<Self>,
        new_torrent: NewTorrent,
        opts: &AddTorrentOptions,
        peer_rx: Option<PeerStream>,
        resolved_peers: Vec<SwarmPeer>,
    ) -> anyhow::Result<AddTorrentResponse> {
        let id = new_torrent.id;
        let (managed_torrent, metadata) = match self.insert_managed_torrent(new_torrent, opts)? {
            ControlFlow::Break(response) => return Ok(response),
            ControlFlow::Continue(inserted) => inserted,
        };

        if let Some(p) = self.persistence.as_ref()
            && let Err(e) = p.store(id, &managed_torrent).await
        {
            self.db.write().torrents.remove(&id);
            return Err(e);
        }

        let _e = managed_torrent.shared.span.clone().entered();

        self.start_added_torrent(&managed_torrent, peer_rx, resolved_peers, opts.paused)?;

        if let Some(name) = &metadata.name {
            info!(?name, "added torrent");
        }

        Ok(AddTorrentResponse::Added(id, managed_torrent))
    }

    /// The lock that serializes adding torrents with the same session key.
    fn add_lock_for(&self, info_hash: Id20) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.torrent_add_locks.write();
        locks.retain(|_, lock| lock.strong_count() != 0);
        if let Some(lock) = locks.get(&info_hash).and_then(std::sync::Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(info_hash, Arc::downgrade(&lock));
        lock
    }

    fn register_tracker_state(
        &self,
        info_hash: Id20,
        tracker_tiers: Vec<Vec<url::Url>>,
        disable_trackers: bool,
        private: bool,
    ) {
        self.tracker_tiers.write().insert(
            info_hash,
            if disable_trackers {
                Vec::new()
            } else {
                tracker_tiers
            },
        );
        if disable_trackers {
            self.disabled_torrent_trackers.write().insert(info_hash);
        } else {
            self.disabled_torrent_trackers.write().remove(&info_hash);
        }
        if private {
            self.private_tracker_peers
                .write()
                .insert(info_hash, HashSet::new());
        }
    }

    /// Fetch the metadata of a magnet from its peers.
    async fn resolve_unmanaged_metadata(
        self: &Arc<Self>,
        info_hash: Id20,
        info_hashes: InfoHashes,
        trackers: &[url::Url],
        opts: &AddTorrentOptions,
    ) -> anyhow::Result<ResolvedMetadata> {
        let peer_rx = self
            .make_peer_rx(
                info_hash,
                info_hashes,
                trackers.to_vec(),
                !opts.paused && !opts.list_only,
                opts.force_tracker_interval,
                opts.initial_peers.clone().unwrap_or_default(),
                false,
            )
            .context("no known way to resolve peers (no DHT, no trackers, no initial_peers)")?;
        let resolved_magnet = self
            .resolve_magnet(&info_hashes, peer_rx, trackers, opts.peer_opts)
            .await?;
        let resolved_hashes = resolved_magnet.info_hashes;

        // Add back seen_peers into the peer stream, as we consumed some peers
        // while resolving the magnet.
        let seen_peers = resolved_magnet.seen_peers.iter().map(|p| p.addr).collect();
        let resolved_info_hash = resolved_hashes.primary();
        let rekeyed = resolved_info_hash != info_hash;
        if rekeyed {
            // A `btmh`-only magnet was resolving under the truncated v2 hash, and
            // the metadata is a hybrid: the torrent is now keyed by its v1 hash,
            // same as when its `.torrent` is added. What was keyed by the old hash
            // moves, and the old swarm's tracker, DHT and LSD streams are dropped:
            // new ones are started under the new key. The peers seen are kept.
            debug!(
                old = ?info_hash,
                new = ?resolved_info_hash,
                "magnet resolved to a hybrid torrent, switching to its v1 hash"
            );
            self.rekey_unmanaged_torrent(info_hash, resolved_info_hash)
                .await;
        }
        // The magnet searched the swarms of the ids it had. If the metadata has
        // another one (a `btih` magnet of a hybrid torrent: it has the v2 swarm
        // too), the peer sources are made again for all of them.
        let new_swarms = resolved_hashes.protocol_ids() != info_hashes.protocol_ids();
        let (peer_rx, resolved_peers) = self
            .peer_rx_after_resolve(
                resolved_info_hash,
                resolved_magnet.metadata.private,
                rekeyed || new_swarms,
                resolved_magnet.peer_rx,
                resolved_magnet.seen_peers,
            )
            .await;
        Ok(ResolvedMetadata {
            metadata: resolved_magnet.metadata,
            info_hashes: resolved_hashes,
            info_hash: resolved_info_hash,
            peer_rx,
            seen_peers,
            resolved_peers,
        })
    }

    /// The peer stream to start a resolved magnet with, and the peers to add to a stream that
    /// has to be made again.
    async fn peer_rx_after_resolve(
        &self,
        key: Id20,
        private: bool,
        swarms_changed: bool,
        magnet_peer_rx: PeerStream,
        seen_peers: Vec<SwarmPeer>,
    ) -> (Option<PeerStream>, Vec<SwarmPeer>) {
        if private {
            drop(magnet_peer_rx);
            self.stop_tracker_controls(&key).await;
            self.private_tracker_peers
                .write()
                .insert(key, HashSet::new());
            (None, Vec::new())
        } else if swarms_changed {
            // `make_peer_rx_managed_torrent` starts the new streams.
            drop(magnet_peer_rx);
            self.stop_tracker_controls(&key).await;
            (None, seen_peers)
        } else {
            let merged = merge_streams(magnet_peer_rx, futures::stream::iter(seen_peers)).boxed();
            (Some(merged), Vec::new())
        }
    }

    fn resolve_output_folder(
        &self,
        output_folder: Option<String>,
        sub_folder: Option<String>,
        metadata: &TorrentMetadata,
        magnet_name: Option<&str>,
    ) -> anyhow::Result<PathBuf> {
        Ok(match (output_folder, sub_folder) {
            (None, None) => self.output_folder.join(
                self.get_default_subfolder_for_torrent(metadata, magnet_name)?
                    .unwrap_or_default(),
            ),
            (Some(o), None) => PathBuf::from(o),
            (Some(_), Some(_)) => {
                bail!("you can't provide both output_folder and sub_folder")
            }
            (None, Some(s)) => self.output_folder.join(s),
        })
    }

    fn get_default_subfolder_for_torrent(
        &self,
        metadata: &TorrentMetadata,
        magnet_name: Option<&str>,
    ) -> anyhow::Result<Option<PathBuf>> {
        let files = metadata
            .file_infos
            .iter()
            .map(|fi| (fi.relative_filename.clone(), fi.len))
            .collect::<Vec<(PathBuf, u64)>>();
        if files.len() < 2 {
            return Ok(None);
        }

        if let Some(name) = metadata.name.as_deref()
            && !name.is_empty()
        {
            return Ok(Some(folder_for_name(name)?));
        };
        if let Some(name) = magnet_name {
            return Ok(Some(folder_for_name(name)?));
        }
        // Let the subfolder name be the longest filename
        let longest = files
            .iter()
            .max_by_key(|(_, l)| l)
            .unwrap()
            .0
            .file_stem()
            .context("can't determine longest filename")?;
        Ok::<_, anyhow::Error>(Some(folder_for_name(&longest.to_string_lossy())?))
    }

    async fn next_torrent_id(&self, preferred_id: Option<usize>) -> anyhow::Result<TorrentId> {
        if let Some(id) = preferred_id {
            return Ok(id);
        }
        if let Some(p) = self.persistence.as_ref() {
            return p.next_id().await;
        }
        Ok(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    fn managed_torrent_options(
        &self,
        opts: &AddTorrentOptions,
        output_folder: PathBuf,
    ) -> ManagedTorrentOptions {
        let peer_opts = self.merge_peer_opts(opts.peer_opts);
        ManagedTorrentOptions {
            enable_fast: opts.enable_fast,
            enable_holepunch: opts.enable_holepunch,
            super_seeding: opts.super_seeding,
            choke: opts.choke.unwrap_or(self.choke),
            force_tracker_interval: opts.force_tracker_interval,
            peer_connect_timeout: peer_opts.connect_timeout,
            peer_read_write_timeout: peer_opts.read_write_timeout,
            peer_keep_alive_interval: peer_opts.keep_alive_interval,
            peer_idle_timeout: peer_opts.idle_timeout,
            peer_encryption: peer_opts.encryption,
            allow_overwrite: opts.overwrite,
            output_folder,
            ratelimits: opts.ratelimits,
            initial_peers: opts.initial_peers.clone().unwrap_or_default(),
            peer_limit: opts.peer_limit.or(self.peer_limit),
            #[cfg(feature = "disable-upload")]
            _disable_upload: self._disable_upload,
        }
    }

    /// Put the torrent in the database, unless the session already has it (or its id).
    #[allow(clippy::type_complexity)]
    fn insert_managed_torrent(
        self: &Arc<Self>,
        new_torrent: NewTorrent,
        opts: &AddTorrentOptions,
    ) -> anyhow::Result<ControlFlow<AddTorrentResponse, (ManagedTorrentHandle, Arc<TorrentMetadata>)>>
    {
        let NewTorrent {
            id,
            info_hash,
            info_hashes,
            trackers,
            web_seeds,
            storage_factory,
            magnet_name,
            output_folder,
            only_files,
            metadata,
        } = new_torrent;
        let mut g = self.db.write();
        if let Some((id, handle)) = g.torrents.iter().find_map(|(eid, t)| {
            if t.info_hashes().overlaps(&info_hashes) || *eid == id {
                Some((*eid, t.clone()))
            } else {
                None
            }
        }) {
            return Ok(ControlFlow::Break(AddTorrentResponse::AlreadyManaged(
                id, handle,
            )));
        }

        let span = debug_span!(parent: self.rs(), "torrent", id);
        let metadata = Arc::new(metadata);
        let minfo = Arc::new(ManagedTorrentShared {
            id,
            span,
            info_hash,
            info_hashes,
            trackers: trackers.into_iter().collect(),
            web_seeds: WebSeeds::new(web_seeds),
            spawner: self.spawner.clone(),
            peer_id: self.peer_id,
            storage_factory,
            options: self.managed_torrent_options(opts, output_folder),
            connector: self.connector.clone(),
            session: Arc::downgrade(self),
            magnet_name,
            client_name_and_version: self.client_name_and_version.clone(),
        });

        let initializing = Arc::new(TorrentStateInitializing::new(
            minfo.clone(),
            metadata.clone(),
            only_files.clone(),
            self.spawner
                .block_in_place(|| minfo.storage_factory.create_and_init(&minfo, &metadata))?,
            false,
        ));
        let handle = Arc::new(ManagedTorrent {
            locked: RwLock::new(ManagedTorrentLocked {
                paused: opts.paused,
                paused_by_shutdown: false,
                state: ManagedTorrentState::Initializing(initializing),
                only_files,
            }),
            state_change_notify: Notify::new(),
            pending_start: Default::default(),
            shared: minfo,
            metadata: ArcSwapOption::new(Some(metadata.clone())),
        });

        g.add_torrent(handle.clone(), id);
        Ok(ControlFlow::Continue((handle, metadata)))
    }

    /// Lists a persisted torrent that could not be restored, in the error state, with the
    /// reason. It has no metadata. Nothing is persisted for it, so the stored entry stays as it
    /// was and the next start tries again; the user can also remove it.
    pub(super) fn insert_failed_restore(
        self: &Arc<Self>,
        id: TorrentId,
        stored: &SerializedTorrent,
        error: anyhow::Error,
    ) {
        let info_hashes = stored.info_hashes();
        let info_hash = info_hashes.primary();
        let opts = AddTorrentOptions {
            paused: true,
            ..Default::default()
        };
        let shared = Arc::new(ManagedTorrentShared {
            id,
            span: debug_span!(parent: self.rs(), "torrent", id),
            info_hash,
            info_hashes,
            trackers: stored
                .trackers()
                .filter_map(|tracker| url::Url::parse(tracker).ok())
                .collect(),
            // It has no metadata, so its web seeds can't be changed either.
            web_seeds: WebSeeds::new(Vec::new()),
            spawner: self.spawner.clone(),
            peer_id: self.peer_id,
            storage_factory: FilesystemStorageFactory::default().boxed(),
            options: self.managed_torrent_options(&opts, stored.output_folder().to_owned()),
            connector: self.connector.clone(),
            session: Arc::downgrade(self),
            magnet_name: None,
            client_name_and_version: self.client_name_and_version.clone(),
        });
        let handle = Arc::new(ManagedTorrent {
            locked: RwLock::new(ManagedTorrentLocked {
                paused: true,
                paused_by_shutdown: false,
                state: ManagedTorrentState::Error(error),
                only_files: stored.only_files().map(<[usize]>::to_vec),
            }),
            state_change_notify: Notify::new(),
            pending_start: Default::default(),
            shared,
            metadata: ArcSwapOption::empty(),
        });
        let mut db = self.db.write();
        if db.torrents.contains_key(&id)
            || db
                .torrents
                .values()
                .any(|t| t.info_hashes().overlaps(&info_hashes))
        {
            warn!(
                id,
                "not listing a failed restore: the id or the torrent is taken"
            );
            return;
        }
        db.add_torrent(handle, id);
    }

    fn start_added_torrent(
        self: &Arc<Self>,
        managed_torrent: &ManagedTorrentHandle,
        peer_rx: Option<PeerStream>,
        resolved_peers: Vec<SwarmPeer>,
        paused: bool,
    ) -> anyhow::Result<()> {
        let peer_rx = peer_rx.or_else(|| {
            return if !paused {
                self.make_peer_rx_managed_torrent(managed_torrent, true)
            } else {
                None
            };
        });
        let peer_rx = if resolved_peers.is_empty() {
            peer_rx
        } else {
            merge_two_optional_streams(peer_rx, Some(futures::stream::iter(resolved_peers).boxed()))
        };
        managed_torrent
            .start(peer_rx, paused)
            .context("error starting torrent")
    }

    /// Find the managed torrent that shares any protocol id with `info_hashes`.
    fn find_by_info_hashes(&self, info_hashes: &InfoHashes) -> Option<ManagedTorrentHandle> {
        return self
            .db
            .read()
            .torrents
            .values()
            .find(|t| t.info_hashes().overlaps(info_hashes))
            .cloned();
    }

    /// The response for adding a torrent that is already in the session: only the file
    /// selection is merged.
    async fn already_managed_response(
        self: &Arc<Self>,
        handle: ManagedTorrentHandle,
        only_files: Option<Vec<usize>>,
        only_files_regex: Option<String>,
        only_files_from_magnet_so: bool,
    ) -> anyhow::Result<AddTorrentResponse> {
        let metadata = handle
            .metadata
            .load_full()
            .context("missing managed metadata")?;
        let additional = select_only_files(
            &metadata,
            only_files,
            only_files_regex,
            only_files_from_magnet_so,
            false,
        )?;
        if let Some(selected) =
            union_file_selection(handle.only_files(), additional, metadata.file_infos.len())
        {
            handle.wait_until_initialized().await?;
            self.update_only_files(&handle, &selected).await?;
        }
        return Ok(AddTorrentResponse::AlreadyManaged(handle.id(), handle));
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{folder_for_name, union_file_selection};

    #[test]
    fn the_folder_of_a_torrent_is_below_the_download_folder() {
        assert_eq!(folder_for_name("Album").unwrap(), PathBuf::from("Album"));
        assert_eq!(
            folder_for_name("a/b").unwrap(),
            PathBuf::from("a").join("b")
        );
        // Not a name on Windows, one everywhere else.
        if !cfg!(windows) {
            assert_eq!(folder_for_name("a:b").unwrap(), PathBuf::from("a:b"));
            assert_eq!(folder_for_name("CON").unwrap(), PathBuf::from("CON"));
        }
        for bad in ["..", ".", "../x", "a/..", "/etc", "a//b", "./a", "a\0b", ""] {
            let error = folder_for_name(bad).expect_err(bad);
            assert!(
                format!("{error:#}").contains("path traversal in torrent name detected"),
                "{bad:?}: {error:#}"
            );
        }
    }

    #[test]
    fn duplicate_file_selection_is_a_union() {
        let actual = union_file_selection(Some(vec![2, 0]), Some(vec![1, 2]), 4).unwrap();
        assert_eq!(actual, [0, 1, 2].into_iter().collect());
        let empty = union_file_selection(Some(Vec::new()), Some(Vec::new()), 4).unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn whole_torrent_selection_never_shrinks() {
        assert!(union_file_selection(None, Some(vec![2]), 4).is_none());
        let actual = union_file_selection(Some(vec![2]), None, 4).unwrap();
        assert_eq!(actual, [0, 1, 2, 3].into_iter().collect());
    }
}
