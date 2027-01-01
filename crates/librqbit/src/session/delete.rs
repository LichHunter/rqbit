use std::{collections::HashSet, path::Path};

use anyhow::Context;
use tracing::{debug, error, info, warn};

use super::{Session, TorrentId};
use crate::{
    FileInfos,
    session::TorrentIdOrHash,
    storage::TorrentStorage,
    torrent_state::{ManagedTorrentHandle, ManagedTorrentState},
};

pub(crate) fn remove_files_and_dirs(infos: &FileInfos, files: &dyn TorrentStorage) {
    let mut all_dirs = HashSet::new();
    for (id, fi) in infos.iter().enumerate() {
        if fi.attrs.padding {
            continue;
        }
        let mut fname = &*fi.relative_filename;
        if fi.attrs.symlink {
            // Remove the link itself, never its target (BEP 47).
            if let Err(e) = files.remove_symlink(id, fname) {
                warn!(?fi.relative_filename, error=?e, "could not delete symlink");
            } else {
                debug!(?fi.relative_filename, "deleted the symlink")
            }
        } else if let Err(e) = files.remove_file(id, fname) {
            warn!(?fi.relative_filename, error=?e, "could not delete file");
        } else {
            debug!(?fi.relative_filename, "deleted the file")
        }
        while let Some(parent) = fname.parent() {
            if parent != Path::new("") {
                all_dirs.insert(parent);
            }
            fname = parent;
        }
    }

    let all_dirs = {
        let mut v = all_dirs.into_iter().collect::<Vec<_>>();
        v.sort_unstable_by_key(|p| std::cmp::Reverse(p.as_os_str().len()));
        v
    };
    for dir in all_dirs {
        if let Err(e) = files.remove_directory_if_empty(dir) {
            warn!("error removing {dir:?}: {e:#}");
        } else {
            debug!("removed {dir:?}")
        }
    }
}

impl Session {
    pub async fn delete(&self, id: TorrentIdOrHash, delete_files: bool) -> anyhow::Result<()> {
        if let Some(handle) = self.get(id) {
            self.stop_tracker_controls(&handle.info_hash()).await;
        }
        let id = match id {
            TorrentIdOrHash::Id(id) => id,
            hash => self
                .get(hash)
                .map(|handle| handle.id())
                .context("no such torrent in db")?,
        };
        let removed = self
            .db
            .write()
            .torrents
            .remove(&id)
            .with_context(|| format!("torrent with id {id} did not exist"))?;
        self.tracker_tiers.write().remove(&removed.info_hash());
        self.private_tracker_peers
            .write()
            .remove(&removed.info_hash());
        self.disabled_torrent_trackers
            .write()
            .remove(&removed.info_hash());

        if let Err(e) = removed.pause() {
            debug!("error pausing torrent before deletion: {e:#}")
        }

        // A torrent that could not be restored has no metadata, and no files that are known.
        let metadata = removed.metadata.load_full();

        let storage = take_storage(&removed, id).map(Ok).or_else(|| {
            metadata.as_ref().map(|metadata| {
                removed
                    .shared
                    .storage_factory
                    .create(removed.shared(), metadata)
            })
        });

        if let Some(p) = self.persistence.as_ref() {
            if let Err(e) = p.delete(id).await {
                error!(
                    ?id,
                    "error deleting torrent from persistence database: {e:#}"
                );
            } else {
                debug!(?id, "deleted torrent from persistence database")
            }
        }

        match (storage, metadata, delete_files) {
            (Some(Err(e)), _, true) => {
                return Err(e).context("torrent deleted, but could not delete files");
            }
            (Some(Ok(storage)), Some(metadata), true) => {
                debug!("will delete files");
                remove_files_and_dirs(&metadata.file_infos, &storage);
                if removed.shared().options.output_folder != self.output_folder
                    && let Err(e) = storage.remove_directory_if_empty(Path::new(""))
                {
                    warn!(
                        ?id,
                        "error removing {:?}: {e:#}",
                        removed.shared().options.output_folder
                    )
                }
            }
            (_, _, true) => {
                warn!(?id, "no files to delete: the torrent has no metadata");
            }
            (_, _, false) => {
                debug!("not deleting files")
            }
        };

        info!(id, "deleted torrent");
        Ok(())
    }
}

/// Take the storage out of the state of a removed torrent, if the state has it.
fn take_storage(removed: &ManagedTorrentHandle, id: TorrentId) -> Option<Box<dyn TorrentStorage>> {
    removed.with_state_mut(|s| match s.take() {
        ManagedTorrentState::Initializing(p) => p.files.take().ok(),
        ManagedTorrentState::Paused(p) => Some(p.files),
        ManagedTorrentState::Live(l) => l
            .pause()
            // inspect_err not available in 1.75
            .map_err(|e| {
                warn!(?id, "error pausing torrent: {e:#}");
                e
            })
            .ok()
            .map(|p| p.files),
        _ => None,
    })
}
