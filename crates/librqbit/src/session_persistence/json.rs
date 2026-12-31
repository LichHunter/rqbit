use std::{
    any::TypeId,
    collections::HashMap,
    path::{Path, PathBuf},
};

use crate::{
    api::TorrentIdOrHash,
    bitv::{BitV, DiskBackedBitV},
    bitv_factory::BitVFactory,
    session::TorrentId,
    spawn_utils::BlockingSpawner,
    storage::filesystem::FilesystemStorageFactory,
    torrent_state::ManagedTorrentHandle,
    type_aliases::BF,
};
use anyhow::{Context, bail};
use async_trait::async_trait;
use futures::{StreamExt, stream::BoxStream};
use itertools::Itertools;
use librqbit_core::Id20;
use serde::{Deserialize, Serialize};
use std::io::Write;
use tokio::io::AsyncReadExt;
use tokio_util::task::TaskTracker;
use tracing::{debug, trace, warn};

use super::{SerializedTorrent, SessionPersistenceStore};

/// Writes `contents` to `path` so that `path` holds either what it held before or all of
/// `contents`, never a part of it, whatever happens to the caller meanwhile.
///
/// The whole write is one blocking task on `tasks`, so dropping the returned future (the
/// session stopping) cannot cut it between two steps, and `TaskTracker::wait` waits for it. The
/// bytes go to a sibling `.tmp` file that is renamed over `path` once written, so a crash cannot
/// leave a partial file either. Writing in place (open with truncate, then write) leaves an
/// empty file when interrupted between the two, which a restart reads as "no torrent bytes".
async fn write_atomically(
    tasks: &TaskTracker,
    path: PathBuf,
    contents: impl AsRef<[u8]> + Send + 'static,
) -> anyhow::Result<()> {
    tasks
        .spawn_blocking(move || write_atomically_blocking(&path, contents.as_ref()))
        .await
        .context("the write task did not finish")?
}

fn write_atomically_blocking(path: &Path, contents: &[u8]) -> anyhow::Result<()> {
    let mut tmp_path = path.as_os_str().to_owned();
    tmp_path.push(".tmp");
    let tmp_path = PathBuf::from(tmp_path);
    let result = (|| {
        let mut tmp = std::fs::File::create(&tmp_path)
            .with_context(|| format!("error creating {tmp_path:?}"))?;
        tmp.write_all(contents)
            .with_context(|| format!("error writing {tmp_path:?}"))?;
        tmp.sync_all()
            .with_context(|| format!("error syncing {tmp_path:?}"))?;
        drop(tmp);
        std::fs::rename(&tmp_path, path)
            .with_context(|| format!("error renaming {tmp_path:?} to {path:?}"))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    result
}

#[derive(Serialize, Deserialize, Default)]
struct SerializedSessionDatabase {
    torrents: HashMap<usize, SerializedTorrent>,
}

pub struct JsonSessionPersistenceStore {
    output_folder: PathBuf,
    db_filename: PathBuf,
    db_content: tokio::sync::RwLock<SerializedSessionDatabase>,
    spawner: BlockingSpawner,
    /// Where the writes run: the session waits for them when it stops.
    tasks: TaskTracker,
}

impl std::fmt::Debug for JsonSessionPersistenceStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "JSON database: {:?}", self.output_folder)
    }
}

impl JsonSessionPersistenceStore {
    pub async fn new(
        output_folder: PathBuf,
        spawner: BlockingSpawner,
        tasks: TaskTracker,
    ) -> anyhow::Result<Self> {
        let db_filename = output_folder.join("session.json");
        tokio::fs::create_dir_all(&output_folder)
            .await
            .with_context(|| {
                format!("couldn't create directory {output_folder:?} for session storage")
            })?;

        let db = match tokio::fs::File::open(&db_filename).await {
            Ok(f) => {
                let mut buf = Vec::new();
                let mut rdr = tokio::io::BufReader::new(f);
                rdr.read_to_end(&mut buf).await?;

                serde_json::from_reader(&buf[..]).context("error deserializing session database")?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Default::default(),
            Err(e) => {
                return Err(e).context(format!("error opening session file {db_filename:?}"));
            }
        };

        Ok(Self {
            db_filename,
            output_folder,
            db_content: tokio::sync::RwLock::new(db),
            spawner,
            tasks,
        })
    }

    async fn to_hash(&self, id: TorrentIdOrHash) -> anyhow::Result<Id20> {
        match id {
            TorrentIdOrHash::Id(id) => self
                .db_content
                .read()
                .await
                .torrents
                .get(&id)
                .map(|v| *v.info_hash())
                .context("not found"),
            TorrentIdOrHash::Hash(h) => Ok(h),
            // Files are keyed by the primary hash: find the torrent with that v2 hash, or, for a
            // torrent without a v1 hash, it is the truncated v2 hash.
            TorrentIdOrHash::HashV2(h) => Ok(self
                .db_content
                .read()
                .await
                .torrents
                .values()
                .find(|v| v.info_hash_v2 == Some(h))
                .map(|v| v.info_hash)
                .unwrap_or_else(|| h.truncate_for_dht())),
        }
    }

    async fn flush(&self) -> anyhow::Result<()> {
        // we don't need the write lock technically, but we need to stop concurrent modifications
        let db_content = self.db_content.write().await;
        let mut buf = Vec::new();
        serde_json::to_writer(&mut buf, &*db_content).context("error serializing")?;
        trace!(filename=?self.db_filename, "serialized DB as JSON");

        write_atomically(&self.tasks, self.db_filename.clone(), buf)
            .await
            .context("error writing the session database")?;
        trace!(filename=?self.db_filename, "wrote persistence");
        Ok(())
    }

    fn torrent_bytes_filename(&self, info_hash: &Id20) -> PathBuf {
        self.output_folder.join(format!("{info_hash:?}.torrent"))
    }

    fn bitv_filename(&self, info_hash: &Id20) -> PathBuf {
        self.output_folder.join(format!("{info_hash:?}.bitv"))
    }

    async fn update_db(
        &self,
        id: TorrentId,
        torrent: &ManagedTorrentHandle,
        write_torrent_file: bool,
    ) -> anyhow::Result<()> {
        if !torrent
            .shared
            .storage_factory
            .is_type_id(TypeId::of::<FilesystemStorageFactory>())
        {
            bail!("storages other than FilesystemStorageFactory are not supported");
        }

        let torrent_bytes = torrent
            .metadata
            .load()
            .as_ref()
            .map(|i| i.torrent_bytes.clone())
            .unwrap_or_default();

        if write_torrent_file && !torrent_bytes.is_empty() {
            let torrent_bytes_file = self.torrent_bytes_filename(&torrent.info_hash());
            if let Err(e) =
                write_atomically(&self.tasks, torrent_bytes_file.clone(), torrent_bytes).await
            {
                warn!(error=?e, file=?torrent_bytes_file, "error writing torrent bytes")
            }
        }

        // The entry is made with the lock held: of two writes of the same torrent, the one that
        // takes the lock last has seen the state that is newest (a web seed that was added
        // meanwhile is not written over with the list from before).
        {
            let mut db = self.db_content.write().await;
            let st = SerializedTorrent {
                trackers: torrent
                    .shared()
                    .trackers
                    .iter()
                    .map(|u| u.to_string())
                    .collect(),
                web_seeds: torrent
                    .shared()
                    .web_seeds
                    .urls()
                    .iter()
                    .map(|u| u.to_string())
                    .collect(),
                // The whole list: what the user removed must not come back from the `.torrent`
                // file or the magnet link. (A torrent that could not be restored has no list
                // of its own: it has none, and must not hide what the file lists.)
                web_seeds_exclusive: torrent.metadata.load().is_some(),
                info_hash: torrent.info_hash(),
                info_hash_v2: torrent.info_hashes().v2(),
                // we don't serialize this here, but to a file instead.
                torrent_bytes: Default::default(),
                only_files: torrent.only_files().clone(),
                is_paused: torrent.is_paused_by_user(),
                output_folder: torrent.shared().options.output_folder.clone(),
                torrent_file_problem: None,
            };
            db.torrents.insert(id, st);
        }
        self.flush().await?;

        Ok(())
    }
}

#[async_trait::async_trait]
impl BitVFactory for JsonSessionPersistenceStore {
    async fn load(&self, id: TorrentIdOrHash) -> anyhow::Result<Option<Box<dyn BitV>>> {
        let h = self.to_hash(id).await?;
        let filename = self.bitv_filename(&h);
        match DiskBackedBitV::new(filename, self.spawner.clone()).await {
            Ok(bitv) => Ok(Some(bitv.into_dyn())),
            Err(e) => {
                if let Some(e) = e.downcast_ref::<std::io::Error>()
                    && matches!(e.kind(), std::io::ErrorKind::NotFound)
                {
                    return Ok(None);
                }
                return Err(e);
            }
        }
    }

    async fn clear(&self, id: TorrentIdOrHash) -> anyhow::Result<()> {
        let h = self.to_hash(id).await?;
        let filename = self.bitv_filename(&h);
        tokio::fs::remove_file(&filename)
            .await
            .with_context(|| format!("error removing {filename:?}"))
    }

    async fn store_initial_check(
        &self,
        id: TorrentIdOrHash,
        b: BF,
    ) -> anyhow::Result<Box<dyn BitV>> {
        let h = self.to_hash(id).await?;
        let filename = self.bitv_filename(&h);
        write_atomically(&self.tasks, filename.clone(), b.as_raw_slice().to_vec())
            .await
            .with_context(|| format!("error writing the bitfield to {filename:?}"))?;
        trace!(?filename, "stored initial check bitfield");
        Ok(DiskBackedBitV::new(filename.clone(), self.spawner.clone())
            .await
            .with_context(|| format!("error constructing MmapBitV from file {filename:?}"))?
            .into_dyn())
    }
}

#[async_trait]
impl SessionPersistenceStore for JsonSessionPersistenceStore {
    async fn next_id(&self) -> anyhow::Result<TorrentId> {
        Ok(self
            .db_content
            .read()
            .await
            .torrents
            .keys()
            .copied()
            .max()
            .map(|max| max + 1)
            .unwrap_or(0))
    }

    async fn delete(&self, id: TorrentId) -> anyhow::Result<()> {
        debug!(?id, "attempting to delete");
        // BIG NOTE: DO NOT inline this variable. Otherwise Rust doesn't drop the lock and it deadlocks
        // when calling flush - because let bindings prolong the duration.
        let removed = self.db_content.write().await.torrents.remove(&id);
        if let Some(t) = removed {
            debug!(?id, "deleted from in-memory db, flushing");
            self.flush().await?;
            for tf in [
                self.torrent_bytes_filename(&t.info_hash),
                self.bitv_filename(&t.info_hash),
            ] {
                if let Err(e) = tokio::fs::remove_file(&tf).await {
                    warn!(error=?e, filename=?tf, "error removing");
                } else {
                    debug!(filename=?tf, "removed");
                }
            }
        } else {
            bail!("error deleting: didn't find torrent id={id}")
        }

        Ok(())
    }

    async fn get(&self, id: TorrentId) -> anyhow::Result<SerializedTorrent> {
        let mut st = self
            .db_content
            .read()
            .await
            .torrents
            .get(&id)
            .cloned()
            .context("no torrent found")?;
        let mut buf = Vec::new();
        let torrent_bytes_filename = self.torrent_bytes_filename(&st.info_hash);
        let mut torrent_bytes_file = match tokio::fs::File::open(&torrent_bytes_filename).await {
            Ok(f) => f,
            Err(e) => {
                warn!(error=?e, filename=?torrent_bytes_filename, "error opening torrent bytes file");
                // A missing file is a magnet that was never resolved. Any other error is a file
                // that is there and cannot be used.
                if e.kind() != std::io::ErrorKind::NotFound {
                    st.torrent_file_problem =
                        Some(format!("could not open {torrent_bytes_filename:?}: {e}"));
                }
                return Ok(st);
            }
        };
        if let Err(e) = torrent_bytes_file.read_to_end(&mut buf).await {
            warn!(error=?e, filename=?torrent_bytes_filename, "error reading torrent bytes file");
            st.torrent_file_problem =
                Some(format!("could not read {torrent_bytes_filename:?}: {e}"));
        } else if buf.is_empty() {
            warn!(filename=?torrent_bytes_filename, "torrent bytes file is empty");
            st.torrent_file_problem = Some(format!("{torrent_bytes_filename:?} is empty"));
        } else {
            st.torrent_bytes = buf.into();
        }
        return Ok(st);
    }

    async fn stream_all(
        &self,
    ) -> anyhow::Result<BoxStream<'_, anyhow::Result<(TorrentId, SerializedTorrent)>>> {
        let all_ids = self
            .db_content
            .read()
            .await
            .torrents
            .keys()
            .copied()
            .collect_vec();
        Ok(futures::stream::iter(all_ids)
            .then(move |id| async move { self.get(id).await.map(move |st| (id, st)) })
            .boxed())
    }

    async fn store(&self, id: TorrentId, torrent: &ManagedTorrentHandle) -> anyhow::Result<()> {
        self.update_db(id, torrent, true).await
    }

    async fn update_metadata(
        &self,
        id: TorrentId,
        torrent: &ManagedTorrentHandle,
    ) -> anyhow::Result<()> {
        self.update_db(id, torrent, false).await
    }

    async fn update_web_seeds(
        &self,
        id: TorrentId,
        torrent: &ManagedTorrentHandle,
    ) -> anyhow::Result<()> {
        // The file has one entry per torrent, written whole.
        self.update_db(id, torrent, false).await
    }
}

#[cfg(test)]
mod tests {
    use tokio_util::task::TaskTracker;

    use super::write_atomically;

    #[tokio::test]
    async fn writes_the_contents_and_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let tasks = TaskTracker::new();
        let path = dir.path().join("a.torrent");
        write_atomically(&tasks, path.clone(), b"contents")
            .await
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"contents");
        assert!(!dir.path().join("a.torrent.tmp").exists());
    }

    #[tokio::test]
    async fn replaces_existing_contents() {
        let dir = tempfile::tempdir().unwrap();
        let tasks = TaskTracker::new();
        let path = dir.path().join("a.torrent");
        std::fs::write(&path, b"old").unwrap();
        write_atomically(&tasks, path.clone(), b"new contents")
            .await
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new contents");
    }

    #[tokio::test]
    async fn a_failed_write_keeps_the_previous_contents() {
        let dir = tempfile::tempdir().unwrap();
        let tasks = TaskTracker::new();
        let path = dir.path().join("a.torrent");
        std::fs::write(&path, b"old").unwrap();
        // A directory where the temp file must go makes the write fail.
        std::fs::create_dir(dir.path().join("a.torrent.tmp")).unwrap();
        write_atomically(&tasks, path.clone(), b"new contents")
            .await
            .unwrap_err();
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
    }

    /// The future of a write is dropped when the session is cancelled. The write must still be
    /// carried out, whole, and the tracker must wait for it: the file is never left empty or
    /// partial, which writing in several async steps (open with truncate, then write) allowed.
    #[tokio::test]
    async fn a_dropped_write_still_finishes_whole() {
        let dir = tempfile::tempdir().unwrap();
        let tasks = TaskTracker::new();
        let path = dir.path().join("a.torrent");
        std::fs::write(&path, vec![1u8; 1000]).unwrap();
        let new = vec![2u8; 256 * 1024];

        let mut write = Box::pin(write_atomically(&tasks, path.clone(), new.clone()));
        // The first poll hands the write to the tracker; the drop is after that.
        let _ = futures::poll!(write.as_mut());
        drop(write);

        tasks.close();
        tasks.wait().await;
        assert_eq!(std::fs::read(&path).unwrap(), new);
        assert!(!dir.path().join("a.torrent.tmp").exists());
    }
}
