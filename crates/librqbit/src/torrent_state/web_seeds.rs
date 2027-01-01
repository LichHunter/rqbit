//! The web seeds (BEP 19) of a torrent, which can be added and removed while it runs.
//!
//! The list and the workers that serve it are one thing, kept together under one lock, so that
//! a change to the list and the start or stop of its worker are never seen apart.
//!
//! # Locks
//!
//! The order is always `ManagedTorrent::locked`, then the list lock of [`WebSeeds`]; the list
//! lock is never held across an `.await`. A change takes `locked` for reading, so that the state
//! of the torrent cannot change while it decides whether to start a worker; starting the torrent
//! (`TorrentStateLive::new`) and pausing it take `locked` for writing, and the start reads the
//! list under it. So a change either comes before a start (the start finds the new list and
//! spawns the worker itself) or after it (the change sees a live torrent and spawns the worker):
//! it is never lost, and a torrent that is not live never has a worker.
//!
//! [`WebSeeds::changes`] serialises whole changes (the edit of the list and the write to the
//! session store), so that the store ends with what the list ends with.
//!
//! # Ids
//!
//! A web seed has an id that is never used again for the life of the torrent. The id makes the
//! made-up peer address that the pieces it reserves are kept under, so a worker that is going
//! away can never release the pieces of another that was added later at the same position.

use std::sync::Arc;

use librqbit_core::torrent_metainfo::MAX_WEB_SEEDS;
use parking_lot::Mutex;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::{
    create_torrent_file::{
        WebSeedRule,
        web_seeds::{diagnose, shown},
    },
    torrent_state::TorrentStateLive,
    web_seed::parse_web_seed,
    web_seed_status::WebSeedStatus,
};

#[cfg(test)]
mod tests;

/// Why a web seed could not be added to or removed from a torrent.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WebSeedError {
    /// Not a URL that any web seed can have: the same rules as for the `url-list` of a
    /// `.torrent` apply. `url` is as given, without any user name or password, and shortened.
    #[error("invalid web seed {url}: {rule}")]
    Invalid { url: String, rule: WebSeedRule },
    #[error("the torrent has {max} web seeds, which is the most it can have")]
    TooMany { max: usize },
    /// A torrent that could not be restored has no files to ask a web seed for.
    #[error("the torrent has no metadata, so its web seeds cannot be changed")]
    NotResolved,
}

/// A web seed URL as given by the user, checked and normalised by the rules of an added
/// torrent's `url-list` (see [`parse_web_seed`]): the scheme and host are lowercased, the fragment
/// is gone. Two spellings of the same URL are the same web seed.
pub(crate) fn check_web_seed(entry: &str) -> Result<Url, WebSeedError> {
    parse_web_seed(entry.as_bytes()).ok_or_else(|| WebSeedError::Invalid {
        url: shown(entry),
        rule: diagnose(entry),
    })
}

/// The identity of a web seed in its torrent: never used for another web seed of the same torrent,
/// not even after this one is removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct WebSeedId(usize);

impl WebSeedId {
    pub(crate) fn get(self) -> usize {
        self.0
    }
}

/// The task that gets pieces from one web seed, seen from the list.
pub(crate) struct WebSeedWorker {
    /// Ends the task: a child of the token of the live state, so pausing ends it too.
    cancel: CancellationToken,
    /// Cancelled when the task is gone, with the pieces it had reserved given back (the task's
    /// own drop guard, which runs after the guard of its reservations).
    finished: CancellationToken,
}

impl WebSeedWorker {
    pub(crate) fn new(cancel: CancellationToken, finished: CancellationToken) -> Self {
        Self { cancel, finished }
    }

    #[cfg(test)]
    pub(crate) fn is_running(&self) -> bool {
        !self.finished.is_cancelled()
    }
}

struct Entry {
    id: WebSeedId,
    url: Url,
    /// What is known about the web seed: made with it, shared with its worker (every run of it),
    /// and gone from the torrent's statistics with it when it is removed.
    status: Arc<WebSeedStatus>,
    /// The task of the live state that is running (or was, if the torrent was paused since).
    worker: Option<WebSeedWorker>,
}

struct List {
    entries: Vec<Entry>,
    /// The id of the next web seed that is added. Only ever goes up.
    next_id: usize,
}

/// What [`WebSeeds::remove`] took out of the list.
pub(crate) struct Removed {
    worker: Option<WebSeedWorker>,
}

impl Removed {
    /// Waits until the worker is gone and has given its pieces back (at once if it never ran).
    pub(crate) async fn stopped(self) {
        if let Some(worker) = self.worker {
            worker.finished.cancelled().await;
        }
    }
}

/// The web seeds of one torrent.
pub struct WebSeeds {
    list: Mutex<List>,
    changes: tokio::sync::Mutex<()>,
    /// Signalled when a web seed is added or removed, for those who wait on the statistics.
    changed: watch::Sender<()>,
}

impl WebSeeds {
    /// The web seeds a torrent starts with, in order. There are not more than
    /// [`MAX_WEB_SEEDS`], and each is there once (what `parse_web_seeds` makes).
    pub(crate) fn new(urls: Vec<Url>) -> Self {
        let entries: Vec<Entry> = urls
            .into_iter()
            .enumerate()
            .map(|(index, url)| Entry {
                id: WebSeedId(index),
                status: WebSeedStatus::new(index, &url),
                url,
                worker: None,
            })
            .collect();
        Self {
            list: Mutex::new(List {
                next_id: entries.len(),
                entries,
            }),
            changes: tokio::sync::Mutex::new(()),
            changed: watch::channel(()).0,
        }
    }

    /// The status of each web seed, in the order of [`Self::urls`].
    pub(crate) fn statuses(&self) -> Vec<Arc<WebSeedStatus>> {
        self.list
            .lock()
            .entries
            .iter()
            .map(|e| e.status.clone())
            .collect()
    }

    /// A receiver that is woken when a web seed is added or removed. Take it before looking at
    /// the list: a change after that is not missed.
    pub(crate) fn subscribe(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    /// The URLs, in the order they were added.
    pub fn urls(&self) -> Vec<Url> {
        self.list
            .lock()
            .entries
            .iter()
            .map(|e| e.url.clone())
            .collect()
    }

    /// The id and full URL of each web seed, in the order they were added. The API redacts the
    /// URL at its boundary; the engine and the session store use the full one.
    pub fn ids_and_urls(&self) -> Vec<(usize, Url)> {
        self.list
            .lock()
            .entries
            .iter()
            .map(|e| (e.id.get(), e.url.clone()))
            .collect()
    }

    pub fn len(&self) -> usize {
        self.list.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Held for the whole of a change of the list and the write of it to the session store.
    pub(crate) async fn changes(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.changes.lock().await
    }

    /// Starts a worker for each web seed: the torrent has become live.
    ///
    /// Called with the state of the torrent locked for writing, see the module docs.
    pub(crate) fn start_workers(&self, live: &Arc<TorrentStateLive>) {
        let mut list = self.list.lock();
        for entry in &mut list.entries {
            entry.worker = Some(live.spawn_web_seed(entry.id, &entry.url, entry.status.clone()));
        }
    }

    /// Adds a web seed: `Ok(false)` if the torrent has it already. A worker is started for it if
    /// `live` is given.
    ///
    /// Called with the state of the torrent locked (for reading at least), and `live` its live
    /// state if it has one, see the module docs.
    /// The id of the web seed and whether it was newly added: `(_, false)` with the existing id
    /// if the torrent has the URL already.
    pub(crate) fn add(
        &self,
        url: Url,
        live: Option<&Arc<TorrentStateLive>>,
    ) -> Result<(WebSeedId, bool), WebSeedError> {
        let mut list = self.list.lock();
        if let Some(entry) = list.entries.iter().find(|entry| entry.url == url) {
            return Ok((entry.id, false));
        }
        if list.entries.len() >= MAX_WEB_SEEDS {
            return Err(WebSeedError::TooMany { max: MAX_WEB_SEEDS });
        }
        let id = WebSeedId(list.next_id);
        list.next_id += 1;
        let status = WebSeedStatus::new(id.get(), &url);
        let worker = live.map(|live| live.spawn_web_seed(id, &url, status.clone()));
        list.entries.push(Entry {
            id,
            url,
            status,
            worker,
        });
        drop(list);
        self.changed.send_replace(());
        Ok((id, true))
    }

    /// Takes a web seed out of the list and tells its worker to end: `None` if the torrent does
    /// not have it. Wait for the worker with [`Removed::stopped`], without holding any lock.
    ///
    /// Called with the state of the torrent locked for reading at least.
    pub(crate) fn remove(&self, url: &Url) -> Option<Removed> {
        let mut list = self.list.lock();
        let position = list.entries.iter().position(|entry| &entry.url == url)?;
        let entry = list.entries.remove(position);
        if let Some(worker) = &entry.worker {
            worker.cancel.cancel();
        }
        drop(list);
        self.changed.send_replace(());
        Some(Removed {
            worker: entry.worker,
        })
    }

    /// Like [`Self::remove`], by the stable id rather than the URL: the API removes by id, so a
    /// client that only ever saw the redacted URL can still take a web seed out.
    pub(crate) fn remove_by_id(&self, id: usize) -> Option<Removed> {
        let mut list = self.list.lock();
        let position = list.entries.iter().position(|entry| entry.id.get() == id)?;
        let entry = list.entries.remove(position);
        if let Some(worker) = &entry.worker {
            worker.cancel.cancel();
        }
        drop(list);
        self.changed.send_replace(());
        Some(Removed {
            worker: entry.worker,
        })
    }

    /// How many workers are running.
    #[cfg(test)]
    pub(crate) fn running_workers(&self) -> usize {
        self.list
            .lock()
            .entries
            .iter()
            .filter(|entry| entry.worker.as_ref().is_some_and(WebSeedWorker::is_running))
            .count()
    }

    /// Waits until every worker that was started is gone.
    #[cfg(test)]
    pub(crate) async fn all_workers_stopped(&self) {
        let finished: Vec<CancellationToken> = self
            .list
            .lock()
            .entries
            .iter()
            .filter_map(|entry| entry.worker.as_ref().map(|worker| worker.finished.clone()))
            .collect();
        for token in finished {
            token.cancelled().await;
        }
    }

    /// The ids of the web seeds, in order.
    #[cfg(test)]
    pub(crate) fn ids(&self) -> Vec<WebSeedId> {
        self.list.lock().entries.iter().map(|e| e.id).collect()
    }
}
