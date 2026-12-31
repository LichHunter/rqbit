#![allow(clippy::needless_return)]

//! BEP 19 web seeds that are added to and removed from a torrent while it exists: what a
//! restart makes of the changed list, and what a torrent does when its last web seed is taken
//! away.
//!
//! Nothing here sleeps or polls: the tests wait on the server's own events
//! (`wait_for_requests`), on the end of a download, and on `Session::wait_for_restore`.

#[allow(dead_code)]
mod common;

use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, LocalSession, completed};
use librqbit::{
    AddTorrent, AddTorrentOptions, ListenerMode, ManagedTorrent, Session, SessionOptions,
    SessionPersistenceConfig, WebSeedError, api::TorrentIdOrHash,
};
use librqbit_protocol_test_support::{fixtures::TorrentFixture, web_seed::WebSeedServer};
use tempfile::TempDir;
use tokio::time::timeout;

const PIECE_LENGTH: usize = 16384;

fn web_seeds_of(handle: &ManagedTorrent) -> Vec<String> {
    return handle.web_seeds().iter().map(ToString::to_string).collect();
}

/// A session with a persistence folder that can be stopped and started again.
struct Persistent {
    downloads: PathBuf,
    persistence: PathBuf,
    _root: TempDir,
}

impl Persistent {
    fn new() -> Result<Self> {
        let root = TempDir::new()?;
        let downloads = root.path().join("downloads");
        let persistence = root.path().join("session");
        std::fs::create_dir_all(&downloads)?;
        std::fs::create_dir_all(&persistence)?;
        return Ok(Self {
            downloads,
            persistence,
            _root: root,
        });
    }

    async fn start(&self) -> Result<Arc<Session>> {
        let session = timeout(
            DEADLINE,
            Session::new_with_opts(
                self.downloads.clone(),
                SessionOptions {
                    dht: None,
                    persistence: Some(SessionPersistenceConfig::Json {
                        folder: Some(self.persistence.clone()),
                    }),
                    listen: None,
                    disable_trackers: true,
                    disable_local_service_discovery: true,
                    allow_local_web_seeds: true,
                    // One request per piece, as these tests count; batches are in
                    // `protocol_web_seeds_batch`.
                    web_seed: librqbit::WebSeedOptions {
                        max_batch_bytes: 0,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
        )
        .await
        .context("session initialization timed out")??;
        timeout(DEADLINE, session.wait_for_restore())
            .await
            .context("the restore did not finish")?;
        return Ok(session);
    }

    fn session_json(&self) -> PathBuf {
        return self.persistence.join("session.json");
    }

    async fn add_paused(
        &self,
        session: &Arc<Session>,
        fixture: &TorrentFixture,
    ) -> Result<Arc<ManagedTorrent>> {
        return session
            .add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    paused: true,
                    disable_trackers: true,
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .context("the torrent was not added");
    }
}

fn the_torrent(session: &Session, id: usize) -> Result<Arc<ManagedTorrent>> {
    return session
        .get(TorrentIdOrHash::Id(id))
        .context("the torrent is not listed after the restart");
}

fn fixture(name: &str, seed: u64) -> Result<TorrentFixture> {
    return TorrentFixture::single_file(name, seed, 4 * PIECE_LENGTH, PIECE_LENGTH);
}

// -------------------------------------------------------------------------------------------
// Persistence
// -------------------------------------------------------------------------------------------

/// A web seed that is added is there after a restart, and is used then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_added_web_seed_is_there_after_a_restart_and_is_used() -> Result<()> {
    let fixture = fixture("added.bin", 11)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let url = server.base_url(&[]);
    let saved = Persistent::new()?;

    let first = saved.start().await?;
    let handle = saved.add_paused(&first, &fixture).await?;
    let id = handle.id();
    ensure!(web_seeds_of(&handle).is_empty());
    ensure!(handle.add_web_seed(&url).await?);
    first.stop().await;

    let second = saved.start().await?;
    let handle = the_torrent(&second, id)?;
    ensure!(
        web_seeds_of(&handle) == [url.clone()],
        "{:?}",
        web_seeds_of(&handle)
    );
    second.unpause(&handle).await?;
    completed(&handle).await?;
    fixture.verify(&std::fs::read(saved.downloads.join(&fixture.name))?)?;
    ensure!(server.request_count() >= 4);
    second.stop().await;
    return Ok(());
}

/// A web seed that the `.torrent` file lists (its `url-list`) and that the user removes does not
/// come back from the file at a restart, nor at the next one; one that was added stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_url_list_web_seed_stays_removed_after_restarts() -> Result<()> {
    let listed = "http://listed.example/files/";
    let other_listed = "http://other-listed.example/files/";
    let added = "http://added.example/files/";
    let fixture =
        fixture("listed.bin", 12)?.with_url_list(vec![listed.to_owned(), other_listed.to_owned()]);
    let saved = Persistent::new()?;

    let first = saved.start().await?;
    let handle = saved.add_paused(&first, &fixture).await?;
    let id = handle.id();
    ensure!(web_seeds_of(&handle) == [listed, other_listed]);
    ensure!(handle.add_web_seed(added).await?);
    ensure!(handle.remove_web_seed(listed).await?);
    ensure!(web_seeds_of(&handle) == [other_listed, added]);
    first.stop().await;

    // The saved list is the whole list.
    let json = std::fs::read_to_string(saved.session_json())?;
    ensure!(json.contains("web_seeds_exclusive"), "{json}");

    let second = saved.start().await?;
    let handle = the_torrent(&second, id)?;
    ensure!(
        web_seeds_of(&handle) == [other_listed, added],
        "after the first restart: {:?}",
        web_seeds_of(&handle)
    );
    // Taking away the last of the file's web seeds, and the one that was added, leaves none.
    ensure!(handle.remove_web_seed(other_listed).await?);
    ensure!(handle.remove_web_seed(added).await?);
    second.stop().await;

    let third = saved.start().await?;
    let handle = the_torrent(&third, id)?;
    ensure!(
        web_seeds_of(&handle).is_empty(),
        "after the second restart: {:?}",
        web_seeds_of(&handle)
    );
    // And a web seed that was removed can be added again, and stays then.
    ensure!(handle.add_web_seed(listed).await?);
    third.stop().await;

    let fourth = saved.start().await?;
    let handle = the_torrent(&fourth, id)?;
    ensure!(web_seeds_of(&handle) == [listed]);
    fourth.stop().await;
    return Ok(());
}

/// A torrent that was saved before web seeds could be removed has the list merged with the
/// `.torrent` file's, as it always had. The first change makes the list the whole list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_saved_before_removal_existed_is_merged_until_it_is_first_changed() -> Result<()> {
    let listed = "http://listed.example/files/";
    let given = "http://given.example/files/";
    let fixture = fixture("old.bin", 13)?.with_url_list(vec![listed.to_owned()]);
    let saved = Persistent::new()?;

    let first = saved.start().await?;
    let handle = saved.add_paused(&first, &fixture).await?;
    let id = handle.id();
    first.stop().await;

    // The entry as the previous version wrote it: the web seeds that were given, no flag.
    let mut database: serde_json::Value =
        serde_json::from_slice(&std::fs::read(saved.session_json())?)?;
    let entry = database["torrents"][id.to_string()]
        .as_object_mut()
        .context("the torrent is not in the session file")?;
    ensure!(entry.remove("web_seeds_exclusive").is_some(), "{entry:?}");
    entry.insert("web_seeds".to_owned(), serde_json::json!([given]));
    std::fs::write(saved.session_json(), serde_json::to_vec(&database)?)?;

    let second = saved.start().await?;
    let handle = the_torrent(&second, id)?;
    ensure!(
        web_seeds_of(&handle) == [listed, given],
        "{:?}",
        web_seeds_of(&handle)
    );
    ensure!(handle.remove_web_seed(listed).await?);
    second.stop().await;

    let third = saved.start().await?;
    let handle = the_torrent(&third, id)?;
    ensure!(
        web_seeds_of(&handle) == [given],
        "after the change: {:?}",
        web_seeds_of(&handle)
    );
    third.stop().await;
    return Ok(());
}

/// The same for a torrent that was added from a magnet link with a `ws`, after its metadata was
/// found.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_magnet_web_seed_stays_removed_after_a_restart() -> Result<()> {
    let fixture = fixture("magnet.bin", 14)?;
    let ws = "http://ws.example/files/";
    let peer_root = TempDir::new()?;
    let peer = LocalSession::new(peer_root.path(), ListenerMode::TcpOnly, false).await?;
    let peer_handle = peer
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                overwrite: true,
                disable_trackers: true,
                // It has the metadata and asks for nothing.
                only_files: Some(Vec::new()),
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("the peer did not return a handle")?;
    timeout(DEADLINE, peer_handle.wait_until_initialized()).await??;
    let peer_address: SocketAddr = peer.listen_addr().context("the peer is not listening")?;
    let magnet = format!(
        "magnet:?xt=urn:btih:{}&ws={}",
        hex::encode(fixture.info_hash),
        url::form_urlencoded::byte_serialize(ws.as_bytes()).collect::<String>()
    );

    let saved = Persistent::new()?;
    let first = saved.start().await?;
    let handle = first
        .add_torrent(
            AddTorrent::from_url(magnet),
            Some(AddTorrentOptions {
                paused: true,
                disable_trackers: true,
                initial_peers: Some(vec![peer_address]),
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("the magnet was not added")?;
    let id = handle.id();
    ensure!(web_seeds_of(&handle) == [ws]);
    ensure!(handle.remove_web_seed(ws).await?);
    ensure!(web_seeds_of(&handle).is_empty());
    first.stop().await;

    let second = saved.start().await?;
    let handle = the_torrent(&second, id)?;
    ensure!(
        web_seeds_of(&handle).is_empty(),
        "{:?}",
        web_seeds_of(&handle)
    );
    second.stop().await;
    peer.shutdown().await?;
    return Ok(());
}

/// A torrent that could not be restored has no metadata and no files to ask a web seed for: its
/// web seeds are not changed, and what is stored for it (the `.torrent` file's list among it)
/// is not written over with an empty list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_web_seeds_of_a_torrent_that_could_not_be_restored_are_not_changed() -> Result<()> {
    let listed = "http://listed.example/files/";
    let fixture = fixture("broken.bin", 16)?.with_url_list(vec![listed.to_owned()]);
    let saved = Persistent::new()?;

    let first = saved.start().await?;
    let handle = saved.add_paused(&first, &fixture).await?;
    let id = handle.id();
    let file = saved
        .persistence
        .join(format!("{:?}.torrent", handle.info_hash()));
    first.stop().await;
    std::fs::write(&file, b"")?;

    let second = saved.start().await?;
    let handle = the_torrent(&second, id)?;
    ensure!(handle.metadata.load().is_none(), "it was restored");
    for result in [
        handle.add_web_seed("http://new.example/files/").await,
        handle.remove_web_seed(listed).await,
    ] {
        ensure!(result == Err(WebSeedError::NotResolved), "{result:?}");
    }
    second.stop().await;

    // The file is back, and the torrent is as it was: nothing was overwritten.
    std::fs::write(&file, &fixture.metainfo)?;
    let third = saved.start().await?;
    let handle = the_torrent(&third, id)?;
    ensure!(web_seeds_of(&handle) == [listed]);
    third.stop().await;
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// The last web seed
// -------------------------------------------------------------------------------------------

/// A torrent whose last web seed is removed does not stop: the peers that connect afterwards
/// give it what is left, and the removed web seed is not asked again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_the_last_web_seed_leaves_the_torrent_downloading_from_peers() -> Result<()> {
    let fixture = TorrentFixture::single_file("peers.bin", 15, 6 * PIECE_LENGTH, PIECE_LENGTH)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let hold = server.hold_responses();
    let url = server.base_url(&[]);

    let root = TempDir::new()?;
    let downloader = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = downloader
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                disable_trackers: true,
                web_seeds: Some(vec![url.clone()]),
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("the torrent was not added")?;
    // The web seed is waiting for its answer, which is held: it is the torrent's only source.
    timeout(DEADLINE, server.wait_for_requests(1)).await??;
    ensure!(handle.stats().progress_bytes == 0);

    ensure!(timeout(DEADLINE, handle.remove_web_seed(&url)).await??);
    ensure!(web_seeds_of(&handle).is_empty());
    timeout(DEADLINE, server.wait_for_disconnects(1)).await??;

    // A peer that has everything finds the downloader (which listens) and gives it the file.
    let seeder_root = TempDir::new()?;
    fixture.write_seed(seeder_root.path())?;
    let seeder = LocalSession::new(seeder_root.path(), ListenerMode::TcpOnly, false).await?;
    seeder
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                overwrite: true,
                disable_trackers: true,
                initial_peers: Some(vec![
                    downloader
                        .listen_addr()
                        .context("the downloader is not listening")?,
                ]),
                ..Default::default()
            }),
        )
        .await?;
    completed(&handle).await?;
    fixture.verify(&std::fs::read(root.path().join(&fixture.name))?)?;
    ensure!(
        server.request_count() == 1,
        "the removed web seed was asked again: {:?}",
        server.requests()
    );
    drop(hold);
    seeder.shutdown().await?;
    downloader.shutdown().await?;
    return Ok(());
}
