#![allow(clippy::needless_return)]

use std::{ops::Deref, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use librqbit::{
    AddTorrent, AddTorrentOptions, AddTorrentResponse, ConnectionOptions, ListenerMode,
    ListenerOptions, ManagedTorrent, Session, SessionOptions, SessionPersistenceConfig,
    api::TorrentIdOrHash,
};
use librqbit_protocol_test_support::fixtures::MultiFileTorrentFixture;
use tempfile::TempDir;
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(30);

struct SelectionSession(Arc<Session>);

impl SelectionSession {
    async fn new(root: &Path, persistence: Option<&Path>) -> Result<Self> {
        let session = timeout(
            DEADLINE,
            Session::new_with_opts(
                root.to_owned(),
                SessionOptions {
                    dht: None,
                    persistence: persistence.map(|folder| SessionPersistenceConfig::Json {
                        folder: Some(folder.to_owned()),
                    }),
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
                    connect: Some(ConnectionOptions::default()),
                    ..Default::default()
                },
            ),
        )
        .await
        .context("selection session initialization timed out")??;
        return Ok(Self(session));
    }

    async fn add(
        &self,
        torrent: AddTorrent<'_>,
        options: AddTorrentOptions,
    ) -> Result<AddTorrentResponse> {
        return timeout(DEADLINE, self.add_torrent(torrent, Some(options)))
            .await
            .context("adding selection torrent timed out")?;
    }

    async fn shutdown(&self) -> Result<()> {
        timeout(Duration::from_secs(5), self.stop())
            .await
            .context("selection session shutdown timed out")?;
        return Ok(());
    }
}

impl Deref for SelectionSession {
    type Target = Arc<Session>;

    fn deref(&self) -> &Self::Target {
        return &self.0;
    }
}

impl Drop for SelectionSession {
    fn drop(&mut self) {
        self.0.cancellation_token().cancel();
    }
}

fn fixture() -> Result<MultiFileTorrentFixture> {
    return MultiFileTorrentFixture::new("selection", 53, &[2, 1, 3, 2], 16 * 1024);
}

fn magnet(fixture: &MultiFileTorrentFixture, suffix: &str) -> AddTorrent<'static> {
    return AddTorrent::from_url(format!(
        "magnet:?xt=urn:btih:{}{suffix}",
        hex::encode(fixture.info_hash)
    ));
}

fn added(response: AddTorrentResponse) -> Result<Arc<ManagedTorrent>> {
    match response {
        AddTorrentResponse::Added(_, handle) => return Ok(handle),
        _ => bail!("expected a newly added torrent"),
    }
}

fn already_managed(response: AddTorrentResponse, original: &Arc<ManagedTorrent>) -> Result<()> {
    match response {
        AddTorrentResponse::AlreadyManaged(id, handle) => {
            ensure!(id == original.id(), "duplicate add changed torrent ID");
            ensure!(
                Arc::ptr_eq(&handle, original),
                "duplicate add replaced handle"
            );
            return Ok(());
        }
        _ => bail!("expected AlreadyManaged for duplicate magnet"),
    }
}

fn assert_selection(handle: &ManagedTorrent, expected: &[usize]) -> Result<()> {
    let mut selected = handle.only_files().context("expected explicit selection")?;
    selected.sort_unstable();
    ensure!(
        selected == expected,
        "unexpected file selection: {selected:?}"
    );
    return Ok(());
}

fn assert_out_of_bounds(response: Result<AddTorrentResponse>) -> Result<()> {
    match response {
        Err(error) => {
            ensure!(
                format!("{error:#}").contains("out of range"),
                "expected selection bounds error, received {error:#}"
            );
            return Ok(());
        }
        Ok(_) => bail!("out-of-bounds selection was accepted"),
    }
}

async fn assert_downloaded(
    fixture: &MultiFileTorrentFixture,
    root: &Path,
    handle: &ManagedTorrent,
    selected: &[usize],
) -> Result<()> {
    timeout(DEADLINE, handle.wait_until_completed())
        .await
        .context("selected files did not finish downloading")??;
    let stats = handle.stats();
    ensure!(stats.finished, "selected download is unfinished");
    ensure!(stats.file_progress.len() == fixture.files.len());
    for (index, file) in fixture.files.iter().enumerate() {
        if selected.contains(&index) {
            let path = root.join(&fixture.name).join(&file.name);
            file.verify(&tokio::fs::read(&path).await.with_context(|| {
                return format!("read selected download {}", path.display());
            })?)?;
            ensure!(stats.file_progress[index] == file.content.len() as u64);
        } else {
            ensure!(
                stats.file_progress[index] == 0,
                "unselected file {index} downloaded"
            );
        }
    }
    return Ok(());
}

async fn assert_persisted_selection(
    folder: &Path,
    handle: &ManagedTorrent,
    expected: &[usize],
) -> Result<()> {
    let bytes = tokio::fs::read(folder.join("session.json")).await?;
    let database: serde_json::Value = serde_json::from_slice(&bytes)?;
    let torrents = database["torrents"]
        .as_object()
        .context("missing persisted torrents")?;
    ensure!(torrents.len() == 1, "duplicate torrent was persisted");
    let torrent = torrents
        .get(&handle.id().to_string())
        .context("torrent was not persisted")?;
    ensure!(torrent["info_hash"] == hex::encode(handle.info_hash().0));
    let mut selection: Vec<usize> = serde_json::from_value(torrent["only_files"].clone())?;
    selection.sort_unstable();
    ensure!(
        selection == expected,
        "persisted selection differs: {selection:?}"
    );
    return Ok(());
}

async fn paused_fixture(
    session: &SelectionSession,
    fixture: &MultiFileTorrentFixture,
    only_files: Option<Vec<usize>>,
) -> Result<Arc<ManagedTorrent>> {
    let handle = added(
        session
            .add(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                AddTorrentOptions {
                    only_files,
                    paused: true,
                    overwrite: true,
                    ..Default::default()
                },
            )
            .await?,
    )?;
    timeout(DEADLINE, handle.wait_until_initialized())
        .await
        .context("paused selection torrent initialization timed out")??;
    return Ok(handle);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bep53_duplicate_magnet_unions_downloads_and_persists_across_restart() -> Result<()> {
    let fixture = fixture()?;
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let persistence = TempDir::new()?;
    fixture.write_seed(seed_root.path())?;
    let seeder = SelectionSession::new(seed_root.path(), None).await?;
    let seed = added(
        seeder
            .add(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                AddTorrentOptions {
                    overwrite: true,
                    ..Default::default()
                },
            )
            .await?,
    )?;
    assert_downloaded(&fixture, seed_root.path(), &seed, &[0, 1, 2, 3]).await?;
    let seed_address = seeder.listen_addr().context("missing seed listener")?;
    ensure!(seed_address.ip().is_loopback());
    let downloader = SelectionSession::new(download_root.path(), Some(persistence.path())).await?;
    let download = added(
        downloader
            .add(
                magnet(&fixture, "&so=0"),
                AddTorrentOptions {
                    initial_peers: Some(vec![seed_address]),
                    ..Default::default()
                },
            )
            .await?,
    )?;
    let torrent_id = download.id();
    ensure!(download.info_hash() == seed.info_hash());
    ensure!(download.info_hash().0 == fixture.info_hash);
    assert_selection(&download, &[0])?;
    assert_downloaded(&fixture, download_root.path(), &download, &[0]).await?;
    assert_persisted_selection(persistence.path(), &download, &[0]).await?;

    let response = downloader
        .add(magnet(&fixture, "&so=1-2"), AddTorrentOptions::default())
        .await?;
    already_managed(response, &download)?;
    assert_selection(&download, &[0, 1, 2])?;
    assert_downloaded(&fixture, download_root.path(), &download, &[0, 1, 2]).await?;
    ensure!(downloader.with_torrents(|torrents| torrents.count()) == 1);
    assert_persisted_selection(persistence.path(), &download, &[0, 1, 2]).await?;

    let response = downloader
        .add(magnet(&fixture, "&so=2,0-2"), AddTorrentOptions::default())
        .await?;
    already_managed(response, &download)?;
    assert_selection(&download, &[0, 1, 2])?;
    downloader.shutdown().await?;
    seeder.shutdown().await?;
    drop(download);
    drop(downloader);
    drop(seed);
    drop(seeder);

    let restarted = SelectionSession::new(download_root.path(), Some(persistence.path())).await?;
    ensure!(restarted.with_torrents(|torrents| torrents.count()) == 1);
    let restored = restarted
        .get(TorrentIdOrHash::Id(torrent_id))
        .context("torrent was not restored")?;
    ensure!(restored.info_hash().0 == fixture.info_hash);
    assert_selection(&restored, &[0, 1, 2])?;
    assert_downloaded(&fixture, download_root.path(), &restored, &[0, 1, 2]).await?;
    assert_persisted_selection(persistence.path(), &restored, &[0, 1, 2]).await?;
    restarted.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bep53_explicit_selection_overrides_magnet_and_empty_selection_adds_nothing() -> Result<()>
{
    let fixture = fixture()?;
    let root = TempDir::new()?;
    fixture.write_seed(root.path())?;
    let session = SelectionSession::new(root.path(), None).await?;
    let handle = paused_fixture(&session, &fixture, Some(vec![0])).await?;
    for (suffix, explicit, expected) in [
        ("&so=3", vec![1], vec![0, 1]),
        ("&so=99", vec![2], vec![0, 1, 2]),
        ("&so=3", vec![], vec![0, 1, 2]),
        ("&so=3", vec![2, 0, 2], vec![0, 1, 2]),
    ] {
        let response = session
            .add(
                magnet(&fixture, suffix),
                AddTorrentOptions {
                    only_files: Some(explicit),
                    ..Default::default()
                },
            )
            .await?;
        already_managed(response, &handle)?;
        assert_selection(&handle, &expected)?;
    }
    session.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bep53_out_of_bounds_selection_never_mutates_managed_torrent() -> Result<()> {
    let fixture = fixture()?;
    let root = TempDir::new()?;
    fixture.write_seed(root.path())?;
    let session = SelectionSession::new(root.path(), None).await?;
    for indices in [vec![4], vec![0, 4], vec![usize::MAX]] {
        assert_out_of_bounds(
            session
                .add(
                    AddTorrent::from_bytes(fixture.metainfo.clone()),
                    AddTorrentOptions {
                        only_files: Some(indices),
                        list_only: true,
                        ..Default::default()
                    },
                )
                .await,
        )?;
        ensure!(session.with_torrents(|torrents| torrents.count()) == 0);
    }
    let handle = paused_fixture(&session, &fixture, Some(vec![0])).await?;
    for suffix in [
        "&so=4".to_owned(),
        "&so=1-4".to_owned(),
        format!("&so={}", usize::MAX),
    ] {
        assert_out_of_bounds(
            session
                .add(magnet(&fixture, &suffix), AddTorrentOptions::default())
                .await,
        )?;
        assert_selection(&handle, &[0])?;
        ensure!(session.with_torrents(|torrents| torrents.count()) == 1);
    }
    for indices in [vec![4], vec![0, 4], vec![usize::MAX]] {
        assert_out_of_bounds(
            session
                .add(
                    magnet(&fixture, "&so=1"),
                    AddTorrentOptions {
                        only_files: Some(indices),
                        ..Default::default()
                    },
                )
                .await,
        )?;
        assert_selection(&handle, &[0])?;
    }
    let response = session
        .add(magnet(&fixture, "&so=3"), AddTorrentOptions::default())
        .await?;
    already_managed(response, &handle)?;
    assert_selection(&handle, &[0, 3])?;
    session.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bep53_unspecified_selection_means_all_and_subsequent_adds_never_shrink_it() -> Result<()> {
    let fixture = fixture()?;
    for initial in [None, Some(vec![0]), Some(Vec::new())] {
        let root = TempDir::new()?;
        fixture.write_seed(root.path())?;
        let session = SelectionSession::new(root.path(), None).await?;
        let handle = paused_fixture(&session, &fixture, initial).await?;
        for suffix in ["", "&so=1"] {
            let response = session
                .add(magnet(&fixture, suffix), AddTorrentOptions::default())
                .await?;
            already_managed(response, &handle)?;
            if handle.only_files().is_some() {
                assert_selection(&handle, &[0, 1, 2, 3])?;
            }
        }
        ensure!(session.with_torrents(|torrents| torrents.count()) == 1);
        session.shutdown().await?;
    }
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_selection_list_only_is_non_mutating() -> Result<()> {
    let fixture = fixture()?;
    let root = TempDir::new()?;
    fixture.write_seed(root.path())?;
    let session = SelectionSession::new(root.path(), None).await?;
    let handle = paused_fixture(&session, &fixture, Some(vec![0])).await?;
    for selection in [Vec::new(), vec![3], vec![0, 1, 2, 3]] {
        let response = session
            .add(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                AddTorrentOptions {
                    only_files: Some(selection.clone()),
                    list_only: true,
                    ..Default::default()
                },
            )
            .await?;
        match response {
            AddTorrentResponse::ListOnly(listed) => {
                ensure!(listed.info_hash.0 == fixture.info_hash);
                ensure!(listed.only_files == Some(selection));
            }
            _ => bail!("list-only request must not return a managed handle"),
        }
        assert_selection(&handle, &[0])?;
        ensure!(session.with_torrents(|torrents| torrents.count()) == 1);
    }
    session.shutdown().await?;
    return Ok(());
}
