#![allow(clippy::needless_return)]

//! Adding and removing web seeds while a torrent runs: what the list says, which workers run,
//! and what a removed worker leaves behind.
//!
//! Nothing here waits for time to pass. A server that holds its answers keeps a worker where the
//! test wants it, and the events that are awaited are the server's own bookkeeping, the
//! `finished` signal of a worker, and the end of a download.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use librqbit_core::torrent_metainfo::MAX_WEB_SEEDS;
use librqbit_protocol_test_support::{fixtures::TorrentFixture, web_seed::WebSeedServer};
use tempfile::TempDir;
use tokio::time::timeout;
use url::Url;

use super::{WebSeedError, WebSeedId, WebSeeds};
use crate::{
    AddTorrent, AddTorrentOptions, ManagedTorrent, Session, SessionOptions, WebSeedRule,
    WebSeedState, WebSeedStats,
    torrent_state::{
        ManagedTorrentState, TorrentStateLive, live::web_seed_address_of, start_paused_torrent,
    },
};

const DEADLINE: Duration = Duration::from_secs(30);
const PIECE: usize = 16384;
const PIECES: usize = 6;

struct Setup {
    _dir: TempDir,
    session: Arc<Session>,
    handle: Arc<ManagedTorrent>,
    fixture: TorrentFixture,
    dir: std::path::PathBuf,
}

/// A torrent of `PIECES` pieces with no web seed and no peer, in a session that may use web
/// seeds on loopback. `paused` adds it paused.
async fn setup(paused: bool) -> Result<Setup> {
    let fixture = TorrentFixture::single_file("runtime.bin", 5, PIECES * PIECE, PIECE)?;
    let dir = TempDir::new()?;
    let session = Session::new_with_opts(
        dir.path().to_owned(),
        SessionOptions {
            dht: None,
            persistence: None,
            listen: None,
            disable_trackers: true,
            disable_local_service_discovery: true,
            allow_local_web_seeds: true,
            ..Default::default()
        },
    )
    .await?;
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                paused,
                disable_trackers: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("the torrent was not added")?;
    timeout(DEADLINE, handle.wait_until_initialized()).await??;
    ensure!(handle.live().is_some() != paused);
    return Ok(Setup {
        dir: dir.path().to_owned(),
        _dir: dir,
        session,
        handle,
        fixture,
    });
}

impl Setup {
    async fn server(&self) -> Result<WebSeedServer> {
        return WebSeedServer::single_file(&self.fixture, &[]).await;
    }

    fn live(&self) -> Result<Arc<TorrentStateLive>> {
        return self.handle.live().context("the torrent is not live");
    }

    async fn completed(&self) -> Result<()> {
        timeout(DEADLINE, self.handle.wait_until_completed())
            .await
            .context("the torrent did not complete")??;
        self.fixture
            .verify(&std::fs::read(self.dir.join(&self.fixture.name))?)?;
        return Ok(());
    }

    fn running(&self) -> usize {
        return self.handle.shared().web_seeds.running_workers();
    }
}

/// How many pieces the web seed with this id has reserved.
fn reserved_by(live: &TorrentStateLive, id: WebSeedId) -> Result<usize> {
    return Ok(live.pieces_reserved_by_web_seed(id)?);
}

fn id_of(handle: &ManagedTorrent, url: &str) -> Result<WebSeedId> {
    let url: Url = url.parse()?;
    let list = handle.shared().web_seeds.urls();
    let position = list
        .iter()
        .position(|listed| *listed == url)
        .context("the web seed is not listed")?;
    return Ok(handle.shared().web_seeds.ids()[position]);
}

// -------------------------------------------------------------------------------------------
// The list
// -------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adding_the_same_url_twice_is_false_and_removing_an_absent_one_is_false() -> Result<()> {
    let setup = setup(true).await?;
    let handle = &setup.handle;
    ensure!(handle.add_web_seed("http://one.example/files/").await?);
    // The same web seed, spelled differently: the host's case, the fragment, the default port.
    for same in [
        "http://one.example/files/",
        "HTTP://ONE.example/files/#part",
        "http://one.example:80/files/",
    ] {
        ensure!(!handle.add_web_seed(same).await?, "{same} was added again");
    }
    ensure!(handle.web_seeds().len() == 1, "{:?}", handle.web_seeds());

    // A different path is a different web seed, a trailing slash included (it means something).
    ensure!(handle.add_web_seed("http://one.example/files").await?);
    ensure!(handle.web_seeds().len() == 2);

    ensure!(!handle.remove_web_seed("http://other.example/").await?);
    ensure!(
        handle
            .remove_web_seed("HTTP://one.example/files/#x")
            .await?
    );
    ensure!(!handle.remove_web_seed("http://one.example/files/").await?);
    ensure!(handle.web_seeds().len() == 1);
    ensure!(handle.shared().web_seeds.len() == 1 && !handle.shared().web_seeds.is_empty());
    setup.session.stop().await;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_not_a_web_seed_is_an_error_that_says_why() -> Result<()> {
    let setup = setup(true).await?;
    let handle = &setup.handle;
    let long = format!("http://h.example/{}", "a".repeat(3000));
    type Expected = fn(&WebSeedRule) -> bool;
    let cases: [(&str, Expected); 6] = [
        (
            "ftp://mirror.example/files",
            |rule| matches!(rule, WebSeedRule::UnsupportedScheme(scheme) if scheme == "ftp"),
        ),
        ("https://alice:hunter2@mirror.example/", |rule| {
            matches!(rule, WebSeedRule::Credentials)
        }),
        ("not a url", |rule| {
            matches!(rule, WebSeedRule::NotAnAbsoluteUrl(_))
        }),
        ("   ", |rule| matches!(rule, WebSeedRule::Empty)),
        ("http://", |rule| {
            matches!(rule, WebSeedRule::NotAnAbsoluteUrl(_) | WebSeedRule::NoHost)
        }),
        (long.as_str(), |rule| {
            matches!(rule, WebSeedRule::TooLong { .. })
        }),
    ];
    for (url, expected) in cases {
        for add in [true, false] {
            let result = if add {
                handle.add_web_seed(url).await
            } else {
                handle.remove_web_seed(url).await
            };
            match result {
                Err(error @ WebSeedError::Invalid { .. }) => {
                    let WebSeedError::Invalid { rule, .. } = &error else {
                        unreachable!()
                    };
                    ensure!(expected(rule), "{url:?}: {rule:?}");
                    ensure!(
                        !error.to_string().contains("hunter2"),
                        "the password is in the message: {error}"
                    );
                }
                other => anyhow::bail!("{url:?} (add: {add}): {other:?}"),
            }
        }
    }
    ensure!(handle.web_seeds().is_empty(), "{:?}", handle.web_seeds());
    setup.session.stop().await;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_torrent_takes_at_most_the_maximum_number_of_web_seeds() -> Result<()> {
    let setup = setup(true).await?;
    let handle = &setup.handle;
    let url = |index: usize| format!("http://mirror{index}.example/files/");
    for index in 0..MAX_WEB_SEEDS {
        ensure!(handle.add_web_seed(&url(index)).await?, "{index}");
    }
    let error = handle.add_web_seed(&url(MAX_WEB_SEEDS)).await.unwrap_err();
    ensure!(
        error == WebSeedError::TooMany { max: MAX_WEB_SEEDS },
        "{error:?}"
    );
    ensure!(handle.web_seeds().len() == MAX_WEB_SEEDS);
    // One it has is still "present", not "too many".
    ensure!(!handle.add_web_seed(&url(3)).await?);
    // Room again after a removal; and the one that was refused is not there.
    ensure!(handle.remove_web_seed(&url(3)).await?);
    ensure!(handle.add_web_seed(&url(MAX_WEB_SEEDS)).await?);
    ensure!(handle.web_seeds().len() == MAX_WEB_SEEDS);
    setup.session.stop().await;
    return Ok(());
}

/// A web seed is never given an id that another web seed of the torrent had, however many are
/// added and removed: so the made-up address under which its pieces are reserved is its own.
#[test]
fn ids_and_addresses_are_never_reused() {
    let seeds = WebSeeds::new(vec![
        "http://a.example/".parse().unwrap(),
        "http://b.example/".parse().unwrap(),
    ]);
    let mut seen: std::collections::HashSet<WebSeedId> = seeds.ids().into_iter().collect();
    let mut addresses: std::collections::HashSet<SocketAddr> =
        seen.iter().map(|id| web_seed_address_of(*id)).collect();
    assert_eq!(seen.len(), 2);

    // Far more than 65535 additions and removals: the address must not wrap or saturate.
    for round in 0..70_000u32 {
        let url: Url = format!("http://c{round}.example/").parse().unwrap();
        assert!(seeds.add(url.clone(), None).unwrap().1);
        let id = *seeds.ids().last().unwrap();
        assert!(seen.insert(id), "id {id:?} was used before");
        assert!(
            addresses.insert(web_seed_address_of(id)),
            "the address of {id:?} was used before"
        );
        assert!(seeds.remove(&url).is_some());
    }
    // The ones that stayed keep theirs.
    assert_eq!(seeds.ids().len(), 2);
    assert_eq!(seeds.ids()[0].get(), 0);
    assert_eq!(seeds.ids()[1].get(), 1);
}

// -------------------------------------------------------------------------------------------
// Live
// -------------------------------------------------------------------------------------------

/// A live torrent with no peer and no web seed gets its pieces from the one that is added.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_added_to_a_live_torrent_gets_it_going() -> Result<()> {
    let setup = setup(false).await?;
    let server = setup.server().await?;
    ensure!(setup.running() == 0);

    ensure!(setup.handle.add_web_seed(&server.base_url(&[])).await?);
    ensure!(setup.running() == 1);
    setup.completed().await?;
    // The six pieces lie in one file and fit in a batch (`WebSeedOptions::max_batch_bytes`):
    // one request for all of them, not one each.
    ensure!(server.request_count() == 1, "{:?}", server.requests());
    setup.session.stop().await;
    return Ok(());
}

/// Removing a web seed whose answer is awaited: the request is abandoned (the server sees the
/// client go), every piece that it had reserved for the request (all of the file: one batch) is
/// given back, no request is made after it, and another web seed that is added afterwards
/// completes the torrent, the abandoned pieces included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_a_web_seed_abandons_its_request_and_gives_its_piece_back() -> Result<()> {
    let setup = setup(false).await?;
    let live = setup.live()?;
    let first = setup.server().await?;
    let hold = first.hold_responses();
    let first_url = first.base_url(&[]);

    ensure!(setup.handle.add_web_seed(&first_url).await?);
    timeout(DEADLINE, first.wait_for_requests(1)).await??;
    let id = id_of(&setup.handle, &first_url)?;
    ensure!(
        reserved_by(&live, id)? == PIECES,
        "the pieces of the batch are not all reserved"
    );

    // (It waits for the worker to end: a worker that is not told to end hangs it.)
    ensure!(timeout(DEADLINE, setup.handle.remove_web_seed(&first_url)).await??);
    // It has returned: the worker is gone and has given its pieces back.
    ensure!(setup.running() == 0);
    ensure!(
        reserved_by(&live, id)? == 0,
        "the pieces are still reserved"
    );
    ensure!(setup.handle.web_seeds().is_empty());
    // The client closed the connection of the request that was awaited.
    timeout(DEADLINE, first.wait_for_disconnects(1)).await??;
    ensure!(first.request_count() == 1, "{:?}", first.requests());

    // Another web seed gets everything, the piece of the first included.
    let second = setup.server().await?;
    ensure!(setup.handle.add_web_seed(&second.base_url(&[])).await?);
    setup.completed().await?;
    drop(hold);
    ensure!(
        first.request_count() == 1,
        "the removed web seed was asked again: {:?}",
        first.requests()
    );
    ensure!(second.request_count() == 1, "{:?}", second.requests());
    setup.session.stop().await;
    return Ok(());
}

/// A web seed that is removed and added again gets a new worker with a new id: the old worker's
/// release of its pieces cannot touch the new one's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_removed_and_added_again_is_a_new_worker() -> Result<()> {
    let setup = setup(false).await?;
    let server = setup.server().await?;
    let hold = server.hold_responses();
    let url = server.base_url(&[]);

    ensure!(setup.handle.add_web_seed(&url).await?);
    let first_id = id_of(&setup.handle, &url)?;
    timeout(DEADLINE, server.wait_for_requests(1)).await??;
    ensure!(timeout(DEADLINE, setup.handle.remove_web_seed(&url)).await??);
    ensure!(setup.handle.add_web_seed(&url).await?);
    let second_id = id_of(&setup.handle, &url)?;
    ensure!(second_id != first_id);
    ensure!(web_seed_address_of(first_id) != web_seed_address_of(second_id));
    ensure!(setup.running() == 1);

    drop(hold);
    setup.completed().await?;
    setup.session.stop().await;
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Statistics
// -------------------------------------------------------------------------------------------

fn urls_of(stats: &[WebSeedStats]) -> Vec<String> {
    return stats.iter().map(|stats| stats.url.clone()).collect();
}

/// The statistics are the list: an added web seed has an entry at once (all zero, idle, last in
/// order), a removed one has none, and one that is added again starts from zero. It is so
/// whatever the state of the torrent is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stats_of_a_paused_torrent_follow_the_list() -> Result<()> {
    let setup = setup(true).await?;
    let handle = &setup.handle;
    ensure!(handle.web_seed_stats().is_empty());

    ensure!(handle.add_web_seed("http://one.example/a/").await?);
    ensure!(handle.add_web_seed("http://two.example/b/").await?);
    let stats = handle.web_seed_stats();
    ensure!(
        urls_of(&stats) == ["http://one.example/a/", "http://two.example/b/"],
        "{stats:#?}"
    );
    for one in &stats {
        ensure!(
            one.state == WebSeedState::Idle && one.requests == 0,
            "{one:#?}"
        );
    }

    ensure!(handle.remove_web_seed("http://one.example/a/").await?);
    ensure!(urls_of(&handle.web_seed_stats()) == ["http://two.example/b/"]);
    ensure!(handle.add_web_seed("http://one.example/a/").await?);
    ensure!(
        urls_of(&handle.web_seed_stats()) == ["http://two.example/b/", "http://one.example/a/"]
    );
    // What the list refuses leaves the stats alone.
    ensure!(!handle.add_web_seed("http://one.example/a/").await?);
    ensure!(handle.add_web_seed("ftp://nope.example/").await.is_err());
    ensure!(handle.web_seed_stats().len() == 2);
    setup.session.stop().await;
    return Ok(());
}

/// The `id` of a web seed in the stats is its identity: removing the first of two leaves the other
/// with its id (not a position), and a web seed that is added again, even the one that was
/// removed, gets an id that was never used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_keeps_its_id_when_another_is_removed_and_ids_are_not_reused() -> Result<()> {
    let setup = setup(false).await?;
    let handle = &setup.handle;
    let (first, second) = ("http://one.example/a/", "http://two.example/a/");
    ensure!(handle.add_web_seed(first).await?);
    ensure!(handle.add_web_seed(second).await?);
    let ids = |stats: &[crate::WebSeedStats]| stats.iter().map(|s| s.id).collect::<Vec<_>>();
    let stats = handle.web_seed_stats();
    ensure!(ids(&stats) == [0, 1], "{stats:#?}");

    ensure!(handle.remove_web_seed(first).await?);
    let stats = handle.web_seed_stats();
    ensure!(urls_of(&stats) == [second], "{stats:#?}");
    ensure!(ids(&stats) == [1], "the id is not the position: {stats:#?}");
    ensure!(serde_json::to_value(&stats)?[0]["id"] == 1);

    ensure!(handle.add_web_seed(first).await?);
    let stats = handle.web_seed_stats();
    ensure!(urls_of(&stats) == [second, first], "{stats:#?}");
    ensure!(ids(&stats) == [1, 2], "{stats:#?}");
    setup.session.stop().await;
    return Ok(());
}

/// What a web seed did is gone with it: removed and added again, it has done nothing yet. The
/// numbers of the one that stays are not touched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_web_seed_takes_its_numbers_with_it_and_a_new_one_starts_from_zero() -> Result<()>
{
    let setup = setup(false).await?;
    let server = setup.server().await?;
    let url = server.base_url(&[]);
    ensure!(setup.handle.add_web_seed(&url).await?);
    let stats = timeout(
        DEADLINE,
        setup
            .handle
            .wait_web_seed_stats(|stats| stats.len() == 1 && stats[0].pieces_ok == PIECES as u64),
    )
    .await?;
    ensure!(
        stats[0].requests >= 1 && stats[0].fetched_bytes > 0,
        "{stats:#?}"
    );
    setup.completed().await?;

    // A second one that has done nothing, to see that it is not touched by the removal.
    let idle = "http://idle.example/files/";
    ensure!(setup.handle.add_web_seed(idle).await?);
    ensure!(setup.handle.remove_web_seed(&url).await?);
    let stats = setup.handle.web_seed_stats();
    ensure!(urls_of(&stats) == [idle], "{stats:#?}");

    ensure!(setup.handle.add_web_seed(&url).await?);
    let stats = setup.handle.web_seed_stats();
    ensure!(
        urls_of(&stats) == [idle.to_string(), url.clone()],
        "{stats:#?}"
    );
    ensure!(
        stats[1].pieces_ok == 0 && stats[1].fetched_bytes == 0,
        "{stats:#?}"
    );
    setup.session.stop().await;
    return Ok(());
}

/// A web seed that is removed while it is getting a piece is gone from the stats when the removal
/// returns, and the stats that were handed out before keep showing what it was doing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_removed_in_the_middle_of_a_request_leaves_the_stats() -> Result<()> {
    let setup = setup(false).await?;
    let server = setup.server().await?;
    let _hold = server.hold_responses();
    let url = server.base_url(&[]);
    ensure!(setup.handle.add_web_seed(&url).await?);
    let stats = timeout(
        DEADLINE,
        setup.handle.wait_web_seed_stats(|stats| {
            matches!(
                stats,
                [WebSeedStats {
                    state: WebSeedState::Fetching { .. },
                    requests: 1..,
                    ..
                }]
            )
        }),
    )
    .await?;
    timeout(DEADLINE, server.wait_for_requests(1)).await??;

    ensure!(timeout(DEADLINE, setup.handle.remove_web_seed(&url)).await??);
    ensure!(setup.handle.web_seed_stats().is_empty());
    ensure!(stats[0].url == url);
    setup.session.stop().await;
    return Ok(());
}

/// `wait_web_seed_stats` sees the list change: a wait that is for the second web seed to appear,
/// or for the last one to go, returns when that happens, with nothing else waking it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiting_for_the_stats_works_across_adds_and_removes() -> Result<()> {
    let setup = setup(true).await?;
    let handle = setup.handle.clone();

    let two = tokio::spawn({
        let handle = handle.clone();
        async move { handle.wait_web_seed_stats(|stats| stats.len() == 2).await }
    });
    ensure!(handle.add_web_seed("http://one.example/a/").await?);
    ensure!(handle.add_web_seed("http://two.example/b/").await?);
    let stats = timeout(DEADLINE, two).await??;
    ensure!(urls_of(&stats) == ["http://one.example/a/", "http://two.example/b/"]);

    let none = tokio::spawn({
        let handle = handle.clone();
        async move { handle.wait_web_seed_stats(<[_]>::is_empty).await }
    });
    ensure!(handle.remove_web_seed("http://one.example/a/").await?);
    ensure!(handle.remove_web_seed("http://two.example/b/").await?);
    ensure!(timeout(DEADLINE, none).await??.is_empty());

    // A wait that began with nothing listed (so with nothing to watch) sees the first one too.
    let first = tokio::spawn({
        let handle = handle.clone();
        async move { handle.wait_web_seed_stats(|stats| !stats.is_empty()).await }
    });
    ensure!(handle.add_web_seed("http://three.example/c/").await?);
    ensure!(urls_of(&timeout(DEADLINE, first).await??) == ["http://three.example/c/"]);
    setup.session.stop().await;
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Not live
// -------------------------------------------------------------------------------------------

/// A paused torrent has no worker; it gets its web seed when it is started, and then downloads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_added_to_a_paused_torrent_is_used_once_it_is_started() -> Result<()> {
    let setup = setup(true).await?;
    let server = setup.server().await?;

    ensure!(setup.handle.add_web_seed(&server.base_url(&[])).await?);
    ensure!(setup.running() == 0, "a worker runs in a paused torrent");
    ensure!(server.request_count() == 0);

    setup.session.unpause(&setup.handle).await?;
    ensure!(setup.running() == 1);
    setup.completed().await?;
    setup.session.stop().await;
    return Ok(());
}

/// Pausing ends the workers of the web seeds, also of one that was added to the live torrent,
/// and starting again starts one for each web seed that is still listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pausing_ends_the_workers_and_starting_again_starts_them() -> Result<()> {
    let setup = setup(false).await?;
    let server = setup.server().await?;
    let hold = server.hold_responses();
    let url = server.base_url(&[]);

    ensure!(setup.handle.add_web_seed(&url).await?);
    timeout(DEADLINE, server.wait_for_requests(1)).await??;
    setup.session.pause(&setup.handle).await?;
    timeout(
        DEADLINE,
        setup.handle.shared().web_seeds.all_workers_stopped(),
    )
    .await?;
    ensure!(setup.running() == 0);
    ensure!(
        setup.handle.web_seeds().len() == 1,
        "the list lost the seed"
    );

    drop(hold);
    setup.session.unpause(&setup.handle).await?;
    ensure!(setup.running() == 1);
    setup.completed().await?;
    setup.session.stop().await;
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Adding while the state changes
// -------------------------------------------------------------------------------------------

/// What `pause` does to the state, done by hand with the state locked, so that the test says when
/// it happens.
fn pause_by_hand(
    handle: &ManagedTorrent,
    mut guard: parking_lot::RwLockWriteGuard<'_, crate::torrent_state::ManagedTorrentLocked>,
) -> Result<()> {
    let ManagedTorrentState::Live(live) = guard.state.take() else {
        anyhow::bail!("not live");
    };
    let paused = live.pause()?;
    guard.state = ManagedTorrentState::Paused(paused);
    guard.paused = true;
    drop(guard);
    handle.state_change_notify.notify_waiters();
    return Ok(());
}

/// The state is locked for the pause, and an add that comes meanwhile waits for it: it sees a
/// paused torrent, puts the web seed in the list, and starts no worker. (Whether the add has
/// reached the lock when the pause ends or only starts then does not matter: it cannot go first.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_add_that_comes_during_a_pause_waits_for_it_and_starts_no_worker() -> Result<()> {
    let setup = setup(false).await?;
    let handle = setup.handle.clone();
    let url: Url = "http://late.example/files/".parse()?;

    let guard = handle.locked.write();
    let add = tokio::task::spawn_blocking({
        let handle = handle.clone();
        let url = url.clone();
        move || handle.add_web_seed_now(url)
    });
    pause_by_hand(&handle, guard)?;
    ensure!(add.await??.1);

    ensure!(handle.web_seeds() == [url]);
    ensure!(
        setup.running() == 0,
        "a worker was started for a paused torrent"
    );
    setup.session.stop().await;
    return Ok(());
}

/// The state is locked for the start, and an add that comes meanwhile waits for it: it sees a
/// live torrent and starts the worker itself. The start did not know the web seed. So there is
/// exactly one worker, and the web seed is used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_add_that_comes_during_a_start_starts_exactly_one_worker() -> Result<()> {
    let setup = setup(true).await?;
    let server = setup.server().await?;
    let handle = setup.handle.clone();
    let url: Url = server.base_url(&[]).parse()?;

    let guard = handle.locked.write();
    let add = tokio::task::spawn_blocking({
        let handle = handle.clone();
        let url = url.clone();
        move || handle.add_web_seed_now(url)
    });
    start_paused_torrent(
        &handle,
        guard,
        None,
        false,
        setup.session.cancellation_token().child_token(),
    )?;
    ensure!(add.await??.1);

    ensure!(setup.running() == 1, "{} workers", setup.running());
    setup.completed().await?;
    ensure!(handle.web_seeds() == [url]);
    setup.session.stop().await;
    return Ok(());
}

/// The other order: the add is first, the start (which has the list under its lock) starts the
/// worker. Exactly one, again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_add_before_a_start_is_started_by_the_start() -> Result<()> {
    let setup = setup(true).await?;
    let server = setup.server().await?;
    let handle = setup.handle.clone();
    let url: Url = server.base_url(&[]).parse()?;

    ensure!(handle.add_web_seed_now(url.clone())?.1);
    ensure!(setup.running() == 0);
    start_paused_torrent(
        &handle,
        handle.locked.write(),
        None,
        false,
        setup.session.cancellation_token().child_token(),
    )?;
    ensure!(setup.running() == 1, "{} workers", setup.running());
    setup.completed().await?;
    setup.session.stop().await;
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// Many at once
// -------------------------------------------------------------------------------------------

/// Many tasks add and remove web seeds of one torrent at the same time. Each task owns its
/// URLs, so the final list is known: the ones it kept. The list has no repeat and no loss, and
/// each worker of a web seed that is listed is running exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn many_tasks_changing_the_list_leave_a_consistent_list_and_workers() -> Result<()> {
    let setup = setup(false).await?;
    let tasks = 8usize;
    let per_task = MAX_WEB_SEEDS / tasks;
    let mut joins = Vec::new();
    for task in 0..tasks {
        let handle = setup.handle.clone();
        joins.push(tokio::spawn(async move {
            // Nothing listens there: the workers are refused and wait to retry.
            let url = |n: usize| format!("http://127.0.0.1:9/task{task}-seed{n}/");
            for n in 0..per_task {
                anyhow::ensure!(handle.add_web_seed(&url(n)).await?);
                // The same again, and one that is not there.
                anyhow::ensure!(!handle.add_web_seed(&url(n)).await?);
                anyhow::ensure!(!handle.remove_web_seed("http://127.0.0.1:9/nobody/").await?);
            }
            // Take the odd ones away again.
            for n in (1..per_task).step_by(2) {
                anyhow::ensure!(handle.remove_web_seed(&url(n)).await?);
            }
            return Ok(());
        }));
    }
    for join in joins {
        timeout(DEADLINE, join).await???;
    }

    let mut expected: Vec<String> = Vec::new();
    for task in 0..tasks {
        for n in (0..per_task).step_by(2) {
            expected.push(format!("http://127.0.0.1:9/task{task}-seed{n}/"));
        }
    }
    expected.sort();
    let mut actual: Vec<String> = setup
        .handle
        .web_seeds()
        .iter()
        .map(Url::to_string)
        .collect();
    actual.sort();
    ensure!(actual == expected, "{actual:?}");
    // Ids are all different, and one worker runs for each web seed that is listed, none for
    // those that were removed (their workers are gone: `remove_web_seed` waited for them).
    let ids = setup.handle.shared().web_seeds.ids();
    let distinct: std::collections::HashSet<_> = ids.iter().collect();
    ensure!(distinct.len() == ids.len());
    ensure!(setup.running() == ids.len(), "{} workers", setup.running());
    setup.session.stop().await;
    return Ok(());
}
