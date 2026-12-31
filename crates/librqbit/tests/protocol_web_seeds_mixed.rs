#![allow(clippy::needless_return)]

//! BEP 19 web seeds next to BitTorrent peers: one download that gets pieces from both, and what
//! the two sources do to each other (who owns a piece, who may take it over, what is counted).
//!
//! The web seed is the support crate's `WebSeedServer`, which can hold every answer, or hold the
//! body of one in steps. The peer is a `GatedPeer`: a seeder that speaks the wire protocol by
//! hand, answers exactly as many blocks as the test allows, and announces a request window of
//! one block, so that the session reserves one piece at a time for it. With both gated, a test
//! knows at every step what each source has done and is doing, and waits for events (a request
//! that reached a server or a peer, a change of the web seed's stats), never for time.
//!
//! The pieces have two blocks: a piece can be half done.
//!
//! The ownership rules that these tests are about (`PieceTracker`):
//!
//! - a source writes only the pieces that are reserved for it; a chunk of a piece that someone
//!   else owns now, or that is complete, is dropped and nothing is counted for it;
//! - a web seed never takes a piece from someone (it has no speed to compare), a peer may take one
//!   from a web seed that is slower than the peer is;
//! - what a source had reserved goes back to the queue when the source goes away.

#[allow(dead_code)]
mod common;
#[path = "web_seed_support/gated_peer.rs"]
mod gated_peer;
#[allow(dead_code)]
mod web_seed_support;

use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use common::{DEADLINE, LocalSession, completed};
use gated_peer::{CHUNK, GatedPeer, PeerConfig};
use librqbit::{
    AddTorrentOptions, ListenerMode, ManagedTorrent, WebSeedFailureKind, WebSeedState, WebSeedStats,
};
use librqbit_core::{
    info_hash::{InfoHashes, META_VERSION_V2, TorrentVersion},
    torrent_metainfo_v2::split_torrent_file,
};
use librqbit_protocol_test_support::{
    content::deterministic_bytes,
    web_seed::{WebSeedFault, WebSeedRequest, WebSeedServer},
};
use tempfile::TempDir;
use tokio::time::timeout;
use web_seed_support::{Built, Dataset, add_to, answered, arrived, build, parse_range, settled};

const PIECE: usize = 2 * CHUNK;
/// Blocks in a piece.
const BLOCKS: usize = PIECE / CHUNK;
const PIECES: usize = 24;
const LENGTH: usize = PIECES * PIECE;
/// Permits that no test uses up.
const PLENTY: usize = 1_000_000;

async fn bounded<T>(what: &str, future: impl Future<Output = Result<T>>) -> Result<T> {
    return timeout(DEADLINE, future)
        .await
        .with_context(|| format!("timed out waiting for {what}"))?;
}

// -------------------------------------------------------------------------------------------
// The torrent, the servers and the session
// -------------------------------------------------------------------------------------------

/// A one-file torrent of `PIECES` pieces, made by `create_torrent`.
struct Torrent {
    dataset: Dataset,
    built: Built,
    content: Arc<Vec<u8>>,
    /// What goes in the handshake.
    hash: [u8; 20],
    version: TorrentVersion,
}

impl Torrent {
    async fn new(name: &str, seed: u64, version: TorrentVersion) -> Result<Self> {
        let content = deterministic_bytes(seed, LENGTH);
        let dataset = Dataset::single(name, content.clone());
        let built = build(&dataset, version, PIECE as u32).await?;
        let parts = split_torrent_file(&built.torrent)?;
        let hashes = InfoHashes::from_info_bytes(
            parts.info_bytes,
            version != TorrentVersion::V2,
            (version != TorrentVersion::V1).then_some(META_VERSION_V2),
        )?;
        return Ok(Self {
            dataset,
            built,
            content: Arc::new(content),
            hash: hashes.primary().0,
            version,
        });
    }

    fn peer_config(&self) -> PeerConfig {
        let mut config = PeerConfig::new(self.hash, self.content.clone(), PIECE);
        config.v2 = self.version == TorrentVersion::V2;
        return config;
    }
}

/// One torrent, its web seed, its peer and a session that has not been given the torrent yet.
struct Setup {
    torrent: Torrent,
    server: WebSeedServer,
    peer: GatedPeer,
    session: LocalSession,
    root: TempDir,
}

impl Setup {
    /// `tweak` says what the peer is.
    async fn new(version: TorrentVersion, tweak: impl FnOnce(&mut PeerConfig)) -> Result<Self> {
        let torrent = Torrent::new("mixed.bin", 77, version).await?;
        let server = torrent.dataset.server(&[]).await?;
        let mut config = torrent.peer_config();
        tweak(&mut config);
        let peer = GatedPeer::bind(config).await?;
        let root = TempDir::new()?;
        let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
        return Ok(Self {
            torrent,
            server,
            peer,
            session,
            root,
        });
    }

    /// Adds the torrent, with the server as its web seed and the peer as its peer.
    async fn start(self) -> Result<Rig> {
        let handle = add_to(
            &self.session,
            self.torrent.built.torrent.clone(),
            AddTorrentOptions {
                web_seeds: Some(vec![self.server.base_url(&[])]),
                initial_peers: Some(vec![self.peer.address()]),
                ..Default::default()
            },
        )
        .await?;
        return Ok(Rig {
            setup: self,
            handle,
        });
    }
}

struct Rig {
    setup: Setup,
    handle: Arc<ManagedTorrent>,
}

impl Rig {
    fn server(&self) -> &WebSeedServer {
        return &self.setup.server;
    }

    fn peer(&self) -> &GatedPeer {
        return &self.setup.peer;
    }

    fn web(&self) -> Result<WebSeedStats> {
        return only(self.handle.web_seed_stats());
    }

    /// Waits until `done` says yes about the web seed's stats.
    async fn wait_web(&self, done: impl Fn(&WebSeedStats) -> bool) -> Result<WebSeedStats> {
        let stats = timeout(
            DEADLINE,
            self.handle.wait_web_seed_stats(|stats| done(&stats[0])),
        )
        .await
        .with_context(|| {
            format!(
                "the web seed never was as waited for: {:#?}",
                self.handle.web_seed_stats()
            )
        })?;
        return only(stats);
    }

    /// The web seed's stats once it has recorded `pieces` pieces and is idle: a torrent that its
    /// web seed completes is complete before the web seed has counted the piece that did it.
    async fn web_after(&self, pieces: usize) -> Result<WebSeedStats> {
        return self
            .wait_web(|stats| stats.pieces_ok == pieces as u64 && stats.state == WebSeedState::Idle)
            .await;
    }

    /// The piece that the web seed is getting (waits for it to be getting one).
    async fn fetching(&self) -> Result<u32> {
        let stats = self
            .wait_web(|stats| matches!(stats.state, WebSeedState::Fetching { .. }))
            .await?;
        let WebSeedState::Fetching { piece } = stats.state else {
            bail!("not fetching: {stats:#?}");
        };
        return Ok(piece);
    }

    async fn completed(&self) -> Result<()> {
        return completed(&self.handle).await;
    }

    fn numbers(&self) -> Result<Numbers> {
        return numbers(&self.handle);
    }

    fn peer_numbers(&self) -> Result<PeerNumbers> {
        return peer_numbers(&self.handle, self.peer().address());
    }

    fn verify_disk(&self) -> Result<()> {
        return self.setup.torrent.dataset.verify(self.setup.root.path());
    }
}

fn only(stats: Vec<WebSeedStats>) -> Result<WebSeedStats> {
    ensure!(stats.len() == 1, "{} web seeds: {stats:#?}", stats.len());
    return Ok(stats.into_iter().next().unwrap());
}

/// What the torrent says about itself.
#[derive(Debug)]
struct Numbers {
    /// Bytes that came in over the network and were taken for writing.
    fetched_bytes: u64,
    verified_pieces: u64,
    verified_bytes: u64,
}

fn numbers(handle: &ManagedTorrent) -> Result<Numbers> {
    let snapshot = handle.live().context("not live")?.stats_snapshot();
    return Ok(Numbers {
        fetched_bytes: snapshot.fetched_bytes,
        verified_pieces: snapshot.downloaded_and_checked_pieces,
        verified_bytes: snapshot.downloaded_and_checked_bytes,
    });
}

/// What the torrent says about one peer.
#[derive(Debug)]
struct PeerNumbers {
    /// Pieces that this peer completed and that passed their check.
    verified_pieces: u32,
    /// Bytes of blocks that it sent and the torrent asked for.
    fetched_bytes: u64,
    stole: u32,
    was_stolen_from: u32,
}

fn peer_numbers(handle: &ManagedTorrent, address: SocketAddr) -> Result<PeerNumbers> {
    let live = handle.live().context("not live")?;
    let snapshot =
        live.per_peer_stats_snapshot(serde_json::from_value(serde_json::json!({"state": "all"}))?);
    let stats = snapshot
        .peers
        .get(&address.to_string())
        .with_context(|| format!("no stats for the peer {address}"))?;
    return Ok(PeerNumbers {
        verified_pieces: stats.counters.downloaded_and_checked_pieces,
        fetched_bytes: stats.counters.fetched_bytes,
        stole: stats.counters.times_i_stole,
        was_stolen_from: stats.counters.times_stolen_from_me,
    });
}

/// The piece that a ranged request is for, which has to be exactly one whole piece.
fn piece_of(request: &WebSeedRequest) -> Result<u32> {
    let range = request
        .range
        .as_deref()
        .context("a request without Range")?;
    let (first, last) = parse_range(range)?;
    ensure!(
        first % PIECE as u64 == 0 && last + 1 - first == PIECE as u64,
        "not one whole piece: {range}"
    );
    return Ok(u32::try_from(first / PIECE as u64)?);
}

/// The pieces of the requests, which were all answered in full (206 and a whole piece sent),
/// sorted.
fn pieces_sent(requests: &[WebSeedRequest]) -> Result<Vec<u32>> {
    let mut pieces = Vec::new();
    for request in requests {
        ensure!(request.status == Some(206), "not answered: {request:?}");
        ensure!(
            request.bytes_sent == PIECE as u64,
            "not a whole piece sent: {request:?}"
        );
        pieces.push(piece_of(request)?);
    }
    pieces.sort_unstable();
    return Ok(pieces);
}

fn range(from: usize, to: usize) -> impl Iterator<Item = u32> {
    return from as u32..to as u32;
}

/// The pieces of `log.served`, each block once: `blocks` blocks for every piece in `pieces`.
fn ensure_served_exactly(served: &[gated_peer::Block], pieces: &[u32]) -> Result<()> {
    let mut expected: Vec<gated_peer::Block> = pieces
        .iter()
        .flat_map(|piece| (0..BLOCKS).map(move |block| (*piece, (block * CHUNK) as u32)))
        .collect();
    let mut served = served.to_vec();
    served.sort_unstable();
    expected.sort_unstable();
    ensure!(
        served == expected,
        "the peer served {served:?}, expected {expected:?}"
    );
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// (a), (g): both sources contribute
// -------------------------------------------------------------------------------------------

/// How many pieces the peer serves in full before it stalls.
const K: usize = 5;

/// A torrent with a web seed and a peer that serves exactly `K` pieces and then stalls.
///
/// The web seed's first request is held until the peer has done its share, so that the peer's
/// pieces are not taken by the web seed first: the web seed has piece 0, and the peer is given
/// the pieces after it (it has no piece 0, so it could not take that one over: whether a peer
/// takes pieces from a web seed is for the tests of stealing below).
///
/// Then the web seed gets everything that nobody has reserved, the torrent waits for the piece
/// that the stalled peer has reserved, and when the peer is let go on it completes. The two
/// sources' bytes add up to the length of the file, and every piece is verified once.
async fn web_seed_and_peer_each_do_their_share(version: TorrentVersion) -> Result<()> {
    let setup = Setup::new(version, |peer| {
        // Pieces 1 to K+1, and answers for exactly the first K of them.
        peer.pieces = range(1, K + 2).collect();
        peer.blocks = K * BLOCKS;
    })
    .await?;
    let hold = setup.server.hold_responses();
    let rig = setup.start().await?;

    // The web seed has piece 0, and its request is at the server.
    bounded("the web seed's request", arrived(rig.server(), 1)).await?;
    ensure!(rig.fetching().await? == 0);
    rig.peer().open();

    // The peer serves K pieces, and then the first block of the next one is asked for and
    // waits: nothing more was or will be answered.
    let log = bounded(
        "the stalled request",
        rig.peer().wait_for_requests(K * BLOCKS + 1),
    )
    .await?;
    ensure!(log.served.len() == K * BLOCKS, "{log:?}");
    ensure!(
        rig.server().request_count() == 1,
        "the web seed was asked more while held"
    );

    // Now the web seed goes on: everything that is not reserved for the peer.
    hold.release();
    let web_pieces = PIECES - K - 1;
    let web = rig
        .wait_web(|stats| stats.pieces_ok == web_pieces as u64 && stats.state == WebSeedState::Idle)
        .await?;
    ensure!(
        !rig.handle.stats().finished,
        "finished without the stalled piece"
    );
    ensure!(web.fetched_bytes == (web_pieces * PIECE) as u64, "{web:#?}");

    // The peer is let go on: the one piece that it has reserved.
    rig.peer().allow(BLOCKS);
    rig.completed().await?;
    rig.verify_disk()?;

    let web = rig.web()?;
    let requests = settled(rig.server()).await?;
    let mut expected_web: Vec<u32> = vec![0];
    expected_web.extend(range(K + 2, PIECES));
    ensure!(
        pieces_sent(&requests)? == expected_web,
        "the web seed was asked for {:?}",
        pieces_sent(&requests)
    );
    // The web seed's own count is what the server wrote.
    ensure!(web.requests == requests.len() as u64, "{web:#?}");
    ensure!(
        web.fetched_bytes == requests.iter().map(|r| r.bytes_sent).sum::<u64>(),
        "{web:#?}"
    );
    ensure!(
        (web.pieces_ok, web.strikes, web.failures.total) == (web_pieces as u64, 0, 0),
        "{web:#?}"
    );

    // The peer's: pieces 1 to K+1, every block once, and it asked for nothing twice.
    let log = rig.peer().log();
    let peer_pieces: Vec<u32> = range(1, K + 2).collect();
    ensure_served_exactly(&log.served, &peer_pieces)?;
    ensure!(
        log.requests.len() == (K + 1) * BLOCKS && log.cancels.is_empty(),
        "{log:?}"
    );
    let peer = rig.peer_numbers()?;
    ensure!(
        (peer.verified_pieces, peer.fetched_bytes, peer.stole)
            == (K as u32 + 1, ((K + 1) * PIECE) as u64, 0),
        "{peer:?}"
    );

    // Together: every byte of the file arrived once, and every piece was verified once.
    let torrent = rig.numbers()?;
    ensure!(
        web.pieces_ok + u64::from(peer.verified_pieces) == PIECES as u64,
        "{web:#?} / {peer:?}"
    );
    ensure!(
        web.fetched_bytes + peer.fetched_bytes == LENGTH as u64,
        "{web:#?} / {peer:?}"
    );
    ensure!(torrent.fetched_bytes == LENGTH as u64, "{torrent:?}");
    ensure!(
        (torrent.verified_pieces, torrent.verified_bytes) == (PIECES as u64, LENGTH as u64),
        "{torrent:?}"
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v1_web_seed_and_peer_each_do_their_share() -> Result<()> {
    return web_seed_and_peer_each_do_their_share(TorrentVersion::V1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v2_web_seed_and_peer_each_do_their_share() -> Result<()> {
    return web_seed_and_peer_each_do_their_share(TorrentVersion::V2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hybrid_web_seed_and_peer_each_do_their_share() -> Result<()> {
    return web_seed_and_peer_each_do_their_share(TorrentVersion::Hybrid).await;
}

// -------------------------------------------------------------------------------------------
// (b): a peer takes a piece from a web seed that is getting it
// -------------------------------------------------------------------------------------------

/// The web seed's first answer comes in steps: it is let through up to its first block, so that
/// the web seed has written half of piece W and waits for the other half. Then a peer that has
/// every piece is let in, one piece at a time, each taking two milliseconds at least. Once it has
/// done enough of them (the web seed's piece is more than ten times as old as the average time of
/// the peer's pieces, which holds after ten of them whatever the speed of the machine) it takes
/// piece W from the web seed: its request for W is what the test waits for.
///
/// Then the web seed's second block is let through. The web seed must find that the piece is not
/// its own any more: the block is not written and not counted, the web seed asks for nothing
/// more of that piece, and the torrent verifies.
///
/// `peer_holds_piece`: the peer's answer for W is held back until the web seed has seen its
/// block through, so that the web seed finds the piece reserved for the peer. Without it the peer
/// finishes W (and the whole torrent: the web seed is waiting for its block) first, and the web
/// seed finds the piece done.
async fn a_peer_takes_a_piece_that_the_web_seed_is_getting(peer_holds_piece: bool) -> Result<()> {
    let setup = Setup::new(TorrentVersion::V1, |peer| {
        peer.latency = Duration::from_millis(2);
        peer.blocks = PLENTY;
    })
    .await?;
    setup
        .server
        .fail_next(1, WebSeedFault::Trickle { step: CHUNK });
    let rig = setup.start().await?;

    // The web seed's request is at the server; its first block comes and is written.
    bounded("the web seed's request", arrived(rig.server(), 1)).await?;
    rig.server().release_trickle(1);
    let web = rig
        .wait_web(|stats| stats.fetched_bytes == CHUNK as u64)
        .await?;
    let WebSeedState::Fetching { piece: w } = web.state else {
        bail!("not fetching: {web:#?}");
    };
    if peer_holds_piece {
        rig.peer().hold_piece(w);
    }

    // The peer comes, and asks for the web seed's piece.
    rig.peer().open();
    let log = bounded(
        "the peer's request for W",
        rig.peer().wait_for_request_of_piece(w),
    )
    .await?;
    let before_w = log.served.len() / BLOCKS;
    ensure!(
        log.served.iter().all(|(piece, _)| *piece != w),
        "the peer served W: {log:?}"
    );
    ensure!(
        rig.peer_numbers()?.stole == 1,
        "the peer did not steal: {:?}",
        rig.peer_numbers()
    );
    // The web seed does not know yet: it waits for the rest of its answer.
    ensure!(rig.web()?.state == WebSeedState::Fetching { piece: w });

    if peer_holds_piece {
        // The web seed's second block arrives while the piece is the peer's and not complete.
        rig.server().release_trickle(1);
        answered(rig.server(), 1).await?;
        let web_pieces = PIECES - before_w - 1;
        // It goes on with the rest, which nobody has reserved, and leaves W alone.
        let web = rig
            .wait_web(|stats| {
                stats.pieces_ok == web_pieces as u64 && stats.state == WebSeedState::Idle
            })
            .await?;
        ensure!(
            web.fetched_bytes == (web_pieces * PIECE + CHUNK) as u64,
            "bytes of the dropped block were counted: {web:#?}"
        );
        ensure!(!rig.handle.stats().finished);
        rig.peer().release_piece(w);
        rig.completed().await?;
    } else {
        rig.completed().await?;
        // Done by the peer; the web seed has not been told anything, and the block that it was
        // waiting for comes now.
        let web = rig.web()?;
        ensure!(
            (web.pieces_ok, web.fetched_bytes) == (0, CHUNK as u64),
            "{web:#?}"
        );
        rig.server().release_trickle(1);
        answered(rig.server(), 1).await?;
        rig.wait_web(|stats| stats.state == WebSeedState::Idle)
            .await?;
    }
    rig.verify_disk()?;

    let web = rig.web()?;
    let peer = rig.peer_numbers()?;
    let torrent = rig.numbers()?;
    let requests = settled(rig.server()).await?;
    // The first request was answered in full: the dropped block was sent, and not used.
    ensure!(
        web.state == WebSeedState::Idle && web.strikes == 0 && web.failures.total == 0,
        "{web:#?}"
    );
    ensure!(requests[0].bytes_sent == PIECE as u64, "{:?}", requests[0]);
    ensure!(web.requests == requests.len() as u64, "{web:#?}");
    let web_requested = pieces_sent(&requests)?;
    ensure!(
        web_requested.iter().filter(|piece| **piece == w).count() == 1,
        "W was asked for again: {web_requested:?}"
    );
    // Only the block that was written before the steal is the web seed's for W; the peer
    // received W whole, and completed it.
    ensure!(
        web.fetched_bytes == ((web.pieces_ok as usize) * PIECE + CHUNK) as u64,
        "{web:#?}"
    );
    ensure!(peer.stole == 1, "{peer:?}");
    ensure!(
        web.pieces_ok + u64::from(peer.verified_pieces) == PIECES as u64,
        "{web:#?} / {peer:?}"
    );
    // The peer's received bytes and the web seed's accepted ones are all that came in: the
    // block of W that both sent is the only one that is there twice.
    ensure!(
        peer.fetched_bytes == u64::from(peer.verified_pieces) * PIECE as u64,
        "{peer:?}"
    );
    ensure!(
        torrent.fetched_bytes == LENGTH as u64 + CHUNK as u64,
        "{torrent:?} / {web:#?} / {peer:?}"
    );
    ensure!(
        torrent.fetched_bytes == web.fetched_bytes + peer.fetched_bytes,
        "{torrent:?} / {web:#?} / {peer:?}"
    );
    ensure!(
        (torrent.verified_pieces, torrent.verified_bytes) == (PIECES as u64, LENGTH as u64),
        "{torrent:?}"
    );
    // Every block of the peer's once.
    let served = rig.peer().log().served;
    let mut seen = served.clone();
    seen.sort_unstable();
    seen.dedup();
    ensure!(
        seen.len() == served.len(),
        "a block was sent twice: {served:?}"
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_takes_a_piece_from_a_web_seed_and_the_rest_of_the_web_seeds_answer_is_dropped_while_the_peer_owns_it()
-> Result<()> {
    return a_peer_takes_a_piece_that_the_web_seed_is_getting(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_takes_a_piece_from_a_web_seed_and_the_rest_of_the_web_seeds_answer_is_dropped_after_the_piece_is_done()
-> Result<()> {
    return a_peer_takes_a_piece_that_the_web_seed_is_getting(false).await;
}

// -------------------------------------------------------------------------------------------
// (c): a peer that gives nothing is not needed
// -------------------------------------------------------------------------------------------

/// A peer that is connected, has every piece, is wanted (the session is interested) and is
/// choking: the web seed's answers are held until that is so, and then it gets the whole torrent.
/// The peer was given no piece to wait for, and gets none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_chokes_is_not_needed_and_gets_no_piece() -> Result<()> {
    let setup = Setup::new(TorrentVersion::V1, |peer| {
        peer.open = true;
        peer.unchoke = false;
    })
    .await?;
    let hold = setup.server.hold_responses();
    let rig = setup.start().await?;
    bounded("the web seed's request", arrived(rig.server(), 1)).await?;
    bounded(
        "the session's interest",
        rig.peer().wait_for(|log| log.interested),
    )
    .await?;
    hold.release();
    rig.completed().await?;
    rig.verify_disk()?;

    let web = rig.web_after(PIECES).await?;
    let requests = settled(rig.server()).await?;
    ensure!(pieces_sent(&requests)? == range(0, PIECES).collect::<Vec<_>>());
    ensure!(
        (web.pieces_ok, web.fetched_bytes) == (PIECES as u64, LENGTH as u64),
        "{web:#?}"
    );
    let log = rig.peer().log();
    ensure!(log.requests.is_empty() && log.served.is_empty(), "{log:?}");
    let peer = rig.peer_numbers()?;
    ensure!(
        (peer.verified_pieces, peer.fetched_bytes, peer.stole) == (0, 0, 0),
        "{peer:?}"
    );
    let torrent = rig.numbers()?;
    ensure!(
        (
            torrent.fetched_bytes,
            torrent.verified_pieces,
            torrent.verified_bytes
        ) == (LENGTH as u64, PIECES as u64, LENGTH as u64),
        "{torrent:?}"
    );
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// (d): a peer leaves in the middle of a piece
// -------------------------------------------------------------------------------------------

/// The peer serves one piece and a block of the next, and its connection ends while the web
/// seed's first answer is held. The piece that the peer had half done goes back to the queue, and
/// the web seed gets the whole of it (not the half that is missing): the torrent completes, and
/// nothing of the peer's half piece is in the count of verified bytes twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_leaves_in_the_middle_of_a_piece_gives_it_back_for_the_web_seed() -> Result<()>
{
    let setup = Setup::new(TorrentVersion::V1, |peer| {
        peer.pieces = range(1, PIECES).collect();
        peer.blocks = BLOCKS + 1;
    })
    .await?;
    let hold = setup.server.hold_responses();
    let rig = setup.start().await?;
    bounded("the web seed's request", arrived(rig.server(), 1)).await?;
    ensure!(rig.fetching().await? == 0);
    rig.peer().open();
    let log = bounded(
        "the stalled request",
        rig.peer().wait_for_requests(BLOCKS + 2),
    )
    .await?;
    ensure!(log.served.len() == BLOCKS + 1, "{log:?}");
    let first = log.requests[0].0;
    let second = log.requests[BLOCKS].0;
    ensure!(
        first != second && log.requests[BLOCKS + 1].0 == second,
        "{log:?}"
    );
    // The session is waiting for the second block of `second`.
    rig.peer().disconnect();

    hold.release();
    rig.completed().await?;
    rig.verify_disk()?;

    let web = rig.web_after(PIECES - 1).await?;
    let requests = settled(rig.server()).await?;
    let mut expected: Vec<u32> = range(0, PIECES).filter(|piece| *piece != first).collect();
    expected.sort_unstable();
    // Whole pieces, and the half done one among them, once.
    ensure!(
        pieces_sent(&requests)? == expected,
        "the web seed was asked for {:?}, the peer had {first}",
        pieces_sent(&requests)
    );
    ensure!(
        (web.pieces_ok, web.fetched_bytes) == ((PIECES - 1) as u64, ((PIECES - 1) * PIECE) as u64),
        "{web:#?}"
    );
    let peer = rig.peer_numbers()?;
    ensure!(
        (peer.verified_pieces, peer.fetched_bytes, peer.stole)
            == (1, (BLOCKS + 1) as u64 * CHUNK as u64, 0),
        "{peer:?}"
    );
    let torrent = rig.numbers()?;
    ensure!(
        torrent.fetched_bytes == LENGTH as u64 + CHUNK as u64,
        "{torrent:?}"
    );
    ensure!(
        (torrent.verified_pieces, torrent.verified_bytes) == (PIECES as u64, LENGTH as u64),
        "{torrent:?}"
    );
    ensure!(rig.peer().log().connections == 1);
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// (e): the web seed sends wrong bytes
// -------------------------------------------------------------------------------------------

/// The web seed answers with wrong bytes, and the peer is there with a piece reserved and
/// stalled. The web seed's pieces fail their check, it is banned at the third, nothing of what it
/// sent stays, and the peer (let go on after the ban) gives the whole torrent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_that_sends_wrong_bytes_is_banned_and_the_peer_completes_the_torrent()
-> Result<()> {
    let setup = Setup::new(TorrentVersion::V1, |peer| {
        peer.open = true;
        peer.blocks = 0;
    })
    .await?;
    setup.server.set_fault(WebSeedFault::WrongBytes);
    let rig = setup.start().await?;

    let web = rig
        .wait_web(|stats| matches!(stats.state, WebSeedState::Banned { .. }))
        .await?;
    ensure!(web.state == WebSeedState::Banned { strikes: 3 }, "{web:#?}");
    // The peer has a piece reserved and waits.
    bounded("the peer's request", rig.peer().wait_for_requests(1)).await?;
    ensure!(rig.peer().log().served.is_empty());
    ensure!(!rig.handle.stats().finished);

    rig.peer().allow(PLENTY);
    rig.completed().await?;
    // Whatever the web seed wrote was written over, and nothing of it was believed.
    rig.verify_disk()?;

    let requests = settled(rig.server()).await?;
    ensure!(requests.len() == 3, "{requests:?}");
    ensure!(
        requests
            .iter()
            .all(|r| r.fault == Some(WebSeedFault::WrongBytes) && r.bytes_sent == PIECE as u64),
        "{requests:?}"
    );
    let web = rig.web()?;
    ensure!(web.state == WebSeedState::Banned { strikes: 3 }, "{web:#?}");
    ensure!(
        (web.strikes, web.pieces_ok, web.requests) == (3, 0, 3),
        "{web:#?}"
    );
    ensure!(
        web.failures
            .by_kind
            .iter()
            .map(|(k, c)| (*k, *c))
            .collect::<Vec<_>>()
            == [(WebSeedFailureKind::CorruptPiece, 3)],
        "{web:#?}"
    );
    // What it sent was taken for writing (and thrown away by the check).
    ensure!(web.fetched_bytes == (3 * PIECE) as u64, "{web:#?}");
    let peer = rig.peer_numbers()?;
    ensure!(
        (peer.verified_pieces, peer.fetched_bytes) == (PIECES as u32, LENGTH as u64),
        "{peer:?}"
    );
    let torrent = rig.numbers()?;
    ensure!(
        (torrent.verified_pieces, torrent.verified_bytes) == (PIECES as u64, LENGTH as u64),
        "{torrent:?}"
    );
    ensure!(
        torrent.fetched_bytes == LENGTH as u64 + web.fetched_bytes,
        "{torrent:?}"
    );
    ensure_served_exactly(
        &rig.peer().log().served,
        &range(0, PIECES).collect::<Vec<_>>(),
    )?;
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// (f): pause and unpause while both are working
// -------------------------------------------------------------------------------------------

/// Both sources are in the middle of something: the web seed's request is held, the peer has
/// served `K` pieces and a block of the next. The torrent is paused (everything reserved goes
/// back to the queue, the web seed's request is abandoned, the peer's connection ends) and
/// unpaused. The web seed's stats stay as they were, both sources come back, and the only thing
/// fetched twice is the one block of the half done piece, which the pause explains.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pausing_and_unpausing_with_both_sources_in_the_middle_of_a_piece() -> Result<()> {
    let setup = Setup::new(TorrentVersion::V1, |peer| {
        peer.pieces = range(1, K + 2).collect();
        peer.blocks = K * BLOCKS + 1;
        peer.accept_again = true;
    })
    .await?;
    let hold = setup.server.hold_responses();
    let rig = setup.start().await?;
    bounded("the web seed's request", arrived(rig.server(), 1)).await?;
    ensure!(rig.fetching().await? == 0);
    rig.peer().open();
    let log = bounded(
        "the stalled request",
        rig.peer().wait_for_requests(K * BLOCKS + 2),
    )
    .await?;
    ensure!(log.served.len() == K * BLOCKS + 1, "{log:?}");
    let half_done = log.requests[K * BLOCKS].0;
    // The pieces that the peer has are taken in order, so the half done one is the last.
    ensure!(half_done == K as u32 + 1, "{log:?}");

    rig.setup.session.pause(&rig.handle).await?;
    ensure!(rig.handle.live().is_none());
    // What the web seed did is kept; it is not doing it now (its task ends after the pause
    // returns, and says so).
    let web = rig
        .wait_web(|stats| stats.state == WebSeedState::Idle)
        .await?;
    ensure!(
        (web.requests, web.fetched_bytes, web.pieces_ok) == (1, 0, 0),
        "{web:#?}"
    );

    rig.setup.session.unpause(&rig.handle).await?;
    // Both are back: the web seed asks again (the server holds that one too), and the peer is
    // asked for the half done piece from its start.
    bounded("the second request", arrived(rig.server(), 2)).await?;
    bounded(
        "the peer's second connection",
        rig.peer().wait_for_connections(2),
    )
    .await?;
    let log = bounded(
        "the peer's request",
        rig.peer().wait_for_requests(K * BLOCKS + 3),
    )
    .await?;
    ensure!(
        log.requests[K * BLOCKS + 2] == (half_done, 0, CHUNK as u32),
        "{log:?}"
    );
    ensure!(rig.fetching().await? == 0);
    ensure!(rig.setup.server.request_count() == 2);

    hold.release();
    rig.peer().allow(BLOCKS);
    rig.completed().await?;
    rig.verify_disk()?;

    let web = rig.web_after(PIECES - K - 1).await?;
    let requests = settled(rig.server()).await?;
    // The abandoned request is the first. Its answer went to a connection that was gone: it says
    // nothing about what the web seed got.
    ensure!(requests.len() == 1 + (PIECES - K - 1), "{requests:?}");
    ensure!(piece_of(&requests[0])? == 0);
    let live_requests = &requests[1..];
    let mut expected_web: Vec<u32> = vec![0];
    expected_web.extend(range(K + 2, PIECES));
    ensure!(
        pieces_sent(live_requests)? == expected_web,
        "after the pause the web seed was asked for {:?}",
        pieces_sent(live_requests)
    );
    ensure!(web.requests == requests.len() as u64, "{web:#?}");
    ensure!(
        web.fetched_bytes == live_requests.iter().map(|r| r.bytes_sent).sum::<u64>(),
        "{web:#?}"
    );
    ensure!(
        web.pieces_ok == (PIECES - K - 1) as u64
            && web.fetched_bytes == ((PIECES - K - 1) * PIECE) as u64,
        "{web:#?}"
    );

    // The peer sent the half done piece's first block twice, and nothing else twice.
    let log = rig.peer().log();
    ensure!(
        log.connections == 2 && log.served.len() == (K + 1) * BLOCKS + 1,
        "{log:?}"
    );
    let mut once = log.served.clone();
    once.sort_unstable();
    once.dedup();
    ensure!(once.len() == (K + 1) * BLOCKS, "{log:?}");
    ensure!(
        log.served
            .iter()
            .filter(|block| **block == (half_done, 0))
            .count()
            == 2,
        "{log:?}"
    );
    ensure_served_exactly(&once, &range(1, K + 2).collect::<Vec<_>>())?;

    // After the restart the torrent knows what the second run did: the half done piece, from
    // either source, and the web seed's pieces; the K pieces from before were kept.
    let peer = rig.peer_numbers()?;
    ensure!(
        (peer.verified_pieces, peer.fetched_bytes, peer.stole) == (1, PIECE as u64, 0),
        "{peer:?}"
    );
    let torrent = rig.numbers()?;
    ensure!(
        torrent.fetched_bytes == web.fetched_bytes + peer.fetched_bytes,
        "{torrent:?} / {web:#?} / {peer:?}"
    );
    ensure!(
        torrent.fetched_bytes == ((PIECES - K) * PIECE) as u64,
        "{torrent:?}"
    );
    ensure!(
        (torrent.verified_pieces, torrent.verified_bytes)
            == ((PIECES - K) as u64, ((PIECES - K) * PIECE) as u64),
        "{torrent:?}"
    );
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// (h): two torrents with the same web seed server
// -------------------------------------------------------------------------------------------

/// Two torrents in one session, with web seeds on the same server (which has the files of both)
/// and one peer for the first. The server's requests and each torrent's stats are each
/// torrent's own: nothing that one asks for is counted for the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_torrents_that_share_a_web_seed_server_do_not_share_requests_or_stats() -> Result<()> {
    let alpha = Torrent::new("alpha.bin", 41, TorrentVersion::V1).await?;
    let beta = Torrent::new("beta.bin", 42, TorrentVersion::V1).await?;
    ensure!(alpha.hash != beta.hash);
    let mut files = alpha.dataset.server_files(&[]);
    files.extend(beta.dataset.server_files(&[]));
    let server = WebSeedServer::bind(web_seed_support::LOCALHOST, files).await?;
    let mut config = alpha.peer_config();
    config.pieces = range(1, K + 2).collect();
    config.blocks = K * BLOCKS;
    let peer = GatedPeer::bind(config).await?;
    let root = TempDir::new()?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;

    let hold = server.hold_responses();
    let url = server.base_url(&[]);
    let a = add_to(
        &session,
        alpha.built.torrent.clone(),
        AddTorrentOptions {
            web_seeds: Some(vec![url.clone()]),
            initial_peers: Some(vec![peer.address()]),
            ..Default::default()
        },
    )
    .await?;
    let b = add_to(
        &session,
        beta.built.torrent.clone(),
        AddTorrentOptions {
            web_seeds: Some(vec![url]),
            ..Default::default()
        },
    )
    .await?;
    // One request each, for the piece 0 of each file.
    bounded("both requests", arrived(&server, 2)).await?;
    let requests = server.requests();
    let mut paths: Vec<String> = requests.iter().map(WebSeedRequest::path_string).collect();
    paths.sort();
    ensure!(paths == ["alpha.bin", "beta.bin"], "{paths:?}");
    for handle in [&a, &b] {
        let stats = timeout(
            DEADLINE,
            handle.wait_web_seed_stats(|stats| {
                matches!(stats[0].state, WebSeedState::Fetching { .. })
            }),
        )
        .await?;
        ensure!(stats.len() == 1 && stats[0].requests == 1, "{stats:#?}");
    }

    // The peer of the first torrent serves K pieces and stalls.
    peer.open();
    let log = bounded(
        "the stalled request",
        peer.wait_for_requests(K * BLOCKS + 1),
    )
    .await?;
    ensure!(log.served.len() == K * BLOCKS);
    hold.release();

    // The second torrent has only its web seed: all of it.
    completed(&b).await?;
    // The web seed counts the piece that completed the torrent after it did.
    let b_stats = only(
        timeout(
            DEADLINE,
            b.wait_web_seed_stats(|stats| {
                stats[0].pieces_ok == PIECES as u64 && stats[0].state == WebSeedState::Idle
            }),
        )
        .await?,
    )?;
    ensure!(
        (b_stats.pieces_ok, b_stats.requests, b_stats.fetched_bytes)
            == (PIECES as u64, PIECES as u64, LENGTH as u64),
        "{b_stats:#?}"
    );
    // The first needs the peer's last piece.
    let a_pieces = PIECES - K - 1;
    timeout(
        DEADLINE,
        a.wait_web_seed_stats(|stats| stats[0].pieces_ok == a_pieces as u64),
    )
    .await?;
    ensure!(!a.stats().finished);
    peer.allow(BLOCKS);
    completed(&a).await?;

    alpha.dataset.verify(root.path())?;
    beta.dataset.verify(root.path())?;
    let requests = settled(&server).await?;
    let of = |name: &str| -> Vec<WebSeedRequest> {
        requests
            .iter()
            .filter(|request| request.path_string() == name)
            .cloned()
            .collect()
    };
    let (alpha_requests, beta_requests) = (of("alpha.bin"), of("beta.bin"));
    ensure!(alpha_requests.len() + beta_requests.len() == requests.len());
    ensure!(pieces_sent(&beta_requests)? == range(0, PIECES).collect::<Vec<_>>());
    let mut expected_alpha: Vec<u32> = vec![0];
    expected_alpha.extend(range(K + 2, PIECES));
    ensure!(pieces_sent(&alpha_requests)? == expected_alpha);
    let a_stats = only(a.web_seed_stats())?;
    ensure!(
        (a_stats.requests, a_stats.pieces_ok, a_stats.fetched_bytes)
            == (
                alpha_requests.len() as u64,
                a_pieces as u64,
                (a_pieces * PIECE) as u64
            ),
        "{a_stats:#?}"
    );
    let b_stats = only(b.web_seed_stats())?;
    ensure!(
        b_stats.requests == beta_requests.len() as u64,
        "{b_stats:#?}"
    );
    // And each torrent's own totals.
    let (a_numbers, b_numbers) = (numbers(&a)?, numbers(&b)?);
    ensure!(
        (a_numbers.fetched_bytes, a_numbers.verified_pieces) == (LENGTH as u64, PIECES as u64),
        "{a_numbers:?}"
    );
    ensure!(
        (b_numbers.fetched_bytes, b_numbers.verified_pieces) == (LENGTH as u64, PIECES as u64),
        "{b_numbers:?}"
    );
    ensure_served_exactly(&peer.log().served, &range(1, K + 2).collect::<Vec<_>>())?;
    let a_peer = peer_numbers(&a, peer.address())?;
    ensure!(
        (
            a_peer.verified_pieces,
            a_peer.fetched_bytes,
            a_peer.stole,
            a_peer.was_stolen_from
        ) == (K as u32 + 1, ((K + 1) * PIECE) as u64, 0, 0),
        "{a_peer:?}"
    );
    return Ok(());
}
