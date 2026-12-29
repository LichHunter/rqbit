#![allow(clippy::needless_return)]

//! BEP 3 choking / optimistic unchoking and BEP 6 choke-time rejects, exercised against a real
//! seed with raw TCP leechers and short choker intervals.

#[allow(dead_code)]
mod common;

use std::{collections::HashSet, net::SocketAddr, num::NonZeroU32, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use common::{LocalSession, completed};
use librqbit::{
    AddTorrent, AddTorrentOptions, ChokeConfig, ListenerMode, ManagedTorrent, limits::LimitsConfig,
};
use librqbit_protocol_test_support::{
    fixtures::TorrentFixture,
    peer::{handshake, wire_message},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, sleep, timeout_at},
};

const PIECE_LENGTH: usize = 16384;
const PIECES: usize = 64;
const BLOCK: u32 = PIECE_LENGTH as u32;
const WAIT: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(600);
/// Long enough that the periodic evaluation never fires inside a test.
const NEVER: Duration = Duration::from_secs(3600);

const ID_CHOKE: u8 = 0;
const ID_UNCHOKE: u8 = 1;
const ID_INTERESTED: u8 = 2;
const ID_NOT_INTERESTED: u8 = 3;
const ID_BITFIELD: u8 = 5;
const ID_REQUEST: u8 = 6;
const ID_PIECE: u8 = 7;
const ID_HAVE_NONE: u8 = 15;
const ID_REJECT: u8 = 16;
const ID_ALLOWED_FAST: u8 = 17;

fn config(slots: usize, optimistic: usize, choke: Duration, rotation: Duration) -> ChokeConfig {
    return ChokeConfig {
        upload_slots: slots,
        optimistic_unchoke_slots: optimistic,
        choke_interval: choke,
        optimistic_unchoke_interval: rotation,
        snub_timeout: Duration::from_secs(60),
    };
}

/// Slots that never rotate by themselves.
fn static_slots(slots: usize) -> ChokeConfig {
    return config(slots, 0, NEVER, NEVER);
}

struct Seed {
    session: LocalSession,
    fixture: TorrentFixture,
    handle: Arc<ManagedTorrent>,
    _root: TempDir,
}

impl Seed {
    async fn new(
        fast: bool,
        choke: Option<ChokeConfig>,
        upload_bps: Option<NonZeroU32>,
    ) -> Result<Self> {
        let root = TempDir::new()?;
        let fixture =
            TorrentFixture::single_file("choke.bin", 301, PIECES * PIECE_LENGTH, PIECE_LENGTH)?;
        fixture.write_seed(root.path())?;
        let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
        let handle = session
            .add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    enable_fast: fast,
                    overwrite: true,
                    disable_trackers: true,
                    choke,
                    ratelimits: LimitsConfig {
                        upload_bps,
                        download_bps: None,
                    },
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .context("seed returned no handle")?;
        completed(&handle).await?;
        return Ok(Self {
            session,
            fixture,
            handle,
            _root: root,
        });
    }

    fn address(&self) -> Result<SocketAddr> {
        return self.session.listen_addr().context("seed has no listener");
    }

    fn unchoked_peers(&self) -> Result<u32> {
        let live = self.handle.live().context("torrent is not live")?;
        return Ok(live.stats_snapshot().unchoked_peers);
    }

    async fn finish(&self, result: Result<()>) -> Result<()> {
        let cleanup = self.session.shutdown().await;
        result?;
        return cleanup;
    }

    fn expected(&self, index: u32, begin: u32, length: u32) -> &[u8] {
        let start = index as usize * PIECE_LENGTH + begin as usize;
        return &self.fixture.content[start..start + length as usize];
    }
}

struct Leecher {
    socket: TcpStream,
    buffered: Vec<u8>,
    unchoked: bool,
    /// Every non-keep-alive frame received, without the length prefix.
    frames: Vec<Vec<u8>>,
}

impl Leecher {
    /// Handshake only: no availability, no interest.
    async fn handshake(seed: &Seed, fast: bool, identity: u8) -> Result<Self> {
        let mut socket = TcpStream::connect(seed.address()?).await?;
        socket.set_nodelay(true)?;
        let mut reserved = [0; 8];
        if fast {
            reserved[7] = 0x04;
        }
        socket
            .write_all(&handshake(seed.fixture.info_hash, [identity; 20], reserved))
            .await?;
        let mut greeting = [0; 68];
        tokio::time::timeout(WAIT, socket.read_exact(&mut greeting))
            .await
            .context("handshake timed out")??;
        return Ok(Self {
            socket,
            buffered: Vec::new(),
            unchoked: false,
            frames: Vec::new(),
        });
    }

    /// Handshake plus the initial availability (nothing). Not interested yet.
    async fn connect(seed: &Seed, fast: bool, identity: u8) -> Result<Self> {
        let mut leecher = Self::handshake(seed, fast, identity).await?;
        let availability = if fast {
            wire_message(ID_HAVE_NONE, &[])
        } else {
            wire_message(ID_BITFIELD, &[0; PIECES / 8])
        };
        leecher.send(&availability).await?;
        return Ok(leecher);
    }

    async fn connect_interested(seed: &Seed, fast: bool, identity: u8) -> Result<Self> {
        let mut leecher = Self::connect(seed, fast, identity).await?;
        leecher.send(&wire_message(ID_INTERESTED, &[])).await?;
        return Ok(leecher);
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<()> {
        return Ok(tokio::time::timeout(WAIT, self.socket.write_all(bytes))
            .await
            .context("write timed out")??);
    }

    async fn request(&mut self, index: u32, begin: u32, length: u32) -> Result<()> {
        return self
            .send(&request_message(ID_REQUEST, index, begin, length))
            .await;
    }

    fn record(&mut self, frame: Vec<u8>) {
        match frame.first().copied() {
            Some(ID_CHOKE) => self.unchoked = false,
            Some(ID_UNCHOKE) => self.unchoked = true,
            _ => {}
        }
        if !frame.is_empty() {
            self.frames.push(frame);
        }
    }

    /// Reads and records frames until `deadline`; fails if the seed closes the connection.
    async fn pump_until(&mut self, deadline: Instant) -> Result<()> {
        loop {
            match timeout_at(deadline, self.next_frame()).await {
                Err(_) => return Ok(()),
                Ok(frame) => {
                    let frame = frame?.context("seed closed the connection")?;
                    self.record(frame);
                }
            }
        }
    }

    async fn pump(&mut self, duration: Duration) -> Result<()> {
        return self.pump_until(Instant::now() + duration).await;
    }

    /// Pumps until `done` holds; `Ok(false)` on timeout.
    async fn wait_until(&mut self, done: impl Fn(&Self) -> bool, limit: Duration) -> Result<bool> {
        let deadline = Instant::now() + limit;
        while !done(self) {
            match timeout_at(deadline, self.next_frame()).await {
                Err(_) => return Ok(false),
                Ok(frame) => {
                    let frame = frame?.context("seed closed the connection")?;
                    self.record(frame);
                }
            }
        }
        return Ok(true);
    }

    async fn next_frame(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            if self.buffered.len() >= 4 {
                let length = u32::from_be_bytes(self.buffered[..4].try_into()?) as usize;
                ensure!(length <= 64 * 1024, "oversized seed frame");
                if self.buffered.len() >= length + 4 {
                    return Ok(Some(self.buffered.drain(..length + 4).skip(4).collect()));
                }
            }
            if self.socket.read_buf(&mut self.buffered).await? == 0 {
                return Ok(None);
            }
        }
    }

    async fn wait_unchoked(&mut self) -> Result<()> {
        ensure!(
            self.wait_until(|l| l.unchoked, WAIT).await?,
            "peer was never unchoked; frames: {:?}",
            self.frames
        );
        return Ok(());
    }

    fn count(&self, id: u8) -> usize {
        return self
            .frames
            .iter()
            .filter(|frame| frame.first() == Some(&id))
            .count();
    }

    /// Requests echoed back in `reject` frames, as `(index, begin, length)`.
    fn rejects(&self) -> Vec<(u32, u32, u32)> {
        return self
            .frames
            .iter()
            .filter(|frame| frame.first() == Some(&ID_REJECT))
            .map(|frame| block_of(&frame[1..]))
            .collect();
    }

    /// Blocks received in `piece` frames, as `(index, begin, length)`.
    fn pieces(&self) -> Vec<(u32, u32, u32)> {
        return self
            .frames
            .iter()
            .filter(|frame| frame.first() == Some(&ID_PIECE))
            .map(|frame| {
                let (index, begin, _) = block_of(&frame[1..9]);
                return (index, begin, (frame.len() - 9) as u32);
            })
            .collect();
    }

    fn allowed_fast(&self) -> Vec<u32> {
        return self
            .frames
            .iter()
            .filter(|frame| frame.first() == Some(&ID_ALLOWED_FAST))
            .map(|frame| u32::from_be_bytes(frame[1..5].try_into().unwrap()))
            .collect();
    }

    fn check_piece(&self, seed: &Seed, block: (u32, u32, u32)) -> Result<()> {
        let frame = self
            .frames
            .iter()
            .find(|frame| {
                frame.first() == Some(&ID_PIECE)
                    && frame[1..9] == request_message(ID_REQUEST, block.0, block.1, 0)[5..13]
            })
            .with_context(|| format!("no piece for {block:?}"))?;
        ensure!(
            frame[9..] == *seed.expected(block.0, block.1, block.2),
            "wrong bytes for {block:?}"
        );
        return Ok(());
    }
}

fn request_message(id: u8, index: u32, begin: u32, length: u32) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&index.to_be_bytes());
    payload.extend_from_slice(&begin.to_be_bytes());
    payload.extend_from_slice(&length.to_be_bytes());
    return wire_message(id, &payload);
}

fn block_of(payload: &[u8]) -> (u32, u32, u32) {
    let word = |at: usize| u32::from_be_bytes(payload[at..at + 4].try_into().unwrap());
    return (
        word(0),
        word(4),
        if payload.len() >= 12 { word(8) } else { 0 },
    );
}

macro_rules! scenario {
    ($name:ident, $seed:expr, $body:ident) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $name() -> Result<()> {
            let seed = $seed.await?;
            let result = tokio::time::timeout(Duration::from_secs(60), $body(&seed))
                .await
                .context("scenario exceeded its deadline")
                .and_then(|result| result);
            return seed.finish(result).await;
        }
    };
}

// a) one regular slot, two interested leechers.
async fn one_slot_is_shared_and_handed_over(seed: &Seed) -> Result<()> {
    // A peer that never shows interest does not occupy the slot (and is never unchoked).
    let mut idle = Leecher::connect(seed, false, 10).await?;
    idle.pump(QUIET).await?;
    ensure!(
        !idle.unchoked && idle.count(ID_UNCHOKE) == 0,
        "unchoked before interest"
    );

    let mut first = Leecher::connect_interested(seed, false, 11).await?;
    first.wait_unchoked().await?;
    let mut second = Leecher::connect_interested(seed, false, 12).await?;
    second.pump(QUIET).await?;
    ensure!(!second.unchoked, "second leecher got the only slot too");
    ensure!(second.count(ID_UNCHOKE) == 0);
    ensure!(seed.unchoked_peers()? == 1, "{}", seed.unchoked_peers()?);
    idle.pump(Duration::from_millis(100)).await?;
    ensure!(idle.count(ID_UNCHOKE) == 0, "idle leecher took a slot");

    // The slot holder disconnects: the waiting peer gets it promptly.
    drop(first);
    ensure!(
        second
            .wait_until(|l| l.unchoked, Duration::from_secs(3))
            .await?,
        "waiting leecher was not unchoked after the holder left; frames: {:?}",
        second.frames
    );
    ensure!(seed.unchoked_peers()? == 1);

    // The new holder is really served.
    second.request(7, 0, BLOCK).await?;
    ensure!(second.wait_until(|l| l.count(ID_PIECE) == 1, WAIT).await?);
    second.check_piece(seed, (7, 0, BLOCK))?;
    return Ok(());
}

scenario!(
    one_slot_is_shared_between_interested_leechers,
    Seed::new(false, Some(static_slots(1)), None),
    one_slot_is_shared_and_handed_over
);

// g) A slot holder that loses interest gives the slot up at once.
async fn uninterested_holder_hands_over_slot(seed: &Seed) -> Result<()> {
    let mut first = Leecher::connect_interested(seed, true, 21).await?;
    first.wait_unchoked().await?;
    let mut second = Leecher::connect_interested(seed, true, 22).await?;
    second.pump(QUIET).await?;
    ensure!(!second.unchoked);

    first.send(&wire_message(ID_NOT_INTERESTED, &[])).await?;
    ensure!(
        first
            .wait_until(|l| l.count(ID_CHOKE) == 1, Duration::from_secs(3))
            .await?,
        "uninterested holder was not choked"
    );
    ensure!(
        second
            .wait_until(|l| l.unchoked, Duration::from_secs(3))
            .await?,
        "waiting leecher did not get the freed slot"
    );
    // The connection of the choked peer stays up.
    first.pump(QUIET).await?;
    return Ok(());
}

scenario!(
    uninterested_slot_holder_hands_the_slot_over,
    Seed::new(true, Some(static_slots(1)), None),
    uninterested_holder_hands_over_slot
);

// b) Fast: choking rejects pending requests except the allowed-fast ones.
async fn choke_rejects_pending_requests_except_allowed_fast(seed: &Seed) -> Result<()> {
    let mut leecher = Leecher::connect_interested(seed, true, 31).await?;
    leecher.wait_unchoked().await?;
    leecher.pump(QUIET).await?;
    let allowed: HashSet<u32> = leecher.allowed_fast().into_iter().collect();
    ensure!(allowed.len() == 10, "allowed-fast set: {allowed:?}");
    let allowed_list = leecher.allowed_fast();
    let denied: Vec<u32> = (0..PIECES as u32)
        .filter(|p| !allowed.contains(p))
        .collect();

    // The seed uploads one block per second: the first request is answered at once, the others
    // wait in the upload queue when the choke arrives.
    let served_first = (allowed_list[0], 0, BLOCK);
    let queued_denied = [
        (denied[0], 0, BLOCK),
        (denied[1], 0, BLOCK),
        (denied[2], 0, BLOCK),
    ];
    let queued_allowed = (allowed_list[1], 0, BLOCK);
    leecher
        .request(served_first.0, served_first.1, BLOCK)
        .await?;
    for block in queued_denied {
        leecher.request(block.0, block.1, BLOCK).await?;
    }
    leecher
        .request(queued_allowed.0, queued_allowed.1, BLOCK)
        .await?;
    leecher.send(&wire_message(ID_NOT_INTERESTED, &[])).await?;

    ensure!(
        leecher
            .wait_until(
                |l| l.count(ID_CHOKE) == 1 && l.rejects().len() >= 3 && l.count(ID_PIECE) >= 2,
                WAIT
            )
            .await?,
        "missing choke/rejects/pieces; frames: {:?}",
        leecher.frames
    );
    leecher.pump(Duration::from_millis(1500)).await?;
    let mut rejected = leecher.rejects();
    rejected.sort_unstable();
    let mut expected = queued_denied.to_vec();
    expected.sort_unstable();
    ensure!(rejected == expected, "rejects: {rejected:?}");
    let pieces = leecher.pieces();
    ensure!(
        pieces == [served_first, queued_allowed],
        "pieces: {pieces:?}; frames: {:?}",
        leecher.frames
    );
    leecher.check_piece(seed, served_first)?;
    leecher.check_piece(seed, queued_allowed)?;
    ensure!(!leecher.unchoked);

    // While choked: an allowed-fast request is served, any other one is rejected, and the
    // connection survives both.
    let denied_now = (denied[3], 0, BLOCK);
    leecher.request(denied_now.0, 0, BLOCK).await?;
    ensure!(
        leecher.wait_until(|l| l.rejects().len() == 4, WAIT).await?,
        "choked request was not rejected"
    );
    ensure!(leecher.rejects().last() == Some(&denied_now));
    let allowed_now = (allowed_list[2], 0, BLOCK);
    leecher.request(allowed_now.0, 0, BLOCK).await?;
    ensure!(
        leecher.wait_until(|l| l.count(ID_PIECE) == 3, WAIT).await?,
        "allowed-fast request was not served while choked"
    );
    leecher.check_piece(seed, allowed_now)?;
    leecher.pump(QUIET).await?;
    ensure!(
        leecher.rejects().len() == 4,
        "double reject: {:?}",
        leecher.rejects()
    );
    ensure!(leecher.count(ID_UNCHOKE) == 1);
    return Ok(());
}

scenario!(
    fast_choke_rejects_pending_requests_but_serves_allowed_fast,
    Seed::new(true, Some(static_slots(1)), NonZeroU32::new(BLOCK)),
    choke_rejects_pending_requests_except_allowed_fast
);

// b') Fast: a peer that never got a slot is rejected, not disconnected.
async fn choked_fast_request_is_rejected(seed: &Seed) -> Result<()> {
    let mut holder = Leecher::connect_interested(seed, true, 41).await?;
    holder.wait_unchoked().await?;
    let mut waiting = Leecher::connect_interested(seed, true, 42).await?;
    waiting.pump(QUIET).await?;
    ensure!(!waiting.unchoked);
    let allowed: HashSet<u32> = waiting.allowed_fast().into_iter().collect();
    let denied = (0..PIECES as u32).find(|p| !allowed.contains(p)).unwrap();
    waiting.request(denied, 0, BLOCK).await?;
    ensure!(waiting.wait_until(|l| l.rejects().len() == 1, WAIT).await?);
    ensure!(waiting.rejects() == [(denied, 0, BLOCK)]);
    let granted = *waiting
        .allowed_fast()
        .first()
        .context("no allowed-fast piece")?;
    waiting.request(granted, 0, BLOCK).await?;
    ensure!(waiting.wait_until(|l| l.count(ID_PIECE) == 1, WAIT).await?);
    waiting.check_piece(seed, (granted, 0, BLOCK))?;
    return Ok(());
}

scenario!(
    fast_request_from_never_unchoked_peer_is_rejected,
    Seed::new(true, Some(static_slots(1)), None),
    choked_fast_request_is_rejected
);

// c) Without Fast, requests from a choked peer are ignored and the connection stays up.
async fn choked_legacy_request_is_ignored(seed: &Seed) -> Result<()> {
    let mut holder = Leecher::connect_interested(seed, false, 51).await?;
    holder.wait_unchoked().await?;
    let mut waiting = Leecher::connect_interested(seed, false, 52).await?;
    waiting.pump(QUIET).await?;
    ensure!(!waiting.unchoked);

    waiting.request(3, 0, BLOCK).await?;
    waiting.pump(Duration::from_millis(1200)).await?;
    ensure!(waiting.count(ID_PIECE) == 0, "served a choked peer");
    ensure!(waiting.count(ID_REJECT) == 0, "legacy peers get no reject");

    // The same connection is unchoked later and the ignored request is not served late.
    drop(holder);
    waiting.wait_unchoked().await?;
    waiting.pump(QUIET).await?;
    ensure!(
        waiting.count(ID_PIECE) == 0,
        "ignored request was served after unchoke"
    );
    waiting.request(4, 0, BLOCK).await?;
    ensure!(waiting.wait_until(|l| l.count(ID_PIECE) == 1, WAIT).await?);
    waiting.check_piece(seed, (4, 0, BLOCK))?;
    return Ok(());
}

scenario!(
    legacy_request_from_choked_peer_is_ignored,
    Seed::new(false, Some(static_slots(1)), None),
    choked_legacy_request_is_ignored
);

// c') A legacy slot holder that is choked loses its queued uploads silently.
async fn legacy_choke_drops_pending_uploads(seed: &Seed) -> Result<()> {
    let mut leecher = Leecher::connect_interested(seed, false, 61).await?;
    leecher.wait_unchoked().await?;
    for piece in 0..4 {
        leecher.request(piece, 0, BLOCK).await?;
    }
    leecher.send(&wire_message(ID_NOT_INTERESTED, &[])).await?;
    ensure!(leecher.wait_until(|l| l.count(ID_CHOKE) == 1, WAIT).await?);
    leecher.pump(Duration::from_millis(2500)).await?;
    // The first block went out before the choke (burst), the queued ones never do.
    ensure!(
        leecher.count(ID_PIECE) <= 1,
        "pieces: {:?}",
        leecher.pieces()
    );
    ensure!(leecher.count(ID_REJECT) == 0);
    return Ok(());
}

scenario!(
    legacy_choke_silently_drops_pending_uploads,
    Seed::new(false, Some(static_slots(1)), NonZeroU32::new(BLOCK)),
    legacy_choke_drops_pending_uploads
);

// d) The optimistic slot moves.
async fn optimistic_slot_rotates(seed: &Seed) -> Result<()> {
    let mut leechers = Vec::new();
    for identity in 71..74 {
        leechers.push(Leecher::connect_interested(seed, false, identity).await?);
    }
    let live = seed.handle.live().context("torrent is not live")?;
    let mut optimistic_holders = HashSet::new();
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        let snapshot = live.per_peer_stats_snapshot(Default::default());
        let optimistic: Vec<&String> = snapshot
            .peers
            .iter()
            .filter(|(_, peer)| peer.optimistic_unchoke)
            .map(|(address, _)| address)
            .collect();
        ensure!(
            optimistic.len() <= 1,
            "two optimistic holders: {optimistic:?}"
        );
        let unchoked = snapshot
            .peers
            .values()
            .filter(|peer| peer.choked_by_us == Some(false))
            .count();
        ensure!(unchoked <= 2, "{unchoked} peers unchoked with 1 + 1 slots");
        optimistic_holders.extend(optimistic.into_iter().cloned());
        sleep(Duration::from_millis(25)).await;
    }
    ensure!(
        optimistic_holders.len() >= 2,
        "optimistic slot never moved: {optimistic_holders:?}"
    );
    for leecher in &mut leechers {
        leecher.pump(Duration::from_millis(100)).await?;
        ensure!(
            leecher.count(ID_UNCHOKE) >= 1,
            "peer was never unchoked in 6 s of rotation"
        );
    }
    return Ok(());
}

scenario!(
    optimistic_slot_rotates_between_interested_peers,
    Seed::new(
        false,
        Some(config(
            1,
            1,
            Duration::from_millis(100),
            Duration::from_millis(300)
        )),
        None
    ),
    optimistic_slot_rotates
);

// e) upload_slots = 0 keeps the legacy behaviour.
async fn zero_slots_unchoke_everybody(seed: &Seed) -> Result<()> {
    let mut peers = Vec::new();
    for (fast, identity) in [(false, 81), (false, 82), (false, 83)] {
        // No availability, no interest: the legacy seed unchokes right after the handshake.
        let mut leecher = Leecher::handshake(seed, fast, identity).await?;
        ensure!(
            leecher
                .wait_until(|l| l.unchoked, Duration::from_secs(3))
                .await?,
            "legacy mode did not unchoke at once"
        );
        peers.push(leecher);
    }
    for (offset, leecher) in peers.iter_mut().enumerate() {
        let piece = 10 + offset as u32;
        leecher
            .send(&wire_message(ID_BITFIELD, &[0; PIECES / 8]))
            .await?;
        leecher.request(piece, 0, BLOCK).await?;
        ensure!(leecher.wait_until(|l| l.count(ID_PIECE) == 1, WAIT).await?);
        leecher.check_piece(seed, (piece, 0, BLOCK))?;
        ensure!(leecher.count(ID_CHOKE) == 0);
    }
    for leecher in &mut peers {
        leecher.pump(QUIET).await?;
        ensure!(leecher.count(ID_CHOKE) == 0 && leecher.unchoked);
    }
    return Ok(());
}

scenario!(
    zero_upload_slots_keep_the_legacy_unchoke_everybody_behaviour,
    Seed::new(
        false,
        Some(config(
            0,
            1,
            Duration::from_millis(50),
            Duration::from_millis(50)
        )),
        None
    ),
    zero_slots_unchoke_everybody
);

// Defaults: peers start choked, are unchoked once interested, and many peers fit.
async fn defaults_unchoke_on_interest(seed: &Seed) -> Result<()> {
    let mut idle = Leecher::connect(seed, false, 91).await?;
    idle.pump(QUIET).await?;
    ensure!(idle.count(ID_UNCHOKE) == 0 && idle.count(ID_CHOKE) == 0);
    idle.send(&wire_message(ID_INTERESTED, &[])).await?;
    ensure!(
        idle.wait_until(|l| l.unchoked, Duration::from_secs(3))
            .await?
    );
    let mut others = Vec::new();
    for identity in 92..97 {
        others.push(Leecher::connect_interested(seed, false, identity).await?);
    }
    for other in &mut others {
        other.wait_unchoked().await?;
    }
    ensure!(seed.unchoked_peers()? == 6);
    for (index, leecher) in std::iter::once(&mut idle)
        .chain(others.iter_mut())
        .enumerate()
    {
        let piece = index as u32;
        leecher.request(piece, 0, BLOCK).await?;
        ensure!(leecher.wait_until(|l| l.count(ID_PIECE) == 1, WAIT).await?);
        leecher.check_piece(seed, (piece, 0, BLOCK))?;
    }
    if idle.count(ID_CHOKE) != 0 {
        bail!("default slots choked a peer in a small swarm");
    }
    return Ok(());
}

scenario!(
    default_options_unchoke_interested_peers_in_small_swarms,
    Seed::new(false, None, None),
    defaults_unchoke_on_interest
);
