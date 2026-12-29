//! Pure choking logic (BEP 3 "choking and optimistic unchoking").
//!
//! Nothing here touches the network or the peer table: the functions take a snapshot of the
//! peers ([`PeerView`]) and return the set of peers that should be unchoked ([`Plan`]). The
//! glue that applies the plan to live connections lives in `choke_control.rs`.
//!
//! Terminology
//! - A *regular* slot goes to the best interested, non-snubbed peers: by the rate at which they
//!   send us data while we download, by the rate at which we send data to them while we seed.
//! - An *optimistic* slot goes to a random interested peer that did not earn a regular slot.
//!   Newly connected peers are three times as likely to be picked.
//! - Peers that are not interested never occupy a slot.

#![allow(clippy::needless_return)]

use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use rand::Rng;
use serde::{Deserialize, Serialize};

/// Per-torrent choking configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ChokeConfig {
    /// Regular unchoke slots per torrent. `0` disables the choker: every peer is unchoked
    /// right after the handshake and never choked (the legacy behaviour).
    pub upload_slots: usize,
    /// Extra optimistic unchoke slots per torrent.
    pub optimistic_unchoke_slots: usize,
    /// How often the regular slots are re-evaluated.
    pub choke_interval: Duration,
    /// How often the optimistic slots are rotated.
    pub optimistic_unchoke_interval: Duration,
    /// How long a peer may stay silent while we wait for data from it before it is considered
    /// snubbed (and only eligible for an optimistic slot).
    pub snub_timeout: Duration,
}

impl Default for ChokeConfig {
    fn default() -> Self {
        return Self {
            upload_slots: 8,
            optimistic_unchoke_slots: 1,
            choke_interval: Duration::from_secs(10),
            optimistic_unchoke_interval: Duration::from_secs(30),
            snub_timeout: Duration::from_secs(60),
        };
    }
}

impl ChokeConfig {
    /// The choker is active (as opposed to the legacy "unchoke everybody" mode).
    pub fn enabled(&self) -> bool {
        return self.upload_slots > 0;
    }

    /// Peers connected for less time than this are "new" for optimistic unchoke weighting.
    pub(crate) fn new_peer_age(&self) -> Duration {
        return self.optimistic_unchoke_interval.saturating_mul(3);
    }

    /// Length of the rolling window over which transfer rates are measured.
    pub(crate) fn rate_window(&self) -> Duration {
        return self.choke_interval.saturating_mul(2);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnchokeSlot {
    Regular,
    Optimistic,
}

/// What the choker knows about one peer.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PeerView<K> {
    pub key: K,
    pub interested: bool,
    pub snubbed: bool,
    /// Bytes/s used for ranking (download rate while downloading, upload rate while seeding).
    pub rate: u64,
    /// Sequence number of the last unchoke; `0` if never unchoked. Smaller is "less recent".
    pub unchoke_seq: u64,
    pub is_new: bool,
    /// The slot the peer holds right now.
    pub slot: Option<UnchokeSlot>,
}

/// The target set of unchoked peers. Everybody else must be choked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Plan<K> {
    pub regular: Vec<K>,
    pub optimistic: Vec<K>,
}

impl<K: Copy + Eq> Plan<K> {
    pub fn slot_of(&self, key: K) -> Option<UnchokeSlot> {
        if self.regular.contains(&key) {
            return Some(UnchokeSlot::Regular);
        }
        if self.optimistic.contains(&key) {
            return Some(UnchokeSlot::Optimistic);
        }
        return None;
    }

    pub fn unchoked_count(&self) -> usize {
        return self.regular.len() + self.optimistic.len();
    }
}

fn sorted<K: Copy + Ord>(views: &[PeerView<K>]) -> Vec<PeerView<K>> {
    let mut v = views.to_vec();
    v.sort_unstable_by_key(|p| p.key);
    return v;
}

/// Best first: highest rate, then least recently unchoked (never unchoked first), then key.
fn rank_regular<K: Copy + Ord>(candidates: &mut [PeerView<K>]) {
    candidates.sort_unstable_by(|a, b| {
        return b
            .rate
            .cmp(&a.rate)
            .then(a.unchoke_seq.cmp(&b.unchoke_seq))
            .then(a.key.cmp(&b.key));
    });
}

/// Weighted random pick without replacement; newly connected peers weigh 3, others 1.
fn pick_weighted<K: Copy, R: Rng>(pool: &mut Vec<PeerView<K>>, rng: &mut R) -> Option<K> {
    if pool.is_empty() {
        return None;
    }
    let weight = |p: &PeerView<K>| -> u64 { if p.is_new { 3 } else { 1 } };
    let total: u64 = pool.iter().map(weight).sum();
    let mut roll = rng.random_range(0..total);
    let mut chosen = pool.len() - 1;
    for (i, p) in pool.iter().enumerate() {
        let w = weight(p);
        if roll < w {
            chosen = i;
            break;
        }
        roll -= w;
    }
    return Some(pool.remove(chosen).key);
}

/// Full evaluation (every `choke_interval`).
///
/// `rotate_optimistic` is true when the optimistic slots are due for rotation: the current
/// optimistic holders are dropped and replaced (preferably by other peers). Otherwise an
/// optimistic holder keeps its slot unless it became uninterested or earned a regular slot.
pub(crate) fn rebalance<K: Copy + Ord, R: Rng>(
    cfg: &ChokeConfig,
    views: &[PeerView<K>],
    rotate_optimistic: bool,
    rng: &mut R,
) -> Plan<K> {
    let views = sorted(views);

    let mut ranked: Vec<PeerView<K>> = views
        .iter()
        .filter(|p| p.interested && !p.snubbed)
        .copied()
        .collect();
    rank_regular(&mut ranked);
    let regular: Vec<K> = ranked
        .iter()
        .take(cfg.upload_slots)
        .map(|p| p.key)
        .collect();

    let mut optimistic: Vec<K> = Vec::new();
    if !rotate_optimistic {
        optimistic.extend(
            views
                .iter()
                .filter(|p| {
                    p.interested
                        && p.slot == Some(UnchokeSlot::Optimistic)
                        && !regular.contains(&p.key)
                })
                .take(cfg.optimistic_unchoke_slots)
                .map(|p| p.key),
        );
    }

    let eligible = |p: &&PeerView<K>| {
        return p.interested && !regular.contains(&p.key) && !optimistic.contains(&p.key);
    };
    let (previous, fresh): (Vec<PeerView<K>>, Vec<PeerView<K>>) = views
        .iter()
        .filter(eligible)
        .copied()
        .partition(|p| rotate_optimistic && p.slot == Some(UnchokeSlot::Optimistic));
    let mut fresh = fresh;
    let mut previous = previous;
    while optimistic.len() < cfg.optimistic_unchoke_slots {
        let picked = pick_weighted(&mut fresh, rng).or_else(|| pick_weighted(&mut previous, rng));
        match picked {
            Some(key) => optimistic.push(key),
            None => break,
        }
    }

    return Plan {
        regular,
        optimistic,
    };
}

/// Fill free slots without disturbing the peers that already hold one (used when a peer
/// becomes interested, uninterested or disconnects). Peers that are no longer interested lose
/// their slot.
pub(crate) fn fill_free<K: Copy + Ord, R: Rng>(
    cfg: &ChokeConfig,
    views: &[PeerView<K>],
    rng: &mut R,
) -> Plan<K> {
    let views = sorted(views);
    let holding = |slot: UnchokeSlot| -> Vec<K> {
        return views
            .iter()
            .filter(|p| p.interested && p.slot == Some(slot))
            .map(|p| p.key)
            .collect();
    };
    let mut regular = holding(UnchokeSlot::Regular);
    let mut optimistic = holding(UnchokeSlot::Optimistic);

    let free_regular = cfg.upload_slots.saturating_sub(regular.len());
    if free_regular > 0 {
        let mut candidates: Vec<PeerView<K>> = views
            .iter()
            .filter(|p| p.interested && !p.snubbed && p.slot.is_none())
            .copied()
            .collect();
        rank_regular(&mut candidates);
        regular.extend(candidates.iter().take(free_regular).map(|p| p.key));
    }

    let free_optimistic = cfg
        .optimistic_unchoke_slots
        .saturating_sub(optimistic.len());
    if free_optimistic > 0 {
        let mut pool: Vec<PeerView<K>> = views
            .iter()
            .filter(|p| p.interested && !regular.contains(&p.key) && !optimistic.contains(&p.key))
            .copied()
            .collect();
        for _ in 0..free_optimistic {
            match pick_weighted(&mut pool, rng) {
                Some(key) => optimistic.push(key),
                None => break,
            }
        }
    }

    return Plan {
        regular,
        optimistic,
    };
}

/// Cumulative counter samples over a rolling window.
#[derive(Debug, Default)]
pub(crate) struct RateWindow {
    samples: VecDeque<(Instant, u64)>,
}

impl RateWindow {
    pub fn record(&mut self, now: Instant, cumulative: u64, window: Duration) {
        self.samples.push_back((now, cumulative));
        // Keep exactly one sample at or before the start of the window as the baseline.
        while self.samples.len() > 2 && now.saturating_duration_since(self.samples[1].0) >= window {
            self.samples.pop_front();
        }
    }

    /// Bytes per second over the window; `0` until two samples exist.
    pub fn rate(&self) -> u64 {
        let (Some(first), Some(last)) = (self.samples.front(), self.samples.back()) else {
            return 0;
        };
        let elapsed_ms = last.0.saturating_duration_since(first.0).as_millis();
        if elapsed_ms == 0 {
            return 0;
        }
        let delta = u128::from(last.1.saturating_sub(first.1));
        return u64::try_from(delta * 1000 / elapsed_ms).unwrap_or(u64::MAX);
    }
}

/// What the choker remembers between evaluations about one peer connection.
#[derive(Debug)]
pub(crate) struct PeerTrack {
    pub connected_at: Instant,
    pub fetched: RateWindow,
    pub uploaded: RateWindow,
    last_fetched: u64,
    waiting_since: Option<Instant>,
}

impl PeerTrack {
    pub fn new(connected_at: Instant, fetched: u64) -> Self {
        return Self {
            connected_at,
            fetched: RateWindow::default(),
            uploaded: RateWindow::default(),
            last_fetched: fetched,
            waiting_since: None,
        };
    }

    /// Record one evaluation tick. `waiting` is true while we are interested in the peer and it
    /// is unchoking us (or we have outstanding requests to it), i.e. while it owes us data.
    pub fn observe(
        &mut self,
        now: Instant,
        fetched: u64,
        uploaded: u64,
        waiting: bool,
        window: Duration,
    ) {
        self.fetched.record(now, fetched, window);
        self.uploaded.record(now, uploaded, window);
        if fetched != self.last_fetched || !waiting {
            self.waiting_since = None;
        } else if self.waiting_since.is_none() {
            self.waiting_since = Some(now);
        }
        self.last_fetched = fetched;
    }

    pub fn snubbed(&self, now: Instant, timeout: Duration) -> bool {
        return self
            .waiting_since
            .is_some_and(|since| now.saturating_duration_since(since) >= timeout);
    }
}

#[cfg(test)]
mod tests {
    use rand::{SeedableRng, rngs::StdRng};

    use super::*;

    fn cfg(regular: usize, optimistic: usize) -> ChokeConfig {
        return ChokeConfig {
            upload_slots: regular,
            optimistic_unchoke_slots: optimistic,
            ..Default::default()
        };
    }

    fn peer(key: u32, rate: u64) -> PeerView<u32> {
        return PeerView {
            key,
            interested: true,
            snubbed: false,
            rate,
            unchoke_seq: 0,
            is_new: false,
            slot: None,
        };
    }

    fn rng() -> StdRng {
        return StdRng::seed_from_u64(7);
    }

    #[test]
    fn downloading_keeps_the_fastest_senders() {
        let views = [peer(1, 10), peer(2, 500), peer(3, 100), peer(4, 300)];
        let plan = rebalance(&cfg(2, 0), &views, false, &mut rng());
        assert_eq!(plan.regular, vec![2, 4]);
        assert!(plan.optimistic.is_empty());
    }

    #[test]
    fn seeding_ranks_by_the_rate_we_upload_to_the_peer() {
        // The caller feeds the upload rate in `rate` while seeding; the ranking is the same.
        let views = [peer(1, 900), peer(2, 5), peer(3, 700)];
        let plan = rebalance(&cfg(2, 0), &views, false, &mut rng());
        assert_eq!(plan.regular, vec![1, 3]);
    }

    #[test]
    fn ties_rotate_through_the_least_recently_unchoked() {
        let mut views = [peer(1, 0), peer(2, 0), peer(3, 0)];
        views[0].unchoke_seq = 5;
        views[1].unchoke_seq = 3;
        views[2].unchoke_seq = 0;
        let plan = rebalance(&cfg(1, 0), &views, false, &mut rng());
        assert_eq!(plan.regular, vec![3]);
        let plan = rebalance(&cfg(2, 0), &views, false, &mut rng());
        assert_eq!(plan.regular, vec![3, 2]);
    }

    #[test]
    fn uninterested_peers_never_hold_slots() {
        let mut views = [peer(1, 1000), peer(2, 1)];
        views[0].interested = false;
        views[0].slot = Some(UnchokeSlot::Regular);
        let plan = rebalance(&cfg(1, 1), &views, false, &mut rng());
        assert_eq!(plan.regular, vec![2]);
        assert!(plan.optimistic.is_empty());
        let plan = fill_free(&cfg(1, 1), &views, &mut rng());
        assert_eq!(plan.regular, vec![2]);
    }

    #[test]
    fn snubbed_peers_are_only_eligible_for_the_optimistic_slot() {
        let mut views = [peer(1, 1000), peer(2, 1)];
        views[0].snubbed = true;
        let plan = rebalance(&cfg(1, 0), &views, false, &mut rng());
        assert_eq!(plan.regular, vec![2]);
        assert!(plan.optimistic.is_empty());
        let plan = rebalance(&cfg(1, 1), &views, false, &mut rng());
        assert_eq!(plan.regular, vec![2]);
        assert_eq!(plan.optimistic, vec![1]);
    }

    #[test]
    fn optimistic_slot_goes_to_a_peer_without_a_regular_slot() {
        let views = [peer(1, 100), peer(2, 50), peer(3, 10)];
        let plan = rebalance(&cfg(1, 1), &views, true, &mut rng());
        assert_eq!(plan.regular, vec![1]);
        assert_eq!(plan.optimistic.len(), 1);
        assert_ne!(plan.optimistic[0], 1);
    }

    #[test]
    fn optimistic_slot_is_kept_until_rotation_and_then_moves() {
        let mut views = [peer(1, 100), peer(2, 0), peer(3, 0)];
        views[1].slot = Some(UnchokeSlot::Optimistic);
        let plan = rebalance(&cfg(1, 1), &views, false, &mut rng());
        assert_eq!(plan.optimistic, vec![2]);
        for seed in 0..32 {
            let plan = rebalance(&cfg(1, 1), &views, true, &mut StdRng::seed_from_u64(seed));
            assert_eq!(
                plan.optimistic,
                vec![3],
                "rotation must prefer another peer"
            );
        }
    }

    #[test]
    fn rotation_falls_back_to_the_previous_holder_when_nobody_else_waits() {
        let mut views = [peer(1, 100), peer(2, 0)];
        views[1].slot = Some(UnchokeSlot::Optimistic);
        let plan = rebalance(&cfg(1, 1), &views, true, &mut rng());
        assert_eq!(plan.optimistic, vec![2]);
    }

    #[test]
    fn an_optimistic_peer_that_earns_a_regular_slot_moves_into_the_regular_set() {
        let mut views = [peer(1, 10), peer(2, 900), peer(3, 0)];
        views[1].slot = Some(UnchokeSlot::Optimistic);
        let plan = rebalance(&cfg(1, 1), &views, false, &mut rng());
        assert_eq!(plan.regular, vec![2]);
        assert_eq!(plan.optimistic.len(), 1);
        assert_ne!(plan.optimistic[0], 2);
    }

    #[test]
    fn new_peers_are_three_times_as_likely_to_be_picked() {
        let mut views = [peer(1, 100), peer(2, 0), peer(3, 0)];
        views[2].is_new = true;
        let mut rng = rng();
        let mut picked_new = 0;
        let rounds = 4000;
        for _ in 0..rounds {
            let plan = rebalance(&cfg(1, 1), &views, true, &mut rng);
            if plan.optimistic == vec![3] {
                picked_new += 1;
            }
        }
        // Expected 3/4 of the rounds.
        let ratio = f64::from(picked_new) / f64::from(rounds);
        assert!((0.70..0.80).contains(&ratio), "ratio {ratio}");
    }

    #[test]
    fn selection_is_deterministic_for_a_seed() {
        let views: Vec<_> = (1..=10).map(|k| peer(k, 0)).collect();
        let a = rebalance(&cfg(2, 2), &views, true, &mut StdRng::seed_from_u64(1));
        let b = rebalance(&cfg(2, 2), &views, true, &mut StdRng::seed_from_u64(1));
        assert_eq!(a, b);
    }

    #[test]
    fn fill_free_keeps_holders_and_fills_regular_before_optimistic() {
        let mut views = [peer(1, 0), peer(2, 0), peer(3, 5), peer(4, 9)];
        views[0].slot = Some(UnchokeSlot::Regular);
        let plan = fill_free(&cfg(2, 1), &views, &mut rng());
        assert_eq!(plan.regular, vec![1, 4]);
        assert_eq!(plan.optimistic.len(), 1);
        assert!([2, 3].contains(&plan.optimistic[0]));
    }

    #[test]
    fn fill_free_does_not_give_regular_slots_to_snubbed_peers() {
        let mut views = [peer(1, 0), peer(2, 0)];
        views[0].snubbed = true;
        let plan = fill_free(&cfg(2, 0), &views, &mut rng());
        assert_eq!(plan.regular, vec![2]);
        let plan = fill_free(&cfg(2, 1), &views, &mut rng());
        assert_eq!(plan.regular, vec![2]);
        assert_eq!(plan.optimistic, vec![1]);
    }

    #[test]
    fn fill_free_picks_the_next_peer_when_a_holder_leaves() {
        let mut views = [peer(2, 0), peer(3, 0)];
        views[0].interested = true;
        let plan = fill_free(&cfg(1, 0), &views, &mut rng());
        assert_eq!(plan.regular, vec![2]);
        let plan = fill_free(&cfg(1, 0), &views[1..], &mut rng());
        assert_eq!(plan.regular, vec![3]);
    }

    #[test]
    fn many_peers_share_a_bounded_number_of_slots() {
        let views: Vec<_> = (1..=50).map(|k| peer(k, u64::from(k))).collect();
        let plan = rebalance(&cfg(8, 2), &views, true, &mut rng());
        assert_eq!(plan.regular, (43..=50).rev().collect::<Vec<_>>());
        assert_eq!(plan.optimistic.len(), 2);
        assert_eq!(plan.unchoked_count(), 10);
    }

    #[test]
    fn rate_window_measures_bytes_per_second_over_the_window() {
        let t0 = Instant::now();
        let window = Duration::from_secs(20);
        let mut w = RateWindow::default();
        assert_eq!(w.rate(), 0);
        w.record(t0, 0, window);
        assert_eq!(w.rate(), 0);
        w.record(t0 + Duration::from_secs(10), 1000, window);
        assert_eq!(w.rate(), 100);
        w.record(t0 + Duration::from_secs(20), 1000, window);
        assert_eq!(w.rate(), 50);
        // The oldest sample is dropped once it is a full window behind the second one.
        w.record(t0 + Duration::from_secs(30), 1000, window);
        assert_eq!(w.rate(), 0);
    }

    #[test]
    fn snub_requires_silence_while_we_wait_for_data() {
        let t0 = Instant::now();
        let window = Duration::from_secs(20);
        let timeout = Duration::from_secs(60);
        let mut t = PeerTrack::new(t0, 0);
        t.observe(t0, 0, 0, true, window);
        assert!(!t.snubbed(t0 + Duration::from_secs(59), timeout));
        assert!(t.snubbed(t0 + Duration::from_secs(60), timeout));
        // Data arrives: not snubbed anymore, the timer restarts.
        t.observe(t0 + Duration::from_secs(61), 16384, 0, true, window);
        assert!(!t.snubbed(t0 + Duration::from_secs(200), timeout));
        t.observe(t0 + Duration::from_secs(70), 16384, 0, true, window);
        assert!(t.snubbed(t0 + Duration::from_secs(130), timeout));
        // We stop waiting (not interested / choked, nothing in flight): the timer resets.
        t.observe(t0 + Duration::from_secs(131), 16384, 0, false, window);
        assert!(!t.snubbed(t0 + Duration::from_secs(500), timeout));
    }
}
