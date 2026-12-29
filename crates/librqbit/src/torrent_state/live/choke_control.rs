//! Applies the pure choking decisions of `choker.rs` to the live peers of a torrent.
//!
//! Slot ownership lives in `LivePeerState::choke` (`slot`). Every change of it goes through the
//! per-torrent [`ChokerState`] mutex, so the periodic evaluation and the event-driven fills
//! (a peer became (un)interested, a peer disconnected) never interleave. The data path
//! (`on_download_request`) only reads the per-peer slot.
//!
//! Lock order: the choker mutex, then a peer table entry. A peer table entry guard is never
//! held while taking a peer's pending-uploads lock.

#![allow(clippy::needless_return)]

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use peer_binary_protocol::Message;
use tracing::{debug, trace};

use super::{
    TorrentStateLive,
    choker::{self, ChokeConfig, PeerTrack, PeerView, Plan, UnchokeSlot},
};
use crate::peer_connection::WriterRequest;

pub(super) struct ChokerState {
    tracks: HashMap<SocketAddr, PeerTrack>,
    last_rotation: Instant,
    seq: u64,
}

impl ChokerState {
    pub(super) fn new() -> Self {
        return Self {
            tracks: HashMap::new(),
            last_rotation: Instant::now(),
            seq: 0,
        };
    }
}

/// One live peer as seen by the choker at a point in time.
struct Observed {
    addr: SocketAddr,
    interested: bool,
    slot: Option<UnchokeSlot>,
    seq: u64,
    connected_at: Instant,
    /// We are interested in the peer and it owes us data.
    waiting: bool,
    fetched: u64,
    uploaded: u64,
}

impl TorrentStateLive {
    fn observe_peers(&self) -> Vec<Observed> {
        return self
            .peers
            .states
            .iter()
            .filter_map(|entry| {
                let peer = entry.value();
                let live = peer.get_live()?;
                let counters = &peer.stats.counters;
                return Some(Observed {
                    addr: *entry.key(),
                    interested: live.peer_interested,
                    slot: live.choke.slot,
                    seq: live.choke.last_unchoked_seq,
                    connected_at: live.choke.connected_at,
                    waiting: live.local_interested
                        && (!live.choke.peer_choking_us || live.outstanding_request_count() > 0),
                    fetched: counters.fetched_bytes.load(Ordering::Relaxed),
                    uploaded: counters.uploaded_bytes.load(Ordering::Relaxed),
                });
            })
            .collect();
    }

    fn peer_views(
        cfg: &ChokeConfig,
        state: &ChokerState,
        observed: &[Observed],
        seeding: bool,
        now: Instant,
    ) -> Vec<PeerView<SocketAddr>> {
        return observed
            .iter()
            .map(|o| {
                let track = state.tracks.get(&o.addr);
                let rate = track.map_or(0, |t| {
                    if seeding {
                        t.uploaded.rate()
                    } else {
                        t.fetched.rate()
                    }
                });
                return PeerView {
                    key: o.addr,
                    interested: o.interested,
                    // Nobody owes us data while we seed, so nobody can be snubbing us.
                    snubbed: !seeding && track.is_some_and(|t| t.snubbed(now, cfg.snub_timeout)),
                    rate,
                    unchoke_seq: o.seq,
                    is_new: now.saturating_duration_since(o.connected_at) < cfg.new_peer_age(),
                    slot: o.slot,
                };
            })
            .collect();
    }

    /// Periodic evaluation: re-rank the peers, rotate the optimistic slots when due.
    pub(super) fn choker_tick(&self) {
        let cfg = self.shared.options.choke;
        if !cfg.enabled() {
            return;
        }
        let mut guard = self.choker.lock();
        let state = &mut *guard;
        let now = Instant::now();
        let observed = self.observe_peers();
        let seeding = self.is_finished();

        let present: HashSet<SocketAddr> = observed.iter().map(|o| o.addr).collect();
        state.tracks.retain(|addr, _| present.contains(addr));
        let window = cfg.rate_window();
        for o in &observed {
            let track = state
                .tracks
                .entry(o.addr)
                .or_insert_with(|| PeerTrack::new(o.connected_at, o.fetched));
            if track.connected_at != o.connected_at {
                *track = PeerTrack::new(o.connected_at, o.fetched);
            }
            track.observe(now, o.fetched, o.uploaded, o.waiting, window);
        }

        let rotate =
            now.saturating_duration_since(state.last_rotation) >= cfg.optimistic_unchoke_interval;
        if rotate {
            state.last_rotation = now;
        }
        let views = Self::peer_views(&cfg, state, &observed, seeding, now);
        let plan = choker::rebalance(&cfg, &views, rotate, &mut rand::rng());
        trace!(?plan, seeding, rotate, "choker evaluation");
        self.apply_choke_plan(state, &observed, &plan);
    }

    /// Event-driven: fill free slots at once and drop slots of uninterested peers. Called when
    /// a peer becomes interested or uninterested and after a peer disconnected.
    pub(super) fn choker_fill(&self) {
        let cfg = self.shared.options.choke;
        if !cfg.enabled() {
            return;
        }
        let mut guard = self.choker.lock();
        let state = &mut *guard;
        let observed = self.observe_peers();
        let views = Self::peer_views(&cfg, state, &observed, self.is_finished(), Instant::now());
        let plan = choker::fill_free(&cfg, &views, &mut rand::rng());
        self.apply_choke_plan(state, &observed, &plan);
    }

    fn apply_choke_plan(
        &self,
        state: &mut ChokerState,
        observed: &[Observed],
        plan: &Plan<SocketAddr>,
    ) {
        for o in observed {
            let target = plan.slot_of(o.addr);
            match (o.slot, target) {
                (None, Some(slot)) => {
                    state.seq += 1;
                    self.unchoke_peer(o.addr, slot, state.seq);
                }
                (Some(_), None) => self.choke_peer(o.addr),
                (Some(current), Some(slot)) if current != slot => {
                    self.peers
                        .with_live_mut(o.addr, "choke slot change", |live| {
                            if live.choke.slot.is_some() {
                                live.choke.slot = Some(slot);
                            }
                        });
                }
                _ => {}
            }
        }
        let unchoked = u32::try_from(plan.unchoked_count()).unwrap_or(u32::MAX);
        self.unchoked_peers.store(unchoked, Ordering::Relaxed);
    }

    fn unchoke_peer(&self, addr: SocketAddr, slot: UnchokeSlot, seq: u64) {
        let tx = self
            .peers
            .with_live_mut(addr, "unchoke peer", |live| {
                if live.choke.slot.is_some() {
                    return None;
                }
                live.choke.slot = Some(slot);
                live.choke.last_unchoked_seq = seq;
                return Some(live.tx.clone());
            })
            .flatten();
        if let Some(tx) = tx {
            debug!(%addr, ?slot, "unchoking peer");
            let _ = tx.send(WriterRequest::Message(Message::Unchoke));
        }
    }

    /// Choke a peer. With Fast (BEP 6) pending requests are rejected except the ones for the
    /// allowed-fast pieces; without it they are dropped silently.
    fn choke_peer(&self, addr: SocketAddr) {
        let info = self
            .peers
            .with_live_mut(addr, "choke peer", |live| {
                live.choke.slot.take()?;
                return Some((
                    live.tx.clone(),
                    live.fast,
                    live.choke.allowed_fast_sent.clone(),
                    live.choke.pending_uploads.clone(),
                ));
            })
            .flatten();
        let Some((tx, fast, allowed_fast, pending)) = info else {
            return;
        };
        debug!(%addr, "choking peer");
        let _ = tx.send(WriterRequest::Message(Message::Choke));
        // The slot is already cleared, so `on_download_request` refuses new requests; requests
        // registered before it are swept here (it re-checks the slot under the same lock).
        if let Some(pending) = pending {
            let rejected = pending.lock().choke(fast, &allowed_fast);
            for request in rejected {
                let _ = tx.send(WriterRequest::Message(Message::RejectRequest(request)));
            }
        }
    }

    /// Number of peers currently holding an unchoke slot, as of the last choker decision.
    /// Always `0` when the choker is disabled (`upload_slots = 0`).
    pub fn unchoked_peers_count(&self) -> u32 {
        return self.unchoked_peers.load(Ordering::Relaxed);
    }

    pub(super) async fn task_choker(self: std::sync::Arc<Self>) -> crate::Result<()> {
        let period = self
            .shared
            .options
            .choke
            .choke_interval
            .max(Duration::from_millis(1));
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick completes immediately.
        interval.tick().await;
        loop {
            interval.tick().await;
            self.choker_tick();
        }
    }
}
