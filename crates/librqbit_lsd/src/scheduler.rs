use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use librqbit_core::Id20;
use tokio::sync::mpsc;

use crate::protocol::{AnnounceMessage, MAX_PACKET_BYTES, encode_announce};

const SEND_INTERVAL: Duration = Duration::from_secs(60);
const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(300);
const PEER_CACHE_LIMIT: usize = 128;
const PEER_QUEUE_LIMIT: usize = 64;
const INFOHASH_LINE_BYTES: usize = 52;

pub(crate) type Generation = Arc<AtomicBool>;

struct Entry {
    generation: Generation,
    tx: mpsc::Sender<SocketAddr>,
    port: Option<u16>,
    due: Instant,
    reply_pending: bool,
    peers: VecDeque<(SocketAddr, Instant)>,
}

#[derive(Default)]
pub(crate) struct Scheduler {
    entries: HashMap<Id20, Entry>,
    rotation: VecDeque<Id20>,
    next_send: Option<Instant>,
}

pub(crate) struct PlannedBatch {
    registrations: Vec<(Id20, Generation)>,
    pub port: u16,
}

impl PlannedBatch {
    pub fn hashes(&self) -> Vec<Id20> {
        return self.registrations.iter().map(|(hash, _)| *hash).collect();
    }

    pub fn is_current(&self) -> bool {
        return self
            .registrations
            .iter()
            .all(|(_, generation)| generation.load(Ordering::Relaxed));
    }
}

impl Scheduler {
    pub fn register(
        &mut self,
        hash: Id20,
        port: Option<u16>,
        now: Instant,
    ) -> (Generation, mpsc::Receiver<SocketAddr>) {
        let (tx, rx) = mpsc::channel(PEER_QUEUE_LIMIT);
        let generation = Arc::new(AtomicBool::new(true));
        let entry = Entry {
            generation: generation.clone(),
            tx,
            port: port.filter(|port| *port != 0),
            due: now,
            reply_pending: false,
            peers: VecDeque::new(),
        };
        if let Some(previous) = self.entries.insert(hash, entry) {
            previous.generation.store(false, Ordering::Relaxed);
        } else {
            self.rotation.push_back(hash);
        }
        return (generation, rx);
    }

    pub fn unregister(&mut self, hash: Id20, generation: &Generation) {
        if self
            .entries
            .get(&hash)
            .is_some_and(|entry| Arc::ptr_eq(&entry.generation, generation))
        {
            if let Some(entry) = self.entries.remove(&hash) {
                entry.generation.store(false, Ordering::Relaxed);
            }
            self.rotation.retain(|existing| *existing != hash);
        }
    }

    pub fn clear(&mut self) {
        for entry in self.entries.values() {
            entry.generation.store(false, Ordering::Relaxed);
        }
        self.entries.clear();
        self.rotation.clear();
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        return self
            .entries
            .values()
            .filter(|entry| entry.port.is_some())
            .map(|entry| {
                let due = if entry.reply_pending {
                    self.next_send.unwrap_or(entry.due)
                } else {
                    entry.due
                };
                return self.next_send.map_or(due, |next_send| due.max(next_send));
            })
            .min();
    }

    pub fn finish_batch(&mut self, now: Instant) {
        self.next_send = Some(now + SEND_INTERVAL);
    }

    pub fn plan(&mut self, now: Instant, cookie: &str) -> Option<PlannedBatch> {
        if self.next_send.is_some_and(|next_send| now < next_send) {
            return None;
        }
        let capacity = MAX_PACKET_BYTES
            .checked_sub(encode_announce(&[], u16::MAX, true, cookie).len())?
            / INFOHASH_LINE_BYTES;
        if capacity == 0 {
            return None;
        }
        let periodic_due = self
            .entries
            .values()
            .any(|entry| entry.port.is_some() && entry.due <= now);
        let mut registrations = Vec::new();
        let mut selected_hashes = Vec::new();
        let mut port = None;
        for _ in 0..self.rotation.len() {
            let hash = self.rotation.pop_front().unwrap();
            let entry = self.entries.get_mut(&hash).unwrap();
            let eligible = entry.port.is_some()
                && if periodic_due {
                    entry.due <= now
                } else {
                    entry.reply_pending
                };
            if eligible
                && registrations.len() < capacity
                && port.is_none_or(|port| entry.port == Some(port))
            {
                port = entry.port;
                entry.due = now + ANNOUNCE_INTERVAL;
                entry.reply_pending = false;
                registrations.push((hash, entry.generation.clone()));
                selected_hashes.push(hash);
            } else {
                self.rotation.push_back(hash);
            }
        }
        self.rotation.extend(selected_hashes);
        let port = port?;
        self.next_send = Some(now + SEND_INTERVAL);
        return Some(PlannedBatch {
            registrations,
            port,
        });
    }

    pub fn observe(
        &mut self,
        message: &AnnounceMessage<'_>,
        source: SocketAddr,
        own_cookie: &[u8],
        now: Instant,
    ) {
        if message.cookie == Some(own_cookie)
            || message.host.is_ipv4() != source.is_ipv4()
            || source.ip().is_unspecified()
            || source.ip().is_multicast()
            || source.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
        {
            return;
        }
        let mut peer = source;
        peer.set_port(message.port);
        for hash in &message.hashes {
            let Some(entry) = self.entries.get_mut(hash) else {
                continue;
            };
            entry.peers.retain(|(_, observed)| {
                now.saturating_duration_since(*observed) < ANNOUNCE_INTERVAL
            });
            if entry.peers.iter().any(|(known, _)| *known == peer) {
                continue;
            }
            if entry.peers.len() == PEER_CACHE_LIMIT {
                entry.peers.pop_front();
            }
            entry.peers.push_back((peer, now));
            if entry.tx.try_send(peer).is_ok() && entry.port.is_some() {
                entry.reply_pending = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::{LSD_IPV4, LSD_IPV6, protocol::parse_announce};

    fn hash(index: usize) -> Id20 {
        let mut bytes = [0; 20];
        bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
        return Id20::new(bytes);
    }

    fn incoming(hashes: Vec<Id20>) -> AnnounceMessage<'static> {
        return AnnounceMessage {
            hashes,
            cookie: Some(b"foreign opaque cookie"),
            host: LSD_IPV4.into(),
            port: 49000,
        };
    }

    fn source() -> SocketAddr {
        return "127.0.0.2:6771".parse().unwrap();
    }

    #[test]
    fn empty_and_listen_only_have_no_deadline() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        assert!(scheduler.next_deadline().is_none());
        let (_generation, mut receiver) = scheduler.register(hash(1), None, now);
        scheduler.observe(&incoming(vec![hash(1)]), source(), b"local", now);
        assert_eq!(
            receiver.try_recv().unwrap(),
            "127.0.0.2:49000".parse().unwrap()
        );
        assert!(scheduler.plan(now, "local").is_none());
        assert!(scheduler.next_deadline().is_none());
    }

    #[test]
    fn initial_send_is_immediate_then_five_minute_target() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        let (_generation, _receiver) = scheduler.register(hash(1), Some(5000), now);
        assert_eq!(scheduler.next_deadline(), Some(now));
        assert_eq!(scheduler.plan(now, "local").unwrap().hashes(), [hash(1)]);
        assert_eq!(scheduler.next_deadline(), Some(now + ANNOUNCE_INTERVAL));
        assert!(
            scheduler
                .plan(now + ANNOUNCE_INTERVAL - Duration::from_nanos(1), "local")
                .is_none()
        );
        assert_eq!(
            scheduler
                .plan(now + ANNOUNCE_INTERVAL, "local")
                .unwrap()
                .hashes(),
            [hash(1)]
        );
    }

    #[test]
    fn new_registration_and_replies_share_the_exact_minute_boundary() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        let (_first, _first_rx) = scheduler.register(hash(1), Some(5000), now);
        scheduler.plan(now, "local").unwrap();
        let (_second, _second_rx) = scheduler.register(hash(2), Some(5000), now);
        scheduler.observe(&incoming(vec![hash(1)]), source(), b"local", now);
        assert_eq!(scheduler.next_deadline(), Some(now + SEND_INTERVAL));
        assert!(
            scheduler
                .plan(now + SEND_INTERVAL - Duration::from_nanos(1), "local")
                .is_none()
        );
        assert_eq!(
            scheduler
                .plan(now + SEND_INTERVAL, "local")
                .unwrap()
                .hashes(),
            [hash(2)]
        );
        assert!(scheduler.plan(now + SEND_INTERVAL, "local").is_none());
        assert_eq!(
            scheduler
                .plan(now + SEND_INTERVAL * 2, "local")
                .unwrap()
                .hashes(),
            [hash(1)]
        );
    }

    #[test]
    fn multiple_hash_batches_fit_both_families_and_cover_a_five_minute_window() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        let mut receivers = Vec::new();
        for index in 0..100 {
            receivers.push(scheduler.register(hash(index), Some(u16::MAX), now).1);
        }
        let mut observed = HashSet::new();
        for minute in 0..5 {
            let Some(batch) = scheduler.plan(now + SEND_INTERVAL * minute, "4294967295") else {
                continue;
            };
            assert!(batch.hashes().len() > 1);
            for is_v6 in [false, true] {
                let payload = encode_announce(&batch.hashes(), batch.port, is_v6, "4294967295");
                assert!(payload.len() <= MAX_PACKET_BYTES);
                assert_eq!(
                    parse_announce(payload.as_bytes()).unwrap().hashes,
                    batch.hashes()
                );
            }
            for selected in batch.hashes() {
                assert!(observed.insert(selected));
            }
        }
        assert_eq!(observed.len(), 100);
        assert_eq!(receivers.len(), 100);
    }

    #[test]
    fn overloaded_round_robin_serves_every_hash_before_repeating() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        let mut receivers = Vec::new();
        for index in 0..1000 {
            receivers.push(scheduler.register(hash(index), Some(5000), now).1);
        }
        let mut observed = HashSet::new();
        for minute in 0..100 {
            let batch = scheduler
                .plan(now + SEND_INTERVAL * minute, "local")
                .unwrap();
            for selected in batch.hashes() {
                assert!(
                    observed.insert(selected),
                    "repeated before all initial hashes were served"
                );
                if observed.len() == receivers.len() {
                    return;
                }
            }
        }
        panic!("round-robin failed to cover all hashes");
    }

    #[test]
    fn differing_ports_get_separate_fair_global_slots() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        let mut receivers = Vec::new();
        for index in 0..90 {
            receivers.push(
                scheduler
                    .register(hash(index), Some(5000 + (index % 3) as u16), now)
                    .1,
            );
        }
        let mut observed = HashSet::new();
        let mut ports = Vec::new();
        for minute in 0..6 {
            let batch = scheduler
                .plan(now + SEND_INTERVAL * minute, "local")
                .unwrap();
            ports.push(batch.port);
            for selected in batch.hashes() {
                let index = u64::from_be_bytes(selected.0[..8].try_into().unwrap());
                assert_eq!(batch.port, 5000 + (index % 3) as u16);
                assert!(observed.insert(selected));
            }
        }
        assert_eq!(&ports[..3], &[5000, 5001, 5002]);
        assert_eq!(observed.len(), receivers.len());
    }

    #[test]
    fn reply_storms_cannot_preempt_overdue_periodic_batches() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        let mut receivers = Vec::new();
        for index in 0..70 {
            receivers.push(scheduler.register(hash(index), Some(5000), now).1);
        }
        let first = scheduler.plan(now, "local").unwrap().hashes();
        let mut observed: HashSet<_> = first.iter().copied().collect();
        for minute in 1..3 {
            scheduler.observe(
                &incoming(first.clone()),
                source(),
                b"local",
                now + SEND_INTERVAL * minute,
            );
            let batch = scheduler
                .plan(now + SEND_INTERVAL * minute, "local")
                .unwrap();
            for selected in batch.hashes() {
                assert!(observed.insert(selected));
            }
        }
        assert_eq!(observed.len(), receivers.len());
    }

    #[test]
    fn reply_only_round_robin_does_not_starve_other_ports() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        let mut receivers = Vec::new();
        for index in 0..4 {
            receivers.push(
                scheduler
                    .register(hash(index), Some(5000 + (index % 2) as u16), now)
                    .1,
            );
        }
        scheduler.plan(now, "local").unwrap();
        scheduler.plan(now + SEND_INTERVAL, "local").unwrap();
        scheduler.observe(
            &incoming((0..4).map(hash).collect()),
            source(),
            b"local",
            now + SEND_INTERVAL,
        );
        let first_reply = scheduler.plan(now + SEND_INTERVAL * 2, "local").unwrap();
        assert_eq!(first_reply.port, 5000);
        let mut another_peer = source();
        another_peer.set_ip("127.0.0.3".parse().unwrap());
        scheduler.observe(
            &incoming(vec![hash(0), hash(2)]),
            another_peer,
            b"local",
            now + SEND_INTERVAL * 2,
        );
        let second_reply = scheduler.plan(now + SEND_INTERVAL * 3, "local").unwrap();
        assert_eq!(second_reply.port, 5001);
        assert_eq!(receivers.len(), 4);
    }

    #[test]
    fn delayed_worker_does_not_accumulate_send_credit() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        let mut receivers = Vec::new();
        for index in 0..80 {
            receivers.push(scheduler.register(hash(index), Some(5000), now).1);
        }
        let late = now + Duration::from_secs(7200);
        assert!(scheduler.plan(late, "local").is_some());
        assert!(scheduler.plan(late, "local").is_none());
        assert!(
            scheduler
                .plan(late + SEND_INTERVAL - Duration::from_nanos(1), "local")
                .is_none()
        );
        assert!(scheduler.plan(late + SEND_INTERVAL, "local").is_some());
        assert_eq!(receivers.len(), 80);
    }

    #[test]
    fn slow_interface_send_starts_global_cooldown_after_batch_finishes() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        let (_first, _first_rx) = scheduler.register(hash(1), Some(5000), now);
        scheduler.plan(now, "local").unwrap();
        let (_second, _second_rx) = scheduler.register(hash(2), Some(5000), now);
        let completed = now + SEND_INTERVAL * 2;
        scheduler.finish_batch(completed);
        assert_eq!(scheduler.next_deadline(), Some(completed + SEND_INTERVAL));
        assert!(
            scheduler
                .plan(completed + SEND_INTERVAL - Duration::from_nanos(1), "local")
                .is_none()
        );
        assert_eq!(
            scheduler
                .plan(completed + SEND_INTERVAL, "local")
                .unwrap()
                .hashes(),
            [hash(2)]
        );
    }

    #[test]
    fn dedup_is_per_hash_peer_endpoint_and_expires() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        let (_generation, mut receiver) = scheduler.register(hash(1), Some(5000), now);
        let message = incoming(vec![hash(1), hash(1)]);
        scheduler.observe(&message, source(), b"local", now);
        assert_eq!(
            receiver.try_recv().unwrap(),
            "127.0.0.2:49000".parse().unwrap()
        );
        assert!(receiver.try_recv().is_err());
        let mut other_source_port = source();
        other_source_port.set_port(10000);
        scheduler.observe(
            &message,
            other_source_port,
            b"local",
            now + ANNOUNCE_INTERVAL - Duration::from_nanos(1),
        );
        assert!(receiver.try_recv().is_err());
        scheduler.observe(&message, source(), b"local", now + ANNOUNCE_INTERVAL);
        assert!(receiver.try_recv().is_ok());
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn bounded_peer_cache_and_channel_apply_backpressure_without_growing() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        let (_generation, receiver) = scheduler.register(hash(1), Some(5000), now);
        let mut message = incoming(vec![hash(1)]);
        for port in 1..=10000 {
            message.port = port;
            scheduler.observe(&message, source(), b"local", now);
        }
        assert_eq!(receiver.len(), PEER_QUEUE_LIMIT);
        assert_eq!(scheduler.entries[&hash(1)].peers.len(), PEER_CACHE_LIMIT);
        assert!(scheduler.entries[&hash(1)].reply_pending);
        scheduler.plan(now, "local").unwrap();
        message.port = 11000;
        scheduler.observe(&message, source(), b"local", now);
        assert!(!scheduler.entries[&hash(1)].reply_pending);
        assert!(scheduler.plan(now + SEND_INTERVAL, "local").is_none());
    }

    #[test]
    fn self_cookie_wrong_family_and_unusable_sources_do_not_deliver_or_reply() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        let (_generation, mut receiver) = scheduler.register(hash(1), Some(5000), now);
        scheduler.plan(now, "local").unwrap();
        let mut message = incoming(vec![hash(1)]);
        message.cookie = Some(b"local");
        scheduler.observe(&message, source(), b"local", now);
        message.cookie = Some(b"foreign");
        for source in ["0.0.0.0:1", "239.1.2.3:1", "255.255.255.255:1", "[::1]:1"] {
            scheduler.observe(&message, source.parse().unwrap(), b"local", now);
        }
        message.host = LSD_IPV6.into();
        scheduler.observe(&message, source(), b"local", now);
        assert!(receiver.try_recv().is_err());
        assert!(scheduler.plan(now + SEND_INTERVAL, "local").is_none());
    }

    #[test]
    fn opaque_cookie_and_ipv6_scope_are_preserved() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        let (_generation, mut receiver) = scheduler.register(hash(1), None, now);
        let mut message = incoming(vec![hash(1)]);
        message.cookie = Some(b"not-a-number\x80");
        message.host = LSD_IPV6.into();
        let source = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1234".parse().unwrap(),
            6771,
            0,
            7,
        ));
        scheduler.observe(&message, source, b"local", now);
        let SocketAddr::V6(peer) = receiver.try_recv().unwrap() else {
            panic!("expected IPv6 peer");
        };
        assert_eq!(peer.port(), 49000);
        assert_eq!(peer.scope_id(), 7);
    }

    #[test]
    fn unknown_hashes_do_not_create_state_or_responses() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        scheduler.observe(&incoming(vec![hash(999)]), source(), b"local", now);
        assert!(scheduler.entries.is_empty());
        assert!(scheduler.plan(now, "local").is_none());
    }

    #[test]
    fn replacement_closes_old_channel_and_cannot_be_removed_by_old_generation() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        let (old, mut old_rx) = scheduler.register(hash(1), Some(5000), now);
        let planned = scheduler.plan(now, "local").unwrap();
        let (current, mut current_rx) = scheduler.register(hash(1), Some(6000), now);
        assert!(!planned.is_current());
        assert!(matches!(
            old_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        scheduler.unregister(hash(1), &old);
        scheduler.observe(&incoming(vec![hash(1)]), source(), b"local", now);
        assert!(current_rx.try_recv().is_ok());
        assert_eq!(
            scheduler.plan(now + SEND_INTERVAL, "local").unwrap().port,
            6000
        );
        scheduler.unregister(hash(1), &current);
        assert!(scheduler.entries.is_empty());
        assert!(scheduler.rotation.is_empty());
        assert!(scheduler.next_deadline().is_none());
    }

    #[test]
    fn removal_invalidates_already_planned_send_and_pending_reply() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        let (generation, _receiver) = scheduler.register(hash(1), Some(5000), now);
        scheduler.observe(&incoming(vec![hash(1)]), source(), b"local", now);
        let planned = scheduler.plan(now, "local").unwrap();
        scheduler.unregister(hash(1), &generation);
        assert!(!planned.is_current());
        assert!(
            scheduler
                .plan(now + ANNOUNCE_INTERVAL * 10, "local")
                .is_none()
        );
    }

    #[test]
    fn empty_scheduler_keeps_global_cooldown_across_replacement_and_clear() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        let (generation, _receiver) = scheduler.register(hash(1), Some(5000), now);
        scheduler.plan(now, "local").unwrap();
        scheduler.unregister(hash(1), &generation);
        let (_generation, _receiver) = scheduler.register(hash(2), Some(5000), now);
        assert!(scheduler.plan(now, "local").is_none());
        scheduler.clear();
        let (_generation, _receiver) = scheduler.register(hash(3), Some(5000), now);
        assert!(
            scheduler
                .plan(now + SEND_INTERVAL - Duration::from_nanos(1), "local")
                .is_none()
        );
        assert_eq!(
            scheduler
                .plan(now + SEND_INTERVAL, "local")
                .unwrap()
                .hashes(),
            [hash(3)]
        );
    }

    #[test]
    fn clear_invalidates_all_generations_and_closes_peer_queues() {
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        let (first, mut first_rx) = scheduler.register(hash(1), Some(5000), now);
        let (second, mut second_rx) = scheduler.register(hash(2), Some(5000), now);
        let planned = scheduler.plan(now, "local").unwrap();
        scheduler.clear();
        assert!(!first.load(Ordering::Relaxed));
        assert!(!second.load(Ordering::Relaxed));
        assert!(!planned.is_current());
        assert!(matches!(
            first_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        assert!(matches!(
            second_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        assert!(scheduler.next_deadline().is_none());
    }
}
