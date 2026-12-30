use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use buffers::ByteBuf;
use parking_lot::Mutex;
use peer_binary_protocol::extended::ut_pex::{PEX_PROCESS_LIMIT, PexError, PexPeerInfo, UtPex};
use tokio::sync::Notify;
use tracing::debug;

use crate::{peer_connection::WriterRequest, stream_connect::ConnectionKind};

use super::{TorrentStateLive, holepunch, peer::PeerTx};

impl TorrentStateLive {
    pub(super) async fn task_send_pex_to_peer(
        self: Arc<Self>,
        this_peer_addr: SocketAddr,
        tx: PeerTx,
        control: Arc<PexSenderControl>,
    ) -> anyhow::Result<()> {
        let mut view = PexSendView::default();
        let mut next_poll = Instant::now() + Duration::from_secs(10);
        loop {
            if tx.is_closed() {
                return Ok(());
            }
            let changed = control.changed.notified();
            if !control.state.lock().enabled {
                tokio::select! {
                    _ = tx.closed() => return Ok(()),
                    _ = changed => continue,
                }
            }
            tokio::select! {
                _ = tx.closed() => return Ok(()),
                _ = changed => continue,
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(next_poll)) => {}
            }
            if !control.state.lock().enabled {
                continue;
            }
            let own_address = self
                .shared
                .session
                .upgrade()
                .and_then(|session| session.listen_addr());
            let recipient_address = self
                .peers
                .with_peer(this_peer_addr, |peer| peer.outgoing_address)
                .flatten();
            let mut contacts = Vec::new();
            let holepunch_enabled = self.holepunch_enabled();
            for entry in self.peers.states.iter() {
                if *entry.key() == this_peer_addr {
                    continue;
                }
                let peer = entry.value();
                let Some(live) = peer.get_live() else {
                    continue;
                };
                let Some(address) = peer.outgoing_address else {
                    continue;
                };
                if Some(address) == own_address || Some(address) == recipient_address {
                    continue;
                }
                let mut flags = 0;
                if peer
                    .stats
                    .counters
                    .outgoing_connections
                    .load(Ordering::Relaxed)
                    > 0
                {
                    flags |= 0x10;
                }
                flags |= pex_seed_flag(
                    live.has_full_torrent(self.lengths.total_pieces() as usize),
                    live.upload_only,
                );
                if matches!(live.connection_kind, ConnectionKind::Utp) {
                    flags |= 0x04;
                }
                if live.supports_holepunch && holepunch_enabled {
                    flags |= holepunch::PEX_FLAG_HOLEPUNCH;
                }
                contacts.push(PexPeerInfo {
                    addr: address,
                    flags,
                });
            }
            let delta = view.delta(this_peer_addr, contacts);
            if delta.added.is_empty() && delta.dropped.is_empty() {
                next_poll = Instant::now() + PEX_INTERVAL;
                continue;
            }
            let message =
                UtPex::from_peers(delta.added.iter().copied(), delta.dropped.iter().copied());
            let (completion, received) = tokio::sync::oneshot::channel();
            if tx
                .send(WriterRequest::UtPexWithCompletion(message, completion))
                .is_err()
            {
                return Ok(());
            }
            let sent = tokio::select! {
                _ = tx.closed() => return Ok(()),
                result = received => result.unwrap_or(false),
            };
            if sent {
                view.commit(&delta);
                next_poll = Instant::now() + PEX_INTERVAL;
            }
        }
    }
}

const PEX_INTERVAL: Duration = Duration::from_secs(60);
/// Minimum spacing between two PEX messages whose additions the receiver
/// accepts. Deliberately below `PEX_INTERVAL`: a sender pacing at 60 s with
/// jitter or scheduling delay must not lose its updates.
const PEX_RECEIVE_MIN_INTERVAL: Duration = Duration::from_secs(45);
/// BEP 11 flag 0x02: the peer is a seed / upload-only.
const PEX_FLAG_SEED: u8 = 0x02;

/// The BEP 11 seed flag is set for peers holding every piece and for peers
/// that announced BEP 21 `upload_only` (partial seeds).
fn pex_seed_flag(has_full_torrent: bool, upload_only: bool) -> u8 {
    if has_full_torrent || upload_only {
        return PEX_FLAG_SEED;
    }
    return 0;
}
const PEX_MAX_CONTACTS: usize = 50;

#[derive(Default)]
struct PexSenderStatus {
    enabled: bool,
    started: bool,
}

#[derive(Default)]
pub(super) struct PexSenderControl {
    state: Mutex<PexSenderStatus>,
    changed: Notify,
}

impl PexSenderControl {
    pub(super) fn set_enabled(&self, enabled: bool) -> bool {
        let mut state = self.state.lock();
        if state.enabled != enabled {
            state.enabled = enabled;
            self.changed.notify_one();
        }
        if enabled && !state.started {
            state.started = true;
            return true;
        }
        return false;
    }
}

pub(super) fn canonical_pex_address(address: SocketAddr) -> SocketAddr {
    let ip = match address.ip() {
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ip)),
        ip => ip,
    };
    return SocketAddr::new(ip, address.port());
}

fn pex_local_ip(ip: IpAddr) -> bool {
    return match ip {
        IpAddr::V4(ip) => {
            ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
        }
    };
}

struct PexDelta {
    added: Vec<PexPeerInfo>,
    dropped: Vec<SocketAddr>,
}

#[derive(Default)]
struct PexSendView {
    advertised: BTreeSet<SocketAddr>,
}

impl PexSendView {
    fn delta(
        &self,
        recipient: SocketAddr,
        contacts: impl IntoIterator<Item = PexPeerInfo>,
    ) -> PexDelta {
        let recipient = canonical_pex_address(recipient);
        let mut live = BTreeMap::<SocketAddr, u8>::new();
        for contact in contacts {
            let address = canonical_pex_address(contact.addr);
            if address.port() == 0
                || address == recipient
                || (!pex_local_ip(recipient.ip()) && pex_local_ip(address.ip()))
            {
                continue;
            }
            *live.entry(address).or_default() |= contact.flags;
        }
        let added = live
            .iter()
            .filter(|(address, _)| !self.advertised.contains(*address))
            .take(PEX_MAX_CONTACTS)
            .map(|(address, flags)| PexPeerInfo {
                addr: *address,
                flags: *flags,
            })
            .collect();
        let dropped = self
            .advertised
            .iter()
            .filter(|address| !live.contains_key(*address))
            .take(PEX_MAX_CONTACTS)
            .copied()
            .collect();
        return PexDelta { added, dropped };
    }

    fn commit(&mut self, delta: &PexDelta) {
        for address in &delta.dropped {
            self.advertised.remove(address);
        }
        self.advertised
            .extend(delta.added.iter().map(|contact| contact.addr));
    }
}

#[derive(Default)]
pub(super) struct PexReceiverState {
    contacts: HashSet<SocketAddr>,
    last_received: Option<Instant>,
}

/// What `PexReceiverState::apply` accepted from a message.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct PexApplied {
    /// Newly learned contacts to try connecting to.
    pub(super) added: Vec<SocketAddr>,
    /// How many leading entries of the message's `added` list were
    /// considered; 0 when additions were not accepted.
    pub(super) added_considered: usize,
}

impl PexReceiverState {
    /// Apply an incoming message.
    ///
    /// - A message with none of the four contact fields is invalid but not
    ///   egregious: it is ignored. A message whose fields are all empty is a
    ///   valid no-op. Neither consumes the rate-limit slot, so a keepalive-like
    ///   empty message cannot make the next real update look early.
    /// - Non-initial lists above `PEX_PROCESS_LIMIT` are truncated to their
    ///   first `PEX_PROCESS_LIMIT` entries; far larger ones are an error.
    /// - A message less than `PEX_RECEIVE_MIN_INTERVAL` after the last
    ///   accepted one still has its `dropped` applied (the contact set stays
    ///   accurate) but its `added` ignored. It does not move `last_received`:
    ///   otherwise a peer sending faster than the interval would push the
    ///   window forward forever and never have an addition accepted, and
    ///   additions are bounded to one batch per interval either way.
    pub(super) fn apply(
        &mut self,
        message: &UtPex<ByteBuf<'_>>,
        now: Instant,
    ) -> Result<PexApplied, PexError> {
        let initial = self.last_received.is_none();
        match message.validate(initial) {
            Ok(()) => {}
            Err(PexError::NoFields) => {
                debug!("ignoring PEX message without any contact field");
                return Ok(PexApplied::default());
            }
            Err(error) => return Err(error),
        }
        if message.is_empty() {
            return Ok(PexApplied::default());
        }
        let limit = if initial {
            usize::MAX
        } else {
            PEX_PROCESS_LIMIT
        };
        let dropped_total = message.dropped_peers().count();
        let added_total = message.added_peers().count();
        if dropped_total > limit || added_total > limit {
            debug!(
                added = added_total,
                dropped = dropped_total,
                limit,
                "truncating oversized PEX update"
            );
        }
        for contact in message.dropped_peers().take(limit) {
            self.contacts.remove(&canonical_pex_address(contact.addr));
        }
        if self.last_received.is_some_and(|previous| {
            now.saturating_duration_since(previous) < PEX_RECEIVE_MIN_INTERVAL
        }) {
            debug!("PEX update arrived early, applied dropped contacts only");
            return Ok(PexApplied::default());
        }
        let mut added = Vec::new();
        for contact in message.added_peers().take(limit) {
            let address = canonical_pex_address(contact.addr);
            if address.port() != 0 && self.contacts.insert(address) {
                added.push(address);
            }
        }
        self.last_received = Some(now);
        return Ok(PexApplied {
            added,
            added_considered: added_total.min(limit),
        });
    }
}

#[cfg(test)]
mod pex_runtime_tests {
    use super::*;

    fn contact(index: u16) -> PexPeerInfo {
        let [high, low] = index.to_be_bytes();
        return PexPeerInfo {
            addr: SocketAddr::new(
                std::net::Ipv4Addr::new(11, 0, high, low).into(),
                10000 + index,
            ),
            flags: 0x10,
        };
    }

    #[test]
    fn sender_starts_once_across_disable_and_repeated_handshakes() {
        let control = PexSenderControl::default();
        assert!(!control.set_enabled(false));
        assert!(control.set_enabled(true));
        assert!(!control.set_enabled(true));
        assert!(!control.set_enabled(false));
        assert!(!control.set_enabled(false));
        assert!(!control.set_enabled(true));
        assert!(control.state.lock().enabled);
    }

    #[test]
    fn sender_limits_committed_deltas_and_keeps_untransmitted_changes() {
        let recipient = "8.8.8.8:6881".parse().unwrap();
        let mut view = PexSendView::default();
        let first = view.delta(recipient, (0..120).map(contact));
        assert_eq!(first.added.len(), 50);
        assert_eq!(view.delta(recipient, (0..120).map(contact)).added.len(), 50);
        for expected in [50, 50, 20] {
            let delta = view.delta(recipient, (0..120).map(contact));
            assert_eq!(delta.added.len(), expected);
            assert!(delta.dropped.is_empty());
            view.commit(&delta);
        }
        assert!(
            view.delta(recipient, (0..120).map(contact))
                .added
                .is_empty()
        );
        for expected in [50, 50, 20] {
            let delta = view.delta(recipient, []);
            assert!(delta.added.is_empty());
            assert_eq!(delta.dropped.len(), expected);
            view.commit(&delta);
        }
        assert!(view.advertised.is_empty());
    }

    #[test]
    fn sender_filters_before_serialization_and_deduplicates_address_families() {
        let recipient = "8.8.8.8:6881".parse().unwrap();
        let addresses = [
            "127.0.0.1:1",
            "10.0.0.1:2",
            "169.254.1.1:3",
            "[::1]:4",
            "[fc00::1]:5",
            "[fe80::1]:6",
            "8.8.8.8:6881",
            "9.9.9.9:0",
            "9.9.9.9:6881",
            "[::ffff:9.9.9.9]:6881",
            "[2606:4700::1111]:6881",
        ];
        let contacts = addresses
            .iter()
            .enumerate()
            .map(|(index, address)| PexPeerInfo {
                addr: address.parse().unwrap(),
                flags: if index == 8 { 0x12 } else { 0x04 },
            });
        let delta = PexSendView::default().delta(recipient, contacts.clone());
        assert_eq!(delta.added.len(), 2);
        assert_eq!(delta.added[0].flags, 0x16);
        let encoded = UtPex::from_peers(delta.added.iter().copied(), delta.dropped.iter().copied());
        encoded.as_borrowed().validate(true).unwrap();
        assert_eq!(encoded.as_borrowed().added_peers().count(), 2);
        let local = PexSendView::default().delta("127.0.0.1:6881".parse().unwrap(), contacts);
        assert!(
            local
                .added
                .iter()
                .any(|contact| contact.addr == "10.0.0.1:2".parse::<SocketAddr>().unwrap())
        );
    }

    #[test]
    fn seed_flag_follows_full_torrent_or_upload_only() {
        assert_eq!(pex_seed_flag(false, false), 0);
        assert_eq!(pex_seed_flag(true, false), 0x02);
        assert_eq!(pex_seed_flag(false, true), 0x02);
        assert_eq!(pex_seed_flag(true, true), 0x02);
    }

    #[test]
    fn receiver_initial_limit_is_independent_of_handshakes_and_later_updates_are_paced() {
        let mut receiver = PexReceiverState::default();
        let now = Instant::now();
        let initial = UtPex::from_peers((0..80).map(contact), std::iter::empty());
        assert_eq!(
            receiver
                .apply(&initial.as_borrowed(), now)
                .unwrap()
                .added
                .len(),
            80
        );
        // A 60 s sender with jitter (59.9 s) must not lose its update.
        let added = UtPex::from_peers([contact(90)].into_iter(), [contact(0).addr].into_iter());
        let now = now + Duration::from_millis(59_900);
        assert_eq!(
            receiver.apply(&added.as_borrowed(), now).unwrap().added,
            vec![contact(90).addr]
        );
        assert!(!receiver.contacts.contains(&contact(0).addr));
        assert_eq!(receiver.last_received, Some(now));
        // Non-initial lists beyond the violation limit are an error.
        let oversized = UtPex::from_peers((1000..1501).map(contact), std::iter::empty());
        assert_eq!(
            receiver.apply(&oversized.as_borrowed(), now + PEX_INTERVAL),
            Err(PexError::TooManyAdded { count: 501 })
        );
    }

    #[test]
    fn receiver_early_message_applies_drops_but_ignores_adds_and_keeps_the_timer() {
        let mut receiver = PexReceiverState::default();
        let t0 = Instant::now();
        let initial = UtPex::from_peers((0..3).map(contact), std::iter::empty());
        receiver.apply(&initial.as_borrowed(), t0).unwrap();
        let update = UtPex::from_peers([contact(90)].into_iter(), [contact(0).addr].into_iter());
        for early in [Duration::from_secs(10), Duration::from_millis(44_900)] {
            let applied = receiver.apply(&update.as_borrowed(), t0 + early).unwrap();
            assert_eq!(applied, PexApplied::default());
            assert!(!receiver.contacts.contains(&contact(0).addr), "{early:?}");
            assert!(!receiver.contacts.contains(&contact(90).addr), "{early:?}");
            assert_eq!(receiver.last_received, Some(t0), "{early:?}");
        }
        // Exactly the minimum interval after the last *accepted* message.
        let at = t0 + PEX_RECEIVE_MIN_INTERVAL;
        let applied = receiver.apply(&update.as_borrowed(), at).unwrap();
        assert_eq!(applied.added, vec![contact(90).addr]);
        assert_eq!(applied.added_considered, 1);
        assert_eq!(receiver.last_received, Some(at));
    }

    #[test]
    fn receiver_early_message_is_still_validated() {
        let mut receiver = PexReceiverState::default();
        let t0 = Instant::now();
        let initial = UtPex::from_peers([contact(0)].into_iter(), std::iter::empty());
        receiver.apply(&initial.as_borrowed(), t0).unwrap();
        let oversized = UtPex::from_peers((1000..1501).map(contact), std::iter::empty());
        assert!(
            receiver
                .apply(&oversized.as_borrowed(), t0 + Duration::from_secs(1))
                .is_err()
        );
    }

    #[test]
    fn receiver_empty_and_fieldless_messages_are_noops_that_keep_the_timer() {
        let mut receiver = PexReceiverState::default();
        let t0 = Instant::now();
        let empty: UtPex<ByteBuf<'_>> = bencode::from_bytes(b"d5:added0:7:dropped0:e").unwrap();
        let fieldless: UtPex<ByteBuf<'_>> = bencode::from_bytes(b"de").unwrap();
        // Before the initial message: state stays "initial", so a large first
        // message is still accepted in full.
        for message in [&empty, &fieldless] {
            assert_eq!(receiver.apply(message, t0), Ok(PexApplied::default()));
            assert!(receiver.last_received.is_none());
        }
        let initial = UtPex::from_peers((0..80).map(contact), std::iter::empty());
        assert_eq!(
            receiver
                .apply(&initial.as_borrowed(), t0)
                .unwrap()
                .added
                .len(),
            80
        );
        // An empty message must not consume the slot: the real update 10 s
        // after it is 60 s after the last accepted one.
        let t1 = t0 + Duration::from_secs(50);
        for message in [&empty, &fieldless] {
            assert_eq!(receiver.apply(message, t1), Ok(PexApplied::default()));
            assert_eq!(receiver.last_received, Some(t0));
        }
        assert_eq!(receiver.contacts.len(), 80);
        let update = UtPex::from_peers([contact(90)].into_iter(), std::iter::empty());
        let t2 = t0 + PEX_INTERVAL;
        assert_eq!(
            receiver.apply(&update.as_borrowed(), t2).unwrap().added,
            vec![contact(90).addr]
        );
    }

    #[test]
    fn receiver_truncates_non_initial_lists_to_the_processing_limit() {
        let mut receiver = PexReceiverState::default();
        let t0 = Instant::now();
        let initial = UtPex::from_peers((0..150).map(contact), std::iter::empty());
        assert_eq!(
            receiver
                .apply(&initial.as_borrowed(), t0)
                .unwrap()
                .added
                .len(),
            150
        );
        // 100 entries are processed in full.
        let hundred = UtPex::from_peers((200..300).map(contact), (0..100).map(|i| contact(i).addr));
        let t1 = t0 + PEX_INTERVAL;
        let applied = receiver.apply(&hundred.as_borrowed(), t1).unwrap();
        assert_eq!(applied.added.len(), 100);
        assert_eq!(applied.added_considered, 100);
        assert_eq!(receiver.contacts.len(), 150);
        // 150 added and 150 dropped: only the first 100 of each list count.
        // The dropped list is 100 unknown contacts followed by 50 known ones,
        // so the known ones fall beyond the limit and are kept.
        let big = UtPex::from_peers(
            (300..450).map(contact),
            (1000..1100).chain(200..250).map(|i| contact(i).addr),
        );
        let t2 = t1 + PEX_INTERVAL;
        let applied = receiver.apply(&big.as_borrowed(), t2).unwrap();
        assert_eq!(
            applied.added,
            (300..400).map(|i| contact(i).addr).collect::<Vec<_>>()
        );
        assert_eq!(applied.added_considered, 100);
        assert!(receiver.contacts.contains(&contact(200).addr));
        assert!(receiver.contacts.contains(&contact(249).addr));
        assert!(!receiver.contacts.contains(&contact(400).addr));
    }

    #[test]
    fn receiver_dropped_contacts_are_source_local_and_never_discovered() {
        let now = Instant::now();
        let added = UtPex::from_peers([contact(0)].into_iter(), std::iter::empty());
        let dropped = UtPex::from_peers(
            std::iter::empty(),
            [contact(0).addr, contact(1).addr].into_iter(),
        );
        let mut first = PexReceiverState::default();
        let mut second = PexReceiverState::default();
        first.apply(&added.as_borrowed(), now).unwrap();
        second.apply(&added.as_borrowed(), now).unwrap();
        assert!(
            first
                .apply(&dropped.as_borrowed(), now + PEX_INTERVAL)
                .unwrap()
                .added
                .is_empty()
        );
        assert!(first.contacts.is_empty());
        assert!(second.contacts.contains(&contact(0).addr));
        assert!(!first.contacts.contains(&contact(1).addr));
    }

    #[test]
    fn receiver_rejects_duplicates_overlap_and_bad_flags_without_consuming_initial_state() {
        let mut receiver = PexReceiverState::default();
        let now = Instant::now();
        let duplicate = UtPex::from_peers([contact(0), contact(0)].into_iter(), std::iter::empty());
        let overlap = UtPex::from_peers([contact(0)].into_iter(), [contact(0).addr].into_iter());
        let flags: UtPex<ByteBuf<'_>> =
            bencode::from_bytes(b"d5:added6:\x08\x08\x08\x08\x1a\xe17:added.f0:e").unwrap();
        assert!(receiver.apply(&duplicate.as_borrowed(), now).is_err());
        assert!(receiver.apply(&overlap.as_borrowed(), now).is_err());
        assert!(receiver.apply(&flags, now).is_err());
        assert!(receiver.last_received.is_none());
        assert!(receiver.contacts.is_empty());
    }
}
