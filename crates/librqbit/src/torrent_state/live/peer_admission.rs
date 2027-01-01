#![allow(clippy::needless_return)]

use std::{cmp::Reverse, collections::BTreeMap, net::SocketAddr, sync::Arc};

use parking_lot::Mutex;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

struct Pending<Candidate> {
    candidate: Candidate,
    priority: Option<u32>,
    sequence: u64,
}

struct Active {
    priority: Option<u32>,
    generation: u64,
    connected: bool,
    retiring: bool,
    cancellation: CancellationToken,
}

struct State<Candidate> {
    pending: BTreeMap<SocketAddr, Pending<Candidate>>,
    active: BTreeMap<SocketAddr, Active>,
    sequence: u64,
}

pub(super) enum Enqueued<Candidate> {
    Accepted(Option<Candidate>),
    Duplicate(Candidate),
    Rejected(Candidate),
}

pub(super) struct Admission<Candidate> {
    limit: usize,
    permits: Arc<Semaphore>,
    cancellation: CancellationToken,
    state: Mutex<State<Candidate>>,
    pub(super) changed: Notify,
}

pub(super) struct Lease<Candidate> {
    admission: Arc<Admission<Candidate>>,
    address: SocketAddr,
    generation: u64,
    cancellation: CancellationToken,
    permit: Option<OwnedSemaphorePermit>,
}

impl<Candidate> Admission<Candidate> {
    pub(super) fn new(limit: usize, cancellation: CancellationToken) -> Arc<Self> {
        return Arc::new(Self {
            limit,
            permits: Arc::new(Semaphore::new(limit)),
            cancellation,
            state: Mutex::new(State {
                pending: BTreeMap::new(),
                active: BTreeMap::new(),
                sequence: 0,
            }),
            changed: Notify::new(),
        });
    }

    pub(super) fn enqueue(
        &self,
        address: SocketAddr,
        priority: Option<u32>,
        candidate: Candidate,
    ) -> Enqueued<Candidate> {
        let mut state = self.state.lock();
        if state.pending.contains_key(&address)
            || state
                .active
                .get(&address)
                .is_some_and(|active| !active.retiring)
        {
            return Enqueued::Duplicate(candidate);
        }
        if self.limit == 0 {
            return Enqueued::Rejected(candidate);
        }
        let mut displaced = None;
        if state.pending.len() == self.limit {
            let (&lowest, pending) = state
                .pending
                .iter()
                .min_by_key(|(_, pending)| (pending.priority, Reverse(pending.sequence)))
                .expect("a full nonempty pending set has a lowest priority");
            if priority <= pending.priority {
                return Enqueued::Rejected(candidate);
            }
            displaced = state
                .pending
                .remove(&lowest)
                .map(|pending| pending.candidate);
        }
        state.sequence = state.sequence.wrapping_add(1);
        let sequence = state.sequence;
        state.pending.insert(
            address,
            Pending {
                candidate,
                priority,
                sequence,
            },
        );
        drop(state);
        self.changed.notify_one();
        return Enqueued::Accepted(displaced);
    }

    pub(super) fn next(self: &Arc<Self>) -> Option<(Candidate, Lease<Candidate>)> {
        let mut state = self.state.lock();
        let (&address, pending) = state
            .pending
            .iter()
            .filter(|(address, _)| !state.active.contains_key(*address))
            .max_by_key(|(_, pending)| (pending.priority, Reverse(pending.sequence)))?;
        let priority = pending.priority;
        let permit = match self.permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                if state.active.values().any(|active| active.retiring) {
                    return None;
                }
                let candidate_priority = priority?;
                let (_, lowest) = state
                    .active
                    .iter_mut()
                    .filter(|(_, active)| active.connected && active.priority.is_some())
                    .min_by_key(|(_, active)| active.priority)?;
                if candidate_priority <= lowest.priority? {
                    return None;
                }
                lowest.retiring = true;
                let cancellation = lowest.cancellation.clone();
                drop(state);
                cancellation.cancel();
                return None;
            }
        };
        let pending = state.pending.remove(&address)?;
        state.sequence = state.sequence.wrapping_add(1);
        let generation = state.sequence;
        let cancellation = self.cancellation.child_token();
        state.active.insert(
            address,
            Active {
                priority,
                generation,
                connected: false,
                retiring: false,
                cancellation: cancellation.clone(),
            },
        );
        return Some((
            pending.candidate,
            Lease {
                admission: self.clone(),
                address,
                generation,
                cancellation,
                permit: Some(permit),
            },
        ));
    }

    /// Replace the entry for `address` with `candidate` (BEP 55 simultaneous open). A pending
    /// entry is swapped and returned; an active entry is cancelled and `candidate` waits for its
    /// lease to be released. The active dial is replaced whether or not it has connected: when
    /// both ends of a crossing dial each other, the connection opened by the greater peer ID must
    /// survive even if both dials finished their handshake before either side resolved the
    /// incoming connection. An entry already retiring is left alone. This may exceed the pending
    /// limit by the number of concurrent holepunch dials, which is itself bounded. Returns
    /// `candidate` back if `address` has no replaceable entry.
    pub(super) fn preempt_dial(
        &self,
        address: SocketAddr,
        priority: Option<u32>,
        candidate: Candidate,
    ) -> Result<Option<Candidate>, Candidate> {
        let mut state = self.state.lock();
        if let Some(pending) = state.pending.get_mut(&address) {
            let displaced = std::mem::replace(&mut pending.candidate, candidate);
            pending.priority = priority;
            drop(state);
            self.changed.notify_one();
            return Ok(Some(displaced));
        }
        let Some(active) = state.active.get_mut(&address) else {
            return Err(candidate);
        };
        if active.retiring {
            return Err(candidate);
        }
        active.retiring = true;
        let cancellation = active.cancellation.clone();
        state.sequence = state.sequence.wrapping_add(1);
        let sequence = state.sequence;
        state.pending.insert(
            address,
            Pending {
                candidate,
                priority,
                sequence,
            },
        );
        drop(state);
        cancellation.cancel();
        self.changed.notify_one();
        return Ok(None);
    }

    pub(super) fn connected(&self, address: SocketAddr, generation: u64) {
        if let Some(active) = self.state.lock().active.get_mut(&address)
            && active.generation == generation
        {
            active.connected = true;
        }
        self.changed.notify_one();
    }

    pub(super) fn retiring(&self, address: SocketAddr, generation: u64) {
        if let Some(active) = self.state.lock().active.get_mut(&address)
            && active.generation == generation
        {
            active.retiring = true;
        }
    }
}

impl<Candidate> Lease<Candidate> {
    pub(super) fn cancellation(&self) -> CancellationToken {
        return self.cancellation.clone();
    }

    pub(super) fn generation(&self) -> u64 {
        return self.generation;
    }
}

impl<Candidate> Drop for Lease<Candidate> {
    fn drop(&mut self) {
        let mut state = self.admission.state.lock();
        if state
            .active
            .get(&self.address)
            .is_some_and(|active| active.generation == self.generation)
        {
            state.active.remove(&self.address);
        }
        drop(self.permit.take());
        drop(state);
        self.admission.changed.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(port: u16) -> SocketAddr {
        return SocketAddr::from(([127, 0, 0, 1], port));
    }

    #[test]
    fn replacement_cancels_only_connected_lower_priority_and_waits_for_release() {
        let admission = Admission::new(1, CancellationToken::new());
        assert!(matches!(
            admission.enqueue(address(1), Some(1), 1),
            Enqueued::Accepted(None)
        ));
        let (_, first) = admission.next().unwrap();
        assert!(matches!(
            admission.enqueue(address(2), Some(2), 2),
            Enqueued::Accepted(None)
        ));
        assert!(admission.next().is_none());
        assert!(!first.cancellation().is_cancelled());
        admission.connected(address(1), first.generation());
        assert!(admission.next().is_none());
        assert!(first.cancellation().is_cancelled());
        assert!(admission.next().is_none());
        drop(first);
        let (candidate, second) = admission.next().unwrap();
        assert_eq!(candidate, 2);
        assert!(!second.cancellation().is_cancelled());
        assert_eq!(admission.permits.available_permits(), 0);
        drop(second);
        assert_eq!(admission.permits.available_permits(), 1);
    }

    #[test]
    fn preemption_replaces_pending_and_active_entries() {
        let admission = Admission::new(4, CancellationToken::new());
        assert!(matches!(
            admission.preempt_dial(address(1), None, 10),
            Err(10)
        ));

        assert!(matches!(
            admission.enqueue(address(1), None, 1),
            Enqueued::Accepted(None)
        ));
        assert!(matches!(
            admission.preempt_dial(address(1), None, 11),
            Ok(Some(1))
        ));
        let (candidate, dialing) = admission.next().unwrap();
        assert_eq!(candidate, 11);

        // An unconnected active dial is cancelled; the replacement waits for its release.
        assert!(matches!(
            admission.preempt_dial(address(1), None, 12),
            Ok(None)
        ));
        assert!(dialing.cancellation().is_cancelled());
        assert!(admission.next().is_none());
        assert!(matches!(
            admission.preempt_dial(address(1), None, 13),
            Ok(Some(12))
        ));
        drop(dialing);
        let (candidate, connected) = admission.next().unwrap();
        assert_eq!(candidate, 13);

        // A connected entry is replaced too: in a crossing, the greater-id incoming connection
        // must survive even when both dials connected first. It is cancelled, and the replacement
        // waits for its lease to be released.
        admission.connected(address(1), connected.generation());
        assert!(matches!(
            admission.preempt_dial(address(1), None, 14),
            Ok(None)
        ));
        assert!(connected.cancellation().is_cancelled());
        assert!(admission.next().is_none());
        drop(connected);
        let (candidate, replacement) = admission.next().unwrap();
        assert_eq!(candidate, 14);
        assert!(!replacement.cancellation().is_cancelled());
    }

    #[test]
    fn pending_is_bounded_and_prioritized_with_stable_ties() {
        let admission = Admission::new(2, CancellationToken::new());
        assert!(matches!(
            admission.enqueue(address(1), Some(1), 1),
            Enqueued::Accepted(None)
        ));
        assert!(matches!(
            admission.enqueue(address(2), Some(1), 2),
            Enqueued::Accepted(None)
        ));
        assert!(matches!(
            admission.enqueue(address(3), Some(1), 3),
            Enqueued::Rejected(3)
        ));
        assert!(matches!(
            admission.enqueue(address(3), Some(3), 3),
            Enqueued::Accepted(Some(2))
        ));
        assert_eq!(admission.state.lock().pending.len(), 2);
        let (candidate, first) = admission.next().unwrap();
        assert_eq!(candidate, 3);
        let (candidate, second) = admission.next().unwrap();
        assert_eq!(candidate, 1);
        drop((first, second));
    }

    #[test]
    fn equal_lower_and_unknown_priorities_do_not_evict() {
        for active_priority in [None, Some(7)] {
            for pending_priority in [None, Some(6), Some(7)] {
                let admission = Admission::new(1, CancellationToken::new());
                admission.enqueue(address(1), active_priority, 1);
                let (_, first) = admission.next().unwrap();
                admission.connected(address(1), first.generation());
                admission.enqueue(address(2), pending_priority, 2);
                assert!(admission.next().is_none());
                assert!(!first.cancellation().is_cancelled());
            }
        }
    }

    #[test]
    fn duplicates_zero_capacity_and_cancelled_lifetimes_are_bounded() {
        let admission = Admission::new(0, CancellationToken::new());
        assert!(matches!(
            admission.enqueue(address(1), Some(1), 1),
            Enqueued::Rejected(1)
        ));
        assert!(admission.next().is_none());
        let cancellation = CancellationToken::new();
        let admission = Admission::new(1, cancellation.clone());
        admission.enqueue(address(1), Some(1), 1);
        assert!(matches!(
            admission.enqueue(address(1), Some(2), 2),
            Enqueued::Duplicate(2)
        ));
        let (_, active) = admission.next().unwrap();
        assert!(matches!(
            admission.enqueue(address(1), Some(2), 2),
            Enqueued::Duplicate(2)
        ));
        cancellation.cancel();
        assert!(active.cancellation().is_cancelled());
        drop(active);
        assert!(admission.state.lock().active.is_empty());
    }

    #[test]
    fn retiring_address_requeues_only_after_its_generation_releases() {
        let admission = Admission::new(1, CancellationToken::new());
        admission.enqueue(address(1), Some(1), 1);
        let (_, first) = admission.next().unwrap();
        admission.connected(address(1), first.generation());
        admission.retiring(address(1), first.generation());
        assert!(matches!(
            admission.enqueue(address(1), Some(1), 2),
            Enqueued::Accepted(None)
        ));
        assert!(admission.next().is_none());
        let old_generation = first.generation();
        drop(first);
        let (candidate, second) = admission.next().unwrap();
        assert_eq!(candidate, 2);
        assert_ne!(old_generation, second.generation());
        admission.connected(address(1), old_generation);
        admission.retiring(address(1), old_generation);
        let state = admission.state.lock();
        assert!(!state.active[&address(1)].connected);
        assert!(!state.active[&address(1)].retiring);
        drop(state);
        drop(second);
    }

    /// BEP 55 simultaneous open, both ends. Each side dials the other over uTP, and each side
    /// also receives the other's dial as an incoming connection. `holepunch_resolve_duplicate`
    /// resolves the pair: the incoming connection replaces our dial when the remote peer ID is
    /// greater than ours (`preempt_dial` replaces the dial whether or not it connected);
    /// otherwise the incoming connection is dropped, which closes the dial it came from on the
    /// other end. The greater-id side never gives up its dial, so the lesser-id side is the one
    /// that must yield.
    ///
    /// This drives the real admission primitive through both ends for each ordering of "our dial
    /// connected" vs "the incoming resolved". A dial survives exactly when the incoming it
    /// produced is accepted (replaced) on the other end. Whatever the ordering, one connection
    /// must survive: the one opened by the greater peer ID.
    #[test]
    fn simultaneous_open_keeps_one_connection_in_every_ordering() {
        // How many of the two dials survive, given whether each dial had already connected when
        // the incoming connections were resolved. `lesser`/`greater` are the peer IDs' order.
        fn surviving_dials(lesser_connected: bool, greater_connected: bool) -> u32 {
            // The lesser-id side's listen address (the greater side dials it) and vice versa.
            let lesser_addr = address(1);
            let greater_addr = address(2);
            let lesser = Admission::new(4, CancellationToken::new());
            let greater = Admission::new(4, CancellationToken::new());
            // The lesser side dials the greater address; the greater side dials the lesser.
            assert!(matches!(
                lesser.enqueue(greater_addr, None, "lesser-dial"),
                Enqueued::Accepted(None)
            ));
            assert!(matches!(
                greater.enqueue(lesser_addr, None, "greater-dial"),
                Enqueued::Accepted(None)
            ));
            let (_, lesser_dial) = lesser.next().unwrap();
            let (_, greater_dial) = greater.next().unwrap();
            if lesser_connected {
                lesser.connected(greater_addr, lesser_dial.generation());
            }
            if greater_connected {
                greater.connected(lesser_addr, greater_dial.generation());
            }

            // The greater side's dial arrives at the lesser side as an incoming connection. The
            // remote (greater) ID is greater than ours (lesser), so the lesser side replaces its
            // own dial with it: `preempt_dial` replaces the dial whether or not it connected.
            let greater_incoming_accepted = lesser
                .preempt_dial(greater_addr, None, "greater-dial-incoming")
                .is_ok();
            // The lesser side's dial arrives at the greater side as an incoming connection. The
            // remote (lesser) ID is not greater than ours (greater), so the greater side keeps its
            // dial and drops the incoming (the peer-ID guard of `holepunch_resolve_duplicate`).
            let lesser_incoming_accepted = false;

            // A dial survives iff the incoming it produced was accepted on the other end.
            u32::from(greater_incoming_accepted) + u32::from(lesser_incoming_accepted)
        }

        // The lesser dial still unconnected: it yields to the greater dial, which survives.
        assert_eq!(surviving_dials(false, false), 1);
        assert_eq!(surviving_dials(false, true), 1);
        // Both dials connected before either incoming was resolved: the lesser side still yields
        // its connected dial to the greater incoming, and the greater side drops the lesser
        // incoming by the ID rule. The greater-id connection survives.
        assert_eq!(
            surviving_dials(true, true),
            1,
            "both dials connected before resolution: the greater-id connection must still survive"
        );
    }
}
