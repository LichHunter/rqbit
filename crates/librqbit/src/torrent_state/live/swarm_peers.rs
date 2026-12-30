//! BEP 52: which id to dial a peer of a hybrid torrent with.
//!
//! A hybrid has two swarms, one per protocol id (the v1 hash and the truncated v2 hash). A peer
//! that only the v2 swarm knows may not speak v1, so it is dialled with the truncated v2 hash.
//! Any other peer is dialled with the v1 hash and the v2 bit, which offers an upgrade; that
//! includes a peer the v1 swarm knows, whatever else knows it.

#![allow(clippy::needless_return)]

use std::{collections::HashSet, net::SocketAddr};

use parking_lot::Mutex;

#[derive(Default)]
pub(super) struct V2SwarmPeers {
    peers: Mutex<HashSet<SocketAddr>>,
}

impl V2SwarmPeers {
    /// A peer was found in the v2 swarm. If it is not known yet, `known` is false and it will
    /// be dialled with the v2 hash, unless the v1 swarm finds it before that. A peer that is
    /// known already was queued, or dialled, some way and stays so.
    pub(super) fn found_in_v2_swarm(&self, addr: SocketAddr, known: impl FnOnce() -> bool) {
        let mut peers = self.peers.lock();
        if !known() {
            peers.insert(addr);
        }
    }

    /// A peer was found in the v1 swarm (or anywhere else): it is dialled with the v1 hash.
    pub(super) fn found_in_v1_swarm(&self, addr: SocketAddr) {
        self.peers.lock().remove(&addr);
    }

    /// Whether the peer is to be dialled with the truncated v2 hash.
    pub(super) fn dial_v2(&self, addr: &SocketAddr) -> bool {
        return self.peers.lock().contains(addr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        return ([127, 0, 0, 1], port).into();
    }

    #[test]
    fn peer_only_the_v2_swarm_knows_is_dialled_with_the_v2_hash() {
        let peers = V2SwarmPeers::default();
        peers.found_in_v2_swarm(addr(1), || false);
        assert!(peers.dial_v2(&addr(1)));
        assert!(!peers.dial_v2(&addr(2)));
    }

    #[test]
    fn peer_both_swarms_know_is_dialled_with_v1_whichever_comes_first() {
        let peers = V2SwarmPeers::default();
        // The v2 swarm first, the v1 swarm before the dial.
        peers.found_in_v2_swarm(addr(1), || false);
        peers.found_in_v1_swarm(addr(1));
        assert!(!peers.dial_v2(&addr(1)));
        // The v1 swarm first: the peer is known when the v2 swarm finds it.
        peers.found_in_v1_swarm(addr(2));
        peers.found_in_v2_swarm(addr(2), || true);
        assert!(!peers.dial_v2(&addr(2)));
    }

    #[test]
    fn peer_known_some_other_way_is_not_moved_to_the_v2_hash() {
        let peers = V2SwarmPeers::default();
        // Learned from PEX, say: the v2 swarm announcing it does not change how it is dialled.
        peers.found_in_v2_swarm(addr(3), || true);
        assert!(!peers.dial_v2(&addr(3)));
    }
}
