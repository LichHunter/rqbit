//! Two connections to the same remote peer.
//!
//! Peers are keyed by socket address. Two sessions that dial each other therefore keep two
//! connections: ours to its listen address, and its to our listen address, which we see under
//! the remote's ephemeral source port. Only the remote's peer ID links them. As in libtorrent,
//! and as BEP 55's simultaneous open already does, the connection opened by the peer with the
//! greater peer ID survives, so both ends agree on which one to drop.
//!
//! Connections in the same direction are left alone: those are a remote reconnecting, and the
//! older one may well be dead.
//!
//! The peer ID is not authenticated, so it only links connections that come from the same host.
//! Without that, a stranger that claims the ID of a peer we are connected to could take its
//! connection away, and the peer would not be dialled again.

use std::net::SocketAddr;

use librqbit_core::hash_id::Id20;
use tracing::debug;

use super::{TorrentStateLive, peer::PeerState};
use crate::peer_connection::WriterRequest;

/// Whether two connections come from the same host. An IPv4 peer may show up as an
/// IPv4-mapped IPv6 address on a dual-stack socket, so the addresses are compared canonically.
fn same_host(a: SocketAddr, b: SocketAddr) -> bool {
    return a.ip().to_canonical() == b.ip().to_canonical();
}

/// Whether, of two connections between us and `remote`, the one `remote` opened survives.
/// `None` for equal IDs (a connection to ourselves), where nothing can be decided.
fn remote_initiated_survives(ours: Id20, remote: Id20) -> Option<bool> {
    return (ours != remote).then(|| remote > ours);
}

impl TorrentStateLive {
    /// A connection to the peer `remote_id` finished its handshake. Returns whether it should
    /// be kept.
    ///
    /// When we already have a live connection to the same peer ID in the opposite direction,
    /// the one opened by the greater peer ID survives. If that is this one, the other is
    /// disconnected here; if not, the caller drops this one. The other end applies the same
    /// rule to the same pair, so a race between the two handshakes still ends with one.
    pub(super) fn resolve_duplicate_connection(
        &self,
        addr: SocketAddr,
        incoming: bool,
        remote_id: Id20,
    ) -> bool {
        let Some(remote_survives) = remote_initiated_survives(self.shared.peer_id, remote_id)
        else {
            return true;
        };
        let rivals: Vec<_> = self
            .peers
            .states
            .iter()
            .filter_map(|entry| {
                let peer = entry.value();
                if peer.addr == addr
                    || !same_host(peer.addr, addr)
                    || peer.retiring_connection.is_some()
                {
                    return None;
                }
                return match peer.get_state() {
                    PeerState::Live(live)
                        if live.remote_peer_id == remote_id && live.incoming != incoming =>
                    {
                        Some((peer.addr, live.tx.clone()))
                    }
                    _ => None,
                };
            })
            .collect();
        if rivals.is_empty() {
            return true;
        }
        if incoming != remote_survives {
            debug!(?addr, ?remote_id, "duplicate connection: dropping this one");
            return false;
        }
        for (rival, tx) in rivals {
            debug!(
                ?addr,
                ?rival,
                ?remote_id,
                "duplicate connection: dropping the other"
            );
            let _ = tx.send(WriterRequest::Disconnect(Ok(())));
        }
        return true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_connection_opened_by_the_greater_peer_id_survives() {
        let low = Id20::new([1; 20]);
        let high = Id20::new([2; 20]);
        // We are the lower id: the remote's connection to us survives.
        assert_eq!(remote_initiated_survives(low, high), Some(true));
        // We are the greater id: our connection to the remote survives.
        assert_eq!(remote_initiated_survives(high, low), Some(false));
    }

    #[test]
    fn both_ends_pick_the_same_connection() {
        let (a, b) = (Id20::new([3; 20]), Id20::new([9; 20]));
        // `a` opened connection 1 to `b`; `b` opened connection 2 to `a`. Seen from `a`,
        // connection 2 is the remote-initiated one; seen from `b`, connection 1 is.
        let a_keeps_remote_initiated = remote_initiated_survives(a, b).unwrap();
        let b_keeps_remote_initiated = remote_initiated_survives(b, a).unwrap();
        // Exactly one of the two connections is kept by both ends.
        assert_ne!(a_keeps_remote_initiated, b_keeps_remote_initiated);
    }

    #[test]
    fn connections_from_one_host_are_linked_whatever_the_port() {
        let listen: SocketAddr = "192.0.2.7:6881".parse().unwrap();
        let ephemeral: SocketAddr = "192.0.2.7:50123".parse().unwrap();
        assert!(same_host(listen, ephemeral));
    }

    #[test]
    fn connections_from_different_hosts_are_not_linked() {
        let a: SocketAddr = "192.0.2.7:6881".parse().unwrap();
        let b: SocketAddr = "192.0.2.8:6881".parse().unwrap();
        assert!(!same_host(a, b));
        let c: SocketAddr = "[2001:db8::7]:6881".parse().unwrap();
        assert!(!same_host(a, c));
    }

    #[test]
    fn an_ipv4_peer_is_one_host_whether_or_not_it_is_mapped() {
        let plain: SocketAddr = "192.0.2.7:6881".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:192.0.2.7]:50123".parse().unwrap();
        assert!(same_host(plain, mapped));
    }

    #[test]
    fn equal_ids_are_not_resolved() {
        let id = Id20::new([5; 20]);
        assert_eq!(remote_initiated_survives(id, id), None);
    }

    #[test]
    fn ids_compare_byte_by_byte() {
        let mut lower = [7; 20];
        let mut higher = [7; 20];
        lower[19] = 1;
        higher[19] = 2;
        assert_eq!(
            remote_initiated_survives(Id20::new(lower), Id20::new(higher)),
            Some(true)
        );
    }
}
