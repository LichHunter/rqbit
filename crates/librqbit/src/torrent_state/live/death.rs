use std::{net::SocketAddr, sync::atomic::Ordering, time::Duration};

use tracing::{debug, debug_span, trace, warn};

use crate::{Error, torrent_state::utils::TimedExistence};

use super::{
    PeerHandler,
    peer::{LivePeerState, Peer, PeerState, PeerTx},
    peers::PeerStates,
};

fn complete_peer_retirement(
    peer: &mut Peer,
    counters: &PeerStates,
    connection: &PeerTx,
    private: bool,
    authorized: bool,
) -> Option<bool> {
    if !peer
        .retiring_connection
        .as_ref()
        .is_some_and(|sender| sender.same_channel(connection))
    {
        return None;
    }
    peer.retiring_connection = None;
    let requeue = private && authorized && peer.outgoing_address == Some(peer.addr);
    peer.set_state(
        if requeue {
            PeerState::Queued
        } else {
            PeerState::NotNeeded
        },
        counters,
    );
    return Some(requeue);
}

impl PeerHandler {
    pub(super) fn on_peer_died(self, error: Option<crate::Error>) -> crate::Result<()> {
        let state = self.state.clone();
        let result = self.on_peer_died_inner(error);
        // The dead peer's slot (if any) is free now: hand it to a waiting peer.
        state.choker_fill();
        return result;
    }

    fn on_peer_died_inner(self, error: Option<crate::Error>) -> crate::Result<()> {
        if self.owns_connection() {
            self.advertise_superseed_after_disconnect();
        }
        let peers = &self.state.peers;
        let handle = self.addr;
        let mut pe = match peers.states.get_mut(&handle) {
            Some(peer) => TimedExistence::new(peer, "on_peer_died"),
            None => {
                warn!(
                    id = self.state.shared.id,
                    info_hash = ?self.state.shared.info_hash,
                    addr=?handle,
                    "bug: peer not found in table. Forgetting it forever"
                );
                return Ok(());
            }
        };
        let private = self.state.metadata.private;
        let authorized = private && self.state.private_peer_allowed(handle);
        if let Some(requeue) =
            complete_peer_retirement(pe.value_mut(), peers, &self.tx, private, authorized)
        {
            drop(pe);
            if requeue {
                self.state.queue_outgoing_peer(handle);
            }
            return Ok(());
        }
        if !self.is_current_connection(pe.value()) {
            return Ok(());
        }
        let prev = pe.value_mut().take_state(peers);

        match prev {
            PeerState::Connecting(_) => {}
            PeerState::Live(live) => self.release_dead_live_peer(live)?,
            PeerState::NotNeeded => {
                // Restore it as std::mem::take() replaced it above.
                pe.value_mut().set_state(PeerState::NotNeeded, peers);
                return Ok(());
            }
            s @ PeerState::Queued | s @ PeerState::Dead => {
                warn!(
                    id = self.state.shared.id,
                    info_hash = ?self.state.shared.info_hash,
                    addr = ?handle,
                    "bug: peer was in a wrong state {s:?}, ignoring it forever"
                );
                // Prevent deadlocks.
                drop(pe);
                self.state.peers.drop_peer(handle);
                return Ok(());
            }
        };

        let Some(_error) = error else {
            trace!("peer died without errors, not re-queueing");
            pe.value_mut().set_state(PeerState::NotNeeded, peers);
            return Ok(());
        };

        self.counters.errors.fetch_add(1, Ordering::Relaxed);

        if self.state.is_finished_and_no_active_streams() {
            debug!("torrent finished, not re-queueing");
            pe.value_mut().set_state(PeerState::NotNeeded, peers);
            return Ok(());
        }

        pe.value_mut().set_state(PeerState::Dead, peers);

        if self.incoming {
            // do not retry incoming peers
            debug!(
                peer = handle.to_string(),
                "incoming peer died, not re-queueing"
            );
            return Ok(());
        }

        let backoff = pe.value_mut().stats.backoff.next();

        // Prevent deadlocks.
        drop(pe);

        self.requeue_after_backoff(backoff);
        Ok(())
    }

    fn owns_connection(&self) -> bool {
        self.state
            .peers
            .with_peer(self.addr, |peer| {
                return match peer.get_state() {
                    PeerState::Live(live) => live.tx.same_channel(&self.tx),
                    PeerState::Connecting(sender) => sender.same_channel(&self.tx),
                    PeerState::NotNeeded => peer
                        .retiring_connection
                        .as_ref()
                        .is_some_and(|sender| sender.same_channel(&self.tx)),
                    _ => false,
                };
            })
            .unwrap_or(false)
    }

    fn is_current_connection(&self, peer: &Peer) -> bool {
        match peer.get_state() {
            PeerState::Live(live) => live.tx.same_channel(&self.tx),
            PeerState::Connecting(sender) => sender.same_channel(&self.tx),
            PeerState::NotNeeded => true,
            _ => false,
        }
    }

    fn advertise_superseed_after_disconnect(&self) {
        let advertisements = self
            .state
            .superseed
            .lock()
            .as_mut()
            .map(|state| {
                state.peer_disconnected_filtered(self.addr, |address, piece| {
                    return self.state.superseed_peer_has_piece(address, piece);
                })
            })
            .unwrap_or_default();
        self.state.send_superseed_advertisements(advertisements);
    }

    fn release_dead_live_peer(&self, live: LivePeerState) -> crate::Result<()> {
        // What it was asked for in hash requests is free for others.
        self.state.layer_fetch.lock().release_peer(self.addr);
        self.state.layer_notify.notify_waiters();
        let mut g = self.state.lock_write("mark_chunk_requests_canceled");

        // Release all pieces owned by this peer (fixes the bug where pieces
        // could be in both queue_pieces AND inflight_pieces after peer death)
        let released = g.get_pieces_mut()?.release_pieces_owned_by(self.addr);
        if released > 0 {
            trace!(
                "peer dead, released {} in-flight pieces back to queue",
                released
            );
        }

        // Also handle any active chunk-level inflight requests.
        let mut had_inflight = false;
        for req in live.inflight_requests() {
            had_inflight = true;
            trace!(
                "peer dead, marking chunk request cancelled, index={}, chunk={}",
                req.piece_index.get(),
                req.chunk_index
            );
        }

        if released > 0 || had_inflight {
            self.state.new_pieces_notify.notify_waiters();
        }
        Ok(())
    }

    fn requeue_after_backoff(self, backoff: Option<Duration>) {
        let handle = self.addr;
        let Some(dur) = backoff else {
            debug!("dropping peer, backoff exhausted");
            self.state.peers.drop_peer(handle);
            return;
        };
        if cfg!(feature = "_disable_reconnect_test") {
            return;
        }
        self.state.clone().spawn(
            debug_span!(
                parent: self.state.shared.span.clone(),
                "wait_for_peer",
                peer = ?handle,
                duration = format!("{dur:?}")
            ),
            format!("[{}][addr={}]wait_for_peer", self.state.shared.id, handle),
            self.requeue_dead_peer(handle, dur),
        );
    }

    async fn requeue_dead_peer(self, handle: SocketAddr, dur: Duration) -> Result<(), Error> {
        trace!("waiting to reconnect again");
        tokio::time::sleep(dur).await;
        if !self.state.private_peer_allowed(handle) {
            return Ok(());
        }
        trace!("finished waiting");
        let should_requeue = self
            .state
            .peers
            .with_peer_mut(handle, "dead_to_queued", |peer| {
                match peer.get_state() {
                    PeerState::Dead => {
                        peer.set_state(PeerState::Queued, &self.state.peers);
                        true
                    }
                    // Peer reconnected (e.g. via incoming connection) while we were
                    // waiting. No need to queue - it's already connected or queued.
                    PeerState::Live(_) | PeerState::Connecting(_) | PeerState::Queued => {
                        trace!(
                            state = peer.get_state().name(),
                            "peer is no longer dead, skipping requeue"
                        );
                        false
                    }
                    // Don't need this peer anymore.
                    PeerState::NotNeeded => false,
                }
            })
            .unwrap_or(false);
        if should_requeue {
            self.state.queue_outgoing_peer(handle);
        }
        Ok(())
    }
}

#[cfg(test)]
mod private_retirement_tests {
    use super::*;
    use tokio::sync::mpsc::unbounded_channel;

    fn retiring_peer() -> (PeerStates, SocketAddr, PeerTx) {
        let peers = PeerStates {
            session_stats: Default::default(),
            live_outgoing_peers: Default::default(),
            stats: Default::default(),
            states: Default::default(),
        };
        let address = "127.0.0.1:6881".parse().unwrap();
        let (sender, _receiver) = unbounded_channel();
        assert_eq!(peers.add_if_not_seen(address), Some(address));
        peers
            .with_peer_mut(address, "prepare retirement", |peer| {
                peer.set_not_needed(&peers);
                peer.retiring_connection = Some(sender.clone());
            })
            .unwrap();
        return (peers, address, sender);
    }

    #[test]
    fn authorized_readvertisement_requeues_only_after_retiring_connection_exits() {
        let (peers, address, sender) = retiring_peer();
        assert!(peers.add_if_not_seen(address).is_none());
        let requeue = peers
            .with_peer_mut(address, "finish retirement", |peer| {
                return complete_peer_retirement(peer, &peers, &sender, true, true);
            })
            .unwrap();
        assert_eq!(requeue, Some(true));
        peers
            .with_peer(address, |peer| {
                assert!(peer.retiring_connection.is_none());
                assert!(matches!(peer.get_state(), PeerState::Queued));
            })
            .unwrap();
        assert!(peers.add_if_not_seen(address).is_none());
    }

    #[test]
    fn unauthorized_public_and_incoming_retirements_stay_not_needed() {
        for (private, authorized, outgoing) in [
            (true, false, Some("127.0.0.1:6881")),
            (false, true, Some("127.0.0.1:6881")),
            (true, true, None),
            (true, true, Some("127.0.0.1:6882")),
        ] {
            let (peers, address, sender) = retiring_peer();
            let requeue = peers
                .with_peer_mut(address, "finish retirement", |peer| {
                    peer.outgoing_address = outgoing.map(|address| address.parse().unwrap());
                    return complete_peer_retirement(peer, &peers, &sender, private, authorized);
                })
                .unwrap();
            assert_eq!(requeue, Some(false));
            peers
                .with_peer(address, |peer| {
                    assert!(peer.retiring_connection.is_none());
                    assert!(matches!(peer.get_state(), PeerState::NotNeeded));
                })
                .unwrap();
        }
    }

    #[test]
    fn stale_connection_cleanup_cannot_clear_another_retirement() {
        let (peers, address, sender) = retiring_peer();
        let (stale, _receiver) = unbounded_channel();
        let requeue = peers
            .with_peer_mut(address, "stale cleanup", |peer| {
                return complete_peer_retirement(peer, &peers, &stale, true, true);
            })
            .unwrap();
        assert_eq!(requeue, None);
        peers
            .with_peer(address, |peer| {
                assert!(
                    peer.retiring_connection
                        .as_ref()
                        .unwrap()
                        .same_channel(&sender)
                );
                assert!(matches!(peer.get_state(), PeerState::NotNeeded));
            })
            .unwrap();
    }
}
