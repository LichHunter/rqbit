use std::collections::HashSet;

use parking_lot::MutexGuard;

use crate::torrent_state::utils::{TimedExistence, timeit};

use super::PeerHandler;

pub(super) const DEFAULT_PEER_REQUEST_WINDOW: usize = 128;

pub(super) struct PeerFlowControl {
    pub(super) i_am_choked: bool,
    pub(super) request_window: usize,
    pub(super) fast: bool,
    pub(super) supports_extended: bool,
    pub(super) supports_dht: bool,
    pub(super) dht_candidate_seen: bool,
    pub(super) allowed_fast: HashSet<u32>,
    pub(super) rejected_pieces: HashSet<u32>,
    pub(super) last_upload_only: Option<bool>,
    /// BEP 52: the connection is a v2 one, so the peer understands hash messages. See
    /// [`crate::peer_connection::PeerConnectionHandler::on_protocol_negotiated`].
    pub(super) protocol_v2: bool,
    /// How the connection is protected. See
    /// [`crate::peer_connection::PeerConnectionHandler::on_encryption_negotiated`].
    pub(super) encryption: crate::PeerEncryption,
}

impl Default for PeerFlowControl {
    fn default() -> Self {
        Self {
            i_am_choked: true,
            request_window: DEFAULT_PEER_REQUEST_WINDOW,
            fast: false,
            supports_extended: false,
            supports_dht: false,
            dht_candidate_seen: false,
            allowed_fast: Default::default(),
            rejected_pieces: Default::default(),
            last_upload_only: None,
            protocol_v2: false,
            encryption: crate::PeerEncryption::None,
        }
    }
}

impl PeerFlowControl {
    pub(super) fn negotiate_dht(&mut self, enabled: bool) {
        self.supports_dht = enabled;
    }

    pub(super) fn admit_dht_candidate(&mut self, port: u16) -> bool {
        let allowed = port != 0 && self.supports_dht && !self.dht_candidate_seen;
        self.dht_candidate_seen |= allowed;
        return allowed;
    }
}

impl PeerHandler {
    pub(super) fn lock_flow_control(
        &self,
        reason: &'static str,
    ) -> TimedExistence<MutexGuard<'_, PeerFlowControl>> {
        TimedExistence::new(timeit(reason, || self.flow_control.lock()), reason)
    }
}

#[cfg(test)]
mod dht_negotiation_tests {
    use super::*;

    #[test]
    fn port_requires_confirmed_connection_negotiation() {
        for enabled in [false, true] {
            let mut flow = PeerFlowControl::default();
            flow.negotiate_dht(enabled);
            assert_eq!(flow.admit_dht_candidate(6882), enabled);
        }
    }

    #[test]
    fn unconfirmed_port_does_not_consume_candidate_before_negotiation() {
        let mut flow = PeerFlowControl::default();
        assert!(!flow.admit_dht_candidate(6882));
        flow.negotiate_dht(false);
        assert!(!flow.admit_dht_candidate(6882));
        assert!(!flow.dht_candidate_seen);
        flow.negotiate_dht(true);
        assert!(flow.admit_dht_candidate(6882));
    }

    #[test]
    fn zero_port_does_not_consume_the_single_valid_candidate() {
        let mut flow = PeerFlowControl::default();
        flow.negotiate_dht(true);
        assert!(!flow.admit_dht_candidate(0));
        assert!(!flow.dht_candidate_seen);
        assert!(flow.admit_dht_candidate(6882));
        assert!(!flow.admit_dht_candidate(6883));
    }
}
