use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};

#[derive(Default)]
struct PieceState {
    reveals: u64,
    first_reveal_generation: u64,
    owner: Option<SocketAddr>,
    possessed: bool,
    redistributed: bool,
}

struct PeerState {
    advertised: Option<u32>,
    // Every piece that was ever advertised to this connection. A piece stays here
    // after redistribution so a peer that is mid-transfer is not cut off.
    revealed: BTreeSet<u32>,
    connected_generation: u64,
}

pub(super) struct SuperseedState {
    pieces: Vec<PieceState>,
    peers: BTreeMap<SocketAddr, PeerState>,
    connection_generation: u64,
}

impl SuperseedState {
    pub(super) fn new(piece_count: u32) -> Self {
        return Self {
            pieces: (0..piece_count).map(|_| PieceState::default()).collect(),
            peers: BTreeMap::new(),
            connection_generation: 0,
        };
    }

    pub(super) fn peer_connected_filtered(
        &mut self,
        peer: SocketAddr,
        has_piece: impl Fn(SocketAddr, u32) -> bool,
    ) -> Option<u32> {
        if let Some(state) = self.peers.get(&peer) {
            return state.advertised;
        }

        self.connection_generation = self.connection_generation.saturating_add(1);
        self.peers.insert(
            peer,
            PeerState {
                advertised: None,
                revealed: BTreeSet::new(),
                connected_generation: self.connection_generation,
            },
        );
        return self.assign_piece(peer, &has_piece);
    }

    pub(super) fn initial_availability_filtered(
        &mut self,
        peer: SocketAddr,
        has_piece: impl Fn(SocketAddr, u32) -> bool,
    ) -> Option<u32> {
        let peer_state = self.peers.get_mut(&peer)?;
        if let Some(piece) = peer_state.advertised {
            if !has_piece(peer, piece) {
                return None;
            }

            let state = &mut self.pieces[piece as usize];
            state.owner = None;
            state.possessed = false;
            peer_state.advertised = None;
        }

        return self.assign_piece(peer, &has_piece);
    }

    pub(super) fn peer_have_filtered(
        &mut self,
        peer: SocketAddr,
        piece: u32,
        has_piece: impl Fn(SocketAddr, u32) -> bool,
    ) -> Vec<(SocketAddr, u32)> {
        let Some(witness) = self.peers.get(&peer) else {
            return Vec::new();
        };
        let witness_generation = witness.connected_generation;

        let Some(state) = self.pieces.get_mut(piece as usize) else {
            return Vec::new();
        };
        let Some(owner) = state.owner else {
            return Vec::new();
        };

        if owner == peer {
            state.possessed = true;
            return Vec::new();
        }

        return self
            .redistribute(owner, piece, witness_generation, &has_piece)
            .into_iter()
            .collect();
    }

    /// Credits the pieces in the first availability message of `peer` (a bitfield or
    /// HaveAll), exactly as if it had announced each with a Have: a piece it already
    /// had when it connected, while another peer still holds the grant for it, was
    /// redistributed, so that peer moves on to its next piece. Without this the grant
    /// is never cleared, because a peer's initial availability never produces a Have.
    pub(super) fn initial_bitfield_filtered(
        &mut self,
        peer: SocketAddr,
        has_piece: impl Fn(SocketAddr, u32) -> bool,
    ) -> Vec<(SocketAddr, u32)> {
        let Some(witness_generation) = self
            .peers
            .get(&peer)
            .map(|state| state.connected_generation)
        else {
            return Vec::new();
        };

        let mut advertisements = Vec::new();
        for piece in 0..self.pieces.len() {
            let piece = u32::try_from(piece).expect("piece count is bounded by u32");
            let Some(owner) = self.pieces[piece as usize].owner else {
                continue;
            };
            if owner == peer || !has_piece(peer, piece) {
                continue;
            }
            advertisements.extend(self.redistribute(owner, piece, witness_generation, &has_piece));
        }
        // A grant made earlier in this pass can be redistributed later in it (the peer
        // has that piece too). Only announce the grants that are still current.
        advertisements.retain(|(owner, piece)| {
            return self
                .peers
                .get(owner)
                .is_some_and(|state| state.advertised == Some(*piece));
        });
        return advertisements;
    }

    /// Another peer, connected as of `witness_generation`, has `piece`, which `owner`
    /// was granted. That proves the piece was redistributed (so `owner` is given its
    /// next piece) unless the witness could have received it from this seed itself.
    fn redistribute(
        &mut self,
        owner: SocketAddr,
        piece: u32,
        witness_generation: u64,
        has_piece: &impl Fn(SocketAddr, u32) -> bool,
    ) -> Option<(SocketAddr, u32)> {
        let state = &mut self.pieces[piece as usize];
        if state.reveals > 1 && witness_generation >= state.first_reveal_generation {
            return None;
        }

        state.redistributed = true;
        state.owner = None;
        state.possessed = false;
        self.peers
            .get_mut(&owner)
            .expect("assigned owner must be connected")
            .advertised = None;

        return self
            .assign_piece(owner, has_piece)
            .map(|next_piece| (owner, next_piece));
    }

    pub(super) fn peer_disconnected_filtered(
        &mut self,
        peer: SocketAddr,
        has_piece: impl Fn(SocketAddr, u32) -> bool,
    ) -> Vec<(SocketAddr, u32)> {
        let Some(PeerState {
            advertised: Some(piece),
            ..
        }) = self.peers.remove(&peer)
        else {
            return Vec::new();
        };

        let state = &mut self.pieces[piece as usize];
        state.owner = None;
        state.possessed = false;

        let waiting_peers: Vec<_> = self
            .peers
            .iter()
            .filter_map(|(peer, state)| state.advertised.is_none().then_some(*peer))
            .collect();

        for waiting_peer in waiting_peers {
            if let Some(piece) = self.assign_piece(waiting_peer, &has_piece) {
                return vec![(waiting_peer, piece)];
            }
        }

        return Vec::new();
    }

    /// Whether `piece` was revealed (advertised) to the currently connected
    /// `peer`. Superseeding must not serve any other piece to it.
    pub(super) fn revealed_to(&self, peer: SocketAddr, piece: u32) -> bool {
        return self
            .peers
            .get(&peer)
            .is_some_and(|state| state.revealed.contains(&piece));
    }

    #[cfg(test)]
    pub(super) fn peer_connected(&mut self, peer: SocketAddr) -> Option<u32> {
        return self.peer_connected_filtered(peer, |_, _| false);
    }

    #[cfg(test)]
    pub(super) fn peer_have(&mut self, peer: SocketAddr, piece: u32) -> Vec<(SocketAddr, u32)> {
        return self.peer_have_filtered(peer, piece, |_, _| false);
    }

    #[cfg(test)]
    pub(super) fn peer_disconnected(&mut self, peer: SocketAddr) -> Vec<(SocketAddr, u32)> {
        return self.peer_disconnected_filtered(peer, |_, _| false);
    }

    #[cfg(test)]
    pub(super) fn can_upload(&self, peer: SocketAddr, piece: u32) -> bool {
        return self
            .pieces
            .get(piece as usize)
            .is_some_and(|state| state.owner == Some(peer) && !state.possessed);
    }

    #[cfg(test)]
    pub(super) fn advertised_piece(&self, peer: SocketAddr) -> Option<u32> {
        return self.peers.get(&peer).and_then(|state| state.advertised);
    }

    fn assign_piece(
        &mut self,
        peer: SocketAddr,
        has_piece: &impl Fn(SocketAddr, u32) -> bool,
    ) -> Option<u32> {
        let peer_state = self.peers.get_mut(&peer)?;
        let next_piece = self
            .pieces
            .iter()
            .enumerate()
            .filter(|(piece, state)| {
                return state.owner.is_none()
                    && !state.redistributed
                    && !has_piece(
                        peer,
                        u32::try_from(*piece).expect("piece count is bounded by u32"),
                    );
            })
            .min_by_key(|(piece, state)| (state.reveals, *piece))
            .map(|(piece, _)| piece)?;

        let state = &mut self.pieces[next_piece];
        let next_piece = u32::try_from(next_piece).expect("piece count is bounded by u32");
        if state.reveals == 0 {
            state.first_reveal_generation = self.connection_generation;
        }
        state.reveals = state.reveals.saturating_add(1);
        state.owner = Some(peer);
        state.possessed = false;
        peer_state.advertised = Some(next_piece);
        peer_state.revealed.insert(next_piece);

        return Some(next_piece);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeSet,
        net::{Ipv4Addr, SocketAddr},
    };

    use super::SuperseedState;

    fn peer(port: u16) -> SocketAddr {
        return SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    }

    fn assert_invariants(state: &SuperseedState, piece_count: usize, connection_count: usize) {
        assert_eq!(state.pieces.len(), piece_count);
        assert_eq!(state.peers.len(), connection_count);

        let mut assignments = BTreeSet::new();
        for (peer, peer_state) in &state.peers {
            if let Some(piece) = peer_state.advertised {
                assert!(assignments.insert(piece));
                let piece_state = &state.pieces[piece as usize];
                assert_eq!(piece_state.owner, Some(*peer));
                assert!(!piece_state.redistributed);
                assert!(piece_state.reveals > 0);
            }
        }

        for (piece, piece_state) in state.pieces.iter().enumerate() {
            if let Some(owner) = piece_state.owner {
                assert_eq!(
                    state.advertised_piece(owner),
                    Some(u32::try_from(piece).unwrap())
                );
                assert!(!piece_state.redistributed);
            } else {
                assert!(!piece_state.possessed);
            }
        }
    }

    #[test]
    fn initial_availability_repairs_a_known_grant_without_redistribution_credit() {
        let mut state = SuperseedState::new(4);
        let owner = peer(10001);
        let independent = peer(10002);
        let known = BTreeSet::from([(owner, 0), (owner, 2)]);
        let has_piece = |address, piece| known.contains(&(address, piece));

        assert_eq!(state.peer_connected(owner), Some(0));
        assert_eq!(state.peer_connected(independent), Some(1));
        assert!(state.peer_have(owner, 0).is_empty());
        assert!(state.pieces[0].possessed);
        let reveals = state.pieces[0].reveals;
        let first_reveal_generation = state.pieces[0].first_reveal_generation;
        let connection_generation = state.connection_generation;

        assert_eq!(
            state.initial_availability_filtered(owner, has_piece),
            Some(3)
        );
        assert_eq!(state.advertised_piece(owner), Some(3));
        assert_eq!(state.advertised_piece(independent), Some(1));
        assert_eq!(state.pieces[0].owner, None);
        assert!(!state.pieces[0].possessed);
        assert!(!state.pieces[0].redistributed);
        assert_eq!(state.pieces[0].reveals, reveals);
        assert_eq!(
            state.pieces[0].first_reveal_generation,
            first_reveal_generation
        );
        assert_eq!(state.connection_generation, connection_generation);
        assert_eq!(state.pieces[2].reveals, 0);
        assert_invariants(&state, 4, 2);
    }

    #[test]
    fn initial_availability_does_not_repeat_a_missing_grant_or_register_unknown_peers() {
        let mut state = SuperseedState::new(3);
        let owner = peer(10001);
        let unknown = peer(10002);
        let has_piece = |address, piece| address == owner && piece == 1;

        assert_eq!(state.peer_connected(owner), Some(0));
        let connection_generation = state.connection_generation;
        for _ in 0..16 {
            assert_eq!(state.initial_availability_filtered(owner, has_piece), None);
            assert_eq!(state.advertised_piece(owner), Some(0));
        }
        assert_eq!(
            state.initial_availability_filtered(unknown, has_piece),
            None
        );
        assert_eq!(state.pieces[0].reveals, 1);
        assert_eq!(state.pieces[1].reveals, 0);
        assert_eq!(state.pieces[2].reveals, 0);
        assert_eq!(state.connection_generation, connection_generation);
        assert_invariants(&state, 3, 1);
    }

    #[test]
    fn initial_availability_holds_full_peers_and_assigns_missing_pieces_to_waiters() {
        let mut state = SuperseedState::new(2);
        let owner = peer(10001);
        let waiting = peer(10002);

        assert_eq!(state.peer_connected(owner), Some(0));
        assert_eq!(state.peer_connected_filtered(waiting, |_, _| true), None);
        let waiting_generation = state.peers[&waiting].connected_generation;
        assert_eq!(
            state.initial_availability_filtered(owner, |_, _| true),
            None
        );
        assert_eq!(state.advertised_piece(owner), None);
        assert_eq!(state.pieces[0].owner, None);
        assert_eq!(state.pieces[0].reveals, 1);
        assert!(!state.pieces[0].redistributed);

        assert_eq!(
            state.initial_availability_filtered(waiting, |address, piece| {
                return address == waiting && piece == 0;
            }),
            Some(1)
        );
        assert_eq!(state.advertised_piece(waiting), Some(1));
        assert_eq!(
            state.peers[&waiting].connected_generation,
            waiting_generation
        );
        assert_eq!(state.pieces[0].reveals, 1);
        assert_invariants(&state, 2, 2);
    }

    #[test]
    fn initial_assignment_excludes_each_peers_known_pieces() {
        let mut state = SuperseedState::new(4);
        let first = peer(10001);
        let second = peer(10002);
        let known = BTreeSet::from([(first, 0), (first, 2), (second, 0), (second, 1)]);
        let has_piece = |address, piece| known.contains(&(address, piece));

        assert_eq!(state.peer_connected_filtered(first, has_piece), Some(1));
        assert_eq!(state.peer_connected_filtered(second, has_piece), Some(2));
        assert_eq!(state.pieces[0].reveals, 0);
        assert_eq!(state.pieces[3].reveals, 0);
        assert!(!state.pieces[0].redistributed);
        assert_invariants(&state, 4, 2);
    }

    #[test]
    fn a_full_peer_receives_no_assignment() {
        let mut state = SuperseedState::new(3);
        let complete = peer(10001);
        let fresh = peer(10002);
        let has_piece = |address, _| address == complete;

        assert_eq!(state.peer_connected_filtered(complete, has_piece), None);
        assert_eq!(state.peer_connected_filtered(complete, has_piece), None);
        assert!(state.pieces.iter().all(|piece| piece.reveals == 0));
        assert!(state.pieces.iter().all(|piece| piece.owner.is_none()));
        assert_eq!(state.peer_connected_filtered(fresh, has_piece), Some(0));
        assert_eq!(state.advertised_piece(complete), None);
        assert_invariants(&state, 3, 2);
    }

    #[test]
    fn redistribution_advance_excludes_the_owners_known_pieces_not_the_witnesses() {
        let mut state = SuperseedState::new(5);
        let owner = peer(10001);
        let witness = peer(10002);
        let known = BTreeSet::from([
            (owner, 0),
            (owner, 2),
            (owner, 3),
            (witness, 0),
            (witness, 1),
            (witness, 4),
        ]);
        let has_piece = |address, piece| known.contains(&(address, piece));

        assert_eq!(state.peer_connected(owner), Some(0));
        assert_eq!(state.peer_connected(witness), Some(1));
        assert!(state.peer_have_filtered(owner, 0, has_piece).is_empty());
        assert_eq!(
            state.peer_have_filtered(witness, 0, has_piece),
            vec![(owner, 4)]
        );
        assert_eq!(state.advertised_piece(witness), Some(1));
        assert_eq!(state.pieces[2].reveals, 0);
        assert_eq!(state.pieces[3].reveals, 0);
        assert_invariants(&state, 5, 2);
    }

    #[test]
    fn an_owner_without_a_missing_candidate_waits_until_disconnect_releases_one() {
        let mut state = SuperseedState::new(3);
        let owner = peer(10001);
        let witness = peer(10002);
        let known = BTreeSet::from([(owner, 0), (owner, 2), (witness, 0), (witness, 1)]);
        let has_piece = |address, piece| known.contains(&(address, piece));

        assert_eq!(state.peer_connected(owner), Some(0));
        assert_eq!(state.peer_connected(witness), Some(1));
        assert!(state.peer_have_filtered(witness, 0, has_piece).is_empty());
        assert!(state.pieces[0].redistributed);
        assert_eq!(state.advertised_piece(owner), None);
        assert_eq!(state.pieces[2].reveals, 0);
        assert_eq!(
            state.peer_disconnected_filtered(witness, has_piece),
            vec![(owner, 1)]
        );
        assert_eq!(state.advertised_piece(owner), Some(1));
        assert_invariants(&state, 3, 1);
    }

    #[test]
    fn disconnect_searches_past_all_ineligible_waiters_in_address_order() {
        let mut state = SuperseedState::new(2);
        let owner = peer(10001);
        let independent = peer(10002);
        let complete = peer(10003);
        let already_has_abandoned = peer(10004);
        let eligible = peer(10005);
        let has_piece = |address, piece| {
            return address == complete || (address == already_has_abandoned && piece == 0);
        };

        assert_eq!(state.peer_connected(owner), Some(0));
        assert_eq!(state.peer_connected(independent), Some(1));
        assert_eq!(state.peer_connected_filtered(complete, has_piece), None);
        assert_eq!(
            state.peer_connected_filtered(already_has_abandoned, has_piece),
            None
        );
        assert_eq!(state.peer_connected_filtered(eligible, has_piece), None);
        assert_eq!(
            state.peer_disconnected_filtered(owner, has_piece),
            vec![(eligible, 0)]
        );
        assert_eq!(state.advertised_piece(complete), None);
        assert_eq!(state.advertised_piece(already_has_abandoned), None);
        assert_eq!(state.advertised_piece(independent), Some(1));
        assert_eq!(state.advertised_piece(eligible), Some(0));
        assert_invariants(&state, 2, 4);
    }

    #[test]
    fn disconnect_leaves_a_piece_available_when_every_waiter_already_has_it() {
        let mut state = SuperseedState::new(1);
        let owner = peer(10001);
        let complete = peer(10002);
        let fresh = peer(10003);
        let has_piece = |address, _| address == complete;

        assert_eq!(state.peer_connected_filtered(owner, has_piece), Some(0));
        assert_eq!(state.peer_connected_filtered(complete, has_piece), None);
        assert!(
            state
                .peer_disconnected_filtered(owner, has_piece)
                .is_empty()
        );
        assert_eq!(state.pieces[0].owner, None);
        assert!(!state.pieces[0].redistributed);
        assert_eq!(state.pieces[0].reveals, 1);
        assert_eq!(state.peer_connected_filtered(fresh, has_piece), Some(0));
        assert_eq!(state.pieces[0].reveals, 2);
        assert_invariants(&state, 1, 2);
    }

    #[test]
    fn already_known_retry_is_not_reassigned_or_credited_as_redistribution() {
        let mut state = SuperseedState::new(2);
        let original = peer(10001);
        let independent = peer(10002);
        let replacement = peer(10003);
        let known = BTreeSet::from([(original, 0), (independent, 1)]);
        let has_piece = |address, piece| known.contains(&(address, piece));

        assert_eq!(state.peer_connected(original), Some(0));
        assert_eq!(state.peer_connected(independent), Some(1));
        assert!(state.peer_have(original, 0).is_empty());
        assert!(
            state
                .peer_disconnected_filtered(original, has_piece)
                .is_empty()
        );
        assert_eq!(state.peer_connected_filtered(original, has_piece), None);
        assert_eq!(state.pieces[0].reveals, 1);
        assert!(!state.pieces[0].redistributed);

        assert_eq!(
            state.peer_connected_filtered(replacement, has_piece),
            Some(0)
        );
        assert!(state.peer_have_filtered(original, 0, has_piece).is_empty());
        assert!(!state.pieces[0].redistributed);
        assert_eq!(state.advertised_piece(replacement), Some(0));
        assert_eq!(state.advertised_piece(original), None);
        assert_invariants(&state, 2, 3);
    }

    #[test]
    fn controls_advertisements_and_uploads() {
        let mut state = SuperseedState::new(4);
        let first = peer(10001);
        let second = peer(10002);
        let unknown = peer(10003);

        assert_eq!(state.advertised_piece(first), None);
        assert!(!state.can_upload(first, 0));
        assert_eq!(state.peer_connected(first), Some(0));
        assert_eq!(state.peer_connected(second), Some(1));
        assert_eq!(state.advertised_piece(first), Some(0));
        assert_eq!(state.advertised_piece(second), Some(1));

        for piece in 0..4 {
            assert_eq!(state.can_upload(first, piece), piece == 0);
            assert_eq!(state.can_upload(second, piece), piece == 1);
            assert!(!state.can_upload(unknown, piece));
        }

        assert!(!state.can_upload(first, 4));
        assert!(!state.can_upload(first, u32::MAX));
        assert_invariants(&state, 4, 2);
    }

    #[test]
    fn revealed_to_tracks_only_pieces_advertised_to_that_connection() {
        let mut state = SuperseedState::new(4);
        let first = peer(10001);
        let second = peer(10002);
        let unknown = peer(10003);

        assert!(!state.revealed_to(first, 0));
        assert_eq!(state.peer_connected(first), Some(0));
        assert_eq!(state.peer_connected(second), Some(1));
        for piece in 0..4 {
            assert_eq!(state.revealed_to(first, piece), piece == 0);
            assert_eq!(state.revealed_to(second, piece), piece == 1);
            assert!(!state.revealed_to(unknown, piece));
        }
        assert!(!state.revealed_to(first, 4));
        assert!(!state.revealed_to(first, u32::MAX));

        // Possession does not un-reveal the piece.
        assert!(state.peer_have(first, 0).is_empty());
        assert!(state.revealed_to(first, 0));

        // A duplicate connect does not reveal anything new.
        assert_eq!(state.peer_connected(first), Some(0));
        assert!(!state.revealed_to(first, 2));
        assert_invariants(&state, 4, 2);
    }

    #[test]
    fn revealed_to_survives_redistribution_but_not_disconnect() {
        let mut state = SuperseedState::new(3);
        let owner = peer(10001);
        let witness = peer(10002);

        assert_eq!(state.peer_connected(owner), Some(0));
        assert_eq!(state.peer_connected(witness), Some(1));
        // Another peer proves piece 0 is spread, so the owner advances to piece 2.
        assert_eq!(state.peer_have(witness, 0), vec![(owner, 2)]);
        assert_eq!(state.advertised_piece(owner), Some(2));
        assert!(state.revealed_to(owner, 0));
        assert!(state.revealed_to(owner, 2));
        assert!(!state.revealed_to(owner, 1));
        assert!(!state.revealed_to(witness, 0));

        state.peer_disconnected(owner);
        assert!(!state.revealed_to(owner, 0));
        assert!(!state.revealed_to(owner, 2));
    }

    #[test]
    fn duplicate_connection_does_not_reveal_another_piece() {
        let mut state = SuperseedState::new(3);
        let owner = peer(10001);

        assert_eq!(state.peer_connected(owner), Some(0));
        for _ in 0..32 {
            assert_eq!(state.peer_connected(owner), Some(0));
        }

        assert_eq!(state.pieces[0].reveals, 1);
        assert_eq!(state.pieces[1].reveals, 0);
        assert_eq!(state.pieces[2].reveals, 0);
        assert_invariants(&state, 3, 1);
    }

    #[test]
    fn own_have_records_possession_without_advancing() {
        let mut state = SuperseedState::new(3);
        let owner = peer(10001);

        assert_eq!(state.peer_connected(owner), Some(0));
        for _ in 0..32 {
            assert!(state.peer_have(owner, 0).is_empty());
            assert_eq!(state.advertised_piece(owner), Some(0));
        }

        assert!(state.pieces[0].possessed);
        assert!(!state.pieces[0].redistributed);
        assert!(!state.can_upload(owner, 0));
        assert!(!state.can_upload(owner, 1));
        assert_invariants(&state, 3, 1);
    }

    #[test]
    fn another_peers_have_advances_only_the_assigned_owner() {
        let mut state = SuperseedState::new(4);
        let owner = peer(10001);
        let witness = peer(10002);

        assert_eq!(state.peer_connected(owner), Some(0));
        assert_eq!(state.peer_connected(witness), Some(1));
        assert!(state.peer_have(owner, 0).is_empty());
        assert_eq!(state.peer_have(witness, 0), vec![(owner, 2)]);

        assert_eq!(state.advertised_piece(owner), Some(2));
        assert_eq!(state.advertised_piece(witness), Some(1));
        assert!(state.pieces[0].redistributed);
        assert!(state.can_upload(owner, 2));
        assert!(!state.can_upload(owner, 0));
        assert!(state.peer_have(witness, 0).is_empty());
        assert!(state.peer_have(owner, 0).is_empty());
        assert_eq!(state.advertised_piece(owner), Some(2));
        assert_invariants(&state, 4, 2);
    }

    #[test]
    fn redistribution_does_not_require_a_redundant_owner_have() {
        let mut state = SuperseedState::new(3);
        let owner = peer(10001);
        let witness = peer(10002);

        assert_eq!(state.peer_connected(owner), Some(0));
        assert_eq!(state.peer_connected(witness), Some(1));
        assert!(!state.pieces[0].possessed);
        assert_eq!(state.peer_have(witness, 0), vec![(owner, 2)]);
        assert_invariants(&state, 3, 2);
    }

    #[test]
    fn disconnection_reassigns_a_possessed_but_unproven_piece() {
        let mut state = SuperseedState::new(2);
        let owner = peer(10001);
        let independent = peer(10002);
        let waiting = peer(10003);

        assert_eq!(state.peer_connected(owner), Some(0));
        assert_eq!(state.peer_connected(independent), Some(1));
        assert_eq!(state.peer_connected(waiting), None);
        assert!(state.peer_have(owner, 0).is_empty());

        assert_eq!(state.peer_disconnected(owner), vec![(waiting, 0)]);
        assert_eq!(state.advertised_piece(owner), None);
        assert_eq!(state.advertised_piece(waiting), Some(0));
        assert_eq!(state.advertised_piece(independent), Some(1));
        assert!(!state.can_upload(owner, 0));
        assert!(state.can_upload(waiting, 0));
        assert!(state.peer_disconnected(owner).is_empty());
        assert!(state.peer_have(owner, 0).is_empty());
        assert_eq!(state.pieces[0].reveals, 2);
        assert_invariants(&state, 2, 2);
    }

    #[test]
    fn disconnection_chooses_the_lowest_address_waiter() {
        let mut state = SuperseedState::new(1);
        let owner = peer(10001);
        let lowest_waiter = peer(10002);
        let highest_waiter = peer(10003);

        assert_eq!(state.peer_connected(owner), Some(0));
        assert_eq!(state.peer_connected(highest_waiter), None);
        assert_eq!(state.peer_connected(lowest_waiter), None);
        assert_eq!(state.peer_connected(highest_waiter), None);

        assert_eq!(state.peer_disconnected(owner), vec![(lowest_waiter, 0)]);
        assert_eq!(state.advertised_piece(highest_waiter), None);
        assert_eq!(
            state.peer_disconnected(lowest_waiter),
            vec![(highest_waiter, 0)]
        );
        assert!(state.peer_disconnected(highest_waiter).is_empty());
        assert_invariants(&state, 1, 0);
    }

    #[test]
    fn unsent_pieces_precede_retries_with_index_as_tie_breaker() {
        let mut state = SuperseedState::new(4);
        let first = peer(10001);
        let second = peer(10002);
        let third = peer(10003);
        let fourth = peer(10004);

        assert_eq!(state.peer_connected(first), Some(0));
        assert!(state.peer_disconnected(first).is_empty());
        assert_eq!(state.peer_connected(second), Some(1));
        assert!(state.peer_disconnected(second).is_empty());
        assert_eq!(state.peer_connected(third), Some(2));
        assert!(state.peer_disconnected(third).is_empty());
        assert_eq!(state.peer_connected(fourth), Some(3));
        assert!(state.peer_disconnected(fourth).is_empty());

        assert_eq!(state.peer_connected(first), Some(0));
        assert!(state.peer_disconnected(first).is_empty());
        assert_eq!(state.peer_connected(second), Some(1));
        assert_invariants(&state, 4, 1);
    }

    #[test]
    fn independently_assigned_peers_do_not_prove_each_others_own_pieces() {
        let mut state = SuperseedState::new(4);
        let first = peer(10001);
        let second = peer(10002);
        let third = peer(10003);

        assert_eq!(state.peer_connected(first), Some(0));
        assert_eq!(state.peer_connected(second), Some(1));
        assert_eq!(state.peer_connected(third), Some(2));
        assert!(state.peer_have(first, 0).is_empty());
        assert!(state.peer_have(second, 1).is_empty());
        assert!(state.peer_have(third, 2).is_empty());

        assert_eq!(state.advertised_piece(first), Some(0));
        assert_eq!(state.advertised_piece(second), Some(1));
        assert_eq!(state.advertised_piece(third), Some(2));
        assert_eq!(state.peer_have(second, 0), vec![(first, 3)]);
        assert_eq!(state.advertised_piece(second), Some(1));
        assert_eq!(state.advertised_piece(third), Some(2));
        assert_invariants(&state, 4, 3);
    }

    #[test]
    fn a_reconnecting_direct_recipient_cannot_prove_a_retry() {
        let mut state = SuperseedState::new(1);
        let original = peer(10001);
        let replacement = peer(10002);

        assert_eq!(state.peer_connected(original), Some(0));
        assert_eq!(state.peer_connected(replacement), None);
        assert!(state.peer_have(original, 0).is_empty());
        assert_eq!(state.peer_disconnected(original), vec![(replacement, 0)]);
        assert_eq!(state.peer_connected(original), None);
        assert!(state.peer_have(replacement, 0).is_empty());
        assert!(state.peer_have(original, 0).is_empty());

        assert!(!state.pieces[0].redistributed);
        assert_eq!(state.advertised_piece(replacement), Some(0));
        assert_eq!(state.advertised_piece(original), None);
        assert_invariants(&state, 1, 2);
    }

    #[test]
    fn a_continuously_connected_earlier_witness_can_prove_a_retry() {
        let mut state = SuperseedState::new(2);
        let witness = peer(10001);
        let original = peer(10002);
        let replacement = peer(10003);

        assert_eq!(state.peer_connected(witness), Some(0));
        assert_eq!(state.peer_connected(original), Some(1));
        assert_eq!(state.peer_connected(replacement), None);
        assert_eq!(state.peer_disconnected(original), vec![(replacement, 1)]);
        assert_eq!(state.peer_connected(original), None);
        assert!(state.peer_have(original, 1).is_empty());
        assert_eq!(state.advertised_piece(replacement), Some(1));

        assert!(state.peer_have(witness, 1).is_empty());
        assert!(state.pieces[1].redistributed);
        assert_eq!(state.advertised_piece(replacement), None);
        assert_eq!(state.advertised_piece(witness), Some(0));
        assert_invariants(&state, 2, 3);
    }

    #[test]
    fn a_late_witness_is_conservatively_ambiguous_after_a_retry() {
        let mut state = SuperseedState::new(1);
        let original = peer(10001);
        let replacement = peer(10002);
        let late_witness = peer(10003);

        assert_eq!(state.peer_connected(original), Some(0));
        assert_eq!(state.peer_connected(replacement), None);
        assert_eq!(state.peer_disconnected(original), vec![(replacement, 0)]);
        assert_eq!(state.peer_connected(late_witness), None);
        assert!(state.peer_have(late_witness, 0).is_empty());

        assert!(!state.pieces[0].redistributed);
        assert_eq!(state.advertised_piece(replacement), Some(0));
        assert_invariants(&state, 1, 2);
    }

    #[test]
    fn connection_generation_saturation_cannot_validate_ambiguous_retries() {
        let mut state = SuperseedState::new(1);
        let original = peer(10001);
        let replacement = peer(10002);

        state.connection_generation = u64::MAX - 1;
        assert_eq!(state.peer_connected(original), Some(0));
        assert_eq!(state.peer_connected(replacement), None);
        assert_eq!(state.peer_disconnected(original), vec![(replacement, 0)]);
        assert_eq!(state.peer_connected(original), None);
        assert_eq!(state.connection_generation, u64::MAX);
        assert!(state.peer_have(original, 0).is_empty());
        assert!(!state.pieces[0].redistributed);
        assert_eq!(state.advertised_piece(replacement), Some(0));
        assert_invariants(&state, 1, 2);
    }

    #[test]
    fn endgame_holds_peers_without_sharing_or_recycling_proven_pieces() {
        let mut state = SuperseedState::new(1);
        let owner = peer(10001);
        let witness = peer(10002);
        let newcomer = peer(10003);

        assert_eq!(state.peer_connected(owner), Some(0));
        assert_eq!(state.peer_connected(witness), None);
        assert!(!state.can_upload(witness, 0));
        assert!(state.peer_have(owner, 0).is_empty());
        assert!(state.peer_have(witness, 0).is_empty());

        assert!(state.pieces[0].redistributed);
        assert_eq!(state.advertised_piece(owner), None);
        assert_eq!(state.advertised_piece(witness), None);
        assert_eq!(state.peer_connected(newcomer), None);
        assert!(!state.can_upload(owner, 0));
        assert!(!state.can_upload(newcomer, 0));
        assert!(state.peer_disconnected(owner).is_empty());
        assert!(state.peer_disconnected(witness).is_empty());
        assert!(state.peer_disconnected(newcomer).is_empty());
        assert_invariants(&state, 1, 0);
    }

    #[test]
    fn invalid_and_unknown_have_events_do_not_change_state() {
        let mut state = SuperseedState::new(2);
        let owner = peer(10001);
        let unknown = peer(10002);

        assert_eq!(state.peer_connected(owner), Some(0));
        assert!(state.peer_have(unknown, 0).is_empty());
        assert!(state.peer_have(owner, 1).is_empty());
        assert!(state.peer_have(owner, 2).is_empty());
        assert!(state.peer_have(owner, u32::MAX).is_empty());
        assert!(state.peer_disconnected(unknown).is_empty());

        assert_eq!(state.advertised_piece(owner), Some(0));
        assert!(!state.pieces[0].possessed);
        assert!(!state.pieces[0].redistributed);
        assert!(state.can_upload(owner, 0));
        assert_invariants(&state, 2, 1);
    }

    #[test]
    fn zero_pieces_never_advertises_or_uploads() {
        let mut state = SuperseedState::new(0);
        let first = peer(10001);
        let second = peer(10002);

        assert_eq!(state.peer_connected(first), None);
        assert_eq!(state.peer_connected(second), None);
        assert_eq!(state.peer_connected(first), None);
        assert!(state.peer_have(first, 0).is_empty());
        assert!(state.peer_have(second, u32::MAX).is_empty());
        assert!(!state.can_upload(first, 0));
        assert!(!state.can_upload(second, u32::MAX));
        assert_invariants(&state, 0, 2);

        assert!(state.peer_disconnected(first).is_empty());
        assert!(state.peer_disconnected(second).is_empty());
        assert_invariants(&state, 0, 0);
    }

    #[test]
    fn reveal_counts_saturate_without_wrapping_priority() {
        let mut state = SuperseedState::new(2);
        let first = peer(10001);
        let second = peer(10002);

        state.pieces[0].reveals = u64::MAX;
        state.pieces[1].reveals = u64::MAX - 1;
        assert_eq!(state.peer_connected(first), Some(1));
        assert_eq!(state.peer_connected(second), Some(0));
        assert_eq!(state.pieces[0].reveals, u64::MAX);
        assert_eq!(state.pieces[1].reveals, u64::MAX);
        assert!(state.peer_disconnected(first).is_empty());
        assert!(state.peer_disconnected(second).is_empty());
        assert_eq!(state.peer_connected(first), Some(0));
        assert_eq!(state.pieces[0].reveals, u64::MAX);
        assert_invariants(&state, 2, 1);
    }

    #[test]
    fn state_is_bounded_by_pieces_and_current_connections_under_churn() {
        let mut state = SuperseedState::new(3);

        for round in 0..128 {
            let first_port = 10000 + round * 8;
            for offset in 0..8 {
                state.peer_connected(peer(first_port + offset));
                assert_invariants(&state, 3, usize::from(offset + 1));
            }

            for offset in 0..8 {
                let address = peer(first_port + offset);
                if let Some(piece) = state.advertised_piece(address) {
                    assert!(state.peer_have(address, piece).is_empty());
                }
                state.peer_disconnected(address);
                assert_invariants(&state, 3, usize::from(7 - offset));
            }
        }

        assert!(state.pieces.iter().all(|piece| piece.reveals > 1));
        assert!(state.pieces.iter().all(|piece| !piece.redistributed));
        assert!(state.peers.is_empty());
    }

    #[test]
    fn an_initial_bitfield_with_an_owned_piece_redistributes_it() {
        let mut state = SuperseedState::new(3);
        let owner = peer(10001);
        let late = peer(10002);
        let known = BTreeSet::from([(late, 0)]);
        let has_piece = |address, piece| known.contains(&(address, piece));

        // `late` was granted piece 1 on connect, before its bitfield arrived. The
        // bitfield shows it already has piece 0 from somebody else.
        assert_eq!(state.peer_connected(owner), Some(0));
        assert_eq!(state.peer_connected(late), Some(1));
        assert_eq!(
            state.initial_bitfield_filtered(late, has_piece),
            vec![(owner, 2)]
        );
        assert!(state.pieces[0].redistributed);
        assert_eq!(state.pieces[0].owner, None);
        assert_eq!(state.advertised_piece(owner), Some(2));
        assert_eq!(state.initial_availability_filtered(late, has_piece), None);
        assert_eq!(state.advertised_piece(late), Some(1));
        assert_invariants(&state, 3, 2);
    }

    #[test]
    fn an_initial_bitfield_matches_the_same_pieces_announced_with_have() {
        let known = BTreeSet::from([(peer(10002), 0)]);
        let has_piece = |address, piece| known.contains(&(address, piece));

        let mut by_bitfield = SuperseedState::new(3);
        let mut by_have = SuperseedState::new(3);
        for state in [&mut by_bitfield, &mut by_have] {
            assert_eq!(state.peer_connected(peer(10001)), Some(0));
            assert_eq!(state.peer_connected(peer(10002)), Some(1));
        }

        assert_eq!(
            by_bitfield.initial_bitfield_filtered(peer(10002), has_piece),
            by_have.peer_have_filtered(peer(10002), 0, has_piece)
        );
        for piece in 0..3 {
            assert_eq!(
                by_bitfield.pieces[piece].redistributed,
                by_have.pieces[piece].redistributed
            );
            assert_eq!(by_bitfield.pieces[piece].owner, by_have.pieces[piece].owner);
        }
    }

    #[test]
    fn an_initial_bitfield_does_not_credit_the_owners_own_piece() {
        let mut state = SuperseedState::new(2);
        let owner = peer(10001);
        let other = peer(10002);
        let known = BTreeSet::from([(owner, 0)]);
        let has_piece = |address, piece| known.contains(&(address, piece));

        assert_eq!(state.peer_connected(owner), Some(0));
        assert_eq!(state.peer_connected(other), Some(1));
        assert!(state.initial_bitfield_filtered(owner, has_piece).is_empty());
        assert!(!state.pieces[0].redistributed);
        assert_eq!(state.pieces[0].owner, Some(owner));
        assert_eq!(state.advertised_piece(other), Some(1));
        assert_invariants(&state, 2, 2);
    }

    #[test]
    fn an_initial_bitfield_from_a_late_witness_is_ambiguous_after_a_retry() {
        let mut state = SuperseedState::new(1);
        let original = peer(10001);
        let replacement = peer(10002);
        let late_witness = peer(10003);
        let has_piece = |address, _| address == late_witness;

        assert_eq!(state.peer_connected(original), Some(0));
        assert_eq!(state.peer_connected(replacement), None);
        assert_eq!(state.peer_disconnected(original), vec![(replacement, 0)]);
        assert_eq!(state.peer_connected(late_witness), None);

        // The late witness may have been given piece 0 by this seed itself.
        assert!(
            state
                .initial_bitfield_filtered(late_witness, has_piece)
                .is_empty()
        );
        assert!(!state.pieces[0].redistributed);
        assert_eq!(state.advertised_piece(replacement), Some(0));
        assert_invariants(&state, 1, 2);
    }

    #[test]
    fn a_fast_peer_with_everything_redistributes_every_owned_piece() {
        let mut state = SuperseedState::new(3);
        let first = peer(10001);
        let second = peer(10002);
        let seed_like = peer(10003);
        let has_piece = |address, _| address == seed_like;

        assert_eq!(state.peer_connected(first), Some(0));
        assert_eq!(state.peer_connected(second), Some(1));
        // HaveAll: registered without a grant, then credited for every owned piece. The
        // grant `first` is given for piece 2 along the way is redistributed too, so
        // nothing is left to announce.
        assert_eq!(state.peer_connected_filtered(seed_like, has_piece), None);
        assert!(
            state
                .initial_bitfield_filtered(seed_like, has_piece)
                .is_empty()
        );
        assert!(state.pieces.iter().all(|piece| piece.redistributed));
        assert_eq!(state.advertised_piece(first), None);
        assert_eq!(state.advertised_piece(second), None);
        assert_invariants(&state, 3, 3);
    }

    #[test]
    fn a_fast_peer_with_some_pieces_moves_each_owner_to_one_new_piece() {
        let mut state = SuperseedState::new(5);
        let first = peer(10001);
        let second = peer(10002);
        let late = peer(10003);
        let known = BTreeSet::from([(late, 0), (late, 1)]);
        let has_piece = |address, piece| known.contains(&(address, piece));

        assert_eq!(state.peer_connected(first), Some(0));
        assert_eq!(state.peer_connected(second), Some(1));
        assert_eq!(state.peer_connected_filtered(late, has_piece), Some(2));
        assert_eq!(
            state.initial_bitfield_filtered(late, has_piece),
            vec![(first, 3), (second, 4)]
        );
        assert_eq!(state.advertised_piece(first), Some(3));
        assert_eq!(state.advertised_piece(second), Some(4));
        assert_eq!(state.advertised_piece(late), Some(2));
        assert_invariants(&state, 5, 3);
    }

    #[test]
    fn an_initial_bitfield_from_an_unknown_peer_changes_nothing() {
        let mut state = SuperseedState::new(2);
        let owner = peer(10001);

        assert_eq!(state.peer_connected(owner), Some(0));
        assert!(
            state
                .initial_bitfield_filtered(peer(10002), |_, _| true)
                .is_empty()
        );
        assert_eq!(state.advertised_piece(owner), Some(0));
        assert!(!state.pieces[0].redistributed);
        assert_invariants(&state, 2, 1);
    }
}
