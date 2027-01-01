use std::{collections::HashMap, sync::atomic::Ordering};

use serde::{Deserialize, Serialize};

use crate::{
    stream_connect::ConnectionKind,
    torrent_state::live::{
        choker::UnchokeSlot,
        peer::{Peer, PeerState},
    },
};

#[derive(Serialize, Deserialize)]
pub struct PeerCounters {
    pub incoming_connections: u32,
    pub fetched_bytes: u64,
    pub uploaded_bytes: u64,
    pub total_time_connecting_ms: u64,
    pub connection_attempts: u32,
    pub connections: u32,
    pub errors: u32,
    pub fetched_chunks: u32,
    pub downloaded_and_checked_pieces: u32,
    pub total_piece_download_ms: u64,
    pub times_stolen_from_me: u32,
    pub times_i_stole: u32,
}

#[derive(Serialize)]
pub struct PeerStats {
    pub counters: PeerCounters,
    pub state: &'static str,
    pub conn_kind: Option<ConnectionKind>,
    /// We choke this peer (it may not download from us). `None` unless the peer is live.
    pub choked_by_us: Option<bool>,
    /// The peer holds an optimistic unchoke slot.
    pub optimistic_unchoke: bool,
    /// The peer set the BEP 52 v2 bit in its handshake. `None` unless the peer is live and its
    /// handshake has been processed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supports_v2: Option<bool>,
    /// The connection is a BEP 52 v2 one: its handshake settled on the torrent's truncated v2
    /// hash, directly or by an upgrade. `None` unless the peer is live and its handshake has
    /// been processed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_v2: Option<bool>,
    /// How the connection is protected: `none` (a plain connection), `plaintext` (an MSE
    /// handshake, then plain data) or `rc4`. `None` unless the peer is live and its handshake
    /// has been processed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encryption: Option<crate::PeerEncryption>,
}

impl From<&super::atomic::PeerCountersAtomic> for PeerCounters {
    fn from(counters: &super::atomic::PeerCountersAtomic) -> Self {
        Self {
            incoming_connections: counters.incoming_connections.load(Ordering::Relaxed),
            fetched_bytes: counters.fetched_bytes.load(Ordering::Relaxed),
            uploaded_bytes: counters.uploaded_bytes.load(Ordering::Relaxed),
            total_time_connecting_ms: counters.total_time_connecting_ms.load(Ordering::Relaxed),
            connection_attempts: counters
                .outgoing_connection_attempts
                .load(Ordering::Relaxed),
            connections: counters.outgoing_connections.load(Ordering::Relaxed),
            errors: counters.errors.load(Ordering::Relaxed),
            fetched_chunks: counters.fetched_chunks.load(Ordering::Relaxed),
            downloaded_and_checked_pieces: counters
                .downloaded_and_checked_pieces
                .load(Ordering::Relaxed),
            total_piece_download_ms: counters.total_piece_download_ms.load(Ordering::Relaxed),
            times_i_stole: counters.times_i_stole.load(Ordering::Relaxed),
            times_stolen_from_me: counters.times_stolen_from_me.load(Ordering::Relaxed),
        }
    }
}

impl From<&Peer> for PeerStats {
    fn from(peer: &Peer) -> Self {
        let state = peer.get_state();
        Self {
            counters: peer.stats.counters.as_ref().into(),
            state: state.name(),
            conn_kind: match state {
                PeerState::Live(l) => Some(l.connection_kind),
                _ => None,
            },
            choked_by_us: peer.get_live().map(|l| l.choke.is_choked()),
            optimistic_unchoke: peer
                .get_live()
                .is_some_and(|l| l.choke.slot == Some(UnchokeSlot::Optimistic)),
            supports_v2: peer.get_live().and_then(|l| l.supports_v2),
            protocol_v2: peer.get_live().and_then(|l| l.protocol_v2),
            encryption: peer.get_live().and_then(|l| l.encryption),
        }
    }
}

#[derive(Serialize)]
pub struct PeerStatsSnapshot {
    pub peers: HashMap<String, PeerStats>,
}

#[derive(Clone, Copy, Default, Deserialize)]
pub enum PeerStatsFilterState {
    #[serde(rename = "all")]
    All,
    #[default]
    #[serde(rename = "live")]
    Live,
}

impl PeerStatsFilterState {
    pub(crate) fn matches(&self, s: &PeerState) -> bool {
        matches!((self, s), (Self::All, _) | (Self::Live, PeerState::Live(_)))
    }
}

#[derive(Default, Deserialize)]
pub struct PeerStatsFilter {
    #[serde(default)]
    pub state: PeerStatsFilterState,
}
