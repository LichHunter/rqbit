//! BEP 55 holepunch policy state for one live torrent.
//!
//! Wire handling lives in the peer handler; this module only keeps the bounded
//! bookkeeping that decides whether a holepunch message is acted upon:
//! which peer introduced an endpoint through PEX, which rendezvous requests are
//! outstanding, rate limits for unsolicited `connect` and relayed rendezvous
//! messages, and which endpoints are currently being dialed over uTP because of
//! a holepunch. Every map is bounded and entries expire.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use buffers::ByteBuf;
use peer_binary_protocol::{
    Message,
    extended::{
        ExtendedMessage, MY_EXTENDED_UT_HOLEPUNCH,
        ut_holepunch::{HolepunchErrorCode, UtHolepunch},
        ut_pex::UtPex,
    },
};
use serde::Serialize;
use tracing::debug;

use crate::{
    peer_connection::WriterRequest, session::CheckedIncomingConnection,
    stream_connect::ConnectionKind, type_aliases::PeerHandle,
};

use super::{
    PeerHandler, PendingPeer, TorrentStateLive,
    peer::{Peer, PeerState, PeerTx},
};

/// Error for a rendezvous refused by the relay rate limits. The target itself
/// was not judged, so no verdict about it (`NoSuchPeer`) is made.
const RATE_LIMITED_ERROR: HolepunchErrorCode = HolepunchErrorCode::NotConnected;
/// Error when the initiator's own endpoint is unknown (it is no longer live,
/// so there is nothing to hand to the target). `NotConnected` rather than
/// `NoSuchPeer`: the target is not at fault, and the initiator should treat the
/// relay as unusable for now. BEP 55 allows `NotConnected` wherever `NoSuchPeer`
/// would fit.
const UNKNOWN_INITIATOR_ERROR: HolepunchErrorCode = HolepunchErrorCode::NotConnected;

/// BEP 11 PEX flag: the contact supports `ut_holepunch`, so the sender can be
/// used as a rendezvous point for it.
pub(super) const PEX_FLAG_HOLEPUNCH: u8 = 0x08;

/// How long a rendezvous waits for the relay's `connect`.
pub(super) const RENDEZVOUS_TIMEOUT: Duration = Duration::from_secs(30);
/// Minimum delay between two rendezvous attempts for the same target.
pub(super) const RENDEZVOUS_RETRY_AFTER: Duration = Duration::from_secs(300);
/// How long a holepunch dial mark stays valid.
pub(super) const DIAL_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a PEX introduction is remembered.
pub(super) const INTRODUCTION_TTL: Duration = Duration::from_secs(1800);
/// Window for the rate limits below.
pub(super) const RATE_WINDOW: Duration = Duration::from_secs(60);

pub(super) const MAX_INTRODUCTIONS: usize = 512;
pub(super) const MAX_PENDING_RENDEZVOUS: usize = 32;
pub(super) const MAX_RENDEZVOUS_ATTEMPTS: usize = 512;
pub(super) const MAX_DIALS: usize = 32;
/// Unsolicited `connect` messages (we are the target) acted upon per window.
pub(super) const MAX_UNSOLICITED_CONNECTS: u32 = 16;
/// Rendezvous messages relayed per window, over all initiators.
pub(super) const MAX_RELAYED: u32 = 64;
/// Rendezvous messages relayed per window for one initiator.
pub(super) const MAX_RELAYED_PER_INITIATOR: u32 = 8;
const MAX_RELAY_INITIATORS: usize = 256;
/// `NotConnected` replies to rendezvous refused by the relay limits, per
/// initiator and window. BEP 55 only says the relay SHOULD reply, so beyond
/// this a flooding initiator is ignored silently instead of being answered.
pub(super) const MAX_REFUSAL_REPLIES_PER_INITIATOR: u32 = 1;
/// Refusal replies per window over all initiators.
pub(super) const MAX_REFUSAL_REPLIES: u32 = 32;

/// Observable holepunch counters for one torrent.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HolepunchStats {
    /// Rendezvous messages we sent as initiator.
    pub rendezvous_sent: u64,
    /// Rendezvous messages we relayed with two `connect` messages.
    pub rendezvous_relayed: u64,
    /// Error replies we sent as relay.
    pub errors_sent: u64,
    /// Error replies we received as initiator.
    pub errors_received: u64,
    /// `connect` messages we acted upon.
    pub connects_accepted: u64,
    /// `connect` messages we silently ignored.
    pub connects_ignored: u64,
    /// Holepunch messages ignored because the sender did not negotiate the
    /// extension, the torrent cannot holepunch, or a rate limit applied.
    pub messages_ignored: u64,
    /// uTP-only dials started because of a `connect`.
    pub dials_started: u64,
    /// Incoming connections that replaced our own concurrent holepunch dial.
    pub dials_preempted: u64,
}

#[derive(Clone, Copy)]
struct RateWindow {
    started: Instant,
    count: u32,
}

impl RateWindow {
    fn allow(&mut self, now: Instant, limit: u32) -> bool {
        if now.saturating_duration_since(self.started) >= RATE_WINDOW {
            self.started = now;
            self.count = 0;
        }
        if self.count >= limit {
            return false;
        }
        self.count += 1;
        return true;
    }
}

/// Relay bookkeeping for one initiator within one rate window.
#[derive(Clone, Copy)]
struct InitiatorWindow {
    started: Instant,
    relayed: u32,
    refusal_replies: u32,
}

/// What the relay does with a rendezvous after applying the rate limits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum RelayAdmission {
    /// Process the rendezvous.
    Relay,
    /// Rate limited: answer with a single bounded `NotConnected` error.
    RefuseWithError,
    /// Rate limited and the reply budget is spent: ignore silently.
    Ignore,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum DialState {
    Queued,
    Dialing,
}

pub(super) struct HolepunchState {
    introductions: HashMap<SocketAddr, (SocketAddr, Instant)>,
    pending: HashMap<SocketAddr, (SocketAddr, Instant)>,
    attempts: HashMap<SocketAddr, Instant>,
    dials: HashMap<SocketAddr, (DialState, Instant)>,
    unsolicited: Option<RateWindow>,
    relayed: Option<RateWindow>,
    relayed_by_initiator: HashMap<SocketAddr, InitiatorWindow>,
    refusal_replies: Option<RateWindow>,
    pub(super) stats: HolepunchStats,
}

fn insert_bounded<V: Copy>(
    map: &mut HashMap<SocketAddr, V>,
    limit: usize,
    key: SocketAddr,
    value: V,
    expired: impl Fn(&V) -> bool,
    age: impl Fn(&V) -> Instant,
) -> bool {
    if !map.contains_key(&key) && map.len() >= limit {
        map.retain(|_, value| !expired(value));
        if map.len() >= limit {
            let Some(oldest) = map
                .iter()
                .min_by_key(|(_, value)| age(value))
                .map(|(k, _)| *k)
            else {
                return false;
            };
            map.remove(&oldest);
        }
    }
    map.insert(key, value);
    return true;
}

fn allow_window(window: &mut Option<RateWindow>, now: Instant, limit: u32) -> bool {
    return window
        .get_or_insert(RateWindow {
            started: now,
            count: 0,
        })
        .allow(now, limit);
}

impl HolepunchState {
    pub(super) fn new() -> Self {
        return Self {
            introductions: HashMap::new(),
            pending: HashMap::new(),
            attempts: HashMap::new(),
            dials: HashMap::new(),
            unsolicited: None,
            relayed: None,
            relayed_by_initiator: HashMap::new(),
            refusal_replies: None,
            stats: HolepunchStats::default(),
        };
    }

    /// Remember that `introducer` advertised `target` with the PEX holepunch flag.
    pub(super) fn record_introduction(
        &mut self,
        target: SocketAddr,
        introducer: SocketAddr,
        now: Instant,
    ) {
        insert_bounded(
            &mut self.introductions,
            MAX_INTRODUCTIONS,
            target,
            (introducer, now),
            |(_, at)| now.saturating_duration_since(*at) >= INTRODUCTION_TTL,
            |(_, at)| *at,
        );
    }

    pub(super) fn introducer(&self, target: SocketAddr, now: Instant) -> Option<SocketAddr> {
        let (introducer, at) = self.introductions.get(&target)?;
        if now.saturating_duration_since(*at) >= INTRODUCTION_TTL {
            return None;
        }
        return Some(*introducer);
    }

    /// Reserve a rendezvous for `target` through `relay`. Returns false when a
    /// rendezvous for the target is outstanding or was attempted recently.
    pub(super) fn begin_rendezvous(
        &mut self,
        target: SocketAddr,
        relay: SocketAddr,
        now: Instant,
    ) -> bool {
        if let Some(at) = self.attempts.get(&target)
            && now.saturating_duration_since(*at) < RENDEZVOUS_RETRY_AFTER
        {
            return false;
        }
        self.pending
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < RENDEZVOUS_TIMEOUT);
        if self.pending.len() >= MAX_PENDING_RENDEZVOUS {
            return false;
        }
        insert_bounded(
            &mut self.attempts,
            MAX_RENDEZVOUS_ATTEMPTS,
            target,
            now,
            |at| now.saturating_duration_since(*at) >= RENDEZVOUS_RETRY_AFTER,
            |at| *at,
        );
        self.pending.insert(target, (relay, now));
        self.stats.rendezvous_sent += 1;
        return true;
    }

    /// Whether a `connect` for `target` from `relay` answers our rendezvous.
    /// Consumes the pending entry.
    pub(super) fn take_pending(
        &mut self,
        target: SocketAddr,
        relay: SocketAddr,
        now: Instant,
    ) -> bool {
        let Some((expected_relay, at)) = self.pending.get(&target).copied() else {
            return false;
        };
        if expected_relay != relay {
            return false;
        }
        self.pending.remove(&target);
        return now.saturating_duration_since(at) < RENDEZVOUS_TIMEOUT;
    }

    /// An error from `relay` about `target`. Returns whether it answered one of
    /// our outstanding rendezvous messages.
    pub(super) fn on_error(&mut self, target: SocketAddr, relay: SocketAddr) -> bool {
        if self
            .pending
            .get(&target)
            .is_some_and(|(expected, _)| *expected == relay)
        {
            self.pending.remove(&target);
            self.stats.errors_received += 1;
            return true;
        }
        return false;
    }

    pub(super) fn allow_unsolicited_connect(&mut self, now: Instant) -> bool {
        return allow_window(&mut self.unsolicited, now, MAX_UNSOLICITED_CONNECTS);
    }

    /// Apply the relay rate limits to a rendezvous from `initiator`.
    ///
    /// A refused rendezvous is answered with `NotConnected` only within a small
    /// reply budget (per initiator and overall per window), so a flooding peer
    /// cannot make this node send unbounded error traffic. When the table of
    /// tracked initiators is full the rendezvous is ignored without a reply.
    pub(super) fn admit_relay(&mut self, initiator: SocketAddr, now: Instant) -> RelayAdmission {
        if !self.relayed_by_initiator.contains_key(&initiator)
            && self.relayed_by_initiator.len() >= MAX_RELAY_INITIATORS
        {
            self.relayed_by_initiator
                .retain(|_, window| now.saturating_duration_since(window.started) < RATE_WINDOW);
            if self.relayed_by_initiator.len() >= MAX_RELAY_INITIATORS {
                return RelayAdmission::Ignore;
            }
        }
        let fresh = InitiatorWindow {
            started: now,
            relayed: 0,
            refusal_replies: 0,
        };
        let window = self.relayed_by_initiator.entry(initiator).or_insert(fresh);
        if now.saturating_duration_since(window.started) >= RATE_WINDOW {
            *window = fresh;
        }
        let limited = if window.relayed >= MAX_RELAYED_PER_INITIATOR {
            true
        } else {
            window.relayed += 1;
            !allow_window(&mut self.relayed, now, MAX_RELAYED)
        };
        if !limited {
            return RelayAdmission::Relay;
        }
        if window.refusal_replies < MAX_REFUSAL_REPLIES_PER_INITIATOR
            && allow_window(&mut self.refusal_replies, now, MAX_REFUSAL_REPLIES)
        {
            window.refusal_replies += 1;
            return RelayAdmission::RefuseWithError;
        }
        return RelayAdmission::Ignore;
    }

    /// Mark `target` to be dialed over uTP only. Returns false when too many
    /// holepunch dials are already outstanding.
    pub(super) fn mark_dial(&mut self, target: SocketAddr, now: Instant) -> bool {
        self.dials
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < DIAL_TIMEOUT);
        if !self.dials.contains_key(&target) && self.dials.len() >= MAX_DIALS {
            return false;
        }
        self.dials.insert(target, (DialState::Queued, now));
        return true;
    }

    /// Called when an outgoing connection to `target` starts. Returns whether
    /// it must be a holepunch (uTP-only) dial.
    pub(super) fn start_dial(&mut self, target: SocketAddr, now: Instant) -> bool {
        let Some((state, at)) = self.dials.get_mut(&target) else {
            return false;
        };
        if now.saturating_duration_since(*at) >= DIAL_TIMEOUT {
            self.dials.remove(&target);
            return false;
        }
        *state = DialState::Dialing;
        *at = now;
        self.stats.dials_started += 1;
        return true;
    }

    pub(super) fn finish_dial(&mut self, target: SocketAddr) {
        if self
            .dials
            .get(&target)
            .is_some_and(|(state, _)| *state == DialState::Dialing)
        {
            self.dials.remove(&target);
        }
    }

    pub(super) fn cancel_dial(&mut self, target: SocketAddr) {
        self.dials.remove(&target);
    }

    /// Whether we are about to dial, or are dialing, `target` because of a holepunch.
    pub(super) fn is_punching(&self, target: SocketAddr, now: Instant) -> bool {
        return self
            .dials
            .get(&target)
            .is_some_and(|(_, at)| now.saturating_duration_since(*at) < DIAL_TIMEOUT);
    }
}

/// An endpoint a holepunch message may name: unicast with a nonzero port.
pub(super) fn valid_endpoint(addr: SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    return match addr.ip() {
        IpAddr::V4(ip) => !(ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast()),
        IpAddr::V6(ip) => !(ip.is_unspecified() || ip.is_multicast()),
    };
}

/// Local (loopback, private or link-local) addresses. Like libtorrent, a relay
/// does not bridge local and non-local peers, and a target ignores a `connect`
/// to a local address from a non-local relay.
pub(super) fn is_local(ip: IpAddr) -> bool {
    return match ip {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_local(IpAddr::V4(mapped));
            }
            let first = ip.segments()[0];
            ip.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    };
}

/// Outcome of a BEP 55 simultaneous-open conflict for an incoming connection.
pub(super) enum DuplicateResolution {
    /// The incoming connection replaced our dial; carries a displaced pending
    /// candidate, if any, for the caller to discard.
    Replaced(Option<PendingPeer>),
    /// The incoming connection is dropped and our dial is kept.
    Kept,
}

fn send(tx: &PeerTx, message: UtHolepunch) -> bool {
    return tx
        .send(WriterRequest::Message(Message::Extended(
            ExtendedMessage::UtHolepunch(message),
        )))
        .is_ok();
}

fn has_active_connection(peer: &Peer) -> bool {
    return peer.retiring_connection.is_some()
        || matches!(
            peer.get_state(),
            PeerState::Live(_) | PeerState::Connecting(_)
        );
}

impl TorrentStateLive {
    /// Whether this torrent negotiates and acts on `ut_holepunch`.
    pub(super) fn holepunch_enabled(&self) -> bool {
        return self.shared.options.enable_holepunch
            && !self.metadata.info.info().private
            && self.shared.connector.holepunch_available();
    }

    /// BEP 55 counters for this torrent.
    pub fn holepunch_stats(&self) -> HolepunchStats {
        return self.holepunch.lock().stats;
    }

    fn count_ignored(&self) {
        self.holepunch.lock().stats.messages_ignored += 1;
    }

    /// Whether `endpoint` is our own listening endpoint. With a wildcard
    /// listener only loopback addresses are recognized.
    fn is_own_endpoint(&self, endpoint: SocketAddr) -> bool {
        let Some(listen) = self
            .shared
            .session
            .upgrade()
            .and_then(|session| session.listen_addr())
        else {
            return false;
        };
        if endpoint.port() != listen.port() {
            return false;
        }
        let ip = endpoint.ip().to_canonical();
        return ip.is_loopback() || ip == listen.ip().to_canonical();
    }

    /// The live peer at `endpoint`: its connection address, or the listen
    /// address it advertised in its extended handshake.
    fn live_peer_at(&self, endpoint: SocketAddr) -> Option<(PeerHandle, PeerTx, bool)> {
        if let Some((tx, supports)) = self
            .peers
            .with_live(endpoint, |live| (live.tx.clone(), live.supports_holepunch))
        {
            return Some((endpoint, tx, supports));
        }
        for entry in self.peers.states.iter() {
            let peer = entry.value();
            if peer.outgoing_address != Some(endpoint) {
                continue;
            }
            if let Some(live) = peer.get_live() {
                return Some((*entry.key(), live.tx.clone(), live.supports_holepunch));
            }
        }
        return None;
    }

    /// Whether we have, or are opening, a connection to `endpoint`.
    fn has_connection_to(&self, endpoint: SocketAddr) -> bool {
        if self
            .peers
            .with_peer(endpoint, has_active_connection)
            .unwrap_or(false)
        {
            return true;
        }
        return self.peers.states.iter().any(|entry| {
            return entry.value().outgoing_address == Some(endpoint)
                && has_active_connection(entry.value());
        });
    }

    /// The endpoint a relay hands to the target for this peer. Over uTP the
    /// observed remote address is the peer's uTP socket (behind NAT, its
    /// mapping); over TCP the advertised listen port is used instead of the
    /// ephemeral source port.
    fn holepunch_endpoint_of(&self, handle: PeerHandle) -> Option<SocketAddr> {
        return self
            .peers
            .with_peer(handle, |peer| {
                let live = peer.get_live()?;
                if matches!(live.connection_kind, ConnectionKind::Utp) {
                    return Some(handle);
                }
                return Some(peer.outgoing_address.unwrap_or(handle));
            })
            .flatten();
    }

    /// Remember which peers introduced holepunch-capable contacts through PEX.
    /// Only the first `considered` added contacts count: the ones the PEX
    /// receiver actually accepted.
    pub(super) fn record_holepunch_introductions(
        &self,
        introducer: PeerHandle,
        message: &UtPex<ByteBuf<'_>>,
        considered: usize,
    ) {
        let now = Instant::now();
        let mut state = self.holepunch.lock();
        for contact in message.added_peers().take(considered) {
            if contact.flags & PEX_FLAG_HOLEPUNCH == 0 {
                continue;
            }
            let target = super::canonical_pex_address(contact.addr);
            if valid_endpoint(target) {
                state.record_introduction(target, introducer, now);
            }
        }
    }

    /// Initiator: an outgoing connection to `target` failed before the
    /// transport connected. Ask the peer that introduced it to relay.
    pub(super) fn holepunch_after_connect_failure(&self, target: SocketAddr) {
        if !self.holepunch_enabled() {
            return;
        }
        let now = Instant::now();
        let Some(relay) = self.holepunch.lock().introducer(target, now) else {
            return;
        };
        let Some((tx, supports)) = self
            .peers
            .with_live(relay, |live| (live.tx.clone(), live.supports_holepunch))
        else {
            return;
        };
        if !supports || !self.holepunch.lock().begin_rendezvous(target, relay, now) {
            return;
        }
        debug!(?target, ?relay, "holepunch: sending rendezvous");
        send(&tx, UtHolepunch::Rendezvous(target));
    }

    /// Relay: `initiator` asked us to introduce it to `target`.
    ///
    /// Every error echoes `target` exactly as received: the codec keeps the
    /// address family and bytes, so a v4-mapped IPv6 target comes back as IPv6.
    fn holepunch_relay(&self, initiator: PeerHandle, initiator_tx: &PeerTx, target: SocketAddr) {
        let now = Instant::now();
        let reply_error = |code: HolepunchErrorCode| {
            debug!(?initiator, ?target, ?code, "holepunch: rendezvous refused");
            if send(initiator_tx, UtHolepunch::Error { addr: target, code }) {
                self.holepunch.lock().stats.errors_sent += 1;
            }
        };
        let admission = self.holepunch.lock().admit_relay(initiator, now);
        match admission {
            RelayAdmission::Relay => {}
            RelayAdmission::RefuseWithError => return reply_error(RATE_LIMITED_ERROR),
            RelayAdmission::Ignore => {
                self.count_ignored();
                return;
            }
        }
        if !valid_endpoint(target) {
            return reply_error(HolepunchErrorCode::NoSuchPeer);
        }
        if self.is_own_endpoint(target) {
            return reply_error(HolepunchErrorCode::NoSelf);
        }
        let Some(initiator_endpoint) = self.holepunch_endpoint_of(initiator) else {
            return reply_error(UNKNOWN_INITIATOR_ERROR);
        };
        if target == initiator || target == initiator_endpoint {
            return reply_error(HolepunchErrorCode::NoSuchPeer);
        }
        // Like libtorrent, never bridge local and non-local peers.
        if is_local(target.ip()) != is_local(initiator_endpoint.ip()) {
            return reply_error(HolepunchErrorCode::NoSuchPeer);
        }
        let Some((target_handle, target_tx, supports)) = self.live_peer_at(target) else {
            return reply_error(HolepunchErrorCode::NotConnected);
        };
        if target_handle == initiator {
            return reply_error(HolepunchErrorCode::NoSuchPeer);
        }
        if !supports {
            return reply_error(HolepunchErrorCode::NoSupport);
        }
        debug!(
            ?initiator_endpoint,
            ?target,
            "holepunch: relaying rendezvous"
        );
        if send(&target_tx, UtHolepunch::Connect(initiator_endpoint))
            && send(initiator_tx, UtHolepunch::Connect(target))
        {
            self.holepunch.lock().stats.rendezvous_relayed += 1;
        }
    }

    /// Target or initiator: `relay` asked us to dial `endpoint` over uTP.
    /// Any refusal is silent: BEP 55 forbids replying with an error.
    fn holepunch_connect(&self, relay: PeerHandle, endpoint: SocketAddr) {
        let now = Instant::now();
        let ignore = |reason: &'static str| {
            debug!(?relay, ?endpoint, reason, "holepunch: ignoring connect");
            self.holepunch.lock().stats.connects_ignored += 1;
        };
        if !valid_endpoint(endpoint) {
            return ignore("invalid endpoint");
        }
        if is_local(endpoint.ip()) && !is_local(relay.ip()) {
            return ignore("local endpoint from non-local relay");
        }
        if self.is_own_endpoint(endpoint) {
            return ignore("own endpoint");
        }
        if self.has_connection_to(endpoint) {
            return ignore("already connected");
        }
        {
            let mut state = self.holepunch.lock();
            let solicited = state.take_pending(endpoint, relay, now);
            if !solicited && !state.allow_unsolicited_connect(now) {
                drop(state);
                return ignore("rate limited");
            }
            if !state.mark_dial(endpoint, now) {
                drop(state);
                return ignore("too many holepunch dials");
            }
        }
        let dialable = match self.peers.add_if_not_seen(endpoint) {
            Some(_) => true,
            None => self
                .peers
                .with_peer_mut(endpoint, "holepunch requeue", |peer| {
                    if peer.retiring_connection.is_some() {
                        return false;
                    }
                    return match peer.get_state() {
                        PeerState::Queued => true,
                        PeerState::Dead | PeerState::NotNeeded => {
                            peer.set_state(PeerState::Queued, &self.peers);
                            true
                        }
                        PeerState::Connecting(_) | PeerState::Live(_) => false,
                    };
                })
                .unwrap_or(false),
        };
        if !dialable {
            self.holepunch.lock().cancel_dial(endpoint);
            return ignore("peer not dialable");
        }
        self.queue_outgoing_peer(endpoint);
        let queued = self
            .peers
            .with_peer(endpoint, |peer| {
                matches!(peer.get_state(), PeerState::Queued)
            })
            .unwrap_or(false);
        if !queued {
            self.holepunch.lock().cancel_dial(endpoint);
            return ignore("admission refused");
        }
        debug!(?relay, ?endpoint, "holepunch: dialing over uTP");
        self.holepunch.lock().stats.connects_accepted += 1;
    }

    /// Whether the next outgoing connection to `target` is a holepunch dial.
    pub(super) fn holepunch_start_dial(&self, target: SocketAddr) -> bool {
        return self.holepunch.lock().start_dial(target, Instant::now());
    }

    pub(super) fn holepunch_finish_dial(&self, target: SocketAddr) {
        self.holepunch.lock().finish_dial(target);
    }

    /// BEP 55 simultaneous open: both holepunch dials may succeed, and each
    /// side then sees an incoming connection from the endpoint it is dialing.
    /// As in libtorrent, the peer with the greater peer ID is the one allowed
    /// to initiate: if the remote ID is greater, its incoming connection
    /// replaces our still-unconnected dial; otherwise the incoming connection
    /// is dropped and our dial is kept.
    pub(super) fn holepunch_resolve_duplicate(
        &self,
        checked: CheckedIncomingConnection,
    ) -> DuplicateResolution {
        let address = checked.addr;
        if !self.holepunch_enabled()
            || !self.holepunch.lock().is_punching(address, Instant::now())
            || checked.handshake.peer_id <= self.shared.peer_id
        {
            return DuplicateResolution::Kept;
        }
        let priority = self.canonical_peer_priority(address);
        return match self.admission.preempt_unconnected(
            address,
            priority,
            PendingPeer::Incoming(checked),
        ) {
            Ok(displaced) => {
                debug!(?address, "holepunch: incoming connection replaces our dial");
                self.holepunch.lock().stats.dials_preempted += 1;
                DuplicateResolution::Replaced(displaced)
            }
            Err(_) => DuplicateResolution::Kept,
        };
    }
}

impl PeerHandler {
    pub(super) fn holepunch_advertisement(&self) -> Option<u8> {
        return self
            .state
            .holepunch_enabled()
            .then_some(MY_EXTENDED_UT_HOLEPUNCH);
    }

    pub(super) fn on_holepunch(&self, message: UtHolepunch) {
        let state = &self.state;
        // BEP 55: ignore holepunch messages from peers that did not negotiate
        // the extension, and when this torrent cannot act on them.
        let negotiated = state
            .peers
            .with_live(self.addr, |live| live.supports_holepunch)
            .unwrap_or(false);
        if !state.holepunch_enabled() || !negotiated {
            state.count_ignored();
            return;
        }
        match message {
            UtHolepunch::Rendezvous(target) => state.holepunch_relay(self.addr, &self.tx, target),
            UtHolepunch::Connect(endpoint) => state.holepunch_connect(self.addr, endpoint),
            UtHolepunch::Error { addr, code } => {
                if state.holepunch.lock().on_error(addr, self.addr) {
                    debug!(relay = ?self.addr, target = ?addr, ?code, "holepunch: rendezvous failed");
                } else {
                    state.count_ignored();
                }
            }
            UtHolepunch::Unrecognized { .. } => state.count_ignored(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        return SocketAddr::from(([203, 0, 113, 7], port));
    }

    #[test]
    fn rendezvous_is_answered_once_by_the_same_relay_within_timeout() {
        let now = Instant::now();
        let mut state = HolepunchState::new();
        assert!(state.begin_rendezvous(addr(1), addr(2), now));
        assert!(!state.take_pending(addr(1), addr(3), now), "other relay");
        assert!(state.take_pending(addr(1), addr(2), now));
        assert!(!state.take_pending(addr(1), addr(2), now), "consumed");

        let mut late = HolepunchState::new();
        assert!(late.begin_rendezvous(addr(5), addr(2), now));
        assert!(!late.take_pending(addr(5), addr(2), now + RENDEZVOUS_TIMEOUT));
    }

    #[test]
    fn rendezvous_retry_is_suppressed_until_retry_delay() {
        let now = Instant::now();
        let mut state = HolepunchState::new();
        assert!(state.begin_rendezvous(addr(1), addr(2), now));
        assert!(state.on_error(addr(1), addr(2)));
        assert!(!state.on_error(addr(1), addr(2)));
        assert!(!state.begin_rendezvous(addr(1), addr(2), now + Duration::from_secs(1)));
        assert!(state.begin_rendezvous(addr(1), addr(2), now + RENDEZVOUS_RETRY_AFTER));
        assert_eq!(state.stats.rendezvous_sent, 2);
        assert_eq!(state.stats.errors_received, 1);
    }

    #[test]
    fn errors_from_other_relays_are_not_ours() {
        let now = Instant::now();
        let mut state = HolepunchState::new();
        assert!(state.begin_rendezvous(addr(1), addr(2), now));
        assert!(!state.on_error(addr(1), addr(3)));
        assert!(!state.on_error(addr(9), addr(2)));
        assert!(state.take_pending(addr(1), addr(2), now));
    }

    #[test]
    fn pending_rendezvous_is_bounded() {
        let now = Instant::now();
        let mut state = HolepunchState::new();
        for port in 0..u16::try_from(MAX_PENDING_RENDEZVOUS).unwrap() {
            assert!(state.begin_rendezvous(addr(1000 + port), addr(2), now));
        }
        assert!(!state.begin_rendezvous(addr(9999), addr(2), now));
        assert!(state.begin_rendezvous(addr(9999), addr(2), now + RENDEZVOUS_TIMEOUT));
    }

    #[test]
    fn unsolicited_connects_are_rate_limited_per_window() {
        let now = Instant::now();
        let mut state = HolepunchState::new();
        for _ in 0..MAX_UNSOLICITED_CONNECTS {
            assert!(state.allow_unsolicited_connect(now));
        }
        assert!(!state.allow_unsolicited_connect(now));
        assert!(state.allow_unsolicited_connect(now + RATE_WINDOW));
    }

    #[test]
    fn relay_limits_apply_per_initiator_and_globally() {
        let now = Instant::now();
        let mut state = HolepunchState::new();
        for _ in 0..MAX_RELAYED_PER_INITIATOR {
            assert_eq!(state.admit_relay(addr(1), now), RelayAdmission::Relay);
        }
        assert_ne!(state.admit_relay(addr(1), now), RelayAdmission::Relay);
        let mut allowed = MAX_RELAYED_PER_INITIATOR;
        for initiator in 2..200 {
            if state.admit_relay(addr(initiator), now) == RelayAdmission::Relay {
                allowed += 1;
            }
        }
        assert_eq!(allowed, MAX_RELAYED);
        assert_eq!(
            state.admit_relay(addr(1), now + RATE_WINDOW),
            RelayAdmission::Relay
        );
    }

    #[test]
    fn refused_rendezvous_get_a_bounded_number_of_replies_per_initiator() {
        let now = Instant::now();
        let mut state = HolepunchState::new();
        for _ in 0..MAX_RELAYED_PER_INITIATOR {
            assert_eq!(state.admit_relay(addr(1), now), RelayAdmission::Relay);
        }
        for _ in 0..MAX_REFUSAL_REPLIES_PER_INITIATOR {
            assert_eq!(
                state.admit_relay(addr(1), now),
                RelayAdmission::RefuseWithError
            );
        }
        for _ in 0..100 {
            assert_eq!(state.admit_relay(addr(1), now), RelayAdmission::Ignore);
        }
        // Another initiator has its own budget.
        for _ in 0..MAX_RELAYED_PER_INITIATOR {
            assert_eq!(state.admit_relay(addr(2), now), RelayAdmission::Relay);
        }
        assert_eq!(
            state.admit_relay(addr(2), now),
            RelayAdmission::RefuseWithError
        );
        // The budget renews with the window.
        let later = now + RATE_WINDOW;
        for _ in 0..MAX_RELAYED_PER_INITIATOR {
            assert_eq!(state.admit_relay(addr(1), later), RelayAdmission::Relay);
        }
        assert_eq!(
            state.admit_relay(addr(1), later),
            RelayAdmission::RefuseWithError
        );
        assert_eq!(state.admit_relay(addr(1), later), RelayAdmission::Ignore);
    }

    #[test]
    fn refusal_replies_are_bounded_over_all_initiators() {
        let now = Instant::now();
        let mut state = HolepunchState::new();
        let mut replies = 0;
        // Many initiators flood; the global limit and then each initiator's own
        // limit refuse them, but only a bounded number are answered.
        for initiator in 1..=200u16 {
            for _ in 0..=MAX_RELAYED_PER_INITIATOR {
                if state.admit_relay(addr(initiator), now) == RelayAdmission::RefuseWithError {
                    replies += 1;
                }
            }
        }
        assert_eq!(replies, MAX_REFUSAL_REPLIES);
        assert_eq!(
            state.admit_relay(addr(1), now + RATE_WINDOW),
            RelayAdmission::Relay
        );
    }

    #[test]
    fn full_initiator_table_ignores_new_initiators_without_reply() {
        let now = Instant::now();
        let mut state = HolepunchState::new();
        for initiator in 0..u16::try_from(MAX_RELAY_INITIATORS).unwrap() {
            let handle = SocketAddr::from(([198, 51, 100, 1], 1000 + initiator));
            state.admit_relay(handle, now);
        }
        assert_eq!(
            state.admit_relay(addr(1), now),
            RelayAdmission::Ignore,
            "no room to track the initiator"
        );
        assert_eq!(
            state.admit_relay(addr(1), now + RATE_WINDOW),
            RelayAdmission::Relay
        );
    }

    #[test]
    fn refusals_use_not_connected() {
        assert_eq!(RATE_LIMITED_ERROR, HolepunchErrorCode::NotConnected);
        assert_eq!(UNKNOWN_INITIATOR_ERROR, HolepunchErrorCode::NotConnected);
    }

    #[test]
    fn dial_marks_are_bounded_expire_and_track_dialing() {
        let now = Instant::now();
        let mut state = HolepunchState::new();
        assert!(!state.start_dial(addr(1), now));
        assert!(state.mark_dial(addr(1), now));
        assert!(state.is_punching(addr(1), now));
        assert!(state.start_dial(addr(1), now));
        assert!(state.is_punching(addr(1), now));
        state.finish_dial(addr(1));
        assert!(!state.is_punching(addr(1), now));
        assert_eq!(state.stats.dials_started, 1);

        for port in 0..u16::try_from(MAX_DIALS).unwrap() {
            assert!(state.mark_dial(addr(100 + port), now));
        }
        assert!(!state.mark_dial(addr(9), now));
        assert!(
            state.mark_dial(addr(100), now),
            "re-marking is not a new slot"
        );
        assert!(state.mark_dial(addr(9), now + DIAL_TIMEOUT));
        assert!(!state.start_dial(addr(9), now + DIAL_TIMEOUT * 2));
    }

    #[test]
    fn finish_only_clears_started_dials() {
        let now = Instant::now();
        let mut state = HolepunchState::new();
        assert!(state.mark_dial(addr(1), now));
        state.finish_dial(addr(1));
        assert!(
            state.is_punching(addr(1), now),
            "queued mark survives an unrelated dial"
        );
        state.cancel_dial(addr(1));
        assert!(!state.is_punching(addr(1), now));
    }

    #[test]
    fn introductions_expire_and_are_bounded() {
        let now = Instant::now();
        let mut state = HolepunchState::new();
        state.record_introduction(addr(1), addr(2), now);
        assert_eq!(state.introducer(addr(1), now), Some(addr(2)));
        assert_eq!(state.introducer(addr(1), now + INTRODUCTION_TTL), None);
        for port in 0..(u16::try_from(MAX_INTRODUCTIONS).unwrap() + 10) {
            state.record_introduction(addr(1000 + port), addr(2), now);
        }
        assert!(state.introductions.len() <= MAX_INTRODUCTIONS);
    }

    #[test]
    fn endpoint_validation_and_locality() {
        assert!(valid_endpoint(addr(1)));
        assert!(!valid_endpoint(addr(0)));
        for invalid in [
            "0.0.0.0:1",
            "224.0.0.1:1",
            "255.255.255.255:1",
            "[::]:1",
            "[ff02::1]:1",
        ] {
            assert!(!valid_endpoint(invalid.parse().unwrap()), "{invalid}");
        }
        for local in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.0.1",
        ] {
            assert!(is_local(local.parse().unwrap()), "{local}");
        }
        for global in ["203.0.113.7", "8.8.8.8", "2001:db8::1", "::ffff:8.8.8.8"] {
            assert!(!is_local(global.parse().unwrap()), "{global}");
        }
    }
}
