#![allow(clippy::needless_return)]

use std::{
    collections::HashMap,
    hash::Hasher,
    net::{IpAddr, SocketAddr},
    str::FromStr,
};

use bencode::ByteBufOwned;
use chrono::{DateTime, TimeDelta, Utc};
use librqbit_core::{compact_ip::CompactSocketAddr, hash_id::Id20};
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use serde::{
    Deserialize, Serialize,
    ser::{SerializeMap, SerializeStruct},
};
use siphasher::sip::SipHasher24;
use tracing::trace;

use crate::bprotocol::{AnnouncePeer, Want};

/// How long an announced peer is served after its last announce.
const PEER_TTL: TimeDelta = TimeDelta::seconds(30 * 60);
/// How often the token secret changes (BEP 5: every five minutes).
const TOKEN_ROTATION_INTERVAL: TimeDelta = TimeDelta::seconds(5 * 60);
/// Length of the issued tokens: the 64-bit SipHash-2-4 output of the IP, big-endian.
pub(crate) const TOKEN_LEN: usize = 8;
/// Older versions persisted the capacity of their token FIFO and require the field when
/// loading a file, so it is still written (with their default).
const LEGACY_MAX_REMEMBERED_TOKENS: u32 = 1000;
/// Maximum number of peers returned in one get_peers response.
const MAX_PEERS_PER_RESPONSE: usize = 20;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StorePeerError {
    #[error("announced port is zero and implied_port is not set")]
    InvalidPort,
    #[error("announce token is not valid for this address")]
    BadToken,
    #[error("peer store cannot hold any peers")]
    Full,
}

// Old versions also persisted `tokens` and `max_remembered_tokens`. Tokens are stateless
// now; those fields are ignored when loading old files and written empty / with the old
// default, so that older versions still can read what is written here.
#[derive(Serialize, Deserialize)]
struct StoredPeer {
    addr: SocketAddr,
    time: DateTime<Utc>,
}

impl StoredPeer {
    fn is_expired(&self, now: DateTime<Utc>) -> bool {
        return now - self.time >= PEER_TTL;
    }
}

#[derive(Default)]
struct Peers {
    by_info_hash: HashMap<Id20, Vec<StoredPeer>>,
    len: usize,
}

impl Peers {
    fn from_map(by_info_hash: HashMap<Id20, Vec<StoredPeer>>) -> Self {
        let len = by_info_hash.values().map(Vec::len).sum();
        return Self { by_info_hash, len };
    }

    /// Adds the peer or refreshes its timestamp. When the store is full the oldest
    /// peer is evicted, so a fresh announce is always storable.
    fn insert(
        &mut self,
        info_hash: Id20,
        addr: SocketAddr,
        now: DateTime<Utc>,
        max_peers: usize,
    ) -> Result<(), StorePeerError> {
        if let Some(existing) = self
            .by_info_hash
            .get_mut(&info_hash)
            .and_then(|peers| peers.iter_mut().find(|p| p.addr == addr))
        {
            existing.time = now;
            return Ok(());
        }
        if max_peers == 0 {
            return Err(StorePeerError::Full);
        }
        while self.len >= max_peers {
            if !self.evict_oldest() {
                break;
            }
        }
        self.by_info_hash
            .entry(info_hash)
            .or_default()
            .push(StoredPeer { addr, time: now });
        self.len += 1;
        return Ok(());
    }

    fn evict_oldest(&mut self) -> bool {
        let oldest = self
            .by_info_hash
            .iter()
            .flat_map(|(info_hash, peers)| {
                peers
                    .iter()
                    .enumerate()
                    .map(move |(index, peer)| (peer.time, *info_hash, index))
            })
            .min_by_key(|(time, _, _)| *time);
        let Some((_, info_hash, index)) = oldest else {
            return false;
        };
        if let Some(peers) = self.by_info_hash.get_mut(&info_hash) {
            peers.swap_remove(index);
            self.len -= 1;
            if peers.is_empty() {
                self.by_info_hash.remove(&info_hash);
            }
        }
        return true;
    }

    fn remove_expired(&mut self, now: DateTime<Utc>) -> usize {
        let before = self.len;
        self.by_info_hash.retain(|_, peers| {
            peers.retain(|p| !p.is_expired(now));
            !peers.is_empty()
        });
        self.len = self.by_info_hash.values().map(Vec::len).sum();
        return before - self.len;
    }
}

/// A 128-bit SipHash key. Deliberately not `Debug`: it is a secret.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct TokenKey {
    k0: u64,
    k1: u64,
}

impl TokenKey {
    fn random() -> Self {
        let mut rng = rand::rng();
        return Self {
            k0: rng.next_u64(),
            k1: rng.next_u64(),
        };
    }
}

/// Secrets for stateless announce tokens. Tokens from the current and previous secret
/// are accepted, so a token is valid for between 5 and 10 minutes.
///
/// Persisted with the peer store (like the node id) so that tokens survive a restart.
/// Must never be logged.
#[derive(Serialize, Deserialize)]
struct TokenSecrets {
    current: TokenKey,
    previous: Option<TokenKey>,
    rotated_at: DateTime<Utc>,
}

impl TokenSecrets {
    fn new(now: DateTime<Utc>) -> Self {
        return Self {
            current: TokenKey::random(),
            previous: None,
            rotated_at: now,
        };
    }

    /// Uses the saved secrets unless there are none (file of an older version) or they are
    /// too old to matter: after 10 minutes even the previous secret would have expired.
    fn restore_or_new(saved: Option<Self>, now: DateTime<Utc>) -> Self {
        return match saved {
            Some(saved) if now - saved.rotated_at < TOKEN_ROTATION_INTERVAL * 2 => saved,
            _ => Self::new(now),
        };
    }

    fn rotate_if_due(&mut self, now: DateTime<Utc>) {
        let age = now - self.rotated_at;
        if age >= TimeDelta::zero() && age < TOKEN_ROTATION_INTERVAL {
            return;
        }
        if age >= TOKEN_ROTATION_INTERVAL && age < TOKEN_ROTATION_INTERVAL * 2 {
            // Stay on the 5 minute schedule even if the rotation is triggered late, so that
            // a token never outlives its two secret periods.
            self.previous = Some(self.current);
            self.rotated_at += TOKEN_ROTATION_INTERVAL;
        } else {
            // Idle for 10 minutes or more: every older secret is too old to be accepted.
            // A backwards clock jump (negative age) keeps the tokens usable.
            self.previous = (age < TimeDelta::zero()).then_some(self.current);
            self.rotated_at = now;
        }
        self.current = TokenKey::random();
    }
}

/// Keyed SipHash-2-4 of the canonical IP bytes (BEP 5 only asks for a token that is hard
/// to guess and bound to the IP).
fn compute_token(key: &TokenKey, ip: IpAddr) -> [u8; TOKEN_LEN] {
    let mut hasher = SipHasher24::new_with_keys(key.k0, key.k1);
    match ip.to_canonical() {
        IpAddr::V4(ip) => hasher.write(&ip.octets()),
        IpAddr::V6(ip) => hasher.write(&ip.octets()),
    }
    return hasher.finish().to_be_bytes();
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    return a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0;
}

pub struct PeerStore {
    self_id: Id20,
    max_remembered_peers: u32,
    max_distance: Id20,
    secrets: Mutex<TokenSecrets>,
    peers: RwLock<Peers>,
}

impl Serialize for PeerStore {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        struct SerializePeers<'a> {
            peers: &'a HashMap<Id20, Vec<StoredPeer>>,
        }

        impl Serialize for SerializePeers<'_> {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                let mut m = serializer.serialize_map(Some(self.peers.len()))?;
                for (info_hash, peers) in self.peers.iter() {
                    m.serialize_entry(&info_hash.as_string(), peers)?;
                }
                m.end()
            }
        }

        let peers = self.peers.read();
        let secrets = self.secrets.lock();
        // Everything an older version requires is written in its old shape (`tokens` is
        // empty), `token_secrets` is new and ignored by those versions.
        let mut s = serializer.serialize_struct("PeerStore", 8)?;
        s.serialize_field("self_id", &self.self_id.as_string())?;
        s.serialize_field("max_remembered_tokens", &LEGACY_MAX_REMEMBERED_TOKENS)?;
        s.serialize_field("max_remembered_peers", &self.max_remembered_peers)?;
        s.serialize_field("max_distance", &self.max_distance.as_string())?;
        s.serialize_field("tokens", &[(); 0][..])?;
        s.serialize_field(
            "peers",
            &SerializePeers {
                peers: &peers.by_info_hash,
            },
        )?;
        s.serialize_field("peers_len", &peers.len)?;
        s.serialize_field("token_secrets", &*secrets)?;
        s.end()
    }
}

/// The persisted form of a [`PeerStore`], before the clock is applied to it.
#[derive(Deserialize)]
struct PersistedPeerStore {
    self_id: Id20,
    max_remembered_peers: u32,
    max_distance: Id20,
    peers: HashMap<Id20, Vec<StoredPeer>>,
    // Unknown fields (the old `tokens`, `max_remembered_tokens`, `peers_len`) are ignored.
    // Files of older versions have no secrets.
    #[serde(default)]
    token_secrets: Option<TokenSecrets>,
}

impl PersistedPeerStore {
    fn into_store_at(self, now: DateTime<Utc>) -> PeerStore {
        return PeerStore {
            self_id: self.self_id,
            max_remembered_peers: self.max_remembered_peers,
            max_distance: self.max_distance,
            secrets: Mutex::new(TokenSecrets::restore_or_new(self.token_secrets, now)),
            peers: RwLock::new(Peers::from_map(self.peers)),
        };
    }
}

impl<'de> Deserialize<'de> for PeerStore {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        return PersistedPeerStore::deserialize(deserializer)
            .map(|persisted| persisted.into_store_at(Utc::now()));
    }
}

impl PeerStore {
    pub fn new(self_id: Id20) -> Self {
        return Self::new_at(self_id, Utc::now());
    }

    pub(crate) fn new_at(self_id: Id20, now: DateTime<Utc>) -> Self {
        return Self {
            self_id,
            max_remembered_peers: 1000,
            max_distance: Id20::from_str("00000fffffffffffffffffffffffffffffffffff").unwrap(),
            secrets: Mutex::new(TokenSecrets::new(now)),
            peers: RwLock::new(Peers::default()),
        };
    }

    /// Number of stored (not yet garbage collected) peers.
    pub fn peers_len(&self) -> usize {
        return self.peers.read().len;
    }

    /// A stateless token bound to the IP address only: SipHash-2-4 of the IP under the
    /// current secret key.
    pub fn gen_token_for(&self, ip: IpAddr) -> [u8; TOKEN_LEN] {
        return self.gen_token_for_at(ip, Utc::now());
    }

    pub(crate) fn gen_token_for_at(&self, ip: IpAddr, now: DateTime<Utc>) -> [u8; TOKEN_LEN] {
        let mut secrets = self.secrets.lock();
        secrets.rotate_if_due(now);
        return compute_token(&secrets.current, ip);
    }

    fn is_valid_token(&self, ip: IpAddr, token: &[u8], now: DateTime<Utc>) -> bool {
        let mut secrets = self.secrets.lock();
        secrets.rotate_if_due(now);
        let current = compute_token(&secrets.current, ip);
        let previous = secrets.previous.map(|secret| compute_token(&secret, ip));
        // Evaluate both so the time does not depend on which one matched.
        let current_ok = constant_time_eq(&current, token);
        let previous_ok = previous.is_some_and(|previous| constant_time_eq(&previous, token));
        return current_ok | previous_ok;
    }

    pub fn store_peer(
        &self,
        announce: &AnnouncePeer<ByteBufOwned>,
        addr: SocketAddr,
    ) -> Result<(), StorePeerError> {
        return self.store_peer_at(announce, addr, Utc::now());
    }

    pub(crate) fn store_peer_at(
        &self,
        announce: &AnnouncePeer<ByteBufOwned>,
        mut addr: SocketAddr,
        now: DateTime<Utc>,
    ) -> Result<(), StorePeerError> {
        if announce.implied_port == 0 && announce.port == 0 {
            return Err(StorePeerError::InvalidPort);
        }
        if !self.is_valid_token(addr.ip(), announce.token.as_ref(), now) {
            trace!("peer store: invalid token for {}", addr.ip());
            return Err(StorePeerError::BadToken);
        }
        if announce.implied_port == 0 {
            addr.set_port(announce.port);
        }
        return self.peers.write().insert(
            announce.info_hash,
            addr,
            now,
            self.max_remembered_peers as usize,
        );
    }

    pub fn get_for_info_hash(&self, info_hash: Id20, want: Want) -> Vec<CompactSocketAddr> {
        return self.get_for_info_hash_at(info_hash, want, Utc::now());
    }

    /// Never returns peers whose TTL has elapsed, even if they were not collected yet.
    pub(crate) fn get_for_info_hash_at(
        &self,
        info_hash: Id20,
        want: Want,
        now: DateTime<Utc>,
    ) -> Vec<CompactSocketAddr> {
        let peers = self.peers.read();
        let Some(stored_peers) = peers.by_info_hash.get(&info_hash) else {
            return Vec::new();
        };
        return stored_peers
            .iter()
            .filter(|p| !p.is_expired(now))
            .filter(|p| {
                matches!(
                    (p.addr, want),
                    (SocketAddr::V6(..), Want::V6 | Want::Both)
                        | (SocketAddr::V4(..), Want::V4 | Want::Both)
                )
            })
            .take(MAX_PEERS_PER_RESPONSE)
            .map(|p| p.addr.into())
            .collect();
    }

    /// Removes expired peers, returns how many were removed.
    pub fn garbage_collect_peers(&self) -> usize {
        return self.garbage_collect_peers_at(Utc::now());
    }

    pub(crate) fn garbage_collect_peers_at(&self, now: DateTime<Utc>) -> usize {
        return self.peers.write().remove_expired(now);
    }

    /// Periodic maintenance: rotates the token secret and drops expired peers.
    pub fn maintain(&self) -> usize {
        return self.maintain_at(Utc::now());
    }

    pub(crate) fn maintain_at(&self, now: DateTime<Utc>) -> usize {
        self.secrets.lock().rotate_if_due(now);
        return self.garbage_collect_peers_at(now);
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn minutes(minutes: i64) -> TimeDelta {
        return TimeDelta::minutes(minutes);
    }

    fn t0() -> DateTime<Utc> {
        return DateTime::from_timestamp(1_700_000_000, 0).unwrap();
    }

    fn id(byte: u8) -> Id20 {
        return Id20::new([byte; 20]);
    }

    fn addr(last: u8, port: u16) -> SocketAddr {
        return SocketAddr::new(Ipv4Addr::new(192, 0, 2, last).into(), port);
    }

    fn announce(info_hash: Id20, port: u16, token: &[u8]) -> AnnouncePeer<ByteBufOwned> {
        return AnnouncePeer {
            id: id(9),
            implied_port: 0,
            info_hash,
            port,
            token: ByteBufOwned::from(token),
        };
    }

    /// Announces `source`'s port 6881 with a freshly issued token.
    fn announce_at(
        store: &PeerStore,
        info_hash: Id20,
        source: SocketAddr,
        now: DateTime<Utc>,
    ) -> Result<(), StorePeerError> {
        let token = store.gen_token_for_at(source.ip(), now);
        return store.store_peer_at(&announce(info_hash, source.port(), &token), source, now);
    }

    fn peers_of(store: &PeerStore, info_hash: Id20, now: DateTime<Utc>) -> Vec<SocketAddr> {
        return store
            .get_for_info_hash_at(info_hash, Want::Both, now)
            .into_iter()
            .map(|p| p.0)
            .collect();
    }

    #[test]
    fn peers_expire_after_ttl_even_before_garbage_collection() {
        let store = PeerStore::new_at(id(1), t0());
        announce_at(&store, id(2), addr(1, 6881), t0()).unwrap();
        assert_eq!(peers_of(&store, id(2), t0()), vec![addr(1, 6881)]);
        assert_eq!(
            peers_of(&store, id(2), t0() + minutes(29)),
            vec![addr(1, 6881)]
        );
        assert!(peers_of(&store, id(2), t0() + minutes(30)).is_empty());
        // Not collected yet, but not served.
        assert_eq!(store.peers_len(), 1);
    }

    #[test]
    fn reannounce_from_same_addr_refreshes_ttl_without_duplicating() {
        let store = PeerStore::new_at(id(1), t0());
        announce_at(&store, id(2), addr(1, 6881), t0()).unwrap();
        announce_at(&store, id(2), addr(1, 6881), t0() + minutes(20)).unwrap();
        assert_eq!(store.peers_len(), 1);
        assert_eq!(
            peers_of(&store, id(2), t0() + minutes(40)),
            vec![addr(1, 6881)]
        );
        assert!(peers_of(&store, id(2), t0() + minutes(51)).is_empty());
    }

    #[test]
    fn garbage_collection_removes_only_expired_peers_and_keeps_len_consistent() {
        let store = PeerStore::new_at(id(1), t0());
        announce_at(&store, id(2), addr(1, 6881), t0()).unwrap();
        announce_at(&store, id(2), addr(2, 6881), t0() + minutes(20)).unwrap();
        announce_at(&store, id(3), addr(3, 6881), t0()).unwrap();
        assert_eq!(store.peers_len(), 3);
        assert_eq!(store.garbage_collect_peers_at(t0() + minutes(29)), 0);
        assert_eq!(store.peers_len(), 3);
        assert_eq!(store.garbage_collect_peers_at(t0() + minutes(31)), 2);
        assert_eq!(store.peers_len(), 1);
        assert_eq!(
            peers_of(&store, id(2), t0() + minutes(31)),
            vec![addr(2, 6881)]
        );
        assert!(!store.peers.read().by_info_hash.contains_key(&id(3)));
        assert_eq!(store.maintain_at(t0() + minutes(51)), 1);
        assert_eq!(store.peers_len(), 0);
        assert!(store.peers.read().by_info_hash.is_empty());
    }

    #[test]
    fn full_store_evicts_the_oldest_peer_instead_of_refusing() {
        let mut store = PeerStore::new_at(id(1), t0());
        store.max_remembered_peers = 3;
        announce_at(&store, id(2), addr(1, 6881), t0()).unwrap();
        announce_at(&store, id(3), addr(2, 6881), t0() + minutes(1)).unwrap();
        announce_at(&store, id(2), addr(3, 6881), t0() + minutes(2)).unwrap();
        assert_eq!(store.peers_len(), 3);

        // Refreshing the oldest makes it the youngest.
        announce_at(&store, id(2), addr(1, 6881), t0() + minutes(3)).unwrap();
        assert_eq!(store.peers_len(), 3);

        // The oldest is now addr(2), the only peer of id(3).
        announce_at(&store, id(4), addr(4, 6881), t0() + minutes(4)).unwrap();
        assert_eq!(store.peers_len(), 3);
        assert!(peers_of(&store, id(3), t0() + minutes(4)).is_empty());
        assert!(!store.peers.read().by_info_hash.contains_key(&id(3)));
        assert_eq!(
            peers_of(&store, id(4), t0() + minutes(4)),
            vec![addr(4, 6881)]
        );
        assert_eq!(peers_of(&store, id(2), t0() + minutes(4)).len(), 2);

        // Keeps working indefinitely and the counter always matches the contents.
        for i in 0..50u16 {
            announce_at(
                &store,
                id(5),
                addr(10, 7000 + i),
                t0() + minutes(5) + TimeDelta::seconds(i.into()),
            )
            .unwrap();
            let actual: usize = store.peers.read().by_info_hash.values().map(Vec::len).sum();
            assert_eq!(store.peers_len(), actual);
            assert!(actual <= 3);
        }
    }

    #[test]
    fn zero_capacity_store_reports_full() {
        let mut store = PeerStore::new_at(id(1), t0());
        store.max_remembered_peers = 0;
        assert_eq!(
            announce_at(&store, id(2), addr(1, 6881), t0()),
            Err(StorePeerError::Full)
        );
    }

    #[test]
    fn announce_with_zero_port_is_rejected_unless_port_is_implied() {
        let store = PeerStore::new_at(id(1), t0());
        let source = addr(1, 5555);
        let token = store.gen_token_for_at(source.ip(), t0());
        assert_eq!(
            store.store_peer_at(&announce(id(2), 0, &token), source, t0()),
            Err(StorePeerError::InvalidPort)
        );
        let mut implied = announce(id(2), 0, &token);
        implied.implied_port = 1;
        store.store_peer_at(&implied, source, t0()).unwrap();
        assert_eq!(peers_of(&store, id(2), t0()), vec![source]);
    }

    #[test]
    fn token_is_valid_at_issue_time_and_nine_minutes_but_not_at_eleven() {
        let store = PeerStore::new_at(id(1), t0());
        let source = addr(1, 6881);
        let token = store.gen_token_for_at(source.ip(), t0());
        assert_eq!(token.len(), TOKEN_LEN);
        for (offset, ok) in [(0, true), (4, true), (9, true), (11, false)] {
            let result = store.store_peer_at(
                &announce(id(2), 6881, &token),
                source,
                t0() + minutes(offset),
            );
            assert_eq!(result.is_ok(), ok, "offset {offset} min");
            if !ok {
                assert_eq!(result, Err(StorePeerError::BadToken));
            }
        }
    }

    #[test]
    fn token_is_bound_to_ip_but_not_to_port_or_node_id() {
        let store = PeerStore::new_at(id(1), t0());
        let token = store.gen_token_for_at(addr(1, 6881).ip(), t0());
        // Same IP, other port (and other node id): valid.
        let mut other_node = announce(id(2), 7777, &token);
        other_node.id = id(0x42);
        store
            .store_peer_at(&other_node, addr(1, 40000), t0())
            .unwrap();
        // Another IP: invalid.
        assert_eq!(
            store.store_peer_at(&announce(id(2), 6881, &token), addr(2, 6881), t0()),
            Err(StorePeerError::BadToken)
        );
        // IPv4-mapped IPv6 is the same address as the IPv4 one.
        let mapped = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped().into(), 1234);
        store
            .store_peer_at(&announce(id(2), 6881, &token), mapped, t0())
            .unwrap();
        // Garbage tokens: wrong content, wrong length, empty.
        let too_long = [token.as_slice(), &[0]].concat();
        let bad_tokens: [&[u8]; 4] = [&[0u8; TOKEN_LEN], &token[..4], &[], &too_long];
        for bad in bad_tokens {
            assert_eq!(
                store.store_peer_at(&announce(id(2), 6881, bad), addr(1, 6881), t0()),
                Err(StorePeerError::BadToken)
            );
        }
        // IPv6 works too and differs from IPv4.
        let v6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 6881);
        let v6_token = store.gen_token_for_at(v6.ip(), t0());
        assert_ne!(v6_token, token);
        store
            .store_peer_at(&announce(id(2), 6881, &v6_token), v6, t0())
            .unwrap();
    }

    #[test]
    fn token_survives_exactly_one_rotation() {
        let store = PeerStore::new_at(id(1), t0());
        let source = addr(1, 6881);
        let old = store.gen_token_for_at(source.ip(), t0());
        // The secret rotates at the 5 minute mark; tokens of the new secret differ.
        let new = store.gen_token_for_at(source.ip(), t0() + minutes(6));
        assert_ne!(old, new);
        assert!(
            store
                .store_peer_at(&announce(id(2), 6881, &old), source, t0() + minutes(6))
                .is_ok()
        );
        assert!(
            store
                .store_peer_at(&announce(id(2), 6881, &new), source, t0() + minutes(6))
                .is_ok()
        );
        // A second rotation drops the oldest secret.
        assert_eq!(
            store.store_peer_at(&announce(id(2), 6881, &old), source, t0() + minutes(11)),
            Err(StorePeerError::BadToken)
        );
        assert!(
            store
                .store_peer_at(&announce(id(2), 6881, &new), source, t0() + minutes(11))
                .is_ok()
        );
    }

    #[test]
    fn periodic_maintenance_rotates_secrets_without_traffic() {
        let store = PeerStore::new_at(id(1), t0());
        let source = addr(1, 6881);
        let old = store.gen_token_for_at(source.ip(), t0());
        for minute in 1..=6 {
            store.maintain_at(t0() + minutes(minute));
        }
        // Still valid after one rotation done by maintenance only.
        assert!(
            store
                .store_peer_at(&announce(id(2), 6881, &old), source, t0() + minutes(6))
                .is_ok()
        );
        for minute in 7..=11 {
            store.maintain_at(t0() + minutes(minute));
        }
        assert_eq!(
            store.store_peer_at(&announce(id(2), 6881, &old), source, t0() + minutes(11)),
            Err(StorePeerError::BadToken)
        );
    }

    #[test]
    fn long_idle_period_invalidates_all_older_tokens() {
        let store = PeerStore::new_at(id(1), t0());
        let source = addr(1, 6881);
        let old = store.gen_token_for_at(source.ip(), t0());
        assert_eq!(
            store.store_peer_at(&announce(id(2), 6881, &old), source, t0() + minutes(60)),
            Err(StorePeerError::BadToken)
        );
    }

    #[test]
    fn token_is_stable_within_a_secret_period() {
        let store = PeerStore::new_at(id(1), t0());
        let ip = addr(1, 1).ip();
        assert_eq!(
            store.gen_token_for_at(ip, t0()),
            store.gen_token_for_at(ip, t0() + minutes(4))
        );
    }

    const OLD_FORMAT_FILE: &str = r#"{
        "self_id": "0101010101010101010101010101010101010101",
        "max_remembered_tokens": 1000,
        "max_remembered_peers": 1000,
        "max_distance": "00000fffffffffffffffffffffffffffffffffff",
        "tokens": [
            {"token": [1, 2, 3, 4], "node_id": "0909090909090909090909090909090909090909", "addr": "192.0.2.1:6881"}
        ],
        "peers": {
            "0202020202020202020202020202020202020202": [
                {"addr": "192.0.2.1:6881", "time": "2023-11-14T22:13:20Z"},
                {"addr": "[2001:db8::1]:6881", "time": "2023-11-14T22:13:20.123456789Z"}
            ]
        },
        "peers_len": 2
    }"#;

    #[test]
    fn old_persisted_format_with_tokens_still_loads() {
        let store: PeerStore = serde_json::from_str(OLD_FORMAT_FILE).unwrap();
        assert_eq!(store.peers_len(), 2);
        let stored = DateTime::parse_from_rfc3339("2023-11-14T22:13:20Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(peers_of(&store, id(2), stored).len(), 2);
        // They are old by now and expire like any other.
        assert!(peers_of(&store, id(2), stored + minutes(31)).is_empty());
        assert_eq!(store.garbage_collect_peers_at(stored + minutes(31)), 2);
        assert_eq!(store.peers_len(), 0);
        // The old token is not honoured anymore, and new ones work.
        let source = addr(1, 6881);
        assert_eq!(
            store.store_peer_at(&announce(id(2), 6881, &[1, 2, 3, 4]), source, Utc::now()),
            Err(StorePeerError::BadToken)
        );
        let token = store.gen_token_for(source.ip());
        store
            .store_peer(&announce(id(2), 6881, &token), source)
            .unwrap();
    }

    /// A copy of the `PeerStore` deserializer of the version before stateless tokens
    /// (0964ce0d), reduced to its field types. It has no `deny_unknown_fields`.
    mod old_version {
        use std::{collections::VecDeque, net::SocketAddr};

        use chrono::{DateTime, Utc};
        use librqbit_core::hash_id::Id20;
        use serde::Deserialize;

        #[derive(Deserialize)]
        #[allow(dead_code)]
        pub struct StoredToken {
            pub token: [u8; 4],
            pub node_id: Id20,
            pub addr: SocketAddr,
        }

        #[derive(Deserialize)]
        #[allow(dead_code)]
        pub struct StoredPeer {
            pub addr: SocketAddr,
            pub time: DateTime<Utc>,
        }

        #[derive(Deserialize)]
        #[allow(dead_code)]
        pub struct Tmp {
            pub self_id: Id20,
            pub max_remembered_tokens: u32,
            pub max_remembered_peers: u32,
            pub max_distance: Id20,
            pub tokens: VecDeque<StoredToken>,
            pub peers: dashmap::DashMap<Id20, Vec<StoredPeer>>,
        }
    }

    fn reload_at(store: &PeerStore, now: DateTime<Utc>) -> PeerStore {
        let json = serde_json::to_string(store).unwrap();
        return serde_json::from_str::<PersistedPeerStore>(&json)
            .unwrap()
            .into_store_at(now);
    }

    #[test]
    fn serialization_roundtrips_peers() {
        let store = PeerStore::new_at(id(1), t0());
        announce_at(&store, id(2), addr(1, 6881), t0()).unwrap();
        announce_at(&store, id(3), addr(2, 6881), t0()).unwrap();
        let json = serde_json::to_string(&store).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["peers_len"], 2);
        let loaded = reload_at(&store, t0());
        assert_eq!(loaded.peers_len(), 2);
        assert_eq!(peers_of(&loaded, id(2), t0()), vec![addr(1, 6881)]);
        assert_eq!(peers_of(&loaded, id(3), t0()), vec![addr(2, 6881)]);
    }

    #[test]
    fn written_file_is_readable_by_the_previous_version() {
        let store = PeerStore::new_at(id(1), t0());
        announce_at(&store, id(2), addr(1, 6881), t0()).unwrap();
        announce_at(&store, id(2), addr(2, 6882), t0()).unwrap();
        announce_at(&store, id(3), addr(3, 6881), t0()).unwrap();
        let json = serde_json::to_string(&store).unwrap();

        let old: old_version::Tmp = serde_json::from_str(&json).unwrap();
        assert_eq!(old.self_id, id(1));
        assert_eq!(old.max_remembered_peers, 1000);
        assert_eq!(old.max_remembered_tokens, 1000);
        assert_eq!(
            old.max_distance,
            Id20::from_str("00000fffffffffffffffffffffffffffffffffff").unwrap()
        );
        assert!(old.tokens.is_empty());
        assert_eq!(old.peers.len(), 2);
        let mut got: Vec<_> = old
            .peers
            .get(&id(2))
            .unwrap()
            .iter()
            .map(|p| p.addr)
            .collect();
        got.sort();
        assert_eq!(got, vec![addr(1, 6881), addr(2, 6882)]);
        assert_eq!(old.peers.get(&id(3)).unwrap()[0].addr, addr(3, 6881));
        assert_eq!(old.peers.get(&id(3)).unwrap()[0].time, t0());

        // Sanity check of the vendored copy: it really needs `tokens`.
        let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
        value.as_object_mut().unwrap().remove("tokens");
        assert!(serde_json::from_value::<old_version::Tmp>(value).is_err());
    }

    #[test]
    fn token_secrets_are_persisted_in_an_optional_field() {
        let store = PeerStore::new_at(id(1), t0());
        let json = serde_json::to_string(&store).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let secrets = &value["token_secrets"];
        assert!(secrets["current"]["k0"].is_u64());
        assert!(secrets["current"]["k1"].is_u64());
        assert!(secrets["previous"].is_null());
        assert!(secrets["rotated_at"].is_string());
        // Without the field (older files) the store still loads.
        let mut value = value;
        value.as_object_mut().unwrap().remove("token_secrets");
        let loaded: PeerStore = serde_json::from_value(value).unwrap();
        assert_eq!(loaded.peers_len(), 0);
    }

    #[test]
    fn token_issued_before_a_restart_is_valid_after_it() {
        let store = PeerStore::new_at(id(1), t0());
        let source = addr(1, 6881);
        let token = store.gen_token_for_at(source.ip(), t0());
        let restarted = reload_at(&store, t0() + minutes(2));
        // Same token with the restored secret.
        assert_eq!(
            restarted.gen_token_for_at(source.ip(), t0() + minutes(2)),
            token
        );
        for offset in [2, 4, 7, 9] {
            let restarted = reload_at(&store, t0() + minutes(2));
            assert!(
                restarted
                    .store_peer_at(
                        &announce(id(2), 6881, &token),
                        source,
                        t0() + minutes(offset)
                    )
                    .is_ok(),
                "offset {offset} min"
            );
        }
        // The normal window is kept: invalid after 10 minutes since issue.
        assert_eq!(
            reload_at(&store, t0() + minutes(2)).store_peer_at(
                &announce(id(2), 6881, &token),
                source,
                t0() + minutes(11)
            ),
            Err(StorePeerError::BadToken)
        );
    }

    #[test]
    fn rotation_schedule_continues_from_the_restored_time() {
        let store = PeerStore::new_at(id(1), t0());
        let source = addr(1, 6881);
        let token = store.gen_token_for_at(source.ip(), t0());
        // Restart 6 minutes in: the secret is already rotated once while loading.
        let restarted = reload_at(&store, t0() + minutes(6));
        let new = restarted.gen_token_for_at(source.ip(), t0() + minutes(6));
        assert_ne!(new, token);
        assert!(
            restarted
                .store_peer_at(&announce(id(2), 6881, &token), source, t0() + minutes(6))
                .is_ok()
        );
        // The next rotation is at 10 minutes (not 6 + 5): the old token dies there.
        assert_eq!(
            restarted.store_peer_at(&announce(id(2), 6881, &token), source, t0() + minutes(10)),
            Err(StorePeerError::BadToken)
        );
        assert!(
            restarted
                .store_peer_at(&announce(id(2), 6881, &new), source, t0() + minutes(10))
                .is_ok()
        );
    }

    #[test]
    fn secrets_older_than_ten_minutes_are_regenerated_on_load() {
        let store = PeerStore::new_at(id(1), t0());
        let source = addr(1, 6881);
        let token = store.gen_token_for_at(source.ip(), t0());
        // Still within the window just before 10 minutes.
        let restarted = reload_at(&store, t0() + minutes(9));
        assert!(
            restarted
                .store_peer_at(&announce(id(2), 6881, &token), source, t0() + minutes(9))
                .is_ok()
        );
        let restarted = reload_at(&store, t0() + minutes(10));
        assert_eq!(
            restarted.store_peer_at(&announce(id(2), 6881, &token), source, t0() + minutes(10)),
            Err(StorePeerError::BadToken)
        );
        assert_ne!(
            restarted.gen_token_for_at(source.ip(), t0() + minutes(10)),
            token
        );
        // The fresh secrets work normally.
        announce_at(&restarted, id(2), source, t0() + minutes(10)).unwrap();
    }

    #[test]
    fn reloaded_store_keeps_both_secrets() {
        let store = PeerStore::new_at(id(1), t0());
        let source = addr(1, 6881);
        let old = store.gen_token_for_at(source.ip(), t0());
        let new = store.gen_token_for_at(source.ip(), t0() + minutes(6));
        let restarted = reload_at(&store, t0() + minutes(7));
        for token in [old, new] {
            assert!(
                restarted
                    .store_peer_at(&announce(id(2), 6881, &token), source, t0() + minutes(7))
                    .is_ok()
            );
        }
    }

    #[test]
    fn peers_keep_expiring_after_a_reload() {
        let store = PeerStore::new_at(id(1), t0());
        announce_at(&store, id(2), addr(1, 6881), t0()).unwrap();
        let loaded = reload_at(&store, t0() + minutes(29));
        assert_eq!(peers_of(&loaded, id(2), t0() + minutes(29)).len(), 1);
        assert!(peers_of(&loaded, id(2), t0() + minutes(30)).is_empty());
        assert_eq!(loaded.garbage_collect_peers_at(t0() + minutes(31)), 1);
    }
}
