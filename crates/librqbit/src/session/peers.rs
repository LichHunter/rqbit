use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use dht::Id20;
use futures::{Stream, StreamExt, stream::BoxStream};
use librqbit_core::info_hash::InfoHashes;
use tracing::trace;
use tracker_comms::{
    TrackerComms, TrackerControl, TrackerExternalAddress, TrackerMessage, TrackerPolicy, TrackerSet,
};

use super::Session;
use crate::{
    local_address::LocalAddressSources,
    merge_streams::merge_streams,
    session::TorrentIdOrHash,
    torrent_state::ManagedTorrent,
    type_aliases::{PeerStream, SwarmPeer},
};

/// How many external address observations from trackers are remembered.
const MAX_TRACKER_EXTERNAL_ADDRESSES: usize = 1024;

pub(super) fn merge_two_optional_streams<T>(
    s1: Option<impl Stream<Item = T> + Unpin + Send + 'static>,
    s2: Option<impl Stream<Item = T> + Unpin + Send + 'static>,
) -> Option<BoxStream<'static, T>> {
    match (s1, s2) {
        (Some(s1), None) => Some(Box::pin(s1)),
        (None, Some(s2)) => Some(Box::pin(s2)),
        (Some(s1), Some(s2)) => Some(Box::pin(merge_streams(s1, s2))),
        (None, None) => None,
    }
}

impl Session {
    pub fn make_peer_rx_managed_torrent(
        self: &Arc<Self>,
        t: &Arc<ManagedTorrent>,
        announce: bool,
    ) -> Option<PeerStream> {
        let is_private = t.with_metadata(|m| m.private).unwrap_or(false);
        self.make_peer_rx(
            t.info_hash(),
            t.info_hashes(),
            t.shared().trackers.iter().cloned().collect(),
            announce,
            t.shared().options.force_tracker_interval,
            t.shared().options.initial_peers.clone(),
            is_private,
        )
    }

    // Get a peer stream from DHT, LSD and trackers.
    //
    // `key` is the session key of the torrent (its primary id). Every protocol id of
    // `info_hashes` is a swarm of its own (BEP 52: a hybrid has two), with its own announcers
    // and lookups. Each peer is tagged with the id it was found under. Private torrents use
    // trackers only (BEP 27), under each of their ids.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn make_peer_rx(
        self: &Arc<Self>,
        key: Id20,
        info_hashes: InfoHashes,
        trackers: Vec<url::Url>,
        announce: bool,
        force_tracker_interval: Option<Duration>,
        initial_peers: Vec<SocketAddr>,
        is_private: bool,
    ) -> Option<PeerStream> {
        let mut tiers = self
            .tracker_tiers
            .read()
            .get(&key)
            .cloned()
            .unwrap_or_else(|| vec![trackers]);
        if self.disable_trackers || self.disabled_torrent_trackers.read().contains(&key) {
            tiers.clear();
        } else if !is_private {
            tiers.push(self.trackers.iter().cloned().collect());
        }

        let mut peer_rx: Option<PeerStream> = None;
        let mut controls = Vec::new();
        let swarms = info_hashes.protocol_ids();
        // All ids of the torrent are registered with local discovery at once, so that they go out
        // in the same first multicast instead of the later ones waiting for the next send slot.
        let announce_port = if announce { self.announce_port } else { None };
        let mut lsd_streams = match (&self.lsd, is_private) {
            (Some(lsd), false) => lsd.announce_all(&swarms, announce_port),
            _ => Vec::new(),
        }
        .into_iter();
        for swarm in swarms {
            let tag = move |addr: SocketAddr| SwarmPeer { addr, swarm };
            let dht_rx: Option<PeerStream> = if is_private {
                None
            } else if let Some(coordinator) = &self.dht_coordinator {
                Some(coordinator.get_peers(swarm, announce_port).map(tag).boxed())
            } else {
                self.dht
                    .as_ref()
                    .map(|dht| dht.get_peers(swarm, announce_port).map(tag).boxed())
            };

            let lsd_rx: Option<PeerStream> = lsd_streams.next().map(|rx| rx.map(tag).boxed());

            let tracker_rx = self
                .make_tracker_rx(
                    key,
                    swarm,
                    tiers.clone(),
                    force_tracker_interval,
                    is_private,
                )
                .map(|(rx, control)| {
                    controls.push(control);
                    return rx;
                });

            peer_rx = merge_two_optional_streams(
                merge_two_optional_streams(peer_rx, merge_two_optional_streams(dht_rx, tracker_rx)),
                lsd_rx,
            );
        }
        if !controls.is_empty() {
            self.tracker_controls.write().insert(key, controls);
        }

        let initial_peers_rx: Option<PeerStream> = if is_private || initial_peers.is_empty() {
            None
        } else {
            // Peers we were given are not from a swarm: they are dialled like the peers of the
            // primary id (a hybrid offers its upgrade to them).
            Some(
                futures::stream::iter(initial_peers)
                    .map(move |addr| SwarmPeer { addr, swarm: key })
                    .boxed(),
            )
        };
        return merge_two_optional_streams(peer_rx, initial_peers_rx);
    }

    /// The announcer of the torrent `key` under the protocol id `swarm`, and its peers.
    fn make_tracker_rx(
        self: &Arc<Self>,
        key: Id20,
        swarm: Id20,
        tiers: Vec<Vec<url::Url>>,
        force_tracker_interval: Option<Duration>,
        is_private: bool,
    ) -> Option<(PeerStream, TrackerControl)> {
        // The stats are the torrent's, the same under every id.
        let tracker_rx_stats = PeerRxTorrentInfo {
            info_hash: key,
            session: Arc::downgrade(self),
        };
        let (messages, control) = TrackerComms::start_managed_with_client(
            swarm,
            self.peer_id,
            TrackerSet::new(
                tiers,
                if is_private {
                    TrackerPolicy::Private
                } else {
                    TrackerPolicy::Public
                },
            ),
            Box::new(tracker_rx_stats),
            force_tracker_interval,
            self.announce_port()
                .or_else(|| self.listen_addr.map(|address| address.port()))
                .unwrap_or(4240),
            self.tracker_client.clone(),
        )?;
        let session = Arc::downgrade(self);
        let peers = messages
            .filter_map(move |message| {
                let session = session.clone();
                async move {
                    let session = session.upgrade()?;
                    session.handle_tracker_message(message, key, swarm, is_private)
                }
            })
            .boxed();
        return Some((peers, control));
    }

    fn handle_tracker_message(
        &self,
        message: TrackerMessage,
        key: Id20,
        swarm: Id20,
        is_private: bool,
    ) -> Option<SwarmPeer> {
        match message {
            TrackerMessage::ExternalIp(observation) => {
                self.record_tracker_external_address(observation);
                None
            }
            TrackerMessage::TrackerChanged(_) => {
                if is_private {
                    self.retire_private_tracker_peers(key);
                }
                None
            }
            TrackerMessage::Peer(peer) => {
                if is_private {
                    self.private_tracker_peers
                        .write()
                        .entry(key)
                        .or_default()
                        .insert(peer);
                }
                Some(SwarmPeer { addr: peer, swarm })
            }
        }
    }

    fn record_tracker_external_address(&self, observation: TrackerExternalAddress) {
        let mut observations = self.tracker_external_addresses.write();
        observations.retain(|previous| {
            previous.info_hash != observation.info_hash
                || previous.tracker != observation.tracker
                || previous.source != observation.source
        });
        if observations.len() >= MAX_TRACKER_EXTERNAL_ADDRESSES {
            observations.remove(0);
        }
        observations.push(observation);
        drop(observations);
        self.local_addresses.invalidate();
    }

    /// A hybrid's two announcers are independent: one switching trackers also drops what the
    /// other found, which it finds again on its next announce.
    fn retire_private_tracker_peers(&self, key: Id20) {
        self.private_tracker_peers
            .write()
            .insert(key, HashSet::new());
        if let Some(handle) = self.get(TorrentIdOrHash::Hash(key))
            && let Some(live) = handle.live()
        {
            live.retire_private_tracker_peers();
        }
    }

    /// Records the address `reporter` claims to see us as (BEP 10 `yourip`).
    pub(crate) fn record_yourip(&self, reporter: IpAddr, reported: IpAddr) {
        self.local_addresses
            .record_yourip(reporter, reported, Instant::now());
    }

    /// The local address a peer at `remote` sees us as, for BEP 40 priority.
    /// See `local_address` for the precedence. Cached briefly per family and
    /// remote scope.
    pub(crate) fn local_address_seen_by(&self, remote: IpAddr) -> Option<IpAddr> {
        return self
            .local_addresses
            .resolve(remote, Instant::now(), || LocalAddressSources {
                routed: self.connector.routed_local_ip(remote),
                tracker: self
                    .tracker_external_addresses
                    .read()
                    .iter()
                    .map(|observation| observation.address)
                    .collect(),
                dht: self
                    .get_dht_nodes()
                    .iter()
                    .filter_map(|node| node.observed_external_address())
                    .collect(),
                listen: self.listen_addr.map(|address| address.ip()),
            });
    }

    pub fn tracker_external_addresses(&self) -> Vec<TrackerExternalAddress> {
        return self.tracker_external_addresses.read().clone();
    }

    pub(crate) fn private_peer_allowed(&self, info_hash: Id20, peer: SocketAddr) -> bool {
        return self
            .private_tracker_peers
            .read()
            .get(&info_hash)
            .is_none_or(|peers| peers.contains(&peer));
    }

    /// Move the per-torrent state a magnet being resolved has under `old` to `new`, and stop
    /// its tracker announcer (the next one is made for `new`).
    pub(super) async fn rekey_unmanaged_torrent(&self, old: Id20, new: Id20) {
        let tiers = self.tracker_tiers.write().remove(&old);
        if let Some(tiers) = tiers {
            self.tracker_tiers.write().insert(new, tiers);
        }
        let trackers_disabled = self.disabled_torrent_trackers.write().remove(&old);
        if trackers_disabled {
            self.disabled_torrent_trackers.write().insert(new);
        }
        self.private_tracker_peers.write().remove(&old);
        self.stop_tracker_controls(&old).await;
    }

    /// Stop the announcers of the torrent with the session key `key`, with the `stopped` event
    /// on each (a hybrid announces under both of its ids), and wait for them.
    pub(super) async fn stop_tracker_controls(&self, key: &Id20) {
        let controls = self.tracker_controls.write().remove(key);
        if let Some(controls) = controls {
            futures::future::join_all(controls.iter().map(TrackerControl::stop)).await;
        }
    }
}

// Ad adapter for converting stats into the format that tracker_comms accepts.
struct PeerRxTorrentInfo {
    info_hash: Id20,
    session: std::sync::Weak<Session>,
}

impl tracker_comms::TorrentStatsProvider for PeerRxTorrentInfo {
    fn is_partial_seed(&self) -> bool {
        return self
            .session
            .upgrade()
            .and_then(|session| session.get(TorrentIdOrHash::Hash(self.info_hash)))
            .and_then(|handle| handle.live())
            .is_some_and(|live| live.is_partial_seed());
    }

    fn downloaded_in_session(&self) -> bool {
        return self
            .session
            .upgrade()
            .and_then(|session| session.get(TorrentIdOrHash::Hash(self.info_hash)))
            .and_then(|handle| handle.stats().live)
            .is_some_and(|live| live.snapshot.downloaded_and_checked_bytes > 0);
    }

    fn get(&self) -> tracker_comms::TrackerCommsStats {
        let Some(session) = self.session.upgrade() else {
            return Default::default();
        };
        let mt = session.with_torrents(|torrents| {
            for (_, mt) in torrents {
                if mt.info_hash() == self.info_hash {
                    return Some(mt.clone());
                }
            }
            None
        });
        let mt = match mt {
            Some(mt) => mt,
            None => {
                trace!(info_hash=?self.info_hash, "can't find torrent in the session, using default stats");
                return Default::default();
            }
        };
        let stats = mt.stats();

        use crate::torrent_state::stats::TorrentStatsState as TS;
        use tracker_comms::TrackerCommsStatsState as S;

        let total_bytes = mt
            .metadata
            .load()
            .as_ref()
            .map(|metadata| metadata.lengths().total_length())
            .unwrap_or(stats.total_bytes);
        let downloaded_bytes = mt
            .with_chunk_tracker(|chunks| chunks.get_hns().have_bytes)
            .unwrap_or(stats.progress_bytes);
        tracker_comms::TrackerCommsStats {
            downloaded_bytes,
            total_bytes,
            uploaded_bytes: stats.uploaded_bytes,
            torrent_state: match stats.state {
                TS::Initializing => S::Initializing,
                TS::Live => S::Live,
                TS::Paused => S::Paused,
                TS::Error => S::None,
            },
        }
    }
}
