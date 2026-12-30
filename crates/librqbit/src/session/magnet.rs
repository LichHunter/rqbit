use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, bail};
use itertools::Itertools;
use librqbit_core::{info_hash::InfoHashes, magnet::MagnetPeer};
use tracing::{debug, trace};
use tracker_comms::TrackerDnsResolver;

use super::{Session, torrent_file::metadata_from_info_bytes};
use crate::{
    dht_utils::{ReadMetainfoResult, read_metainfo_from_peer_receiver},
    peer_connection::PeerConnectionOptions,
    torrent_state::TorrentMetadata,
    type_aliases::{PeerStream, SwarmPeer},
};

pub(super) struct ResolveMagnetResult {
    pub info_hashes: InfoHashes,
    pub metadata: TorrentMetadata,
    pub peer_rx: PeerStream,
    pub seen_peers: Vec<SwarmPeer>,
}

/// Overall budget for resolving the hostnames of a magnet's `x.pe` peers.
const MAGNET_PEER_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
/// Addresses kept per resolved `x.pe` hostname.
const MAGNET_PEER_ADDRS_PER_HOST: usize = 4;

/// The `so` (BEP 53, select only) indices of a magnet link, as indices into
/// `metadata.file_infos`.
///
/// For v1 and hybrid torrents the two are the same: the indices are those of the `.torrent`'s
/// `files` list, BEP 47 padding files included.
///
/// A v2-only torrent has no padding files in its `file tree`, but `file_infos` has the gaps of
/// its piece-aligned layout as virtual padding files. A `so` index is a position in the
/// `file tree` (like it is for every other client), so it counts only the real files, in tree
/// order, and is mapped to where that file is in `file_infos`. Everything else that takes file
/// indices (the API, `only_files`) uses `file_infos` as is.
pub(super) fn magnet_select_only_to_file_indices(
    metadata: &TorrentMetadata,
    so: Vec<usize>,
) -> anyhow::Result<Vec<usize>> {
    if metadata.v1.is_some() {
        return Ok(so);
    }
    let data_files = metadata
        .file_infos
        .iter()
        .enumerate()
        .filter(|(_, file)| !(file.attrs.padding && file.relative_filename.starts_with(".pad")))
        .map(|(index, _)| index)
        .collect_vec();
    return so
        .into_iter()
        .map(|index| {
            data_files.get(index).copied().with_context(|| {
                format!(
                    "magnet `so` file index {index} is out of range, the torrent has {} files",
                    data_files.len()
                )
            })
        })
        .collect();
}

impl Session {
    pub(super) async fn resolve_magnet(
        self: &Arc<Self>,
        expected: &InfoHashes,
        peer_rx: PeerStream,
        trackers: &[url::Url],
        peer_opts: Option<PeerConnectionOptions>,
    ) -> anyhow::Result<ResolveMagnetResult> {
        // Metadata is fetched by the primary id of the magnet, and checked against every hash
        // it has: the v1 hash (btih) and/or the v2 one (btmh).
        match read_metainfo_from_peer_receiver(
            self.peer_id,
            *expected,
            Default::default(),
            peer_rx,
            Some(self.merge_peer_opts(peer_opts)),
            self.connector.clone(),
            self.client_name_and_version.clone(),
        )
        .await
        {
            ReadMetainfoResult::Found {
                info_bytes,
                info_hashes,
                rx,
                seen,
            } => {
                trace!(?info_hashes, "received metadata");
                let metadata = metadata_from_info_bytes(&info_bytes, &info_hashes, trackers)?;
                Ok(ResolveMagnetResult {
                    info_hashes,
                    metadata,
                    peer_rx: rx,
                    seen_peers: {
                        let seen = seen
                            .into_iter()
                            .map(|(addr, swarm)| SwarmPeer { addr, swarm })
                            .collect_vec();
                        for peer in &seen {
                            trace!(?peer, "seen")
                        }
                        seen
                    },
                })
            }
            ReadMetainfoResult::ChannelClosed { .. } => {
                bail!("input address stream exhausted, no way to discover torrent metainfo")
            }
        }
    }
}

/// Resolve the host of one `x.pe` peer, giving up at `deadline`.
async fn resolve_magnet_host(
    host: String,
    port: u16,
    resolver: Option<&TrackerDnsResolver>,
    deadline: tokio::time::Instant,
) -> Vec<SocketAddr> {
    let lookup = async {
        let result: anyhow::Result<Vec<SocketAddr>> = match resolver {
            Some(resolver) => resolver.resolve(&host, port).await,
            None => tokio::net::lookup_host((host.as_str(), port))
                .await
                .map(|addrs| addrs.collect())
                .map_err(Into::into),
        };
        return result;
    };
    return match tokio::time::timeout_at(deadline, lookup).await {
        Ok(Ok(resolved)) => resolved,
        Ok(Err(e)) => {
            debug!(host, "error resolving magnet x.pe peer: {e:#}");
            Vec::new()
        }
        Err(_) => {
            debug!(host, "timed out resolving magnet x.pe peer");
            Vec::new()
        }
    };
}

/// Turn `x.pe` peers into socket addresses: IP literals as is, hostnames through the
/// resolver (or the OS resolver when None), all hostnames concurrently within
/// [`MAGNET_PEER_RESOLVE_TIMEOUT`]. Failures and timeouts drop the peer.
pub(super) async fn resolve_magnet_peers(
    peers: Vec<MagnetPeer>,
    resolver: Option<&TrackerDnsResolver>,
) -> Vec<SocketAddr> {
    let deadline = tokio::time::Instant::now() + MAGNET_PEER_RESOLVE_TIMEOUT;
    let mut addrs = Vec::new();
    let mut lookups = Vec::new();
    for peer in peers {
        match peer {
            MagnetPeer::Addr(addr) => addrs.push(addr),
            MagnetPeer::Host(host, port) => {
                lookups.push(resolve_magnet_host(host, port, resolver, deadline))
            }
        }
    }
    if lookups.is_empty() {
        return addrs;
    }
    for host_addrs in futures::future::join_all(lookups).await {
        for addr in host_addrs.into_iter().take(MAGNET_PEER_ADDRS_PER_HOST) {
            if !addrs.contains(&addr) {
                addrs.push(addr);
            }
        }
    }
    return addrs;
}
