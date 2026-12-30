use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use anyhow::Context;
use buffers::ByteBufOwned;
use futures::{Stream, StreamExt, stream::FuturesUnordered};
use tracing::{Instrument, debug, debug_span};

use crate::{
    peer_connection::PeerConnectionOptions, peer_info_reader, spawn_utils::BlockingSpawner,
    stream_connect::StreamConnector, type_aliases::SwarmPeer,
};
use librqbit_core::{hash_id::Id20, info_hash::InfoHashes};

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum ReadMetainfoResult<Rx> {
    Found {
        /// The exact bytes of the info dict, verified against the magnet.
        info_bytes: ByteBufOwned,
        /// The identity the info dict has.
        info_hashes: InfoHashes,
        rx: Rx,
        /// The peers dialled, and the swarm (protocol id) each was first found in.
        seen: HashMap<SocketAddr, Id20>,
    },
    ChannelClosed {
        #[allow(dead_code)]
        seen: HashMap<SocketAddr, Id20>,
    },
}

pub async fn read_metainfo_from_peer_receiver<A: Stream<Item = SwarmPeer> + Unpin>(
    peer_id: Id20,
    expected: InfoHashes,
    initial_addrs: Vec<SocketAddr>,
    addrs_stream: A,
    peer_connection_options: Option<PeerConnectionOptions>,
    connector: Arc<StreamConnector>,
    client_name_and_version: String,
) -> ReadMetainfoResult<A> {
    let mut seen = HashMap::<SocketAddr, Id20>::new();
    let mut addrs = addrs_stream;

    let semaphore = tokio::sync::Semaphore::new(128);

    // A peer found in the swarm of one of the magnet's ids (a magnet with both `btih` and
    // `btmh` has two) is dialled with that id.
    let read_info_guarded = |addr, dial_id| {
        let semaphore = &semaphore;
        let connector = connector.clone();
        let client_name_and_version = client_name_and_version.clone();
        async move {
            let token = semaphore.acquire().await?;
            let ret = peer_info_reader::read_metainfo_from_peer(
                addr,
                dial_id,
                peer_id,
                expected,
                peer_connection_options,
                // This shouldn't be called anyway as we aren't reading/writing to disk, so it's
                // ok not to use a shared one.
                BlockingSpawner::new(1),
                connector,
                client_name_and_version,
            )
            .instrument(debug_span!("read_metainfo_from_peer", ?addr))
            .await
            .with_context(|| format!("error reading metainfo from {addr}"));
            drop(token);
            ret
        }
    };

    let mut unordered = FuturesUnordered::new();

    for a in initial_addrs {
        seen.insert(a, expected.primary());
        unordered.push(read_info_guarded(a, expected.primary()));
    }

    let mut addrs_completed = false;

    loop {
        if addrs_completed && unordered.is_empty() {
            return ReadMetainfoResult::ChannelClosed { seen };
        }

        tokio::select! {
            done = unordered.next(), if !unordered.is_empty() => {
                match done {
                    Some(Ok(fetched)) => return ReadMetainfoResult::Found { info_bytes: fetched.info_bytes, info_hashes: fetched.info_hashes, seen, rx: addrs },
                    Some(Err(e)) => {
                        debug!("{:#}", e);
                    },
                    None => unreachable!()
                }
            }

            next_addr = addrs.next(), if !addrs_completed => {
                match next_addr {
                    Some(peer) => {
                        if let std::collections::hash_map::Entry::Vacant(entry) = seen.entry(peer.addr) {
                            entry.insert(peer.swarm);
                            unordered.push(read_info_guarded(peer.addr, peer.swarm));
                        }
                        continue;
                    },
                    None => {
                        addrs_completed = true;
                    },
                }
            }
        };
    }
}

#[cfg(test)]
mod tests {
    use dht::{DhtBuilder, Id20};
    use librqbit_core::peer_id::generate_peer_id;

    use super::*;
    use std::{
        str::FromStr,
        sync::{Arc, Once},
    };

    static LOG_INIT: Once = Once::new();

    fn init_logging() {
        #[allow(unused_must_use)]
        LOG_INIT.call_once(|| {
            // pretty_env_logger::try_init();
        })
    }

    #[tokio::test]
    #[ignore]
    async fn read_metainfo_from_dht() {
        init_logging();

        let info_hash = Id20::from_str("cab507494d02ebb1178b38f2e9d7be299c86b862").unwrap();
        let dht = DhtBuilder::new().await.unwrap();

        let peer_rx = dht.get_peers(info_hash, None).map(move |addr| SwarmPeer {
            addr,
            swarm: info_hash,
        });
        let peer_id = generate_peer_id(b"-xx1234-");
        match read_metainfo_from_peer_receiver(
            peer_id,
            InfoHashes::from_v1(info_hash),
            Vec::new(),
            peer_rx,
            None,
            Arc::new(StreamConnector::new(Default::default()).await.unwrap()),
            crate::client_name_and_version().to_owned(),
        )
        .await
        {
            ReadMetainfoResult::Found { info_hashes, .. } => dbg!(info_hashes),
            ReadMetainfoResult::ChannelClosed { .. } => todo!("should not have happened"),
        };
    }
}
