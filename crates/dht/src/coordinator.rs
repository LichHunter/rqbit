#![allow(clippy::needless_return)]

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use anyhow::{Context as _, Result, ensure};
use futures::{Stream, StreamExt, stream::SelectAll};
use librqbit_dualstack_sockets::BindDevice;
use parking_lot::Mutex;
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio_util::sync::CancellationToken;

use crate::{Dht, DhtBuilder, DhtConfig, Id20, RequestPeersStream};

#[derive(Clone, Debug)]
pub struct DhtNodeConfig {
    pub listen_addr: SocketAddr,
    pub bootstrap_addrs: Vec<String>,
    pub read_only: bool,
    pub node_id: Option<Id20>,
}

struct ManagedNode {
    requested_addr: SocketAddr,
    node: Dht,
}

pub struct DhtCoordinator {
    nodes: Mutex<BTreeMap<SocketAddr, ManagedNode>>,
    changes: watch::Sender<Vec<Dht>>,
    adding: AsyncMutex<()>,
    bind_device: Option<BindDevice>,
    cancel: CancellationToken,
}

impl DhtCoordinator {
    pub async fn new(
        configs: Vec<DhtNodeConfig>,
        bind_device: Option<BindDevice>,
        cancel: CancellationToken,
    ) -> Result<Arc<Self>> {
        let coordinator = Arc::new(Self {
            nodes: Mutex::new(BTreeMap::new()),
            changes: watch::channel(Vec::new()).0,
            adding: AsyncMutex::new(()),
            bind_device,
            cancel: cancel.child_token(),
        });
        ensure!(
            !coordinator.cancel.is_cancelled(),
            "DHT coordinator is cancelled"
        );
        for config in configs {
            coordinator.add_node(config).await?;
        }
        return Ok(coordinator);
    }

    pub async fn add_node(&self, config: DhtNodeConfig) -> Result<SocketAddr> {
        let _adding = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => anyhow::bail!("DHT coordinator is cancelled"),
            adding = self.adding.lock() => adding,
        };
        ensure!(!self.cancel.is_cancelled(), "DHT coordinator is cancelled");
        let requested_addr = endpoint_key(config.listen_addr);
        ensure!(
            !requested_addr.ip().is_unspecified() && !requested_addr.ip().is_multicast(),
            "DHT coordinator requires an explicit unicast source address"
        );
        {
            let nodes = self.nodes.lock();
            ensure!(
                !nodes.contains_key(&requested_addr)
                    && !nodes
                        .values()
                        .any(|entry| entry.requested_addr == requested_addr),
                "DHT bind endpoint is already managed: {}",
                config.listen_addr
            );
        }
        let child_cancel = self.cancel.child_token();
        let cancellation_guard = child_cancel.clone().drop_guard();
        let bind_device = self.bind_device.clone();
        let node = DhtBuilder::with_config(DhtConfig {
            peer_id: config.node_id,
            bootstrap_addrs: Some(config.bootstrap_addrs),
            listen_addr: Some(requested_addr),
            read_only: config.read_only,
            cancellation_token: Some(child_cancel),
            bind_device: bind_device.as_ref(),
            ..Default::default()
        })
        .await
        .context("constructing independent DHT node")?;
        ensure!(!self.cancel.is_cancelled(), "DHT coordinator is cancelled");
        let address = node.listen_addr();
        let mut nodes = self.nodes.lock();
        ensure!(
            !nodes.contains_key(&endpoint_key(address)),
            "DHT bind endpoint is already managed: {address}"
        );
        nodes.insert(
            endpoint_key(address),
            ManagedNode {
                requested_addr,
                node,
            },
        );
        self.changes
            .send_replace(nodes.values().map(|entry| entry.node.clone()).collect());
        cancellation_guard.disarm();
        return Ok(address);
    }

    pub fn remove_node(&self, address: SocketAddr) -> bool {
        let mut nodes = self.nodes.lock();
        let Some(entry) = nodes.remove(&endpoint_key(address)) else {
            return false;
        };
        entry.node.cancellation_token().cancel();
        self.changes
            .send_replace(nodes.values().map(|entry| entry.node.clone()).collect());
        return true;
    }

    pub fn nodes(&self) -> Vec<Dht> {
        return self
            .nodes
            .lock()
            .values()
            .filter(|entry| !entry.node.cancellation_token().is_cancelled())
            .map(|entry| entry.node.clone())
            .collect();
    }

    pub fn get_peers(
        self: &Arc<Self>,
        hash: Id20,
        announce_port: Option<u16>,
    ) -> Pin<Box<dyn Stream<Item = SocketAddr> + Send>> {
        let state = PeerStreams {
            coordinator: self.clone(),
            changes: self.changes.subscribe(),
            streams: SelectAll::new(),
            hash,
            announce_port,
        };
        return Box::pin(futures::stream::unfold(state, |mut state| async move {
            state.refresh();
            loop {
                tokio::select! {
                    biased;
                    _ = state.coordinator.cancel.cancelled() => return None,
                    changed = state.changes.changed() => {
                        if changed.is_err() {
                            return None;
                        }
                        state.refresh();
                    }
                    candidate = state.streams.next(), if !state.streams.is_empty() => {
                        let Some((node, peer)) = candidate else {
                            continue;
                        };
                        if state.coordinator.is_current(&node) {
                            return Some((peer, state));
                        }
                    }
                }
            }
        }));
    }

    fn is_current(&self, node: &Dht) -> bool {
        let nodes = self.nodes.lock();
        return !self.cancel.is_cancelled()
            && !node.cancellation_token().is_cancelled()
            && nodes
                .get(&endpoint_key(node.listen_addr()))
                .is_some_and(|entry| Arc::ptr_eq(&entry.node, node));
    }
}

impl Drop for DhtCoordinator {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

fn endpoint_key(address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(ipv6) = address {
        if let Some(ipv4) = ipv6.ip().to_ipv4_mapped() {
            return SocketAddr::new(ipv4.into(), address.port());
        }
    }
    return address;
}

struct PeerStreams {
    coordinator: Arc<DhtCoordinator>,
    changes: watch::Receiver<Vec<Dht>>,
    streams: SelectAll<NodePeerStream>,
    hash: Id20,
    announce_port: Option<u16>,
}

impl PeerStreams {
    fn refresh(&mut self) {
        let snapshot = self.changes.borrow_and_update().clone();
        self.streams = std::mem::take(&mut self.streams)
            .into_iter()
            .filter(|stream| {
                stream.peers.is_some()
                    && !stream.node.cancellation_token().is_cancelled()
                    && snapshot.iter().any(|node| Arc::ptr_eq(node, &stream.node))
            })
            .collect();
        for node in snapshot {
            if node.cancellation_token().is_cancelled()
                || self
                    .streams
                    .iter()
                    .any(|stream| stream.peers.is_some() && Arc::ptr_eq(&stream.node, &node))
            {
                continue;
            }
            self.streams.push(NodePeerStream {
                peers: Some(node.get_peers(self.hash, self.announce_port)),
                node,
            });
        }
    }
}

struct NodePeerStream {
    node: Dht,
    peers: Option<RequestPeersStream>,
}

impl Stream for NodePeerStream {
    type Item = (Dht, SocketAddr);

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.node.cancellation_token().is_cancelled() {
            self.peers = None;
        }
        let Some(peers) = self.peers.as_mut() else {
            return Poll::Ready(None);
        };
        return Pin::new(peers)
            .poll_next(context)
            .map(|peer| peer.map(|peer| (self.node.clone(), peer)));
    }
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, time::Duration};

    use bencode::ByteBufOwned;
    use librqbit_core::compact_ip::{Compact, CompactListInBufferOwned};
    use tokio::{net::UdpSocket, task::JoinHandle, time::timeout};

    use crate::bprotocol::{self, MessageKind, Node, Response};

    use super::*;

    struct Bootstrap {
        address: SocketAddr,
        requests: Arc<Mutex<Vec<(SocketAddr, bool)>>>,
        cancel: CancellationToken,
        worker: Option<JoinHandle<Result<()>>>,
    }

    impl Bootstrap {
        async fn new(peers: Vec<SocketAddr>) -> Result<Self> {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let address = socket.local_addr()?;
            let cancel = CancellationToken::new();
            let worker_cancel = cancel.clone();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let worker_requests = requests.clone();
            let worker = tokio::spawn(async move {
                let mut buffer = [0; 2048];
                let node_id = crate::node_id::generate(address.ip(), [0x69; 20]);
                loop {
                    let (length, source) = tokio::select! {
                        biased;
                        _ = worker_cancel.cancelled() => return Ok(()),
                        packet = socket.recv_from(&mut buffer) => packet?,
                    };
                    let message =
                        bprotocol::deserialize_message::<ByteBufOwned>(&buffer[..length])?;
                    {
                        let mut requests = worker_requests.lock();
                        ensure!(requests.len() < 128, "bootstrap observation limit exceeded");
                        requests.push((source, message.read_only));
                    }
                    let SocketAddr::V4(ipv4) = address else {
                        anyhow::bail!("IPv4 bootstrap fixture required");
                    };
                    let values = matches!(message.kind, MessageKind::GetPeersRequest(_))
                        .then(|| peers.iter().copied().map(Compact).collect());
                    let response = Response {
                        id: node_id,
                        nodes: Some(CompactListInBufferOwned::new_from_iter(
                            [Node {
                                id: node_id,
                                addr: ipv4,
                            }]
                            .into_iter(),
                        )),
                        values,
                        ..Default::default()
                    };
                    let mut bytes = Vec::new();
                    bprotocol::serialize_message(
                        &mut bytes,
                        message.transaction_id,
                        None,
                        None,
                        MessageKind::Response(response),
                    )?;
                    socket.send_to(&bytes, source).await?;
                }
            });
            return Ok(Self {
                address,
                requests,
                cancel,
                worker: Some(worker),
            });
        }

        fn config(&self, source: Ipv4Addr) -> DhtNodeConfig {
            return DhtNodeConfig {
                listen_addr: (source, 0).into(),
                bootstrap_addrs: vec![self.address.to_string()],
                read_only: false,
                node_id: None,
            };
        }

        async fn shutdown(mut self) -> Result<()> {
            self.cancel.cancel();
            timeout(Duration::from_secs(2), self.worker.take().unwrap()).await???;
            return Ok(());
        }
    }

    impl Drop for Bootstrap {
        fn drop(&mut self) {
            self.cancel.cancel();
            if let Some(worker) = &self.worker {
                worker.abort();
            }
        }
    }

    async fn released_socket(address: SocketAddr) -> Result<std::net::UdpSocket> {
        return timeout(Duration::from_secs(2), async move {
            loop {
                match std::net::UdpSocket::bind(address) {
                    Ok(socket) => return Ok(socket),
                    Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        })
        .await
        .context("removed DHT socket did not close")?;
    }

    #[tokio::test]
    async fn empty_coordinator_waits_for_changes_and_parent_cancellation() -> Result<()> {
        let cancel = CancellationToken::new();
        let coordinator = DhtCoordinator::new(Vec::new(), None, cancel.clone()).await?;
        assert!(coordinator.nodes().is_empty());
        assert!(!coordinator.remove_node((Ipv4Addr::LOCALHOST, 1).into()));
        let mut peers = coordinator.get_peers(Id20::new([0x11; 20]), None);
        assert!(
            timeout(Duration::from_millis(25), peers.next())
                .await
                .is_err()
        );
        cancel.cancel();
        assert_eq!(timeout(Duration::from_secs(2), peers.next()).await?, None);
        assert!(DhtCoordinator::new(Vec::new(), None, cancel).await.is_err());
        return Ok(());
    }

    #[tokio::test]
    async fn active_stream_observes_add_remove_and_same_socket_replacement_without_stale_peers()
    -> Result<()> {
        let first_peer = (Ipv4Addr::LOCALHOST, 31001).into();
        let stale_peer = (Ipv4Addr::LOCALHOST, 31002).into();
        let replacement_peer = (Ipv4Addr::LOCALHOST, 31003).into();
        let first = Bootstrap::new(vec![first_peer, stale_peer]).await?;
        let replacement = Bootstrap::new(vec![replacement_peer]).await?;
        let cancel = CancellationToken::new();
        let coordinator = DhtCoordinator::new(Vec::new(), None, cancel.clone()).await?;
        let mut peers = coordinator.get_peers(Id20::new([0x11; 20]), None);
        assert!(
            timeout(Duration::from_millis(25), peers.next())
                .await
                .is_err()
        );
        let address = coordinator
            .add_node(first.config(Ipv4Addr::LOCALHOST))
            .await?;
        let removed = coordinator.nodes().pop().unwrap();
        assert_eq!(
            timeout(Duration::from_secs(5), peers.next()).await?,
            Some(first_peer)
        );
        assert!(coordinator.remove_node(address));
        assert!(removed.cancellation_token().is_cancelled());
        assert!(coordinator.nodes().is_empty());
        assert!(
            timeout(Duration::from_millis(25), peers.next())
                .await
                .is_err()
        );
        drop(released_socket(address).await?);
        let mut config = replacement.config(Ipv4Addr::LOCALHOST);
        config.listen_addr = address;
        assert_eq!(coordinator.add_node(config).await?, address);
        assert!(!coordinator.is_current(&removed));
        assert_eq!(
            timeout(Duration::from_secs(5), peers.next()).await?,
            Some(replacement_peer)
        );
        cancel.cancel();
        assert_eq!(timeout(Duration::from_secs(2), peers.next()).await?, None);
        drop(released_socket(address).await?);
        first.shutdown().await?;
        replacement.shutdown().await?;
        return Ok(());
    }

    #[tokio::test]
    async fn nodes_have_independent_identity_source_state_and_read_only_configuration() -> Result<()>
    {
        let bootstrap = Bootstrap::new(vec![(Ipv4Addr::LOCALHOST, 31004).into()]).await?;
        let mut second = bootstrap.config(Ipv4Addr::new(127, 0, 0, 2));
        second.read_only = true;
        let coordinator = DhtCoordinator::new(
            vec![bootstrap.config(Ipv4Addr::LOCALHOST), second],
            None,
            CancellationToken::new(),
        )
        .await?;
        let nodes = coordinator.nodes();
        assert_eq!(nodes.len(), 2);
        assert!(!Arc::ptr_eq(&nodes[0], &nodes[1]));
        assert_ne!(nodes[0].stats().id, nodes[1].stats().id);
        assert_ne!(nodes[0].listen_addr().ip(), nodes[1].listen_addr().ip());
        for node in &nodes {
            assert!(crate::node_id::is_valid(
                node.stats().id,
                node.listen_addr().ip()
            ));
        }
        let mut peers = coordinator.get_peers(Id20::new([0x11; 20]), None);
        timeout(Duration::from_secs(5), async {
            loop {
                let complete = {
                    let requests = bootstrap.requests.lock();
                    nodes.iter().all(|node| {
                        requests.iter().any(|(source, read_only)| {
                            *source == node.listen_addr()
                                && *read_only == (source.ip() == Ipv4Addr::new(127, 0, 0, 2))
                        })
                    })
                };
                if complete {
                    break;
                }
                let _ = timeout(Duration::from_millis(20), peers.next()).await;
            }
        })
        .await?;
        assert!(coordinator.remove_node(nodes[0].listen_addr()));
        assert!(nodes[0].cancellation_token().is_cancelled());
        assert!(!nodes[1].cancellation_token().is_cancelled());
        drop(peers);
        drop(coordinator);
        for node in nodes {
            drop(released_socket(node.listen_addr()).await?);
        }
        bootstrap.shutdown().await?;
        return Ok(());
    }

    #[tokio::test]
    async fn duplicate_requested_and_actual_endpoints_are_rejected_without_disturbing_node()
    -> Result<()> {
        let bootstrap = Bootstrap::new(Vec::new()).await?;
        let config = bootstrap.config(Ipv4Addr::LOCALHOST);
        let coordinator =
            DhtCoordinator::new(vec![config.clone()], None, CancellationToken::new()).await?;
        let node = coordinator.nodes().pop().unwrap();
        assert!(coordinator.add_node(config.clone()).await.is_err());
        let mut actual = config;
        actual.listen_addr = node.listen_addr();
        assert!(coordinator.add_node(actual.clone()).await.is_err());
        actual.listen_addr = SocketAddr::new(
            Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(),
            node.listen_addr().port(),
        );
        assert!(coordinator.add_node(actual).await.is_err());
        assert_eq!(coordinator.nodes().len(), 1);
        assert!(!node.cancellation_token().is_cancelled());
        drop(coordinator);
        drop(released_socket(node.listen_addr()).await?);
        bootstrap.shutdown().await?;
        return Ok(());
    }

    #[tokio::test]
    async fn unspecified_and_multicast_sources_are_rejected_before_binding() -> Result<()> {
        let parent = CancellationToken::new();
        let coordinator = DhtCoordinator::new(Vec::new(), None, parent.clone()).await?;
        for source in [
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "239.255.255.255",
            "ff02::1",
            "ff0e::1",
            "::ffff:0.0.0.0",
            "::ffff:224.0.0.1",
            "::ffff:239.255.255.255",
        ] {
            for port in [0, 31005] {
                let config = DhtNodeConfig {
                    listen_addr: SocketAddr::new(source.parse()?, port),
                    bootstrap_addrs: Vec::new(),
                    read_only: false,
                    node_id: None,
                };
                let error = coordinator
                    .add_node(config.clone())
                    .await
                    .err()
                    .context("coordinator accepted an unspecified or multicast source")?;
                assert!(
                    error
                        .to_string()
                        .contains("explicit unicast source address"),
                    "{source}: {error:#}"
                );
                let error = DhtCoordinator::new(vec![config], None, parent.clone())
                    .await
                    .err()
                    .context("coordinator construction accepted an invalid source")?;
                assert!(
                    error
                        .to_string()
                        .contains("explicit unicast source address"),
                    "{source}: {error:#}"
                );
                assert!(coordinator.nodes().is_empty());
                assert!(!parent.is_cancelled());
            }
        }
        return Ok(());
    }

    #[tokio::test]
    async fn mapped_ipv4_sources_are_normalized_before_binding_and_discovery() -> Result<()> {
        let peer = (Ipv4Addr::LOCALHOST, 31006).into();
        let bootstrap = Bootstrap::new(vec![peer]).await?;
        let mut config = bootstrap.config(Ipv4Addr::LOCALHOST);
        config.listen_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), 0);
        let coordinator =
            DhtCoordinator::new(vec![config.clone()], None, CancellationToken::new()).await?;
        let node = coordinator.nodes().pop().unwrap();
        let address = node.listen_addr();
        assert!(address.is_ipv4());
        assert_eq!(address.ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(address.port(), 0);
        assert!(coordinator.add_node(config).await.is_err());
        assert!(
            coordinator
                .add_node(bootstrap.config(Ipv4Addr::LOCALHOST))
                .await
                .is_err()
        );
        let mut peers = coordinator.get_peers(Id20::new([0x11; 20]), None);
        assert_eq!(
            timeout(Duration::from_secs(5), peers.next()).await?,
            Some(peer)
        );
        assert!(
            bootstrap
                .requests
                .lock()
                .iter()
                .any(|(source, _)| *source == address)
        );
        let mapped = SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), address.port());
        assert!(coordinator.remove_node(mapped));
        assert!(node.cancellation_token().is_cancelled());
        assert!(coordinator.nodes().is_empty());
        drop(released_socket(address).await?);
        bootstrap.shutdown().await?;
        return Ok(());
    }

    #[tokio::test]
    async fn construction_failure_cancels_earlier_nodes_without_cancelling_parent() -> Result<()> {
        let bootstrap = Bootstrap::new(Vec::new()).await?;
        let reservation = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = reservation.local_addr()?;
        drop(reservation);
        let mut config = bootstrap.config(Ipv4Addr::LOCALHOST);
        config.listen_addr = address;
        let parent = CancellationToken::new();
        assert!(
            DhtCoordinator::new(vec![config.clone(), config], None, parent.clone())
                .await
                .is_err()
        );
        assert!(!parent.is_cancelled());
        drop(released_socket(address).await?);
        bootstrap.shutdown().await?;
        return Ok(());
    }

    #[tokio::test]
    async fn dropping_coordinator_cancels_retained_node_but_not_parent() -> Result<()> {
        let bootstrap = Bootstrap::new(Vec::new()).await?;
        let mut config = bootstrap.config(Ipv4Addr::LOCALHOST);
        config.node_id = Some(Id20::new([0x37; 20]));
        let parent = CancellationToken::new();
        let coordinator = DhtCoordinator::new(vec![config], None, parent.clone()).await?;
        let node = coordinator.nodes().pop().unwrap();
        assert_eq!(node.stats().id, Id20::new([0x37; 20]));
        drop(coordinator);
        assert!(node.cancellation_token().is_cancelled());
        assert!(!parent.is_cancelled());
        drop(released_socket(node.listen_addr()).await?);
        bootstrap.shutdown().await?;
        return Ok(());
    }
}
