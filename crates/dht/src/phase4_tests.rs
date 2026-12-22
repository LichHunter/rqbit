#![allow(clippy::needless_return)]

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    time::Duration,
};

use anyhow::{Context as _, Result, ensure};
use bencode::ByteBufOwned;
use librqbit_core::compact_ip::CompactListInBufferOwned;
use tokio::{net::UdpSocket, task::JoinHandle, time::timeout};

use crate::{
    Dht, DhtBuilder, DhtConfig, Error, Id20,
    bprotocol::{
        self, AnnouncePeer, FindNodeRequest, GetPeersRequest, Message, MessageKind, Node,
        PingRequest, Response, Want,
    },
    node_id,
    peer_store::PeerStore,
    routing_table::RoutingTable,
};

struct RunningNode {
    state: Dht,
}

impl RunningNode {
    async fn new(address: IpAddr, read_only: bool) -> Result<Self> {
        let state = DhtBuilder::with_config(DhtConfig {
            listen_addr: Some(SocketAddr::new(address, 0)),
            bootstrap_addrs: Some(Vec::new()),
            read_only,
            ..Default::default()
        })
        .await?;
        return Ok(Self { state });
    }
}

impl Drop for RunningNode {
    fn drop(&mut self) {
        self.state.cancellation_token().cancel();
    }
}

struct Lookup {
    pending: JoinHandle<crate::Result<()>>,
}

impl Lookup {
    fn new(node: &Dht, address: SocketAddr) -> Self {
        let node = node.clone();
        return Self {
            pending: tokio::spawn(async move { node.add_bootstrap_node(address).await }),
        };
    }

    async fn finish(mut self) -> Result<crate::Result<()>> {
        return Ok(timeout(Duration::from_secs(1), &mut self.pending).await??);
    }
}

impl Drop for Lookup {
    fn drop(&mut self) {
        self.pending.abort();
    }
}

fn families() -> [IpAddr; 2] {
    return [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
}

async fn receive(socket: &UdpSocket) -> Result<(Message<ByteBufOwned>, SocketAddr, usize)> {
    let mut bytes = [0; 4096];
    let (length, source) = timeout(Duration::from_secs(1), socket.recv_from(&mut bytes))
        .await
        .context("DHT wire receive deadline")??;
    ensure!(
        length <= bprotocol::MAX_DHT_PACKET_SIZE,
        "oversized DHT packet: {length}"
    );
    let message = bprotocol::deserialize_message::<ByteBufOwned>(&bytes[..length])?;
    return Ok((message, source, length));
}

async fn send(
    socket: &UdpSocket,
    destination: SocketAddr,
    transaction: &[u8],
    kind: MessageKind<ByteBufOwned>,
    read_only: bool,
) -> Result<()> {
    let mut bytes = Vec::new();
    bprotocol::serialize_message_with_read_only(
        &mut bytes,
        ByteBufOwned::from(transaction),
        None,
        None,
        kind,
        read_only,
    )?;
    ensure!(bytes.len() <= bprotocol::MAX_DHT_PACKET_SIZE);
    assert_eq!(socket.send_to(&bytes, destination).await?, bytes.len());
    return Ok(());
}

async fn reply(
    socket: &UdpSocket,
    destination: SocketAddr,
    query: &Message<ByteBufOwned>,
    response: Response<ByteBufOwned>,
) -> Result<()> {
    return send(
        socket,
        destination,
        query.transaction_id.as_ref(),
        MessageKind::Response(response),
        false,
    )
    .await;
}

fn contacts(node: &Dht) -> Vec<(Id20, SocketAddr)> {
    return node.with_routing_tables(|ipv4, ipv6| {
        ipv4.iter()
            .chain(ipv6.iter())
            .map(|entry| (entry.id(), entry.addr()))
            .collect()
    });
}

async fn ping(socket: &UdpSocket, node: &Dht, transaction: &[u8], read_only: bool) -> Result<()> {
    let source = socket.local_addr()?;
    let id = node_id::generate(source.ip(), [0x51; 20]);
    send(
        socket,
        node.listen_addr(),
        transaction,
        MessageKind::PingRequest(PingRequest { id }),
        read_only,
    )
    .await?;
    let (response, address, _) = receive(socket).await?;
    ensure!(
        address == node.listen_addr(),
        "unexpected ping response source"
    );
    ensure!(
        response.transaction_id.as_ref() == transaction,
        "ping transaction mismatch"
    );
    ensure!(
        !response.read_only,
        "responses must not carry the query-only ro flag"
    );
    ensure!(
        response.ip == Some(source),
        "ping external-address field mismatch"
    );
    match response.kind {
        MessageKind::Response(response) => ensure!(response.id == node.node_id()),
        other => anyhow::bail!("expected ping response, received {other:?}"),
    }
    return Ok(());
}

#[tokio::test]
async fn empty_bootstrap_nodes_stay_live_and_answer_real_udp_on_both_families() -> Result<()> {
    for family in families() {
        let node = RunningNode::new(family, false).await?;
        let client = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        tokio::time::sleep(Duration::from_millis(25)).await;
        ping(&client, &node.state, b"empty-bootstrap-first", true).await?;
        tokio::time::sleep(Duration::from_millis(25)).await;
        ping(&client, &node.state, b"empty-bootstrap-second", true).await?;
        assert!(contacts(&node.state).is_empty());
        assert_ne!(node.state.listen_addr().port(), 0);
    }
    return Ok(());
}

#[tokio::test]
async fn cancelling_a_silent_lookup_releases_outstanding_request_and_allows_new_correlation()
-> Result<()> {
    for family in families() {
        let node = RunningNode::new(family, false).await?;
        let silent = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        let address = silent.local_addr()?;
        let mut cancelled_lookup = Lookup::new(&node.state, address);
        let (cancelled_query, source, _) = receive(&silent).await?;
        assert!(matches!(
            cancelled_query.kind,
            MessageKind::FindNodeRequest(_)
        ));
        assert_eq!(source, node.state.listen_addr());
        assert_eq!(node.state.stats().outstanding_requests, 1);
        cancelled_lookup.pending.abort();
        let cancelled = timeout(Duration::from_secs(1), &mut cancelled_lookup.pending)
            .await
            .context("aborted lookup task did not stop")?
            .expect_err("aborted silent lookup unexpectedly completed");
        assert!(cancelled.is_cancelled());
        timeout(Duration::from_secs(1), async {
            while node.state.stats().outstanding_requests != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .context("cancelled lookup retained its outstanding request")?;
        assert!(contacts(&node.state).is_empty());
        let next_lookup = Lookup::new(&node.state, address);
        let (next_query, source, _) = receive(&silent).await?;
        assert!(matches!(next_query.kind, MessageKind::FindNodeRequest(_)));
        assert_ne!(
            next_query.transaction_id.as_ref(),
            cancelled_query.transaction_id.as_ref()
        );
        assert_eq!(node.state.stats().outstanding_requests, 1);
        let id = node_id::generate(family, [0x6e; 20]);
        reply(
            &silent,
            source,
            &next_query,
            Response {
                id,
                ..Default::default()
            },
        )
        .await?;
        next_lookup.finish().await??;
        assert_eq!(node.state.stats().outstanding_requests, 0);
        assert_eq!(contacts(&node.state), vec![(id, address)]);
    }
    return Ok(());
}

#[tokio::test]
async fn correlated_bootstrap_response_is_admitted_once_without_a_duplicate_find_node() -> Result<()>
{
    for family in families() {
        let node = RunningNode::new(family, false).await?;
        let bootstrap = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        let address = bootstrap.local_addr()?;
        let id = node_id::generate(family, [0x62; 20]);
        let lookup = Lookup::new(&node.state, address);
        let (query, source, _) = receive(&bootstrap).await?;
        assert_eq!(source, node.state.listen_addr());
        let MessageKind::FindNodeRequest(request) = &query.kind else {
            anyhow::bail!("expected bootstrap find_node: {query:?}");
        };
        assert_eq!(request.id, node.state.node_id());
        assert_eq!(request.target, node.state.node_id());
        reply(
            &bootstrap,
            source,
            &query,
            Response {
                id,
                ..Default::default()
            },
        )
        .await?;
        lookup.finish().await??;
        assert_eq!(contacts(&node.state), vec![(id, address)]);
        reply(
            &bootstrap,
            source,
            &query,
            Response {
                id,
                ..Default::default()
            },
        )
        .await?;
        let observed = timeout(Duration::from_millis(100), async {
            loop {
                let (query, source, _) = receive(&bootstrap).await?;
                ensure!(
                    !matches!(query.kind, MessageKind::FindNodeRequest(_)),
                    "bootstrap issued a duplicate find_node"
                );
                ensure!(
                    matches!(query.kind, MessageKind::PingRequest(_)),
                    "unexpected bootstrap query: {query:?}"
                );
                reply(
                    &bootstrap,
                    source,
                    &query,
                    Response {
                        id,
                        ..Default::default()
                    },
                )
                .await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        })
        .await;
        assert!(
            observed.is_err(),
            "observation unexpectedly terminated: {observed:?}"
        );
        assert_eq!(contacts(&node.state), vec![(id, address)]);
    }
    return Ok(());
}

#[tokio::test]
async fn incoming_read_only_queries_are_serviced_without_routing_admission() -> Result<()> {
    for family in families() {
        let node = RunningNode::new(family, false).await?;
        let client = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        ping(&client, &node.state, b"read-only-query", true).await?;
        assert!(contacts(&node.state).is_empty());
        ping(&client, &node.state, b"normal-query-control", false).await?;
        assert_eq!(
            contacts(&node.state),
            vec![(node_id::generate(family, [0x51; 20]), client.local_addr()?)]
        );
    }
    return Ok(());
}

#[tokio::test]
async fn read_only_node_marks_outgoing_queries_but_ignores_incoming_queries() -> Result<()> {
    for family in families() {
        let node = RunningNode::new(family, true).await?;
        let bootstrap = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        let lookup = Lookup::new(&node.state, bootstrap.local_addr()?);
        let (query, source, _) = receive(&bootstrap).await?;
        assert!(query.read_only);
        assert!(matches!(query.kind, MessageKind::FindNodeRequest(_)));
        assert_eq!(source, node.state.listen_addr());
        let id = node_id::generate(family, [0x63; 20]);
        reply(
            &bootstrap,
            source,
            &query,
            Response {
                id,
                ..Default::default()
            },
        )
        .await?;
        lookup.finish().await??;
        assert_eq!(contacts(&node.state), vec![(id, bootstrap.local_addr()?)]);
        let client = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        let client_id = node_id::generate(family, [0x64; 20]);
        send(
            &client,
            node.state.listen_addr(),
            b"must-not-answer",
            MessageKind::PingRequest(PingRequest { id: client_id }),
            false,
        )
        .await?;
        let mut bytes = [0; 2048];
        assert!(
            timeout(Duration::from_millis(100), client.recv_from(&mut bytes))
                .await
                .is_err()
        );
        assert_eq!(contacts(&node.state), vec![(id, bootstrap.local_addr()?)]);
        assert!(node.state.is_read_only());
    }
    return Ok(());
}

#[tokio::test]
async fn invalid_bep42_correlated_response_and_advertised_contact_are_not_trusted() -> Result<()> {
    let family = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let node = RunningNode::new(family, false).await?;
    let bootstrap = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
    let address = bootstrap.local_addr()?;
    let valid_id = node_id::generate(family, [0x65; 20]);
    let mut invalid_id = valid_id;
    invalid_id.0[0] ^= 0x80;
    assert!(!node_id::is_valid(invalid_id, family));
    let original_id = node.state.node_id();
    let lookup = Lookup::new(&node.state, address);
    let (query, source, _) = receive(&bootstrap).await?;
    reply(
        &bootstrap,
        source,
        &query,
        Response {
            id: invalid_id,
            ..Default::default()
        },
    )
    .await?;
    assert!(lookup.finish().await?.is_err());
    assert!(contacts(&node.state).is_empty());
    assert_eq!(node.state.node_id(), original_id);
    assert_eq!(node.state.stats().outstanding_requests, 0);
    let lookup = Lookup::new(&node.state, address);
    let (query, source, _) = receive(&bootstrap).await?;
    let SocketAddr::V6(ipv6) = address else {
        anyhow::bail!("IPv6 fixture required");
    };
    let untrusted_nodes = CompactListInBufferOwned::new_from_iter(
        [Node {
            id: invalid_id,
            addr: ipv6,
        }]
        .into_iter(),
    );
    reply(
        &bootstrap,
        source,
        &query,
        Response {
            id: valid_id,
            nodes6: Some(untrusted_nodes),
            ..Default::default()
        },
    )
    .await?;
    lookup.finish().await??;
    assert_eq!(contacts(&node.state), vec![(valid_id, address)]);
    assert_eq!(node.state.node_id(), original_id);
    return Ok(());
}

#[tokio::test]
async fn wrong_source_and_unsolicited_responses_cannot_admit_contacts() -> Result<()> {
    for family in families() {
        let node = RunningNode::new(family, false).await?;
        let bootstrap = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        let uncorrelated = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        let id = node_id::generate(family, [0x66; 20]);
        let other_id = node_id::generate(family, [0x67; 20]);
        let lookup = Lookup::new(&node.state, bootstrap.local_addr()?);
        let (query, source, _) = receive(&bootstrap).await?;
        reply(
            &uncorrelated,
            source,
            &query,
            Response {
                id: other_id,
                ..Default::default()
            },
        )
        .await?;
        ping(&uncorrelated, &node.state, b"wrong-source-barrier", true).await?;
        assert!(contacts(&node.state).is_empty());
        assert_eq!(node.state.stats().outstanding_requests, 1);
        reply(
            &bootstrap,
            source,
            &query,
            Response {
                id,
                ..Default::default()
            },
        )
        .await?;
        lookup.finish().await??;
        assert_eq!(contacts(&node.state), vec![(id, bootstrap.local_addr()?)]);
        send(
            &uncorrelated,
            source,
            b"\xff\xff",
            MessageKind::Response(Response {
                id: other_id,
                ..Default::default()
            }),
            false,
        )
        .await?;
        ping(&uncorrelated, &node.state, b"unsolicited-barrier", true).await?;
        assert_eq!(contacts(&node.state), vec![(id, bootstrap.local_addr()?)]);
    }
    return Ok(());
}

#[tokio::test]
async fn real_udp_replies_with_both_node_families_and_many_peers_stay_within_1280_bytes()
-> Result<()> {
    let id = node_id::generate(Ipv6Addr::LOCALHOST.into(), [0x7f; 20]);
    let mut ipv4 = RoutingTable::new(id, None);
    let mut ipv6 = RoutingTable::new(id, None);
    for index in 0u16..8 {
        ipv4.add_node(
            node_id::generate(Ipv4Addr::LOCALHOST.into(), [index as u8; 20]),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 32000 + index).into(),
        );
        ipv6.add_node(
            node_id::generate(Ipv6Addr::LOCALHOST.into(), [index as u8; 20]),
            SocketAddrV6::new(Ipv6Addr::LOCALHOST, 32000 + index, 0, 0).into(),
        );
    }
    assert_eq!(ipv4.len(), 8);
    assert_eq!(ipv6.len(), 8);
    let store = PeerStore::new(id);
    for index in 0u16..64 {
        let family = families()[usize::from(index % 2)];
        let source = SocketAddr::new(family, 33000 + index);
        let source_id = node_id::generate(family, [0x68; 20]);
        let token = store.gen_token_for(source_id, source);
        assert!(store.store_peer(
            &AnnouncePeer {
                id: source_id,
                info_hash: id,
                implied_port: 1,
                port: source.port(),
                token: ByteBufOwned::from(token.as_slice()),
            },
            source
        ));
    }
    assert_eq!(store.get_for_info_hash(id, Want::Both).len(), 20);
    let state = DhtBuilder::with_config(DhtConfig {
        listen_addr: Some((Ipv6Addr::UNSPECIFIED, 0).into()),
        peer_id: Some(id),
        bootstrap_addrs: Some(Vec::new()),
        routing_table: Some(ipv4),
        routing_table_v6: Some(ipv6),
        peer_store: Some(store),
        ..Default::default()
    })
    .await?;
    let node = RunningNode { state };
    for family in families() {
        let client = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        let target = SocketAddr::new(family, node.state.listen_addr().port());
        let client_id = node_id::generate(family, [0x6a; 20]);
        send(
            &client,
            target,
            b"many-peers-both-families",
            MessageKind::GetPeersRequest(GetPeersRequest {
                id: client_id,
                info_hash: id,
                want: Some(Want::Both),
            }),
            true,
        )
        .await?;
        let (response, source, length) = receive(&client).await?;
        assert_eq!(source, target);
        assert!(length > 512);
        assert!(length <= 1280);
        assert_eq!(
            response.transaction_id.as_ref(),
            b"many-peers-both-families"
        );
        let MessageKind::Response(response) = response.kind else {
            anyhow::bail!("expected populated get_peers response");
        };
        assert_eq!(response.id, id);
        assert_eq!(response.nodes.as_ref().unwrap().iter().count(), 8);
        assert_eq!(response.nodes6.as_ref().unwrap().iter().count(), 8);
        let peers = response.values.unwrap();
        assert_eq!(peers.len(), 20);
        assert!(peers.iter().any(|peer| peer.0.is_ipv4()));
        assert!(peers.iter().any(|peer| peer.0.is_ipv6()));
        assert!(
            peers
                .iter()
                .all(|peer| peer.0.ip().is_loopback() && peer.0.port() != 0)
        );
        assert!(response.token.is_some());
    }
    return Ok(());
}

#[tokio::test]
async fn concrete_source_family_nonzero_destination_and_configured_identity_are_enforced()
-> Result<()> {
    for family in families() {
        let id = node_id::generate(family, [0x6b; 20]);
        let state = DhtBuilder::with_config(DhtConfig {
            listen_addr: Some(SocketAddr::new(family, 0)),
            peer_id: Some(id),
            bootstrap_addrs: Some(Vec::new()),
            ..Default::default()
        })
        .await?;
        let node = RunningNode { state };
        assert_eq!(node.state.node_id(), id);
        assert_eq!(node.state.listen_addr().ip(), family);
        assert_ne!(node.state.listen_addr().port(), 0);
        assert!(matches!(
            node.state
                .add_bootstrap_node(SocketAddr::new(family, 0))
                .await,
            Err(Error::AddressFamily)
        ));
        let other_family = if family.is_ipv4() {
            families()[1]
        } else {
            families()[0]
        };
        let wrong_family = UdpSocket::bind(SocketAddr::new(other_family, 0)).await?;
        assert!(matches!(
            node.state
                .add_bootstrap_node(wrong_family.local_addr()?)
                .await,
            Err(Error::AddressFamily)
        ));
        assert_eq!(node.state.stats().outstanding_requests, 0);
        let bootstrap = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        let lookup = Lookup::new(&node.state, bootstrap.local_addr()?);
        let (query, source, _) = receive(&bootstrap).await?;
        assert_eq!(source, node.state.listen_addr());
        assert_ne!(source.port(), 0);
        let MessageKind::FindNodeRequest(FindNodeRequest {
            id: sent_id, want, ..
        }) = &query.kind
        else {
            anyhow::bail!("expected family-specific find_node");
        };
        assert_eq!(*sent_id, id);
        assert_eq!(
            *want,
            Some(if family.is_ipv4() { Want::V4 } else { Want::V6 })
        );
        reply(
            &bootstrap,
            source,
            &query,
            Response {
                id: node_id::generate(family, [0x6c; 20]),
                ..Default::default()
            },
        )
        .await?;
        lookup.finish().await??;
        let mut bytes = [0; 2048];
        assert!(
            timeout(
                Duration::from_millis(25),
                wrong_family.recv_from(&mut bytes)
            )
            .await
            .is_err()
        );
    }
    let mut invalid = node_id::generate(Ipv6Addr::LOCALHOST.into(), [0x6d; 20]);
    invalid.0[0] ^= 0x80;
    let result = DhtBuilder::with_config(DhtConfig {
        listen_addr: Some((Ipv6Addr::LOCALHOST, 0).into()),
        peer_id: Some(invalid),
        bootstrap_addrs: Some(Vec::new()),
        ..Default::default()
    })
    .await;
    assert!(matches!(result, Err(Error::InvalidNodeId)));
    return Ok(());
}
