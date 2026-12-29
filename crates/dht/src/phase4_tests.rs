#![allow(clippy::needless_return)]

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    time::Duration,
};

use anyhow::{Context as _, Result, ensure};
use bencode::ByteBufOwned;
use futures::StreamExt;
use librqbit_core::compact_ip::{Compact, CompactListInBufferOwned};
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
async fn non_compliant_correlated_response_is_used_but_not_admitted() -> Result<()> {
    let family = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let node = RunningNode::new(family, false).await?;
    let bootstrap = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
    let address = bootstrap.local_addr()?;
    let valid_id = node_id::generate(family, [0x65; 20]);
    let invalid_id = invalid_id(family, 0x65);
    assert!(!node_id::is_valid(invalid_id, family));
    let original_id = node.state.node_id();

    // BEP 42: a non-compliant response is not an error, its contacts are followed, but
    // the responder is not admitted to the routing table.
    let advertised = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
    let advertised_id = node_id::generate(family, [0x69; 20]);
    let lookup = Lookup::new(&node.state, address);
    let (query, source, _) = receive(&bootstrap).await?;
    reply(
        &bootstrap,
        source,
        &query,
        with_nodes(
            Response {
                id: invalid_id,
                ..Default::default()
            },
            &[(advertised_id, advertised.local_addr()?)],
        ),
    )
    .await?;
    let (advertised_query, source, _) = receive(&advertised).await?;
    assert!(matches!(
        advertised_query.kind,
        MessageKind::FindNodeRequest(_)
    ));
    reply(
        &advertised,
        source,
        &advertised_query,
        Response {
            id: advertised_id,
            ..Default::default()
        },
    )
    .await?;
    lookup.finish().await??;
    assert_eq!(
        contacts(&node.state),
        vec![(advertised_id, advertised.local_addr()?)]
    );
    assert_eq!(node.state.node_id(), original_id);
    assert_eq!(node.state.stats().outstanding_requests, 0);

    // A valid responder that advertises a non-compliant contact: the contact is queried
    // (not blocked) but never admitted.
    let lookup = Lookup::new(&node.state, address);
    let (query, source, _) = receive(&bootstrap).await?;
    reply(
        &bootstrap,
        source,
        &query,
        with_nodes(
            Response {
                id: valid_id,
                ..Default::default()
            },
            &[(invalid_id, address)],
        ),
    )
    .await?;
    let (second_query, source, _) = receive(&bootstrap).await?;
    assert!(matches!(second_query.kind, MessageKind::FindNodeRequest(_)));
    reply(
        &bootstrap,
        source,
        &second_query,
        Response {
            id: invalid_id,
            ..Default::default()
        },
    )
    .await?;
    lookup.finish().await??;
    let mut admitted = contacts(&node.state);
    admitted.sort();
    let mut expected = vec![
        (advertised_id, advertised.local_addr()?),
        (valid_id, address),
    ];
    expected.sort();
    assert_eq!(admitted, expected);
    assert_eq!(node.state.node_id(), original_id);
    assert_eq!(node.state.stats().outstanding_requests, 0);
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
        let token = store.gen_token_for(source.ip());
        store
            .store_peer(
                &AnnouncePeer {
                    id: source_id,
                    info_hash: id,
                    implied_port: 1,
                    port: source.port(),
                    token: ByteBufOwned::from(token.as_slice()),
                },
                source,
            )
            .unwrap();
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

// ---- BEP 42 enforcement: non-compliant nodes are serviced and used, never trusted ----

fn invalid_id(family: IpAddr, seed: u8) -> Id20 {
    let mut id = node_id::generate(family, [seed; 20]);
    id.0[0] ^= 0x80;
    return id;
}

fn with_nodes(
    mut response: Response<ByteBufOwned>,
    nodes: &[(Id20, SocketAddr)],
) -> Response<ByteBufOwned> {
    let v4 = nodes.iter().filter_map(|(id, address)| match address {
        SocketAddr::V4(addr) => Some(Node {
            id: *id,
            addr: *addr,
        }),
        SocketAddr::V6(_) => None,
    });
    let v6 = nodes.iter().filter_map(|(id, address)| match address {
        SocketAddr::V6(addr) => Some(Node {
            id: *id,
            addr: *addr,
        }),
        SocketAddr::V4(_) => None,
    });
    response.nodes = Some(CompactListInBufferOwned::new_from_iter(v4));
    response.nodes6 = Some(CompactListInBufferOwned::new_from_iter(v6));
    return response;
}

/// Receives until a get_peers query arrives, ignoring anything else.
async fn receive_get_peers(socket: &UdpSocket) -> Result<(Message<ByteBufOwned>, SocketAddr)> {
    loop {
        let (message, source, _) = receive(socket).await?;
        if matches!(message.kind, MessageKind::GetPeersRequest(_)) {
            return Ok((message, source));
        }
    }
}

/// Collects every message arriving within the window.
async fn drain(socket: &UdpSocket, window: Duration) -> Vec<Message<ByteBufOwned>> {
    let mut messages = Vec::new();
    let _ = timeout(window, async {
        let mut bytes = [0; 4096];
        while let Ok((length, _)) = socket.recv_from(&mut bytes).await {
            if let Ok(message) = bprotocol::deserialize_message::<ByteBufOwned>(&bytes[..length]) {
                messages.push(message);
            }
        }
    })
    .await;
    return messages;
}

fn announces(messages: &[Message<ByteBufOwned>]) -> usize {
    return messages
        .iter()
        .filter(|message| matches!(message.kind, MessageKind::AnnouncePeer(_)))
        .count();
}

async fn lookup_node(family: IpAddr, roots: &[(Id20, SocketAddr)]) -> Result<RunningNode> {
    let own = node_id::generate(family, [0x7a; 20]);
    let mut table = RoutingTable::new(own, None);
    for (id, address) in roots {
        table.add_node(*id, *address);
    }
    let (ipv4, ipv6) = if family.is_ipv4() {
        (Some(table), None)
    } else {
        (None, Some(table))
    };
    let state = DhtBuilder::with_config(DhtConfig {
        listen_addr: Some(SocketAddr::new(family, 0)),
        peer_id: Some(own),
        bootstrap_addrs: Some(Vec::new()),
        routing_table: ipv4,
        routing_table_v6: ipv6,
        ..Default::default()
    })
    .await?;
    return Ok(RunningNode { state });
}

/// Receives the next response or error, skipping queries the node sends on its own
/// (it verifies newly admitted contacts with a ping).
async fn receive_reply(socket: &UdpSocket) -> Result<(Message<ByteBufOwned>, SocketAddr)> {
    loop {
        let (message, source, _) = receive(socket).await?;
        if matches!(
            message.kind,
            MessageKind::Response(_) | MessageKind::Error(_)
        ) {
            return Ok((message, source));
        }
    }
}

async fn expect_response(
    socket: &UdpSocket,
    node: &Dht,
    transaction: &[u8],
) -> Result<Response<ByteBufOwned>> {
    let (message, source) = receive_reply(socket).await?;
    ensure!(source == node.listen_addr(), "unexpected response source");
    ensure!(
        message.transaction_id.as_ref() == transaction,
        "transaction mismatch: expected {:?}, received {:?}",
        String::from_utf8_lossy(transaction),
        message
    );
    match message.kind {
        MessageKind::Response(response) => {
            ensure!(response.id == node.node_id());
            return Ok(response);
        }
        other => anyhow::bail!("expected a response, received {other:?}"),
    }
}

#[tokio::test]
async fn queries_from_non_compliant_nodes_are_answered_without_routing_admission() -> Result<()> {
    for family in families() {
        // IPv4 loopback is a local-network address, exempt from BEP 42 (treated as compliant).
        let exempt = family.is_ipv4();
        let node = RunningNode::new(family, false).await?;
        let client = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        let source = client.local_addr()?;
        let id = invalid_id(family, 0x71);
        assert_eq!(node_id::is_valid(id, family), exempt);
        let target = node.state.listen_addr();
        let info_hash = Id20::new([0x72; 20]);
        let expected_contacts = usize::from(exempt);

        send(
            &client,
            target,
            b"nc-ping",
            MessageKind::PingRequest(PingRequest { id }),
            false,
        )
        .await?;
        let response = expect_response(&client, &node.state, b"nc-ping").await?;
        assert!(response.token.is_none());
        assert_eq!(contacts(&node.state).len(), expected_contacts);

        send(
            &client,
            target,
            b"nc-find",
            MessageKind::FindNodeRequest(FindNodeRequest {
                id,
                target: info_hash,
                want: None,
            }),
            false,
        )
        .await?;
        expect_response(&client, &node.state, b"nc-find").await?;
        assert_eq!(contacts(&node.state).len(), expected_contacts);

        send(
            &client,
            target,
            b"nc-get",
            MessageKind::GetPeersRequest(GetPeersRequest {
                id,
                info_hash,
                want: None,
            }),
            false,
        )
        .await?;
        let response = expect_response(&client, &node.state, b"nc-get").await?;
        let token = response
            .token
            .context("get_peers response without a token")?;
        assert_eq!(contacts(&node.state).len(), expected_contacts);

        // announce_peer is serviced with the normal token validation.
        send(
            &client,
            target,
            b"nc-announce",
            MessageKind::AnnouncePeer(AnnouncePeer {
                id,
                implied_port: 0,
                info_hash,
                port: 6881,
                token: token.clone(),
            }),
            false,
        )
        .await?;
        expect_response(&client, &node.state, b"nc-announce").await?;
        assert_eq!(contacts(&node.state).len(), expected_contacts);

        send(
            &client,
            target,
            b"nc-get-again",
            MessageKind::GetPeersRequest(GetPeersRequest {
                id,
                info_hash,
                want: None,
            }),
            false,
        )
        .await?;
        let response = expect_response(&client, &node.state, b"nc-get-again").await?;
        let stored = response.values.context("announced peer was not stored")?;
        assert!(
            stored
                .iter()
                .any(|peer| peer.0 == SocketAddr::new(source.ip(), 6881))
        );

        // A forged token is still rejected: only the storage-target check is relaxed.
        send(
            &client,
            target,
            b"nc-bad-token",
            MessageKind::AnnouncePeer(AnnouncePeer {
                id,
                implied_port: 0,
                info_hash,
                port: 6882,
                token: ByteBufOwned::from(&b"forged"[..]),
            }),
            false,
        )
        .await?;
        let (message, _) = receive_reply(&client).await?;
        assert_eq!(message.transaction_id.as_ref(), b"nc-bad-token");
        assert!(matches!(message.kind, MessageKind::Error(_)));
        assert_eq!(contacts(&node.state).len(), expected_contacts);
    }
    return Ok(());
}

#[tokio::test]
async fn lookup_uses_peers_and_nodes_from_non_compliant_node_but_never_announces_to_it()
-> Result<()> {
    for family in families() {
        let exempt = family.is_ipv4();
        let root = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        let responder = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        let next = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        let root_id = node_id::generate(family, [0x81; 20]);
        let responder_id = invalid_id(family, 0x82);
        let next_id = node_id::generate(family, [0x83; 20]);
        assert_eq!(node_id::is_valid(responder_id, family), exempt);
        let info_hash = Id20::new([0x84; 20]);
        let peer = SocketAddr::new(family, 40404);

        let node = lookup_node(family, &[(root_id, root.local_addr()?)]).await?;
        let mut peers = node.state.get_peers(info_hash, Some(6881));

        let (query, source) = receive_get_peers(&root).await?;
        reply(
            &root,
            source,
            &query,
            with_nodes(
                Response {
                    id: root_id,
                    token: Some(ByteBufOwned::from(&b"root-token"[..])),
                    ..Default::default()
                },
                &[(responder_id, responder.local_addr()?)],
            ),
        )
        .await?;

        let (query, source) = receive_get_peers(&responder).await?;
        reply(
            &responder,
            source,
            &query,
            with_nodes(
                Response {
                    id: responder_id,
                    values: Some(vec![Compact(peer)]),
                    token: Some(ByteBufOwned::from(&b"responder-token"[..])),
                    ..Default::default()
                },
                &[(next_id, next.local_addr()?)],
            ),
        )
        .await?;

        // The node list of the non-compliant responder is followed.
        let (query, source) = receive_get_peers(&next).await?;
        reply(
            &next,
            source,
            &query,
            Response {
                id: next_id,
                token: Some(ByteBufOwned::from(&b"next-token"[..])),
                ..Default::default()
            },
        )
        .await?;

        // Its peers are delivered.
        let found = timeout(Duration::from_secs(1), peers.next())
            .await
            .context("no peer delivered")?;
        assert_eq!(found, Some(peer));

        // announce_peer goes to compliant nodes, but not to the non-compliant one.
        let window = Duration::from_millis(300);
        assert_eq!(announces(&drain(&root, window).await), 1);
        assert_eq!(announces(&drain(&next, window).await), 1);
        assert_eq!(
            announces(&drain(&responder, window).await),
            usize::from(exempt)
        );

        let table_ids = contacts(&node.state)
            .into_iter()
            .map(|(id, _)| id)
            .collect::<Vec<_>>();
        assert!(table_ids.contains(&root_id));
        assert!(table_ids.contains(&next_id));
        assert_eq!(table_ids.contains(&responder_id), exempt);
    }
    return Ok(());
}

/// Runs a lookup where `closer` nodes (9th = `far`) are returned by the root, `closer`
/// all respond before `far`. Returns whether `far` received announce_peer.
async fn far_node_is_announced_to(
    family: IpAddr,
    closer_ids: &[Id20],
    far_id: Id20,
    info_hash: Id20,
) -> Result<bool> {
    let root = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
    let root_id = node_id::generate(family, [0x90; 20]);
    let far = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
    let mut closer = Vec::new();
    for _ in closer_ids {
        closer.push(UdpSocket::bind(SocketAddr::new(family, 0)).await?);
    }
    let node = lookup_node(family, &[(root_id, root.local_addr()?)]).await?;
    let _peers = node.state.get_peers(info_hash, Some(6881));

    let mut advertised = Vec::new();
    for (id, socket) in closer_ids.iter().zip(&closer) {
        advertised.push((*id, socket.local_addr()?));
    }
    advertised.push((far_id, far.local_addr()?));
    let (query, source) = receive_get_peers(&root).await?;
    reply(
        &root,
        source,
        &query,
        with_nodes(
            Response {
                id: root_id,
                token: Some(ByteBufOwned::from(&b"root-token"[..])),
                ..Default::default()
            },
            &advertised,
        ),
    )
    .await?;

    for (id, socket) in closer_ids.iter().zip(&closer) {
        let (query, source) = receive_get_peers(socket).await?;
        reply(
            socket,
            source,
            &query,
            Response {
                id: *id,
                token: Some(ByteBufOwned::from(&b"closer-token"[..])),
                ..Default::default()
            },
        )
        .await?;
    }
    // Let the lookup process the closer responses before the far node answers.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (query, source) = receive_get_peers(&far).await?;
    reply(
        &far,
        source,
        &query,
        Response {
            id: far_id,
            token: Some(ByteBufOwned::from(&b"far-token"[..])),
            ..Default::default()
        },
    )
    .await?;
    let announced = announces(&drain(&far, Duration::from_millis(300)).await) > 0;
    return Ok(announced);
}

#[tokio::test]
async fn non_compliant_nodes_do_not_count_towards_the_closest_eight() -> Result<()> {
    let family = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let info_hash = node_id::generate(family, [0x30; 20]);
    // Shares the BEP 42 prefix of info_hash, so it is very close to it.
    let compliant = (1..=8u8)
        .map(|i| {
            let mut random = [i; 20];
            random[19] = 0x30;
            node_id::generate(family, random)
        })
        .collect::<Vec<_>>();
    let non_compliant = compliant
        .iter()
        .map(|id| {
            let mut id = *id;
            id.0[2] ^= 0x08;
            id
        })
        .collect::<Vec<_>>();
    for id in &non_compliant {
        assert!(!node_id::is_valid(*id, family));
    }
    // A compliant node that is farther from info_hash than all of the above.
    let far = (1..8u8)
        .map(|r| {
            let mut random = [0x55; 20];
            random[19] = 0x30 + r;
            node_id::generate(family, random)
        })
        .max_by_key(|id| id.distance(&info_hash))
        .unwrap();
    for id in compliant.iter().chain(&non_compliant) {
        assert!(far.distance(&info_hash) > id.distance(&info_hash));
    }
    assert!(node_id::is_valid(far, family));

    // Control: eight compliant closer nodes responded, so the far node is not a target.
    assert!(!far_node_is_announced_to(family, &compliant, far, info_hash).await?);
    // Eight non-compliant closer responses do not count, so the far node still is.
    assert!(far_node_is_announced_to(family, &non_compliant, far, info_hash).await?);

    // Local-network exempt nodes (IPv4 loopback) are compliant, whatever their ID.
    let family = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let exempt = non_compliant.clone();
    assert!(exempt.iter().all(|id| node_id::is_valid(*id, family)));
    assert!(!far_node_is_announced_to(family, &exempt, far, info_hash).await?);
    return Ok(());
}

// ---- BEP 5 error replies, `values` omission, token and peer-store behaviour over real UDP ----

/// A KRPC query with raw method name and (already bencoded) arguments.
fn raw_query(method: &str, arguments: &[u8], transaction: &[u8]) -> Vec<u8> {
    let mut packet = b"d1:a".to_vec();
    packet.extend_from_slice(arguments);
    packet.extend_from_slice(format!("1:q{}:{method}", method.len()).as_bytes());
    packet.extend_from_slice(format!("1:t{}:", transaction.len()).as_bytes());
    packet.extend_from_slice(transaction);
    packet.extend_from_slice(b"1:y1:qe");
    return packet;
}

fn id_argument(id: Id20) -> Vec<u8> {
    let mut arguments = b"d2:id20:".to_vec();
    arguments.extend_from_slice(&id.0);
    arguments.push(b'e');
    return arguments;
}

async fn expect_error(socket: &UdpSocket, transaction: &[u8]) -> Result<(i32, Vec<u8>)> {
    let (message, _) = receive_reply(socket).await?;
    ensure!(
        message.transaction_id.as_ref() == transaction,
        "transaction mismatch: {message:?}"
    );
    match message.kind {
        MessageKind::Error(error) => return Ok((error.code, error.description.as_ref().to_vec())),
        other => anyhow::bail!("expected an error reply, received {other:?}"),
    }
}

async fn assert_no_reply(socket: &UdpSocket) {
    let mut bytes = [0; 2048];
    assert!(
        timeout(Duration::from_millis(250), socket.recv_from(&mut bytes))
            .await
            .is_err(),
        "unexpected reply"
    );
}

#[tokio::test]
async fn unknown_methods_receive_error_204_with_the_same_transaction_id() -> Result<()> {
    for family in families() {
        let node = RunningNode::new(family, false).await?;
        let client = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        let target = node.state.listen_addr();
        let id = node_id::generate(family, [0x51; 20]);
        for method in ["get", "put", "sample_infohashes", "vote"] {
            let transaction = format!("tx-{method}");
            client
                .send_to(
                    &raw_query(method, &id_argument(id), transaction.as_bytes()),
                    target,
                )
                .await?;
            let (code, description) = expect_error(&client, transaction.as_bytes()).await?;
            assert_eq!(code, 204, "{method}");
            assert_eq!(description, b"Method Unknown");
        }
        // The sender is not admitted to the routing table, a ping is (control).
        assert!(contacts(&node.state).is_empty());
        ping(&client, &node.state, b"control", false).await?;
        assert_eq!(contacts(&node.state).len(), 1);
    }
    return Ok(());
}

#[tokio::test]
async fn known_methods_with_invalid_arguments_receive_error_203() -> Result<()> {
    for family in families() {
        let node = RunningNode::new(family, false).await?;
        let client = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        let target = node.state.listen_addr();
        let id = node_id::generate(family, [0x51; 20]);
        let mut short_id = b"d2:id19:".to_vec();
        short_id.extend_from_slice(&id.0[..19]);
        short_id.push(b'e');
        let cases: [(&str, Vec<u8>); 5] = [
            ("ping", short_id),
            ("ping", b"de".to_vec()),
            ("find_node", id_argument(id)),
            ("get_peers", id_argument(id)),
            ("announce_peer", id_argument(id)),
        ];
        for (index, (method, arguments)) in cases.iter().enumerate() {
            let transaction = format!("bad-{index}");
            client
                .send_to(
                    &raw_query(method, arguments, transaction.as_bytes()),
                    target,
                )
                .await?;
            let (code, description) = expect_error(&client, transaction.as_bytes()).await?;
            assert_eq!(code, 203, "{method}");
            assert_eq!(description, b"Protocol Error");
        }
        assert!(contacts(&node.state).is_empty());

        // Without a usable transaction id (missing, or not a string) nothing is sent back.
        for packet in [
            &b"d1:ad2:id20:abcdefghij0123456789e1:q3:get1:y1:qe"[..],
            b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:ti5e1:y1:qe",
        ] {
            client.send_to(packet, target).await?;
            assert_no_reply(&client).await;
        }
    }
    return Ok(());
}

#[tokio::test]
async fn read_only_node_answers_neither_unknown_nor_invalid_queries() -> Result<()> {
    for family in families() {
        let node = RunningNode::new(family, true).await?;
        let client = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        let target = node.state.listen_addr();
        let id = node_id::generate(family, [0x51; 20]);
        for packet in [
            raw_query("get", &id_argument(id), b"ro-unknown"),
            raw_query("ping", b"de", b"ro-invalid"),
            raw_query("ping", &id_argument(id), b"ro-valid"),
        ] {
            client.send_to(&packet, target).await?;
            assert_no_reply(&client).await;
        }
        assert!(contacts(&node.state).is_empty());
    }
    return Ok(());
}

async fn raw_get_peers(
    client: &UdpSocket,
    target: SocketAddr,
    id: Id20,
    info_hash: Id20,
    transaction: &[u8],
) -> Result<Vec<u8>> {
    send(
        client,
        target,
        transaction,
        MessageKind::GetPeersRequest(GetPeersRequest {
            id,
            info_hash,
            want: None,
        }),
        false,
    )
    .await?;
    // Skip queries the node sends on its own (it pings newly admitted contacts).
    let mut bytes = [0; 2048];
    loop {
        let (length, _) = timeout(Duration::from_secs(1), client.recv_from(&mut bytes)).await??;
        let message = bprotocol::deserialize_message::<ByteBufOwned>(&bytes[..length])?;
        if matches!(
            message.kind,
            MessageKind::Response(_) | MessageKind::Error(_)
        ) {
            return Ok(bytes[..length].to_vec());
        }
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    return haystack
        .windows(needle.len())
        .any(|window| window == needle);
}

#[tokio::test]
async fn get_peers_omits_values_without_peers_and_tokens_are_bound_to_the_ip_only() -> Result<()> {
    for family in families() {
        let node = RunningNode::new(family, false).await?;
        let client = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        let other_port = UdpSocket::bind(SocketAddr::new(family, 0)).await?;
        let target = node.state.listen_addr();
        let id = node_id::generate(family, [0x51; 20]);
        let info_hash = Id20::new([0x5a; 20]);

        let bytes = raw_get_peers(&client, target, id, info_hash, b"gp-empty").await?;
        assert!(!contains(&bytes, b"6:values"), "{bytes:?}");
        assert!(contains(&bytes, b"5:token8:"), "{bytes:?}");
        let message = bprotocol::deserialize_message::<ByteBufOwned>(&bytes)?;
        let MessageKind::Response(response) = message.kind else {
            anyhow::bail!("expected a get_peers response");
        };
        assert!(response.values.is_none());
        let token = response.token.context("no token")?;
        assert_eq!(token.as_ref().len(), 8);

        // The token works from a different port on the same IP, with another node id.
        send(
            &other_port,
            target,
            b"gp-announce",
            MessageKind::AnnouncePeer(AnnouncePeer {
                id: node_id::generate(family, [0x52; 20]),
                implied_port: 0,
                info_hash,
                port: 6881,
                token: token.clone(),
            }),
            false,
        )
        .await?;
        let (message, _) = receive_reply(&other_port).await?;
        assert!(
            matches!(message.kind, MessageKind::Response(_)),
            "{message:?}"
        );

        let bytes = raw_get_peers(&client, target, id, info_hash, b"gp-full").await?;
        assert!(contains(&bytes, b"6:valuesl"), "{bytes:?}");

        // A token for another IP is rejected with 203.
        let foreign = match family {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 2)),
        };
        let foreign = match UdpSocket::bind(SocketAddr::new(foreign, 0)).await {
            Ok(socket) => socket,
            // Loopback aliases are not available everywhere (IPv6 only has ::1).
            Err(_) => continue,
        };
        send(
            &foreign,
            target,
            b"gp-foreign",
            MessageKind::AnnouncePeer(AnnouncePeer {
                id,
                implied_port: 0,
                info_hash,
                port: 6882,
                token,
            }),
            false,
        )
        .await?;
        let (code, description) = expect_error(&foreign, b"gp-foreign").await?;
        assert_eq!(code, 203);
        assert_eq!(description, b"Bad Token");
    }
    return Ok(());
}
