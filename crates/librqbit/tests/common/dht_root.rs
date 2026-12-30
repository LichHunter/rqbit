//! A bootstrap DHT node that answers like a real one and writes down every query it gets.
//!
//! The real rqbit DHT node cannot say which info hashes were announced to it, only whether a
//! given one was. This one records every `get_peers` and `announce_peer` (hash, who asked, the
//! port announced), so a test can assert exactly which ids a client searched for and announced.
//! It stores announced peers and returns them to `get_peers`, so it serves a real swarm.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result};
use buffers::ByteBuf;
use tokio::{net::UdpSocket, task::JoinHandle, time::sleep};

/// The token every `get_peers` reply carries. An announce must send it back.
const TOKEN: &[u8] = b"rootoken";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DhtQueryKind {
    Ping,
    FindNode,
    GetPeers,
    AnnouncePeer,
    Other(String),
}

#[derive(Clone, Debug)]
pub struct DhtQuery {
    pub kind: DhtQueryKind,
    /// The UDP address the query came from (the DHT node of the client).
    pub from: SocketAddr,
    pub info_hash: Option<[u8; 20]>,
    /// The node id of the sender. A node looks up its own id when it bootstraps and refreshes,
    /// with the same query as a search for a torrent.
    pub sender: Option<[u8; 20]>,
    /// The `port` argument of an announce.
    pub port: Option<u16>,
    pub implied_port: bool,
    /// An announce that carried the token this node issued.
    pub token_valid: bool,
}

#[derive(Default)]
struct State {
    queries: Vec<DhtQuery>,
    peers: BTreeMap<[u8; 20], BTreeSet<SocketAddr>>,
}

pub struct RecordingDhtRoot {
    address: SocketAddr,
    state: Arc<Mutex<State>>,
    task: JoinHandle<()>,
}

fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(bytes);
}

fn dict_value<'a>(
    dict: &'a std::collections::HashMap<ByteBuf<'a>, bencode::BencodeValue<ByteBuf<'a>>>,
    key: &'static [u8],
) -> Option<&'a bencode::BencodeValue<ByteBuf<'a>>> {
    return dict.get(&ByteBuf(key));
}

fn bytes_value<'a>(
    dict: &'a std::collections::HashMap<ByteBuf<'a>, bencode::BencodeValue<ByteBuf<'a>>>,
    key: &'static [u8],
) -> Option<&'a [u8]> {
    return match dict_value(dict, key)? {
        bencode::BencodeValue::Bytes(bytes) => Some(bytes.0),
        _ => None,
    };
}

impl RecordingDhtRoot {
    pub async fn start() -> Result<Self> {
        return Self::start_on(Ipv4Addr::LOCALHOST.into()).await;
    }

    /// A node on `address` (a loopback address of either family).
    pub async fn start_on(address: IpAddr) -> Result<Self> {
        anyhow::ensure!(address.is_loopback(), "the fixture node is loopback only");
        let socket = UdpSocket::bind((address, 0)).await?;
        let address = socket.local_addr()?;
        let state: Arc<Mutex<State>> = Arc::default();
        let task = tokio::spawn({
            let state = state.clone();
            async move {
                // IPv4 loopback nodes are exempt from BEP 42, so any id will do. IPv6 has no such
                // exemption, so the id of a node on `::1` has to be the one BEP 42 derives from
                // its address.
                let own_id = if address.is_ipv6() {
                    dht::node_id::generate(address.ip(), [0x5a; 20]).0
                } else {
                    [0x5a; 20]
                };
                let mut buffer = vec![0u8; 8192];
                loop {
                    let Ok((length, from)) = socket.recv_from(&mut buffer).await else {
                        return;
                    };
                    if let Some(reply) = handle(&state, &own_id, &buffer[..length], from) {
                        let _ = socket.send_to(&reply, from).await;
                    }
                }
            }
        });
        return Ok(Self {
            address,
            state,
            task,
        });
    }

    pub fn address(&self) -> SocketAddr {
        return self.address;
    }

    pub fn queries(&self) -> Vec<DhtQuery> {
        return self.state.lock().unwrap().queries.clone();
    }

    /// The torrents `get_peers` queries asked for, optionally only those from `from`. A lookup of
    /// the sender's own node id is not a search for a torrent and is left out.
    pub fn searched(&self, from: Option<SocketAddr>) -> BTreeSet<[u8; 20]> {
        return self
            .queries()
            .into_iter()
            .filter(|query| query.kind == DhtQueryKind::GetPeers)
            .filter(|query| from.is_none_or(|from| query.from == from))
            .filter(|query| query.info_hash != query.sender)
            .filter_map(|query| query.info_hash)
            .collect();
    }

    /// The hashes announced (with the token this node issued) for `port`, if given.
    pub fn announced(&self, port: Option<u16>) -> BTreeSet<[u8; 20]> {
        return self
            .queries()
            .into_iter()
            .filter(|query| query.kind == DhtQueryKind::AnnouncePeer && query.token_valid)
            .filter(|query| port.is_none_or(|port| query.port == Some(port)))
            .filter_map(|query| query.info_hash)
            .collect();
    }

    /// Every hash anyone announced or searched for: what a private torrent must never be in.
    pub fn touched(&self) -> BTreeSet<[u8; 20]> {
        return self
            .queries()
            .into_iter()
            .filter(|query| {
                matches!(
                    query.kind,
                    DhtQueryKind::GetPeers | DhtQueryKind::AnnouncePeer
                ) && query.info_hash != query.sender
            })
            .filter_map(|query| query.info_hash)
            .collect();
    }

    pub fn peers_of(&self, hash: [u8; 20]) -> BTreeSet<SocketAddr> {
        return self
            .state
            .lock()
            .unwrap()
            .peers
            .get(&hash)
            .cloned()
            .unwrap_or_default();
    }

    /// Wait until `condition` holds of this node, or fail after `within`.
    pub async fn wait_for(
        &self,
        what: &str,
        within: Duration,
        mut condition: impl FnMut(&Self) -> bool,
    ) -> Result<()> {
        return tokio::time::timeout(within, async {
            while !condition(self) {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .with_context(|| {
            format!(
                "timed out waiting for {what}; the DHT root saw {:?}",
                self.queries()
                    .iter()
                    .map(|query| {
                        return (
                            &query.kind,
                            query.from.port(),
                            query.info_hash.map(hex::encode),
                            query.port,
                            query.token_valid,
                        );
                    })
                    .collect::<Vec<_>>()
            )
        });
    }
}

impl Drop for RecordingDhtRoot {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Answer one datagram, if it is a query we know. Errors (203 protocol) for the rest.
fn handle(
    state: &Mutex<State>,
    own_id: &[u8; 20],
    datagram: &[u8],
    from: SocketAddr,
) -> Option<Vec<u8>> {
    let decoded = bencode::dyn_from_bytes::<ByteBuf>(datagram).ok()?;
    let bencode::BencodeValue::Dict(message) = decoded else {
        return None;
    };
    if bytes_value(&message, b"y")? != b"q" {
        return None;
    }
    let transaction = bytes_value(&message, b"t")?;
    let method = bytes_value(&message, b"q")?;
    let Some(bencode::BencodeValue::Dict(arguments)) = dict_value(&message, b"a") else {
        return None;
    };
    let info_hash: Option<[u8; 20]> = bytes_value(arguments, b"info_hash")
        .or_else(|| bytes_value(arguments, b"target"))
        .and_then(|bytes| return bytes.try_into().ok());
    let mut query = DhtQuery {
        kind: match method {
            b"ping" => DhtQueryKind::Ping,
            b"find_node" => DhtQueryKind::FindNode,
            b"get_peers" => DhtQueryKind::GetPeers,
            b"announce_peer" => DhtQueryKind::AnnouncePeer,
            other => DhtQueryKind::Other(String::from_utf8_lossy(other).into_owned()),
        },
        from,
        info_hash,
        sender: bytes_value(arguments, b"id").and_then(|bytes| return bytes.try_into().ok()),
        port: None,
        implied_port: false,
        token_valid: false,
    };

    // The `r` dictionary, keys sorted.
    let mut reply = Vec::new();
    let mut response: Vec<(&[u8], Vec<u8>)> = Vec::new();
    let mut id = Vec::new();
    write_bytes(&mut id, own_id);
    response.push((b"id", id));
    match query.kind {
        DhtQueryKind::Ping => {}
        DhtQueryKind::FindNode => {
            let mut nodes = Vec::new();
            write_bytes(&mut nodes, b"");
            response.push((b"nodes", nodes));
        }
        DhtQueryKind::GetPeers => {
            let mut nodes = Vec::new();
            write_bytes(&mut nodes, b"");
            response.push((b"nodes", nodes));
            let mut token = Vec::new();
            write_bytes(&mut token, TOKEN);
            response.push((b"token", token));
            let known = info_hash.and_then(|hash| {
                return state.lock().unwrap().peers.get(&hash).cloned();
            });
            if let Some(known) = known.filter(|known| !known.is_empty()) {
                let mut values = b"l".to_vec();
                for peer in known {
                    // 6 bytes for an IPv4 peer and 18 for an IPv6 one (BEP 32).
                    let mut compact = match peer.ip() {
                        IpAddr::V4(ip) => ip.octets().to_vec(),
                        IpAddr::V6(ip) => ip.octets().to_vec(),
                    };
                    compact.extend_from_slice(&peer.port().to_be_bytes());
                    write_bytes(&mut values, &compact);
                }
                values.push(b'e');
                response.push((b"values", values));
            }
        }
        DhtQueryKind::AnnouncePeer => {
            query.token_valid = bytes_value(arguments, b"token") == Some(TOKEN);
            query.implied_port = matches!(
                dict_value(arguments, b"implied_port"),
                Some(bencode::BencodeValue::Integer(1))
            );
            query.port = match dict_value(arguments, b"port") {
                Some(bencode::BencodeValue::Integer(port)) => u16::try_from(*port).ok(),
                _ => None,
            };
            if !query.token_valid {
                state.lock().unwrap().queries.push(query);
                return Some(error(transaction, 203, "bad token"));
            }
            if let Some(hash) = info_hash {
                let port = if query.implied_port {
                    Some(from.port())
                } else {
                    query.port
                };
                if let Some(port) = port.filter(|port| *port != 0) {
                    state
                        .lock()
                        .unwrap()
                        .peers
                        .entry(hash)
                        .or_default()
                        .insert(SocketAddr::new(from.ip(), port));
                }
            }
        }
        DhtQueryKind::Other(_) => {
            state.lock().unwrap().queries.push(query);
            return Some(error(transaction, 204, "method unknown"));
        }
    }
    state.lock().unwrap().queries.push(query);

    reply.extend_from_slice(b"d1:rd");
    for (key, value) in response {
        write_bytes(&mut reply, key);
        reply.extend_from_slice(&value);
    }
    reply.extend_from_slice(b"e1:t");
    write_bytes(&mut reply, transaction);
    reply.extend_from_slice(b"1:y1:re");
    return Some(reply);
}

fn error(transaction: &[u8], code: i64, message: &str) -> Vec<u8> {
    let mut reply = b"d1:eli".to_vec();
    reply.extend_from_slice(code.to_string().as_bytes());
    reply.push(b'e');
    write_bytes(&mut reply, message.as_bytes());
    reply.extend_from_slice(b"e1:t");
    write_bytes(&mut reply, transaction);
    reply.extend_from_slice(b"1:y1:ee");
    return reply;
}
