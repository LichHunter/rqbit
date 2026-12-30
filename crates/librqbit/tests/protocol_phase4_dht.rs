#![allow(clippy::needless_return)]

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::Deref,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use bencode::ByteBufOwned;
use dht::{Dht, DhtBuilder, DhtConfig};
use futures::StreamExt;
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, DhtNodeConfig, ListenerMode, ListenerOptions,
    ManagedTorrent, Session, SessionOptions,
};
use librqbit_core::hash_id::Id20;
use librqbit_protocol_test_support::{
    fixtures::TorrentFixture,
    peer::{handshake, wire_message},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;

const DEADLINE: Duration = Duration::from_secs(30);
const QUIET: Duration = Duration::from_millis(350);
const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

struct LocalDht(Dht);

impl LocalDht {
    async fn new(address: IpAddr, bootstrap: Vec<String>) -> Result<Self> {
        let node = timeout(
            DEADLINE,
            DhtBuilder::with_config(DhtConfig {
                listen_addr: Some(SocketAddr::new(address, 0)),
                bootstrap_addrs: Some(bootstrap),
                ..Default::default()
            }),
        )
        .await
        .context("local DHT construction timed out")??;
        ensure!(node.listen_addr().ip() == address);
        ensure!(dht::node_id::is_valid(node.node_id(), address));
        return Ok(Self(node));
    }

    fn config(&self) -> DhtNodeConfig {
        return DhtNodeConfig {
            listen_addr: SocketAddr::new(self.listen_addr().ip(), 0),
            bootstrap_addrs: vec![self.listen_addr().to_string()],
            read_only: false,
            node_id: None,
        };
    }

    async fn shutdown(&self) -> Result<()> {
        self.cancellation_token().cancel();
        drop(released_socket(self.listen_addr()).await?);
        return Ok(());
    }
}

impl Deref for LocalDht {
    type Target = Dht;

    fn deref(&self) -> &Self::Target {
        return &self.0;
    }
}

impl Drop for LocalDht {
    fn drop(&mut self) {
        self.cancellation_token().cancel();
    }
}

struct TestSession(Arc<Session>);

impl TestSession {
    async fn new(root: &Path, listen_ip: IpAddr, configs: Vec<DhtNodeConfig>) -> Result<Self> {
        let reservation = std::net::TcpListener::bind(SocketAddr::new(listen_ip, 0))?;
        let listen_addr = reservation.local_addr()?;
        drop(reservation);
        let ipv4_only =
            listen_ip.is_ipv4() && configs.iter().all(|config| config.listen_addr.is_ipv4());
        let session = timeout(
            DEADLINE,
            Session::new_with_opts(
                root.to_owned(),
                SessionOptions {
                    dht: None,
                    dht_nodes: Some(configs.clone()),
                    persistence: None,
                    disable_trackers: true,
                    disable_local_service_discovery: true,
                    ipv4_only,
                    listen: Some(ListenerOptions {
                        mode: ListenerMode::TcpOnly,
                        listen_addr,
                        announce_port: Some(listen_addr.port()),
                        ipv4_only,
                        enable_upnp_port_forwarding: false,
                        ..Default::default()
                    }),
                    connect: Some(ConnectionOptions {
                        enable_tcp: true,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ),
        )
        .await
        .context("DHT-only Session initialization timed out")??;
        ensure!(session.listen_addr() == Some(listen_addr));
        ensure!(session.announce_port() == Some(listen_addr.port()));
        ensure!(session.get_dht_nodes().len() == configs.len());
        return Ok(Self(session));
    }

    async fn seed(&self, fixture: &TorrentFixture) -> Result<Arc<ManagedTorrent>> {
        let handle = timeout(
            DEADLINE,
            self.add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    overwrite: true,
                    disable_trackers: true,
                    ..Default::default()
                }),
            ),
        )
        .await
        .context("DHT-only seed addition timed out")??
        .into_handle()
        .context("missing DHT seed handle")?;
        timeout(DEADLINE, handle.wait_until_completed())
            .await
            .context("DHT seed verification timed out")??;
        return Ok(handle);
    }

    async fn download(&self, fixture: &TorrentFixture) -> Result<Arc<ManagedTorrent>> {
        let handle = timeout(
            DEADLINE,
            self.add_torrent(
                AddTorrent::from_url(magnet(fixture)),
                Some(AddTorrentOptions {
                    disable_trackers: true,
                    ..Default::default()
                }),
            ),
        )
        .await
        .context("DHT-only magnet metadata acquisition timed out")??
        .into_handle()
        .context("missing DHT magnet handle")?;
        return Ok(handle);
    }

    async fn shutdown(&self) -> Result<()> {
        let nodes = self.get_dht_nodes();
        timeout(Duration::from_secs(5), self.stop())
            .await
            .context("DHT-only Session shutdown timed out")?;
        for node in nodes {
            ensure!(node.cancellation_token().is_cancelled());
            drop(released_socket(node.listen_addr()).await?);
        }
        return Ok(());
    }
}

impl Deref for TestSession {
    type Target = Arc<Session>;

    fn deref(&self) -> &Self::Target {
        return &self.0;
    }
}

impl Drop for TestSession {
    fn drop(&mut self) {
        self.cancellation_token().cancel();
    }
}

fn magnet(fixture: &TorrentFixture) -> String {
    return format!(
        "magnet:?xt=urn:btih:{}",
        Id20::new(fixture.info_hash).as_string()
    );
}

async fn released_socket(address: SocketAddr) -> Result<UdpSocket> {
    return timeout(Duration::from_secs(3), async {
        loop {
            match UdpSocket::bind(address).await {
                Ok(socket) => return Ok(socket),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                    sleep(Duration::from_millis(10)).await
                }
                Err(error) => return Err(error.into()),
            }
        }
    })
    .await
    .with_context(|| format!("DHT socket {address} was not released"))?;
}

fn has_contact(node: &Dht, address: SocketAddr, id: Id20) -> bool {
    return node.with_routing_tables(|v4, v6| {
        v4.iter()
            .chain(v6.iter())
            .any(|contact| contact.addr() == address && contact.id() == id)
    });
}

fn contacts(node: &Dht) -> Vec<(SocketAddr, Id20)> {
    return node.with_routing_tables(|v4, v6| {
        v4.iter()
            .chain(v6.iter())
            .map(|contact| (contact.addr(), contact.id()))
            .collect()
    });
}

async fn contact_visible(root: &LocalDht, node: &Dht) -> Result<()> {
    timeout(DEADLINE, async {
        while !has_contact(root, node.listen_addr(), node.node_id()) {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .with_context(|| {
        format!(
            "real bootstrap {} never admitted {}",
            root.listen_addr(),
            node.listen_addr()
        )
    })?;
    return Ok(());
}

async fn advertised(root: &LocalDht, fixture: &TorrentFixture, peer: SocketAddr) -> Result<()> {
    let probe = LocalDht::new(
        root.listen_addr().ip(),
        vec![root.listen_addr().to_string()],
    )
    .await?;
    timeout(DEADLINE, async {
        loop {
            let mut peers = probe.get_peers(Id20::new(fixture.info_hash), None);
            match timeout(Duration::from_millis(200), async {
                while let Some(found) = peers.next().await {
                    if found == peer {
                        return true;
                    }
                }
                return false;
            })
            .await
            {
                Ok(true) => return,
                _ => sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .with_context(|| {
        format!(
            "real get_peers on {} never returned seed {peer}",
            root.listen_addr()
        )
    })?;
    probe.shutdown().await?;
    return Ok(());
}

async fn verified(
    root: &Path,
    fixture: &TorrentFixture,
    handle: &Arc<ManagedTorrent>,
) -> Result<()> {
    ensure!(
        handle.info_hash() == Id20::new(fixture.info_hash),
        "magnet infohash mismatch"
    );
    handle.with_metadata(|_| ())?;
    timeout(DEADLINE, handle.wait_until_completed())
        .await
        .context("DHT-only payload transfer timed out")??;
    let path = root.join(&fixture.name);
    let bytes = tokio::fs::read(&path)
        .await
        .with_context(|| format!("reading {}", path.display()))?;
    fixture.verify(&bytes)?;
    ensure!(
        handle.stats().finished,
        "verified bytes did not finish torrent"
    );
    return Ok(());
}

async fn transfer(addresses: &[IpAddr]) -> Result<()> {
    let directory = tempfile::tempdir()?;
    let seed_root = directory.path().join("seed");
    let download_root = directory.path().join("download");
    let fixture = TorrentFixture::single_file("dht-only.bin", 0x4500, 5 * 16384 + 79, 16384)?;
    fixture.write_seed(&seed_root)?;
    let mut roots = Vec::new();
    for address in addresses {
        roots.push(LocalDht::new(*address, Vec::new()).await?);
    }
    let seed_listen_ip = if addresses.len() > 1 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        addresses[0]
    };
    let seed = TestSession::new(
        &seed_root,
        seed_listen_ip,
        roots.iter().map(LocalDht::config).collect(),
    )
    .await?;
    seed.seed(&fixture).await?;
    for root in &roots {
        advertised(
            root,
            &fixture,
            SocketAddr::new(
                root.listen_addr().ip(),
                seed.listen_addr()
                    .context("seed TCP listener missing")?
                    .port(),
            ),
        )
        .await?;
    }
    let downloader = TestSession::new(
        &download_root,
        addresses[0],
        roots.iter().map(LocalDht::config).collect(),
    )
    .await?;
    let nodes = downloader.get_dht_nodes();
    for (index, node) in nodes.iter().enumerate() {
        ensure!(dht::node_id::is_valid(
            node.node_id(),
            node.listen_addr().ip()
        ));
        for other in &nodes[..index] {
            ensure!(
                node.node_id() != other.node_id(),
                "DHT sources shared identity"
            );
            ensure!(
                node.listen_addr() != other.listen_addr(),
                "DHT sources shared socket"
            );
        }
    }
    let handle = downloader.download(&fixture).await?;
    verified(&download_root, &fixture, &handle).await?;
    for root in &roots {
        let node = nodes
            .iter()
            .find(|node| node.listen_addr().ip() == root.listen_addr().ip())
            .context("missing configured source")?;
        contact_visible(root, node).await?;
    }
    downloader.shutdown().await?;
    seed.shutdown().await?;
    for root in roots {
        root.shutdown().await?;
    }
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv4_dht_only_magnet_resolves_metadata_and_verified_payload() -> Result<()> {
    return transfer(&[V4]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_dht_only_magnet_resolves_metadata_and_verified_payload() -> Result<()> {
    return transfer(&[V6]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn independent_dual_source_dht_nodes_discover_and_transfer() -> Result<()> {
    return transfer(&[V6, V4]).await;
}

#[derive(serde::Serialize, serde::Deserialize)]
struct WireArguments {
    id: ByteBufOwned,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<ByteBufOwned>,
    #[serde(skip_serializing_if = "Option::is_none")]
    info_hash: Option<ByteBufOwned>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct WireQuery {
    a: WireArguments,
    q: ByteBufOwned,
    #[serde(skip_serializing_if = "Option::is_none")]
    ro: Option<u8>,
    t: ByteBufOwned,
    y: ByteBufOwned,
}

#[derive(serde::Serialize)]
struct WireReply {
    r: WireReplyBody,
    t: ByteBufOwned,
    y: ByteBufOwned,
}

#[derive(serde::Serialize)]
struct WireReplyBody {
    id: ByteBufOwned,
    nodes: ByteBufOwned,
    token: ByteBufOwned,
}

#[derive(Clone, Debug)]
struct Query {
    source: SocketAddr,
    method: Vec<u8>,
    id: Vec<u8>,
    info_hash: Option<Vec<u8>>,
    read_only: Option<u8>,
}

struct Recorder {
    address: SocketAddr,
    queries: Arc<Mutex<Vec<Query>>>,
    cancel: CancellationToken,
    task: Option<JoinHandle<Result<()>>>,
}

impl Recorder {
    async fn new() -> Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = socket.local_addr()?;
        let queries = Arc::new(Mutex::new(Vec::new()));
        let cancel = CancellationToken::new();
        let task = tokio::spawn({
            let queries = queries.clone();
            let cancel = cancel.clone();
            async move {
                let mut buffer = [0; 2048];
                loop {
                    let (size, source) = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Ok(()),
                        result = socket.recv_from(&mut buffer) => result?,
                    };
                    let query: WireQuery = bencode::from_bytes(&buffer[..size])
                        .map_err(|error| anyhow::anyhow!("recording bootstrap decode: {error}"))?;
                    ensure!(query.y.as_ref() == b"q", "recorder received non-query");
                    ensure!(source.ip().is_loopback(), "DHT escaped loopback: {source}");
                    {
                        let mut records = queries.lock().unwrap();
                        ensure!(records.len() < 512, "DHT recording bound exceeded");
                        records.push(Query {
                            source,
                            method: query.q.as_ref().to_vec(),
                            id: query.a.id.as_ref().to_vec(),
                            info_hash: query
                                .a
                                .info_hash
                                .as_ref()
                                .map(|hash| hash.as_ref().to_vec()),
                            read_only: query.ro,
                        });
                    }
                    let reply = WireReply {
                        r: WireReplyBody {
                            id: ByteBufOwned::from(&[0x45; 20][..]),
                            nodes: ByteBufOwned::from(&[][..]),
                            token: ByteBufOwned::from(&b"token"[..]),
                        },
                        t: query.t,
                        y: ByteBufOwned::from(&b"r"[..]),
                    };
                    let mut bytes = Vec::new();
                    bencode::bencode_serialize_to_writer(&reply, &mut bytes)?;
                    socket.send_to(&bytes, source).await?;
                }
            }
        });
        return Ok(Self {
            address,
            queries,
            cancel,
            task: Some(task),
        });
    }

    fn snapshot(&self) -> Vec<Query> {
        return self.queries.lock().unwrap().clone();
    }

    async fn saw_lookup(&self, source: SocketAddr, fixture: &TorrentFixture) -> Result<()> {
        timeout(DEADLINE, async {
            loop {
                if self.snapshot().iter().any(|query| {
                    query.source == source
                        && query.method == b"get_peers"
                        && query.info_hash.as_deref() == Some(&fixture.info_hash[..])
                }) {
                    break;
                }
                ensure!(
                    !self.task.as_ref().unwrap().is_finished(),
                    "recording bootstrap failed before lookup"
                );
                sleep(Duration::from_millis(10)).await;
            }
            return Ok(());
        })
        .await
        .context("recording bootstrap never saw expected source/hash lookup")??;
        return Ok(());
    }

    async fn shutdown(mut self) -> Result<()> {
        self.cancel.cancel();
        timeout(Duration::from_secs(3), self.task.take().unwrap())
            .await
            .context("recording bootstrap shutdown timed out")???;
        return Ok(());
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_only_dht_marks_queries_ignores_queries_and_is_not_admitted() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = LocalDht::new(V4, Vec::new()).await?;
    let recorder = Recorder::new().await?;
    let mut config = root.config();
    config.read_only = true;
    config.bootstrap_addrs.push(recorder.address.to_string());
    let session = TestSession::new(directory.path(), V4, vec![config]).await?;
    let node = session
        .get_dht_nodes()
        .pop()
        .context("missing read-only source")?;
    ensure!(node.is_read_only());
    let fixture = TorrentFixture::single_file("read-only.bin", 0x4501, 32768, 16384)?;
    let handle = timeout(
        DEADLINE,
        session.add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                disable_trackers: true,
                ..Default::default()
            }),
        ),
    )
    .await
    .context("read-only torrent initialization timed out")??
    .into_handle()
    .context("missing read-only torrent")?;
    recorder.saw_lookup(node.listen_addr(), &fixture).await?;
    ensure!(!handle.stats().finished);
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    for method in ["ping", "find_node", "get_peers"] {
        let request = WireQuery {
            a: WireArguments {
                id: ByteBufOwned::from(&[0x72; 20][..]),
                target: (method == "find_node").then(|| ByteBufOwned::from(&fixture.info_hash[..])),
                info_hash: (method == "get_peers")
                    .then(|| ByteBufOwned::from(&fixture.info_hash[..])),
            },
            q: ByteBufOwned::from(method.as_bytes()),
            ro: None,
            t: ByteBufOwned::from(&b"probe"[..]),
            y: ByteBufOwned::from(&b"q"[..]),
        };
        let mut bytes = Vec::new();
        bencode::bencode_serialize_to_writer(&request, &mut bytes)?;
        sender.send_to(&bytes, node.listen_addr()).await?;
    }
    let mut buffer = [0; 2048];
    ensure!(
        timeout(QUIET, sender.recv_from(&mut buffer)).await.is_err(),
        "read-only node replied to a query"
    );
    ensure!(
        !has_contact(&root, node.listen_addr(), node.node_id()),
        "read-only source was admitted to bootstrap routing table"
    );
    ensure!(
        !has_contact(&node, sender.local_addr()?, Id20::new([0x72; 20])),
        "read-only node admitted an inbound querying peer"
    );
    let records = recorder.snapshot();
    ensure!(records.iter().any(|query| query.method == b"find_node"));
    ensure!(records.iter().any(|query| query.method == b"get_peers"));
    for query in records {
        ensure!(query.source == node.listen_addr());
        ensure!(query.id == node.node_id().0);
        ensure!(query.read_only == Some(1), "missing BEP43 ro=1: {query:?}");
    }
    session.shutdown().await?;
    recorder.shutdown().await?;
    root.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_dht_node_addition_wakes_existing_magnet_discovery() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = LocalDht::new(V4, Vec::new()).await?;
    let fixture = TorrentFixture::single_file("late-add.bin", 0x4502, 65536 + 13, 16384)?;
    let seed_root = directory.path().join("seed");
    let download_root = directory.path().join("download");
    fixture.write_seed(&seed_root)?;
    let seed = TestSession::new(&seed_root, V4, vec![root.config()]).await?;
    seed.seed(&fixture).await?;
    advertised(&root, &fixture, seed.listen_addr().unwrap()).await?;
    let downloader = TestSession::new(&download_root, V4, Vec::new()).await?;
    ensure!(downloader.get_dht_nodes().is_empty());
    let operation = downloader.download(&fixture);
    tokio::pin!(operation);
    ensure!(
        timeout(QUIET, &mut operation).await.is_err(),
        "empty DHT coordinator unexpectedly resolved magnet"
    );
    let address = timeout(DEADLINE, downloader.add_dht_node(root.config()))
        .await
        .context("late DHT addition timed out")??;
    ensure!(address.ip() == V4 && address.port() != 0);
    let handle = operation.await?;
    verified(&download_root, &fixture, &handle).await?;
    let nodes = downloader.get_dht_nodes();
    ensure!(nodes.len() == 1 && nodes[0].listen_addr() == address);
    contact_visible(&root, &nodes[0]).await?;
    downloader.shutdown().await?;
    seed.shutdown().await?;
    root.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removed_dht_source_stops_and_replacement_discovers_fresh_hash() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = LocalDht::new(V4, Vec::new()).await?;
    let recorder = Recorder::new().await?;
    let mut config = root.config();
    config.bootstrap_addrs.push(recorder.address.to_string());
    let seed_root = directory.path().join("seed");
    let download_root = directory.path().join("download");
    let first = TorrentFixture::single_file("before-remove.bin", 0x4503, 49152 + 41, 16384)?;
    let second = TorrentFixture::single_file("after-remove.bin", 0x4504, 81920 + 43, 16384)?;
    first.write_seed(&seed_root)?;
    second.write_seed(&seed_root)?;
    let seed = TestSession::new(&seed_root, V4, vec![root.config()]).await?;
    seed.seed(&first).await?;
    advertised(&root, &first, seed.listen_addr().unwrap()).await?;
    let downloader = TestSession::new(&download_root, V4, vec![config.clone()]).await?;
    let old_node = downloader.get_dht_nodes().pop().unwrap();
    let first_handle = downloader.download(&first).await?;
    verified(&download_root, &first, &first_handle).await?;
    recorder.saw_lookup(old_node.listen_addr(), &first).await?;
    ensure!(downloader.remove_dht_node(old_node.listen_addr()));
    ensure!(!downloader.remove_dht_node(old_node.listen_addr()));
    ensure!(old_node.cancellation_token().is_cancelled());
    ensure!(downloader.get_dht_nodes().is_empty());
    let retired_socket = released_socket(old_node.listen_addr()).await?;
    sleep(QUIET).await;
    let retired_count = recorder
        .snapshot()
        .iter()
        .filter(|query| query.source == old_node.listen_addr())
        .count();
    let replacement = timeout(DEADLINE, downloader.add_dht_node(config))
        .await
        .context("replacement DHT addition timed out")??;
    ensure!(
        replacement != old_node.listen_addr(),
        "replacement reused occupied retired socket"
    );
    let new_node = downloader
        .get_dht_nodes()
        .pop()
        .context("replacement absent")?;
    ensure!(
        new_node.node_id() != old_node.node_id(),
        "replacement reused retired identity"
    );
    seed.seed(&second).await?;
    advertised(&root, &second, seed.listen_addr().unwrap()).await?;
    let second_handle = downloader.download(&second).await?;
    verified(&download_root, &second, &second_handle).await?;
    recorder.saw_lookup(replacement, &second).await?;
    contact_visible(&root, &new_node).await?;
    sleep(QUIET).await;
    let records = recorder.snapshot();
    ensure!(
        records
            .iter()
            .filter(|query| query.source == old_node.listen_addr())
            .count()
            == retired_count,
        "removed source continued issuing DHT queries"
    );
    ensure!(
        !records
            .iter()
            .any(|query| query.source == old_node.listen_addr()
                && query.info_hash.as_deref() == Some(&second.info_hash[..])),
        "new hash leaked through removed source"
    );
    downloader.shutdown().await?;
    drop(retired_socket);
    seed.shutdown().await?;
    recorder.shutdown().await?;
    root.shutdown().await?;
    return Ok(());
}

fn with_nodes(fixture: &TorrentFixture, bootstrap: SocketAddr) -> Vec<u8> {
    let host = bootstrap.ip().to_string();
    let mut bytes = fixture.metainfo[..fixture.metainfo.len() - 1].to_vec();
    bytes.extend_from_slice(
        format!("5:nodesll{}:{}i{}eeee", host.len(), host, bootstrap.port()).as_bytes(),
    );
    return bytes;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metainfo_nodes_bootstraps_empty_dht_and_transfers_without_other_discovery() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = LocalDht::new(V4, Vec::new()).await?;
    let fixture = TorrentFixture::single_file("nodes-only.bin", 0x4505, 98304 + 17, 16384)?;
    let seed_root = directory.path().join("seed");
    let download_root = directory.path().join("download");
    fixture.write_seed(&seed_root)?;
    let seed = TestSession::new(&seed_root, V4, vec![root.config()]).await?;
    seed.seed(&fixture).await?;
    advertised(&root, &fixture, seed.listen_addr().unwrap()).await?;
    let mut config = root.config();
    config.bootstrap_addrs.clear();
    let downloader = TestSession::new(&download_root, V4, vec![config]).await?;
    let node = downloader.get_dht_nodes().pop().unwrap();
    ensure!(
        node.stats().routing_table_size == 0,
        "downloader {} already has contacts: {:?}",
        node.listen_addr(),
        contacts(&node)
    );
    let handle = timeout(
        DEADLINE,
        downloader.add_torrent(
            AddTorrent::from_bytes(with_nodes(&fixture, root.listen_addr())),
            Some(AddTorrentOptions {
                disable_trackers: true,
                ..Default::default()
            }),
        ),
    )
    .await
    .context("nodes-only torrent addition timed out")??
    .into_handle()
    .context("missing nodes-only download handle")?;
    verified(&download_root, &fixture, &handle).await?;
    contact_visible(&root, &node).await?;
    downloader.shutdown().await?;
    seed.shutdown().await?;
    root.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_metainfo_nodes_never_contacts_bootstrap_canary() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let canary = Recorder::new().await?;
    let fixture =
        TorrentFixture::single_file("private-nodes.bin", 0x4506, 32768, 16384)?.with_private(true);
    let session = TestSession::new(
        directory.path(),
        V4,
        vec![DhtNodeConfig {
            listen_addr: SocketAddr::new(V4, 0),
            bootstrap_addrs: Vec::new(),
            read_only: false,
            node_id: None,
        }],
    )
    .await?;
    let handle = timeout(
        DEADLINE,
        session.add_torrent(
            AddTorrent::from_bytes(with_nodes(&fixture, canary.address)),
            Some(AddTorrentOptions {
                disable_trackers: true,
                ..Default::default()
            }),
        ),
    )
    .await
    .context("private nodes-only torrent addition timed out")??
    .into_handle()
    .context("missing private nodes-only torrent")?;
    sleep(QUIET).await;
    ensure!(!handle.stats().finished);
    ensure!(
        canary.snapshot().is_empty(),
        "private metainfo contacted DHT nodes canary: {:?}",
        canary.snapshot()
    );
    let node = session.get_dht_nodes().pop().unwrap();
    ensure!(node.stats().routing_table_size == 0);
    session.shutdown().await?;
    ensure!(
        canary.snapshot().is_empty(),
        "private DHT query appeared during shutdown"
    );
    canary.shutdown().await?;
    return Ok(());
}

struct PortPeer {
    stream: TcpStream,
    buffered: Vec<u8>,
    frames: Vec<(u8, Vec<u8>)>,
    local_dht_bit: bool,
}

impl PortPeer {
    async fn connect(
        session: &TestSession,
        fixture: &TorrentFixture,
        remote_dht_bit: bool,
    ) -> Result<Self> {
        return timeout(Duration::from_secs(5), async {
            let mut stream = TcpStream::connect(
                session
                    .listen_addr()
                    .context("PORT test listener missing")?,
            )
            .await?;
            let mut reserved = [0; 8];
            reserved[7] = u8::from(remote_dht_bit);
            stream
                .write_all(&handshake(fixture.info_hash, [0x70; 20], reserved))
                .await?;
            let mut response = [0; 68];
            stream
                .read_exact(&mut response)
                .await
                .context("reading live Session handshake")?;
            ensure!(response[..20] == handshake(fixture.info_hash, [0x70; 20], reserved)[..20]);
            ensure!(
                response[28..48] == fixture.info_hash,
                "PORT handshake infohash mismatch"
            );
            let local_dht_bit = response[27] & 1 != 0;
            stream.write_all(&wire_message(2, &[])).await?;
            let mut peer = Self {
                stream,
                buffered: Vec::new(),
                frames: Vec::new(),
                local_dht_bit,
            };
            loop {
                let (message_id, payload) = peer.frame().await?;
                if message_id == 1 {
                    ensure!(payload.is_empty(), "invalid live Unchoke frame");
                    break;
                }
            }
            return Ok(peer);
        })
        .await
        .context("live PORT handshake/initial availability timed out")?;
    }

    async fn frame(&mut self) -> Result<(u8, Vec<u8>)> {
        loop {
            if self.buffered.len() >= 4 {
                let length = u32::from_be_bytes(self.buffered[..4].try_into().unwrap()) as usize;
                ensure!(length <= 65536, "oversized PORT test peer frame");
                if self.buffered.len() >= length + 4 {
                    if length == 0 {
                        self.buffered.drain(..4);
                        continue;
                    }
                    let message_id = self.buffered[4];
                    let payload = self.buffered[5..length + 4].to_vec();
                    self.buffered.drain(..length + 4);
                    ensure!(
                        self.frames.len() < 128,
                        "PORT test transcript bound exceeded"
                    );
                    self.frames.push((message_id, payload.clone()));
                    return Ok((message_id, payload));
                }
            }
            let count = self.stream.read_buf(&mut self.buffered).await?;
            ensure!(count != 0, "live PORT peer disconnected: {:?}", self.frames);
        }
    }

    fn assert_port(&self, expected: Option<u16>) -> Result<()> {
        let ports: Vec<_> = self
            .frames
            .iter()
            .filter(|(message_id, _)| *message_id == 9)
            .collect();
        match expected {
            Some(port) => {
                ensure!(
                    ports.len() == 1,
                    "expected exactly one Session PORT, got {ports:?}"
                );
                ensure!(
                    ports[0].1 == port.to_be_bytes(),
                    "Session PORT did not name actual DHT UDP socket: {ports:?}"
                );
            }
            None => ensure!(
                ports.is_empty(),
                "unnegotiated/suppressed Session emitted PORT: {ports:?}"
            ),
        }
        return Ok(());
    }

    async fn send_port(&mut self, port: u16) -> Result<()> {
        timeout(
            Duration::from_secs(3),
            self.stream.write_all(&wire_message(9, &port.to_be_bytes())),
        )
        .await
        .context("sending peer PORT timed out")??;
        return Ok(());
    }

    async fn observe_no_extra_port(&mut self) -> Result<()> {
        match timeout(QUIET, async {
            loop {
                let (message_id, _) = self.frame().await?;
                ensure!(message_id != 9, "Session sent an unexpected later PORT");
            }
        })
        .await
        {
            Err(_) => return Ok(()),
            Ok(result) => return result,
        }
    }

    async fn shutdown(mut self) -> Result<()> {
        timeout(Duration::from_secs(3), self.stream.shutdown())
            .await
            .context("PORT peer shutdown timed out")??;
        return Ok(());
    }
}

fn empty_dht_config(read_only: bool) -> DhtNodeConfig {
    return DhtNodeConfig {
        listen_addr: SocketAddr::new(V4, 0),
        bootstrap_addrs: Vec::new(),
        read_only,
        node_id: None,
    };
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn negotiated_port_uses_actual_dht_socket_and_bootstraps_after_ignoring_zero() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let fixture = TorrentFixture::single_file("port-bootstrap.bin", 0x4507, 32768, 16384)?;
    fixture.write_seed(directory.path())?;
    let session = TestSession::new(directory.path(), V4, vec![empty_dht_config(false)]).await?;
    session.seed(&fixture).await?;
    let node = session
        .get_dht_nodes()
        .pop()
        .context("missing PORT DHT source")?;
    let recorder = Recorder::new().await?;
    let mut peer = PortPeer::connect(&session, &fixture, true).await?;
    ensure!(
        peer.local_dht_bit,
        "public live Session did not advertise DHT capability"
    );
    peer.assert_port(Some(node.listen_addr().port()))?;
    peer.send_port(0).await?;
    peer.observe_no_extra_port().await?;
    ensure!(
        node.stats().routing_table_size == 0,
        "zero PORT admitted a DHT node"
    );
    ensure!(
        recorder.snapshot().is_empty(),
        "zero PORT unexpectedly reached candidate canary"
    );
    peer.send_port(recorder.address.port()).await?;
    timeout(DEADLINE, async {
        while !has_contact(&node, recorder.address, Id20::new([0x45; 20])) {
            ensure!(
                !recorder.task.as_ref().unwrap().is_finished(),
                "PORT candidate recorder failed"
            );
            sleep(Duration::from_millis(10)).await;
        }
        return Ok::<(), anyhow::Error>(());
    })
    .await
    .context("negotiated live PORT did not bootstrap candidate into DHT routing table")??;
    let records = recorder.snapshot();
    ensure!(
        records.iter().any(|query| query.method == b"find_node"),
        "live PORT hook did not issue real find_node: {records:?}"
    );
    for query in &records {
        ensure!(
            query.source == node.listen_addr(),
            "PORT bootstrap used wrong UDP source: {query:?}"
        );
        ensure!(
            query.id == node.node_id().0,
            "PORT bootstrap used wrong node identity: {query:?}"
        );
        ensure!(query.read_only != Some(1));
    }
    peer.observe_no_extra_port().await?;
    peer.shutdown().await?;
    session.shutdown().await?;
    recorder.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unnegotiated_live_port_is_not_sent_or_used_for_dht_bootstrap() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let fixture = TorrentFixture::single_file("port-unnegotiated.bin", 0x4508, 32768, 16384)?;
    fixture.write_seed(directory.path())?;
    let session = TestSession::new(directory.path(), V4, vec![empty_dht_config(false)]).await?;
    session.seed(&fixture).await?;
    let node = session.get_dht_nodes().pop().unwrap();
    let recorder = Recorder::new().await?;
    let mut peer = PortPeer::connect(&session, &fixture, false).await?;
    ensure!(
        peer.local_dht_bit,
        "public Session capability should be independent of remote bit"
    );
    peer.assert_port(None)?;
    peer.send_port(recorder.address.port()).await?;
    peer.observe_no_extra_port().await?;
    ensure!(
        recorder.snapshot().is_empty(),
        "unnegotiated PORT reached UDP canary: {:?}",
        recorder.snapshot()
    );
    ensure!(
        node.stats().routing_table_size == 0,
        "unnegotiated PORT admitted a routing contact"
    );
    peer.shutdown().await?;
    session.shutdown().await?;
    recorder.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_disabled_and_read_only_sessions_suppress_live_dht_port() -> Result<()> {
    for (label, private, configs) in [
        ("private", true, vec![empty_dht_config(false)]),
        ("disabled", false, Vec::new()),
        ("read-only", false, vec![empty_dht_config(true)]),
    ] {
        let directory = tempfile::tempdir()?;
        let fixture = TorrentFixture::single_file("port-suppressed.bin", 0x4509, 32768, 16384)?
            .with_private(private);
        fixture.write_seed(directory.path())?;
        let session = TestSession::new(directory.path(), V4, configs).await?;
        session.seed(&fixture).await?;
        let recorder = Recorder::new().await?;
        let mut peer = PortPeer::connect(&session, &fixture, true)
            .await
            .with_context(|| format!("{label} live peer negotiation"))?;
        ensure!(
            !peer.local_dht_bit,
            "{label} Session advertised forbidden DHT capability"
        );
        peer.assert_port(None)
            .with_context(|| format!("{label} outgoing PORT"))?;
        peer.send_port(recorder.address.port()).await?;
        peer.observe_no_extra_port()
            .await
            .with_context(|| format!("{label} late PORT suppression"))?;
        ensure!(
            recorder.snapshot().is_empty(),
            "{label} PORT reached forbidden UDP canary: {:?}",
            recorder.snapshot()
        );
        for node in session.get_dht_nodes() {
            ensure!(
                node.stats().routing_table_size == 0,
                "{label} PORT candidate was admitted"
            );
        }
        peer.shutdown().await?;
        session.shutdown().await?;
        ensure!(
            recorder.snapshot().is_empty(),
            "{label} bootstrap traffic appeared during shutdown"
        );
        recorder.shutdown().await?;
    }
    return Ok(());
}
