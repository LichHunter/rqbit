#![allow(clippy::needless_return)]

#[allow(dead_code)]
mod common;

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::Deref,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, LocalSession, completed};
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, ListenerMode, ListenerOptions,
    ManagedTorrent, ScrapeStats, Session, SessionOptions, TrackerDnsResolver, TrackerFailure,
    TrackerRetry,
};
use librqbit_core::hash_id::Id20;
use librqbit_protocol_test_support::{
    fixtures::TorrentFixture,
    tracker_phase3::{
        AnnounceEvent, AnnounceObservation, DnsRecords, HttpReply, Phase3DnsServer,
        Phase3HttpTracker, Phase3UdpTracker, RequestKind, RequestObservation, ScrapeObservation,
        ScrapeStats as FixtureStats, UdpUrlOption,
    },
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};
use url::Url;

const FAST_INTERVAL: Duration = Duration::from_millis(100);
const STOP_DEADLINE: Duration = Duration::from_secs(5);
const SOURCE_V4: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

enum Tracker {
    Http(Phase3HttpTracker),
    Udp(Phase3UdpTracker),
}

impl Tracker {
    async fn bind(udp: bool, address: IpAddr, peers: Vec<SocketAddr>) -> Result<Self> {
        return if udp {
            Ok(Self::Udp(Phase3UdpTracker::bind(address, peers).await?))
        } else {
            Ok(Self::Http(Phase3HttpTracker::bind(address, peers).await?))
        };
    }

    fn url(&self) -> String {
        return match self {
            Self::Http(tracker) => tracker.url(),
            Self::Udp(tracker) => tracker.url(),
        };
    }

    fn announces(&self) -> Vec<AnnounceObservation> {
        return match self {
            Self::Http(tracker) => tracker.announces(),
            Self::Udp(tracker) => tracker.announces(),
        };
    }

    fn scrapes(&self) -> Vec<ScrapeObservation> {
        return match self {
            Self::Http(tracker) => tracker.scrapes(),
            Self::Udp(tracker) => tracker.scrapes(),
        };
    }

    fn requests(&self) -> Vec<RequestObservation> {
        return match self {
            Self::Http(tracker) => tracker.requests(),
            Self::Udp(tracker) => tracker.requests(),
        };
    }

    fn set_stats(&self, hash: Id20, stats: FixtureStats) -> Result<()> {
        return match self {
            Self::Http(tracker) => tracker.set_scrape_stats(hash.0, stats),
            Self::Udp(tracker) => tracker.set_scrape_stats(hash.0, stats),
        };
    }

    async fn shutdown(self) -> Result<()> {
        return match self {
            Self::Http(tracker) => tracker.shutdown().await,
            Self::Udp(tracker) => tracker.shutdown().await,
        };
    }
}

struct TestSession(Arc<Session>);

impl TestSession {
    async fn new(
        root: &Path,
        ipv6: bool,
        sources: Vec<IpAddr>,
        resolver: Option<TrackerDnsResolver>,
    ) -> Result<Self> {
        let listen_ip = if ipv6 {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        let session = timeout(
            DEADLINE,
            Session::new_with_opts(
                root.to_owned(),
                SessionOptions {
                    dht: None,
                    persistence: None,
                    disable_local_service_discovery: true,
                    ipv4_only: !ipv6,
                    tracker_bind_addresses: sources,
                    tracker_dns_resolver: resolver,
                    listen: Some(ListenerOptions {
                        mode: ListenerMode::TcpOnly,
                        listen_addr: SocketAddr::new(listen_ip, 0),
                        ipv4_only: !ipv6,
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
        .context("Phase3 session initialization timed out")??;
        return Ok(Self(session));
    }

    async fn shutdown(&self) -> Result<()> {
        timeout(STOP_DEADLINE, self.stop())
            .await
            .context("Phase3 session shutdown timed out")?;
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
        self.0.cancellation_token().cancel();
    }
}

async fn add(
    session: &Arc<Session>,
    fixture: &TorrentFixture,
    options: AddTorrentOptions,
) -> Result<Arc<ManagedTorrent>> {
    return timeout(
        DEADLINE,
        session.add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(options),
        ),
    )
    .await
    .context("Phase3 torrent add timed out")??
    .into_handle()
    .context("Phase3 torrent add returned no handle");
}

async fn verified(
    handle: &Arc<ManagedTorrent>,
    fixture: &TorrentFixture,
    root: &Path,
) -> Result<()> {
    completed(handle).await?;
    fixture.verify(&tokio::fs::read(root.join(&fixture.name)).await?)?;
    return Ok(());
}

async fn wait_for(mut predicate: impl FnMut() -> bool, stage: &'static str) -> Result<()> {
    timeout(DEADLINE, async {
        while !predicate() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .with_context(|| format!("timed out waiting for {stage}"))?;
    return Ok(());
}

fn request_failure_summary(requests: &[RequestObservation]) -> String {
    let failures = requests
        .iter()
        .filter(|request| request.error.is_some())
        .count();
    let details: Vec<_> = requests
        .iter()
        .filter(|request| request.error.is_some())
        .take(8)
        .map(|request| {
            let error = request
                .error
                .as_ref()
                .map(|error| error.chars().take(256).collect::<String>());
            let prefix: String = request
                .raw_request
                .iter()
                .copied()
                .take(64)
                .flat_map(std::ascii::escape_default)
                .map(char::from)
                .collect();
            return format!(
                "kind={:?} source={} error={error:?} rawlen={} prefix={prefix:?}",
                request.kind,
                request.source,
                request.raw_request.len(),
            );
        })
        .collect();
    return format!(
        "requests={} failures={failures} details=[{}]",
        requests.len(),
        details.join("; ")
    );
}

fn lifecycle(announces: &[AnnounceObservation], hash: [u8; 20], bytes: usize) -> Result<()> {
    ensure!(!announces.is_empty(), "no tracker announces observed");
    let first = &announces[0];
    ensure!(first.event == AnnounceEvent::Started);
    ensure!(first.left == bytes as u64);
    ensure!(first.key.is_some(), "tracker key missing");
    ensure!(announces.iter().all(|announce| {
        announce.info_hash == hash
            && announce.peer_id == first.peer_id
            && announce.key == first.key
            && announce.port == first.port
            && announce.source.ip().is_loopback()
    }));
    let events: Vec<_> = announces
        .iter()
        .map(|announce| announce.event)
        .filter(|event| *event != AnnounceEvent::None)
        .collect();
    ensure!(
        events
            == [
                AnnounceEvent::Started,
                AnnounceEvent::Completed,
                AnnounceEvent::Stopped,
            ],
        "unexpected tracker lifecycle: {events:?}"
    );
    ensure!(announces.iter().all(|announce| {
        !matches!(
            announce.event,
            AnnounceEvent::Completed | AnnounceEvent::Stopped
        ) || announce.left == 0
    }));
    return Ok(());
}

async fn scrape_without_participation(udp: bool) -> Result<()> {
    let root = TempDir::new()?;
    let session = TestSession::new(root.path(), false, vec![SOURCE_V4.into()], None).await?;
    let tracker = Tracker::bind(udp, Ipv4Addr::LOCALHOST.into(), Vec::new()).await?;
    let hashes = [
        Id20::new([255; 20]),
        Id20::new([0; 20]),
        Id20::new([b'&'; 20]),
    ];
    let expected = [
        FixtureStats {
            complete: 17,
            downloaded: 29,
            incomplete: 43,
        },
        FixtureStats {
            complete: 0,
            downloaded: u32::MAX,
            incomplete: 1,
        },
        FixtureStats {
            complete: 5,
            downloaded: 7,
            incomplete: 11,
        },
    ];
    for (hash, stats) in hashes.iter().zip(expected) {
        tracker.set_stats(*hash, stats)?;
    }
    let mut url = Url::parse(&tracker.url())?;
    url.set_query(Some("passkey=a%2fb%26%25"));
    for requested in [hashes.to_vec(), vec![hashes[2], hashes[0]]] {
        let response = timeout(DEADLINE, session.scrape_tracker(&url, &requested))
            .await
            .context("multi-hash scrape timed out")??;
        ensure!(response.files.len() == requested.len());
        for hash in &requested {
            let index = hashes
                .iter()
                .position(|candidate| candidate == hash)
                .unwrap();
            let stats = expected[index];
            ensure!(
                response.files.get(hash)
                    == Some(&ScrapeStats {
                        complete: stats.complete.into(),
                        downloaded: stats.downloaded.into(),
                        incomplete: stats.incomplete.into(),
                    })
            );
        }
        ensure!(response.min_request_interval.is_none());
    }
    let requests_before_invalid = tracker.requests().len();
    let oversized: Vec<_> = (0..65).map(|index| Id20::new([index; 20])).collect();
    for invalid in [Vec::new(), vec![hashes[0], hashes[0]], oversized] {
        ensure!(
            timeout(DEADLINE, session.scrape_tracker(&url, &invalid))
                .await?
                .is_err()
        );
    }
    ensure!(tracker.requests().len() == requests_before_invalid);
    let scrapes = tracker.scrapes();
    ensure!(scrapes.len() == 2);
    ensure!(scrapes[0].info_hashes == hashes.map(|hash| hash.0));
    ensure!(scrapes[1].info_hashes == [hashes[2].0, hashes[0].0]);
    ensure!(scrapes.iter().all(|scrape| scrape.source.ip() == SOURCE_V4));
    ensure!(tracker.announces().is_empty(), "scrape joined a swarm");
    ensure!(tracker.requests().iter().all(|request| {
        request.error.is_none()
            && matches!(request.kind, RequestKind::Connect | RequestKind::Scrape)
    }));
    if !udp {
        ensure!(scrapes.iter().all(|scrape| {
            scrape
                .http_target
                .as_ref()
                .is_some_and(|target| target.starts_with(b"/scrape?passkey=a%2fb%26%25&info_hash="))
        }));
    }
    session.shutdown().await?;
    ensure!(tracker.announces().is_empty(), "scrape emitted stopped");
    tracker.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_multi_hash_scrape_has_exact_stats_and_never_announces() -> Result<()> {
    return scrape_without_participation(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_multi_hash_scrape_has_exact_stats_and_never_announces() -> Result<()> {
    return scrape_without_participation(true).await;
}

async fn discovery_transfer(udp: bool, ipv6: bool) -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let fixture =
        TorrentFixture::single_file("phase3-discovery.bin", 131, 96 * 1024 + 19, 16 * 1024)?;
    fixture.write_seed(seed_root.path())?;
    let address = if ipv6 {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    } else {
        SOURCE_V4.into()
    };
    let seeder = TestSession::new(seed_root.path(), ipv6, Vec::new(), None).await?;
    let seed = add(
        &seeder,
        &fixture,
        AddTorrentOptions {
            overwrite: true,
            disable_trackers: true,
            ..Default::default()
        },
    )
    .await?;
    completed(&seed).await?;
    let tracker_address = if ipv6 {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    } else {
        Ipv4Addr::LOCALHOST.into()
    };
    let tracker = Tracker::bind(
        udp,
        tracker_address,
        vec![seeder.listen_addr().context("seed listener missing")?],
    )
    .await?;
    let mut url = Url::parse(&tracker.url())?;
    url.set_path("/raw%2f%25/announce");
    url.set_query(Some(&format!(
        "passkey=raw%2f%26%25+value&padding={}",
        "x".repeat(300)
    )));
    url.set_fragment(Some("not-sent"));
    let expected_url_data = format!("{}?{}", url.path(), url.query().unwrap()).into_bytes();
    let expected_http_path = format!("{}?", url.path()).into_bytes();
    let expected_http_suffix = format!("&{}", url.query().unwrap()).into_bytes();
    if let Tracker::Udp(tracker) = &tracker {
        tracker.set_expected_url_data(expected_url_data.clone())?;
    }
    let fixture = fixture.with_announce(url.as_str());
    let downloader = TestSession::new(download_root.path(), ipv6, vec![address], None).await?;
    let download = add(&downloader, &fixture, AddTorrentOptions::default()).await?;
    verified(&download, &fixture, download_root.path()).await?;
    wait_for(
        || {
            tracker
                .announces()
                .iter()
                .any(|announce| announce.event == AnnounceEvent::Completed)
        },
        "discovery completion announce",
    )
    .await?;
    downloader.shutdown().await?;
    let announces = tracker.announces();
    lifecycle(&announces, fixture.info_hash, fixture.content.len())?;
    ensure!(
        announces
            .iter()
            .all(|announce| announce.source.ip() == address)
    );
    ensure!(
        announces
            .iter()
            .all(|announce| announce.requested_ip.is_none())
    );
    ensure!(
        tracker
            .requests()
            .iter()
            .all(|request| request.error.is_none())
    );
    if udp {
        for announce in &announces {
            ensure!(
                announce.url_data == expected_url_data,
                "raw URLData was altered"
            );
            ensure!(
                announce
                    .url_options
                    .iter()
                    .filter(|option| matches!(option, UdpUrlOption::UrlData(_)))
                    .count()
                    >= 2
            );
            ensure!(
                announce
                    .url_options
                    .iter()
                    .all(|option| !matches!(option, UdpUrlOption::Unknown { .. }))
            );
        }
    } else {
        ensure!(announces.iter().all(|announce| {
            announce.http_target.as_ref().is_some_and(|target| {
                target.starts_with(&expected_http_path) && target.ends_with(&expected_http_suffix)
            })
        }));
    }
    seeder.shutdown().await?;
    tracker.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_tracker_discovery_transfers_bytes_with_bound_source_and_full_lifecycle() -> Result<()>
{
    return discovery_transfer(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_tracker_discovery_preserves_raw_encoded_urldata_and_full_lifecycle() -> Result<()> {
    return discovery_transfer(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_ipv6_tracker_discovers_ipv6_peer_and_transfers_real_bytes() -> Result<()> {
    return discovery_transfer(true, true).await;
}

fn external_body(external: &[u8], peer: SocketAddr) -> Result<Vec<u8>> {
    let IpAddr::V4(address) = peer.ip() else {
        anyhow::bail!("external-IP fixture needs IPv4 peer");
    };
    let mut response = b"d11:external ip".to_vec();
    response.extend_from_slice(format!("{}:", external.len()).as_bytes());
    response.extend_from_slice(external);
    response.extend_from_slice(b"8:intervali60e5:peers6:");
    response.extend_from_slice(&address.octets());
    response.extend_from_slice(&peer.port().to_be_bytes());
    response.push(b'e');
    return Ok(response);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_ip_provenance_retains_torrent_tracker_and_actual_source() -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let seeder = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
    let downloader =
        TestSession::new(download_root.path(), false, vec![SOURCE_V4.into()], None).await?;
    let packed = [
        "::ffff:203.0.113.17".parse::<Ipv6Addr>()?.octets(),
        "2001:db8::19".parse::<Ipv6Addr>()?.octets(),
    ];
    let expected: [IpAddr; 2] = ["203.0.113.17".parse()?, "2001:db8::19".parse()?];
    let mut trackers = Vec::new();
    let mut identities = Vec::new();
    for (index, external) in packed.iter().enumerate() {
        let fixture = TorrentFixture::single_file(
            &format!("external-{index}.bin"),
            140 + index as u64,
            48 * 1024 + 3,
            16 * 1024,
        )?;
        fixture.write_seed(seed_root.path())?;
        seeder.seed(&fixture).await?;
        let peer = seeder.listen_addr().context("seed listener missing")?;
        let tracker = Phase3HttpTracker::bind(Ipv4Addr::LOCALHOST.into(), vec![peer]).await?;
        tracker.set_announce_body(external_body(external, peer)?)?;
        let url = Url::parse(&tracker.url())?;
        let fixture = fixture.with_announce(url.as_str());
        let download = add(&downloader, &fixture, AddTorrentOptions::default()).await?;
        verified(&download, &fixture, download_root.path()).await?;
        identities.push((Id20::new(fixture.info_hash), url));
        trackers.push(tracker);
    }
    wait_for(
        || downloader.tracker_external_addresses().len() == 2,
        "external address provenance",
    )
    .await?;
    let observations = downloader.tracker_external_addresses();
    for ((hash, tracker), address) in identities.iter().zip(expected) {
        ensure!(
            observations
                .iter()
                .any(|observation| observation.info_hash == *hash
                    && observation.tracker == *tracker
                    && observation.source == Some(SOURCE_V4.into())
                    && observation.address == address)
        );
    }
    downloader.shutdown().await?;
    ensure!(trackers.iter().all(|tracker| {
        tracker
            .announces()
            .iter()
            .all(|announce| announce.source.ip() == SOURCE_V4)
    }));
    seeder.shutdown().await?;
    for tracker in trackers {
        tracker.shutdown().await?;
    }
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unusable_or_malformed_external_ip_never_blocks_peer_transfer() -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let seeder = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
    let downloader =
        TestSession::new(download_root.path(), false, vec![SOURCE_V4.into()], None).await?;
    let mut trackers = Vec::new();
    for (index, external) in [
        vec![0; 4],
        vec![255; 4],
        vec![224, 0, 0, 1],
        b"203.0.113.7".to_vec(),
    ]
    .into_iter()
    .enumerate()
    {
        let fixture = TorrentFixture::single_file(
            &format!("invalid-external-{index}.bin"),
            150 + index as u64,
            16 * 1024 + 7,
            16 * 1024,
        )?;
        fixture.write_seed(seed_root.path())?;
        seeder.seed(&fixture).await?;
        let peer = seeder.listen_addr().context("seed listener missing")?;
        let tracker = Phase3HttpTracker::bind(Ipv4Addr::LOCALHOST.into(), vec![peer]).await?;
        tracker.set_announce_body(external_body(&external, peer)?)?;
        let fixture = fixture.with_announce(&tracker.url());
        let download = add(&downloader, &fixture, AddTorrentOptions::default()).await?;
        verified(&download, &fixture, download_root.path()).await?;
        ensure!(downloader.tracker_external_addresses().is_empty());
        trackers.push(tracker);
    }
    downloader.shutdown().await?;
    seeder.shutdown().await?;
    for tracker in trackers {
        tracker.shutdown().await?;
    }
    return Ok(());
}

type BridgeObservations = Arc<Mutex<Vec<(SocketAddr, Vec<u8>)>>>;

struct Ipv6Bridge {
    observed: BridgeObservations,
    cancel: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<Result<()>>>,
}

impl Ipv6Bridge {
    async fn bind(target: SocketAddr) -> Result<Self> {
        let listener =
            TcpListener::bind(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), target.port())).await?;
        let observed = Arc::new(Mutex::new(Vec::new()));
        let recording = observed.clone();
        let (cancel, mut stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut connections: JoinSet<Result<()>> = JoinSet::new();
            let mut accepted = 0;
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    result = connections.join_next(), if !connections.is_empty() => {
                        let joined = result.context("bridge task missing")?;
                        let connection = joined.context("joining bridge connection")?;
                        connection.context("bridge connection failed")?;
                    }
                    accepted_connection = listener.accept() => {
                        let (mut incoming, source) = accepted_connection?;
                        accepted += 1;
                        ensure!(accepted <= 64, "IPv6 bridge connection bound exceeded");
                        let recording = recording.clone();
                        connections.spawn(async move {
                            return timeout(STOP_DEADLINE, async {
                                let mut request = Vec::new();
                                while !request.ends_with(b"\r\n\r\n") {
                                    ensure!(request.len() < 16_384, "bridge HTTP request exceeds bound");
                                    request.push(incoming.read_u8().await?);
                                }
                                recording.lock().unwrap().push((source, request.clone()));
                                let mut outgoing = TcpStream::connect(target).await?;
                                outgoing.write_all(&request).await?;
                                tokio::io::copy_bidirectional(&mut incoming, &mut outgoing).await?;
                                return Ok::<_, anyhow::Error>(());
                            }).await.context("bridge connection timed out")?;
                        });
                    }
                }
            }
            connections.abort_all();
            while let Some(result) = connections.join_next().await {
                match result {
                    Ok(result) => result?,
                    Err(error) if error.is_cancelled() => {}
                    Err(error) => return Err(error.into()),
                }
            }
            return Ok(());
        });
        return Ok(Self {
            observed,
            cancel: Some(cancel),
            task: Some(task),
        });
    }

    async fn shutdown(mut self) -> Result<()> {
        self.cancel
            .take()
            .context("bridge cancellation missing")?
            .send(())
            .map_err(|_| anyhow::anyhow!("bridge already exited"))?;
        timeout(
            STOP_DEADLINE,
            self.task.take().context("bridge task missing")?,
        )
        .await
        .context("bridge shutdown timed out")???;
        return Ok(());
    }
}

impl Drop for Ipv6Bridge {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Bind the IPv4 tracker on an ephemeral port and the IPv6 bridge on the same port number.
/// The IPv6 port can already be taken by an unrelated socket, so retry with a new port.
async fn bind_tracker_with_ipv6_bridge(
    peer: SocketAddr,
) -> Result<(Phase3HttpTracker, Ipv6Bridge)> {
    for _ in 0..16 {
        let tracker = Phase3HttpTracker::bind(Ipv4Addr::LOCALHOST.into(), vec![peer]).await?;
        match Ipv6Bridge::bind(tracker.socket_addr()).await {
            Ok(bridge) => return Ok((tracker, bridge)),
            Err(e)
                if e.downcast_ref::<std::io::Error>().map(std::io::Error::kind)
                    == Some(std::io::ErrorKind::AddrInUse) =>
            {
                tracker.shutdown().await?;
            }
            Err(e) => return Err(e),
        }
    }
    anyhow::bail!("no port free on both IPv4 and IPv6 loopback after 16 attempts");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dual_family_announces_use_actual_bound_sources_stable_identity_and_ipv6_peer() -> Result<()>
{
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let fixture = TorrentFixture::single_file("dual-family.bin", 161, 80 * 1024 + 23, 16 * 1024)?;
    fixture.write_seed(seed_root.path())?;
    let seeder = TestSession::new(seed_root.path(), true, Vec::new(), None).await?;
    let seed = add(
        &seeder,
        &fixture,
        AddTorrentOptions {
            overwrite: true,
            disable_trackers: true,
            ..Default::default()
        },
    )
    .await?;
    completed(&seed).await?;
    let peer = seeder.listen_addr().context("IPv6 seed listener missing")?;
    ensure!(peer.is_ipv6());
    let (tracker, bridge) = bind_tracker_with_ipv6_bridge(peer).await?;
    let host = "dual.phase3.invalid";
    let dns = Phase3DnsServer::bind(
        Ipv4Addr::LOCALHOST.into(),
        host,
        DnsRecords {
            ipv4: vec![Ipv4Addr::LOCALHOST],
            ipv6: vec![Ipv6Addr::LOCALHOST],
            ttl: 60,
            ..Default::default()
        },
    )
    .await?;
    let resolver = TrackerDnsResolver::with_name_servers(vec![dns.socket_addr()], None, false)?;
    let tracker_url = format!("http://{host}:{}/announce", tracker.socket_addr().port());
    let fixture = fixture.with_announce(&tracker_url);
    let downloader = TestSession::new(
        download_root.path(),
        true,
        vec![SOURCE_V4.into(), Ipv6Addr::LOCALHOST.into()],
        Some(resolver),
    )
    .await?;
    let download = add(&downloader, &fixture, AddTorrentOptions::default()).await?;
    verified(&download, &fixture, download_root.path()).await?;
    wait_for(
        || {
            tracker
                .announces()
                .iter()
                .filter(|announce| announce.event == AnnounceEvent::Completed)
                .count()
                == 2
        },
        "both family completion announces",
    )
    .await?;
    downloader.shutdown().await?;
    let all = tracker.announces();
    let first = all
        .first()
        .context("dual-family tracker saw no announces")?;
    ensure!(all.iter().all(|announce| announce.peer_id == first.peer_id
        && announce.key == first.key
        && announce.info_hash == fixture.info_hash));
    for source in [SOURCE_V4, Ipv4Addr::LOCALHOST] {
        let group: Vec<_> = all
            .iter()
            .filter(|announce| announce.source.ip() == source)
            .cloned()
            .collect();
        lifecycle(&group, fixture.info_hash, fixture.content.len())?;
    }
    {
        let observations = bridge.observed.lock().unwrap();
        ensure!(
            observations.len() >= 3,
            "IPv6 tracker route never ran its lifecycle"
        );
        ensure!(
            observations
                .iter()
                .all(|(source, request)| source.ip() == Ipv6Addr::LOCALHOST
                    && request.starts_with(b"GET /announce?"))
        );
    }
    ensure!(dns.query_count(1) >= 1 && dns.query_count(28) >= 1 && dns.query_count(16) >= 1);
    ensure!(
        dns.queries()
            .iter()
            .all(|query| query.error.is_none() && query.source.ip().is_loopback())
    );
    bridge.shutdown().await?;
    seeder.shutdown().await?;
    tracker.shutdown().await?;
    dns.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_preferences_order_transports_cache_answers_and_deny_without_tracker_contact()
-> Result<()> {
    let root = TempDir::new()?;
    let denied_root = TempDir::new()?;
    let preferred = Phase3HttpTracker::bind(Ipv4Addr::LOCALHOST.into(), Vec::new()).await?;
    let backup = Phase3UdpTracker::bind(Ipv4Addr::LOCALHOST.into(), Vec::new()).await?;
    let forbidden = Phase3HttpTracker::bind(Ipv4Addr::LOCALHOST.into(), Vec::new()).await?;
    let host = "preferences.phase3.invalid";
    let dns = Phase3DnsServer::bind(
        Ipv4Addr::LOCALHOST.into(),
        host,
        DnsRecords {
            txt: vec![format!(
                "BITTORRENT TCP:{} UDP:{}",
                preferred.socket_addr().port(),
                backup.socket_addr().port()
            )],
            ipv4: vec![Ipv4Addr::LOCALHOST],
            ttl: 60,
            ..Default::default()
        },
    )
    .await?;
    let resolver = TrackerDnsResolver::with_name_servers(vec![dns.socket_addr()], None, true)?;
    let session =
        TestSession::new(root.path(), false, vec![SOURCE_V4.into()], Some(resolver)).await?;
    let url = Url::parse(&format!(
        "http://{host}:{}/announce?passkey=a%2fb",
        forbidden.socket_addr().port()
    ))?;
    let hashes = [Id20::new([0; 20]), Id20::new([255; 20])];
    let first = timeout(DEADLINE, session.scrape_tracker(&url, &hashes)).await??;
    ensure!(first.files.len() == 2);
    ensure!(
        preferred.scrape_count() == 1
            && backup.request_count() == 0
            && forbidden.request_count() == 0
    );
    ensure!(
        preferred.scrapes()[0]
            .http_target
            .as_ref()
            .is_some_and(|target| target.starts_with(b"/scrape?passkey=a%2fb&info_hash="))
    );
    let cached_queries = dns.queries().len();
    ensure!(dns.query_count(16) >= 1 && dns.query_count(1) >= 1);
    dns.set_records(DnsRecords {
        txt: vec!["BITTORRENT DENY ALL".to_owned()],
        ipv4: vec![Ipv4Addr::LOCALHOST],
        ttl: 60,
        ..Default::default()
    })?;
    preferred.set_response_script(vec![HttpReply::Response {
        status: 503,
        body: b"d14:failure reason4:busye".to_vec(),
    }])?;
    let fallback = timeout(DEADLINE, session.scrape_tracker(&url, &hashes)).await??;
    ensure!(fallback == first);
    ensure!(preferred.scrape_count() == 2 && backup.scrape_count() == 1);
    ensure!(
        dns.queries().len() == cached_queries,
        "cached DNS answers were queried again"
    );
    let denied_resolver =
        TrackerDnsResolver::with_name_servers(vec![dns.socket_addr()], None, true)?;
    let denied = TestSession::new(
        denied_root.path(),
        false,
        vec![SOURCE_V4.into()],
        Some(denied_resolver),
    )
    .await?;
    let before = (
        preferred.request_count(),
        backup.request_count(),
        forbidden.request_count(),
    );
    ensure!(
        timeout(DEADLINE, denied.scrape_tracker(&url, &hashes))
            .await?
            .is_err()
    );
    ensure!(
        (
            preferred.request_count(),
            backup.request_count(),
            forbidden.request_count()
        ) == before,
        "DNS deny contacted a tracker"
    );
    ensure!(
        preferred.announce_count() == 0
            && backup.announce_count() == 0
            && forbidden.announce_count() == 0
    );
    ensure!(
        dns.queries()
            .iter()
            .all(|query| query.error.is_none() && query.name.as_deref() == Some(host))
    );
    session.shutdown().await?;
    denied.shutdown().await?;
    preferred.shutdown().await?;
    backup.shutdown().await?;
    forbidden.shutdown().await?;
    dns.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn absent_or_unrecognized_dns_preference_uses_original_fake_host_and_real_transfer()
-> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let seeder = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
    let peer = seeder.listen_addr().context("seed listener missing")?;
    let tracker = Phase3HttpTracker::bind(Ipv4Addr::LOCALHOST.into(), vec![peer]).await?;
    let host = "fallback.phase3.invalid";
    let dns = Phase3DnsServer::bind(
        Ipv4Addr::LOCALHOST.into(),
        host,
        DnsRecords {
            txt: vec!["bittorrent UDP:1".to_owned()],
            ipv4: vec![Ipv4Addr::LOCALHOST],
            ttl: 0,
            ..Default::default()
        },
    )
    .await?;
    let resolver = TrackerDnsResolver::with_name_servers(vec![dns.socket_addr()], None, true)?;
    let downloader = TestSession::new(
        download_root.path(),
        false,
        vec![SOURCE_V4.into()],
        Some(resolver),
    )
    .await?;
    for index in 0..2 {
        if index == 1 {
            dns.set_records(DnsRecords {
                ipv4: vec![Ipv4Addr::LOCALHOST],
                ttl: 0,
                ..Default::default()
            })?;
        }
        let fixture = TorrentFixture::single_file(
            &format!("dns-fallback-{index}.bin"),
            170 + index,
            32 * 1024 + 11,
            16 * 1024,
        )?;
        fixture.write_seed(seed_root.path())?;
        seeder.seed(&fixture).await?;
        let url = format!(
            "http://{host}:{}/announce?passkey=raw%2f",
            tracker.socket_addr().port()
        );
        let fixture = fixture.with_announce(&url);
        let download = add(&downloader, &fixture, AddTorrentOptions::default()).await?;
        verified(&download, &fixture, download_root.path()).await?;
        wait_for(
            || {
                tracker.announces().iter().any(|announce| {
                    announce.info_hash == fixture.info_hash
                        && announce.event == AnnounceEvent::Completed
                })
            },
            "DNS fallback completion announce",
        )
        .await?;
        if index == 0 {
            let txt_before = dns.query_count(16);
            let scrapes_before = tracker.scrape_count();
            let url = Url::parse(&url)?;
            let hash = Id20::new(fixture.info_hash);
            for _ in 0..2 {
                let response = timeout(DEADLINE, downloader.scrape_tracker(&url, &[hash]))
                    .await
                    .context("zero-TTL fallback scrape timed out")??;
                ensure!(
                    response.files.get(&hash)
                        == Some(&ScrapeStats {
                            complete: 7,
                            downloaded: 11,
                            incomplete: 13,
                        })
                );
            }
            ensure!(
                dns.query_count(16) >= txt_before + 2,
                "zero-TTL positive TXT answers were cached across explicit scrapes"
            );
            ensure!(tracker.scrape_count() == scrapes_before + 2);
        }
    }
    downloader.shutdown().await?;
    ensure!(
        dns.query_count(16) >= 2 && dns.query_count(1) >= 1,
        "fallback did not use local TXT and address resolution"
    );
    ensure!(
        dns.queries()
            .iter()
            .all(|query| query.error.is_none() && query.name.as_deref() == Some(host))
    );
    ensure!(
        tracker
            .announces()
            .iter()
            .all(|announce| announce.source.ip() == SOURCE_V4)
    );
    seeder.shutdown().await?;
    tracker.shutdown().await?;
    dns.shutdown().await?;
    return Ok(());
}

async fn retry_failover(never: bool) -> Result<()> {
    let seed_root = TempDir::new()?;
    let download_root = TempDir::new()?;
    let fixture = TorrentFixture::single_file("retry-failover.bin", 181, 64 * 1024 + 5, 16 * 1024)?;
    fixture.write_seed(seed_root.path())?;
    let seeder = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
    seeder.seed(&fixture).await?;
    let primary = Phase3HttpTracker::bind(Ipv4Addr::LOCALHOST.into(), Vec::new()).await?;
    let retry = if never {
        b"5:never".as_slice()
    } else {
        b"i1e".as_slice()
    };
    let mut body = b"d14:failure reason4:busy8:retry in".to_vec();
    body.extend_from_slice(retry);
    body.push(b'e');
    primary.set_announce_body(body)?;
    let backup = Phase3HttpTracker::bind(
        Ipv4Addr::LOCALHOST.into(),
        vec![seeder.listen_addr().context("seed listener missing")?],
    )
    .await?;
    let fixture = fixture.with_announce_tiers([[primary.url()], [backup.url()]]);
    let downloader =
        TestSession::new(download_root.path(), false, vec![SOURCE_V4.into()], None).await?;
    let download = add(
        &downloader,
        &fixture,
        AddTorrentOptions {
            force_tracker_interval: Some(FAST_INTERVAL),
            ..Default::default()
        },
    )
    .await?;
    verified(&download, &fixture, download_root.path()).await?;
    wait_for(
        || {
            backup
                .announces()
                .iter()
                .any(|announce| announce.event == AnnounceEvent::Completed)
                && backup.announce_count() >= 5
        },
        "backup transfer and repeat announces",
    )
    .await?;
    sleep(Duration::from_millis(400)).await;
    ensure!(
        primary.announce_count() == 1,
        "failed tracker retried despite retry policy"
    );
    ensure!(primary.announces()[0].event == AnnounceEvent::Started);
    let primary_url = Url::parse(&primary.url())?;
    let primary_requests = primary.request_count();
    for _ in 0..2 {
        let error = timeout(
            DEADLINE,
            downloader.scrape_tracker(&primary_url, &[Id20::new(fixture.info_hash)]),
        )
        .await?
        .expect_err("announce retry guard allowed a scrape");
        let failure = error
            .downcast_ref::<TrackerFailure>()
            .context("retry guard lost typed failure")?;
        match failure.retry {
            Some(TrackerRetry::Never) => ensure!(never),
            Some(TrackerRetry::After(remaining)) => {
                ensure!(
                    !never && remaining > Duration::ZERO && remaining <= Duration::from_secs(60)
                );
            }
            None => anyhow::bail!("retry guard lost retry instruction"),
        }
    }
    ensure!(
        primary.request_count() == primary_requests,
        "announce retry instruction did not suppress explicit scrape"
    );
    let primary_before_shutdown = primary.requests();
    let backup_before_shutdown = backup.requests();
    downloader.shutdown().await?;
    ensure!(
        primary.announce_count() == 1,
        "never-started failed tracker received stopped/retry"
    );
    lifecycle(
        &backup.announces(),
        fixture.info_hash,
        fixture.content.len(),
    )?;
    let primary_after_shutdown = primary.requests();
    let backup_after_shutdown = backup.requests();
    ensure!(
        primary_after_shutdown
            .iter()
            .all(|request| request.error.is_none()),
        "invalid primary request; before shutdown: {}; after shutdown: {}",
        request_failure_summary(&primary_before_shutdown),
        request_failure_summary(&primary_after_shutdown),
    );
    ensure!(
        backup_after_shutdown
            .iter()
            .all(|request| request.error.is_none()),
        "invalid backup request; before shutdown: {}; after shutdown: {}",
        request_failure_summary(&backup_before_shutdown),
        request_failure_summary(&backup_after_shutdown),
    );
    seeder.shutdown().await?;
    primary.shutdown().await?;
    backup.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retry_never_fails_over_to_real_transfer_without_retry_or_stopped() -> Result<()> {
    return retry_failover(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retry_one_minute_fails_over_without_premature_retry_or_stopped() -> Result<()> {
    return retry_failover(false).await;
}
