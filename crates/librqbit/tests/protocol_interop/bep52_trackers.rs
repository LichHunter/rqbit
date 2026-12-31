//! BEP 52 through trackers against libtorrent 2.1.2 (slice 8a): UDP trackers, v2-only torrents,
//! and private hybrids.
//!
//! The only way the two clients find each other is a local tracker (HTTP or UDP) that hands out
//! a recording proxy in front of the other side. The tracker writes down every announce, so the
//! evidence is the ids each client announced under and the whole lifecycle under each of them:
//! `started`, periodic announces, `completed` and `stopped`.
//!
//! Every rqbit session also has a DHT node on a recording local DHT root. For a public torrent
//! rqbit announces to it (so it is a positive control), for a private one nothing may reach it.
//! A private torrent is also checked for PEX on the wire: rqbit does not advertise `ut_pex` in
//! its extended handshake and sends no PEX message, where it does for a public torrent.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use buffers::ByteBuf;
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, CreateTorrentOptions, DhtNodeConfig,
    ListenerMode, ListenerOptions, Session, SessionOptions, create_torrent,
    piece_layers::torrent_bytes_with_layers, spawn_utils::BlockingSpawner,
};
use librqbit_core::{
    info_hash::{InfoHashes, META_VERSION_V2, TorrentVersion},
    torrent_metainfo_v2::split_torrent_file,
};
use librqbit_protocol_test_support::tracker_phase3::{
    AnnounceEvent, AnnounceObservation, Phase3HttpTracker, Phase3UdpTracker, ResponseHold,
};
use tempfile::TempDir;
use tokio::{
    net::TcpListener,
    time::{sleep, timeout},
};

use super::{
    Case, Made, Maker, Outcome, PeerWatch, Proxy, Transport, add, assert_rqbit_view, hashes_of,
    hex_of, make, total_pieces, verify_dataset, wait_until,
};
use crate::{
    Oracle, OracleOptions, RecordedDirection, RecordedWire, WireSource,
    common::{DEADLINE, completed, dht_root::RecordingDhtRoot},
};

const LOCALHOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
const SMALL_FILES: [(&str, usize, u32); 3] =
    [("a.bin", 1000, 1), ("b.bin", 5000, 7), ("c.bin", 2222, 9)];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Http,
    Udp,
}

enum Tracker {
    Http(Phase3HttpTracker),
    Udp(Phase3UdpTracker),
}

impl Tracker {
    async fn bind(kind: Kind) -> Result<Self> {
        return Ok(match kind {
            Kind::Http => Self::Http(Phase3HttpTracker::bind(LOCALHOST.into(), Vec::new()).await?),
            Kind::Udp => Self::Udp(Phase3UdpTracker::bind(LOCALHOST.into(), Vec::new()).await?),
        });
    }

    /// Withholds the answers to `completed` announces (HTTP only).
    fn hold_completed_answers(&self) -> Result<ResponseHold> {
        return match self {
            Self::Http(tracker) => Ok(tracker.hold_responses(AnnounceEvent::Completed)),
            Self::Udp(_) => anyhow::bail!("only the HTTP tracker can hold answers"),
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

    fn set_interval(&self, seconds: u32) -> Result<()> {
        return match self {
            Self::Http(tracker) => tracker.set_interval(seconds),
            Self::Udp(tracker) => tracker.set_interval(seconds),
        };
    }

    fn set_peers(&self, peers: Vec<SocketAddr>) -> Result<()> {
        return match self {
            Self::Http(tracker) => tracker.set_peers(peers),
            Self::Udp(tracker) => tracker.set_peers(peers),
        };
    }

    async fn shutdown(self) -> Result<()> {
        return match self {
            Self::Http(tracker) => tracker.shutdown().await,
            Self::Udp(tracker) => tracker.shutdown().await,
        };
    }

    /// The announces `port` made, per id, in order.
    fn events_of(&self, port: u16) -> BTreeMap<[u8; 20], Vec<AnnounceObservation>> {
        let mut by_id: BTreeMap<[u8; 20], Vec<AnnounceObservation>> = BTreeMap::new();
        for announce in self.announces() {
            if announce.port == port {
                by_id.entry(announce.info_hash).or_default().push(announce);
            }
        }
        return by_id;
    }

    fn announced_ids(&self, port: u16) -> BTreeSet<[u8; 20]> {
        return self.events_of(port).into_keys().collect();
    }

    fn events(&self, port: u16, id: [u8; 20]) -> Vec<AnnounceEvent> {
        return self
            .events_of(port)
            .remove(&id)
            .unwrap_or_default()
            .into_iter()
            .map(|announce| announce.event)
            .collect();
    }
}

fn swarm_ids(hashes: &InfoHashes) -> BTreeSet<[u8; 20]> {
    return hashes.protocol_ids().into_iter().map(|id| id.0).collect();
}

fn hex_ids(ids: &BTreeSet<[u8; 20]>) -> Vec<String> {
    return ids.iter().map(hex::encode).collect();
}

/// A hybrid torrent of small files (no piece layers) with `private` in its info dict, made by
/// rqbit. The info hashes are those of the info dict as changed.
async fn make_private_hybrid(root: &Path, trackers: Vec<String>) -> Result<Made> {
    let dir = root.join(super::NAME);
    std::fs::create_dir_all(&dir)?;
    for (name, length, seed) in SMALL_FILES {
        std::fs::write(dir.join(name), super::content(length, seed))?;
    }
    let created = create_torrent(
        &dir,
        CreateTorrentOptions {
            name: Some(super::NAME),
            piece_length: Some(super::PIECE_LENGTH),
            version: TorrentVersion::Hybrid,
            trackers,
            ..Default::default()
        },
        &BlockingSpawner::new(1),
    )
    .await?;
    let public = created.as_bytes()?;
    let parts = split_torrent_file(&public)?;
    ensure!(
        parts
            .piece_layers
            .as_ref()
            .is_none_or(|layers| layers.is_empty())
    );
    // `private` sorts after every key of the info dict.
    let mut info = parts.info_bytes.to_vec();
    ensure!(info.pop() == Some(b'e'));
    info.extend_from_slice(b"7:privatei1ee");
    let bytes = bytes::Bytes::from(torrent_bytes_with_layers(
        &public,
        &info,
        &Default::default(),
    )?);
    let parts = split_torrent_file(&bytes)?;
    let hashes = InfoHashes::from_info_bytes(parts.info_bytes, true, Some(META_VERSION_V2))?;
    ensure!(hashes != created.info_hashes());
    let file = root.join(format!("{}.torrent", super::NAME));
    tokio::fs::write(&file, &bytes).await?;
    return Ok(Made {
        bytes,
        file,
        hex: hex_of(&hashes),
        lt_files: Vec::new(),
    });
}

fn verify_small_dataset(root: &Path) -> Result<()> {
    for (name, length, seed) in SMALL_FILES {
        let bytes = std::fs::read(root.join(super::NAME).join(name))?;
        ensure!(
            bytes == super::content(length, seed),
            "wrong content in {name}"
        );
    }
    return Ok(());
}

/// A loopback session with trackers, and a DHT node bootstrapped from `dht`.
async fn tracker_session(root: &Path, dht: &RecordingDhtRoot) -> Result<Arc<Session>> {
    // The port is reserved by binding and releasing it, so another process may take it in
    // between (the jobs run concurrently): try again a few times.
    let mut attempt = 1;
    loop {
        match try_tracker_session(root, dht).await {
            Err(error) if attempt < 5 => {
                eprintln!("tracker session, attempt {attempt}: {error:#}");
                attempt += 1;
            }
            other => return other,
        }
    }
}

async fn try_tracker_session(root: &Path, dht: &RecordingDhtRoot) -> Result<Arc<Session>> {
    // The DHT announces the port of the listener, which therefore has to be known upfront.
    let reservation = std::net::TcpListener::bind((LOCALHOST, 0))?;
    let listen_addr = reservation.local_addr()?;
    drop(reservation);
    return timeout(
        DEADLINE,
        Session::new_with_opts(
            root.to_owned(),
            SessionOptions {
                dht: None,
                dht_nodes: Some(vec![DhtNodeConfig {
                    listen_addr: (LOCALHOST, 0).into(),
                    bootstrap_addrs: vec![dht.address().to_string()],
                    read_only: false,
                    node_id: None,
                }]),
                persistence: None,
                disable_trackers: false,
                disable_local_service_discovery: true,
                ipv4_only: true,
                listen: Some(ListenerOptions {
                    mode: ListenerMode::TcpOnly,
                    listen_addr,
                    announce_port: Some(listen_addr.port()),
                    ipv4_only: true,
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
    .context("session initialization timed out")?;
}

/// The keys of the `m` dictionary of the first extended handshake of a direction.
fn extension_names(direction: &RecordedDirection) -> Result<BTreeMap<String, i64>> {
    let frame = direction
        .frames
        .iter()
        .find(|frame| frame.starts_with(&[20, 0]))
        .context("no extended handshake")?;
    let decoded = bencode::dyn_from_bytes::<ByteBuf>(&frame[2..])
        .map_err(|error| anyhow::anyhow!("bad extended handshake: {error}"))?;
    let bencode::BencodeValue::Dict(dict) = decoded else {
        anyhow::bail!("extended handshake is not a dictionary");
    };
    let Some(bencode::BencodeValue::Dict(names)) = dict.get(&ByteBuf(b"m")) else {
        anyhow::bail!("extended handshake has no `m`");
    };
    let mut result = BTreeMap::new();
    for (name, id) in names {
        if let bencode::BencodeValue::Integer(id) = id {
            result.insert(String::from_utf8_lossy(name.0).into_owned(), *id);
        }
    }
    return Ok(result);
}

/// libtorrent opens a connection per swarm of a hybrid to the one address the tracker gave it,
/// and closes the redundant ones at once, some of them before rqbit processed their handshake.
/// Those never settle on a protocol, so they are left out here: every link has been judged on the
/// wire (its hashes), and what the peer snapshots must show is that no connection settled on v1
/// or went from v2 back to v1, and that a v2 one did exist.
fn settled_v2_only(mut view: super::PeerView) -> super::PeerView {
    view.last
        .retain(|_, state| return *state != (Some(false), Some(false)));
    return view;
}

/// A link between rqbit and libtorrent, not one of a peer that dialled its own proxy: the tracker
/// hands the proxy to both sides, so each may connect to it and end up talking to itself.
fn genuine(link: &RecordedWire) -> bool {
    let id = |direction: &RecordedDirection| {
        return direction.handshake.map(|h| return h[48..51].to_vec());
    };
    return id(&link.oracle).as_deref() == Some(b"-LT".as_slice())
        && id(&link.rqbit).is_some_and(|prefix| return prefix != b"-LT");
}

#[derive(Clone, Copy, Debug)]
struct Scenario {
    kind: Kind,
    version: TorrentVersion,
    private: bool,
    rqbit_downloads: bool,
    /// libtorrent downloads, and the tracker holds the answer to its `completed` announce until
    /// libtorrent reports that it is waiting for it (`recheck_deferred`).
    hold_completed: bool,
}

/// rqbit's own log of the tracker scenarios, to stderr: `RQBIT_INTEROP_TRACE=<env-filter>`, for
/// example `librqbit=debug`. Run one scenario per process, as the output of all of them
/// interleaves.
fn init_trace() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if let Ok(filter) = std::env::var("RQBIT_INTEROP_TRACE") {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
                .with_writer(std::io::stderr)
                .try_init();
        }
    });
}

async fn tracker_swarm(scenario: Scenario) -> Result<()> {
    init_trace();
    let Scenario {
        kind,
        private,
        rqbit_downloads,
        hold_completed,
        ..
    } = scenario;
    ensure!(
        !hold_completed || (kind == Kind::Http && !rqbit_downloads),
        "an answer can only be held for libtorrent downloading over HTTP"
    );
    let version = if private {
        TorrentVersion::Hybrid
    } else {
        scenario.version
    };
    let directory = TempDir::new()?;
    let seed_root = directory.path().join("seed");
    let download_root = directory.path().join("download");
    tokio::fs::create_dir_all(&download_root).await?;
    let tracker = Tracker::bind(kind).await?;
    tracker.set_interval(1)?;
    let hold = if hold_completed {
        Some(tracker.hold_completed_answers()?)
    } else {
        None
    };
    let dht = RecordingDhtRoot::start().await?;
    let made = if private {
        make_private_hybrid(&seed_root, vec![tracker.url()]).await?
    } else {
        make(&seed_root, version, Maker::Rqbit, vec![tracker.url()]).await?
    };
    let hashes = hashes_of(&made)?;
    let ids = swarm_ids(&hashes);
    ensure!(ids.len() == if version == TorrentVersion::V2 { 1 } else { 2 });

    let session = tracker_session(
        if rqbit_downloads {
            &download_root
        } else {
            &seed_root
        },
        &dht,
    )
    .await?;
    let rqbit_port = session.listen_addr().context("no listener")?.port();
    let canary = TcpListener::bind((LOCALHOST, 0)).await?;
    let options = AddTorrentOptions {
        overwrite: !rqbit_downloads,
        // A private torrent only takes its peers from the tracker.
        initial_peers: (private && rqbit_downloads).then(|| vec![canary.local_addr().unwrap()]),
        ..Default::default()
    };
    let oracle_options = || {
        return OracleOptions {
            allow_local_trackers: true,
            plaintext: true,
            report_deferred_recheck: hold_completed,
            ..Default::default()
        };
    };

    let (mut oracle, proxy, handle) = if rqbit_downloads {
        // libtorrent seeds and announces first; the tracker then hands out a proxy to it.
        let oracle = Oracle::start_with_options(
            &made.file,
            &seed_root,
            "seed",
            "tcp",
            None,
            oracle_options(),
        )
        .await?;
        ensure!(
            oracle.trackers == vec![tracker.url()],
            "{:?}",
            oracle.trackers
        );
        ensure!(oracle.private == private);
        let port = oracle.address.port();
        wait_until("libtorrent to announce", || {
            return tracker.announced_ids(port) == ids;
        })
        .await
        .with_context(|| format!("tracker saw {:?}", hex_ids(&tracker.announced_ids(port))))?;
        let proxy = Proxy::start(Transport::Tcp, oracle.address, WireSource::Rqbit).await?;
        tracker.set_peers(vec![proxy.address()])?;
        let handle = add(
            &session,
            AddTorrent::from_bytes(made.bytes.clone()),
            options,
        )
        .await?;
        (oracle, proxy, handle)
    } else {
        // rqbit seeds and announces first; the tracker then hands out a proxy to it.
        let handle = add(
            &session,
            AddTorrent::from_bytes(made.bytes.clone()),
            options,
        )
        .await?;
        completed(&handle).await?;
        wait_until("rqbit to announce", || {
            return tracker.announced_ids(rqbit_port) == ids;
        })
        .await
        .with_context(|| {
            format!(
                "tracker saw {:?}",
                hex_ids(&tracker.announced_ids(rqbit_port))
            )
        })?;
        let proxy = Proxy::start(
            Transport::Tcp,
            session.listen_addr().context("no listener")?,
            WireSource::Oracle,
        )
        .await?;
        tracker.set_peers(vec![proxy.address()])?;
        let oracle = Oracle::start_with_options(
            &made.file,
            &download_root,
            "download",
            "tcp",
            None,
            oracle_options(),
        )
        .await?;
        ensure!(
            oracle.trackers == vec![tracker.url()],
            "{:?}",
            oracle.trackers
        );
        ensure!(oracle.private == private);
        (oracle, proxy, handle)
    };
    ensure!(oracle.info_hashes == made.hex);
    let oracle_port = oracle.address.port();
    let watch = PeerWatch::start(handle.clone());
    completed(&handle).await?;
    if !rqbit_downloads {
        if let Some(hold) = hold {
            // libtorrent's `completed` announce is in flight and unanswered. A recheck now would
            // make it drop the `stopped` the recheck triggers, and every announce after it: the
            // oracle has to say that it waits, and only then does the answer go out.
            let deferred = oracle.message().await?;
            ensure!(
                deferred["recheck_deferred"] == true,
                "libtorrent rechecked with its `completed` announce unanswered: {deferred}"
            );
            hold.release();
        }
        let result = oracle.message().await?;
        ensure!(result["completed"] == true, "libtorrent failed: {result}");
    }
    if private {
        verify_small_dataset(&download_root)?;
    } else {
        verify_dataset(&download_root, None)?;
    }
    assert_rqbit_view(&handle, &made, version)?;

    // rqbit announces periodically under every id. (libtorrent keeps its own, much longer,
    // interval whatever the tracker asks for, so its periodic announces are not observable.)
    wait_until("rqbit's periodic announces under every id", || {
        return ids.iter().all(|id| {
            return tracker
                .events(rqbit_port, *id)
                .contains(&AnnounceEvent::None);
        });
    })
    .await
    .with_context(|| {
        format!(
            "rqbit: {:?}",
            ids.iter()
                .map(|id| return tracker.events(rqbit_port, *id))
                .collect::<Vec<_>>()
        )
    })?;

    // The links: every genuine one on the v2 id, as in the plain transfers.
    sleep(Duration::from_millis(100)).await;
    let all_links = proxy.links()?;
    let links: Vec<RecordedWire> = all_links
        .iter()
        .filter(|link| genuine(link))
        .cloned()
        .collect();
    ensure!(
        !links.is_empty(),
        "no genuine link between rqbit and libtorrent: {}",
        super::summary(&all_links)
    );
    let outcome = Outcome {
        links: links.clone(),
        watch: settled_v2_only(watch.seen()),
        made: Made {
            bytes: made.bytes.clone(),
            file: made.file.clone(),
            hex: made.hex.clone(),
            lt_files: Vec::new(),
        },
        pieces: total_pieces(&handle)?,
        // The small torrents of these scenarios may be done before a snapshot catches a peer.
        peers_may_be_unseen: true,
    };
    let case = Case {
        version,
        maker: Maker::Rqbit,
        rqbit_downloads,
        rqbit_dials: rqbit_downloads,
        fast: false,
        transport: Transport::Tcp,
    };
    // Whoever dialled, the connection is the one of the v2 swarm. Only the dialling side is the
    // same one as in the plain transfers when the tracker is the only source of peers.
    outcome.assert_connection(case)?;

    // PEX: only a public torrent advertises and uses it. (A redundant connection that was closed
    // at once has no extended handshake to look at.)
    let mut inspected = 0;
    for link in &links {
        let (Ok(rqbit_names), Ok(oracle_names)) =
            (extension_names(&link.rqbit), extension_names(&link.oracle))
        else {
            continue;
        };
        inspected += 1;
        let pex = rqbit_names.contains_key("ut_pex");
        ensure!(
            pex != private,
            "rqbit's extended handshake {rqbit_names:?} (private={private})"
        );
        ensure!(
            rqbit_names.contains_key("ut_metadata"),
            "rqbit lost ut_metadata: {rqbit_names:?}"
        );
        if let Some(libtorrent_pex) = oracle_names.get("ut_pex")
            && private
        {
            let used = link.rqbit.frames.iter().any(|frame| {
                return frame.first() == Some(&20) && i64::from(frame[1]) == *libtorrent_pex;
            });
            ensure!(!used, "rqbit sent a PEX message on a private torrent");
        }
    }
    ensure!(
        inspected > 0,
        "no link had extended handshakes in both directions"
    );

    // The tracker saw both sides under every id, and under nothing else.
    for (who, port, downloader) in [
        ("rqbit", rqbit_port, rqbit_downloads),
        ("libtorrent", oracle_port, !rqbit_downloads),
    ] {
        ensure!(
            tracker.announced_ids(port) == ids,
            "{who} announced {:?}, expected {:?}",
            hex_ids(&tracker.announced_ids(port)),
            hex_ids(&ids)
        );
        let mut started = Vec::new();
        for id in &ids {
            let events = tracker.events(port, *id);
            ensure!(
                events.first() == Some(&AnnounceEvent::Started),
                "{who} {}: {events:?}",
                hex::encode(id)
            );
            let completed_count = events
                .iter()
                .filter(|event| **event == AnnounceEvent::Completed)
                .count();
            if downloader {
                ensure!(
                    completed_count == 1,
                    "{who} {}: {events:?}",
                    hex::encode(id)
                );
            } else {
                ensure!(
                    completed_count == 0,
                    "a seed announced `completed`: {events:?}"
                );
            }
            started.push(tracker.events_of(port).remove(id).context("no announces")?[0].left);
        }
        // The same stats under both ids.
        ensure!(
            started.iter().all(|left| *left == started[0]),
            "{who}'s started announces differ between ids: {started:?}"
        );
    }

    // The positive control and the private check, on the DHT.
    if private {
        sleep(Duration::from_secs(1)).await;
        ensure!(
            dht.touched().is_empty(),
            "a private torrent reached the DHT: {:?}",
            dht.queries()
        );
        ensure!(
            timeout(Duration::from_millis(250), canary.accept())
                .await
                .is_err(),
            "a private torrent contacted a peer that did not come from its tracker"
        );
    } else {
        dht.wait_for("rqbit to announce to the DHT", DEADLINE, |dht| {
            return dht.announced(Some(rqbit_port)) == ids;
        })
        .await?;
    }

    // Stopping: `stopped` under every id, last.
    session.stop().await;
    wait_until("rqbit's `stopped` under every id", || {
        return ids
            .iter()
            .all(|id| tracker.events(rqbit_port, *id).last() == Some(&AnnounceEvent::Stopped));
    })
    .await?;
    for id in &ids {
        let events = tracker.events(rqbit_port, *id);
        ensure!(
            events
                .iter()
                .filter(|event| **event == AnnounceEvent::Stopped)
                .count()
                == 1,
            "{events:?}"
        );
    }
    oracle.shutdown_within(Duration::from_secs(20)).await?;
    for id in &ids {
        let events = tracker.events(oracle_port, *id);
        eprintln!("libtorrent {}: {events:?}", hex::encode(id));
        // Over HTTP libtorrent says `stopped` under every id when its session ends. Over UDP it
        // does not get one out before the process exits (observed with 2.1.2 for every
        // scenario), so there the lifecycle is only checked up to what it announced.
        if kind == Kind::Http {
            ensure!(
                events.last() == Some(&AnnounceEvent::Stopped),
                "libtorrent did not end with `stopped` under {}: {events:?} (tracker {}, libtorrent port {oracle_port})",
                hex::encode(id),
                tracker.url()
            );
        }
    }
    tracker.shutdown().await?;
    return Ok(());
}

macro_rules! tracker_tests {
    ($($name:ident: $kind:ident, $version:ident, $private:expr, $down:expr;)*) => {
        $(
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn $name() -> Result<()> {
                return tracker_swarm(Scenario {
                    kind: Kind::$kind,
                    version: TorrentVersion::$version,
                    private: $private,
                    rqbit_downloads: $down,
                    hold_completed: false,
                })
                .await;
            }
        )*
    };
}

tracker_tests! {
    http_v2_rqbit_downloads_from_libtorrent: Http, V2, false, true;
    http_v2_libtorrent_downloads_from_rqbit: Http, V2, false, false;
    http_hybrid_rqbit_downloads_from_libtorrent: Http, Hybrid, false, true;
    http_hybrid_libtorrent_downloads_from_rqbit: Http, Hybrid, false, false;
    udp_v2_rqbit_downloads_from_libtorrent: Udp, V2, false, true;
    udp_v2_libtorrent_downloads_from_rqbit: Udp, V2, false, false;
    udp_hybrid_rqbit_downloads_from_libtorrent: Udp, Hybrid, false, true;
    udp_hybrid_libtorrent_downloads_from_rqbit: Udp, Hybrid, false, false;
    http_private_hybrid_rqbit_downloads_from_libtorrent: Http, Hybrid, true, true;
    http_private_hybrid_libtorrent_downloads_from_rqbit: Http, Hybrid, true, false;
    udp_private_hybrid_rqbit_downloads_from_libtorrent: Udp, Hybrid, true, true;
    udp_private_hybrid_libtorrent_downloads_from_rqbit: Udp, Hybrid, true, false;
}

/// libtorrent downloads over HTTP and the answer to its `completed` announce is late. Its own
/// recheck right after completion used to meet that announce in flight, which made it drop the
/// `stopped` of the recheck and every announce after, down to the final one. The oracle now waits
/// for the answer; the scenario ends by checking that libtorrent said `stopped` under every id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_hybrid_libtorrent_downloads_from_rqbit_with_its_completed_answer_held() -> Result<()>
{
    return tracker_swarm(Scenario {
        kind: Kind::Http,
        version: TorrentVersion::Hybrid,
        private: false,
        rqbit_downloads: false,
        hold_completed: true,
    })
    .await;
}
