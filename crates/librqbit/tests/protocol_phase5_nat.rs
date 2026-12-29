#![cfg(target_os = "linux")]
#![allow(clippy::needless_return)]

//! BEP 55 holepunch through two filtering NATs, in unprivileged namespaces.
//!
//! The test re-executes itself inside `unshare --user --map-root-user --net`.
//! That namespace is the public network and runs the relay. Four more network
//! namespaces are owned by sleeper processes and reached with `nsenter`:
//!
//! ```text
//!  host A 10.1.0.2 ── NAT A ── 198.51.100.0/24 ── public (relay) ── 203.0.113.0/24 ── NAT B ── host B 10.2.0.2
//!  (initiator)        masquerade + stateful filter                    masquerade + stateful filter   (target, seed)
//! ```
//!
//! Each NAT forwards outbound traffic, masquerades it, and only admits
//! conntrack replies, both to its host and to itself. Neither host can reach
//! the other directly. Masquerade keeps the host's source port, so the
//! mapping is endpoint-independent: the topology BEP 55 can traverse. The relay is
//! rate limited so that it cannot be the initiator's source of payload.
//!
//! Timing: the relay sends its first PEX message 10 s after a peer connects and
//! then every 60 s. The target connects first and the initiator only after the
//! target's first PEX, so the target never learns the initiator's endpoint and
//! cannot open NAT B by an accidental direct dial. The control scenario runs
//! the same topology without holepunching and must not reach the target.

#[allow(dead_code)]
mod common;

use std::{
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    path::Path,
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use common::completed;
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, ListenerMode, ListenerOptions,
    ManagedTorrent, PeerConnectionOptions, Session, SessionOptions, limits::LimitsConfig,
};
use librqbit_protocol_test_support::fixtures::TorrentFixture;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdin, ChildStdout, Command},
    time::{Instant, sleep, timeout},
};

const ORCHESTRATOR_ENV: &str = "RQBIT_HOLEPUNCH_NAT_ORCHESTRATOR";
const ROLE_ENV: &str = "RQBIT_HOLEPUNCH_NAT_ROLE";
const HOLEPUNCH_ENV: &str = "RQBIT_HOLEPUNCH_NAT_ENABLE";
const RESULT_PREFIX: &str = "HOLEPUNCH_NAT ";

const RELAY_A: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const RELAY_B: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const NAT_B_PUBLIC: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2);
const RELAY_PORT: u16 = 6881;
const TARGET_PORT: u16 = 16881;
const INITIATOR_PORT: u16 = 26881;

/// Longer than the relay's 10 s initial PEX delay.
const TARGET_HEAD_START: Duration = Duration::from_secs(12);
/// Enough for the initiator's PEX, its failed direct dial and a holepunch.
const CONTROL_OBSERVATION: Duration = Duration::from_secs(22);
const ROLE_DEADLINE: Duration = Duration::from_secs(40);
const OUTER_DEADLINE: Duration = Duration::from_secs(90);

const TOPOLOGY: &str = r#"
set -eu
natA=$1 hostA=$2 natB=$3 hostB=$4
inns() { ns=$1; shift; nsenter --net=/proc/$ns/ns/net "$@"; }
ip link set lo up
echo 1 > /proc/sys/net/ipv4/ip_forward
for ns in $natA $hostA $natB $hostB; do inns $ns ip link set lo up; done
ip link add toa type veth peer name wan netns $natA
ip link add tob type veth peer name wan netns $natB
inns $natA ip link add lan type veth peer name eth0 netns $hostA
inns $natB ip link add lan type veth peer name eth0 netns $hostB
ip addr add 198.51.100.1/24 dev toa
ip link set toa up
ip addr add 203.0.113.1/24 dev tob
ip link set tob up
router() {
  ns=$1 wan=$2 gw=$3 lan=$4
  inns $ns ip addr add $wan/24 dev wan
  inns $ns ip link set wan up
  inns $ns ip addr add $lan/24 dev lan
  inns $ns ip link set lan up
  inns $ns ip route add default via $gw
  inns $ns sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
  inns $ns nft -f - <<'NFT'
table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "wan" masquerade
  }
}
table inet filter {
  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related counter accept
    iifname "lan" oifname "wan" counter accept
    meta l4proto udp counter drop
  }
  # Like a home router: unsolicited WAN traffic to the router itself is
  # dropped. Accepting it would confirm a conntrack entry for the remote
  # endpoint and force masquerade off the host's source port later.
  chain input {
    type filter hook input priority filter; policy drop;
    ct state established,related accept
    iifname { "lo", "lan" } accept
    meta l4proto udp counter drop
  }
}
NFT
}
router $natA 198.51.100.2 198.51.100.1 10.1.0.1
router $natB 203.0.113.2 203.0.113.1 10.2.0.1
host() {
  ns=$1 addr=$2 gw=$3
  inns $ns ip addr add $addr/24 dev eth0
  inns $ns ip link set eth0 up
  inns $ns ip route add default via $gw
}
host $hostA 10.1.0.2 10.1.0.1
host $hostB 10.2.0.2 10.2.0.1
"#;

/// Large enough that the rate-limited relay cannot complete it during the
/// scenario: a complete relay would drop the complete target as "not needed"
/// and stop advertising it through PEX.
/// rqbit sends keep-alives every 120 s but times out silent peers after 10 s,
/// and torrents ignore `keep_alive_interval`. Idle peers (such as a relay with
/// nothing to exchange) would otherwise disconnect, and restart the relay's
/// PEX timer, every 10 s. The read timeout is the option torrents honor.
fn peer_options() -> PeerConnectionOptions {
    return PeerConnectionOptions {
        connect_timeout: Some(Duration::from_secs(3)),
        read_write_timeout: Some(Duration::from_secs(120)),
        ..Default::default()
    };
}

fn fixture() -> Result<TorrentFixture> {
    return TorrentFixture::single_file("nat.bin", 5555, 4 * 1024 * 1024 + 77, 256 * 1024);
}

fn emit(value: Value) {
    println!("{RESULT_PREFIX}{value}");
}

async fn session(root: &Path, port: u16) -> Result<Arc<Session>> {
    return timeout(
        ROLE_DEADLINE,
        Session::new_with_opts(
            root.to_owned(),
            SessionOptions {
                dht: None,
                persistence: None,
                disable_trackers: true,
                disable_local_service_discovery: true,
                ipv4_only: true,
                listen: Some(ListenerOptions {
                    mode: ListenerMode::TcpAndUtp,
                    listen_addr: SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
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

async fn add(
    session: &Arc<Session>,
    fixture: &TorrentFixture,
    holepunch: bool,
    peer: SocketAddr,
    ratelimits: LimitsConfig,
) -> Result<Arc<ManagedTorrent>> {
    return session
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                overwrite: true,
                disable_trackers: true,
                enable_holepunch: holepunch,
                initial_peers: Some(vec![peer]),
                ratelimits,
                peer_opts: Some(peer_options()),
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("no torrent handle");
}

/// Payload per supplying peer: address -> bytes.
fn suppliers(handle: &Arc<ManagedTorrent>) -> Result<serde_json::Map<String, Value>> {
    let all = serde_json::from_str(r#"{"state":"all"}"#)?;
    let snapshot = handle
        .live()
        .context("torrent is not live")?
        .per_peer_stats_snapshot(all);
    return Ok(snapshot
        .peers
        .into_iter()
        .filter(|(_, peer)| peer.counters.fetched_bytes > 0)
        .map(|(address, peer)| (address, json!(peer.counters.fetched_bytes)))
        .collect());
}

/// Every known peer with its state and counters, for diagnostics.
fn peers(handle: &Arc<ManagedTorrent>) -> Result<Value> {
    let all = serde_json::from_str(r#"{"state":"all"}"#)?;
    let snapshot = handle
        .live()
        .context("torrent is not live")?
        .per_peer_stats_snapshot(all);
    return Ok(serde_json::to_value(snapshot)?);
}

fn holepunch_stats(handle: &Arc<ManagedTorrent>) -> Result<Value> {
    let stats = handle.live().context("torrent is not live")?.holepunch_stats();
    return Ok(serde_json::to_value(stats)?);
}

/// Target role (host B): seeds and reports its holepunch counters on "stop".
async fn run_target() -> Result<()> {
    let fixture = fixture()?;
    let root = TempDir::new()?;
    fixture.write_seed(root.path())?;
    let session = session(root.path(), TARGET_PORT).await?;
    let handle = add(
        &session,
        &fixture,
        true,
        SocketAddr::from((RELAY_B, RELAY_PORT)),
        LimitsConfig::default(),
    )
    .await?;
    completed(&handle).await?;
    emit(json!({ "ready": true }));
    // Wait for "stop" (or the orchestrator closing stdin) on a blocking thread.
    let stopped = tokio::task::spawn_blocking(|| {
        for line in std::io::stdin().lines() {
            if line.map_or(true, |line| line == "stop") {
                return;
            }
        }
    });
    timeout(OUTER_DEADLINE, stopped).await??;
    emit(json!({ "stats": holepunch_stats(&handle)?, "peers": peers(&handle)? }));
    session.stop().await;
    return Ok(());
}

/// Initiator role (host A): downloads and reports where the payload came from.
async fn run_initiator(holepunch: bool) -> Result<()> {
    let fixture = fixture()?;
    let root = TempDir::new()?;
    let session = session(root.path(), INITIATOR_PORT).await?;
    let handle = add(
        &session,
        &fixture,
        holepunch,
        SocketAddr::from((RELAY_A, RELAY_PORT)),
        LimitsConfig::default(),
    )
    .await?;
    let finished = if holepunch {
        timeout(ROLE_DEADLINE, handle.wait_until_completed())
            .await
            .is_ok_and(|result| result.is_ok())
    } else {
        sleep(CONTROL_OBSERVATION).await;
        false
    };
    if finished {
        fixture.verify(&tokio::fs::read(root.path().join(&fixture.name)).await?)?;
    }
    let connections = session.stats_snapshot().connections;
    emit(json!({
        "completed": finished,
        "total": fixture.content.len(),
        "suppliers": suppliers(&handle)?,
        "stats": holepunch_stats(&handle)?,
        "tcp_successes": connections.tcp.v4.successes,
        "utp_attempts": connections.utp.v4.attempts,
        "peers": peers(&handle)?,
    }));
    session.stop().await;
    return Ok(());
}

struct RoleProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: Lines<BufReader<ChildStdout>>,
}

impl RoleProcess {
    fn spawn(namespace: u32, test: &str, role: &str, holepunch: bool) -> Result<Self> {
        let mut child = Command::new("nsenter")
            .arg(format!("--net=/proc/{namespace}/ns/net"))
            .arg(std::env::current_exe()?)
            .args(["--exact", test, "--nocapture"])
            .env(ROLE_ENV, role)
            .env(HOLEPUNCH_ENV, if holepunch { "1" } else { "0" })
            .env_remove(ORCHESTRATOR_ENV)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .context("spawning namespace role requires nsenter")?;
        let stdin = child.stdin.take().context("role stdin")?;
        let stdout = BufReader::new(child.stdout.take().context("role stdout")?).lines();
        return Ok(Self {
            child,
            stdin,
            stdout,
        });
    }

    async fn result(&mut self) -> Result<Value> {
        loop {
            let line = timeout(OUTER_DEADLINE, self.stdout.next_line())
                .await
                .context("role result timed out")??
                .context("role exited without a result")?;
            if let Some(payload) = line.strip_prefix(RESULT_PREFIX) {
                return Ok(serde_json::from_str(payload)?);
            }
        }
    }

    async fn finish(mut self) -> Result<()> {
        let status = timeout(Duration::from_secs(15), self.child.wait())
            .await
            .context("role did not exit")??;
        ensure!(status.success(), "role failed: {status}");
        return Ok(());
    }
}

/// A network namespace owned by a sleeping process.
struct Namespace {
    child: Child,
    pid: u32,
}

impl Namespace {
    async fn new() -> Result<Self> {
        let child = Command::new("unshare")
            .args(["--net", "sleep", "300"])
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .context("creating a network namespace requires unshare")?;
        let pid = child.id().context("namespace process has no pid")?;
        let own = tokio::fs::read_link("/proc/self/ns/net").await?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(namespace) = tokio::fs::read_link(format!("/proc/{pid}/ns/net")).await
                && namespace != own
            {
                return Ok(Self { child, pid });
            }
            ensure!(Instant::now() < deadline, "network namespace was not created");
            sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Drop for Namespace {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

struct Outcome {
    initiator: Value,
    target: Value,
    relay: Value,
}

/// Runs in the public namespace: builds the topology, runs the relay and both roles.
async fn orchestrate(test: &str, holepunch: bool) -> Result<Outcome> {
    let namespaces = [
        Namespace::new().await?,
        Namespace::new().await?,
        Namespace::new().await?,
        Namespace::new().await?,
    ];
    let [nat_a, host_a, nat_b, host_b] = &namespaces;
    let status = Command::new("sh")
        .arg("-c")
        .arg(TOPOLOGY)
        .arg("topology")
        .args([nat_a.pid, host_a.pid, nat_b.pid, host_b.pid].map(|pid| pid.to_string()))
        .status()
        .await
        .context("topology setup requires sh, iproute2, nsenter and nft")?;
    ensure!(status.success(), "topology setup failed: {status}");

    let fixture = fixture()?;
    let relay_root = TempDir::new()?;
    let relay = session(relay_root.path(), RELAY_PORT).await?;
    // The relay transfers at most one 16 KiB chunk per second, so it cannot
    // replace the target as the initiator's source. A limit below the chunk
    // size would fail every transfer instead of slowing it.
    let slow = NonZeroU32::new(16 * 1024);
    let relay_handle = relay
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                disable_trackers: true,
                enable_holepunch: true,
                ratelimits: LimitsConfig {
                    upload_bps: slow,
                    download_bps: slow,
                },
                peer_opts: Some(peer_options()),
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("no relay handle")?;

    let mut target = RoleProcess::spawn(host_b.pid, test, "target", true)?;
    let ready = target.result().await?;
    ensure!(ready["ready"] == true, "target not ready: {ready}");
    sleep(TARGET_HEAD_START).await;

    let mut initiator = RoleProcess::spawn(host_a.pid, test, "initiator", holepunch)?;
    let initiator_result = initiator.result().await?;
    initiator.finish().await?;
    target.stdin.write_all(b"stop\n").await?;
    target.stdin.flush().await?;
    let target_result = target.result().await?;
    target.finish().await?;
    if std::env::var_os("RQBIT_NAT_TRACE").is_some() {
        for (name, namespace) in [("NAT A", nat_a), ("NAT B", nat_b)] {
            let dump = Command::new("nsenter")
                .arg(format!("--net=/proc/{}/ns/net", namespace.pid))
                .args(["sh", "-c", "nft list ruleset; cat /proc/net/nf_conntrack 2>&1 || true"])
                .output()
                .await?;
            eprintln!("--- {name} ---\n{}", String::from_utf8_lossy(&dump.stdout));
        }
    }
    let relay_stats = json!({
        "stats": holepunch_stats(&relay_handle)?,
        "peers": peers(&relay_handle)?,
    });
    relay.stop().await;
    return Ok(Outcome {
        initiator: initiator_result,
        target: target_result,
        relay: relay_stats,
    });
}

fn target_bytes(initiator: &Value) -> u64 {
    let target = SocketAddr::from((NAT_B_PUBLIC, TARGET_PORT)).to_string();
    return initiator["suppliers"][&target].as_u64().unwrap_or(0);
}

/// Dispatches the current process to its role; returns None in the parent.
async fn dispatch(test: &str, holepunch: bool) -> Result<Option<Outcome>> {
    if std::env::var_os("RQBIT_NAT_TRACE").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(std::io::stderr)
            .try_init();
    }
    if let Some(role) = std::env::var_os(ROLE_ENV) {
        let enabled = std::env::var_os(HOLEPUNCH_ENV).is_some_and(|value| value == "1");
        match role.to_str() {
            Some("target") => run_target().await?,
            Some("initiator") => run_initiator(enabled).await?,
            _ => bail!("unknown role {role:?}"),
        }
        return Ok(None);
    }
    if std::env::var_os(ORCHESTRATOR_ENV).is_some() {
        return Ok(Some(orchestrate(test, holepunch).await?));
    }
    let mut child = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net"])
        .arg(std::env::current_exe()?)
        .args(["--exact", test, "--nocapture"])
        .env(ORCHESTRATOR_ENV, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .context("NAT acceptance requires unshare with unprivileged user namespaces")?;
    let status = timeout(OUTER_DEADLINE, child.wait())
        .await
        .context("NAT acceptance timed out")??;
    ensure!(status.success(), "NAT acceptance failed: {status}");
    return Ok(None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn holepunch_traverses_two_filtering_nats() -> Result<()> {
    let Some(outcome) = dispatch("holepunch_traverses_two_filtering_nats", true).await? else {
        return Ok(());
    };
    let Outcome {
        initiator,
        target,
        relay,
    } = outcome;
    eprintln!("initiator: {initiator}\ntarget: {target}\nrelay: {relay}");
    ensure!(initiator["completed"] == true, "download did not complete: {initiator}");
    let total = initiator["total"].as_u64().context("total")?;
    let from_target = target_bytes(&initiator);
    ensure!(
        from_target * 2 > total,
        "most payload must come from the NATed target, got {from_target} of {total}"
    );
    ensure!(initiator["stats"]["rendezvous_sent"] == 1, "initiator: {initiator}");
    ensure!(relay["stats"]["rendezvous_relayed"].as_u64() >= Some(1), "relay: {relay}");
    // At least one side dialed the other over uTP because of the relay's connect.
    let dials = initiator["stats"]["dials_started"].as_u64().unwrap_or(0)
        + target["stats"]["dials_started"].as_u64().unwrap_or(0);
    ensure!(dials >= 1, "no holepunch dial: {initiator} {target}");
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_holepunch_the_nat_blocks_the_target() -> Result<()> {
    let Some(outcome) = dispatch("without_holepunch_the_nat_blocks_the_target", false).await?
    else {
        return Ok(());
    };
    let Outcome {
        initiator,
        target,
        relay,
    } = outcome;
    eprintln!("initiator: {initiator}\ntarget: {target}\nrelay: {relay}");
    ensure!(
        target_bytes(&initiator) == 0,
        "the NATed target was reached without holepunching: {initiator}"
    );
    // The initiator did learn the target and tried to dial it directly.
    ensure!(initiator["utp_attempts"].as_u64() >= Some(1), "no direct dial: {initiator}");
    ensure!(initiator["stats"]["rendezvous_sent"] == 0, "initiator: {initiator}");
    ensure!(relay["stats"]["rendezvous_relayed"] == 0, "relay: {relay}");
    ensure!(target["stats"]["connects_accepted"] == 0, "target: {target}");
    return Ok(());
}
