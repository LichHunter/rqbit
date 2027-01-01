#![allow(clippy::needless_return)]

#[path = "protocol_interop/bep52.rs"]
mod bep52;
mod common;
#[path = "protocol_interop/mse_behaviour.rs"]
mod mse_behaviour;
#[path = "protocol_interop/mse.rs"]
mod mse_interop;
#[path = "protocol_interop/mse_libtorrent.rs"]
mod mse_libtorrent;
#[path = "protocol_interop/mse_peer.rs"]
mod mse_peer;
#[path = "protocol_interop/raw_tap.rs"]
mod raw_tap;
#[path = "protocol_interop/utp_proxy.rs"]
mod utp_proxy;
#[path = "protocol_interop/web_seeds.rs"]
mod web_seeds;

use std::{
    collections::{BTreeSet, VecDeque},
    net::SocketAddr,
    path::Path,
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use buffers::ByteBuf;
use common::{DEADLINE, LocalSession, completed};
use dht::{Dht, DhtBuilder, DhtConfig};
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, DhtNodeConfig, EncryptionOptions,
    EncryptionPolicy, ListenerMode, ListenerOptions, PeerConnectionOptions, Session,
    SessionOptions,
};
use librqbit_core::{hash_id::Id20, info_hash::TorrentVersion};
use librqbit_protocol_test_support::{
    fixtures::{MultiFileTorrentFixture, TorrentFixture},
    peer::{handshake, wire_message},
    tracker::{AnnounceEvent, HttpTracker, RecordedAnnounce, UdpTracker},
    tracker_phase3::{Phase3HttpTracker, Phase3UdpTracker, RequestKind, ScrapeStats},
};
use peer_binary_protocol::extended::handshake::ExtendedHandshake;
use serde_json::Value;
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, Lines},
    net::{TcpListener, TcpStream, UdpSocket},
    process::{Child, ChildStdin, ChildStdout, Command},
    sync::oneshot,
    task::JoinHandle,
    time::{sleep, timeout},
};

struct Oracle {
    child: Child,
    input: ChildStdin,
    output: Lines<BufReader<ChildStdout>>,
    address: SocketAddr,
    private: bool,
    trackers: Vec<String>,
    /// The hex v1 and v2 info hashes the oracle reported in its readiness message.
    info_hashes: (Option<String>, Option<String>),
    /// The whole readiness message, for the fields only some modes have (`files`).
    ready: Value,
    /// What the oracle said about its peer connections (`OracleOptions::report_peers`).
    report: PeerReport,
    /// Messages that were read while waiting for something else, in the order they came.
    queued: VecDeque<Value>,
}

/// libtorrent's `enc_policy` (`--encryption`), for both the connections it dials and the ones it
/// accepts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OracleEncryption {
    /// `pe_disabled`: plain connections only; an MSE handshake is refused.
    Disabled,
    /// `pe_enabled` (libtorrent's default): dials MSE first and falls back to plain, accepts both.
    Enabled,
    /// `pe_forced`: MSE only, in both directions.
    Forced,
}

impl OracleEncryption {
    fn arg(self) -> &'static str {
        return match self {
            Self::Disabled => "disabled",
            Self::Enabled => "enabled",
            Self::Forced => "forced",
        };
    }
}

/// libtorrent's `allowed_enc_level` (`--encryption-level`): what the stream may be after the MSE
/// handshake.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OracleLevel {
    /// `pe_plaintext`.
    Plaintext,
    /// `pe_rc4`.
    Rc4,
    /// `pe_both` (libtorrent's default).
    Both,
}

impl OracleLevel {
    fn arg(self) -> &'static str {
        return match self {
            Self::Plaintext => "plaintext",
            Self::Rc4 => "rc4",
            Self::Both => "both",
        };
    }
}

#[derive(Default)]
struct OracleOptions {
    /// `--encryption`; `None` leaves libtorrent's default (`Enabled`). `plaintext: true` is
    /// `Disabled` and cannot be combined with this.
    encryption: Option<OracleEncryption>,
    /// `--encryption-level`; `None` leaves libtorrent's default (`Both`).
    encryption_level: Option<OracleLevel>,
    /// `--prefer-rc4`: libtorrent chooses RC4 over plain data when both are offered (its default
    /// is the opposite).
    prefer_rc4: bool,
    /// `--report-peers`: the oracle says how it sees each peer connection ([`PeerReport`]).
    report_peers: bool,
    info_hash_v1: Option<String>,
    info_hash_v2: Option<String>,
    allow_local_trackers: bool,
    plaintext: bool,
    only_files: Option<Vec<usize>>,
    additional_peers: Vec<SocketAddr>,
    defer_completion_recheck: bool,
    /// Ask for a `recheck_deferred` message when the completion recheck waits for a tracker
    /// announce in flight (`--report-deferred-recheck`).
    report_deferred_recheck: bool,
    scrape_only: bool,
    superseed_leecher: bool,
    dht_bootstrap: Vec<SocketAddr>,
    /// Listen on the IPv6 loopback `[::1]` instead of `127.0.0.1` (`--ipv6`).
    ipv6: bool,
    /// Keep the torrent's BEP 19 `url-list` (`--allow-web-seeds`).
    allow_web_seeds: bool,
}

impl Oracle {
    async fn start(
        torrent: &Path,
        root: &Path,
        mode: &str,
        transport: &str,
        peer: Option<SocketAddr>,
    ) -> Result<Self> {
        return Self::start_with_trackers(torrent, root, mode, transport, peer, false).await;
    }

    async fn start_with_trackers(
        torrent: &Path,
        root: &Path,
        mode: &str,
        transport: &str,
        peer: Option<SocketAddr>,
        allow_local_trackers: bool,
    ) -> Result<Self> {
        return Self::start_with_options(
            torrent,
            root,
            mode,
            transport,
            peer,
            OracleOptions {
                allow_local_trackers,
                ..Default::default()
            },
        )
        .await;
    }

    async fn start_with_options(
        torrent: &Path,
        root: &Path,
        mode: &str,
        transport: &str,
        peer: Option<SocketAddr>,
        options: OracleOptions,
    ) -> Result<Self> {
        return Self::start_source(Some(torrent), root, mode, transport, peer, options).await;
    }

    /// A metadata-from-peers download: the oracle is given info hashes only (set in `options`)
    /// and has to fetch the metadata, and for v2 the piece layers, from its peers.
    async fn start_by_hashes(
        root: &Path,
        peer: SocketAddr,
        options: OracleOptions,
    ) -> Result<Self> {
        return Self::start_by_hashes_on(root, "tcp", peer, options).await;
    }

    /// `start_by_hashes` over `transport` (`tcp` or `utp`).
    async fn start_by_hashes_on(
        root: &Path,
        transport: &str,
        peer: SocketAddr,
        options: OracleOptions,
    ) -> Result<Self> {
        ensure!(options.info_hash_v1.is_some() || options.info_hash_v2.is_some());
        return Self::start_source(None, root, "download", transport, Some(peer), options).await;
    }

    async fn start_source(
        torrent: Option<&Path>,
        root: &Path,
        mode: &str,
        transport: &str,
        peer: Option<SocketAddr>,
        options: OracleOptions,
    ) -> Result<Self> {
        let python = std::env::var_os("RQBIT_ORACLE_PYTHON")
            .context("set RQBIT_ORACLE_PYTHON to the pinned protocol-oracle.nix interpreter")?;
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/protocol_oracle.py");
        // The oracle listens on `[::1]` when asked, or when any explicit peer is on it.
        let ipv6 = options.ipv6
            || peer
                .iter()
                .chain(&options.additional_peers)
                .any(SocketAddr::is_ipv6);
        let mut command = Command::new(python);
        command
            .arg(script)
            .arg("--root")
            .arg(root)
            .args(["--mode", mode, "--transport", transport, "--timeout", "45"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        if let Some(torrent) = torrent {
            command.arg("--torrent").arg(torrent);
        }
        if let Some(hash) = &options.info_hash_v1 {
            command.arg("--info-hash-v1").arg(hash);
        }
        if let Some(hash) = &options.info_hash_v2 {
            command.arg("--info-hash-v2").arg(hash);
        }
        if let Some(peer) = peer {
            command.arg("--peer").arg(peer.to_string());
        }
        for peer in &options.additional_peers {
            command.arg("--peer").arg(peer.to_string());
        }
        if let Some(indexes) = &options.only_files {
            command.arg("--only-files").arg(
                indexes
                    .iter()
                    .map(usize::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        if options.defer_completion_recheck {
            command.arg("--defer-completion-recheck");
        }
        if options.allow_local_trackers {
            command.arg("--allow-local-trackers");
        }
        if options.plaintext {
            command.arg("--plaintext");
        }
        if let Some(encryption) = options.encryption {
            command.args(["--encryption", encryption.arg()]);
        }
        if let Some(level) = options.encryption_level {
            command.args(["--encryption-level", level.arg()]);
        }
        if options.prefer_rc4 {
            command.arg("--prefer-rc4");
        }
        if options.report_peers {
            command.arg("--report-peers");
        }
        if options.report_deferred_recheck {
            command.arg("--report-deferred-recheck");
        }
        if options.allow_web_seeds {
            command.arg("--allow-web-seeds");
        }
        if options.scrape_only {
            command.arg("--scrape-only");
        }
        if options.superseed_leecher {
            command.arg("--superseed-leecher");
        }
        for bootstrap in &options.dht_bootstrap {
            command.arg("--dht-bootstrap").arg(bootstrap.to_string());
        }
        if ipv6 {
            command.arg("--ipv6");
        }

        let mut child = command
            .spawn()
            .context("could not start pinned libtorrent oracle")?;
        let input = child.stdin.take().context("missing oracle stdin")?;
        let output = BufReader::new(child.stdout.take().context("missing oracle stdout")?).lines();
        let mut oracle = Self {
            child,
            input,
            output,
            address: if ipv6 {
                (std::net::Ipv6Addr::LOCALHOST, 0).into()
            } else {
                ([127, 0, 0, 1], 0).into()
            },
            private: false,
            trackers: Vec::new(),
            info_hashes: (None, None),
            ready: Value::Null,
            report: PeerReport::default(),
            queued: VecDeque::new(),
        };
        let ready = oracle.message().await?;
        oracle.ready = ready.clone();
        ensure!(
            ready["ready"] == true,
            "oracle did not become ready: {ready}"
        );
        // What libtorrent says it runs with: what was asked for, and its own defaults otherwise.
        let (policy, level) = if options.plaintext {
            ("disabled", "both")
        } else {
            (
                options.encryption.map_or("enabled", OracleEncryption::arg),
                options.encryption_level.map_or("both", OracleLevel::arg),
            )
        };
        // (A scrape-only oracle has no peers and says nothing about them.)
        ensure!(
            options.scrape_only
                || ready["encryption"]
                    == serde_json::json!({
                        "in_policy": policy,
                        "out_policy": policy,
                        "level": level,
                        "prefer_rc4": options.prefer_rc4,
                    })
                    && ready["report_peers"] == options.report_peers,
            "oracle encryption settings differ from the request: {ready}"
        );
        ensure!(
            ready["version"] == "2.1.2",
            "unexpected oracle version: {ready}"
        );
        if options.scrape_only {
            ensure!(
                ready["scrape_only"] == true && ready["paused"] == true,
                "oracle scrape-only readiness must confirm paused isolation: {ready}"
            );
        } else {
            ensure!(
                ready["superseed_leecher"] == options.superseed_leecher
                    && ready["close_redundant_connections"] == !options.superseed_leecher,
                "oracle redundant-connection policy differs from requested scope: {ready}"
            );
        }
        ensure!(
            ready["address_family"] == if ipv6 { "ipv6" } else { "ipv4" },
            "oracle listens on another address family than requested: {ready}"
        );
        let port = ready["port"].as_u64().context("missing oracle port")?;
        oracle.address.set_port(u16::try_from(port)?);
        ensure!(
            oracle.address.port() != 0,
            "oracle did not bind an ephemeral port"
        );
        let metadata_from_peers = options.info_hash_v1.is_some() || options.info_hash_v2.is_some();
        ensure!(
            ready["metadata_from_peers"] == metadata_from_peers,
            "oracle metadata-from-peers mode differs from the request: {ready}"
        );
        if metadata_from_peers {
            // There is no metadata yet, so no private flag either.
            ensure!(
                ready["private"].is_null(),
                "unexpected private flag: {ready}"
            );
        } else {
            oracle.private = ready["private"]
                .as_bool()
                .context("missing oracle private-torrent status")?;
        }
        for (key, slot) in [
            ("info_hash_v1", &mut oracle.info_hashes.0),
            ("info_hash_v2", &mut oracle.info_hashes.1),
        ] {
            *slot = match &ready[key] {
                Value::Null => None,
                Value::String(hash) => Some(hash.clone()),
                other => anyhow::bail!("oracle reported an invalid {key}: {other}"),
            };
        }
        oracle.trackers = serde_json::from_value(ready["trackers"].clone())
            .context("missing oracle tracker configuration")?;
        if !options.dht_bootstrap.is_empty() {
            let mut seen = BTreeSet::new();
            let expected = options
                .dht_bootstrap
                .iter()
                .filter(|address| seen.insert(**address))
                .map(SocketAddr::to_string)
                .collect::<Vec<_>>()
                .join(",");
            ensure!(
                ready["dht"]["enabled"] == true
                    && ready["dht"]["running"] == true
                    && ready["dht"]["bootstrapped"] == true
                    && ready["dht"]["bootstrap_nodes"] == expected
                    && ready["dht"]["embedded_nodes"] == serde_json::json!([])
                    && ready["dht"]["explicit_peers"] == serde_json::json!([])
                    && ready["dht"]["lsd_enabled"] == false
                    && oracle.trackers.is_empty()
                    && !oracle.private,
                "oracle did not confirm requested DHT-only isolation: {ready}"
            );
        }
        return Ok(oracle);
    }

    /// The next message the oracle sends, whatever it is.
    async fn read_message(&mut self) -> Result<Value> {
        let line = timeout(DEADLINE, self.output.next_line())
            .await
            .context("oracle response timed out")??
            .context("oracle exited without its required response")?;
        return serde_json::from_str(&line).context("oracle emitted invalid JSON");
    }

    /// The next message that is not a peer report (`peer_event`, `peer_info`); those are kept in
    /// [`Oracle::report`] as they come.
    async fn message(&mut self) -> Result<Value> {
        if let Some(message) = self.queued.pop_front() {
            return Ok(message);
        }
        loop {
            let message = self.read_message().await?;
            if !self.report.absorb(&message)? {
                return Ok(message);
            }
        }
    }

    /// Read until `done` says the report has what the caller waits for. Messages that are not
    /// peer reports that come meanwhile are kept for [`Oracle::message`].
    async fn wait_report(&mut self, what: &str, done: impl Fn(&PeerReport) -> bool) -> Result<()> {
        return async {
            while !done(&self.report) {
                let message = self.read_message().await?;
                if !self.report.absorb(&message)? {
                    self.queued.push_back(message);
                }
            }
            return anyhow::Ok(());
        }
        .await
        .with_context(|| {
            format!(
                "waiting for the oracle to report {what}; it reported {:#?}",
                self.report
            )
        });
    }

    async fn request_completion_recheck(&mut self) -> Result<()> {
        self.input.write_all(b"{\"verify\":true}\n").await?;
        self.input.flush().await?;
        return Ok(());
    }

    async fn shutdown(self) -> Result<()> {
        return self.shutdown_within(Duration::from_secs(5)).await;
    }

    /// `shutdown`, for a session that has trackers to say goodbye to: libtorrent waits for them
    /// (up to its `stop_tracker_timeout` of 5 s) before it exits.
    async fn shutdown_within(mut self, limit: Duration) -> Result<()> {
        self.input
            .write_all(b"{\"stop\":true}\n")
            .await
            .context("send oracle stop command")?;
        self.input
            .flush()
            .await
            .context("flush oracle stop command")?;
        let status = timeout(limit, self.child.wait())
            .await
            .context("oracle shutdown timed out")??;
        ensure!(status.success(), "oracle failed: {status}");
        return Ok(());
    }
}

/// What libtorrent says about one of its peer connections ([`OracleOptions::report_peers`]):
/// a line of its peer log, or a connect, disconnect or error alert.
#[derive(Clone, Debug)]
struct PeerEvent {
    /// `log`, `connect`, `disconnected` or `error`.
    kind: String,
    /// The peer's address: the one it is dialed on, or the one it dialed from.
    endpoint: String,
    /// libtorrent's own text.
    text: String,
    /// For `disconnected` and `error`: libtorrent's error code and its message.
    error_code: Option<i64>,
    error: Option<String>,
}

impl PeerEvent {
    /// For a `log` event about the MSE handshake: what is in the brackets of its
    /// `ENCRYPTION [ ... ]` line, as `crypto provide : [ plaintext rc4 ]`.
    fn encryption_step(&self) -> Option<&str> {
        if self.kind != "log" {
            return None;
        }
        let (_, rest) = self.text.split_once("ENCRYPTION [")?;
        return Some(rest.trim().strip_suffix(']')?.trim());
    }
}

/// libtorrent's `peer_info` of one connection, as it was when the oracle looked.
#[derive(Clone, Debug, Eq, PartialEq)]
struct PeerView {
    endpoint: String,
    /// libtorrent dialed it (`local_connection`).
    outgoing: bool,
    connecting: bool,
    handshaking: bool,
    /// `rc4_encrypted` / `plaintext_encrypted`: what an MSE connection's stream is; `None` for
    /// a connection without MSE (and for one whose handshake is not done).
    encryption: Option<mse::Crypto>,
}

impl PeerView {
    /// The handshake is over.
    fn established(&self) -> bool {
        return !self.connecting && !self.handshaking;
    }
}

fn parse_crypto(name: &str) -> Result<mse::Crypto> {
    return match name {
        "plaintext" => Ok(mse::Crypto::Plaintext),
        "rc4" => Ok(mse::Crypto::Rc4),
        other => anyhow::bail!("unknown libtorrent crypto method {other:?}"),
    };
}

/// All the peer reports of an oracle started with `report_peers`, in the order they came.
#[derive(Clone, Debug, Default)]
struct PeerReport {
    events: Vec<PeerEvent>,
    /// Each time a connection's flags changed: the new state.
    views: Vec<PeerView>,
}

impl PeerReport {
    /// Keep `message` if it is a `peer_event` or `peer_info`; false if it is anything else.
    fn absorb(&mut self, message: &Value) -> Result<bool> {
        if let Some(event) = message.get("peer_event") {
            let text = |key: &str| event[key].as_str().map(str::to_owned);
            self.events.push(PeerEvent {
                kind: text("kind").context("peer event without a kind")?,
                endpoint: text("endpoint").context("peer event without an endpoint")?,
                text: text("text").context("peer event without a text")?,
                error_code: event["error_code"].as_i64(),
                error: text("error"),
            });
            return Ok(true);
        }
        if let Some(view) = message.get("peer_info") {
            let flag = |key: &str| {
                view[key]
                    .as_bool()
                    .with_context(|| format!("peer info without {key}"))
            };
            let encryption = match view["encryption"].as_str() {
                Some("none") => None,
                Some(name) => Some(parse_crypto(name)?),
                None => anyhow::bail!("peer info without encryption: {view}"),
            };
            ensure!(
                flag("rc4_encrypted")? == (encryption == Some(mse::Crypto::Rc4))
                    && flag("plaintext_encrypted")? == (encryption == Some(mse::Crypto::Plaintext)),
                "peer info flags disagree with its encryption: {view}"
            );
            self.views.push(PeerView {
                endpoint: view["endpoint"]
                    .as_str()
                    .context("peer info without an endpoint")?
                    .to_owned(),
                outgoing: flag("outgoing")?,
                connecting: flag("connecting")?,
                handshaking: flag("handshaking")?,
                encryption,
            });
            return Ok(true);
        }
        return Ok(false);
    }

    /// The MSE handshake steps libtorrent logged, in order.
    fn steps(&self) -> impl Iterator<Item = &str> {
        return self.events.iter().filter_map(PeerEvent::encryption_step);
    }

    fn count_steps(&self, start: &str) -> usize {
        return self.steps().filter(|step| step.starts_with(start)).count();
    }

    /// How many times libtorrent started an MSE handshake as the initiator.
    fn mse_dials(&self) -> usize {
        return self.count_steps("initiating encrypted handshake");
    }

    /// How many connections libtorrent took for MSE ones as the receiver (the key exchange
    /// began; it may have failed later).
    fn mse_accepts(&self) -> usize {
        return self.count_steps("attempting encrypted connection");
    }

    /// The policy libtorrent logged for each connection it dialed (`outgoing encryption policy:
    /// enabled`): `forced`, `enabled` or `disabled`.
    fn outgoing_policies(&self) -> Vec<&str> {
        return self
            .steps()
            .filter_map(|step| step.strip_prefix("outgoing encryption policy:"))
            .map(str::trim)
            .collect();
    }

    /// What libtorrent offered as the initiator of each MSE handshake (its log says `plaintext
    /// rc4`, `rc4` or `plaintext` when it writes the crypto provide field), as a bit set.
    fn offered_by_libtorrent(&self) -> Vec<u32> {
        return self
            .steps()
            .filter_map(|step| match step {
                "plaintext rc4" => Some(mse::CRYPTO_PLAINTEXT | mse::CRYPTO_RC4),
                "rc4" => Some(mse::CRYPTO_RC4),
                "plaintext" => Some(mse::CRYPTO_PLAINTEXT),
                _ => None,
            })
            .collect();
    }

    /// The `crypto_provide` of each MSE peer that dialed libtorrent, in the order they came.
    fn received_offers(&self) -> Result<Vec<Vec<mse::Crypto>>> {
        return self
            .steps()
            .filter_map(|step| step.strip_prefix("crypto provide : ["))
            .map(|list| {
                list.trim()
                    .strip_suffix(']')
                    .context("unterminated crypto provide line")?
                    .split_whitespace()
                    .map(parse_crypto)
                    .collect()
            })
            .collect();
    }

    /// The length of the initial payload of each MSE peer that dialed libtorrent (`len(IA) : 68`).
    fn initial_payload_lengths(&self) -> Result<Vec<usize>> {
        return self
            .steps()
            .filter_map(|step| step.strip_prefix("len(IA) :"))
            .map(|length| {
                length
                    .trim()
                    .parse()
                    .with_context(|| format!("len(IA) {length:?}"))
            })
            .collect();
    }

    /// What libtorrent chose as the receiver (`crypto select: rc4`), for each MSE peer.
    fn selected_by_libtorrent(&self) -> Result<Vec<mse::Crypto>> {
        return self
            .steps()
            .filter_map(|step| step.strip_prefix("crypto select:"))
            .map(|name| parse_crypto(name.trim()))
            .collect();
    }

    /// What the peer chose when libtorrent was the initiator (`crypto select : [ rc4 ]`).
    fn selected_by_peer(&self) -> Result<Vec<mse::Crypto>> {
        return self
            .steps()
            .filter_map(|step| step.strip_prefix("crypto select : ["))
            .map(|name| {
                parse_crypto(
                    name.trim()
                        .strip_suffix(']')
                        .context("unterminated crypto select line")?
                        .trim(),
                )
            })
            .collect();
    }

    /// What libtorrent said about the connection of the peer at `endpoint`.
    fn events_of<'a>(&'a self, endpoint: &'a str) -> impl Iterator<Item = &'a PeerEvent> + 'a {
        return self
            .events
            .iter()
            .filter(move |event| event.endpoint == endpoint);
    }

    /// libtorrent took the stream key of the MSE handshake of `endpoint` for one of its torrents
    /// (`stream key found, torrent located`).
    fn located(&self, endpoint: &str) -> bool {
        return self
            .events_of(endpoint)
            .filter_map(PeerEvent::encryption_step)
            .any(|step| step == "stream key found, torrent located");
    }

    /// libtorrent ended the connection of `endpoint` (a disconnect or error alert).
    fn ended(&self, endpoint: &str) -> bool {
        return self
            .events_of(endpoint)
            .any(|event| event.kind == "disconnected" || event.kind == "error");
    }

    /// The disconnect and error alerts, in order.
    fn disconnects(&self) -> impl Iterator<Item = &PeerEvent> {
        return self
            .events
            .iter()
            .filter(|event| event.kind == "disconnected" || event.kind == "error");
    }

    /// Whether libtorrent's own error text for a disconnect contains `needle`.
    fn disconnected_with(&self, needle: &str) -> bool {
        return self.disconnects().any(|event| {
            event.text.contains(needle)
                || event.error.as_deref().is_some_and(|e| e.contains(needle))
        });
    }

    /// How many connections libtorrent took to the end of the BitTorrent handshake (it logs
    /// `connection ready`), over MSE or not. Unlike [`PeerReport::views`], this is a line of
    /// its log that cannot be missed: the views are what the oracle saw when it looked, and a
    /// short connection can be gone between two looks.
    fn ready_connections(&self) -> usize {
        return self
            .events
            .iter()
            .filter(|event| {
                event.kind == "log" && event.text.contains("HANDSHAKE [ connection ready ]")
            })
            .count();
    }

    /// The states in which libtorrent saw a connection complete its handshake.
    fn established(&self) -> impl Iterator<Item = &PeerView> {
        return self.views.iter().filter(|view| view.established());
    }
}

async fn download_from_oracle(mode: ListenerMode, metadata_exchange: bool) -> Result<()> {
    let fixture = TorrentFixture::single_file("oracle.bin", 23, 80 * 1024 + 17, 16 * 1024)?;
    let root = TempDir::new()?;
    let seed_root = root.path().join("seed");
    let download_root = root.path().join("download");
    fixture.write_seed(&seed_root)?;
    let torrent_file = root.path().join("oracle.torrent");
    tokio::fs::write(&torrent_file, &fixture.metainfo).await?;
    let transport = if mode.tcp_enabled() { "tcp" } else { "utp" };
    let oracle = Oracle::start(&torrent_file, &seed_root, "seed", transport, None).await?;
    let downloader = LocalSession::new(&download_root, mode, false).await?;
    let torrent = if metadata_exchange {
        AddTorrent::from_url(format!(
            "magnet:?xt=urn:btih:{}",
            hex::encode(fixture.info_hash)
        ))
    } else {
        AddTorrent::from_bytes(fixture.metainfo.clone())
    };
    let handle = timeout(
        DEADLINE,
        downloader.add_torrent(
            torrent,
            Some(AddTorrentOptions {
                initial_peers: Some(vec![oracle.address]),
                ..Default::default()
            }),
        ),
    )
    .await
    .context("independent-client torrent addition timed out")??
    .into_handle()
    .context("missing independent-client download handle")?;
    completed(&handle).await?;
    fixture.verify(&tokio::fs::read(download_root.join(&fixture.name)).await?)?;
    ensure!(handle.info_hash().0 == fixture.info_hash);
    downloader.shutdown().await?;
    oracle.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rqbit_downloads_from_libtorrent() -> Result<()> {
    return download_from_oracle(ListenerMode::TcpOnly, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rqbit_acquires_metadata_from_libtorrent() -> Result<()> {
    return download_from_oracle(ListenerMode::TcpOnly, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_downloads_from_rqbit() -> Result<()> {
    return upload_to_oracle(ListenerMode::TcpOnly).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rqbit_downloads_from_libtorrent_over_utp() -> Result<()> {
    return download_from_oracle(ListenerMode::UtpOnly, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rqbit_acquires_metadata_from_libtorrent_over_utp() -> Result<()> {
    return download_from_oracle(ListenerMode::UtpOnly, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_downloads_from_rqbit_over_utp() -> Result<()> {
    return upload_to_oracle(ListenerMode::UtpOnly).await;
}

async fn upload_to_oracle(mode: ListenerMode) -> Result<()> {
    let fixture = TorrentFixture::single_file("reverse.bin", 24, 112 * 1024 + 1, 16 * 1024)?;
    let root = TempDir::new()?;
    let seed_root = root.path().join("seed");
    let download_root = root.path().join("download");
    fixture.write_seed(&seed_root)?;
    tokio::fs::create_dir_all(&download_root).await?;
    let torrent_file = root.path().join("reverse.torrent");
    tokio::fs::write(&torrent_file, &fixture.metainfo).await?;
    let seeder = LocalSession::new(&seed_root, mode, false).await?;
    let seed = seeder.seed(&fixture).await?;
    let seed_address = seeder
        .listen_addr()
        .context("missing reverse seed listener")?;
    let transport = if mode.tcp_enabled() { "tcp" } else { "utp" };
    let mut oracle = Oracle::start(
        &torrent_file,
        &download_root,
        "download",
        transport,
        Some(seed_address),
    )
    .await?;
    let result = oracle.message().await?;
    ensure!(
        result["completed"] == true,
        "independent transfer failed: {result}"
    );
    let downloaded_file = download_root.join(&fixture.name);
    fixture.verify(
        &tokio::fs::read(&downloaded_file)
            .await
            .with_context(|| format!("read oracle download at {}", downloaded_file.display()))?,
    )?;
    ensure!(seed.info_hash().0 == fixture.info_hash);
    oracle.shutdown().await?;
    seeder.shutdown().await?;
    return Ok(());
}

enum DiscoveryTracker {
    Http(HttpTracker),
    Udp(UdpTracker),
}

impl DiscoveryTracker {
    fn bind(udp: bool, peers: Vec<SocketAddr>, info_hash: [u8; 20]) -> Result<Self> {
        if udp {
            let tracker = UdpTracker::bind(peers)?;
            tracker.expect_info_hash(info_hash)?;
            return Ok(Self::Udp(tracker));
        }
        let tracker = HttpTracker::bind(peers)?;
        tracker.expect_info_hash(info_hash)?;
        return Ok(Self::Http(tracker));
    }

    fn url(&self) -> String {
        return match self {
            Self::Http(tracker) => tracker.url(),
            Self::Udp(tracker) => tracker.url(),
        };
    }

    async fn announces(&self) -> Result<Vec<RecordedAnnounce>> {
        return match self {
            Self::Http(tracker) => tracker.wait_for_announces(1, DEADLINE).await,
            Self::Udp(tracker) => tracker.wait_for_announces(1, DEADLINE).await,
        };
    }

    async fn shutdown(self) -> Result<()> {
        return match self {
            Self::Http(tracker) => tracker.shutdown().await,
            Self::Udp(tracker) => tracker.shutdown().await,
        };
    }
}

fn verify_discovery_announce(
    announces: &[RecordedAnnounce],
    fixture: &TorrentFixture,
    port: u16,
) -> Result<()> {
    ensure!(
        announces.iter().any(|announce| {
            return announce.event == AnnounceEvent::Started
                && announce.info_hash == fixture.info_hash
                && announce.port == port
                && announce.left == fixture.content.len() as u64
                && announce.source.ip().is_loopback();
        }),
        "tracker did not record the downloader's started announce: {announces:?}"
    );
    return Ok(());
}

async fn download_from_oracle_tracker(udp: bool, private: bool) -> Result<()> {
    let fixture =
        TorrentFixture::single_file("tracker-oracle.bin", 71, 192 * 1024 + 37, 16 * 1024)?
            .with_private(private);
    let root = TempDir::new()?;
    let seed_root = root.path().join("seed");
    let download_root = root.path().join("download");
    fixture.write_seed(&seed_root)?;
    let torrent_file = root.path().join("tracker-oracle.torrent");
    tokio::fs::write(&torrent_file, &fixture.metainfo).await?;
    let oracle = Oracle::start(&torrent_file, &seed_root, "seed", "tcp", None).await?;
    ensure!(
        oracle.private == private,
        "oracle private metadata mismatch"
    );
    ensure!(
        oracle.trackers.is_empty(),
        "oracle seeder must not use trackers"
    );
    let tracker = DiscoveryTracker::bind(udp, vec![oracle.address], fixture.info_hash)?;
    let fixture = fixture.with_announce_tiers([[tracker.url()]]);
    let downloader = LocalSession::new(&download_root, ListenerMode::TcpOnly, true).await?;
    let canary = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let initial_peers = if private {
        Some(vec![canary.local_addr()?])
    } else {
        None
    };
    let handle = timeout(
        DEADLINE,
        downloader.add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                initial_peers,
                ..Default::default()
            }),
        ),
    )
    .await
    .context("tracker-discovered torrent addition timed out")??
    .into_handle()
    .context("missing tracker-discovered download handle")?;
    completed(&handle).await?;
    fixture.verify(&tokio::fs::read(download_root.join(&fixture.name)).await?)?;
    ensure!(handle.info_hash().0 == fixture.info_hash);
    verify_discovery_announce(
        &tracker.announces().await?,
        &fixture,
        downloader
            .listen_addr()
            .context("missing downloader listener")?
            .port(),
    )?;
    if private {
        ensure!(
            timeout(Duration::from_millis(250), canary.accept())
                .await
                .is_err(),
            "private downloader contacted a non-tracker initial peer"
        );
    }
    downloader.shutdown().await?;
    oracle.shutdown().await?;
    tracker.shutdown().await?;
    return Ok(());
}

async fn upload_to_oracle_tracker(udp: bool, private: bool) -> Result<()> {
    let fixture =
        TorrentFixture::single_file("tracker-reverse.bin", 72, 224 * 1024 + 19, 16 * 1024)?
            .with_private(private);
    let root = TempDir::new()?;
    let seed_root = root.path().join("seed");
    let download_root = root.path().join("download");
    fixture.write_seed(&seed_root)?;
    let seeder = LocalSession::new(&seed_root, ListenerMode::TcpOnly, false).await?;
    let seed = seeder.seed(&fixture).await?;
    let seed_address = seeder
        .listen_addr()
        .context("missing tracker seed listener")?;
    let tracker = DiscoveryTracker::bind(udp, vec![seed_address], fixture.info_hash)?;
    let fixture = fixture.with_announce_tiers([[tracker.url()]]);
    let torrent_file = root.path().join("tracker-reverse.torrent");
    tokio::fs::write(&torrent_file, &fixture.metainfo).await?;
    let mut oracle =
        Oracle::start_with_trackers(&torrent_file, &download_root, "download", "tcp", None, true)
            .await?;
    ensure!(
        oracle.private == private,
        "oracle private metadata mismatch"
    );
    ensure!(
        oracle.trackers == vec![tracker.url()],
        "oracle tracker mismatch"
    );
    verify_discovery_announce(&tracker.announces().await?, &fixture, oracle.address.port())?;
    let result = oracle.message().await?;
    ensure!(
        result["completed"] == true,
        "tracker-discovered transfer failed: {result}"
    );
    let downloaded_file = download_root.join(&fixture.name);
    fixture.verify(&tokio::fs::read(&downloaded_file).await.with_context(|| {
        format!(
            "read tracker oracle download at {}",
            downloaded_file.display()
        )
    })?)?;
    ensure!(seed.info_hash().0 == fixture.info_hash);
    // This oracle has a tracker: libtorrent may wait for it up to its own 5 s stop timeout
    // before it exits, so a 5 s limit here has no margin at all.
    oracle.shutdown_within(DEADLINE).await?;
    seeder.shutdown().await?;
    tracker.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rqbit_discovers_libtorrent_via_http_tracker() -> Result<()> {
    return download_from_oracle_tracker(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rqbit_discovers_libtorrent_via_udp_tracker() -> Result<()> {
    return download_from_oracle_tracker(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_discovers_rqbit_via_http_tracker() -> Result<()> {
    return upload_to_oracle_tracker(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_discovers_rqbit_via_udp_tracker() -> Result<()> {
    return upload_to_oracle_tracker(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rqbit_downloads_private_from_libtorrent_via_http_tracker() -> Result<()> {
    return download_from_oracle_tracker(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rqbit_downloads_private_from_libtorrent_via_udp_tracker() -> Result<()> {
    return download_from_oracle_tracker(true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_downloads_private_from_rqbit_via_http_tracker() -> Result<()> {
    return upload_to_oracle_tracker(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_downloads_private_from_rqbit_via_udp_tracker() -> Result<()> {
    return upload_to_oracle_tracker(true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_oracle_disables_trackers_without_opt_in() -> Result<()> {
    let tracker = HttpTracker::bind(Vec::new())?;
    let fixture =
        TorrentFixture::single_file("disabled-tracker.bin", 73, 32 * 1024 + 7, 16 * 1024)?
            .with_announce_tiers([[tracker.url()]]);
    tracker.expect_info_hash(fixture.info_hash)?;
    let root = TempDir::new()?;
    fixture.write_seed(root.path())?;
    let torrent_file = root.path().join("disabled-tracker.torrent");
    tokio::fs::write(&torrent_file, &fixture.metainfo).await?;
    let oracle = Oracle::start(&torrent_file, root.path(), "seed", "tcp", None).await?;
    ensure!(
        oracle.trackers.is_empty(),
        "oracle enabled trackers without opt-in"
    );
    oracle.shutdown().await?;
    ensure!(
        tracker.announces().is_empty(),
        "oracle contacted a disabled tracker"
    );
    tracker.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_oracle_rejects_non_loopback_tracker_urls() -> Result<()> {
    let python = std::env::var_os("RQBIT_ORACLE_PYTHON")
        .context("set RQBIT_ORACLE_PYTHON to the pinned protocol-oracle.nix interpreter")?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/protocol_oracle.py");
    let fixture =
        TorrentFixture::single_file("rejected-tracker.bin", 74, 16 * 1024 + 3, 16 * 1024)?;
    let root = TempDir::new()?;
    fixture.write_seed(root.path())?;
    let torrent_file = root.path().join("rejected-tracker.torrent");
    for url in [
        "http://localhost:12345/announce",
        "http://192.0.2.1:12345/announce",
        "udp://[::1]:12345/announce",
        "http://[::1]:12345/announce",
        "http://127.0.0.1/announce",
        "http://127.0.0.1:0/announce",
        "http://127.0.0.1:65536/announce",
        "https://127.0.0.1:12345/announce",
        "http://user@127.0.0.1:12345/announce",
    ] {
        let rejected = fixture.clone().with_announce_tiers([[url]]);
        tokio::fs::write(&torrent_file, &rejected.metainfo).await?;
        let output = timeout(
            DEADLINE,
            Command::new(&python)
                .arg(&script)
                .arg("--torrent")
                .arg(&torrent_file)
                .arg("--root")
                .arg(root.path())
                .args(["--mode", "seed", "--allow-local-trackers", "--timeout", "5"])
                .kill_on_drop(true)
                .output(),
        )
        .await
        .context("oracle tracker validation timed out")??;
        let error = String::from_utf8_lossy(&output.stderr);
        ensure!(
            !output.status.success(),
            "oracle accepted unsafe tracker URL {url}"
        );
        ensure!(
            error.contains("tracker must be an HTTP/UDP numeric IPv4 loopback URL"),
            "oracle failed for a reason other than tracker validation for {url}: {error}"
        );
        ensure!(
            output.stdout.is_empty(),
            "oracle became ready with unsafe tracker URL {url}"
        );
    }
    return Ok(());
}

#[derive(Clone, Copy, Debug)]
enum WireSource {
    Rqbit,
    Oracle,
}

#[derive(Clone, Default)]
struct RecordedDirection {
    handshake: Option<[u8; 68]>,
    frames: Vec<Vec<u8>>,
    frame_times: Vec<Duration>,
    eof: Option<Duration>,
    bytes: usize,
}

impl RecordedDirection {
    fn initial_availability(&self) -> Result<Option<&[u8]>> {
        let mut initial = None;
        for frame in &self.frames {
            if matches!(frame.first(), Some(5 | 14 | 15)) {
                ensure!(initial.is_none(), "repeated initial availability");
                initial = Some(frame.as_slice());
            } else if initial.is_none() {
                ensure!(
                    frame.is_empty() || frame.starts_with(&[20, 0]),
                    "message before initial availability: {frame:?}"
                );
            }
        }
        return Ok(initial);
    }

    fn summary(&self) -> String {
        let mut counts = std::collections::BTreeMap::new();
        let mut events = Vec::new();
        for (frame, elapsed) in self.frames.iter().zip(&self.frame_times) {
            let Some(message_id) = frame.first() else {
                continue;
            };
            *counts.entry(*message_id).or_insert(0usize) += 1;
            if events.len() >= 64 {
                continue;
            }
            let event = match *message_id {
                4 | 6 | 7 | 16 | 17 if frame.len() >= 5 => {
                    format!(
                        "id{message_id}:piece{}:len{}",
                        u32::from_be_bytes(frame[1..5].try_into().unwrap()),
                        frame.len()
                    )
                }
                20 => format!("ext{}", frame.get(1).copied().unwrap_or(255)),
                5 => format!("bitfield:{}", hex::encode(&frame[1..frame.len().min(17)])),
                _ => format!("id{message_id}"),
            };
            events.push(format!("{}ms:{event}", elapsed.as_millis()));
        }
        return format!(
            "reserved={:?}, peer_id={:?}, bytes={}, eof={:?}, counts={counts:?}, events={events:?}",
            self.handshake.map(|handshake| handshake[20..28].to_vec()),
            self.handshake
                .map(|handshake| hex::encode(&handshake[48..68])),
            self.bytes,
            self.eof,
        );
    }

    fn verified_payload(&self, content: &[u8], piece_length: usize) -> Result<Vec<bool>> {
        let mut verified = vec![false; content.len()];
        for frame in &self.frames {
            if frame.first() != Some(&7) {
                continue;
            }
            ensure!(frame.len() > 9, "empty or truncated Piece frame");
            let piece = u32::from_be_bytes(frame[1..5].try_into()?);
            let begin = u32::from_be_bytes(frame[5..9].try_into()?);
            let start = usize::try_from(piece)?
                .checked_mul(piece_length)
                .and_then(|offset| offset.checked_add(begin as usize))
                .context("Piece offset overflow")?;
            let end = start
                .checked_add(frame.len() - 9)
                .context("Piece length overflow")?;
            ensure!(end <= content.len(), "Piece outside expected content");
            ensure!(
                frame[9..] == content[start..end],
                "recorded Piece bytes differ at {start}..{end}"
            );
            verified[start..end].fill(true);
        }
        return Ok(verified);
    }

    fn piece_indexes(&self) -> Result<BTreeSet<u32>> {
        return self
            .frames
            .iter()
            .filter(|frame| frame.first() == Some(&7))
            .map(|frame| {
                ensure!(frame.len() > 9, "truncated Piece frame");
                return Ok(u32::from_be_bytes(frame[1..5].try_into()?));
            })
            .collect();
    }
}

#[derive(Clone, Default)]
struct RecordedWire {
    rqbit: RecordedDirection,
    oracle: RecordedDirection,
}

impl RecordedWire {
    fn direction(&mut self, source: WireSource) -> &mut RecordedDirection {
        return match source {
            WireSource::Rqbit => &mut self.rqbit,
            WireSource::Oracle => &mut self.oracle,
        };
    }

    fn assert_fast_transfer(&self, fixture: &TorrentFixture, rqbit_downloads: bool) -> Result<()> {
        for (source, direction, seeding) in [
            (WireSource::Rqbit, &self.rqbit, !rqbit_downloads),
            (WireSource::Oracle, &self.oracle, rqbit_downloads),
        ] {
            let greeting = direction
                .handshake
                .with_context(|| format!("missing {source:?} handshake"))?;
            ensure!(
                greeting[0] == 19 && &greeting[1..20] == b"BitTorrent protocol",
                "invalid {source:?} handshake"
            );
            ensure!(
                greeting[28..48] == fixture.info_hash,
                "wrong {source:?} info hash"
            );
            ensure!(
                greeting[27] & 4 == 4,
                "{source:?} did not advertise Fast in reserved[7]: {greeting:?}"
            );
            let initial = direction
                .initial_availability()?
                .with_context(|| format!("missing {source:?} initial availability"))?;
            ensure!(
                initial == if seeding { &[14] } else { &[15] },
                "wrong {source:?} Fast initial availability: {initial:?}"
            );
            ensure!(
                direction
                    .frames
                    .iter()
                    .filter(|frame| matches!(frame.first(), Some(5 | 14 | 15)))
                    .count()
                    == 1,
                "{source:?} repeated its initial availability"
            );
        }
        let (uploader, downloader) = if rqbit_downloads {
            (&self.oracle, &self.rqbit)
        } else {
            (&self.rqbit, &self.oracle)
        };
        let verified = uploader.verified_payload(&fixture.content, fixture.piece_length)?;
        ensure!(
            verified.iter().all(|present| *present),
            "proxy did not observe every verified payload byte"
        );
        ensure!(
            downloader
                .frames
                .iter()
                .any(|frame| frame.first() == Some(&6) && frame.len() == 13),
            "proxy observed no Request frames"
        );
        println!(
            "Fast interop: rqbit_downloads={rqbit_downloads}, both reserved[7]&4=4, initial HaveAll/HaveNone exactly once, verified payload={} bytes",
            fixture.content.len()
        );
        return Ok(());
    }
}

async fn read_wire_frame(reader: &mut (impl AsyncRead + Unpin)) -> Result<Option<Vec<u8>>> {
    let mut prefix = [0; 4];
    if reader.read(&mut prefix[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut prefix[1..]).await?;
    let length = usize::try_from(u32::from_be_bytes(prefix))?;
    ensure!(length <= 1024 * 1024, "oversized recorded peer frame");
    let mut frame = vec![0; length];
    reader.read_exact(&mut frame).await?;
    return Ok(Some(frame));
}

async fn record_direction(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    recording: Arc<Mutex<RecordedWire>>,
    source: WireSource,
    started: Instant,
) -> Result<()> {
    let mut greeting = [0; 68];
    reader
        .read_exact(&mut greeting)
        .await
        .with_context(|| format!("read {source:?} proxy handshake"))?;
    ensure!(
        greeting[0] == 19 && &greeting[1..20] == b"BitTorrent protocol",
        "{source:?} did not send a plaintext BitTorrent handshake"
    );
    recording.lock().unwrap().direction(source).handshake = Some(greeting);
    writer
        .write_all(&greeting)
        .await
        .with_context(|| format!("relay {source:?} handshake"))?;
    while let Some(frame) = read_wire_frame(&mut reader)
        .await
        .with_context(|| format!("read {source:?} proxy frame"))?
    {
        {
            let mut recording = recording.lock().unwrap();
            let direction = recording.direction(source);
            direction.bytes += frame.len();
            ensure!(
                direction.frames.len() < 4096 && direction.bytes <= 4 * 1024 * 1024,
                "{source:?} proxy transcript exceeded its bound"
            );
            direction.frames.push(frame.clone());
            direction.frame_times.push(started.elapsed());
        }
        writer
            .write_u32(u32::try_from(frame.len())?)
            .await
            .with_context(|| format!("relay {source:?} frame length, id={:?}", frame.first()))?;
        writer
            .write_all(&frame)
            .await
            .with_context(|| format!("relay {source:?} frame body, id={:?}", frame.first()))?;
    }
    recording.lock().unwrap().direction(source).eof = Some(started.elapsed());
    writer
        .shutdown()
        .await
        .with_context(|| format!("relay {source:?} EOF"))?;
    return Ok(());
}

struct RecordingProxy {
    address: SocketAddr,
    recording: Arc<Mutex<RecordedWire>>,
    task: JoinHandle<Result<()>>,
    release: Option<oneshot::Sender<()>>,
    stop: Option<oneshot::Sender<()>>,
    finished: bool,
}

impl RecordingProxy {
    async fn start(target: SocketAddr, client: WireSource) -> Result<Self> {
        let mut proxy = Self::start_gated(target, client).await?;
        proxy.release()?;
        return Ok(proxy);
    }

    async fn start_gated(target: SocketAddr, client: WireSource) -> Result<Self> {
        ensure!(target.is_ipv4() && target.ip().is_loopback());
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let recording = Arc::new(Mutex::new(RecordedWire::default()));
        let task_recording = recording.clone();
        let (release, gate) = oneshot::channel();
        let (stop, stop_receiver) = oneshot::channel();
        let started = Instant::now();
        let task = tokio::spawn(async move {
            let relay = timeout(DEADLINE + Duration::from_secs(5), async move {
                let (incoming, remote) = listener.accept().await?;
                ensure!(remote.ip().is_loopback(), "non-loopback proxy client");
                gate.await.context("recording proxy gate was dropped")?;
                let outgoing = TcpStream::connect(target).await?;
                incoming.set_nodelay(true)?;
                outgoing.set_nodelay(true)?;
                let (rqbit, oracle) = match client {
                    WireSource::Rqbit => (incoming, outgoing),
                    WireSource::Oracle => (outgoing, incoming),
                };
                let (rqbit_reader, rqbit_writer) = rqbit.into_split();
                let (oracle_reader, oracle_writer) = oracle.into_split();
                tokio::try_join!(
                    record_direction(
                        rqbit_reader,
                        oracle_writer,
                        task_recording.clone(),
                        WireSource::Rqbit,
                        started,
                    ),
                    record_direction(
                        oracle_reader,
                        rqbit_writer,
                        task_recording,
                        WireSource::Oracle,
                        started,
                    ),
                )?;
                return Ok(());
            });
            tokio::select! {
                biased;
                result = relay => {
                    return result.context("recording proxy exceeded its lifetime")?;
                }
                stopped = stop_receiver => {
                    stopped.context("recording proxy stop sender was dropped")?;
                    return Ok(());
                }
            }
        });
        return Ok(Self {
            address,
            recording,
            task,
            release: Some(release),
            stop: Some(stop),
            finished: false,
        });
    }

    fn release(&mut self) -> Result<()> {
        if let Some(release) = self.release.take() {
            ensure!(
                release.send(()).is_ok(),
                "recording proxy exited before release"
            );
        }
        return Ok(());
    }

    async fn wait_for_empty_peers(&self) -> Result<()> {
        return timeout(DEADLINE, async {
            loop {
                let both_empty = {
                    let recording = self.recording.lock().unwrap();
                    recording.rqbit.initial_availability()? == Some(&[15][..])
                        && recording.oracle.initial_availability()? == Some(&[15][..])
                };
                if both_empty {
                    return Ok(());
                }
                ensure!(
                    !self.task.is_finished(),
                    "leecher link ended before initial HaveNone"
                );
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .context("both independent leechers did not start empty")?;
    }

    async fn finish(mut self) -> Result<RecordedWire> {
        timeout(Duration::from_secs(5), &mut self.task)
            .await
            .context("recording proxy did not close")???;
        self.finished = true;
        return Ok(self.recording.lock().unwrap().clone());
    }

    async fn finish_after_transfer(mut self) -> Result<RecordedWire> {
        if !self.task.is_finished()
            && let Some(stop) = self.stop.take()
        {
            let _ = stop.send(());
        }
        let address = self.address;
        let recording = self.recording.clone();
        match self.finish().await {
            Ok(recording) => return Ok(recording),
            Err(error) => {
                let closed_transport = error
                    .chain()
                    .find_map(|cause| cause.downcast_ref::<std::io::Error>())
                    .is_some_and(|error| {
                        return matches!(
                            error.kind(),
                            std::io::ErrorKind::BrokenPipe
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                        );
                    });
                if closed_transport {
                    eprintln!(
                        "proxy {address} transport closed after verified transfer: {error:#}"
                    );
                    return Ok(recording.lock().unwrap().clone());
                }
                return Err(error);
            }
        }
    }
}

impl Drop for RecordingProxy {
    fn drop(&mut self) {
        if !self.finished {
            let recording = self.recording.lock().unwrap();
            eprintln!(
                "proxy {} rqbit-slot: {}; oracle-slot: {}",
                self.address,
                recording.rqbit.summary(),
                recording.oracle.summary()
            );
        }
        self.task.abort();
    }
}

async fn fast_transfer_with_oracle(rqbit_downloads: bool) -> Result<()> {
    let fixture = TorrentFixture::single_file("fast.bin", 91, 112 * 1024 + 13, 16 * 1024)?;
    let root = TempDir::new()?;
    let seed_root = root.path().join("seed");
    let download_root = root.path().join("download");
    fixture.write_seed(&seed_root)?;
    tokio::fs::create_dir_all(&download_root).await?;
    let torrent_file = root.path().join("fast.torrent");
    tokio::fs::write(&torrent_file, &fixture.metainfo).await?;
    let session_root = if rqbit_downloads {
        &download_root
    } else {
        &seed_root
    };
    let session = LocalSession::new(session_root, ListenerMode::TcpOnly, false).await?;
    let (mut oracle, proxy, handle) = if rqbit_downloads {
        let oracle = Oracle::start_with_options(
            &torrent_file,
            &seed_root,
            "seed",
            "tcp",
            None,
            OracleOptions {
                plaintext: true,
                ..Default::default()
            },
        )
        .await?;
        let proxy = RecordingProxy::start(oracle.address, WireSource::Rqbit).await?;
        let handle = session
            .add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    enable_fast: true,
                    initial_peers: Some(vec![proxy.address]),
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .context("missing Fast download handle")?;
        (oracle, proxy, handle)
    } else {
        let handle = session
            .add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    enable_fast: true,
                    overwrite: true,
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .context("missing Fast seed handle")?;
        completed(&handle).await?;
        let proxy = RecordingProxy::start(
            session
                .listen_addr()
                .context("missing Fast seed listener")?,
            WireSource::Oracle,
        )
        .await?;
        let oracle = Oracle::start_with_options(
            &torrent_file,
            &download_root,
            "download",
            "tcp",
            Some(proxy.address),
            OracleOptions {
                plaintext: true,
                ..Default::default()
            },
        )
        .await?;
        (oracle, proxy, handle)
    };
    if rqbit_downloads {
        completed(&handle).await?;
    } else {
        let completion = oracle.message().await?;
        ensure!(
            completion["completed"] == true,
            "Fast oracle did not finish: {completion}"
        );
    }
    fixture.verify(&tokio::fs::read(download_root.join(&fixture.name)).await?)?;
    ensure!(handle.info_hash().0 == fixture.info_hash);
    let recording = proxy.finish_after_transfer().await?;
    oracle.shutdown().await?;
    session.shutdown().await?;
    recording.assert_fast_transfer(&fixture, rqbit_downloads)?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rqbit_downloads_from_libtorrent_with_fast_negotiated() -> Result<()> {
    return fast_transfer_with_oracle(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_downloads_from_rqbit_with_fast_negotiated() -> Result<()> {
    return fast_transfer_with_oracle(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_fast_rejects_unavailable_piece() -> Result<()> {
    let fixture = TorrentFixture::single_file("reject.bin", 92, 64 * 1024, 16 * 1024)?;
    let root = TempDir::new()?;
    let torrent_file = root.path().join("reject.torrent");
    tokio::fs::write(&torrent_file, &fixture.metainfo).await?;
    let oracle = Oracle::start_with_options(
        &torrent_file,
        root.path(),
        "download",
        "tcp",
        None,
        OracleOptions {
            plaintext: true,
            ..Default::default()
        },
    )
    .await?;
    timeout(DEADLINE, async {
        let mut stream = TcpStream::connect(oracle.address).await?;
        let mut reserved = [0; 8];
        reserved[7] = 4;
        stream
            .write_all(&handshake(
                fixture.info_hash,
                *b"-P2REJT-000000000000",
                reserved,
            ))
            .await?;
        let mut greeting = [0; 68];
        stream.read_exact(&mut greeting).await?;
        ensure!(greeting[0] == 19 && &greeting[1..20] == b"BitTorrent protocol");
        ensure!(greeting[28..48] == fixture.info_hash);
        ensure!(greeting[27] & 4 == 4, "oracle did not negotiate Fast");
        let initial = loop {
            let frame = read_wire_frame(&mut stream)
                .await?
                .context("missing oracle availability")?;
            if frame.is_empty() || frame.starts_with(&[20, 0]) {
                continue;
            }
            break frame;
        };
        ensure!(
            initial == [15],
            "empty oracle did not send HaveNone: {initial:?}"
        );
        stream.write_all(&wire_message(15, &[])).await?;
        stream.write_all(&wire_message(2, &[])).await?;
        let mut request = Vec::new();
        request.extend_from_slice(&0u32.to_be_bytes());
        request.extend_from_slice(&0u32.to_be_bytes());
        request.extend_from_slice(&16384u32.to_be_bytes());
        stream.write_all(&wire_message(6, &request)).await?;
        for _ in 0..64 {
            let frame = read_wire_frame(&mut stream)
                .await?
                .context("oracle disconnected before RejectRequest")?;
            if frame.first() == Some(&16) {
                ensure!(
                    frame[1..] == request,
                    "RejectRequest did not echo the exact request"
                );
                println!(
                    "Fast oracle probe: reserved[7]&4=4, HaveNone, exact RejectRequest(0,0,16384)"
                );
                oracle.shutdown().await?;
                return Ok(());
            }
            ensure!(
                frame.first() != Some(&7),
                "empty oracle returned Piece instead of RejectRequest"
            );
        }
        anyhow::bail!("oracle did not reject the unavailable piece within 64 frames");
    })
    .await
    .context("Fast oracle reject probe timed out")??;
    return Ok(());
}

fn assert_rqbit_negotiation(
    recording: &RecordedWire,
    info_hash: [u8; 20],
    fast: bool,
) -> Result<()> {
    for (source, direction, expected_fast) in [
        (WireSource::Rqbit, &recording.rqbit, fast),
        (WireSource::Oracle, &recording.oracle, true),
    ] {
        let greeting = direction
            .handshake
            .context("missing recorded peer handshake")?;
        ensure!(greeting[0] == 19 && &greeting[1..20] == b"BitTorrent protocol");
        ensure!(greeting[28..48] == info_hash, "wrong {source:?} info hash");
        ensure!(
            greeting[27] & 4 == if expected_fast { 4 } else { 0 },
            "unexpected {source:?} Fast bit (rqbit enabled={fast})"
        );
    }
    return Ok(());
}

async fn assert_empty_or_absent(path: &Path) -> Result<()> {
    match tokio::fs::read(path).await {
        Ok(bytes) => ensure!(
            bytes.is_empty(),
            "unselected file contains {} bytes at {}",
            bytes.len(),
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("read unselected file {}", path.display()));
        }
    }
    return Ok(());
}

async fn partial_seed_upload_to_oracle(fast: bool) -> Result<()> {
    let fixture = MultiFileTorrentFixture::new("partial-interop", 93, &[4, 4], 16 * 1024)?;
    let root = TempDir::new()?;
    let seed_root = root.path().join("seed");
    let download_root = root.path().join("download");
    let selected = &fixture.files[0];
    tokio::fs::create_dir_all(seed_root.join(&fixture.name)).await?;
    tokio::fs::write(
        seed_root.join(&fixture.name).join(&selected.name),
        &selected.content,
    )
    .await?;
    let torrent_file = root.path().join("partial.torrent");
    tokio::fs::write(&torrent_file, &fixture.metainfo).await?;
    let session = LocalSession::new(&seed_root, ListenerMode::TcpOnly, false).await?;
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                enable_fast: fast,
                only_files: Some(vec![0]),
                overwrite: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("missing partial seed handle")?;
    completed(&handle).await?;
    ensure!(handle.only_files() == Some(vec![0]));
    ensure!(
        handle.stats().finished,
        "selected rqbit file did not finish"
    );
    ensure!(
        handle.stats().file_progress == [selected.content.len() as u64, 0],
        "partial seed has unexpected file progress: {:?}",
        handle.stats().file_progress
    );
    assert_empty_or_absent(&seed_root.join(&fixture.name).join(&fixture.files[1].name)).await?;
    let proxy = RecordingProxy::start(
        session
            .listen_addr()
            .context("missing partial seed listener")?,
        WireSource::Oracle,
    )
    .await?;
    let mut oracle = Oracle::start_with_options(
        &torrent_file,
        &download_root,
        "download",
        "tcp",
        Some(proxy.address),
        OracleOptions {
            plaintext: true,
            only_files: Some(vec![0]),
            ..Default::default()
        },
    )
    .await?;
    let completion = oracle.message().await?;
    ensure!(completion["completed"] == true && completion["finished"] == true);
    ensure!(
        completion["seeding"] == false,
        "oracle became a full seed: {completion}"
    );
    ensure!(completion["only_files"] == serde_json::json!([0]));
    ensure!(completion["total_wanted"] == selected.content.len() as u64);
    ensure!(completion["total_wanted_done"] == selected.content.len() as u64);
    selected
        .verify(&tokio::fs::read(download_root.join(&fixture.name).join(&selected.name)).await?)?;
    assert_empty_or_absent(
        &download_root
            .join(&fixture.name)
            .join(&fixture.files[1].name),
    )
    .await?;
    let recording = proxy.finish_after_transfer().await?;
    oracle.shutdown().await?;
    session.shutdown().await?;
    assert_rqbit_negotiation(&recording, fixture.info_hash, fast)?;
    let initial = recording
        .rqbit
        .initial_availability()?
        .context("missing partial seed availability")?;
    ensure!(initial == [5, 0xf0], "wrong partial bitfield: {initial:?}");
    ensure!(
        !recording
            .rqbit
            .frames
            .iter()
            .any(|frame| frame.first() == Some(&14)),
        "partial seed advertised HaveAll"
    );
    let mut upload_only = false;
    for frame in &recording.rqbit.frames {
        if frame.starts_with(&[20, 0]) {
            let handshake: ExtendedHandshake<ByteBuf<'_>> = bencode::from_bytes(&frame[2..])
                .map_err(|error| anyhow::anyhow!("invalid recorded extended handshake: {error}"))?;
            upload_only |= handshake.upload_only == Some(1);
        }
    }
    ensure!(upload_only, "partial seed did not advertise upload_only=1");
    let verified = recording
        .rqbit
        .verified_payload(&selected.content, fixture.piece_length)?;
    ensure!(
        verified.iter().all(|present| *present),
        "missing selected upload bytes on wire"
    );
    println!(
        "Partial interop: fast={fast}, only file0 finished after recheck, global seed=false, upload_only=1, verified selected bytes={}",
        selected.content.len()
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_partial_seed_uploads_selected_file_to_libtorrent() -> Result<()> {
    return partial_seed_upload_to_oracle(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_partial_seed_uploads_selected_file_to_libtorrent() -> Result<()> {
    return partial_seed_upload_to_oracle(true).await;
}

fn assert_superseed_wire(
    recording: &RecordedWire,
    fixture: &TorrentFixture,
    fast: bool,
) -> Result<BTreeSet<u32>> {
    assert_rqbit_negotiation(recording, fixture.info_hash, fast)?;
    let initial = recording
        .rqbit
        .initial_availability()?
        .context("missing superseed initial availability")?;
    ensure!(
        initial == if fast { &[15][..] } else { &[5, 0][..] },
        "superseed exposed full availability: {initial:?}"
    );
    ensure!(
        !recording
            .rqbit
            .frames
            .iter()
            .any(|frame| frame.first() == Some(&14)),
        "superseed advertised HaveAll"
    );
    let mut grants = BTreeSet::new();
    let mut extended_handshakes = 0;
    for frame in &recording.rqbit.frames {
        if frame.starts_with(&[20, 0]) {
            let handshake: ExtendedHandshake<ByteBuf<'_>> = bencode::from_bytes(&frame[2..])
                .map_err(|error| {
                    anyhow::anyhow!("invalid superseed extended handshake: {error}")
                })?;
            ensure!(
                handshake.upload_only != Some(1),
                "superseed advertised upload_only=1 in extended handshake {extended_handshakes}"
            );
            extended_handshakes += 1;
        }
        if frame.first() == Some(&4) {
            ensure!(frame.len() == 5, "invalid superseed Have grant");
            let piece = u32::from_be_bytes(frame[1..5].try_into()?);
            ensure!(grants.insert(piece), "superseed repeated a Have grant");
        }
    }
    ensure!(
        extended_handshakes > 0,
        "missing superseed extended handshake"
    );
    let uploaded = recording.rqbit.piece_indexes()?;
    ensure!(
        !uploaded.is_empty(),
        "superseed uploaded no pieces to a leecher"
    );
    ensure!(
        uploaded == grants,
        "superseed uploaded outside its grants or did not serve a grant: granted={grants:?}, uploaded={uploaded:?}, granted but not uploaded={:?}, uploaded but not granted={:?}; seed side: {}",
        grants.difference(&uploaded).collect::<Vec<_>>(),
        uploaded.difference(&grants).collect::<Vec<_>>(),
        recording.rqbit.summary()
    );
    return Ok(uploaded);
}

async fn superseed_two_oracles(fast: bool, late_second: bool) -> Result<()> {
    return timeout(DEADLINE, async {
        let fixture = TorrentFixture::single_file("superseed.bin", 94, 6 * 16 * 1024, 16 * 1024)?;
        let root = TempDir::new()?;
        let seed_root = root.path().join("seed");
        let first_root = root.path().join("first");
        let second_root = root.path().join("second");
        fixture.write_seed(&seed_root)?;
        let torrent_file = root.path().join("superseed.torrent");
        tokio::fs::write(&torrent_file, &fixture.metainfo).await?;
        let session = LocalSession::new(&seed_root, ListenerMode::TcpOnly, false).await?;
        let handle = session.add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                enable_fast: fast,
                super_seeding: true,
                overwrite: true,
                ..Default::default()
            }),
        ).await?.into_handle().context("missing superseed handle")?;
        completed(&handle).await?;
        let seed_address = session.listen_addr().context("missing superseed listener")?;
        let mut first_seed_link = RecordingProxy::start_gated(seed_address, WireSource::Oracle).await?;
        let mut second_seed_link = RecordingProxy::start_gated(seed_address, WireSource::Oracle).await?;
        let mut first = Oracle::start_with_options(
            &torrent_file, &first_root, "download", "tcp", Some(first_seed_link.address),
            OracleOptions { plaintext: true, defer_completion_recheck: true, superseed_leecher: true, ..Default::default() },
        ).await?;
        let mut redistribution = RecordingProxy::start_gated(first.address, WireSource::Oracle).await?;
        let mut second = Oracle::start_with_options(
            &torrent_file, &second_root, "download", "tcp", Some(second_seed_link.address),
            OracleOptions {
                plaintext: true,
                additional_peers: vec![redistribution.address],
                defer_completion_recheck: true,
                superseed_leecher: true,
                ..Default::default()
            },
        ).await?;
        redistribution.release()?;
        redistribution.wait_for_empty_peers().await?;
        first_seed_link.release()?;
        if late_second {
            timeout(Duration::from_secs(5), async {
                loop {
                    let witnessed = {
                        let wire = redistribution.recording.lock().unwrap();
                        wire.rqbit.piece_indexes()?.contains(&0)
                            && wire.oracle.frames.iter().any(|frame| frame == &[4, 0, 0, 0, 0])
                    };
                    if witnessed {
                        return Ok::<_, anyhow::Error>(());
                    }
                    ensure!(!redistribution.task.is_finished(), "crosslink ended before relaying piece zero");
                    sleep(Duration::from_millis(5)).await;
                }
            }).await.context("second oracle did not verify relayed piece zero before its seed handshake")??;
        }
        second_seed_link.release()?;
        let (first_finished, second_finished) = tokio::try_join!(first.message(), second.message())?;
        for finished in [&first_finished, &second_finished] {
            ensure!(finished["finished"] == true && finished["seeding"] == true,
                "independent superseed leecher did not finish: {finished}");
            ensure!(finished["completed"].is_null(), "oracle rechecked before both leechers finished");
        }
        let (first_wire, second_wire, cross_wire) = tokio::try_join!(
            first_seed_link.finish_after_transfer(),
            second_seed_link.finish_after_transfer(),
            redistribution.finish_after_transfer()
        )?;
        tokio::try_join!(first.request_completion_recheck(), second.request_completion_recheck())?;
        let (first_checked, second_checked) = tokio::try_join!(first.message(), second.message())?;
        for completion in [&first_checked, &second_checked] {
            ensure!(completion["completed"] == true && completion["seeding"] == true,
                "superseed independent disk recheck failed: {completion}");
        }
        fixture.verify(&tokio::fs::read(first_root.join(&fixture.name)).await?)?;
        fixture.verify(&tokio::fs::read(second_root.join(&fixture.name)).await?)?;
        tokio::try_join!(first.shutdown(), second.shutdown())?;
        session.shutdown().await?;
        let first_owned = assert_superseed_wire(&first_wire, &fixture, fast)?;
        let second_owned = assert_superseed_wire(&second_wire, &fixture, fast)?;
        if late_second {
            ensure!(second_wire.oracle.initial_availability()? == Some(&[5, 0x80][..]),
                "late seed connection did not start with the relayed piece zero");
            // Piece 0 was only ever granted to the first leecher, so the second leecher's
            // initial bitfield proves it came from there: the seed must credit that and hand
            // the first owner another piece, or the first owner waits on an outstanding grant.
            ensure!(
                first_owned.contains(&0) && first_owned.len() > 1,
                "the second leecher's initial bitfield did not advance the first owner's grant: first_owned={first_owned:?}, second_owned={second_owned:?}"
            );
        }
        ensure!(first_owned.is_disjoint(&second_owned), "superseed duplicated an initial piece grant: first_owned={first_owned:?}, second_owned={second_owned:?}; first_seed={}; second_seed={}; first_to_second={}; second_to_first={}", first_wire.rqbit.summary(), second_wire.rqbit.summary(), cross_wire.rqbit.summary(), cross_wire.oracle.summary());
        ensure!(first_owned.union(&second_owned).copied().collect::<BTreeSet<_>>() == (0..6).collect());
        let first_seed_bytes = first_wire.rqbit.verified_payload(&fixture.content, fixture.piece_length)?;
        let second_seed_bytes = second_wire.rqbit.verified_payload(&fixture.content, fixture.piece_length)?;
        let first_shared_bytes = cross_wire.rqbit.verified_payload(&fixture.content, fixture.piece_length)?;
        let second_shared_bytes = cross_wire.oracle.verified_payload(&fixture.content, fixture.piece_length)?;
        ensure!(first_shared_bytes.iter().any(|present| *present) && second_shared_bytes.iter().any(|present| *present),
            "independent leechers did not redistribute real Piece data in both directions");
        ensure!(first_seed_bytes.iter().zip(&second_shared_bytes).all(|(seed, shared)| *seed || *shared),
            "first leecher has unobserved payload bytes");
        ensure!(second_seed_bytes.iter().zip(&first_shared_bytes).all(|(seed, shared)| *seed || *shared),
            "second leecher has unobserved payload bytes");
        println!("Superseed interop: fast={fast}, first grants={first_owned:?}, second grants={second_owned:?}, both real independent leechers finished and rechecked, bidirectional redistribution observed");
        return Ok(());
    }).await.context("two-oracle superseed transfer timed out")?;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_superseed_serves_two_redistributing_libtorrent_leechers() -> Result<()> {
    return superseed_two_oracles(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_superseed_serves_two_redistributing_libtorrent_leechers() -> Result<()> {
    return superseed_two_oracles(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_superseed_completes_with_a_late_initial_bitfield() -> Result<()> {
    return superseed_two_oracles(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_superseed_completes_with_a_late_initial_bitfield() -> Result<()> {
    return superseed_two_oracles(true, true).await;
}

async fn superseed_oracle_requests_the_last_announced_piece(fast: bool) -> Result<()> {
    return timeout(DEADLINE, async {
        let fixture = TorrentFixture::single_file("final-have.bin", 105, 2 * 16 * 1024, 16 * 1024)?;
        let root = TempDir::new()?;
        let torrent_file = root.path().join("final-have.torrent");
        let download_root = root.path().join("download");
        tokio::fs::write(&torrent_file, &fixture.metainfo).await?;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let mut oracle = Oracle::start_with_options(
            &torrent_file,
            &download_root,
            "download",
            "tcp",
            Some(listener.local_addr()?),
            OracleOptions {
                plaintext: true,
                defer_completion_recheck: true,
                superseed_leecher: true,
                ..Default::default()
            },
        )
        .await?;
        let (mut stream, remote) = listener.accept().await?;
        ensure!(remote.ip().is_loopback());
        let mut greeting = [0; 68];
        stream.read_exact(&mut greeting).await?;
        ensure!(greeting[0] == 19 && &greeting[1..20] == b"BitTorrent protocol");
        ensure!(greeting[28..48] == fixture.info_hash);
        ensure!(
            greeting[27] & 4 == 4,
            "pinned oracle did not advertise Fast"
        );
        let mut reserved = [0; 8];
        if fast {
            reserved[7] = 4;
        }
        let mut initial = handshake(fixture.info_hash, [106; 20], reserved);
        initial.extend(wire_message(5, &[0x80]));
        initial.extend(wire_message(1, &[]));
        stream.write_all(&initial).await?;
        let mut requests = Vec::new();
        let mut final_have_sent = false;
        while requests.len() < 2 {
            let frame = read_wire_frame(&mut stream)
                .await?
                .context("oracle disconnected before requesting its last missing piece")?;
            match frame.first().copied() {
                Some(6) => {
                    ensure!(frame.len() == 13, "malformed oracle request");
                    let index = u32::from_be_bytes(frame[1..5].try_into()?);
                    let begin = u32::from_be_bytes(frame[5..9].try_into()?);
                    let length = u32::from_be_bytes(frame[9..13].try_into()?);
                    ensure!(
                        index as usize == requests.len() && begin == 0 && length == 16 * 1024,
                        "unexpected or duplicate oracle request: {frame:?}"
                    );
                    ensure!(
                        index == 0 || final_have_sent,
                        "oracle requested an unannounced piece"
                    );
                    let start = index as usize * fixture.piece_length;
                    let mut payload = frame[1..9].to_vec();
                    payload.extend_from_slice(&fixture.content[start..start + length as usize]);
                    stream.write_all(&wire_message(7, &payload)).await?;
                    requests.push(index);
                }
                Some(3) if !final_have_sent => {
                    ensure!(
                        requests == [0],
                        "oracle lost interest before receiving piece zero"
                    );
                    stream
                        .write_all(&wire_message(4, &1u32.to_be_bytes()))
                        .await?;
                    final_have_sent = true;
                }
                _ => {}
            }
        }
        ensure!(final_have_sent && requests == [0, 1]);
        let finished = oracle.message().await?;
        ensure!(
            finished["finished"] == true
                && finished["seeding"] == true
                && finished["completed"].is_null(),
            "oracle did not finish the final-HAVE regression: {finished}"
        );
        // `finished` is libtorrent's own bookkeeping (every piece hashed), reported before its
        // disk writes land: right after it the file can be absent, empty, or partly zeros. The
        // recheck below reads the file back from disk, so only after it is the content on disk.
        oracle.request_completion_recheck().await?;
        let checked = oracle.message().await?;
        ensure!(
            checked["completed"] == true && checked["seeding"] == true,
            "oracle failed independent final-HAVE disk recheck: {checked}"
        );
        fixture.verify(&tokio::fs::read(download_root.join(&fixture.name)).await?)?;
        oracle.shutdown().await?;
        return Ok(());
    })
    .await
    .context("last-piece HAVE regression timed out")?;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_superseed_oracle_requests_its_last_announced_piece() -> Result<()> {
    return superseed_oracle_requests_the_last_announced_piece(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_superseed_oracle_requests_its_last_announced_piece() -> Result<()> {
    return superseed_oracle_requests_the_last_announced_piece(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oracle_superseed_leecher_rejects_incompatible_modes() -> Result<()> {
    let python = std::env::var_os("RQBIT_ORACLE_PYTHON")
        .context("set RQBIT_ORACLE_PYTHON to the pinned protocol-oracle.nix interpreter")?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/protocol_oracle.py");
    let fixture = TorrentFixture::single_file("invalid-mode.bin", 107, 16 * 1024, 16 * 1024)?;
    let root = TempDir::new()?;
    fixture.write_seed(root.path())?;
    let torrent_file = root.path().join("invalid-mode.torrent");
    tokio::fs::write(&torrent_file, &fixture.metainfo).await?;
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?.to_string();
    let valid = vec![
        "--mode",
        "download",
        "--plaintext",
        "--defer-completion-recheck",
        "--peer",
        address.as_str(),
    ];
    let mut cases = Vec::new();
    cases.push(vec![
        "--mode",
        "seed",
        "--plaintext",
        "--peer",
        address.as_str(),
    ]);
    for removed in ["--plaintext", "--defer-completion-recheck"] {
        cases.push(
            valid
                .iter()
                .copied()
                .filter(|argument| *argument != removed)
                .collect(),
        );
    }
    cases.push(vec![
        "--mode",
        "download",
        "--plaintext",
        "--defer-completion-recheck",
    ]);
    for incompatible in [
        vec!["--transport", "utp"],
        vec!["--only-files", "0"],
        vec!["--allow-local-trackers"],
        vec!["--scrape-only"],
    ] {
        let mut arguments = valid.clone();
        arguments.extend(incompatible);
        cases.push(arguments);
    }
    for arguments in cases {
        let output = timeout(
            DEADLINE,
            Command::new(&python)
                .arg(&script)
                .arg("--torrent")
                .arg(&torrent_file)
                .arg("--root")
                .arg(root.path())
                .args(["--superseed-leecher", "--timeout", "5"])
                .args(&arguments)
                .kill_on_drop(true)
                .output(),
        )
        .await
        .context("oracle superseed scope validation timed out")??;
        let error = String::from_utf8_lossy(&output.stderr);
        ensure!(
            !output.status.success() && output.stdout.is_empty(),
            "oracle became ready with incompatible superseed arguments {arguments:?}"
        );
        ensure!(
            error.contains("--superseed-leecher requires"),
            "oracle failed for a reason other than superseed scope validation: {error}"
        );
    }
    ensure!(
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err(),
        "oracle contacted a peer before rejecting incompatible arguments"
    );
    return Ok(());
}

enum ScrapeFixture {
    Http(Phase3HttpTracker),
    Udp(Phase3UdpTracker),
}

impl ScrapeFixture {
    async fn bind(udp: bool) -> Result<Self> {
        let address = std::net::Ipv4Addr::LOCALHOST.into();
        if udp {
            return Ok(Self::Udp(Phase3UdpTracker::bind(address, vec![]).await?));
        }
        return Ok(Self::Http(Phase3HttpTracker::bind(address, vec![]).await?));
    }

    fn url(&self) -> String {
        return match self {
            Self::Http(tracker) => tracker.url(),
            Self::Udp(tracker) => tracker.url(),
        };
    }

    fn set_stats(&self, hash: [u8; 20], stats: ScrapeStats) -> Result<()> {
        return match self {
            Self::Http(tracker) => tracker.set_scrape_stats(hash, stats),
            Self::Udp(tracker) => tracker.set_scrape_stats(hash, stats),
        };
    }

    fn failure_diagnostics(&self) {
        let requests = match self {
            Self::Http(tracker) => tracker.requests(),
            Self::Udp(tracker) => tracker.requests(),
        };
        eprintln!(
            "scrape fixture bounded diagnostics: requests={}",
            requests.len()
        );
        for request in requests.iter().rev().take(6).rev() {
            let target = if matches!(self, Self::Http(_)) {
                let first_line = request
                    .raw_request
                    .split(|byte| *byte == b'\r')
                    .next()
                    .unwrap_or_default();
                first_line
                    .split(|byte| *byte == b' ')
                    .nth(1)
                    .unwrap_or_default()
            } else {
                &[]
            };
            eprintln!(
                "scrape fixture source={} kind={:?} error={:?} bytes={} raw_target_hex={} raw_prefix_hex={}",
                request.source,
                request.kind,
                request.error,
                request.raw_request.len(),
                hex::encode(&target[..target.len().min(256)]),
                hex::encode(&request.raw_request[..request.raw_request.len().min(256)]),
            );
        }
    }

    fn check_requests(&self, hashes: &[[u8; 20]]) -> Result<()> {
        let (requests, announces, scrapes) = match self {
            Self::Http(tracker) => (tracker.requests(), tracker.announces(), tracker.scrapes()),
            Self::Udp(tracker) => (tracker.requests(), tracker.announces(), tracker.scrapes()),
        };
        ensure!(
            announces.is_empty(),
            "scrape-only comparison sent a swarm announce"
        );
        ensure!(
            requests.iter().all(|request| {
                request.error.is_none()
                    && request.source.ip() == std::net::Ipv4Addr::LOCALHOST
                    && request.source.port() != 0
                    && matches!(request.kind, RequestKind::Connect | RequestKind::Scrape)
            }),
            "unexpected scrape-only request, error, or source"
        );
        ensure!(
            scrapes.len() == 3,
            "expected one batched rqbit scrape and two oracle scrapes"
        );
        ensure!(
            scrapes[0].info_hashes == hashes,
            "rqbit did not scrape both exact hashes"
        );
        for (observation, hash) in scrapes[1..].iter().zip(hashes) {
            ensure!(
                observation.info_hashes == vec![*hash],
                "oracle scraped the wrong hash"
            );
            ensure!(!observation.raw_request.is_empty());
        }
        return Ok(());
    }

    async fn shutdown(self) -> Result<()> {
        return match self {
            Self::Http(tracker) => tracker.shutdown().await,
            Self::Udp(tracker) => tracker.shutdown().await,
        };
    }
}

async fn compare_tracker_scrapes_with_libtorrent(udp: bool) -> Result<()> {
    return timeout(DEADLINE, async {
        let tracker = ScrapeFixture::bind(udp).await?;
        let tracker_url = tracker.url();
        let fixtures = [
            TorrentFixture::single_file("scrape-first.bin", 151, 16384, 16384)?
                .with_announce(&tracker_url),
            TorrentFixture::single_file("scrape-second.bin", 152, 32768, 16384)?
                .with_announce(&tracker_url),
        ];
        let expected = [
            ScrapeStats {
                complete: 17,
                downloaded: 31,
                incomplete: 47,
            },
            ScrapeStats {
                complete: 53,
                downloaded: 71,
                incomplete: 89,
            },
        ];
        let hashes = fixtures
            .iter()
            .map(|fixture| Id20::new(fixture.info_hash))
            .collect::<Vec<_>>();
        ensure!(hashes[0] != hashes[1]);
        for (fixture, stats) in fixtures.iter().zip(expected) {
            tracker.set_stats(fixture.info_hash, stats)?;
        }
        let root = TempDir::new()?;
        let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, true).await?;
        let response = session
            .scrape_tracker(&tracker_url.parse()?, &hashes)
            .await
            .context("rqbit batched tracker scrape failed")?;
        ensure!(
            response.files.len() == 2,
            "rqbit scrape did not return both hashes"
        );
        for (hash, stats) in hashes.iter().zip(expected) {
            let actual = response
                .files
                .get(hash)
                .context("rqbit scrape missing a requested hash")?;
            ensure!(
                actual.complete == u64::from(stats.complete)
                    && actual.downloaded == u64::from(stats.downloaded)
                    && actual.incomplete == u64::from(stats.incomplete),
                "rqbit scrape disagrees with deterministic fixture statistics"
            );
        }
        for (index, fixture) in fixtures.iter().enumerate() {
            let torrent_file = root.path().join(format!("scrape-{index}.torrent"));
            let download_root = root.path().join(format!("paused-oracle-{index}"));
            tokio::fs::write(&torrent_file, &fixture.metainfo).await?;
            let oracle_started = Oracle::start_with_options(
                &torrent_file,
                &download_root,
                "download",
                "tcp",
                None,
                OracleOptions {
                    allow_local_trackers: true,
                    scrape_only: true,
                    ..Default::default()
                },
            )
            .await;
            let mut oracle = match oracle_started {
                Ok(oracle) => oracle,
                Err(error) => {
                    tracker.failure_diagnostics();
                    return Err(error).context("start paused scrape-only oracle");
                }
            };
            ensure!(oracle.trackers == vec![tracker_url.clone()]);
            let scraped = match oracle.message().await {
                Ok(scraped) => scraped,
                Err(error) => {
                    tracker.failure_diagnostics();
                    return Err(error).context("pinned libtorrent manual scrape failed");
                }
            };
            let stats = expected[index];
            ensure!(
                scraped["scraped"] == true
                    && scraped["paused"] == true
                    && scraped["num_peers"] == 0,
                "oracle scrape did not preserve paused swarm isolation: {scraped}"
            );
            ensure!(
                scraped["info_hash"] == hex::encode(fixture.info_hash)
                    && scraped["tracker"] == tracker_url,
                "oracle scraped a different hash or tracker: {scraped}"
            );
            ensure!(
                scraped["complete"] == stats.complete
                    && scraped["downloaded"] == stats.downloaded
                    && scraped["incomplete"] == stats.incomplete,
                "independent oracle scrape disagrees with exact fixture statistics: {scraped}"
            );
            oracle.shutdown().await?;
        }
        session.shutdown().await?;
        tracker.check_requests(
            &fixtures
                .iter()
                .map(|fixture| fixture.info_hash)
                .collect::<Vec<_>>(),
        )?;
        tracker.shutdown().await?;
        return Ok(());
    })
    .await
    .context("rqbit/libtorrent scrape comparison timed out")?;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_scrape_matches_paused_libtorrent_without_swarm_announces() -> Result<()> {
    return compare_tracker_scrapes_with_libtorrent(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_scrape_matches_paused_libtorrent_without_swarm_announces() -> Result<()> {
    return compare_tracker_scrapes_with_libtorrent(true).await;
}

struct OracleDhtRoot(Dht);

impl OracleDhtRoot {
    async fn new(hash: Id20) -> Result<Self> {
        let node = DhtBuilder::with_config(DhtConfig {
            listen_addr: Some(([127, 0, 0, 1], 0).into()),
            peer_id: Some(hash),
            bootstrap_addrs: Some(Vec::new()),
            ..Default::default()
        })
        .await?;
        ensure!(node.listen_addr().ip().is_loopback() && node.listen_addr().is_ipv4());
        return Ok(Self(node));
    }

    async fn stored_peers(&self, hash: Id20) -> Result<BTreeSet<SocketAddr>> {
        let socket = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let mut request = b"d1:ad2:id20:".to_vec();
        request.extend_from_slice(&[0x42; 20]);
        request.extend_from_slice(b"9:info_hash20:");
        request.extend_from_slice(&hash.0);
        request.extend_from_slice(b"e1:q9:get_peers1:t2:p41:y1:qe");
        socket.send_to(&request, self.0.listen_addr()).await?;
        let mut bytes = [0; 4096];
        let (size, source) = timeout(Duration::from_secs(2), socket.recv_from(&mut bytes))
            .await
            .context("real root get_peers response timed out")??;
        ensure!(
            source == self.0.listen_addr(),
            "DHT root reply came from {source}"
        );
        let decoded = bencode::dyn_from_bytes::<ByteBuf>(&bytes[..size])
            .map_err(|error| anyhow::anyhow!("invalid real DHT root reply: {error}"))?;
        let bencode::BencodeValue::Dict(reply) = decoded else {
            anyhow::bail!("DHT root reply was not a dictionary");
        };
        ensure!(
            matches!(reply.get(&ByteBuf(b"t")), Some(bencode::BencodeValue::Bytes(transaction)) if transaction.as_ref() == b"p4"),
            "DHT root transaction mismatch"
        );
        ensure!(
            matches!(reply.get(&ByteBuf(b"y")), Some(bencode::BencodeValue::Bytes(kind)) if kind.as_ref() == b"r"),
            "DHT root rejected get_peers: {reply:?}"
        );
        let Some(bencode::BencodeValue::Dict(response)) = reply.get(&ByteBuf(b"r")) else {
            anyhow::bail!("DHT root reply missing response");
        };
        let Some(values) = response.get(&ByteBuf(b"values")) else {
            return Ok(BTreeSet::new());
        };
        let bencode::BencodeValue::List(values) = values else {
            anyhow::bail!("DHT root peer values were not a list");
        };
        let mut peers = BTreeSet::new();
        for value in values {
            let bencode::BencodeValue::Bytes(value) = value else {
                anyhow::bail!("DHT root peer was not compact bytes");
            };
            let value = value.as_ref();
            ensure!(
                value.len() == 6,
                "IPv4 DHT root returned a non-IPv4 compact peer"
            );
            let address = SocketAddr::from((
                [value[0], value[1], value[2], value[3]],
                u16::from_be_bytes([value[4], value[5]]),
            ));
            ensure!(
                address.ip().is_loopback() && address.port() != 0,
                "DHT root returned unsafe peer {address}"
            );
            peers.insert(address);
        }
        return Ok(peers);
    }

    async fn wait_for_stored_peer(&self, hash: Id20, expected: SocketAddr) -> Result<()> {
        timeout(DEADLINE, async {
            loop {
                if self.stored_peers(hash).await?.contains(&expected) {
                    return Ok::<(), anyhow::Error>(());
                }
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .with_context(|| {
            format!(
                "standalone DHT root {} never stored/returned seed {expected}",
                self.0.listen_addr()
            )
        })??;
        return Ok(());
    }
}

impl Drop for OracleDhtRoot {
    fn drop(&mut self) {
        self.0.cancellation_token().cancel();
    }
}

/// The peer options of an rqbit session that downloads a torrent of `version` from libtorrent
/// and is meant to end up with a v2 connection (hash requests, piece layers, `v2_verified`).
///
/// rqbit dials a hybrid torrent with its v1 hash and the v2 bit, and libtorrent answers a plain
/// connection with the truncated v2 hash, which upgrades it. It answers one that started with
/// MSE with the v1 hash: the connection stays v1 (`hybrid_over_mse_is_not_upgraded_by_libtorrent`
/// pins that), so for a hybrid the session does not use MSE. A v2-only torrent is dialed with its
/// v2 hash and is v2 with or without MSE.
fn peer_opts_for(version: TorrentVersion) -> Option<PeerConnectionOptions> {
    return (version == TorrentVersion::Hybrid).then(|| PeerConnectionOptions {
        encryption: Some(EncryptionOptions {
            policy: EncryptionPolicy::Disabled,
            ..Default::default()
        }),
        ..Default::default()
    });
}

struct DhtOnlyOracleSession(Arc<Session>);

impl DhtOnlyOracleSession {
    /// The port of the listener is reserved by binding and releasing it, so another process may
    /// take it in between (the jobs run concurrently): try again a few times.
    async fn new(
        root: &Path,
        bootstrap: SocketAddr,
        peer_opts: Option<PeerConnectionOptions>,
    ) -> Result<Self> {
        let mut attempt = 1;
        loop {
            match Self::try_new(root, bootstrap, peer_opts).await {
                Err(error) if attempt < 5 => {
                    eprintln!("DHT-only session, attempt {attempt}: {error:#}");
                    attempt += 1;
                }
                other => return other,
            }
        }
    }

    async fn try_new(
        root: &Path,
        bootstrap: SocketAddr,
        peer_opts: Option<PeerConnectionOptions>,
    ) -> Result<Self> {
        let reservation = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let listen_addr = reservation.local_addr()?;
        drop(reservation);
        let session = Session::new_with_opts(
            root.to_owned(),
            SessionOptions {
                dht: None,
                dht_nodes: Some(vec![DhtNodeConfig {
                    listen_addr: ([127, 0, 0, 1], 0).into(),
                    bootstrap_addrs: vec![bootstrap.to_string()],
                    read_only: false,
                    node_id: None,
                }]),
                persistence: None,
                disable_trackers: true,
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
                    peer_opts,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await?;
        ensure!(session.listen_addr() == Some(listen_addr));
        ensure!(session.announce_port() == Some(listen_addr.port()));
        let nodes = session.get_dht_nodes();
        ensure!(
            nodes.len() == 1 && nodes[0].listen_addr().ip().is_loopback(),
            "DHT-only session did not use one loopback source"
        );
        return Ok(Self(session));
    }
}

impl Drop for DhtOnlyOracleSession {
    fn drop(&mut self) {
        self.0.cancellation_token().cancel();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rqbit_dht_only_magnet_downloads_metadata_and_bytes_from_libtorrent() -> Result<()> {
    let fixture =
        TorrentFixture::single_file("oracle-dht-magnet.bin", 0x1401, 96 * 1024 + 37, 16 * 1024)?;
    let hash = Id20::new(fixture.info_hash);
    let root = OracleDhtRoot::new(hash).await?;
    let directory = TempDir::new()?;
    let seed_root = directory.path().join("seed");
    let download_root = directory.path().join("download");
    fixture.write_seed(&seed_root)?;
    let torrent_file = directory.path().join("dht.torrent");
    tokio::fs::write(&torrent_file, &fixture.metainfo).await?;
    let oracle = Oracle::start_with_options(
        &torrent_file,
        &seed_root,
        "seed",
        "tcp",
        None,
        OracleOptions {
            dht_bootstrap: vec![root.0.listen_addr()],
            ..Default::default()
        },
    )
    .await?;
    root.wait_for_stored_peer(hash, oracle.address).await?;
    let downloader = DhtOnlyOracleSession::new(&download_root, root.0.listen_addr(), None).await?;
    let handle = timeout(
        DEADLINE,
        downloader.0.add_torrent(
            AddTorrent::from_url(format!("magnet:?xt=urn:btih:{}", hash.as_string())),
            Some(AddTorrentOptions {
                disable_trackers: true,
                ..Default::default()
            }),
        ),
    )
    .await
    .context("DHT-only independent magnet metadata acquisition timed out")??
    .into_handle()
    .context("DHT-only magnet returned no handle")?;
    handle.with_metadata(|_| ())?;
    completed(&handle).await?;
    ensure!(handle.info_hash() == hash);
    fixture.verify(&tokio::fs::read(download_root.join(&fixture.name)).await?)?;
    root.wait_for_stored_peer(hash, oracle.address).await?;
    timeout(Duration::from_secs(5), downloader.0.stop())
        .await
        .context("DHT-only downloader shutdown timed out")?;
    oracle.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_dht_only_downloads_verified_bytes_from_rqbit() -> Result<()> {
    let fixture =
        TorrentFixture::single_file("oracle-dht-upload.bin", 0x1402, 96 * 1024 + 41, 16 * 1024)?;
    let hash = Id20::new(fixture.info_hash);
    let root = OracleDhtRoot::new(hash).await?;
    let directory = TempDir::new()?;
    let seed_root = directory.path().join("seed");
    let download_root = directory.path().join("download");
    fixture.write_seed(&seed_root)?;
    let torrent_file = directory.path().join("dht.torrent");
    tokio::fs::write(&torrent_file, &fixture.metainfo).await?;
    let seeder = DhtOnlyOracleSession::new(&seed_root, root.0.listen_addr(), None).await?;
    let seed = seeder
        .0
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                overwrite: true,
                disable_trackers: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("DHT-only seed returned no handle")?;
    completed(&seed).await?;
    ensure!(seed.info_hash() == hash);
    let seed_address = seeder
        .0
        .listen_addr()
        .context("DHT-only seed listener missing")?;
    root.wait_for_stored_peer(hash, seed_address).await?;
    let mut oracle = Oracle::start_with_options(
        &torrent_file,
        &download_root,
        "download",
        "tcp",
        None,
        OracleOptions {
            dht_bootstrap: vec![root.0.listen_addr()],
            ..Default::default()
        },
    )
    .await?;
    let completion = oracle.message().await?;
    ensure!(
        completion["completed"] == true
            && completion["finished"] == true
            && completion["seeding"] == true,
        "DHT-only independent downloader did not verify its full seed: {completion}"
    );
    fixture.verify(&tokio::fs::read(download_root.join(&fixture.name)).await?)?;
    root.wait_for_stored_peer(hash, seed_address).await?;
    oracle.shutdown().await?;
    timeout(Duration::from_secs(5), seeder.0.stop())
        .await
        .context("DHT-only seed shutdown timed out")?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oracle_dht_only_rejects_unsafe_bootstraps_and_mixed_discovery() -> Result<()> {
    let python = std::env::var_os("RQBIT_ORACLE_PYTHON")
        .context("set RQBIT_ORACLE_PYTHON to the pinned protocol-oracle.nix interpreter")?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/protocol_oracle.py");
    let directory = TempDir::new()?;
    let fixture = TorrentFixture::single_file("invalid-dht.bin", 0x1403, 16384, 16384)?;
    fixture.write_seed(directory.path())?;
    let torrent_file = directory.path().join("dht.torrent");
    tokio::fs::write(&torrent_file, &fixture.metainfo).await?;
    for bootstrap in [
        "localhost:6881",
        "8.8.8.8:6881",
        "[::1]:6881",
        "127.0.0.1",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "127.0.0.1:-1",
        "user@127.0.0.1:6881",
        "http://127.0.0.1:6881",
        "127.0.0.1:6881 ",
    ] {
        let output = timeout(
            DEADLINE,
            Command::new(&python)
                .arg(&script)
                .arg("--torrent")
                .arg(&torrent_file)
                .arg("--root")
                .arg(directory.path())
                .args([
                    "--mode",
                    "seed",
                    "--dht-bootstrap",
                    bootstrap,
                    "--timeout",
                    "5",
                ])
                .kill_on_drop(true)
                .output(),
        )
        .await
        .context("unsafe DHT bootstrap rejection timed out")??;
        ensure!(
            !output.status.success() && output.stdout.is_empty(),
            "unsafe DHT bootstrap became ready: {bootstrap}"
        );
        ensure!(
            String::from_utf8_lossy(&output.stderr).contains("peer"),
            "DHT bootstrap failed for an unexpected reason: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let udp_canary = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let tcp_canary = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let bootstrap = udp_canary.local_addr()?.to_string();
    let peer = tcp_canary.local_addr()?.to_string();
    for extra in [
        vec!["--peer", peer.as_str()],
        vec!["--allow-local-trackers"],
        vec!["--transport", "utp"],
        vec!["--only-files", "0"],
    ] {
        let output = timeout(
            DEADLINE,
            Command::new(&python)
                .arg(&script)
                .arg("--torrent")
                .arg(&torrent_file)
                .arg("--root")
                .arg(directory.path())
                .args([
                    "--mode",
                    "seed",
                    "--dht-bootstrap",
                    bootstrap.as_str(),
                    "--timeout",
                    "5",
                ])
                .args(&extra)
                .kill_on_drop(true)
                .output(),
        )
        .await
        .context("mixed DHT discovery rejection timed out")??;
        ensure!(
            !output.status.success() && output.stdout.is_empty(),
            "mixed DHT discovery became ready: {extra:?}"
        );
        ensure!(
            String::from_utf8_lossy(&output.stderr).contains("--dht-bootstrap requires"),
            "mixed DHT mode failed for an unexpected reason: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let mut buffer = [0; 2048];
    ensure!(
        timeout(
            Duration::from_millis(100),
            udp_canary.recv_from(&mut buffer)
        )
        .await
        .is_err(),
        "oracle contacted DHT before rejecting unsafe modes"
    );
    ensure!(
        timeout(Duration::from_millis(100), tcp_canary.accept())
            .await
            .is_err(),
        "oracle contacted an explicit peer before rejecting unsafe modes"
    );
    return Ok(());
}

// BEP 55 holepunch interoperability with the pinned libtorrent oracle.
//
// Each scenario uses a raw initiator whose endpoint is a bound UDP socket. A
// relay introduces the initiator to the target; success is the target's uTP
// SYN (type 4, version 1: 0x41) arriving at that socket from the target's
// uTP listener. Neither torrent holds data, so no connection is dropped for
// completion during the scenario.

const HOLEPUNCH_RAW_ID: u8 = 7;
const UTP_SYN_V1: u8 = 0x41;

struct HolepunchRawPeer {
    writer: tokio::net::tcp::OwnedWriteHalf,
    incoming: tokio::sync::mpsc::Receiver<Result<Vec<u8>>>,
    reader: JoinHandle<()>,
    remote_holepunch_id: Option<u8>,
    local: SocketAddr,
}

impl HolepunchRawPeer {
    async fn connect(
        target: SocketAddr,
        info_hash: [u8; 20],
        advertised_port: u16,
    ) -> Result<Self> {
        let mut stream = timeout(DEADLINE, TcpStream::connect(target))
            .await
            .context("holepunch raw peer connect timed out")??;
        let local = stream.local_addr()?;
        let mut reserved = [0; 8];
        reserved[5] = 0x10;
        stream
            .write_all(&handshake(info_hash, [0x5a; 20], reserved))
            .await?;
        let mut greeting = [0; 68];
        timeout(DEADLINE, stream.read_exact(&mut greeting))
            .await
            .context("holepunch raw peer handshake timed out")??;
        ensure!(greeting[28..48] == info_hash, "wrong info hash");
        ensure!(
            greeting[25] & 0x10 != 0,
            "extension protocol not advertised"
        );
        let mut payload = vec![0];
        payload.extend_from_slice(
            format!("d1:md12:ut_holepunchi{HOLEPUNCH_RAW_ID}ee1:pi{advertised_port}ee").as_bytes(),
        );
        stream.write_all(&wire_message(20, &payload)).await?;
        let (mut reader, writer) = stream.into_split();
        let (sender, incoming) = tokio::sync::mpsc::channel(256);
        let reader = tokio::spawn(async move {
            loop {
                let frame = read_wire_frame(&mut reader).await;
                let stop = !matches!(frame, Ok(Some(_)));
                let frame = frame.and_then(|frame| frame.context("peer closed connection"));
                if sender.send(frame).await.is_err() || stop {
                    return;
                }
            }
        });
        let mut peer = Self {
            writer,
            incoming,
            reader,
            remote_holepunch_id: None,
            local,
        };
        while peer.remote_holepunch_id.is_none() {
            let frame = peer.next_frame().await?;
            if frame.starts_with(&[20, 0]) {
                let update: ExtendedHandshake<ByteBuf<'_>> = bencode::from_bytes(&frame[2..])
                    .map_err(|error| anyhow::anyhow!("invalid extended handshake: {error}"))?;
                peer.remote_holepunch_id = update.m.ut_holepunch.filter(|id| *id != 0);
                ensure!(
                    peer.remote_holepunch_id.is_some(),
                    "relay did not advertise ut_holepunch"
                );
            }
        }
        return Ok(peer);
    }

    async fn next_frame(&mut self) -> Result<Vec<u8>> {
        return timeout(DEADLINE, self.incoming.recv())
            .await
            .context("holepunch raw peer receive timed out")?
            .context("holepunch raw peer reader stopped")?;
    }

    async fn rendezvous(&mut self, target: SocketAddr) -> Result<()> {
        let SocketAddr::V4(target) = target else {
            anyhow::bail!("IPv4 target expected");
        };
        let id = self
            .remote_holepunch_id
            .context("no relay ut_holepunch ID")?;
        let mut message = vec![id, 0, 0];
        message.extend_from_slice(&target.ip().octets());
        message.extend_from_slice(&target.port().to_be_bytes());
        message.extend_from_slice(&[0; 4]);
        self.writer.write_all(&wire_message(20, &message)).await?;
        return Ok(());
    }

    async fn next_holepunch(&mut self) -> Result<Vec<u8>> {
        loop {
            let frame = self.next_frame().await?;
            if frame.starts_with(&[20, HOLEPUNCH_RAW_ID]) {
                return Ok(frame[2..].to_vec());
            }
        }
    }

    /// Ask for a rendezvous until the relay answers with a connect for
    /// `target`, tolerating errors while the relay finishes negotiating with it.
    async fn rendezvous_until_connect(&mut self, target: SocketAddr) -> Result<Vec<u8>> {
        for _ in 0..5 {
            self.rendezvous(target).await?;
            let reply = self.next_holepunch().await?;
            if reply.first() == Some(&1) {
                return Ok(reply);
            }
            ensure!(
                reply.first() == Some(&2),
                "unexpected holepunch reply {reply:02x?}"
            );
            sleep(Duration::from_millis(300)).await;
        }
        anyhow::bail!("relay kept refusing the rendezvous for {target}");
    }
}

impl Drop for HolepunchRawPeer {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

fn holepunch_connect_endpoint(payload: &[u8]) -> Result<SocketAddr> {
    ensure!(
        payload.len() >= 8 && payload[0] == 1 && payload[1] == 0,
        "not an IPv4 connect: {payload:02x?}"
    );
    let ip = std::net::Ipv4Addr::new(payload[2], payload[3], payload[4], payload[5]);
    return Ok(SocketAddr::from((
        ip,
        u16::from_be_bytes([payload[6], payload[7]]),
    )));
}

async fn expect_utp_syn(socket: &UdpSocket, from: SocketAddr) -> Result<()> {
    let mut buffer = [0u8; 1500];
    let (length, source) = timeout(DEADLINE, socket.recv_from(&mut buffer))
        .await
        .context("no uTP SYN reached the initiator endpoint")??;
    ensure!(length >= 20, "short uTP datagram: {length} bytes");
    ensure!(buffer[0] == UTP_SYN_V1, "not a uTP SYN: {:#04x}", buffer[0]);
    ensure!(source == from, "uTP SYN from {source}, expected {from}");
    return Ok(());
}

async fn wait_for_live_peer(handle: &Arc<librqbit::ManagedTorrent>) -> Result<()> {
    let deadline = Instant::now() + DEADLINE;
    loop {
        let live = handle.live().context("torrent is not live")?;
        if !live
            .per_peer_stats_snapshot(Default::default())
            .peers
            .is_empty()
        {
            return Ok(());
        }
        ensure!(Instant::now() < deadline, "the oracle never connected");
        sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rqbit_relays_rendezvous_and_libtorrent_target_dials_over_utp() -> Result<()> {
    let fixture = TorrentFixture::single_file("holepunch-relay.bin", 55, 64 * 1024, 16 * 1024)?;
    let root = TempDir::new()?;
    let torrent_file = root.path().join("holepunch-relay.torrent");
    tokio::fs::write(&torrent_file, &fixture.metainfo).await?;
    let relay =
        LocalSession::new(&root.path().join("relay"), ListenerMode::TcpAndUtp, false).await?;
    let handle = relay
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                enable_holepunch: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("missing relay handle")?;
    let relay_address = relay.listen_addr().context("relay has no listener")?;
    let oracle = Oracle::start(
        &torrent_file,
        &root.path().join("target"),
        "download",
        "utp",
        Some(relay_address),
    )
    .await?;
    wait_for_live_peer(&handle).await?;

    let initiator_socket = UdpSocket::bind(("127.0.0.1", 0)).await?;
    let initiator_endpoint = initiator_socket.local_addr()?;
    let mut initiator =
        HolepunchRawPeer::connect(relay_address, fixture.info_hash, initiator_endpoint.port())
            .await?;
    let reply = initiator.rendezvous_until_connect(oracle.address).await?;
    ensure!(
        reply.len() == 12 && holepunch_connect_endpoint(&reply)? == oracle.address,
        "rqbit must send the spec form naming the libtorrent target: {reply:02x?}"
    );
    // libtorrent parsed rqbit's connect (with err_code) and dialed over uTP.
    expect_utp_syn(&initiator_socket, oracle.address).await?;
    let stats = handle
        .live()
        .context("relay is not live")?
        .holepunch_stats();
    ensure!(stats.rendezvous_relayed >= 1, "{stats:?}");
    oracle.shutdown().await?;
    drop(initiator);
    relay.shutdown().await?;
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libtorrent_relays_rendezvous_and_rqbit_target_dials_over_utp() -> Result<()> {
    let fixture = TorrentFixture::single_file("holepunch-target.bin", 56, 64 * 1024, 16 * 1024)?;
    let root = TempDir::new()?;
    let torrent_file = root.path().join("holepunch-target.torrent");
    tokio::fs::write(&torrent_file, &fixture.metainfo).await?;
    let target =
        LocalSession::new(&root.path().join("target"), ListenerMode::TcpAndUtp, false).await?;
    let handle = target
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                enable_holepunch: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("missing target handle")?;
    let target_address = target.listen_addr().context("target has no listener")?;
    // libtorrent dials the target, so its view of the target is the listen address.
    let oracle = Oracle::start(
        &torrent_file,
        &root.path().join("relay"),
        "download",
        "tcp",
        Some(target_address),
    )
    .await?;
    wait_for_live_peer(&handle).await?;

    // libtorrent introduces the initiator by its observed TCP source address.
    let mut initiator = HolepunchRawPeer::connect(oracle.address, fixture.info_hash, 1).await?;
    let initiator_socket = UdpSocket::bind(initiator.local).await?;
    let reply = initiator.rendezvous_until_connect(target_address).await?;
    ensure!(
        holepunch_connect_endpoint(&reply)? == target_address,
        "libtorrent must name the rqbit target: {reply:02x?}"
    );
    eprintln!("libtorrent connect payload: {} bytes", reply.len());
    // rqbit parsed libtorrent's connect and dialed the initiator over uTP.
    expect_utp_syn(&initiator_socket, target_address).await?;
    let stats = handle
        .live()
        .context("target is not live")?
        .holepunch_stats();
    ensure!(
        stats.connects_accepted == 1 && stats.dials_started == 1,
        "{stats:?}"
    );
    oracle.shutdown().await?;
    drop(initiator);
    target.shutdown().await?;
    return Ok(());
}
