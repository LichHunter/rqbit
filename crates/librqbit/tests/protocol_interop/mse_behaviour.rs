//! What libtorrent 2.1.2 does about MSE, established with a test peer made of `librqbit-mse`
//! (so it needs nothing from rqbit's own MSE support) and libtorrent's own account of each
//! connection (`--report-peers`).
//!
//! Each test is a statement about libtorrent that the rqbit tests are then held to: what it
//! offers when it dials, what it chooses when it is dialed, when it refuses, and which 20 bytes
//! it uses as the stream key (SKEY) of a v1, a v2-only and a hybrid torrent.
//!
//! Every connection is held open until libtorrent has said what it made of it, so what the
//! oracle reports does not depend on how long the connection would have lived.

use std::{net::SocketAddr, path::PathBuf, time::Duration};

use anyhow::{Context, Result, ensure};
use librqbit_core::info_hash::TorrentVersion;
use mse::{Crypto, EncryptionLevel, EncryptionOptions};
use tempfile::TempDir;

use super::{
    Oracle, OracleEncryption, OracleLevel, OracleOptions, PeerReport,
    bep52::{Made, Maker, make},
    mse_peer::{
        Candidate, DialMode, Dialed, Ids, ListenConfig, ListeningPeer, MseFailure, PeerTransport,
        Seen,
    },
    raw_tap::PLAIN_HANDSHAKE_PREFIX,
};

/// A torrent of one version, made by rqbit, on disk where an oracle can seed it.
struct Setup {
    root: TempDir,
    made: Made,
    ids: Ids,
}

impl Setup {
    async fn new(version: TorrentVersion) -> Result<Self> {
        let root = TempDir::new()?;
        std::fs::create_dir_all(root.path().join("seed"))?;
        std::fs::create_dir_all(root.path().join("download"))?;
        let made = make(&root.path().join("seed"), version, Maker::Rqbit, Vec::new()).await?;
        let ids = Ids::from_hex(&made.hex)?;
        return Ok(Self { root, made, ids });
    }

    fn torrent(&self) -> PathBuf {
        return self.made.file.clone();
    }

    /// An oracle that downloads this torrent from `peer` (it dials it), and reports its peers.
    async fn downloader(
        &self,
        transport: PeerTransport,
        peer: SocketAddr,
        options: OracleOptions,
    ) -> Result<Oracle> {
        return self
            .oracle("download", "download", transport, Some(peer), options)
            .await;
    }

    /// An oracle that seeds this torrent and waits to be dialed, and reports its peers.
    async fn seeder(&self, transport: PeerTransport, options: OracleOptions) -> Result<Oracle> {
        return self.oracle("seed", "seed", transport, None, options).await;
    }

    async fn oracle(
        &self,
        mode: &str,
        folder: &str,
        transport: PeerTransport,
        peer: Option<SocketAddr>,
        options: OracleOptions,
    ) -> Result<Oracle> {
        let oracle = Oracle::start_with_options(
            &self.torrent(),
            &self.root.path().join(folder),
            mode,
            transport.oracle_name(),
            peer,
            OracleOptions {
                report_peers: true,
                ..options
            },
        )
        .await?;
        ensure!(
            oracle.info_hashes == self.made.hex,
            "libtorrent and rqbit disagree on the identity: {:?} against {:?}",
            oracle.info_hashes,
            self.made.hex
        );
        return Ok(oracle);
    }
}

/// libtorrent's settings for one test.
#[derive(Clone, Copy, Debug)]
struct Libtorrent {
    encryption: Option<OracleEncryption>,
    level: Option<OracleLevel>,
    prefer_rc4: bool,
}

/// libtorrent's own defaults: `pe_enabled`, `pe_both`, `prefer_rc4 = false`.
const DEFAULTS: Libtorrent = Libtorrent {
    encryption: None,
    level: None,
    prefer_rc4: false,
};

impl Libtorrent {
    fn options(self) -> OracleOptions {
        return OracleOptions {
            encryption: self.encryption,
            encryption_level: self.level,
            prefer_rc4: self.prefer_rc4,
            ..Default::default()
        };
    }
}

/// What the test peer allows and prefers as the receiver of an MSE handshake.
fn takes(level: EncryptionLevel, prefer_rc4: bool) -> EncryptionOptions {
    return EncryptionOptions {
        level,
        prefer_rc4,
        ..Default::default()
    };
}

fn listen(options: Option<EncryptionOptions>, ids: &Ids) -> ListenConfig {
    return ListenConfig {
        mse: options,
        accept_plain: true,
        ids: ids.clone(),
    };
}

// -------------------------------------------------------------------------------------------
// libtorrent dials the test peer
// -------------------------------------------------------------------------------------------

/// What a test that made libtorrent dial the test peer learned.
struct DialedByLibtorrent {
    /// Each connection the test peer got, in order.
    seen: Vec<Seen>,
    /// What libtorrent says of them.
    report: PeerReport,
}

/// libtorrent (with `oracle` options) dials a test peer that listens as `config` says, until the
/// test peer has seen `connections` connections and libtorrent has reported the end of the last
/// one, as a completed connection (held open until then) or a closed one.
async fn libtorrent_dials(
    setup: &Setup,
    transport: PeerTransport,
    oracle: OracleOptions,
    config: ListenConfig,
    connections: usize,
) -> Result<DialedByLibtorrent> {
    let mut peer = ListeningPeer::start(transport, config).await?;
    let mut libtorrent = setup.downloader(transport, peer.address(), oracle).await?;
    let mut seen = Vec::new();
    for _ in 0..connections {
        seen.push(peer.next().await?);
    }
    let last = seen.last().context("no connection was expected")?;
    if last.handshake.is_some() {
        // The connection is held open: libtorrent finishes its handshake and flags it.
        let crypto = last.crypto();
        libtorrent
            .wait_report("the connection to be ready and flagged", |report| {
                return report.ready_connections() >= 1
                    && (crypto.is_none()
                        || report.views.iter().any(|view| view.encryption == crypto));
            })
            .await?;
    } else {
        libtorrent
            .wait_report("the end of the failed connection", |report| {
                return report.disconnects().count() >= connections;
            })
            .await?;
    }
    let report = libtorrent.report.clone();
    peer.release();
    libtorrent.shutdown().await?;
    return Ok(DialedByLibtorrent { seen, report });
}

/// What libtorrent does when it dials, for one row of a table.
enum Dialing {
    /// MSE, ending with this protection of the stream.
    Mse(Crypto),
    /// MSE, and the peer allows none of what libtorrent offered (`offered`, as the bits it sent).
    Refused { offered: u32 },
    /// No MSE: a plain handshake.
    Plain,
}

struct DialRow {
    what: &'static str,
    libtorrent: Libtorrent,
    /// What the test peer allows.
    peer: EncryptionOptions,
    /// libtorrent's own log: the policy of the connection and, for MSE, what it offered.
    policy: &'static str,
    offered: u32,
    outcome: Dialing,
}

const PLAIN: u32 = mse::CRYPTO_PLAINTEXT;
const RC4: u32 = mse::CRYPTO_RC4;
const BOTH: u32 = PLAIN | RC4;

fn dial_rows() -> Vec<DialRow> {
    use Crypto::{Plaintext, Rc4};
    use EncryptionLevel as Level;
    use OracleEncryption as Policy;
    let with = |encryption, level, prefer_rc4| Libtorrent {
        encryption,
        level,
        prefer_rc4,
    };
    return vec![
        DialRow {
            what: "defaults: offers both, and the peer that prefers RC4 gets it",
            libtorrent: DEFAULTS,
            peer: takes(Level::Both, true),
            policy: "enabled",
            offered: BOTH,
            outcome: Dialing::Mse(Rc4),
        },
        DialRow {
            what: "defaults: offers both, and the peer that prefers plain data gets it",
            libtorrent: DEFAULTS,
            peer: takes(Level::Both, false),
            policy: "enabled",
            offered: BOTH,
            outcome: Dialing::Mse(Plaintext),
        },
        DialRow {
            what: "prefer_rc4 does not change what it offers as the initiator",
            libtorrent: with(None, None, true),
            peer: takes(Level::Both, false),
            policy: "enabled",
            offered: BOTH,
            outcome: Dialing::Mse(Plaintext),
        },
        DialRow {
            what: "forced, rc4 only: offers RC4 alone",
            libtorrent: with(Some(Policy::Forced), Some(OracleLevel::Rc4), false),
            peer: takes(Level::Both, false),
            policy: "forced",
            offered: RC4,
            outcome: Dialing::Mse(Rc4),
        },
        DialRow {
            what: "forced, plaintext only: offers plain data alone",
            libtorrent: with(Some(Policy::Forced), Some(OracleLevel::Plaintext), false),
            peer: takes(Level::Both, true),
            policy: "forced",
            offered: PLAIN,
            outcome: Dialing::Mse(Plaintext),
        },
        DialRow {
            what: "forced, both levels: offers both",
            libtorrent: with(Some(Policy::Forced), Some(OracleLevel::Both), false),
            peer: takes(Level::Both, true),
            policy: "forced",
            offered: BOTH,
            outcome: Dialing::Mse(Rc4),
        },
        DialRow {
            what: "enabled, rc4 only: offers RC4 alone",
            libtorrent: with(Some(Policy::Enabled), Some(OracleLevel::Rc4), false),
            peer: takes(Level::Both, false),
            policy: "enabled",
            offered: RC4,
            outcome: Dialing::Mse(Rc4),
        },
        DialRow {
            what: "enabled, plaintext only: offers plain data alone",
            libtorrent: with(Some(Policy::Enabled), Some(OracleLevel::Plaintext), false),
            peer: takes(Level::Both, true),
            policy: "enabled",
            offered: PLAIN,
            outcome: Dialing::Mse(Plaintext),
        },
        DialRow {
            what: "forced, rc4 only, against a peer that allows plain data only: the handshake fails",
            libtorrent: with(Some(Policy::Forced), Some(OracleLevel::Rc4), false),
            peer: takes(Level::Plaintext, false),
            policy: "forced",
            offered: RC4,
            outcome: Dialing::Refused { offered: RC4 },
        },
        DialRow {
            what: "forced, plaintext only, against a peer that allows RC4 only: the handshake fails",
            libtorrent: with(Some(Policy::Forced), Some(OracleLevel::Plaintext), false),
            peer: takes(Level::Rc4, true),
            policy: "forced",
            offered: PLAIN,
            outcome: Dialing::Refused { offered: PLAIN },
        },
        DialRow {
            what: "disabled: a plain handshake and no MSE at all",
            libtorrent: with(Some(Policy::Disabled), None, false),
            peer: takes(Level::Both, true),
            policy: "disabled",
            offered: 0,
            outcome: Dialing::Plain,
        },
    ];
}

async fn check_dial_row(setup: &Setup, transport: PeerTransport, row: &DialRow) -> Result<()> {
    let what = row.what;
    let dialed = libtorrent_dials(
        setup,
        transport,
        row.libtorrent.options(),
        listen(Some(row.peer), &setup.ids),
        1,
    )
    .await
    .with_context(|| format!("{what}: {transport:?}"))?;
    let seen = &dialed.seen[0];
    let report = &dialed.report;
    let context = || format!("{what}: {transport:?}: {seen:#?} {report:#?}");
    ensure!(report.outgoing_policies() == [row.policy], "{}", context());
    match row.outcome {
        Dialing::Mse(crypto) => {
            ensure!(seen.crypto() == Some(crypto), "{}", context());
            ensure!(!seen.plain_start, "{}", context());
            ensure!(report.mse_dials() == 1, "{}", context());
            ensure!(
                report.offered_by_libtorrent() == [row.offered],
                "{}",
                context()
            );
            ensure!(report.selected_by_peer()? == [crypto], "{}", context());
            ensure!(report.ready_connections() == 1, "{}", context());
            // libtorrent's own flags of the connection agree with what was negotiated, in every
            // look the oracle took that saw a flag.
            ensure!(
                report
                    .views
                    .iter()
                    .all(|view| view.encryption.is_none() || view.encryption == Some(crypto)),
                "{}",
                context()
            );
        }
        Dialing::Refused { offered } => {
            ensure!(
                seen.failure() == Some(&MseFailure::NoCommonCrypto { offered }),
                "{}",
                context()
            );
            ensure!(
                report.offered_by_libtorrent() == [row.offered],
                "{}",
                context()
            );
            ensure!(report.ready_connections() == 0, "{}", context());
            ensure!(report.established().next().is_none(), "{}", context());
        }
        Dialing::Plain => {
            ensure!(seen.plain_start && seen.mse.is_none(), "{}", context());
            ensure!(seen.handshake.is_some(), "{}", context());
            ensure!(report.mse_dials() == 0, "{}", context());
            ensure!(report.ready_connections() == 1, "{}", context());
            ensure!(
                report.views.iter().all(|view| view.encryption.is_none()),
                "{}",
                context()
            );
        }
    }
    return Ok(());
}

async fn check_dial_rows(transport: PeerTransport) -> Result<()> {
    let setup = Setup::new(TorrentVersion::V1).await?;
    for row in dial_rows() {
        check_dial_row(&setup, transport, &row).await?;
    }
    return Ok(());
}

/// What libtorrent offers when it dials, how each of its settings changes it, and what it does
/// with the peer's choice: over TCP.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_libtorrent_dials_as_its_encryption_settings_say() -> Result<()> {
    return check_dial_rows(PeerTransport::Tcp).await;
}

/// The same table over uTP.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn utp_libtorrent_dials_as_its_encryption_settings_say() -> Result<()> {
    return check_dial_rows(PeerTransport::Utp).await;
}

/// With the default policy (`pe_enabled`), a peer that answers an MSE attempt by hanging up is
/// dialed again, without MSE, on a new connection: the first connection is the MSE attempt, the
/// second a plain handshake. `forced` does not do that (it has nothing to fall back to), which
/// this test cannot show by an absence; the first test of this file shows the policy it logs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enabled_libtorrent_retries_without_mse_when_the_mse_attempt_is_closed() -> Result<()> {
    let setup = Setup::new(TorrentVersion::V1).await?;
    let dialed = libtorrent_dials(
        &setup,
        PeerTransport::Tcp,
        DEFAULTS.options(),
        listen(None, &setup.ids),
        2,
    )
    .await?;
    let (first, second) = (&dialed.seen[0], &dialed.seen[1]);
    let context = || format!("{:#?} {:#?}", dialed.seen, dialed.report);
    ensure!((first.index, second.index) == (0, 1), "{}", context());
    ensure!(
        !first.plain_start && first.mse.is_none() && first.handshake.is_none(),
        "{}",
        context()
    );
    ensure!(
        second.plain_start && second.mse.is_none() && second.handshake.is_some(),
        "{}",
        context()
    );
    ensure!(dialed.report.mse_dials() == 1, "{}", context());
    ensure!(dialed.report.ready_connections() == 1, "{}", context());
    return Ok(());
}

/// The same when the peer answers the MSE attempt with a refusal of what libtorrent offered
/// (the peer allows plain data only, libtorrent offers RC4 alone): libtorrent, enabled, dials
/// again without MSE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enabled_libtorrent_retries_without_mse_when_the_offer_is_refused() -> Result<()> {
    let setup = Setup::new(TorrentVersion::V1).await?;
    let dialed = libtorrent_dials(
        &setup,
        PeerTransport::Tcp,
        Libtorrent {
            encryption: Some(OracleEncryption::Enabled),
            level: Some(OracleLevel::Rc4),
            prefer_rc4: false,
        }
        .options(),
        listen(Some(takes(EncryptionLevel::Plaintext, false)), &setup.ids),
        2,
    )
    .await?;
    let (first, second) = (&dialed.seen[0], &dialed.seen[1]);
    let context = || format!("{:#?} {:#?}", dialed.seen, dialed.report);
    ensure!(
        first.failure() == Some(&MseFailure::NoCommonCrypto { offered: RC4 }),
        "{}",
        context()
    );
    ensure!(
        second.plain_start && second.mse.is_none() && second.handshake.is_some(),
        "{}",
        context()
    );
    ensure!(dialed.report.mse_dials() == 1, "{}", context());
    ensure!(dialed.report.ready_connections() == 1, "{}", context());
    return Ok(());
}

/// What follows libtorrent's handshake when it dials with MSE (forced, RC4): the handshake is the
/// start of the decrypted stream, plain (`\x13BitTorrent protocol`), and the next thing is its
/// extension handshake (message id 20), since the test peer's handshake announces the extension
/// protocol. libtorrent's own log of the receiving side shows that its initial payload is
/// exactly the 68 bytes of the handshake (`len(IA) : 68`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forced_rc4_libtorrent_sends_its_plain_handshake_in_the_initial_payload() -> Result<()> {
    let setup = Setup::new(TorrentVersion::V1).await?;
    let dialed = libtorrent_dials(
        &setup,
        PeerTransport::Tcp,
        Libtorrent {
            encryption: Some(OracleEncryption::Forced),
            level: Some(OracleLevel::Rc4),
            prefer_rc4: false,
        }
        .options(),
        listen(Some(takes(EncryptionLevel::Both, true)), &setup.ids),
        1,
    )
    .await?;
    let seen = &dialed.seen[0];
    let handshake = seen.handshake.context("no handshake")?;
    ensure!(handshake.starts_with(PLAIN_HANDSHAKE_PREFIX), "{seen:#?}");
    ensure!(handshake[25] & 0x10 != 0, "libtorrent announces BEP 10");
    let next = seen.next_message.context("nothing after the handshake")?;
    ensure!(
        next[4] == 20,
        "the next message is not an extension one: {seen:#?}"
    );
    ensure!(seen.crypto() == Some(Crypto::Rc4), "{seen:#?}");
    return Ok(());
}

// -------------------------------------------------------------------------------------------
// The test peer dials libtorrent
// -------------------------------------------------------------------------------------------

/// What a test that dialed libtorrent learned.
struct DialingLibtorrent {
    seen: Seen,
    /// libtorrent took the stream key for one of its torrents.
    located: bool,
    report: PeerReport,
    /// The address libtorrent knows the test peer by.
    endpoint: String,
}

/// The test peer dials a libtorrent seeder (with `oracle` options) as `mode` says, and the
/// oracle says what it made of it: whether it found the torrent the stream key names, and how
/// the connection ended if it did not get as far as a handshake.
async fn dials_libtorrent(
    setup: &Setup,
    transport: PeerTransport,
    oracle: OracleOptions,
    mode: DialMode,
) -> Result<DialingLibtorrent> {
    let mut libtorrent = setup.seeder(transport, oracle).await?;
    let dialed = Dialed::connect(transport, libtorrent.address, mode).await?;
    let endpoint = dialed.local.to_string();
    if dialed.seen.handshake.is_some() {
        let crypto = dialed.seen.crypto();
        libtorrent
            .wait_report("the connection to be ready and flagged", |report| {
                return report.ready_connections() >= 1
                    && (crypto.is_none()
                        || report.views.iter().any(|view| view.encryption == crypto));
            })
            .await?;
    } else {
        libtorrent
            .wait_report("the end of the connection", |report| {
                return report.ended(&endpoint);
            })
            .await?;
    }
    let report = libtorrent.report.clone();
    let located = report.located(&endpoint);
    let seen = dialed.seen.clone();
    drop(dialed);
    libtorrent.shutdown().await?;
    return Ok(DialingLibtorrent {
        seen,
        located,
        report,
        endpoint,
    });
}

/// How the test peer dials one row of the table.
#[derive(Clone, Copy, Debug)]
enum Ours {
    /// An MSE handshake that offers this.
    Mse(EncryptionLevel),
    /// A plain handshake.
    Plain,
}

/// What libtorrent does with it.
enum Accepting {
    /// The MSE handshake completes with this protection of the stream.
    Mse(Crypto),
    /// The plain handshake is answered.
    Plain,
    /// The connection is closed, and libtorrent's text for it contains this.
    Closed(&'static str),
}

struct AcceptRow {
    what: &'static str,
    libtorrent: Libtorrent,
    ours: Ours,
    outcome: Accepting,
}

fn accept_rows() -> Vec<AcceptRow> {
    use Crypto::{Plaintext, Rc4};
    use EncryptionLevel as Level;
    use OracleEncryption as Policy;
    let with = |encryption, level, prefer_rc4| Libtorrent {
        encryption,
        level,
        prefer_rc4,
    };
    return vec![
        AcceptRow {
            what: "defaults: offered both, libtorrent chooses plain data (prefer_rc4 is false)",
            libtorrent: DEFAULTS,
            ours: Ours::Mse(Level::Both),
            outcome: Accepting::Mse(Plaintext),
        },
        AcceptRow {
            what: "prefer_rc4: offered both, libtorrent chooses RC4",
            libtorrent: with(None, None, true),
            ours: Ours::Mse(Level::Both),
            outcome: Accepting::Mse(Rc4),
        },
        AcceptRow {
            what: "defaults: offered RC4 alone, libtorrent takes it",
            libtorrent: DEFAULTS,
            ours: Ours::Mse(Level::Rc4),
            outcome: Accepting::Mse(Rc4),
        },
        AcceptRow {
            what: "defaults: offered plain data alone, libtorrent takes it",
            libtorrent: DEFAULTS,
            ours: Ours::Mse(Level::Plaintext),
            outcome: Accepting::Mse(Plaintext),
        },
        AcceptRow {
            what: "forced, rc4 only: offered both, it chooses RC4 whatever prefer_rc4 says",
            libtorrent: with(Some(Policy::Forced), Some(OracleLevel::Rc4), false),
            ours: Ours::Mse(Level::Both),
            outcome: Accepting::Mse(Rc4),
        },
        AcceptRow {
            what: "forced, plaintext only: offered both, it chooses plain data although prefer_rc4 is set",
            libtorrent: with(Some(Policy::Forced), Some(OracleLevel::Plaintext), true),
            ours: Ours::Mse(Level::Both),
            outcome: Accepting::Mse(Plaintext),
        },
        AcceptRow {
            what: "enabled, rc4 only: offered both, it chooses RC4",
            libtorrent: with(Some(Policy::Enabled), Some(OracleLevel::Rc4), false),
            ours: Ours::Mse(Level::Both),
            outcome: Accepting::Mse(Rc4),
        },
        AcceptRow {
            what: "forced, rc4 only: offered plain data alone, it refuses",
            libtorrent: with(Some(Policy::Forced), Some(OracleLevel::Rc4), false),
            ours: Ours::Mse(Level::Plaintext),
            outcome: Accepting::Closed("unsupported encryption mode"),
        },
        AcceptRow {
            what: "forced, plaintext only: offered RC4 alone, it refuses",
            libtorrent: with(Some(Policy::Forced), Some(OracleLevel::Plaintext), false),
            ours: Ours::Mse(Level::Rc4),
            outcome: Accepting::Closed("unsupported encryption mode"),
        },
        AcceptRow {
            what: "disabled: an MSE handshake is refused",
            libtorrent: with(Some(Policy::Disabled), None, false),
            ours: Ours::Mse(Level::Both),
            outcome: Accepting::Closed("incoming encrypted connections disabled"),
        },
        AcceptRow {
            what: "disabled: a plain handshake is answered",
            libtorrent: with(Some(Policy::Disabled), None, false),
            ours: Ours::Plain,
            outcome: Accepting::Plain,
        },
        AcceptRow {
            what: "enabled: a plain handshake is answered",
            libtorrent: DEFAULTS,
            ours: Ours::Plain,
            outcome: Accepting::Plain,
        },
        AcceptRow {
            what: "enabled, rc4 only: a plain handshake is answered (the level is about MSE only)",
            libtorrent: with(Some(Policy::Enabled), Some(OracleLevel::Rc4), false),
            ours: Ours::Plain,
            outcome: Accepting::Plain,
        },
        AcceptRow {
            what: "enabled, plaintext only: a plain handshake is answered (the level is about MSE only)",
            libtorrent: with(Some(Policy::Enabled), Some(OracleLevel::Plaintext), false),
            ours: Ours::Plain,
            outcome: Accepting::Plain,
        },
        AcceptRow {
            what: "forced: a plain handshake is refused",
            libtorrent: with(Some(Policy::Forced), None, false),
            ours: Ours::Plain,
            outcome: Accepting::Closed("incoming regular connections disabled"),
        },
    ];
}

async fn check_accept_row(setup: &Setup, transport: PeerTransport, row: &AcceptRow) -> Result<()> {
    let what = row.what;
    let id = setup.ids.v1.context("a v1 torrent")?;
    let mode = match row.ours {
        Ours::Mse(level) => DialMode::Mse {
            skey: id,
            handshake_hash: id,
            options: EncryptionOptions {
                level,
                handshake_timeout: Duration::from_secs(5),
                ..Default::default()
            },
        },
        Ours::Plain => DialMode::Plain { handshake_hash: id },
    };
    let result = dials_libtorrent(setup, transport, row.libtorrent.options(), mode)
        .await
        .with_context(|| format!("{what}: {transport:?}"))?;
    let (seen, report) = (&result.seen, &result.report);
    let context = || format!("{what}: {transport:?}: {seen:#?} {report:#?}");
    match (&row.outcome, row.ours) {
        (Accepting::Mse(crypto), Ours::Mse(level)) => {
            ensure!(seen.crypto() == Some(*crypto), "{}", context());
            ensure!(result.located, "{}", context());
            ensure!(seen.handshake_hash() == Some(id), "{}", context());
            let offered = match level {
                EncryptionLevel::Plaintext => vec![Crypto::Plaintext],
                EncryptionLevel::Rc4 => vec![Crypto::Rc4],
                EncryptionLevel::Both => vec![Crypto::Plaintext, Crypto::Rc4],
            };
            ensure!(report.received_offers()? == [offered], "{}", context());
            ensure!(
                report.selected_by_libtorrent()? == [*crypto],
                "{}",
                context()
            );
            ensure!(
                report
                    .views
                    .iter()
                    .all(|view| view.encryption.is_none() || view.encryption == Some(*crypto)),
                "{}",
                context()
            );
        }
        (Accepting::Plain, Ours::Plain) => {
            ensure!(seen.handshake_hash() == Some(id), "{}", context());
            ensure!(seen.mse.is_none() && !seen.closed_early, "{}", context());
            ensure!(report.mse_accepts() == 0, "{}", context());
            ensure!(
                report.views.iter().all(|view| view.encryption.is_none()),
                "{}",
                context()
            );
        }
        (Accepting::Closed(text), _) => {
            ensure!(seen.handshake.is_none(), "{}", context());
            ensure!(report.ready_connections() == 0, "{}", context());
            ensure!(report.disconnected_with(text), "{}", context());
        }
        _ => anyhow::bail!("a row that cannot be: {what}"),
    }
    return Ok(());
}

async fn check_accept_rows(transport: PeerTransport) -> Result<()> {
    let setup = Setup::new(TorrentVersion::V1).await?;
    for row in accept_rows() {
        check_accept_row(&setup, transport, &row).await?;
    }
    return Ok(());
}

/// What libtorrent chooses and refuses when it is dialed: over TCP.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_libtorrent_is_dialed_as_its_encryption_settings_say() -> Result<()> {
    return check_accept_rows(PeerTransport::Tcp).await;
}

/// The same table over uTP.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn utp_libtorrent_is_dialed_as_its_encryption_settings_say() -> Result<()> {
    return check_accept_rows(PeerTransport::Utp).await;
}

// -------------------------------------------------------------------------------------------
// The stream key (SKEY)
// -------------------------------------------------------------------------------------------

/// Which 20 bytes libtorrent names as the SKEY when it dials. The test peer's lookup is asked
/// about every candidate (the v1 hash, the first and the last 20 bytes of the v2 hash, 20
/// bytes of nothing), and exactly one matches: the v1 hash for a v1 torrent and for a hybrid
/// one, the first 20 bytes of the v2 hash (the truncated SHA-256) for a v2-only torrent. The
/// handshake inside carries the same 20 bytes.
async fn skey_when_libtorrent_dials(
    version: TorrentVersion,
    transport: PeerTransport,
) -> Result<()> {
    let setup = Setup::new(version).await?;
    let dialed = libtorrent_dials(
        &setup,
        transport,
        DEFAULTS.options(),
        listen(Some(EncryptionOptions::default()), &setup.ids),
        1,
    )
    .await?;
    let seen = &dialed.seen[0];
    let expected = match version {
        TorrentVersion::V2 => Candidate::V2Head,
        _ => Candidate::V1,
    };
    let context = || format!("{version:?} {transport:?}: {seen:#?}");
    let asked: Vec<Candidate> = seen.asked.iter().map(|(candidate, _)| *candidate).collect();
    let mut every: Vec<Candidate> = setup.ids.candidates().iter().map(|(c, _)| *c).collect();
    every.sort();
    let mut sorted = asked.clone();
    sorted.sort();
    ensure!(sorted == every, "{}", context());
    let matching: Vec<Candidate> = seen
        .asked
        .iter()
        .filter(|(_, matches)| *matches)
        .map(|(candidate, _)| *candidate)
        .collect();
    ensure!(matching == [expected], "{}", context());
    ensure!(
        seen.handshake_hash() == setup.ids.id_of(expected),
        "{}",
        context()
    );
    ensure!(
        seen.mse.as_ref().is_some_and(|mse| mse.is_ok()),
        "{}",
        context()
    );
    return Ok(());
}

/// Which 20-byte ids libtorrent accepts as the SKEY when it is dialed: each candidate gets its own
/// connection. A v1 torrent takes the v1 hash; a v2-only torrent the first 20 bytes of its v2
/// hash; a hybrid torrent takes both of those. The last 20 bytes of the v2 hash and 20 bytes of
/// nothing are never accepted: libtorrent hangs up ("invalid info-hash") and never reports
/// having found the torrent.
async fn skey_when_libtorrent_is_dialed(
    version: TorrentVersion,
    transport: PeerTransport,
) -> Result<()> {
    let setup = Setup::new(version).await?;
    let accepted: &[Candidate] = match version {
        TorrentVersion::V1 => &[Candidate::V1],
        TorrentVersion::V2 => &[Candidate::V2Head],
        TorrentVersion::Hybrid => &[Candidate::V1, Candidate::V2Head],
    };
    for (candidate, id) in setup.ids.candidates() {
        let result = dials_libtorrent(
            &setup,
            transport,
            DEFAULTS.options(),
            DialMode::Mse {
                skey: id,
                handshake_hash: id,
                options: EncryptionOptions::default(),
            },
        )
        .await?;
        let (seen, report) = (&result.seen, &result.report);
        let context = || format!("{version:?} {candidate:?} {transport:?}: {seen:#?} {report:#?}");
        if accepted.contains(&candidate) {
            ensure!(result.located, "{}", context());
            ensure!(seen.crypto().is_some(), "{}", context());
            ensure!(seen.handshake_hash() == Some(id), "{}", context());
        } else {
            ensure!(!result.located, "{}", context());
            ensure!(seen.crypto().is_none(), "{}", context());
            ensure!(seen.handshake.is_none(), "{}", context());
            ensure!(
                report
                    .events_of(&result.endpoint)
                    .any(|event| event.text.contains("invalid info-hash")),
                "{}",
                context()
            );
        }
    }
    return Ok(());
}

macro_rules! skey_tests {
    ($($name:ident: $version:ident, $transport:ident, $function:ident;)*) => {
        $(
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn $name() -> Result<()> {
                return $function(TorrentVersion::$version, PeerTransport::$transport).await;
            }
        )*
    };
}

skey_tests! {
    tcp_libtorrent_dials_a_v1_torrent_with_the_v1_hash_as_skey: V1, Tcp, skey_when_libtorrent_dials;
    tcp_libtorrent_dials_a_v2_torrent_with_the_truncated_v2_hash_as_skey: V2, Tcp, skey_when_libtorrent_dials;
    tcp_libtorrent_dials_a_hybrid_torrent_with_the_v1_hash_as_skey: Hybrid, Tcp, skey_when_libtorrent_dials;
    utp_libtorrent_dials_a_v1_torrent_with_the_v1_hash_as_skey: V1, Utp, skey_when_libtorrent_dials;
    utp_libtorrent_dials_a_v2_torrent_with_the_truncated_v2_hash_as_skey: V2, Utp, skey_when_libtorrent_dials;
    utp_libtorrent_dials_a_hybrid_torrent_with_the_v1_hash_as_skey: Hybrid, Utp, skey_when_libtorrent_dials;
    tcp_libtorrent_accepts_a_v1_torrent_under_the_v1_hash_only: V1, Tcp, skey_when_libtorrent_is_dialed;
    tcp_libtorrent_accepts_a_v2_torrent_under_the_truncated_v2_hash_only: V2, Tcp, skey_when_libtorrent_is_dialed;
    tcp_libtorrent_accepts_a_hybrid_torrent_under_either_hash: Hybrid, Tcp, skey_when_libtorrent_is_dialed;
    utp_libtorrent_accepts_a_v1_torrent_under_the_v1_hash_only: V1, Utp, skey_when_libtorrent_is_dialed;
    utp_libtorrent_accepts_a_v2_torrent_under_the_truncated_v2_hash_only: V2, Utp, skey_when_libtorrent_is_dialed;
    utp_libtorrent_accepts_a_hybrid_torrent_under_either_hash: Hybrid, Utp, skey_when_libtorrent_is_dialed;
}
