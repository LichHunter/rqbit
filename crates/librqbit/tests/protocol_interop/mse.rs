//! rqbit against libtorrent 2.1.2 with message stream encryption (MSE).
//!
//! A table of cases: rqbit's policy, level and `prefer_rc4` against libtorrent's, for a v1, a
//! v2-only and a hybrid torrent, with rqbit seeding or leeching and dialing or being dialed, over
//! TCP and over uTP. Each case has an expected outcome (connected, with which protection of the
//! stream, or not connected) that is derived from the protocol and from what the tests of
//! `mse_behaviour` established about libtorrent, not from what rqbit happens to do:
//!
//! - the side that dials attempts MSE first (policy `enabled` or `forced`), offering its level,
//!   and a plain connection after a failed MSE attempt when it is `enabled`; a `disabled` dialer
//!   attempts a plain connection only, a `forced` one MSE only;
//! - the side that is dialed refuses an MSE handshake when it is `disabled` and a plain one when
//!   it is `forced`; for MSE it chooses, from what was offered and what its level allows, the
//!   protection (`crypto_select`): the only one in common, or, with both, RC4 if its
//!   `prefer_rc4` is set and plain data if not; none in common refuses the handshake.
//!
//! Three things are compared for each connected case: the transfer (the dataset arrives), the
//! bytes on the wire (recorded by a raw tap in front of the side that is dialed, which reads
//! nothing of them) and libtorrent's account of the connection (`--report-peers`: its peer log
//! says what was offered and what was selected). A case that is expected not to connect waits for
//! every attempt to end, and then checks that libtorrent never completed a handshake and that
//! no payload crossed.
//!
//! These tests need rqbit's MSE support on its listener and its dialer.

use std::{
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, ListenerMode, ListenerOptions,
    ManagedTorrent, PeerConnectionOptions, Session, SessionOptions,
};
use librqbit_core::info_hash::TorrentVersion;
use mse::{Crypto, EncryptionLevel, EncryptionOptions, EncryptionPolicy};
use tempfile::TempDir;
use tokio::time::timeout;

use super::{
    Oracle, OracleEncryption, OracleLevel, OracleOptions, PeerReport, WireSource,
    bep52::{FILES, Made, Maker, content, make, verify_dataset},
    common::{DEADLINE, completed},
    mse_peer::PeerTransport,
    raw_tap::{
        PLAIN_HANDSHAKE_PREFIX, PROTOCOL_STRING, RawLink, RawTcpTap, assert_has_fixture,
        assert_lacks_fixture, assert_no_bittorrent_protocol, contains, fixture_probe,
    },
    utp_proxy::UtpProxy,
};

// -------------------------------------------------------------------------------------------
// The two sides, and what the protocol says about them
// -------------------------------------------------------------------------------------------

/// What one side is set to do. The names of libtorrent's settings are in the conversions:
/// `disabled`, `enabled` and `forced` are `Disabled`, `Enabled` and `Required`.
#[derive(Clone, Copy, Debug)]
struct Side {
    policy: EncryptionPolicy,
    level: EncryptionLevel,
    prefer_rc4: bool,
}

impl Side {
    /// rqbit's options. Everything is set, so that a change of a default does not change a case.
    fn for_rqbit(self) -> EncryptionOptions {
        return EncryptionOptions {
            policy: self.policy,
            level: self.level,
            prefer_rc4: self.prefer_rc4,
            ..Default::default()
        };
    }

    fn for_libtorrent(self) -> OracleOptions {
        return OracleOptions {
            encryption: Some(match self.policy {
                EncryptionPolicy::Disabled => OracleEncryption::Disabled,
                EncryptionPolicy::Enabled => OracleEncryption::Enabled,
                EncryptionPolicy::Required => OracleEncryption::Forced,
            }),
            encryption_level: Some(match self.level {
                EncryptionLevel::Plaintext => OracleLevel::Plaintext,
                EncryptionLevel::Rc4 => OracleLevel::Rc4,
                EncryptionLevel::Both => OracleLevel::Both,
            }),
            prefer_rc4: self.prefer_rc4,
            report_peers: true,
            ..Default::default()
        };
    }
}

/// One connection attempt of the side that dials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Attempt {
    Mse,
    Plain,
}

/// What the protocol says happens between a dialer and the side it dials.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Expected {
    /// The attempts that are made, in order: up to the one that connects, or all of them.
    attempts: Vec<Attempt>,
    /// `None`: no connection. `Some(None)`: a plain connection. `Some(Some(crypto))`: an MSE
    /// connection with this protection of the stream.
    connection: Option<Option<Crypto>>,
}

impl Expected {
    fn connects(&self) -> bool {
        return self.connection.is_some();
    }

    /// The protection of the stream, when the connection is an MSE one.
    fn crypto(&self) -> Option<Crypto> {
        return self.connection.flatten();
    }
}

/// How the side that is dialed answers an attempt: the connection it makes, if any.
fn answer(attempt: Attempt, dialer: Side, receiver: Side) -> Option<Option<Crypto>> {
    return match attempt {
        Attempt::Plain => (receiver.policy != EncryptionPolicy::Required).then_some(None),
        Attempt::Mse => {
            if receiver.policy == EncryptionPolicy::Disabled {
                return None;
            }
            let common = dialer.level.bits() & receiver.level.bits();
            return match common {
                mse::CRYPTO_PLAINTEXT => Some(Some(Crypto::Plaintext)),
                mse::CRYPTO_RC4 => Some(Some(Crypto::Rc4)),
                0 => None,
                _ => Some(Some(if receiver.prefer_rc4 {
                    Crypto::Rc4
                } else {
                    Crypto::Plaintext
                })),
            };
        }
    };
}

fn expect(dialer: Side, receiver: Side) -> Expected {
    let wanted: &[Attempt] = match dialer.policy {
        EncryptionPolicy::Disabled => &[Attempt::Plain],
        EncryptionPolicy::Enabled => &[Attempt::Mse, Attempt::Plain],
        EncryptionPolicy::Required => &[Attempt::Mse],
    };
    let mut attempts = Vec::new();
    for attempt in wanted {
        attempts.push(*attempt);
        if let Some(connection) = answer(*attempt, dialer, receiver) {
            return Expected {
                attempts,
                connection: Some(connection),
            };
        }
    }
    return Expected {
        attempts,
        connection: None,
    };
}

// -------------------------------------------------------------------------------------------
// The table
// -------------------------------------------------------------------------------------------

const fn side(policy: EncryptionPolicy, level: EncryptionLevel, prefer_rc4: bool) -> Side {
    return Side {
        policy,
        level,
        prefer_rc4,
    };
}

use EncryptionLevel::{Both, Plaintext, Rc4};
use EncryptionPolicy::{Disabled, Enabled, Required};

/// What each side of the table is set to do. rqbit's `prefer_rc4` is true by default, and
/// libtorrent's false.
const RQBIT_DEFAULTS: Side = side(Enabled, Both, true);
const LIBTORRENT_DEFAULTS: Side = side(Enabled, Both, false);

struct Row {
    what: &'static str,
    version: TorrentVersion,
    rqbit: Side,
    libtorrent: Side,
    /// Also run over uTP (only the rows that connect are).
    utp: bool,
}

fn rows() -> Vec<Row> {
    let row = |what, version, rqbit, libtorrent, utp| Row {
        what,
        version,
        rqbit,
        libtorrent,
        utp,
    };
    return vec![
        row(
            "defaults on both sides: whoever receives chooses (rqbit RC4, libtorrent plain data)",
            TorrentVersion::V1,
            RQBIT_DEFAULTS,
            LIBTORRENT_DEFAULTS,
            true,
        ),
        row(
            "libtorrent forced with RC4 only",
            TorrentVersion::V2,
            RQBIT_DEFAULTS,
            side(Required, Rc4, false),
            true,
        ),
        row(
            "libtorrent forced with plain data only",
            TorrentVersion::Hybrid,
            RQBIT_DEFAULTS,
            side(Required, Plaintext, false),
            false,
        ),
        row(
            "both forced with RC4 only",
            TorrentVersion::V1,
            side(Required, Rc4, true),
            side(Required, Rc4, false),
            false,
        ),
        row(
            "both forced with both levels, each preferring what the other does not",
            TorrentVersion::V2,
            side(Required, Both, false),
            side(Required, Both, true),
            false,
        ),
        row(
            "rqbit forced with RC4 only, libtorrent enabled with plain data only: nothing in common",
            TorrentVersion::Hybrid,
            side(Required, Rc4, true),
            side(Enabled, Plaintext, false),
            false,
        ),
        row(
            "rqbit disabled, libtorrent forced: one side refuses MSE and the other plain",
            TorrentVersion::V1,
            side(Disabled, Both, true),
            side(Required, Both, false),
            false,
        ),
        row(
            "rqbit disabled, libtorrent enabled: a plain connection",
            TorrentVersion::V2,
            side(Disabled, Both, true),
            LIBTORRENT_DEFAULTS,
            true,
        ),
        row(
            "rqbit enabled with plain data only, libtorrent disabled: a plain connection",
            TorrentVersion::Hybrid,
            side(Enabled, Plaintext, false),
            side(Disabled, Both, false),
            false,
        ),
        row(
            "enabled on both sides with nothing in common: back to a plain connection",
            TorrentVersion::V1,
            side(Enabled, Rc4, true),
            side(Enabled, Plaintext, false),
            true,
        ),
        row(
            "both prefer RC4",
            TorrentVersion::V2,
            RQBIT_DEFAULTS,
            side(Enabled, Both, true),
            false,
        ),
        row(
            "neither prefers RC4",
            TorrentVersion::Hybrid,
            side(Enabled, Both, false),
            LIBTORRENT_DEFAULTS,
            false,
        ),
    ];
}

/// Who seeds and who dials.
#[derive(Clone, Copy, Debug)]
struct Roles {
    rqbit_seeds: bool,
    rqbit_dials: bool,
}

// -------------------------------------------------------------------------------------------
// One case
// -------------------------------------------------------------------------------------------

/// An rqbit session with these encryption options, on this transport, listening on the loopback.
struct Rqbit(Arc<Session>);

impl Rqbit {
    async fn new(
        root: &Path,
        transport: PeerTransport,
        encryption: EncryptionOptions,
    ) -> Result<Self> {
        let mode = match transport {
            PeerTransport::Tcp => ListenerMode::TcpOnly,
            PeerTransport::Utp => ListenerMode::UtpOnly,
        };
        let listen_addr: SocketAddr = ([127, 0, 0, 1], 0).into();
        let session = timeout(
            DEADLINE,
            Session::new_with_opts(
                root.to_owned(),
                SessionOptions {
                    dht: None,
                    persistence: None,
                    disable_trackers: true,
                    disable_local_service_discovery: true,
                    ipv4_only: true,
                    listen: Some(ListenerOptions {
                        mode,
                        listen_addr,
                        ipv4_only: true,
                        enable_upnp_port_forwarding: false,
                        ..Default::default()
                    }),
                    connect: Some(ConnectionOptions {
                        enable_tcp: mode.tcp_enabled(),
                        peer_opts: Some(PeerConnectionOptions {
                            encryption: Some(encryption),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ),
        )
        .await
        .context("rqbit session initialization timed out")??;
        return Ok(Self(session));
    }

    async fn add(
        &self,
        made: &Made,
        seeds: bool,
        initial_peers: Option<Vec<SocketAddr>>,
    ) -> Result<Arc<ManagedTorrent>> {
        let handle = timeout(
            DEADLINE,
            self.0.add_torrent(
                AddTorrent::from_bytes(made.bytes.clone()),
                Some(AddTorrentOptions {
                    overwrite: seeds,
                    disable_trackers: true,
                    initial_peers,
                    ..Default::default()
                }),
            ),
        )
        .await
        .context("adding the torrent timed out")??
        .into_handle()
        .context("no torrent handle")?;
        if seeds {
            // Its check is done before anyone is connected to it or dialed by it, when it
            // can be waited for.
            completed(&handle).await?;
        }
        return Ok(handle);
    }

    async fn shutdown(&self) -> Result<()> {
        timeout(Duration::from_secs(5), self.0.stop())
            .await
            .context("rqbit session shutdown timed out")?;
        return Ok(());
    }
}

impl Drop for Rqbit {
    fn drop(&mut self) {
        self.0.cancellation_token().cancel();
    }
}

/// A raw tap in front of the side that is dialed, on either transport.
enum Tap {
    Tcp(RawTcpTap),
    Utp(UtpProxy),
}

impl Tap {
    async fn start(
        transport: PeerTransport,
        target: SocketAddr,
        dialer: WireSource,
    ) -> Result<Self> {
        return Ok(match transport {
            PeerTransport::Tcp => Self::Tcp(RawTcpTap::start(target, dialer).await?),
            PeerTransport::Utp => Self::Utp(UtpProxy::start(target, dialer).await?),
        });
    }

    fn address(&self) -> SocketAddr {
        return match self {
            Self::Tcp(tap) => tap.address(),
            Self::Utp(tap) => tap.address(),
        };
    }

    /// The connections that carried data, each with what was sent on it.
    fn links(&self) -> Result<Vec<RawLink>> {
        return match self {
            Self::Tcp(tap) => Ok(tap.links()),
            Self::Utp(tap) => tap.raw_links(),
        };
    }
}

/// What a case is, for a message.
fn name(row: &Row, roles: Roles, transport: PeerTransport) -> String {
    return format!(
        "{} ({:?}, {transport:?}, rqbit {} and {}; rqbit {:?} against libtorrent {:?})",
        row.what,
        row.version,
        if roles.rqbit_seeds {
            "seeds"
        } else {
            "leeches"
        },
        if roles.rqbit_dials {
            "dials"
        } else {
            "is dialed"
        },
        row.rqbit,
        row.libtorrent,
    );
}

/// The bytes of each direction of a link, named by who sent them.
struct Directions<'a> {
    dialer: &'a [u8],
    receiver: &'a [u8],
    seeder: &'a [u8],
}

fn directions(link: &RawLink, roles: Roles) -> Directions<'_> {
    // The tap is told that the dialer is `WireSource::Rqbit` when rqbit dials: `link.rqbit` is
    // what the dialer sent, and `link.oracle` what the side that was dialed sent.
    let (dialer, receiver) = (&link.rqbit[..], &link.oracle[..]);
    let (dialer, receiver) = if roles.rqbit_dials {
        (dialer, receiver)
    } else {
        (receiver, dialer)
    };
    return Directions {
        dialer,
        receiver,
        seeder: if roles.rqbit_seeds == roles.rqbit_dials {
            dialer
        } else {
            receiver
        },
    };
}

fn starts_plain(bytes: &[u8]) -> bool {
    return bytes.starts_with(PLAIN_HANDSHAKE_PREFIX);
}

/// One case of the table; the error says which case it was.
async fn run_case(row: &Row, roles: Roles, transport: PeerTransport) -> Result<()> {
    let label = name(row, roles, transport);
    return run_case_inner(row, roles, transport)
        .await
        .with_context(|| label);
}

async fn run_case_inner(row: &Row, roles: Roles, transport: PeerTransport) -> Result<()> {
    let (dialer_side, receiver_side) = if roles.rqbit_dials {
        (row.rqbit, row.libtorrent)
    } else {
        (row.libtorrent, row.rqbit)
    };
    let expected = expect(dialer_side, receiver_side);

    let root = TempDir::new()?;
    let seed_root = root.path().join("seed");
    let download_root = root.path().join("download");
    tokio::fs::create_dir_all(&download_root).await?;
    let made = make(&seed_root, row.version, Maker::Rqbit, Vec::new()).await?;
    let (rqbit_root, oracle_root, oracle_mode) = if roles.rqbit_seeds {
        (&seed_root, &download_root, "download")
    } else {
        (&download_root, &seed_root, "seed")
    };
    let session = Rqbit::new(rqbit_root, transport, row.rqbit.for_rqbit()).await?;
    let dialer = if roles.rqbit_dials {
        WireSource::Rqbit
    } else {
        WireSource::Oracle
    };
    let start_oracle = |peer| {
        return Oracle::start_with_options(
            &made.file,
            oracle_root,
            oracle_mode,
            transport.oracle_name(),
            peer,
            row.libtorrent.for_libtorrent(),
        );
    };

    let (mut oracle, tap, handle) = if roles.rqbit_dials {
        // libtorrent listens first (a seed after its check, a downloader at once).
        let oracle = start_oracle(None).await?;
        let tap = Tap::start(transport, oracle.address, dialer).await?;
        let handle = session
            .add(&made, roles.rqbit_seeds, Some(vec![tap.address()]))
            .await?;
        (oracle, tap, handle)
    } else {
        let handle = session.add(&made, roles.rqbit_seeds, None).await?;
        let listener = session.0.listen_addr().context("no rqbit listener")?;
        let tap = Tap::start(transport, listener, dialer).await?;
        let oracle = start_oracle(Some(tap.address())).await?;
        (oracle, tap, handle)
    };
    ensure!(
        oracle.info_hashes == made.hex,
        "libtorrent and rqbit disagree on the identity: {:?} against {:?}",
        oracle.info_hashes,
        made.hex
    );

    if expected.connects() {
        if roles.rqbit_seeds {
            let result = oracle.message().await?;
            ensure!(result["completed"] == true, "libtorrent failed: {result}");
        } else {
            completed(&handle).await?;
        }
        verify_dataset(&download_root, None)?;
        // The oracle's account of the connection comes on its message stream, and is only read
        // from it here: the transfer being done says nothing about whether it has arrived.
        oracle
            .wait_report("a completed handshake", |report| {
                report.ready_connections() >= 1
            })
            .await?;
        check_connected(
            &expected,
            roles,
            (row.rqbit, row.libtorrent),
            &tap,
            &oracle.report,
        )?;
    } else {
        check_not_connected(&expected, roles, &tap, &mut oracle, &handle).await?;
    }
    oracle.shutdown().await?;
    session.shutdown().await?;
    return Ok(());
}

/// A case that connects: the wire, and libtorrent's account of it, agree with the expectation.
fn check_connected(
    expected: &Expected,
    roles: Roles,
    sides: (Side, Side),
    tap: &Tap,
    report: &PeerReport,
) -> Result<()> {
    let links = tap.links()?;
    let summary = || format!("{links:?}\n{report:#?}");
    ensure!(
        links.len() == expected.attempts.len(),
        "{} attempts were expected, the tap saw {} connections: {}",
        expected.attempts.len(),
        links.len(),
        summary()
    );
    // The attempts, as they look on the wire: a plain one starts with a plain handshake. (uTP
    // links are not in the order they were made in, so they are counted, not matched.)
    let plain = links
        .iter()
        .filter(|link| starts_plain(directions(link, roles).dialer))
        .count();
    let plain_expected = expected
        .attempts
        .iter()
        .filter(|attempt| **attempt == Attempt::Plain)
        .count();
    ensure!(
        plain == plain_expected,
        "{plain_expected} plain attempts were expected: {}",
        summary()
    );

    // The connection that carried the transfer is the one with the most on it.
    let link = links
        .iter()
        .max_by_key(|link| link.rqbit.len() + link.oracle.len())
        .context("no connection")?;
    let wire = directions(link, roles);
    let payload: usize = FILES.iter().map(|(_, length, _)| length).sum();
    ensure!(
        wire.seeder.len() >= payload,
        "the seeder sent {} bytes on the connection of the transfer, the dataset is {payload}: {}",
        wire.seeder.len(),
        summary()
    );
    let data = probe_content()?;
    let probe = fixture_probe(&data)?;

    match expected.connection.context("a case that connects")? {
        None => {
            assert_no_mse_in_libtorrent_view(report)?;
            ensure!(starts_plain(wire.dialer), "{}", summary());
            ensure!(starts_plain(wire.receiver), "{}", summary());
            assert_has_fixture(wire.seeder, probe, "the seeder")?;
        }
        Some(Crypto::Rc4) => {
            for (bytes, who) in [(wire.dialer, "the dialer"), (wire.receiver, "the receiver")] {
                ensure!(!starts_plain(bytes), "{who} starts plain: {}", summary());
                assert_no_bittorrent_protocol(bytes, who)?;
                assert_lacks_fixture(bytes, probe, who)?;
            }
        }
        Some(Crypto::Plaintext) => {
            // The handshake is obfuscated and the transfer is not. The dialer's handshake may
            // be in the initial payload, which is RC4 (libtorrent does that), or follow as
            // plain data: either is the protocol. The receiver's follows its reply as plain
            // data.
            ensure!(!starts_plain(wire.dialer), "{}", summary());
            ensure!(!starts_plain(wire.receiver), "{}", summary());
            ensure!(
                contains(wire.receiver, PROTOCOL_STRING),
                "the receiver's handshake is not in the clear: {}",
                summary()
            );
            assert_has_fixture(wire.seeder, probe, "the seeder")?;
        }
    }
    check_libtorrent_view(expected, roles, sides, report)
        .with_context(|| format!("libtorrent's account: {report:#?}"))?;
    return Ok(());
}

/// The protections a level offers, in the order libtorrent logs them.
fn offered_by(level: EncryptionLevel) -> Vec<Crypto> {
    return match level {
        Plaintext => vec![Crypto::Plaintext],
        Rc4 => vec![Crypto::Rc4],
        Both => vec![Crypto::Plaintext, Crypto::Rc4],
    };
}

/// A piece of the dataset to look for on the wire: from its biggest file.
fn probe_content() -> Result<Vec<u8>> {
    let (length, seed) = FILES
        .iter()
        .map(|(_, length, seed)| (*length, *seed))
        .max()
        .context("no files")?;
    return Ok(content(length, seed));
}

/// libtorrent's account of a connection agrees with the expectation (the log lines are there
/// whatever the speed of the transfer; `peer_info` flags are checked when the oracle looked).
fn check_libtorrent_view(
    expected: &Expected,
    roles: Roles,
    sides: (Side, Side),
    report: &PeerReport,
) -> Result<()> {
    let (rqbit, libtorrent) = sides;
    let crypto = expected.crypto();
    let mse_attempts = expected
        .attempts
        .iter()
        .filter(|attempt| **attempt == Attempt::Mse)
        .count();
    ensure!(
        report.ready_connections() == 1,
        "libtorrent completed {} handshakes",
        report.ready_connections()
    );
    ensure!(
        report
            .views
            .iter()
            .all(|view| view.encryption.is_none() || view.encryption == crypto),
        "a flag of libtorrent's that is not the expected protection"
    );
    if roles.rqbit_dials {
        // libtorrent received. Every MSE attempt that reached it began a handshake; the one that
        // connected is the last, and is the only one that got a `crypto_select`.
        let selected = report.selected_by_libtorrent()?;
        ensure!(
            selected == crypto.into_iter().collect::<Vec<_>>(),
            "libtorrent selected {selected:?}"
        );
        if crypto.is_some() {
            ensure!(
                report.mse_accepts() == mse_attempts,
                "libtorrent took {} MSE connections, {mse_attempts} expected",
                report.mse_accepts()
            );
            // What rqbit offered is its level, whatever it was going to be chosen.
            let offers = report.received_offers()?;
            ensure!(
                offers == [offered_by(rqbit.level)],
                "what libtorrent was offered: {offers:?}"
            );
        }
    } else {
        // libtorrent dialed: what it offered is its level; the peer's choice is what it logs.
        let selected = report.selected_by_peer()?;
        ensure!(
            selected == crypto.into_iter().collect::<Vec<_>>(),
            "the peer selected {selected:?} for libtorrent"
        );
        ensure!(
            report.mse_dials() == mse_attempts,
            "libtorrent dialed {} MSE connections, {mse_attempts} expected",
            report.mse_dials()
        );
        // libtorrent logs its offer when it sends it, and that is after the peer's half of the
        // key exchange: a peer that refuses MSE at once (`Disabled`) never gets an offer.
        let offers_made = if rqbit.policy == EncryptionPolicy::Disabled {
            0
        } else {
            mse_attempts
        };
        ensure!(
            report.offered_by_libtorrent() == vec![libtorrent.level.bits(); offers_made],
            "libtorrent offered {:?}",
            report.offered_by_libtorrent()
        );
    }
    return Ok(());
}

fn assert_no_mse_in_libtorrent_view(report: &PeerReport) -> Result<()> {
    ensure!(
        report.views.iter().all(|view| view.encryption.is_none()),
        "libtorrent flags a plain connection as encrypted: {report:#?}"
    );
    return Ok(());
}

/// A case that does not connect: every attempt ends, libtorrent completes no handshake, and
/// nothing of the dataset crosses.
async fn check_not_connected(
    expected: &Expected,
    roles: Roles,
    tap: &Tap,
    oracle: &mut Oracle,
    handle: &ManagedTorrent,
) -> Result<()> {
    let attempts = expected.attempts.len();
    match tap {
        Tap::Tcp(tap) => {
            tap.wait_until("every attempt to have ended", |links| {
                return links.len() >= attempts
                    && links
                        .iter()
                        .all(|link| link.rqbit_closed && link.oracle_closed);
            })
            .await?;
        }
        // uTP links are not told apart by what ends them: libtorrent's own account is what is
        // waited for.
        Tap::Utp(_) => bail!("a case that does not connect is not run over uTP"),
    }
    oracle
        .wait_report("libtorrent to have seen the attempts end", |report| {
            return report.disconnects().count() >= 1;
        })
        .await?;
    let links = tap.links()?;
    let report = &oracle.report;
    let summary = || format!("{links:?}\n{report:#?}");
    ensure!(
        links.len() == attempts,
        "{attempts} attempts were expected, the tap saw {} connections: {}",
        links.len(),
        summary()
    );
    ensure!(report.ready_connections() == 0, "{}", summary());
    ensure!(
        handle.stats().progress_bytes == 0 || roles.rqbit_seeds,
        "rqbit got data: {}",
        summary()
    );
    let data = probe_content()?;
    let probe = fixture_probe(&data)?;
    for link in &links {
        assert_lacks_fixture(&link.rqbit, probe, "one side")?;
        assert_lacks_fixture(&link.oracle, probe, "the other side")?;
    }
    // The attempts, as they look on the wire.
    let plain = links
        .iter()
        .filter(|link| starts_plain(directions(link, roles).dialer))
        .count();
    let plain_expected = expected
        .attempts
        .iter()
        .filter(|attempt| **attempt == Attempt::Plain)
        .count();
    ensure!(plain == plain_expected, "{}", summary());
    return Ok(());
}

/// Every row that applies to the transport, with the failures gathered: a case that fails does
/// not hide the ones after it.
async fn run_rows(roles: Roles, transport: PeerTransport) -> Result<()> {
    let started = Instant::now();
    let mut failures = Vec::new();
    let mut ran = 0;
    for row in rows() {
        let dialer = if roles.rqbit_dials {
            row.rqbit
        } else {
            row.libtorrent
        };
        let receiver = if roles.rqbit_dials {
            row.libtorrent
        } else {
            row.rqbit
        };
        let connects = expect(dialer, receiver).connects();
        if transport == PeerTransport::Utp && !(row.utp && connects) {
            continue;
        }
        ran += 1;
        if let Err(error) = run_case(&row, roles, transport).await {
            failures.push(format!("{error:#}"));
        }
    }
    ensure!(ran > 0, "no case ran");
    ensure!(
        failures.is_empty(),
        "{} of {ran} cases failed (after {:?}):\n{}",
        failures.len(),
        started.elapsed(),
        failures.join("\n\n")
    );
    return Ok(());
}

macro_rules! table_tests {
    ($($name:ident: $seeds:expr, $dials:expr, $transport:ident;)*) => {
        $(
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn $name() -> Result<()> {
                return run_rows(
                    Roles { rqbit_seeds: $seeds, rqbit_dials: $dials },
                    PeerTransport::$transport,
                )
                .await;
            }
        )*
    };
}

table_tests! {
    tcp_rqbit_leeches_from_libtorrent_and_dials_it: false, true, Tcp;
    tcp_rqbit_leeches_from_libtorrent_and_is_dialed: false, false, Tcp;
    tcp_rqbit_seeds_to_libtorrent_and_dials_it: true, true, Tcp;
    tcp_rqbit_seeds_to_libtorrent_and_is_dialed: true, false, Tcp;
    utp_rqbit_leeches_from_libtorrent_and_dials_it: false, true, Utp;
    utp_rqbit_leeches_from_libtorrent_and_is_dialed: false, false, Utp;
    utp_rqbit_seeds_to_libtorrent_and_dials_it: true, true, Utp;
    utp_rqbit_seeds_to_libtorrent_and_is_dialed: true, false, Utp;
}
