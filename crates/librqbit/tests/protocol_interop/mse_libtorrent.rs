//! What libtorrent 2.1.2 does about message stream encryption (MSE), found out with the oracle
//! and asserted here, so that rqbit's behaviour is compared with libtorrent's and not with what
//! we believe it is.
//!
//! This file needs no MSE support in rqbit: the peers are libtorrent itself and, in the tests
//! that follow the settings tests, a peer made of `librqbit-mse`.

use anyhow::{Context, Result, ensure};
use librqbit_protocol_test_support::fixtures::TorrentFixture;
use tempfile::TempDir;

use super::{
    Oracle, OracleEncryption, OracleLevel, OracleOptions, WireSource,
    raw_tap::{
        PROTOCOL_STRING, RawLink, RawTcpTap, assert_has_fixture, assert_lacks_fixture,
        assert_no_bittorrent_protocol, assert_starts_with_plain_handshake, contains, fixture_probe,
    },
    utp_proxy::UtpProxy,
};

/// A small torrent on disk for an oracle to seed and another to download.
struct Files {
    fixture: TorrentFixture,
    root: TempDir,
    /// `tcp` or `utp`: the only transport the oracles of these files use.
    transport: &'static str,
}

impl Files {
    fn new(name: &str) -> Result<Self> {
        return Self::on(name, "tcp");
    }

    fn on(name: &str, transport: &'static str) -> Result<Self> {
        let fixture = TorrentFixture::single_file(name, 61, 48 * 1024 + 5, 16 * 1024)?;
        let root = TempDir::new()?;
        fixture.write_seed(&root.path().join("seed"))?;
        std::fs::create_dir_all(root.path().join("download"))?;
        std::fs::write(root.path().join("t.torrent"), &fixture.metainfo)?;
        return Ok(Self {
            fixture,
            root,
            transport,
        });
    }

    fn torrent(&self) -> std::path::PathBuf {
        return self.root.path().join("t.torrent");
    }

    async fn seeder(&self, options: OracleOptions) -> Result<Oracle> {
        return Oracle::start_with_options(
            &self.torrent(),
            &self.root.path().join("seed"),
            "seed",
            self.transport,
            None,
            options,
        )
        .await;
    }

    async fn downloader(&self, seeder: &Oracle, options: OracleOptions) -> Result<Oracle> {
        return self.downloader_via(seeder.address, options).await;
    }

    /// A downloader that dials `address` (the seeder's, or a relay's in front of it).
    async fn downloader_via(
        &self,
        address: std::net::SocketAddr,
        options: OracleOptions,
    ) -> Result<Oracle> {
        return Oracle::start_with_options(
            &self.torrent(),
            &self.root.path().join("download"),
            "download",
            self.transport,
            Some(address),
            options,
        )
        .await;
    }

    fn verify_download(&self) -> Result<()> {
        let path = self.root.path().join("download").join(&self.fixture.name);
        return self
            .fixture
            .verify(&std::fs::read(&path).with_context(|| format!("read {}", path.display()))?);
    }
}

/// What a raw tap records of a transfer between two libtorrents, the downloader dialing the
/// seeder through the tap: the one connection it made, and a piece of the content to look for.
///
/// The tap is told that the dialer is `WireSource::Oracle`, so `link.oracle` is what the
/// downloader sent and `link.rqbit` (the name is the tap's, not a claim about who it is) what the
/// seeder sent.
async fn libtorrent_transfer_through_tap(
    files: &Files,
    seeder_options: OracleOptions,
    downloader_options: OracleOptions,
) -> Result<(RawLink, Vec<u8>)> {
    let seeder = files.seeder(seeder_options).await?;
    let (address, tcp_tap, utp_tap) = if files.transport == "tcp" {
        let tap = RawTcpTap::start(seeder.address, WireSource::Oracle).await?;
        (tap.address(), Some(tap), None)
    } else {
        let tap = UtpProxy::start(seeder.address, WireSource::Oracle).await?;
        (tap.address(), None, Some(tap))
    };
    let mut downloader = files.downloader_via(address, downloader_options).await?;
    let completed = downloader.message().await?;
    ensure!(completed["completed"] == true, "{completed}");
    files.verify_download()?;
    let links = match (&tcp_tap, &utp_tap) {
        (Some(tap), _) => tap.links(),
        (_, Some(tap)) => tap.raw_links()?,
        _ => unreachable!(),
    };
    downloader.shutdown().await?;
    seeder.shutdown().await?;
    ensure!(
        links.len() == 1,
        "one connection expected, the tap saw {links:?}"
    );
    let probe = fixture_probe(&files.fixture.content)?.to_vec();
    return Ok((links.into_iter().next().unwrap(), probe));
}

/// The wire of a transfer between two libtorrents that use no MSE (`--plaintext`): both sides
/// start with a plain handshake, and the payload is visible. This is what the other wire tests
/// are compared with, and it shows that the tap and its assertions can tell the two apart.
async fn wire_of_a_plain_transfer(transport: &'static str) -> Result<()> {
    let files = Files::on("wire-plain.bin", transport)?;
    let plain = || OracleOptions {
        plaintext: true,
        ..Default::default()
    };
    let (link, probe) = libtorrent_transfer_through_tap(&files, plain(), plain()).await?;
    assert_starts_with_plain_handshake(&link.oracle, "the downloader")?;
    assert_starts_with_plain_handshake(&link.rqbit, "the seeder")?;
    assert_has_fixture(&link.rqbit, &probe, "the seeder")?;
    ensure!(
        assert_no_bittorrent_protocol(&link.oracle, "the downloader").is_err(),
        "a plain handshake is not detected as one"
    );
    return Ok(());
}

/// `--encryption forced --encryption-level rc4` on both sides: no `BitTorrent protocol` in either
/// direction, and no payload in the clear.
async fn wire_of_an_rc4_transfer(transport: &'static str) -> Result<()> {
    let files = Files::on("wire-rc4.bin", transport)?;
    let rc4 = || OracleOptions {
        encryption: Some(OracleEncryption::Forced),
        encryption_level: Some(OracleLevel::Rc4),
        ..Default::default()
    };
    let (link, probe) = libtorrent_transfer_through_tap(&files, rc4(), rc4()).await?;
    for (bytes, who) in [
        (&link.oracle, "the downloader"),
        (&link.rqbit, "the seeder"),
    ] {
        assert_no_bittorrent_protocol(bytes, who)?;
        assert_lacks_fixture(bytes, &probe, who)?;
    }
    ensure!(
        assert_starts_with_plain_handshake(&link.oracle, "the downloader").is_err(),
        "an obfuscated start is taken for a plain handshake"
    );
    return Ok(());
}

/// `--encryption forced --encryption-level plaintext`: the handshake is obfuscated and the
/// transfer is not. The initiator's handshake travels in the MSE initial payload, which is
/// RC4 even when the payload after it is plain, so it is not visible; the receiver's handshake is
/// sent after its MSE reply, as plain data, and is, and so is the payload.
async fn wire_of_a_plaintext_level_transfer(transport: &'static str) -> Result<()> {
    let files = Files::on("wire-plaintext-level.bin", transport)?;
    let level = || OracleOptions {
        encryption: Some(OracleEncryption::Forced),
        encryption_level: Some(OracleLevel::Plaintext),
        ..Default::default()
    };
    let (link, probe) = libtorrent_transfer_through_tap(&files, level(), level()).await?;
    assert_no_bittorrent_protocol(&link.oracle, "the downloader")?;
    ensure!(
        contains(&link.rqbit, PROTOCOL_STRING),
        "the seeder's plain handshake is not on the wire: {link:?}"
    );
    assert_has_fixture(&link.rqbit, &probe, "the seeder")?;
    ensure!(
        assert_starts_with_plain_handshake(&link.rqbit, "the seeder").is_err(),
        "the seeder's stream starts with its MSE reply, not with a handshake"
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_tap_shows_a_plain_transfer_between_libtorrents() -> Result<()> {
    return wire_of_a_plain_transfer("tcp").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn utp_tap_shows_a_plain_transfer_between_libtorrents() -> Result<()> {
    return wire_of_a_plain_transfer("utp").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_tap_shows_no_handshake_and_no_payload_in_an_rc4_transfer() -> Result<()> {
    return wire_of_an_rc4_transfer("tcp").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn utp_tap_shows_no_handshake_and_no_payload_in_an_rc4_transfer() -> Result<()> {
    return wire_of_an_rc4_transfer("utp").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_tap_shows_the_payload_after_an_obfuscated_handshake_at_plaintext_level() -> Result<()>
{
    return wire_of_a_plaintext_level_transfer("tcp").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn utp_tap_shows_the_payload_after_an_obfuscated_handshake_at_plaintext_level() -> Result<()>
{
    return wire_of_a_plaintext_level_transfer("utp").await;
}

/// Every value of `--encryption`, `--encryption-level` and `--prefer-rc4` reaches libtorrent's
/// settings: the oracle reads them back from the session and `Oracle::start_with_options` checks
/// them against the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oracle_applies_each_encryption_option() -> Result<()> {
    let files = Files::new("options.bin")?;
    for (encryption, level, prefer_rc4) in [
        (OracleEncryption::Disabled, OracleLevel::Plaintext, false),
        (OracleEncryption::Enabled, OracleLevel::Rc4, true),
        (OracleEncryption::Forced, OracleLevel::Both, false),
    ] {
        let oracle = files
            .seeder(OracleOptions {
                encryption: Some(encryption),
                encryption_level: Some(level),
                prefer_rc4,
                ..Default::default()
            })
            .await?;
        oracle.shutdown().await?;
    }
    // Left out, libtorrent's own defaults are what runs.
    files
        .seeder(OracleOptions::default())
        .await?
        .shutdown()
        .await?;
    return Ok(());
}

/// The oracle options are applied and echoed, and `--report-peers` gives libtorrent's own
/// account of an MSE connection: what the initiator offered, what the receiver chose, and the
/// `rc4_encrypted` flag of its `peer_info` on both sides.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oracle_reports_an_rc4_connection_from_both_sides() -> Result<()> {
    let files = Files::new("report-rc4.bin")?;
    let mut seeder = files
        .seeder(OracleOptions {
            encryption: Some(OracleEncryption::Forced),
            encryption_level: Some(OracleLevel::Rc4),
            report_peers: true,
            ..Default::default()
        })
        .await?;
    let mut downloader = files
        .downloader(
            &seeder,
            OracleOptions {
                report_peers: true,
                ..Default::default()
            },
        )
        .await?;
    downloader
        .wait_report("a connection that is ready", |report| {
            return report.ready_connections() == 1
                && !report.selected_by_peer().unwrap_or_default().is_empty();
        })
        .await?;
    seeder
        .wait_report("a connection that is ready", |report| {
            return report.ready_connections() == 1
                && !report
                    .selected_by_libtorrent()
                    .unwrap_or_default()
                    .is_empty();
        })
        .await?;

    // The dialer (libtorrent's defaults: enabled, both, prefer_rc4 false) started one MSE
    // handshake; the receiver (forced, rc4 only) was offered both and chose RC4.
    let dialer = &downloader.report;
    ensure!(dialer.mse_dials() == 1, "{dialer:#?}");
    ensure!(
        dialer.selected_by_peer()? == [mse::Crypto::Rc4],
        "{dialer:#?}"
    );
    ensure!(dialer.views.iter().all(|view| view.outgoing), "{dialer:#?}");
    let receiver = &seeder.report;
    ensure!(receiver.mse_accepts() == 1, "{receiver:#?}");
    ensure!(
        receiver.received_offers()? == [vec![mse::Crypto::Plaintext, mse::Crypto::Rc4]],
        "{receiver:#?}"
    );
    ensure!(
        receiver.selected_by_libtorrent()? == [mse::Crypto::Rc4],
        "{receiver:#?}"
    );
    // What libtorrent sends as the initial payload of its MSE handshake is its BitTorrent
    // handshake, 68 bytes: the handshake costs no round trip of its own.
    ensure!(receiver.initial_payload_lengths()? == [68], "{receiver:#?}");
    ensure!(
        receiver.views.iter().all(|view| !view.outgoing),
        "{receiver:#?}"
    );
    // Whatever the oracle saw of the connection's flags (a look can miss a short connection, so
    // this is a check of what was seen, not of having seen it) agrees: RC4 or not yet flagged.
    ensure!(
        dialer
            .views
            .iter()
            .chain(&receiver.views)
            .all(|view| view.encryption != Some(mse::Crypto::Plaintext)),
        "{dialer:#?} {receiver:#?}"
    );

    let completed = downloader.message().await?;
    ensure!(completed["completed"] == true, "{completed}");
    files.verify_download()?;
    downloader.shutdown().await?;
    seeder.shutdown().await?;
    return Ok(());
}

/// `--plaintext` is `--encryption disabled`: no MSE on either side, and libtorrent's
/// `peer_info` says so (neither encryption flag).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oracle_reports_a_plain_connection_without_mse_flags() -> Result<()> {
    let files = Files::new("report-plain.bin")?;
    let mut seeder = files
        .seeder(OracleOptions {
            plaintext: true,
            report_peers: true,
            ..Default::default()
        })
        .await?;
    let mut downloader = files
        .downloader(
            &seeder,
            OracleOptions {
                encryption: Some(OracleEncryption::Disabled),
                report_peers: true,
                ..Default::default()
            },
        )
        .await?;
    for oracle in [&mut downloader, &mut seeder] {
        oracle
            .wait_report("a plain connection that is ready", |report| {
                return report.ready_connections() == 1;
            })
            .await?;
    }
    for oracle in [&downloader, &seeder] {
        let report = &oracle.report;
        ensure!(
            report.mse_dials() == 0 && report.mse_accepts() == 0,
            "{report:#?}"
        );
        // No flag of either kind, in any look the oracle took.
        ensure!(
            report.views.iter().all(|view| view.encryption.is_none()),
            "{report:#?}"
        );
    }
    let completed = downloader.message().await?;
    ensure!(completed["completed"] == true, "{completed}");
    files.verify_download()?;
    downloader.shutdown().await?;
    seeder.shutdown().await?;
    return Ok(());
}

/// A forced dialer against a receiver that does not take MSE: libtorrent says why it hung up
/// ("incoming encrypted connections disabled"), and no connection is established.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oracle_reports_why_it_refused_an_mse_connection() -> Result<()> {
    let files = Files::new("report-refused.bin")?;
    let mut seeder = files
        .seeder(OracleOptions {
            encryption: Some(OracleEncryption::Disabled),
            report_peers: true,
            ..Default::default()
        })
        .await?;
    let mut downloader = files
        .downloader(
            &seeder,
            OracleOptions {
                encryption: Some(OracleEncryption::Forced),
                report_peers: true,
                ..Default::default()
            },
        )
        .await?;
    seeder
        .wait_report("the refusal of the MSE connection", |report| {
            return report.disconnected_with("incoming encrypted connections disabled");
        })
        .await?;
    downloader
        .wait_report("the end of its connection", |report| {
            return report.disconnects().next().is_some();
        })
        .await?;
    ensure!(
        seeder.report.established().next().is_none()
            && downloader.report.established().next().is_none(),
        "{:#?} {:#?}",
        seeder.report,
        downloader.report
    );
    ensure!(
        downloader.report.mse_dials() == 1,
        "{:#?}",
        downloader.report
    );
    // libtorrent's error code 77 is "incoming encrypted connections disabled"; the dialer's
    // events are all about the receiver's address.
    ensure!(
        seeder
            .report
            .disconnects()
            .any(|event| event.error_code == Some(77)),
        "{:#?}",
        seeder.report
    );
    let seeder_address = seeder.address.to_string();
    ensure!(
        downloader
            .report
            .events
            .iter()
            .all(|event| event.endpoint == seeder_address),
        "{:#?}",
        downloader.report
    );
    downloader.shutdown().await?;
    seeder.shutdown().await?;
    return Ok(());
}
