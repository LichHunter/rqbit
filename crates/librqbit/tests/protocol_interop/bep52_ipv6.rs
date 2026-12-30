//! BEP 52 over IPv6 against libtorrent 2.1.2 (slice 9b).
//!
//! The same transfers as the IPv4 TCP ones, with rqbit, the recording relay and libtorrent all
//! on the IPv6 loopback `[::1]`. The relay records each connection, so the handshakes (which
//! info hash, the v2 bit) are evidence on the wire, and rqbit's own peer snapshots show that
//! the connection is v2 and that its peer is an IPv6 address.
//!
//! BEP 6 defines the allowed-fast set from the peer's IPv4 address only: over IPv6 nobody sends
//! an `AllowedFast` set, while Fast itself is still negotiated.
//!
//! The last test is the oracle's own argument validation for IPv6: only `[::1]`, and only with
//! the features that have been proven safe on it.

use std::{net::SocketAddr, process::Stdio, time::Duration};

use anyhow::{Context, Result, ensure};
use librqbit_core::info_hash::TorrentVersion;
use librqbit_protocol_test_support::fixtures::TorrentFixture;
use tempfile::TempDir;
use tokio::{net::TcpListener, process::Command, time::timeout};

use super::{
    Case, Hashes, ID_ALLOWED_FAST, Magnet, Maker, Outcome, Transport, allowed_fast_sent, count,
    handshake_of, libtorrent_resolves_from_rqbit, rqbit_resolves_from_libtorrent, summary,
    transfer,
};
use crate::common::DEADLINE;

/// `HaveAll`: what a Fast-capable seeder sends instead of a bitfield.
const ID_HAVE_ALL: u8 = 14;

impl Outcome {
    /// Every peer rqbit saw is on an IPv6 address.
    fn assert_ipv6_peers(&self) -> Result<()> {
        ensure!(!self.watch.last.is_empty(), "rqbit saw no peer");
        for address in self.watch.last.keys() {
            let parsed: SocketAddr = address.parse()?;
            ensure!(parsed.is_ipv6(), "rqbit's peer {address} is not IPv6");
        }
        return Ok(());
    }

    /// Fast was negotiated on every link, and rqbit sent no allowed-fast set: BEP 6 only has one
    /// for IPv4 peers.
    ///
    /// libtorrent 2.1.2 does send one to an IPv6 peer (found on the wire: 5 pieces), against the
    /// letter of BEP 6. That is not rqbit's to fix, and rqbit has to take it in stride: the
    /// transfer completed. So what libtorrent sends is only reported.
    fn assert_fast_without_allowed_fast(&self, case: Case) -> Result<()> {
        let describe = summary(&self.links);
        ensure!(!self.links.is_empty(), "no link was recorded");
        let mut have_all = 0;
        let mut libtorrent_sent = 0;
        for link in &self.links {
            for (who, direction) in [("rqbit", &link.rqbit), ("libtorrent", &link.oracle)] {
                let (_, reserved) = handshake_of(direction)?;
                ensure!(
                    reserved[7] & 4 != 0,
                    "{who} did not advertise Fast: {describe}"
                );
            }
            let sent = allowed_fast_sent(&link.rqbit)?;
            ensure!(
                sent.is_empty() && count(&link.rqbit, ID_ALLOWED_FAST) == 0,
                "rqbit sent the allowed-fast set {sent:?} over IPv6: {describe}"
            );
            libtorrent_sent += count(&link.oracle, ID_ALLOWED_FAST);
            have_all += count(&link.rqbit, ID_HAVE_ALL);
        }
        eprintln!("libtorrent sent {libtorrent_sent} AllowedFast frames over IPv6");
        // Fast was in use, not only advertised: a seeding rqbit says `HaveAll`.
        if !case.rqbit_downloads {
            ensure!(have_all > 0, "rqbit seeded without HaveAll: {describe}");
        }
        return Ok(());
    }
}

macro_rules! ipv6_transfer_tests {
    ($($name:ident: $version:ident, $maker:ident, $down:expr, $dial:expr;)*) => {
        $(
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn $name() -> Result<()> {
                let case = Case {
                    version: TorrentVersion::$version,
                    maker: Maker::$maker,
                    rqbit_downloads: $down,
                    rqbit_dials: $dial,
                    fast: false,
                    transport: Transport::TcpV6,
                };
                let outcome = transfer(case).await?;
                eprintln!("{case:?}: {}; watch={:?}", summary(&outcome.links), outcome.watch);
                outcome.assert_connection(case)?;
                outcome.assert_ipv6_peers()?;
                return Ok(());
            }
        )*
    };
}

ipv6_transfer_tests! {
    ipv6_v2_rqbit_torrent_rqbit_downloads_from_libtorrent: V2, Rqbit, true, true;
    ipv6_v2_rqbit_torrent_libtorrent_downloads_from_rqbit: V2, Rqbit, false, false;
    ipv6_v2_libtorrent_torrent_rqbit_downloads_from_libtorrent: V2, Libtorrent, true, true;
    ipv6_v2_libtorrent_torrent_libtorrent_downloads_from_rqbit: V2, Libtorrent, false, false;
    ipv6_v2_libtorrent_dials_rqbit_downloader: V2, Libtorrent, true, false;
    ipv6_v2_rqbit_dials_libtorrent_downloader: V2, Libtorrent, false, true;
    ipv6_hybrid_rqbit_torrent_rqbit_downloads_from_libtorrent: Hybrid, Rqbit, true, true;
    ipv6_hybrid_rqbit_torrent_libtorrent_downloads_from_rqbit: Hybrid, Rqbit, false, false;
    ipv6_hybrid_libtorrent_torrent_rqbit_downloads_from_libtorrent: Hybrid, Libtorrent, true, true;
    ipv6_hybrid_libtorrent_torrent_libtorrent_downloads_from_rqbit: Hybrid, Libtorrent, false, false;
    ipv6_hybrid_libtorrent_dials_rqbit_downloader: Hybrid, Libtorrent, true, false;
    ipv6_hybrid_rqbit_dials_libtorrent_downloader: Hybrid, Libtorrent, false, true;
}

macro_rules! ipv6_fast_tests {
    ($($name:ident: $version:ident, $down:expr, $dial:expr;)*) => {
        $(
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn $name() -> Result<()> {
                let case = Case {
                    version: TorrentVersion::$version,
                    maker: Maker::Rqbit,
                    rqbit_downloads: $down,
                    rqbit_dials: $dial,
                    fast: true,
                    transport: Transport::TcpV6,
                };
                let outcome = transfer(case).await?;
                outcome.assert_connection(case)?;
                outcome.assert_ipv6_peers()?;
                outcome.assert_fast_without_allowed_fast(case)?;
                return Ok(());
            }
        )*
    };
}

ipv6_fast_tests! {
    ipv6_v2_fast_rqbit_downloads_from_libtorrent: V2, true, true;
    ipv6_v2_fast_libtorrent_downloads_from_rqbit: V2, false, false;
    ipv6_hybrid_fast_libtorrent_dials_and_rqbit_downloads: Hybrid, true, false;
    ipv6_hybrid_fast_libtorrent_dials_and_downloads: Hybrid, false, false;
    ipv6_hybrid_fast_rqbit_dials_and_uploads: Hybrid, false, true;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_v2_rqbit_resolves_a_btmh_magnet_from_libtorrent() -> Result<()> {
    return rqbit_resolves_from_libtorrent(TorrentVersion::V2, Magnet::Btmh, Transport::TcpV6)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_hybrid_rqbit_resolves_a_btmh_magnet_from_libtorrent() -> Result<()> {
    return rqbit_resolves_from_libtorrent(TorrentVersion::Hybrid, Magnet::Btmh, Transport::TcpV6)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_hybrid_rqbit_resolves_a_v1_magnet_then_gets_layers_over_an_upgraded_connection()
-> Result<()> {
    return rqbit_resolves_from_libtorrent(TorrentVersion::Hybrid, Magnet::Btih, Transport::TcpV6)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_v2_libtorrent_resolves_from_rqbit_by_its_v2_hash() -> Result<()> {
    return libtorrent_resolves_from_rqbit(TorrentVersion::V2, Hashes::V2Only, Transport::TcpV6)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_hybrid_libtorrent_resolves_from_rqbit_by_both_hashes() -> Result<()> {
    return libtorrent_resolves_from_rqbit(TorrentVersion::Hybrid, Hashes::Both, Transport::TcpV6)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_hybrid_libtorrent_resolves_from_rqbit_by_its_v2_hash() -> Result<()> {
    return libtorrent_resolves_from_rqbit(
        TorrentVersion::Hybrid,
        Hashes::V2Only,
        Transport::TcpV6,
    )
    .await;
}

// -------------------------------------------------------------------------------------------
// The oracle's own argument validation for IPv6
// -------------------------------------------------------------------------------------------

/// Run the oracle with `arguments` and expect it to refuse before it listens: an error with
/// `phrase`, no output.
async fn rejected(
    python: &std::ffi::OsStr,
    script: &std::path::Path,
    arguments: &[&str],
    phrase: &str,
) -> Result<()> {
    let result = timeout(
        DEADLINE,
        Command::new(python)
            .arg(script)
            .args(arguments)
            .args(["--timeout", "5"])
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .context("oracle argument validation timed out")??;
    let error = String::from_utf8_lossy(&result.stderr);
    ensure!(
        !result.status.success() && result.stdout.is_empty(),
        "oracle accepted {arguments:?}: {}",
        String::from_utf8_lossy(&result.stdout)
    );
    ensure!(
        error.contains(phrase),
        "{arguments:?} failed for another reason than {phrase:?}: {error}"
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oracle_accepts_only_the_ipv6_loopback_and_only_where_it_is_proven() -> Result<()> {
    let python = std::env::var_os("RQBIT_ORACLE_PYTHON")
        .context("set RQBIT_ORACLE_PYTHON to the pinned protocol-oracle.nix interpreter")?;
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/protocol_oracle.py");
    let directory = TempDir::new()?;
    let fixture = TorrentFixture::single_file("ipv6-args.bin", 0x1606, 16384, 16384)?;
    fixture.write_seed(directory.path())?;
    let torrent = directory.path().join("ipv6.torrent");
    tokio::fs::write(&torrent, &fixture.metainfo).await?;
    let torrent = torrent.to_string_lossy().into_owned();
    let root = directory.path().to_string_lossy().into_owned();
    let base = ["--torrent", torrent.as_str(), "--root", root.as_str()];

    // Canaries: a rejected run must not touch an explicit peer, on either family.
    let canary_v6 = TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).await?;
    let canary_v4 = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let peer_v6 = canary_v6.local_addr()?.to_string();
    let peer_v4 = canary_v4.local_addr()?.to_string();

    // Every address that is not exactly the IPv6 loopback, and every malformed spelling.
    for peer in [
        "[::2]:6881",
        "[::]:6881",
        "[fe80::1]:6881",
        "[fe80::1%lo]:6881",
        "[::1%lo]:6881",
        "[::1%1]:6881",
        "[2001:db8::1]:6881",
        "[::ffff:127.0.0.1]:6881",
        "[::ffff:7f00:1]:6881",
        "[::127.0.0.1]:6881",
        "[localhost]:6881",
        "[127.0.0.1]:6881",
        "::1:6881",
        "::1",
        "[::1]",
        "[::1]:",
        "[::1]:0",
        "[::1]:65536",
        "[::1]:-1",
        "[::1]:68 81",
        "[::1]:6881 ",
        " [::1]:6881",
        "[[::1]]:6881",
        "[::1]]:6881",
        "[::1:6881",
        "user@[::1]:6881",
        "http://[::1]:6881",
        "[::1]:6881/",
    ] {
        rejected(
            &python,
            &script,
            &[&base[..], &["--mode", "download", "--peer", peer]].concat(),
            "peer",
        )
        .await
        .with_context(|| format!("peer {peer:?}"))?;
    }

    // IPv4 and IPv6 are one family per run, whichever way it is chosen.
    rejected(
        &python,
        &script,
        &[
            &base[..],
            &["--mode", "download", "--peer", &peer_v6, "--peer", &peer_v4],
        ]
        .concat(),
        "cannot be mixed",
    )
    .await?;
    rejected(
        &python,
        &script,
        &[
            &base[..],
            &["--mode", "download", "--ipv6", "--peer", &peer_v4],
        ]
        .concat(),
        "cannot be mixed",
    )
    .await?;

    // IPv6 is for explicit peers over TCP only: no uTP, trackers, DHT, scraping or torrent
    // creation until those have been proven on it.
    let bootstrap = "127.0.0.1:6881";
    for extra in [
        vec!["--transport", "utp"],
        vec!["--allow-local-trackers"],
        vec!["--dht-bootstrap", bootstrap],
        vec!["--scrape-only", "--allow-local-trackers"],
    ] {
        rejected(
            &python,
            &script,
            &[&base[..], &["--mode", "download", "--ipv6"], &extra[..]].concat(),
            "IPv6 loopback",
        )
        .await
        .with_context(|| format!("--ipv6 with {extra:?}"))?;
    }
    let output = directory.path().join("new.torrent");
    let output = output.to_string_lossy().into_owned();
    rejected(
        &python,
        &script,
        &[
            "--root",
            root.as_str(),
            "--make-torrent",
            output.as_str(),
            "--torrent-version",
            "v2",
            "--piece-length",
            "32768",
            "--ipv6",
        ],
        "--make-torrent requires",
    )
    .await?;
    ensure!(
        !std::path::Path::new(&output).exists(),
        "a rejected --make-torrent wrote its output"
    );

    // Trackers and DHT bootstrap nodes stay IPv4-only.
    rejected(
        &python,
        &script,
        &[
            &base[..],
            &["--mode", "seed", "--dht-bootstrap", "[::1]:6881"],
        ]
        .concat(),
        "peer",
    )
    .await?;

    for canary in [&canary_v6, &canary_v4] {
        ensure!(
            timeout(Duration::from_millis(100), canary.accept())
                .await
                .is_err(),
            "oracle contacted a peer before rejecting its arguments"
        );
    }
    return Ok(());
}
