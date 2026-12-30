//! BEP 52 over uTP against libtorrent 2.1.2 (slice 8a).
//!
//! The same transfers as the TCP ones, with uTP on both sides and no TCP to fall back on. A
//! recording UDP relay in front of one side rebuilds each uTP connection's byte stream, so the
//! handshakes (which info hash, the v2 bit) and the hash messages are evidence on the wire here
//! too.

use anyhow::Result;
use librqbit_core::info_hash::TorrentVersion;

use super::{
    Case, Hashes, Magnet, Maker, Transport, libtorrent_resolves_from_rqbit,
    rqbit_resolves_from_libtorrent, transfer,
};

macro_rules! utp_transfer_tests {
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
                    transport: Transport::Utp,
                };
                let outcome = transfer(case).await?;
                eprintln!("{case:?}: {}; watch={:?}", super::summary(&outcome.links), outcome.watch);
                outcome.assert_connection(case)?;
                return Ok(());
            }
        )*
    };
}

utp_transfer_tests! {
    utp_v2_rqbit_torrent_rqbit_downloads_from_libtorrent: V2, Rqbit, true, true;
    utp_v2_rqbit_torrent_libtorrent_downloads_from_rqbit: V2, Rqbit, false, false;
    utp_v2_libtorrent_torrent_rqbit_downloads_from_libtorrent: V2, Libtorrent, true, true;
    utp_v2_libtorrent_torrent_libtorrent_downloads_from_rqbit: V2, Libtorrent, false, false;
    utp_v2_libtorrent_dials_rqbit_downloader: V2, Libtorrent, true, false;
    utp_v2_rqbit_dials_libtorrent_downloader: V2, Libtorrent, false, true;
    utp_hybrid_rqbit_torrent_rqbit_downloads_from_libtorrent: Hybrid, Rqbit, true, true;
    utp_hybrid_rqbit_torrent_libtorrent_downloads_from_rqbit: Hybrid, Rqbit, false, false;
    utp_hybrid_libtorrent_torrent_rqbit_downloads_from_libtorrent: Hybrid, Libtorrent, true, true;
    utp_hybrid_libtorrent_torrent_libtorrent_downloads_from_rqbit: Hybrid, Libtorrent, false, false;
    utp_hybrid_libtorrent_dials_rqbit_downloader: Hybrid, Libtorrent, true, false;
    utp_hybrid_rqbit_dials_libtorrent_downloader: Hybrid, Libtorrent, false, true;
}

macro_rules! utp_fast_tests {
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
                    transport: Transport::Utp,
                };
                let outcome = transfer(case).await?;
                outcome.assert_connection(case)?;
                outcome.assert_fast(case)?;
                return Ok(());
            }
        )*
    };
}

utp_fast_tests! {
    utp_v2_fast_rqbit_downloads_from_libtorrent: V2, true, true;
    utp_v2_fast_libtorrent_downloads_from_rqbit: V2, false, false;
    utp_hybrid_fast_libtorrent_dials_and_rqbit_downloads: Hybrid, true, false;
    utp_hybrid_fast_rqbit_dials_and_uploads: Hybrid, false, true;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn utp_v2_rqbit_resolves_a_btmh_magnet_from_libtorrent() -> Result<()> {
    return rqbit_resolves_from_libtorrent(TorrentVersion::V2, Magnet::Btmh, Transport::Utp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn utp_hybrid_rqbit_resolves_a_btmh_magnet_from_libtorrent() -> Result<()> {
    return rqbit_resolves_from_libtorrent(TorrentVersion::Hybrid, Magnet::Btmh, Transport::Utp)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn utp_hybrid_rqbit_resolves_a_v1_magnet_then_gets_layers_over_an_upgraded_connection()
-> Result<()> {
    return rqbit_resolves_from_libtorrent(TorrentVersion::Hybrid, Magnet::Btih, Transport::Utp)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn utp_v2_libtorrent_resolves_from_rqbit_by_its_v2_hash() -> Result<()> {
    return libtorrent_resolves_from_rqbit(TorrentVersion::V2, Hashes::V2Only, Transport::Utp)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn utp_hybrid_libtorrent_resolves_from_rqbit_by_both_hashes() -> Result<()> {
    return libtorrent_resolves_from_rqbit(TorrentVersion::Hybrid, Hashes::Both, Transport::Utp)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn utp_hybrid_libtorrent_resolves_from_rqbit_by_its_v2_hash() -> Result<()> {
    return libtorrent_resolves_from_rqbit(TorrentVersion::Hybrid, Hashes::V2Only, Transport::Utp)
        .await;
}
