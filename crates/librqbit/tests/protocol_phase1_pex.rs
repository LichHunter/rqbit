#![allow(clippy::needless_return)]

mod common;

use std::{io::ErrorKind, num::NonZeroU32, time::Duration};

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, LocalSession, completed};
use librqbit::{AddTorrent, AddTorrentOptions, ListenerMode, limits::LimitsConfig};
use librqbit_protocol_test_support::{
    fixtures::TorrentFixture,
    peer::{handshake, wire_message},
};
use peer_binary_protocol::{
    Handshake,
    extended::{
        handshake::ExtendedHandshake,
        ut_pex::{PexPeerInfo, UtPex},
    },
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::yield_now,
    time::timeout,
};

async fn read_frame(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let length = stream.read_u32().await?;
    ensure!(length <= 64 * 1024, "oversized bootstrap frame: {length}");
    let mut frame = vec![0; usize::try_from(length)?];
    stream.read_exact(&mut frame).await?;
    return Ok(frame);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pex_only_discovery_reaches_a_seed_and_verifies_content() -> Result<()> {
    return timeout(DEADLINE, async {
        let fixture = TorrentFixture::single_file("pex.bin", 113, 64 * 16384, 16384)?;
        let seed_root = TempDir::new()?;
        let relay_root = TempDir::new()?;
        let download_root = TempDir::new()?;
        fixture.write_seed(seed_root.path())?;
        let seed_session =
            LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
        let seed = timeout(Duration::from_secs(5), seed_session.seed(&fixture))
            .await
            .context("seed did not finish verification")??;
        let seed_address = seed_session
            .listen_addr()
            .context("missing seed listener")?;
        let relay_session =
            LocalSession::new(relay_root.path(), ListenerMode::TcpOnly, false).await?;
        let relay = relay_session
            .add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    disable_trackers: true,
                    initial_peers: Some(vec![seed_address]),
                    ratelimits: LimitsConfig {
                        download_bps: NonZeroU32::new(16384),
                        upload_bps: None,
                    },
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .context("missing relay torrent")?;
        timeout(Duration::from_secs(5), async {
            while !relay
                .live()
                .is_some_and(|live| live.get_approx_have_bytes() >= 16384)
            {
                yield_now().await;
            }
        })
        .await
        .with_context(|| {
            format!(
                "relay did not receive its first verified piece: {}",
                serde_json::to_string(&relay.stats()).unwrap()
            )
        })?;
        let download_session =
            LocalSession::new(download_root.path(), ListenerMode::TcpOnly, false).await?;
        let relay_address = relay_session
            .listen_addr()
            .context("missing relay listener")?;
        let download = download_session
            .add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    disable_trackers: true,
                    initial_peers: Some(vec![relay_address]),
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .context("missing download torrent")?;
        timeout(Duration::from_secs(20), completed(&download))
            .await
            .with_context(|| {
                let peers = download.live().map(|live| {
                    live.per_peer_stats_snapshot(
                        serde_json::from_value(serde_json::json!({"state": "all"})).unwrap(),
                    )
                });
                format!(
                    "PEX discovery/transfer timed out; relay={}, download={}, peers={}",
                    serde_json::to_string(&relay.stats()).unwrap(),
                    serde_json::to_string(&download.stats()).unwrap(),
                    serde_json::to_string(&peers).unwrap()
                )
            })??;
        fixture.verify(&tokio::fs::read(download_root.path().join(&fixture.name)).await?)?;
        ensure!(
            !relay.stats().finished,
            "rate-limited relay unexpectedly finished before discovery"
        );
        let live = download.live().context("download is not live")?;
        let peers = live
            .per_peer_stats_snapshot(serde_json::from_value(serde_json::json!({"state": "all"}))?);
        ensure!(
            peers.peers.contains_key(&seed_address.to_string()),
            "PEX did not discover the seed"
        );
        // Sessions advertise their listen port (BEP 10 `p`), so PEX also tells
        // the seed about the downloader. The seed may then dial the downloader
        // first and deliver content over that connection, keyed by the seed's
        // source port instead of its listen address. Only the relay and the
        // seed exist here, so payload from any non-relay peer is the seed's.
        let from_seed: u64 = peers
            .peers
            .iter()
            .filter(|(address, _)| **address != relay_address.to_string())
            .map(|(_, peer)| peer.counters.fetched_bytes)
            .sum();
        ensure!(
            from_seed > 0,
            "no content arrived from the PEX-discovered seed: {}",
            serde_json::to_string(&peers)?
        );
        ensure!(download.info_hash() == seed.info_hash());
        download_session.shutdown().await?;
        relay_session.shutdown().await?;
        seed_session.shutdown().await?;
        return Ok(());
    })
    .await
    .context("PEX-only discovery scenario timed out")?;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pex_after_repeated_extension_updates_adds_seed_but_never_dropped_canary() -> Result<()> {
    return timeout(DEADLINE, async {
        let fixture = TorrentFixture::single_file("pex-updates.bin", 127, 7 * 16384 + 13, 16384)?;
        let seed_root = TempDir::new()?;
        let download_root = TempDir::new()?;
        fixture.write_seed(seed_root.path())?;
        let seed_session =
            LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
        timeout(Duration::from_secs(5), seed_session.seed(&fixture))
            .await
            .context("bootstrap seed verification timed out")??;
        let seed_address = seed_session
            .listen_addr()
            .context("missing seed listener")?;
        let canary = std::net::TcpListener::bind("127.0.0.1:0")?;
        canary.set_nonblocking(true)?;
        let canary_address = canary.local_addr()?;
        ensure!(seed_address != canary_address);
        let download_session =
            LocalSession::new(download_root.path(), ListenerMode::TcpOnly, false).await?;
        let download = download_session
            .add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    disable_trackers: true,
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .context("missing bootstrap download torrent")?;
        timeout(Duration::from_secs(5), async {
            while download.live().is_none() {
                yield_now().await;
            }
        })
        .await
        .context("bootstrap download never became live")?;
        let mut bootstrap = timeout(
            Duration::from_secs(5),
            TcpStream::connect(
                download_session
                    .listen_addr()
                    .context("missing downloader listener")?,
            ),
        )
        .await
        .context("bootstrap connection timed out")??;
        let mut reserved = [0; 8];
        reserved[5] = 0x10;
        let greeting = handshake(fixture.info_hash, [89; 20], reserved);
        bootstrap.write_all(&greeting).await?;
        timeout(Duration::from_secs(5), async {
            let mut received = [0; 68];
            bootstrap.read_exact(&mut received).await?;
            let (response, consumed) = Handshake::deserialize(&received)?;
            ensure!(consumed == received.len());
            ensure!(response.info_hash.0 == fixture.info_hash);
            ensure!(response.peer_id == download.live().context("download stopped")?.peer_id());
            ensure!(response.supports_extended());
            loop {
                let frame = read_frame(&mut bootstrap).await?;
                if frame.starts_with(&[20, 0]) {
                    let extended: ExtendedHandshake<buffers::ByteBuf<'_>> =
                        bencode::from_bytes(&frame[2..])
                            .map_err(|error| anyhow::anyhow!("{error}"))?;
                    ensure!(extended.m.ut_pex == Some(1), "unexpected PEX receive ID");
                    return Ok::<_, anyhow::Error>(());
                }
                ensure!(
                    frame.is_empty() || matches!(frame.first(), Some(1 | 5)),
                    "unexpected initial bootstrap frame: {frame:?}"
                );
            }
        })
        .await
        .context("bootstrap wire handshake timed out")??;
        for update in [
            b"\0d1:md6:ut_pexi41eee".as_slice(),
            b"\0d1:v9:unrelatede",
            b"\0d1:md11:ut_metadatai0eee",
            b"\0d1:md6:ut_pexi41eee",
            b"\0d1:md6:ut_pexi0eee",
            b"\0d1:md6:ut_pexi41eee",
            b"\0d4:reqqi8ee",
        ] {
            bootstrap.write_all(&wire_message(20, update)).await?;
        }
        let exchange = UtPex::from_peers(
            [PexPeerInfo {
                addr: seed_address,
                flags: 0x12,
            }]
            .into_iter(),
            [canary_address].into_iter(),
        );
        let mut payload = vec![1];
        bencode::bencode_serialize_to_writer(&exchange, &mut payload)?;
        bootstrap.write_all(&wire_message(20, &payload)).await?;
        timeout(Duration::from_secs(10), completed(&download))
            .await
            .with_context(|| {
                format!(
                    "PEX after extension updates did not transfer: {}",
                    serde_json::to_string(&download.stats()).unwrap()
                )
            })??;
        fixture.verify(&tokio::fs::read(download_root.path().join(&fixture.name)).await?)?;
        let peers = download
            .live()
            .context("bootstrap download stopped")?
            .per_peer_stats_snapshot(serde_json::from_value(serde_json::json!({"state": "all"}))?);
        ensure!(
            peers
                .peers
                .get(&seed_address.to_string())
                .is_some_and(|peer| peer.counters.fetched_bytes > 0),
            "PEX-discovered seed did not supply actual content"
        );
        ensure!(
            !peers.peers.contains_key(&canary_address.to_string()),
            "dropped-only PEX contact entered the peer queue"
        );
        download_session.shutdown().await?;
        ensure!(
            matches!(canary.accept(), Err(error) if error.kind() == ErrorKind::WouldBlock),
            "dropped-only PEX canary was contacted"
        );
        seed_session.shutdown().await?;
        return Ok(());
    })
    .await
    .context("PEX extension-update bootstrap scenario timed out")?;
}
