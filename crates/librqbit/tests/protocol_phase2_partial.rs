#![allow(clippy::needless_return)]

#[allow(dead_code)]
mod common;

use std::{io::ErrorKind, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use common::{DEADLINE, LocalSession, completed};
use librqbit::{
    AddTorrent, AddTorrentOptions, AddTorrentResponse, ListenerMode, ManagedTorrent,
    PeerConnectionOptions, Session,
};
use librqbit_protocol_test_support::{
    fixtures::MultiFileTorrentFixture,
    peer::{handshake, wire_message},
    tracker::{AnnounceEvent, HttpTracker, RecordedAnnounce},
};
use peer_binary_protocol::{Handshake, extended::handshake::ExtendedHandshake};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, sleep, timeout, timeout_at},
};

const PIECE_LENGTH: usize = 16 * 1024;
const SELECTED_PIECES: usize = 2;
const TOTAL_PIECES: usize = 7;
const TRACKER_INTERVAL: Duration = Duration::from_millis(100);
const CLOSE_DEADLINE: Duration = Duration::from_secs(5);
const TEST_DEADLINE: Duration = Duration::from_secs(90);

struct PartialTransfer {
    seeder: LocalSession,
    downloader: LocalSession,
    seed: Arc<ManagedTorrent>,
    download: Arc<ManagedTorrent>,
    tracker: HttpTracker,
    fixture: MultiFileTorrentFixture,
    download_root: TempDir,
    _seed_root: TempDir,
}

impl PartialTransfer {
    async fn new() -> Result<Self> {
        let seed_root = TempDir::new()?;
        let download_root = TempDir::new()?;
        let mut fixture =
            MultiFileTorrentFixture::new("partial-seed", 83, &[2, 3, 2], PIECE_LENGTH)?;
        fixture.write_seed(seed_root.path())?;
        let seeder = LocalSession::new(seed_root.path(), ListenerMode::TcpOnly, false).await?;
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
        let seed_address = seeder.listen_addr().context("missing seed listener")?;
        ensure!(seed_address.ip().is_loopback());
        let tracker = HttpTracker::bind(vec![seed_address])?;
        tracker.expect_info_hash(fixture.info_hash)?;
        let url = tracker.url();
        ensure!(fixture.metainfo.starts_with(b"d4:info"));
        let mut metainfo = format!("d8:announce{}:{url}", url.len()).into_bytes();
        metainfo.extend_from_slice(&fixture.metainfo[1..]);
        fixture.metainfo = metainfo;
        let downloader =
            LocalSession::new(download_root.path(), ListenerMode::TcpOnly, true).await?;
        let download = add(
            &downloader,
            &fixture,
            AddTorrentOptions {
                only_files: Some(vec![0]),
                force_tracker_interval: Some(TRACKER_INTERVAL),
                peer_opts: Some(PeerConnectionOptions {
                    read_write_timeout: Some(DEADLINE),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await?;
        completed(&download).await?;
        ensure!(seed.info_hash() == download.info_hash());
        ensure!(download.info_hash().0 == fixture.info_hash);
        let transfer = Self {
            seeder,
            downloader,
            seed,
            download,
            tracker,
            fixture,
            download_root,
            _seed_root: seed_root,
        };
        transfer.assert_partial().await?;
        return Ok(transfer);
    }

    fn missing_bytes(&self) -> u64 {
        return ((TOTAL_PIECES - SELECTED_PIECES) * PIECE_LENGTH) as u64;
    }

    async fn assert_partial(&self) -> Result<()> {
        let stats = self.download.stats();
        ensure!(stats.finished, "selected first file did not finish");
        ensure!(self.download.only_files() == Some(vec![0]));
        ensure!(
            stats.file_progress == [self.fixture.files[0].content.len() as u64, 0, 0],
            "unselected data was downloaded: {:?}",
            stats.file_progress
        );
        let live = self.download.live().context("partial seed is not live")?;
        let progress = live.get_hns().context("partial seed has no chunk state")?;
        ensure!(progress.needed_bytes == 0);
        ensure!(progress.have_bytes == (SELECTED_PIECES * PIECE_LENGTH) as u64);
        ensure!(progress.have_bytes < (TOTAL_PIECES * PIECE_LENGTH) as u64);
        let file = &self.fixture.files[0];
        let path = self
            .download_root
            .path()
            .join(&self.fixture.name)
            .join(&file.name);
        file.verify(
            &tokio::fs::read(&path)
                .await
                .with_context(|| format!("read selected file {}", path.display()))?,
        )?;
        return Ok(());
    }

    async fn peer(&self, identity: u8) -> Result<RawPeer> {
        return RawPeer::connect(
            self.downloader
                .listen_addr()
                .context("missing partial seed listener")?,
            self.fixture.info_hash,
            identity,
        )
        .await;
    }

    async fn paused_announces(&self, minimum: usize) -> Result<Vec<RecordedAnnounce>> {
        let announces = wait_event(&self.tracker, AnnounceEvent::Paused, minimum).await?;
        ensure!(
            !announces
                .iter()
                .any(|announce| announce.event == AnnounceEvent::Completed),
            "selected completion incorrectly announced completed: {announces:?}"
        );
        ensure!(
            announces.iter().all(|announce| announce.left > 0),
            "partial seed falsely advertised zero left: {announces:?}"
        );
        ensure!(
            announces
                .iter()
                .filter(|announce| announce.event == AnnounceEvent::Paused)
                .all(|announce| announce.left == self.missing_bytes()),
            "paused left must include every missing unselected byte: {announces:?}"
        );
        return Ok(announces);
    }
}

async fn add(
    session: &Arc<Session>,
    fixture: &MultiFileTorrentFixture,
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
    .context("adding partial-seed torrent timed out")??
    .into_handle()
    .context("partial-seed add returned no handle");
}

async fn wait_event(
    tracker: &HttpTracker,
    event: AnnounceEvent,
    minimum: usize,
) -> Result<Vec<RecordedAnnounce>> {
    return timeout(DEADLINE, async {
        loop {
            let announces = tracker.wait_for_announces(0, DEADLINE).await?;
            if announces
                .iter()
                .filter(|announce| announce.event == event)
                .count()
                >= minimum
            {
                return Ok(announces);
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .with_context(|| format!("waiting for {minimum} tracker {event:?} events"))?;
}

fn event_count(announces: &[RecordedAnnounce], event: AnnounceEvent) -> usize {
    return announces
        .iter()
        .filter(|announce| announce.event == event)
        .count();
}

fn assert_lifecycle(
    announces: &[RecordedAnnounce],
    fixture: &MultiFileTorrentFixture,
    completed_count: usize,
    stopped_left: u64,
) -> Result<()> {
    ensure!(event_count(announces, AnnounceEvent::Started) == 1);
    ensure!(event_count(announces, AnnounceEvent::Completed) == completed_count);
    ensure!(event_count(announces, AnnounceEvent::Stopped) == 1);
    let first = announces.first().context("missing started announce")?;
    let last = announces.last().context("missing stopped announce")?;
    ensure!(first.event == AnnounceEvent::Started);
    ensure!(last.event == AnnounceEvent::Stopped);
    ensure!(last.left == stopped_left, "wrong stopped left: {last:?}");
    ensure!(announces.iter().all(|announce| {
        return announce.info_hash == fixture.info_hash
            && announce.peer_id == first.peer_id
            && announce.port == first.port
            && announce.port != 0
            && announce.source.ip().is_loopback();
    }));
    ensure!(
        announces
            .iter()
            .filter(|announce| announce.event == AnnounceEvent::Completed)
            .all(|announce| announce.left == 0),
        "completed announce retained missing bytes"
    );
    return Ok(());
}

struct RawPeer {
    identity: u8,
    socket: TcpStream,
    buffered: Vec<u8>,
    merged: ExtendedHandshake<buffers::ByteBufOwned>,
    upload_updates: Vec<u32>,
    available: Vec<bool>,
    bitfield: Option<Vec<u8>>,
    unchoked: bool,
}

impl RawPeer {
    async fn connect(address: SocketAddr, info_hash: [u8; 20], identity: u8) -> Result<Self> {
        ensure!(address.ip().is_loopback());
        return timeout(DEADLINE, async {
            let mut socket = TcpStream::connect(address).await?;
            let mut reserved = [0; 8];
            reserved[5] = 0x10;
            socket
                .write_all(&handshake(info_hash, [identity; 20], reserved))
                .await?;
            let mut greeting = [0; 68];
            socket.read_exact(&mut greeting).await?;
            let (received, _) = Handshake::deserialize(&greeting)?;
            ensure!(received.info_hash.0 == info_hash);
            ensure!(greeting[25] & 0x10 != 0, "BEP10 was not negotiated");
            socket
                .write_all(&wire_message(5, &[0; TOTAL_PIECES.div_ceil(8)]))
                .await?;
            socket.write_all(&wire_message(2, &[])).await?;
            socket.write_all(&wire_message(20, b"\0d1:mdee")).await?;
            let mut peer = Self {
                identity,
                socket,
                buffered: Vec::new(),
                merged: ExtendedHandshake::default(),
                upload_updates: Vec::new(),
                available: vec![false; TOTAL_PIECES],
                bitfield: None,
                unchoked: false,
            };
            while peer.bitfield.is_none() || peer.merged.upload_only != Some(1) || !peer.unchoked {
                let frame = peer
                    .frame()
                    .await?
                    .context("partial seed closed greeting")?;
                peer.observe(&frame)?;
            }
            ensure!(
                peer.bitfield.as_deref() == Some([0xc0].as_slice()),
                "partial seed bitfield exposed unavailable pieces: {:?}",
                peer.bitfield
            );
            ensure!(
                peer.available
                    .iter()
                    .enumerate()
                    .all(|(index, available)| *available == (index < SELECTED_PIECES)),
                "partial seed advertised unavailable pieces"
            );
            return Ok(peer);
        })
        .await
        .context("raw peer handshake with partial seed timed out")?;
    }

    async fn frame(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            if self.buffered.len() >= 4 {
                let length = u32::from_be_bytes(self.buffered[..4].try_into()?) as usize;
                ensure!(length <= 64 * 1024, "oversized raw peer frame");
                if self.buffered.len() >= length + 4 {
                    return Ok(Some(self.buffered.drain(..length + 4).skip(4).collect()));
                }
            }
            match self.socket.read_buf(&mut self.buffered).await {
                Ok(0) => {
                    ensure!(self.buffered.is_empty(), "raw peer EOF inside frame");
                    return Ok(None);
                }
                Err(error) if error.kind() == ErrorKind::ConnectionReset => {
                    ensure!(self.buffered.is_empty(), "raw peer reset inside frame");
                    return Ok(None);
                }
                Err(error) => return Err(error.into()),
                Ok(_) => {}
            }
        }
    }

    fn observe(&mut self, frame: &[u8]) -> Result<()> {
        match frame.first().copied() {
            Some(0) => self.unchoked = false,
            Some(1) => self.unchoked = true,
            Some(4) => {
                ensure!(frame.len() == 5, "malformed HAVE");
                let index = u32::from_be_bytes(frame[1..5].try_into()?) as usize;
                *self
                    .available
                    .get_mut(index)
                    .context("HAVE out of bounds")? = true;
            }
            Some(5) => {
                ensure!(frame.len() == 1 + TOTAL_PIECES.div_ceil(8));
                ensure!(self.bitfield.is_none(), "duplicate initial bitfield");
                ensure!(frame[frame.len() - 1] & 1 == 0, "nonzero bitfield padding");
                self.bitfield = Some(frame[1..].to_vec());
                for (index, available) in self.available.iter_mut().enumerate() {
                    *available = frame[1 + index / 8] & (1 << (7 - index % 8)) != 0;
                }
            }
            Some(7) => bail!("received unsolicited or unavailable piece: {frame:?}"),
            Some(16) => bail!("Fast reject-request sent to a legacy peer"),
            Some(20) => {
                ensure!(frame.len() >= 2, "truncated extended message");
                if frame[1] == 0 {
                    let update: ExtendedHandshake<buffers::ByteBufOwned> =
                        bencode::from_bytes(&frame[2..])
                            .map_err(|error| anyhow::anyhow!("{error}"))?;
                    if let Some(upload_only) = update.upload_only {
                        ensure!(upload_only <= 1, "invalid upload_only value");
                        self.upload_updates.push(upload_only);
                    }
                    self.merged.merge_from(&update);
                }
            }
            _ => {}
        }
        return Ok(());
    }

    async fn request(&mut self, index: usize) -> Result<()> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&u32::try_from(index)?.to_be_bytes());
        payload.extend_from_slice(&0u32.to_be_bytes());
        payload.extend_from_slice(&(PIECE_LENGTH as u32).to_be_bytes());
        timeout(DEADLINE, self.socket.write_all(&wire_message(6, &payload)))
            .await
            .context("raw peer request write timed out")??;
        return Ok(());
    }

    async fn fetch_piece(&mut self, index: usize, expected: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            self.unchoked,
            "partial seed choked interested raw peer {} before piece {index}",
            self.identity
        );
        ensure!(
            self.available.get(index) == Some(&true),
            "piece {index} was not advertised to raw peer {}",
            self.identity
        );
        self.request(index).await.with_context(|| {
            return format!("raw peer {} requesting piece {index}", self.identity);
        })?;
        return timeout(DEADLINE, async {
            loop {
                let frame = self
                    .frame()
                    .await
                    .with_context(|| {
                        return format!("raw peer {} reading piece {index}", self.identity);
                    })?
                    .with_context(|| {
                        return format!(
                            "seed closed valid piece {index} request from raw peer {}; merged upload_only={:?}, available={:?}",
                            self.identity, self.merged.upload_only, self.available
                        );
                    })?;
                if frame.first() == Some(&7) {
                    ensure!(frame.len() == 9 + PIECE_LENGTH, "incomplete piece upload");
                    ensure!(u32::from_be_bytes(frame[1..5].try_into()?) as usize == index);
                    ensure!(frame[5..9] == [0; 4], "wrong piece offset");
                    ensure!(
                        frame[9..] == *expected,
                        "uploaded bytes differ from fixture"
                    );
                    return Ok(frame[9..].to_vec());
                }
                self.observe(&frame)?;
            }
        })
        .await
        .with_context(|| {
            return format!(
                "partial seed did not upload verified piece {index} to raw peer {}",
                self.identity
            );
        })?;
    }

    async fn wait_upload_only(&mut self, expected: u32, all_pieces: bool) -> Result<()> {
        return timeout(DEADLINE, async {
            loop {
                if self.merged.upload_only == Some(expected)
                    && (!all_pieces || self.available.iter().all(|available| *available))
                {
                    return Ok(());
                }
                let frame = self
                    .frame()
                    .await?
                    .context("existing raw peer disconnected")?;
                self.observe(&frame)?;
            }
        })
        .await
        .with_context(|| format!("existing peer never received upload_only={expected}"))?;
    }

    async fn wait_closed_without_upload(&mut self) -> Result<()> {
        return timeout(CLOSE_DEADLINE, async {
            while let Some(frame) = self.frame().await? {
                self.observe(&frame)?;
            }
            return Ok(());
        })
        .await
        .with_context(|| {
            return format!(
                "raw peer {} was not disconnected after unavailable request or shutdown",
                self.identity
            );
        })?;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bep21_partial_seed_serves_verified_pieces_and_repeats_paused_until_stopped() -> Result<()>
{
    return timeout(TEST_DEADLINE, async {
        let transfer = PartialTransfer::new().await?;
        let mut peer = transfer.peer(81).await?;
        ensure!(peer.merged.upload_only == Some(1));
        let first = &transfer.fixture.files[0];
        let mut uploaded = peer
            .fetch_piece(0, &first.content[..PIECE_LENGTH])
            .await
            .context("first selected-file upload: piece 0 before unavailable probe")?;
        let mut unavailable = transfer.peer(82).await?;
        unavailable.request(SELECTED_PIECES).await?;
        unavailable
            .wait_closed_without_upload()
            .await
            .context("unavailable probe 82 requesting unselected piece 2")?;
        uploaded.extend_from_slice(
            &peer
                .fetch_piece(1, &first.content[PIECE_LENGTH..])
                .await
                .context("second selected-file upload: piece 1 after unavailable probe")?,
        );
        first.verify(&uploaded)?;
        transfer.assert_partial().await?;
        transfer.paused_announces(3).await?;
        ensure!(peer.merged.upload_only == Some(1));
        transfer.downloader.shutdown().await?;
        peer.wait_closed_without_upload().await?;
        transfer.downloader.shutdown().await?;
        let announces = wait_event(&transfer.tracker, AnnounceEvent::Stopped, 1).await?;
        assert_lifecycle(&announces, &transfer.fixture, 0, transfer.missing_bytes())?;
        ensure!(event_count(&announces, AnnounceEvent::Paused) >= 3);
        ensure!(announces.iter().all(|announce| announce.left > 0));
        transfer.seeder.shutdown().await?;
        transfer.tracker.shutdown().await?;
        return Ok(());
    })
    .await
    .context("partial seed upload and paused lifecycle E2E timed out")?;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bep21_expanded_selection_updates_existing_peer_and_completes_only_total_data() -> Result<()>
{
    return timeout(TEST_DEADLINE, async {
        let transfer = PartialTransfer::new().await?;
        let mut peer = transfer.peer(84).await?;
        transfer.paused_announces(2).await?;
        let original_mapping = peer.merged.m;
        let original_metadata_size = peer.merged.metadata_size;
        let before_resume = peer.upload_updates.len();
        timeout(DEADLINE, transfer.seeder.pause(&transfer.seed))
            .await
            .context("pausing real seed timed out")??;
        let response = timeout(
            DEADLINE,
            transfer.downloader.add_torrent(
                AddTorrent::from_bytes(transfer.fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    only_files: Some(vec![0, 1, 2]),
                    ..Default::default()
                }),
            ),
        )
        .await
        .context("expanding partial seed selection timed out")??;
        match response {
            AddTorrentResponse::AlreadyManaged(identifier, handle) => {
                ensure!(identifier == transfer.download.id());
                ensure!(Arc::ptr_eq(&handle, &transfer.download));
            }
            _ => bail!("selection expansion did not reuse existing torrent"),
        }
        let mut selected = transfer
            .download
            .only_files()
            .context("missing selection")?;
        selected.sort_unstable();
        ensure!(selected == [0, 1, 2]);
        ensure!(
            !transfer.download.stats().finished,
            "selection never resumed"
        );
        peer.wait_upload_only(0, false).await?;
        ensure!(peer.upload_updates[before_resume..].contains(&0));
        ensure!(
            peer.merged.m == original_mapping,
            "handshake update lost extension map"
        );
        ensure!(peer.merged.metadata_size == original_metadata_size);
        let observe_until = Instant::now() + Duration::from_millis(250);
        while let Ok(frame) = timeout_at(observe_until, peer.frame()).await {
            let frame = frame?.context("interested raw peer disconnected during resume")?;
            peer.observe(&frame)?;
            ensure!(
                peer.merged.upload_only == Some(0),
                "resumed torrent advertised upload-only"
            );
        }
        let progress = transfer
            .download
            .live()
            .context("resumed torrent stopped uploading")?
            .get_hns()
            .context("resumed torrent has no chunk state")?;
        ensure!(progress.have_bytes == (SELECTED_PIECES * PIECE_LENGTH) as u64);
        ensure!(progress.needed_bytes == transfer.missing_bytes());
        let announces = transfer.tracker.wait_for_announces(0, DEADLINE).await?;
        ensure!(event_count(&announces, AnnounceEvent::Completed) == 0);
        timeout(DEADLINE, transfer.seeder.unpause(&transfer.seed))
            .await
            .context("unpausing real seed timed out")??;
        completed(&transfer.download).await?;
        for file in &transfer.fixture.files {
            let path = transfer
                .download_root
                .path()
                .join(&transfer.fixture.name)
                .join(&file.name);
            file.verify(
                &tokio::fs::read(&path)
                    .await
                    .with_context(|| format!("read complete file {}", path.display()))?,
            )?;
        }
        ensure!(
            transfer
                .download
                .live()
                .context("full seed is no longer live")?
                .get_hns()
                .context("full seed has no chunk state")?
                .have_bytes
                == (TOTAL_PIECES * PIECE_LENGTH) as u64
        );
        peer.wait_upload_only(1, true).await?;
        ensure!(peer.merged.m == original_mapping);
        ensure!(peer.merged.metadata_size == original_metadata_size);
        peer.fetch_piece(
            SELECTED_PIECES,
            &transfer.fixture.files[1].content[..PIECE_LENGTH],
        )
        .await
        .context("full-seed upload: previously unselected piece 2 after expansion")?;
        wait_event(&transfer.tracker, AnnounceEvent::Completed, 1).await?;
        let count_after_completion = transfer
            .tracker
            .wait_for_announces(0, DEADLINE)
            .await?
            .len();
        transfer
            .tracker
            .wait_for_announces(count_after_completion + 2, DEADLINE)
            .await?;
        transfer.downloader.shutdown().await?;
        peer.wait_closed_without_upload().await?;
        transfer.downloader.shutdown().await?;
        let announces = wait_event(&transfer.tracker, AnnounceEvent::Stopped, 1).await?;
        assert_lifecycle(&announces, &transfer.fixture, 1, 0)?;
        let completion_index = announces
            .iter()
            .position(|announce| announce.event == AnnounceEvent::Completed)
            .context("missing completed announce")?;
        ensure!(
            announces[..completion_index]
                .iter()
                .filter(|announce| announce.event == AnnounceEvent::Paused)
                .all(|announce| announce.left == transfer.missing_bytes())
        );
        ensure!(announces[completion_index..].iter().all(|announce| {
            return announce.left == 0 && announce.event != AnnounceEvent::Paused;
        }));
        transfer.seeder.shutdown().await?;
        transfer.tracker.shutdown().await?;
        return Ok(());
    })
    .await
    .context("partial seed selection expansion E2E timed out")?;
}
