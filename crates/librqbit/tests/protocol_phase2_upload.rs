#![allow(clippy::needless_return)]

//! BEP 3 / BEP 6 upload-side request handling and message-order strictness,
//! exercised against a real seed with a raw TCP peer.

#[allow(dead_code)]
mod common;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, LocalSession, completed};
use librqbit::{
    AddTorrent, AddTorrentOptions, ListenerMode, ManagedTorrent, PeerConnectionOptions,
};
use librqbit_protocol_test_support::{
    fixtures::TorrentFixture,
    peer::{handshake, wire_message},
};
use peer_binary_protocol::Handshake;
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

const PIECE_LENGTH: usize = 32768;
const CONTENT_LENGTH: usize = 3 * PIECE_LENGTH - 29;
const PEER_DEADLINE: Duration = Duration::from_secs(10);

const ID_CHOKE_STATE_UNCHOKE: u8 = 1;
const ID_INTERESTED: u8 = 2;
const ID_HAVE: u8 = 4;
const ID_BITFIELD: u8 = 5;
const ID_REQUEST: u8 = 6;
const ID_PIECE: u8 = 7;
const ID_REJECT: u8 = 16;
const ID_HAVE_NONE: u8 = 15;

struct Seed {
    session: LocalSession,
    fixture: TorrentFixture,
    _handle: Arc<ManagedTorrent>,
    _root: TempDir,
}

impl Seed {
    async fn new(fast: bool) -> Result<Self> {
        let root = TempDir::new()?;
        let fixture =
            TorrentFixture::single_file("upload-ranges.bin", 201, CONTENT_LENGTH, PIECE_LENGTH)?;
        fixture.write_seed(root.path())?;
        let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
        let handle = timeout(
            DEADLINE,
            session.add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    enable_fast: fast,
                    overwrite: true,
                    disable_trackers: true,
                    peer_opts: Some(PeerConnectionOptions {
                        read_write_timeout: Some(Duration::from_secs(45)),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            ),
        )
        .await
        .context("adding seed timed out")??
        .into_handle()
        .context("seed returned no handle")?;
        completed(&handle).await?;
        ensure!(
            handle.stats().finished,
            "fixture did not initialize as a seed"
        );
        return Ok(Self {
            session,
            fixture,
            _handle: handle,
            _root: root,
        });
    }

    fn address(&self) -> Result<SocketAddr> {
        return self.session.listen_addr().context("seed has no listener");
    }

    async fn finish(&self, result: Result<()>) -> Result<()> {
        let cleanup = self.session.shutdown().await;
        result?;
        return cleanup;
    }

    fn expected(&self, index: u32, begin: u32, length: u32) -> &[u8] {
        let start = index as usize * PIECE_LENGTH + begin as usize;
        return &self.fixture.content[start..start + length as usize];
    }
}

struct Client {
    socket: TcpStream,
    buffered: Vec<u8>,
    fast: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Opening {
    /// Bitfield (non-Fast) or HaveNone (Fast), then Interested.
    Normal,
    /// Same as `Normal`, but a keep-alive precedes the availability message.
    KeepAliveFirst,
    /// Nothing is sent after the handshake.
    HandshakeOnly,
}

impl Client {
    async fn connect(seed: &Seed, fast: bool, opening: Opening) -> Result<Self> {
        let mut socket = TcpStream::connect(seed.address()?).await?;
        socket.set_nodelay(true)?;
        let mut reserved = [0; 8];
        if fast {
            reserved[7] = 0x04;
        }
        socket
            .write_all(&handshake(seed.fixture.info_hash, [77; 20], reserved))
            .await?;
        let mut greeting = [0; 68];
        timeout(PEER_DEADLINE, socket.read_exact(&mut greeting))
            .await
            .context("handshake timed out")??;
        let (received, _) = Handshake::deserialize(&greeting)?;
        ensure!(received.supports_fast() == fast, "Fast capability mismatch");
        let mut client = Self {
            socket,
            buffered: Vec::new(),
            fast,
        };
        if opening != Opening::HandshakeOnly {
            if opening == Opening::KeepAliveFirst {
                client.send(&[0, 0, 0, 0]).await?;
            }
            client.send_availability().await?;
            client.send(&wire_message(ID_INTERESTED, &[])).await?;
        }
        return Ok(client);
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<()> {
        return Ok(timeout(PEER_DEADLINE, self.socket.write_all(bytes))
            .await
            .context("write timed out")??);
    }

    async fn send_availability(&mut self) -> Result<()> {
        let message = if self.fast {
            wire_message(ID_HAVE_NONE, &[])
        } else {
            wire_message(ID_BITFIELD, &[0])
        };
        return self.send(&message).await;
    }

    async fn request(&mut self, index: u32, begin: u32, length: u32) -> Result<()> {
        return self.send(&request_message(index, begin, length)).await;
    }

    /// Reads one frame (without the length prefix); `None` on a clean close.
    async fn frame(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            if self.buffered.len() >= 4 {
                let length = u32::from_be_bytes(self.buffered[..4].try_into()?) as usize;
                ensure!(length <= 64 * 1024, "oversized seed frame");
                if self.buffered.len() >= length + 4 {
                    return Ok(Some(self.buffered.drain(..length + 4).skip(4).collect()));
                }
            }
            if self.socket.read_buf(&mut self.buffered).await? == 0 {
                return Ok(None);
            }
        }
    }

    async fn wait_for(&mut self, id: u8) -> Result<Vec<u8>> {
        return timeout(PEER_DEADLINE, async {
            loop {
                let frame = self.frame().await?.context("seed closed the connection")?;
                if frame.first() == Some(&id) {
                    return Ok(frame);
                }
            }
        })
        .await
        .with_context(|| format!("timed out waiting for message {id}"))?;
    }

    async fn wait_unchoked(&mut self) -> Result<()> {
        self.wait_for(ID_CHOKE_STATE_UNCHOKE).await?;
        return Ok(());
    }

    /// Requests a range and checks the exact `piece` message that comes back.
    async fn fetch_exact(
        &mut self,
        seed: &Seed,
        index: u32,
        begin: u32,
        length: u32,
    ) -> Result<()> {
        self.request(index, begin, length).await?;
        let frame = self.wait_for(ID_PIECE).await?;
        ensure!(
            u32::from_be_bytes(frame[1..5].try_into()?) == index,
            "wrong piece index"
        );
        ensure!(
            u32::from_be_bytes(frame[5..9].try_into()?) == begin,
            "wrong piece begin"
        );
        ensure!(
            frame[9..] == *seed.expected(index, begin, length),
            "wrong bytes for ({index}, {begin}, {length})"
        );
        return Ok(());
    }

    /// Waits for the reject answering exactly `request`.
    async fn expect_reject(&mut self, index: u32, begin: u32, length: u32) -> Result<()> {
        let frame = self.wait_for(ID_REJECT).await?;
        ensure!(
            frame[1..] == request_message(index, begin, length)[5..],
            "reject does not echo the request"
        );
        return Ok(());
    }

    /// True if the seed closes the connection before the deadline. Unrelated
    /// frames are skipped and a reset counts as closed.
    async fn closed(&mut self) -> bool {
        let result = timeout(PEER_DEADLINE, async {
            loop {
                match self.frame().await {
                    Ok(Some(frame)) => {
                        if frame.first() == Some(&ID_PIECE) {
                            return false;
                        }
                    }
                    Ok(None) | Err(_) => return true,
                }
            }
        })
        .await;
        return result.unwrap_or(false);
    }
}

fn request_message(index: u32, begin: u32, length: u32) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&index.to_be_bytes());
    payload.extend_from_slice(&begin.to_be_bytes());
    payload.extend_from_slice(&length.to_be_bytes());
    return wire_message(ID_REQUEST, &payload);
}

async fn serves_unaligned_ranges(seed: &Seed, fast: bool) -> Result<()> {
    let mut client = Client::connect(seed, fast, Opening::Normal).await?;
    client.wait_unchoked().await?;
    let last_len = (CONTENT_LENGTH - 2 * PIECE_LENGTH) as u32;
    ensure!(last_len == PIECE_LENGTH as u32 - 29);
    for (index, begin, length) in [
        (0, 0, 8192),
        (0, 8192, 8192),
        // Straddles rqbit's own 16 KiB chunk boundary.
        (1, 10_000, 16_384),
        (1, 1, 1),
        (0, 16_384, 16_384),
        // Unaligned short blocks at the very end of the (short) last piece.
        (2, last_len - 39, 39),
        (2, last_len - 1, 1),
        (2, 16_384, last_len - 16_384),
        // Repeat of an earlier range still works.
        (0, 8192, 8192),
    ] {
        client.fetch_exact(seed, index, begin, length).await?;
    }
    return Ok(());
}

async fn invalid_requests_are_rejected_under_fast(seed: &Seed) -> Result<()> {
    let mut client = Client::connect(seed, true, Opening::Normal).await?;
    client.wait_unchoked().await?;
    let last_len = (CONTENT_LENGTH - 2 * PIECE_LENGTH) as u32;
    for (index, begin, length) in [
        (3, 0, 100),
        (u32::MAX, 0, 1),
        (0, PIECE_LENGTH as u32, 1),
        (0, PIECE_LENGTH as u32 - 10, 11),
        (0, 0, 0),
        (0, u32::MAX, 16),
        (2, last_len - 10, 11),
    ] {
        client.request(index, begin, length).await?;
        client.expect_reject(index, begin, length).await?;
        // The connection must survive every reject.
        client.fetch_exact(seed, 1, 5, 100).await?;
    }
    return Ok(());
}

async fn invalid_requests_disconnect_without_fast(
    seed: &Seed,
    request: (u32, u32, u32),
) -> Result<()> {
    let mut client = Client::connect(seed, false, Opening::Normal).await?;
    client.wait_unchoked().await?;
    client.fetch_exact(seed, 0, 0, 100).await?;
    client.request(request.0, request.1, request.2).await?;
    ensure!(client.closed().await, "seed kept the connection open");
    return Ok(());
}

async fn oversized_request_disconnects(seed: &Seed, fast: bool) -> Result<()> {
    let mut client = Client::connect(seed, fast, Opening::Normal).await?;
    client.wait_unchoked().await?;
    client.request(0, 0, 16_385).await?;
    ensure!(
        client.closed().await,
        "seed kept a connection that requested more than 16 KiB"
    );
    return Ok(());
}

async fn keepalive_before_availability_is_accepted(seed: &Seed, fast: bool) -> Result<()> {
    let mut client = Client::connect(seed, fast, Opening::KeepAliveFirst).await?;
    client.wait_unchoked().await?;
    client.send(&[0, 0, 0, 0]).await?;
    client.fetch_exact(seed, 0, 123, 4567).await?;
    return Ok(());
}

async fn second_bitfield_disconnects(seed: &Seed) -> Result<()> {
    let mut client = Client::connect(seed, false, Opening::Normal).await?;
    client.wait_unchoked().await?;
    client.fetch_exact(seed, 0, 0, 100).await?;
    client.send(&wire_message(ID_BITFIELD, &[0])).await?;
    ensure!(client.closed().await, "second bitfield did not disconnect");
    return Ok(());
}

async fn bitfield_after_other_message_disconnects(seed: &Seed) -> Result<()> {
    // Interested is the first message; a bitfield after it is out of order.
    let mut client = Client::connect(seed, false, Opening::HandshakeOnly).await?;
    client.send(&wire_message(ID_INTERESTED, &[])).await?;
    client.send(&wire_message(ID_BITFIELD, &[0])).await?;
    ensure!(client.closed().await, "late bitfield did not disconnect");
    return Ok(());
}

async fn out_of_range_have_disconnects(seed: &Seed, fast: bool) -> Result<()> {
    let mut client = Client::connect(seed, fast, Opening::Normal).await?;
    client.wait_unchoked().await?;
    // A valid have keeps the connection up.
    client
        .send(&wire_message(ID_HAVE, &2u32.to_be_bytes()))
        .await?;
    client.fetch_exact(seed, 0, 0, 100).await?;
    client
        .send(&wire_message(ID_HAVE, &3u32.to_be_bytes()))
        .await?;
    ensure!(
        client.closed().await,
        "out-of-range have did not disconnect"
    );
    return Ok(());
}

macro_rules! scenario_test {
    ($name:ident, $fast:expr, $body:ident $(, $arg:expr)*) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $name() -> Result<()> {
            let seed = Seed::new($fast).await?;
            let result = timeout(Duration::from_secs(45), $body(&seed $(, $arg)*))
                .await
                .context("scenario exceeded its deadline")
                .and_then(|result| result);
            return seed.finish(result).await;
        }
    };
}

scenario_test!(
    legacy_seed_serves_unaligned_ranges,
    false,
    serves_unaligned_ranges,
    false
);
scenario_test!(
    fast_seed_serves_unaligned_ranges,
    true,
    serves_unaligned_ranges,
    true
);
scenario_test!(
    fast_seed_rejects_invalid_ranges_and_keeps_connection,
    true,
    invalid_requests_are_rejected_under_fast
);
scenario_test!(
    legacy_seed_disconnects_on_out_of_piece_range,
    false,
    invalid_requests_disconnect_without_fast,
    (0, PIECE_LENGTH as u32 - 10, 11)
);
scenario_test!(
    legacy_seed_disconnects_on_invalid_piece_index,
    false,
    invalid_requests_disconnect_without_fast,
    (3, 0, 100)
);
scenario_test!(
    legacy_seed_disconnects_on_zero_length_request,
    false,
    invalid_requests_disconnect_without_fast,
    (0, 0, 0)
);
scenario_test!(
    legacy_seed_disconnects_on_request_over_16_kib,
    false,
    oversized_request_disconnects,
    false
);
scenario_test!(
    fast_seed_disconnects_on_request_over_16_kib,
    true,
    oversized_request_disconnects,
    true
);
scenario_test!(
    legacy_seed_accepts_keepalive_before_bitfield,
    false,
    keepalive_before_availability_is_accepted,
    false
);
scenario_test!(
    fast_seed_accepts_keepalive_before_availability,
    true,
    keepalive_before_availability_is_accepted,
    true
);
scenario_test!(
    legacy_seed_disconnects_on_second_bitfield,
    false,
    second_bitfield_disconnects
);
scenario_test!(
    legacy_seed_disconnects_on_bitfield_after_other_message,
    false,
    bitfield_after_other_message_disconnects
);
scenario_test!(
    legacy_seed_disconnects_on_out_of_range_have,
    false,
    out_of_range_have_disconnects,
    false
);
scenario_test!(
    fast_seed_disconnects_on_out_of_range_have,
    true,
    out_of_range_have_disconnects,
    true
);
