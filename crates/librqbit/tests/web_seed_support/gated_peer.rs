#![allow(clippy::needless_return)]

//! A seeder that speaks the peer wire protocol by hand and does only what the test lets it do.
//!
//! The session dials it (`AddTorrentOptions::initial_peers`). What it does is decided by gates
//! that the test opens, never by a timer:
//!
//! - the bitfield is sent when the test calls [`GatedPeer::open`] (or at once, by configuration);
//! - a block is answered when a permit is there for it ([`GatedPeer::allow`]), so "serves exactly
//!   k pieces and then stalls" is `allow(k * blocks_per_piece)`;
//! - a piece can be held back ([`GatedPeer::hold_piece`]) so that the request for it is seen, and
//!   not answered, until [`GatedPeer::release_piece`];
//! - the connection ends when the test says so ([`GatedPeer::disconnect`]).
//!
//! It announces a request queue of `request_window` blocks (BEP 10 `reqq`), so a window of 1 makes
//! the session ask for one block at a time and reserve one piece at a time: what the session has
//! reserved for the peer is known exactly.
//!
//! `latency` is a floor on the time a block takes to be answered (a link that is not instant). It
//! is not used to wait for anything: nothing in a test depends on it being short, and it exists
//! only because the session's own measure of a peer's speed (the average time of its pieces, in
//! whole milliseconds) is `None` for a peer that answers in less than a millisecond, and such a
//! peer is never allowed to take a piece from a slower source.

use std::{
    collections::{BTreeSet, VecDeque},
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use librqbit_protocol_test_support::peer::{handshake, wire_message};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        TcpListener,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::{Semaphore, mpsc, watch},
    task::JoinHandle,
};

/// The size of a block that a session asks for.
pub const CHUNK: usize = 16384;

const MSG_UNCHOKE: u8 = 1;
const MSG_INTERESTED: u8 = 2;
const MSG_BITFIELD: u8 = 5;
const MSG_REQUEST: u8 = 6;
const MSG_PIECE: u8 = 7;
const MSG_CANCEL: u8 = 8;
const MSG_EXTENDED: u8 = 20;

/// What a [`GatedPeer`] is.
#[derive(Clone)]
pub struct PeerConfig {
    /// The 20 bytes of the handshake: the v1 hash, or for a v2-only torrent the truncated v2 hash.
    pub info_hash: [u8; 20],
    /// The answer to the handshake says that it is a BEP 52 connection.
    pub v2: bool,
    /// The bytes of the torrent's one file.
    pub content: Arc<Vec<u8>>,
    pub piece_length: usize,
    /// The pieces that it has (its bitfield).
    pub pieces: Vec<u32>,
    /// Blocks that the session may have asked for and not got (`reqq`).
    pub request_window: u32,
    /// The least time that the answer to a block takes.
    pub latency: Duration,
    /// Send the bitfield at once, and not when the test says so.
    pub open: bool,
    /// Unchoke the session when it says that it is interested. A peer that does not is one that
    /// has the pieces and gives none.
    pub unchoke: bool,
    /// Blocks that it answers from the start.
    pub blocks: usize,
    /// Accept another connection when the first one ends (the session starting again).
    pub accept_again: bool,
}

impl PeerConfig {
    pub fn new(info_hash: [u8; 20], content: Arc<Vec<u8>>, piece_length: usize) -> Self {
        let piece_count = content.len().div_ceil(piece_length);
        return Self {
            info_hash,
            v2: false,
            content,
            piece_length,
            pieces: (0..u32::try_from(piece_count).expect("piece count")).collect(),
            request_window: 1,
            latency: Duration::ZERO,
            open: false,
            unchoke: true,
            blocks: 0,
            accept_again: false,
        };
    }

    pub fn piece_count(&self) -> usize {
        return self.content.len().div_ceil(self.piece_length);
    }
}

/// A block, as `(piece, offset)`.
pub type Block = (u32, u32);

/// What the peer has seen and done.
#[derive(Clone, Debug, Default)]
pub struct PeerLog {
    /// Connections accepted, with a finished handshake.
    pub connections: usize,
    /// Whether one is open now.
    pub connected: bool,
    /// The session said that it is interested (on any connection).
    pub interested: bool,
    /// Requests that arrived: `(piece, offset, length)`, in order.
    pub requests: Vec<(u32, u32, u32)>,
    /// Requests that were cancelled.
    pub cancels: Vec<(u32, u32, u32)>,
    /// Blocks that were answered, in order.
    pub served: Vec<Block>,
    /// The first error of a connection that did not end by being closed.
    pub error: Option<String>,
}

struct Shared {
    permits: Semaphore,
    open: watch::Sender<bool>,
    held: watch::Sender<BTreeSet<u32>>,
    kicks: watch::Sender<u64>,
    log: Mutex<PeerLog>,
    version: watch::Sender<u64>,
}

impl Shared {
    fn update(&self, change: impl FnOnce(&mut PeerLog)) {
        change(&mut self.log.lock().unwrap());
        self.version.send_modify(|version| *version += 1);
    }
}

pub struct GatedPeer {
    address: SocketAddr,
    shared: Arc<Shared>,
    task: JoinHandle<()>,
}

impl Drop for GatedPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

enum Event {
    Interested,
    Request(u32, u32, u32),
    Cancel(u32, u32, u32),
    Closed(Option<String>),
}

impl GatedPeer {
    pub async fn bind(config: PeerConfig) -> Result<Self> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let shared = Arc::new(Shared {
            permits: Semaphore::new(config.blocks),
            open: watch::channel(config.open).0,
            held: watch::channel(BTreeSet::new()).0,
            kicks: watch::channel(0).0,
            log: Mutex::new(PeerLog::default()),
            version: watch::channel(0).0,
        });
        let task = tokio::spawn(accept(listener, shared.clone(), config.clone()));
        return Ok(Self {
            address,
            shared,
            task,
        });
    }

    pub fn address(&self) -> SocketAddr {
        return self.address;
    }

    /// Lets the peer send its bitfield (to the connection that is open, or the next one).
    pub fn open(&self) {
        self.shared.open.send_replace(true);
    }

    /// Lets the peer answer `blocks` more blocks.
    pub fn allow(&self, blocks: usize) {
        self.shared.permits.add_permits(blocks);
    }

    /// From now on a request for a block of `piece` is seen and not answered, until
    /// [`Self::release_piece`].
    pub fn hold_piece(&self, piece: u32) {
        self.shared.held.send_modify(|held| {
            held.insert(piece);
        });
    }

    pub fn release_piece(&self, piece: u32) {
        self.shared.held.send_modify(|held| {
            held.remove(&piece);
        });
    }

    /// Ends the connection that is open (nothing if there is none).
    pub fn disconnect(&self) {
        self.shared.kicks.send_modify(|kicks| *kicks += 1);
    }

    pub fn log(&self) -> PeerLog {
        return self.shared.log.lock().unwrap().clone();
    }

    /// Waits until `done` says yes about the log. Looked at once at the start and again after
    /// every change: it does not poll.
    pub async fn wait_for(&self, mut done: impl FnMut(&PeerLog) -> bool) -> Result<PeerLog> {
        let mut changes = self.shared.version.subscribe();
        loop {
            let log = self.log();
            if let Some(error) = &log.error {
                anyhow::bail!("the peer failed: {error}");
            }
            if done(&log) {
                return Ok(log);
            }
            changes.changed().await.context("the peer is gone")?;
        }
    }

    pub async fn wait_for_connections(&self, count: usize) -> Result<PeerLog> {
        return self.wait_for(|log| log.connections >= count).await;
    }

    pub async fn wait_for_requests(&self, count: usize) -> Result<PeerLog> {
        return self.wait_for(|log| log.requests.len() >= count).await;
    }

    pub async fn wait_for_request_of_piece(&self, piece: u32) -> Result<PeerLog> {
        return self
            .wait_for(|log| log.requests.iter().any(|request| request.0 == piece))
            .await;
    }
}

async fn accept(listener: TcpListener, shared: Arc<Shared>, config: PeerConfig) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let result = serve(stream, &shared, &config).await;
        shared.update(|log| {
            log.connected = false;
            if let Err(error) = result
                && log.error.is_none()
                && !error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| is_disconnect(error.kind()))
            {
                log.error = Some(format!("{error:#}"));
            }
        });
        if !config.accept_again {
            return;
        }
    }
}

/// Reads the messages of the session and hands them on, until the connection ends.
async fn read_messages(mut reader: OwnedReadHalf, events: mpsc::UnboundedSender<Event>) {
    let outcome: std::io::Result<()> = async {
        loop {
            let mut length = [0u8; 4];
            reader.read_exact(&mut length).await?;
            let length = u32::from_be_bytes(length) as usize;
            if length == 0 {
                continue;
            }
            let mut message = vec![0u8; length];
            reader.read_exact(&mut message).await?;
            let word = |at: usize| u32::from_be_bytes(message[at..at + 4].try_into().unwrap());
            let event = match message[0] {
                MSG_INTERESTED => Event::Interested,
                MSG_REQUEST if length == 13 => Event::Request(word(1), word(5), word(9)),
                MSG_CANCEL if length == 13 => Event::Cancel(word(1), word(5), word(9)),
                _ => continue,
            };
            if events.send(event).is_err() {
                return Ok(());
            }
        }
    }
    .await;
    // A session leaves by ending the stream, or by resetting it; anything else is not.
    let error = match outcome {
        Err(error) if !is_disconnect(error.kind()) => Some(error.to_string()),
        _ => None,
    };
    let _ = events.send(Event::Closed(error));
}

fn is_disconnect(kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, UnexpectedEof};
    return matches!(
        kind,
        UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe
    );
}

async fn serve(
    stream: tokio::net::TcpStream,
    shared: &Arc<Shared>,
    config: &PeerConfig,
) -> Result<()> {
    let (mut reader, mut writer) = stream.into_split();
    let mut kicks = shared.kicks.subscribe();
    let mut greeting = [0u8; 68];
    reader.read_exact(&mut greeting).await?;
    ensure!(
        &greeting[..20] == b"\x13BitTorrent protocol",
        "not the BitTorrent protocol"
    );
    ensure!(
        greeting[28..48] == config.info_hash,
        "the handshake is for another torrent"
    );
    // The extension bit, so that the request window can be announced.
    let mut reserved = [0u8; 8];
    reserved[5] = 0x10;
    if config.v2 {
        reserved[7] |= 0x10;
    }
    let mut peer_id = [b'x'; 20];
    peer_id[..8].copy_from_slice(b"-GP0001-");
    writer
        .write_all(&handshake(config.info_hash, peer_id, reserved))
        .await?;
    let mut extended = vec![0u8];
    extended.extend_from_slice(format!("d1:mde4:reqqi{}ee", config.request_window).as_bytes());
    writer
        .write_all(&wire_message(MSG_EXTENDED, &extended))
        .await?;
    shared.update(|log| {
        log.connections += 1;
        log.connected = true;
    });

    let (events, mut incoming) = mpsc::unbounded_channel();
    let reader_task = tokio::spawn(read_messages(reader, events));
    let outcome = converse(shared, config, &mut writer, &mut incoming, &mut kicks).await;
    reader_task.abort();
    return outcome;
}

async fn converse(
    shared: &Arc<Shared>,
    config: &PeerConfig,
    writer: &mut OwnedWriteHalf,
    incoming: &mut mpsc::UnboundedReceiver<Event>,
    kicks: &mut watch::Receiver<u64>,
) -> Result<()> {
    // Not before the test says so; a kick or the end of the connection leaves early.
    let mut open = shared.open.subscribe();
    let mut queue: VecDeque<(u32, u32, u32)> = VecDeque::new();
    let mut announced = false;
    let mut unchoked = false;
    loop {
        if !announced && *open.borrow_and_update() {
            announced = true;
            let mut bits = vec![0u8; config.piece_count().div_ceil(8)];
            for piece in &config.pieces {
                bits[*piece as usize / 8] |= 0x80 >> (*piece % 8);
            }
            writer.write_all(&wire_message(MSG_BITFIELD, &bits)).await?;
        }
        let serve_next = announced && unchoked && !queue.is_empty();
        tokio::select! {
            biased;
            _ = kicks.changed() => return Ok(()),
            _ = open.changed(), if !announced => {}
            event = incoming.recv() => match event {
                None | Some(Event::Closed(None)) => return Ok(()),
                Some(Event::Closed(Some(error))) => anyhow::bail!("reading: {error}"),
                Some(Event::Interested) => {
                    shared.update(|log| log.interested = true);
                    if config.unchoke && !unchoked {
                        unchoked = true;
                        writer.write_all(&wire_message(MSG_UNCHOKE, &[])).await?;
                    }
                }
                Some(Event::Request(piece, begin, length)) => {
                    shared.update(|log| log.requests.push((piece, begin, length)));
                    queue.push_back((piece, begin, length));
                }
                Some(Event::Cancel(piece, begin, length)) => {
                    shared.update(|log| log.cancels.push((piece, begin, length)));
                    queue.retain(|request| *request != (piece, begin, length));
                }
            },
            permit = shared.permits.acquire(), if serve_next => {
                permit?.forget();
                let (piece, begin, length) = queue.pop_front().expect("a request is queued");
                // The piece may be held back: the permit is kept, and the block waits.
                let mut held = shared.held.subscribe();
                tokio::select! {
                    _ = kicks.changed() => return Ok(()),
                    released = held.wait_for(|held| !held.contains(&piece)) => {
                        released.context("the peer is gone")?;
                    }
                }
                if !config.latency.is_zero() {
                    tokio::time::sleep(config.latency).await;
                }
                let start = piece as usize * config.piece_length + begin as usize;
                let data = config
                    .content
                    .get(start..start + length as usize)
                    .context("a request outside the file")?;
                let mut payload = Vec::with_capacity(8 + data.len());
                payload.extend_from_slice(&piece.to_be_bytes());
                payload.extend_from_slice(&begin.to_be_bytes());
                payload.extend_from_slice(data);
                // Logged before it is written: whatever the session does with the block, the
                // log has it already.
                shared.update(|log| log.served.push((piece, begin)));
                writer.write_all(&wire_message(MSG_PIECE, &payload)).await?;
            }
        }
    }
}
