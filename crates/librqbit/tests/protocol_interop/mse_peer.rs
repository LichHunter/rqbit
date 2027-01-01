//! A peer made of `librqbit-mse`: it listens (or dials) on TCP or uTP, runs the MSE handshake
//! with libtorrent through the crate's own `receive` and `initiate`, and tells the test what
//! happened. It holds a connection open until the test lets go, so that the oracle can be asked,
//! while the connection lives, how libtorrent sees it.
//!
//! Nothing here needs MSE support in rqbit. What the tests learn from it is what libtorrent
//! offers, chooses, accepts and refuses, which the tests of rqbit's own handshake are then held
//! to.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use librqbit_utp::UtpSocketUdp;
use mse::{
    Crypto, EncryptionOptions, MseError,
    handshake::{initiate, receive},
    stream::MseReader,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time::timeout,
};

use super::{common::DEADLINE, raw_tap::PLAIN_HANDSHAKE_PREFIX};

/// Which transport a test peer uses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerTransport {
    Tcp,
    Utp,
}

impl PeerTransport {
    /// The name the oracle knows the transport by.
    pub fn oracle_name(self) -> &'static str {
        return match self {
            Self::Tcp => "tcp",
            Self::Utp => "utp",
        };
    }
}

/// A 20-byte id a torrent may be known by as the MSE stream key (SKEY), which is tried against
/// what libtorrent names.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Candidate {
    /// The v1 info hash (SHA-1 of the info dictionary).
    V1,
    /// The first 20 bytes of the v2 info hash (SHA-256 of the info dictionary): what rqbit calls
    /// the truncated v2 hash, and the second of a torrent's `protocol_ids`.
    V2Head,
    /// The last 20 bytes of the v2 info hash: a control that no one should use.
    V2Tail,
    /// 20 bytes that belong to no torrent: a control that must never match.
    Unrelated,
}

/// The identity of a torrent, for building [`Candidate`]s.
#[derive(Clone, Debug)]
pub struct Ids {
    pub v1: Option<[u8; 20]>,
    pub v2: Option<[u8; 32]>,
}

impl Ids {
    /// From the hex strings the oracle and the torrent makers report.
    pub fn from_hex(hex: &(Option<String>, Option<String>)) -> Result<Self> {
        let decode = |text: &Option<String>| -> Result<Option<Vec<u8>>> {
            return text
                .as_deref()
                .map(|text| hex::decode(text).context("a hash that is not hex"))
                .transpose();
        };
        let v1 = decode(&hex.0)?.map(<[u8; 20]>::try_from);
        let v2 = decode(&hex.1)?.map(<[u8; 32]>::try_from);
        return Ok(Self {
            v1: v1
                .transpose()
                .map_err(|_| anyhow::anyhow!("a v1 hash of the wrong length"))?,
            v2: v2
                .transpose()
                .map_err(|_| anyhow::anyhow!("a v2 hash of the wrong length"))?,
        });
    }

    /// Every candidate this identity gives, in the order they are tried.
    pub fn candidates(&self) -> Vec<(Candidate, [u8; 20])> {
        let mut candidates = Vec::new();
        if let Some(v1) = self.v1 {
            candidates.push((Candidate::V1, v1));
        }
        if let Some(v2) = self.v2 {
            candidates.push((Candidate::V2Head, v2[..20].try_into().unwrap()));
            candidates.push((Candidate::V2Tail, v2[12..].try_into().unwrap()));
        }
        candidates.push((Candidate::Unrelated, [0xAB; 20]));
        return candidates;
    }

    pub fn id_of(&self, candidate: Candidate) -> Option<[u8; 20]> {
        return self
            .candidates()
            .into_iter()
            .find(|(kind, _)| *kind == candidate)
            .map(|(_, id)| id);
    }
}

/// Why an MSE handshake of the test peer did not finish.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MseFailure {
    /// Every crypto method that was offered is one the peer does not allow (`offered` as sent).
    NoCommonCrypto { offered: u32 },
    /// The stream key that was asked for is none of the candidates.
    UnknownTorrent,
    /// The connection ended (or failed) before the handshake did.
    Closed(String),
    /// Anything else, with the crate's description.
    Other(String),
}

impl From<MseError> for MseFailure {
    fn from(error: MseError) -> Self {
        return match error {
            MseError::NoCommonCrypto { offered, .. } => Self::NoCommonCrypto { offered },
            MseError::UnknownTorrent => Self::UnknownTorrent,
            MseError::Io(error) => Self::Closed(error.to_string()),
            other => Self::Other(other.to_string()),
        };
    }
}

/// What an MSE handshake gave.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MseSuccess {
    /// How the stream is protected from here on.
    pub crypto: Crypto,
    /// The stream key of the handshake.
    pub skey: [u8; 20],
    /// For a peer that received the handshake: which candidate the key is (the lookup was asked
    /// about every candidate).
    pub matched: Option<Candidate>,
}

/// What a test peer saw of one connection.
#[derive(Clone, Debug)]
pub struct Seen {
    /// Counted from 0 in the order connections were made.
    pub index: usize,
    /// For a peer that was dialed: its first 20 bytes were `\x13BitTorrent protocol`, a plain
    /// handshake, and no MSE. For a peer that dialed: the handshake it got back (after MSE, if
    /// it did MSE) is a plain one.
    pub plain_start: bool,
    /// The MSE handshake: `None` when the connection was plain.
    pub mse: Option<Result<MseSuccess, MseFailure>>,
    /// For a peer that received an MSE handshake: the candidates it was asked to match and
    /// whether each did.
    pub asked: Vec<(Candidate, bool)>,
    /// The BitTorrent handshake the other side sent (read after the MSE handshake, decrypted),
    /// if it sent one.
    pub handshake: Option<[u8; 68]>,
    /// The first bytes after that handshake: the length of the first message, and its id.
    pub next_message: Option<[u8; 5]>,
    /// The other side closed the connection before it sent what is asked for above.
    pub closed_early: bool,
}

impl Seen {
    fn new(index: usize) -> Self {
        return Self {
            index,
            plain_start: false,
            mse: None,
            asked: Vec::new(),
            handshake: None,
            next_message: None,
            closed_early: false,
        };
    }

    /// The crypto the MSE handshake ended with.
    pub fn crypto(&self) -> Option<Crypto> {
        return match &self.mse {
            Some(Ok(success)) => Some(success.crypto),
            _ => None,
        };
    }

    /// The failure of the MSE handshake, if it failed.
    pub fn failure(&self) -> Option<&MseFailure> {
        return match &self.mse {
            Some(Err(failure)) => Some(failure),
            _ => None,
        };
    }

    /// The info hash of the other side's BitTorrent handshake.
    pub fn handshake_hash(&self) -> Option<[u8; 20]> {
        return self
            .handshake
            .map(|handshake| handshake[28..48].try_into().unwrap());
    }
}

/// A plain BitTorrent handshake that announces the extension protocol (BEP 10), so that the peer
/// that reads it sends its extension handshake at once: something to read after the handshake.
pub fn plain_handshake(info_hash: [u8; 20]) -> [u8; 68] {
    let mut handshake = [0u8; 68];
    handshake[..20].copy_from_slice(PLAIN_HANDSHAKE_PREFIX);
    handshake[25] = 0x10;
    handshake[28..48].copy_from_slice(&info_hash);
    handshake[48..].copy_from_slice(b"-TEST00-mse-peer-001");
    return handshake;
}

/// What a listening test peer does with the connections that come.
#[derive(Clone, Debug)]
pub struct ListenConfig {
    /// `None`: a connection that is not plain is closed at once, as by a peer that does not
    /// know MSE.
    pub mse: Option<EncryptionOptions>,
    /// Answer a plain handshake; otherwise a plain connection is closed.
    pub accept_plain: bool,
    /// The torrent: what the MSE lookup is asked to match.
    pub ids: Ids,
}

/// A test peer that accepts connections, and what it saw of each.
pub struct ListeningPeer {
    address: SocketAddr,
    seen: mpsc::UnboundedReceiver<Seen>,
    release: watch::Sender<bool>,
    task: JoinHandle<()>,
    // Keeps the uTP socket (and with it its dispatcher) alive.
    _utp: Option<Arc<UtpSocketUdp>>,
}

impl ListeningPeer {
    pub async fn start(transport: PeerTransport, config: ListenConfig) -> Result<Self> {
        let (seen_tx, seen) = mpsc::unbounded_channel();
        let (release, gate) = watch::channel(false);
        let config = Arc::new(config);
        let (address, task, utp) = match transport {
            PeerTransport::Tcp => {
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let address = listener.local_addr()?;
                let task = tokio::spawn(async move {
                    let mut index = 0;
                    while let Ok((stream, _)) = listener.accept().await {
                        let (reader, writer) = stream.into_split();
                        tokio::spawn(serve(
                            reader,
                            writer,
                            index,
                            config.clone(),
                            seen_tx.clone(),
                            gate.clone(),
                        ));
                        index += 1;
                    }
                });
                (address, task, None)
            }
            PeerTransport::Utp => {
                let socket = UtpSocketUdp::new_udp((Ipv4Addr::LOCALHOST, 0).into()).await?;
                let address = socket.bind_addr();
                ensure!(address.port() != 0, "the uTP socket has no port");
                let task = tokio::spawn({
                    let socket = socket.clone();
                    async move {
                        let mut index = 0;
                        while let Ok(stream) = socket.accept().await {
                            let (reader, writer) = stream.split();
                            tokio::spawn(serve(
                                reader,
                                writer,
                                index,
                                config.clone(),
                                seen_tx.clone(),
                                gate.clone(),
                            ));
                            index += 1;
                        }
                    }
                });
                (address, task, Some(socket))
            }
        };
        return Ok(Self {
            address,
            seen,
            release,
            task,
            _utp: utp,
        });
    }

    /// Where libtorrent is told to connect.
    pub fn address(&self) -> SocketAddr {
        return self.address;
    }

    /// What the next connection turned out to be (waits for it).
    pub async fn next(&mut self) -> Result<Seen> {
        return timeout(DEADLINE, self.seen.recv())
            .await
            .context("no connection reached the test peer in time")?
            .context("the test peer ended");
    }

    /// Let go of the connections that are held open.
    pub fn release(&self) {
        let _ = self.release.send(true);
    }
}

impl Drop for ListeningPeer {
    fn drop(&mut self) {
        self.release();
        self.task.abort();
    }
}

/// One connection of a listening test peer.
async fn serve<R, W>(
    mut reader: R,
    mut writer: W,
    index: usize,
    config: Arc<ListenConfig>,
    seen_tx: mpsc::UnboundedSender<Seen>,
    mut gate: watch::Receiver<bool>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut seen = Seen::new(index);
    let outcome = serve_inner(&mut reader, &mut writer, &config, &mut seen).await;
    if let Err(error) = outcome {
        // The harness itself failed (not the peer under test): say so in the record.
        seen.mse = Some(Err(MseFailure::Other(format!("test peer: {error:#}"))));
    }
    let held = seen.handshake.is_some();
    let _ = seen_tx.send(seen);
    // A connection that got as far as a handshake is held until the test is done with it (so
    // that the oracle can look at it); one that failed is closed, which is what libtorrent
    // reports.
    if held {
        let _ = gate.wait_for(|released| *released).await;
    }
}

async fn serve_inner<R, W>(
    reader: &mut R,
    writer: &mut W,
    config: &ListenConfig,
    seen: &mut Seen,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut head = [0u8; 20];
    if timeout(DEADLINE, reader.read_exact(&mut head))
        .await
        .context("the connection sent nothing")?
        .is_err()
    {
        seen.closed_early = true;
        return Ok(());
    }
    seen.plain_start = head == *PLAIN_HANDSHAKE_PREFIX;
    if seen.plain_start {
        if !config.accept_plain {
            return Ok(());
        }
        let mut handshake = [0u8; 68];
        handshake[..20].copy_from_slice(&head);
        timeout(DEADLINE, reader.read_exact(&mut handshake[20..]))
            .await
            .context("the plain handshake was not completed")??;
        seen.handshake = Some(handshake);
        let hash = handshake[28..48].try_into().unwrap();
        writer.write_all(&plain_handshake(hash)).await?;
        writer.flush().await?;
        seen.next_message = read_next_message(reader).await;
        return Ok(());
    }
    let Some(options) = config.mse else {
        // Not a plain handshake and no MSE: close, as a peer that has none does.
        return Ok(());
    };
    // The 20 bytes are the beginning of the key exchange: give them back in front of the stream.
    let mut replay = MseReader::replay(head.to_vec(), &mut *reader);
    let mut asked = Vec::new();
    let candidates = config.ids.candidates();
    let established = receive(
        &mut replay,
        writer,
        |is_it| {
            let mut found = None;
            // Every candidate is asked about, so that the record shows which ones match.
            for (candidate, id) in &candidates {
                let matches = is_it(id);
                asked.push((*candidate, matches));
                if matches && found.is_none() {
                    found = Some(*id);
                }
            }
            return found;
        },
        &options,
    )
    .await;
    seen.asked = asked;
    let established = match established {
        Ok(established) => established,
        Err(error) => {
            seen.mse = Some(Err(error.into()));
            return Ok(());
        }
    };
    let matched = seen
        .asked
        .iter()
        .find(|(_, matches)| *matches)
        .map(|(candidate, _)| *candidate);
    seen.mse = Some(Ok(MseSuccess {
        crypto: established.crypto,
        skey: established.skey,
        matched,
    }));
    let mut reader = established.read.wrap(replay);
    let mut writer = established.write.wrap(&mut *writer);
    let mut handshake = [0u8; 68];
    if timeout(DEADLINE, reader.read_exact(&mut handshake))
        .await
        .context("the handshake after MSE was not completed")?
        .is_err()
    {
        seen.closed_early = true;
        return Ok(());
    }
    seen.handshake = Some(handshake);
    // Answer as the torrent that was asked for.
    writer
        .write_all(&plain_handshake(handshake[28..48].try_into().unwrap()))
        .await?;
    writer.flush().await?;
    seen.next_message = read_next_message(&mut reader).await;
    return Ok(());
}

/// The first 5 bytes after a handshake (a message's length and its id), if they come.
async fn read_next_message<R: AsyncRead + Unpin>(reader: &mut R) -> Option<[u8; 5]> {
    let mut bytes = [0u8; 5];
    return match timeout(DEADLINE, reader.read_exact(&mut bytes)).await {
        Ok(Ok(_)) => Some(bytes),
        _ => None,
    };
}

/// How a test peer dials.
#[derive(Clone, Debug)]
pub enum DialMode {
    /// An MSE handshake for the stream key `skey`, carrying a plain handshake for `handshake_hash`
    /// as its initial payload.
    Mse {
        skey: [u8; 20],
        handshake_hash: [u8; 20],
        options: EncryptionOptions,
    },
    /// A plain handshake for `handshake_hash`.
    Plain { handshake_hash: [u8; 20] },
}

/// A connection the test peer made, and what came of it.
pub struct Dialed {
    pub seen: Seen,
    /// The address the connection was made from: what the other side calls the peer.
    pub local: SocketAddr,
    release: watch::Sender<bool>,
    task: JoinHandle<()>,
    _utp: Option<Arc<UtpSocketUdp>>,
}

impl Dialed {
    /// Connect to `target` and do what `mode` says. The connection is kept open until this is
    /// dropped or released.
    pub async fn connect(
        transport: PeerTransport,
        target: SocketAddr,
        mode: DialMode,
    ) -> Result<Self> {
        let (done_tx, done_rx) = oneshot::channel();
        let (release, gate) = watch::channel(false);
        let (task, utp, local) = match transport {
            PeerTransport::Tcp => {
                let stream = TcpStream::connect(target).await?;
                let local = stream.local_addr()?;
                let (reader, writer) = stream.into_split();
                (
                    tokio::spawn(dial(reader, writer, mode, done_tx, gate)),
                    None,
                    local,
                )
            }
            PeerTransport::Utp => {
                let socket = UtpSocketUdp::new_udp((Ipv4Addr::LOCALHOST, 0).into()).await?;
                let stream = timeout(DEADLINE, socket.connect(target))
                    .await
                    .context("the uTP connection was not made in time")??;
                let (reader, writer) = stream.split();
                let local = socket.bind_addr();
                (
                    tokio::spawn(dial(reader, writer, mode, done_tx, gate)),
                    Some(socket),
                    local,
                )
            }
        };
        let seen = timeout(DEADLINE, done_rx)
            .await
            .context("the dial did not end in time")?
            .context("the dial task ended without a result")?;
        return Ok(Self {
            seen,
            local,
            release,
            task,
            _utp: utp,
        });
    }

    /// Close the connection.
    pub fn release(&self) {
        let _ = self.release.send(true);
    }
}

impl Drop for Dialed {
    fn drop(&mut self) {
        self.release();
        self.task.abort();
    }
}

async fn dial<R, W>(
    mut reader: R,
    mut writer: W,
    mode: DialMode,
    done: oneshot::Sender<Seen>,
    mut gate: watch::Receiver<bool>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut seen = Seen::new(0);
    if let Err(error) = dial_inner(&mut reader, &mut writer, mode, &mut seen).await {
        seen.mse = Some(Err(MseFailure::Other(format!("test peer: {error:#}"))));
    }
    let held = seen.handshake.is_some();
    let _ = done.send(seen);
    if held {
        let _ = gate.wait_for(|released| *released).await;
    }
}

async fn dial_inner<R, W>(
    reader: &mut R,
    writer: &mut W,
    mode: DialMode,
    seen: &mut Seen,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match mode {
        DialMode::Plain { handshake_hash } => {
            writer.write_all(&plain_handshake(handshake_hash)).await?;
            writer.flush().await?;
            let mut handshake = [0u8; 68];
            if timeout(DEADLINE, reader.read_exact(&mut handshake))
                .await
                .context("no answer to the plain handshake")?
                .is_err()
            {
                seen.closed_early = true;
                return Ok(());
            }
            seen.handshake = Some(handshake);
            seen.plain_start = true;
            seen.next_message = read_next_message(reader).await;
        }
        DialMode::Mse {
            skey,
            handshake_hash,
            options,
        } => {
            let established = initiate(
                reader,
                writer,
                &skey,
                &plain_handshake(handshake_hash),
                &options,
            )
            .await;
            let established = match established {
                Ok(established) => established,
                Err(error) => {
                    seen.mse = Some(Err(error.into()));
                    return Ok(());
                }
            };
            seen.mse = Some(Ok(MseSuccess {
                crypto: established.crypto,
                skey: established.skey,
                matched: None,
            }));
            let mut reader = established.read.wrap(&mut *reader);
            let mut writer = established.write.wrap(&mut *writer);
            let mut handshake = [0u8; 68];
            if timeout(DEADLINE, reader.read_exact(&mut handshake))
                .await
                .context("no answer to the handshake after MSE")?
                .is_err()
            {
                seen.closed_early = true;
                return Ok(());
            }
            seen.handshake = Some(handshake);
            seen.plain_start = handshake.starts_with(PLAIN_HANDSHAKE_PREFIX);
            seen.next_message = read_next_message(&mut reader).await;
            // Nothing more to say; the writer stays open.
            let _ = &mut writer;
        }
    }
    return Ok(());
}
