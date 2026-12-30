#![allow(clippy::needless_return)]

#[allow(dead_code)]
mod common;

use std::{
    collections::{BTreeSet, VecDeque},
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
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
    net::{TcpListener, TcpStream},
    task::yield_now,
    time::{Instant, timeout, timeout_at},
};

const PIECE_LENGTH: usize = 16 * 1024;
const PEER_DEADLINE: Duration = Duration::from_secs(10);
const SCENARIO_DEADLINE: Duration = Duration::from_secs(45);
const SILENCE: Duration = Duration::from_millis(250);

struct Seed {
    session: LocalSession,
    fixture: TorrentFixture,
    handle: Arc<ManagedTorrent>,
    _root: TempDir,
}

impl Seed {
    async fn new(piece_count: usize, super_seeding: bool, fast: bool) -> Result<Self> {
        let root = TempDir::new()?;
        let fixture = TorrentFixture::single_file(
            "superseed.bin",
            101,
            piece_count * PIECE_LENGTH - 29,
            PIECE_LENGTH,
        )?;
        fixture.write_seed(root.path())?;
        let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
        let mut options = AddTorrentOptions {
            enable_fast: fast,
            overwrite: true,
            disable_trackers: true,
            peer_opts: Some(PeerConnectionOptions {
                read_write_timeout: Some(SCENARIO_DEADLINE),
                ..Default::default()
            }),
            ..Default::default()
        };
        ensure!(!options.super_seeding, "superseeding must default to false");
        if super_seeding {
            options.super_seeding = true;
        }
        let handle = timeout(
            DEADLINE,
            session.add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(options),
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
        ensure!(handle.stats().live.is_some(), "fixture is not live");
        ensure!(handle.info_hash().0 == fixture.info_hash);
        return Ok(Self {
            session,
            fixture,
            handle,
            _root: root,
        });
    }

    fn address(&self) -> Result<SocketAddr> {
        let address = self.session.listen_addr().context("seed has no listener")?;
        ensure!(address.ip() == Ipv4Addr::LOCALHOST);
        return Ok(address);
    }

    async fn finish(&self, result: Result<()>) -> Result<()> {
        let cleanup = self.session.shutdown().await;
        result?;
        return cleanup;
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Availability {
    Bitfield(Vec<u8>),
    HaveNone,
    HaveAll,
    Have(u32),
}

#[derive(Default)]
struct LeecherConnectOptions {
    known_pieces: Vec<u32>,
    legacy_first_have: bool,
    allow_provisional_known_grant: bool,
    delayed_interest: bool,
    extended: bool,
    omit_bitfield: bool,
    extended_before_availability: bool,
    oracle_extensions: bool,
}

struct RawLeecher {
    socket: TcpStream,
    buffered: Vec<u8>,
    identity: u8,
    fast: bool,
    super_seeding: bool,
    first_frame: bool,
    unchoked: bool,
    interested_sent: bool,
    extended_handshake_seen: bool,
    transcript: Vec<Availability>,
    advertisements: Vec<u32>,
    allow_provisional_known_grant: bool,
    provisional_known_grant: Option<u32>,
    initial_known_pieces: BTreeSet<u32>,
    pending: VecDeque<u32>,
    content: Vec<Option<Vec<u8>>>,
    seed_pieces: BTreeSet<u32>,
    relay_pieces: BTreeSet<u32>,
    sent_haves: Vec<u32>,
}

impl RawLeecher {
    async fn connect(seed: &Seed, identity: u8, fast: bool, super_seeding: bool) -> Result<Self> {
        return Self::connect_with_options(
            seed,
            identity,
            fast,
            super_seeding,
            LeecherConnectOptions::default(),
        )
        .await;
    }

    async fn connect_with_options(
        seed: &Seed,
        identity: u8,
        fast: bool,
        super_seeding: bool,
        options: LeecherConnectOptions,
    ) -> Result<Self> {
        ensure!(
            !options.allow_provisional_known_grant
                || !fast && super_seeding && !options.known_pieces.is_empty(),
            "provisional known grants require explicit nonempty legacy superseed options"
        );
        ensure!(
            !options.omit_bitfield
                || !fast
                    && options.extended
                    && options.known_pieces.is_empty()
                    && !options.legacy_first_have,
            "omitting availability requires an empty legacy BEP10 peer"
        );
        ensure!(
            !(options.extended_before_availability || options.oracle_extensions)
                || options.extended,
            "oracle fields and extension-first order require BEP10 support"
        );
        return timeout(PEER_DEADLINE, async {
            let mut socket = TcpStream::connect(seed.address()?).await?;
            socket.set_nodelay(true)?;
            let mut reserved = [0; 8];
            if options.extended {
                reserved[5] = 0x10;
            }
            if fast {
                reserved[7] = 0x04;
            }
            socket
                .write_all(&handshake(seed.fixture.info_hash, [identity; 20], reserved))
                .await?;
            let mut greeting = [0; 68];
            socket.read_exact(&mut greeting).await?;
            let (received, _) = Handshake::deserialize(&greeting)?;
            ensure!(received.info_hash.0 == seed.fixture.info_hash);
            ensure!(received.supports_fast() == fast, "Fast capability mismatch");
            ensure!(!options.extended || received.supports_extended());
            let piece_count = piece_count(&seed.fixture);
            let mut content = vec![None; piece_count];
            let mut bitmap = vec![0; piece_count.div_ceil(8)];
            for piece in &options.known_pieces {
                let index = usize::try_from(*piece)?;
                ensure!(index < piece_count, "known piece out of bounds");
                ensure!(content[index].is_none(), "duplicate initially known piece");
                content[index] = Some(piece_bytes(&seed.fixture, *piece)?.to_vec());
                bitmap[index / 8] |= 1 << (7 - index % 8);
            }
            let extended = if options.extended {
                if options.oracle_extensions {
                    Some(oracle_extended_handshake(
                        &seed.fixture,
                        socket.local_addr()?.port(),
                    )?)
                } else {
                    Some(wire_message(
                        20,
                        b"\0d1:md11:lt_donthavei7e6:ut_pexi1ee4:reqqi2000ee",
                    ))
                }
            } else {
                None
            };
            if let Some(message) = extended
                .as_ref()
                .filter(|_| options.extended_before_availability)
            {
                socket.write_all(message).await?;
            }
            if !options.omit_bitfield {
                if options.legacy_first_have {
                    ensure!(!fast && options.known_pieces.len() == 1);
                    socket
                        .write_all(&wire_message(4, &options.known_pieces[0].to_be_bytes()))
                        .await?;
                } else if fast && options.known_pieces.is_empty() {
                    socket.write_all(&wire_message(15, &[])).await?;
                } else {
                    socket.write_all(&wire_message(5, &bitmap)).await?;
                }
            }
            if let Some(message) = extended
                .as_ref()
                .filter(|_| !options.extended_before_availability)
            {
                socket.write_all(message).await?;
            }
            if !options.delayed_interest {
                socket.write_all(&wire_message(2, &[])).await?;
            }
            return Ok(Self {
                socket,
                buffered: Vec::new(),
                identity,
                fast,
                super_seeding,
                first_frame: true,
                unchoked: false,
                interested_sent: !options.delayed_interest,
                extended_handshake_seen: false,
                transcript: Vec::new(),
                advertisements: Vec::new(),
                allow_provisional_known_grant: options.allow_provisional_known_grant,
                provisional_known_grant: None,
                initial_known_pieces: options.known_pieces.iter().copied().collect(),
                pending: VecDeque::new(),
                content,
                seed_pieces: BTreeSet::new(),
                relay_pieces: BTreeSet::new(),
                sent_haves: Vec::new(),
            });
        })
        .await
        .context("fresh raw leecher connection timed out")?;
    }

    async fn frame(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            if self.buffered.len() >= 4 {
                let length = u32::from_be_bytes(self.buffered[..4].try_into()?) as usize;
                ensure!(length <= 64 * 1024, "oversized seed frame");
                if self.buffered.len() >= length + 4 {
                    return Ok(Some(self.buffered.drain(..length + 4).skip(4).collect()));
                }
            }
            let received = self.socket.read_buf(&mut self.buffered).await?;
            if received == 0 {
                ensure!(self.buffered.is_empty(), "seed closed inside a frame");
                return Ok(None);
            }
        }
    }

    fn observe(&mut self, frame: &[u8]) -> Result<()> {
        if self.fast && self.first_frame {
            ensure!(
                matches!(frame.first().copied(), Some(5 | 14 | 15)),
                "Fast initial message is not availability: {frame:?}"
            );
        }
        self.first_frame = false;
        match frame.first().copied() {
            None => {}
            Some(0 | 1) => {
                ensure!(frame.len() == 1, "malformed choke state");
                self.unchoked = frame[0] == 1;
            }
            Some(4) => {
                ensure!(frame.len() == 5, "malformed HAVE");
                let piece = u32::from_be_bytes(frame[1..5].try_into()?);
                self.transcript.push(Availability::Have(piece));
                ensure!(
                    matches!(
                        self.transcript.first(),
                        Some(
                            Availability::Bitfield(_)
                                | Availability::HaveNone
                                | Availability::HaveAll
                        )
                    ),
                    "HAVE preceded initial availability: {:?}",
                    self.transcript
                );
                ensure!((piece as usize) < self.content.len(), "HAVE out of bounds");
                ensure!(
                    !self.advertisements.contains(&piece),
                    "duplicate piece advertisement: {:?}",
                    self.transcript
                );
                if self.content[piece as usize].is_some() {
                    ensure!(
                        self.allow_provisional_known_grant
                            && !self.fast
                            && self.provisional_known_grant.is_none()
                            && self.advertisements.is_empty()
                            && self.initial_known_pieces.contains(&piece),
                        "advertised an already possessed piece: {:?}",
                        self.transcript
                    );
                    self.provisional_known_grant = Some(piece);
                    self.advertisements.push(piece);
                    return Ok(());
                }
                self.advertisements.push(piece);
                self.pending.push_back(piece);
            }
            Some(5) => {
                self.transcript
                    .push(Availability::Bitfield(frame[1..].to_vec()));
                ensure!(self.transcript.len() == 1, "late or duplicate bitfield");
                ensure!(frame.len() == 1 + self.content.len().div_ceil(8));
                if self.super_seeding {
                    ensure!(
                        frame[1..].iter().all(|byte| *byte == 0),
                        "superseed disclosed its real bitmap: {:?}",
                        self.transcript
                    );
                } else {
                    ensure!(
                        frame[1..] == full_bitfield(self.content.len()),
                        "normal seed did not expose full availability: {:?}",
                        self.transcript
                    );
                }
            }
            Some(14) => {
                self.transcript.push(Availability::HaveAll);
                ensure!(
                    frame.len() == 1 && self.fast,
                    "unnegotiated/malformed HaveAll"
                );
                ensure!(
                    !self.super_seeding,
                    "superseed sent HaveAll: {:?}",
                    self.transcript
                );
                ensure!(self.transcript.len() == 1, "late or duplicate HaveAll");
            }
            Some(15) => {
                self.transcript.push(Availability::HaveNone);
                ensure!(
                    frame.len() == 1 && self.fast,
                    "unnegotiated/malformed HaveNone"
                );
                ensure!(self.super_seeding, "normal full seed sent HaveNone");
                ensure!(self.transcript.len() == 1, "late or duplicate HaveNone");
            }
            Some(13 | 17) => {
                ensure!(
                    self.fast && frame.len() == 5,
                    "unnegotiated/malformed Fast hint"
                );
                ensure!(
                    (u32::from_be_bytes(frame[1..5].try_into()?) as usize) < self.content.len(),
                    "Fast hint out of bounds"
                );
            }
            Some(20) => {
                ensure!(frame.len() >= 2, "malformed extended message");
                if frame[1] == 0 {
                    let handshake: peer_binary_protocol::extended::handshake::ExtendedHandshake<
                        buffers::ByteBuf<'_>,
                    > = bencode::from_bytes(&frame[2..])
                        .map_err(|error| anyhow::anyhow!("{error}"))?;
                    ensure!(
                        !self.super_seeding || handshake.upload_only != Some(1),
                        "superseed advertised upload_only=1 in a BEP10 handshake or update: {handshake:?}"
                    );
                    self.extended_handshake_seen = true;
                }
            }
            Some(7) => bail!("seed sent an unsolicited piece"),
            Some(16) => bail!("seed rejected a valid advertised-piece request: {frame:?}"),
            _ => {}
        }
        return Ok(());
    }

    async fn next_advertisement(&mut self) -> Result<u32> {
        return timeout(PEER_DEADLINE, async {
            loop {
                if let Some(piece) = self.pending.pop_front() {
                    return Ok(piece);
                }
                let frame = self.frame().await?.context("seed closed before its HAVE")?;
                self.observe(&frame)?;
            }
        })
        .await
        .with_context(|| format!("leecher {} never received its next HAVE", self.identity))?;
    }

    async fn initial_availability(&mut self) -> Result<()> {
        return timeout(PEER_DEADLINE, async {
            while self.transcript.is_empty() {
                let frame = self
                    .frame()
                    .await?
                    .context("seed omitted initial availability")?;
                self.observe(&frame)?;
            }
            return Ok(());
        })
        .await
        .context("waiting for initial availability timed out")?;
    }

    async fn quiet(&mut self) -> Result<()> {
        ensure!(
            self.pending.is_empty(),
            "extra queued HAVE: {:?}",
            self.transcript
        );
        let have_count = self.advertisements.len();
        let deadline = Instant::now() + SILENCE;
        loop {
            match timeout_at(deadline, self.frame()).await {
                Err(_) => return Ok(()),
                Ok(frame) => {
                    let frame = frame?.context("seed disconnected during bounded silence")?;
                    self.observe(&frame)?;
                    ensure!(
                        self.advertisements.len() == have_count,
                        "unexpected advance/full HAVE broadcast: {:?}",
                        self.transcript
                    );
                }
            }
        }
    }

    async fn fetch(&mut self, fixture: &TorrentFixture, piece: u32) -> Result<()> {
        let expected = piece_bytes(fixture, piece)?;
        ensure!(self.content[piece as usize].is_none());
        if self.super_seeding {
            ensure!(
                self.advertisements.contains(&piece),
                "piece was not advertised"
            );
        }
        return timeout(PEER_DEADLINE, async {
            while !self.unchoked {
                let frame = self
                    .frame()
                    .await?
                    .context("seed closed before unchoking")?;
                self.observe(&frame)?;
            }
            let mut request = Vec::new();
            request.extend_from_slice(&piece.to_be_bytes());
            request.extend_from_slice(&0u32.to_be_bytes());
            request.extend_from_slice(&u32::try_from(expected.len())?.to_be_bytes());
            self.socket.write_all(&wire_message(6, &request)).await?;
            loop {
                let frame = self
                    .frame()
                    .await?
                    .context("seed closed a valid piece request")?;
                if frame.first() == Some(&7) {
                    ensure!(frame.len() == 9 + expected.len(), "wrong piece block size");
                    ensure!(u32::from_be_bytes(frame[1..5].try_into()?) == piece);
                    ensure!(frame[5..9] == [0; 4], "wrong piece block offset");
                    ensure!(
                        frame[9..] == *expected,
                        "seed uploaded corrupt fixture bytes"
                    );
                    self.content[piece as usize] = Some(frame[9..].to_vec());
                    ensure!(self.seed_pieces.insert(piece), "duplicate seed download");
                    return Ok(());
                }
                self.observe(&frame)?;
            }
        })
        .await
        .with_context(|| format!("leecher {} could not fetch piece {piece}", self.identity))?;
    }

    async fn send_have(&mut self, piece: u32) -> Result<()> {
        ensure!(
            self.content
                .get(piece as usize)
                .is_some_and(Option::is_some),
            "cannot announce possession without received and verified bytes"
        );
        timeout(
            PEER_DEADLINE,
            self.socket
                .write_all(&wire_message(4, &piece.to_be_bytes())),
        )
        .await
        .context("sending verified HAVE timed out")??;
        self.sent_haves.push(piece);
        return Ok(());
    }

    async fn send_interested(&mut self) -> Result<()> {
        ensure!(!self.interested_sent, "Interested was already sent");
        timeout(PEER_DEADLINE, self.socket.write_all(&wire_message(2, &[])))
            .await
            .context("sending delayed Interested timed out")??;
        self.interested_sent = true;
        return Ok(());
    }

    async fn refetch(&mut self, fixture: &TorrentFixture, piece: u32) -> Result<Vec<u8>> {
        let expected = piece_bytes(fixture, piece)?;
        ensure!(
            self.unchoked,
            "re-request requires the existing unchoked connection"
        );
        ensure!(self.advertisements.contains(&piece));
        ensure!(self.seed_pieces.contains(&piece));
        ensure!(self.content[piece as usize].as_deref() == Some(expected));
        return timeout(PEER_DEADLINE, async {
            let mut request = Vec::new();
            request.extend_from_slice(&piece.to_be_bytes());
            request.extend_from_slice(&0u32.to_be_bytes());
            request.extend_from_slice(&u32::try_from(expected.len())?.to_be_bytes());
            self.socket.write_all(&wire_message(6, &request)).await?;
            loop {
                let frame = self
                    .frame()
                    .await?
                    .context("seed closed a valid old advertised-piece re-request")?;
                if frame.first() == Some(&7) {
                    ensure!(
                        frame.len() == 9 + expected.len(),
                        "wrong re-requested block size"
                    );
                    ensure!(u32::from_be_bytes(frame[1..5].try_into()?) == piece);
                    ensure!(frame[5..9] == [0; 4], "wrong re-requested block offset");
                    ensure!(
                        frame[9..] == *expected,
                        "old-piece re-request corrupted bytes"
                    );
                    return Ok(frame[9..].to_vec());
                }
                self.observe(&frame)?;
            }
        })
        .await
        .with_context(|| {
            format!(
                "leecher {} could not re-request old piece {piece}",
                self.identity
            )
        })?;
    }

    fn verify_complete(&self, fixture: &TorrentFixture) -> Result<()> {
        let mut reconstructed = Vec::with_capacity(fixture.content.len());
        for (piece, bytes) in self.content.iter().enumerate() {
            reconstructed.extend_from_slice(
                bytes
                    .as_deref()
                    .with_context(|| format!("missing piece {piece}"))?,
            );
        }
        fixture.verify(&reconstructed)?;
        ensure!(self.seed_pieces.is_disjoint(&self.relay_pieces));
        ensure!(self.seed_pieces.len() + self.relay_pieces.len() == self.content.len());
        ensure!(self.sent_haves.len() == self.content.len());
        return Ok(());
    }

    async fn disconnect(mut self) -> Result<()> {
        timeout(PEER_DEADLINE, self.socket.shutdown())
            .await
            .context("disconnecting raw owner timed out")??;
        return Ok(());
    }
}

fn piece_count(fixture: &TorrentFixture) -> usize {
    return fixture.content.len().div_ceil(fixture.piece_length);
}

fn piece_bytes(fixture: &TorrentFixture, piece: u32) -> Result<&[u8]> {
    let start = (piece as usize)
        .checked_mul(fixture.piece_length)
        .context("piece offset overflow")?;
    let end = start
        .saturating_add(fixture.piece_length)
        .min(fixture.content.len());
    return fixture
        .content
        .get(start..end)
        .context("piece out of bounds");
}

fn oracle_extended_handshake(fixture: &TorrentFixture, port: u16) -> Result<Vec<u8>> {
    ensure!(
        port != 0,
        "oracle peer must advertise its actual socket port"
    );
    let info = fixture
        .metainfo
        .strip_prefix(b"d4:info")
        .and_then(|bytes| bytes.strip_suffix(b"e"))
        .context("unexpected info-only fixture metainfo wrapper")?;
    let payload = format!(
        "\0d1:md11:lt_donthavei7e11:ut_metadatai2e6:ut_pexi1ee13:metadata_sizei{}e1:pi{}e4:reqqi2000e1:v18:libtorrent/2.1.2.0e",
        info.len(),
        port,
    );
    return Ok(wire_message(20, payload.as_bytes()));
}

fn full_bitfield(piece_count: usize) -> Vec<u8> {
    let mut bitmap = vec![0; piece_count.div_ceil(8)];
    for piece in 0..piece_count {
        bitmap[piece / 8] |= 1 << (7 - piece % 8);
    }
    return bitmap;
}

#[derive(Debug)]
struct RelayReceipt {
    source: u8,
    destination: u8,
    piece: u32,
    length: usize,
}

async fn relay_piece(
    source: &RawLeecher,
    destination: &mut RawLeecher,
    fixture: &TorrentFixture,
    piece: u32,
) -> Result<RelayReceipt> {
    return timeout(PEER_DEADLINE, async {
        let bytes = source
            .content
            .get(piece as usize)
            .and_then(Option::as_deref)
            .context("relay source has not received this piece")?;
        ensure!(
            bytes == piece_bytes(fixture, piece)?,
            "relay source bytes are invalid"
        );
        ensure!(destination.content[piece as usize].is_none());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        ensure!(address.ip() == Ipv4Addr::LOCALHOST);
        let mut receiver = TcpStream::connect(address).await?;
        let (mut sender, connected) = listener.accept().await?;
        ensure!(connected.ip() == Ipv4Addr::LOCALHOST);

        let receiver_handshake = handshake(fixture.info_hash, [destination.identity; 20], [0; 8]);
        receiver.write_all(&receiver_handshake).await?;
        let mut greeting = [0; 68];
        sender.read_exact(&mut greeting).await?;
        ensure!(greeting.as_slice() == receiver_handshake.as_slice());
        let sender_handshake = handshake(fixture.info_hash, [source.identity; 20], [0; 8]);
        sender.write_all(&sender_handshake).await?;
        receiver.read_exact(&mut greeting).await?;
        ensure!(greeting.as_slice() == sender_handshake.as_slice());

        let empty = wire_message(5, &vec![0; piece_count(fixture).div_ceil(8)]);
        receiver.write_all(&empty).await?;
        let mut control = vec![0; empty.len()];
        sender.read_exact(&mut control).await?;
        ensure!(control == empty);
        let have = wire_message(4, &piece.to_be_bytes());
        sender.write_all(&have).await?;
        control.resize(have.len(), 0);
        receiver.read_exact(&mut control).await?;
        ensure!(control == have);
        let interested = wire_message(2, &[]);
        receiver.write_all(&interested).await?;
        control.resize(interested.len(), 0);
        sender.read_exact(&mut control).await?;
        ensure!(control == interested);
        let unchoke = wire_message(1, &[]);
        sender.write_all(&unchoke).await?;
        receiver.read_exact(&mut control).await?;
        ensure!(control == unchoke);

        let mut request = Vec::new();
        request.extend_from_slice(&piece.to_be_bytes());
        request.extend_from_slice(&0u32.to_be_bytes());
        request.extend_from_slice(&u32::try_from(bytes.len())?.to_be_bytes());
        let request = wire_message(6, &request);
        receiver.write_all(&request).await?;
        control.resize(request.len(), 0);
        sender.read_exact(&mut control).await?;
        ensure!(control == request, "leecher relay request changed");

        let mut payload = Vec::new();
        payload.extend_from_slice(&piece.to_be_bytes());
        payload.extend_from_slice(&0u32.to_be_bytes());
        payload.extend_from_slice(bytes);
        let block = wire_message(7, &payload);
        let mut received = vec![0; block.len()];
        tokio::try_join!(sender.write_all(&block), receiver.read_exact(&mut received))?;
        ensure!(
            received == block,
            "leecher relay corrupted its framed payload"
        );
        ensure!(received[13..] == *piece_bytes(fixture, piece)?);
        destination.content[piece as usize] = Some(received[13..].to_vec());
        ensure!(destination.relay_pieces.insert(piece));
        destination.send_have(piece).await?;
        return Ok(RelayReceipt {
            source: source.identity,
            destination: destination.identity,
            piece,
            length: received.len() - 13,
        });
    })
    .await
    .context("verified leecher-to-leecher socket relay timed out")?;
}

async fn paired_transfer(seed: &Seed, fast: bool) -> Result<()> {
    let mut first = RawLeecher::connect(seed, 111, fast, true).await?;
    let mut first_piece = first.next_advertisement().await?;
    let mut second = RawLeecher::connect(seed, 112, fast, true).await?;
    let mut second_piece = second.next_advertisement().await?;
    ensure!(
        first_piece == 0 && second_piece == 1,
        "initial assignments are not deterministic"
    );
    tokio::try_join!(first.quiet(), second.quiet())?;
    let rounds = piece_count(&seed.fixture) / 2;
    let mut relays = Vec::new();

    for round in 0..rounds {
        ensure!(
            first_piece != second_piece,
            "independent assignments overlap"
        );
        first.fetch(&seed.fixture, first_piece).await?;
        second.fetch(&seed.fixture, second_piece).await?;
        first.send_have(first_piece).await?;
        second.send_have(second_piece).await?;
        tokio::try_join!(first.quiet(), second.quiet())?;

        relays.push(relay_piece(&first, &mut second, &seed.fixture, first_piece).await?);
        let next_first = if round + 1 < rounds {
            Some(first.next_advertisement().await?)
        } else {
            first.quiet().await?;
            None
        };
        second.quiet().await?;

        relays.push(relay_piece(&second, &mut first, &seed.fixture, second_piece).await?);
        let next_second = if round + 1 < rounds {
            Some(second.next_advertisement().await?)
        } else {
            second.quiet().await?;
            None
        };
        tokio::try_join!(first.quiet(), second.quiet())?;
        if let (Some(next_first), Some(next_second)) = (next_first, next_second) {
            ensure!(next_first == 2 * (round as u32 + 1));
            ensure!(next_second == next_first + 1);
            first_piece = next_first;
            second_piece = next_second;
        }
    }

    first.verify_complete(&seed.fixture)?;
    second.verify_complete(&seed.fixture)?;
    ensure!(first.seed_pieces.len() == rounds && second.seed_pieces.len() == rounds);
    ensure!(first.relay_pieces.len() == rounds && second.relay_pieces.len() == rounds);
    ensure!(first.seed_pieces.is_disjoint(&second.seed_pieces));
    ensure!(first.advertisements.len() == rounds && second.advertisements.len() == rounds);
    ensure!(first.transcript.len() == rounds + 1 && second.transcript.len() == rounds + 1);
    ensure!(relays.len() == piece_count(&seed.fixture));
    let mut relayed = BTreeSet::new();
    for relay in &relays {
        ensure!(relay.source != relay.destination);
        ensure!(
            relayed.insert(relay.piece),
            "piece was relayed more than once"
        );
        ensure!(relay.length == piece_bytes(&seed.fixture, relay.piece)?.len());
    }
    ensure!(seed.handle.stats().finished);
    eprintln!(
        "superseed fast={fast} first={:?} second={:?} relays={relays:?}",
        first.transcript, second.transcript
    );
    return Ok(());
}

async fn disconnect_transfer(seed: &Seed, fast: bool) -> Result<()> {
    let mut owner = RawLeecher::connect(seed, 113, fast, true).await?;
    let abandoned = owner.next_advertisement().await?;
    let mut independent = RawLeecher::connect(seed, 114, fast, true).await?;
    let retained = independent.next_advertisement().await?;
    ensure!(abandoned == 0 && retained == 1);
    tokio::try_join!(owner.quiet(), independent.quiet())?;
    let owner_transcript = format!("{:?}", owner.transcript);
    owner.disconnect().await?;
    independent.quiet().await?;

    let mut replacement = RawLeecher::connect(seed, 115, fast, true).await?;
    ensure!(replacement.next_advertisement().await? == abandoned);
    replacement.fetch(&seed.fixture, abandoned).await?;
    replacement.send_have(abandoned).await?;
    independent.fetch(&seed.fixture, retained).await?;
    independent.send_have(retained).await?;
    tokio::try_join!(replacement.quiet(), independent.quiet())?;
    ensure!(replacement.seed_pieces == BTreeSet::from([abandoned]));
    ensure!(independent.seed_pieces == BTreeSet::from([retained]));
    ensure!(replacement.transcript.len() == 2 && independent.transcript.len() == 2);
    eprintln!(
        "superseed disconnect fast={fast} owner={owner_transcript} replacement={:?} independent={:?}",
        replacement.transcript, independent.transcript
    );
    return Ok(());
}

async fn normal_control(seed: &Seed, fast: bool) -> Result<()> {
    let mut leecher = RawLeecher::connect(seed, 116, fast, false).await?;
    leecher.initial_availability().await?;
    ensure!(matches!(
        leecher.transcript.first(),
        Some(Availability::Bitfield(_) | Availability::HaveAll)
    ));
    for piece in 0..piece_count(&seed.fixture) {
        let piece = u32::try_from(piece)?;
        leecher.fetch(&seed.fixture, piece).await?;
        leecher.send_have(piece).await?;
    }
    leecher.verify_complete(&seed.fixture)?;
    leecher.quiet().await?;
    ensure!(
        leecher.advertisements.is_empty(),
        "normal seed used controlled HAVE grants"
    );
    ensure!(leecher.transcript.len() == 1);
    eprintln!(
        "normal seed fast={fast} transcript={:?}",
        leecher.transcript
    );
    return Ok(());
}

async fn initial_known_transfer(seed: &Seed, fast: bool, legacy_first_have: bool) -> Result<()> {
    let mut leecher = RawLeecher::connect_with_options(
        seed,
        121,
        fast,
        true,
        LeecherConnectOptions {
            known_pieces: vec![0],
            legacy_first_have,
            allow_provisional_known_grant: !fast,
            ..Default::default()
        },
    )
    .await?;
    ensure!(
        leecher.next_advertisement().await? == 1,
        "initial knowledge was ignored"
    );
    leecher.fetch(&seed.fixture, 1).await?;
    leecher.send_have(1).await?;
    leecher.quiet().await?;
    let expected_advertisements = if leecher.provisional_known_grant == Some(0) {
        vec![0, 1]
    } else {
        vec![1]
    };
    ensure!(leecher.advertisements == expected_advertisements);
    ensure!(leecher.seed_pieces == BTreeSet::from([1]));
    ensure!(leecher.content[0].as_deref() == Some(piece_bytes(&seed.fixture, 0)?));
    ensure!(leecher.content[1].as_deref() == Some(piece_bytes(&seed.fixture, 1)?));
    let initial = if fast {
        Availability::HaveNone
    } else {
        Availability::Bitfield(vec![0])
    };
    let mut expected_transcript = vec![initial];
    if leecher.provisional_known_grant == Some(0) {
        expected_transcript.push(Availability::Have(0));
    }
    expected_transcript.push(Availability::Have(1));
    ensure!(leecher.transcript == expected_transcript);
    return Ok(());
}

async fn run_initial_known(fast: bool) -> Result<()> {
    for legacy_first_have in [false, true] {
        if fast && legacy_first_have {
            continue;
        }
        let seed = Seed::new(3, true, fast).await?;
        let result = timeout(
            SCENARIO_DEADLINE,
            initial_known_transfer(&seed, fast, legacy_first_have),
        )
        .await
        .context("known initial availability scenario exceeded its deadline")
        .and_then(|result| result);
        seed.finish(result).await?;
    }
    return Ok(());
}

/// A peer connects already holding a piece that another peer was granted, because that
/// peer relayed it before the new connection opened. Its initial bitfield is the only
/// evidence of the redistribution (it never sends a HAVE for the piece), so the owner
/// must still be given its next piece instead of waiting on the old grant forever.
async fn late_known_piece_transfer(seed: &Seed, fast: bool) -> Result<()> {
    let mut owner = RawLeecher::connect(seed, 131, fast, true).await?;
    ensure!(
        owner.next_advertisement().await? == 0,
        "owner was not granted the first piece"
    );
    let mut late = RawLeecher::connect_with_options(
        seed,
        132,
        fast,
        true,
        LeecherConnectOptions {
            known_pieces: vec![0],
            ..Default::default()
        },
    )
    .await?;
    ensure!(
        late.next_advertisement().await? == 1,
        "late peer was not granted a piece it lacks"
    );
    ensure!(
        owner.next_advertisement().await? == 2,
        "owner kept its grant for a piece the late peer already had"
    );
    owner.fetch(&seed.fixture, 0).await?;
    owner.fetch(&seed.fixture, 2).await?;
    return Ok(());
}

async fn run_late_known_piece(fast: bool) -> Result<()> {
    let seed = Seed::new(4, true, fast).await?;
    let result = timeout(SCENARIO_DEADLINE, late_known_piece_transfer(&seed, fast))
        .await
        .context("late known piece scenario exceeded its deadline")
        .and_then(|result| result);
    return seed.finish(result).await;
}

async fn wait_for_no_connected_peers(seed: &Seed) -> Result<()> {
    let live = seed
        .handle
        .live()
        .context("seed stopped before reconnect")?;
    return timeout(PEER_DEADLINE, async {
        while !live
            .per_peer_stats_snapshot(Default::default())
            .peers
            .is_empty()
        {
            yield_now().await;
        }
    })
    .await
    .context("disconnected superseed owners were not retired");
}

async fn reconnect_known_transfer(seed: &Seed, fast: bool) -> Result<()> {
    let mut owner = RawLeecher::connect(seed, 122, fast, true).await?;
    ensure!(owner.next_advertisement().await? == 0);
    owner.fetch(&seed.fixture, 0).await?;
    owner.send_have(0).await?;
    let mut independent = RawLeecher::connect(seed, 123, fast, true).await?;
    ensure!(independent.next_advertisement().await? == 1);
    tokio::try_join!(owner.quiet(), independent.quiet())?;
    owner.disconnect().await?;
    independent.disconnect().await?;
    wait_for_no_connected_peers(seed).await?;

    let mut returning = RawLeecher::connect_with_options(
        seed,
        122,
        fast,
        true,
        LeecherConnectOptions {
            known_pieces: vec![0],
            allow_provisional_known_grant: !fast,
            ..Default::default()
        },
    )
    .await?;
    ensure!(
        returning.next_advertisement().await? == 1,
        "returning peer did not receive a corrected missing-piece grant"
    );
    returning.fetch(&seed.fixture, 1).await?;
    returning.send_have(1).await?;
    returning.quiet().await?;
    let expected_advertisements = if returning.provisional_known_grant == Some(0) {
        vec![0, 1]
    } else {
        vec![1]
    };
    ensure!(returning.advertisements == expected_advertisements);
    ensure!(returning.seed_pieces == BTreeSet::from([1]));
    let mut reconstructed = Vec::new();
    for bytes in &returning.content {
        reconstructed.extend_from_slice(bytes.as_deref().context("returning peer missed a piece")?);
    }
    seed.fixture.verify(&reconstructed)?;
    return Ok(());
}

async fn run_reconnect_known(fast: bool) -> Result<()> {
    let seed = Seed::new(2, true, fast).await?;
    let result = timeout(SCENARIO_DEADLINE, reconnect_known_transfer(&seed, fast))
        .await
        .context("known abandoned-piece reconnect exceeded its deadline")
        .and_then(|result| result);
    return seed.finish(result).await;
}

async fn old_advertised_piece_transfer(seed: &Seed, fast: bool) -> Result<()> {
    let mut owner = RawLeecher::connect(seed, 124, fast, true).await?;
    let original = owner.next_advertisement().await?;
    ensure!(original == 0);
    let mut witness = RawLeecher::connect(seed, 125, fast, true).await?;
    ensure!(witness.next_advertisement().await? == 1);
    owner.fetch(&seed.fixture, original).await?;
    owner.send_have(original).await?;
    tokio::try_join!(owner.quiet(), witness.quiet())?;
    let receipt = relay_piece(&owner, &mut witness, &seed.fixture, original).await?;
    ensure!(receipt.source == owner.identity && receipt.destination == witness.identity);
    ensure!(receipt.piece == original);
    ensure!(receipt.length == piece_bytes(&seed.fixture, original)?.len());
    let advanced = owner.next_advertisement().await?;
    ensure!(advanced == 2 && advanced != original);
    tokio::try_join!(owner.quiet(), witness.quiet())?;

    let repeated = owner.refetch(&seed.fixture, original).await?;
    ensure!(repeated == piece_bytes(&seed.fixture, original)?);
    owner.fetch(&seed.fixture, advanced).await?;
    owner.send_have(advanced).await?;
    tokio::try_join!(owner.quiet(), witness.quiet())?;
    ensure!(owner.advertisements == [original, advanced]);
    ensure!(owner.seed_pieces == BTreeSet::from([original, advanced]));
    ensure!(witness.relay_pieces == BTreeSet::from([original]));
    return Ok(());
}

async fn run_old_advertised_piece(fast: bool) -> Result<()> {
    let seed = Seed::new(4, true, fast).await?;
    let result = timeout(
        SCENARIO_DEADLINE,
        old_advertised_piece_transfer(&seed, fast),
    )
    .await
    .context("old advertised-piece re-request exceeded its deadline")
    .and_then(|result| result);
    return seed.finish(result).await;
}

async fn probe_unrevealed(
    leecher: &mut RawLeecher,
    piece: u32,
    begin: u32,
    length: u32,
) -> Result<()> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&piece.to_be_bytes());
    payload.extend_from_slice(&begin.to_be_bytes());
    payload.extend_from_slice(&length.to_be_bytes());
    leecher.socket.write_all(&wire_message(6, &payload)).await?;
    let fast = leecher.fast;
    let deadline = Instant::now() + if fast { PEER_DEADLINE } else { SILENCE };
    loop {
        let frame = match timeout_at(deadline, leecher.frame()).await {
            Err(_) => {
                ensure!(!fast, "no reject for a request of an unrevealed piece");
                return Ok(());
            }
            Ok(frame) => frame?.context("seed disconnected over an unrevealed request")?,
        };
        match frame.first().copied() {
            Some(7) => bail!("seed uploaded an unrevealed piece: {piece}/{begin}/{length}"),
            Some(16) => {
                ensure!(fast, "reject without Fast negotiation");
                ensure!(
                    frame[1..] == payload[..],
                    "reject does not echo the request"
                );
                return Ok(());
            }
            _ => leecher.observe(&frame)?,
        }
    }
}

async fn unrevealed_request_transfer(seed: &Seed, fast: bool) -> Result<()> {
    let mut leecher = RawLeecher::connect(seed, 131, fast, true).await?;
    ensure!(leecher.next_advertisement().await? == 0);
    let mut other = RawLeecher::connect(seed, 132, fast, true).await?;
    ensure!(other.next_advertisement().await? == 1);
    tokio::try_join!(leecher.quiet(), other.quiet())?;
    while !leecher.unchoked {
        let frame = leecher
            .frame()
            .await?
            .context("seed closed before unchoking")?;
        leecher.observe(&frame)?;
    }

    // Piece 1 was revealed to another peer only, piece 3 to nobody.
    probe_unrevealed(&mut leecher, 1, 0, PIECE_LENGTH as u32).await?;
    probe_unrevealed(&mut leecher, 3, 0, 1000).await?;
    probe_unrevealed(&mut leecher, 3, 100, 50).await?;
    // The connection is still usable and still serves the revealed piece.
    leecher.fetch(&seed.fixture, 0).await?;
    other.fetch(&seed.fixture, 1).await?;
    return Ok(());
}

async fn run_unrevealed_request(fast: bool) -> Result<()> {
    let seed = Seed::new(4, true, fast).await?;
    let result = timeout(SCENARIO_DEADLINE, unrevealed_request_transfer(&seed, fast))
        .await
        .context("unrevealed request scenario exceeded its deadline")
        .and_then(|result| result);
    return seed.finish(result).await;
}

async fn delayed_interest_transfer(seed: &Seed, fast: bool) -> Result<()> {
    let mut leecher = RawLeecher::connect_with_options(
        seed,
        126,
        fast,
        true,
        LeecherConnectOptions {
            delayed_interest: true,
            extended: true,
            omit_bitfield: !fast,
            ..Default::default()
        },
    )
    .await?;
    ensure!(!leecher.interested_sent);
    let grant = leecher.next_advertisement().await?;
    ensure!(
        grant == 0,
        "BEP10 peer did not receive the first deterministic grant"
    );
    ensure!(
        !leecher.interested_sent,
        "grant required an extra Interested wakeup"
    );
    leecher.quiet().await?;
    ensure!(
        leecher.extended_handshake_seen,
        "seed omitted its BEP10 handshake"
    );
    ensure!(!leecher.interested_sent);
    leecher.send_interested().await?;
    leecher.fetch(&seed.fixture, grant).await?;
    ensure!(leecher.content[grant as usize].as_deref() == Some(piece_bytes(&seed.fixture, grant)?));
    leecher.send_have(grant).await?;
    leecher.quiet().await?;
    ensure!(leecher.advertisements == [grant]);
    ensure!(leecher.seed_pieces == BTreeSet::from([grant]));
    let initial = if fast {
        Availability::HaveNone
    } else {
        Availability::Bitfield(vec![0])
    };
    ensure!(leecher.transcript == [initial, Availability::Have(grant)]);
    return Ok(());
}

async fn run_delayed_interest(fast: bool) -> Result<()> {
    let seed = Seed::new(2, true, fast).await?;
    let result = timeout(SCENARIO_DEADLINE, delayed_interest_transfer(&seed, fast))
        .await
        .context("BEP10 delayed-interest first-grant scenario exceeded its deadline")
        .and_then(|result| result);
    return seed.finish(result).await;
}

async fn oracle_order_two_quiet_peers(seed: &Seed) -> Result<()> {
    let mut first = RawLeecher::connect_with_options(
        seed,
        127,
        true,
        true,
        LeecherConnectOptions {
            delayed_interest: true,
            extended: true,
            extended_before_availability: true,
            oracle_extensions: true,
            ..Default::default()
        },
    )
    .await?;
    let mut second = RawLeecher::connect_with_options(
        seed,
        128,
        true,
        true,
        LeecherConnectOptions {
            delayed_interest: true,
            extended: true,
            extended_before_availability: true,
            oracle_extensions: true,
            ..Default::default()
        },
    )
    .await?;
    ensure!(first.socket.local_addr()?.port() != second.socket.local_addr()?.port());
    ensure!(!first.interested_sent && !second.interested_sent);
    let (first_grant, second_grant) =
        tokio::try_join!(first.next_advertisement(), second.next_advertisement())?;
    ensure!(
        first_grant != second_grant,
        "quiet peers received duplicate grants"
    );
    ensure!(BTreeSet::from([first_grant, second_grant]) == BTreeSet::from([0, 1]));
    ensure!(!first.interested_sent && !second.interested_sent);
    tokio::try_join!(first.quiet(), second.quiet())?;
    ensure!(first.extended_handshake_seen && second.extended_handshake_seen);
    ensure!(!first.interested_sent && !second.interested_sent);
    tokio::try_join!(first.send_interested(), second.send_interested())?;
    tokio::try_join!(
        first.fetch(&seed.fixture, first_grant),
        second.fetch(&seed.fixture, second_grant),
    )?;
    ensure!(
        first.content[first_grant as usize].as_deref()
            == Some(piece_bytes(&seed.fixture, first_grant)?)
    );
    ensure!(
        second.content[second_grant as usize].as_deref()
            == Some(piece_bytes(&seed.fixture, second_grant)?)
    );
    tokio::try_join!(first.send_have(first_grant), second.send_have(second_grant))?;
    tokio::try_join!(first.quiet(), second.quiet())?;
    ensure!(first.advertisements == [first_grant]);
    ensure!(second.advertisements == [second_grant]);
    ensure!(first.seed_pieces == BTreeSet::from([first_grant]));
    ensure!(second.seed_pieces == BTreeSet::from([second_grant]));
    ensure!(first.transcript == [Availability::HaveNone, Availability::Have(first_grant)]);
    ensure!(second.transcript == [Availability::HaveNone, Availability::Have(second_grant)]);
    return Ok(());
}

async fn run_transfer(fast: bool) -> Result<()> {
    let seed = Seed::new(6, true, fast).await?;
    let result = timeout(SCENARIO_DEADLINE, paired_transfer(&seed, fast))
        .await
        .context("paired superseed transfer exceeded its deadline")
        .and_then(|result| result);
    return seed.finish(result).await;
}

async fn run_disconnect(fast: bool) -> Result<()> {
    let seed = Seed::new(2, true, fast).await?;
    let result = timeout(SCENARIO_DEADLINE, disconnect_transfer(&seed, fast))
        .await
        .context("superseed disconnect scenario exceeded its deadline")
        .and_then(|result| result);
    return seed.finish(result).await;
}

async fn run_normal(fast: bool) -> Result<()> {
    let seed = Seed::new(3, false, fast).await?;
    let result = timeout(SCENARIO_DEADLINE, normal_control(&seed, fast))
        .await
        .context("normal seed control exceeded its deadline")
        .and_then(|result| result);
    return seed.finish(result).await;
}

async fn reject_incomplete(corrupt_existing: bool) -> Result<()> {
    let root = TempDir::new()?;
    let fixture =
        TorrentFixture::single_file("incomplete-superseed.bin", 102, 32781, PIECE_LENGTH)?;
    if corrupt_existing {
        let mut corrupted = fixture.content.clone();
        corrupted[PIECE_LENGTH] ^= 0x80;
        tokio::fs::write(root.path().join(&fixture.name), &corrupted).await?;
    }
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let result: Result<()> = async {
        let added = timeout(
            DEADLINE,
            session.add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    super_seeding: true,
                    overwrite: true,
                    disable_trackers: true,
                    ..Default::default()
                }),
            ),
        )
        .await
        .context("adding incomplete superseed timed out")?;
        let error = match added {
            Err(error) => error,
            Ok(response) => {
                let handle = response
                    .into_handle()
                    .context("incomplete add returned no handle")?;
                let initialized = timeout(DEADLINE, handle.wait_until_initialized())
                    .await
                    .context("incomplete seed initialization timed out instead of failing")?;
                match initialized {
                    Err(error) => {
                        ensure!(
                            handle.stats().live.is_none(),
                            "incomplete superseed became live"
                        );
                        ensure!(
                            handle.stats().error.is_some(),
                            "initialization failure was not retained"
                        );
                        error
                    }
                    Ok(()) => bail!("incomplete superseed initialized successfully"),
                }
            }
        };
        let message = format!("{error:#}").to_ascii_lowercase();
        ensure!(
            message.contains("superseed")
                || message.contains("super-seed")
                || message.contains("super seed"),
            "failure did not identify the superseeding requirement: {message}"
        );
        ensure!(
            message.contains("fully verified") || message.contains("complete"),
            "failure did not identify incomplete seed content: {message}"
        );
        return Ok(());
    }
    .await;
    let cleanup = session.shutdown().await;
    result?;
    return cleanup;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_superseed_two_quiet_oracle_order_peers_receive_distinct_grants() -> Result<()> {
    let seed = Seed::new(2, true, true).await?;
    let result = timeout(SCENARIO_DEADLINE, oracle_order_two_quiet_peers(&seed))
        .await
        .context("two quiet oracle-order BEP10 peers exceeded their deadline")
        .and_then(|result| result);
    return seed.finish(result).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_superseed_bep10_grants_before_interested_without_extra_inbound_wakeup() -> Result<()>
{
    return run_delayed_interest(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_superseed_bep10_omitted_bitfield_grants_before_interested() -> Result<()> {
    return run_delayed_interest(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_superseed_excludes_initial_bitfield_and_first_have_knowledge() -> Result<()> {
    return run_initial_known(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_superseed_excludes_initial_nonempty_bitfield_knowledge() -> Result<()> {
    return run_initial_known(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_superseed_initial_bitfield_with_an_owned_piece_advances_the_owner() -> Result<()> {
    return run_late_known_piece(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_superseed_initial_bitfield_with_an_owned_piece_advances_the_owner() -> Result<()> {
    return run_late_known_piece(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_superseed_reconnect_skips_already_possessed_abandoned_piece() -> Result<()> {
    return run_reconnect_known(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_superseed_reconnect_skips_already_possessed_abandoned_piece() -> Result<()> {
    return run_reconnect_known(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_superseed_serves_old_advertised_piece_after_advancing_grant() -> Result<()> {
    return run_old_advertised_piece(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_superseed_serves_old_advertised_piece_after_advancing_grant() -> Result<()> {
    return run_old_advertised_piece(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_superseed_ignores_requests_for_unrevealed_pieces() -> Result<()> {
    return run_unrevealed_request(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_superseed_rejects_requests_for_unrevealed_pieces() -> Result<()> {
    return run_unrevealed_request(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_superseed_two_fresh_leechers_exchange_real_pieces_to_completion() -> Result<()> {
    return run_transfer(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_superseed_two_fresh_leechers_exchange_real_pieces_to_completion() -> Result<()> {
    return run_transfer(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_superseed_reassigns_disconnected_owners_piece() -> Result<()> {
    return run_disconnect(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_superseed_reassigns_disconnected_owners_piece() -> Result<()> {
    return run_disconnect(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_default_optout_exposes_full_seed_availability() -> Result<()> {
    return run_normal(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_default_optout_exposes_full_seed_availability() -> Result<()> {
    return run_normal(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn superseed_rejects_missing_seed_during_initialization() -> Result<()> {
    return reject_incomplete(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn superseed_rejects_full_length_but_corrupt_seed_during_initialization() -> Result<()> {
    return reject_incomplete(true).await;
}
