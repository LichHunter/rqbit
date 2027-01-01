//! A recording relay for uTP (BEP 29), the UDP counterpart of the recording TCP proxy.
//!
//! The relay forwards every datagram unchanged between the dialler and the target and keeps a
//! copy. Afterwards it rebuilds each uTP connection's byte stream per direction (data packets
//! ordered by sequence number, retransmissions dropped) and parses what the BitTorrent layer
//! sent over it with the same [`RecordedWire`] the TCP proxy fills, so handshakes and messages
//! are evidence on the wire for uTP too.
//!
//! uTP connection ids: the dialler's SYN carries the id `X` it receives on. Everything it sends
//! after the SYN carries `X + 1`, and the acceptor sends with `X`. So `X` names a link.

use std::{
    collections::{BTreeMap, HashMap},
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use tokio::{net::UdpSocket, task::JoinHandle};

use super::{RecordedDirection, RecordedWire, WireSource, raw_tap::RawLink};

const ST_DATA: u8 = 0;
const ST_FIN: u8 = 1;
/// More than a transfer of these tests needs, to stop a runaway relay.
const MAX_PACKETS: usize = 200_000;

struct Captured {
    from_dialler: bool,
    packet: Vec<u8>,
}

pub struct UtpProxy {
    address: SocketAddr,
    client: WireSource,
    captured: Arc<Mutex<Vec<Captured>>>,
    task: JoinHandle<()>,
}

impl UtpProxy {
    /// Relays between whoever sends to the returned address (`client` says which side that is)
    /// and `target`.
    pub async fn start(target: SocketAddr, client: WireSource) -> Result<Self> {
        ensure!(target.is_ipv4() && target.ip().is_loopback());
        let front = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let back = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = front.local_addr()?;
        let captured: Arc<Mutex<Vec<Captured>>> = Arc::default();
        let task = tokio::spawn({
            let captured = captured.clone();
            async move {
                let mut dialler: Option<SocketAddr> = None;
                let mut from_front = vec![0u8; 65536];
                let mut from_back = vec![0u8; 65536];
                loop {
                    tokio::select! {
                        received = front.recv_from(&mut from_front) => {
                            let Ok((length, source)) = received else { return };
                            if !source.ip().is_loopback() {
                                continue;
                            }
                            // One dialler per relay: its UDP socket carries all its uTP links.
                            if *dialler.get_or_insert(source) != source {
                                continue;
                            }
                            record(&captured, true, &from_front[..length]);
                            let _ = back.send_to(&from_front[..length], target).await;
                        }
                        received = back.recv_from(&mut from_back) => {
                            let Ok((length, source)) = received else { return };
                            if source != target {
                                continue;
                            }
                            let Some(dialler) = dialler else { continue };
                            record(&captured, false, &from_back[..length]);
                            let _ = front.send_to(&from_back[..length], dialler).await;
                        }
                    }
                }
            }
        });
        return Ok(Self {
            address,
            client,
            captured,
            task,
        });
    }

    pub fn address(&self) -> SocketAddr {
        return self.address;
    }

    /// One [`RecordedWire`] per uTP connection that carried data, in order of its link id.
    pub fn links(&self) -> Result<Vec<RecordedWire>> {
        let mut links: BTreeMap<u16, RecordedWire> = BTreeMap::new();
        for (link, source, stream) in self.streams()? {
            let direction = parse_direction(&stream)
                .with_context(|| format!("uTP link {link}, sent by {source:?}"))?;
            *links.entry(link).or_default().direction(source) = direction;
        }
        return Ok(links.into_values().collect());
    }

    /// One [`RawLink`] per uTP connection that carried data, in order of its link id: the bytes
    /// of each direction, as the stream they were, and not looked at (so that it works for
    /// a connection that is not a plain BitTorrent one).
    pub fn raw_links(&self) -> Result<Vec<RawLink>> {
        let mut links: BTreeMap<u16, RawLink> = BTreeMap::new();
        for (link, source, stream) in self.streams()? {
            let raw = links.entry(link).or_default();
            match source {
                WireSource::Rqbit => raw.rqbit = stream,
                WireSource::Oracle => raw.oracle = stream,
            }
        }
        return Ok(links.into_values().collect());
    }

    /// The stream of each direction of each link that carried data: (link id, who sent it, bytes).
    fn streams(&self) -> Result<Vec<(u16, WireSource, Vec<u8>)>> {
        let captured = self.captured.lock().unwrap();
        // (link id, from the dialler) -> data by sequence number.
        let mut streams: BTreeMap<(u16, bool), HashMap<u16, Vec<u8>>> = BTreeMap::new();
        for entry in captured.iter() {
            let Some(header) = Header::parse(&entry.packet) else {
                continue;
            };
            if !matches!(header.kind, ST_DATA | ST_FIN) || header.payload.is_empty() {
                continue;
            }
            let link = if entry.from_dialler {
                header.connection.wrapping_sub(1)
            } else {
                header.connection
            };
            streams
                .entry((link, entry.from_dialler))
                .or_default()
                .insert(header.sequence, header.payload.to_vec());
        }
        let mut reassembled = Vec::new();
        for ((link, from_dialler), chunks) in streams {
            let stream = reassemble(&chunks)
                .with_context(|| format!("uTP link {link}, from the dialler: {from_dialler}"))?;
            // The dialler is the side `client` names: rqbit for `WireSource::Rqbit`.
            let source = match (self.client, from_dialler) {
                (WireSource::Rqbit, true) | (WireSource::Oracle, false) => WireSource::Rqbit,
                (WireSource::Rqbit, false) | (WireSource::Oracle, true) => WireSource::Oracle,
            };
            reassembled.push((link, source, stream));
        }
        return Ok(reassembled);
    }
}

impl Drop for UtpProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn record(captured: &Mutex<Vec<Captured>>, from_dialler: bool, packet: &[u8]) {
    let mut captured = captured.lock().unwrap();
    if captured.len() < MAX_PACKETS {
        captured.push(Captured {
            from_dialler,
            packet: packet.to_vec(),
        });
    }
}

struct Header<'a> {
    kind: u8,
    connection: u16,
    sequence: u16,
    payload: &'a [u8],
}

impl<'a> Header<'a> {
    fn parse(packet: &'a [u8]) -> Option<Self> {
        if packet.len() < 20 || packet[0] & 0x0f != 1 {
            return None;
        }
        let mut extension = packet[1];
        let mut offset = 20;
        // Each extension: the next extension's type, a length, and that many bytes.
        while extension != 0 {
            let next = *packet.get(offset)?;
            let length = usize::from(*packet.get(offset + 1)?);
            offset += 2 + length;
            extension = next;
        }
        return Some(Self {
            kind: packet[0] >> 4,
            connection: u16::from_be_bytes([packet[2], packet[3]]),
            sequence: u16::from_be_bytes([packet[16], packet[17]]),
            payload: packet.get(offset..)?,
        });
    }
}

/// The bytes of one stream: data packets in sequence, starting from the one with no predecessor.
fn reassemble(chunks: &HashMap<u16, Vec<u8>>) -> Result<Vec<u8>> {
    let starts: Vec<u16> = chunks
        .keys()
        .copied()
        .filter(|sequence| !chunks.contains_key(&sequence.wrapping_sub(1)))
        .collect();
    ensure!(
        starts.len() == 1,
        "the recorded uTP stream has a gap (starts at {starts:?})"
    );
    let mut stream = Vec::new();
    let mut sequence = starts[0];
    let mut used = 0;
    while let Some(chunk) = chunks.get(&sequence) {
        stream.extend_from_slice(chunk);
        used += 1;
        sequence = sequence.wrapping_add(1);
    }
    ensure!(used == chunks.len(), "the recorded uTP stream has a gap");
    return Ok(stream);
}

/// A BitTorrent handshake and then length-prefixed messages (an incomplete last one is dropped).
fn parse_direction(stream: &[u8]) -> Result<RecordedDirection> {
    ensure!(stream.len() >= 68, "no complete handshake in the stream");
    let handshake: [u8; 68] = stream[..68].try_into()?;
    ensure!(
        handshake[0] == 19 && &handshake[1..20] == b"BitTorrent protocol",
        "not a plaintext BitTorrent handshake"
    );
    let mut direction = RecordedDirection {
        handshake: Some(handshake),
        ..Default::default()
    };
    let mut offset = 68;
    while let Some(prefix) = stream.get(offset..offset + 4) {
        let length = u32::from_be_bytes(prefix.try_into()?) as usize;
        let Some(frame) = stream.get(offset + 4..offset + 4 + length) else {
            break;
        };
        direction.bytes += frame.len();
        direction.frames.push(frame.to_vec());
        direction.frame_times.push(Duration::ZERO);
        offset += 4 + length;
    }
    return Ok(direction);
}
