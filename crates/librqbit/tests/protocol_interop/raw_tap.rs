//! A raw byte tap: a relay that records the bytes of each direction of a connection and does not
//! look at them.
//!
//! The recording proxies next to it ([`super::RecordingProxy`], [`super::utp_proxy::UtpProxy`])
//! read a plaintext BitTorrent handshake and then messages, so they cannot sit on an encrypted
//! connection (they refuse anything else). This one is for the wire assertions about message
//! stream encryption: that a handshake is not on the wire, that a payload is not, that a
//! connection starts with a plain handshake, or with something else.
//!
//! For TCP, [`RawTcpTap`] is the relay. For uTP, [`super::utp_proxy::UtpProxy::raw_links`] gives
//! the same [`RawLink`]s from the relay that is there already.

use std::{
    fmt,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, ensure};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::{JoinHandle, JoinSet},
    time::timeout,
};

use super::WireSource;

/// What a plain BitTorrent connection starts with: the length of the protocol string, and it.
pub const PLAIN_HANDSHAKE_PREFIX: &[u8] = b"\x13BitTorrent protocol";
/// The protocol string of the BitTorrent handshake.
pub const PROTOCOL_STRING: &[u8] = b"BitTorrent protocol";
/// At most this much of a direction is kept. The transfers of these tests are far smaller; the
/// relay goes on relaying past it and says so ([`RawLink::truncated`]).
const MAX_RECORDED: usize = 16 * 1024 * 1024;
/// A byte string shorter than this proves nothing by being absent (it may be there by chance).
const MIN_PROBE: usize = 16;

/// The bytes of one connection, per direction, as they were on the wire.
///
/// The two directions are named like the proxies' [`super::RecordedWire`]: `rqbit` is what the
/// side the relay was told is `WireSource::Rqbit` sent, `oracle` what the other sent. (In the
/// tests that have libtorrent on both ends, `rqbit` is the name of one of the libtorrents.)
#[derive(Clone, Default)]
pub struct RawLink {
    pub rqbit: Vec<u8>,
    pub oracle: Vec<u8>,
    /// `rqbit` or `oracle` is not all of what was sent: it reached the recording limit.
    pub truncated: bool,
    /// The side closed its end (TCP only: the relay saw the end of the stream).
    pub rqbit_closed: bool,
    pub oracle_closed: bool,
}

impl RawLink {
    /// What `source` sent.
    pub fn sent_by(&self, source: WireSource) -> &[u8] {
        return match source {
            WireSource::Rqbit => &self.rqbit,
            WireSource::Oracle => &self.oracle,
        };
    }

    fn sent_by_mut(&mut self, source: WireSource) -> &mut Vec<u8> {
        return match source {
            WireSource::Rqbit => &mut self.rqbit,
            WireSource::Oracle => &mut self.oracle,
        };
    }

    fn closed_mut(&mut self, source: WireSource) -> &mut bool {
        return match source {
            WireSource::Rqbit => &mut self.rqbit_closed,
            WireSource::Oracle => &mut self.oracle_closed,
        };
    }
}

impl fmt::Debug for RawLink {
    /// The sizes and the first bytes: a failed assertion must not print megabytes.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let head = |bytes: &[u8]| hex::encode(&bytes[..bytes.len().min(24)]);
        return formatter
            .debug_struct("RawLink")
            .field("rqbit_len", &self.rqbit.len())
            .field("rqbit_head", &head(&self.rqbit))
            .field("oracle_len", &self.oracle.len())
            .field("oracle_head", &head(&self.oracle))
            .field("truncated", &self.truncated)
            .finish();
    }
}

/// A TCP relay that records, per connection, the bytes each side sent.
///
/// A client connects to [`RawTcpTap::address`]; the tap connects to the target and copies the
/// bytes both ways, recording them *before* it forwards them: whatever a peer has received is in
/// the record. Any number of connections, one after the other or together (a peer that retries
/// without encryption makes a second one); each is a [`RawLink`], in the order of acceptance.
pub struct RawTcpTap {
    address: SocketAddr,
    links: Arc<Mutex<Vec<RawLink>>>,
    /// The number of bytes recorded so far, as a signal to [`RawTcpTap::wait_until`].
    progress: watch::Receiver<u64>,
    task: JoinHandle<()>,
}

impl RawTcpTap {
    /// A tap in front of `target`; `client` says which side connects to it.
    pub async fn start(target: SocketAddr, client: WireSource) -> Result<Self> {
        ensure!(target.is_ipv4() && target.ip().is_loopback());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let links: Arc<Mutex<Vec<RawLink>>> = Arc::default();
        let (signal, progress) = watch::channel(0u64);
        let signal = Arc::new(signal);
        let task = tokio::spawn({
            let links = links.clone();
            async move {
                // Dropping the set ends the relays with the tap.
                let mut relays = JoinSet::new();
                loop {
                    let Ok((incoming, remote)) = listener.accept().await else {
                        return;
                    };
                    if !remote.ip().is_loopback() {
                        continue;
                    }
                    let index = {
                        let mut links = links.lock().unwrap();
                        links.push(RawLink::default());
                        links.len() - 1
                    };
                    relays.spawn(relay(
                        incoming,
                        target,
                        client,
                        links.clone(),
                        index,
                        signal.clone(),
                    ));
                }
            }
        });
        return Ok(Self {
            address,
            links,
            progress,
            task,
        });
    }

    /// Where a client connects.
    pub fn address(&self) -> SocketAddr {
        return self.address;
    }

    /// The connections so far and what was sent on each.
    pub fn links(&self) -> Vec<RawLink> {
        return self.links.lock().unwrap().clone();
    }

    /// Wait until `done` is true for the connections recorded so far (it is looked at again
    /// whenever bytes are recorded or a side closes), or the deadline passes.
    pub async fn wait_until(
        &self,
        what: &str,
        done: impl Fn(&[RawLink]) -> bool,
    ) -> Result<Vec<RawLink>> {
        let mut progress = self.progress.clone();
        return timeout(super::DEADLINE, async {
            loop {
                progress.borrow_and_update();
                let links = self.links();
                if done(&links) {
                    return anyhow::Ok(links);
                }
                progress
                    .changed()
                    .await
                    .context("the raw tap ended while it was waited for")?;
            }
        })
        .await
        .with_context(|| {
            format!(
                "waiting for {what} on the wire; recorded {:?}",
                self.links()
            )
        })?;
    }
}

impl Drop for RawTcpTap {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// One connection: relay both ways and record.
async fn relay(
    incoming: TcpStream,
    target: SocketAddr,
    client: WireSource,
    links: Arc<Mutex<Vec<RawLink>>>,
    index: usize,
    signal: Arc<watch::Sender<u64>>,
) {
    let Ok(outgoing) = TcpStream::connect(target).await else {
        return;
    };
    let _ = incoming.set_nodelay(true);
    let _ = outgoing.set_nodelay(true);
    let server = match client {
        WireSource::Rqbit => WireSource::Oracle,
        WireSource::Oracle => WireSource::Rqbit,
    };
    let (incoming_read, incoming_write) = incoming.into_split();
    let (outgoing_read, outgoing_write) = outgoing.into_split();
    tokio::join!(
        pump(
            incoming_read,
            outgoing_write,
            client,
            links.clone(),
            index,
            signal.clone()
        ),
        pump(outgoing_read, incoming_write, server, links, index, signal),
    );
}

/// Copy `from` to `to`, recording what `sender` sent.
async fn pump(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    sender: WireSource,
    links: Arc<Mutex<Vec<RawLink>>>,
    index: usize,
    signal: Arc<watch::Sender<u64>>,
) {
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        let read = match from.read(&mut buffer).await {
            Ok(0) | Err(_) => 0,
            Ok(read) => read,
        };
        {
            let mut links = links.lock().unwrap();
            let link = &mut links[index];
            if read == 0 {
                *link.closed_mut(sender) = true;
            } else {
                let kept = link.sent_by_mut(sender);
                let room = MAX_RECORDED.saturating_sub(kept.len()).min(read);
                kept.extend_from_slice(&buffer[..room]);
                link.truncated |= room < read;
            }
        }
        signal.send_modify(|count| *count += 1);
        if read == 0 {
            let _ = to.shutdown().await;
            return;
        }
        if to.write_all(&buffer[..read]).await.is_err() {
            return;
        }
    }
}

/// Whether `needle` is somewhere in `haystack`.
pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    return !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle);
}

/// The bytes do not contain the ASCII `BitTorrent protocol`: the handshake is not on the wire
/// (in this direction).
pub fn assert_no_bittorrent_protocol(bytes: &[u8], what: &str) -> Result<()> {
    ensure!(
        !contains(bytes, PROTOCOL_STRING),
        "{what}: `BitTorrent protocol` is on the wire ({} bytes, first at {:?})",
        bytes.len(),
        bytes
            .windows(PROTOCOL_STRING.len())
            .position(|window| window == PROTOCOL_STRING)
    );
    return Ok(());
}

/// The bytes start with the 20 bytes of a plain handshake: `\x13BitTorrent protocol`.
pub fn assert_starts_with_plain_handshake(bytes: &[u8], what: &str) -> Result<()> {
    ensure!(
        bytes.starts_with(PLAIN_HANDSHAKE_PREFIX),
        "{what}: does not start with a plain handshake (first bytes {})",
        hex::encode(&bytes[..bytes.len().min(24)])
    );
    return Ok(());
}

/// The bytes do not contain `fixture`, a string taken from the payload. It has to be long enough
/// for its absence to mean something.
pub fn assert_lacks_fixture(bytes: &[u8], fixture: &[u8], what: &str) -> Result<()> {
    ensure!(
        fixture.len() >= MIN_PROBE,
        "a fixture byte string of {} bytes proves nothing",
        fixture.len()
    );
    ensure!(
        !contains(bytes, fixture),
        "{what}: the payload is on the wire in the clear ({} bytes recorded)",
        bytes.len()
    );
    return Ok(());
}

/// The bytes contain `fixture`: the payload is on the wire in the clear.
pub fn assert_has_fixture(bytes: &[u8], fixture: &[u8], what: &str) -> Result<()> {
    ensure!(
        fixture.len() >= MIN_PROBE,
        "a fixture byte string of {} bytes proves nothing",
        fixture.len()
    );
    ensure!(
        contains(bytes, fixture),
        "{what}: the payload is not on the wire in the clear ({} bytes recorded)",
        bytes.len()
    );
    return Ok(());
}

/// A piece of a fixture's content to look for on the wire: 64 bytes from the middle of it, far
/// from anything a handshake or a message header could repeat.
pub fn fixture_probe(content: &[u8]) -> Result<&[u8]> {
    ensure!(content.len() >= 256, "the fixture is too small to probe");
    let start = content.len() / 2;
    return Ok(&content[start..start + 64]);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A target that reads `expect` bytes, answers `reply` and waits for the end of the stream.
    async fn scripted_target(
        expect: usize,
        reply: Vec<u8>,
    ) -> Result<(SocketAddr, JoinHandle<()>)> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let reply = reply.clone();
                tokio::spawn(async move {
                    let mut received = vec![0u8; expect];
                    stream.read_exact(&mut received).await.unwrap();
                    stream.write_all(&reply).await.unwrap();
                    let mut rest = Vec::new();
                    let _ = stream.read_to_end(&mut rest).await;
                });
            }
        });
        return Ok((address, task));
    }

    /// The tap records what each side sent, byte for byte and in order, whatever it is (not a
    /// BitTorrent handshake, not even text), per connection, and notes each side's end.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_tap_records_the_bytes_of_each_direction_as_they_are() -> Result<()> {
        let request: Vec<u8> = (0..=255u8).chain([0, 0, 1]).collect();
        let reply: Vec<u8> = b"\x13not a handshake\xff\x00\xfe".to_vec();
        let (target, server) = scripted_target(request.len(), reply.clone()).await?;
        let tap = RawTcpTap::start(target, WireSource::Rqbit).await?;

        for round in 0..2u8 {
            let mut client = TcpStream::connect(tap.address()).await?;
            // Two writes: the tap does not care where one ends.
            client.write_all(&request[..100]).await?;
            client.write_all(&request[100..]).await?;
            let mut answer = vec![0u8; reply.len()];
            client.read_exact(&mut answer).await?;
            ensure!(answer == reply, "the tap changed the reply");
            client.shutdown().await?;
            drop(client);
            let links = tap
                .wait_until("both sides to have closed", |links| {
                    return links.len() == usize::from(round) + 1
                        && links[usize::from(round)].rqbit_closed;
                })
                .await?;
            let link = &links[usize::from(round)];
            ensure!(link.rqbit == request, "client bytes: {link:?}");
            ensure!(link.oracle == reply, "server bytes: {link:?}");
            ensure!(!link.truncated);
        }
        // `sent_by` is the accessor of the same bytes.
        let links = tap.links();
        ensure!(links.len() == 2);
        ensure!(links[0].sent_by(WireSource::Rqbit) == request);
        ensure!(links[1].sent_by(WireSource::Oracle) == reply);
        server.abort();
        return Ok(());
    }

    /// The side the tap is told is the client is the one whose bytes go under its name.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_tap_names_the_client_side_as_told() -> Result<()> {
        let (target, server) = scripted_target(3, b"abcd".to_vec()).await?;
        let tap = RawTcpTap::start(target, WireSource::Oracle).await?;
        let mut client = TcpStream::connect(tap.address()).await?;
        client.write_all(b"xyz").await?;
        let mut answer = [0u8; 4];
        client.read_exact(&mut answer).await?;
        let links = tap
            .wait_until("the answer to be recorded", |links| {
                return links.len() == 1 && !links[0].rqbit.is_empty();
            })
            .await?;
        ensure!(links[0].oracle == b"xyz" && links[0].rqbit == b"abcd");
        server.abort();
        return Ok(());
    }

    #[test]
    fn assertions_tell_plain_handshakes_from_obfuscated_bytes() -> Result<()> {
        let mut plain = PLAIN_HANDSHAKE_PREFIX.to_vec();
        plain.extend_from_slice(&[0; 48]);
        // Obfuscated: a key, and bytes that are not the protocol string.
        let obfuscated: Vec<u8> = (0..200u8).map(|byte| byte.wrapping_mul(7) ^ 0x5a).collect();
        // The protocol string later in the stream is found where it is.
        let mut late = obfuscated.clone();
        late.extend_from_slice(PROTOCOL_STRING);

        assert_starts_with_plain_handshake(&plain, "plain")?;
        ensure!(assert_starts_with_plain_handshake(&obfuscated, "obfuscated").is_err());
        ensure!(assert_starts_with_plain_handshake(&[], "empty").is_err());
        // Also when it is one byte short.
        ensure!(assert_starts_with_plain_handshake(&plain[..19], "short").is_err());

        ensure!(assert_no_bittorrent_protocol(&plain, "plain").is_err());
        assert_no_bittorrent_protocol(&obfuscated, "obfuscated")?;
        assert_no_bittorrent_protocol(&[], "empty")?;
        ensure!(assert_no_bittorrent_protocol(&late, "late").is_err());
        // One byte off is not the string.
        let mut nearly = b"BitTorrent protocoL".to_vec();
        assert_no_bittorrent_protocol(&nearly, "nearly")?;
        nearly.push(b'l');
        assert_no_bittorrent_protocol(&nearly, "nearly")?;

        let payload: Vec<u8> = (0..64u8).collect();
        let mut with_payload = obfuscated.clone();
        with_payload.extend_from_slice(&payload);
        assert_has_fixture(&with_payload, &payload, "with")?;
        ensure!(assert_has_fixture(&obfuscated, &payload, "without").is_err());
        assert_lacks_fixture(&obfuscated, &payload, "without")?;
        ensure!(assert_lacks_fixture(&with_payload, &payload, "with").is_err());
        // A string too short to mean anything is refused, whichever way it is used.
        ensure!(assert_lacks_fixture(&obfuscated, &payload[..15], "short").is_err());
        ensure!(assert_has_fixture(&with_payload, &payload[..15], "short").is_err());
        ensure!(assert_lacks_fixture(&obfuscated, &[], "empty").is_err());

        ensure!(fixture_probe(&[0; 255]).is_err());
        ensure!(fixture_probe(&[0; 256])?.len() == 64);
        return Ok(());
    }
}
