use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::Semaphore,
    task::JoinHandle,
    time::{Instant, timeout_at},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerStep {
    Send(Vec<u8>),
    Expect(Vec<u8>),
    ExpectHandshake { info_hash: [u8; 20] },
    ExpectSilence(Duration),
    Barrier(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Sent,
    Received,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TranscriptEntry {
    pub direction: Direction,
    pub bytes: Vec<u8>,
}

type Transcript = Arc<Mutex<Vec<TranscriptEntry>>>;
type Barriers = HashMap<String, Arc<Semaphore>>;

pub struct ScriptedPeer {
    address: SocketAddr,
    barriers: Barriers,
    transcript: Transcript,
    task: Option<JoinHandle<Result<()>>>,
}

impl ScriptedPeer {
    pub fn bind(script: Vec<PeerStep>, timeout: Duration) -> Result<Self> {
        let runtime = tokio::runtime::Handle::try_current()
            .context("binding a scripted peer requires a Tokio runtime")?;
        let deadline = Instant::now()
            .checked_add(timeout)
            .context("scripted peer timeout is too large")?;
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .context("binding scripted peer listener")?;
        listener
            .set_nonblocking(true)
            .context("setting scripted peer listener nonblocking")?;
        let address = listener.local_addr().context("reading peer address")?;
        let listener = TcpListener::from_std(listener).context("registering peer listener")?;
        let barriers: Barriers = script
            .iter()
            .filter_map(|step| match step {
                PeerStep::Barrier(name) => Some((name.clone(), Arc::new(Semaphore::new(0)))),
                _ => None,
            })
            .collect();
        let transcript = Arc::new(Mutex::new(Vec::new()));
        let task_transcript = Arc::clone(&transcript);
        let task_barriers = barriers.clone();
        let task = runtime.spawn(async move {
            let result = match timeout_at(
                deadline,
                run_script(listener, script, task_barriers, &task_transcript),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => Err(anyhow!("scripted peer timed out after {timeout:?}")),
            };
            return result.map_err(|error| {
                anyhow!(
                    "{error:#}; captured transcript: {:?}",
                    snapshot(&task_transcript)
                )
            });
        });
        return Ok(Self {
            address,
            barriers,
            transcript,
            task: Some(task),
        });
    }

    pub fn address(&self) -> SocketAddr {
        return self.address;
    }

    pub fn transcript(&self) -> Vec<TranscriptEntry> {
        return snapshot(&self.transcript);
    }

    pub async fn release(&self, name: &str) -> Result<()> {
        let barrier = self
            .barriers
            .get(name)
            .with_context(|| format!("unknown scripted peer barrier {name:?}"))?;
        barrier.add_permits(1);
        return Ok(());
    }

    pub async fn finish(mut self) -> Result<Vec<TranscriptEntry>> {
        let result = self
            .task
            .as_mut()
            .context("scripted peer task is missing")?
            .await;
        drop(self.task.take());
        result.map_err(|error| {
            anyhow!(
                "scripted peer task failed: {error}; captured transcript: {:?}",
                self.transcript()
            )
        })??;
        return Ok(self.transcript());
    }
}

impl Drop for ScriptedPeer {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub fn handshake(info_hash: [u8; 20], peer_id: [u8; 20], reserved: [u8; 8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(68);
    bytes.push(19);
    bytes.extend_from_slice(b"BitTorrent protocol");
    bytes.extend_from_slice(&reserved);
    bytes.extend_from_slice(&info_hash);
    bytes.extend_from_slice(&peer_id);
    return bytes;
}

pub fn wire_message(id: u8, payload: &[u8]) -> Vec<u8> {
    let length = payload
        .len()
        .checked_add(1)
        .and_then(|length| u32::try_from(length).ok())
        .expect("peer wire message length exceeds u32");
    let mut bytes = Vec::with_capacity(4 + length as usize);
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.push(id);
    bytes.extend_from_slice(payload);
    return bytes;
}

async fn run_script(
    listener: TcpListener,
    script: Vec<PeerStep>,
    barriers: Barriers,
    transcript: &Transcript,
) -> Result<()> {
    let (mut stream, _) = listener
        .accept()
        .await
        .context("accepting peer connection")?;
    drop(listener);
    for (step_index, step) in script.into_iter().enumerate() {
        match step {
            PeerStep::Send(bytes) => {
                let entry_index = begin_entry(transcript, Direction::Sent);
                let mut offset = 0;
                while offset < bytes.len() {
                    let written = stream.write(&bytes[offset..]).await.with_context(|| {
                        format!("sending scripted peer step {step_index} at offset {offset}")
                    })?;
                    ensure!(
                        written != 0,
                        "peer write returned zero at step {step_index}"
                    );
                    append_bytes(transcript, entry_index, &bytes[offset..offset + written]);
                    offset += written;
                }
            }
            PeerStep::Expect(expected) => {
                let entry_index = begin_entry(transcript, Direction::Received);
                let mut received = vec![0; expected.len()];
                let mut offset = 0;
                while offset < expected.len() {
                    let count = stream
                        .read(&mut received[offset..])
                        .await
                        .with_context(|| {
                            format!("reading scripted peer step {step_index} at offset {offset}")
                        })?;
                    if count == 0 {
                        bail!(
                            "peer closed at step {step_index}: expected {} bytes, received \
                             {offset}; expected {expected:02x?}, received {:02x?}",
                            expected.len(),
                            &received[..offset]
                        );
                    }
                    append_bytes(transcript, entry_index, &received[offset..offset + count]);
                    offset += count;
                }
                if expected != received {
                    let mismatch = expected
                        .iter()
                        .zip(&received)
                        .position(|(expected_byte, received_byte)| expected_byte != received_byte)
                        .expect("different byte sequences have a mismatching byte");
                    bail!(
                        "peer byte mismatch at step {step_index}, offset {mismatch}: \
                         expected {expected:02x?}, received {received:02x?}"
                    );
                }
            }
            PeerStep::ExpectHandshake { info_hash } => {
                let entry_index = begin_entry(transcript, Direction::Received);
                let mut received = [0u8; 68];
                let mut offset = 0;
                while offset < received.len() {
                    let count = stream.read(&mut received[offset..]).await?;
                    ensure!(
                        count != 0,
                        "peer closed during handshake at step {step_index}"
                    );
                    append_bytes(transcript, entry_index, &received[offset..offset + count]);
                    offset += count;
                }
                ensure!(
                    &received[..20] == b"\x13BitTorrent protocol",
                    "invalid peer handshake protocol at step {step_index}"
                );
                ensure!(
                    received[25] & 0x10 != 0,
                    "peer did not advertise extension support at step {step_index}"
                );
                ensure!(
                    received[28..48] == info_hash,
                    "peer handshake info hash mismatch at step {step_index}"
                );
            }
            PeerStep::ExpectSilence(duration) => {
                let mut received = [0u8; 1];
                match tokio::time::timeout(duration, stream.read(&mut received)).await {
                    Err(_) => {}
                    Ok(Ok(0)) => bail!("peer closed during silence at step {step_index}"),
                    Ok(Ok(count)) => {
                        let entry_index = begin_entry(transcript, Direction::Received);
                        append_bytes(transcript, entry_index, &received[..count]);
                        bail!("unexpected peer bytes during silence at step {step_index}");
                    }
                    Ok(Err(error)) => {
                        return Err(error).context("reading during scripted peer silence");
                    }
                }
            }
            PeerStep::Barrier(name) => {
                barriers
                    .get(&name)
                    .with_context(|| format!("missing scripted peer barrier {name:?}"))?
                    .acquire()
                    .await
                    .with_context(|| format!("scripted peer barrier {name:?} closed"))?
                    .forget();
            }
        }
    }
    return Ok(());
}

fn snapshot(transcript: &Transcript) -> Vec<TranscriptEntry> {
    return transcript
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
}

fn begin_entry(transcript: &Transcript, direction: Direction) -> usize {
    let mut entries = transcript
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let entry_index = entries.len();
    entries.push(TranscriptEntry {
        direction,
        bytes: Vec::new(),
    });
    return entry_index;
}

fn append_bytes(transcript: &Transcript, entry_index: usize, bytes: &[u8]) {
    transcript
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())[entry_index]
        .bytes
        .extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use std::{
        future::{Future, poll_fn},
        io::ErrorKind,
        task::Poll,
    };

    use tokio::{net::TcpStream, task::yield_now, time::timeout};

    use super::*;

    const TEST_TIMEOUT: Duration = Duration::from_secs(3);
    const CLEANUP_SCRIPT_TIMEOUT: Duration = Duration::from_secs(60);

    #[test]
    fn handshake_uses_bep3_layout() {
        let info_hash = [0x12; 20];
        let peer_id = [0x34; 20];
        let reserved = [0, 1, 2, 3, 4, 5, 6, 7];
        let bytes = handshake(info_hash, peer_id, reserved);
        assert_eq!(bytes.len(), 68);
        assert_eq!(bytes[0], 19);
        assert_eq!(&bytes[1..20], b"BitTorrent protocol");
        assert_eq!(&bytes[20..28], &reserved);
        assert_eq!(&bytes[28..48], &info_hash);
        assert_eq!(&bytes[48..68], &peer_id);
    }

    #[test]
    fn wire_message_uses_big_endian_length_including_id() {
        assert_eq!(wire_message(2, &[]), vec![0, 0, 0, 1, 2]);
        assert_eq!(
            wire_message(4, &[1, 2, 3, 4]),
            vec![0, 0, 0, 5, 4, 1, 2, 3, 4]
        );
        let message = wire_message(7, &[0xab; 256]);
        assert_eq!(&message[..5], &[0, 0, 1, 1, 7]);
        assert_eq!(&message[5..], &[0xab; 256]);
    }

    #[tokio::test]
    async fn handshake_expectation_allows_other_reserved_bits() -> Result<()> {
        let info_hash = [0x12; 20];
        let peer = ScriptedPeer::bind(vec![PeerStep::ExpectHandshake { info_hash }], TEST_TIMEOUT)?;
        let mut client = TcpStream::connect(peer.address()).await?;
        let bytes = handshake(info_hash, [0x34; 20], [0, 0, 0, 0, 0, 0x10, 0, 0x04]);
        client.write_all(&bytes).await?;
        let transcript = peer.finish().await?;
        assert_eq!(transcript[0].bytes, bytes);
        return Ok(());
    }

    #[tokio::test]
    async fn silence_expectation_requires_an_open_idle_connection() -> Result<()> {
        let peer = ScriptedPeer::bind(
            vec![PeerStep::ExpectSilence(Duration::from_millis(20))],
            TEST_TIMEOUT,
        )?;
        let client = TcpStream::connect(peer.address()).await?;
        assert!(peer.finish().await?.is_empty());
        drop(client);
        return Ok(());
    }

    #[tokio::test]
    async fn silence_expectation_rejects_unexpected_bytes() -> Result<()> {
        let peer = ScriptedPeer::bind(vec![PeerStep::ExpectSilence(TEST_TIMEOUT)], TEST_TIMEOUT)?;
        let mut client = TcpStream::connect(peer.address()).await?;
        client.write_all(&[42]).await?;
        let diagnostic = peer.finish().await.unwrap_err().to_string();
        assert!(diagnostic.contains("unexpected peer bytes during silence"));
        assert!(diagnostic.contains("bytes: [42]"));
        return Ok(());
    }

    #[tokio::test]
    async fn silence_expectation_rejects_disconnects() -> Result<()> {
        let peer = ScriptedPeer::bind(vec![PeerStep::ExpectSilence(TEST_TIMEOUT)], TEST_TIMEOUT)?;
        let client = TcpStream::connect(peer.address()).await?;
        drop(client);
        let diagnostic = peer.finish().await.unwrap_err().to_string();
        assert!(diagnostic.contains("peer closed during silence"));
        return Ok(());
    }

    #[tokio::test]
    async fn correct_exchange_records_ordered_transcript() -> Result<()> {
        timeout(TEST_TIMEOUT, async {
            let peer = ScriptedPeer::bind(
                vec![
                    PeerStep::Expect(b"hello".to_vec()),
                    PeerStep::Send(b"world".to_vec()),
                    PeerStep::Expect(vec![0, 0, 0, 0]),
                ],
                TEST_TIMEOUT,
            )?;
            assert!(peer.address().ip().is_loopback());
            assert_ne!(peer.address().port(), 0);
            let mut client = TcpStream::connect(peer.address()).await?;
            client.write_all(b"he").await?;
            client.write_all(b"llo").await?;
            let mut response = [0; 5];
            client.read_exact(&mut response).await?;
            assert_eq!(&response, b"world");
            assert_eq!(peer.transcript()[0].bytes, b"hello");
            client.write_all(&[0, 0, 0, 0]).await?;
            assert_eq!(
                peer.finish().await?,
                vec![
                    TranscriptEntry {
                        direction: Direction::Received,
                        bytes: b"hello".to_vec(),
                    },
                    TranscriptEntry {
                        direction: Direction::Sent,
                        bytes: b"world".to_vec(),
                    },
                    TranscriptEntry {
                        direction: Direction::Received,
                        bytes: vec![0, 0, 0, 0],
                    },
                ]
            );
            return Ok::<_, anyhow::Error>(());
        })
        .await??;
        return Ok(());
    }

    #[tokio::test]
    async fn incorrect_bytes_fail_with_mismatch_and_transcript() -> Result<()> {
        timeout(TEST_TIMEOUT, async {
            let peer = ScriptedPeer::bind(vec![PeerStep::Expect(vec![1, 2, 3])], TEST_TIMEOUT)?;
            let mut client = TcpStream::connect(peer.address()).await?;
            client.write_all(&[1, 9, 3]).await?;
            let diagnostic = peer.finish().await.unwrap_err().to_string();
            assert!(diagnostic.contains("byte mismatch at step 0, offset 1"));
            assert!(diagnostic.contains("expected [01, 02, 03]"));
            assert!(diagnostic.contains("received [01, 09, 03]"));
            assert!(diagnostic.contains("captured transcript"));
            assert!(diagnostic.contains("Received"));
            assert!(diagnostic.contains("bytes: [1, 9, 3]"));
            return Ok::<_, anyhow::Error>(());
        })
        .await??;
        return Ok(());
    }

    #[tokio::test]
    async fn named_barriers_gate_each_occurrence_without_sleeps() -> Result<()> {
        timeout(TEST_TIMEOUT, async {
            let peer = ScriptedPeer::bind(
                vec![
                    PeerStep::Send(vec![1]),
                    PeerStep::Barrier("advance".into()),
                    PeerStep::Send(vec![2]),
                    PeerStep::Barrier("advance".into()),
                    PeerStep::Send(vec![3]),
                ],
                TEST_TIMEOUT,
            )?;
            let mut client = TcpStream::connect(peer.address()).await?;
            let mut received = [0];
            client.read_exact(&mut received).await?;
            assert_eq!(received, [1]);
            assert_eq!(
                client.try_read(&mut received).unwrap_err().kind(),
                ErrorKind::WouldBlock
            );
            assert!(peer.release("unknown").await.is_err());
            peer.release("advance").await?;
            client.read_exact(&mut received).await?;
            assert_eq!(received, [2]);
            assert_eq!(
                client.try_read(&mut received).unwrap_err().kind(),
                ErrorKind::WouldBlock
            );
            peer.release("advance").await?;
            client.read_exact(&mut received).await?;
            assert_eq!(received, [3]);
            assert_eq!(peer.finish().await?.len(), 3);
            return Ok::<_, anyhow::Error>(());
        })
        .await??;
        return Ok(());
    }

    #[tokio::test]
    async fn barrier_releases_are_preserved_before_connection() -> Result<()> {
        timeout(TEST_TIMEOUT, async {
            let peer = ScriptedPeer::bind(
                vec![
                    PeerStep::Barrier("early".into()),
                    PeerStep::Barrier("early".into()),
                    PeerStep::Send(vec![42]),
                ],
                TEST_TIMEOUT,
            )?;
            peer.release("early").await?;
            peer.release("early").await?;
            let mut client = TcpStream::connect(peer.address()).await?;
            let mut received = [0];
            client.read_exact(&mut received).await?;
            assert_eq!(received, [42]);
            peer.finish().await?;
            return Ok::<_, anyhow::Error>(());
        })
        .await??;
        return Ok(());
    }

    #[tokio::test]
    async fn timeout_bounds_waiting_for_connection() -> Result<()> {
        let peer = ScriptedPeer::bind(Vec::new(), Duration::from_millis(30))?;
        let diagnostic = timeout(TEST_TIMEOUT, peer.finish())
            .await?
            .unwrap_err()
            .to_string();
        assert!(diagnostic.contains("timed out"));
        assert!(diagnostic.contains("captured transcript: []"));
        return Ok(());
    }

    #[tokio::test]
    async fn timeout_bounds_barrier_and_closes_connection() -> Result<()> {
        timeout(TEST_TIMEOUT, async {
            let peer = ScriptedPeer::bind(
                vec![PeerStep::Barrier("never".into())],
                Duration::from_millis(100),
            )?;
            let mut client = TcpStream::connect(peer.address()).await?;
            assert!(
                peer.finish()
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("timed out")
            );
            let mut received = [0];
            assert_eq!(client.read(&mut received).await?, 0);
            return Ok::<_, anyhow::Error>(());
        })
        .await??;
        return Ok(());
    }

    #[tokio::test]
    async fn timeout_preserves_partial_received_bytes() -> Result<()> {
        timeout(TEST_TIMEOUT, async {
            let peer = ScriptedPeer::bind(
                vec![PeerStep::Expect(vec![1, 2, 3])],
                Duration::from_millis(100),
            )?;
            let mut client = TcpStream::connect(peer.address()).await?;
            client.write_all(&[1, 2]).await?;
            let diagnostic = peer.finish().await.unwrap_err().to_string();
            assert!(diagnostic.contains("timed out"));
            assert!(diagnostic.contains("bytes: [1, 2]"));
            return Ok::<_, anyhow::Error>(());
        })
        .await??;
        return Ok(());
    }

    #[tokio::test]
    async fn early_eof_preserves_partial_received_bytes() -> Result<()> {
        timeout(TEST_TIMEOUT, async {
            let peer = ScriptedPeer::bind(vec![PeerStep::Expect(vec![1, 2, 3])], TEST_TIMEOUT)?;
            let mut client = TcpStream::connect(peer.address()).await?;
            client.write_all(&[1]).await?;
            client.shutdown().await?;
            let diagnostic = peer.finish().await.unwrap_err().to_string();
            assert!(diagnostic.contains("expected 3 bytes, received 1"));
            assert!(diagnostic.contains("bytes: [1]"));
            return Ok::<_, anyhow::Error>(());
        })
        .await??;
        return Ok(());
    }

    #[tokio::test]
    async fn dropping_connected_peer_closes_socket() -> Result<()> {
        timeout(TEST_TIMEOUT, async {
            let peer = ScriptedPeer::bind(
                vec![PeerStep::Send(vec![1]), PeerStep::Barrier("never".into())],
                CLEANUP_SCRIPT_TIMEOUT,
            )?;
            let mut client = TcpStream::connect(peer.address()).await?;
            let mut received = [0];
            client.read_exact(&mut received).await?;
            drop(peer);
            assert_eq!(client.read(&mut received).await?, 0);
            return Ok::<_, anyhow::Error>(());
        })
        .await??;
        return Ok(());
    }

    #[tokio::test]
    async fn dropping_before_connection_reclaims_listener() -> Result<()> {
        timeout(TEST_TIMEOUT, async {
            let peer = ScriptedPeer::bind(Vec::new(), CLEANUP_SCRIPT_TIMEOUT)?;
            let address = peer.address();
            drop(peer);
            wait_for_listener_reclaimed(address).await;
            assert_eq!(
                TcpStream::connect(address).await.unwrap_err().kind(),
                ErrorKind::ConnectionRefused
            );
            return Ok::<_, anyhow::Error>(());
        })
        .await??;
        return Ok(());
    }

    #[tokio::test]
    async fn cancelling_finish_reclaims_listener() -> Result<()> {
        timeout(TEST_TIMEOUT, async {
            let peer = ScriptedPeer::bind(Vec::new(), CLEANUP_SCRIPT_TIMEOUT)?;
            let address = peer.address();
            let mut finishing = Box::pin(peer.finish());
            poll_fn(|context| {
                assert!(finishing.as_mut().poll(context).is_pending());
                return Poll::Ready(());
            })
            .await;
            drop(finishing);
            wait_for_listener_reclaimed(address).await;
            return Ok::<_, anyhow::Error>(());
        })
        .await??;
        return Ok(());
    }

    async fn wait_for_listener_reclaimed(address: SocketAddr) {
        loop {
            match std::net::TcpListener::bind(address) {
                Ok(listener) => {
                    drop(listener);
                    return;
                }
                Err(error) if error.kind() == ErrorKind::AddrInUse => {}
                Err(error) => panic!("unexpected listener bind failure: {error}"),
            }
            yield_now().await;
        }
    }
}
