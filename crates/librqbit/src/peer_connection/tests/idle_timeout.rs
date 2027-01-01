use super::*;
use parking_lot::Mutex;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{broadcast, mpsc},
};

/// Handler whose "waiting for data from the peer" state is driven by the test.
struct IdleHandler {
    expecting: Arc<AtomicBool>,
}

impl PeerConnectionHandler for IdleHandler {
    fn expecting_data(&self) -> bool {
        return self.expecting.load(Ordering::Relaxed);
    }

    fn should_send_bitfield(&self) -> bool {
        return false;
    }

    fn serialize_bitfield_message_to_buf(&self, _buf: &mut [u8]) -> anyhow::Result<usize> {
        return Ok(0);
    }

    fn on_handshake(&self, _handshake: Handshake, _kind: ConnectionKind) -> anyhow::Result<()> {
        return Ok(());
    }

    fn on_extended_handshake(&self, _handshake: &ExtendedHandshake<ByteBuf>) -> anyhow::Result<()> {
        return Ok(());
    }

    async fn on_received_message(&self, _message: Message<'_>) -> anyhow::Result<()> {
        return Ok(());
    }

    fn should_transmit_have(&self, _index: ValidPieceIndex) -> bool {
        return false;
    }

    fn on_uploaded_bytes(&self, _bytes: u32) {}

    fn read_chunk(&self, _chunk: &UploadRange, _buf: &mut [u8]) -> anyhow::Result<()> {
        anyhow::bail!("unexpected upload in idle timeout test");
    }
}

struct Outcome {
    /// `None` if the connection was still up when `give_up` elapsed.
    result: Option<Result<()>>,
    elapsed: Duration,
    /// Offsets (from the start) at which the scripted peer saw keep-alives.
    keep_alives: Vec<Duration>,
}

/// Connects a `PeerConnection` to a scripted peer which completes the handshake and then
/// never sends another byte (not even keep-alives), recording what the connection sends.
/// `expecting_data` is switched to `true` after `expect_after`, if given.
async fn run_against_silent_peer(
    options: PeerConnectionOptions,
    expect_after: Option<Duration>,
    give_up: Duration,
) -> Outcome {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let info_hash = Id20::new([0x11; 20]);
    let connector = StreamConnector::new(StreamConnectorArgs {
        enable_tcp: true,
        ..Default::default()
    })
    .await
    .unwrap();
    let expecting = Arc::new(AtomicBool::new(false));
    let peer = PeerConnection::new(
        address,
        info_hash,
        Id20::new([0x22; 20]),
        IdleHandler {
            expecting: expecting.clone(),
        },
        Some(options),
        BlockingSpawner::new(1),
        Arc::new(connector),
    );
    let (_outgoing_sender, outgoing_receiver) = mpsc::unbounded_channel();
    let (_have_sender, have_receiver) = broadcast::channel(1);
    let start = tokio::time::Instant::now();

    let keep_alives = Arc::new(Mutex::new(Vec::new()));
    let scripted_peer = {
        let keep_alives = keep_alives.clone();
        tokio::spawn(async move {
            let mut stream = listener.accept().await.unwrap().0;
            let mut remote = Handshake::new(info_hash, Id20::new([0x33; 20]));
            remote.reserved &= !(1 << 20);
            let mut bytes = [0; 68];
            let len = remote.serialize_unchecked_len(&mut bytes);
            stream.write_all(&bytes[..len]).await.unwrap();
            stream.read_exact(&mut bytes).await.unwrap();
            // From here on only read, never write.
            loop {
                let Ok(length) = stream.read_u32().await else {
                    return;
                };
                if length == 0 {
                    keep_alives.lock().push(start.elapsed());
                    continue;
                }
                let mut body = vec![0; length as usize];
                if stream.read_exact(&mut body).await.is_err() {
                    return;
                }
            }
        })
    };
    if let Some(after) = expect_after {
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            expecting.store(true, Ordering::Relaxed);
        });
    }

    let result = timeout(
        give_up,
        peer.manage_peer_outgoing(outgoing_receiver, have_receiver),
    )
    .await
    .ok();
    let elapsed = start.elapsed();
    drop(peer);
    let _ = timeout(Duration::from_secs(2), scripted_peer).await;
    let keep_alives = keep_alives.lock().clone();
    return Outcome {
        result,
        elapsed,
        keep_alives,
    };
}

fn options() -> PeerConnectionOptions {
    return PeerConnectionOptions {
        connect_timeout: Some(Duration::from_secs(5)),
        read_write_timeout: Some(Duration::from_millis(200)),
        keep_alive_interval: Some(Duration::from_secs(1)),
        idle_timeout: Some(Duration::from_secs(3)),
        encryption: super::no_encryption(),
    };
}

#[tokio::test]
async fn silent_peer_survives_many_short_timeouts_while_nothing_is_expected() {
    let outcome = run_against_silent_peer(options(), None, Duration::from_secs(10)).await;
    // Survived 15 read/write timeouts of silence, and was dropped only by the idle timeout.
    assert!(
        matches!(outcome.result, Some(Err(Error::Timeout(_)))),
        "{:?}",
        outcome.result.map(|r| r.map_err(|e| e.to_string()))
    );
    assert!(
        outcome.elapsed >= Duration::from_millis(2900),
        "dropped too early: {:?}",
        outcome.elapsed
    );
    assert!(
        outcome.elapsed < Duration::from_secs(5),
        "idle timeout not enforced: {:?}",
        outcome.elapsed
    );
    // Our keep-alives went out on schedule (about once per second).
    assert!(outcome.keep_alives.len() >= 2, "{:?}", outcome.keep_alives);
    for pair in outcome.keep_alives.windows(2) {
        let gap = pair[1] - pair[0];
        assert!(
            (Duration::from_millis(800)..Duration::from_millis(1500)).contains(&gap),
            "keep-alive gap {gap:?}"
        );
    }
}

#[tokio::test]
async fn silent_peer_is_dropped_after_short_timeout_when_data_is_expected() {
    let outcome =
        run_against_silent_peer(options(), Some(Duration::ZERO), Duration::from_secs(10)).await;
    assert!(
        matches!(outcome.result, Some(Err(Error::Timeout(_)))),
        "{:?}",
        outcome.result.map(|r| r.map_err(|e| e.to_string()))
    );
    assert!(
        outcome.elapsed < Duration::from_millis(1000),
        "short timeout not enforced: {:?}",
        outcome.elapsed
    );
}

#[tokio::test]
async fn request_sent_during_idle_wait_switches_to_short_timeout() {
    // The reader is already blocked in its (3 s) idle wait when data becomes expected at 1 s.
    let outcome = run_against_silent_peer(
        options(),
        Some(Duration::from_secs(1)),
        Duration::from_secs(10),
    )
    .await;
    assert!(
        matches!(outcome.result, Some(Err(Error::Timeout(_)))),
        "{:?}",
        outcome.result.map(|r| r.map_err(|e| e.to_string()))
    );
    assert!(
        outcome.elapsed >= Duration::from_millis(1200),
        "dropped before the short timeout elapsed: {:?}",
        outcome.elapsed
    );
    assert!(
        outcome.elapsed < Duration::from_millis(1900),
        "short timeout did not apply from the request: {:?}",
        outcome.elapsed
    );
}
