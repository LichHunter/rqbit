use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, oneshot};
use tokio::task::{JoinHandle, JoinSet};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_CONNECTIONS: usize = 32;
const MAX_PEERS: usize = 2048;
const MAX_ANNOUNCES: usize = 4096;
const MAX_CONNECTION_IDS: usize = 4096;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
const UDP_PROTOCOL_ID: u64 = 0x41727101980;
const ANNOUNCE_INTERVAL: u32 = 60;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum AnnounceEvent {
    None,
    Completed,
    Started,
    Stopped,
    Paused,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct RecordedAnnounce {
    pub source: SocketAddr,
    pub info_hash: [u8; 20],
    pub peer_id: [u8; 20],
    pub port: u16,
    pub uploaded: u64,
    pub downloaded: u64,
    pub left: u64,
    pub event: AnnounceEvent,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct OrderedAnnounce {
    pub tracker_url: String,
    pub announce: RecordedAnnounce,
}

#[derive(Clone, Default)]
pub struct TrackerRecording {
    announces: Arc<Mutex<Vec<OrderedAnnounce>>>,
}

impl TrackerRecording {
    pub fn announces(&self) -> Vec<OrderedAnnounce> {
        return self
            .announces
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
    }

    fn record(&self, tracker_url: &str, announce: &RecordedAnnounce) -> Result<()> {
        let mut announces = self
            .announces
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ensure!(
            announces.len() < MAX_ANNOUNCES,
            "ordered recording limit exceeded"
        );
        announces.push(OrderedAnnounce {
            tracker_url: tracker_url.to_owned(),
            announce: announce.clone(),
        });
        return Ok(());
    }
}

#[derive(Default)]
struct Observations {
    announces: Vec<RecordedAnnounce>,
    expected_info_hash: Option<[u8; 20]>,
    first_error: Option<String>,
    error_count: usize,
    finished: bool,
    recording: Option<(String, TrackerRecording)>,
}

impl Observations {
    fn record_error(&mut self, error: anyhow::Error) {
        self.error_count = self.error_count.saturating_add(1);
        if self.first_error.is_none() {
            self.first_error = Some(format!("{error:#}"));
        }
    }

    fn check(&self) -> Result<()> {
        if let Some(error) = &self.first_error {
            bail!(
                "tracker recorded {} background error(s); first: {error}",
                self.error_count
            );
        }
        return Ok(());
    }
}

#[derive(Default)]
struct Shared {
    observations: Mutex<Observations>,
    changed: Notify,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, Observations> {
        return self
            .observations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }

    fn expect_info_hash(&self, info_hash: [u8; 20]) -> Result<()> {
        let mut observations = self.lock();
        ensure!(
            observations.announces.is_empty() && observations.error_count == 0,
            "cannot configure expected info_hash after observing announces or errors"
        );
        observations.expected_info_hash = Some(info_hash);
        return Ok(());
    }

    fn record_to(&self, url: String, recording: &TrackerRecording) -> Result<()> {
        let mut observations = self.lock();
        ensure!(
            observations.announces.is_empty(),
            "cannot attach recording after announces"
        );
        observations.recording = Some((url, recording.clone()));
        return Ok(());
    }

    fn record(&self, announce: RecordedAnnounce) -> Result<()> {
        let mut observations = self.lock();
        if let Some(expected) = observations.expected_info_hash {
            ensure!(
                announce.info_hash == expected,
                "unexpected info_hash in announce from {}: expected {:02x?}, received {:02x?}",
                announce.source,
                expected,
                announce.info_hash
            );
        }
        ensure!(
            observations.announces.len() < MAX_ANNOUNCES,
            "tracker announce recording limit exceeded"
        );
        if let Some((url, recording)) = &observations.recording {
            recording.record(url, &announce)?;
        }
        observations.announces.push(announce);
        drop(observations);
        self.changed.notify_waiters();
        return Ok(());
    }

    fn fail(&self, error: anyhow::Error) {
        self.lock().record_error(error);
        self.changed.notify_waiters();
    }

    fn finish(&self, result: Result<()>) {
        let mut observations = self.lock();
        if let Err(error) = result {
            observations.record_error(error);
        }
        observations.finished = true;
        drop(observations);
        self.changed.notify_waiters();
    }

    async fn wait(&self, count: usize, timeout: Duration) -> Result<Vec<RecordedAnnounce>> {
        ensure!(
            count <= MAX_ANNOUNCES,
            "requested announce count exceeds limit"
        );
        return tokio::time::timeout(timeout, async {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                {
                    let observations = self.lock();
                    observations.check()?;
                    if observations.announces.len() >= count {
                        return Ok(observations.announces.clone());
                    }
                    ensure!(
                        !observations.finished,
                        "tracker stopped before receiving {count} announces"
                    );
                }
                changed.await;
            }
        })
        .await
        .with_context(|| format!("timed out waiting for {count} tracker announces"))?;
    }
}

struct CompletionGuard {
    shared: Arc<Shared>,
    completed: bool,
}

impl Drop for CompletionGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.shared
                .finish(Err(anyhow!("tracker background task exited unexpectedly")));
        }
    }
}

struct BackgroundTask {
    shared: Arc<Shared>,
    cancel: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl BackgroundTask {
    fn spawn(
        shared: Arc<Shared>,
        cancel: oneshot::Sender<()>,
        future: impl Future<Output = Result<()>> + Send + 'static,
    ) -> Self {
        let task_shared = shared.clone();
        let task = tokio::spawn(async move {
            let mut completion = CompletionGuard {
                shared: task_shared,
                completed: false,
            };
            let result = future.await;
            completion.shared.finish(result);
            completion.completed = true;
        });
        return Self {
            shared,
            cancel: Some(cancel),
            task,
        };
    }

    async fn shutdown(mut self) -> Result<()> {
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(());
        }
        tokio::time::timeout(SHUTDOWN_TIMEOUT, &mut self.task)
            .await
            .context("tracker shutdown timed out")?
            .context("tracker background task failed")?;
        return self.shared.lock().check();
    }
}

impl Drop for BackgroundTask {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(());
        }
        self.task.abort();
    }
}

struct CompactPeers {
    ipv4: Vec<u8>,
    ipv6: Vec<u8>,
}

impl CompactPeers {
    fn new(peers: Vec<SocketAddr>) -> Result<Self> {
        ensure!(peers.len() <= MAX_PEERS, "too many fixture peers");
        let mut compact = Self {
            ipv4: Vec::new(),
            ipv6: Vec::new(),
        };
        for peer in peers {
            let destination = match peer.ip() {
                IpAddr::V4(address) => {
                    compact.ipv4.extend_from_slice(&address.octets());
                    &mut compact.ipv4
                }
                IpAddr::V6(address) => {
                    compact.ipv6.extend_from_slice(&address.octets());
                    &mut compact.ipv6
                }
            };
            destination.extend_from_slice(&peer.port().to_be_bytes());
        }
        return Ok(compact);
    }

    fn http_body(&self) -> Vec<u8> {
        let mut body = format!(
            "d8:intervali{ANNOUNCE_INTERVAL}e5:peers{}:",
            self.ipv4.len()
        )
        .into_bytes();
        body.extend_from_slice(&self.ipv4);
        if !self.ipv6.is_empty() {
            body.extend_from_slice(format!("6:peers6{}:", self.ipv6.len()).as_bytes());
            body.extend_from_slice(&self.ipv6);
        }
        body.push(b'e');
        return body;
    }
}

pub struct HttpTracker {
    address: SocketAddr,
    background: BackgroundTask,
    behavior: Arc<Mutex<HttpBehavior>>,
}

struct HttpBehavior {
    peers: CompactPeers,
    failing: bool,
    failures: VecDeque<bool>,
}

impl HttpBehavior {
    fn response(&mut self) -> Vec<u8> {
        let failing = self.failures.pop_front().unwrap_or(self.failing);
        let (status, body) = if failing {
            (
                "503 Service Unavailable",
                b"scripted tracker failure".to_vec(),
            )
        } else {
            ("200 OK", self.peers.http_body())
        };
        let mut response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/x-bittorrent\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(&body);
        return response;
    }
}

impl HttpTracker {
    pub fn bind(peers: Vec<SocketAddr>) -> Result<Self> {
        tokio::runtime::Handle::try_current().context("HTTP tracker requires a Tokio runtime")?;
        let peers = CompactPeers::new(peers)?;
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let listener = TcpListener::from_std(listener)?;
        let shared = Arc::new(Shared::default());
        let behavior = Arc::new(Mutex::new(HttpBehavior {
            peers,
            failing: false,
            failures: VecDeque::new(),
        }));
        let (cancel, cancelled) = oneshot::channel();
        let future = run_http(listener, behavior.clone(), shared.clone(), cancelled);
        return Ok(Self {
            address,
            background: BackgroundTask::spawn(shared, cancel, future),
            behavior,
        });
    }

    pub fn url(&self) -> String {
        return format!("http://{}/announce", self.address);
    }

    pub fn expect_info_hash(&self, info_hash: [u8; 20]) -> Result<()> {
        return self.background.shared.expect_info_hash(info_hash);
    }

    pub fn set_peers(&self, peers: Vec<SocketAddr>) -> Result<()> {
        let peers = CompactPeers::new(peers)?;
        self.behavior
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .peers = peers;
        return Ok(());
    }

    pub fn set_failing(&self, failing: bool) {
        self.behavior
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .failing = failing;
    }

    pub fn set_failure_script(&self, failures: impl IntoIterator<Item = bool>) -> Result<()> {
        let failures: VecDeque<_> = failures.into_iter().take(MAX_ANNOUNCES + 1).collect();
        ensure!(
            failures.len() <= MAX_ANNOUNCES,
            "failure script exceeds limit"
        );
        self.behavior
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .failures = failures;
        return Ok(());
    }

    pub fn record_to(&self, recording: &TrackerRecording) -> Result<()> {
        return self.background.shared.record_to(self.url(), recording);
    }

    pub fn announces(&self) -> Vec<RecordedAnnounce> {
        return self.background.shared.lock().announces.clone();
    }

    pub async fn wait_for_announces(
        &self,
        count: usize,
        timeout: Duration,
    ) -> Result<Vec<RecordedAnnounce>> {
        return self.background.shared.wait(count, timeout).await;
    }

    pub async fn shutdown(self) -> Result<()> {
        return self.background.shutdown().await;
    }
}

async fn run_http(
    listener: TcpListener,
    behavior: Arc<Mutex<HttpBehavior>>,
    shared: Arc<Shared>,
    mut cancelled: oneshot::Receiver<()>,
) -> Result<()> {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut cancelled => break,
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result {
                    shared.fail(anyhow!(error).context("HTTP connection task failed"));
                }
            }
            accepted = listener.accept(), if connections.len() < MAX_HTTP_CONNECTIONS => {
                let (stream, source) = accepted.context("HTTP tracker accept failed")?;
                let connection_shared = shared.clone();
                let connection_behavior = behavior.clone();
                connections.spawn(async move {
                    let result = tokio::time::timeout(
                        IO_TIMEOUT,
                        serve_http(stream, source, &connection_behavior, &connection_shared),
                    )
                    .await
                    .context("HTTP request/response timed out")
                    .and_then(|result| result);
                    if let Err(error) = result {
                        connection_shared.fail(error.context(format!("HTTP request from {source}")));
                    }
                });
            }
        }
    }
    connections.abort_all();
    while let Some(result) = connections.join_next().await {
        if let Err(error) = result
            && !error.is_cancelled()
        {
            shared.fail(anyhow!(error).context("HTTP connection task failed"));
        }
    }
    return Ok(());
}

async fn serve_http(
    mut stream: TcpStream,
    source: SocketAddr,
    behavior: &Mutex<HttpBehavior>,
    shared: &Shared,
) -> Result<()> {
    let mut header = Vec::new();
    loop {
        ensure!(
            header.len() < MAX_HEADER_BYTES,
            "HTTP request header exceeds limit"
        );
        let mut chunk = [0u8; 1024];
        let available = chunk.len().min(MAX_HEADER_BYTES - header.len());
        let received = stream.read(&mut chunk[..available]).await?;
        ensure!(
            received != 0,
            "truncated HTTP request header after {} bytes",
            header.len()
        );
        header.extend_from_slice(&chunk[..received]);
        if let Some(position) = header.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            ensure!(
                position + 4 == header.len(),
                "unexpected HTTP request body or pipeline"
            );
            let announce = parse_http(&header[..position], source)?;
            let response = behavior
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .response();
            shared.record(announce)?;
            stream.write_all(&response).await?;
            stream.shutdown().await?;
            return Ok(());
        }
    }
}

fn percent_decode(encoded: &str) -> Result<Vec<u8>> {
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut bytes = encoded.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'%' => {
                let high = bytes.next().context("truncated percent escape")?;
                let low = bytes.next().context("truncated percent escape")?;
                let high = char::from(high)
                    .to_digit(16)
                    .context("invalid percent escape")?;
                let low = char::from(low)
                    .to_digit(16)
                    .context("invalid percent escape")?;
                decoded.push((high * 16 + low) as u8);
            }
            b'+' => decoded.push(b' '),
            _ => {
                ensure!(byte.is_ascii_graphic(), "invalid unescaped query byte");
                decoded.push(byte);
            }
        }
    }
    return Ok(decoded);
}

fn decimal_field(fields: &HashMap<String, Vec<u8>>, name: &str) -> Result<u64> {
    let value = fields
        .get(name)
        .with_context(|| format!("missing {name}"))?;
    ensure!(
        !value.is_empty() && value.iter().all(u8::is_ascii_digit),
        "invalid decimal {name}"
    );
    return std::str::from_utf8(value)?
        .parse()
        .with_context(|| format!("invalid or overflowing {name}"));
}

fn binary_field(fields: &HashMap<String, Vec<u8>>, name: &str) -> Result<[u8; 20]> {
    return fields
        .get(name)
        .with_context(|| format!("missing {name}"))?
        .as_slice()
        .try_into()
        .with_context(|| format!("{name} must contain exactly 20 bytes"));
}

fn parse_http(header: &[u8], source: SocketAddr) -> Result<RecordedAnnounce> {
    let header = std::str::from_utf8(header).context("HTTP header is not UTF-8")?;
    let mut lines = header.split("\r\n");
    let mut request = lines
        .next()
        .context("missing HTTP request line")?
        .split(' ');
    ensure!(request.next() == Some("GET"), "expected HTTP GET");
    let target = request.next().context("missing HTTP request target")?;
    ensure!(
        matches!(request.next(), Some("HTTP/1.0" | "HTTP/1.1")) && request.next().is_none(),
        "invalid HTTP request line"
    );
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .context("malformed HTTP header field")?;
        ensure!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && value
                    .bytes()
                    .all(|byte| byte == b'\t' || (32..127).contains(&byte)),
            "invalid HTTP header field"
        );
        ensure!(
            !name.eq_ignore_ascii_case("transfer-encoding"),
            "unexpected HTTP transfer encoding"
        );
        if name.eq_ignore_ascii_case("content-length") {
            ensure!(value.trim() == "0", "unexpected HTTP request body");
        }
    }
    let query = target
        .strip_prefix("/announce?")
        .context("expected /announce query")?;
    ensure!(!query.contains('#'), "unexpected HTTP fragment");
    let mut fields = HashMap::new();
    for field in query.split('&') {
        let (name, value) = field
            .split_once('=')
            .context("malformed announce query field")?;
        let name = String::from_utf8(percent_decode(name)?).context("invalid query field name")?;
        ensure!(!name.is_empty(), "empty query field name");
        ensure!(
            fields.insert(name, percent_decode(value)?).is_none(),
            "duplicate announce query field"
        );
    }
    let port =
        u16::try_from(decimal_field(&fields, "port")?).context("announce port out of range")?;
    ensure!(port != 0, "announce port must be nonzero");
    let event = match fields.get("event").map(Vec::as_slice) {
        None => AnnounceEvent::None,
        Some(b"completed") => AnnounceEvent::Completed,
        Some(b"started") => AnnounceEvent::Started,
        Some(b"stopped") => AnnounceEvent::Stopped,
        Some(b"paused") => AnnounceEvent::Paused,
        Some(_) => bail!("invalid HTTP announce event"),
    };
    return Ok(RecordedAnnounce {
        source,
        info_hash: binary_field(&fields, "info_hash")?,
        peer_id: binary_field(&fields, "peer_id")?,
        port,
        uploaded: decimal_field(&fields, "uploaded")?,
        downloaded: decimal_field(&fields, "downloaded")?,
        left: decimal_field(&fields, "left")?,
        event,
    });
}

pub struct UdpTracker {
    address: SocketAddr,
    background: BackgroundTask,
}

impl UdpTracker {
    pub fn bind(peers: Vec<SocketAddr>) -> Result<Self> {
        tokio::runtime::Handle::try_current().context("UDP tracker requires a Tokio runtime")?;
        let peers = CompactPeers::new(peers)?;
        let socket = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        socket.set_nonblocking(true)?;
        let address = socket.local_addr()?;
        let socket = UdpSocket::from_std(socket)?;
        let shared = Arc::new(Shared::default());
        let (cancel, cancelled) = oneshot::channel();
        let future = run_udp(socket, peers.ipv4, shared.clone(), cancelled);
        return Ok(Self {
            address,
            background: BackgroundTask::spawn(shared, cancel, future),
        });
    }

    pub fn url(&self) -> String {
        return format!("udp://{}/announce", self.address);
    }

    pub fn expect_info_hash(&self, info_hash: [u8; 20]) -> Result<()> {
        return self.background.shared.expect_info_hash(info_hash);
    }

    pub fn record_to(&self, recording: &TrackerRecording) -> Result<()> {
        return self.background.shared.record_to(self.url(), recording);
    }

    pub fn announces(&self) -> Vec<RecordedAnnounce> {
        return self.background.shared.lock().announces.clone();
    }

    pub async fn wait_for_announces(
        &self,
        count: usize,
        timeout: Duration,
    ) -> Result<Vec<RecordedAnnounce>> {
        return self.background.shared.wait(count, timeout).await;
    }

    pub async fn shutdown(self) -> Result<()> {
        return self.background.shutdown().await;
    }
}

fn read_u32(packet: &[u8], offset: usize) -> u32 {
    return u32::from_be_bytes([
        packet[offset],
        packet[offset + 1],
        packet[offset + 2],
        packet[offset + 3],
    ]);
}

fn read_u64(packet: &[u8], offset: usize) -> u64 {
    return u64::from_be_bytes([
        packet[offset],
        packet[offset + 1],
        packet[offset + 2],
        packet[offset + 3],
        packet[offset + 4],
        packet[offset + 5],
        packet[offset + 6],
        packet[offset + 7],
    ]);
}

fn validate_udp_options(mut options: &[u8]) -> Result<()> {
    while let Some((&option, remaining)) = options.split_first() {
        match option {
            0 => return Ok(()),
            1 => options = remaining,
            2 => {
                let (&length, data) = remaining
                    .split_first()
                    .context("truncated BEP41 URLData length")?;
                options = data
                    .get(usize::from(length)..)
                    .context("truncated BEP41 URLData payload")?;
            }
            _ => bail!("unsupported BEP41 option {option}"),
        }
    }
    return Ok(());
}

fn udp_reply(
    packet: &[u8],
    source: SocketAddr,
    peers: &[u8],
    connections: &mut HashMap<SocketAddr, u64>,
) -> Result<(Vec<u8>, Option<RecordedAnnounce>)> {
    ensure!(packet.len() >= 16, "truncated UDP tracker header");
    let action = read_u32(packet, 8);
    let transaction = &packet[12..16];
    match action {
        0 => {
            ensure!(packet.len() == 16, "invalid UDP connect length");
            ensure!(
                read_u64(packet, 0) == UDP_PROTOCOL_ID,
                "invalid BEP 15 protocol identifier"
            );
            ensure!(
                connections.contains_key(&source) || connections.len() < MAX_CONNECTION_IDS,
                "UDP connection recording limit exceeded"
            );
            let mut connection_id = None;
            for _attempt in 0..8 {
                let mut random = [0u8; 8];
                SystemRandom::new()
                    .fill(&mut random)
                    .map_err(|_| anyhow!("connection ID generation failed"))?;
                let candidate = u64::from_be_bytes(random);
                if candidate != 0
                    && candidate != UDP_PROTOCOL_ID
                    && !connections.values().any(|existing| *existing == candidate)
                {
                    connection_id = Some(candidate);
                    break;
                }
            }
            let connection_id =
                connection_id.context("could not generate a unique connection ID")?;
            connections.insert(source, connection_id);
            let mut response = 0u32.to_be_bytes().to_vec();
            response.extend_from_slice(transaction);
            response.extend_from_slice(&connection_id.to_be_bytes());
            return Ok((response, None));
        }
        1 => {
            ensure!(packet.len() >= 98, "invalid UDP announce length");
            validate_udp_options(&packet[98..])?;
            ensure!(
                connections.get(&source) == Some(&read_u64(packet, 0)),
                "invalid UDP connection token for source {source}"
            );
            let event = match read_u32(packet, 80) {
                0 => AnnounceEvent::None,
                1 => AnnounceEvent::Completed,
                2 => AnnounceEvent::Started,
                3 => AnnounceEvent::Stopped,
                _ => bail!("invalid UDP announce event"),
            };
            let numwant = i32::from_be_bytes(packet[92..96].try_into()?);
            ensure!(numwant >= -1, "invalid UDP num_want");
            let port = u16::from_be_bytes(packet[96..98].try_into()?);
            ensure!(port != 0, "announce port must be nonzero");
            let announce = RecordedAnnounce {
                source,
                info_hash: packet[16..36].try_into()?,
                peer_id: packet[36..56].try_into()?,
                port,
                uploaded: read_u64(packet, 72),
                downloaded: read_u64(packet, 56),
                left: read_u64(packet, 64),
                event,
            };
            let mut response = 1u32.to_be_bytes().to_vec();
            response.extend_from_slice(transaction);
            response.extend_from_slice(&ANNOUNCE_INTERVAL.to_be_bytes());
            response.extend_from_slice(&0u32.to_be_bytes());
            response.extend_from_slice(&0u32.to_be_bytes());
            response.extend_from_slice(peers);
            return Ok((response, Some(announce)));
        }
        _ => bail!("unexpected UDP tracker action {action}"),
    }
}

async fn run_udp(
    socket: UdpSocket,
    peers: Vec<u8>,
    shared: Arc<Shared>,
    mut cancelled: oneshot::Receiver<()>,
) -> Result<()> {
    let mut connections = HashMap::new();
    let mut buffer = vec![0u8; 65536];
    loop {
        let (length, source) = tokio::select! {
            biased;
            _ = &mut cancelled => return Ok(()),
            received = socket.recv_from(&mut buffer) => received.context("UDP tracker receive failed")?,
        };
        let packet = &buffer[..length];
        let response = match udp_reply(packet, source, &peers, &mut connections) {
            Ok((response, announce)) => {
                if let Some(announce) = announce
                    && let Err(error) = shared.record(announce)
                {
                    shared.fail(error);
                }
                response
            }
            Err(error) => {
                let message = format!("{error:#}");
                shared.fail(error.context(format!("UDP request from {source}")));
                if packet.len() < 16 {
                    continue;
                }
                let mut response = 3u32.to_be_bytes().to_vec();
                response.extend_from_slice(&packet[12..16]);
                response.extend_from_slice(message.as_bytes());
                response
            }
        };
        let sent = tokio::select! {
            biased;
            _ = &mut cancelled => return Ok(()),
            sent = tokio::time::timeout(IO_TIMEOUT, socket.send_to(&response, source)) => {
                sent.context("UDP tracker response timed out")?
                    .context("UDP tracker send failed")?
            }
        };
        ensure!(sent == response.len(), "truncated UDP tracker send");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);
    const INFO_HASH: [u8; 20] = [
        0, 255, b'&', b'=', b'%', b'+', b' ', b'?', b'#', b'/', 128, 13, 10, 1, 2, 3, 4, 5, 6, 7,
    ];
    const PEER_ID: [u8; 20] = [
        b'-', b'R', b'A', b'W', 0, 255, b'&', b'=', b'%', b'+', b' ', 128, 127, 13, 10, 9, 1, 2, 3,
        4,
    ];

    fn tracker_address(url: &str) -> Result<SocketAddr> {
        return url
            .split_once("://")
            .context("missing URL scheme")?
            .1
            .split('/')
            .next()
            .context("missing URL address")?
            .parse()
            .context("invalid URL address");
    }

    fn escaped(bytes: &[u8]) -> String {
        return bytes.iter().map(|byte| format!("%{byte:02X}")).collect();
    }

    fn query(event: &str) -> String {
        return format!(
            "info_hash={}&peer_id={}&port=6881&uploaded=18446744073709551615&downloaded=4294967297&left=42&compact=1{event}",
            escaped(&INFO_HASH),
            escaped(&PEER_ID)
        );
    }

    async fn http_exchange(address: SocketAddr, query: &str) -> Result<(SocketAddr, Vec<u8>)> {
        return tokio::time::timeout(TEST_TIMEOUT, async {
            let mut stream = TcpStream::connect(address).await?;
            let source = stream.local_addr()?;
            stream
                .write_all(
                    format!("GET /announce?{query} HTTP/1.1\r\nHost: {address}\r\n\r\n").as_bytes(),
                )
                .await?;
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await?;
            return Ok((source, response));
        })
        .await?;
    }

    #[tokio::test]
    async fn http_controls_and_shared_http_udp_recording_are_ordered() -> Result<()> {
        let http = HttpTracker::bind(Vec::new())?;
        let udp = UdpTracker::bind(Vec::new())?;
        let recording = TrackerRecording::default();
        http.record_to(&recording)?;
        udp.record_to(&recording)?;
        http.expect_info_hash(INFO_HASH)?;
        udp.expect_info_hash(INFO_HASH)?;
        let address = tracker_address(&http.url())?;
        http.set_failing(true);
        http.set_failure_script([true, false])?;
        let (_, failed) = http_exchange(address, &query("&event=started")).await?;
        assert!(failed.starts_with(b"HTTP/1.1 503 Service Unavailable\r\n"));
        let peer: SocketAddr = "127.0.0.1:4321".parse()?;
        http.set_peers(vec![peer])?;
        let (_, recovered) = http_exchange(address, &query("")).await?;
        assert!(recovered.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(recovered.ends_with(&CompactPeers::new(vec![peer])?.http_body()));
        let (_, failed_again) = http_exchange(address, &query("")).await?;
        assert!(failed_again.starts_with(b"HTTP/1.1 503 Service Unavailable\r\n"));
        http.set_failing(false);
        http.set_peers(Vec::new())?;
        let (_, empty) = http_exchange(address, &query("&event=stopped")).await?;
        assert!(empty.ends_with(b"d8:intervali60e5:peers0:e"));
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let udp_address = tracker_address(&udp.url())?;
        let connection = udp_connect(&socket, udp_address, 1).await?;
        udp_exchange(&socket, udp_address, &udp_announce(connection, 2, 2)).await?;
        assert_eq!(http.wait_for_announces(4, TEST_TIMEOUT).await?.len(), 4);
        assert_eq!(udp.wait_for_announces(1, TEST_TIMEOUT).await?.len(), 1);
        let ordered = recording.announces();
        assert_eq!(ordered.len(), 5);
        assert!(
            ordered[..4]
                .iter()
                .all(|entry| entry.tracker_url == http.url())
        );
        assert_eq!(ordered[4].tracker_url, udp.url());
        assert_eq!(ordered[0].announce.event, AnnounceEvent::Started);
        assert_eq!(ordered[3].announce.event, AnnounceEvent::Stopped);
        assert_eq!(ordered[4].announce.event, AnnounceEvent::Started);
        assert!(http.record_to(&recording).is_err());
        assert!(udp.record_to(&recording).is_err());
        assert!(http.set_peers(vec![peer; MAX_PEERS + 1]).is_err());
        assert!(
            http.set_failure_script(vec![false; MAX_ANNOUNCES + 1])
                .is_err()
        );
        http.shutdown().await?;
        udp.shutdown().await?;
        return Ok(());
    }

    fn udp_announce(connection: u64, transaction: u32, event: u32) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.extend_from_slice(&connection.to_be_bytes());
        packet.extend_from_slice(&1u32.to_be_bytes());
        packet.extend_from_slice(&transaction.to_be_bytes());
        packet.extend_from_slice(&INFO_HASH);
        packet.extend_from_slice(&PEER_ID);
        packet.extend_from_slice(&4294967297u64.to_be_bytes());
        packet.extend_from_slice(&42u64.to_be_bytes());
        packet.extend_from_slice(&u64::MAX.to_be_bytes());
        packet.extend_from_slice(&event.to_be_bytes());
        packet.extend_from_slice(&0u32.to_be_bytes());
        packet.extend_from_slice(&0x12345678u32.to_be_bytes());
        packet.extend_from_slice(&(-1i32).to_be_bytes());
        packet.extend_from_slice(&6881u16.to_be_bytes());
        return packet;
    }

    async fn udp_exchange(
        socket: &UdpSocket,
        address: SocketAddr,
        packet: &[u8],
    ) -> Result<Vec<u8>> {
        return tokio::time::timeout(TEST_TIMEOUT, async {
            socket.send_to(packet, address).await?;
            let mut response = vec![0u8; 65536];
            let (length, source) = socket.recv_from(&mut response).await?;
            assert_eq!(source, address);
            response.truncate(length);
            return Ok(response);
        })
        .await?;
    }

    async fn udp_connect(socket: &UdpSocket, address: SocketAddr, transaction: u32) -> Result<u64> {
        let mut request = 0x0000041727101980u64.to_be_bytes().to_vec();
        request.extend_from_slice(&[0, 0, 0, 0]);
        request.extend_from_slice(&transaction.to_be_bytes());
        let response = udp_exchange(socket, address, &request).await?;
        assert_eq!(response.len(), 16);
        assert_eq!(&response[..4], &[0, 0, 0, 0]);
        assert_eq!(&response[4..8], &transaction.to_be_bytes());
        return Ok(u64::from_be_bytes(response[8..16].try_into()?));
    }

    fn expected(source: SocketAddr, event: AnnounceEvent) -> RecordedAnnounce {
        return RecordedAnnounce {
            source,
            info_hash: INFO_HASH,
            peer_id: PEER_ID,
            port: 6881,
            uploaded: u64::MAX,
            downloaded: 4294967297,
            left: 42,
            event,
        };
    }

    #[tokio::test]
    async fn http_expected_hash_accepts_matches_and_freezes_after_announces() -> Result<()> {
        let tracker = HttpTracker::bind(Vec::new())?;
        tracker.expect_info_hash([0; 20])?;
        tracker.expect_info_hash(INFO_HASH)?;
        let address = tracker_address(&tracker.url())?;
        let (source, response) = http_exchange(address, &query("&event=started")).await?;
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert_eq!(
            tracker.wait_for_announces(1, TEST_TIMEOUT).await?,
            vec![expected(source, AnnounceEvent::Started)]
        );
        let error = tracker.expect_info_hash([0; 20]).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("after observing announces or errors")
        );
        tracker.shutdown().await?;
        return Ok(());
    }

    #[tokio::test]
    async fn http_expected_hash_rejects_valid_unexpected_announces() -> Result<()> {
        let tracker = HttpTracker::bind(Vec::new())?;
        tracker.expect_info_hash(INFO_HASH)?;
        let mut wrong_hash = INFO_HASH;
        wrong_hash[0] ^= 1;
        let wrong_query = query("&event=started").replace(
            &format!("info_hash={}", escaped(&INFO_HASH)),
            &format!("info_hash={}", escaped(&wrong_hash)),
        );
        let (_, response) = http_exchange(tracker_address(&tracker.url())?, &wrong_query).await?;
        assert!(response.is_empty());
        let error = tracker
            .wait_for_announces(1, TEST_TIMEOUT)
            .await
            .unwrap_err();
        let diagnostic = format!("{error:#}");
        assert!(diagnostic.contains("unexpected info_hash"));
        assert!(diagnostic.contains(&format!("expected {INFO_HASH:02x?}")));
        assert!(diagnostic.contains(&format!("received {wrong_hash:02x?}")));
        assert!(tracker.announces().is_empty());
        assert!(tracker.expect_info_hash(wrong_hash).is_err());
        let error = tracker.shutdown().await.unwrap_err();
        assert!(format!("{error:#}").contains("unexpected info_hash"));
        return Ok(());
    }

    #[tokio::test]
    async fn udp_expected_hash_accepts_matches_and_freezes_after_announces() -> Result<()> {
        let tracker = UdpTracker::bind(Vec::new())?;
        tracker.expect_info_hash([0; 20])?;
        let address = tracker_address(&tracker.url())?;
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let connection = udp_connect(&socket, address, 1).await?;
        tracker.expect_info_hash(INFO_HASH)?;
        let response = udp_exchange(&socket, address, &udp_announce(connection, 2, 2)).await?;
        assert_eq!(&response[..8], &[0, 0, 0, 1, 0, 0, 0, 2]);
        assert_eq!(
            tracker.wait_for_announces(1, TEST_TIMEOUT).await?,
            vec![expected(socket.local_addr()?, AnnounceEvent::Started)]
        );
        let error = tracker.expect_info_hash([0; 20]).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("after observing announces or errors")
        );
        tracker.shutdown().await?;
        return Ok(());
    }

    #[tokio::test]
    async fn udp_expected_hash_rejects_valid_unexpected_announces() -> Result<()> {
        let tracker = UdpTracker::bind(Vec::new())?;
        tracker.expect_info_hash(INFO_HASH)?;
        let address = tracker_address(&tracker.url())?;
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let connection = udp_connect(&socket, address, 1).await?;
        let mut packet = udp_announce(connection, 2, 2);
        packet[16] ^= 1;
        socket.send_to(&packet, address).await?;
        let error = tracker
            .wait_for_announces(1, TEST_TIMEOUT)
            .await
            .unwrap_err();
        let diagnostic = format!("{error:#}");
        let wrong_hash: [u8; 20] = packet[16..36].try_into()?;
        assert!(diagnostic.contains("unexpected info_hash"));
        assert!(diagnostic.contains(&format!("expected {INFO_HASH:02x?}")));
        assert!(diagnostic.contains(&format!("received {wrong_hash:02x?}")));
        assert!(tracker.announces().is_empty());
        assert!(tracker.expect_info_hash(wrong_hash).is_err());
        let error = tracker.shutdown().await.unwrap_err();
        assert!(format!("{error:#}").contains("unexpected info_hash"));
        return Ok(());
    }

    #[tokio::test]
    async fn http_records_binary_queries_events_sources_and_compact_peers() -> Result<()> {
        let tracker = HttpTracker::bind(vec![
            "192.0.2.7:6881".parse()?,
            "[2001:db8::1]:51413".parse()?,
            "198.51.100.9:80".parse()?,
        ])?;
        let address = tracker_address(&tracker.url())?;
        let mut expected_announces = Vec::new();
        for (suffix, event) in [
            ("&event=started", AnnounceEvent::Started),
            ("", AnnounceEvent::None),
            ("&event=completed", AnnounceEvent::Completed),
            ("&event=stopped", AnnounceEvent::Stopped),
        ] {
            let (source, response) = http_exchange(address, &query(suffix)).await?;
            let boundary = response
                .windows(4)
                .position(|bytes| bytes == b"\r\n\r\n")
                .context("missing response header")?;
            let header = std::str::from_utf8(&response[..boundary])?;
            assert!(header.starts_with("HTTP/1.1 200 OK\r\n"));
            let mut body = b"d8:intervali60e5:peers12:".to_vec();
            body.extend_from_slice(&[192, 0, 2, 7, 0x1a, 0xe1, 198, 51, 100, 9, 0, 80]);
            body.extend_from_slice(b"6:peers618:");
            body.extend_from_slice(&[
                0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xc8, 0xd5,
            ]);
            body.push(b'e');
            assert_eq!(&response[boundary + 4..], body);
            assert!(header.contains(&format!("Content-Length: {}\r\n", body.len())));
            expected_announces.push(expected(source, event));
        }
        assert_eq!(
            tracker.wait_for_announces(4, TEST_TIMEOUT).await?,
            expected_announces
        );
        assert_eq!(tracker.announces(), expected_announces);
        tracker.shutdown().await?;
        return Ok(());
    }

    #[tokio::test]
    async fn http_rejects_bad_queries_and_surfaces_errors() -> Result<()> {
        let valid = query("");
        let bad_queries = vec![
            valid.replace("port=6881", "port=65536"),
            valid.replace("port=6881", "port=0"),
            valid.replace("left=42", "left=-1"),
            valid.replace("left=42", "left=18446744073709551616"),
            valid.replace("&left=42", ""),
            valid.replace(&format!("info_hash={}&", escaped(&INFO_HASH)), ""),
            valid.replace(&format!("peer_id={}&", escaped(&PEER_ID)), ""),
            valid.replace("&port=6881", ""),
            valid.replace("&uploaded=18446744073709551615", ""),
            valid.replace("&downloaded=4294967297", ""),
            valid.replace("info_hash=%00", "info_hash="),
            valid.replace("peer_id=%2D", "peer_id="),
            valid.replace("peer_id=%2D", "peer_id=%GG"),
            valid.replace(&format!("peer_id={}", escaped(&PEER_ID)), "peer_id=%"),
            valid.replace(&format!("peer_id={}", escaped(&PEER_ID)), "peer_id=%F"),
            format!("{valid}&port=6881"),
            format!("{valid}&event=unknown"),
        ];
        for invalid in bad_queries {
            let tracker = HttpTracker::bind(Vec::new())?;
            let address = tracker_address(&tracker.url())?;
            let (_, response) = http_exchange(address, &invalid).await?;
            assert!(response.is_empty());
            assert!(tracker.wait_for_announces(0, TEST_TIMEOUT).await.is_err());
            assert!(tracker.announces().is_empty());
            assert!(tracker.shutdown().await.is_err());
        }
        return Ok(());
    }

    #[tokio::test]
    async fn http_rejects_oversized_truncated_and_unexpected_requests() -> Result<()> {
        let mut requests = vec![
            b"POST /announce HTTP/1.1\r\n\r\n".to_vec(),
            b"GET /scrape HTTP/1.1\r\n\r\n".to_vec(),
            b"GET /announce HTTP/1.1\r\nBroken\r\n\r\n".to_vec(),
            b"GET /announce HTTP/1.1\r\nContent-Length: 5\r\n\r\n".to_vec(),
            b"GET /announce HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
            b"GET /announce?unfinished".to_vec(),
        ];
        requests.push(vec![b'A'; MAX_HEADER_BYTES]);
        for request in requests {
            let tracker = HttpTracker::bind(Vec::new())?;
            let address = tracker_address(&tracker.url())?;
            let mut stream = TcpStream::connect(address).await?;
            tokio::time::timeout(TEST_TIMEOUT, async {
                stream.write_all(&request).await?;
                stream.shutdown().await?;
                return anyhow::Ok(());
            })
            .await??;
            assert!(tracker.wait_for_announces(1, TEST_TIMEOUT).await.is_err());
            assert!(tracker.shutdown().await.is_err());
        }
        return Ok(());
    }

    #[tokio::test]
    async fn udp_records_events_sources_and_independent_compact_response() -> Result<()> {
        let tracker = UdpTracker::bind(vec![
            "192.0.2.7:6881".parse()?,
            "[2001:db8::1]:51413".parse()?,
            "198.51.100.9:80".parse()?,
        ])?;
        let address = tracker_address(&tracker.url())?;
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let connection = udp_connect(&socket, address, 0x89abcdef).await?;
        let mut expected_announces = Vec::new();
        for (code, event) in [
            (2, AnnounceEvent::Started),
            (0, AnnounceEvent::None),
            (1, AnnounceEvent::Completed),
            (3, AnnounceEvent::Stopped),
        ] {
            let transaction = 0x10203040 + code;
            let response = udp_exchange(
                &socket,
                address,
                &udp_announce(connection, transaction, code),
            )
            .await?;
            let mut expected_response = vec![0, 0, 0, 1];
            expected_response.extend_from_slice(&transaction.to_be_bytes());
            expected_response.extend_from_slice(&[0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 0, 0]);
            expected_response
                .extend_from_slice(&[192, 0, 2, 7, 0x1a, 0xe1, 198, 51, 100, 9, 0, 80]);
            assert_eq!(response, expected_response);
            expected_announces.push(expected(socket.local_addr()?, event));
        }
        let second = UdpSocket::bind("127.0.0.1:0").await?;
        let second_connection = udp_connect(&second, address, 17).await?;
        assert_ne!(connection, second_connection);
        udp_exchange(&second, address, &udp_announce(second_connection, 18, 2)).await?;
        expected_announces.push(expected(second.local_addr()?, AnnounceEvent::Started));
        assert_eq!(
            tracker.wait_for_announces(5, TEST_TIMEOUT).await?,
            expected_announces
        );
        assert_eq!(tracker.announces(), expected_announces);
        tracker.shutdown().await?;
        return Ok(());
    }

    #[tokio::test]
    async fn udp_rejects_tokens_from_other_sources_and_previous_connections() -> Result<()> {
        for stale in [false, true] {
            let tracker = UdpTracker::bind(Vec::new())?;
            let address = tracker_address(&tracker.url())?;
            let original = UdpSocket::bind("127.0.0.1:0").await?;
            let other = UdpSocket::bind("127.0.0.1:0").await?;
            let token = udp_connect(&original, address, 1).await?;
            let attacker = if stale {
                let replacement = udp_connect(&original, address, 2).await?;
                assert_ne!(token, replacement);
                &original
            } else {
                udp_connect(&other, address, 2).await?;
                &other
            };
            let response = udp_exchange(attacker, address, &udp_announce(token, 3, 2)).await?;
            assert_eq!(&response[..8], &[0, 0, 0, 3, 0, 0, 0, 3]);
            let error = tracker
                .wait_for_announces(1, TEST_TIMEOUT)
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains("connection token"));
            assert!(tracker.announces().is_empty());
            assert!(tracker.shutdown().await.is_err());
        }
        return Ok(());
    }

    #[tokio::test]
    async fn udp_rejects_bad_wire_messages() -> Result<()> {
        for case in 0..9 {
            let tracker = UdpTracker::bind(Vec::new())?;
            let address = tracker_address(&tracker.url())?;
            let socket = UdpSocket::bind("127.0.0.1:0").await?;
            let token = udp_connect(&socket, address, 10).await?;
            let mut packet = udp_announce(token, 11, 2);
            match case {
                0 => packet.truncate(15),
                1 => packet.truncate(97),
                2 => packet.push(3),
                3 => packet[8..12].copy_from_slice(&2u32.to_be_bytes()),
                4 => packet[80..84].copy_from_slice(&4u32.to_be_bytes()),
                5 => packet[96..98].copy_from_slice(&0u16.to_be_bytes()),
                6 => packet[..8].copy_from_slice(&0u64.to_be_bytes()),
                7 => {
                    packet.truncate(16);
                    packet[8..12].copy_from_slice(&0u32.to_be_bytes());
                }
                8 => packet[92..96].copy_from_slice(&(-2i32).to_be_bytes()),
                _ => unreachable!(),
            }
            socket.send_to(&packet, address).await?;
            assert!(tracker.wait_for_announces(1, TEST_TIMEOUT).await.is_err());
            assert!(tracker.announces().is_empty());
            assert!(tracker.shutdown().await.is_err());
        }
        return Ok(());
    }

    #[tokio::test]
    async fn udp_accepts_bep41_url_data_nops_and_end_without_changing_announces() -> Result<()> {
        let tracker = UdpTracker::bind(Vec::new())?;
        tracker.expect_info_hash(INFO_HASH)?;
        let address = tracker_address(&tracker.url())?;
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let token = udp_connect(&socket, address, 1).await?;
        let mut url_data = vec![2, 9];
        url_data.extend_from_slice(b"/announce");
        let mut chained = vec![1];
        chained.extend_from_slice(&url_data);
        chained.extend_from_slice(&[1, 2, 4]);
        chained.extend_from_slice(b"?key");
        chained.extend_from_slice(&[0, 255, 2]);
        let mut full_length = vec![2, 255];
        full_length.extend_from_slice(&[255; 255]);
        full_length.extend_from_slice(&[2, 1, 0]);
        let cases = [
            Vec::new(),
            vec![0],
            vec![1, 1],
            vec![1, 0],
            vec![2, 0],
            url_data,
            chained,
            full_length,
        ];
        for (index, options) in cases.into_iter().enumerate() {
            let transaction = u32::try_from(index)? + 2;
            let mut packet = udp_announce(token, transaction, 2);
            packet.extend_from_slice(&options);
            let response = udp_exchange(&socket, address, &packet).await?;
            assert_eq!(response.len(), 20);
            assert_eq!(&response[..4], &1u32.to_be_bytes());
            assert_eq!(&response[4..8], &transaction.to_be_bytes());
            assert_eq!(
                tracker.wait_for_announces(index + 1, TEST_TIMEOUT).await?,
                vec![expected(socket.local_addr()?, AnnounceEvent::Started); index + 1]
            );
        }
        tracker.shutdown().await?;
        return Ok(());
    }

    #[tokio::test]
    async fn udp_rejects_truncated_and_unknown_bep41_options_without_recording_announces()
    -> Result<()> {
        for options in [
            vec![2],
            vec![2, 1],
            vec![2, 2, b'a'],
            vec![1, 2],
            vec![3],
            vec![255, 0],
            vec![2, 1, 0, 2],
            vec![2, 0, 42],
            vec![1, 2, 255],
        ] {
            let tracker = UdpTracker::bind(Vec::new())?;
            let address = tracker_address(&tracker.url())?;
            let socket = UdpSocket::bind("127.0.0.1:0").await?;
            let token = udp_connect(&socket, address, 1).await?;
            let mut packet = udp_announce(token, 2, 2);
            packet.extend_from_slice(&options);
            let response = udp_exchange(&socket, address, &packet).await?;
            assert_eq!(&response[..4], &3u32.to_be_bytes());
            assert_eq!(&response[4..8], &2u32.to_be_bytes());
            assert!(String::from_utf8_lossy(&response[8..]).contains("BEP41"));
            assert!(tracker.wait_for_announces(1, TEST_TIMEOUT).await.is_err());
            assert!(tracker.announces().is_empty());
            assert!(tracker.shutdown().await.is_err());
        }
        return Ok(());
    }

    #[test]
    fn bep41_url_data_checks_every_payload_truncation() -> Result<()> {
        for length in [0u8, 1, 2, 255] {
            let mut options = vec![2, length];
            options.extend(std::iter::repeat_n(255, usize::from(length)));
            for truncated_length in 1..options.len() {
                assert!(validate_udp_options(&options[..truncated_length]).is_err());
            }
            validate_udp_options(&options)?;
        }
        return Ok(());
    }

    #[tokio::test]
    async fn wait_timeouts_do_not_poison_fixtures() -> Result<()> {
        let http = HttpTracker::bind(Vec::new())?;
        let udp = UdpTracker::bind(Vec::new())?;
        assert!(
            http.wait_for_announces(1, Duration::from_millis(5))
                .await
                .unwrap_err()
                .to_string()
                .contains("timed out")
        );
        assert!(
            udp.wait_for_announces(1, Duration::from_millis(5))
                .await
                .unwrap_err()
                .to_string()
                .contains("timed out")
        );
        assert!(http.wait_for_announces(0, TEST_TIMEOUT).await?.is_empty());
        assert!(udp.wait_for_announces(0, TEST_TIMEOUT).await?.is_empty());
        let (_, response) = http_exchange(tracker_address(&http.url())?, &query("")).await?;
        assert!(response.ends_with(b"d8:intervali60e5:peers0:e"));
        assert_eq!(http.wait_for_announces(1, TEST_TIMEOUT).await?.len(), 1);
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let address = tracker_address(&udp.url())?;
        let connection = udp_connect(&socket, address, 1).await?;
        let response = udp_exchange(&socket, address, &udp_announce(connection, 2, 0)).await?;
        assert_eq!(response.len(), 20);
        assert_eq!(udp.wait_for_announces(1, TEST_TIMEOUT).await?.len(), 1);
        http.shutdown().await?;
        udp.shutdown().await?;
        return Ok(());
    }

    #[tokio::test]
    async fn shutdown_cancels_incomplete_http_streams() -> Result<()> {
        let tracker = HttpTracker::bind(Vec::new())?;
        let address = tracker_address(&tracker.url())?;
        let mut incomplete = TcpStream::connect(address).await?;
        incomplete.write_all(b"GET /announce?partial").await?;
        http_exchange(address, &query("")).await?;
        tracker.shutdown().await?;
        let mut byte = [0u8; 1];
        let closed = tokio::time::timeout(TEST_TIMEOUT, incomplete.read(&mut byte)).await?;
        assert!(matches!(closed, Ok(0) | Err(_)));
        return Ok(());
    }

    #[tokio::test]
    async fn idle_http_streams_report_bounded_io_timeouts() -> Result<()> {
        let tracker = HttpTracker::bind(Vec::new())?;
        let mut stream = TcpStream::connect(tracker_address(&tracker.url())?).await?;
        stream.write_all(b"GET /announce?partial").await?;
        let error = tracker
            .wait_for_announces(1, TEST_TIMEOUT)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("HTTP request/response timed out"));
        assert!(tracker.shutdown().await.is_err());
        return Ok(());
    }

    #[tokio::test]
    async fn drop_reclaims_http_and_udp_sockets_and_accepted_streams() -> Result<()> {
        let http = HttpTracker::bind(Vec::new())?;
        let http_address = tracker_address(&http.url())?;
        let udp = UdpTracker::bind(Vec::new())?;
        let udp_address = tracker_address(&udp.url())?;
        drop(http);
        drop(udp);
        tokio::time::timeout(TEST_TIMEOUT, async {
            loop {
                if let Ok(listener) = std::net::TcpListener::bind(http_address) {
                    drop(listener);
                    break;
                }
                tokio::task::yield_now().await;
            }
            loop {
                if let Ok(socket) = std::net::UdpSocket::bind(udp_address) {
                    drop(socket);
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await?;
        let tracker = HttpTracker::bind(Vec::new())?;
        let address = tracker_address(&tracker.url())?;
        let mut stream = TcpStream::connect(address).await?;
        stream.write_all(b"GET /announce?partial").await?;
        http_exchange(address, &query("")).await?;
        drop(tracker);
        let mut byte = [0u8; 1];
        let closed = tokio::time::timeout(TEST_TIMEOUT, stream.read(&mut byte)).await?;
        assert!(matches!(closed, Ok(0) | Err(_)));
        return Ok(());
    }
}
