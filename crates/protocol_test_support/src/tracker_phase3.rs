use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

pub const MAX_REQUEST_BYTES: usize = 16_384;
pub const MAX_RECORDED_REQUESTS: usize = 512;
const MAX_REPLY_BYTES: usize = 65_507;
const MAX_SCRIPT: usize = 128;
const MAX_HASHES: usize = 64;
const MAX_DNS_BYTES: usize = 4096;
const IO_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScrapeStats {
    pub complete: u32,
    pub downloaded: u32,
    pub incomplete: u32,
}

impl Default for ScrapeStats {
    fn default() -> Self {
        return Self {
            complete: 7,
            downloaded: 11,
            incomplete: 13,
        };
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnnounceEvent {
    None,
    Started,
    Completed,
    Stopped,
    Paused,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestKind {
    Connect,
    Announce,
    Scrape,
    Invalid,
}

#[derive(Clone)]
pub struct RequestObservation {
    pub source: SocketAddr,
    pub raw_request: Vec<u8>,
    pub kind: RequestKind,
    pub error: Option<String>,
}

#[derive(Clone, Eq, PartialEq)]
pub enum UdpUrlOption {
    End,
    Nop,
    UrlData(Vec<u8>),
    Unknown { kind: u8, data: Vec<u8> },
}

#[derive(Clone)]
pub struct AnnounceObservation {
    pub source: SocketAddr,
    pub raw_request: Vec<u8>,
    pub info_hash: [u8; 20],
    pub peer_id: [u8; 20],
    pub event: AnnounceEvent,
    pub downloaded: u64,
    pub left: u64,
    pub uploaded: u64,
    pub key: Option<u32>,
    pub port: u16,
    pub requested_ip: Option<IpAddr>,
    pub transaction_id: Option<u32>,
    pub connection_id: Option<u64>,
    pub http_target: Option<Vec<u8>>,
    pub http_parameters: Vec<(Vec<u8>, Vec<u8>)>,
    pub url_options: Vec<UdpUrlOption>,
    pub url_data: Vec<u8>,
}

#[derive(Clone)]
pub struct ScrapeObservation {
    pub source: SocketAddr,
    pub raw_request: Vec<u8>,
    pub info_hashes: Vec<[u8; 20]>,
    pub transaction_id: Option<u32>,
    pub connection_id: Option<u64>,
    pub http_target: Option<Vec<u8>>,
}

pub enum HttpReply {
    Response { status: u16, body: Vec<u8> },
    Drop,
}

pub enum UdpReply {
    Default,
    Raw(Vec<u8>),
    Drop,
}

struct TrackerState {
    peers: Vec<SocketAddr>,
    /// Peers returned for one info hash instead of `peers`.
    peers_by_hash: BTreeMap<[u8; 20], Vec<SocketAddr>>,
    stats: BTreeMap<[u8; 20], ScrapeStats>,
    interval: u32,
    announce_body: Option<Vec<u8>>,
    http_script: VecDeque<HttpReply>,
    udp_script: VecDeque<UdpReply>,
    expected_url_data: Option<Vec<u8>>,
    requests: Vec<RequestObservation>,
    announces: Vec<AnnounceObservation>,
    scrapes: Vec<ScrapeObservation>,
    /// Answers to announces with this event wait while the flag is `true`.
    hold: Option<(AnnounceEvent, watch::Receiver<bool>)>,
}

impl TrackerState {
    fn new(peers: Vec<SocketAddr>) -> Result<Self> {
        validate_peers(&peers)?;
        return Ok(Self {
            peers,
            peers_by_hash: BTreeMap::new(),
            stats: BTreeMap::new(),
            interval: 1,
            announce_body: None,
            http_script: VecDeque::new(),
            udp_script: VecDeque::new(),
            expected_url_data: None,
            requests: Vec::new(),
            announces: Vec::new(),
            scrapes: Vec::new(),
            hold: None,
        });
    }

    fn peers_for(&self, hash: &[u8; 20]) -> &[SocketAddr] {
        return self.peers_by_hash.get(hash).unwrap_or(&self.peers);
    }

    fn stats(&self, hash: &[u8; 20]) -> ScrapeStats {
        return self.stats.get(hash).copied().unwrap_or_default();
    }

    fn record(&mut self, observation: RequestObservation) -> Result<()> {
        ensure!(
            self.requests.len() < MAX_RECORDED_REQUESTS,
            "tracker observation limit exceeded"
        );
        self.requests.push(observation);
        return Ok(());
    }
}

struct BackgroundTask {
    cancel: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<()>>,
}

impl BackgroundTask {
    fn spawn(future: impl Future<Output = Result<()>> + Send + 'static) -> Self {
        let (cancel, stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            tokio::select! {
                biased;
                result = future => return result,
                _ = stopped => return Ok(()),
            }
        });
        return Self {
            cancel: Some(cancel),
            task,
        };
    }

    async fn shutdown(mut self) -> Result<()> {
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(());
        }
        match tokio::time::timeout(Duration::from_secs(2), &mut self.task).await {
            Ok(result) => return result.context("fixture task panicked")?,
            Err(_) => {
                self.task.abort();
                bail!("fixture shutdown exceeded two seconds");
            }
        }
    }
}

impl Drop for BackgroundTask {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub struct Phase3HttpTracker {
    address: SocketAddr,
    state: Arc<Mutex<TrackerState>>,
    task: BackgroundTask,
}

/// Answers held by [`Phase3HttpTracker::hold_responses`]; released on [`Self::release`] or drop.
pub struct ResponseHold {
    sender: watch::Sender<bool>,
}

impl ResponseHold {
    pub fn release(self) {
        drop(self);
    }
}

impl Drop for ResponseHold {
    fn drop(&mut self) {
        self.sender.send_replace(false);
    }
}

pub struct Phase3UdpTracker {
    address: SocketAddr,
    state: Arc<Mutex<TrackerState>>,
    task: BackgroundTask,
}

macro_rules! tracker_methods {
    () => {
        pub fn socket_addr(&self) -> SocketAddr {
            return self.address;
        }

        pub fn requests(&self) -> Vec<RequestObservation> {
            return self.state.lock().unwrap().requests.clone();
        }

        pub fn announces(&self) -> Vec<AnnounceObservation> {
            return self.state.lock().unwrap().announces.clone();
        }

        pub fn scrapes(&self) -> Vec<ScrapeObservation> {
            return self.state.lock().unwrap().scrapes.clone();
        }

        pub fn request_count(&self) -> usize {
            return self.state.lock().unwrap().requests.len();
        }

        pub fn announce_count(&self) -> usize {
            return self.state.lock().unwrap().announces.len();
        }

        pub fn scrape_count(&self) -> usize {
            return self.state.lock().unwrap().scrapes.len();
        }

        pub fn set_peers(&self, peers: Vec<SocketAddr>) -> Result<()> {
            validate_peers(&peers)?;
            self.state.lock().unwrap().peers = peers;
            return Ok(());
        }

        /// The peers to answer announces for `hash` with, instead of the default ones.
        pub fn set_peers_for_hash(&self, hash: [u8; 20], peers: Vec<SocketAddr>) -> Result<()> {
            validate_peers(&peers)?;
            let mut state = self.state.lock().unwrap();
            ensure!(
                state.peers_by_hash.contains_key(&hash) || state.peers_by_hash.len() < 16,
                "per-hash peers limit exceeded"
            );
            state.peers_by_hash.insert(hash, peers);
            return Ok(());
        }

        pub fn set_scrape_stats(&self, hash: [u8; 20], stats: ScrapeStats) -> Result<()> {
            let mut state = self.state.lock().unwrap();
            ensure!(
                state.stats.contains_key(&hash) || state.stats.len() < MAX_RECORDED_REQUESTS,
                "scrape stats limit exceeded"
            );
            state.stats.insert(hash, stats);
            return Ok(());
        }

        pub fn set_interval(&self, seconds: u32) -> Result<()> {
            ensure!(seconds > 0, "tracker interval must be positive");
            self.state.lock().unwrap().interval = seconds;
            return Ok(());
        }

        pub async fn shutdown(self) -> Result<()> {
            return self.task.shutdown().await;
        }
    };
}

impl Phase3HttpTracker {
    pub async fn bind(address: IpAddr, peers: Vec<SocketAddr>) -> Result<Self> {
        validate_loopback(address)?;
        let state = Arc::new(Mutex::new(TrackerState::new(peers)?));
        let listener = TcpListener::bind(SocketAddr::new(address, 0)).await?;
        let address = listener.local_addr()?;
        let task = BackgroundTask::spawn(serve_http(listener, state.clone()));
        return Ok(Self {
            address,
            state,
            task,
        });
    }

    pub fn url(&self) -> String {
        return format!("http://{}/announce", self.address);
    }

    /// Withholds the answer to every announce with `event` until the returned hold is released
    /// or dropped. The announce is recorded when it arrives, so a test can see that the client's
    /// request is in flight. The tracker serves one connection at a time, so everything behind a
    /// held answer waits too.
    pub fn hold_responses(&self, event: AnnounceEvent) -> ResponseHold {
        let (sender, flag) = watch::channel(true);
        self.state.lock().unwrap().hold = Some((event, flag));
        return ResponseHold { sender };
    }

    pub fn set_announce_body(&self, body: Vec<u8>) -> Result<()> {
        ensure!(body.len() <= MAX_REPLY_BYTES, "HTTP reply too large");
        self.state.lock().unwrap().announce_body = Some(body);
        return Ok(());
    }

    pub fn set_response_script(&self, replies: Vec<HttpReply>) -> Result<()> {
        ensure!(replies.len() <= MAX_SCRIPT, "HTTP reply script too long");
        for reply in &replies {
            if let HttpReply::Response { status, body } = reply {
                ensure!((100..=599).contains(status), "invalid HTTP status");
                ensure!(body.len() <= MAX_REPLY_BYTES, "HTTP reply too large");
            }
        }
        self.state.lock().unwrap().http_script = replies.into();
        return Ok(());
    }

    tracker_methods!();
}

impl Phase3UdpTracker {
    pub async fn bind(address: IpAddr, peers: Vec<SocketAddr>) -> Result<Self> {
        validate_loopback(address)?;
        let state = Arc::new(Mutex::new(TrackerState::new(peers)?));
        let socket = UdpSocket::bind(SocketAddr::new(address, 0)).await?;
        let address = socket.local_addr()?;
        let task = BackgroundTask::spawn(serve_udp(socket, state.clone()));
        return Ok(Self {
            address,
            state,
            task,
        });
    }

    pub fn url(&self) -> String {
        return format!("udp://{}/announce", self.address);
    }

    pub fn set_expected_url_data(&self, expected: Vec<u8>) -> Result<()> {
        ensure!(
            expected.len() <= MAX_REQUEST_BYTES - 98,
            "URLData too large"
        );
        self.state.lock().unwrap().expected_url_data = Some(expected);
        return Ok(());
    }

    pub fn set_response_script(&self, replies: Vec<UdpReply>) -> Result<()> {
        ensure!(replies.len() <= MAX_SCRIPT, "UDP reply script too long");
        for reply in &replies {
            if let UdpReply::Raw(bytes) = reply {
                ensure!(bytes.len() <= MAX_REPLY_BYTES, "UDP reply too large");
            }
        }
        self.state.lock().unwrap().udp_script = replies.into();
        return Ok(());
    }

    tracker_methods!();
}

fn validate_loopback(address: IpAddr) -> Result<()> {
    ensure!(
        address.is_loopback(),
        "fixture address must be numeric loopback"
    );
    return Ok(());
}

fn validate_peers(peers: &[SocketAddr]) -> Result<()> {
    ensure!(peers.len() <= 256, "too many tracker peers");
    for peer in peers {
        validate_loopback(peer.ip())?;
        ensure!(peer.port() != 0, "peer port must be nonzero");
    }
    return Ok(());
}

fn bstring(output: &mut Vec<u8>, bytes: &[u8]) {
    output.extend_from_slice(bytes.len().to_string().as_bytes());
    output.push(b':');
    output.extend_from_slice(bytes);
}

fn binteger(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(format!("i{value}e").as_bytes());
}

fn compact_peers(peers: &[SocketAddr], ipv6: bool) -> Vec<u8> {
    let mut output = Vec::new();
    for peer in peers {
        match peer.ip() {
            IpAddr::V4(address) if !ipv6 => output.extend_from_slice(&address.octets()),
            IpAddr::V6(address) if ipv6 => output.extend_from_slice(&address.octets()),
            _ => continue,
        }
        output.extend_from_slice(&peer.port().to_be_bytes());
    }
    return output;
}

fn announce_body(state: &TrackerState, hash: &[u8; 20]) -> Vec<u8> {
    if let Some(body) = &state.announce_body {
        return body.clone();
    }
    let stats = state.stats(hash);
    let mut output = b"d8:complete".to_vec();
    binteger(&mut output, stats.complete);
    bstring(&mut output, b"incomplete");
    binteger(&mut output, stats.incomplete);
    bstring(&mut output, b"interval");
    binteger(&mut output, state.interval);
    bstring(&mut output, b"peers");
    bstring(&mut output, &compact_peers(state.peers_for(hash), false));
    bstring(&mut output, b"peers6");
    bstring(&mut output, &compact_peers(state.peers_for(hash), true));
    output.push(b'e');
    return output;
}

fn scrape_body(state: &TrackerState, hashes: &[[u8; 20]]) -> Vec<u8> {
    let mut output = b"d5:filesd".to_vec();
    for hash in hashes.iter().collect::<BTreeSet<_>>() {
        bstring(&mut output, hash);
        output.extend_from_slice(b"d8:complete");
        let stats = state.stats(hash);
        binteger(&mut output, stats.complete);
        bstring(&mut output, b"downloaded");
        binteger(&mut output, stats.downloaded);
        bstring(&mut output, b"incomplete");
        binteger(&mut output, stats.incomplete);
        output.push(b'e');
    }
    output.extend_from_slice(b"ee");
    return output;
}

fn unescape(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut position = 0;
    while position < bytes.len() {
        match bytes[position] {
            b'%' => {
                let pair = bytes
                    .get(position + 1..position + 3)
                    .context("truncated escape")?;
                let high = (pair[0] as char).to_digit(16).context("invalid escape")?;
                let low = (pair[1] as char).to_digit(16).context("invalid escape")?;
                output.push((high * 16 + low) as u8);
                position += 3;
            }
            b'+' => {
                output.push(b' ');
                position += 1;
            }
            value => {
                output.push(value);
                position += 1;
            }
        }
    }
    return Ok(output);
}

type HttpParameters = Vec<(Vec<u8>, Vec<u8>)>;

fn query_parameters(target: &[u8]) -> Result<HttpParameters> {
    let query = target
        .splitn(2, |byte| *byte == b'?')
        .nth(1)
        .unwrap_or_default();
    let mut result = Vec::new();
    for pair in query
        .split(|byte| *byte == b'&')
        .filter(|pair| !pair.is_empty())
    {
        ensure!(result.len() < 128, "too many HTTP query parameters");
        let separator = pair
            .iter()
            .position(|byte| *byte == b'=')
            .context("missing query value")?;
        result.push((
            unescape(&pair[..separator])?,
            unescape(&pair[separator + 1..])?,
        ));
    }
    return Ok(result);
}

fn parameter<'a>(parameters: &'a HttpParameters, name: &[u8]) -> Result<Option<&'a [u8]>> {
    let mut matching = parameters.iter().filter(|(key, _)| key == name);
    let result = matching.next().map(|(_, value)| value.as_slice());
    ensure!(
        matching.next().is_none(),
        "duplicate singleton HTTP parameter"
    );
    return Ok(result);
}

fn number(bytes: &[u8]) -> Result<u64> {
    ensure!(
        !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit),
        "invalid unsigned integer"
    );
    return std::str::from_utf8(bytes)?
        .parse()
        .context("integer overflow");
}

/// The HTTP `key` is opaque. rqbit sends it in decimal and libtorrent as up to eight hexadecimal
/// digits (`key=780E3E87`): decimal is tried first.
fn announce_key(value: &[u8]) -> Result<u32> {
    if let Ok(decimal) = number(value) {
        return u32::try_from(decimal).context("invalid announce key");
    }
    ensure!(
        (1..=8).contains(&value.len()) && value.iter().all(u8::is_ascii_hexdigit),
        "invalid announce key"
    );
    return u32::from_str_radix(std::str::from_utf8(value)?, 16).context("invalid announce key");
}

fn required_number(parameters: &HttpParameters, name: &[u8]) -> Result<u64> {
    return number(parameter(parameters, name)?.context("missing numeric HTTP parameter")?);
}

fn validate_hashes(hashes: &[[u8; 20]]) -> Result<()> {
    ensure!(
        !hashes.is_empty() && hashes.len() <= MAX_HASHES,
        "invalid scrape hash count"
    );
    ensure!(
        hashes.iter().collect::<BTreeSet<_>>().len() == hashes.len(),
        "duplicate scrape hash"
    );
    return Ok(());
}

enum ParsedHttp {
    Announce(AnnounceObservation),
    Scrape(ScrapeObservation),
}

fn parse_http(source: SocketAddr, raw: &[u8]) -> Result<ParsedHttp> {
    ensure!(raw.len() <= MAX_REQUEST_BYTES, "HTTP request too large");
    ensure!(raw.ends_with(b"\r\n\r\n"), "incomplete HTTP header");
    let line = raw
        .split(|byte| *byte == b'\r')
        .next()
        .context("missing HTTP request line")?;
    let words: Vec<_> = line.split(|byte| *byte == b' ').collect();
    ensure!(words.len() == 3 && words[0] == b"GET", "expected HTTP GET");
    ensure!(
        words[2] == b"HTTP/1.1" || words[2] == b"HTTP/1.0",
        "invalid HTTP version"
    );
    let target = words[1];
    ensure!(
        target.starts_with(b"/") && !target.contains(&b'#'),
        "invalid HTTP target"
    );
    let parameters = query_parameters(target)?;
    let path = target.split(|byte| *byte == b'?').next().unwrap();
    if path.ends_with(b"/scrape") {
        let hashes = parameters
            .iter()
            .filter(|(name, _)| name == b"info_hash")
            .map(|(_, value)| {
                value
                    .as_slice()
                    .try_into()
                    .context("invalid scrape hash length")
            })
            .collect::<Result<Vec<[u8; 20]>>>()?;
        validate_hashes(&hashes)?;
        return Ok(ParsedHttp::Scrape(ScrapeObservation {
            source,
            raw_request: raw.to_vec(),
            info_hashes: hashes,
            transaction_id: None,
            connection_id: None,
            http_target: Some(target.to_vec()),
        }));
    }
    ensure!(path.ends_with(b"/announce"), "unknown tracker endpoint");
    let info_hash = parameter(&parameters, b"info_hash")?
        .context("missing info hash")?
        .try_into()
        .context("invalid info hash length")?;
    let peer_id = parameter(&parameters, b"peer_id")?
        .context("missing peer ID")?
        .try_into()
        .context("invalid peer ID length")?;
    let port = u16::try_from(required_number(&parameters, b"port")?).context("invalid port")?;
    ensure!(port != 0, "zero announce port");
    let event = match parameter(&parameters, b"event")? {
        None | Some(b"") => AnnounceEvent::None,
        Some(b"started") => AnnounceEvent::Started,
        Some(b"completed") => AnnounceEvent::Completed,
        Some(b"stopped") => AnnounceEvent::Stopped,
        Some(b"paused") => AnnounceEvent::Paused,
        _ => bail!("unknown announce event"),
    };
    let key = parameter(&parameters, b"key")?
        .map(|value| -> Result<u32> {
            return announce_key(value);
        })
        .transpose()?;
    let requested_ip = parameter(&parameters, b"ip")?
        .map(|value| -> Result<IpAddr> {
            return std::str::from_utf8(value)?
                .parse()
                .context("invalid announce IP");
        })
        .transpose()?;
    return Ok(ParsedHttp::Announce(AnnounceObservation {
        source,
        raw_request: raw.to_vec(),
        info_hash,
        peer_id,
        event,
        downloaded: required_number(&parameters, b"downloaded")?,
        left: required_number(&parameters, b"left")?,
        uploaded: required_number(&parameters, b"uploaded")?,
        key,
        port,
        requested_ip,
        transaction_id: None,
        connection_id: None,
        http_target: Some(target.to_vec()),
        http_parameters: parameters,
        url_options: Vec::new(),
        url_data: Vec::new(),
    }));
}

async fn read_http(stream: &mut TcpStream, output: &mut Vec<u8>) -> Result<()> {
    let mut chunk = [0; 1024];
    loop {
        let count = stream.read(&mut chunk).await?;
        ensure!(count != 0, "HTTP header EOF");
        if output.len() + count > MAX_REQUEST_BYTES {
            output.extend_from_slice(&chunk[..MAX_REQUEST_BYTES - output.len()]);
            bail!("HTTP request too large");
        }
        output.extend_from_slice(&chunk[..count]);
        if output.windows(4).any(|window| window == b"\r\n\r\n") {
            return Ok(());
        }
    }
}

/// With `RQBIT_TRACKER_TRACE` set: one line about the HTTP tracker's traffic, to stderr.
fn trace(text: impl FnOnce() -> String) {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *ENABLED.get_or_init(|| std::env::var_os("RQBIT_TRACKER_TRACE").is_some()) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0.0, |elapsed| elapsed.as_secs_f64());
        eprintln!("tracker trace {now:.3}: {}", text());
    }
}

async fn serve_http(listener: TcpListener, state: Arc<Mutex<TrackerState>>) -> Result<()> {
    let tracker = listener.local_addr()?;
    loop {
        let (mut stream, source) = listener.accept().await?;
        trace(|| format!("{tracker} accepted {source}"));
        ensure!(source.ip().is_loopback(), "non-loopback HTTP source");
        let mut raw = Vec::new();
        match tokio::time::timeout(IO_TIMEOUT, read_http(&mut stream, &mut raw)).await {
            Ok(Ok(())) => {}
            result => {
                let error = match result {
                    Ok(Err(error)) => error.to_string(),
                    _ => "HTTP header timeout".to_owned(),
                };
                trace(|| format!("{tracker} request from {source} unreadable: {error}"));
                state.lock().unwrap().record(RequestObservation {
                    source,
                    raw_request: raw,
                    kind: RequestKind::Invalid,
                    error: Some(error),
                })?;
                continue;
            }
        }
        let mut held = None;
        let reply = {
            let mut state = state.lock().unwrap();
            ensure!(
                state.requests.len() < MAX_RECORDED_REQUESTS,
                "tracker observation limit exceeded"
            );
            let (kind, error, default_body) = match parse_http(source, &raw) {
                Ok(ParsedHttp::Announce(observation)) => {
                    trace(|| {
                        format!(
                            "{tracker} announce from {source}: {:?} {:02x?}",
                            observation.event,
                            &observation.info_hash[..3]
                        )
                    });
                    let body = announce_body(&state, &observation.info_hash);
                    held = state
                        .hold
                        .as_ref()
                        .filter(|(event, _)| *event == observation.event)
                        .map(|(_, flag)| flag.clone());
                    state.announces.push(observation);
                    (RequestKind::Announce, None, body)
                }
                Ok(ParsedHttp::Scrape(observation)) => {
                    let body = scrape_body(&state, &observation.info_hashes);
                    state.scrapes.push(observation);
                    (RequestKind::Scrape, None, body)
                }
                Err(error) => (
                    RequestKind::Invalid,
                    Some(error.to_string()),
                    b"invalid request".to_vec(),
                ),
            };
            let invalid = error.is_some();
            state.record(RequestObservation {
                source,
                raw_request: raw,
                kind,
                error,
            })?;
            if invalid {
                HttpReply::Response {
                    status: 400,
                    body: default_body,
                }
            } else {
                state
                    .http_script
                    .pop_front()
                    .unwrap_or(HttpReply::Response {
                        status: 200,
                        body: default_body,
                    })
            }
        };
        if let Some(mut flag) = held {
            // The announce is recorded; its answer waits for the test. A dropped hold releases.
            let _ = flag.wait_for(|held| !*held).await;
        }
        if let HttpReply::Response { status, body } = reply {
            let response = format!(
                "HTTP/1.1 {status} Fixture\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tokio::time::timeout(IO_TIMEOUT, async {
                stream.write_all(response.as_bytes()).await?;
                stream.write_all(&body).await?;
                return stream.shutdown().await;
            })
            .await;
        }
    }
}

fn read_u32(bytes: &[u8], position: usize) -> Result<u32> {
    return Ok(u32::from_be_bytes(
        bytes
            .get(position..position + 4)
            .context("truncated u32")?
            .try_into()?,
    ));
}

fn read_u64(bytes: &[u8], position: usize) -> Result<u64> {
    return Ok(u64::from_be_bytes(
        bytes
            .get(position..position + 8)
            .context("truncated u64")?
            .try_into()?,
    ));
}

fn udp_options(bytes: &[u8]) -> Result<(Vec<UdpUrlOption>, Vec<u8>, bool)> {
    let mut options = Vec::new();
    let mut data = Vec::new();
    let mut present = false;
    let mut position = 0;
    while position < bytes.len() {
        ensure!(options.len() < 256, "too many UDP options");
        let kind = bytes[position];
        position += 1;
        match kind {
            0 => {
                options.push(UdpUrlOption::End);
                break;
            }
            1 => options.push(UdpUrlOption::Nop),
            _ => {
                let length = *bytes.get(position).context("missing UDP option length")? as usize;
                position += 1;
                let value = bytes
                    .get(position..position + length)
                    .context("truncated UDP option")?;
                position += length;
                if kind == 2 {
                    present = true;
                    data.extend_from_slice(value);
                    options.push(UdpUrlOption::UrlData(value.to_vec()));
                } else {
                    options.push(UdpUrlOption::Unknown {
                        kind,
                        data: value.to_vec(),
                    });
                }
            }
        }
    }
    return Ok((options, data, present));
}

fn parse_udp_announce(
    source: SocketAddr,
    raw: &[u8],
    expected: Option<&[u8]>,
) -> Result<AnnounceObservation> {
    ensure!(
        (98..=MAX_REQUEST_BYTES).contains(&raw.len()),
        "invalid UDP announce size"
    );
    let event = match read_u32(raw, 80)? {
        0 => AnnounceEvent::None,
        1 => AnnounceEvent::Completed,
        2 => AnnounceEvent::Started,
        3 => AnnounceEvent::Stopped,
        _ => bail!("invalid UDP announce event"),
    };
    let (url_options, url_data, present) = udp_options(&raw[98..])?;
    if let Some(expected) = expected {
        ensure!(present, "required URLData option missing");
        ensure!(
            url_data == expected,
            "URLData does not match expected path/query"
        );
    }
    let port = u16::from_be_bytes(raw[96..98].try_into()?);
    ensure!(port != 0, "zero announce port");
    ensure!(
        i32::from_be_bytes(raw[92..96].try_into()?) >= -1,
        "invalid numwant"
    );
    let address = read_u32(raw, 84)?;
    return Ok(AnnounceObservation {
        source,
        raw_request: raw.to_vec(),
        info_hash: raw[16..36].try_into()?,
        peer_id: raw[36..56].try_into()?,
        event,
        downloaded: read_u64(raw, 56)?,
        left: read_u64(raw, 64)?,
        uploaded: read_u64(raw, 72)?,
        key: Some(read_u32(raw, 88)?),
        port,
        requested_ip: (address != 0).then(|| IpAddr::V4(Ipv4Addr::from(address))),
        transaction_id: Some(read_u32(raw, 12)?),
        connection_id: Some(read_u64(raw, 0)?),
        http_target: None,
        http_parameters: Vec::new(),
        url_options,
        url_data,
    });
}

struct UdpConnections {
    issued: HashMap<SocketAddr, (u64, Instant)>,
    /// Connection IDs that a later connect of the same source displaced from `issued`. A client
    /// may hold several (one per announcer sharing its socket) until they expire.
    retired: HashMap<(SocketAddr, u64), Instant>,
    next: u64,
}

impl UdpConnections {
    fn process(
        &mut self,
        source: SocketAddr,
        raw: &[u8],
        state: &mut TrackerState,
    ) -> Result<(RequestKind, Vec<u8>)> {
        ensure!(
            (16..=MAX_REQUEST_BYTES).contains(&raw.len()),
            "invalid UDP request size"
        );
        let action = read_u32(raw, 8)?;
        let transaction = read_u32(raw, 12)?;
        let mut reply = Vec::new();
        reply.extend_from_slice(&action.to_be_bytes());
        reply.extend_from_slice(&transaction.to_be_bytes());
        if action == 0 {
            ensure!(
                raw.len() == 16 && read_u64(raw, 0)? == 0x41727101980,
                "invalid UDP connect"
            );
            self.issued
                .retain(|_, (_, issued)| issued.elapsed() < Duration::from_secs(60));
            self.retired
                .retain(|_, issued| issued.elapsed() < Duration::from_secs(60));
            ensure!(
                (self.issued.contains_key(&source) || self.issued.len() < 128)
                    && self.retired.len() < 128,
                "UDP connection cache full"
            );
            self.next = self
                .next
                .checked_add(1)
                .context("UDP connection ID overflow")?;
            let id = self.next;
            if let Some((previous, issued)) = self.issued.insert(source, (id, Instant::now())) {
                self.retired.insert((source, previous), issued);
            }
            reply.extend_from_slice(&id.to_be_bytes());
            return Ok((RequestKind::Connect, reply));
        }
        let (id, issued) = self
            .issued
            .get(&source)
            .context("unknown UDP connection source")?;
        let given = read_u64(raw, 0)?;
        let valid = if *id == given {
            issued.elapsed() < Duration::from_secs(60)
        } else {
            self.retired
                .get(&(source, given))
                .is_some_and(|issued| issued.elapsed() < Duration::from_secs(60))
        };
        ensure!(valid, "invalid or expired UDP connection ID");
        match action {
            1 => {
                let observation =
                    parse_udp_announce(source, raw, state.expected_url_data.as_deref())?;
                let stats = state.stats(&observation.info_hash);
                reply.extend_from_slice(&state.interval.to_be_bytes());
                reply.extend_from_slice(&stats.incomplete.to_be_bytes());
                reply.extend_from_slice(&stats.complete.to_be_bytes());
                reply.extend_from_slice(&compact_peers(
                    state.peers_for(&observation.info_hash),
                    source.is_ipv6(),
                ));
                state.announces.push(observation);
                return Ok((RequestKind::Announce, reply));
            }
            2 => {
                ensure!(
                    raw.len() > 16 && (raw.len() - 16).is_multiple_of(20),
                    "invalid UDP scrape size"
                );
                let hashes = raw[16..].as_chunks::<20>().0.to_vec();
                validate_hashes(&hashes)?;
                for hash in &hashes {
                    let stats = state.stats(hash);
                    for value in [stats.complete, stats.downloaded, stats.incomplete] {
                        reply.extend_from_slice(&value.to_be_bytes());
                    }
                }
                state.scrapes.push(ScrapeObservation {
                    source,
                    raw_request: raw.to_vec(),
                    info_hashes: hashes,
                    transaction_id: Some(transaction),
                    connection_id: Some(*id),
                    http_target: None,
                });
                return Ok((RequestKind::Scrape, reply));
            }
            _ => bail!("unknown UDP tracker action"),
        }
    }
}

async fn serve_udp(socket: UdpSocket, state: Arc<Mutex<TrackerState>>) -> Result<()> {
    let mut packet = vec![0; MAX_REPLY_BYTES + 1];
    let mut connections = UdpConnections {
        issued: HashMap::new(),
        retired: HashMap::new(),
        next: 0x5033000000000000,
    };
    loop {
        let (length, source) = socket.recv_from(&mut packet).await?;
        ensure!(source.ip().is_loopback(), "non-loopback UDP source");
        let raw = &packet[..length];
        let reply = {
            let mut state = state.lock().unwrap();
            ensure!(
                state.requests.len() < MAX_RECORDED_REQUESTS,
                "tracker observation limit exceeded"
            );
            let (kind, error, response) = match connections.process(source, raw, &mut state) {
                Ok((kind, response)) => (kind, None, response),
                Err(error) => {
                    let mut response = 3u32.to_be_bytes().to_vec();
                    response.extend_from_slice(raw.get(12..16).unwrap_or(&[0; 4]));
                    response.extend_from_slice(b"invalid fixture request");
                    (RequestKind::Invalid, Some(error.to_string()), response)
                }
            };
            let invalid = error.is_some();
            state.record(RequestObservation {
                source,
                raw_request: raw[..raw.len().min(MAX_REQUEST_BYTES)].to_vec(),
                kind,
                error,
            })?;
            if invalid {
                UdpReply::Raw(response)
            } else {
                match state.udp_script.pop_front().unwrap_or(UdpReply::Default) {
                    UdpReply::Default => UdpReply::Raw(response),
                    other => other,
                }
            }
        };
        if let UdpReply::Raw(response) = reply {
            socket.send_to(&response, source).await?;
        }
    }
}

#[derive(Clone, Default)]
pub struct DnsRecords {
    pub txt: Vec<String>,
    pub ipv4: Vec<Ipv4Addr>,
    pub ipv6: Vec<Ipv6Addr>,
    pub ttl: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsTransport {
    Udp,
    Tcp,
}

#[derive(Clone)]
pub struct DnsQueryObservation {
    pub source: SocketAddr,
    pub transport: DnsTransport,
    pub raw_request: Vec<u8>,
    pub name: Option<String>,
    pub query_type: Option<u16>,
    pub transaction_id: Option<u16>,
    pub error: Option<String>,
}

struct DnsState {
    domain: String,
    records: DnsRecords,
    queries: Vec<DnsQueryObservation>,
}

/// How many UDP ports are tried for a UDP socket and a TCP listener on the same port.
const SAME_PORT_ATTEMPTS: usize = 64;

/// A UDP socket on a port that the system chose, and a TCP listener on the same port number (a
/// DNS server is reached on both). The system picks the port for the UDP socket without knowing
/// whether another TCP socket holds that number, so a TCP bind that finds it taken is not an
/// error of the test: the UDP socket is dropped and another port is tried. `bind_tcp` is how the
/// listener is bound (a parameter so that a test can make it fail).
async fn bind_udp_and_tcp<F, Fut>(
    address: IpAddr,
    mut bind_tcp: F,
) -> Result<(UdpSocket, TcpListener)>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<TcpListener>>,
{
    for _ in 0..SAME_PORT_ATTEMPTS {
        let socket = UdpSocket::bind(SocketAddr::new(address, 0)).await?;
        match bind_tcp(socket.local_addr()?).await {
            Ok(listener) => return Ok((socket, listener)),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => return Err(error.into()),
        }
    }
    bail!("no port was free for both UDP and TCP on {address} in {SAME_PORT_ATTEMPTS} tries");
}

pub struct Phase3DnsServer {
    address: SocketAddr,
    state: Arc<Mutex<DnsState>>,
    task: BackgroundTask,
}

impl Phase3DnsServer {
    pub async fn bind(
        address: IpAddr,
        domain: impl AsRef<str>,
        records: DnsRecords,
    ) -> Result<Self> {
        validate_loopback(address)?;
        let domain = normalize_domain(domain.as_ref())?;
        validate_dns_records(&records)?;
        let (socket, listener) = bind_udp_and_tcp(address, TcpListener::bind).await?;
        let address = socket.local_addr()?;
        let state = Arc::new(Mutex::new(DnsState {
            domain,
            records,
            queries: Vec::new(),
        }));
        let task = BackgroundTask::spawn(serve_dns(socket, listener, state.clone()));
        return Ok(Self {
            address,
            state,
            task,
        });
    }

    pub fn socket_addr(&self) -> SocketAddr {
        return self.address;
    }

    pub fn queries(&self) -> Vec<DnsQueryObservation> {
        return self.state.lock().unwrap().queries.clone();
    }

    pub fn query_count(&self, query_type: u16) -> usize {
        return self
            .state
            .lock()
            .unwrap()
            .queries
            .iter()
            .filter(|query| query.query_type == Some(query_type))
            .count();
    }

    pub fn set_records(&self, records: DnsRecords) -> Result<()> {
        validate_dns_records(&records)?;
        self.state.lock().unwrap().records = records;
        return Ok(());
    }

    pub async fn shutdown(self) -> Result<()> {
        return self.task.shutdown().await;
    }
}

fn normalize_domain(domain: &str) -> Result<String> {
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    ensure!(
        !domain.is_empty() && domain.len() <= 253,
        "invalid DNS domain length"
    );
    for label in domain.split('.') {
        ensure!(
            !label.is_empty() && label.len() <= 63,
            "invalid DNS label length"
        );
        ensure!(
            label
                .bytes()
                .all(|value| value.is_ascii_alphanumeric() || value == b'-' || value == b'_'),
            "invalid DNS label byte"
        );
    }
    return Ok(domain.to_ascii_lowercase());
}

fn validate_dns_records(records: &DnsRecords) -> Result<()> {
    ensure!(
        records.txt.len() <= 16 && records.ipv4.len() <= 16 && records.ipv6.len() <= 16,
        "too many DNS records"
    );
    for address in &records.ipv4 {
        validate_loopback((*address).into())?;
    }
    for address in &records.ipv6 {
        validate_loopback((*address).into())?;
    }
    let mut txt_size = 0;
    for text in &records.txt {
        ensure!(text.len() <= 1024, "DNS TXT record too large");
        txt_size += 12 + text.len() + text.len().div_ceil(255).max(1);
    }
    ensure!(
        txt_size + 271 <= MAX_DNS_BYTES,
        "DNS TXT response too large"
    );
    return Ok(());
}

fn dns_u16(bytes: &[u8], position: usize) -> Result<u16> {
    return Ok(u16::from_be_bytes(
        bytes
            .get(position..position + 2)
            .context("truncated DNS integer")?
            .try_into()?,
    ));
}

fn dns_name(bytes: &[u8], start: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut position = start;
    let mut end = None;
    let mut visited = BTreeSet::new();
    loop {
        ensure!(
            visited.insert(position) && visited.len() <= 128,
            "DNS compression loop"
        );
        let length = *bytes.get(position).context("truncated DNS name")?;
        if length & 0xc0 == 0xc0 {
            let low = *bytes.get(position + 1).context("truncated DNS pointer")?;
            end.get_or_insert(position + 2);
            let destination = (((length & 0x3f) as usize) << 8) | low as usize;
            ensure!(destination < position, "DNS pointer must point backwards");
            position = destination;
            continue;
        }
        ensure!(length <= 63, "invalid DNS label tag");
        position += 1;
        if length == 0 {
            break;
        }
        let label = bytes
            .get(position..position + length as usize)
            .context("truncated DNS label")?;
        labels.push(std::str::from_utf8(label).context("non-ASCII DNS label")?);
        ensure!(labels.len() <= 127, "too many DNS labels");
        position += length as usize;
    }
    let name = normalize_domain(&labels.join("."))?;
    return Ok((name, end.unwrap_or(position)));
}

fn encode_dns_name(name: &str, output: &mut Vec<u8>) {
    for label in name.split('.') {
        output.push(label.len() as u8);
        output.extend_from_slice(label.as_bytes());
    }
    output.push(0);
}

struct DnsQuestion {
    name: String,
    query_type: u16,
    transaction: u16,
    flags: u16,
    udp_limit: usize,
}

fn dns_question(raw: &[u8]) -> Result<DnsQuestion> {
    ensure!(
        (12..=MAX_DNS_BYTES).contains(&raw.len()),
        "invalid DNS packet size"
    );
    let transaction = dns_u16(raw, 0)?;
    let flags = dns_u16(raw, 2)?;
    ensure!(
        flags & 0xf800 == 0 && flags & 0x0200 == 0,
        "expected standard DNS query"
    );
    ensure!(
        dns_u16(raw, 4)? == 1 && dns_u16(raw, 6)? == 0 && dns_u16(raw, 8)? == 0,
        "expected single DNS question"
    );
    let additional = dns_u16(raw, 10)?;
    ensure!(additional <= 1, "too many DNS additional records");
    let (name, end) = dns_name(raw, 12)?;
    let query_type = dns_u16(raw, end)?;
    ensure!(dns_u16(raw, end + 2)? == 1, "expected DNS IN class");
    let mut position = end + 4;
    let mut udp_limit = 512;
    if additional == 1 {
        ensure!(raw.get(position) == Some(&0), "expected EDNS root name");
        position += 1;
        ensure!(dns_u16(raw, position)? == 41, "expected EDNS OPT record");
        udp_limit = usize::from(dns_u16(raw, position + 2)?).clamp(512, MAX_DNS_BYTES);
        ensure!(
            raw.get(position + 5) == Some(&0),
            "unsupported EDNS version"
        );
        let length = dns_u16(raw, position + 8)? as usize;
        position += 10 + length;
    }
    ensure!(position == raw.len(), "trailing or truncated DNS data");
    return Ok(DnsQuestion {
        name,
        query_type,
        transaction,
        flags,
        udp_limit,
    });
}

fn dns_response(question: &DnsQuestion, state: &DnsState, tcp: bool) -> Vec<u8> {
    let known = question.name == state.domain;
    let mut output = vec![0; 12];
    output[..2].copy_from_slice(&question.transaction.to_be_bytes());
    let flags = 0x8400 | (question.flags & 0x0100) | if known { 0 } else { 3 };
    output[2..4].copy_from_slice(&flags.to_be_bytes());
    output[4..6].copy_from_slice(&1u16.to_be_bytes());
    encode_dns_name(&question.name, &mut output);
    output.extend_from_slice(&question.query_type.to_be_bytes());
    output.extend_from_slice(&1u16.to_be_bytes());
    let question_end = output.len();
    let mut values = Vec::new();
    if known {
        match question.query_type {
            1 => values.extend(
                state
                    .records
                    .ipv4
                    .iter()
                    .map(|address| address.octets().to_vec()),
            ),
            28 => values.extend(
                state
                    .records
                    .ipv6
                    .iter()
                    .map(|address| address.octets().to_vec()),
            ),
            16 => {
                for text in &state.records.txt {
                    let mut data = Vec::new();
                    if text.is_empty() {
                        data.push(0);
                    } else {
                        for chunk in text.as_bytes().chunks(255) {
                            data.push(chunk.len() as u8);
                            data.extend_from_slice(chunk);
                        }
                    }
                    values.push(data);
                }
            }
            _ => {}
        }
    }
    output[6..8].copy_from_slice(&(values.len() as u16).to_be_bytes());
    for value in values {
        output.extend_from_slice(&[0xc0, 0x0c]);
        output.extend_from_slice(&question.query_type.to_be_bytes());
        output.extend_from_slice(&1u16.to_be_bytes());
        output.extend_from_slice(&state.records.ttl.to_be_bytes());
        output.extend_from_slice(&(value.len() as u16).to_be_bytes());
        output.extend_from_slice(&value);
    }
    if !tcp && output.len() > question.udp_limit {
        output.truncate(question_end);
        output[2..4].copy_from_slice(&(flags | 0x0200).to_be_bytes());
        output[6..8].fill(0);
    }
    return output;
}

fn handle_dns(
    source: SocketAddr,
    transport: DnsTransport,
    raw: &[u8],
    state: &Mutex<DnsState>,
) -> Result<Vec<u8>> {
    let mut state = state.lock().unwrap();
    ensure!(
        state.queries.len() < MAX_RECORDED_REQUESTS,
        "DNS observation limit exceeded"
    );
    let (name, query_type, transaction_id, error, response) = match dns_question(raw) {
        Ok(question) => {
            let response = dns_response(&question, &state, transport == DnsTransport::Tcp);
            (
                Some(question.name),
                Some(question.query_type),
                Some(question.transaction),
                None,
                response,
            )
        }
        Err(error) => {
            let mut response = vec![0; 12];
            let transaction = raw
                .get(..2)
                .map(|bytes| u16::from_be_bytes(bytes.try_into().unwrap()));
            response[..2].copy_from_slice(&transaction.unwrap_or(0).to_be_bytes());
            response[2..4].copy_from_slice(&0x8001u16.to_be_bytes());
            (None, None, transaction, Some(error.to_string()), response)
        }
    };
    state.queries.push(DnsQueryObservation {
        source,
        transport,
        raw_request: raw[..raw.len().min(MAX_DNS_BYTES)].to_vec(),
        name,
        query_type,
        transaction_id,
        error,
    });
    return Ok(response);
}

async fn serve_dns(
    socket: UdpSocket,
    listener: TcpListener,
    state: Arc<Mutex<DnsState>>,
) -> Result<()> {
    let mut packet = vec![0; MAX_REPLY_BYTES + 1];
    loop {
        tokio::select! {
            result = socket.recv_from(&mut packet) => {
                let (length, source) = result?;
                ensure!(source.ip().is_loopback(), "non-loopback DNS source");
                let reply = handle_dns(source, DnsTransport::Udp, &packet[..length], &state)?;
                socket.send_to(&reply, source).await?;
            }
            result = listener.accept() => {
                let (mut stream, source) = result?;
                ensure!(source.ip().is_loopback(), "non-loopback DNS source");
                ensure!(state.lock().unwrap().queries.len() < MAX_RECORDED_REQUESTS, "DNS observation limit exceeded");
                let result = tokio::time::timeout(IO_TIMEOUT, async {
                    let length = stream.read_u16().await? as usize;
                    ensure!(length <= MAX_DNS_BYTES, "DNS TCP request too large");
                    let mut raw = vec![0; length];
                    stream.read_exact(&mut raw).await?;
                    let reply = handle_dns(source, DnsTransport::Tcp, &raw, &state)?;
                    stream.write_u16(reply.len() as u16).await?;
                    stream.write_all(&reply).await?;
                    stream.shutdown().await?;
                    return Ok::<_, anyhow::Error>(());
                }).await;
                if let Ok(Err(error)) = result
                    && error.downcast_ref::<std::io::Error>().is_none() {
                    return Err(error);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A TCP port that is taken by someone else is no reason to give up: the next UDP port is
    /// tried, and the pair that is returned shares one port number.
    #[tokio::test]
    async fn a_udp_and_tcp_pair_is_found_when_the_first_tcp_ports_are_taken() -> Result<()> {
        let mut refused = Vec::new();
        let (socket, listener) = bind_udp_and_tcp(Ipv4Addr::LOCALHOST.into(), |address| {
            let taken = refused.len() < 5;
            if taken {
                refused.push(address.port());
            }
            async move {
                if taken {
                    return Err(std::io::Error::from(std::io::ErrorKind::AddrInUse));
                }
                return TcpListener::bind(address).await;
            }
        })
        .await?;
        assert_eq!(refused.len(), 5);
        assert_eq!(socket.local_addr()?, listener.local_addr()?);
        assert!(
            !refused.contains(&socket.local_addr()?.port()),
            "the refused port was used"
        );
        return Ok(());
    }

    /// Ports are not tried for ever, and an error that is not "in use" is not retried.
    #[tokio::test]
    async fn a_udp_and_tcp_pair_gives_up_after_its_attempts_and_does_not_retry_other_errors()
    -> Result<()> {
        let mut tries = 0;
        let error = bind_udp_and_tcp(Ipv4Addr::LOCALHOST.into(), |_| {
            tries += 1;
            async { Err(std::io::Error::from(std::io::ErrorKind::AddrInUse)) }
        })
        .await
        .err()
        .context("every port was taken, and it succeeded")?;
        assert_eq!(tries, SAME_PORT_ATTEMPTS);
        assert!(error.to_string().contains("no port was free"), "{error}");

        let mut tries = 0;
        let error = bind_udp_and_tcp(Ipv4Addr::LOCALHOST.into(), |_| {
            tries += 1;
            async { Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)) }
        })
        .await
        .err()
        .context("the bind was refused, and it succeeded")?;
        assert_eq!(tries, 1);
        assert!(
            error.to_string().to_lowercase().contains("permission"),
            "{error}"
        );
        return Ok(());
    }

    fn loopbacks() -> [IpAddr; 2] {
        return [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
    }

    fn escaped(bytes: &[u8]) -> String {
        return bytes.iter().map(|value| format!("%{value:02X}")).collect();
    }

    fn http_announce() -> Vec<u8> {
        return format!(
            "GET /announce?info_hash={}&peer_id={}&event=started&port=4242&uploaded=3&downloaded=5&left=9&key=305419896 HTTP/1.1\r\nHost: fixture\r\n\r\n",
            escaped(&[0xff; 20]), escaped(&[0; 20]),
        ).into_bytes();
    }

    async fn http_exchange(address: SocketAddr, raw: &[u8]) -> Result<(SocketAddr, Vec<u8>)> {
        return tokio::time::timeout(Duration::from_secs(2), async {
            let mut stream = TcpStream::connect(address).await?;
            let source = stream.local_addr()?;
            stream.write_all(raw).await?;
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await?;
            return Ok((source, response));
        })
        .await
        .context("test HTTP exchange timeout")?;
    }

    fn response_body(response: &[u8]) -> Result<&[u8]> {
        let position = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .context("missing HTTP header")?;
        return Ok(&response[position + 4..]);
    }

    fn contains(bytes: &[u8], expected: &[u8]) -> bool {
        return bytes
            .windows(expected.len())
            .any(|window| window == expected);
    }

    #[test]
    fn http_decoder_rejects_incorrect_input_without_secret_diagnostics() {
        let source = "127.0.0.1:4000".parse().unwrap();
        for raw in [
            b"".as_slice(),
            b"POST /announce HTTP/1.1\r\n\r\n",
            b"GET /scrape?info_hash=%zz HTTP/1.1\r\n\r\n",
            b"GET /scrape?info_hash=short HTTP/1.1\r\n\r\n",
            b"GET /scrape HTTP/1.1\r\n\r\n",
            b"GET /unknown HTTP/1.1\r\n\r\n",
            b"GET /announce HTTP/1.1\r\n\r\n",
        ] {
            assert!(parse_http(source, raw).is_err());
        }
        let raw = String::from_utf8(http_announce()).unwrap();
        for changed in [
            raw.replace("port=4242", "port=0"),
            raw.replace("port=4242", "port=65536"),
            raw.replace("key=305419896", "key=4294967296"),
            raw.replace("left=9", "left=-1"),
            raw.replace("event=started", "event=unknown"),
            raw.replace("left=9", "left=9&left=9"),
            raw.replace("info_hash=", "info_hash=%"),
        ] {
            assert!(parse_http(source, changed.as_bytes()).is_err());
        }
        let duplicate = format!(
            "GET /scrape?info_hash={0}&info_hash={0} HTTP/1.1\r\n\r\n",
            escaped(&[1; 20])
        );
        assert!(parse_http(source, duplicate.as_bytes()).is_err());
        assert!(query_parameters(b"/announce?secret=%").is_err());
        assert!(parse_http(source, &vec![b'x'; MAX_REQUEST_BYTES + 1]).is_err());
    }

    #[test]
    fn http_announce_key_is_decimal_or_the_hexadecimal_libtorrent_sends() -> Result<()> {
        let source = "127.0.0.1:4000".parse()?;
        let raw = String::from_utf8(http_announce())?;
        for (sent, expected) in [
            ("305419896", Some(305_419_896)),
            ("780E3E87", Some(0x780E_3E87)),
            ("ff", Some(0xff)),
            ("123456789", Some(123_456_789)),
            ("1ffffffff", None),
            ("xyz", None),
            ("", None),
        ] {
            let changed = raw.replace("key=305419896", &format!("key={sent}"));
            match (parse_http(source, changed.as_bytes()), expected) {
                (Ok(ParsedHttp::Announce(announce)), Some(expected)) => {
                    assert_eq!(announce.key, Some(expected), "{sent}");
                }
                (Err(_), None) => {}
                (other, expected) => panic!("{sent}: {} against {expected:?}", other.is_ok()),
            }
        }
        return Ok(());
    }

    #[tokio::test]
    async fn http_ipv4_and_ipv6_announce_scrape_scripts_and_exact_sources() -> Result<()> {
        for address in loopbacks() {
            let peers = vec!["127.0.0.1:10001".parse()?, "[::1]:10002".parse()?];
            let tracker = Phase3HttpTracker::bind(address, peers).await?;
            ensure!(tracker.url().contains(&tracker.socket_addr().to_string()));
            let raw = http_announce();
            let (source, response) = http_exchange(tracker.socket_addr(), &raw).await?;
            ensure!(response.starts_with(b"HTTP/1.1 200 "));
            let body = response_body(&response)?;
            ensure!(contains(body, b"5:peers6:\x7f\0\0\x01\x27\x11"));
            let mut peers6 = b"6:peers618:".to_vec();
            peers6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
            peers6.extend_from_slice(&10002u16.to_be_bytes());
            ensure!(contains(body, &peers6));
            let observations = tracker.announces();
            let observation = &observations[0];
            ensure!(observation.source == source && observation.raw_request == raw);
            ensure!(observation.info_hash == [0xff; 20] && observation.peer_id == [0; 20]);
            ensure!(observation.key == Some(305419896) && observation.port == 4242);
            ensure!(observation.event == AnnounceEvent::Started);
            ensure!(
                (
                    observation.uploaded,
                    observation.downloaded,
                    observation.left
                ) == (3, 5, 9)
            );

            tracker.set_scrape_stats(
                [0xff; 20],
                ScrapeStats {
                    complete: 101,
                    downloaded: 102,
                    incomplete: 103,
                },
            )?;
            let scrape = format!(
                "GET /scrape?info_hash={}&info_hash={} HTTP/1.1\r\n\r\n",
                escaped(&[0xff; 20]),
                escaped(&[0; 20])
            );
            let (scrape_source, response) =
                http_exchange(tracker.socket_addr(), scrape.as_bytes()).await?;
            let mut expected = b"d5:filesd20:".to_vec();
            expected.extend_from_slice(&[0; 20]);
            expected.extend_from_slice(b"d8:completei7e10:downloadedi11e10:incompletei13ee20:");
            expected.extend_from_slice(&[0xff; 20]);
            expected.extend_from_slice(b"d8:completei101e10:downloadedi102e10:incompletei103eeee");
            ensure!(response_body(&response)? == expected);
            let scrapes = tracker.scrapes();
            ensure!(
                scrapes[0].source == scrape_source
                    && scrapes[0].info_hashes == vec![[0xff; 20], [0; 20]]
            );

            let failure = b"d14:failure reason4:busy8:retry in5:nevere".to_vec();
            tracker.set_response_script(vec![
                HttpReply::Response {
                    status: 503,
                    body: failure.clone(),
                },
                HttpReply::Drop,
            ])?;
            let (_, response) = http_exchange(tracker.socket_addr(), &raw).await?;
            ensure!(response.starts_with(b"HTTP/1.1 503 ") && response_body(&response)? == failure);
            ensure!(
                http_exchange(tracker.socket_addr(), &raw)
                    .await?
                    .1
                    .is_empty()
            );
            let external = b"d11:external ip4:\x7f\0\0\x018:intervali1e5:peers0:e".to_vec();
            tracker.set_announce_body(external.clone())?;
            ensure!(
                response_body(&http_exchange(tracker.socket_addr(), &raw).await?.1)? == external
            );
            let (_, response) = http_exchange(
                tracker.socket_addr(),
                b"GET /scrape?info_hash=x HTTP/1.1\r\n\r\n",
            )
            .await?;
            ensure!(response.starts_with(b"HTTP/1.1 400 "));
            ensure!(
                tracker.request_count() == 6
                    && tracker.announce_count() == 4
                    && tracker.scrape_count() == 1
            );
            ensure!(tracker.requests().last().unwrap().error.is_some());
            tracker.shutdown().await?;
        }
        return Ok(());
    }

    fn udp_announce(connection: u64, options: &[u8]) -> Vec<u8> {
        let mut raw = connection.to_be_bytes().to_vec();
        raw.extend_from_slice(&1u32.to_be_bytes());
        raw.extend_from_slice(&0x11223344u32.to_be_bytes());
        raw.extend_from_slice(&[0xff; 20]);
        raw.extend_from_slice(&[0x22; 20]);
        for value in [5u64, 9, 3] {
            raw.extend_from_slice(&value.to_be_bytes());
        }
        raw.extend_from_slice(&2u32.to_be_bytes());
        raw.extend_from_slice(&0u32.to_be_bytes());
        raw.extend_from_slice(&0x12345678u32.to_be_bytes());
        raw.extend_from_slice(&(-1i32).to_be_bytes());
        raw.extend_from_slice(&4242u16.to_be_bytes());
        raw.extend_from_slice(options);
        return raw;
    }

    async fn udp_exchange(socket: &UdpSocket, server: SocketAddr, raw: &[u8]) -> Result<Vec<u8>> {
        socket.send_to(raw, server).await?;
        let mut bytes = vec![0; MAX_REPLY_BYTES + 1];
        let (count, source) =
            tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut bytes)).await??;
        ensure!(source == server, "incorrect response source");
        bytes.truncate(count);
        return Ok(bytes);
    }

    async fn udp_connect(socket: &UdpSocket, server: SocketAddr) -> Result<u64> {
        let mut raw = 0x41727101980u64.to_be_bytes().to_vec();
        raw.extend_from_slice(&0u32.to_be_bytes());
        raw.extend_from_slice(&123u32.to_be_bytes());
        let response = udp_exchange(socket, server, &raw).await?;
        ensure!(
            response.len() == 16 && read_u32(&response, 0)? == 0 && read_u32(&response, 4)? == 123
        );
        return read_u64(&response, 8);
    }

    #[test]
    fn udp_options_concatenate_chunks_and_reject_every_truncation() -> Result<()> {
        let mut options = vec![1, 2, 0, 2, 255];
        options.extend_from_slice(&[b'a'; 255]);
        options.extend_from_slice(&[2, 4, b'?', b'x', b'=', b'1', 3, 2, 8, 9, 0, 255]);
        let (decoded, joined, present) = udp_options(&options)?;
        ensure!(present && joined.len() == 259 && joined.ends_with(b"?x=1"));
        ensure!(matches!(decoded.last(), Some(UdpUrlOption::End)));
        ensure!(decoded.iter().any(
            |option| matches!(option, UdpUrlOption::Unknown { kind: 3, data } if data == &[8, 9])
        ));
        for length in [0u8, 1, 2, 255] {
            let mut full = vec![2, length];
            full.extend(std::iter::repeat_n(7, length as usize));
            ensure!(udp_options(&full).is_ok());
            for truncated in 1..full.len() {
                ensure!(udp_options(&full[..truncated]).is_err());
            }
        }
        ensure!(udp_options(&[3]).is_err() && udp_options(&[3, 2, 1]).is_err());
        let source = "127.0.0.1:4321".parse()?;
        ensure!(parse_udp_announce(source, &udp_announce(1, &[]), Some(b"")).is_err());
        ensure!(parse_udp_announce(source, &udp_announce(1, &[2, 0]), Some(b"")).is_ok());
        ensure!(parse_udp_announce(source, &udp_announce(1, &[2, 0]), Some(b"/announce")).is_err());
        return Ok(());
    }

    #[tokio::test]
    async fn udp_ipv4_and_ipv6_cookie_source_url_data_scrape_and_scripts() -> Result<()> {
        for address in loopbacks() {
            let peer = SocketAddr::new(address, 10003);
            let tracker = Phase3UdpTracker::bind(address, vec![peer]).await?;
            let socket = UdpSocket::bind(SocketAddr::new(address, 0)).await?;
            let source = socket.local_addr()?;
            let connection = udp_connect(&socket, tracker.socket_addr()).await?;
            let mut path = b"/announce?token=".to_vec();
            path.extend_from_slice(&[b'z'; 300]);
            tracker.set_expected_url_data(path.clone())?;
            let mut options = vec![1];
            for chunk in path.chunks(255) {
                options.extend_from_slice(&[2, chunk.len() as u8]);
                options.extend_from_slice(chunk);
            }
            options.push(0);
            let raw = udp_announce(connection, &options);
            let response = udp_exchange(&socket, tracker.socket_addr(), &raw).await?;
            ensure!(read_u32(&response, 0)? == 1 && read_u32(&response, 4)? == 0x11223344);
            ensure!(
                read_u32(&response, 8)? == 1
                    && read_u32(&response, 12)? == 13
                    && read_u32(&response, 16)? == 7
            );
            let expected_peer = match address {
                IpAddr::V4(value) => value.octets().to_vec(),
                IpAddr::V6(value) => value.octets().to_vec(),
            };
            ensure!(
                response[20..response.len() - 2] == expected_peer
                    && response.ends_with(&10003u16.to_be_bytes())
            );
            let announces = tracker.announces();
            let observation = &announces[0];
            ensure!(observation.source == source && observation.raw_request == raw);
            ensure!(observation.url_data == path && observation.key == Some(0x12345678));
            ensure!(observation.port == 4242 && observation.event == AnnounceEvent::Started);
            ensure!(
                observation.connection_id == Some(connection)
                    && observation.transaction_id == Some(0x11223344)
            );
            ensure!(observation.info_hash == [0xff; 20] && observation.peer_id == [0x22; 20]);

            let other_source = UdpSocket::bind(SocketAddr::new(address, 0)).await?;
            ensure!(
                read_u32(
                    &udp_exchange(&other_source, tracker.socket_addr(), &raw).await?,
                    0
                )? == 3
            );
            ensure!(
                read_u32(
                    &udp_exchange(
                        &socket,
                        tracker.socket_addr(),
                        &udp_announce(connection + 1, &options)
                    )
                    .await?,
                    0
                )? == 3
            );
            ensure!(
                read_u32(
                    &udp_exchange(
                        &socket,
                        tracker.socket_addr(),
                        &udp_announce(connection, &[])
                    )
                    .await?,
                    0
                )? == 3
            );
            ensure!(tracker.announce_count() == 1);

            tracker.set_scrape_stats(
                [0xff; 20],
                ScrapeStats {
                    complete: 21,
                    downloaded: 22,
                    incomplete: 23,
                },
            )?;
            let mut scrape = connection.to_be_bytes().to_vec();
            scrape.extend_from_slice(&2u32.to_be_bytes());
            scrape.extend_from_slice(&987u32.to_be_bytes());
            scrape.extend_from_slice(&[0xff; 20]);
            scrape.extend_from_slice(&[0; 20]);
            let response = udp_exchange(&socket, tracker.socket_addr(), &scrape).await?;
            let expected: Vec<_> = [2u32, 987, 21, 22, 23, 7, 11, 13]
                .into_iter()
                .flat_map(u32::to_be_bytes)
                .collect();
            ensure!(response == expected);
            ensure!(
                tracker.scrapes()[0].source == source
                    && tracker.scrapes()[0].info_hashes == vec![[0xff; 20], [0; 20]]
            );
            tracker.set_response_script(vec![
                UdpReply::Raw(vec![1, 2, 3]),
                UdpReply::Drop,
                UdpReply::Default,
            ])?;
            ensure!(udp_exchange(&socket, tracker.socket_addr(), &raw).await? == [1, 2, 3]);
            socket.send_to(&raw, tracker.socket_addr()).await?;
            let mut ignored = [0; 32];
            ensure!(
                tokio::time::timeout(Duration::from_millis(50), socket.recv_from(&mut ignored))
                    .await
                    .is_err()
            );
            ensure!(
                read_u32(
                    &udp_exchange(&socket, tracker.socket_addr(), &raw).await?,
                    0
                )? == 1
            );
            ensure!(tracker.announce_count() == 4 && tracker.scrape_count() == 1);
            tracker.shutdown().await?;
        }
        return Ok(());
    }

    #[test]
    fn udp_decoder_rejects_invalid_actions_sizes_and_scrape_duplicates() -> Result<()> {
        let mut connections = UdpConnections {
            issued: HashMap::new(),
            retired: HashMap::new(),
            next: 0,
        };
        let mut state = TrackerState::new(Vec::new())?;
        let source = "127.0.0.1:1234".parse()?;
        for size in [0, 8, 15, MAX_REQUEST_BYTES + 1] {
            ensure!(
                connections
                    .process(source, &vec![0; size], &mut state)
                    .is_err()
            );
        }
        let mut connect = 0x41727101980u64.to_be_bytes().to_vec();
        connect.extend_from_slice(&[0; 8]);
        let (_, reply) = connections.process(source, &connect, &mut state)?;
        let connection = read_u64(&reply, 8)?;
        for changed in [
            {
                let mut raw = udp_announce(connection, &[]);
                raw[80..84].copy_from_slice(&4u32.to_be_bytes());
                raw
            },
            {
                let mut raw = udp_announce(connection, &[]);
                raw[96..98].fill(0);
                raw
            },
            {
                let mut raw = udp_announce(connection, &[]);
                raw[92..96].copy_from_slice(&(-2i32).to_be_bytes());
                raw
            },
            udp_announce(connection, &[2]),
        ] {
            ensure!(connections.process(source, &changed, &mut state).is_err());
        }
        let mut scrape = connection.to_be_bytes().to_vec();
        scrape.extend_from_slice(&2u32.to_be_bytes());
        scrape.extend_from_slice(&[0; 4]);
        ensure!(connections.process(source, &scrape, &mut state).is_err());
        scrape.extend_from_slice(&[1; 40]);
        ensure!(connections.process(source, &scrape, &mut state).is_err());
        connections.issued.insert(
            source,
            (connection, Instant::now() - Duration::from_secs(61)),
        );
        ensure!(
            connections
                .process(source, &udp_announce(connection, &[]), &mut state)
                .is_err()
        );
        return Ok(());
    }

    fn dns_request(name: &str, query_type: u16) -> Vec<u8> {
        let mut raw = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        encode_dns_name(name, &mut raw);
        raw.extend_from_slice(&query_type.to_be_bytes());
        raw.extend_from_slice(&1u16.to_be_bytes());
        return raw;
    }

    fn dns_answers(
        response: &[u8],
        question_length: usize,
        query_type: u16,
        ttl: u32,
    ) -> Result<Vec<Vec<u8>>> {
        ensure!(response[..2] == [0x12, 0x34] && dns_u16(response, 2)? & 0x8000 != 0);
        let mut position = question_length;
        let mut answers = Vec::new();
        for _ in 0..dns_u16(response, 6)? {
            ensure!(response.get(position..position + 2) == Some(&[0xc0, 0x0c][..]));
            ensure!(
                dns_u16(response, position + 2)? == query_type
                    && dns_u16(response, position + 4)? == 1
            );
            ensure!(read_u32(response, position + 6)? == ttl);
            let length = dns_u16(response, position + 10)? as usize;
            position += 12;
            answers.push(
                response
                    .get(position..position + length)
                    .context("truncated answer")?
                    .to_vec(),
            );
            position += length;
        }
        ensure!(position == response.len());
        return Ok(answers);
    }

    #[tokio::test]
    async fn dns_ipv4_and_ipv6_txt_a_aaaa_order_ttl_and_exact_sources() -> Result<()> {
        for address in loopbacks() {
            let records = DnsRecords {
                txt: vec![
                    "unrelated verification".into(),
                    "BITTORRENT UDP:1337 TCP:8080".into(),
                ],
                ipv4: vec![Ipv4Addr::LOCALHOST],
                ipv6: vec![Ipv6Addr::LOCALHOST],
                ttl: 37,
            };
            let server =
                Phase3DnsServer::bind(address, "Tracker.Example.Invalid.", records).await?;
            let socket = UdpSocket::bind(SocketAddr::new(address, 0)).await?;
            for query_type in [16, 1, 28] {
                let raw = dns_request("tracker.example.invalid", query_type);
                let response = udp_exchange(&socket, server.socket_addr(), &raw).await?;
                let answers = dns_answers(&response, raw.len(), query_type, 37)?;
                match query_type {
                    16 => {
                        ensure!(answers.len() == 2);
                        ensure!(answers[0] == b"\x16unrelated verification");
                        ensure!(answers[1] == b"\x1cBITTORRENT UDP:1337 TCP:8080");
                    }
                    1 => ensure!(answers == vec![Ipv4Addr::LOCALHOST.octets().to_vec()]),
                    28 => ensure!(answers == vec![Ipv6Addr::LOCALHOST.octets().to_vec()]),
                    _ => unreachable!(),
                }
                let queries = server.queries();
                let query = queries.last().unwrap();
                ensure!(query.source == socket.local_addr()? && query.raw_request == raw);
                ensure!(
                    query.name.as_deref() == Some("tracker.example.invalid")
                        && query.query_type == Some(query_type)
                );
                ensure!(
                    query.transaction_id == Some(0x1234)
                        && query.transport == DnsTransport::Udp
                        && query.error.is_none()
                );
                ensure!(server.query_count(query_type) == 1);
            }
            let unknown = udp_exchange(
                &socket,
                server.socket_addr(),
                &dns_request("other.invalid", 16),
            )
            .await?;
            ensure!(dns_u16(&unknown, 2)? & 15 == 3 && dns_u16(&unknown, 6)? == 0);
            let malformed = udp_exchange(&socket, server.socket_addr(), &[0x12, 0x34]).await?;
            ensure!(dns_u16(&malformed, 2)? & 15 == 1);
            ensure!(server.queries().last().unwrap().error.is_some());
            server.shutdown().await?;
        }
        return Ok(());
    }

    #[tokio::test]
    async fn dns_truncation_tcp_fallback_multistring_txt_and_record_updates() -> Result<()> {
        for address in loopbacks() {
            let records = DnsRecords {
                txt: vec!["x".repeat(700)],
                ttl: 12,
                ..Default::default()
            };
            let server = Phase3DnsServer::bind(address, "tracker.invalid", records).await?;
            let socket = UdpSocket::bind(SocketAddr::new(address, 0)).await?;
            let raw = dns_request("tracker.invalid", 16);
            let truncated = udp_exchange(&socket, server.socket_addr(), &raw).await?;
            ensure!(dns_u16(&truncated, 2)? & 0x0200 != 0 && dns_u16(&truncated, 6)? == 0);
            let mut stream = TcpStream::connect(server.socket_addr()).await?;
            let source = stream.local_addr()?;
            let response = tokio::time::timeout(Duration::from_secs(2), async {
                stream.write_u16(raw.len() as u16).await?;
                stream.write_all(&raw).await?;
                let length = stream.read_u16().await? as usize;
                let mut response = vec![0; length];
                stream.read_exact(&mut response).await?;
                return Ok::<_, anyhow::Error>(response);
            })
            .await??;
            let answers = dns_answers(&response, raw.len(), 16, 12)?;
            ensure!(answers.len() == 1 && answers[0].len() == 703);
            ensure!(answers[0][0] == 255 && answers[0][256] == 255 && answers[0][512] == 190);
            ensure!(answers[0].iter().filter(|value| **value == b'x').count() == 700);
            ensure!(
                server.queries()[1].source == source
                    && server.queries()[1].transport == DnsTransport::Tcp
            );
            let mut edns = raw.clone();
            edns[10..12].copy_from_slice(&1u16.to_be_bytes());
            edns.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
            let full = udp_exchange(&socket, server.socket_addr(), &edns).await?;
            ensure!(dns_u16(&full, 2)? & 0x0200 == 0);
            ensure!(dns_answers(&full, raw.len(), 16, 12)? == answers);
            server.set_records(DnsRecords {
                txt: vec!["BITTORRENT".into()],
                ttl: 0,
                ..Default::default()
            })?;
            let updated = udp_exchange(&socket, server.socket_addr(), &raw).await?;
            ensure!(dns_answers(&updated, raw.len(), 16, 0)? == vec![b"\x0aBITTORRENT".to_vec()]);
            ensure!(server.query_count(16) == 4);
            server.shutdown().await?;
        }
        return Ok(());
    }

    #[test]
    fn dns_rejects_invalid_names_counts_compression_edns_and_truncation() -> Result<()> {
        for name in ["", ".", "bad..invalid", "bad/name", "bad name"] {
            ensure!(normalize_domain(name).is_err());
        }
        ensure!(normalize_domain(&format!("{}.invalid", "a".repeat(64))).is_err());
        let raw = dns_request("tracker.invalid", 16);
        for length in 0..raw.len() {
            ensure!(dns_question(&raw[..length]).is_err());
        }
        let mut pointer = vec![0; 12];
        pointer.extend_from_slice(&[0xc0, 0x0c, 0, 16, 0, 1]);
        ensure!(dns_name(&pointer, 12).is_err());
        for modified in [
            {
                let mut changed = raw.clone();
                changed[2] = 0x80;
                changed
            },
            {
                let mut changed = raw.clone();
                changed[5] = 2;
                changed
            },
            {
                let mut changed = raw.clone();
                changed[11] = 2;
                changed
            },
            {
                let mut changed = raw.clone();
                changed.push(0);
                changed
            },
            {
                let mut changed = raw.clone();
                changed[11] = 1;
                changed
            },
        ] {
            ensure!(dns_question(&modified).is_err());
        }
        ensure!(
            validate_dns_records(&DnsRecords {
                txt: vec!["x".repeat(1025)],
                ..Default::default()
            })
            .is_err()
        );
        ensure!(
            validate_dns_records(&DnsRecords {
                ipv4: vec![Ipv4Addr::new(8, 8, 8, 8)],
                ..Default::default()
            })
            .is_err()
        );
        return Ok(());
    }

    #[tokio::test]
    async fn fixture_configuration_rejects_non_loopback_oversize_and_bad_status() -> Result<()> {
        let external = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        ensure!(Phase3HttpTracker::bind(external, vec![]).await.is_err());
        ensure!(Phase3UdpTracker::bind(external, vec![]).await.is_err());
        ensure!(
            Phase3DnsServer::bind(external, "tracker.invalid", DnsRecords::default())
                .await
                .is_err()
        );
        let address = Ipv4Addr::LOCALHOST.into();
        ensure!(
            Phase3HttpTracker::bind(address, vec!["127.0.0.1:0".parse()?])
                .await
                .is_err()
        );
        let http = Phase3HttpTracker::bind(address, vec![]).await?;
        ensure!(
            http.set_response_script(vec![HttpReply::Response {
                status: 600,
                body: vec![]
            }])
            .is_err()
        );
        ensure!(
            http.set_announce_body(vec![0; MAX_REPLY_BYTES + 1])
                .is_err()
        );
        ensure!(http.set_interval(0).is_err());
        let udp = Phase3UdpTracker::bind(address, vec![]).await?;
        ensure!(
            udp.set_expected_url_data(vec![0; MAX_REQUEST_BYTES])
                .is_err()
        );
        ensure!(
            udp.set_response_script(vec![UdpReply::Raw(vec![0; MAX_REPLY_BYTES + 1])])
                .is_err()
        );
        http.shutdown().await?;
        udp.shutdown().await?;
        return Ok(());
    }

    #[tokio::test]
    async fn shutdown_cancels_idle_connections_and_drop_aborts_all_workers() -> Result<()> {
        for address in loopbacks() {
            let http = Phase3HttpTracker::bind(address, vec![]).await?;
            let mut idle = TcpStream::connect(http.socket_addr()).await?;
            idle.write_all(b"GET /announce").await?;
            tokio::time::timeout(Duration::from_secs(2), http.shutdown()).await??;
            let mut remaining = Vec::new();
            match tokio::time::timeout(Duration::from_secs(2), idle.read_to_end(&mut remaining))
                .await
                .context("idle HTTP socket closure timed out after explicit shutdown")?
            {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
                Err(error) => {
                    return Err(error).context("idle HTTP socket after explicit shutdown");
                }
            }
            let http = Phase3HttpTracker::bind(address, vec![]).await?;
            let udp = Phase3UdpTracker::bind(address, vec![]).await?;
            let dns =
                Phase3DnsServer::bind(address, "tracker.invalid", DnsRecords::default()).await?;
            let http_state = Arc::downgrade(&http.state);
            let udp_state = Arc::downgrade(&udp.state);
            let dns_state = Arc::downgrade(&dns.state);
            drop(http);
            drop(udp);
            drop(dns);
            tokio::time::timeout(Duration::from_secs(2), async {
                while http_state.upgrade().is_some()
                    || udp_state.upgrade().is_some()
                    || dns_state.upgrade().is_some()
                {
                    tokio::task::yield_now().await;
                }
            })
            .await?;
        }
        return Ok(());
    }

    #[test]
    fn recording_and_connection_cache_are_bounded() -> Result<()> {
        let source = "127.0.0.1:4000".parse()?;
        let mut state = TrackerState::new(Vec::new())?;
        for _ in 0..MAX_RECORDED_REQUESTS {
            state.record(RequestObservation {
                source,
                raw_request: vec![],
                kind: RequestKind::Invalid,
                error: None,
            })?;
        }
        ensure!(
            state
                .record(RequestObservation {
                    source,
                    raw_request: vec![],
                    kind: RequestKind::Invalid,
                    error: None
                })
                .is_err()
        );
        let mut state = TrackerState::new(Vec::new())?;
        let mut connections = UdpConnections {
            issued: HashMap::new(),
            retired: HashMap::new(),
            next: 0,
        };
        let mut connect = 0x41727101980u64.to_be_bytes().to_vec();
        connect.extend_from_slice(&[0; 8]);
        for port in 1..=128 {
            connections.process(
                SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port),
                &connect,
                &mut state,
            )?;
        }
        ensure!(connections.process(source, &connect, &mut state).is_err());
        return Ok(());
    }
}
