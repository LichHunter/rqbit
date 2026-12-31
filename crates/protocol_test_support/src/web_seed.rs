//! A local HTTP server for BEP 19 web seeds.
//!
//! It serves the bytes of a fixture the way a plain web server does: `GET` and `HEAD`,
//! HTTP/1.1 keep-alive, and `Range` requests (206 with `Content-Range`, 416 when unsatisfiable,
//! 200 only when the request has no usable `Range`). Request paths are percent-decoded
//! independently of any client. Every request is recorded, so a test can assert what a client
//! asked for, and faults can be injected per server, per path or for the next few requests.
//!
//! Loopback only. Dropping the server stops it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, ensure};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::fixtures::{Bep47Entry, Bep47TorrentFixture, MultiFileTorrentFixture, TorrentFixture};

const MAX_HEAD_BYTES: usize = 16_384;
const MAX_RECORDED_REQUESTS: usize = 50_000;
const WRITE_CHUNK: usize = 64 * 1024;

/// One file the server has, at `url_path` (the decoded components of its request path).
#[derive(Clone, Debug)]
pub struct WebSeedFile {
    pub url_path: Vec<String>,
    pub content: Vec<u8>,
    /// A BEP 47 padding file: served as zeros, and its requests are marked in the record, so a
    /// test can assert that a client never asked for one.
    pub padding: bool,
}

impl WebSeedFile {
    pub fn new(url_path: &[&str], content: Vec<u8>) -> Self {
        return Self {
            url_path: url_path.iter().map(|part| (*part).to_owned()).collect(),
            content,
            padding: false,
        };
    }

    pub fn padding(url_path: &[&str], length: usize) -> Self {
        return Self {
            url_path: url_path.iter().map(|part| (*part).to_owned()).collect(),
            content: vec![0; length],
            padding: true,
        };
    }
}

/// What a fault does to the answer of a request for a file the server has.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WebSeedFault {
    /// Answers 200 with the whole file, even to a request with a `Range`.
    IgnoreRange,
    NotFound,
    Forbidden,
    ServerError,
    /// The right status and headers, with every byte of the body flipped.
    WrongBytes,
    /// The right headers (the full `Content-Length`), half of the body, then the connection
    /// is closed.
    Truncate,
    /// Like [`Self::Truncate`], but the body is cut after this many bytes (all of it if it is
    /// shorter), so that a test can say how much of a piece a client got before the failure.
    TruncateAfter(usize),
    /// An honest short answer, as a server with a limit on what it sends in one answer gives:
    /// a 206 for the start of the range, at most this many bytes of it, with a `Content-Range`
    /// and a `Content-Length` that say so.
    ShortRange(usize),
    /// The right answer, except that the bytes that lie at these positions of the FILE (not of
    /// the body) are flipped: a server whose file differs from the torrent's in one place.
    CorruptBytes(std::ops::Range<usize>),
    /// The right answer, but the body comes `step` bytes at a time, each step only when the test
    /// lets it through ([`WebSeedServer::release_trickle`]): a server that is not silent, and not
    /// fast either. The head is sent at once. No timers are involved on the server's side.
    Trickle {
        step: usize,
    },
    /// The right answer with a `Content-Encoding` header of this value (the body is not
    /// encoded).
    ContentEncoding(String),
    /// 302 with this `Location`: a path-absolute reference such as `/other/file.bin` (use
    /// [`WebSeedServer::file_url`] for an absolute URL).
    Redirect(String),
}

/// A request, as the server saw it and answered it.
#[derive(Clone, Debug)]
pub struct WebSeedRequest {
    /// Requests of one TCP connection share this; it counts from 1.
    pub connection: u64,
    pub method: String,
    /// The request target, as sent (path and query).
    pub target: String,
    /// The path, split at `/` and percent-decoded. Empty if it could not be decoded.
    pub path: Vec<String>,
    /// The `Range` header, as sent.
    pub range: Option<String>,
    /// All headers, names lower-cased.
    pub headers: Vec<(String, String)>,
    /// The request was for a padding file.
    pub padding: bool,
    /// The fault that was applied to the answer.
    pub fault: Option<WebSeedFault>,
    /// The status of the answer; `None` while it is held or not yet written.
    pub status: Option<u16>,
    /// The body bytes written to the client.
    pub bytes_sent: u64,
}

impl WebSeedRequest {
    /// The decoded path joined with `/`, without a leading slash.
    pub fn path_string(&self) -> String {
        return self.path.join("/");
    }
}

/// Answers held by [`WebSeedServer::hold_responses`]; released on [`Self::release`] or drop.
pub struct WebSeedHold {
    sender: watch::Sender<bool>,
}

impl WebSeedHold {
    pub fn release(self) {
        drop(self);
    }
}

impl Drop for WebSeedHold {
    fn drop(&mut self) {
        self.sender.send_replace(false);
    }
}

struct FaultRule {
    path: Option<Vec<String>>,
    fault: WebSeedFault,
    /// `None`: until cleared.
    remaining: Option<usize>,
}

struct State {
    /// Shared, so that a request holds the file it answers from without copying it.
    files: Vec<Arc<WebSeedFile>>,
    requests: Vec<WebSeedRequest>,
    rules: Vec<FaultRule>,
    hold: Option<watch::Receiver<bool>>,
    next_connection: u64,
    arrived: watch::Sender<usize>,
    answered: watch::Sender<usize>,
    /// Permits for the steps of answers with [`WebSeedFault::Trickle`].
    trickle_gate: Arc<Semaphore>,
    /// How many steps of such answers were written.
    trickled: watch::Sender<usize>,
    /// How many clients closed their connection while their request was held.
    gone: watch::Sender<usize>,
}

pub struct WebSeedServer {
    address: SocketAddr,
    state: Arc<Mutex<State>>,
    arrived: watch::Receiver<usize>,
    answered: watch::Receiver<usize>,
    trickled: watch::Receiver<usize>,
    gone: watch::Receiver<usize>,
    task: JoinHandle<()>,
}

impl Drop for WebSeedServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl WebSeedServer {
    /// Serves `files` on a loopback port.
    pub async fn bind(address: IpAddr, files: Vec<WebSeedFile>) -> Result<Self> {
        ensure!(
            address.is_loopback(),
            "fixture address must be numeric loopback"
        );
        let (arrived, arrived_rx) = watch::channel(0);
        let (answered, answered_rx) = watch::channel(0);
        let (trickled, trickled_rx) = watch::channel(0);
        let (gone, gone_rx) = watch::channel(0);
        let state = Arc::new(Mutex::new(State {
            files: files.into_iter().map(Arc::new).collect(),
            requests: Vec::new(),
            rules: Vec::new(),
            hold: None,
            next_connection: 0,
            arrived,
            answered,
            trickle_gate: Arc::new(Semaphore::new(0)),
            trickled,
            gone,
        }));
        let listener = TcpListener::bind(SocketAddr::new(address, 0)).await?;
        let address = listener.local_addr()?;
        let task = tokio::spawn({
            let state = state.clone();
            async move {
                let _ = accept_loop(listener, state).await;
            }
        });
        return Ok(Self {
            address,
            state,
            arrived: arrived_rx,
            answered: answered_rx,
            trickled: trickled_rx,
            gone: gone_rx,
            task,
        });
    }

    /// A single-file torrent: its file is at `prefix` + the torrent name. Give the client
    /// `base_url(prefix)` (a trailing slash makes it append the name) or `file_url` of the file.
    pub async fn single_file(fixture: &TorrentFixture, prefix: &[&str]) -> Result<Self> {
        let mut path: Vec<&str> = prefix.to_vec();
        path.push(&fixture.name);
        return Self::bind(
            Ipv4Addr::LOCALHOST.into(),
            vec![WebSeedFile::new(&path, fixture.content.clone())],
        )
        .await;
    }

    /// A multi-file torrent: file `f` is at `prefix` + the torrent name + `f`.
    pub async fn multi_file(fixture: &MultiFileTorrentFixture, prefix: &[&str]) -> Result<Self> {
        let files = fixture
            .files
            .iter()
            .map(|file| {
                let mut path: Vec<&str> = prefix.to_vec();
                path.push(&fixture.name);
                path.push(&file.name);
                return WebSeedFile::new(&path, file.content.clone());
            })
            .collect();
        return Self::bind(Ipv4Addr::LOCALHOST.into(), files).await;
    }

    /// A BEP 47 torrent: each file is at `prefix` + the torrent name + its path. Padding files
    /// are served as zeros under `.pad/<length>` and their requests are marked. Symlinks own
    /// no bytes and are not served.
    pub async fn bep47(fixture: &Bep47TorrentFixture, prefix: &[&str]) -> Result<Self> {
        let mut files = Vec::new();
        for entry in &fixture.entries {
            let mut path: Vec<&str> = prefix.to_vec();
            path.push(&fixture.name);
            match entry {
                Bep47Entry::File {
                    path: file,
                    content,
                    ..
                } => {
                    path.extend(file.iter().map(String::as_str));
                    files.push(WebSeedFile::new(&path, content.clone()));
                }
                Bep47Entry::Padding { length, .. } => {
                    let length_text = length.to_string();
                    path.push(".pad");
                    path.push(&length_text);
                    files.push(WebSeedFile::padding(&path, *length));
                }
                Bep47Entry::Symlink { .. } => {}
            }
        }
        return Self::bind(Ipv4Addr::LOCALHOST.into(), files).await;
    }

    pub fn socket_addr(&self) -> SocketAddr {
        return self.address;
    }

    /// `http://127.0.0.1:<port>/<prefix>/`, always with a trailing slash. Path components are
    /// percent-encoded.
    pub fn base_url(&self, prefix: &[&str]) -> String {
        let mut url = format!("http://{}/", self.address);
        for part in prefix {
            url.push_str(&percent_encode(part));
            url.push('/');
        }
        return url;
    }

    /// The URL of the file at `path`, without a trailing slash.
    pub fn file_url(&self, path: &[&str]) -> String {
        let parts: Vec<String> = path.iter().map(|part| percent_encode(part)).collect();
        return format!("http://{}/{}", self.address, parts.join("/"));
    }

    /// Every request so far, in order of arrival.
    pub fn requests(&self) -> Vec<WebSeedRequest> {
        return self.state.lock().unwrap().requests.clone();
    }

    pub fn request_count(&self) -> usize {
        return self.state.lock().unwrap().requests.len();
    }

    /// Forgets the recorded requests. [`Self::wait_for_requests`] counts them from zero again.
    pub fn clear_requests(&self) {
        let mut state = self.state.lock().unwrap();
        state.requests.clear();
        state.arrived.send_replace(0);
        state.answered.send_replace(0);
    }

    /// Waits until at least `count` requests have arrived (they may still be held). Deterministic:
    /// it wakes on the server's own bookkeeping, not on a timer.
    pub async fn wait_for_requests(&self, count: usize) -> Result<()> {
        self.arrived
            .clone()
            .wait_for(|arrived| *arrived >= count)
            .await
            .context("the server stopped")?;
        return Ok(());
    }

    /// Waits until at least `count` requests have been answered (the answer written or the
    /// connection lost while writing it).
    pub async fn wait_for_answered(&self, count: usize) -> Result<()> {
        self.answered
            .clone()
            .wait_for(|answered| *answered >= count)
            .await
            .context("the server stopped")?;
        return Ok(());
    }

    /// The requests, once every one that has arrived has been answered. The server notes an
    /// answer's status and the bytes it sent after it has written the answer, and a client (and
    /// the download it feeds) can be done with the answer before that: the requests read right
    /// after a download holds a request with no status and no bytes, when the server task has not
    /// run yet. Use this to read them after a download, not [`Self::requests`]. Only for servers
    /// that are not holding answers ([`Self::hold_responses`]): it waits for those as well.
    pub async fn settled_requests(&self) -> Result<Vec<WebSeedRequest>> {
        self.wait_for_answered(self.request_count()).await?;
        return Ok(self.requests());
    }

    /// Waits until at least `count` clients have closed their connection while the server held
    /// their request ([`Self::hold_responses`]): the server saw the client give up. Deterministic:
    /// it wakes when the server's connection task reads the end of the stream.
    pub async fn wait_for_disconnects(&self, count: usize) -> Result<()> {
        self.gone
            .clone()
            .wait_for(|gone| *gone >= count)
            .await
            .context("the server stopped")?;
        return Ok(());
    }

    /// Lets `steps` more steps of answers with [`WebSeedFault::Trickle`] through: each step is
    /// written when a permit is there for it, to whichever answer is waiting first. Without
    /// permits such an answer sends its head and then nothing.
    pub fn release_trickle(&self, steps: usize) {
        self.state.lock().unwrap().trickle_gate.add_permits(steps);
    }

    /// Waits until at least `count` steps of trickled answers have been written, in all.
    pub async fn wait_for_trickle_steps(&self, count: usize) -> Result<()> {
        self.trickled
            .clone()
            .wait_for(|steps| *steps >= count)
            .await
            .context("the server stopped")?;
        return Ok(());
    }

    /// Applies `fault` to every request for a file, replacing an earlier server-wide fault.
    pub fn set_fault(&self, fault: WebSeedFault) {
        let mut state = self.state.lock().unwrap();
        state
            .rules
            .retain(|rule| rule.path.is_some() || rule.remaining.is_some());
        state.rules.push(FaultRule {
            path: None,
            fault,
            remaining: None,
        });
    }

    /// Applies `fault` to every request for the file at `path`, replacing an earlier fault of
    /// that path.
    pub fn set_path_fault(&self, path: &[&str], fault: WebSeedFault) {
        let path: Vec<String> = path.iter().map(|part| (*part).to_owned()).collect();
        let mut state = self.state.lock().unwrap();
        state
            .rules
            .retain(|rule| rule.path.as_ref() != Some(&path) || rule.remaining.is_some());
        state.rules.push(FaultRule {
            path: Some(path),
            fault,
            remaining: None,
        });
    }

    /// Applies `fault` to the next `times` requests for a file, whichever it is, and then
    /// stops. Takes precedence over [`Self::set_fault`] while it lasts.
    pub fn fail_next(&self, times: usize, fault: WebSeedFault) {
        self.state.lock().unwrap().rules.insert(
            0,
            FaultRule {
                path: None,
                fault,
                remaining: Some(times),
            },
        );
    }

    pub fn clear_faults(&self) {
        self.state.lock().unwrap().rules.clear();
    }

    /// Withholds the answer to every request that arrives until the returned hold is released or
    /// dropped. The request is recorded when it arrives (see [`Self::wait_for_requests`]), with
    /// no status yet. The server keeps accepting connections; their requests wait too.
    pub fn hold_responses(&self) -> WebSeedHold {
        let (sender, flag) = watch::channel(true);
        self.state.lock().unwrap().hold = Some(flag);
        return WebSeedHold { sender };
    }

    pub async fn shutdown(self) -> Result<()> {
        self.task.abort();
        return Ok(());
    }
}

async fn accept_loop(listener: TcpListener, state: Arc<Mutex<State>>) -> Result<()> {
    let mut connections = JoinSet::new();
    loop {
        let (stream, source) = listener.accept().await?;
        ensure!(source.ip().is_loopback(), "non-loopback HTTP source");
        // The head and the body are two writes. A real web server sets TCP_NODELAY (or writes
        // them together): without it, Nagle's algorithm waits for the ACK of the head, which a
        // client that delays its ACKs sends 40 ms late, for every answer.
        stream.set_nodelay(true)?;
        let connection = {
            let mut state = state.lock().unwrap();
            state.next_connection += 1;
            state.next_connection
        };
        connections.spawn(serve_connection(stream, connection, state.clone()));
        while connections.try_join_next().is_some() {}
    }
}

/// What to write for one request, decided when it arrives.
struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
    /// Bytes of `body` to write; the rest is claimed by `Content-Length` and never sent.
    send_len: usize,
    /// Write the body in steps of this many bytes, each one when the gate lets it through.
    trickle: Option<usize>,
    head_only: bool,
    close: bool,
}

/// Resolves when the client has closed its end of the connection (`true`), or, if it sends
/// something while its request waits (a pipelined request, which no client of these tests
/// makes), at once with `false`. Nothing is consumed from the stream.
async fn peer_closed(stream: &TcpStream) -> bool {
    let mut byte = [0u8; 1];
    return match stream.peek(&mut byte).await {
        Ok(0) | Err(_) => true,
        Ok(_) => false,
    };
}

async fn serve_connection(mut stream: TcpStream, connection: u64, state: Arc<Mutex<State>>) {
    let mut buffered = Vec::new();
    loop {
        let head = match read_head(&mut stream, &mut buffered).await {
            Ok(Some(head)) => head,
            Ok(None) | Err(_) => return,
        };
        let parsed = parse_head(&head);
        let (index, reply, flag) = {
            let mut state = state.lock().unwrap();
            if state.requests.len() >= MAX_RECORDED_REQUESTS {
                return;
            }
            let (observation, reply) = plan(&mut state, connection, parsed);
            let index = state.requests.len();
            state.requests.push(observation);
            let arrived = state.requests.len();
            state.arrived.send_replace(arrived);
            let flag = state.hold.clone().filter(|flag| *flag.borrow());
            (index, reply, flag)
        };
        if let Some(mut flag) = flag {
            // A dropped hold releases too. A client that gives up meanwhile is noted, and the
            // request is still answered when the hold ends, as before.
            let mut watching = true;
            loop {
                tokio::select! {
                    _ = flag.wait_for(|held| !*held) => break,
                    closed = peer_closed(&stream), if watching => {
                        watching = false;
                        if closed {
                            let state = state.lock().unwrap();
                            let gone = state.gone.borrow().saturating_add(1);
                            state.gone.send_replace(gone);
                        }
                    }
                }
            }
        }
        let sent = write_reply(&mut stream, &reply, &state).await;
        let write_failed = sent.is_err();
        {
            let mut state = state.lock().unwrap();
            // `clear_requests` may have emptied the record in the meantime.
            if let Some(observation) = state.requests.get_mut(index) {
                observation.status = Some(reply.status);
                observation.bytes_sent = sent.unwrap_or(0);
            }
            let answered = state.answered.borrow().saturating_add(1);
            state.answered.send_replace(answered);
        }
        if write_failed || reply.close {
            let _ = stream.shutdown().await;
            return;
        }
    }
}

/// Reads one request head (up to the blank line) from `stream`, keeping what follows it in
/// `buffered`. `None` on a clean close between requests.
async fn read_head(stream: &mut TcpStream, buffered: &mut Vec<u8>) -> Result<Option<Vec<u8>>> {
    loop {
        if let Some(end) = buffered.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = buffered[..end].to_vec();
            buffered.drain(..end + 4);
            return Ok(Some(head));
        }
        ensure!(buffered.len() <= MAX_HEAD_BYTES, "request head too large");
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            ensure!(buffered.is_empty(), "connection closed inside a request");
            return Ok(None);
        }
        buffered.extend_from_slice(&chunk[..read]);
    }
}

struct ParsedRequest {
    method: String,
    target: String,
    http10: bool,
    headers: Vec<(String, String)>,
    valid: bool,
}

fn parse_head(head: &[u8]) -> ParsedRequest {
    let invalid = |target: String| ParsedRequest {
        method: String::new(),
        target,
        http10: false,
        headers: Vec::new(),
        valid: false,
    };
    let Ok(text) = std::str::from_utf8(head) else {
        return invalid(String::new());
    };
    let mut lines = text.split("\r\n");
    let Some(request_line) = lines.next() else {
        return invalid(String::new());
    };
    let parts: Vec<&str> = request_line.split(' ').collect();
    let [method, target, version] = parts.as_slice() else {
        return invalid(request_line.to_owned());
    };
    if !matches!(*version, "HTTP/1.1" | "HTTP/1.0") {
        return invalid((*target).to_owned());
    }
    let mut headers = Vec::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return invalid((*target).to_owned());
        };
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    return ParsedRequest {
        method: (*method).to_owned(),
        target: (*target).to_owned(),
        http10: *version == "HTTP/1.0",
        headers,
        valid: true,
    };
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    return headers
        .iter()
        .find(|(candidate, _)| candidate == name)
        .map(|(_, value)| value.as_str());
}

/// The fault for a request for `path`, consuming one use of a counted rule.
fn take_fault(state: &mut State, path: &[String]) -> Option<WebSeedFault> {
    for rule in &mut state.rules {
        if rule.remaining == Some(0) {
            continue;
        }
        if rule
            .path
            .as_ref()
            .is_some_and(|rule_path| rule_path != path)
        {
            continue;
        }
        if let Some(remaining) = rule.remaining.as_mut() {
            *remaining -= 1;
        }
        return Some(rule.fault.clone());
    }
    state.rules.retain(|rule| rule.remaining != Some(0));
    return None;
}

fn plan(state: &mut State, connection: u64, parsed: ParsedRequest) -> (WebSeedRequest, Reply) {
    let mut observation = WebSeedRequest {
        connection,
        method: parsed.method.clone(),
        target: parsed.target.clone(),
        path: Vec::new(),
        range: header(&parsed.headers, "range").map(str::to_owned),
        headers: parsed.headers.clone(),
        padding: false,
        fault: None,
        status: None,
        bytes_sent: 0,
    };
    let plain = |status: u16, body: &[u8]| Reply {
        status,
        headers: vec![("Content-Type", "text/plain".to_owned())],
        body: body.to_vec(),
        send_len: body.len(),
        trickle: None,
        head_only: false,
        close: false,
    };
    if !parsed.valid {
        let mut reply = plain(400, b"bad request");
        reply.close = true;
        return (observation, reply);
    }
    let mut close = match header(&parsed.headers, "connection").map(str::to_ascii_lowercase) {
        Some(value) if value.contains("close") => true,
        Some(value) if value.contains("keep-alive") => false,
        _ => parsed.http10,
    };
    if header(&parsed.headers, "content-length").is_some_and(|value| value != "0")
        || header(&parsed.headers, "transfer-encoding").is_some()
    {
        let mut reply = plain(400, b"request bodies are not accepted");
        reply.close = true;
        return (observation, reply);
    }
    let head_only = parsed.method == "HEAD";
    if !head_only && parsed.method != "GET" {
        let mut reply = plain(405, b"method not allowed");
        reply.headers.push(("Allow", "GET, HEAD".to_owned()));
        reply.close = close;
        return (observation, reply);
    }
    let path_text = parsed.target.split('?').next().unwrap_or("");
    let Some(components) = decode_path(path_text) else {
        let mut reply = plain(400, b"bad path");
        reply.close = close;
        return (observation, reply);
    };
    observation.path = components.clone();
    let Some(file) = state
        .files
        .iter()
        .find(|file| file.url_path == components)
        .cloned()
    else {
        let mut reply = plain(404, b"not found");
        reply.close = close;
        return (observation, reply);
    };
    observation.padding = file.padding;
    let fault = take_fault(state, &components);
    observation.fault = fault.clone();
    let mut reply = match &fault {
        Some(WebSeedFault::NotFound) => plain(404, b"not found"),
        Some(WebSeedFault::Forbidden) => plain(403, b"forbidden"),
        Some(WebSeedFault::ServerError) => plain(500, b"server error"),
        Some(WebSeedFault::Redirect(location)) => {
            let mut reply = plain(302, b"");
            reply.headers.push(("Location", location.clone()));
            reply
        }
        _ => file_reply(&file, observation.range.as_deref(), &fault),
    };
    if matches!(
        fault,
        Some(WebSeedFault::Truncate | WebSeedFault::TruncateAfter(_))
    ) {
        close = true;
    }
    reply.head_only = head_only;
    reply.close = close;
    return (observation, reply);
}

fn file_reply(file: &WebSeedFile, range: Option<&str>, fault: &Option<WebSeedFault>) -> Reply {
    let length = file.content.len() as u64;
    let range = match fault {
        Some(WebSeedFault::IgnoreRange) => None,
        _ => range.and_then(parse_range),
    };
    let mut headers = vec![("Content-Type", "application/octet-stream".to_owned())];
    if !matches!(fault, Some(WebSeedFault::IgnoreRange)) {
        headers.push(("Accept-Ranges", "bytes".to_owned()));
    }
    let (status, start, end) = match range {
        None => (200, 0, length),
        Some(ByteRange::From(first)) if first < length => {
            headers.push((
                "Content-Range",
                format!("bytes {first}-{}/{length}", length - 1),
            ));
            (206, first, length)
        }
        Some(ByteRange::Between(first, last)) if first < length => {
            let last = last.min(length - 1);
            headers.push(("Content-Range", format!("bytes {first}-{last}/{length}")));
            (206, first, last + 1)
        }
        Some(ByteRange::Suffix(count)) if count > 0 && length > 0 => {
            let first = length.saturating_sub(count);
            headers.push((
                "Content-Range",
                format!("bytes {first}-{}/{length}", length - 1),
            ));
            (206, first, length)
        }
        Some(_) => {
            headers.push(("Content-Range", format!("bytes */{length}")));
            return Reply {
                status: 416,
                headers,
                body: Vec::new(),
                send_len: 0,
                trickle: None,
                head_only: false,
                close: false,
            };
        }
    };
    let mut end = end;
    if let Some(WebSeedFault::ShortRange(limit)) = fault
        && status == 206
        && (end - start) as usize > *limit
    {
        end = start + (*limit).max(1) as u64;
        for (name, value) in &mut headers {
            if *name == "Content-Range" {
                *value = format!("bytes {start}-{}/{length}", end - 1);
            }
        }
    }
    let mut body = file.content[start as usize..end as usize].to_vec();
    if matches!(fault, Some(WebSeedFault::WrongBytes)) {
        for byte in &mut body {
            *byte ^= 0xff;
        }
    }
    if let Some(WebSeedFault::CorruptBytes(wrong)) = fault {
        for position in wrong.start.max(start as usize)..wrong.end.min(end as usize) {
            body[position - start as usize] ^= 0xff;
        }
    }
    let send_len = match fault {
        Some(WebSeedFault::Truncate) => body.len() / 2,
        Some(WebSeedFault::TruncateAfter(count)) => (*count).min(body.len()),
        _ => body.len(),
    };
    if let Some(WebSeedFault::ContentEncoding(encoding)) = fault {
        headers.push(("Content-Encoding", encoding.clone()));
    }
    let trickle = match fault {
        Some(WebSeedFault::Trickle { step }) => Some((*step).max(1)),
        _ => None,
    };
    return Reply {
        status,
        headers,
        body,
        send_len,
        trickle,
        head_only: false,
        close: false,
    };
}

enum ByteRange {
    /// `a-`
    From(u64),
    /// `a-b`
    Between(u64, u64),
    /// `-n`
    Suffix(u64),
}

/// A single `bytes=` range. Anything else (another unit, several ranges, bad syntax, a last
/// position before the first) yields `None`, which RFC 9110 says to ignore: the whole file is
/// answered with 200.
fn parse_range(value: &str) -> Option<ByteRange> {
    let (unit, spec) = value.split_once('=')?;
    if !unit.trim().eq_ignore_ascii_case("bytes") || spec.contains(',') {
        return None;
    }
    let (first, last) = spec.trim().split_once('-')?;
    return match (first.is_empty(), last.is_empty()) {
        (true, true) => None,
        (true, false) => Some(ByteRange::Suffix(last.parse().ok()?)),
        (false, true) => Some(ByteRange::From(first.parse().ok()?)),
        (false, false) => {
            let (first, last): (u64, u64) = (first.parse().ok()?, last.parse().ok()?);
            (first <= last).then_some(ByteRange::Between(first, last))
        }
    };
}

async fn write_reply(
    stream: &mut TcpStream,
    reply: &Reply,
    state: &Mutex<State>,
) -> std::io::Result<u64> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\n",
        reply.status,
        reason(reply.status),
        reply.body.len()
    );
    for (name, value) in &reply.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(if reply.close {
        "Connection: close\r\n\r\n"
    } else {
        "Connection: keep-alive\r\n\r\n"
    });
    stream.write_all(head.as_bytes()).await?;
    let mut sent = 0u64;
    if !reply.head_only {
        let step = reply.trickle.unwrap_or(WRITE_CHUNK);
        let gate = reply
            .trickle
            .map(|_| state.lock().unwrap().trickle_gate.clone());
        // The head is on its way before the first step waits for its permit.
        stream.flush().await?;
        for chunk in reply.body[..reply.send_len].chunks(step) {
            if let Some(gate) = &gate {
                // A closed gate is never the case: it lives as long as the server.
                gate.acquire()
                    .await
                    .map_err(std::io::Error::other)?
                    .forget();
            }
            stream.write_all(chunk).await?;
            stream.flush().await?;
            sent += chunk.len() as u64;
            if gate.is_some() {
                state
                    .lock()
                    .unwrap()
                    .trickled
                    .send_modify(|steps| *steps += 1);
            }
        }
    }
    stream.flush().await?;
    return Ok(sent);
}

fn reason(status: u16) -> &'static str {
    return match status {
        200 => "OK",
        206 => "Partial Content",
        302 => "Found",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        416 => "Range Not Satisfiable",
        500 => "Internal Server Error",
        _ => "Fixture",
    };
}

/// Splits a request path at `/` and percent-decodes each component; `None` if it is not an
/// absolute path or a component is not valid UTF-8 once decoded.
fn decode_path(path: &str) -> Option<Vec<String>> {
    let rest = path.strip_prefix('/')?;
    return rest.split('/').map(percent_decode).collect();
}

fn percent_decode(component: &str) -> Option<String> {
    let bytes = component.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut position = 0;
    while position < bytes.len() {
        if bytes[position] == b'%' {
            let pair = bytes.get(position + 1..position + 3)?;
            let value = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
            decoded.push(value);
            position += 3;
        } else {
            decoded.push(bytes[position]);
            position += 1;
        }
    }
    return String::from_utf8(decoded).ok();
}

/// Everything but the RFC 3986 unreserved characters is escaped.
fn percent_encode(component: &str) -> String {
    let mut encoded = String::new();
    for byte in component.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    return encoded;
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// A client written for these tests: raw HTTP over a TCP stream.
    struct Raw {
        stream: TcpStream,
        buffered: Vec<u8>,
    }

    struct Answer {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        /// The body ended before `Content-Length` bytes: the server closed the connection.
        truncated: bool,
    }

    impl Answer {
        fn header(&self, name: &str) -> Option<&str> {
            return self
                .headers
                .iter()
                .find(|(candidate, _)| candidate == name)
                .map(|(_, value)| value.as_str());
        }
    }

    impl Raw {
        async fn connect(server: &WebSeedServer) -> Result<Self> {
            return Ok(Self {
                stream: TcpStream::connect(server.socket_addr()).await?,
                buffered: Vec::new(),
            });
        }

        async fn send(&mut self, request: &str) -> Result<()> {
            self.stream.write_all(request.as_bytes()).await?;
            return Ok(());
        }

        async fn answer(&mut self, head_request: bool) -> Result<Answer> {
            let end = loop {
                if let Some(end) = self.buffered.windows(4).position(|w| w == b"\r\n\r\n") {
                    break end;
                }
                let mut chunk = [0u8; 4096];
                let read = self.stream.read(&mut chunk).await?;
                ensure!(read > 0, "closed before the answer head");
                self.buffered.extend_from_slice(&chunk[..read]);
            };
            let head = String::from_utf8(self.buffered[..end].to_vec())?;
            self.buffered.drain(..end + 4);
            let mut lines = head.split("\r\n");
            let status: u16 = lines
                .next()
                .context("empty head")?
                .split(' ')
                .nth(1)
                .context("no status")?
                .parse()?;
            let headers: Vec<(String, String)> = lines
                .map(|line| {
                    let (name, value) = line.split_once(':').unwrap();
                    return (name.to_ascii_lowercase(), value.trim().to_owned());
                })
                .collect();
            let length: usize = headers
                .iter()
                .find(|(name, _)| name == "content-length")
                .map(|(_, value)| value.parse())
                .transpose()?
                .unwrap_or(0);
            let mut body = Vec::new();
            let mut truncated = false;
            if !head_request {
                while body.len() < length {
                    if self.buffered.is_empty() {
                        let mut chunk = [0u8; 4096];
                        let read = self.stream.read(&mut chunk).await?;
                        if read == 0 {
                            truncated = true;
                            break;
                        }
                        self.buffered.extend_from_slice(&chunk[..read]);
                    }
                    let take = (length - body.len()).min(self.buffered.len());
                    body.extend(self.buffered.drain(..take));
                }
            }
            return Ok(Answer {
                status,
                headers,
                body,
                truncated,
            });
        }

        /// One request on a fresh connection that is then closed.
        async fn get(server: &WebSeedServer, target: &str, range: Option<&str>) -> Result<Answer> {
            let mut client = Self::connect(server).await?;
            let range = range
                .map(|value| format!("Range: {value}\r\n"))
                .unwrap_or_default();
            client
                .send(&format!(
                    "GET {target} HTTP/1.1\r\nHost: x\r\n{range}Connection: close\r\n\r\n"
                ))
                .await?;
            return client.answer(false).await;
        }
    }

    fn fixture() -> TorrentFixture {
        return TorrentFixture::single_file("seed.bin", 9, 1000, 100).unwrap();
    }

    #[tokio::test]
    async fn serves_the_whole_file_without_a_range_and_advertises_ranges() -> Result<()> {
        let fixture = fixture();
        let server = WebSeedServer::single_file(&fixture, &[]).await?;
        let answer = Raw::get(&server, "/seed.bin", None).await?;
        assert_eq!(answer.status, 200);
        assert_eq!(answer.body, fixture.content);
        assert_eq!(answer.header("content-length"), Some("1000"));
        assert_eq!(answer.header("accept-ranges"), Some("bytes"));
        assert_eq!(answer.header("content-range"), None);
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "GET");
        assert_eq!(requests[0].path, ["seed.bin"]);
        assert_eq!(requests[0].range, None);
        assert_eq!(requests[0].status, Some(200));
        assert_eq!(requests[0].bytes_sent, 1000);
        return Ok(());
    }

    #[tokio::test]
    async fn answers_ranges_with_206_and_a_correct_content_range() -> Result<()> {
        let fixture = fixture();
        let server = WebSeedServer::single_file(&fixture, &[]).await?;
        for (range, first, last) in [
            ("bytes=0-0", 0, 0),
            ("bytes=100-299", 100, 299),
            ("bytes=990-", 990, 999),
            ("bytes=-10", 990, 999),
            ("bytes=-5000", 0, 999),
            ("bytes=900-5000", 900, 999),
            ("bytes=999-999", 999, 999),
        ] {
            let answer = Raw::get(&server, "/seed.bin", Some(range)).await?;
            assert_eq!(answer.status, 206, "{range}");
            assert_eq!(
                answer.header("content-range"),
                Some(format!("bytes {first}-{last}/1000").as_str()),
                "{range}"
            );
            assert_eq!(
                answer.header("content-length"),
                Some((last - first + 1).to_string().as_str()),
                "{range}"
            );
            assert_eq!(answer.body, fixture.content[first..=last], "{range}");
        }
        let requests = server.requests();
        assert_eq!(requests.len(), 7);
        assert_eq!(requests[1].range.as_deref(), Some("bytes=100-299"));
        assert_eq!(requests[1].bytes_sent, 200);
        return Ok(());
    }

    #[tokio::test]
    async fn unsatisfiable_ranges_get_416_and_unusable_ones_are_ignored() -> Result<()> {
        let fixture = fixture();
        let server = WebSeedServer::single_file(&fixture, &[]).await?;
        for range in [
            "bytes=1000-",
            "bytes=1000-1005",
            "bytes=5000-6000",
            "bytes=-0",
        ] {
            let answer = Raw::get(&server, "/seed.bin", Some(range)).await?;
            assert_eq!(answer.status, 416, "{range}");
            assert_eq!(
                answer.header("content-range"),
                Some("bytes */1000"),
                "{range}"
            );
            assert!(answer.body.is_empty(), "{range}");
        }
        // RFC 9110: a Range that cannot be parsed, names another unit, has a last position
        // before the first, or has several ranges is ignored: the answer is the whole file.
        for range in [
            "bytes=5-2",
            "items=0-1",
            "bytes=0-1,5-6",
            "bytes=abc",
            "bytes=-",
        ] {
            let answer = Raw::get(&server, "/seed.bin", Some(range)).await?;
            assert_eq!(answer.status, 200, "{range}");
            assert_eq!(answer.body, fixture.content, "{range}");
        }
        return Ok(());
    }

    #[tokio::test]
    async fn an_empty_file_is_served_whole_but_no_range_of_it_is_satisfiable() -> Result<()> {
        let server = WebSeedServer::bind(
            Ipv4Addr::LOCALHOST.into(),
            vec![WebSeedFile::new(&["empty"], Vec::new())],
        )
        .await?;
        assert_eq!(Raw::get(&server, "/empty", None).await?.status, 200);
        let answer = Raw::get(&server, "/empty", Some("bytes=0-0")).await?;
        assert_eq!(answer.status, 416);
        assert_eq!(answer.header("content-range"), Some("bytes */0"));
        return Ok(());
    }

    #[tokio::test]
    async fn unknown_paths_are_404_and_other_methods_405_and_head_has_no_body() -> Result<()> {
        let fixture = fixture();
        let server = WebSeedServer::single_file(&fixture, &["mirror"]).await?;
        assert_eq!(Raw::get(&server, "/seed.bin", None).await?.status, 404);
        assert_eq!(Raw::get(&server, "/mirror/", None).await?.status, 404);
        assert_eq!(
            Raw::get(&server, "/mirror/seed.bin?x=1", None)
                .await?
                .status,
            200
        );
        assert_eq!(Raw::get(&server, "relative", None).await?.status, 400);
        assert_eq!(Raw::get(&server, "/mirror/%zz", None).await?.status, 400);
        // A path that decodes to bytes that are not UTF-8.
        assert_eq!(Raw::get(&server, "/mirror/%FF", None).await?.status, 400);

        let mut client = Raw::connect(&server).await?;
        client
            .send("POST /mirror/seed.bin HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
            .await?;
        let answer = client.answer(false).await?;
        assert_eq!(answer.status, 405);
        assert_eq!(answer.header("allow"), Some("GET, HEAD"));

        client
            .send("HEAD /mirror/seed.bin HTTP/1.1\r\nHost: x\r\nRange: bytes=0-9\r\n\r\n")
            .await?;
        let answer = client.answer(true).await?;
        assert_eq!(answer.status, 206);
        assert_eq!(answer.header("content-length"), Some("10"));
        // The connection is still in step: nothing was sent for the body.
        client
            .send("GET /mirror/seed.bin HTTP/1.1\r\nHost: x\r\nRange: bytes=0-0\r\n\r\n")
            .await?;
        assert_eq!(client.answer(false).await?.body, fixture.content[..1]);
        return Ok(());
    }

    #[tokio::test]
    async fn requests_of_one_connection_share_an_id_and_close_is_honoured() -> Result<()> {
        let fixture = fixture();
        let server = WebSeedServer::single_file(&fixture, &[]).await?;
        let mut first = Raw::connect(&server).await?;
        for _ in 0..2 {
            first
                .send("GET /seed.bin HTTP/1.1\r\nHost: x\r\nRange: bytes=0-4\r\n\r\n")
                .await?;
            assert_eq!(first.answer(false).await?.status, 206);
        }
        first
            .send("GET /seed.bin HTTP/1.1\r\nConnection: close\r\nRange: bytes=0-4\r\n\r\n")
            .await?;
        let last = first.answer(false).await?;
        assert_eq!(last.header("connection"), Some("close"));
        // The server closed: the next read sees the end of the stream.
        let mut rest = Vec::new();
        first.stream.read_to_end(&mut rest).await?;
        assert!(rest.is_empty());

        let mut second = Raw::connect(&server).await?;
        second
            .send("GET /seed.bin HTTP/1.1\r\nHost: x\r\n\r\n")
            .await?;
        second.answer(false).await?;

        let requests = server.requests();
        assert_eq!(requests.len(), 4);
        assert_eq!(requests[0].connection, requests[1].connection);
        assert_eq!(requests[1].connection, requests[2].connection);
        assert_ne!(requests[2].connection, requests[3].connection);
        // Pipelined requests in one write are answered in order.
        let mut third = Raw::connect(&server).await?;
        third
            .send(concat!(
                "GET /seed.bin HTTP/1.1\r\nRange: bytes=0-0\r\n\r\n",
                "GET /seed.bin HTTP/1.1\r\nRange: bytes=1-1\r\n\r\n"
            ))
            .await?;
        assert_eq!(third.answer(false).await?.body, fixture.content[..1]);
        assert_eq!(third.answer(false).await?.body, fixture.content[1..2]);
        return Ok(());
    }

    fn bep47_fixture() -> Bep47TorrentFixture {
        return Bep47TorrentFixture::new(
            "my torrent",
            vec![
                Bep47Entry::File {
                    path: vec!["dir one".to_owned(), "é ü.bin".to_owned()],
                    content: vec![7; 20],
                    executable: false,
                },
                Bep47Entry::Padding {
                    length: 12,
                    with_path: true,
                },
                Bep47Entry::File {
                    path: vec!["plus+and%.bin".to_owned()],
                    content: vec![9; 16],
                    executable: false,
                },
            ],
            16,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn multi_file_paths_are_percent_decoded_and_padding_is_served_and_marked() -> Result<()> {
        let fixture = bep47_fixture();
        let server = WebSeedServer::bep47(&fixture, &["base dir"]).await?;
        let prefix = server.base_url(&["base dir"]);
        assert_eq!(
            prefix,
            format!("http://{}/base%20dir/", server.socket_addr())
        );
        let answer = Raw::get(
            &server,
            "/base%20dir/my%20torrent/dir%20one/%C3%A9%20%C3%BC.bin",
            Some("bytes=2-5"),
        )
        .await?;
        assert_eq!(answer.status, 206);
        assert_eq!(answer.body, vec![7; 4]);
        // `+` is a plus in a path, and an escaped `%` is a percent.
        let answer = Raw::get(&server, "/base%20dir/my%20torrent/plus%2Band%25.bin", None).await?;
        assert_eq!(answer.body, vec![9; 16]);
        // The URL helper agrees with the decoder.
        let url = server.file_url(&["base dir", "my torrent", "dir one", "é ü.bin"]);
        assert_eq!(
            url,
            format!(
                "http://{}/base%20dir/my%20torrent/dir%20one/%C3%A9%20%C3%BC.bin",
                server.socket_addr()
            )
        );
        // Padding: served as zeros, and marked.
        let answer = Raw::get(&server, "/base%20dir/my%20torrent/.pad/12", None).await?;
        assert_eq!(answer.body, vec![0; 12]);

        let requests = server.requests();
        assert_eq!(
            requests[0].path,
            ["base dir", "my torrent", "dir one", "é ü.bin"]
        );
        assert_eq!(
            requests[1].path_string(),
            "base dir/my torrent/plus+and%.bin"
        );
        assert!(!requests[0].padding && !requests[1].padding);
        assert!(requests[2].padding);
        assert_eq!(requests[2].path, ["base dir", "my torrent", ".pad", "12"]);
        return Ok(());
    }

    #[tokio::test]
    async fn multi_file_fixture_files_are_served_under_the_torrent_name() -> Result<()> {
        let fixture = MultiFileTorrentFixture::new("collection", 3, &[1, 2], 16)?;
        let server = WebSeedServer::multi_file(&fixture, &[]).await?;
        let answer = Raw::get(&server, "/collection/file-1.bin", Some("bytes=16-31")).await?;
        assert_eq!(answer.status, 206);
        assert_eq!(answer.body, fixture.files[1].content[16..32]);
        return Ok(());
    }

    #[tokio::test]
    async fn bind_refuses_an_address_that_is_not_loopback() {
        assert!(
            WebSeedServer::bind(Ipv4Addr::UNSPECIFIED.into(), Vec::new())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn each_fault_changes_the_answer_as_documented() -> Result<()> {
        let fixture = fixture();
        let other = WebSeedFile::new(&["other.bin"], vec![5; 10]);
        let mut files = vec![WebSeedFile::new(&["seed.bin"], fixture.content.clone())];
        files.push(other);
        let server = WebSeedServer::bind(Ipv4Addr::LOCALHOST.into(), files).await?;

        server.set_fault(WebSeedFault::IgnoreRange);
        let answer = Raw::get(&server, "/seed.bin", Some("bytes=0-9")).await?;
        assert_eq!((answer.status, answer.body.len()), (200, 1000));
        assert_eq!(answer.header("accept-ranges"), None);

        for (fault, status) in [
            (WebSeedFault::NotFound, 404),
            (WebSeedFault::Forbidden, 403),
            (WebSeedFault::ServerError, 500),
        ] {
            server.set_fault(fault.clone());
            let answer = Raw::get(&server, "/seed.bin", Some("bytes=0-9")).await?;
            assert_eq!(answer.status, status, "{fault:?}");
        }

        server.set_fault(WebSeedFault::WrongBytes);
        let answer = Raw::get(&server, "/seed.bin", Some("bytes=10-19")).await?;
        assert_eq!(answer.status, 206);
        assert_eq!(answer.header("content-range"), Some("bytes 10-19/1000"));
        let expected: Vec<u8> = fixture.content[10..20].iter().map(|b| b ^ 0xff).collect();
        assert_eq!(answer.body, expected);

        server.set_fault(WebSeedFault::Truncate);
        let answer = Raw::get(&server, "/seed.bin", Some("bytes=0-99")).await?;
        assert_eq!(answer.status, 206);
        assert_eq!(answer.header("content-length"), Some("100"));
        assert!(answer.truncated);
        assert_eq!(answer.body, fixture.content[..50]);

        server.set_fault(WebSeedFault::TruncateAfter(30));
        let answer = Raw::get(&server, "/seed.bin", Some("bytes=0-99")).await?;
        assert_eq!(answer.header("content-length"), Some("100"));
        assert!(answer.truncated);
        assert_eq!(answer.body, fixture.content[..30]);
        // More than the body has: all of it, and the answer is whole.
        server.set_fault(WebSeedFault::TruncateAfter(500));
        let answer = Raw::get(&server, "/seed.bin", Some("bytes=0-99")).await?;
        assert!(!answer.truncated);
        assert_eq!(answer.body, fixture.content[..100]);

        server.set_fault(WebSeedFault::Redirect("/other.bin".to_owned()));
        let answer = Raw::get(&server, "/seed.bin", None).await?;
        assert_eq!(answer.status, 302);
        assert_eq!(answer.header("location"), Some("/other.bin"));
        // Following it: the redirect target is a file of its own, but the fault is server-wide.
        server.clear_faults();
        assert_eq!(
            Raw::get(&server, "/other.bin", None).await?.body,
            vec![5; 10]
        );

        let requests = server.requests();
        let applied: Vec<_> = requests.iter().map(|r| r.fault.clone()).collect();
        assert_eq!(
            applied,
            [
                Some(WebSeedFault::IgnoreRange),
                Some(WebSeedFault::NotFound),
                Some(WebSeedFault::Forbidden),
                Some(WebSeedFault::ServerError),
                Some(WebSeedFault::WrongBytes),
                Some(WebSeedFault::Truncate),
                Some(WebSeedFault::TruncateAfter(30)),
                Some(WebSeedFault::TruncateAfter(500)),
                Some(WebSeedFault::Redirect("/other.bin".to_owned())),
                None,
            ]
        );
        // The truncated answer sent half of its body; the record says so.
        assert_eq!(requests[5].bytes_sent, 50);
        return Ok(());
    }

    #[tokio::test]
    async fn faults_can_be_scoped_to_a_path_or_to_the_next_requests() -> Result<()> {
        let files = vec![
            WebSeedFile::new(&["a.bin"], vec![1; 10]),
            WebSeedFile::new(&["b.bin"], vec![2; 10]),
        ];
        let server = WebSeedServer::bind(Ipv4Addr::LOCALHOST.into(), files).await?;

        server.set_path_fault(&["a.bin"], WebSeedFault::Forbidden);
        assert_eq!(Raw::get(&server, "/a.bin", None).await?.status, 403);
        assert_eq!(Raw::get(&server, "/b.bin", None).await?.status, 200);
        assert_eq!(Raw::get(&server, "/a.bin", None).await?.status, 403);

        // Replaced, not stacked.
        server.set_path_fault(&["a.bin"], WebSeedFault::ServerError);
        assert_eq!(Raw::get(&server, "/a.bin", None).await?.status, 500);

        // The next two requests, whichever file, then back to the path fault.
        server.fail_next(2, WebSeedFault::NotFound);
        assert_eq!(Raw::get(&server, "/b.bin", None).await?.status, 404);
        assert_eq!(Raw::get(&server, "/a.bin", None).await?.status, 404);
        assert_eq!(Raw::get(&server, "/b.bin", None).await?.status, 200);
        assert_eq!(Raw::get(&server, "/a.bin", None).await?.status, 500);

        server.clear_faults();
        assert_eq!(Raw::get(&server, "/a.bin", None).await?.status, 200);
        // An unknown path is 404 whatever the faults, and uses none up.
        server.fail_next(1, WebSeedFault::ServerError);
        assert_eq!(Raw::get(&server, "/missing", None).await?.status, 404);
        assert_eq!(Raw::get(&server, "/a.bin", None).await?.status, 500);
        return Ok(());
    }

    #[tokio::test]
    async fn a_trickled_body_is_written_step_by_step_as_the_gate_lets_it() -> Result<()> {
        let fixture = fixture();
        let server = WebSeedServer::single_file(&fixture, &[]).await?;
        server.set_fault(WebSeedFault::Trickle { step: 40 });

        let mut client = Raw::connect(&server).await?;
        client
            .send("GET /seed.bin HTTP/1.1\r\nHost: x\r\nRange: bytes=0-99\r\nConnection: close\r\n\r\n")
            .await?;
        let answer = tokio::spawn(async move { client.answer(false).await });

        // Two steps (80 of 100 bytes) go through; the third has no permit, so the answer is not
        // complete, and cannot be.
        server.release_trickle(2);
        server.wait_for_trickle_steps(2).await?;
        assert!(!answer.is_finished());
        assert_eq!(server.requests()[0].status, None);

        server.release_trickle(1);
        let answer = answer.await??;
        assert_eq!(answer.status, 206);
        assert_eq!(answer.body, fixture.content[..100]);
        assert!(!answer.truncated);
        server.wait_for_trickle_steps(3).await?;
        server.wait_for_answered(1).await?;
        assert_eq!(server.requests()[0].bytes_sent, 100);
        return Ok(());
    }

    #[tokio::test]
    async fn a_content_encoding_fault_announces_an_encoding_the_body_does_not_have() -> Result<()> {
        let fixture = fixture();
        let server = WebSeedServer::single_file(&fixture, &[]).await?;
        assert_eq!(
            Raw::get(&server, "/seed.bin", Some("bytes=0-9"))
                .await?
                .header("content-encoding"),
            None
        );
        server.set_fault(WebSeedFault::ContentEncoding("gzip".to_owned()));
        let answer = Raw::get(&server, "/seed.bin", Some("bytes=0-9")).await?;
        assert_eq!(answer.status, 206);
        assert_eq!(answer.header("content-encoding"), Some("gzip"));
        assert_eq!(answer.body, fixture.content[..10]);
        return Ok(());
    }

    #[tokio::test]
    async fn held_responses_are_recorded_on_arrival_and_answered_on_release() -> Result<()> {
        let fixture = fixture();
        let server = WebSeedServer::single_file(&fixture, &[]).await?;
        let hold = server.hold_responses();

        let address = server.socket_addr();
        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(address).await?;
            stream
                .write_all(
                    b"GET /seed.bin HTTP/1.1\r\nRange: bytes=0-9\r\nConnection: close\r\n\r\n",
                )
                .await?;
            let mut all = Vec::new();
            stream.read_to_end(&mut all).await?;
            return anyhow::Ok(all);
        });

        server.wait_for_requests(1).await?;
        let held = server.requests();
        assert_eq!(held[0].status, None);
        assert_eq!(held[0].range.as_deref(), Some("bytes=0-9"));
        // The answer cannot have been written: the server is waiting for the hold.
        assert!(!client.is_finished());

        hold.release();
        let all = client.await??;
        assert!(all.starts_with(b"HTTP/1.1 206 Partial Content\r\n"));
        assert!(all.ends_with(&fixture.content[..10]));
        server.wait_for_answered(1).await?;
        assert_eq!(server.requests()[0].status, Some(206));

        // Released: later requests are answered at once.
        assert_eq!(Raw::get(&server, "/seed.bin", None).await?.status, 200);
        return Ok(());
    }

    /// The log of a server is complete (status and bytes of every request) only after the
    /// answers were written: `settled_requests` waits for exactly that, and `requests` does not.
    #[tokio::test]
    async fn settled_requests_waits_until_every_request_is_answered() -> Result<()> {
        let fixture = fixture();
        let server = WebSeedServer::single_file(&fixture, &[]).await?;
        let hold = server.hold_responses();
        let address = server.socket_addr();
        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(address).await?;
            stream
                .write_all(
                    b"GET /seed.bin HTTP/1.1\r\nRange: bytes=0-9\r\nConnection: close\r\n\r\n",
                )
                .await?;
            let mut all = Vec::new();
            stream.read_to_end(&mut all).await?;
            return anyhow::Ok(all);
        });
        server.wait_for_requests(1).await?;

        // Held: the request is in the log, unanswered, and `settled_requests` has nothing to give
        // yet. It is polled once here: a future that would complete is seen to complete.
        assert_eq!(server.requests()[0].status, None);
        let mut settling = std::pin::pin!(server.settled_requests());
        let polled = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(settling.as_mut(), cx))
        })
        .await;
        assert!(
            polled.is_pending(),
            "settled_requests returned while a request was held"
        );

        hold.release();
        client.await??;
        let settled = server.settled_requests().await?;
        assert_eq!(settled.len(), 1);
        assert_eq!(settled[0].status, Some(206));
        assert_eq!(settled[0].bytes_sent, 10);
        return Ok(());
    }

    #[tokio::test]
    async fn dropping_a_hold_releases_it_and_clear_requests_resets_the_counters() -> Result<()> {
        let fixture = fixture();
        let server = WebSeedServer::single_file(&fixture, &[]).await?;
        let hold = server.hold_responses();
        let address = server.socket_addr();
        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(address).await?;
            stream
                .write_all(b"GET /seed.bin HTTP/1.1\r\nConnection: close\r\n\r\n")
                .await?;
            let mut all = Vec::new();
            stream.read_to_end(&mut all).await?;
            return anyhow::Ok(all.len());
        });
        server.wait_for_requests(1).await?;
        drop(hold);
        assert!(client.await?? > 1000);
        server.wait_for_answered(1).await?;

        server.clear_requests();
        assert_eq!(server.request_count(), 0);
        Raw::get(&server, "/seed.bin", None).await?;
        server.wait_for_requests(1).await?;
        return Ok(());
    }

    #[tokio::test]
    async fn a_bad_request_gets_400_and_the_connection_is_closed() -> Result<()> {
        let fixture = fixture();
        let server = WebSeedServer::single_file(&fixture, &[]).await?;
        let mut client = Raw::connect(&server).await?;
        client.send("NONSENSE\r\n\r\n").await?;
        let answer = client.answer(false).await?;
        assert_eq!(answer.status, 400);
        assert_eq!(answer.header("connection"), Some("close"));
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.stream.read_to_end(&mut rest))
            .await
            .context("the connection stayed open")??;
        return Ok(());
    }

    #[test]
    fn the_url_encoder_escapes_everything_but_unreserved_characters() {
        assert_eq!(percent_encode("a-b_c.d~e"), "a-b_c.d~e");
        assert_eq!(percent_encode("a b/é+%"), "a%20b%2F%C3%A9%2B%25");
        assert_eq!(
            percent_decode("a%20b%2F%C3%A9%2B%25").as_deref(),
            Some("a b/é+%")
        );
        assert_eq!(percent_decode("%2"), None);
        assert_eq!(percent_decode("%G0"), None);
    }
}
