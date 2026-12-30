#![allow(clippy::needless_return)]

use std::{
    collections::{HashMap, hash_map::Entry},
    ffi::CStr,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, bail};
use librqbit_core::{hash_id::Id20, spawn_utils::spawn_with_cancel};
use librqbit_dualstack_sockets::{BindDevice, UdpSocket};
use parking_lot::RwLock;
use rand::Rng;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, debug_span, trace, warn};

use crate::ScrapeStats;

const ACTION_CONNECT: u32 = 0;
const ACTION_ANNOUNCE: u32 = 1;
const ACTION_SCRAPE: u32 = 2;
const ACTION_ERROR: u32 = 3;
const MAX_DATAGRAM_LEN: usize = 65_507;
const MAX_SCRAPE_HASHES: usize = 74;
const MAX_RETRY_EXPONENT: u32 = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpProtocolError {
    InvalidLength,
    UnsupportedAction(u32),
    InvalidEvent(u32),
    InvalidScrapeCount(usize),
    BufferTooSmall,
    InvalidTrackerUrl,
    AddressFamilyMismatch,
    Cancelled,
}

impl fmt::Display for UdpProtocolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        return match self {
            Self::InvalidLength => formatter.write_str("invalid UDP tracker packet length"),
            Self::UnsupportedAction(action) => {
                write!(formatter, "unsupported UDP tracker action {action}")
            }
            Self::InvalidEvent(event) => write!(formatter, "invalid UDP tracker event {event}"),
            Self::InvalidScrapeCount(count) => {
                write!(formatter, "invalid UDP scrape hash count {count}")
            }
            Self::BufferTooSmall => {
                formatter.write_str("UDP tracker serialization buffer too small")
            }
            Self::InvalidTrackerUrl => formatter.write_str("invalid UDP tracker URL"),
            Self::AddressFamilyMismatch => {
                formatter.write_str("UDP tracker and source address families differ")
            }
            Self::Cancelled => formatter.write_str("UDP tracker client cancelled"),
        };
    }
}

impl std::error::Error for UdpProtocolError {}

#[derive(Clone, Copy)]
struct RetryTiming {
    initial_timeout: Duration,
    connection_lifetime: Duration,
}

impl Default for RetryTiming {
    fn default() -> Self {
        return Self {
            initial_timeout: Duration::from_secs(15),
            connection_lifetime: Duration::from_secs(60),
        };
    }
}

impl RetryTiming {
    fn delay(self, exponent: u32) -> Duration {
        return self.initial_timeout * (1u32 << exponent.min(MAX_RETRY_EXPONENT));
    }
}

fn normalize_addr(address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(address_v6) = address
        && let Some(address_v4) = address_v6.ip().to_ipv4_mapped()
    {
        return SocketAddr::new(IpAddr::V4(address_v4), address_v6.port());
    }
    return address;
}

pub const EVENT_NONE: u32 = 0;
pub const EVENT_COMPLETED: u32 = 1;
pub const EVENT_STARTED: u32 = 2;
pub const EVENT_STOPPED: u32 = 3;

pub type ConnectionId = u64;
const CONNECTION_ID_MAGIC: ConnectionId = 0x41727101980;

pub type TransactionId = u32;

pub fn new_transaction_id() -> TransactionId {
    rand::rng().random()
}

#[derive(Debug)]
pub struct AnnounceFields {
    pub info_hash: Id20,
    pub peer_id: Id20,
    pub downloaded: u64,
    pub left: u64,
    pub uploaded: u64,
    pub event: u32,
    pub key: u32,
    pub port: u16,
}

#[derive(Debug)]
pub enum Request {
    Connect,
    Announce(ConnectionId, AnnounceFields),
    Scrape(ConnectionId, Vec<Id20>),
}

impl Request {
    fn serialized_len(&self) -> anyhow::Result<usize> {
        return match self {
            Self::Connect => Ok(16),
            Self::Announce(_, fields) => {
                if fields.event > EVENT_STOPPED {
                    return Err(UdpProtocolError::InvalidEvent(fields.event).into());
                }
                Ok(98)
            }
            Self::Scrape(_, hashes) => {
                if hashes.is_empty() || hashes.len() > MAX_SCRAPE_HASHES {
                    return Err(UdpProtocolError::InvalidScrapeCount(hashes.len()).into());
                }
                Ok(16 + hashes.len() * 20)
            }
        };
    }

    fn action(&self) -> u32 {
        return match self {
            Self::Connect => ACTION_CONNECT,
            Self::Announce(..) => ACTION_ANNOUNCE,
            Self::Scrape(..) => ACTION_SCRAPE,
        };
    }

    pub fn serialize(
        &self,
        transaction_id: TransactionId,
        buf: &mut [u8],
    ) -> anyhow::Result<usize> {
        if buf.len() < self.serialized_len()? {
            return Err(UdpProtocolError::BufferTooSmall.into());
        }
        struct W<'a> {
            buf: &'a mut [u8],
            offset: usize,
        }
        impl W<'_> {
            fn extend_from_slice(&mut self, s: &[u8]) -> anyhow::Result<()> {
                if self.buf.len() < self.offset + s.len() {
                    bail!("not enough space in buffer")
                }
                self.buf[self.offset..self.offset + s.len()].copy_from_slice(s);
                self.offset += s.len();
                Ok(())
            }
        }

        let mut w = W { buf, offset: 0 };

        match self {
            Request::Connect => {
                w.extend_from_slice(&CONNECTION_ID_MAGIC.to_be_bytes())?;
                w.extend_from_slice(&ACTION_CONNECT.to_be_bytes())?;
                w.extend_from_slice(&transaction_id.to_be_bytes())?;
            }
            Request::Announce(connection_id, fields) => {
                w.extend_from_slice(&connection_id.to_be_bytes())?;
                w.extend_from_slice(&ACTION_ANNOUNCE.to_be_bytes())?;
                w.extend_from_slice(&transaction_id.to_be_bytes())?;
                w.extend_from_slice(&fields.info_hash.0)?;
                w.extend_from_slice(&fields.peer_id.0)?;
                w.extend_from_slice(&fields.downloaded.to_be_bytes())?;
                w.extend_from_slice(&fields.left.to_be_bytes())?;
                w.extend_from_slice(&fields.uploaded.to_be_bytes())?;
                w.extend_from_slice(&fields.event.to_be_bytes())?;
                w.extend_from_slice(&0u32.to_be_bytes())?; // ip address 0
                w.extend_from_slice(&fields.key.to_be_bytes())?;
                w.extend_from_slice(&(-1i32).to_be_bytes())?; // num want -1
                w.extend_from_slice(&fields.port.to_be_bytes())?;
            }
            Request::Scrape(connection_id, hashes) => {
                w.extend_from_slice(&connection_id.to_be_bytes())?;
                w.extend_from_slice(&ACTION_SCRAPE.to_be_bytes())?;
                w.extend_from_slice(&transaction_id.to_be_bytes())?;
                for hash in hashes {
                    w.extend_from_slice(&hash.0)?;
                }
            }
        }
        Ok(w.offset)
    }
}

#[derive(Debug)]
pub struct AnnounceResponse {
    pub interval: u32,
    #[allow(dead_code)]
    pub leechers: u32,
    #[allow(dead_code)]
    pub seeders: u32,
    pub addrs: Vec<SocketAddr>,
}

#[derive(Debug)]
pub enum Response {
    Connect(ConnectionId),
    Announce(AnnounceResponse),
    Scrape(Vec<ScrapeStats>),
    #[allow(dead_code)]
    Error(String),
    #[allow(dead_code)]
    Unknown,
}

fn split_slice(s: &[u8], first_len: usize) -> Option<(&[u8], &[u8])> {
    if s.len() < first_len {
        return None;
    }
    Some(s.split_at(first_len))
}

fn s_to_arr<const T: usize>(buf: &[u8]) -> [u8; T] {
    let mut arr = [0u8; T];
    arr.copy_from_slice(buf);
    arr
}

trait ParseNum: Sized {
    fn parse_num(buf: &[u8]) -> anyhow::Result<(Self, &[u8])>;
}

macro_rules! parse_impl {
    ($ty:tt, $size:expr) => {
        impl ParseNum for $ty {
            fn parse_num(buf: &[u8]) -> anyhow::Result<($ty, &[u8])> {
                let (bytes, rest) =
                    split_slice(buf, $size).with_context(|| format!("expected {} bytes", $size))?;
                let num = $ty::from_be_bytes(s_to_arr(bytes));
                Ok((num, rest))
            }
        }
    };
}

parse_impl!(u32, 4);
parse_impl!(u64, 8);
parse_impl!(u128, 16);
parse_impl!(u16, 2);
parse_impl!(i32, 4);
parse_impl!(i64, 8);
parse_impl!(i16, 2);

impl Response {
    pub fn parse(buf: &[u8], is_ipv6: bool) -> anyhow::Result<(TransactionId, Self)> {
        if !(8..=MAX_DATAGRAM_LEN).contains(&buf.len()) {
            return Err(UdpProtocolError::InvalidLength.into());
        }
        let (action, buf) = u32::parse_num(buf).context("can't parse action")?;
        let (tid, buf) = u32::parse_num(buf).context("can't parse transaction id")?;

        let response = Self::parse_response(action, is_ipv6, buf)?;

        Ok((tid, response))
    }

    fn parse_response(action: u32, is_ipv6: bool, mut buf: &[u8]) -> anyhow::Result<Self> {
        let response = match action {
            ACTION_CONNECT => {
                if buf.len() != 8 {
                    return Err(UdpProtocolError::InvalidLength.into());
                }
                let (connection_id, b) =
                    u64::parse_num(buf).context("can't parse connection id")?;
                buf = b;
                Response::Connect(connection_id)
            }
            ACTION_ANNOUNCE => {
                let stride = if is_ipv6 { 18 } else { 6 };
                if buf.len() < 12 || !(buf.len() - 12).is_multiple_of(stride) {
                    return Err(UdpProtocolError::InvalidLength.into());
                }
                let (interval, b) = u32::parse_num(buf).context("can't parse interval")?;
                let (leechers, b) = u32::parse_num(b).context("can't parse leechers")?;
                let (seeders, mut b) = u32::parse_num(b).context("can't parse seeders")?;
                let mut addrs = Vec::new();
                while !b.is_empty() {
                    let (addr, b2) = if is_ipv6 {
                        let (ip, b2) = u128::parse_num(b)?;
                        (IpAddr::V6(Ipv6Addr::from(ip)), b2)
                    } else {
                        let (ip, b2) = u32::parse_num(b)?;
                        (IpAddr::V4(Ipv4Addr::from(ip)), b2)
                    };
                    b = b2;

                    let (port, b2) = u16::parse_num(b)?;
                    b = b2;
                    addrs.push(normalize_addr(SocketAddr::new(addr, port)));
                }
                buf = b;
                Response::Announce(AnnounceResponse {
                    interval,
                    leechers,
                    seeders,
                    addrs,
                })
            }
            ACTION_SCRAPE => {
                if !buf.len().is_multiple_of(12) {
                    return Err(UdpProtocolError::InvalidLength.into());
                }
                let count = buf.len() / 12;
                if count == 0 || count > MAX_SCRAPE_HASHES {
                    return Err(UdpProtocolError::InvalidScrapeCount(count).into());
                }
                let mut stats = Vec::with_capacity(count);
                while !buf.is_empty() {
                    let (complete, rest) = u32::parse_num(buf)?;
                    let (downloaded, rest) = u32::parse_num(rest)?;
                    let (incomplete, rest) = u32::parse_num(rest)?;
                    stats.push(ScrapeStats {
                        complete: u64::from(complete),
                        downloaded: u64::from(downloaded),
                        incomplete: u64::from(incomplete),
                    });
                    buf = rest;
                }
                Response::Scrape(stats)
            }
            ACTION_ERROR => {
                let msg = CStr::from_bytes_with_nul(buf)
                    .ok()
                    .and_then(|s| s.to_str().ok())
                    .or_else(|| std::str::from_utf8(buf).ok())
                    .unwrap_or("<invalid UTF-8>")
                    .to_owned();
                return Ok(Response::Error(msg));
            }
            _ => return Err(UdpProtocolError::UnsupportedAction(action).into()),
        };

        if !buf.is_empty() {
            bail!(
                "parsed {response:?} so far, but got {} remaining bytes",
                buf.len()
            );
        }

        Ok(response)
    }
}

struct ConnectionIdMeta {
    id: ConnectionId,
    created: Instant,
}

struct PendingResponse {
    tracker: SocketAddr,
    action: u32,
    scrape_count: Option<usize>,
    sender: tokio::sync::oneshot::Sender<Response>,
    identity: Arc<()>,
}

impl PendingResponse {
    fn accepts(&self, tracker: SocketAddr, response: &Response) -> bool {
        if self.tracker != normalize_addr(tracker) {
            return false;
        }
        return match response {
            Response::Error(_) => true,
            Response::Connect(_) => self.action == ACTION_CONNECT,
            Response::Announce(_) => self.action == ACTION_ANNOUNCE,
            Response::Scrape(stats) => {
                self.action == ACTION_SCRAPE && self.scrape_count == Some(stats.len())
            }
            Response::Unknown => false,
        };
    }
}

#[derive(Default)]
struct ClientLocked {
    connections: HashMap<SocketAddr, ConnectionIdMeta>,
    transactions: HashMap<TransactionId, PendingResponse>,
}

struct ClientShared {
    sock: UdpSocket,
    locked: RwLock<ClientLocked>,
    cancel_token: CancellationToken,
}

#[derive(Clone)]
pub struct UdpTrackerClient {
    state: Arc<ClientShared>,
}

struct TransactionIdGuard<'a> {
    tid: TransactionId,
    state: &'a ClientShared,
    identity: Arc<()>,
}

struct PendingTransaction<'a> {
    guard: TransactionIdGuard<'a>,
    receiver: tokio::sync::oneshot::Receiver<Response>,
    bytes: Vec<u8>,
    connection_id: Option<ConnectionId>,
}

impl Drop for TransactionIdGuard<'_> {
    fn drop(&mut self) {
        let mut g = self.state.locked.write();
        if g.transactions
            .get(&self.tid)
            .is_some_and(|pending| Arc::ptr_eq(&pending.identity, &self.identity))
        {
            g.transactions.remove(&self.tid);
        }
    }
}

impl UdpTrackerClient {
    pub async fn new(
        cancel_token: CancellationToken,
        bind_device: Option<&BindDevice>,
    ) -> anyhow::Result<Self> {
        return Self::bind(
            cancel_token,
            bind_device,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            true,
        )
        .await;
    }

    pub async fn new_bound(
        cancel_token: CancellationToken,
        bind_device: Option<&BindDevice>,
        source: IpAddr,
    ) -> anyhow::Result<Self> {
        let source = normalize_addr(SocketAddr::new(source, 0)).ip();
        return Self::bind(cancel_token, bind_device, source, false).await;
    }

    async fn bind(
        cancel_token: CancellationToken,
        bind_device: Option<&BindDevice>,
        source: IpAddr,
        dualstack: bool,
    ) -> anyhow::Result<Self> {
        let addr = librqbit_core::udp_port::exclusive_udp_addr(SocketAddr::new(source, 0));
        let sock = UdpSocket::bind_udp(
            addr,
            librqbit_dualstack_sockets::BindOpts {
                device: bind_device,
                request_dualstack: dualstack,
                ..Default::default()
            },
        )
        .with_context(|| format!("error creating UDP socket at {addr}"))?;

        let client = Self {
            state: Arc::new(ClientShared {
                sock,
                locked: RwLock::new(Default::default()),
                cancel_token: cancel_token.clone(),
            }),
        };

        spawn_with_cancel(debug_span!("udp_tracker"), "udp_tracker", cancel_token, {
            let client = client.clone();
            async move { client.run().await }
        });

        Ok(client)
    }

    async fn run(self) -> anyhow::Result<()> {
        let mut buf = vec![0u8; MAX_DATAGRAM_LEN + 1];
        loop {
            let (len, addr) = match self.state.sock.recv_from(&mut buf).await {
                Ok(r) => r,
                Err(e) => {
                    warn!("error in UdpSocket::recv_from: {e:#}");
                    continue;
                }
            };

            let addr = normalize_addr(addr);
            let (tid, response) = match Response::parse(&buf[..len], addr.is_ipv6()) {
                Ok(r) => r,
                Err(e) => {
                    debug!(?addr, "error parsing UDP response: {e:#}");
                    continue;
                }
            };

            trace!(?tid, ?addr, "received UDP tracker response");

            let t = {
                let mut locked = self.state.locked.write();
                if locked
                    .transactions
                    .get(&tid)
                    .is_some_and(|pending| pending.accepts(addr, &response))
                {
                    locked.transactions.remove(&tid)
                } else {
                    None
                }
            };
            match t {
                Some(pending) => match pending.sender.send(response) {
                    Ok(_) => {}
                    Err(_) => {
                        debug!(tid, "reader dead");
                    }
                },
                None => {
                    debug!(tid, "nowhere to send response");
                }
            };
        }
    }

    fn cached_connection_id(&self, addr: SocketAddr, lifetime: Duration) -> Option<ConnectionId> {
        let locked = self.state.locked.read();
        return locked
            .connections
            .get(&addr)
            .filter(|meta| meta.created.elapsed() < lifetime)
            .map(|meta| meta.id);
    }

    async fn request(
        &self,
        addr: SocketAddr,
        request: Request,
        options: &[u8],
    ) -> anyhow::Result<Response> {
        return self
            .request_with_timing(addr, request, options, RetryTiming::default())
            .await;
    }

    fn check_request(
        &self,
        addr: SocketAddr,
        request: &Request,
        options: &[u8],
    ) -> anyhow::Result<()> {
        if addr.is_ipv6() != self.state.sock.bind_addr().is_ipv6()
            && !self.state.sock.is_dualstack()
        {
            return Err(UdpProtocolError::AddressFamilyMismatch.into());
        }
        let request_len = request.serialized_len()?;
        if options.len() > MAX_DATAGRAM_LEN - request_len {
            return Err(UdpProtocolError::InvalidLength.into());
        }
        return Ok(());
    }

    fn new_transaction(
        &self,
        addr: SocketAddr,
        wire_request: &Request,
        options: &[u8],
        connection_id: Option<ConnectionId>,
    ) -> anyhow::Result<PendingTransaction<'_>> {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let guard = self.reserve_transaction_id(PendingResponse {
            tracker: addr,
            action: wire_request.action(),
            scrape_count: match wire_request {
                Request::Scrape(_, hashes) => Some(hashes.len()),
                _ => None,
            },
            sender,
            identity: Arc::new(()),
        })?;
        let mut bytes = vec![0; wire_request.serialized_len()?];
        wire_request.serialize(guard.tid, &mut bytes)?;
        if matches!(wire_request, Request::Announce(..)) {
            bytes.extend_from_slice(options);
        }
        return Ok(PendingTransaction {
            guard,
            receiver,
            bytes,
            connection_id,
        });
    }

    async fn request_with_timing(
        &self,
        addr: SocketAddr,
        mut request: Request,
        options: &[u8],
        timing: RetryTiming,
    ) -> anyhow::Result<Response> {
        let addr = normalize_addr(addr);
        self.check_request(addr, &request, options)?;
        let mut pending: Option<PendingTransaction<'_>> = None;
        let mut exponent = 0;
        let mut sent_operation = false;
        loop {
            if self.state.cancel_token.is_cancelled() {
                return Err(UdpProtocolError::Cancelled.into());
            }
            let connection_id = self.cached_connection_id(addr, timing.connection_lifetime);
            let connect_request = Request::Connect;
            let wire_request = match connection_id {
                Some(connection_id) => {
                    match &mut request {
                        Request::Announce(current_id, _) | Request::Scrape(current_id, _) => {
                            *current_id = connection_id
                        }
                        Request::Connect => {}
                    }
                    &request
                }
                None => &connect_request,
            };
            if pending
                .as_ref()
                .is_none_or(|pending| pending.connection_id != connection_id)
            {
                pending = Some(self.new_transaction(addr, wire_request, options, connection_id)?);
            }
            let transaction = pending.as_mut().context("missing UDP transaction")?;
            trace!(
                tid = transaction.guard.tid,
                ?addr,
                "sending UDP tracker request"
            );
            tokio::select! {
                biased;
                _ = self.state.cancel_token.cancelled() => return Err(UdpProtocolError::Cancelled.into()),
                sent = self.state.sock.send_to(&transaction.bytes, addr) => {
                    let sent = sent.with_context(|| format!("error sending to {addr:?}"))?;
                    if sent != transaction.bytes.len() {
                        return Err(UdpProtocolError::InvalidLength.into());
                    }
                }
            }
            sent_operation |= connection_id.is_some();
            let response = tokio::select! {
                biased;
                _ = self.state.cancel_token.cancelled() => return Err(UdpProtocolError::Cancelled.into()),
                response = &mut transaction.receiver => Some(response.context("UDP tracker receiver stopped")?),
                _ = tokio::time::sleep(timing.delay(exponent)) => None,
            };
            match response {
                Some(Response::Connect(connection_id)) => {
                    self.state.locked.write().connections.insert(
                        addr,
                        ConnectionIdMeta {
                            id: connection_id,
                            created: Instant::now(),
                        },
                    );
                    if matches!(request, Request::Connect) {
                        return Ok(Response::Connect(connection_id));
                    }
                    pending = None;
                    if !sent_operation {
                        exponent = 0;
                    }
                }
                Some(Response::Error(reason)) => {
                    return Err(crate::TrackerFailure {
                        reason,
                        retry: None,
                    }
                    .into());
                }
                Some(response) => return Ok(response),
                None => {
                    exponent = (exponent + 1).min(MAX_RETRY_EXPONENT);
                }
            }
        }
    }

    fn reserve_transaction_id(
        &self,
        pending: PendingResponse,
    ) -> anyhow::Result<TransactionIdGuard<'_>> {
        let mut g = self.state.locked.write();
        for _ in 0..10 {
            let t = new_transaction_id();
            match g.transactions.entry(t) {
                Entry::Occupied(_) => continue,
                Entry::Vacant(vac) => {
                    let identity = pending.identity.clone();
                    vac.insert(pending);
                    return Ok(TransactionIdGuard {
                        tid: t,
                        state: &self.state,
                        identity,
                    });
                }
            }
        }
        bail!("cant generate transaction id")
    }

    pub async fn announce(
        &self,
        tracker: SocketAddr,
        fields: AnnounceFields,
    ) -> anyhow::Result<AnnounceResponse> {
        let response = self
            .request(tracker, Request::Announce(0, fields), &[])
            .await?;
        match response {
            Response::Announce(r) => Ok(r),
            _ => bail!("unexpected UDP tracker response, expected announce"),
        }
    }

    pub async fn announce_url(
        &self,
        tracker: SocketAddr,
        fields: AnnounceFields,
        url: &url::Url,
    ) -> anyhow::Result<AnnounceResponse> {
        let options = url_options(url)?;
        return match self
            .request(tracker, Request::Announce(0, fields), &options)
            .await?
        {
            Response::Announce(response) => Ok(response),
            _ => bail!("unexpected UDP tracker response, expected announce"),
        };
    }

    pub async fn scrape(
        &self,
        tracker: SocketAddr,
        hashes: &[Id20],
    ) -> anyhow::Result<Vec<ScrapeStats>> {
        if hashes.is_empty() || hashes.len() > MAX_SCRAPE_HASHES {
            return Err(UdpProtocolError::InvalidScrapeCount(hashes.len()).into());
        }
        return match self
            .request(tracker, Request::Scrape(0, hashes.to_vec()), &[])
            .await?
        {
            Response::Scrape(stats) if stats.len() == hashes.len() => Ok(stats),
            _ => bail!("unexpected UDP tracker response, expected scrape"),
        };
    }
}

fn url_options(url: &url::Url) -> anyhow::Result<Vec<u8>> {
    if url.scheme() != "udp" || url.host_str().is_none() || url.cannot_be_a_base() {
        return Err(UdpProtocolError::InvalidTrackerUrl.into());
    }
    let data = &url[url::Position::BeforePath..url::Position::AfterQuery];
    if data.len() > MAX_DATAGRAM_LEN - 98 {
        return Err(UdpProtocolError::InvalidLength.into());
    }
    let chunks = data.len().div_ceil(255).max(1);
    if data.len().saturating_add(chunks * 2) > MAX_DATAGRAM_LEN - 98 {
        return Err(UdpProtocolError::InvalidLength.into());
    }
    let mut options = Vec::with_capacity(data.len() + chunks * 2);
    if data.is_empty() {
        options.extend_from_slice(&[2, 0]);
    } else {
        for chunk in data.as_bytes().chunks(255) {
            options.extend_from_slice(&[2, chunk.len() as u8]);
            options.extend_from_slice(chunk);
        }
    }
    return Ok(options);
}

#[cfg(test)]
mod phase3_tests {
    use super::*;

    const LOCAL_TIMEOUT: Duration = Duration::from_secs(5);
    const TEST_CONNECTION_ID: u64 = 0x1234_5678_9abc_def0;

    fn hash(value: u8) -> Id20 {
        return Id20::new([value; 20]);
    }

    fn fields() -> AnnounceFields {
        return AnnounceFields {
            info_hash: hash(1),
            peer_id: hash(2),
            downloaded: 3,
            left: 4,
            uploaded: 5,
            event: EVENT_STARTED,
            key: 6,
            port: 6881,
        };
    }

    fn packet(action: u32, transaction_id: TransactionId, payload: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(8 + payload.len());
        bytes.extend_from_slice(&action.to_be_bytes());
        bytes.extend_from_slice(&transaction_id.to_be_bytes());
        bytes.extend_from_slice(payload);
        return bytes;
    }

    fn scrape_payload(values: &[[u32; 3]]) -> Vec<u8> {
        return values
            .iter()
            .flatten()
            .flat_map(|value| value.to_be_bytes())
            .collect();
    }

    fn transaction_id(bytes: &[u8]) -> TransactionId {
        return u32::from_be_bytes(bytes[12..16].try_into().unwrap());
    }

    fn request_action(bytes: &[u8]) -> u32 {
        return u32::from_be_bytes(bytes[8..12].try_into().unwrap());
    }

    async fn receive(socket: &tokio::net::UdpSocket) -> (Vec<u8>, SocketAddr) {
        let mut bytes = vec![0; MAX_DATAGRAM_LEN + 1];
        let (length, source) = tokio::time::timeout(LOCAL_TIMEOUT, socket.recv_from(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        bytes.truncate(length);
        return (bytes, source);
    }

    async fn local_client() -> (UdpTrackerClient, CancellationToken) {
        let cancel = CancellationToken::new();
        let client =
            UdpTrackerClient::new_bound(cancel.clone(), None, IpAddr::V4(Ipv4Addr::LOCALHOST))
                .await
                .unwrap();
        return (client, cancel);
    }

    async fn connect(socket: &tokio::net::UdpSocket, connection_id: ConnectionId) -> SocketAddr {
        let (bytes, source) = receive(socket).await;
        assert_eq!(bytes.len(), 16);
        assert_eq!(&bytes[..8], &CONNECTION_ID_MAGIC.to_be_bytes());
        assert_eq!(request_action(&bytes), ACTION_CONNECT);
        socket
            .send_to(
                &packet(
                    ACTION_CONNECT,
                    transaction_id(&bytes),
                    &connection_id.to_be_bytes(),
                ),
                source,
            )
            .await
            .unwrap();
        return source;
    }

    #[test]
    fn scrape_serialization_is_ordered_and_bounded() {
        let hashes = vec![hash(1), hash(2), hash(1)];
        let request = Request::Scrape(TEST_CONNECTION_ID, hashes.clone());
        let mut bytes = [0; 128];
        let length = request.serialize(42, &mut bytes).unwrap();
        assert_eq!(length, 76);
        assert_eq!(&bytes[..8], &TEST_CONNECTION_ID.to_be_bytes());
        assert_eq!(request_action(&bytes), ACTION_SCRAPE);
        assert_eq!(transaction_id(&bytes), 42);
        for (actual, expected) in bytes[16..length].as_chunks::<20>().0.iter().zip(hashes) {
            assert_eq!(*actual, expected.0);
        }
        for count in [0, MAX_SCRAPE_HASHES + 1] {
            let error = Request::Scrape(1, vec![hash(0); count])
                .serialize(1, &mut bytes)
                .unwrap_err();
            assert_eq!(
                error.downcast_ref::<UdpProtocolError>(),
                Some(&UdpProtocolError::InvalidScrapeCount(count))
            );
        }
        let request = Request::Scrape(1, vec![hash(0); MAX_SCRAPE_HASHES]);
        let mut bytes = vec![0; 16 + MAX_SCRAPE_HASHES * 20];
        assert_eq!(request.serialize(1, &mut bytes).unwrap(), bytes.len());
        let mut short = [0xab; 35];
        assert!(
            Request::Scrape(1, vec![hash(0)])
                .serialize(1, &mut short)
                .is_err()
        );
        assert_eq!(short, [0xab; 35]);
    }

    #[test]
    fn legacy_announce_is_exactly_98_bytes_and_validates_events() {
        let mut bytes = [0xab; 128];
        assert_eq!(
            Request::Announce(10, fields())
                .serialize(11, &mut bytes)
                .unwrap(),
            98
        );
        assert_eq!(&bytes[98..], &[0xab; 30]);
        assert_eq!(&bytes[80..84], &EVENT_STARTED.to_be_bytes());
        assert_eq!(&bytes[84..88], &[0; 4]);
        assert_eq!(&bytes[92..96], &(-1i32).to_be_bytes());
        assert_eq!(&bytes[96..98], &6881u16.to_be_bytes());
        let mut invalid = fields();
        invalid.event = 4;
        let error = Request::Announce(10, invalid)
            .serialize(11, &mut bytes)
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<UdpProtocolError>(),
            Some(&UdpProtocolError::InvalidEvent(4))
        );
    }

    #[test]
    fn scrape_parsing_preserves_unsigned_counters_and_order() {
        let bytes = packet(
            ACTION_SCRAPE,
            17,
            &scrape_payload(&[[0, u32::MAX, 1], [4, 5, 6]]),
        );
        let (transaction_id, Response::Scrape(stats)) = Response::parse(&bytes, false).unwrap()
        else {
            panic!("expected scrape response");
        };
        assert_eq!(transaction_id, 17);
        assert_eq!(
            stats,
            vec![
                ScrapeStats {
                    complete: 0,
                    downloaded: u64::from(u32::MAX),
                    incomplete: 1
                },
                ScrapeStats {
                    complete: 4,
                    downloaded: 5,
                    incomplete: 6
                },
            ]
        );
        assert!(matches!(
            Response::parse(&bytes, true).unwrap().1,
            Response::Scrape(_)
        ));
        for length in 0..36 {
            if length == 12 || length == 24 {
                continue;
            }
            assert!(
                Response::parse(&packet(ACTION_SCRAPE, 17, &vec![0; length]), false).is_err(),
                "length {length}"
            );
        }
        assert!(
            Response::parse(
                &packet(ACTION_SCRAPE, 17, &vec![0; MAX_SCRAPE_HASHES * 12]),
                false
            )
            .is_ok()
        );
        assert!(
            Response::parse(
                &packet(ACTION_SCRAPE, 17, &vec![0; (MAX_SCRAPE_HASHES + 1) * 12]),
                false
            )
            .is_err()
        );
    }

    #[test]
    fn malformed_actions_lengths_and_peer_strides_are_rejected() {
        for length in 0..8 {
            assert!(Response::parse(&vec![0; length], false).is_err());
        }
        assert!(Response::parse(&vec![0; MAX_DATAGRAM_LEN + 1], false).is_err());
        for length in [0, 1, 7, 9, 16] {
            assert!(Response::parse(&packet(ACTION_CONNECT, 1, &vec![0; length]), false).is_err());
        }
        assert!(Response::parse(&packet(4, 1, &[]), false).is_err());
        for ipv6 in [false, true] {
            let stride: usize = if ipv6 { 18 } else { 6 };
            for length in 0..(12 + stride * 2) {
                let valid = length >= 12 && (length - 12).is_multiple_of(stride);
                assert_eq!(
                    Response::parse(&packet(ACTION_ANNOUNCE, 1, &vec![0; length]), ipv6).is_ok(),
                    valid,
                    "ipv6 {ipv6} length {length}"
                );
            }
        }
        for message in [b"failure".as_slice(), b"failure\0", b"\xff"] {
            assert!(matches!(
                Response::parse(&packet(ACTION_ERROR, 7, message), false)
                    .unwrap()
                    .1,
                Response::Error(_)
            ));
        }
    }

    #[test]
    fn ipv4_mapping_is_strict_and_ipv6_peer_strides_are_respected() {
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:80".parse().unwrap();
        assert_eq!(normalize_addr(mapped), "127.0.0.1:80".parse().unwrap());
        for address in ["[::127.0.0.1]:80", "[::1]:80", "[2001:db8::1]:80"] {
            let address = address.parse().unwrap();
            assert_eq!(normalize_addr(address), address);
        }
        let mut payload = vec![0; 12];
        for ip in [Ipv4Addr::LOCALHOST.to_ipv6_mapped(), Ipv6Addr::LOCALHOST] {
            payload.extend_from_slice(&ip.octets());
            payload.extend_from_slice(&6881u16.to_be_bytes());
        }
        let Response::Announce(response) =
            Response::parse(&packet(ACTION_ANNOUNCE, 1, &payload), true)
                .unwrap()
                .1
        else {
            panic!("expected announce")
        };
        assert_eq!(
            response.addrs,
            vec![
                "127.0.0.1:6881".parse().unwrap(),
                "[::1]:6881".parse().unwrap()
            ]
        );
    }

    fn decode_url_options(options: &[u8]) -> Vec<u8> {
        let mut position = 0;
        let mut data = Vec::new();
        while position < options.len() {
            assert_eq!(options[position], 2);
            let length = usize::from(options[position + 1]);
            data.extend_from_slice(&options[position + 2..position + 2 + length]);
            position += length + 2;
        }
        assert_eq!(position, options.len());
        return data;
    }

    #[test]
    fn bep41_preserves_encoded_path_and_query_without_credentials_or_fragment() {
        let url = url::Url::parse(
            "udp://name:secret@127.0.0.1:80/a%2fb/%FF?token=%2f%2F+%25&x=1#fragment",
        )
        .unwrap();
        assert_eq!(
            decode_url_options(&url_options(&url).unwrap()),
            b"/a%2fb/%FF?token=%2f%2F+%25&x=1"
        );
        let url = url::Url::parse("udp://127.0.0.1:80").unwrap();
        assert_eq!(url_options(&url).unwrap(), [2, 0]);
        let url = url::Url::parse("udp://127.0.0.1:80/?").unwrap();
        assert_eq!(decode_url_options(&url_options(&url).unwrap()), b"/?");
        assert!(url_options(&url::Url::parse("http://127.0.0.1/").unwrap()).is_err());
    }

    #[test]
    fn bep41_chunks_at_255_and_enforces_datagram_bound() {
        for length in [1, 254, 255, 256, 510, 511] {
            let path = format!("/{}", "x".repeat(length - 1));
            let url = url::Url::parse(&format!("udp://127.0.0.1:80{path}")).unwrap();
            let options = url_options(&url).unwrap();
            assert_eq!(decode_url_options(&options), path.as_bytes());
            assert_eq!(options.len(), length + length.div_ceil(255) * 2);
            assert_eq!(usize::from(options[1]), length.min(255));
        }
        let url = url::Url::parse(&format!(
            "udp://127.0.0.1:80/{}",
            "x".repeat(MAX_DATAGRAM_LEN)
        ))
        .unwrap();
        assert!(url_options(&url).is_err());
        let url = url::Url::parse(&format!(
            "udp://127.0.0.1:80/{}",
            "x".repeat(MAX_DATAGRAM_LEN - 100)
        ))
        .unwrap();
        assert!(url_options(&url).is_err());
    }

    #[test]
    fn retry_schedule_matches_all_nine_bep15_delays() {
        let timing = RetryTiming::default();
        assert_eq!(timing.connection_lifetime, Duration::from_secs(60));
        let expected = [15, 30, 60, 120, 240, 480, 960, 1920, 3840];
        for (exponent, seconds) in expected.into_iter().enumerate() {
            assert_eq!(timing.delay(exponent as u32), Duration::from_secs(seconds));
        }
        assert_eq!(timing.delay(100), Duration::from_secs(3840));
    }

    #[tokio::test]
    async fn cached_connections_expire_at_exactly_sixty_seconds() {
        let (client, cancel) = local_client().await;
        let address = "127.0.0.1:80".parse().unwrap();
        client.state.locked.write().connections.insert(
            address,
            ConnectionIdMeta {
                id: 7,
                created: Instant::now(),
            },
        );
        assert_eq!(
            client.cached_connection_id(address, Duration::from_secs(60)),
            Some(7)
        );
        client
            .state
            .locked
            .write()
            .connections
            .get_mut(&address)
            .unwrap()
            .created = Instant::now() - Duration::from_secs(60);
        assert_eq!(
            client.cached_connection_id(address, Duration::from_secs(60)),
            None
        );
        assert_eq!(
            client.cached_connection_id("127.0.0.1:81".parse().unwrap(), Duration::from_secs(60)),
            None
        );
        cancel.cancel();
    }

    #[tokio::test]
    async fn local_scrape_ignores_wrong_source_action_count_and_malformed_packets() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let wrong_source = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (client, cancel) = local_client().await;
        let address = server.local_addr().unwrap();
        let worker = tokio::spawn({
            let client = client.clone();
            async move { client.scrape(address, &[hash(1), hash(2)]).await }
        });
        let source = connect(&server, TEST_CONNECTION_ID).await;
        let (request, actual_source) = receive(&server).await;
        assert_eq!(source, actual_source);
        assert_eq!(request.len(), 56);
        assert_eq!(request_action(&request), ACTION_SCRAPE);
        assert_eq!(&request[..8], &TEST_CONNECTION_ID.to_be_bytes());
        assert_eq!(&request[16..36], &hash(1).0);
        assert_eq!(&request[36..56], &hash(2).0);
        let tid = transaction_id(&request);
        let response = packet(ACTION_SCRAPE, tid, &scrape_payload(&[[1, 2, 3], [4, 5, 6]]));
        wrong_source.send_to(&response, source).await.unwrap();
        wrong_source
            .send_to(&packet(ACTION_ERROR, tid, b"wrong source"), source)
            .await
            .unwrap();
        for invalid in [
            packet(ACTION_CONNECT, tid, &9u64.to_be_bytes()),
            packet(ACTION_ANNOUNCE, tid, &[0; 12]),
            packet(ACTION_SCRAPE, tid, &scrape_payload(&[[1, 2, 3]])),
            packet(ACTION_SCRAPE, tid, &scrape_payload(&[[1, 2, 3]; 3])),
            packet(ACTION_SCRAPE, tid, &[0; 11]),
            packet(9, tid, &[]),
            packet(
                ACTION_SCRAPE,
                tid.wrapping_add(1),
                &scrape_payload(&[[1, 2, 3]; 2]),
            ),
        ] {
            server.send_to(&invalid, source).await.unwrap();
        }
        server.send_to(&response, source).await.unwrap();
        let stats = tokio::time::timeout(LOCAL_TIMEOUT, worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            stats,
            vec![
                ScrapeStats {
                    complete: 1,
                    downloaded: 2,
                    incomplete: 3
                },
                ScrapeStats {
                    complete: 4,
                    downloaded: 5,
                    incomplete: 6
                }
            ]
        );
        assert!(client.state.locked.read().transactions.is_empty());
        cancel.cancel();
    }

    #[tokio::test]
    async fn local_legacy_and_url_announces_share_cached_connection() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let (client, cancel) = local_client().await;
        let worker = tokio::spawn({
            let client = client.clone();
            async move { client.announce(address, fields()).await }
        });
        let source = connect(&server, TEST_CONNECTION_ID).await;
        let (request, _) = receive(&server).await;
        assert_eq!(request.len(), 98);
        assert_eq!(request_action(&request), ACTION_ANNOUNCE);
        server
            .send_to(
                &packet(ACTION_ANNOUNCE, transaction_id(&request), &[0; 12]),
                source,
            )
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(LOCAL_TIMEOUT, worker)
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .addrs
                .is_empty()
        );
        let path = format!("/{}?token=%2f%FF+%25", "p".repeat(512));
        let url = url::Url::parse(&format!("udp://{address}{path}#not-sent")).unwrap();
        let worker = tokio::spawn({
            let client = client.clone();
            async move { client.announce_url(address, fields(), &url).await }
        });
        let (request, _) = receive(&server).await;
        assert_eq!(request_action(&request), ACTION_ANNOUNCE);
        assert_eq!(&request[..8], &TEST_CONNECTION_ID.to_be_bytes());
        assert_eq!(decode_url_options(&request[98..]), path.as_bytes());
        server
            .send_to(
                &packet(ACTION_ANNOUNCE, transaction_id(&request), &[0; 12]),
                source,
            )
            .await
            .unwrap();
        tokio::time::timeout(LOCAL_TIMEOUT, worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(client.state.locked.read().transactions.is_empty());
        cancel.cancel();
    }

    #[tokio::test]
    async fn local_correct_source_error_is_typed_and_cleans_transaction() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let (client, cancel) = local_client().await;
        let worker = tokio::spawn({
            let client = client.clone();
            async move { client.scrape(address, &[hash(1)]).await }
        });
        let (request, source) = receive(&server).await;
        server
            .send_to(
                &packet(ACTION_ERROR, transaction_id(&request), b"tracker failure"),
                source,
            )
            .await
            .unwrap();
        let error = tokio::time::timeout(LOCAL_TIMEOUT, worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<crate::TrackerFailure>()
                .unwrap()
                .reason,
            "tracker failure"
        );
        assert!(client.state.locked.read().transactions.is_empty());
        cancel.cancel();
    }

    #[tokio::test]
    async fn local_cancellation_and_caller_drop_clean_pending_transactions() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let (client, cancel) = local_client().await;
        let worker = tokio::spawn({
            let client = client.clone();
            async move { client.scrape(address, &[hash(1)]).await }
        });
        receive(&server).await;
        assert_eq!(client.state.locked.read().transactions.len(), 1);
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        assert!(client.state.locked.read().transactions.is_empty());
        let worker = tokio::spawn({
            let client = client.clone();
            async move { client.scrape(address, &[hash(1)]).await }
        });
        receive(&server).await;
        cancel.cancel();
        let error = tokio::time::timeout(LOCAL_TIMEOUT, worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<UdpProtocolError>(),
            Some(&UdpProtocolError::Cancelled)
        );
        assert!(client.state.locked.read().transactions.is_empty());
        assert_eq!(
            client
                .scrape(address, &[hash(1)])
                .await
                .unwrap_err()
                .downcast_ref::<UdpProtocolError>(),
            Some(&UdpProtocolError::Cancelled)
        );
    }

    #[tokio::test]
    async fn local_retries_reuse_transaction_and_remain_cancellable_at_maximum_exponent() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let (client, cancel) = local_client().await;
        let worker = tokio::spawn({
            let client = client.clone();
            async move {
                client
                    .request_with_timing(
                        address,
                        Request::Scrape(0, vec![hash(1)]),
                        &[],
                        RetryTiming {
                            initial_timeout: Duration::from_millis(1),
                            ..Default::default()
                        },
                    )
                    .await
            }
        });
        let (first, _) = receive(&server).await;
        for _ in 1..=(MAX_RETRY_EXPONENT + 1) {
            let (retry, _) = receive(&server).await;
            assert_eq!(retry, first);
        }
        cancel.cancel();
        let error = tokio::time::timeout(LOCAL_TIMEOUT, worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<UdpProtocolError>(),
            Some(&UdpProtocolError::Cancelled)
        );
        assert!(client.state.locked.read().transactions.is_empty());
        cancel.cancel();
    }

    #[tokio::test]
    async fn local_announce_and_scrape_refresh_expired_id_before_retry() {
        for scrape in [false, true] {
            let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = server.local_addr().unwrap();
            let (client, cancel) = local_client().await;
            let worker = tokio::spawn({
                let client = client.clone();
                async move {
                    let request = if scrape {
                        Request::Scrape(0, vec![hash(1)])
                    } else {
                        Request::Announce(0, fields())
                    };
                    client
                        .request_with_timing(
                            address,
                            request,
                            &[],
                            RetryTiming {
                                initial_timeout: Duration::from_millis(50),
                                ..Default::default()
                            },
                        )
                        .await
                }
            });
            let source = connect(&server, TEST_CONNECTION_ID).await;
            let (first, _) = receive(&server).await;
            let action = if scrape {
                ACTION_SCRAPE
            } else {
                ACTION_ANNOUNCE
            };
            assert_eq!(request_action(&first), action);
            client
                .state
                .locked
                .write()
                .connections
                .get_mut(&address)
                .unwrap()
                .created = Instant::now() - Duration::from_secs(60);
            let actual_source = connect(&server, TEST_CONNECTION_ID + 1).await;
            assert_eq!(source, actual_source);
            let (retry, _) = receive(&server).await;
            assert_eq!(request_action(&retry), action);
            assert_eq!(&retry[..8], &(TEST_CONNECTION_ID + 1).to_be_bytes());
            assert_eq!(&retry[16..], &first[16..]);
            let payload = if scrape {
                scrape_payload(&[[1, 2, 3]])
            } else {
                vec![0; 12]
            };
            server
                .send_to(&packet(action, transaction_id(&retry), &payload), source)
                .await
                .unwrap();
            tokio::time::timeout(LOCAL_TIMEOUT, worker)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(client.state.locked.read().transactions.is_empty());
            cancel.cancel();
        }
    }

    #[tokio::test]
    async fn local_bound_sources_respect_ipv4_ipv6_and_mapped_families() {
        for original_source in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
        ] {
            let source = normalize_addr(SocketAddr::new(original_source, 0)).ip();
            let server = tokio::net::UdpSocket::bind(SocketAddr::new(source, 0))
                .await
                .unwrap();
            let cancel = CancellationToken::new();
            let client = UdpTrackerClient::new_bound(cancel.clone(), None, original_source)
                .await
                .unwrap();
            assert_eq!(client.state.sock.bind_addr().ip(), source);
            assert!(!client.state.sock.is_dualstack());
            let address = server.local_addr().unwrap();
            let worker = tokio::spawn({
                let client = client.clone();
                async move { client.scrape(address, &[hash(1)]).await }
            });
            let actual_source = connect(&server, TEST_CONNECTION_ID).await;
            assert_eq!(actual_source.ip(), source);
            let (request, _) = receive(&server).await;
            server
                .send_to(
                    &packet(
                        ACTION_SCRAPE,
                        transaction_id(&request),
                        &scrape_payload(&[[1, 2, 3]]),
                    ),
                    actual_source,
                )
                .await
                .unwrap();
            tokio::time::timeout(LOCAL_TIMEOUT, worker)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let other = if source.is_ipv4() {
                "[::1]:80"
            } else {
                "127.0.0.1:80"
            }
            .parse()
            .unwrap();
            let error = client.scrape(other, &[hash(1)]).await.unwrap_err();
            assert_eq!(
                error.downcast_ref::<UdpProtocolError>(),
                Some(&UdpProtocolError::AddressFamilyMismatch)
            );
            cancel.cancel();
        }
    }

    #[tokio::test]
    async fn local_connect_ignores_wrong_action_source_and_malformed_reply() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let wrong_source = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let (client, cancel) = local_client().await;
        let worker = tokio::spawn({
            let client = client.clone();
            async move { client.announce(address, fields()).await }
        });
        let (request, source) = receive(&server).await;
        let tid = transaction_id(&request);
        let response = packet(ACTION_CONNECT, tid, &TEST_CONNECTION_ID.to_be_bytes());
        wrong_source.send_to(&response, source).await.unwrap();
        for invalid in [
            packet(ACTION_ANNOUNCE, tid, &[0; 12]),
            packet(ACTION_SCRAPE, tid, &scrape_payload(&[[1, 2, 3]])),
            packet(ACTION_CONNECT, tid, &[0; 7]),
            packet(ACTION_CONNECT, tid, &[0; 9]),
        ] {
            server.send_to(&invalid, source).await.unwrap();
        }
        server.send_to(&response, source).await.unwrap();
        let (request, _) = receive(&server).await;
        assert_eq!(request_action(&request), ACTION_ANNOUNCE);
        assert_eq!(&request[..8], &TEST_CONNECTION_ID.to_be_bytes());
        server
            .send_to(
                &packet(ACTION_ANNOUNCE, transaction_id(&request), &[0; 12]),
                source,
            )
            .await
            .unwrap();
        tokio::time::timeout(LOCAL_TIMEOUT, worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(client.state.locked.read().transactions.is_empty());
        cancel.cancel();
    }

    #[tokio::test]
    async fn local_operation_retries_reuse_transaction_and_encoded_url() {
        for scrape in [false, true] {
            let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = server.local_addr().unwrap();
            let (client, cancel) = local_client().await;
            let worker = tokio::spawn({
                let client = client.clone();
                async move {
                    let (request, options) = if scrape {
                        (Request::Scrape(0, vec![hash(1)]), Vec::new())
                    } else {
                        let url = url::Url::parse("udp://127.0.0.1:80/a%2fb?x=%FF+%25").unwrap();
                        (Request::Announce(0, fields()), url_options(&url).unwrap())
                    };
                    return client
                        .request_with_timing(
                            address,
                            request,
                            &options,
                            RetryTiming {
                                initial_timeout: Duration::from_millis(10),
                                ..Default::default()
                            },
                        )
                        .await;
                }
            });
            let source = connect(&server, TEST_CONNECTION_ID).await;
            let (first, _) = receive(&server).await;
            for _ in 0..2 {
                let (retry, actual_source) = receive(&server).await;
                assert_eq!(retry, first);
                assert_eq!(actual_source, source);
            }
            let action = if scrape {
                ACTION_SCRAPE
            } else {
                ACTION_ANNOUNCE
            };
            assert_eq!(request_action(&first), action);
            if !scrape {
                assert_eq!(decode_url_options(&first[98..]), b"/a%2fb?x=%FF+%25");
            }
            let payload = if scrape {
                scrape_payload(&[[1, 2, 3]])
            } else {
                vec![0; 12]
            };
            server
                .send_to(&packet(action, transaction_id(&first), &payload), source)
                .await
                .unwrap();
            tokio::time::timeout(LOCAL_TIMEOUT, worker)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(client.state.locked.read().transactions.is_empty());
            cancel.cancel();
        }
    }

    #[tokio::test]
    async fn stale_transaction_guard_cannot_remove_reused_transaction_id() {
        let (client, cancel) = local_client().await;
        let (sender, _receiver) = tokio::sync::oneshot::channel();
        let old_identity = Arc::new(());
        let guard = TransactionIdGuard {
            tid: 7,
            state: &client.state,
            identity: old_identity,
        };
        client.state.locked.write().transactions.insert(
            7,
            PendingResponse {
                tracker: "127.0.0.1:80".parse().unwrap(),
                action: ACTION_CONNECT,
                scrape_count: None,
                sender,
                identity: Arc::new(()),
            },
        );
        drop(guard);
        assert_eq!(client.state.locked.read().transactions.len(), 1);
        client.state.locked.write().transactions.clear();
        cancel.cancel();
    }

    #[tokio::test]
    async fn local_default_dualstack_client_accepts_ipv4_response() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let mapped_address = SocketAddr::new(
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
            address.port(),
        );
        let cancel = CancellationToken::new();
        let client = UdpTrackerClient::new(cancel.clone(), None).await.unwrap();
        let worker = tokio::spawn({
            let client = client.clone();
            async move { client.announce(mapped_address, fields()).await }
        });
        let source = connect(&server, TEST_CONNECTION_ID).await;
        let (request, _) = receive(&server).await;
        let mut payload = vec![0; 12];
        payload.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
        payload.extend_from_slice(&6881u16.to_be_bytes());
        server
            .send_to(
                &packet(ACTION_ANNOUNCE, transaction_id(&request), &payload),
                source,
            )
            .await
            .unwrap();
        let response = tokio::time::timeout(LOCAL_TIMEOUT, worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(response.addrs, vec!["127.0.0.1:6881".parse().unwrap()]);
        cancel.cancel();
    }
}

#[cfg(test)]
mod tests {
    use std::{io::Write, str::FromStr};

    use librqbit_core::{hash_id::Id20, peer_id::generate_peer_id};

    use crate::tracker_comms_udp::{
        AnnounceFields, EVENT_NONE, Request, Response, new_transaction_id,
    };

    #[test]
    fn test_parse_announce() {
        let b = include_bytes!("../resources/test/udp-tracker-announce-response.bin");
        let (tid, response) = Response::parse(b, false).unwrap();
        dbg!(tid, response);
    }

    #[ignore]
    #[tokio::test]
    async fn test_announce() {
        let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        sock.connect("opentor.net:6969").await.unwrap();

        let tid = new_transaction_id();
        let mut write_buf = [0u8; 16384];
        let mut read_buf = vec![0u8; 4096];

        let len = Request::Connect.serialize(tid, &mut write_buf).unwrap();

        sock.send(&write_buf[..len]).await.unwrap();

        let size = sock.recv(&mut read_buf).await.unwrap();

        let (rtid, response) = Response::parse(&read_buf[..size], false).unwrap();
        assert_eq!(tid, rtid);
        let connection_id = match response {
            Response::Connect(connection_id) => {
                dbg!(connection_id)
            }
            other => panic!("unexpected response {:?}", other),
        };

        let hash = Id20::from_str("775459190aa65566591634203f8d9f17d341f969").unwrap();

        let tid = new_transaction_id();
        let request = Request::Announce(
            connection_id,
            AnnounceFields {
                info_hash: hash,
                peer_id: generate_peer_id(b"-xx1234-"),
                downloaded: 0,
                left: 0,
                uploaded: 0,
                event: EVENT_NONE,
                key: 0, // whatever that is?
                port: 24563,
            },
        );
        let size = request.serialize(tid, &mut write_buf).unwrap();

        sock.send(&write_buf[..size]).await.unwrap();
        let size = sock.recv(&mut read_buf).await.unwrap();

        {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open("/tmp/proto.bin")
                .unwrap();
            f.write_all(&read_buf[..size]).unwrap();
        }

        dbg!(&read_buf[..size]);
        let (rtid, response) = Response::parse(&read_buf[..size], false).unwrap();
        assert_eq!(tid, rtid);
        match response {
            Response::Announce(r) => {
                dbg!(r);
            }
            other => panic!("unexpected response {:?}", other),
        }
    }
}
