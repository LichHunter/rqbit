use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use hickory_proto::{
    op::{Message, MessageType, OpCode},
    rr::{
        RData, Record, RecordType,
        rdata::{A, AAAA, TXT},
    },
};
use librqbit_core::hash_id::Id20;
use parking_lot::Mutex;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use url::Url;

use super::{TrackerAnnounce, TrackerClient};
use crate::{
    TrackerDnsResolver, TrackerFailure, TrackerRetry, UdpTrackerClient,
    tracker_comms_http::TrackerRequestEvent,
};

pub(super) fn retry_error(retry: Option<TrackerRetry>) -> anyhow::Error {
    return anyhow::Error::new(TrackerFailure {
        reason: "fixture failure".to_owned(),
        retry,
    })
    .context("safe outer context");
}

pub(super) fn announce_request() -> TrackerAnnounce {
    return TrackerAnnounce {
        info_hash: Id20::new([1; 20]),
        peer_id: Id20::new([2; 20]),
        port: 6881,
        uploaded: 0,
        downloaded: 0,
        left: 42,
        key: 7,
        http_event: Some(TrackerRequestEvent::Started),
        udp_event: 2,
    };
}

pub(super) fn failure_body(hint: &str) -> Vec<u8> {
    return format!("d14:failure reason12:fixture fail8:retry in{hint}e").into_bytes();
}

pub(super) fn scrape_body() -> Vec<u8> {
    let mut body = b"d5:filesd20:".to_vec();
    body.extend_from_slice(&[1; 20]);
    body.extend_from_slice(b"d8:completei1e10:downloadedi2e10:incompletei3eeee");
    return body;
}

pub(super) fn announce_body(external: Option<IpAddr>) -> Vec<u8> {
    let mut body = b"d".to_vec();
    if let Some(address) = external {
        let packed = match address {
            IpAddr::V4(address) => address.octets().to_vec(),
            IpAddr::V6(address) => address.octets().to_vec(),
        };
        body.extend_from_slice(format!("11:external ip{}:", packed.len()).as_bytes());
        body.extend_from_slice(&packed);
    }
    body.extend_from_slice(b"8:intervali60e5:peers0:e");
    return body;
}

pub(super) struct HttpFixture {
    pub(super) address: SocketAddr,
    pub(super) requests: Arc<Mutex<Vec<String>>>,
    pub(super) sources: Arc<Mutex<Vec<SocketAddr>>>,
    stop: CancellationToken,
    task: JoinHandle<anyhow::Result<()>>,
}

impl HttpFixture {
    pub(super) async fn new(bodies: Vec<Vec<u8>>) -> Self {
        return Self::bind("127.0.0.1:0".parse().unwrap(), bodies).await;
    }

    pub(super) async fn bind(address: SocketAddr, bodies: Vec<Vec<u8>>) -> Self {
        let listener = TcpListener::bind(address).await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let sources = Arc::new(Mutex::new(Vec::new()));
        let stop = CancellationToken::new();
        let task = tokio::spawn({
            let stop = stop.clone();
            let requests = requests.clone();
            let sources = sources.clone();
            async move {
                let mut bodies: VecDeque<_> = bodies.into();
                loop {
                    let (mut socket, source) = tokio::select! {
                        _ = stop.cancelled() => return Ok(()),
                        connection = listener.accept() => connection?,
                    };
                    let mut request = Vec::new();
                    timeout(Duration::from_secs(2), async {
                        loop {
                            let mut chunk = [0u8; 1024];
                            let length = socket.read(&mut chunk).await?;
                            anyhow::ensure!(length != 0, "fixture request ended early");
                            request.extend_from_slice(&chunk[..length]);
                            anyhow::ensure!(request.len() <= 8192, "fixture request exceeds bound");
                            if request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                                return anyhow::Ok(());
                            }
                        }
                    })
                    .await??;
                    requests.lock().push(String::from_utf8(request)?);
                    sources.lock().push(source);
                    let body = bodies
                        .pop_front()
                        .unwrap_or_else(|| b"unexpected request".to_vec());
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    socket.write_all(header.as_bytes()).await?;
                    socket.write_all(&body).await?;
                    socket.shutdown().await?;
                }
            }
        });
        return Self {
            address,
            requests,
            sources,
            stop,
            task,
        };
    }

    pub(super) fn url(&self) -> Url {
        return Url::parse(&format!(
            "http://{}/announce?passkey=fixture-secret",
            self.address
        ))
        .unwrap();
    }

    pub(super) async fn finish(self) {
        self.stop.cancel();
        timeout(Duration::from_secs(2), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

pub(super) struct DnsFixture {
    address: SocketAddr,
    /// "<name> <type>" of every question received, in arrival order.
    queries: Arc<Mutex<Vec<String>>>,
    stop: CancellationToken,
    task: JoinHandle<anyhow::Result<()>>,
}

impl DnsFixture {
    pub(super) async fn new(preferences: Option<String>) -> Self {
        return Self::start(preferences, false).await;
    }

    /// Receives and records questions but never answers.
    pub(super) async fn silent() -> Self {
        return Self::start(None, true).await;
    }

    async fn start(preferences: Option<String>, silent: bool) -> Self {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let queries = Arc::new(Mutex::new(Vec::new()));
        let stop = CancellationToken::new();
        let task = tokio::spawn({
            let stop = stop.clone();
            let queries = queries.clone();
            async move {
                let mut packet = [0u8; 4096];
                loop {
                    let (length, target) = tokio::select! {
                        _ = stop.cancelled() => return Ok(()),
                        received = socket.recv_from(&mut packet) => received?,
                    };
                    let request = Message::from_vec(&packet[..length])?;
                    anyhow::ensure!(
                        request.queries().len() == 1,
                        "fixture requires one question"
                    );
                    let query = &request.queries()[0];
                    queries
                        .lock()
                        .push(format!("{} {}", query.name(), query.query_type()));
                    if silent {
                        continue;
                    }
                    let mut response = Message::new();
                    response
                        .set_id(request.id())
                        .set_message_type(MessageType::Response)
                        .set_op_code(OpCode::Query)
                        .add_query(query.clone());
                    let data = match query.query_type() {
                        RecordType::A => Some(RData::A(A(Ipv4Addr::LOCALHOST))),
                        RecordType::AAAA => Some(RData::AAAA(AAAA(Ipv6Addr::LOCALHOST))),
                        RecordType::TXT => preferences
                            .as_ref()
                            .map(|value| RData::TXT(TXT::new(vec![value.clone()]))),
                        _ => anyhow::bail!("unexpected fixture question"),
                    };
                    if let Some(data) = data {
                        response.add_answer(Record::from_rdata(query.name().clone(), 60, data));
                    }
                    socket.send_to(&response.to_vec()?, target).await?;
                }
            }
        });
        return Self {
            address,
            queries,
            stop,
            task,
        };
    }

    pub(super) fn queried_names(&self, kind: &str) -> Vec<String> {
        return self
            .queries
            .lock()
            .iter()
            .filter_map(|query| query.strip_suffix(&format!(" {kind}")))
            .map(str::to_owned)
            .collect();
    }

    pub(super) fn resolver(&self, ipv4_only: bool) -> TrackerDnsResolver {
        return TrackerDnsResolver::with_name_servers(vec![self.address], None, ipv4_only).unwrap();
    }

    pub(super) async fn finish(self) {
        self.stop.cancel();
        timeout(Duration::from_secs(2), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

pub(super) async fn client_with_dns(
    dns: &DnsFixture,
    ipv4_only: bool,
) -> (TrackerClient, CancellationToken) {
    let resolver = dns.resolver(ipv4_only);
    let stop = CancellationToken::new();
    let udp = UdpTrackerClient::new(stop.clone(), None).await.unwrap();
    let http = reqwest::Client::builder()
        .no_proxy()
        .dns_resolver(Arc::new(resolver.clone()))
        .build()
        .unwrap();
    return (
        TrackerClient::new(http, udp)
            .with_resolver(resolver)
            .with_ipv4_only(ipv4_only),
        stop,
    );
}

pub(super) async fn client() -> (TrackerClient, CancellationToken) {
    let stop = CancellationToken::new();
    let udp = UdpTrackerClient::new(stop.clone(), None).await.unwrap();
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    return (TrackerClient::new(http, udp), stop);
}
