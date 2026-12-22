#![allow(clippy::needless_return)]

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, bail, ensure};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
    serialize::binary::{BinDecodable, BinDecoder},
};
use librqbit_dualstack_sockets::{BindDevice, BindOpts, UdpSocket};
use parking_lot::Mutex;
use tokio::time::{Instant, timeout};
use url::{Host, Position, Url};

const QUERY_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_PACKET: usize = 4096;
const MAX_CACHE_ENTRIES: usize = 256;
const MAX_ALIASES: usize = 8;
const NEGATIVE_TTL: u32 = 30;

#[derive(Clone, Debug)]
pub struct TrackerDnsResolver {
    inner: Arc<ResolverInner>,
}

#[derive(Debug)]
struct ResolverInner {
    name_servers: Vec<SocketAddr>,
    bind_device: Option<BindDevice>,
    ipv4_only: bool,
    cache: Mutex<HashMap<(Name, RecordType), CacheEntry>>,
}

#[derive(Debug)]
struct CacheEntry {
    expires: Instant,
    records: Vec<RData>,
}

struct Answer {
    records: Vec<RData>,
    alias: Option<Name>,
    ttl: u32,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Transport {
    Udp,
    Tcp,
}

impl TrackerDnsResolver {
    pub fn system(bind_device: Option<BindDevice>, ipv4_only: bool) -> anyhow::Result<Self> {
        #[cfg(not(windows))]
        let name_servers = parse_resolv_conf(
            &std::fs::read_to_string("/etc/resolv.conf").context("reading DNS configuration")?,
        );
        #[cfg(windows)]
        let name_servers = {
            let mut servers = Vec::new();
            for adapter in ipconfig::get_adapters().context("reading DNS configuration")? {
                for address in adapter.dns_servers() {
                    let server = SocketAddr::new(*address, 53);
                    if !servers.contains(&server) && servers.len() < 16 {
                        servers.push(server);
                    }
                }
            }
            servers
        };

        return Self::with_name_servers(name_servers, bind_device, ipv4_only);
    }

    pub fn with_name_servers(
        name_servers: Vec<SocketAddr>,
        bind_device: Option<BindDevice>,
        ipv4_only: bool,
    ) -> anyhow::Result<Self> {
        ensure!(name_servers.len() <= 16, "too many DNS name servers");
        let mut filtered = Vec::new();
        for mut server in name_servers {
            if let IpAddr::V6(address) = server.ip()
                && let Some(address) = address.to_ipv4_mapped()
            {
                server = SocketAddr::new(IpAddr::V4(address), server.port());
            }
            ensure!(server.port() != 0, "DNS name server port cannot be zero");
            ensure!(
                !server.ip().is_unspecified() && !server.ip().is_multicast(),
                "invalid DNS name server address"
            );
            if ipv4_only && server.is_ipv6() {
                continue;
            }
            if !filtered.contains(&server) {
                filtered.push(server);
            }
        }
        return Ok(Self {
            inner: Arc::new(ResolverInner {
                name_servers: filtered,
                bind_device,
                ipv4_only,
                cache: Mutex::new(HashMap::new()),
            }),
        });
    }

    pub async fn resolve(&self, host: &str, port: u16) -> anyhow::Result<Vec<SocketAddr>> {
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(mut address) = host.parse::<IpAddr>() {
            if let IpAddr::V6(ipv6) = address
                && let Some(ipv4) = ipv6.to_ipv4_mapped()
            {
                address = IpAddr::V4(ipv4);
            }
            ensure!(
                !self.inner.ipv4_only || address.is_ipv4(),
                "IPv6 address excluded by IPv4-only DNS resolver"
            );
            return Ok(vec![SocketAddr::new(address, port)]);
        }
        if host.trim_end_matches('.').eq_ignore_ascii_case("localhost") {
            let mut addresses = vec![SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)];
            if !self.inner.ipv4_only {
                addresses.push(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port));
            }
            return Ok(addresses);
        }
        let name = dns_name(host)?;
        let (ipv4, ipv6) = tokio::join!(self.lookup(name.clone(), RecordType::A), async {
            if self.inner.ipv4_only {
                return Ok(Vec::new());
            }
            return self.lookup(name, RecordType::AAAA).await;
        });
        let mut addresses = Vec::new();
        let mut errors = Vec::new();
        for result in [ipv4, ipv6] {
            match result {
                Ok(records) => {
                    for record in records {
                        let address = match record {
                            RData::A(address) => IpAddr::V4(address.0),
                            RData::AAAA(address) => IpAddr::V6(address.0),
                            _ => continue,
                        };
                        let address = SocketAddr::new(address, port);
                        if !addresses.contains(&address) {
                            addresses.push(address);
                        }
                    }
                }
                Err(error) => errors.push(format!("{error:#}")),
            }
        }
        ensure!(
            !addresses.is_empty(),
            "DNS returned no addresses for {host}: {}",
            errors.join("; ")
        );
        return Ok(addresses);
    }

    pub async fn tracker_urls(&self, url: &Url) -> anyhow::Result<Vec<Url>> {
        let Some(Host::Domain(host)) = url.host() else {
            return Ok(vec![url.clone()]);
        };
        if host.parse::<IpAddr>().is_ok()
            || host.trim_end_matches('.').eq_ignore_ascii_case("localhost")
        {
            return Ok(vec![url.clone()]);
        }
        let records = match dns_name(host) {
            Ok(name) => match self.lookup(name, RecordType::TXT).await {
                Ok(records) => records,
                Err(_) => return Ok(vec![url.clone()]),
            },
            Err(_) => return Ok(vec![url.clone()]),
        };
        return preference_urls(url, &records);
    }

    fn cached(&self, key: &(Name, RecordType), now: Instant) -> Option<Vec<RData>> {
        let mut cache = self.inner.cache.lock();
        if let Some(entry) = cache.get(key)
            && entry.expires > now
        {
            return Some(entry.records.clone());
        }
        cache.remove(key);
        return None;
    }

    fn cache(&self, key: (Name, RecordType), records: Vec<RData>, ttl: u32) {
        let now = Instant::now();
        let mut cache = self.inner.cache.lock();
        cache.retain(|_, entry| entry.expires > now);
        if ttl == 0 {
            cache.remove(&key);
            return;
        }
        if cache.len() >= MAX_CACHE_ENTRIES
            && !cache.contains_key(&key)
            && let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, entry)| entry.expires)
                .map(|(key, _)| key.clone())
        {
            cache.remove(&oldest);
        }
        cache.insert(
            key,
            CacheEntry {
                expires: now + Duration::from_secs(u64::from(ttl)),
                records,
            },
        );
    }

    async fn lookup(&self, name: Name, kind: RecordType) -> anyhow::Result<Vec<RData>> {
        let key = (name.clone(), kind);
        if let Some(records) = self.cached(&key, Instant::now()) {
            return Ok(records);
        }
        let mut current = name;
        let mut seen = HashSet::new();
        let mut ttl = u32::MAX;
        for _ in 0..MAX_ALIASES {
            ensure!(seen.insert(current.clone()), "DNS CNAME loop");
            let answer = self.query(&current, kind).await?;
            ttl = ttl.min(answer.ttl);
            if let Some(alias) = answer.alias {
                current = alias;
                continue;
            }
            self.cache(key, answer.records.clone(), ttl);
            return Ok(answer.records);
        }
        bail!("DNS CNAME chain exceeds limit");
    }

    async fn query(&self, name: &Name, kind: RecordType) -> anyhow::Result<Answer> {
        let mut last_error = anyhow::anyhow!("no usable DNS name servers configured");
        for server in &self.inner.name_servers {
            match timeout(QUERY_TIMEOUT, self.query_server(*server, name, kind)).await {
                Ok(Ok(answer)) => return Ok(answer),
                Ok(Err(error)) => last_error = error,
                Err(_) => last_error = anyhow::anyhow!("DNS query to {server} timed out"),
            }
        }
        return Err(last_error);
    }

    async fn query_server(
        &self,
        server: SocketAddr,
        name: &Name,
        kind: RecordType,
    ) -> anyhow::Result<Answer> {
        let local = SocketAddr::new(
            if server.is_ipv4() {
                Ipv4Addr::UNSPECIFIED.into()
            } else {
                Ipv6Addr::UNSPECIFIED.into()
            },
            0,
        );
        let socket = UdpSocket::bind_udp(
            local,
            BindOpts {
                request_dualstack: false,
                device: self.inner.bind_device.as_ref(),
                ..Default::default()
            },
        )
        .context("binding DNS socket")?;
        let mut request = Message::new();
        request
            .set_id(rand::random())
            .set_message_type(MessageType::Query)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true)
            .add_query(Query::query(name.clone(), kind));
        let packet = request.to_vec().context("encoding DNS query")?;
        let written = socket.send_to(&packet, server).await?;
        ensure!(written == packet.len(), "short DNS query send");
        let mut buffer = [0u8; MAX_PACKET + 1];
        loop {
            let (length, source) = socket.recv_from(&mut buffer).await?;
            if source != server || !(12..=MAX_PACKET).contains(&length) {
                continue;
            }
            let mut decoder = BinDecoder::new(&buffer[..length]);
            let Ok(response) = Message::read(&mut decoder) else {
                continue;
            };
            if !decoder.is_empty()
                || response.id() != request.id()
                || response.message_type() != MessageType::Response
                || response.op_code() != OpCode::Query
                || response.queries() != request.queries()
            {
                continue;
            }
            ensure!(!response.truncated(), "truncated DNS UDP response");
            return parse_answer(&response, name, kind);
        }
    }
}

fn dns_name(host: &str) -> anyhow::Result<Name> {
    ensure!(!host.is_empty(), "empty DNS name");
    let mut name = Name::from_ascii(host).context("invalid DNS name")?;
    ensure!(!name.is_root(), "root cannot be a tracker host");
    name.set_fqdn(true);
    return Ok(name.to_lowercase());
}

#[cfg(not(windows))]
fn parse_resolv_conf(contents: &str) -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    for line in contents.lines() {
        let mut words = line
            .split(['#', ';'])
            .next()
            .unwrap_or("")
            .split_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        if let Some(address) = words.next().and_then(|word| word.parse::<IpAddr>().ok()) {
            let server = SocketAddr::new(address, 53);
            if !servers.contains(&server) {
                servers.push(server);
            }
        }
        if servers.len() == 16 {
            break;
        }
    }
    return servers;
}

fn negative_ttl(response: &Message, name: &Name) -> u32 {
    return response
        .name_servers()
        .iter()
        .filter(|record| record.dns_class() == DNSClass::IN && record.name().zone_of(name))
        .filter_map(|record| match record.data() {
            RData::SOA(soa) => Some(record.ttl().min(soa.minimum()).min(NEGATIVE_TTL)),
            _ => None,
        })
        .min()
        .unwrap_or(NEGATIVE_TTL);
}

fn parse_answer(response: &Message, name: &Name, kind: RecordType) -> anyhow::Result<Answer> {
    ensure!(
        matches!(
            response.response_code(),
            ResponseCode::NoError | ResponseCode::NXDomain
        ),
        "DNS query failed: {:?}",
        response.response_code()
    );
    let mut current = name.clone();
    let mut seen = HashSet::new();
    let mut ttl = u32::MAX;
    for _ in 0..MAX_ALIASES {
        ensure!(seen.insert(current.clone()), "DNS CNAME loop in answer");
        let mut records = Vec::new();
        let mut alias = None;
        for record in response
            .answers()
            .iter()
            .filter(|record| *record.name() == current)
        {
            if record.record_type() != kind && record.record_type() != RecordType::CNAME {
                continue;
            }
            ensure!(
                record.dns_class() == DNSClass::IN,
                "unexpected DNS answer class"
            );
            ttl = ttl.min(record.ttl());
            if let RData::CNAME(target) = record.data() {
                if let Some(previous) = &alias {
                    ensure!(previous == &target.0, "conflicting DNS CNAME answers");
                }
                alias = Some(target.0.clone());
            } else {
                ensure!(
                    matches!(
                        (kind, record.data()),
                        (RecordType::A, RData::A(_))
                            | (RecordType::AAAA, RData::AAAA(_))
                            | (RecordType::TXT, RData::TXT(_))
                    ),
                    "unexpected DNS answer data"
                );
                records.push(record.data().clone());
            }
        }
        ensure!(
            records.is_empty() || alias.is_none(),
            "CNAME and data coexist"
        );
        if !records.is_empty() {
            ensure!(
                response.response_code() != ResponseCode::NXDomain,
                "NXDOMAIN contains answer data"
            );
            return Ok(Answer {
                records,
                alias: None,
                ttl,
            });
        }
        if let Some(target) = alias {
            current = target;
            continue;
        }
        let has_negative_authority = response.name_servers().iter().any(|record| {
            record.dns_class() == DNSClass::IN
                && record.name().zone_of(&current)
                && matches!(record.data(), RData::SOA(_))
        });
        if current != *name
            && response.response_code() != ResponseCode::NXDomain
            && !has_negative_authority
        {
            return Ok(Answer {
                records,
                alias: Some(current),
                ttl,
            });
        }
        return Ok(Answer {
            records,
            alias: None,
            ttl: ttl.min(negative_ttl(response, &current)),
        });
    }
    bail!("DNS answer CNAME chain exceeds limit");
}

fn parse_preference(bytes: &[u8]) -> Option<Vec<(Transport, u16)>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut words = text.split(' ').filter(|word| !word.is_empty());
    if words.next()? != "BITTORRENT" {
        return None;
    }
    let mut endpoints = Vec::new();
    for word in words {
        let (transport, port) = if let Some(port) = word.strip_prefix("UDP:") {
            (Transport::Udp, port)
        } else if let Some(port) = word.strip_prefix("TCP:") {
            (Transport::Tcp, port)
        } else {
            continue;
        };
        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        if let Ok(port) = port.parse::<u16>()
            && port != 0
            && !endpoints.contains(&(transport, port))
        {
            endpoints.push((transport, port));
        }
    }
    return Some(endpoints);
}

fn preference_urls(url: &Url, records: &[RData]) -> anyhow::Result<Vec<Url>> {
    let mut recognized = false;
    let mut seen = HashSet::new();
    let mut targets = Vec::new();
    for record in records {
        let RData::TXT(txt) = record else {
            continue;
        };
        let bytes: Vec<u8> = txt
            .txt_data()
            .iter()
            .flat_map(|chunk| chunk.iter().copied())
            .collect();
        let Some(endpoints) = parse_preference(&bytes) else {
            continue;
        };
        recognized = true;
        for (transport, port) in endpoints {
            if !seen.insert((transport, port)) {
                continue;
            }
            let scheme = match transport {
                Transport::Udp => "udp",
                Transport::Tcp if url.scheme() == "https" => "https",
                Transport::Tcp => "http",
            };
            let target = format!(
                "{scheme}://{}:{port}{}",
                &url[Position::BeforeUsername..Position::AfterHost],
                &url[Position::BeforePath..]
            );
            match Url::parse(&target) {
                Ok(target) => targets.push(target),
                Err(_) => return Ok(vec![url.clone()]),
            }
        }
    }
    if !recognized {
        targets.push(url.clone());
    }
    return Ok(targets);
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{
        Record,
        rdata::{A, AAAA, CNAME, SOA, TXT},
    };
    use tokio::net::UdpSocket as TestSocket;

    fn txt(chunks: &[&str]) -> RData {
        return RData::TXT(TXT::new(
            chunks.iter().map(|chunk| (*chunk).to_owned()).collect(),
        ));
    }

    fn resolver(server: SocketAddr, ipv4_only: bool) -> TrackerDnsResolver {
        return TrackerDnsResolver::with_name_servers(vec![server], None, ipv4_only).unwrap();
    }

    fn response(request: &Message) -> Message {
        let mut response = Message::new();
        response
            .set_id(request.id())
            .set_message_type(MessageType::Response)
            .set_op_code(OpCode::Query)
            .add_queries(request.queries().iter().cloned());
        return response;
    }

    async fn receive(socket: &TestSocket) -> (Message, SocketAddr) {
        let mut buffer = [0u8; MAX_PACKET];
        let (length, source) = timeout(Duration::from_secs(2), socket.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        return (Message::from_vec(&buffer[..length]).unwrap(), source);
    }

    async fn send(socket: &TestSocket, response: &Message, target: SocketAddr) {
        socket
            .send_to(&response.to_vec().unwrap(), target)
            .await
            .unwrap();
    }

    #[test]
    fn case_sensitive_preferences_and_strict_ports() {
        for invalid in [
            "",
            "bittorrent UDP:80",
            "X BITTORRENT",
            "BITTORRENT\tUDP:80",
        ] {
            assert_eq!(parse_preference(invalid.as_bytes()), None);
        }
        for deny in [
            "BITTORRENT",
            "BITTORRENT DENY ALL",
            "BITTORRENT udp:80 tcp:81",
            "BITTORRENT UDP:0 TCP:65536 UDP:-1 TCP:+80 UDP:80x UDP:",
        ] {
            assert_eq!(parse_preference(deny.as_bytes()), Some(Vec::new()));
        }
        assert_eq!(
            parse_preference(b"BITTORRENT  UDP:1337 ignored TCP:80 UDP:1337 TCP:65535"),
            Some(vec![
                (Transport::Udp, 1337),
                (Transport::Tcp, 80),
                (Transport::Tcp, 65535)
            ])
        );
        assert_eq!(parse_preference(b"BITTORRENT UDP:80\xff"), None);
    }

    #[test]
    fn chunks_records_order_dedup_deny_and_url_preservation() {
        let original = Url::parse(
            "https://user:secret@tracker.example:444/a%2Fb/pass%2fkey?key=a%2Bb&x=1#frag",
        )
        .unwrap();
        let records = vec![
            txt(&["unrelated"]),
            txt(&["BITTOR", "RENT UDP:13", "37 TCP:443"]),
            txt(&["BITTORRENT TCP:443 UDP:6969 TCP:8443"]),
        ];
        let targets = preference_urls(&original, &records).unwrap();
        assert_eq!(targets.len(), 4);
        assert_eq!(
            targets
                .iter()
                .map(|url| (url.scheme(), url.port_or_known_default()))
                .collect::<Vec<_>>(),
            vec![
                ("udp", Some(1337)),
                ("https", Some(443)),
                ("udp", Some(6969)),
                ("https", Some(8443))
            ]
        );
        for target in &targets {
            assert_eq!(
                &target[Position::BeforePath..],
                &original[Position::BeforePath..]
            );
            assert_eq!(target.username(), original.username());
            assert_eq!(target.password(), original.password());
            assert_eq!(target.host_str(), original.host_str());
        }
        assert!(
            preference_urls(&original, &[txt(&["BITTORRENT DENY ALL"])])
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            preference_urls(&original, &[txt(&["other BITTORRENT"])]).unwrap(),
            vec![original.clone()]
        );
        assert_eq!(preference_urls(&original, &[]).unwrap(), vec![original]);
        let udp = Url::parse("udp://tracker.example:80/announce?passkey=%2f").unwrap();
        assert_eq!(
            preference_urls(&udp, &[txt(&["BITTORRENT TCP:80"])]).unwrap()[0].as_str(),
            "http://tracker.example/announce?passkey=%2f"
        );
    }

    #[test]
    fn cache_expiry_zero_ttl_and_size_bound() {
        let resolver = TrackerDnsResolver::with_name_servers(Vec::new(), None, false).unwrap();
        let key = (dns_name("cache.example").unwrap(), RecordType::TXT);
        resolver.cache(key.clone(), vec![txt(&["BITTORRENT"])], 3);
        assert_eq!(resolver.cached(&key, Instant::now()).unwrap().len(), 1);
        let expires = resolver.inner.cache.lock().get(&key).unwrap().expires;
        assert!(resolver.cached(&key, expires).is_none());
        resolver.cache(key.clone(), Vec::new(), 30);
        assert_eq!(resolver.cached(&key, Instant::now()), Some(Vec::new()));
        resolver.cache(key.clone(), Vec::new(), 0);
        assert!(resolver.cached(&key, Instant::now()).is_none());
        for index in 0..MAX_CACHE_ENTRIES + 10 {
            resolver.cache(
                (
                    dns_name(&format!("host{index}.example")).unwrap(),
                    RecordType::A,
                ),
                Vec::new(),
                30,
            );
        }
        assert_eq!(resolver.inner.cache.lock().len(), MAX_CACHE_ENTRIES);
    }

    #[test]
    fn soa_negative_ttl_is_bounded_and_honors_zero() {
        let name = dns_name("tracker.example").unwrap();
        for (record_ttl, minimum, expected) in [(90, 60, 30), (20, 7, 7), (0, 50, 0)] {
            let mut message = Message::new();
            message.add_name_server(Record::from_rdata(
                dns_name("example").unwrap(),
                record_ttl,
                RData::SOA(SOA::new(
                    dns_name("ns.example").unwrap(),
                    dns_name("hostmaster.example").unwrap(),
                    1,
                    60,
                    60,
                    60,
                    minimum,
                )),
            ));
            assert_eq!(negative_ttl(&message, &name), expected);
        }
        assert_eq!(negative_ttl(&Message::new(), &name), 30);
    }

    #[test]
    fn cname_data_and_class_validation() {
        let name = dns_name("tracker.example").unwrap();
        let target = dns_name("alias.example").unwrap();
        let mut message = Message::new();
        message.add_answer(Record::from_rdata(
            name.clone(),
            5,
            RData::CNAME(CNAME(target.clone())),
        ));
        message.add_answer(Record::from_rdata(
            target.clone(),
            20,
            txt(&["BITTORRENT UDP:6969"]),
        ));
        let answer = parse_answer(&message, &name, RecordType::TXT).unwrap();
        assert_eq!(answer.ttl, 5);
        assert_eq!(answer.records, vec![txt(&["BITTORRENT UDP:6969"])]);
        message.add_answer(Record::from_rdata(
            target.clone(),
            2,
            RData::CNAME(CNAME(name.clone())),
        ));
        assert!(parse_answer(&message, &name, RecordType::TXT).is_err());
        let mut invalid = Message::new();
        let mut record = Record::from_rdata(name.clone(), 5, txt(&["BITTORRENT"]));
        record.set_dns_class(DNSClass::CH);
        invalid.add_answer(record);
        assert!(parse_answer(&invalid, &name, RecordType::TXT).is_err());
    }

    #[cfg(not(windows))]
    #[test]
    fn resolv_conf_only_uses_numeric_nameservers() {
        assert_eq!(
            parse_resolv_conf(
                "search example\nnameserver 127.0.0.1 # local\nnameserver ::1;local\nnameserver dns.example\nnameserver 127.0.0.1\n"
            ),
            vec!["127.0.0.1:53".parse().unwrap(), "[::1]:53".parse().unwrap()]
        );
    }

    #[tokio::test]
    async fn numeric_and_localhost_never_send_dns() {
        let server = TestSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = resolver(server.local_addr().unwrap(), false);
        for value in [
            "http://127.0.0.1:8000/a?key=x",
            "udp://127.0.0.1:6969/announce",
            "udp://[::1]:6969/a",
            "https://localhost/a",
        ] {
            let url = Url::parse(value).unwrap();
            assert_eq!(resolver.tracker_urls(&url).await.unwrap(), vec![url]);
        }
        assert_eq!(
            resolver.resolve("127.0.0.1", 7).await.unwrap(),
            vec!["127.0.0.1:7".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            resolver.resolve("[::1]", 7).await.unwrap(),
            vec!["[::1]:7".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            resolver.resolve("LOCALHOST.", 7).await.unwrap(),
            vec![
                "127.0.0.1:7".parse::<SocketAddr>().unwrap(),
                "[::1]:7".parse().unwrap()
            ]
        );
        let ipv4 = TrackerDnsResolver::with_name_servers(
            vec![server.local_addr().unwrap(), "[::1]:53".parse().unwrap()],
            None,
            true,
        )
        .unwrap();
        assert_eq!(ipv4.inner.name_servers, vec![server.local_addr().unwrap()]);
        assert_eq!(ipv4.resolve("localhost", 7).await.unwrap().len(), 1);
        assert!(ipv4.resolve("::1", 7).await.is_err());
        let mut packet = [0u8; MAX_PACKET];
        assert!(
            timeout(Duration::from_millis(30), server.recv_from(&mut packet))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn loopback_dns_correlates_source_id_question_and_bounds() {
        let server = TestSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = resolver(server.local_addr().unwrap(), true);
        let task = tokio::spawn(async move {
            let (request, target) = receive(&server).await;
            assert_eq!(request.queries()[0].query_type(), RecordType::TXT);
            let mut good = response(&request);
            good.add_answer(Record::from_rdata(
                request.queries()[0].name().clone(),
                15,
                txt(&["BITTORRENT UDP:1337 TCP:80"]),
            ));
            let mut poisoned = response(&request);
            poisoned.add_answer(Record::from_rdata(
                request.queries()[0].name().clone(),
                15,
                txt(&["BITTORRENT"]),
            ));
            let stranger = TestSocket::bind("127.0.0.1:0").await.unwrap();
            send(&stranger, &poisoned, target).await;
            let mut wrong_id = poisoned.clone();
            wrong_id.set_id(request.id().wrapping_add(1));
            send(&server, &wrong_id, target).await;
            let mut wrong_name = poisoned.clone();
            wrong_name.queries_mut()[0] =
                Query::query(dns_name("other.example").unwrap(), RecordType::TXT);
            send(&server, &wrong_name, target).await;
            let mut wrong_type = poisoned.clone();
            wrong_type.queries_mut()[0] =
                Query::query(request.queries()[0].name().clone(), RecordType::A);
            send(&server, &wrong_type, target).await;
            let mut wrong_class = poisoned.clone();
            wrong_class.queries_mut()[0].set_query_class(DNSClass::CH);
            send(&server, &wrong_class, target).await;
            let mut query_packet = poisoned.clone();
            query_packet.set_message_type(MessageType::Query);
            send(&server, &query_packet, target).await;
            server.send_to(&[0u8; 11], target).await.unwrap();
            let mut trailing = poisoned.to_vec().unwrap();
            trailing.push(0);
            server.send_to(&trailing, target).await.unwrap();
            server
                .send_to(&vec![0u8; MAX_PACKET + 1], target)
                .await
                .unwrap();
            send(&server, &good, target).await;
            let mut packet = [0u8; MAX_PACKET];
            assert!(
                timeout(Duration::from_millis(30), server.recv_from(&mut packet))
                    .await
                    .is_err()
            );
        });
        let url = Url::parse("http://tracker.example/announce?key=%2f").unwrap();
        let expected = vec![
            Url::parse("udp://tracker.example:1337/announce?key=%2f").unwrap(),
            url.clone(),
        ];
        assert_eq!(resolver.tracker_urls(&url).await.unwrap(), expected);
        assert_eq!(resolver.tracker_urls(&url).await.unwrap(), expected);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn loopback_dns_a_aaaa_and_ipv4_only() {
        for ipv4_only in [false, true] {
            let server = TestSocket::bind("127.0.0.1:0").await.unwrap();
            let resolver = resolver(server.local_addr().unwrap(), ipv4_only);
            let task = tokio::spawn(async move {
                for _ in 0..if ipv4_only { 1 } else { 2 } {
                    let (request, target) = receive(&server).await;
                    let data = match request.queries()[0].query_type() {
                        RecordType::A => RData::A(A(Ipv4Addr::LOCALHOST)),
                        RecordType::AAAA if !ipv4_only => RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
                        kind => panic!("unexpected query: {kind:?}"),
                    };
                    let mut answer = response(&request);
                    answer.add_answer(Record::from_rdata(
                        request.queries()[0].name().clone(),
                        15,
                        data,
                    ));
                    send(&server, &answer, target).await;
                }
                let mut packet = [0u8; MAX_PACKET];
                assert!(
                    timeout(Duration::from_millis(30), server.recv_from(&mut packet))
                        .await
                        .is_err()
                );
            });
            let addresses = resolver.resolve("tracker.example", 6969).await.unwrap();
            assert_eq!(
                addresses[0],
                "127.0.0.1:6969".parse::<SocketAddr>().unwrap()
            );
            assert_eq!(addresses.len(), if ipv4_only { 1 } else { 2 });
            if !ipv4_only {
                assert_eq!(addresses[1], "[::1]:6969".parse::<SocketAddr>().unwrap());
            }
            assert_eq!(
                resolver.resolve("TRACKER.EXAMPLE.", 6969).await.unwrap(),
                addresses
            );
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn loopback_dns_negative_answers_cached_but_zero_ttl_requeries() {
        for code in [ResponseCode::NoError, ResponseCode::NXDomain] {
            for ttl in [0, 10] {
                let server = TestSocket::bind("127.0.0.1:0").await.unwrap();
                let resolver = resolver(server.local_addr().unwrap(), true);
                let task = tokio::spawn(async move {
                    for _ in 0..if ttl == 0 { 2 } else { 1 } {
                        let (request, target) = receive(&server).await;
                        let mut answer = response(&request);
                        answer.set_response_code(code);
                        answer.add_name_server(Record::from_rdata(
                            dns_name("example").unwrap(),
                            ttl,
                            RData::SOA(SOA::new(
                                dns_name("ns.example").unwrap(),
                                dns_name("admin.example").unwrap(),
                                1,
                                60,
                                60,
                                60,
                                100,
                            )),
                        ));
                        send(&server, &answer, target).await;
                    }
                    let mut packet = [0u8; MAX_PACKET];
                    assert!(
                        timeout(Duration::from_millis(30), server.recv_from(&mut packet))
                            .await
                            .is_err()
                    );
                });
                let url = Url::parse("http://tracker.example/announce").unwrap();
                for _ in 0..2 {
                    assert_eq!(
                        resolver.tracker_urls(&url).await.unwrap(),
                        vec![url.clone()]
                    );
                }
                task.await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn loopback_dns_positive_zero_ttl_and_deny() {
        let server = TestSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = resolver(server.local_addr().unwrap(), true);
        let task = tokio::spawn(async move {
            for text in ["BITTORRENT", "BITTORRENT UDP:6969"] {
                let (request, target) = receive(&server).await;
                let mut answer = response(&request);
                answer.add_answer(Record::from_rdata(
                    request.queries()[0].name().clone(),
                    0,
                    txt(&[text]),
                ));
                send(&server, &answer, target).await;
            }
        });
        let url = Url::parse("http://tracker.example/announce").unwrap();
        assert!(resolver.tracker_urls(&url).await.unwrap().is_empty());
        assert_eq!(
            resolver.tracker_urls(&url).await.unwrap(),
            vec![Url::parse("udp://tracker.example:6969/announce").unwrap()]
        );
        task.await.unwrap();
    }

    #[tokio::test]
    async fn loopback_dns_follows_cname_and_caches_with_alias_ttl() {
        let server = TestSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = resolver(server.local_addr().unwrap(), true);
        let task = tokio::spawn(async move {
            let (request, target) = receive(&server).await;
            let mut answer = response(&request);
            answer.add_answer(Record::from_rdata(
                request.queries()[0].name().clone(),
                2,
                RData::CNAME(CNAME(dns_name("canonical.example").unwrap())),
            ));
            send(&server, &answer, target).await;
            let (request, target) = receive(&server).await;
            assert_eq!(
                request.queries()[0].name(),
                &dns_name("canonical.example").unwrap()
            );
            let mut answer = response(&request);
            answer.add_answer(Record::from_rdata(
                request.queries()[0].name().clone(),
                60,
                txt(&["BITTORRENT UDP:6969"]),
            ));
            send(&server, &answer, target).await;
            let mut packet = [0u8; MAX_PACKET];
            assert!(
                timeout(Duration::from_millis(30), server.recv_from(&mut packet))
                    .await
                    .is_err()
            );
        });
        let url = Url::parse("http://tracker.example/announce").unwrap();
        let expected = vec![Url::parse("udp://tracker.example:6969/announce").unwrap()];
        let started = Instant::now();
        assert_eq!(resolver.tracker_urls(&url).await.unwrap(), expected);
        assert_eq!(resolver.tracker_urls(&url).await.unwrap(), expected);
        let key = (dns_name("tracker.example").unwrap(), RecordType::TXT);
        let expires = resolver.inner.cache.lock().get(&key).unwrap().expires;
        assert!(expires >= started + Duration::from_secs(2));
        assert!(expires <= Instant::now() + Duration::from_secs(2));
        task.await.unwrap();
    }

    #[tokio::test]
    async fn cancelled_dns_query_drops_socket_without_poisoning_cache() {
        let server = TestSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = resolver(server.local_addr().unwrap(), true);
        let url = Url::parse("http://tracker.example/announce").unwrap();
        let first = {
            let resolver = resolver.clone();
            let url = url.clone();
            tokio::spawn(async move { resolver.tracker_urls(&url).await })
        };
        let (_, _) = receive(&server).await;
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert!(resolver.inner.cache.lock().is_empty());
        let task = tokio::spawn(async move {
            let (request, target) = receive(&server).await;
            let mut answer = response(&request);
            answer.add_answer(Record::from_rdata(
                request.queries()[0].name().clone(),
                60,
                txt(&["BITTORRENT UDP:6969"]),
            ));
            send(&server, &answer, target).await;
        });
        assert_eq!(
            resolver.tracker_urls(&url).await.unwrap(),
            vec![Url::parse("udp://tracker.example:6969/announce").unwrap()]
        );
        task.await.unwrap();
    }

    #[tokio::test]
    async fn malformed_wire_txt_falls_back_without_caching_deny() {
        let server = TestSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = resolver(server.local_addr().unwrap(), true);
        let task = tokio::spawn(async move {
            let (request, target) = receive(&server).await;
            let mut answer = response(&request);
            answer.add_answer(Record::from_rdata(
                request.queries()[0].name().clone(),
                60,
                txt(&["BITTORRENT"]),
            ));
            let mut malformed = answer.to_vec().unwrap();
            malformed.pop();
            server.send_to(&malformed, target).await.unwrap();
            tokio::time::sleep(QUERY_TIMEOUT + Duration::from_millis(50)).await;
        });
        let url = Url::parse("http://tracker.example/announce").unwrap();
        assert_eq!(resolver.tracker_urls(&url).await.unwrap(), vec![url]);
        assert!(resolver.inner.cache.lock().is_empty());
        task.await.unwrap();
    }

    #[tokio::test]
    async fn loopback_dns_protocol_failure_falls_back_and_tries_next_server() {
        for truncated in [false, true] {
            let server = TestSocket::bind("127.0.0.1:0").await.unwrap();
            let backup = TestSocket::bind("127.0.0.1:0").await.unwrap();
            let resolver = TrackerDnsResolver::with_name_servers(
                vec![server.local_addr().unwrap(), backup.local_addr().unwrap()],
                None,
                true,
            )
            .unwrap();
            let task = tokio::spawn(async move {
                let (request, target) = receive(&server).await;
                let mut failed = response(&request);
                failed.set_truncated(truncated);
                if !truncated {
                    failed.set_response_code(ResponseCode::ServFail);
                }
                send(&server, &failed, target).await;
                let (request, target) = receive(&backup).await;
                let mut answer = response(&request);
                answer.add_answer(Record::from_rdata(
                    request.queries()[0].name().clone(),
                    0,
                    txt(&["BITTORRENT UDP:6969"]),
                ));
                send(&backup, &answer, target).await;
            });
            let url = Url::parse("http://tracker.example/announce").unwrap();
            assert_eq!(
                resolver.tracker_urls(&url).await.unwrap(),
                vec![Url::parse("udp://tracker.example:6969/announce").unwrap()]
            );
            task.await.unwrap();
        }
        let socket = TestSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = resolver(socket.local_addr().unwrap(), true);
        let task = tokio::spawn(async move {
            let (request, target) = receive(&socket).await;
            let mut failed = response(&request);
            failed.set_response_code(ResponseCode::ServFail);
            send(&socket, &failed, target).await;
        });
        let url = Url::parse("https://tracker.example/announce?passkey=secret").unwrap();
        assert_eq!(resolver.tracker_urls(&url).await.unwrap(), vec![url]);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn loopback_dns_malformed_txt_and_timeout_preserve_original() {
        let server = TestSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = resolver(server.local_addr().unwrap(), true);
        let task = tokio::spawn(async move {
            let (request, target) = receive(&server).await;
            let mut answer = response(&request);
            answer.add_answer(Record::from_rdata(
                request.queries()[0].name().clone(),
                0,
                RData::TXT(TXT::from_bytes(vec![b"BITTORRENT\xff"])),
            ));
            send(&server, &answer, target).await;
            let (_, _) = receive(&server).await;
            tokio::time::sleep(QUERY_TIMEOUT + Duration::from_millis(50)).await;
        });
        let url = Url::parse("http://tracker.example/announce").unwrap();
        assert_eq!(
            resolver.tracker_urls(&url).await.unwrap(),
            vec![url.clone()]
        );
        let started = Instant::now();
        assert_eq!(resolver.tracker_urls(&url).await.unwrap(), vec![url]);
        assert!(started.elapsed() < Duration::from_millis(1500));
        task.await.unwrap();
    }
}
