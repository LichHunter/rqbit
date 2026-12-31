use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use librqbit_core::hash_id::Id20;
use url::Url;

use super::{
    HTTP_TIMEOUT, TrackerAnnounce, TrackerAnnounceResponse, TrackerClient, TrackerRoute,
    address::{normalize_ip, usable_external},
};
use crate::{
    ScrapeResponse, TrackerExternalAddress,
    tracker_comms_http::{self, TrackerRequest},
};

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

struct ParsedAnnounce {
    interval: Duration,
    peers: Vec<SocketAddr>,
    hosts: Vec<(String, u16)>,
    external_ip: Option<IpAddr>,
}

async fn response_bytes(mut response: reqwest::Response) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        response.content_length().unwrap_or(0) <= MAX_RESPONSE_BYTES as u64,
        "tracker response exceeds limit"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        anyhow::ensure!(
            bytes.len().saturating_add(chunk.len()) <= MAX_RESPONSE_BYTES,
            "tracker response exceeds limit"
        );
        bytes.extend_from_slice(&chunk);
    }
    return Ok(bytes);
}

impl TrackerClient {
    async fn fetch(
        &self,
        route: &TrackerRoute,
        target: Url,
    ) -> anyhow::Result<(reqwest::StatusCode, Vec<u8>)> {
        let response = match &self.http_gate {
            Some(gate) => gate.get(route.source, target, HTTP_TIMEOUT).await?,
            None => route
                .http
                .get(target)
                .timeout(HTTP_TIMEOUT)
                .send()
                .await
                .map_err(reqwest::Error::without_url)?,
        };
        let status = response.status();
        let bytes = response_bytes(response).await?;
        return Ok((status, bytes));
    }
}

fn announce_target(url: &Url, request: &TrackerAnnounce) -> Url {
    let fields = TrackerRequest {
        info_hash: &request.info_hash,
        peer_id: &request.peer_id,
        port: request.port,
        uploaded: request.uploaded,
        downloaded: request.downloaded,
        left: request.left,
        compact: true,
        no_peer_id: false,
        event: request.http_event,
        ip: None,
        numwant: None,
        key: Some(request.key),
        trackerid: None,
    };
    let mut target = url.clone();
    let mut query = fields.as_querystring();
    if let Some(existing) = url.query() {
        query.push('&');
        query.push_str(existing);
    }
    target.set_query(Some(&query));
    target.set_fragment(None);
    return target;
}

impl TrackerClient {
    pub(super) async fn scrape_http(
        &self,
        route: &TrackerRoute,
        url: &Url,
        hashes: &[Id20],
    ) -> anyhow::Result<ScrapeResponse> {
        let request =
            tracker_comms_http::scrape_query(&tracker_comms_http::scrape_url(url)?, hashes)?;
        let (status, bytes) = self.fetch(route, request).await?;
        if let Some(failure) = tracker_comms_http::parse_failure(&bytes) {
            return Err(failure.into());
        }
        anyhow::ensure!(status.is_success(), "tracker HTTP scrape failed ({status})");
        return tracker_comms_http::parse_scrape(&bytes, hashes);
    }

    pub(super) async fn announce_http(
        &self,
        route: &TrackerRoute,
        url: &Url,
        request: &TrackerAnnounce,
    ) -> anyhow::Result<TrackerAnnounceResponse> {
        let (status, bytes) = self.fetch(route, announce_target(url, request)).await?;
        if let Some(failure) = tracker_comms_http::parse_failure(&bytes) {
            return Err(failure.into());
        }
        anyhow::ensure!(
            status.is_success(),
            "tracker HTTP announce failed ({status})"
        );
        let ParsedAnnounce {
            interval,
            mut peers,
            hosts,
            external_ip,
        } = self.parse_announce(&bytes)?;
        let external_addresses = external_ip
            .map(normalize_ip)
            .filter(|address| usable_external(*address))
            .map(|address| TrackerExternalAddress {
                info_hash: request.info_hash,
                tracker: url.clone(),
                source: route.source,
                address,
            })
            .into_iter()
            .collect();
        // Delivery choice: resolve inside the announce path, bounded by
        // `PeerHostLimits::deadline`, so IP and resolved peers reach the
        // scheduler in one response without touching it.
        if !hosts.is_empty() {
            for address in self.resolve_peer_hosts(route, url, hosts).await {
                if !peers.contains(&address) {
                    peers.push(address);
                }
            }
        }
        return Ok(TrackerAnnounceResponse {
            interval,
            peers,
            external_addresses,
        });
    }

    fn parse_announce(&self, bytes: &[u8]) -> anyhow::Result<ParsedAnnounce> {
        let response: tracker_comms_http::TrackerResponse<'_> =
            bencode::from_bytes(bytes).map_err(|error| error.into_kind())?;
        return Ok(ParsedAnnounce {
            interval: Duration::from_secs(
                response.interval.max(response.min_interval.unwrap_or(0)),
            ),
            peers: response
                .iter_peers()
                .filter(|address| !self.ipv4_only || address.is_ipv4())
                .collect(),
            hosts: response
                .pending_hosts()
                .map(|(host, port)| (host.to_owned(), port))
                .collect(),
            external_ip: response.external_ip,
        });
    }
}
