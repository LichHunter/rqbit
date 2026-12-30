use std::{net::SocketAddr, time::Duration};

use librqbit_core::hash_id::Id20;
use url::Url;

use super::{
    TrackerAnnounce, TrackerAnnounceResponse, TrackerClient, TrackerRoute, address::compatible,
    has_retry_hint, remember_failure,
};
use crate::{ScrapeResponse, tracker_comms_udp::AnnounceFields};

impl TrackerClient {
    pub(super) async fn scrape_udp(
        &self,
        route: &TrackerRoute,
        url: &Url,
        addresses: &[SocketAddr],
        hashes: &[Id20],
    ) -> anyhow::Result<ScrapeResponse> {
        let mut failure = None;
        for address in addresses
            .iter()
            .filter(|address| compatible(route.source, **address, self.ipv4_only))
        {
            self.check_retry(url)?;
            match route.udp.scrape(*address, hashes).await {
                Ok(stats) => {
                    return Ok(ScrapeResponse {
                        files: hashes.iter().copied().zip(stats).collect(),
                        missing: Default::default(),
                        min_request_interval: None,
                    });
                }
                Err(error) if has_retry_hint(&error) => return Err(error),
                Err(error) => remember_failure(&mut failure, error),
            }
        }
        return Err(failure.unwrap_or_else(|| anyhow::anyhow!("no compatible tracker address")));
    }

    pub(super) async fn announce_udp(
        &self,
        route: &TrackerRoute,
        url: &Url,
        addresses: &[SocketAddr],
        request: &TrackerAnnounce,
    ) -> anyhow::Result<TrackerAnnounceResponse> {
        let mut peers = Vec::new();
        let mut interval = None;
        let mut failure = None;
        for address in addresses
            .iter()
            .filter(|address| compatible(route.source, **address, self.ipv4_only))
        {
            self.check_retry(url)?;
            let fields = AnnounceFields {
                info_hash: request.info_hash,
                peer_id: request.peer_id,
                port: request.port,
                uploaded: request.uploaded,
                downloaded: request.downloaded,
                left: request.left,
                event: request.udp_event,
                key: request.key,
            };
            match route.udp.announce_url(*address, fields, url).await {
                Ok(response) => {
                    interval = Some(interval.unwrap_or(0).max(response.interval));
                    peers.extend(
                        response
                            .addrs
                            .into_iter()
                            .filter(|address| !self.ipv4_only || address.is_ipv4()),
                    );
                }
                Err(error) if has_retry_hint(&error) => return Err(error),
                Err(error) => remember_failure(&mut failure, error),
            }
        }
        return match interval {
            Some(interval) => Ok(TrackerAnnounceResponse {
                interval: Duration::from_secs(u64::from(interval)),
                peers,
                external_addresses: Vec::new(),
            }),
            None => {
                Err(failure.unwrap_or_else(|| anyhow::anyhow!("no compatible tracker address")))
            }
        };
    }
}
