use std::{collections::HashSet, net::SocketAddr};

use anyhow::Context;
use futures::future::join_all;
use librqbit_core::hash_id::Id20;
use tokio::time::{Instant, timeout};
use url::Url;

use super::{
    SCRAPE_TIMEOUT, TrackerAnnounce, TrackerAnnounceResponse, TrackerClient, TrackerRoute,
    address::compatible, remember_failure, retry::RetryPermit,
};
use crate::ScrapeResponse;

fn merge_responses(mut responses: Vec<TrackerAnnounceResponse>) -> TrackerAnnounceResponse {
    return TrackerAnnounceResponse {
        interval: responses
            .iter()
            .map(|response| response.interval)
            .max()
            .unwrap(),
        peers: responses
            .iter_mut()
            .flat_map(|response| response.peers.drain(..))
            .collect(),
        external_addresses: responses
            .iter_mut()
            .flat_map(|response| response.external_addresses.drain(..))
            .collect(),
    };
}

impl TrackerClient {
    pub async fn scrape(&self, tracker: &Url, hashes: &[Id20]) -> anyhow::Result<ScrapeResponse> {
        anyhow::ensure!(
            !hashes.is_empty() && hashes.len() <= 64,
            "scrape requires 1 through 64 hashes"
        );
        anyhow::ensure!(
            hashes.iter().collect::<HashSet<_>>().len() == hashes.len(),
            "duplicate scrape hash"
        );
        return timeout(SCRAPE_TIMEOUT, self.scrape_inner(tracker, hashes))
            .await
            .context("tracker scrape exceeded request budget")?;
    }

    async fn scrape_inner(&self, tracker: &Url, hashes: &[Id20]) -> anyhow::Result<ScrapeResponse> {
        let urls = self.urls(tracker).await?;
        anyhow::ensure!(!urls.is_empty(), "tracker denied by DNS policy");
        let mut failure = None;
        for url in urls {
            if let Err(error) = self.check_retry(&url) {
                remember_failure(&mut failure, error);
                continue;
            }
            let addresses = match self.addresses(&url).await {
                Ok(addresses) => addresses,
                Err(error) => {
                    remember_failure(&mut failure, error);
                    continue;
                }
            };
            for route in self.compatible_routes(&addresses) {
                match self.scrape_route(route, &url, &addresses, hashes).await {
                    Ok(response) => return Ok(response),
                    Err(error) => remember_failure(&mut failure, error),
                }
            }
        }
        return Err(failure.unwrap_or_else(|| anyhow::anyhow!("no compatible tracker route")));
    }

    fn compatible_routes<'a>(
        &'a self,
        addresses: &'a [SocketAddr],
    ) -> impl Iterator<Item = &'a TrackerRoute> {
        return self.routes.iter().filter(move |route| {
            addresses
                .iter()
                .any(|address| compatible(route.source, *address, self.ipv4_only))
        });
    }

    async fn scrape_route(
        &self,
        route: &TrackerRoute,
        url: &Url,
        addresses: &[SocketAddr],
        hashes: &[Id20],
    ) -> anyhow::Result<ScrapeResponse> {
        let permit = RetryPermit::acquire(&self.retries, url, Instant::now())?;
        let result = match url.scheme() {
            "http" | "https" => self.scrape_http(route, url, hashes).await,
            "udp" => self.scrape_udp(route, url, addresses, hashes).await,
            _ => Err(anyhow::anyhow!("unsupported tracker scheme")),
        };
        if let Err(error) = &result {
            permit.observe(error);
        }
        return result;
    }

    pub(crate) async fn announce(
        &self,
        tracker: &Url,
        request: &TrackerAnnounce,
    ) -> anyhow::Result<TrackerAnnounceResponse> {
        let urls = self.urls(tracker).await?;
        anyhow::ensure!(!urls.is_empty(), "tracker denied by DNS policy");
        let mut failure = None;
        for url in urls {
            if let Err(error) = self.check_retry(&url) {
                remember_failure(&mut failure, error);
                continue;
            }
            let addresses = match self.addresses(&url).await {
                Ok(addresses) => addresses,
                Err(error) => {
                    remember_failure(&mut failure, error);
                    continue;
                }
            };
            let requests = self
                .compatible_routes(&addresses)
                .map(|route| self.announce_route(route, &url, &addresses, request));
            let mut responses = Vec::new();
            for result in join_all(requests).await {
                match result {
                    Ok(response) => responses.push(response),
                    Err(error) => remember_failure(&mut failure, error),
                }
            }
            if !responses.is_empty() {
                return Ok(merge_responses(responses));
            }
        }
        return Err(failure.unwrap_or_else(|| anyhow::anyhow!("no compatible tracker route")));
    }

    async fn announce_route(
        &self,
        route: &TrackerRoute,
        url: &Url,
        addresses: &[SocketAddr],
        request: &TrackerAnnounce,
    ) -> anyhow::Result<TrackerAnnounceResponse> {
        let permit = RetryPermit::acquire(&self.retries, url, Instant::now())?;
        let result = self
            .announce_route_inner(route, url, addresses, request)
            .await;
        if let Err(error) = &result {
            permit.observe(error);
        }
        return result;
    }

    async fn announce_route_inner(
        &self,
        route: &TrackerRoute,
        url: &Url,
        addresses: &[SocketAddr],
        request: &TrackerAnnounce,
    ) -> anyhow::Result<TrackerAnnounceResponse> {
        if matches!(url.scheme(), "http" | "https") {
            return self.announce_http(route, url, request).await;
        }
        anyhow::ensure!(url.scheme() == "udp", "unsupported tracker scheme");
        return self.announce_udp(route, url, addresses, request).await;
    }
}
