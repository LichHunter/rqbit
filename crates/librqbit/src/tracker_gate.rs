//! The address policy for the requests to trackers: [`TrackerGate`] makes the HTTP(S) ones
//! through [`PolicyHttp`] (the rules of [`AddressPolicy::tracker`]: no metadata address or
//! other blocked class, no redirect from a public address to loopback or the local network, a
//! path with an `announce` or `scrape` segment on loopback), and [`udp_address_filter`] judges the
//! addresses that the host of a UDP tracker resolved to.

use std::{collections::HashMap, net::IpAddr, sync::Arc, time::Duration};

use futures::future::BoxFuture;
use tracker_comms::{TrackerAddressFilter, TrackerHttpGate};
use url::Url;

use crate::{policy_http::PolicyHttp, url_policy::AddressPolicy};

/// The HTTP clients of a session's tracker routes, by source address.
pub(crate) struct TrackerGate {
    routes: HashMap<Option<IpAddr>, PolicyHttp>,
}

impl TrackerGate {
    pub(crate) fn new(routes: HashMap<Option<IpAddr>, PolicyHttp>) -> Self {
        Self { routes }
    }
}

impl TrackerHttpGate for TrackerGate {
    fn get(
        &self,
        source: Option<IpAddr>,
        url: Url,
        timeout: Duration,
    ) -> BoxFuture<'_, anyhow::Result<reqwest::Response>> {
        Box::pin(async move {
            let http = self
                .routes
                .get(&source)
                .ok_or_else(|| anyhow::anyhow!("no HTTP client for the tracker route"))?;
            http.send(&url, |request| request.timeout(timeout))
                .await
                // The tracker's URL holds secrets (a passkey): not in the error.
                .map_err(|error| anyhow::Error::new(error.without_url()))
        })
    }
}

/// Judges the addresses of a UDP tracker's host under [`AddressPolicy::tracker`]: blocked
/// classes (the metadata address, link-local, multicast, ...) are removed, and a host that has
/// nothing else is an error ([`crate::url_policy::UrlBlocked::NoPermittedAddress`]). The rule
/// about the path of a loopback tracker is about URLs, and does not apply to UDP.
pub(crate) fn udp_address_filter(policy: AddressPolicy) -> TrackerAddressFilter {
    Arc::new(move |host, addresses| {
        policy
            .filter_addresses(host, addresses)
            .map_err(anyhow::Error::new)
    })
}

#[cfg(test)]
mod tests;
