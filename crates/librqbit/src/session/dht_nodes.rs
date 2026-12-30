use std::net::SocketAddr;

use anyhow::{Context, bail};
use dht::{Dht, DhtNodeConfig};
use futures::{StreamExt, stream::FuturesUnordered};

use super::Session;

impl Session {
    pub fn get_dht(&self) -> Option<&Dht> {
        self.dht.as_ref()
    }

    pub fn get_dht_nodes(&self) -> Vec<Dht> {
        return self
            .dht_coordinator
            .as_ref()
            .map(|coordinator| coordinator.nodes())
            .unwrap_or_else(|| self.dht.iter().cloned().collect());
    }

    pub async fn add_dht_node(&self, config: DhtNodeConfig) -> anyhow::Result<SocketAddr> {
        if self.ipv4_only && config.listen_addr.is_ipv6() {
            bail!("IPv6 DHT sources are disabled by IPv4-only policy");
        }
        return self
            .dht_coordinator
            .as_ref()
            .context("multi-address DHT is not configured")?
            .add_node(config)
            .await;
    }

    pub fn remove_dht_node(&self, address: SocketAddr) -> bool {
        return self
            .dht_coordinator
            .as_ref()
            .is_some_and(|coordinator| coordinator.remove_node(address));
    }

    pub(crate) fn dht_port_for(&self, address: std::net::IpAddr) -> Option<u16> {
        return self
            .get_dht_nodes()
            .iter()
            .find(|node| {
                let source = node.listen_addr();
                !node.is_read_only()
                    && (source.ip().is_unspecified() || source.is_ipv4() == address.is_ipv4())
            })
            .map(|node| node.listen_addr().port());
    }

    pub(crate) async fn bootstrap_dht_candidate(&self, address: SocketAddr) -> anyhow::Result<()> {
        if self.ipv4_only && address.is_ipv6() {
            bail!("IPv6 DHT destinations are disabled by IPv4-only policy");
        }
        let mut requests = FuturesUnordered::new();
        for node in self.get_dht_nodes() {
            if node.listen_addr().ip().is_unspecified()
                || node.listen_addr().is_ipv4() == address.is_ipv4()
            {
                requests.push(async move { node.add_bootstrap_node(address).await });
            }
        }
        while let Some(result) = requests.next().await {
            if result.is_ok() {
                return Ok(());
            }
        }
        bail!("no configured DHT node reached the candidate");
    }
}
