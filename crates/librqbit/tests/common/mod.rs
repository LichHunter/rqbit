use std::{ops::Deref, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, ListenerMode, ListenerOptions,
    ManagedTorrent, Session, SessionOptions,
};
use librqbit_protocol_test_support::fixtures::TorrentFixture;
use tokio::time::timeout;

#[allow(dead_code)]
pub mod dht_root;

pub const DEADLINE: Duration = Duration::from_secs(30);

pub struct LocalSession(Arc<Session>);

impl LocalSession {
    pub async fn new(root: &Path, mode: ListenerMode, trackers: bool) -> Result<Self> {
        return Self::new_listening_on(root, mode, trackers, ([127, 0, 0, 1], 0).into()).await;
    }

    pub async fn new_listening_on(
        root: &Path,
        mode: ListenerMode,
        trackers: bool,
        listen_addr: std::net::SocketAddr,
    ) -> Result<Self> {
        let session = timeout(
            DEADLINE,
            Session::new_with_opts(
                root.to_owned(),
                SessionOptions {
                    dht: None,
                    persistence: None,
                    disable_trackers: !trackers,
                    disable_local_service_discovery: true,
                    // The test servers, web seeds included, are on loopback.
                    allow_local_web_seeds: true,
                    ipv4_only: listen_addr.is_ipv4(),
                    listen: Some(ListenerOptions {
                        mode,
                        listen_addr,
                        ipv4_only: listen_addr.is_ipv4(),
                        enable_upnp_port_forwarding: false,
                        ..Default::default()
                    }),
                    connect: Some(ConnectionOptions {
                        enable_tcp: mode.tcp_enabled(),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ),
        )
        .await
        .context("local session initialization timed out")??;
        return Ok(Self(session));
    }

    pub async fn seed(&self, fixture: &TorrentFixture) -> Result<Arc<ManagedTorrent>> {
        let handle = self
            .add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    overwrite: true,
                    disable_trackers: true,
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .context("seed did not return a torrent handle")?;
        completed(&handle).await?;
        return Ok(handle);
    }

    pub async fn shutdown(&self) -> Result<()> {
        timeout(Duration::from_secs(5), self.stop())
            .await
            .context("local session shutdown timed out")?;
        return Ok(());
    }
}

impl Deref for LocalSession {
    type Target = Arc<Session>;

    fn deref(&self) -> &Self::Target {
        return &self.0;
    }
}

impl Drop for LocalSession {
    fn drop(&mut self) {
        self.0.cancellation_token().cancel();
    }
}

pub async fn completed(handle: &Arc<ManagedTorrent>) -> Result<()> {
    timeout(DEADLINE, handle.wait_until_completed())
        .await
        .context("torrent transfer timed out")??;
    return Ok(());
}
