use std::{ops::Deref, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, EncryptionOptions, EncryptionPolicy,
    ListenerMode, ListenerOptions, ManagedTorrent, PeerConnectionOptions, Session, SessionOptions,
    WebSeedOptions,
};
use librqbit_protocol_test_support::fixtures::TorrentFixture;
use tokio::time::timeout;

#[allow(dead_code)]
pub mod dht_root;

pub const DEADLINE: Duration = Duration::from_secs(30);

/// Peer options for a session that connects to, or is connected to by, a peer that a test
/// scripts byte by byte: no message stream encryption.
///
/// Dialing MSE first is the default, and a scripted peer that reads the BitTorrent handshake
/// (or a transcript of the wire) sees the key exchange instead. The tests that use this are
/// about the BitTorrent protocol, not about encryption: MSE has tests of its own
/// (`protocol_mse_*`, and the `librqbit-mse` crate), and there the peer speaks it.
#[allow(dead_code)]
pub fn plain_peer_opts() -> PeerConnectionOptions {
    return PeerConnectionOptions {
        encryption: Some(EncryptionOptions {
            policy: EncryptionPolicy::Disabled,
            ..Default::default()
        }),
        ..Default::default()
    };
}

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
        // One request per piece: the web seed tests that were written for that count requests,
        // reservations and states per piece. Getting pieces in batches has tests of its own
        // (`protocol_web_seeds_batch`), which choose their options.
        let web_seed = WebSeedOptions {
            max_batch_bytes: 0,
            ..Default::default()
        };
        return Self::new_with_web_seeds(root, mode, trackers, listen_addr, web_seed).await;
    }

    pub async fn new_with_web_seeds(
        root: &Path,
        mode: ListenerMode,
        trackers: bool,
        listen_addr: std::net::SocketAddr,
        web_seed: WebSeedOptions,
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
                    web_seed,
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
                        peer_opts: Some(plain_peer_opts()),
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

/// The requests of a web seed server, read once all of them were answered (or failing the test
/// after [`DEADLINE`]). Read the requests this way, not with `requests()`, to look at what a
/// finished download got from a server: the server notes the status and the bytes of an answer
/// after it wrote it, and the download can be complete before that.
#[allow(dead_code)]
pub async fn settled_requests(
    server: &librqbit_protocol_test_support::web_seed::WebSeedServer,
) -> Result<Vec<librqbit_protocol_test_support::web_seed::WebSeedRequest>> {
    return timeout(DEADLINE, server.settled_requests())
        .await
        .with_context(|| {
            format!(
                "timed out waiting for every request to be answered, there are {:?}",
                server.requests()
            )
        })?;
}
