use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_with::serde_as;

use crate::Result;

#[serde_as]
#[derive(Default, Debug, Copy, Clone, Serialize, Deserialize, Eq, PartialEq)]
pub struct PeerConnectionOptions {
    #[serde_as(as = "Option<serde_with::DurationSeconds>")]
    pub connect_timeout: Option<Duration>,

    #[serde_as(as = "Option<serde_with::DurationSeconds>")]
    pub read_write_timeout: Option<Duration>,

    /// How often to send keep-alives to an otherwise silent peer. Default: 120s.
    #[serde_as(as = "Option<serde_with::DurationSeconds>")]
    pub keep_alive_interval: Option<Duration>,

    /// How long a peer may stay silent while we expect nothing from it (no outstanding
    /// requests). Must comfortably exceed twice the peers' keep-alive interval. Default: 300s.
    /// Unlike `read_write_timeout`, which applies to the handshake, writes and to reads
    /// while data is expected.
    #[serde_as(as = "Option<serde_with::DurationSeconds>")]
    pub idle_timeout: Option<Duration>,

    /// Message stream encryption (MSE/PE): what is accepted and what is dialed with. `None` is
    /// the default: encryption enabled, RC4 preferred, MSE first and a plain connection when
    /// that fails (see [`mse::EncryptionOptions`]).
    pub encryption: Option<mse::EncryptionOptions>,
}

pub const DEFAULT_READ_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(120);
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

#[cfg(not(feature = "miri"))]
pub(crate) async fn with_timeout<T>(
    name: &'static str,
    timeout_value: Duration,
    fut: impl std::future::Future<Output = Result<T>>,
) -> crate::Result<T> {
    match tokio::time::timeout(timeout_value, fut).await {
        Ok(v) => v,
        Err(_) => Err(crate::Error::Timeout(name)),
    }
}

#[cfg(feature = "miri")]
pub(crate) async fn with_timeout<T>(
    _name: &'static str,
    _timeout_value: Duration,
    fut: impl std::future::Future<Output = Result<T>>,
) -> crate::Result<T> {
    fut.await
}
