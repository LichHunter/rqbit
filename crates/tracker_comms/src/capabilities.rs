#![allow(clippy::needless_return)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::IpAddr,
    time::Duration,
};

use librqbit_core::hash_id::Id20;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScrapeStats {
    pub complete: u64,
    pub downloaded: u64,
    pub incomplete: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScrapeResponse {
    pub files: BTreeMap<Id20, ScrapeStats>,
    /// Requested hashes the tracker did not report (BEP 48 lets HTTP trackers
    /// omit torrents they do not know). Always empty for UDP, where a count
    /// mismatch is a protocol error.
    pub missing: BTreeSet<Id20>,
    pub min_request_interval: Option<Duration>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrackerRetry {
    After(Duration),
    Never,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrackerFailure {
    pub reason: String,
    pub retry: Option<TrackerRetry>,
}

impl fmt::Display for TrackerFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        return formatter.write_str("tracker returned a failure response");
    }
}

impl std::error::Error for TrackerFailure {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrackerExternalAddress {
    pub info_hash: Id20,
    pub tracker: url::Url,
    pub source: Option<IpAddr>,
    pub address: IpAddr,
}
