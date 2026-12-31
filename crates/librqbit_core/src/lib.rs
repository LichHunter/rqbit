pub mod compact_ip;
pub mod constants;
pub mod directories;
mod error;
pub mod hash_id;
pub mod info_hash;
pub mod lengths;
pub mod magnet;
#[cfg(any(feature = "sha1-ring", feature = "sha1-crypto-hash"))]
pub mod merkle;
pub mod path_safety;
pub mod peer_id;
pub mod peer_priority;
pub mod spawn_utils;
pub mod speed_estimator;
pub mod torrent_metainfo;
#[cfg(any(feature = "sha1-ring", feature = "sha1-crypto-hash"))]
pub mod torrent_metainfo_v2;
pub use hash_id::{Id20, Id32};
pub use info_hash::{InfoHashes, TorrentVersion};

pub use error::Error;
pub type Result<T> = std::result::Result<T, Error>;
