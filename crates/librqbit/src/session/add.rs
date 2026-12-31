use std::sync::Arc;

use anyhow::{Context, bail};
use bytes::Bytes;
use futures::{FutureExt, StreamExt, future::BoxFuture, stream::FuturesUnordered};
use itertools::Itertools;
use librqbit_core::{info_hash::InfoHashes, magnet::Magnet};
use tracing::{Instrument, debug_span};

use http::StatusCode;

use super::{
    AddTorrent, AddTorrentOptions, AddTorrentResponse, Session,
    magnet::resolve_magnet_peers,
    torrent_file::{ParsedTorrentFile, torrent_from_bytes, torrent_from_url},
};
use crate::{
    ApiError, CreateTorrentOptions,
    api_error::WithStatus,
    create_torrent,
    create_torrent_file::CreateTorrentResult,
    torrent_state::{ManagedTorrentHandle, TorrentMetadata},
};

/// What a torrent source (a magnet link, a `.torrent` file) tells about the torrent to add.
pub(super) struct InternalAddResult {
    pub info_hashes: InfoHashes,
    pub metadata: Option<TorrentMetadata>,
    pub trackers: Vec<url::Url>,
    pub tracker_tiers: Vec<Vec<url::Url>>,
    /// BEP 19 web seeds: the `url-list` of a `.torrent`.
    pub web_seeds: Vec<url::Url>,
    pub name: Option<String>,
    /// `opts.only_files` came from the magnet link's `so` (BEP 53), see
    /// [`super::magnet::magnet_select_only_to_file_indices`].
    pub only_files_from_magnet_so: bool,
}

fn is_magnet_source(url: &str) -> bool {
    url.starts_with("magnet:") || url.len() == 40 || url.len() == 64
}

fn parse_tracker(tracker: &[u8]) -> Option<url::Url> {
    std::str::from_utf8(tracker)
        .ok()
        .and_then(|tracker| url::Url::parse(tracker).ok())
}

/// The web seeds that the caller gave, as the raw entries that a `url-list` has.
fn given_web_seeds(opts: &AddTorrentOptions) -> impl Iterator<Item = &[u8]> {
    opts.web_seeds
        .iter()
        .flatten()
        .map(|web_seed| web_seed.as_bytes())
}

/// The web seeds that a source (the `url-list` of a `.torrent`, the `ws` of a magnet link) lists
/// and that count: none if the caller gave the whole list
/// ([`AddTorrentOptions::web_seeds_exclusive`]).
fn listed_web_seeds<'a>(
    opts: &AddTorrentOptions,
    listed: impl Iterator<Item = &'a [u8]>,
) -> impl Iterator<Item = &'a [u8]> {
    listed.filter(|_| !opts.web_seeds_exclusive)
}

/// The tracker tiers of a `.torrent`: its `announce-list`, or else its `announce`, plus the
/// custom trackers as a tier of their own.
fn tracker_tiers_of(
    torrent: &ParsedTorrentFile,
    custom_trackers: Option<&[String]>,
) -> Vec<Vec<url::Url>> {
    let mut tracker_tiers: Vec<Vec<url::Url>> =
        if torrent.top.announce_list.iter().flatten().next().is_some() {
            torrent
                .top
                .announce_list
                .iter()
                .map(|tier| {
                    return tier
                        .iter()
                        .filter_map(|tracker| parse_tracker(tracker.as_ref()))
                        .unique()
                        .collect();
                })
                .filter(|tier: &Vec<url::Url>| !tier.is_empty())
                .collect()
        } else {
            torrent
                .top
                .announce
                .as_ref()
                .and_then(|tracker| parse_tracker(tracker.as_ref()))
                .map(|tracker| vec![vec![tracker]])
                .unwrap_or_default()
        };
    if let Some(custom_trackers) = custom_trackers {
        // One that the file lists already is in its tier; it is not announced to twice.
        let custom: Vec<url::Url> = custom_trackers
            .iter()
            .filter_map(|tracker| url::Url::parse(tracker).ok())
            .filter(|tracker| {
                !tracker_tiers
                    .iter()
                    .flatten()
                    .any(|listed| listed == tracker)
            })
            .unique()
            .collect();
        if !custom.is_empty() {
            tracker_tiers.push(custom);
        }
    }
    tracker_tiers
}

impl Session {
    /// Add a torrent to the session.
    #[inline(never)]
    pub fn add_torrent<'a>(
        self: &'a Arc<Self>,
        add: AddTorrent<'a>,
        opts: Option<AddTorrentOptions>,
    ) -> BoxFuture<'a, anyhow::Result<AddTorrentResponse>> {
        async move {
            let mut opts = opts.unwrap_or_default();
            let add_res = match add {
                AddTorrent::Url(magnet) if is_magnet_source(&magnet) => {
                    self.add_result_from_magnet(&magnet, &mut opts).await?
                }
                other => self.add_result_from_torrent_file(other, &opts).await?,
            };

            self.add_torrent_internal(add_res, opts).await
        }
        .instrument(debug_span!(parent: self.rs(), "add_torrent"))
        .boxed()
    }

    async fn add_result_from_magnet(
        &self,
        magnet: &str,
        opts: &mut AddTorrentOptions,
    ) -> anyhow::Result<InternalAddResult> {
        let magnet = Magnet::parse(magnet).context("provided path is not a valid magnet URL")?;
        let info_hashes =
            InfoHashes::from_magnet(&magnet).context("magnet link didn't contain an infohash")?;
        let only_files_from_magnet_so = match magnet.get_select_only() {
            // Only overwrite opts.only_files if user didn't specify
            Some(so) if opts.only_files.is_none() => {
                opts.only_files = Some(so);
                true
            }
            _ => false,
        };

        // BEP 9 `x.pe`: direct peers for fetching metadata. They are treated exactly
        // like explicit `initial_peers`: used to resolve the magnet, and dropped by
        // `make_peer_rx` once the metadata turns out to be private.
        let magnet_peers =
            resolve_magnet_peers(magnet.peers, self.peer_dns_resolver.as_ref()).await;
        if !magnet_peers.is_empty() {
            let initial_peers = opts.initial_peers.get_or_insert_with(Vec::new);
            for peer in magnet_peers {
                if !initial_peers.contains(&peer) {
                    initial_peers.push(peer);
                }
            }
        }

        // BEP 19 `ws`: the link's own web seeds, then those the caller added (the same order as
        // for a `.torrent`: its `url-list`, then the caller's). The metadata that is found
        // later lists none, so these are all the torrent has; they are persisted with it.
        let web_seeds = crate::web_seed::parse_web_seeds(
            listed_web_seeds(
                opts,
                magnet.web_seeds.iter().map(|web_seed| web_seed.as_bytes()),
            )
            .chain(given_web_seeds(opts)),
        );

        let trackers: Vec<url::Url> = magnet
            .trackers
            .into_iter()
            .filter_map(|tracker| url::Url::parse(&tracker).ok())
            .collect();
        Ok(InternalAddResult {
            info_hashes,
            tracker_tiers: vec![trackers.clone()],
            trackers,
            web_seeds,
            metadata: None,
            name: magnet.name,
            only_files_from_magnet_so,
        })
    }

    async fn add_result_from_torrent_file(
        self: &Arc<Self>,
        add: AddTorrent<'_>,
        opts: &AddTorrentOptions,
    ) -> anyhow::Result<InternalAddResult> {
        let torrent = match add {
            AddTorrent::Url(url) if url.starts_with("http://") || url.starts_with("https://") => {
                torrent_from_url(&self.torrent_http, &url).await?
            }
            AddTorrent::Url(url) => {
                bail!(
                    "unsupported URL {:?}. Supporting magnet:, http:, and https",
                    url
                )
            }
            AddTorrent::TorrentFileBytes(bytes) => {
                torrent_from_bytes(bytes).context("error decoding torrent")?
            }
        };

        if !opts.list_only && !torrent.private() && !self.get_dht_nodes().is_empty() {
            self.spawn_metainfo_dht_bootstrap(&torrent);
        }

        let tracker_tiers = tracker_tiers_of(&torrent, opts.trackers.as_deref());
        let trackers = tracker_tiers.iter().flatten().cloned().unique().collect();
        // The file's own web seeds, then those the caller added.
        let web_seeds = crate::web_seed::parse_web_seeds(
            listed_web_seeds(opts, torrent.top.url_list.iter().map(|url| url.as_ref()))
                .chain(given_web_seeds(opts)),
        );

        let (metadata, info_hashes) = torrent.into_metadata()?;
        Ok(InternalAddResult {
            info_hashes,
            metadata: Some(metadata),
            trackers,
            tracker_tiers,
            web_seeds,
            name: None,
            only_files_from_magnet_so: false,
        })
    }

    /// Bootstrap the DHT nodes a `.torrent` lists (BEP 5 `nodes`), in the background.
    fn spawn_metainfo_dht_bootstrap(self: &Arc<Self>, torrent: &ParsedTorrentFile) {
        let nodes = torrent
            .top
            .nodes
            .iter()
            .map(|(host, port)| (String::from_utf8_lossy(host.as_ref()).into_owned(), *port))
            .collect::<Vec<_>>();
        let session = self.clone();
        self.spawn(
            debug_span!("metainfo_dht_bootstrap"),
            "metainfo_dht_bootstrap",
            async move {
                let mut requests = FuturesUnordered::new();
                for (host, port) in nodes {
                    requests.push(session.bootstrap_from_metainfo_node(host, port));
                }
                while requests.next().await.is_some() {}
                Ok(())
            },
        );
    }

    async fn bootstrap_from_metainfo_node(&self, host: String, port: u16) {
        let Ok(addresses) = tokio::net::lookup_host((host.as_str(), port)).await else {
            return;
        };
        for address in addresses.take(16) {
            let _ = self.bootstrap_dht_candidate(address).await;
        }
    }

    pub async fn create_and_serve_torrent(
        self: &Arc<Self>,
        path: &std::path::Path,
        opts: CreateTorrentOptions<'_>,
    ) -> Result<(CreateTorrentResult, ManagedTorrentHandle), ApiError> {
        if !path.exists() {
            return Err(ApiError::from((
                StatusCode::BAD_REQUEST,
                "path doesn't exist",
            )));
        }

        let torrent = create_torrent(path, opts, &self.spawner)
            .await
            .with_status(StatusCode::BAD_REQUEST)?;

        let bytes: Bytes = torrent.as_bytes()?;

        let handle = self
            .add_torrent(
                AddTorrent::TorrentFileBytes(bytes.clone()),
                Some(AddTorrentOptions {
                    paused: false,
                    overwrite: true,
                    output_folder: Some(
                        torrent
                            .output_folder
                            .to_str()
                            .context("invalid utf-8")?
                            .to_owned(),
                    ),
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .context("error adding to session")?;

        Ok((torrent, handle))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::needless_return)]

    use super::*;

    /// A v1 torrent with the given `announce` and nothing else.
    fn torrent_announcing(announce: &str) -> ParsedTorrentFile {
        let mut bytes = format!(
            "d8:announce{}:{announce}4:infod6:lengthi1e4:name1:a",
            announce.len()
        )
        .into_bytes();
        bytes.extend_from_slice(b"12:piece lengthi16384e6:pieces20:");
        bytes.extend_from_slice(&[0u8; 20]);
        bytes.extend_from_slice(b"ee");
        return torrent_from_bytes(bytes.into()).unwrap();
    }

    fn urls(tiers: &[Vec<url::Url>]) -> Vec<Vec<String>> {
        return tiers
            .iter()
            .map(|tier| tier.iter().map(|t| t.to_string()).collect())
            .collect();
    }

    #[test]
    fn a_custom_tracker_is_a_tier_of_its_own() {
        let torrent = torrent_announcing("http://a.example/announce");
        let tiers = tracker_tiers_of(&torrent, Some(&["http://b.example/announce".to_owned()]));
        assert_eq!(
            urls(&tiers),
            vec![
                vec!["http://a.example/announce"],
                vec!["http://b.example/announce"]
            ]
        );
    }

    #[test]
    fn a_custom_tracker_the_file_lists_is_not_added_again() {
        let torrent = torrent_announcing("http://a.example/announce");
        let custom = [
            "http://a.example/announce".to_owned(),
            "http://b.example/announce".to_owned(),
            "http://b.example/announce".to_owned(),
        ];
        let tiers = tracker_tiers_of(&torrent, Some(&custom));
        assert_eq!(
            urls(&tiers),
            vec![
                vec!["http://a.example/announce"],
                vec!["http://b.example/announce"]
            ]
        );
    }

    /// The `ws` of a magnet link with credentials is not a web seed (the credentials would be a
    /// secret that stats, messages and logs would have to hide: it is not accepted at all), and
    /// one with a token in its query is kept, as it is.
    #[tokio::test]
    async fn a_magnet_link_has_no_web_seed_with_credentials() {
        let dir = tempfile::TempDir::new().unwrap();
        let session = Session::new_with_opts(
            dir.path().to_owned(),
            crate::SessionOptions {
                dht: None,
                persistence: None,
                listen: None,
                disable_trackers: true,
                disable_local_service_discovery: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let magnet = format!(
            "magnet:?xt=urn:btih:00112233445566778899aabbccddeeff00112233&ws={}&ws={}&ws={}",
            urlencoding::encode("http://user:SECRET@magnet.example/a.bin"),
            urlencoding::encode("http://magnet.example/a.bin?token=KEPT"),
            urlencoding::encode("http://:SECRET@magnet.example/b.bin"),
        );
        let mut opts = AddTorrentOptions {
            web_seeds: Some(vec!["http://SECRET@option.example/c.bin".to_owned()]),
            ..Default::default()
        };
        let added = session
            .add_result_from_magnet(&magnet, &mut opts)
            .await
            .unwrap();
        assert_eq!(
            added
                .web_seeds
                .iter()
                .map(url::Url::to_string)
                .collect::<Vec<_>>(),
            ["http://magnet.example/a.bin?token=KEPT"]
        );
    }

    #[test]
    fn custom_trackers_that_are_all_listed_add_no_empty_tier() {
        let torrent = torrent_announcing("http://a.example/announce");
        let tiers = tracker_tiers_of(&torrent, Some(&["http://a.example/announce".to_owned()]));
        assert_eq!(urls(&tiers), vec![vec!["http://a.example/announce"]]);
    }
}
