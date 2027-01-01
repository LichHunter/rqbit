use std::{collections::HashSet, marker::PhantomData, net::SocketAddr, str::FromStr, sync::Arc};

use anyhow::Context;
use dht::{DhtStats, Id20};
use http::StatusCode;
use librqbit_core::{
    Id32,
    info_hash::{InfoHashes, TorrentVersion},
    torrent_metainfo::FileDetailsAttrs,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::UnboundedSender;

use crate::{
    WithStatus, WithStatusError,
    api_error::ApiError,
    session::{
        AddTorrent, AddTorrentOptions, AddTorrentResponse, ListOnlyResponse, Session, TorrentId,
    },
    session_stats::snapshot::SessionStatsSnapshot,
    torrent_state::{
        FileStream, ManagedTorrentHandle, TorrentMetadata,
        peer::stats::snapshot::{PeerStatsFilter, PeerStatsSnapshot},
    },
    type_aliases::BF,
    url_redact::redact_url,
};

#[cfg(feature = "tracing-subscriber-utils")]
use crate::tracing_subscriber_config_utils::LineBroadcast;
#[cfg(feature = "tracing-subscriber-utils")]
use futures::Stream;
#[cfg(feature = "tracing-subscriber-utils")]
use tokio_stream::wrappers::{BroadcastStream, errors::BroadcastStreamRecvError};

pub use crate::torrent_state::stats::{LiveStats, TorrentStats};

pub type Result<T> = std::result::Result<T, ApiError>;

/// Library API for use in different web frameworks.
/// Contains all methods you might want to expose with (de)serializable inputs/outputs.
#[derive(Clone)]
pub struct Api {
    session: Arc<Session>,
    rust_log_reload_tx: Option<UnboundedSender<String>>,
    #[cfg(feature = "tracing-subscriber-utils")]
    line_broadcast: Option<LineBroadcast>,
}

#[derive(Debug, Clone, Copy)]
pub enum TorrentIdOrHash {
    Id(TorrentId),
    /// A 20-byte info hash: matches a torrent's v1 hash or its truncated v2 hash.
    Hash(Id20),
    /// A full 32-byte (BEP 52) v2 info hash.
    HashV2(Id32),
}

impl Serialize for TorrentIdOrHash {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            TorrentIdOrHash::Id(id) => id.serialize(serializer),
            TorrentIdOrHash::Hash(h) => h.as_string().serialize(serializer),
            TorrentIdOrHash::HashV2(h) => h.as_string().serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for TorrentIdOrHash {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Default)]
        struct V<'de> {
            p: PhantomData<&'de ()>,
        }

        macro_rules! visit_int {
            ($v:expr) => {{
                let tid: TorrentId = $v.try_into().map_err(|e| E::custom(format!("{e:#}")))?;
                Ok(TorrentIdOrHash::from(tid))
            }};
        }

        impl<'de> serde::de::Visitor<'de> for V<'de> {
            type Value = TorrentIdOrHash;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("integer, 40 hex character info hash or 64 hex character v2 info hash")
            }

            fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                visit_int!(v)
            }

            fn visit_i128<E>(self, v: i128) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                visit_int!(v)
            }

            fn visit_u128<E>(self, v: u128) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                visit_int!(v)
            }

            fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                visit_int!(v)
            }

            fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                TorrentIdOrHash::parse(v).map_err(|e| {
                    E::custom(format!(
                        "expected integer, 40 hex character info hash or 64 hex character v2 info hash, couldn't parse string: {e:#}"
                    ))
                })
            }
        }

        deserializer.deserialize_any(V::default())
    }
}

impl std::fmt::Display for TorrentIdOrHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TorrentIdOrHash::Id(id) => write!(f, "{id}"),
            TorrentIdOrHash::Hash(h) => write!(f, "{h:?}"),
            TorrentIdOrHash::HashV2(h) => write!(f, "{h:?}"),
        }
    }
}

impl From<TorrentId> for TorrentIdOrHash {
    fn from(value: TorrentId) -> Self {
        TorrentIdOrHash::Id(value)
    }
}

impl From<Id20> for TorrentIdOrHash {
    fn from(value: Id20) -> Self {
        TorrentIdOrHash::Hash(value)
    }
}

impl From<Id32> for TorrentIdOrHash {
    fn from(value: Id32) -> Self {
        TorrentIdOrHash::HashV2(value)
    }
}

impl<'a> TryFrom<&'a str> for TorrentIdOrHash {
    type Error = anyhow::Error;

    fn try_from(value: &'a str) -> std::result::Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TorrentIdOrHash {
    /// Parse a torrent id (a number), a 40 character hex info hash (v1, or a truncated v2) or a
    /// 64 character hex v2 info hash.
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        if s.len() == 40 {
            let id = Id20::from_str(s)?;
            return Ok(id.into());
        }
        if s.len() == 64 {
            let id = Id32::from_str(s)?;
            return Ok(id.into());
        }
        let id: TorrentId = s.parse()?;
        Ok(id.into())
    }
}

#[derive(Deserialize, Default)]
pub struct ApiTorrentListOpts {
    #[serde(default)]
    pub with_stats: bool,
}

impl Api {
    pub fn new(
        session: Arc<Session>,
        rust_log_reload_tx: Option<UnboundedSender<String>>,
        #[cfg(feature = "tracing-subscriber-utils")] line_broadcast: Option<LineBroadcast>,
    ) -> Self {
        Self {
            session,
            rust_log_reload_tx,
            #[cfg(feature = "tracing-subscriber-utils")]
            line_broadcast,
        }
    }

    pub fn session(&self) -> &Arc<Session> {
        &self.session
    }

    pub fn mgr_handle(&self, idx: TorrentIdOrHash) -> Result<ManagedTorrentHandle> {
        self.session
            .get(idx)
            .ok_or(ApiError::torrent_not_found(idx))
    }

    pub fn api_torrent_list(&self) -> TorrentListResponse {
        self.api_torrent_list_ext(ApiTorrentListOpts { with_stats: false })
    }

    pub fn api_torrent_list_ext(&self, opts: ApiTorrentListOpts) -> TorrentListResponse {
        let items = self.session.with_torrents(|torrents| {
            torrents
                .map(|(id, mgr)| {
                    let total_pieces = mgr
                        .metadata
                        .load()
                        .as_ref()
                        .map(|m| m.lengths().total_pieces())
                        .unwrap_or(0);
                    let mut r = TorrentDetailsResponse {
                        id: Some(id),
                        info_hash: mgr.shared().info_hash.as_string(),
                        info_hash_v2: mgr.shared().info_hashes.v2().map(|h| h.as_string()),
                        version: mgr.version(),
                        name: mgr.name(),
                        output_folder: mgr
                            .shared()
                            .options
                            .output_folder
                            .to_string_lossy()
                            .into_owned(),
                        total_pieces,
                        v2_piece_layers_complete: None,
                        v2_verified: None,

                        // These will be filled in /details and /stats endpoints
                        files: None,
                        stats: None,
                    };
                    if opts.with_stats {
                        r.stats = Some(mgr.stats());
                    }
                    r
                })
                .collect()
        });
        TorrentListResponse { torrents: items }
    }

    pub fn api_torrent_details(&self, idx: TorrentIdOrHash) -> Result<TorrentDetailsResponse> {
        let handle = self.mgr_handle(idx)?;
        let info_hashes = handle.info_hashes();
        let only_files = handle.only_files();
        let output_folder = handle
            .shared()
            .options
            .output_folder
            .to_string_lossy()
            .into_owned()
            .to_string();
        make_torrent_details(
            Some(handle.id()),
            &info_hashes,
            handle.metadata.load().as_deref(),
            handle.name().as_deref(),
            only_files.as_deref(),
            output_folder,
        )
    }

    pub fn api_session_stats(&self) -> SessionStatsSnapshot {
        self.session().stats_snapshot()
    }

    pub fn torrent_file_mime_type(
        &self,
        idx: TorrentIdOrHash,
        file_idx: usize,
    ) -> Result<&'static str> {
        let handle = self.mgr_handle(idx)?;
        handle.with_metadata(|r| torrent_file_mime_type(&r.file_infos, file_idx))?
    }

    pub fn api_peer_stats(
        &self,
        idx: TorrentIdOrHash,
        filter: PeerStatsFilter,
    ) -> Result<PeerStatsSnapshot> {
        let handle = self.mgr_handle(idx)?;
        Ok(handle
            .live()
            .with_status_error(
                StatusCode::PRECONDITION_FAILED,
                crate::Error::TorrentIsNotLive,
            )?
            .per_peer_stats_snapshot(filter))
    }

    pub async fn api_torrent_action_pause(
        &self,
        idx: TorrentIdOrHash,
    ) -> Result<EmptyJsonResponse> {
        let handle = self.mgr_handle(idx)?;
        self.session()
            .pause(&handle)
            .await
            .with_status(StatusCode::BAD_REQUEST)?;
        Ok(Default::default())
    }

    pub async fn api_torrent_action_start(
        &self,
        idx: TorrentIdOrHash,
    ) -> Result<EmptyJsonResponse> {
        let handle = self.mgr_handle(idx)?;
        self.session
            .unpause(&handle)
            .await
            .with_status(StatusCode::BAD_REQUEST)?;
        Ok(Default::default())
    }

    pub async fn api_torrent_action_forget(
        &self,
        idx: TorrentIdOrHash,
    ) -> Result<EmptyJsonResponse> {
        self.session
            .delete(idx, false)
            .await
            .context("error forgetting torrent")?;
        Ok(Default::default())
    }

    pub async fn api_torrent_action_delete(
        &self,
        idx: TorrentIdOrHash,
    ) -> Result<EmptyJsonResponse> {
        self.session
            .delete(idx, true)
            .await
            .context("error deleting torrent with files")?;
        Ok(Default::default())
    }

    pub async fn api_torrent_action_update_only_files(
        &self,
        idx: TorrentIdOrHash,
        only_files: &HashSet<usize>,
    ) -> Result<EmptyJsonResponse> {
        let handle = self.mgr_handle(idx)?;
        self.session
            .update_only_files(&handle, only_files)
            .await
            .context("error updating only_files")?;
        Ok(Default::default())
    }

    /// The BEP 19 web seeds of the torrent.
    pub fn api_web_seeds(&self, idx: TorrentIdOrHash) -> Result<WebSeedsResponse> {
        let handle = self.mgr_handle(idx)?;
        Ok(WebSeedsResponse::of(&handle))
    }

    /// Adds a web seed to the torrent, which starts using it at once if it is live. Answers the
    /// stable id of the web seed, so it can be removed by id without ever holding its full URL.
    pub async fn api_add_web_seed(
        &self,
        idx: TorrentIdOrHash,
        url: &str,
    ) -> Result<AddWebSeedResponse> {
        let handle = self.mgr_handle(idx)?;
        let (added, id) = handle
            .add_web_seed_with_id(url)
            .await
            .map_err(ApiError::web_seed)?;
        Ok(AddWebSeedResponse {
            added,
            id,
            web_seeds: WebSeedsResponse::of(&handle).web_seeds,
        })
    }

    /// Removes a web seed by its stable id, which stops using it at once.
    pub async fn api_remove_web_seed(
        &self,
        idx: TorrentIdOrHash,
        id: usize,
    ) -> Result<RemoveWebSeedResponse> {
        let handle = self.mgr_handle(idx)?;
        let removed = handle
            .remove_web_seed_by_id(id)
            .await
            .map_err(ApiError::web_seed)?;
        Ok(RemoveWebSeedResponse {
            removed,
            web_seeds: WebSeedsResponse::of(&handle).web_seeds,
        })
    }

    pub fn api_set_rust_log(&self, new_value: String) -> Result<EmptyJsonResponse> {
        let tx = self
            .rust_log_reload_tx
            .as_ref()
            .context("rust_log_reload_tx was not set")?;
        tx.send(new_value)
            .context("noone is listening to RUST_LOG changes")?;
        Ok(Default::default())
    }

    #[cfg(feature = "tracing-subscriber-utils")]
    pub fn api_log_lines_stream(
        &self,
    ) -> Result<
        impl Stream<Item = std::result::Result<bytes::Bytes, BroadcastStreamRecvError>>
        + Send
        + Sync
        + 'static,
    > {
        Ok(self
            .line_broadcast
            .as_ref()
            .map(|sender| BroadcastStream::new(sender.subscribe()))
            .context("line_rx wasn't set")?)
    }

    pub async fn api_add_torrent(
        &self,
        add: AddTorrent<'_>,
        opts: Option<AddTorrentOptions>,
    ) -> Result<ApiAddTorrentResponse> {
        let response = match self
            .session
            .add_torrent(add, opts)
            .await
            .context("error adding torrent")
            .with_status(StatusCode::BAD_REQUEST)?
        {
            AddTorrentResponse::AlreadyManaged(id, handle) => {
                let details = make_torrent_details(
                    Some(id),
                    &handle.info_hashes(),
                    handle.metadata.load().as_deref(),
                    handle.name().as_deref(),
                    handle.only_files().as_deref(),
                    handle
                        .shared()
                        .options
                        .output_folder
                        .to_string_lossy()
                        .into_owned(),
                )
                .context("error making torrent details")?;
                ApiAddTorrentResponse {
                    id: Some(id),
                    details,
                    seen_peers: None,
                    output_folder: handle
                        .shared()
                        .options
                        .output_folder
                        .to_string_lossy()
                        .into_owned(),
                }
            }
            AddTorrentResponse::ListOnly(ListOnlyResponse {
                info_hashes,
                metadata,
                only_files,
                seen_peers,
                output_folder,
                ..
            }) => ApiAddTorrentResponse {
                id: None,
                output_folder: output_folder.to_string_lossy().into_owned(),
                seen_peers: Some(seen_peers),
                details: make_torrent_details(
                    None,
                    &info_hashes,
                    Some(&metadata),
                    None,
                    only_files.as_deref(),
                    output_folder.to_string_lossy().into_owned().to_string(),
                )
                .context("error making torrent details")?,
            },
            AddTorrentResponse::Added(id, handle) => {
                let details = make_torrent_details(
                    Some(id),
                    &handle.info_hashes(),
                    handle.metadata.load().as_deref(),
                    handle.name().as_deref(),
                    handle.only_files().as_deref(),
                    handle
                        .shared()
                        .options
                        .output_folder
                        .to_string_lossy()
                        .into_owned(),
                )
                .context("error making torrent details")?;
                ApiAddTorrentResponse {
                    id: Some(id),
                    details,
                    seen_peers: None,
                    output_folder: handle
                        .shared()
                        .options
                        .output_folder
                        .to_string_lossy()
                        .into_owned(),
                }
            }
        };
        Ok(response)
    }

    pub fn api_dht_stats(&self) -> Result<DhtStats> {
        self.session
            .get_dht()
            .as_ref()
            .map(|d| d.stats())
            .ok_or(ApiError::dht_disabled())
    }

    pub fn api_dht_table(&self) -> Result<impl Serialize + use<>> {
        let dht = self.session.get_dht().ok_or(ApiError::dht_disabled())?;
        Ok(dht.with_routing_tables(|v4, v6| {
            #[derive(Serialize)]
            struct Tables<T> {
                v4: T,
                v6: T,
            }
            Tables {
                v4: v4.clone(),
                v6: v6.clone(),
            }
        }))
    }

    pub fn api_stats_v0(&self, idx: TorrentIdOrHash) -> Result<LiveStats> {
        let mgr = self.mgr_handle(idx)?;
        let live = mgr.live().context("torrent not live")?;
        Ok(LiveStats::from(&*live))
    }

    pub fn api_stats_v1(&self, idx: TorrentIdOrHash) -> Result<TorrentStats> {
        let mgr = self.mgr_handle(idx)?;
        Ok(mgr.stats())
    }

    pub fn api_dump_haves(&self, idx: TorrentIdOrHash) -> Result<(BF, u32)> {
        let mgr = self.mgr_handle(idx)?;
        Ok(mgr.with_chunk_tracker(|chunks| {
            let bf = BF::from_bitslice(chunks.get_have_pieces().as_slice());
            let len = chunks.get_lengths().total_pieces();
            (bf, len)
        })?)
    }

    pub async fn api_stream(&self, idx: TorrentIdOrHash, file_id: usize) -> Result<FileStream> {
        let mgr = self.mgr_handle(idx)?;
        Ok(mgr.stream(file_id).await?)
    }
}

#[derive(Serialize)]
pub struct TorrentListResponse {
    pub torrents: Vec<TorrentDetailsResponse>,
}

#[derive(Serialize, Deserialize)]
pub struct TorrentDetailsResponseFile {
    pub name: String,
    pub components: Vec<String>,
    pub length: u64,
    pub included: bool,
    pub attributes: FileDetailsAttrs,
    /// The BEP 52 `pieces root` (hex) of the file, for the files of a validated v2 or hybrid
    /// torrent that have data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pieces_root: Option<String>,
}

#[derive(Default, Serialize)]
pub struct EmptyJsonResponse {}

/// One web seed as the API lists it: its stable id, and its URL with the secrets taken out (a
/// query string becomes `?[redacted]`, the fragment is gone). The full URL is never answered, so
/// a token in a signed URL does not leak to a client that only reads the list; remove by `id`.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct WebSeedEntry {
    pub id: usize,
    pub url: String,
}

/// The web seeds of a torrent, in the order they were added.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct WebSeedsResponse {
    pub web_seeds: Vec<WebSeedEntry>,
}

impl WebSeedsResponse {
    fn of(handle: &ManagedTorrentHandle) -> Self {
        Self {
            web_seeds: handle
                .web_seeds_with_ids()
                .into_iter()
                .map(|(id, url)| WebSeedEntry {
                    id,
                    url: redact_url(&url),
                })
                .collect(),
        }
    }
}

/// What adding a web seed did: `added` is false if the torrent had it already. `id` is the stable
/// id of the web seed (the existing one if it was already there), to remove it by later.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct AddWebSeedResponse {
    pub added: bool,
    pub id: usize,
    /// The web seeds of the torrent after the change.
    pub web_seeds: Vec<WebSeedEntry>,
}

/// What removing a web seed did: `removed` is false if the torrent did not have it.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct RemoveWebSeedResponse {
    pub removed: bool,
    /// The web seeds of the torrent after the change.
    pub web_seeds: Vec<WebSeedEntry>,
}

#[derive(Serialize, Deserialize)]
pub struct TorrentDetailsResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<usize>,
    /// The torrent's primary 20-byte info hash: the v1 hash if there is one, otherwise the
    /// truncated v2 hash.
    pub info_hash: String,
    /// The full BEP 52 (v2) info hash, for v2 and hybrid torrents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub info_hash_v2: Option<String>,
    /// Which BitTorrent versions the torrent's identity covers.
    #[serde(default)]
    pub version: TorrentVersion,
    pub name: Option<String>,
    pub output_folder: String,

    #[serde(default)]
    pub total_pieces: u32,

    /// For v2 and hybrid torrents: whether the torrent has the piece layer of every file that
    /// needs one. A `.torrent` may omit them and magnet metadata always does; the missing ones
    /// are fetched from peers, so this turns `true` while the torrent runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v2_piece_layers_complete: Option<bool>,

    /// For v2 and hybrid torrents: whether every piece is checked against the v2 hashes. `false`
    /// while a piece layer is missing: a hybrid goes by v1 for the files that lack one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v2_verified: Option<bool>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<TorrentDetailsResponseFile>>,
    #[serde(skip_serializing_if = "Option::is_none", skip_deserializing)]
    pub stats: Option<TorrentStats>,
}

#[derive(Serialize, Deserialize)]
pub struct ApiAddTorrentResponse {
    pub id: Option<usize>,
    pub details: TorrentDetailsResponse,
    pub output_folder: String,
    pub seen_peers: Option<Vec<SocketAddr>>,
}

fn make_torrent_details(
    id: Option<TorrentId>,
    info_hashes: &InfoHashes,
    metadata: Option<&TorrentMetadata>,
    name: Option<&str>,
    only_files: Option<&[usize]>,
    output_folder: String,
) -> Result<TorrentDetailsResponse> {
    // The v2 files are the listed files without the padding files, in the same order (a hybrid
    // is validated for that before it gets here, a v2-only torrent is made of them).
    let v2 = metadata.and_then(|m| m.v2.as_deref());
    let mut v2_files = v2.into_iter().flat_map(|v2| v2.files.iter());
    let files = match metadata {
        Some(metadata) => metadata
            .file_infos
            .iter()
            .enumerate()
            .map(|(idx, fi)| {
                let components = fi.path_components();
                let name = components.join("/");
                let included = only_files.map(|o| o.contains(&idx)).unwrap_or(true);
                let attributes = fi.attrs;
                let pieces_root = if attributes.padding {
                    None
                } else {
                    v2_files
                        .next()
                        .and_then(|f| f.pieces_root)
                        .map(|root| Id32::new(root).as_string())
                };
                TorrentDetailsResponseFile {
                    name,
                    components,
                    length: fi.len,
                    included,
                    attributes,
                    pieces_root,
                }
            })
            .collect(),
        None => Default::default(),
    };
    let total_pieces = metadata.map(|m| m.lengths().total_pieces()).unwrap_or(0);
    Ok(TorrentDetailsResponse {
        id,
        info_hash: info_hashes.primary().as_string(),
        info_hash_v2: info_hashes.v2().map(|h| h.as_string()),
        version: info_hashes.version(),
        name: name
            .map(|s| s.to_owned())
            .or_else(|| metadata.and_then(|m| m.name.clone())),
        files: Some(files),
        output_folder,
        total_pieces,
        v2_piece_layers_complete: metadata
            .and_then(|m| m.verifier.layers())
            .map(|layers| layers.is_complete()),
        v2_verified: metadata.and_then(|m| m.v2.is_some().then(|| m.verifier.verifies_v2())),
        stats: None,
    })
}

fn torrent_file_mime_type(
    file_infos: &[crate::file_info::FileInfo],
    file_idx: usize,
) -> Result<&'static str> {
    Ok(file_infos
        .get(file_idx)
        .and_then(|fi| {
            fi.relative_filename
                .file_name()
                .and_then(|s| mime_guess::from_path(s).first_raw())
        })
        .ok_or((
            StatusCode::INTERNAL_SERVER_ERROR,
            "cannot determine mime type for file",
        ))?)
}
