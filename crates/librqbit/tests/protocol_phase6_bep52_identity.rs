#![allow(clippy::needless_return)]

//! BEP 52 slice 1: versioned identity. A `.torrent` that declares `meta version` 2 next to the v1
//! fields is a hybrid: one info dict, two hashes. There is no v2 download support, so a v2-only
//! torrent (or a `btmh`-only magnet) is refused.

use std::{path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use librqbit::{
    AddTorrent, AddTorrentOptions, AddTorrentResponse, Api, ConnectionOptions,
    PeerConnectionOptions, Session, SessionOptions, SessionPersistenceConfig, api::TorrentIdOrHash,
};
use librqbit_core::{
    hash_id::{Id20, Id32},
    info_hash::{InfoHashes, TorrentVersion},
};
use librqbit_protocol_test_support::{
    content::deterministic_bytes,
    fixtures::TorrentFixture,
    peer::{PeerStep, ScriptedPeer, handshake, wire_message},
};
use sha1w::{ISha1, ISha256};
use tempfile::TempDir;
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(15);
const PIECE_LENGTH: usize = 16384;
const METADATA_PIECE_SIZE: usize = 16 * 1024;
const V2_ONLY_MESSAGE: &str = "v2-only torrents are not supported yet";

fn sha1(bytes: &[u8]) -> [u8; 20] {
    let mut digest = sha1w::Sha1::new();
    digest.update(bytes);
    return digest.finish();
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut digest = sha1w::Sha256::new();
    digest.update(bytes);
    return digest.finish();
}

/// The torrent bytes with `meta version` 2 replaced by `version`.
fn with_meta_version(torrent: &IdentityTorrent, version: u8) -> Vec<u8> {
    let from = b"12:meta versioni2e";
    let at = torrent
        .torrent
        .windows(from.len())
        .position(|w| w == from)
        .expect("torrent declares meta version 2");
    let mut out = torrent.torrent.clone();
    out[at + from.len() - 2] = b'0' + version;
    return out;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn newer_meta_version_without_v1_fields_is_refused_as_such() -> Result<()> {
    let session = TestSession::new().await?;
    let torrent = IdentityTorrent::new("v3-only.bin", 7, Kind::V2Only);
    let bytes = with_meta_version(&torrent, 3);
    let error = match session
        .add(AddTorrent::TorrentFileBytes(bytes.into()))
        .await
    {
        Ok(_) => anyhow::bail!("a meta version 3 torrent must be refused"),
        Err(error) => error,
    };
    let text = error_text(&error);
    assert!(text.contains("meta version 3"), "{text}");
    assert!(!text.contains(V2_ONLY_MESSAGE), "{text}");
    assert_eq!(session.torrent_count(), 0);
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn newer_meta_version_with_v1_fields_falls_back_to_v1() -> Result<()> {
    let session = TestSession::new().await?;
    let torrent = IdentityTorrent::new("v3-hybrid.bin", 8, Kind::Hybrid);
    let bytes = with_meta_version(&torrent, 3);
    let handle = session
        .add(AddTorrent::TorrentFileBytes(bytes.into()))
        .await?
        .into_handle()
        .context("torrent should be added")?;
    assert_eq!(handle.version(), TorrentVersion::V1);
    assert_eq!(handle.info_hashes().v2(), None);
    return Ok(());
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    V1,
    Hybrid,
    V2Only,
}

/// A single file torrent with a hand-built info dict (keys in bencode order).
struct IdentityTorrent {
    info: Vec<u8>,
    torrent: Vec<u8>,
}

impl IdentityTorrent {
    fn new(name: &str, seed: u64, kind: Kind) -> Self {
        let content = deterministic_bytes(seed, 3 * PIECE_LENGTH / 2);
        let mut info = b"d".to_vec();
        if kind != Kind::V1 {
            // `file tree` is declared, not validated, in this slice.
            info.extend_from_slice(
                format!(
                    "9:file treed{}:{name}d0:d6:lengthi{}eeee",
                    name.len(),
                    content.len()
                )
                .as_bytes(),
            );
        }
        info.extend_from_slice(format!("6:lengthi{}e", content.len()).as_bytes());
        if kind != Kind::V1 {
            info.extend_from_slice(b"12:meta versioni2e");
        }
        info.extend_from_slice(format!("4:name{}:{name}", name.len()).as_bytes());
        info.extend_from_slice(format!("12:piece lengthi{PIECE_LENGTH}e").as_bytes());
        if kind != Kind::V2Only {
            let pieces = content
                .chunks(PIECE_LENGTH)
                .flat_map(sha1)
                .collect::<Vec<u8>>();
            info.extend_from_slice(format!("6:pieces{}:", pieces.len()).as_bytes());
            info.extend_from_slice(&pieces);
        }
        info.push(b'e');

        let mut torrent = b"d4:info".to_vec();
        torrent.extend_from_slice(&info);
        torrent.push(b'e');
        return Self { info, torrent };
    }

    fn v1(&self) -> Id20 {
        return Id20::new(sha1(&self.info));
    }

    fn v2(&self) -> Id32 {
        return Id32::new(sha256(&self.info));
    }

    fn v1_hex(&self) -> String {
        return self.v1().as_string();
    }

    fn v2_hex(&self) -> String {
        return self.v2().as_string();
    }

    fn btmh_magnet(&self) -> String {
        return format!("magnet:?xt=urn:btmh:1220{}", self.v2_hex());
    }
}

struct TestSession {
    session: Arc<Session>,
    root: TempDir,
}

impl TestSession {
    async fn new() -> Result<Self> {
        return Self::with_persistence(TempDir::new()?, None).await;
    }

    async fn with_persistence(root: TempDir, persistence: Option<&Path>) -> Result<Self> {
        let session = timeout(
            DEADLINE,
            Session::new_with_opts(
                root.path().to_owned(),
                SessionOptions {
                    dht: None,
                    persistence: persistence.map(|folder| SessionPersistenceConfig::Json {
                        folder: Some(folder.to_owned()),
                    }),
                    disable_trackers: true,
                    disable_local_service_discovery: true,
                    ipv4_only: true,
                    listen: None,
                    connect: Some(ConnectionOptions {
                        enable_tcp: true,
                        peer_opts: Some(PeerConnectionOptions {
                            connect_timeout: Some(Duration::from_secs(3)),
                            read_write_timeout: Some(Duration::from_secs(5)),
                            keep_alive_interval: Some(Duration::from_secs(60)),
                            idle_timeout: None,
                        }),
                        ..Default::default()
                    }),
                    client_name_and_version: Some("b10-test".to_owned()),
                    ..Default::default()
                },
            ),
        )
        .await
        .context("session initialization timed out")??;
        return Ok(Self { session, root });
    }

    fn api(&self) -> Api {
        return Api::new(
            self.session.clone(),
            None,
            #[cfg(feature = "tracing-subscriber-utils")]
            None,
        );
    }

    async fn add(&self, add: AddTorrent<'_>) -> Result<AddTorrentResponse> {
        return self
            .session
            .add_torrent(
                add,
                Some(AddTorrentOptions {
                    paused: true,
                    overwrite: true,
                    disable_trackers: true,
                    ..Default::default()
                }),
            )
            .await;
    }

    async fn add_torrent(&self, torrent: &IdentityTorrent) -> Result<AddTorrentResponse> {
        return self
            .add(AddTorrent::from_bytes(torrent.torrent.clone()))
            .await;
    }

    fn torrent_count(&self) -> usize {
        return self.session.with_torrents(|torrents| torrents.count());
    }
}

impl Drop for TestSession {
    fn drop(&mut self) {
        self.session.cancellation_token().cancel();
        let _ = &self.root;
    }
}

fn error_text(error: &anyhow::Error) -> String {
    return format!("{error:#}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_torrent_reports_both_hashes_in_session_and_api() -> Result<()> {
    let session = TestSession::new().await?;
    let torrent = IdentityTorrent::new("hybrid-a.bin", 1, Kind::Hybrid);
    let api = session.api();

    let AddTorrentResponse::Added(id, handle) = session.add_torrent(&torrent).await? else {
        anyhow::bail!("expected the torrent to be added");
    };
    assert_eq!(handle.version(), TorrentVersion::Hybrid);
    assert_eq!(
        handle.info_hashes(),
        InfoHashes::hybrid(torrent.v1(), torrent.v2())
    );
    // The session key is still the v1 hash.
    assert_eq!(handle.info_hash(), torrent.v1());

    // Details API.
    let details = api.api_torrent_details(TorrentIdOrHash::Id(id))?;
    assert_eq!(details.info_hash, torrent.v1_hex());
    assert_eq!(details.info_hash_v2, Some(torrent.v2_hex()));
    assert_eq!(details.version, TorrentVersion::Hybrid);
    let json = serde_json::to_value(&details)?;
    assert_eq!(json["version"], "hybrid");
    assert_eq!(json["info_hash"], torrent.v1_hex());
    assert_eq!(json["info_hash_v2"], torrent.v2_hex());

    // List API.
    let list = api.api_torrent_list();
    assert_eq!(list.torrents.len(), 1);
    assert_eq!(list.torrents[0].info_hash, torrent.v1_hex());
    assert_eq!(list.torrents[0].info_hash_v2, Some(torrent.v2_hex()));
    assert_eq!(list.torrents[0].version, TorrentVersion::Hybrid);

    // The API takes either hash.
    for key in [torrent.v1_hex(), torrent.v2_hex(), id.to_string()] {
        let by_key = api.api_torrent_details(TorrentIdOrHash::parse(&key)?)?;
        assert_eq!(by_key.id, Some(id), "{key}");
    }

    // Listing a hybrid reports it too.
    let other = IdentityTorrent::new("hybrid-b.bin", 2, Kind::Hybrid);
    let response = api
        .api_add_torrent(
            AddTorrent::from_bytes(other.torrent.clone()),
            Some(AddTorrentOptions {
                list_only: true,
                ..Default::default()
            }),
        )
        .await?;
    assert_eq!(response.id, None);
    assert_eq!(response.details.info_hash, other.v1_hex());
    assert_eq!(response.details.info_hash_v2, Some(other.v2_hex()));
    assert_eq!(response.details.version, TorrentVersion::Hybrid);
    // list-only didn't add anything.
    assert_eq!(session.torrent_count(), 1);
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v1_torrent_is_v1_with_no_v2_hash() -> Result<()> {
    let session = TestSession::new().await?;
    let fixture = TorrentFixture::single_file("plain-v1.bin", 3, 40000, PIECE_LENGTH)?;
    let AddTorrentResponse::Added(id, handle) = session
        .add(AddTorrent::from_bytes(fixture.metainfo.clone()))
        .await?
    else {
        anyhow::bail!("expected the torrent to be added");
    };
    assert_eq!(handle.version(), TorrentVersion::V1);
    assert_eq!(
        handle.info_hashes(),
        InfoHashes::from_v1(Id20::new(fixture.info_hash))
    );

    let details = session.api().api_torrent_details(TorrentIdOrHash::Id(id))?;
    assert_eq!(details.info_hash, hex::encode(fixture.info_hash));
    assert_eq!(details.info_hash_v2, None);
    assert_eq!(details.version, TorrentVersion::V1);
    let json = serde_json::to_value(&details)?;
    assert_eq!(json["version"], "v1");
    assert!(json.get("info_hash_v2").is_none(), "{json}");

    // An older server's response (no `version`, no `info_hash_v2`) still deserializes.
    let mut old = json.clone();
    old.as_object_mut().unwrap().remove("version");
    let parsed: librqbit::api::TorrentDetailsResponse = serde_json::from_value(old)?;
    assert_eq!(parsed.version, TorrentVersion::V1);
    assert_eq!(parsed.info_hash_v2, None);
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_is_already_managed_by_any_of_its_identities() -> Result<()> {
    let session = TestSession::new().await?;
    let torrent = IdentityTorrent::new("hybrid-dupe.bin", 4, Kind::Hybrid);
    let AddTorrentResponse::Added(id, handle) = session.add_torrent(&torrent).await? else {
        anyhow::bail!("expected the torrent to be added");
    };

    let truncated = torrent.v2().truncate_for_dht().as_string();
    let again: Vec<(&str, AddTorrent<'_>)> = vec![
        (
            ".torrent file again",
            AddTorrent::from_bytes(torrent.torrent.clone()),
        ),
        (
            "btmh-only magnet",
            AddTorrent::from_url(torrent.btmh_magnet()),
        ),
        ("bare v2 hash", AddTorrent::from_url(torrent.v2_hex())),
        ("bare v1 hash", AddTorrent::from_url(torrent.v1_hex())),
        (
            "bare truncated v2 hash",
            AddTorrent::from_url(truncated.clone()),
        ),
        (
            "btih magnet",
            AddTorrent::from_url(format!("magnet:?xt=urn:btih:{}", torrent.v1_hex())),
        ),
        (
            "btih + btmh magnet",
            AddTorrent::from_url(format!(
                "magnet:?xt=urn:btih:{}&xt=urn:btmh:1220{}",
                torrent.v1_hex(),
                torrent.v2_hex()
            )),
        ),
    ];
    for (what, add) in again {
        match session.add(add).await.with_context(|| what.to_owned())? {
            AddTorrentResponse::AlreadyManaged(again_id, again_handle) => {
                assert_eq!(again_id, id, "{what}");
                assert!(Arc::ptr_eq(&again_handle, &handle), "{what}");
            }
            _ => anyhow::bail!("{what}: expected AlreadyManaged"),
        }
    }
    assert_eq!(session.torrent_count(), 1);

    // Lookups.
    let get = |key: TorrentIdOrHash| session.session.get(key);
    assert!(get(TorrentIdOrHash::Id(id)).is_some());
    assert!(get(TorrentIdOrHash::Hash(torrent.v1())).is_some());
    assert!(get(TorrentIdOrHash::Hash(torrent.v2().truncate_for_dht())).is_some());
    assert!(get(TorrentIdOrHash::HashV2(torrent.v2())).is_some());
    assert!(get(TorrentIdOrHash::Hash(Id20::new([7; 20]))).is_none());
    assert!(get(TorrentIdOrHash::HashV2(Id32::new([7; 32]))).is_none());

    // Deleting by the v2 hash works.
    session
        .session
        .delete(TorrentIdOrHash::HashV2(torrent.v2()), false)
        .await?;
    assert_eq!(session.torrent_count(), 0);
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn btmh_only_magnet_is_refused_when_unmanaged() -> Result<()> {
    let session = TestSession::new().await?;
    let torrent = IdentityTorrent::new("hybrid-unmanaged.bin", 5, Kind::Hybrid);
    for add in [
        AddTorrent::from_url(torrent.btmh_magnet()),
        AddTorrent::from_url(torrent.v2_hex()),
    ] {
        let error = match session.add(add).await {
            Ok(_) => anyhow::bail!("a btmh-only magnet must be refused"),
            Err(error) => error,
        };
        let text = error_text(&error);
        assert!(text.contains(V2_ONLY_MESSAGE), "{text}");
        assert!(text.contains("btmh"), "{text}");
    }
    assert_eq!(session.torrent_count(), 0);
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_only_torrent_file_is_refused() -> Result<()> {
    let session = TestSession::new().await?;
    let torrent = IdentityTorrent::new("v2-only.bin", 6, Kind::V2Only);
    let error = match session.add_torrent(&torrent).await {
        Ok(_) => anyhow::bail!("a v2-only torrent must be refused"),
        Err(error) => error,
    };
    let text = error_text(&error);
    assert!(text.contains(V2_ONLY_MESSAGE), "{text}");
    assert_eq!(session.torrent_count(), 0);
    return Ok(());
}

fn extended_message(message_id: u8, payload: &[u8]) -> Vec<u8> {
    let mut message = vec![message_id];
    message.extend_from_slice(payload);
    return wire_message(20, &message);
}

/// A peer that serves `info` over ut_metadata, for a connection that asks for `v1`.
fn metadata_peer(v1: Id20, info: &[u8]) -> Result<ScriptedPeer> {
    ensure!(
        info.len() <= METADATA_PIECE_SIZE,
        "one metadata piece is enough"
    );
    let message_id = 37u8;
    let mapping = format!("d1:md11:ut_metadatai{message_id}eee");
    let mut data = format!("d8:msg_typei1e5:piecei0e10:total_sizei{}ee", info.len()).into_bytes();
    data.extend_from_slice(info);
    let script = vec![
        PeerStep::ExpectHandshake { info_hash: v1.0 },
        PeerStep::Send(handshake(v1.0, [0x42; 20], [0, 0, 0, 0, 0, 0x10, 0, 0])),
        PeerStep::Expect(extended_message(
            0,
            b"d1:md11:ut_metadatai3e6:ut_pexi1ee1:v8:b10-test6:yourip4:\x7f\x00\x00\x01e",
        )),
        PeerStep::Expect(wire_message(1, &[])),
        PeerStep::Send(extended_message(0, mapping.as_bytes())),
        PeerStep::Send(extended_message(
            0,
            format!("d13:metadata_sizei{}ee", info.len()).as_bytes(),
        )),
        PeerStep::Expect(wire_message(1, &[])),
        PeerStep::Expect(wire_message(2, &[])),
        PeerStep::Expect(extended_message(message_id, b"d8:msg_typei0e5:piecei0ee")),
        PeerStep::Send(extended_message(3, &data)),
        PeerStep::Barrier("complete".to_owned()),
    ];
    return ScriptedPeer::bind(script, DEADLINE);
}

/// Resolve a magnet by fetching `info` from a scripted peer (list only).
async fn resolve_magnet(
    session: &TestSession,
    magnet: String,
    v1: Id20,
    info: &[u8],
) -> Result<AddTorrentResponse> {
    let peer = metadata_peer(v1, info)?;
    let result = timeout(
        DEADLINE,
        session.session.add_torrent(
            AddTorrent::from_url(magnet),
            Some(AddTorrentOptions {
                initial_peers: Some(vec![peer.address()]),
                list_only: true,
                disable_trackers: true,
                ..Default::default()
            }),
        ),
    )
    .await
    .context("magnet resolution timed out")?;
    peer.release("complete").await?;
    return result;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn btih_magnet_learns_the_v2_hash_of_a_hybrid() -> Result<()> {
    let session = TestSession::new().await?;
    let torrent = IdentityTorrent::new("hybrid-magnet.bin", 7, Kind::Hybrid);
    let magnet = format!("magnet:?xt=urn:btih:{}", torrent.v1_hex());
    let AddTorrentResponse::ListOnly(response) =
        resolve_magnet(&session, magnet, torrent.v1(), &torrent.info).await?
    else {
        anyhow::bail!("expected a list-only response");
    };
    assert_eq!(response.info_hash, torrent.v1());
    assert_eq!(
        response.info_hashes,
        InfoHashes::hybrid(torrent.v1(), torrent.v2())
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn btih_and_btmh_magnet_accepts_matching_metadata() -> Result<()> {
    let session = TestSession::new().await?;
    let torrent = IdentityTorrent::new("hybrid-both.bin", 8, Kind::Hybrid);
    let magnet = format!(
        "magnet:?xt=urn:btih:{}&xt=urn:btmh:1220{}",
        torrent.v1_hex(),
        torrent.v2_hex()
    );
    let AddTorrentResponse::ListOnly(response) =
        resolve_magnet(&session, magnet, torrent.v1(), &torrent.info).await?
    else {
        anyhow::bail!("expected a list-only response");
    };
    assert_eq!(
        response.info_hashes,
        InfoHashes::hybrid(torrent.v1(), torrent.v2())
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn btih_and_btmh_magnet_rejects_metadata_that_does_not_match_the_btmh() -> Result<()> {
    let session = TestSession::new().await?;
    let torrent = IdentityTorrent::new("hybrid-wrong-btmh.bin", 9, Kind::Hybrid);
    let wrong_btmh = hex::encode([0xab; 32]);
    let magnet = format!(
        "magnet:?xt=urn:btih:{}&xt=urn:btmh:1220{wrong_btmh}",
        torrent.v1_hex()
    );
    let error = match resolve_magnet(&session, magnet, torrent.v1(), &torrent.info).await {
        Ok(_) => anyhow::bail!("metadata that doesn't match the btmh must be rejected"),
        Err(error) => error,
    };
    let text = error_text(&error);
    assert!(text.contains("doesn't match the magnet link"), "{text}");
    assert!(text.contains("btmh"), "{text}");
    assert_eq!(session.torrent_count(), 0);
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn btmh_is_ignored_when_the_metadata_does_not_declare_v2() -> Result<()> {
    let session = TestSession::new().await?;
    let torrent = IdentityTorrent::new("plain-v1-magnet.bin", 10, Kind::V1);
    let magnet = format!(
        "magnet:?xt=urn:btih:{}&xt=urn:btmh:1220{}",
        torrent.v1_hex(),
        hex::encode([0xcd; 32])
    );
    let AddTorrentResponse::ListOnly(response) =
        resolve_magnet(&session, magnet, torrent.v1(), &torrent.info).await?
    else {
        anyhow::bail!("expected a list-only response");
    };
    assert_eq!(response.info_hashes, InfoHashes::from_v1(torrent.v1()));
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_identity_survives_a_session_restart() -> Result<()> {
    let root = TempDir::new()?;
    let persistence = TempDir::new()?;
    let persistence_path = persistence.path().to_owned();
    let torrent = IdentityTorrent::new("hybrid-restart.bin", 11, Kind::Hybrid);
    let v1_only = TorrentFixture::single_file("v1-restart.bin", 12, 40000, PIECE_LENGTH)?;

    {
        let session = TestSession::with_persistence(root, Some(&persistence_path)).await?;
        session.add_torrent(&torrent).await?;
        session
            .add(AddTorrent::from_bytes(v1_only.metainfo.clone()))
            .await?;
        assert_eq!(session.torrent_count(), 2);
        session.session.stop().await;
    }

    // The JSON database has the v2 hash for the hybrid only.
    let database = std::fs::read_to_string(persistence_path.join("session.json"))?;
    let database: serde_json::Value = serde_json::from_str(&database)?;
    let entries = database["torrents"].as_object().context("torrents")?;
    let mut with_v2 = 0;
    for entry in entries.values() {
        match entry.get("info_hash_v2") {
            Some(v2) => {
                with_v2 += 1;
                assert_eq!(v2, &serde_json::Value::from(torrent.v2_hex()));
                assert_eq!(entry["info_hash"], torrent.v1_hex());
            }
            None => assert_eq!(entry["info_hash"], hex::encode(v1_only.info_hash)),
        }
    }
    assert_eq!(with_v2, 1);
    // Files are keyed by the primary hash, as before.
    assert!(
        persistence_path
            .join(format!("{}.torrent", torrent.v1_hex()))
            .exists()
    );

    // A new session restores both, with their versions.
    let session = TestSession::with_persistence(TempDir::new()?, Some(&persistence_path)).await?;
    timeout(DEADLINE, async {
        while session.torrent_count() < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("session didn't restore the torrents")?;
    let hybrid = session
        .session
        .get(TorrentIdOrHash::HashV2(torrent.v2()))
        .context("hybrid not restored")?;
    assert_eq!(hybrid.version(), TorrentVersion::Hybrid);
    assert_eq!(
        hybrid.info_hashes(),
        InfoHashes::hybrid(torrent.v1(), torrent.v2())
    );
    let plain = session
        .session
        .get(TorrentIdOrHash::Hash(Id20::new(v1_only.info_hash)))
        .context("v1 torrent not restored")?;
    assert_eq!(plain.version(), TorrentVersion::V1);
    return Ok(());
}
