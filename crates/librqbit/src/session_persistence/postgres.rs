use std::path::PathBuf;

use crate::{
    bitv::BitV, bitv_factory::BitVFactory, session::TorrentId, session::TorrentIdOrHash,
    torrent_state::ManagedTorrentHandle, type_aliases::BF,
};
use anyhow::Context;
use futures::{StreamExt, stream::BoxStream};
use librqbit_core::{Id20, Id32, spawn_utils::spawn};
use sqlx::{Pool, Postgres};
use tracing::debug_span;

use super::{SerializedTorrent, SessionPersistenceStore};

#[derive(Debug)]
pub struct PostgresSessionStorage {
    pool: Pool<Postgres>,
}

#[derive(sqlx::FromRow)]
struct TorrentsTableRecord {
    id: i32,
    info_hash: Vec<u8>,
    // NULL for v1 torrents and for rows written before BEP 52 identities existed.
    info_hash_v2: Option<Vec<u8>>,
    torrent_bytes: Vec<u8>,
    trackers: Vec<String>,
    web_seeds: Vec<String>,
    web_seeds_exclusive: bool,
    output_folder: String,
    only_files: Option<Vec<i32>>,
    is_paused: bool,
}

impl TorrentsTableRecord {
    fn into_serialized_torrent(self) -> Option<(TorrentId, SerializedTorrent)> {
        Some((
            self.id as TorrentId,
            SerializedTorrent {
                info_hash: Id20::from_bytes(&self.info_hash).ok()?,
                info_hash_v2: match self.info_hash_v2 {
                    Some(v2) => Some(Id32::from_bytes(&v2).ok()?),
                    None => None,
                },
                torrent_bytes: self.torrent_bytes.into(),
                trackers: self.trackers.into_iter().collect(),
                web_seeds: self.web_seeds,
                web_seeds_exclusive: self.web_seeds_exclusive,
                output_folder: PathBuf::from(self.output_folder),
                only_files: self
                    .only_files
                    .map(|v| v.into_iter().map(|v| v as usize).collect()),
                is_paused: self.is_paused,
                torrent_file_problem: None,
            },
        ))
    }
}

impl PostgresSessionStorage {
    pub async fn new(connection_string: &str) -> anyhow::Result<Self> {
        use sqlx::postgres::PgPoolOptions;

        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(connection_string)
            .await?;

        macro_rules! exec {
            ($q:expr) => {
                sqlx::query($q)
                    .execute(&pool)
                    .await
                    .context($q)
                    .context("error running query")?;
            };
        }

        exec!("CREATE SEQUENCE IF NOT EXISTS torrents_id AS integer;");

        exec!(
            "CREATE TABLE IF NOT EXISTS torrents (
          id INTEGER PRIMARY KEY DEFAULT nextval('torrents_id'),
          info_hash BYTEA NOT NULL,
          torrent_bytes BYTEA NOT NULL,
          trackers TEXT[] NOT NULL,
          output_folder TEXT NOT NULL,
          only_files INTEGER[],
          is_paused BOOLEAN NOT NULL
        )"
        );

        exec!("ALTER TABLE torrents ADD COLUMN IF NOT EXISTS have_bitfield BYTEA");
        // BEP 52: the full v2 info hash of v2 and hybrid torrents (`info_hash` stays the primary
        // 20-byte hash). Older rqbit ignores the column.
        exec!("ALTER TABLE torrents ADD COLUMN IF NOT EXISTS info_hash_v2 BYTEA");
        // BEP 19 web seeds of the torrent. Rows written before have none.
        exec!(
            "ALTER TABLE torrents ADD COLUMN IF NOT EXISTS web_seeds TEXT[] NOT NULL DEFAULT '{}'"
        );

        // Whether `web_seeds` is the whole list, or only what the torrent was given on top of
        // what its `.torrent` file lists. Rows written before are the latter: they stay as they
        // are until the list is first changed.
        exec!(
            "ALTER TABLE torrents ADD COLUMN IF NOT EXISTS web_seeds_exclusive BOOLEAN NOT NULL DEFAULT FALSE"
        );

        Ok(Self { pool })
    }

    /// Replaces the web seeds of a torrent with `web_seeds`, which is now the whole list.
    async fn update_web_seeds_row(
        &self,
        id: TorrentId,
        web_seeds: &[String],
    ) -> anyhow::Result<()> {
        sqlx::query("UPDATE torrents SET web_seeds = $1, web_seeds_exclusive = TRUE WHERE id = $2")
            .bind(web_seeds)
            .bind::<i32>(id.try_into()?)
            .execute(&self.pool)
            .await
            .context("error executing UPDATE torrents SET web_seeds")?;
        Ok(())
    }

    /// Inserts the torrent, or, when `id` already exists, replaces only its `.torrent` bytes
    /// (they change when a BEP 52 torrent fetches its missing piece layers).
    async fn store_row(&self, id: TorrentId, torrent: &SerializedTorrent) -> anyhow::Result<()> {
        let q = "INSERT INTO torrents (id, info_hash, info_hash_v2, torrent_bytes, trackers, output_folder, only_files, is_paused, web_seeds, web_seeds_exclusive)
        VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        ON CONFLICT(id) DO UPDATE SET torrent_bytes = EXCLUDED.torrent_bytes";
        sqlx::query(q)
            .bind::<i32>(id.try_into()?)
            .bind(&torrent.info_hash.0[..])
            .bind(torrent.info_hash_v2.map(|v2| v2.0.to_vec()))
            .bind(torrent.torrent_bytes.as_ref())
            .bind(torrent.trackers.iter().cloned().collect::<Vec<_>>())
            .bind(
                torrent
                    .output_folder
                    .to_str()
                    .context("output_folder")?
                    .to_owned(),
            )
            .bind(torrent.only_files.as_ref().map(|o| {
                o.iter()
                    .filter_map(|o| (*o).try_into().ok())
                    .collect::<Vec<i32>>()
            }))
            .bind(torrent.is_paused)
            .bind(&torrent.web_seeds)
            .bind(torrent.web_seeds_exclusive)
            .execute(&self.pool)
            .await
            .context("error executing INSERT INTO torrents")?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl SessionPersistenceStore for PostgresSessionStorage {
    async fn next_id(&self) -> anyhow::Result<TorrentId> {
        let (id,): (i32,) = sqlx::query_as("SELECT nextval('torrents_id')::int")
            .fetch_one(&self.pool)
            .await
            .context("error executing SELECT nextval")?;
        Ok(id as usize)
    }

    async fn store(&self, id: TorrentId, torrent: &ManagedTorrentHandle) -> anyhow::Result<()> {
        let torrent_bytes = torrent
            .metadata
            .load()
            .as_ref()
            .map(|i| i.torrent_bytes.clone())
            .unwrap_or_default();
        let row = SerializedTorrent {
            info_hash: torrent.info_hash(),
            info_hash_v2: torrent.info_hashes().v2(),
            torrent_bytes,
            trackers: torrent
                .shared()
                .trackers
                .iter()
                .map(|t| t.to_string())
                .collect(),
            web_seeds: torrent
                .shared()
                .web_seeds
                .urls()
                .iter()
                .map(|u| u.to_string())
                .collect(),
            // The list the torrent has is the whole list (unless it could not be restored, see
            // the JSON store).
            web_seeds_exclusive: torrent.metadata.load().is_some(),
            output_folder: torrent.shared().options.output_folder.clone(),
            only_files: torrent.only_files(),
            is_paused: torrent.is_paused_by_user(),
            torrent_file_problem: None,
        };
        self.store_row(id, &row).await
    }

    async fn delete(&self, id: TorrentId) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM torrents WHERE id = $1")
            .bind::<i32>(id.try_into()?)
            .execute(&self.pool)
            .await
            .context("error executing DELETE FROM torrents")?;
        Ok(())
    }

    async fn get(&self, id: TorrentId) -> anyhow::Result<SerializedTorrent> {
        let row = sqlx::query_as::<_, TorrentsTableRecord>("SELECT * FROM torrents WHERE id = $1")
            .bind::<i32>(id.try_into()?)
            .fetch_one(&self.pool)
            .await
            .context("error executing SELECT * FROM torrents")?;
        row.into_serialized_torrent()
            .context("bug")
            .map(|(_, st)| st)
    }

    async fn update_metadata(
        &self,
        id: TorrentId,
        torrent: &ManagedTorrentHandle,
    ) -> anyhow::Result<()> {
        sqlx::query("UPDATE torrents SET only_files = $1, is_paused = $2 WHERE id = $3")
            .bind(torrent.only_files().map(|v| {
                v.into_iter()
                    .filter_map(|f| f.try_into().ok())
                    .collect::<Vec<i32>>()
            }))
            .bind(torrent.is_paused_by_user())
            .bind::<i32>(id.try_into()?)
            .execute(&self.pool)
            .await
            .context("error executing UPDATE torrents")?;
        Ok(())
    }

    async fn update_web_seeds(
        &self,
        id: TorrentId,
        torrent: &ManagedTorrentHandle,
    ) -> anyhow::Result<()> {
        let web_seeds: Vec<String> = torrent
            .web_seeds()
            .iter()
            .map(|url| url.to_string())
            .collect();
        self.update_web_seeds_row(id, &web_seeds).await
    }

    async fn stream_all(
        &self,
    ) -> anyhow::Result<BoxStream<'_, anyhow::Result<(TorrentId, SerializedTorrent)>>> {
        let torrents = sqlx::query_as::<_, TorrentsTableRecord>("SELECT * FROM torrents")
            .fetch_all(&self.pool)
            .await
            .context("error executing SELECT * FROM torrents")?
            .into_iter()
            .filter_map(TorrentsTableRecord::into_serialized_torrent)
            .map(Ok);
        Ok(futures::stream::iter(torrents).boxed())
    }
}

struct PgBitfield {
    torrent_id: TorrentIdOrHash,
    inmem: BF,
    pool: Pool<Postgres>,
}

impl BitV for PgBitfield {
    fn as_slice(&self) -> &bitvec::prelude::BitSlice<u8, bitvec::prelude::Msb0> {
        self.inmem.as_bitslice()
    }

    fn as_slice_mut(&mut self) -> &mut bitvec::prelude::BitSlice<u8, bitvec::prelude::Msb0> {
        self.inmem.as_mut_bitslice()
    }

    fn into_dyn(self) -> Box<dyn BitV> {
        Box::new(self)
    }

    fn as_bytes(&self) -> &[u8] {
        self.inmem.as_raw_slice()
    }

    fn flush(&mut self, _flush_async: bool) -> anyhow::Result<()> {
        // TODO: make flush async, and don't spawn this, to avoid allocations and capture the result.
        spawn(
            debug_span!("pg_update_bitfield", id=?self.torrent_id),
            "pg_update_bitfield",
            {
                let hb = self.as_bytes().to_owned();
                let pool = self.pool.clone();
                let torrent_id = self.torrent_id;

                macro_rules! exec {
                    ($q:expr, $bf:expr, $id:expr) => {
                        sqlx::query($q)
                            .bind($bf)
                            .bind($id)
                            .execute(&pool)
                            .await
                            .context($q)
                            .context("error executing query")
                    };
                }

                async move {
                    match torrent_id {
                        TorrentIdOrHash::Id(id) => {
                            let id: i32 = id.try_into()?;
                            exec!(
                                "UPDATE torrents SET have_bitfield = $1 WHERE id = $2",
                                &hb,
                                id
                            )?;
                        }
                        TorrentIdOrHash::Hash(h) => {
                            exec!(
                                "UPDATE torrents SET have_bitfield = $1 WHERE info_hash = $2",
                                &hb,
                                &h.0[..]
                            )?;
                        }
                        TorrentIdOrHash::HashV2(h) => {
                            exec!(
                                "UPDATE torrents SET have_bitfield = $1 WHERE info_hash_v2 = $2",
                                &hb,
                                &h.0[..]
                            )?;
                        }
                    };
                    Ok::<_, anyhow::Error>(())
                }
            },
        );
        Ok(())
    }
}

#[async_trait::async_trait]
impl BitVFactory for PostgresSessionStorage {
    async fn load(&self, id: TorrentIdOrHash) -> anyhow::Result<Option<Box<dyn BitV>>> {
        #[derive(sqlx::FromRow)]
        struct HaveBitfield {
            have_bitfield: Option<Vec<u8>>,
        }

        macro_rules! exec {
            ($q:expr, $v:expr) => {
                sqlx::query_as($q)
                    .bind($v)
                    .fetch_one(&self.pool)
                    .await
                    .context($q)
                    .context("error executing query")?
            };
        }

        let hb: HaveBitfield = match id {
            TorrentIdOrHash::Id(id) => {
                let id: i32 = id.try_into()?;
                exec!("SELECT have_bitfield FROM torrents WHERE id = $1", id)
            }
            TorrentIdOrHash::Hash(h) => {
                exec!(
                    "SELECT have_bitfield FROM torrents WHERE info_hash = $1",
                    &h.0[..]
                )
            }
            TorrentIdOrHash::HashV2(h) => {
                exec!(
                    "SELECT have_bitfield FROM torrents WHERE info_hash_v2 = $1",
                    &h.0[..]
                )
            }
        };

        let hb = hb.have_bitfield;
        Ok(hb.map(|b| {
            PgBitfield {
                torrent_id: id,
                inmem: BF::from_boxed_slice(b.into_boxed_slice()),
                pool: self.pool.clone(),
            }
            .into_dyn()
        }))
    }

    async fn store_initial_check(
        &self,
        id: TorrentIdOrHash,
        b: BF,
    ) -> anyhow::Result<Box<dyn BitV>> {
        let mut bf = PgBitfield {
            torrent_id: id,
            inmem: b,
            pool: self.pool.clone(),
        };
        bf.flush(false)?;
        Ok(bf.into_dyn())
    }

    async fn clear(&self, id: TorrentIdOrHash) -> anyhow::Result<()> {
        macro_rules! exec {
            ($q:expr, $v:expr) => {
                sqlx::query($q)
                    .bind($v)
                    .execute(&self.pool)
                    .await
                    .context($q)
                    .context("error executing query")?
            };
        }

        match id {
            TorrentIdOrHash::Id(id) => {
                let id: i32 = id.try_into()?;
                exec!("UPDATE torrents SET have_bitfield = NULL WHERE id = $1", id);
            }
            TorrentIdOrHash::Hash(h) => {
                exec!(
                    "UPDATE torrents SET have_bitfield = NULL WHERE info_hash = $1",
                    &h.0[..]
                );
            }
            TorrentIdOrHash::HashV2(h) => {
                exec!(
                    "UPDATE torrents SET have_bitfield = NULL WHERE info_hash_v2 = $1",
                    &h.0[..]
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashSet,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    use bytes::Bytes;
    use futures::TryStreamExt;
    use sqlx::{Connection, PgConnection};

    use super::*;

    /// A server for these tests, e.g. `postgres://user@127.0.0.1:5432/postgres?sslmode=disable`.
    /// Every test creates and drops its own database on it, so the role needs `CREATEDB`.
    ///
    /// The tests fail when it is not set: they are only built with the `postgres` feature, and a
    /// test that passes without testing anything is worse than one that says what is missing.
    /// `devenv test` starts a server and sets this (see `devenv.nix`).
    const URL_ENV: &str = "RQBIT_TEST_POSTGRES_URL";

    static NEXT_DB: AtomicUsize = AtomicUsize::new(0);

    struct TestDb {
        server_url: String,
        /// The URL of this test's own database.
        url: String,
        name: String,
        storage: PostgresSessionStorage,
    }

    impl TestDb {
        async fn create() -> Self {
            let server_url = std::env::var(URL_ENV).unwrap_or_else(|_| {
                panic!(
                    "{URL_ENV} is not set. Run these tests with `devenv test`, or point it at a \
                     Postgres server that the role may create databases on"
                )
            });
            let name = format!(
                "rqbit_test_{}_{}",
                std::process::id(),
                NEXT_DB.fetch_add(1, Ordering::Relaxed)
            );
            let mut admin = PgConnection::connect(&server_url).await.unwrap();
            sqlx::query(&format!("CREATE DATABASE {name}"))
                .execute(&mut admin)
                .await
                .unwrap();
            let mut url = url::Url::parse(&server_url).unwrap();
            url.set_path(&format!("/{name}"));
            let storage = PostgresSessionStorage::new(url.as_str()).await.unwrap();
            Self {
                server_url,
                url: url.to_string(),
                name,
                storage,
            }
        }

        async fn drop_database(self) {
            self.storage.pool.close().await;
            let mut admin = PgConnection::connect(&self.server_url).await.unwrap();
            sqlx::query(&format!("DROP DATABASE {} WITH (FORCE)", self.name))
                .execute(&mut admin)
                .await
                .unwrap();
        }
    }

    fn id20(byte: u8) -> Id20 {
        Id20::from_bytes(&[byte; 20]).unwrap()
    }

    fn v1_torrent(byte: u8) -> SerializedTorrent {
        SerializedTorrent {
            info_hash: id20(byte),
            info_hash_v2: None,
            torrent_bytes: Bytes::from_static(b"original torrent bytes"),
            trackers: HashSet::from(["http://tracker.example/announce".to_owned()]),
            web_seeds: vec!["http://mirror.example/files/".to_owned()],
            web_seeds_exclusive: false,
            output_folder: PathBuf::from("/downloads/x"),
            only_files: Some(vec![0, 2]),
            is_paused: true,
            torrent_file_problem: None,
        }
    }

    fn hybrid_torrent(byte: u8) -> SerializedTorrent {
        SerializedTorrent {
            info_hash_v2: Some(Id32::from_bytes(&[byte; 32]).unwrap()),
            only_files: None,
            is_paused: false,
            ..v1_torrent(byte)
        }
    }

    fn assert_same(actual: &SerializedTorrent, expected: &SerializedTorrent) {
        assert_eq!(actual.info_hash, expected.info_hash);
        assert_eq!(actual.info_hash_v2, expected.info_hash_v2);
        assert_eq!(actual.torrent_bytes, expected.torrent_bytes);
        assert_eq!(actual.trackers, expected.trackers);
        assert_eq!(actual.web_seeds, expected.web_seeds);
        assert_eq!(actual.web_seeds_exclusive, expected.web_seeds_exclusive);
        assert_eq!(actual.output_folder, expected.output_folder);
        assert_eq!(actual.only_files, expected.only_files);
        assert_eq!(actual.is_paused, expected.is_paused);
    }

    async fn loaded_bitfield(
        storage: &PostgresSessionStorage,
        id: TorrentIdOrHash,
    ) -> Option<Vec<u8>> {
        let bitfield = storage.load(id).await.unwrap()?;
        Some(bitfield.as_bytes().to_vec())
    }

    /// The bitfield flush runs in a spawned task, so wait for the stored value to change.
    async fn wait_for_bitfield(
        storage: &PostgresSessionStorage,
        id: TorrentIdOrHash,
        expected: Option<Vec<u8>>,
    ) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while loaded_bitfield(storage, id).await != expected {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("bitfield never became {expected:?}"));
    }

    #[tokio::test]
    async fn stored_torrents_are_returned_by_get_and_stream_all() {
        let db = TestDb::create().await;
        let (v1, hybrid) = (v1_torrent(1), hybrid_torrent(2));
        db.storage.store_row(1, &v1).await.unwrap();
        db.storage.store_row(2, &hybrid).await.unwrap();

        assert_same(&db.storage.get(1).await.unwrap(), &v1);
        assert_same(&db.storage.get(2).await.unwrap(), &hybrid);

        let mut all: Vec<_> = db
            .storage
            .stream_all()
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();
        all.sort_by_key(|(id, _)| *id);
        assert_eq!(all.len(), 2);
        assert_eq!((all[0].0, all[1].0), (1, 2));
        assert_same(&all[0].1, &v1);
        assert_same(&all[1].1, &hybrid);
        db.drop_database().await;
    }

    /// A change of the web seeds replaces the whole list, to the empty one too, and makes the
    /// row say that the list is the whole list; nothing else of the row changes.
    #[tokio::test]
    async fn the_web_seeds_are_replaced_as_the_whole_list() {
        let db = TestDb::create().await;
        let original = v1_torrent(1);
        db.storage.store_row(1, &original).await.unwrap();
        db.storage.store_row(2, &v1_torrent(2)).await.unwrap();
        assert!(!db.storage.get(1).await.unwrap().web_seeds_exclusive);

        let two = vec![
            "http://one.example/files/".to_owned(),
            "http://two.example/files/".to_owned(),
        ];
        db.storage.update_web_seeds_row(1, &two).await.unwrap();
        let stored = db.storage.get(1).await.unwrap();
        assert_eq!(stored.web_seeds, two);
        assert!(stored.web_seeds_exclusive);
        let expected = SerializedTorrent {
            web_seeds: two,
            web_seeds_exclusive: true,
            ..original
        };
        assert_same(&stored, &expected);

        // Removing the last one is a change too, not "nothing stored".
        db.storage.update_web_seeds_row(1, &[]).await.unwrap();
        let stored = db.storage.get(1).await.unwrap();
        assert!(stored.web_seeds.is_empty());
        assert!(stored.web_seeds_exclusive);

        // The other torrent is as it was.
        assert_same(&db.storage.get(2).await.unwrap(), &v1_torrent(2));
        db.drop_database().await;
    }

    /// A row of a database that was made before the column existed keeps its list as it was
    /// (merged with the `.torrent` file's), until the list is first changed.
    #[tokio::test]
    async fn a_row_from_before_the_column_is_not_exclusive() {
        let db = TestDb::create().await;
        db.storage.store_row(1, &v1_torrent(1)).await.unwrap();
        sqlx::query("ALTER TABLE torrents DROP COLUMN web_seeds_exclusive")
            .execute(&db.storage.pool)
            .await
            .unwrap();
        db.storage.pool.close().await;

        // Opening the database adds the column, with every row as it was.
        let migrated = PostgresSessionStorage::new(&db.url).await.unwrap();
        let stored = migrated.get(1).await.unwrap();
        assert!(!stored.web_seeds_exclusive);
        assert_eq!(stored.web_seeds, v1_torrent(1).web_seeds);
        // And again: opening a migrated database is no error.
        PostgresSessionStorage::new(&db.url).await.unwrap();

        migrated.update_web_seeds_row(1, &[]).await.unwrap();
        assert!(migrated.get(1).await.unwrap().web_seeds_exclusive);
        migrated.pool.close().await;
        db.drop_database().await;
    }

    /// The whole way through a session on Postgres: web seeds are added and removed (one the
    /// `.torrent` lists among them), the session is stopped, and a new one on the same database
    /// has the changed list, not the file's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_changed_web_seed_list_survives_a_restart() {
        use crate::{AddTorrent, AddTorrentOptions, Session, SessionOptions};
        use crate::{SessionPersistenceConfig, session::TorrentIdOrHash};
        use librqbit_protocol_test_support::fixtures::TorrentFixture;

        let db = TestDb::create().await;
        let downloads = tempfile::TempDir::new().unwrap();
        let start = || async {
            let session = Session::new_with_opts(
                downloads.path().to_owned(),
                SessionOptions {
                    dht: None,
                    persistence: Some(SessionPersistenceConfig::Postgres {
                        connection_string: db.url.clone(),
                    }),
                    listen: None,
                    disable_trackers: true,
                    disable_local_service_discovery: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            session.wait_for_restore().await;
            session
        };
        let listed = "http://listed.example/files/";
        let added = "http://added.example/files/";
        let fixture = TorrentFixture::single_file("pg.bin", 9, 4 * 16384, 16384)
            .unwrap()
            .with_url_list(vec![listed.to_owned()]);

        let first = start().await;
        let handle = first
            .add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    paused: true,
                    disable_trackers: true,
                    ..Default::default()
                }),
            )
            .await
            .unwrap()
            .into_handle()
            .unwrap();
        let id = handle.id();
        assert!(handle.add_web_seed(added).await.unwrap());
        assert!(handle.remove_web_seed(listed).await.unwrap());
        first.stop().await;

        let second = start().await;
        let handle = second.get(TorrentIdOrHash::Id(id)).unwrap();
        let urls = |handle: &crate::ManagedTorrent| -> Vec<String> {
            handle.web_seeds().iter().map(ToString::to_string).collect()
        };
        assert_eq!(urls(&handle), [added]);
        assert!(handle.remove_web_seed(added).await.unwrap());
        second.stop().await;

        let third = start().await;
        let handle = third.get(TorrentIdOrHash::Id(id)).unwrap();
        assert!(urls(&handle).is_empty(), "{:?}", urls(&handle));
        third.stop().await;
        db.drop_database().await;
    }

    /// The pause that is stored is the user's: the two writes that carry it (the insert of a row
    /// that does not exist yet, and the update of the metadata) do not take the pause of the
    /// shutdown for it, and do take the user's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_stored_pause_is_the_users() {
        use crate::{AddTorrent, AddTorrentOptions, Session, SessionOptions};
        use librqbit_protocol_test_support::fixtures::TorrentFixture;

        let db = TestDb::create().await;
        let downloads = tempfile::TempDir::new().unwrap();
        let fixture = TorrentFixture::single_file("pg.bin", 3, 4 * 16384, 16384).unwrap();
        fixture.write_seed(downloads.path()).unwrap();
        let session = Session::new_with_opts(
            downloads.path().to_owned(),
            SessionOptions {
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
        let handle = session
            .add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    overwrite: true,
                    disable_trackers: true,
                    ..Default::default()
                }),
            )
            .await
            .unwrap()
            .into_handle()
            .unwrap();
        handle.wait_until_initialized().await.unwrap();
        let stored_pause = |id| {
            let db = &db;
            async move { db.storage.get(id).await.unwrap().is_paused }
        };
        let force_paused = |id: i32| {
            let db = &db;
            async move {
                sqlx::query("UPDATE torrents SET is_paused = TRUE WHERE id = $1")
                    .bind(id)
                    .execute(&db.storage.pool)
                    .await
                    .unwrap();
            }
        };

        // The session stops while the torrent runs.
        assert!(handle.pause_for_shutdown().unwrap());
        assert!(handle.is_paused());

        // A row that is inserted now: the torrent was not paused by the user.
        db.storage.store(5, &handle).await.unwrap();
        assert!(
            !stored_pause(5).await,
            "the insert took the shutdown for a pause"
        );

        // A row that says paused is brought back to what the user asked for.
        force_paused(5).await;
        assert!(stored_pause(5).await);
        db.storage.update_metadata(5, &handle).await.unwrap();
        assert!(
            !stored_pause(5).await,
            "the update took the shutdown for a pause"
        );

        // The user's pause is stored by both.
        handle.pause().unwrap();
        db.storage.update_metadata(5, &handle).await.unwrap();
        assert!(stored_pause(5).await);
        db.storage.delete(5).await.unwrap();
        db.storage.store(5, &handle).await.unwrap();
        assert!(stored_pause(5).await);

        session.stop().await;
        db.drop_database().await;
    }

    /// A restart brings back what the user left, on Postgres: see `tests::shutdown_persistence`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_restart_brings_back_what_the_user_left() {
        let dbs = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        let result = crate::tests::shutdown_persistence::all_scenarios(|| {
            let dbs = dbs.clone();
            async move {
                let db = TestDb::create().await;
                let store = crate::tests::shutdown_persistence::Store::Postgres(db.url.clone());
                dbs.lock().push(db);
                Ok(store)
            }
        })
        .await;
        let dbs = std::mem::take(&mut *dbs.lock());
        for db in dbs {
            db.drop_database().await;
        }
        result.unwrap();
    }

    #[tokio::test]
    async fn get_of_an_unknown_id_is_an_error() {
        let db = TestDb::create().await;
        assert!(db.storage.get(404).await.is_err());
        db.drop_database().await;
    }

    #[tokio::test]
    async fn storing_again_replaces_only_the_torrent_bytes() {
        let db = TestDb::create().await;
        let original = v1_torrent(1);
        db.storage.store_row(1, &original).await.unwrap();

        let updated = SerializedTorrent {
            torrent_bytes: Bytes::from_static(b"bytes with the fetched piece layers"),
            trackers: HashSet::new(),
            web_seeds: Vec::new(),
            only_files: None,
            is_paused: false,
            ..original.clone()
        };
        db.storage.store_row(1, &updated).await.unwrap();

        let expected = SerializedTorrent {
            torrent_bytes: updated.torrent_bytes.clone(),
            ..original
        };
        assert_same(&db.storage.get(1).await.unwrap(), &expected);
        db.drop_database().await;
    }

    #[tokio::test]
    async fn delete_removes_only_that_torrent() {
        let db = TestDb::create().await;
        db.storage.store_row(1, &v1_torrent(1)).await.unwrap();
        db.storage.store_row(2, &v1_torrent(2)).await.unwrap();
        db.storage.delete(1).await.unwrap();

        assert!(db.storage.get(1).await.is_err());
        assert_same(&db.storage.get(2).await.unwrap(), &v1_torrent(2));
        db.drop_database().await;
    }

    #[tokio::test]
    async fn next_id_never_repeats() {
        let db = TestDb::create().await;
        let first = db.storage.next_id().await.unwrap();
        let second = db.storage.next_id().await.unwrap();
        assert!(second > first);
        db.drop_database().await;
    }

    #[tokio::test]
    async fn bitfield_is_stored_loaded_by_each_identity_and_cleared() {
        let db = TestDb::create().await;
        let hybrid = hybrid_torrent(7);
        db.storage.store_row(1, &hybrid).await.unwrap();
        let by_id = TorrentIdOrHash::Id(1);
        let by_hash = TorrentIdOrHash::Hash(hybrid.info_hash);
        let by_hash_v2 = TorrentIdOrHash::HashV2(hybrid.info_hash_v2.unwrap());

        assert_eq!(loaded_bitfield(&db.storage, by_id).await, None);
        db.storage
            .store_initial_check(by_id, BF::from_boxed_slice(vec![0b1010_0000].into()))
            .await
            .unwrap();
        for id in [by_id, by_hash, by_hash_v2] {
            wait_for_bitfield(&db.storage, id, Some(vec![0b1010_0000])).await;
        }

        db.storage.clear(by_hash_v2).await.unwrap();
        for id in [by_id, by_hash, by_hash_v2] {
            assert_eq!(loaded_bitfield(&db.storage, id).await, None);
        }
        db.drop_database().await;
    }
}
