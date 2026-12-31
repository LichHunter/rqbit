//! Web seeds (`url-list`) of created torrents: what is written, in which form, what is refused,
//! and that none of it touches the info dict.

use std::path::Path;

use bencode::canonical::check_canonical;
use buffers::ByteBuf;
use librqbit_core::{
    info_hash::TorrentVersion,
    torrent_metainfo::{TorrentTopLevel, torrent_from_bytes},
};
use tempfile::TempDir;

use super::{content, create};
use crate::spawn_utils::BlockingSpawner;
use crate::{CreateTorrentError, CreateTorrentOptions, WebSeedRule, create_torrent};

const VERSIONS: [TorrentVersion; 3] = [
    TorrentVersion::V1,
    TorrentVersion::V2,
    TorrentVersion::Hybrid,
];
const PIECE_LENGTH: u32 = 16384;

/// A folder of two files in a sub folder, one of which spans pieces.
fn folder() -> TempDir {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    std::fs::write(dir.path().join("a.bin"), content(40_000, 1)).unwrap();
    std::fs::write(dir.path().join("sub/b.bin"), content(5_000, 2)).unwrap();
    dir
}

/// A single file with a few pieces.
fn single_file() -> (TempDir, std::path::PathBuf) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("single.bin");
    std::fs::write(&path, content(50_000, 3)).unwrap();
    (dir, path)
}

fn urls(urls: &[&str]) -> Vec<String> {
    urls.iter().map(|url| (*url).to_owned()).collect()
}

async fn create_at(
    path: &Path,
    version: TorrentVersion,
    web_seeds: Vec<String>,
    trackers: Vec<String>,
) -> crate::CreateTorrentResult {
    create(path, PIECE_LENGTH, |options| {
        options.version = version;
        options.web_seeds = web_seeds;
        options.trackers = trackers;
    })
    .await
}

/// The bencoding of a `url-list` that is the byte string `url`.
fn string_form(url: &str) -> Vec<u8> {
    format!("8:url-list{}:{url}", url.len()).into_bytes()
}

/// The bencoding of a `url-list` that is a list.
fn list_form(urls: &[&str]) -> Vec<u8> {
    let mut out = b"8:url-listl".to_vec();
    for url in urls {
        out.extend_from_slice(format!("{}:{url}", url.len()).as_bytes());
    }
    out.push(b'e');
    out
}

fn top_level(bytes: &[u8]) -> TorrentTopLevel<ByteBuf<'_>> {
    bencode::from_bytes(bytes).unwrap()
}

fn listed(bytes: &[u8]) -> Vec<String> {
    top_level(bytes)
        .url_list
        .iter()
        .map(|url| String::from_utf8(url.as_ref().to_vec()).unwrap())
        .collect()
}

#[tokio::test]
async fn one_web_seed_is_a_byte_string_several_are_a_list_none_is_no_key() {
    let dir = folder();
    for version in VERSIONS {
        let none = create_at(dir.path(), version, vec![], vec![]).await;
        let none = none.as_bytes().unwrap();
        assert!(
            !none.windows(8).any(|window| window == b"url-list"),
            "{version:?}: a url-list without web seeds"
        );
        assert!(listed(&none).is_empty());

        let one = create_at(
            dir.path(),
            version,
            urls(&["http://mirror.example/pub/"]),
            vec![],
        )
        .await
        .as_bytes()
        .unwrap();
        let expected = string_form("http://mirror.example/pub/");
        assert!(
            one.ends_with(&[expected.clone(), b"e".to_vec()].concat()),
            "{version:?}: {:?}",
            String::from_utf8_lossy(&one[one.len().saturating_sub(80)..])
        );
        assert_eq!(listed(&one), ["http://mirror.example/pub/"]);

        let two = create_at(
            dir.path(),
            version,
            urls(&["http://mirror.example/pub/", "https://other.example/"]),
            vec![],
        )
        .await
        .as_bytes()
        .unwrap();
        let expected = list_form(&["http://mirror.example/pub/", "https://other.example/"]);
        assert!(
            two.ends_with(&[expected, b"e".to_vec()].concat()),
            "{version:?}: {:?}",
            String::from_utf8_lossy(&two[two.len().saturating_sub(100)..])
        );
        assert_eq!(
            listed(&two),
            ["http://mirror.example/pub/", "https://other.example/"]
        );
    }
}

/// The `url-list` sits after everything else: the torrent with web seeds is the torrent
/// without them with the key added, and the info dict and the hashes are the same.
#[tokio::test]
async fn web_seeds_leave_the_info_dict_and_the_info_hashes_alone() {
    let folder = folder();
    let (_single_dir, single) = single_file();
    for version in VERSIONS {
        for path in [folder.path(), single.as_path()] {
            for trackers in [vec![], urls(&["http://tracker.example/announce"])] {
                let plain = create_at(path, version, vec![], trackers.clone()).await;
                for web_seeds in [
                    urls(&["http://mirror.example/"]),
                    urls(&["http://mirror.example/a/", "https://mirror.example/b/"]),
                ] {
                    let seeded =
                        create_at(path, version, web_seeds.clone(), trackers.clone()).await;
                    let context = format!("{version:?} {path:?} {trackers:?} {web_seeds:?}");
                    assert_eq!(plain.info_hashes(), seeded.info_hashes(), "{context}");
                    assert_eq!(plain.info_hash(), seeded.info_hash(), "{context}");
                    assert_eq!(
                        plain.as_info().info.raw_bytes,
                        seeded.as_info().info.raw_bytes,
                        "{context}"
                    );
                    assert_eq!(
                        plain.as_magnet().to_string(),
                        seeded.as_magnet().to_string(),
                        "{context}"
                    );

                    let plain_bytes = plain.as_bytes().unwrap();
                    let seeded_bytes = seeded.as_bytes().unwrap();
                    check_canonical(&plain_bytes, 16).expect("a torrent without web seeds");
                    check_canonical(&seeded_bytes, 16).expect("a torrent with web seeds");
                    // Same bytes, with the key before the closing `e`.
                    let (body, end) = plain_bytes.split_at(plain_bytes.len() - 1);
                    assert_eq!(end, b"e");
                    assert!(seeded_bytes.starts_with(body), "{context}");
                    let key: Vec<u8> = match web_seeds.as_slice() {
                        [one] => string_form(one),
                        many => list_form(&many.iter().map(String::as_str).collect::<Vec<_>>()),
                    };
                    assert_eq!(
                        &seeded_bytes[body.len()..],
                        &[key, b"e".to_vec()].concat()[..],
                        "{context}"
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn the_torrent_reads_back_with_the_same_web_seeds_and_info_hash() {
    let folder = folder();
    let (_single_dir, single) = single_file();
    for version in VERSIONS {
        for path in [folder.path(), single.as_path()] {
            for web_seeds in [
                urls(&["http://mirror.example/pub/"]),
                urls(&["http://one.example/", "https://two.example:8443/x/y/"]),
            ] {
                let created = create_at(path, version, web_seeds.clone(), vec![]).await;
                let bytes = created.as_bytes().unwrap();
                assert_eq!(listed(&bytes), web_seeds, "{version:?} {path:?}");
                if version != TorrentVersion::V2 {
                    let parsed = torrent_from_bytes(&bytes).unwrap();
                    assert_eq!(parsed.info_hash, created.info_hash());
                    let from_v1: Vec<String> = parsed
                        .url_list
                        .iter()
                        .map(|url| String::from_utf8(url.as_ref().to_vec()).unwrap())
                        .collect();
                    assert_eq!(from_v1, web_seeds, "{version:?} {path:?}");
                }
                // What the downloader makes of the same entries.
                assert_eq!(
                    crate::web_seed::parse_web_seeds(
                        top_level(&bytes).url_list.iter().map(|url| url.as_ref())
                    )
                    .iter()
                    .map(url::Url::as_str)
                    .collect::<Vec<_>>(),
                    web_seeds
                );
            }
        }
    }
}

/// A torrent without trackers has no `announce-list` (not one with an empty tier), and with
/// them it has one tier.
#[tokio::test]
async fn trackers_and_web_seeds_are_written_together() {
    let dir = folder();
    for version in VERSIONS {
        let without = create_at(
            dir.path(),
            version,
            urls(&["http://mirror.example/"]),
            vec![],
        )
        .await
        .as_bytes()
        .unwrap();
        assert!(
            !without.windows(13).any(|w| w == b"announce-list"),
            "{version:?}"
        );
        check_canonical(&without, 16).unwrap();

        let with = create_at(
            dir.path(),
            version,
            urls(&["http://mirror.example/"]),
            urls(&["http://t1.example/announce", "udp://t2.example:80"]),
        )
        .await;
        let bytes = with.as_bytes().unwrap();
        check_canonical(&bytes, 16).unwrap();
        assert!(bytes.starts_with(
            b"d13:announce-listll26:http://t1.example/announce19:udp://t2.example:80ee"
        ));
        let top = top_level(&bytes);
        assert_eq!(top.announce_list.len(), 1);
        assert_eq!(top.announce_list[0].len(), 2);
        assert_eq!(listed(&bytes), ["http://mirror.example/"]);
        assert_eq!(
            with.as_magnet().to_string().matches("tr=").count(),
            2,
            "{version:?}"
        );
    }
}

#[tokio::test]
async fn urls_are_written_normalized_without_fragment_and_once() {
    let (_dir, path) = single_file();
    let created = create_at(
        &path,
        TorrentVersion::V1,
        urls(&[
            "http://mirror.example/files/#section",
            "http://mirror.example",
            "http://mirror.example/files/",
            "  https://Other.EXAMPLE:443/a b/  ",
            "http://mirror.example/",
        ]),
        vec![],
    )
    .await;
    assert_eq!(
        listed(&created.as_bytes().unwrap()),
        [
            "http://mirror.example/files/",
            "http://mirror.example/",
            "https://other.example/a%20b/",
        ]
    );
}

/// What the options say, before any file is read.
#[tokio::test]
async fn web_seed_options_are_checked_before_the_path_is_looked_at() {
    let missing = Path::new("/this/path/does/not/exist/at/all");
    for (url, rule) in [
        ("ftp://mirror.example/f", "unsupported scheme"),
        ("file:///etc/passwd", "unsupported scheme"),
        ("javascript:alert(1)", "unsupported scheme"),
        ("http://user:pw@mirror.example/", "credentials"),
        ("http://user@mirror.example/", "credentials"),
        ("", "empty"),
        ("   ", "empty"),
        ("/relative/path", "not absolute"),
        ("mirror.example/pub", "not absolute"),
        ("http://", "no host"),
    ] {
        let error = create_torrent(
            missing,
            CreateTorrentOptions {
                web_seeds: urls(&["http://fine.example/", url]),
                ..Default::default()
            },
            &BlockingSpawner::new(1),
        )
        .await
        .expect_err(url);
        let error = error
            .downcast::<CreateTorrentError>()
            .unwrap_or_else(|error| panic!("{url:?}: not a CreateTorrentError: {error:#}"));
        let CreateTorrentError::InvalidWebSeed {
            url: named,
            rule: found,
        } = &error
        else {
            panic!("{url:?}: {error:?}");
        };
        assert_eq!(named, url);
        let matches = match rule {
            "unsupported scheme" => matches!(found, WebSeedRule::UnsupportedScheme(_)),
            "credentials" => *found == WebSeedRule::Credentials,
            "empty" => *found == WebSeedRule::Empty,
            "not absolute" => matches!(found, WebSeedRule::NotAnAbsoluteUrl(_)),
            "no host" => matches!(
                found,
                WebSeedRule::NoHost | WebSeedRule::NotAnAbsoluteUrl(_)
            ),
            _ => unreachable!(),
        };
        assert!(matches, "{url:?}: {found:?}");
        assert!(!error.to_string().is_empty());
    }
}

#[tokio::test]
async fn a_url_over_the_length_limit_is_refused_and_the_limit_itself_is_fine() {
    let (_dir, path) = single_file();
    let long = format!("http://mirror.example/{}", "a".repeat(3000));
    let error = create_torrent(
        &path,
        CreateTorrentOptions {
            web_seeds: vec![long.clone()],
            ..Default::default()
        },
        &BlockingSpawner::new(1),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<CreateTorrentError>(),
        Some(CreateTorrentError::InvalidWebSeed {
            url,
            rule: WebSeedRule::TooLong { len, max: 2048 },
        }) if *url == long && *len == long.len()
    ));

    let prefix = "http://mirror.example/";
    let at_limit = format!("{prefix}{}", "a".repeat(2048 - prefix.len()));
    let created = create_at(&path, TorrentVersion::V1, vec![at_limit.clone()], vec![]).await;
    assert_eq!(listed(&created.as_bytes().unwrap()), [at_limit]);
}

#[tokio::test]
async fn forty_different_web_seeds_are_refused_and_thirty_two_are_fine() {
    let (_dir, path) = single_file();
    let many = |count: usize| -> Vec<String> {
        (0..count)
            .map(|i| format!("http://mirror{i}.example/"))
            .collect()
    };
    let error = create_torrent(
        &path,
        CreateTorrentOptions {
            web_seeds: many(40),
            ..Default::default()
        },
        &BlockingSpawner::new(1),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.downcast_ref::<CreateTorrentError>(),
        Some(&CreateTorrentError::TooManyWebSeeds { count: 40, max: 32 })
    );

    let created = create_at(&path, TorrentVersion::Hybrid, many(32), vec![]).await;
    assert_eq!(listed(&created.as_bytes().unwrap()), many(32));

    // Repeats are not different URLs.
    let mut repeated = many(32);
    repeated.extend(many(8));
    let created = create_at(&path, TorrentVersion::V1, repeated, vec![]).await;
    assert_eq!(listed(&created.as_bytes().unwrap()), many(32));
}

#[test]
fn web_seed_urls_gives_what_would_be_written_and_the_error_otherwise() {
    let options = CreateTorrentOptions {
        web_seeds: urls(&[
            "http://a.example#x",
            "http://a.example/",
            "https://b.example/",
        ]),
        ..Default::default()
    };
    assert_eq!(
        options.web_seed_urls().unwrap(),
        ["http://a.example/", "https://b.example/"]
    );
    assert!(
        CreateTorrentOptions::default()
            .web_seed_urls()
            .unwrap()
            .is_empty()
    );
    let bad = CreateTorrentOptions {
        web_seeds: urls(&["gopher://x/"]),
        ..Default::default()
    };
    assert!(matches!(
        bad.web_seed_urls(),
        Err(CreateTorrentError::InvalidWebSeed {
            rule: WebSeedRule::UnsupportedScheme(_),
            ..
        })
    ));
}
