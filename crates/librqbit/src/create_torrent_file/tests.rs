#![allow(clippy::cast_possible_truncation)]

mod v1;
mod v2;
mod web_seeds;

use std::path::Path;

use clone_to_owned::CloneToOwned;
use librqbit_core::torrent_metainfo::{TorrentMetaV1Owned, torrent_from_bytes};
use sha1w::ISha1;

use crate::{
    CreateTorrentOptions, CreateTorrentResult, create_torrent, spawn_utils::BlockingSpawner,
};

async fn create(
    dir: &Path,
    piece_length: u32,
    f: impl FnOnce(&mut CreateTorrentOptions<'_>),
) -> CreateTorrentResult {
    let mut opts = CreateTorrentOptions {
        name: Some("t"),
        piece_length: Some(piece_length),
        ..Default::default()
    };
    f(&mut opts);
    return create_torrent(dir, opts, &BlockingSpawner::new(1))
        .await
        .unwrap();
}

fn content(len: usize, seed: u32) -> Vec<u8> {
    return (0..len as u32)
        .map(|i| (i.wrapping_mul(7).wrapping_add(seed) % 251) as u8)
        .collect();
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = sha1w::Sha1::new();
    h.update(data);
    return h.finish();
}

/// Parse and validate, returning (path, len, attr) per entry.
fn entries(t: &CreateTorrentResult) -> Vec<(String, u64, String)> {
    let bytes = t.as_bytes().unwrap();
    let parsed: TorrentMetaV1Owned = torrent_from_bytes(&bytes).unwrap().clone_to_owned(None);
    assert_eq!(parsed.info_hash, t.info_hash());
    let validated = parsed.info.data.validate().unwrap();
    return validated
        .iter_file_details()
        .map(|d| {
            let a = d.attrs();
            let mut attr = String::new();
            if a.executable {
                attr.push('x');
            }
            if a.hidden {
                attr.push('h');
            }
            if a.symlink {
                attr.push('l');
            }
            if a.padding {
                attr.push('p');
            }
            (d.filename.to_string(), d.len, attr)
        })
        .collect();
}
