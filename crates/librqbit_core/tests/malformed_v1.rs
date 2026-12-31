#![allow(clippy::needless_return)]

//! Hostile v1 info dicts through the `librqbit_core` load path: `torrent_from_bytes`, then
//! `TorrentMetaV1Info::validate`. Each must be refused with a typed error (never a panic, an
//! overflow or a huge allocation), and the torrents on the boundary must keep loading.

#[path = "malformed_v1/cases.rs"]
mod cases;

use std::panic::{AssertUnwindSafe, catch_unwind};

use cases::{Refusal, accepted, malformed};
use librqbit_core::{
    Error,
    lengths::Lengths,
    torrent_metainfo::{ValidatedTorrentMetaV1Info, torrent_from_bytes},
};

/// The whole load path of a `.torrent`, as one result.
fn load(
    torrent: &[u8],
) -> Result<Result<ValidatedTorrentMetaV1Info<buffers::ByteBuf<'_>>, Error>, String> {
    let parsed = match torrent_from_bytes(torrent) {
        Ok(parsed) => parsed,
        Err(e) => return Err(e.to_string()),
    };
    return Ok(parsed.info.data.validate());
}

#[test]
fn every_malformed_info_is_refused_with_an_error_and_without_a_panic() {
    let mut failures = Vec::new();
    for case in malformed() {
        let outcome = catch_unwind(AssertUnwindSafe(|| match load(&case.torrent) {
            Err(_) => match case.refusal {
                Refusal::Parse => None,
                Refusal::Validate(_, what) => Some(format!(
                    "refused while parsing, expected {what} from validate"
                )),
            },
            Ok(Ok(_)) => Some("was accepted".to_owned()),
            Ok(Err(e)) => match case.refusal {
                Refusal::Validate(check, _) if check(&e) => None,
                Refusal::Validate(_, what) => Some(format!("got `{e:?}`, expected {what}")),
                Refusal::Parse => {
                    Some(format!("got `{e:?}` from validate, expected a parse error"))
                }
            },
        }));
        match outcome {
            Ok(None) => {}
            Ok(Some(why)) => failures.push(format!("{}: {why}", case.name)),
            Err(_) => failures.push(format!("{}: PANICKED", case.name)),
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn the_boundary_torrents_keep_loading() {
    for case in accepted() {
        let validated = load(&case.torrent)
            .unwrap_or_else(|e| panic!("{}: parse error {e}", case.name))
            .unwrap_or_else(|e| panic!("{}: refused: {e}", case.name));
        assert!(validated.lengths().total_pieces() > 0, "{}", case.name);
    }
}

#[test]
fn lengths_new_refuses_what_would_panic_or_wrap() {
    assert!(matches!(
        Lengths::new(1, 0),
        Err(Error::BadTorrentZeroPieceLength)
    ));
    assert!(matches!(
        Lengths::new(u64::MAX, 1),
        Err(Error::BadTorrentTooManyPieces { .. })
    ));
}
