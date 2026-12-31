use anyhow::{Context, bail};
use bencode::bencode_serialize_to_writer;
use buffers::{ByteBuf, ByteBufOwned};
use bytes::Bytes;
use clone_to_owned::CloneToOwned;
use librqbit_core::{
    info_hash::{InfoHashes, META_VERSION_V2},
    torrent_metainfo::{TorrentMetaV1, TorrentMetaV1Info, TorrentTopLevel},
    torrent_metainfo_v2::{
        MetaV2Error, ValidatedTorrentMetaV2Info, split_torrent_file, trim_trailing_whitespace,
        validate_hybrid_info, validate_torrent_file as validate_v2_torrent_file, validate_v2_info,
    },
};
use serde::Serialize;
use tracing::warn;

use crate::{policy_http::PolicyHttp, torrent_state::TorrentMetadata};

pub(crate) struct ParsedTorrentFile {
    /// The top-level fields that don't depend on the info dict.
    pub(super) top: TorrentTopLevel<ByteBufOwned>,
    /// The (not yet validated) v1 info: v1 and hybrid torrents.
    v1: Option<TorrentMetaV1Info<ByteBufOwned>>,
    /// The validated v2 info: v2 and hybrid torrents.
    v2: Option<ValidatedTorrentMetaV2Info>,
    info_hashes: InfoHashes,
    info_bytes: Bytes,
    torrent_bytes: Bytes,
}

impl ParsedTorrentFile {
    pub(super) fn private(&self) -> bool {
        return self.v1.as_ref().is_some_and(|info| info.private)
            || self.v2.as_ref().is_some_and(|v2| v2.private);
    }

    pub(crate) fn into_metadata(self) -> anyhow::Result<(TorrentMetadata, InfoHashes)> {
        let v1 = self.v1.map(|info| info.validate()).transpose()?;
        let metadata = TorrentMetadata::new(v1, self.v2, self.torrent_bytes, self.info_bytes)?;
        return Ok((metadata, self.info_hashes));
    }
}

/// The bytes that precede a `meta version` entry of an info dict. Only a file that has them
/// can be a BEP 52 torrent, anything else skips the v2 checks entirely.
const META_VERSION_MARKER: &[u8] = b"12:meta versioni";

/// A `.torrent` whose v2 half is valid.
struct V2Half {
    v2: ValidatedTorrentMetaV2Info,
    /// The torrent also has the v1 fields (and they agree with the v2 half).
    hybrid: bool,
}

fn has_meta_version_marker(bytes: &[u8]) -> bool {
    bytes
        .windows(META_VERSION_MARKER.len())
        .any(|window| window == META_VERSION_MARKER)
}

/// Validate the v2 half of a `.torrent` that declares `meta version` 2, before the v1 half is
/// even read: a broken v2 part is reported as what it is.
///
/// `Ok(None)` means the file doesn't declare `meta version` 2 (it has no `meta version`, or
/// one the v1 path deals with), so it is not a v2 torrent as far as this check goes.
fn validate_v2_half(bytes: &[u8]) -> anyhow::Result<Option<V2Half>> {
    if !has_meta_version_marker(bytes) {
        return Ok(None);
    }
    match validate_v2_torrent_file(bytes) {
        Ok(validated) => {
            // The piece layers are optional in a `.torrent`: the ones that are missing are
            // fetched from peers (BEP 52 `hash request`). A v2-only torrent can't check the
            // pieces of a file before it has that file's layer, a hybrid goes by v1 meanwhile.
            Ok(Some(V2Half {
                v2: validated.v2,
                hybrid: validated.hybrid,
            }))
        }
        Err(MetaV2Error::MissingMetaVersion | MetaV2Error::UnsupportedMetaVersion(_)) => Ok(None),
        Err(e) => Err(anyhow::Error::new(e).context("invalid BitTorrent v2 metadata")),
    }
}

/// A v2-only torrent has no v1 info to parse, and none is made up for it.
fn parse_v2_only_torrent(
    bytes: Bytes,
    v2: ValidatedTorrentMetaV2Info,
) -> anyhow::Result<ParsedTorrentFile> {
    let info_bytes = Bytes::copy_from_slice(split_torrent_file(&bytes)?.info_bytes);
    let borrowed = bencode::from_bytes::<TorrentTopLevel<ByteBuf<'_>>>(&bytes)
        .map_err(|e| e.into_kind())
        .context("error reading the top-level fields of the torrent")?;
    let top = TorrentTopLevel {
        announce: borrowed.announce.map(|b| ByteBufOwned::from(b.as_ref())),
        announce_list: borrowed
            .announce_list
            .into_iter()
            .map(|tier| {
                tier.into_iter()
                    .map(|b| ByteBufOwned::from(b.as_ref()))
                    .collect()
            })
            .collect(),
        nodes: borrowed
            .nodes
            .into_iter()
            .map(|(host, port)| (ByteBufOwned::from(host.as_ref()), port))
            .collect(),
        url_list: borrowed
            .url_list
            .into_iter()
            .map(|url| ByteBufOwned::from(url.as_ref()))
            .collect(),
    };
    let info_hashes = InfoHashes::from_info_bytes(&info_bytes, false, Some(META_VERSION_V2))?;
    Ok(ParsedTorrentFile {
        top,
        v1: None,
        v2: Some(v2),
        info_hashes,
        info_bytes,
        torrent_bytes: bytes,
    })
}

/// A v1 torrent, or a hybrid when `v2` is the validated v2 half.
fn parse_v1_torrent(
    bytes: Bytes,
    v2: Option<ValidatedTorrentMetaV2Info>,
) -> anyhow::Result<ParsedTorrentFile> {
    // BEP 52: check `meta version` first, so a torrent from a newer revision of the spec is
    // reported as such and not as a generic parse error.
    let unsupported_meta_version = librqbit_core::torrent_metainfo::info_meta_version(&bytes)
        .filter(|v| *v != librqbit_core::info_hash::META_VERSION_V2);
    let parsed = match librqbit_core::torrent_metainfo::torrent_from_bytes(&bytes) {
        Ok(parsed) => parsed,
        Err(e) if unsupported_meta_version.is_some() => {
            let v = unsupported_meta_version.unwrap_or_default();
            return Err(anyhow::Error::new(e).context(format!(
                "torrent has meta version {v}, which this client does not support (supported: {})",
                librqbit_core::info_hash::META_VERSION_V2
            )));
        }
        Err(e) => return Err(e.into()),
    };
    if let Some(v) = unsupported_meta_version {
        // The v1 fields still describe the content, so the torrent works as plain v1.
        warn!(
            meta_version = v,
            "torrent declares an unsupported meta version, using only its v1 (BEP 3) part"
        );
    }
    // The v1 fields are mandatory to get here, `meta version` makes it a hybrid.
    let info_hashes = InfoHashes::from_info_bytes(
        parsed.info.raw_bytes.as_ref(),
        true,
        parsed.info.data.meta_version,
    )?;
    let TorrentMetaV1 {
        announce,
        announce_list,
        nodes,
        url_list,
        info,
        ..
    } = parsed.clone_to_owned(Some(&bytes));
    Ok(ParsedTorrentFile {
        top: TorrentTopLevel {
            announce,
            announce_list,
            nodes,
            url_list,
        },
        v1: Some(info.data),
        v2,
        info_hashes,
        info_bytes: info.raw_bytes.0,
        torrent_bytes: bytes,
    })
}

pub(crate) fn torrent_from_bytes(bytes: Bytes) -> anyhow::Result<ParsedTorrentFile> {
    // No dump of the file's fields here: its `url-list` and `announce` can hold tokens and
    // passkeys, and nothing may log them (not even at trace level).
    // A BEP 52 file may have trailing whitespace after the final `e`, which tools add and
    // other clients accept. Plain v1 files are read exactly as before.
    let mut bytes = bytes;
    if has_meta_version_marker(&bytes) {
        let trimmed_len = trim_trailing_whitespace(&bytes).len();
        bytes.truncate(trimmed_len);
    }
    let v2_half = validate_v2_half(&bytes)?;

    if let Some(V2Half { v2, hybrid: false }) = v2_half {
        return parse_v2_only_torrent(bytes, v2);
    }
    parse_v1_torrent(bytes, v2_half.map(|half| half.v2))
}

/// Download the `.torrent` file at `url`, with the redirects and the address rules of
/// [`PolicyHttp`]. A refusal of the policy is in the error chain as
/// [`crate::url_policy::UrlBlocked`].
///
/// The file is at most [`MAX_TORRENT_FILE_BYTES`]: see [`TorrentFileTooLarge`].
pub(super) async fn torrent_from_url(
    http: &PolicyHttp,
    url: &str,
) -> anyhow::Result<ParsedTorrentFile> {
    torrent_from_url_with_limit(http, url, MAX_TORRENT_FILE_BYTES).await
}

/// The most that a `.torrent` file downloaded from a URL may have, in bytes.
///
/// The metadata that peers send (BEP 9) is capped at 32 MiB (`peer_info_reader`), and that is
/// the info dict alone. A file adds the trackers and web seeds, and for a v2 torrent the piece
/// layers (32 bytes per piece: a terabyte in 1 MiB pieces is 32 MiB), so the cap here is twice
/// that: no honest file is anywhere near it, and a server that sends more is refused before it
/// can use the memory of the process.
pub(super) const MAX_TORRENT_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// A `.torrent` file that is larger than the limit: refused by its `Content-Length`, or when the
/// body goes past the limit. The rest of the body is never read, and the connection is dropped.
#[derive(Debug, Clone, Copy, Eq, PartialEq, thiserror::Error)]
#[error("the torrent file is larger than the limit of {limit} bytes")]
pub(crate) struct TorrentFileTooLarge {
    pub limit: u64,
}

/// [`torrent_from_url`] with another limit, for the tests.
pub(super) async fn torrent_from_url_with_limit(
    http: &PolicyHttp,
    url: &str,
    limit: u64,
) -> anyhow::Result<ParsedTorrentFile> {
    let parsed = url::Url::parse(url).with_context(|| format!("invalid torrent URL {url:?}"))?;
    let mut response = http
        .send(&parsed, |request| request)
        .await
        .context("error downloading torrent metadata")?;
    if !response.status().is_success() {
        bail!("GET {} returned {}", url, response.status())
    }
    if response
        .content_length()
        .is_some_and(|length| length > limit)
    {
        return Err(TorrentFileTooLarge { limit }.into());
    }
    // The capacity is what the server says, up to the limit (a lie costs no more than that).
    let capacity = response
        .content_length()
        .map_or(0, |length| length.min(limit));
    let mut body = Vec::with_capacity(usize::try_from(capacity).unwrap_or(0));
    while let Some(chunk) = response
        .chunk()
        .await
        .with_context(|| format!("error reading response body from {url}"))?
    {
        if (body.len() as u64).saturating_add(chunk.len() as u64) > limit {
            return Err(TorrentFileTooLarge { limit }.into());
        }
        body.extend_from_slice(&chunk);
    }
    torrent_from_bytes(Bytes::from(body)).context("error decoding torrent")
}

fn torrent_file_from_info_bytes(info_bytes: &[u8], trackers: &[url::Url]) -> anyhow::Result<Bytes> {
    #[derive(Serialize)]
    struct Tmp<'a> {
        announce: &'a str,
        #[serde(rename = "announce-list")]
        announce_list: &'a [&'a [url::Url]],
        info: bencode::raw_value::RawValue<&'a [u8]>,
    }

    let mut w = Vec::new();
    let v = Tmp {
        info: bencode::raw_value::RawValue(info_bytes),
        announce: trackers.first().map(|s| s.as_str()).unwrap_or(""),
        announce_list: &[trackers],
    };
    bencode_serialize_to_writer(&v, &mut w)?;
    Ok(w.into())
}

/// The metadata of a torrent that was fetched for a magnet link (BEP 9): just the info dict,
/// already verified against the magnet. The info dict decides what the torrent is (`info_hashes`
/// is the identity it has):
///
/// - v1 fields only: a v1 torrent.
/// - v1 fields and `meta version` 2: a hybrid. Its v2 half has to hold up as well, and agree
///   with the v1 half.
/// - `meta version` 2 only: a v2-only torrent.
///
/// The piece layers of the v2 kinds are not in the info dict, they are fetched from peers (BEP 52
/// hash requests).
pub(super) fn metadata_from_info_bytes(
    info_bytes: &ByteBufOwned,
    info_hashes: &InfoHashes,
    trackers: &[url::Url],
) -> anyhow::Result<TorrentMetadata> {
    let torrent_bytes = torrent_file_from_info_bytes(info_bytes.as_ref(), trackers)?;
    let (v1, v2) = match (info_hashes.v1(), info_hashes.v2()) {
        (Some(_), v2) => {
            let borrowed =
                bencode::from_bytes::<TorrentMetaV1Info<ByteBuf<'_>>>(info_bytes.as_ref())
                    .map_err(|e| e.into_kind())
                    .context("error deserializing the fetched info dict")?;
            let info: TorrentMetaV1Info<ByteBufOwned> =
                borrowed.clone_to_owned(Some(&info_bytes.0));
            let v2 = if v2.is_some() {
                Some(
                    validate_hybrid_info(info_bytes.as_ref(), &info)
                        .map_err(anyhow::Error::new)
                        .context("fetched metadata is an invalid BitTorrent v2 hybrid")?,
                )
            } else {
                None
            };
            (Some(info.validate()?), v2)
        }
        (None, Some(_)) => {
            let v2 = validate_v2_info(info_bytes.as_ref(), None)
                .map_err(anyhow::Error::new)
                .context("fetched metadata is an invalid BitTorrent v2 info dict")?;
            (None, Some(v2))
        }
        (None, None) => bail!("fetched metadata has no identity"),
    };
    return TorrentMetadata::new(v1, v2, torrent_bytes, info_bytes.0.clone());
}

#[cfg(test)]
mod tests {
    use buffers::{ByteBuf, ByteBufOwned};
    use itertools::Itertools;
    use librqbit_core::{
        info_hash::InfoHashes,
        torrent_metainfo::{TorrentMetaV1, torrent_from_bytes},
    };

    use super::{
        malformed_cases, metadata_from_info_bytes, torrent_file_from_info_bytes,
        torrent_from_bytes as parse_torrent,
    };

    #[test]
    fn test_torrent_file_from_info_and_bytes() {
        fn get_trackers(info: &TorrentMetaV1<ByteBuf>) -> Vec<url::Url> {
            info.iter_announce()
                .filter_map(|t| std::str::from_utf8(t.as_ref()).ok().map(|t| t.to_owned()))
                .filter_map(|t| t.parse().ok())
                .collect_vec()
        }

        let orig_full_torrent =
            include_bytes!("../../resources/ubuntu-21.04-desktop-amd64.iso.torrent");
        let parsed = torrent_from_bytes(&orig_full_torrent[..]).unwrap();
        let parsed_trackers = get_trackers(&parsed);

        let generated_torrent =
            torrent_file_from_info_bytes(parsed.info.raw_bytes.as_ref(), &parsed_trackers).unwrap();
        let generated_parsed = torrent_from_bytes(generated_torrent.as_ref()).unwrap();
        assert_eq!(parsed.info_hash, generated_parsed.info_hash);
        assert_eq!(parsed.info, generated_parsed.info);
        assert_eq!(parsed_trackers, get_trackers(&generated_parsed));
    }

    #[test]
    fn a_v1_torrent_keeps_its_web_seeds() {
        let mut bytes = b"d4:infod6:lengthi1e4:name1:a12:piece lengthi16384e6:pieces20:".to_vec();
        bytes.extend_from_slice(&[0; 20]);
        bytes.extend_from_slice(b"e8:url-list15:http://a.test/xe");
        let parsed = parse_torrent(bytes.into()).unwrap();
        let urls: Vec<&[u8]> = parsed.top.url_list.iter().map(|u| u.as_ref()).collect();
        assert_eq!(urls, [&b"http://a.test/x"[..]]);
    }

    /// The info dict of the `d4:info<info>e` torrents of the shared table.
    fn info_of(torrent: &[u8]) -> ByteBufOwned {
        let info = torrent
            .strip_prefix(b"d4:info")
            .and_then(|rest| rest.strip_suffix(b"e"))
            .expect("a table torrent is `d4:info<info>e`");
        return ByteBufOwned::from(info);
    }

    /// What a magnet link fetches (BEP 9) is a bare info dict from a stranger: it goes through
    /// the same validation as a `.torrent` file.
    #[test]
    fn fetched_metadata_goes_through_the_same_validation_as_a_file() {
        use std::panic::{AssertUnwindSafe, catch_unwind};

        let mut failures = Vec::new();
        for case in malformed_cases::malformed() {
            let info = info_of(&case.torrent);
            let hashes = InfoHashes::from_info_bytes(info.as_ref(), true, None).unwrap();
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                metadata_from_info_bytes(&info, &hashes, &[])
            }));
            match outcome {
                Ok(Err(_)) => {}
                Ok(Ok(_)) => failures.push(format!("{}: accepted", case.name)),
                Err(_) => failures.push(format!("{}: PANICKED", case.name)),
            }
        }
        assert!(failures.is_empty(), "\n{}", failures.join("\n"));

        for case in malformed_cases::accepted() {
            let info = info_of(&case.torrent);
            let hashes = InfoHashes::from_info_bytes(info.as_ref(), true, None).unwrap();
            metadata_from_info_bytes(&info, &hashes, &[])
                .unwrap_or_else(|e| panic!("{}: {e:#}", case.name));
        }
    }

    /// The same table through the `.torrent` file path, up to the metadata (the part of adding
    /// that does not need a session).
    #[test]
    fn a_torrent_file_goes_through_the_same_validation_as_fetched_metadata() {
        use std::panic::{AssertUnwindSafe, catch_unwind};

        let mut failures = Vec::new();
        for case in malformed_cases::malformed() {
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                parse_torrent(case.torrent.clone().into()).and_then(|t| t.into_metadata())
            }));
            match outcome {
                Ok(Err(_)) => {}
                Ok(Ok(_)) => failures.push(format!("{}: accepted", case.name)),
                Err(_) => failures.push(format!("{}: PANICKED", case.name)),
            }
        }
        assert!(failures.is_empty(), "\n{}", failures.join("\n"));

        for case in malformed_cases::accepted() {
            parse_torrent(case.torrent.clone().into())
                .and_then(|t| t.into_metadata())
                .unwrap_or_else(|e| panic!("{}: {e:#}", case.name));
        }
    }
}

/// The table of hostile `.torrent` files that `librqbit_core`'s own tests use.
#[cfg(test)]
#[path = "../../../librqbit_core/tests/malformed_v1/cases.rs"]
mod malformed_cases;
