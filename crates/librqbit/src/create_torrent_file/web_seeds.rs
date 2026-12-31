//! The `url-list` of a torrent to create: BEP 19 web seeds.
//!
//! The rules are the ones the downloader applies to the same entries
//! ([`crate::web_seed::parse_web_seed`]), so a torrent that is created here is one whose web
//! seeds are all used. The downloader skips an entry it cannot use; creating a torrent is where
//! the mistake can still be fixed, so here such an entry is an error that names the URL and the
//! rule.

use bencode::ByteBuf;
use buffers::ByteBufOwned;
use librqbit_core::torrent_metainfo::MAX_WEB_SEEDS;
use serde::ser::SerializeSeq;
use url::Url;

use super::options::CreateTorrentError;
use crate::web_seed::{MAX_WEB_SEED_URL_LEN, parse_web_seed};

/// Which rule a web seed URL breaks.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum WebSeedRule {
    #[error("it is empty")]
    Empty,
    #[error("it is {len} bytes long, at most {max} are allowed")]
    TooLong { len: usize, max: usize },
    #[error("it is not an absolute URL ({0})")]
    NotAnAbsoluteUrl(String),
    #[error("the scheme is {0:?}, only http and https are supported")]
    UnsupportedScheme(String),
    #[error("it has no host")]
    NoHost,
    #[error("it has a user name or a password, which are not allowed in a web seed URL")]
    Credentials,
    /// The downloader does not use the URL for a reason this module has no name for.
    #[error("it is not usable as a web seed")]
    Unusable,
}

/// The reason `entry` is not a web seed, found by the same checks in the same order as
/// `parse_web_seed`.
pub(crate) fn diagnose(entry: &str) -> WebSeedRule {
    if entry.len() > MAX_WEB_SEED_URL_LEN {
        return WebSeedRule::TooLong {
            len: entry.len(),
            max: MAX_WEB_SEED_URL_LEN,
        };
    }
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return WebSeedRule::Empty;
    }
    let url = match Url::parse(trimmed) {
        Ok(url) => url,
        Err(error) => return WebSeedRule::NotAnAbsoluteUrl(error.to_string()),
    };
    if !matches!(url.scheme(), "http" | "https") {
        return WebSeedRule::UnsupportedScheme(url.scheme().to_owned());
    }
    if !url.host_str().is_some_and(|host| !host.is_empty()) {
        return WebSeedRule::NoHost;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return WebSeedRule::Credentials;
    }
    WebSeedRule::Unusable
}

/// `url` for an error message: not longer than a line, and without the user name and password
/// it may hold, which must not end up in a log.
pub(crate) fn shown(url: &str) -> String {
    const SHOWN_LEN: usize = 120;
    let mut text = match Url::parse(url.trim()) {
        Ok(mut parsed) if !parsed.username().is_empty() || parsed.password().is_some() => {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            format!("<credentials removed>@{}", parsed.as_str())
        }
        _ => url.to_owned(),
    };
    if text.len() > SHOWN_LEN {
        let mut end = SHOWN_LEN;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("...");
    }
    text
}

/// The web seeds to write: each one checked like the downloader checks it, without its
/// fragment, each once, in the order given.
///
/// An invalid entry, or more than [`MAX_WEB_SEEDS`] different ones, is an error.
pub(super) fn checked_web_seeds(entries: &[String]) -> Result<Vec<Url>, CreateTorrentError> {
    let mut seeds: Vec<Url> = Vec::new();
    for entry in entries {
        let Some(url) = parse_web_seed(entry.as_bytes()) else {
            return Err(CreateTorrentError::InvalidWebSeed {
                url: entry.clone(),
                rule: diagnose(entry),
            });
        };
        if !seeds.contains(&url) {
            seeds.push(url);
        }
    }
    if seeds.len() > MAX_WEB_SEEDS {
        return Err(CreateTorrentError::TooManyWebSeeds {
            count: seeds.len(),
            max: MAX_WEB_SEEDS,
        });
    }
    Ok(seeds)
}

/// The `url-list` value (BEP 19): a byte string for one web seed, a list for several. Both
/// forms are accepted by readers; the byte string is what the BEP's own example uses.
pub(super) struct UrlListOut<'a>(pub(super) &'a [ByteBufOwned]);

impl serde::Serialize for UrlListOut<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            [one] => ByteBuf(one.as_ref()).serialize(serializer),
            many => {
                let mut seq = serializer.serialize_seq(Some(many.len()))?;
                for url in many {
                    seq.serialize_element(&ByteBuf(url.as_ref()))?;
                }
                seq.end()
            }
        }
    }
}

impl UrlListOut<'_> {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(entry: &str) -> WebSeedRule {
        match checked_web_seeds(&[entry.to_owned()]) {
            Err(CreateTorrentError::InvalidWebSeed { url, rule }) => {
                assert_eq!(url, entry);
                rule
            }
            other => panic!("{entry:?} was not rejected: {other:?}"),
        }
    }

    #[test]
    fn each_rule_has_its_own_diagnosis() {
        assert_eq!(rule(""), WebSeedRule::Empty);
        assert_eq!(rule("  \t"), WebSeedRule::Empty);
        assert_eq!(
            rule(&format!("http://h/{}", "a".repeat(3000))),
            WebSeedRule::TooLong {
                len: 3000 + "http://h/".len(),
                max: MAX_WEB_SEED_URL_LEN
            }
        );
        assert!(matches!(
            rule("example.com/files"),
            WebSeedRule::NotAnAbsoluteUrl(_)
        ));
        assert!(matches!(
            rule("http://"),
            WebSeedRule::NotAnAbsoluteUrl(_) | WebSeedRule::NoHost
        ));
        assert_eq!(
            rule("ftp://example.com/x"),
            WebSeedRule::UnsupportedScheme("ftp".to_owned())
        );
        assert_eq!(
            rule("file:///tmp/x"),
            WebSeedRule::UnsupportedScheme("file".to_owned())
        );
        assert_eq!(
            rule("magnet:?xt=urn:btih:00"),
            WebSeedRule::UnsupportedScheme("magnet".to_owned())
        );
        assert_eq!(rule("http://user@example.com/"), WebSeedRule::Credentials);
        assert_eq!(
            rule("https://user:pw@example.com/"),
            WebSeedRule::Credentials
        );
        assert_eq!(rule("http://:pw@example.com/"), WebSeedRule::Credentials);
    }

    /// The limit is on the bytes of the entry, as in the downloader: 2048 is allowed.
    #[test]
    fn the_length_limit_is_inclusive() {
        let prefix = "http://h/";
        let at_limit = format!(
            "{prefix}{}",
            "a".repeat(MAX_WEB_SEED_URL_LEN - prefix.len())
        );
        assert_eq!(at_limit.len(), MAX_WEB_SEED_URL_LEN);
        assert_eq!(checked_web_seeds(&[at_limit]).unwrap().len(), 1);
        let over = format!(
            "{prefix}{}",
            "a".repeat(MAX_WEB_SEED_URL_LEN - prefix.len() + 1)
        );
        assert!(matches!(rule(&over), WebSeedRule::TooLong { .. }));
    }

    #[test]
    fn urls_are_normalized_without_fragment_and_deduplicated_in_order() {
        let seeds = checked_web_seeds(&[
            "http://b.example/x/#frag".to_owned(),
            "http://a.example".to_owned(),
            "http://b.example/x/".to_owned(),
            " http://a.example/ ".to_owned(),
            "https://b.example/x/".to_owned(),
        ])
        .unwrap();
        let seeds: Vec<&str> = seeds.iter().map(Url::as_str).collect();
        assert_eq!(
            seeds,
            [
                "http://b.example/x/",
                "http://a.example/",
                "https://b.example/x/"
            ]
        );
    }

    #[test]
    fn the_cap_counts_distinct_urls() {
        let urls = |count: usize| -> Vec<String> {
            (0..count)
                .map(|i| format!("http://h{i}.example/"))
                .collect()
        };
        assert_eq!(
            checked_web_seeds(&urls(MAX_WEB_SEEDS)).unwrap().len(),
            MAX_WEB_SEEDS
        );
        assert_eq!(
            checked_web_seeds(&urls(MAX_WEB_SEEDS + 1)).unwrap_err(),
            CreateTorrentError::TooManyWebSeeds {
                count: MAX_WEB_SEEDS + 1,
                max: MAX_WEB_SEEDS
            }
        );
        // 40 entries that are 32 different URLs are fine.
        let mut doubled = urls(MAX_WEB_SEEDS);
        doubled.extend(urls(8));
        assert_eq!(doubled.len(), 40);
        assert_eq!(checked_web_seeds(&doubled).unwrap().len(), MAX_WEB_SEEDS);
        // 40 different ones are not.
        assert!(matches!(
            checked_web_seeds(&urls(40)),
            Err(CreateTorrentError::TooManyWebSeeds { count: 40, .. })
        ));
    }

    #[test]
    fn the_first_bad_entry_is_the_one_reported() {
        let error = checked_web_seeds(&[
            "http://ok.example/".to_owned(),
            "ftp://one.example/".to_owned(),
            "http://u:p@two.example/".to_owned(),
        ])
        .unwrap_err();
        assert!(matches!(
            error,
            CreateTorrentError::InvalidWebSeed { ref url, rule: WebSeedRule::UnsupportedScheme(_) }
                if url == "ftp://one.example/"
        ));
    }

    #[test]
    fn the_message_names_the_url_and_the_rule_and_hides_credentials() {
        let message = checked_web_seeds(&["ftp://mirror.example/files".to_owned()])
            .unwrap_err()
            .to_string();
        assert!(message.contains("ftp://mirror.example/files"), "{message}");
        assert!(message.contains("only http and https"), "{message}");

        let message = checked_web_seeds(&["https://alice:hunter2@mirror.example/".to_owned()])
            .unwrap_err()
            .to_string();
        assert!(message.contains("mirror.example"), "{message}");
        assert!(message.contains("user name or a password"), "{message}");
        assert!(
            !message.contains("hunter2") && !message.contains("alice"),
            "{message}"
        );

        let message = checked_web_seeds(&[format!("http://h/{}", "é".repeat(3000))])
            .unwrap_err()
            .to_string();
        assert!(message.len() < 400, "{} bytes", message.len());
        assert!(message.contains("bytes long"), "{message}");
    }

    #[test]
    fn a_single_url_is_a_string_and_several_are_a_list() {
        let encode = |urls: &[&str]| {
            let owned: Vec<ByteBufOwned> = urls
                .iter()
                .map(|url| ByteBufOwned::from(url.as_bytes()))
                .collect();
            let mut out = Vec::new();
            bencode::bencode_serialize_to_writer(UrlListOut(&owned), &mut out).unwrap();
            out
        };
        assert_eq!(encode(&["http://a/"]), b"9:http://a/");
        assert_eq!(
            encode(&["http://a/", "http://b/"]),
            b"l9:http://a/9:http://b/e"
        );
        assert_eq!(encode(&[]), b"le");
    }
}
