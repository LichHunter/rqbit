//! How a URL is written where it can be read by someone who should not get its secrets: the
//! statistics that the API serves, log lines, error messages.
//!
//! A web seed URL can carry a signed-URL token in its query string (`?token=...`,
//! `?X-Amz-Signature=...`), and a URL with userinfo (`user:password@`) is a credential. The host,
//! the port and the path are not secret by themselves (they are what tells one server from
//! another), so they stay.
//!
//! The rule, in one place: [`redacted_url`].
//!
//! - the scheme, the host, the port and the path are kept;
//! - userinfo is never kept;
//! - a query string that is not empty becomes `[redacted]` (so `?` is still there to say that there
//!   was one, and an empty query is not worth a mark);
//! - the fragment is dropped (it is never sent to a server, and it is not part of what identifies
//!   a file).

use url::Url;

/// What takes the place of a query string.
pub(crate) const REDACTED_QUERY: &str = "[redacted]";

/// `url` without what must not be shown: see the module docs for the rule.
pub(crate) fn redacted_url(url: &Url) -> Url {
    let mut redacted = url.clone();
    // These fail for a URL that has no host, and such a URL has no userinfo to remove.
    let _ = redacted.set_username("");
    let _ = redacted.set_password(None);
    redacted.set_fragment(None);
    if url.query().is_some_and(|query| !query.is_empty()) {
        redacted.set_query(Some(REDACTED_QUERY));
    } else {
        redacted.set_query(None);
    }
    redacted
}

/// `url` as text, by the rule of [`redacted_url`].
pub(crate) fn redact_url(url: &Url) -> String {
    redacted_url(url).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redact(url: &str) -> String {
        redact_url(&url.parse().unwrap())
    }

    #[test]
    fn scheme_host_port_and_path_are_kept() {
        assert_eq!(
            redact("https://cdn.example:8443/a/b%20c/file.bin"),
            "https://cdn.example:8443/a/b%20c/file.bin"
        );
        assert_eq!(redact("http://10.0.0.5/pub/"), "http://10.0.0.5/pub/");
        assert_eq!(
            redact("http://[2001:db8::1]:81/x"),
            "http://[2001:db8::1]:81/x"
        );
        // The default port is not written, as the URL does not.
        assert_eq!(redact("http://h.example:80/x"), "http://h.example/x");
    }

    #[test]
    fn a_query_string_is_replaced_whatever_it_holds() {
        assert_eq!(
            redact("https://h.example/f.bin?token=SECRET&expires=1"),
            "https://h.example/f.bin?[redacted]"
        );
        assert_eq!(
            redact("https://h.example/f.bin?SECRET"),
            "https://h.example/f.bin?[redacted]"
        );
        assert_eq!(
            redact("https://h.example/?a=%53ECRET"),
            "https://h.example/?[redacted]"
        );
    }

    #[test]
    fn no_query_and_an_empty_query_stay_as_they_are() {
        assert_eq!(redact("https://h.example/f.bin"), "https://h.example/f.bin");
        assert_eq!(
            redact("https://h.example/f.bin?"),
            "https://h.example/f.bin"
        );
    }

    #[test]
    fn userinfo_and_fragment_are_never_kept() {
        assert_eq!(
            redact("https://user:SECRET@h.example/f.bin"),
            "https://h.example/f.bin"
        );
        assert_eq!(
            redact("https://SECRET@h.example/f.bin"),
            "https://h.example/f.bin"
        );
        assert_eq!(
            redact("https://h.example/f.bin#SECRET"),
            "https://h.example/f.bin"
        );
        assert_eq!(
            redact("https://u:SECRET@h.example:99/a?token=SECRET#SECRET"),
            "https://h.example:99/a?[redacted]"
        );
    }

    #[test]
    fn a_url_without_a_host_does_not_panic() {
        let url: Url = "mailto:someone@example.com?subject=SECRET".parse().unwrap();
        let text = redact_url(&url);
        assert!(!text.contains("SECRET"), "{text}");
    }
}
