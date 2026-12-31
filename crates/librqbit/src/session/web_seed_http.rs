//! The HTTP client of web seeds (BEP 19), with the address policy of [`crate::url_policy`].
//!
//! It is a [`PolicyHttp`] (see there for how a request goes: the redirects that it follows
//! itself, the lookup that judges a host name, the pinned connection, the proxies) that asks for
//! a byte range.

use std::{collections::HashSet, ops::Range, sync::Arc};

use reqwest::{
    ClientBuilder, Response,
    dns::Resolve,
    header::{ACCEPT_ENCODING, RANGE},
};
use url::Url;

use crate::{
    policy_http::{PolicyHttp, PolicyHttpError, RequestLog},
    url_policy::AddressPolicy,
};

/// Why a request to a web seed failed.
pub(crate) type WebSeedHttpError = PolicyHttpError;

/// The HTTP client of the web seeds of a session: all requests to a web seed go through it.
#[derive(Clone)]
pub(crate) struct WebSeedHttp {
    http: PolicyHttp,
    /// The policy of `http`, for the tests that look at what a URL is judged as.
    #[cfg(test)]
    policy: AddressPolicy,
    /// The bare client of `http` for the local network, for the tests of its resolver.
    #[cfg(test)]
    normal: reqwest::Client,
}

impl WebSeedHttp {
    /// `make_builder` gives a client builder with the proxy, the device, the user agent (it is
    /// called once per client); this adds the resolvers, which filter `resolver`'s answers,
    /// and the redirect handling. The names in `trusted_hosts` (lowercase) are resolved
    /// without filter.
    pub(crate) fn build(
        mut make_builder: impl FnMut() -> anyhow::Result<ClientBuilder>,
        resolver: Arc<dyn Resolve>,
        trusted_hosts: HashSet<String>,
        policy: AddressPolicy,
    ) -> anyhow::Result<Self> {
        let http = PolicyHttp::build(&mut make_builder, resolver, trusted_hosts, policy.clone())?;
        Ok(Self {
            #[cfg(test)]
            normal: http.normal_client(),
            http,
            #[cfg(test)]
            policy,
        })
    }

    /// GET `range` of the file at `url` (`Range: bytes=first-last`), following redirects, and
    /// return the final response, whatever its status. The policy decides about every URL
    /// that the request goes to, as [`PolicyHttp::send`] describes; the `Range` header goes
    /// with each of them. No encoding is asked for (`Accept-Encoding: identity`): the bytes
    /// are the file's.
    ///
    /// `range` must not be empty.
    ///
    /// `log` is told about each HTTP request that is made (every hop of a redirect is one; a
    /// hop that the policy refuses first is none), as it is made: see [`RequestLog`].
    ///
    /// The error never has the query string or the userinfo of a URL in it
    /// ([`PolicyHttpError::redacted`]): the URLs of web seeds can hold signed-URL tokens.
    ///
    /// A redirect status without a usable `Location` is a response like any other.
    pub(crate) async fn send_range(
        &self,
        url: &Url,
        range: Range<u64>,
        log: &dyn RequestLog,
    ) -> Result<Response, WebSeedHttpError> {
        debug_assert!(range.start < range.end, "an empty range");
        let range = format!("bytes={}-{}", range.start, range.end.saturating_sub(1));
        self.http
            .send_logged(
                url,
                |request| {
                    request
                        .header(RANGE, &range)
                        .header(ACCEPT_ENCODING, "identity")
                },
                log,
            )
            .await
            .map_err(PolicyHttpError::redacted)
    }
}

/// The host names of the proxies that requests go through: the configured proxy, or else the
/// ones of the environment (`get_env` reads a variable).
pub(crate) fn proxy_hosts(
    configured: Option<&str>,
    get_env: impl Fn(&str) -> Option<String>,
) -> HashSet<String> {
    const VARIABLES: [&str; 6] = [
        "ALL_PROXY",
        "all_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ];
    let values: Vec<String> = match configured {
        Some(url) => vec![url.to_owned()],
        None => VARIABLES.iter().filter_map(|name| get_env(name)).collect(),
    };
    values
        .iter()
        .filter_map(|value| {
            let value = value.trim();
            let parsed = if value.contains("://") {
                Url::parse(value)
            } else {
                Url::parse(&format!("http://{value}"))
            };
            match parsed.ok()?.host()? {
                url::Host::Domain(name) => Some(name.to_ascii_lowercase()),
                _ => None,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests;
