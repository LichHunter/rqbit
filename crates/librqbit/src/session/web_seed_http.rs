//! The HTTP client of web seeds (BEP 19), with the address policy of [`crate::url_policy`].
//!
//! # What protects what
//!
//! - [`WebSeedHttp::get`] judges the URL of the request: the scheme, IP literals (the connector
//!   does not resolve those, so the resolver can not see them), the names that mean this machine,
//!   the query string on a local-network literal.
//! - The redirect policy of the client judges every redirect with
//!   [`redirect_decision`](crate::url_policy::redirect_decision): limits, loops, https to http,
//!   and the same address rules for the URL it goes to.
//! - The resolver of the client is a [`FilteringResolver`]: a connection is only made to
//!   addresses that passed the policy.
//!
//! # Proxies
//!
//! rqbit only accepts `socks5://` proxies (`SocksProxyConfig`), whose names are resolved by the
//! client, with the filtering resolver: the proxy is told an address that passed, and the
//! filter applies to host names as well. The proxy's own host name is resolved by the same
//! resolver and is exempt from the filter (it is the operator's choice, and a proxy on
//! `localhost` is common).
//!
//! Without a configured proxy, reqwest uses the proxy of the environment (`ALL_PROXY`,
//! `HTTP_PROXY`, `HTTPS_PROXY`) if there is one. An HTTP proxy, and a `socks5h` one, resolve
//! host names themselves: for host names the filter can not apply, and the proxy decides where
//! the connection goes. IP literals, the query string rule and the redirect rules still do.
//! Whoever points the environment at a proxy trusts it with the connection.

use std::{collections::HashSet, sync::Arc};

use reqwest::{ClientBuilder, RequestBuilder, dns::Resolve, redirect::Policy};
use url::Url;

use crate::url_policy::{
    AddressPolicy, Decision, FilteringResolver, UrlBlocked, redirect_decision,
};

/// The HTTP client of the web seeds of a session: all requests to a web seed go through it.
#[derive(Clone)]
pub(crate) struct WebSeedHttp {
    client: reqwest::Client,
    #[allow(
        dead_code,
        reason = "read by get, which the web seed worker does not call yet"
    )]
    policy: AddressPolicy,
}

impl WebSeedHttp {
    /// `builder` has the proxy, the device, the user agent; this adds the resolver that
    /// filters `resolver`'s answers, and the redirect policy. The names in `trusted_hosts`
    /// (lowercase) are resolved without filter.
    pub(crate) fn build(
        builder: ClientBuilder,
        resolver: Arc<dyn Resolve>,
        trusted_hosts: HashSet<String>,
        policy: AddressPolicy,
    ) -> reqwest::Result<Self> {
        let filtering = FilteringResolver::new(resolver, policy.clone(), trusted_hosts);
        let for_redirects = policy.clone();
        let client = builder
            .dns_resolver(Arc::new(filtering))
            .redirect(Policy::custom(move |attempt| {
                match redirect_decision(attempt.previous(), attempt.url(), &for_redirects) {
                    Decision::Follow => attempt.follow(),
                    Decision::Refuse(why) => attempt.error(why),
                }
            }))
            .build()?;
        Ok(Self { client, policy })
    }

    /// A GET request for `url`, if the policy allows the URL.
    ///
    /// The error is [`UrlBlocked`]. `send()` of the request can fail with it too, inside the
    /// `reqwest::Error` ([`UrlBlocked::in_chain`]), when a redirect or the lookup of a host name
    /// is refused. Either way, [`UrlBlocked::is_permanent`] says whether to give up on the web
    /// seed.
    #[allow(
        dead_code,
        reason = "the web seed worker calls it once it moves off web_seed_client"
    )]
    pub(crate) fn get(&self, url: &Url) -> Result<RequestBuilder, UrlBlocked> {
        self.policy.check_url(url)?;
        Ok(self.client.get(url.clone()))
    }

    /// The client itself, with the redirect and the resolver rules but without the check of
    /// the URL. Only for a caller that has not switched to [`Self::get`] yet.
    pub(crate) fn client(&self) -> &reqwest::Client {
        &self.client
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
