//! The HTTP client of web seeds (BEP 19), with the address policy of [`crate::url_policy`].
//!
//! # How a request goes
//!
//! [`WebSeedHttp::send_range`] makes the request and follows its redirects itself (the clients
//! have `redirect::Policy::none()`), so that every URL on the way is judged before anything is
//! sent to it:
//!
//! 1. [`check_redirect`]: the limit ([`MAX_REDIRECTS`](crate::url_policy::MAX_REDIRECTS)), the
//!    scheme, loops, https to http.
//! 2. [`AddressPolicy::inspect`]: names that mean this machine, IP literals (the connector does
//!    not resolve those, so a resolver can not see them).
//! 3. For a host name, a lookup with the resolver that the clients use, judged with
//!    [`AddressPolicy::reach_of_answer`]: that is what the name leads to.
//! 4. [`AddressPolicy::admit`]: no query string on the local network, no redirect from a public
//!    address to the local network.
//!
//! # Pinning the connection
//!
//! The connection makes its own lookup, which can differ from the one that was judged (DNS
//! rebinding). So there are two clients, each with its resolver and its connection pool:
//!
//! - `strict`, for every hop that was judged global: its resolver gives public addresses only.
//!   A name that has moved into a private network fails with
//!   [`UrlBlocked::LocalNetworkNotAllowed`], and no connection is made.
//! - `normal`, for the hops judged to be on the local network: global addresses first, then
//!   local-network ones.
//!
//! Blocked addresses are removed by both. A connection of one pool is never used for a hop
//! of the other class.
//!
//! With the policy off (`allow_local_web_seeds`) there is one client without filter, and no
//! lookups of ours.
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
//! host names themselves: the lookup of ours is only a best effort there (what the name means
//! here), and the connection can not be pinned, because the client never resolves the name.
//! IP literals, the query string rule and the redirect rules still apply. Whoever points the
//! environment at a proxy trusts it with the connection.

use std::{collections::HashSet, ops::Range, str::FromStr, sync::Arc};

use reqwest::{
    ClientBuilder, Response, StatusCode,
    dns::{Name, Resolve},
    header::{ACCEPT_ENCODING, LOCATION, RANGE},
    redirect::Policy,
};
use tracing::debug;
use url::Url;

use crate::url_policy::{
    AddressPolicy, Decision, FilteringResolver, Reach, Target, UrlBlocked, check_redirect,
    redirect_decision,
};

/// Why a request to a web seed failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum WebSeedHttpError {
    /// The policy refused a URL, before anything was sent to it.
    #[error(transparent)]
    Blocked(UrlBlocked),
    /// The request failed. The policy can be the cause (the resolver of a client reports its
    /// refusals in here): see [`WebSeedHttpError::blocked`].
    #[error(transparent)]
    Request(reqwest::Error),
}

impl From<UrlBlocked> for WebSeedHttpError {
    fn from(error: UrlBlocked) -> Self {
        Self::Blocked(error)
    }
}

impl From<reqwest::Error> for WebSeedHttpError {
    fn from(error: reqwest::Error) -> Self {
        Self::Request(error)
    }
}

impl WebSeedHttpError {
    /// The policy error behind this one, if there is: the refusal itself, or one inside the
    /// chain of a request error.
    #[allow(dead_code, reason = "the web seed worker calls it with send_range")]
    pub(crate) fn blocked(&self) -> Option<&UrlBlocked> {
        match self {
            Self::Blocked(blocked) => Some(blocked),
            Self::Request(error) => UrlBlocked::in_chain(error),
        }
    }

    /// Whether to give up on the web seed: the policy refused it for a reason that does not
    /// change ([`UrlBlocked::is_permanent`]). Everything else (the network, the server, a
    /// lookup that DNS can change) is worth another try.
    #[allow(dead_code, reason = "the web seed worker calls it with send_range")]
    pub(crate) fn is_permanent(&self) -> bool {
        self.blocked().is_some_and(UrlBlocked::is_permanent)
    }
}

/// The HTTP client of the web seeds of a session: all requests to a web seed go through it.
#[derive(Clone)]
pub(crate) struct WebSeedHttp {
    /// For the hops that lead to public addresses.
    strict: reqwest::Client,
    /// For the hops that lead to the local network.
    normal: reqwest::Client,
    /// The client of before `send_range`: it follows redirects by itself, judging what the
    /// URLs say. Only for the web seed worker until it calls `send_range`.
    legacy: reqwest::Client,
    /// The resolver that the clients use, unfiltered: for the lookup that judges a name.
    resolver: Arc<dyn Resolve>,
    policy: AddressPolicy,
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
        let filtering = FilteringResolver::new(resolver.clone(), policy.clone(), trusted_hosts);
        let mut build = |filtering: FilteringResolver, redirect: Policy| {
            anyhow::Ok(
                make_builder()?
                    .dns_resolver(Arc::new(filtering))
                    .redirect(redirect)
                    .build()?,
            )
        };
        let for_redirects = policy.clone();
        let legacy = build(
            filtering.clone(),
            Policy::custom(move |attempt| {
                match redirect_decision(attempt.previous(), attempt.url(), &for_redirects) {
                    Decision::Follow => attempt.follow(),
                    Decision::Refuse(why) => attempt.error(why),
                }
            }),
        )?;
        let normal = build(filtering.clone(), Policy::none())?;
        let strict = if policy.is_enforcing() {
            build(filtering.public_only(), Policy::none())?
        } else {
            // Nothing is filtered: one client, one pool.
            normal.clone()
        };
        Ok(Self {
            strict,
            normal,
            legacy,
            resolver,
            policy,
        })
    }

    /// GET `range` of the file at `url` (`Range: bytes=first-last`), following redirects, and
    /// return the final response, whatever its status. The policy decides about every URL
    /// that the request goes to, as the module describes; the `Range` header goes with each
    /// of them. No encoding is asked for (`Accept-Encoding: identity`): the bytes are the
    /// file's.
    ///
    /// `range` must not be empty.
    ///
    /// A redirect status without a usable `Location` is a response like any other.
    #[allow(dead_code, reason = "the web seed worker calls it once it is switched")]
    pub(crate) async fn send_range(
        &self,
        url: &Url,
        range: Range<u64>,
    ) -> Result<Response, WebSeedHttpError> {
        debug_assert!(range.start < range.end, "an empty range");
        let range = format!("bytes={}-{}", range.start, range.end.saturating_sub(1));
        let mut visited: Vec<Url> = Vec::new();
        let mut current = url.clone();
        let mut from: Option<Reach> = None;
        loop {
            let reach = self.reach_of(&current, from).await?;
            let client = match reach {
                Reach::Global => &self.strict,
                Reach::LocalNetwork { .. } => &self.normal,
            };
            let response = client
                .get(current.clone())
                .header(RANGE, &range)
                .header(ACCEPT_ENCODING, "identity")
                .send()
                .await?;
            let Some(next) = redirect_target(&response, &current) else {
                return Ok(response);
            };
            visited.push(current);
            check_redirect(&visited, &next)?;
            from = Some(reach);
            current = next;
        }
    }

    /// Where a request to `url` would lead, if the policy allows it. `from` is where the
    /// request that was redirected here went.
    async fn reach_of(&self, url: &Url, from: Option<Reach>) -> Result<Reach, UrlBlocked> {
        let reach = match self.policy.inspect(url)? {
            Target::Ip(reach) => reach,
            Target::Name if !self.policy.is_enforcing() => Reach::Global,
            Target::Name => self.reach_of_name(url).await?,
        };
        self.policy.admit(url, reach, from)?;
        Ok(reach)
    }

    /// What the name in `url` leads to, by a lookup of it. A name that does not resolve is
    /// taken for global: its connection goes through the client that gives public addresses
    /// only, which looks the name up again, so nothing is lost by not knowing here.
    async fn reach_of_name(&self, url: &Url) -> Result<Reach, UrlBlocked> {
        let Some(host) = url.host_str() else {
            return Ok(Reach::Global);
        };
        let Ok(name) = Name::from_str(host) else {
            return Ok(Reach::Global);
        };
        let answer = match self.resolver.resolve(name).await {
            Ok(addresses) => addresses.collect::<Vec<_>>(),
            Err(error) => {
                debug!(host, %error, "web seed host name does not resolve, going on as public");
                return Ok(Reach::Global);
            }
        };
        self.policy.reach_of_answer(host, &answer)
    }

    /// The client of before [`Self::send_range`]: the redirect and resolver rules, without
    /// the check of the URL, and without resolving names before it follows a redirect. Only for
    /// the caller that has not switched to `send_range` yet.
    pub(crate) fn client(&self) -> &reqwest::Client {
        &self.legacy
    }
}

/// Where `response` redirects to, if it does: a redirect status with a `Location` that is a
/// URL or a reference that resolves against `base`.
fn redirect_target(response: &Response, base: &Url) -> Option<Url> {
    if !matches!(
        response.status(),
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    ) {
        return None;
    }
    let location = response.headers().get(LOCATION)?.to_str().ok()?;
    base.join(location).ok()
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
