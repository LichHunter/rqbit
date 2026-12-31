//! An HTTP client that checks every URL it goes to against the address policy of
//! [`crate::url_policy`]: for the requests whose URL a remote party chose (web seeds, trackers,
//! `.torrent` URLs).
//!
//! # How a request goes
//!
//! [`PolicyHttp::send`] makes the request and follows its redirects itself (the clients have
//! `redirect::Policy::none()`), so that every URL on the way is judged before anything is sent
//! to it:
//!
//! 1. [`check_redirect`]: the limit ([`MAX_REDIRECTS`](crate::url_policy::MAX_REDIRECTS)), the
//!    scheme, loops, https to http.
//! 2. [`AddressPolicy::inspect`]: names that mean this machine, IP literals (the connector does
//!    not resolve those, so a resolver can not see them).
//! 3. For a host name, a lookup with the resolver that the clients use, judged with
//!    [`AddressPolicy::reach_of_answer`]: that is what the name leads to.
//! 4. [`AddressPolicy::admit`]: the rules that depend on where the URL is and where the request
//!    came from (a redirect from a public address to the local network, the query string and
//!    the path rules of the policy's purpose).
//!
//! What the rules are, and which differ between web seeds, trackers and `.torrent` URLs, is in
//! the [`crate::url_policy`] docs.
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
//! With a policy that does not enforce (`allow_local_web_seeds`) there is one client without
//! filter, and no lookups of ours.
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

use std::{collections::HashSet, str::FromStr, sync::Arc};

use reqwest::{
    ClientBuilder, RequestBuilder, Response, StatusCode,
    dns::{Name, Resolve},
    header::LOCATION,
    redirect::Policy,
};
use tracing::debug;
use url::Url;

use crate::{
    url_policy::{AddressPolicy, FilteringResolver, Reach, Target, UrlBlocked, check_redirect},
    url_redact::redacted_url,
};

/// Why a request failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum PolicyHttpError {
    /// The policy refused a URL, before anything was sent to it. The refusal is the `source()`,
    /// so [`UrlBlocked::in_chain`] finds it through an `anyhow::Error` as well.
    #[error("{0}")]
    Blocked(#[source] UrlBlocked),
    /// The request failed. The policy can be the cause (the resolver of a client reports its
    /// refusals in here): see [`PolicyHttpError::blocked`].
    #[error(transparent)]
    Request(reqwest::Error),
}

impl From<UrlBlocked> for PolicyHttpError {
    fn from(error: UrlBlocked) -> Self {
        Self::Blocked(error)
    }
}

impl From<reqwest::Error> for PolicyHttpError {
    fn from(error: reqwest::Error) -> Self {
        Self::Request(error)
    }
}

impl PolicyHttpError {
    /// The policy error behind this one, if there is: the refusal itself, or one inside the
    /// chain of a request error.
    pub(crate) fn blocked(&self) -> Option<&UrlBlocked> {
        match self {
            Self::Blocked(blocked) => Some(blocked),
            Self::Request(error) => UrlBlocked::in_chain(error),
        }
    }

    /// Whether to give up on the URL: the policy refused it for a reason that does not
    /// change ([`UrlBlocked::is_permanent`]). Everything else (the network, the server, a
    /// lookup that DNS can change) is worth another try.
    pub(crate) fn is_permanent(&self) -> bool {
        self.blocked().is_some_and(UrlBlocked::is_permanent)
    }

    /// The error with the URL of the request as [`redacted_url`] writes it (no query string, no
    /// userinfo), for callers whose URL may hold a secret in its query but whose messages should
    /// still say where the request went. The URL of a `reqwest::Error` is the one of the hop that
    /// failed, which can be a redirect's target.
    pub(crate) fn redacted(self) -> Self {
        match self {
            Self::Request(error) => {
                let redacted = error.url().map(redacted_url);
                Self::Request(match redacted {
                    Some(url) => error.with_url(url),
                    None => error,
                })
            }
            blocked => blocked,
        }
    }

    /// The error without the URL of the request, for callers whose URL holds a secret (a
    /// tracker's passkey).
    pub(crate) fn without_url(self) -> Self {
        match self {
            Self::Request(error) => Self::Request(error.without_url()),
            blocked => blocked,
        }
    }
}

/// Told about the requests that [`PolicyHttp::send_logged`] makes, one call per HTTP request
/// (each hop of a redirect is one), so that whoever counts them counts what left the process.
pub(crate) trait RequestLog: Send + Sync {
    /// A request is about to be sent. A URL that the policy refused first is not told about.
    fn started(&self);
    /// The request that was told about was refused after all, before any connection was made
    /// (by the resolver of the client): it was not sent.
    fn refused(&self);
}

/// Nobody counts.
impl RequestLog for () {
    fn started(&self) {}
    fn refused(&self) {}
}

/// An HTTP client under the address policy: all requests whose URL a remote party chose go
/// through it.
#[derive(Clone)]
pub(crate) struct PolicyHttp {
    /// For the hops that lead to public addresses.
    strict: reqwest::Client,
    /// For the hops that lead to the local network.
    normal: reqwest::Client,
    /// The resolver that the clients use, unfiltered: for the lookup that judges a name.
    resolver: Arc<dyn Resolve>,
    policy: AddressPolicy,
}

impl PolicyHttp {
    /// `make_builder` gives a client builder with the proxy, the device, the user agent (it is
    /// called once per client); this adds the resolvers, which filter `resolver`'s answers,
    /// and the redirect handling. The names in `trusted_hosts` (lowercase) are resolved
    /// without filter.
    pub(crate) fn build(
        make_builder: &mut dyn FnMut() -> anyhow::Result<ClientBuilder>,
        resolver: Arc<dyn Resolve>,
        trusted_hosts: HashSet<String>,
        policy: AddressPolicy,
    ) -> anyhow::Result<Self> {
        let filtering = FilteringResolver::new(resolver.clone(), policy.clone(), trusted_hosts);
        let mut build = |filtering: FilteringResolver| {
            anyhow::Ok(
                make_builder()?
                    .dns_resolver(Arc::new(filtering))
                    .redirect(Policy::none())
                    .build()?,
            )
        };
        let normal = build(filtering.clone())?;
        let strict = if policy.is_enforcing() {
            build(filtering.public_only())?
        } else {
            // Nothing is filtered: one client, one pool.
            normal.clone()
        };
        Ok(Self {
            strict,
            normal,
            resolver,
            policy,
        })
    }

    /// GET `url`, following redirects, and return the final response, whatever its status.
    /// `prepare` adds what the request needs (headers, a timeout) to the request for each URL
    /// that it goes to; it is called once per hop. The policy decides about every one of
    /// them, as the module describes.
    ///
    /// A redirect status without a usable `Location` is a response like any other.
    pub(crate) async fn send(
        &self,
        url: &Url,
        prepare: impl Fn(RequestBuilder) -> RequestBuilder,
    ) -> Result<Response, PolicyHttpError> {
        self.send_logged(url, prepare, &()).await
    }

    /// As [`Self::send`], and tells `log` about every request of it: see [`RequestLog`]. The
    /// count is complete on every outcome, a failure and a cancelled future included (it is told
    /// as it goes, not at the end).
    pub(crate) async fn send_logged(
        &self,
        url: &Url,
        prepare: impl Fn(RequestBuilder) -> RequestBuilder,
        log: &dyn RequestLog,
    ) -> Result<Response, PolicyHttpError> {
        let mut visited: Vec<Url> = Vec::new();
        let mut current = url.clone();
        let mut from: Option<Reach> = None;
        loop {
            let reach = self.reach_of(&current, from).await?;
            let client = match reach {
                Reach::Global => &self.strict,
                Reach::LocalNetwork { .. } => &self.normal,
            };
            // Told before it is sent, so that a request that waits for its answer is counted.
            log.started();
            let response = match prepare(client.get(current.clone())).send().await {
                Ok(response) => response,
                Err(error) => {
                    if UrlBlocked::in_chain(&error).is_some() {
                        // The resolver of the client refused the address (a name that moved):
                        // there was no connection, so there was no request.
                        log.refused();
                    }
                    return Err(error.into());
                }
            };
            let Some(next) = redirect_target(&response, &current) else {
                return Ok(response);
            };
            visited.push(current);
            check_redirect(&visited, &next)?;
            from = Some(reach);
            current = next;
        }
    }

    /// The client of the hops on the local network, without the judgement of the URLs that
    /// `send` makes (only its resolver filters). For the tests that look at the resolver.
    #[cfg(test)]
    pub(crate) fn normal_client(&self) -> reqwest::Client {
        self.normal.clone()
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
                debug!(host, %error, "host name does not resolve, going on as public");
                return Ok(Reach::Global);
            }
        };
        self.policy.reach_of_answer(host, &answer)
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

#[cfg(test)]
pub(crate) mod tests;
