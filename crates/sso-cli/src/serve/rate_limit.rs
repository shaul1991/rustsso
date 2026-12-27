//! How often a client may ask: a sliding window per class of route and client address and,
//! where a layer names one, per account or machine identity.
//!
//! [`MemoryRateLimitStore`] counts in this process; a store that instances share takes its
//! place through [`RateLimitStore`]. A refused request is not counted, and one that cannot
//! be judged is refused with `503`: no limit is lifted because the store is down.
//!
//! The client address is the peer of the connection. `X-Forwarded-For` is believed only from
//! a peer in [`RateLimitConfig::trusted_proxies`], and only back to the first address that is
//! no such proxy: everything left of that is what the client wrote.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use aws_lc_rs::hmac;
use axum::Json;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{CACHE_CONTROL, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::json;
use sso_crypto::SecretBytes;

const FORWARDED_FOR: &str = "x-forwarded-for";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteClass {
    AuthLogin,
    AuthSignup,
    AuthMfa,
    OauthToken,
    /// Asking about a token, or ending it.
    OauthIntrospect,
    /// The sign-in of operators, and the enrolment of the first one.
    AdminAuth,
    AdminApi,
    /// What a signed-in user changes about their account.
    AccountApi,
}

/// Where an operator is authenticated.
const ADMIN_AUTH: [&str; 4] = [
    "/admin/v1/session/start",
    "/admin/v1/session/finish",
    "/admin/v1/bootstrap/start",
    "/admin/v1/bootstrap/finish",
];

/// The realm in `path` and what is below it.
fn action_of(path: &str) -> Option<(&str, &str)> {
    let realm = path.strip_prefix("/auth/v1/realms/");
    let realm = realm.or_else(|| path.strip_prefix("/realms/"))?;
    realm.split_once('/')
}

impl RouteClass {
    /// The class of a request, or `None` for one that is not limited: it checks no
    /// credential and changes nothing of an account.
    #[must_use]
    pub fn of(method: &Method, path: &str) -> Option<Self> {
        if path.starts_with("/admin/v1/") {
            let signs_in = method == Method::POST && ADMIN_AUTH.contains(&path);
            return Some(if signs_in {
                Self::AdminAuth
            } else {
                Self::AdminApi
            });
        }
        if path.starts_with("/account/v1/") {
            let reads = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
            return (!reads).then_some(Self::AccountApi);
        }
        if path == "/auth/v1/mfa/verify" {
            return (method == Method::POST).then_some(Self::AuthMfa);
        }
        let (_, action) = action_of(path)?;
        let below = |prefixes: &[&str]| prefixes.iter().any(|p| action.starts_with(p));
        let class = match action {
            // A callback of an external provider is a `GET` that checks a credential.
            _ if below(&["idp/", "saml/"]) => return Some(Self::AuthLogin),
            _ if below(&["login/", "webauthn/login/", "recovery/"]) => Self::AuthLogin,
            _ if below(&["signup/"]) => Self::AuthSignup,
            // A user types the code of a device here, and could type others.
            "device" => return Some(Self::AuthMfa),
            "oauth2/token" | "oauth2/par" | "oauth2/device_authorization" => Self::OauthToken,
            "oauth2/introspect" | "oauth2/revoke" => Self::OauthIntrospect,
            _ => return None,
        };
        (method == Method::POST).then_some(class)
    }
}

/// At most `max_requests` in any `window_secs` seconds: 65,536 requests at the most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    pub max_requests: u32,
    pub window_secs: u32,
}

impl RateLimit {
    #[must_use]
    pub const fn new(max_requests: u32, window_secs: u32) -> Self {
        Self {
            max_requests,
            window_secs,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassLimits {
    pub per_ip: RateLimit,
    /// From wherever it is tried. Who knows a name can use this up for its owner, so it
    /// should be the wider of the two.
    pub per_account: RateLimit,
}

/// An address range, `10.0.0.0/8`, or a single address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct IpRange {
    base: u128,
    /// Of the 128 bits of the IPv6 form.
    prefix: u32,
}

/// The one 128-bit form of an address: IPv4 is mapped, as a dual-stack socket reports it.
fn bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().to_bits(),
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

impl IpRange {
    #[must_use]
    pub fn contains(self, ip: IpAddr) -> bool {
        let shift = 128 - self.prefix;
        (bits(ip) ^ self.base).checked_shr(shift).unwrap_or(0) == 0
    }
}

impl TryFrom<String> for IpRange {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let invalid = "it must be an IP address or a CIDR range";
        let mut parts = text.splitn(2, '/');
        let (ip, prefix) = (parts.next().unwrap_or_default(), parts.next());
        let ip: IpAddr = ip.parse().map_err(|_| invalid)?;
        let longest = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.map_or(Ok(longest), str::parse);
        let prefix: u32 = prefix.map_err(|_| invalid)?;
        (prefix <= longest).then_some(()).ok_or(invalid)?;
        Ok(Self {
            base: bits(ip),
            prefix: prefix + 128 - longest,
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimitConfig {
    /// Overrides [`default_limits`], class by class.
    pub limits: BTreeMap<RouteClass, ClassLimits>,
    /// The peers whose `X-Forwarded-For` is believed: none unless said otherwise.
    pub trusted_proxies: Vec<IpRange>,
}

/// What a class is limited to by default. A passkey sign-in is two requests.
#[must_use]
pub const fn default_limits(class: RouteClass) -> ClassLimits {
    let (max, secs) = match class {
        RouteClass::AuthLogin | RouteClass::AdminAuth => (20, 60),
        RouteClass::AuthSignup => (10, 600),
        RouteClass::AuthMfa => (10, 300),
        RouteClass::OauthToken => (120, 60),
        RouteClass::OauthIntrospect => (1200, 60),
        RouteClass::AdminApi => (300, 60),
        RouteClass::AccountApi => (60, 60),
    };
    ClassLimits {
        per_ip: RateLimit::new(max, secs),
        per_account: RateLimit::new(max * 2, secs),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateDecision {
    Allowed,
    /// Not counted. One will be allowed after this long.
    Limited {
        retry_after: Duration,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the rate limit store is unavailable")]
pub struct RateLimitUnavailable;

pub type HitFuture<'a> =
    Pin<Box<dyn Future<Output = Result<RateDecision, RateLimitUnavailable>> + Send + 'a>>;

/// Names what others must not read by its keyed digest (HMAC-SHA-256). A plain one hides
/// nothing here: there are few enough addresses and codes to try them all. Cheap to clone.
#[derive(Clone)]
pub struct NameDigest(hmac::Key);

/// No key.
impl std::fmt::Debug for NameDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NameDigest").finish_non_exhaustive()
    }
}

impl NameDigest {
    /// Instances that share a store need the same `key`.
    #[must_use]
    pub fn new(key: &SecretBytes) -> Self {
        Self(hmac::Key::new(hmac::HMAC_SHA256, key.expose()))
    }

    /// The digest of `name` among those of its `kind`.
    #[must_use]
    pub fn of(&self, kind: &'static str, name: &str) -> [u8; 32] {
        let mut mac = hmac::Context::with_key(&self.0);
        for part in ["rustsso/name-digest/v1", kind, name] {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part.as_bytes());
        }
        let mut digest = [0; 32];
        digest.copy_from_slice(mac.sign().as_ref());
        digest
    }
}

/// Where requests are counted. `hit` decides and counts in one step, so that of two
/// requests for the last place one gets it.
pub trait RateLimitStore: Send + Sync {
    /// Counts a request under `key` if `limit` allows one more. `key` is printable ASCII of
    /// at most 128 bytes and names nobody: an address or an account in it is a keyed digest.
    fn hit<'a>(&'a self, key: &'a str, limit: RateLimit) -> HitFuture<'a>;
}

/// Keys [`MemoryRateLimitStore`] holds.
const MAX_KEYS: usize = 16_384;
/// Requests it holds, of all keys together: 16 bytes each.
const MAX_HITS: usize = 262_144;
/// The highest limit there can be, so that one key alone never fills the store.
const MAX_REQUESTS: u32 = 65_536;

/// A store in the memory of this process, of at most 16,384 keys and 262,144 requests. For
/// more it forgets the keys whose window is over and, if that is not enough, those that were
/// idle the longest, down to seven eighths: many addresses never use the memory up.
pub struct MemoryRateLimitStore {
    windows: Mutex<Windows>,
    max_keys: usize,
    max_hits: usize,
}

#[derive(Default)]
struct Windows {
    keys: HashMap<String, Window>,
    /// How many requests all of `keys` hold.
    hits: usize,
}

struct Window {
    /// When the counted requests came, oldest first: never more than the limit.
    hits: VecDeque<Instant>,
    length: Duration,
}

impl Default for MemoryRateLimitStore {
    fn default() -> Self {
        Self {
            windows: Mutex::default(),
            max_keys: MAX_KEYS,
            max_hits: MAX_HITS,
        }
    }
}

impl Windows {
    fn len(&self) -> usize {
        self.keys.len()
    }

    /// Forgets keys other than `active` until at most seven eighths of `max_keys` and of
    /// `max_hits` are left. That much, so that not every request goes through all keys.
    fn make_room(&mut self, active: &str, now: Instant, max_keys: usize, max_hits: usize) {
        let mut hits = 0;
        self.keys.retain(|key, window| {
            let last = window.hits.back();
            let live = last.is_some_and(|last| now.duration_since(*last) < window.length);
            let stays = live || key == active;
            hits += if stays { window.hits.len() } else { 0 };
            stays
        });
        self.hits = hits;
        let (max_keys, max_hits) = (max_keys / 8 * 7, max_hits / 8 * 7);
        if self.len() <= max_keys && self.hits <= max_hits {
            return;
        }
        let others = self.keys.iter().filter(|(key, _)| *key != active);
        let mut others: Vec<_> = others
            .map(|(key, window)| (window.hits.back().copied(), window.hits.len(), key))
            .collect();
        others.sort_unstable();
        let (mut keys, mut hits) = (self.len(), self.hits);
        let idle = others.into_iter().take_while(|(_, held, _)| {
            let over = keys > max_keys || hits > max_hits;
            if over {
                keys -= 1;
                hits -= held;
            }
            over
        });
        let idle: Vec<String> = idle.map(|(_, _, key)| key.clone()).collect();
        for key in idle {
            self.keys.remove(&key);
        }
        self.hits = hits;
    }
}

impl MemoryRateLimitStore {
    fn hit_at(&self, key: &str, limit: RateLimit, now: Instant) -> RateDecision {
        let mut windows = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        let windows = &mut *windows;
        let length = Duration::from_secs(limit.window_secs.into());
        let mut known = false;
        if let Some(window) = windows.keys.get_mut(key) {
            known = true;
            window.length = length;
            let hits = &mut window.hits;
            let age = |hit: &Instant| now.duration_since(*hit);
            let passed = hits.iter().take_while(|hit| age(hit) >= length).count();
            hits.drain(..passed);
            windows.hits -= passed;
            // The bound is on requests, so what a burst took up must not outlive it.
            if passed > 0 && hits.capacity() / 4 > hits.len().max(4) {
                hits.shrink_to(hits.len() * 2);
            }
            let max = usize::try_from(limit.max_requests).unwrap_or(usize::MAX);
            // The one that has to leave the window before there is room again.
            let over = hits.len().checked_sub(max);
            if let Some(hit) = over.and_then(|over| hits.get(over)) {
                let retry_after = length.saturating_sub(age(hit));
                return RateDecision::Limited { retry_after };
            }
        }
        if windows.hits >= self.max_hits || (!known && windows.len() >= self.max_keys) {
            windows.make_room(key, now, self.max_keys, self.max_hits);
        }
        let window = windows
            .keys
            .entry(key.to_owned())
            .or_insert_with(|| Window {
                hits: VecDeque::new(),
                length,
            });
        window.hits.push_back(now);
        windows.hits += 1;
        RateDecision::Allowed
    }
}

impl RateLimitStore for MemoryRateLimitStore {
    fn hit<'a>(&'a self, key: &'a str, limit: RateLimit) -> HitFuture<'a> {
        let decision = self.hit_at(key, limit, Instant::now());
        Box::pin(std::future::ready(Ok(decision)))
    }
}

/// The account or machine identity a request is about, if a layer before [`enforce`] knows
/// it: an extension of the request. Untrusted text; only its digest is kept.
#[derive(Clone)]
pub struct RateLimitAccount(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitRefusal {
    /// `429`, with how many seconds to wait: at least one.
    Limited { retry_after_secs: u64 },
    /// `503`: the store did not answer, or the server does not know its peer.
    Unavailable,
}

impl IntoResponse for RateLimitRefusal {
    fn into_response(self) -> Response {
        let retry_after_secs = match self {
            Self::Limited { retry_after_secs } => retry_after_secs,
            Self::Unavailable => {
                let body = Json(json!({ "error": "temporarily_unavailable" }));
                let head = [(CACHE_CONTROL, "no-store")];
                return (StatusCode::SERVICE_UNAVAILABLE, head, body).into_response();
            }
        };
        let head = [
            (CACHE_CONTROL, "no-store".to_owned()),
            (RETRY_AFTER, retry_after_secs.to_string()),
        ];
        let body = json!({ "error": "rate_limited", "retry_after_secs": retry_after_secs });
        (StatusCode::TOO_MANY_REQUESTS, head, Json(body)).into_response()
    }
}

#[derive(Clone)]
pub struct RateLimiter {
    config: Arc<RateLimitConfig>,
    store: Arc<dyn RateLimitStore>,
    digest: NameDigest,
    /// Actions below a realm that this server has no route for.
    absent: &'static [&'static str],
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let config = &self.config;
        f.debug_struct("RateLimiter")
            .field("config", config)
            .finish_non_exhaustive()
    }
}

impl RateLimiter {
    /// `digest` names clients and accounts in `store`.
    ///
    /// # Errors
    /// A limit of no requests or no time, or of more than 65,536 requests.
    pub fn new(
        config: RateLimitConfig,
        store: Arc<dyn RateLimitStore>,
        digest: NameDigest,
    ) -> Result<Self, &'static str> {
        let limits = config.limits.values();
        for limit in limits.flat_map(|class| [class.per_ip, class.per_account]) {
            if limit.max_requests == 0 || limit.window_secs == 0 {
                return Err("a rate limit must allow at least one request in at least one second");
            }
            if limit.max_requests > MAX_REQUESTS {
                return Err("a rate limit must allow at most 65536 requests");
            }
        }
        Ok(Self {
            config: Arc::new(config),
            store,
            digest,
            absent: &[],
        })
    }

    /// Counts no request for `absent`, the end of paths below `/realms/{realm}/` or
    /// `/auth/v1/realms/{realm}/` that this server does not serve: their `404` must not use
    /// up what the routes of their class are allowed.
    #[must_use]
    pub const fn without(mut self, absent: &'static [&'static str]) -> Self {
        self.absent = absent;
        self
    }

    fn class_of(&self, method: &Method, path: &str) -> Option<RouteClass> {
        let class = RouteClass::of(method, path)?;
        let below = action_of(path).map(|(_, action)| action);
        let absent = below.is_some_and(|action| self.absent.contains(&action));
        (!absent).then_some(class)
    }

    /// The address a request of `peer` with `headers` comes from.
    #[must_use]
    pub fn client_ip(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let proxies = &self.config.trusted_proxies;
        let trusted = |ip: IpAddr| proxies.iter().any(|range| range.contains(ip));
        let mut client = peer.to_canonical();
        let forwarded: Vec<&HeaderValue> = headers.get_all(FORWARDED_FOR).iter().collect();
        let mut hops = forwarded
            .iter()
            .rev()
            .flat_map(|value| value.as_bytes().rsplit(|byte| *byte == b','));
        while trusted(client) {
            let hop = hops.next().and_then(|hop| std::str::from_utf8(hop).ok());
            let hop = hop.map(str::trim).and_then(|hop| {
                let with_port = || hop.parse::<SocketAddr>().map(|addr| addr.ip());
                hop.parse::<IpAddr>().or_else(|_| with_port()).ok()
            });
            // Nothing readable: the nearest proxy that is known stands for its clients.
            let Some(hop) = hop else { break };
            client = hop.to_canonical();
        }
        client
    }

    /// # Errors
    /// [`RateLimitRefusal`] if either has no request left, or the store did not answer.
    pub async fn check(
        &self,
        class: RouteClass,
        ip: IpAddr,
        account: Option<&str>,
    ) -> Result<(), RateLimitRefusal> {
        let limits = self.config.limits.get(&class).copied();
        let limits = limits.unwrap_or_else(|| default_limits(class));
        // One IPv6 customer has a /64, and as many addresses as they like in it.
        let network = match ip.to_canonical() {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64))),
        };
        let key = |kind, name: &str| {
            let digest = URL_SAFE_NO_PAD.encode(self.digest.of(kind, name));
            format!("{class:?}:{kind}:{digest}")
        };
        let mut keys = vec![(key("ip", &network.to_string()), limits.per_ip)];
        if let Some(account) = account {
            keys.push((key("account", account), limits.per_account));
        }
        for (key, limit) in keys {
            match self.store.hit(&key, limit).await {
                Ok(RateDecision::Allowed) => {}
                Ok(RateDecision::Limited { retry_after }) => {
                    let whole = retry_after.as_secs() + u64::from(retry_after.subsec_nanos() > 0);
                    let retry_after_secs = whole.max(1);
                    return Err(RateLimitRefusal::Limited { retry_after_secs });
                }
                Err(RateLimitUnavailable) => {
                    tracing::error!(?class, "the rate limit store did not answer");
                    return Err(RateLimitRefusal::Unavailable);
                }
            }
        }
        Ok(())
    }
}

/// The layer: `axum::middleware::from_fn_with_state(limiter, enforce)`. The server must be
/// started with `into_make_service_with_connect_info::<SocketAddr>()`: without a peer address
/// a limited route answers `503`.
/// # Errors
/// [`RateLimitRefusal`].
pub async fn enforce(
    State(limiter): State<RateLimiter>,
    request: Request,
    next: Next,
) -> Result<Response, RateLimitRefusal> {
    if let Some(class) = limiter.class_of(request.method(), request.uri().path()) {
        let peer = request.extensions().get::<ConnectInfo<SocketAddr>>();
        let Some(ConnectInfo(peer)) = peer else {
            tracing::error!("the server does not record the address of its peers");
            return Err(RateLimitRefusal::Unavailable);
        };
        let ip = limiter.client_ip(peer.ip(), request.headers());
        let account = request.extensions().get::<RateLimitAccount>();
        let account = account.map(|account| account.0.clone());
        limiter.check(class, ip, account.as_deref()).await?;
    }
    Ok(next.run(request).await)
}

#[cfg(test)]
mod tests {
    use super::{RateDecision::Allowed, *};

    fn digest(key: u8) -> NameDigest {
        NameDigest::new(&SecretBytes::new(vec![key; 32]))
    }

    /// Remembers every key it is asked for.
    #[derive(Default)]
    struct Seen(Mutex<Vec<String>>);

    impl RateLimitStore for Seen {
        fn hit<'a>(&'a self, key: &'a str, _: RateLimit) -> HitFuture<'a> {
            self.0.lock().unwrap().push(key.to_owned());
            Box::pin(std::future::ready(Ok(Allowed)))
        }
    }

    #[tokio::test]
    async fn a_store_learns_neither_the_address_nor_the_account() {
        let seen = Arc::new(Seen::default());
        for key in [1, 1, 2] {
            let config = RateLimitConfig::default();
            let limiter = RateLimiter::new(config, seen.clone(), digest(key)).unwrap();
            let ip = "203.0.113.9".parse().unwrap();
            let checked = limiter.check(RouteClass::OauthIntrospect, ip, Some("agent-1"));
            checked.await.unwrap();
        }
        let seen = seen.0.lock().unwrap().clone();
        assert_eq!(seen[..2], seen[2..4], "the same on every instance");
        assert_ne!(seen[0], seen[4], "nothing without the key");
        assert_ne!(seen[1], seen[5]);
        for key in &seen {
            assert!(key.len() <= 128 && key.is_ascii(), "{key}");
            assert!(
                !key.contains("203.0.113") && !key.contains("agent"),
                "{key}"
            );
        }
    }

    #[test]
    fn a_route_that_is_not_there_uses_nothing_up() {
        let config = RateLimitConfig::default();
        let limiter = RateLimiter::new(config, Arc::<Seen>::default(), digest(1)).unwrap();
        let of = |limiter: &RateLimiter, action: &str| {
            limiter.class_of(&Method::POST, &format!("/realms/eco/oauth2/{action}"))
        };
        assert_eq!(of(&limiter, "par"), Some(RouteClass::OauthToken));
        let limiter = limiter.without(&["oauth2/par"]);
        assert_eq!(of(&limiter, "par"), None);
        assert_eq!(of(&limiter, "token"), Some(RouteClass::OauthToken));
    }

    #[test]
    fn the_window_slides_and_a_refusal_is_not_counted() {
        let (store, start) = (MemoryRateLimitStore::default(), Instant::now());
        let limit = RateLimit::new(2, 10);
        let hit = |ms| store.hit_at("k", limit, start + Duration::from_millis(ms));
        let decisions = [0, 6_000, 9_000, 9_999, 10_000, 10_001].map(hit);
        let limited = [1_000, 1, 5_999].map(Duration::from_millis);
        let [a, b, c] = limited.map(|retry_after| RateDecision::Limited { retry_after });
        assert_eq!(decisions, [Allowed, Allowed, a, b, Allowed, c]);
    }

    #[test]
    fn memory_is_bounded_and_the_most_recent_keys_stay() {
        let (mut store, start) = (MemoryRateLimitStore::default(), Instant::now());
        store.max_keys = 16;
        let limit = RateLimit::new(1, 3600);
        let hit =
            |key: u64| store.hit_at(&key.to_string(), limit, start + Duration::from_millis(key));
        for key in 0..1000 {
            assert_eq!(hit(key), Allowed);
            assert!(store.windows.lock().unwrap().len() <= 16);
        }
        assert_ne!(hit(999), Allowed);
    }

    #[test]
    fn forwarded_for_is_believed_only_from_a_trusted_proxy() {
        let config = json!({ "trusted_proxies": ["10.0.0.0/8", "fd00::/8", "192.0.2.7"] });
        let config = serde_json::from_value(config).unwrap();
        let limiter =
            RateLimiter::new(config, Arc::<MemoryRateLimitStore>::default(), digest(1)).unwrap();
        // The peer, what each header says, and the client.
        for case in [
            "203.0.113.9 | 1.1.1.1 | 203.0.113.9",
            "10.0.0.1 | 10.0.0.1",
            "::ffff:10.0.0.1 | 203.0.113.9:4711 | 203.0.113.9",
            "10.0.0.1 | 1.1.1.1, 203.0.113.9 | 203.0.113.9",
            "10.0.0.1 | 1.1.1.1 | 203.0.113.9, 192.0.2.7 | 203.0.113.9",
            "fd00::1 | 2001:db8::1 | 2001:db8::1",
            "10.0.0.1 | 203.0.113.9, unknown | 10.0.0.1",
        ] {
            let parts: Vec<&str> = case.split(" | ").collect();
            let (client, peer) = (parts[parts.len() - 1], parts[0]);
            let mut headers = HeaderMap::new();
            for value in &parts[1..parts.len() - 1] {
                headers.append(FORWARDED_FOR, value.parse().unwrap());
            }
            let ip = limiter.client_ip(peer.parse().unwrap(), &headers);
            assert_eq!(ip.to_string(), client, "{case}");
        }
        for bad in ["", "10.0.0.0/33", "10.0.0.0/", "::/129", "proxy"] {
            assert!(IpRange::try_from(bad.to_owned()).is_err(), "{bad}");
        }
        let v4 = IpRange::try_from("0.0.0.0/0".to_owned()).unwrap();
        assert!(!v4.contains("::2".parse().unwrap()));
    }

    #[test]
    fn a_class_is_named_in_the_configuration_and_found_by_its_routes() {
        for (path, class) in [
            ("/auth/v1/realms/eco/login/passkey/start", "auth_login"),
            ("/auth/v1/realms/eco/signup/finish", "auth_signup"),
            ("/auth/v1/mfa/verify", "auth_mfa"),
            ("/realms/eco/oauth2/token", "oauth_token"),
            ("/realms/eco/oauth2/par", "oauth_token"),
            ("/realms/eco/oauth2/device_authorization", "oauth_token"),
            ("/auth/v1/realms/eco/device", "auth_mfa"),
            ("/realms/eco/oauth2/introspect", "oauth_introspect"),
            ("/realms/eco/oauth2/revoke", "oauth_introspect"),
            ("/admin/v1/session/start", "admin_auth"),
            ("/admin/v1/session/finish", "admin_auth"),
            ("/admin/v1/bootstrap/start", "admin_auth"),
            ("/admin/v1/bootstrap/finish", "admin_auth"),
            ("/admin/v1/session/logout", "admin_api"),
            ("/admin/v1/session/start/", "admin_api"),
            ("/admin/v1/keys/rotate", "admin_api"),
            ("/account/v1/logout", "account_api"),
            ("/account/v1/mfa/totp/verify", "account_api"),
        ] {
            let named = serde_json::from_value(json!(class)).unwrap();
            assert_eq!(RouteClass::of(&Method::POST, path), Some(named), "{path}");
        }
        let get = |path| RouteClass::of(&Method::GET, path);
        let callback = get("/auth/v1/realms/eco/idp/acme/callback");
        assert_eq!(callback, Some(RouteClass::AuthLogin));
        // Looking a device code up is a guess like answering it.
        let device = get("/auth/v1/realms/eco/device");
        assert_eq!(device, Some(RouteClass::AuthMfa));
        assert_eq!(get("/auth/v1/realms/eco/config").or(get("/healthz")), None);
        // To look is no sign-in, and a look at one's own account is not limited.
        let admin = get("/admin/v1/session/start");
        assert_eq!(admin, Some(RouteClass::AdminApi));
        assert_eq!(get("/realms/eco/oauth2/revoke"), None);
        let account = "/account/v1/session";
        for method in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert_eq!(RouteClass::of(&method, account), None, "{method}");
        }
        for method in [Method::PUT, Method::PATCH, Method::DELETE] {
            let class = RouteClass::of(&method, account);
            assert_eq!(class, Some(RouteClass::AccountApi), "{method}");
        }
        for (class, max, secs) in [
            (RouteClass::AuthLogin, 20, 60),
            (RouteClass::AuthSignup, 10, 600),
            (RouteClass::AuthMfa, 10, 300),
            (RouteClass::OauthToken, 120, 60),
            (RouteClass::OauthIntrospect, 1200, 60),
            (RouteClass::AdminAuth, 20, 60),
            (RouteClass::AdminApi, 300, 60),
            (RouteClass::AccountApi, 60, 60),
        ] {
            let limits = default_limits(class);
            assert_eq!(limits.per_ip, RateLimit::new(max, secs), "{class:?}");
            assert_eq!(limits.per_account, RateLimit::new(max * 2, secs));
        }
    }

    /// The store counts what it holds, and holds no more than it may.
    fn assert_bounded(store: &MemoryRateLimitStore) {
        let windows = store.windows.lock().unwrap();
        let held: usize = windows.keys.values().map(|window| window.hits.len()).sum();
        assert_eq!(windows.hits, held);
        assert!(windows.len() <= store.max_keys && held <= store.max_hits);
    }

    #[test]
    fn a_hundred_thousand_addresses_stay_within_both_bounds() {
        let (store, start) = (MemoryRateLimitStore::default(), Instant::now());
        let limit = RateLimit::new(20, 3600);
        for key in 0..100_000_u64 {
            let now = start + Duration::from_micros(key);
            for _ in 0..=key % 20 {
                assert_eq!(store.hit_at(&key.to_string(), limit, now), Allowed);
            }
            let windows = store.windows.lock().unwrap();
            assert!(windows.len() <= MAX_KEYS && windows.hits <= MAX_HITS);
            drop(windows);
            if key % 5_000 == 0 {
                assert_bounded(&store);
            }
        }
        assert_bounded(&store);
    }

    #[test]
    fn what_is_expired_goes_first_and_then_what_was_idle_the_longest() {
        let (mut store, start) = (MemoryRateLimitStore::default(), Instant::now());
        store.max_keys = 16;
        let at = |secs| start + Duration::from_secs(secs);
        let has = |store: &MemoryRateLimitStore, key: &str| {
            store.windows.lock().unwrap().keys.contains_key(key)
        };
        // The oldest is of a long window, the four after it of a short one.
        store.hit_at("long", RateLimit::new(1, 3600), at(0));
        for key in 0..15_u64 {
            let secs = if key < 4 { 10 } else { 3600 };
            store.hit_at(&key.to_string(), RateLimit::new(1, secs), at(1 + key));
        }
        store.hit_at("new", RateLimit::new(1, 3600), at(20));
        assert_bounded(&store);
        assert!(has(&store, "long") && has(&store, "4") && has(&store, "new"));
        assert!(!["0", "1", "2", "3"].iter().any(|key| has(&store, key)));
        // Nothing is expired: down to seven eighths, the longest idle first.
        for key in 20..24_u64 {
            store.hit_at(&key.to_string(), RateLimit::new(1, 3600), at(key));
        }
        assert_bounded(&store);
        assert!(!has(&store, "long") && !has(&store, "4") && has(&store, "5"));
        assert_eq!(store.windows.lock().unwrap().len(), 15);
    }

    #[test]
    fn a_limited_key_stays_limited_while_the_store_is_full() {
        let (mut store, start) = (MemoryRateLimitStore::default(), Instant::now());
        (store.max_keys, store.max_hits) = (1000, 64);
        let limit = RateLimit::new(60, 3600);
        let at = |ms| start + Duration::from_millis(ms);
        // Its own requests fill the store and push the others out, never itself.
        for other in 0..10_u64 {
            store.hit_at(&format!("other{other}"), limit, at(other));
        }
        for ms in 10..70 {
            assert_eq!(store.hit_at("k", limit, at(ms)), Allowed);
            assert_bounded(&store);
        }
        for ms in 70..500 {
            assert_ne!(store.hit_at("k", limit, at(ms)), Allowed);
        }
        assert_bounded(&store);
        // A refusal makes no room: whoever is left is left.
        assert!(store.windows.lock().unwrap().len() > 1);
    }

    #[test]
    fn expired_requests_are_counted_out_and_their_memory_is_returned() {
        let (store, start) = (MemoryRateLimitStore::default(), Instant::now());
        let limit = RateLimit::new(5000, 10);
        for _ in 0..5000 {
            assert_eq!(store.hit_at("k", limit, start), Allowed);
        }
        store.hit_at("k", limit, start + Duration::from_secs(10));
        assert_bounded(&store);
        let windows = store.windows.lock().unwrap();
        assert_eq!(windows.hits, 1);
        assert!(windows.keys["k"].hits.capacity() < 100);
    }

    #[test]
    fn a_limit_is_of_65536_requests_at_the_most() {
        for (max, taken) in [(0, false), (1, true), (65_536, true), (65_537, false)] {
            for wide in ["per_ip", "per_account"] {
                let mut limits = json!({
                    "per_ip": { "max_requests": 1, "window_secs": 1 },
                    "per_account": { "max_requests": 1, "window_secs": 1 },
                });
                limits[wide]["max_requests"] = json!(max);
                let config = json!({ "limits": { "admin_auth": limits } });
                let config = serde_json::from_value(config).unwrap();
                let limiter = RateLimiter::new(config, Arc::<Seen>::default(), digest(1));
                assert_eq!(limiter.is_ok(), taken, "{wide} {max}");
            }
        }
    }
}
