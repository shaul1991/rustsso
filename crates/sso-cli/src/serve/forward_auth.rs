//! `GET /api/authz/forward-auth`: whether a reverse proxy may let a request through, for
//! Caddy `forward_auth`, Traefik `ForwardAuth` and nginx `auth_request`.
//!
//! The first [`AccessRule`] that matches the host and path decides; without one, access is
//! denied. A session is judged in the database on every request, by the rules of the portal.
//!
//! - `200` with `Remote-*`: the session satisfies the rule. `bypass` has no `Remote-*`.
//! - `302` to the portal: a browser asks for a page of an allowed host, and must sign in or
//!   give the second factor. `401` for anything else, and, with the `Location`, for nginx,
//!   which takes no `302` from `auth_request`.
//! - `403`: `deny`, no rule, another realm, no second factor, no group.
//! - `400`, `503`: the proxy did not say what is asked for; the database did not answer.
//!
//! The proxy must overwrite the headers of its [`TargetHeaders`] and drop every `Remote-*` a
//! client sent. The session cookie is host-only: it comes only to the host of the portal.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::header::{ACCEPT, CACHE_CONTROL, COOKIE, LOCATION, REFERRER_POLICY};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;
use sso_crypto::hash::sha256;
use sso_crypto::{MasterKek, PiiBinding, PiiCiphertext, PiiKeyRecord};
use sso_storage::{StorageError, begin_realm_tx, begin_tenant_tx};
use uuid::Uuid;
use webauthn_rs::prelude::Url;

use crate::portal::COOKIE_NAME;

pub const FORWARD_AUTH_PATH: &str = "/api/authz/forward-auth";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest URL that is looked at; it travels through `next` once more.
const MAX_URL: usize = 4096;

/// The live session of the token digest `$1`, by the rules of `portal::session`. A page is
/// many requests, so it is marked as seen at most every 15 seconds.
const LOAD_SESSION: &str = "WITH live AS ( \
         SELECT p.id, p.subject_id, p.state, p.mfa_verified_at, p.uv_verified_at, p.last_seen_at \
         FROM user_portal_sessions p JOIN realms r ON r.realm_id = p.realm_id \
         JOIN subjects s ON s.realm_id = p.realm_id AND s.sub = p.subject_id \
         WHERE p.realm_id = app_realm_id() AND p.token_hash = $1 \
           AND p.state IN ('active', 'mfa_pending') AND p.expires_at > clock_timestamp() \
           AND p.last_seen_at > clock_timestamp() - make_interval(secs => r.session_idle_sec) \
           AND s.status = 'active' AND s.session_version = p.session_version), \
     seen AS ( \
         UPDATE user_portal_sessions p SET last_seen_at = clock_timestamp() FROM live \
         WHERE p.id = live.id AND p.state <> 'revoked' \
           AND live.last_seen_at < clock_timestamp() - interval '15 seconds') \
     SELECT l.subject_id AS sub, l.state = 'mfa_pending' AS mfa_pending, \
            l.mfa_verified_at IS NOT NULL AS mfa, l.uv_verified_at <= to_timestamp(0) AS federated, \
            k.wrapped_dek, v.nonce, v.encrypted_payload \
     FROM live l LEFT JOIN pii_encryption_keys k ON k.sub = l.subject_id AND k.shredded_at IS NULL \
     LEFT JOIN pii_vault v ON v.sub = k.sub";
/// Whether `$1` holds the role `$3` of the application `$2` in the tenant of the transaction.
const IN_GROUP: &str = "SELECT EXISTS (SELECT 1 FROM tenant_memberships m \
     JOIN tenants t ON t.realm_id = m.realm_id AND t.tenant_id = m.tenant_id \
     WHERE m.realm_id = app_realm_id() AND m.tenant_id = app_tenant_id() AND m.sub = $1 \
       AND m.app_id = $2 AND m.role_key = $3 AND m.revoked_at IS NULL AND t.status = 'active')";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessLevel {
    #[default]
    Deny,
    /// Anybody, without a look at the session.
    Bypass,
    /// A signed-in session, which owes no second factor.
    OneFactor,
    /// One that verified a second factor.
    TwoFactor,
}

/// A role in one application of one tenant, whose own administrators grant it: the same role
/// of another tenant is another group.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredGroup {
    pub tenant_id: Uuid,
    pub app_id: String,
    pub role_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRule {
    /// `app.example.com`, or `*.example.com` for every host below it (and not itself).
    pub host: String,
    /// `/admin` is that path and everything below it, not `/administrator`. Default: all.
    pub path_prefix: Option<String>,
    pub access: AccessLevel,
    pub realm: Option<String>,
    /// The session must be in one of them, if there are any.
    #[serde(default)]
    pub groups: Vec<RequiredGroup>,
}

/// Who may reach what: the first rule that matches decides, and no match is `deny`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardAuthPolicy {
    pub rules: Vec<AccessRule>,
}

/// Which headers say what the client asked for. The others may be the client's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetHeaders {
    /// `X-Forwarded-Method`, `-Proto`, `-Host` and `-Uri` (Caddy, Traefik).
    #[default]
    Forwarded,
    /// `X-Original-Method` and `X-Original-URL` (nginx).
    OriginalUrl,
}

pub struct ForwardAuthConfig {
    /// The origin of the portal pages, e.g. `https://account.example.com`.
    pub portal_origin: String,
    pub realms: BTreeSet<String>,
    /// The realm to sign in to where the rule names none.
    pub default_realm: String,
    /// `host` or `host:port`: the only places `next` ever names.
    pub allowed_redirect_hosts: BTreeSet<String>,
    pub target_headers: TargetHeaders,
    pub policy: ForwardAuthPolicy,
    /// The key of the vault `Remote-Email` is read from; without it there is no such header.
    pub pii_kek: Option<MasterKek>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid forward-auth configuration: {0}")]
pub struct ForwardAuthConfigError(&'static str);

impl ForwardAuthConfigError {
    /// What is wrong, without the value.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        self.0
    }
}

/// Everything the gateway works with. Cheap to clone.
#[derive(Clone)]
pub struct ForwardAuthState {
    inner: Arc<(ForwardAuthConfig, PgPool)>,
}

impl ForwardAuthState {
    /// `pool` must be connected as `rustsso_app`.
    /// # Errors
    /// [`ForwardAuthConfigError`], also for a rule that could never match.
    pub fn new(config: ForwardAuthConfig, pool: PgPool) -> Result<Self, ForwardAuthConfigError> {
        let check = |ok: bool, reason| ok.then_some(()).ok_or(ForwardAuthConfigError(reason));
        let origin = Url::parse(&config.portal_origin).is_ok_and(|url| {
            let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
            url.origin().ascii_serialization() == config.portal_origin
                && (url.scheme() == "https" || url.scheme() == "http" && loopback)
        });
        check(origin, "the portal origin is not an https origin")?;
        let served = |realm: &String| config.realms.contains(realm);
        let default = served(&config.default_realm);
        check(default, "the default realm is not served")?;
        let host = |host: &str| Target::parse(&format!("https://{host}/"));
        for name in &config.allowed_redirect_hosts {
            let exact = host(name).is_some_and(|target| target.authority == *name);
            check(exact, "a redirect host is not a lower-case host[:port]")?;
        }
        for rule in &config.policy.rules {
            let name = rule.host.strip_prefix("*.").unwrap_or(&rule.host);
            let exact = host(name).is_some_and(|target| target.host == name);
            check(exact, "a rule's host is not a lower-case host")?;
            let path = rule.path_prefix.as_deref().unwrap_or("/");
            let plain = plain_path(path).is_some_and(|decoded| decoded == path);
            check(plain, "a rule's path is not a plain absolute path")?;
            let known = rule.realm.as_ref().is_none_or(served);
            check(known, "a rule's realm is not served")?;
            let open = matches!(rule.access, AccessLevel::Deny | AccessLevel::Bypass);
            let bare = rule.realm.is_none() && rule.groups.is_empty();
            check(bare || !open, "deny and bypass take no realm and no group")?;
        }
        Ok(Self {
            inner: Arc::new((config, pool)),
        })
    }
}

struct Target {
    url: Url,
    /// Without a trailing dot, which names the same host.
    host: String,
    /// `host`, or `host:port` where the port is not the scheme's own.
    authority: String,
    path: String,
}

/// `path` percent-decoded, if every server reads it alike: a rule on `/admin` must not be
/// walked around with `/public/..%2fadmin`.
fn plain_path(path: &str) -> Option<String> {
    let (mut bytes, mut decoded) = (path.bytes(), Vec::with_capacity(path.len()));
    while let Some(byte) = bytes.next() {
        let byte = if byte == b'%' {
            let mut digit = || char::from(bytes.next()?).to_digit(16);
            let byte = u8::try_from(digit()? << 4 | digit()?).ok()?;
            // `%25` could be decoded once more behind the proxy.
            (!matches!(byte, b'/' | b'%')).then_some(byte)?
        } else {
            byte
        };
        decoded.push(byte);
    }
    let decoded = String::from_utf8(decoded).ok()?;
    let mut segments = decoded.strip_prefix('/')?.split('/').peekable();
    while let Some(segment) = segments.next() {
        // `..;a=b` is `..` to a server that knows path parameters.
        let name = segment.split(';').next().unwrap_or_default();
        let last = segments.peek().is_none();
        if matches!(name, "." | "..") || name.is_empty() && !(last && segment.is_empty()) {
            return None;
        }
    }
    let hostile = decoded.contains(|c: char| c == '\\' || c.is_control());
    (!hostile).then_some(decoded)
}

impl Target {
    /// An absolute `http(s)` URL without credentials and with a plain path, judged as it was
    /// sent and not as a parser cleans it up.
    fn parse(url: &str) -> Option<Self> {
        if url.len() > MAX_URL || !url.bytes().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        let (scheme, rest) = url.split_once("://")?;
        let (raw_authority, raw_path) = rest.split_at(rest.find('/')?);
        let odd = raw_authority.is_empty() || raw_authority.contains(['@', '\\', '?', '#']);
        if odd || raw_path.contains('#') {
            return None;
        }
        let path = plain_path(raw_path.split('?').next()?)?;
        let url = Url::parse(url).ok()?;
        if !matches!(url.scheme(), "http" | "https") || !scheme.eq_ignore_ascii_case(url.scheme()) {
            return None;
        }
        let host = url.host_str()?;
        let host = host.strip_suffix('.').unwrap_or(host).to_owned();
        let authority = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.clone(),
        };
        (!host.is_empty()).then_some(Self {
            url,
            host,
            authority,
            path,
        })
    }

    /// The target and method the proxy names in `headers`: each header once, or not at all.
    fn of(headers: &HeaderMap, from: TargetHeaders) -> Option<(Self, String)> {
        let one = |name: &str| {
            let mut values = headers.get_all(name).iter();
            let value = values.next()?.to_str().ok()?;
            values.next().is_none().then_some(value)
        };
        let (url, method) = match from {
            TargetHeaders::OriginalUrl => (one("x-original-url")?.to_owned(), "x-original-method"),
            TargetHeaders::Forwarded => {
                let scheme = one("x-forwarded-proto")?;
                // A host with a slash in it would move the path.
                let host = one("x-forwarded-host").filter(|host| !host.contains('/'))?;
                let uri = one("x-forwarded-uri").filter(|uri| uri.starts_with('/'))?;
                (format!("{scheme}://{host}{uri}"), "x-forwarded-method")
            }
        };
        Some((Self::parse(&url)?, one(method)?.to_owned()))
    }
}

impl AccessRule {
    fn matches(&self, target: &Target) -> bool {
        let host = match self.host.strip_prefix('*') {
            // `.example.com`, with something before it.
            Some(suffix) => target.host.len() > suffix.len() && target.host.ends_with(suffix),
            None => target.host == self.host,
        };
        let prefix = self.path_prefix.as_deref().unwrap_or("/");
        let prefix = prefix.strip_suffix('/').unwrap_or(prefix);
        let below = target.path.strip_prefix(prefix);
        host && below.is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', ';']))
    }
}

/// Whether a browser asks for a page. A script that would take JSON is told `401`.
fn wants_html(headers: &HeaderMap) -> bool {
    let accept = headers.get_all(ACCEPT).iter();
    let accept: Vec<&str> = accept.filter_map(|value| value.to_str().ok()).collect();
    let accept = accept.join(",").to_ascii_lowercase();
    accept.contains("text/html") && !accept.contains("application/json")
}

#[derive(sqlx::FromRow)]
struct Live {
    sub: Uuid,
    mfa_pending: bool,
    mfa: bool,
    /// An external identity provider vouched for the user, and no passkey did.
    federated: bool,
    /// The profile in the vault, if there is one, and what opens it.
    wrapped_dek: Option<Vec<u8>>,
    nonce: Option<Vec<u8>>,
    encrypted_payload: Option<Vec<u8>>,
}

impl Live {
    /// The e-mail address in the vault; `None` if there is none, or it does not open.
    fn email(self, kek: &MasterKek, realm: &str) -> Option<String> {
        let sealed = PiiCiphertext {
            nonce: self.nonce?.try_into().ok()?,
            encrypted_payload: self.encrypted_payload?,
        };
        let (key, binding) = (self.wrapped_dek?, PiiBinding::new(realm, self.sub).ok()?);
        let plain = PiiKeyRecord::from_stored(key, None).decrypt(kek, &binding, &sealed);
        let failed = |_: &_| tracing::error!("forward-auth could not open a profile");
        let plain = plain.inspect_err(failed).ok()?;
        let profile: serde_json::Value = serde_json::from_slice(&plain).ok()?;
        profile["email"].as_str().map(str::to_owned)
    }
}

/// The realm and the token of the one session cookie in `headers`. Of two, one is planted:
/// neither is believed.
fn session_cookie(headers: &HeaderMap) -> Option<(&str, &str)> {
    fn named(pair: &str) -> Option<&str> {
        pair.trim().strip_prefix(COOKIE_NAME)?.strip_prefix('=')
    }
    let cookies = headers.get_all(COOKIE).iter();
    let cookies = cookies.filter_map(|header| header.to_str().ok());
    let mut tokens = cookies.flat_map(|all| all.split(';')).filter_map(named);
    let token = tokens.next().filter(|_| tokens.next().is_none())?;
    let (realm, random) = token.split_once('.')?;
    (random.len() == 43).then_some((realm, token))
}

/// `email` without CR, LF and other control characters. What is then no address of visible
/// ASCII is no header at all: an application must not take a mangled one for somebody.
fn email_header(email: &str) -> Option<HeaderValue> {
    let clean: String = email.chars().filter(|c| !c.is_control()).collect();
    let visible = clean.bytes().all(|b| b.is_ascii_graphic() && b != b',');
    let shaped = clean.matches('@').count() == 1 && !clean.contains(':');
    let header = HeaderValue::from_str(&clean).ok();
    header.filter(|_| visible && shaped)
}

enum Verdict {
    Allow(HeaderMap),
    /// Sign in (or, if `true`, give the second factor) at this realm.
    SignIn(String, bool),
    Forbidden,
}

async fn decide(
    state: &ForwardAuthState,
    target: &Target,
    headers: &HeaderMap,
) -> Result<Verdict, StorageError> {
    let (config, pool) = &*state.inner;
    let mut rules = config.policy.rules.iter();
    let Some(rule) = rules.find(|rule| rule.matches(target)) else {
        return Ok(Verdict::Forbidden);
    };
    match rule.access {
        AccessLevel::Deny => return Ok(Verdict::Forbidden),
        AccessLevel::Bypass => return Ok(Verdict::Allow(HeaderMap::new())),
        AccessLevel::OneFactor | AccessLevel::TwoFactor => {}
    }
    let wanted = rule.realm.as_ref().unwrap_or(&config.default_realm);
    let cookie = session_cookie(headers).filter(|(realm, _)| config.realms.contains(*realm));
    let sign_in = Ok(Verdict::SignIn(wanted.clone(), false));
    let Some((realm, token)) = cookie else {
        return sign_in;
    };
    let mut tx = begin_realm_tx(pool, realm).await?;
    let digest = sha256(token.as_bytes());
    let live = sqlx::query_as(LOAD_SESSION).bind(digest.as_slice());
    let live: Option<Live> = live.fetch_optional(&mut *tx).await?;
    tx.commit().await?;
    let Some(live) = live else {
        return sign_in;
    };
    if live.mfa_pending {
        return Ok(Verdict::SignIn(realm.to_owned(), true));
    }
    let of_realm = rule.realm.as_ref().is_none_or(|wanted| wanted == realm);
    if !of_realm || rule.access == AccessLevel::TwoFactor && !live.mfa {
        return Ok(Verdict::Forbidden);
    }
    let mut member = rule.groups.is_empty();
    for group in &rule.groups {
        let mut tx = begin_tenant_tx(pool, realm, group.tenant_id).await?;
        let held = sqlx::query_scalar(IN_GROUP).bind(live.sub);
        let held = held.bind(&group.app_id).bind(&group.role_key);
        member = held.fetch_one(&mut *tx).await?;
        tx.commit().await?;
        if member {
            break;
        }
    }
    if !member {
        return Ok(Verdict::Forbidden);
    }
    let mut remote = HeaderMap::new();
    let mfa = ["false", "true"][usize::from(live.mfa)];
    let method = ["passkey", "federated"][usize::from(live.federated)];
    // A UUID, a realm slug and fixed words: none can hold anything a header may not.
    for (name, value) in [
        ("remote-user", live.sub.to_string().as_str()),
        ("remote-realm", realm),
        ("remote-auth-method", method),
        ("remote-mfa-verified", mfa),
    ] {
        let Ok(value) = HeaderValue::from_str(value) else {
            return Ok(Verdict::Forbidden);
        };
        remote.insert(name, value);
    }
    let kek = config.pii_kek.as_ref();
    let email = kek.and_then(|kek| live.email(kek, realm));
    if let Some(email) = email.as_deref().and_then(email_header) {
        remote.insert("remote-email", email);
    }
    Ok(Verdict::Allow(remote))
}

/// Where a browser signs in to come back to `target`: `None` unless that is on an allowed
/// host, with TLS if the portal has it.
fn sign_in_url(
    config: &ForwardAuthConfig,
    target: &Target,
    (realm, mfa): (&str, bool),
) -> Option<HeaderValue> {
    let scheme = target.url.scheme();
    let secure = scheme == "https" || config.portal_origin.starts_with("http://");
    if !secure || !config.allowed_redirect_hosts.contains(&target.authority) {
        return None;
    }
    // The portal takes a path of its own origin as it is.
    let next = target.url.as_str();
    let path = next.strip_prefix(&config.portal_origin);
    let next = path.filter(|path| path.starts_with('/')).unwrap_or(next);
    let mut url = Url::parse(&config.portal_origin).ok()?;
    url.set_path(if mfa { "/mfa" } else { "/login" });
    url.query_pairs_mut()
        .append_pair("realm", realm)
        .append_pair("next", next);
    HeaderValue::from_str(url.as_str()).ok()
}

async fn answer(state: &ForwardAuthState, headers: &HeaderMap) -> Response {
    let config = &state.inner.0;
    let refuse =
        |status: StatusCode, code| (status, Json(json!({ "error": code }))).into_response();
    let Some((target, method)) = Target::of(headers, config.target_headers) else {
        return refuse(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let decided = tokio::time::timeout(REQUEST_TIMEOUT, decide(state, &target, headers)).await;
    let (realm, mfa) = match decided {
        Ok(Ok(Verdict::Allow(remote))) => return (StatusCode::OK, remote).into_response(),
        Ok(Ok(Verdict::Forbidden)) => return refuse(StatusCode::FORBIDDEN, "forbidden"),
        Ok(Ok(Verdict::SignIn(realm, mfa))) => (realm, mfa),
        failed => {
            let err = failed.map(Result::err);
            tracing::error!(error = ?err, "forward-auth could not ask the database");
            return refuse(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
        }
    };
    let code = ["unauthenticated", "mfa_required"][usize::from(mfa)];
    let mut response = refuse(StatusCode::UNAUTHORIZED, code);
    let page = matches!(method.as_str(), "GET" | "HEAD") && wants_html(headers);
    let location = sign_in_url(config, &target, (&realm, mfa)).filter(|_| page);
    if let Some(location) = location {
        if config.target_headers == TargetHeaders::Forwarded {
            response = StatusCode::FOUND.into_response();
        }
        response.headers_mut().insert(LOCATION, location);
    }
    response
}

async fn forward_auth(State(state): State<ForwardAuthState>, headers: HeaderMap) -> Response {
    let fixed = [
        (CACHE_CONTROL, "no-store"),
        (REFERRER_POLICY, "no-referrer"),
    ];
    (fixed, answer(&state, &headers).await).into_response()
}

pub fn build_forward_auth_router(state: ForwardAuthState) -> Router {
    Router::new()
        .route(FORWARD_AUTH_PATH, get(forward_auth))
        .with_state(state)
}
