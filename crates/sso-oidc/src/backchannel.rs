//! Logout of one browser session: RP-initiated (`end_session`) request validation, the
//! Logout Tokens of the session's relying parties, and their SSRF-safe delivery
//! (`OpenID` Connect RP-Initiated Logout 1.0, Back-Channel Logout 1.0).
//!
//! A `backchannel_logout_uri` is a URL this server calls on a client's word, so it is
//! treated as hostile every time it is used ([`BackchannelLogoutDispatcher`]): `https`
//! only, no credentials, and every address the host resolves to must be a public one;
//! loopback, private, link-local (cloud metadata), CGNAT, unique-local and multicast
//! addresses are refused. The connection then goes to the address that was checked, not to
//! the name again, so a second DNS answer cannot move it. One attempt has five seconds, a
//! redirect is a failure and is never followed, and each relying party is delivered to on
//! its own task: a slow one delays neither the others nor the end of the session.
//!
//! This crate has no TLS client. The bytes go out through a [`LogoutTransport`] the host
//! supplies; the built-in [`PlainHttpTransport`] speaks `http` only, for loopback tests.

use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sso_domain::RedirectUriValidator;
use sso_storage::begin_realm_tx;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use crate::browser_login::{BrowserSsoSession, RedirectUrl};
use crate::error::{ErrorCode, OAuthError};
use crate::logout::{
    BACKCHANNEL_LOGOUT_EVENT, LogoutDelivery, LogoutDispatch, LogoutDispatchError,
    LogoutDispatcher, LogoutTokenClaims,
};
use crate::params::Params;
use crate::state::OidcState;
use crate::tokens::{IdClaims, Sensitive};

const LOGOUT_TOKEN_TTL: time::Duration = time::Duration::seconds(120);
const MAX_URI_LEN: usize = 2048;

/// Why a `backchannel_logout_uri` is not called.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogoutUriRefusal {
    /// Not an absolute `http(s)` URL of the plain shape `scheme://host[:port]/path?query`.
    Malformed,
    /// `http`, outside loopback test mode or to an address that is not loopback.
    NotHttps,
    /// The URL carries `user:password@`.
    Credentials,
    /// The host is, or resolves to, an address that is not public.
    ForbiddenAddress,
    Unresolvable,
}

/// A `backchannel_logout_uri` that passed every check, with the one address to connect to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutTarget {
    pub https: bool,
    /// As written in the URL: the `Host` header and, for `https`, the certificate name.
    pub host: String,
    /// The checked address. A transport must connect to this and must not resolve `host`.
    pub addr: SocketAddr,
    /// Path and query, starting with `/`.
    pub path: String,
}

/// The future of one `POST`: the HTTP status of the answer.
pub type LogoutPost<'a> =
    Pin<Box<dyn Future<Output = Result<u16, LogoutDispatchError>> + Send + 'a>>;

/// Carries one `POST` of an `application/x-www-form-urlencoded` body to `target.addr`
/// (TLS for `target.https`, verified against `target.host`) and reports the status of the
/// answer. It must not follow redirects and must not resolve names.
pub trait LogoutTransport: Send + Sync + std::fmt::Debug {
    fn post_form<'a>(&'a self, target: &'a LogoutTarget, body: &'a str) -> LogoutPost<'a>;
}

/// `http` without TLS, for relying parties on loopback in tests. Refuses `https` targets.
#[derive(Debug, Clone, Copy, Default)]
pub struct PlainHttpTransport;

impl LogoutTransport for PlainHttpTransport {
    fn post_form<'a>(&'a self, target: &'a LogoutTarget, body: &'a str) -> LogoutPost<'a> {
        Box::pin(async move {
            if target.https {
                return Err(LogoutDispatchError);
            }
            let failed = |_| LogoutDispatchError;
            let mut stream = tokio::net::TcpStream::connect(target.addr)
                .await
                .map_err(failed)?;
            let request = format!(
                "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-www-form-urlencoded\r\n\
                 Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
                target.path,
                target.host,
                body.len()
            );
            stream.write_all(request.as_bytes()).await.map_err(failed)?;
            // `HTTP/1.1 204`: the status line is all that is read of the answer.
            let mut head = [0_u8; 12];
            stream.read_exact(&mut head).await.map_err(failed)?;
            std::str::from_utf8(&head)
                .ok()
                .and_then(|head| head.strip_prefix("HTTP/1.")?.get(2..)?.parse().ok())
                .ok_or(LogoutDispatchError)
        })
    }
}

/// How the delivery of one Logout Token ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogoutDeliveryStatus {
    /// The relying party answered 200 or 204.
    Delivered,
    /// The URI was not called at all.
    Refused(LogoutUriRefusal),
    /// Any other status, a redirect included.
    Rejected(u16),
    TimedOut,
    /// No connection, or no HTTP answer.
    Unreachable,
}

/// The delivery outcome of one relying party.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpLogoutOutcome {
    pub client_id: String,
    pub jti: Uuid,
    pub status: LogoutDeliveryStatus,
}

/// Sends Logout Tokens to registered `backchannel_logout_uri`s, safely (see the module).
///
/// It is also a [`LogoutDispatcher`], so it can be the provider's
/// [`OidcConfig::logout_dispatcher`](crate::OidcConfig::logout_dispatcher).
#[derive(Debug, Clone)]
pub struct BackchannelLogoutDispatcher {
    transport: Arc<dyn LogoutTransport>,
    timeout: Duration,
    allow_loopback: bool,
}

impl BackchannelLogoutDispatcher {
    /// The longest one delivery attempt may take, resolution and connection included.
    pub const TIMEOUT: Duration = Duration::from_secs(5);

    /// A dispatcher for production: `https` to public addresses only.
    #[must_use]
    pub fn new(transport: Arc<dyn LogoutTransport>) -> Self {
        Self {
            transport,
            timeout: Self::TIMEOUT,
            allow_loopback: false,
        }
    }

    /// For tests against a relying party on this machine: loopback addresses are allowed,
    /// and `http` is allowed to them. Every other address is refused as in production.
    #[must_use]
    pub fn loopback_test_mode() -> Self {
        Self {
            allow_loopback: true,
            ..Self::new(Arc::new(PlainHttpTransport))
        }
    }

    /// A shorter attempt timeout. It can never exceed [`Self::TIMEOUT`].
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.min(Self::TIMEOUT);
        self
    }

    /// Checks `uri` and resolves it to the address a delivery connects to.
    ///
    /// # Errors
    /// The [`LogoutUriRefusal`] of the first check that fails.
    pub async fn resolve(&self, uri: &str) -> Result<LogoutTarget, LogoutUriRefusal> {
        let (https, host, port, path) = parse_logout_uri(uri)?;
        let literal = host.trim_matches(['[', ']']).parse::<IpAddr>();
        let addrs: Vec<SocketAddr> = match literal {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) if host.starts_with('[') => return Err(LogoutUriRefusal::Malformed),
            Err(_) => tokio::net::lookup_host((host, port))
                .await
                .map_err(|_| LogoutUriRefusal::Unresolvable)?
                .collect(),
        };
        // Every answer must pass: a name with one public and one internal address is refused.
        let addr = *addrs.first().ok_or(LogoutUriRefusal::Unresolvable)?;
        let loopback = |addr: &SocketAddr| addr.ip().to_canonical().is_loopback();
        if !addrs
            .iter()
            .all(|addr| is_public(addr.ip()) || (self.allow_loopback && loopback(addr)))
        {
            return Err(LogoutUriRefusal::ForbiddenAddress);
        }
        let plain_allowed = self.allow_loopback && addrs.iter().all(loopback);
        if !(https || plain_allowed) {
            return Err(LogoutUriRefusal::NotHttps);
        }
        let default_port = if https { 443 } else { 80 };
        Ok(LogoutTarget {
            https,
            host: if port == default_port {
                host.to_owned()
            } else {
                format!("{host}:{port}")
            },
            addr,
            path,
        })
    }

    /// One attempt at one relying party, within the timeout.
    pub async fn deliver(&self, delivery: &LogoutDelivery) -> RpLogoutOutcome {
        use LogoutDeliveryStatus as Status;
        let attempt = async {
            let target = match self.resolve(&delivery.uri).await {
                Ok(target) => target,
                Err(refusal) => return Status::Refused(refusal),
            };
            // A compact JWT needs no percent-encoding.
            let body = format!("logout_token={}", delivery.logout_token.expose());
            match self.transport.post_form(&target, &body).await {
                Ok(200 | 204) => Status::Delivered,
                Ok(status) => Status::Rejected(status),
                Err(LogoutDispatchError) => Status::Unreachable,
            }
        };
        let status = tokio::time::timeout(self.timeout, attempt).await;
        RpLogoutOutcome {
            client_id: delivery.client_id.clone(),
            jti: delivery.jti,
            status: status.unwrap_or(Status::TimedOut),
        }
    }

    /// Delivers to every relying party at once and reports each outcome, in the order of
    /// `deliveries`. It takes as long as the slowest one, at most the timeout. End the
    /// session before calling it, or spawn it: nothing about the session waits for this.
    pub async fn deliver_all(&self, deliveries: Vec<LogoutDelivery>) -> Vec<RpLogoutOutcome> {
        let tasks: Vec<_> = deliveries
            .into_iter()
            .map(|delivery| {
                let (dispatcher, id) = (self.clone(), (delivery.client_id.clone(), delivery.jti));
                let task = tokio::spawn(async move { dispatcher.deliver(&delivery).await });
                (task, id)
            })
            .collect();
        let mut outcomes = Vec::with_capacity(tasks.len());
        for (task, (client_id, jti)) in tasks {
            outcomes.push(task.await.unwrap_or(RpLogoutOutcome {
                client_id,
                jti,
                status: LogoutDeliveryStatus::Unreachable,
            }));
        }
        outcomes
    }
}

impl LogoutDispatcher for BackchannelLogoutDispatcher {
    fn dispatch<'a>(&'a self, delivery: &'a LogoutDelivery) -> LogoutDispatch<'a> {
        Box::pin(async move {
            match self.deliver(delivery).await.status {
                LogoutDeliveryStatus::Delivered => Ok(()),
                _ => Err(LogoutDispatchError),
            }
        })
    }
}

/// `(https, host, port, path and query)` of a URL of the one accepted shape.
pub(crate) fn parse_logout_uri(uri: &str) -> Result<(bool, &str, u16, String), LogoutUriRefusal> {
    use LogoutUriRefusal::Malformed;
    let printable = |b: u8| (0x21..=0x7e).contains(&b) && b != b'\\' && b != b'#';
    if uri.len() > MAX_URI_LEN || !uri.bytes().all(printable) {
        return Err(Malformed);
    }
    let (https, rest) = match (uri.strip_prefix("https://"), uri.strip_prefix("http://")) {
        (Some(rest), _) => (true, rest),
        (_, Some(rest)) => (false, rest),
        _ => return Err(Malformed),
    };
    let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    if authority.contains('@') {
        return Err(LogoutUriRefusal::Credentials);
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => {
            // `parse` alone would take a sign.
            let digits = port.bytes().all(|b| b.is_ascii_digit());
            let port = port.parse().ok().filter(|_| digits);
            (host, port.ok_or(Malformed)?)
        }
        _ => (authority, if https { 443 } else { 80 }),
    };
    let literal = (host.strip_prefix('[')).and_then(|host| host.strip_suffix(']'));
    let bracketed = literal.is_some_and(|ip| ip.parse::<Ipv6Addr>().is_ok());
    let name = |b: u8| b.is_ascii_alphanumeric() || b == b'.' || b == b'-';
    if host.is_empty() || port == 0 || !(bracketed || host.bytes().all(name)) {
        return Err(Malformed);
    }
    let slash = if path.starts_with('/') { "" } else { "/" };
    Ok((https, host, port, format!("{slash}{path}")))
}

/// Whether `ip` is an address on the public internet: none of loopback, private,
/// link-local (which holds the cloud metadata services), CGNAT, unique-local, NAT64,
/// documentation, multicast, reserved or unspecified.
fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_documentation()
                || v4.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && b & 0xc0 == 64)
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && b & 0xfe == 18))
        }
        IpAddr::V6(v6) => {
            let [a, b, ..] = v6.segments();
            // `::/16` holds loopback, unspecified and the IPv4-compatible range.
            !(a == 0
                || v6.is_multicast()
                || a & 0xfe00 == 0xfc00
                || a & 0xffc0 == 0xfe80
                || (a == 0x64 && b == 0xff9b)
                || (a == 0x2001 && b == 0xdb8))
        }
    }
}

/// A validated `end_session` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndSession {
    /// The verified claims of `id_token_hint`: the client that asks, and the subject and
    /// session (`sid`) it means. The host ends the session only if it is the browser's.
    pub hint: Option<IdClaims>,
    /// Where to send the user agent afterwards, `state` appended: an address the client
    /// registered for this, byte for byte.
    pub post_logout_redirect: Option<RedirectUrl>,
}

impl OidcState {
    /// Validates an RP-initiated logout request (`pairs`: `id_token_hint`, `client_id`,
    /// `post_logout_redirect_uri`, `state`). `registered` names the post-logout redirect
    /// URIs of a client id; the client registry is the host's, the schema has no column.
    ///
    /// The hint must be an ID token this realm signed with a key it still publishes. Its
    /// expiry is not enforced (RP-Initiated Logout §2): it is verified as of its own `iat`.
    ///
    /// # Errors
    /// `invalid_request`, answered directly: a hint that does not verify or names another
    /// client than `client_id`, or a `post_logout_redirect_uri` without a hint or not
    /// registered exactly. Nothing is ever redirected then.
    pub fn validate_end_session(
        &self,
        realm: &str,
        pairs: Vec<(String, String)>,
        registered: impl FnOnce(&str) -> Vec<String>,
    ) -> Result<EndSession, OAuthError> {
        self.realm(realm)?;
        let params = Params::from_pairs(pairs)?;
        let refused = OAuthError::invalid_request;
        let hint = match params.get("id_token_hint") {
            None => None,
            Some(token) => {
                let (aud, iat) = unverified_aud_iat(token)
                    .ok_or(refused("id_token_hint is not an ID token of this realm"))?;
                let claims = self
                    .verify_id_token(realm, &aud, token, iat)
                    .map_err(|_| refused("id_token_hint is not an ID token of this realm"))?;
                if params.get("client_id").is_some_and(|id| id != claims.aud) {
                    return Err(refused("id_token_hint was issued to another client"));
                }
                Some(claims)
            }
        };
        let post_logout_redirect = match (params.get("post_logout_redirect_uri"), &hint) {
            (None, _) => None,
            (Some(_), None) => {
                return Err(refused("post_logout_redirect_uri needs an id_token_hint"));
            }
            (Some(uri), Some(claims)) => {
                RedirectUriValidator::validate_exact(&registered(&claims.aud), uri)
                    .map_err(|_| refused("post_logout_redirect_uri is not registered"))?;
                let state: Vec<_> = params
                    .get("state")
                    .map(|s| ("state", s))
                    .into_iter()
                    .collect();
                Some(RedirectUrl::new(uri, &state))
            }
        };
        Ok(EndSession {
            hint,
            post_logout_redirect,
        })
    }

    /// A signed Logout Token for every relying party `session` signed in to that
    /// registered a `backchannel_logout_uri`: `iss`, `sub`, `sid`, `aud` = its client id,
    /// `iat`, `exp`, `jti`, the `events` member of the specification, and no `nonce`.
    ///
    /// # Errors
    /// `server_error` if the realm has no logout signing key that is its ring's active
    /// key, or the database fails.
    pub async fn session_logout_tokens(
        &self,
        realm: &str,
        session: &BrowserSsoSession,
        now: OffsetDateTime,
    ) -> Result<Vec<LogoutDelivery>, OAuthError> {
        self.realm(realm)?;
        if session.realm_id.as_str() != realm {
            return Err(OAuthError::new(
                ErrorCode::Forbidden,
                "the session is not of this realm",
            ));
        }
        let clients: Vec<&str> = session
            .active_rp_clients
            .iter()
            .map(String::as_str)
            .collect();
        let mut tx = begin_realm_tx(self.pool(), realm).await?;
        let relying_parties: Vec<(String, String)> = sqlx::query_as(
            "SELECT client_id, backchannel_logout_uri FROM clients \
             WHERE client_id = ANY($1) AND backchannel_logout_uri IS NOT NULL ORDER BY client_id",
        )
        .bind(clients)
        .fetch_all(&mut *tx)
        .await?;
        relying_parties
            .into_iter()
            .map(|(client_id, uri)| {
                let claims = LogoutTokenClaims {
                    iss: self.issuer(realm),
                    sub: session.subject_id,
                    aud: client_id.clone(),
                    iat: now.unix_timestamp(),
                    exp: (now + LOGOUT_TOKEN_TTL).unix_timestamp(),
                    jti: Uuid::now_v7(),
                    sid: Some(session.session_id.clone()),
                    events: json!({BACKCHANNEL_LOGOUT_EVENT: {}}),
                };
                let token = self.sign_logout_token(realm, &claims, now);
                Ok(LogoutDelivery {
                    realm: realm.to_owned(),
                    logout_token: Sensitive::new(token.ok_or(OAuthError::server_error())?),
                    client_id,
                    uri,
                    jti: claims.jti,
                    attempt: 1,
                })
            })
            .collect()
    }
}

/// `aud` and `iat` of a JWT nobody has verified yet: only what to verify it against.
fn unverified_aud_iat(token: &str) -> Option<(String, OffsetDateTime)> {
    let payload = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?;
    let claims: Value = serde_json::from_slice(&payload).ok()?;
    let iat = OffsetDateTime::from_unix_timestamp(claims.get("iat")?.as_i64()?).ok()?;
    Some((claims.get("aud")?.as_str()?.to_owned(), iat))
}

#[cfg(test)]
mod tests;
