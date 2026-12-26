//! Outbound third-party API key broker (`REQ-07`).
//!
//! The server configures, per provider, which secret is used, which host it may be sent to and
//! in which header, and which clients may use it. An app names the provider and describes its
//! call; the broker looks the caller up in its own tables, records the attempt, fetches the
//! key, attaches it and sends the request itself. The app gets
//! the provider's response and nothing else: the key and the header that carries it never
//! leave the broker, and never appear in errors, `Debug` output or audit events.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::http::header::{AUTHORIZATION, CONTENT_ENCODING, TRANSFER_ENCODING};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use sso_domain::{Audience, AuditOutcome, AuditRecord, ClientId, Principal, RealmId, ValueError};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::BoxFuture;
use crate::audit::{AuditSink, AuditSinkError, Clock, emit, metadata, system_clock};

const REF_SCHEME: &str = "secret://";
const MAX_REF_LEN: usize = 255;
const MAX_PATH_LEN: usize = 2048;
const MIN_KEY_BYTES: usize = 16;

/// The name of a secret, as listed in `legacy_migration.outbound_key_refs`. Not a secret.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutboundKeyRef(String);

impl OutboundKeyRef {
    /// # Errors
    /// [`ValueError`] unless `value` is `secret://` followed by `/`-separated segments of
    /// lower-case letters, digits, `-`, `_` and `.`.
    pub fn new(value: impl Into<String>) -> Result<Self, ValueError> {
        const KIND: &str = "OutboundKeyRef";
        let value = value.into();
        if value.len() > MAX_REF_LEN {
            return Err(ValueError::TooLong {
                kind: KIND,
                max: MAX_REF_LEN,
            });
        }
        let well_formed = value.strip_prefix(REF_SCHEME).is_some_and(|path| {
            path.split('/').all(|segment| {
                !segment.is_empty()
                    && segment != "."
                    && segment != ".."
                    && segment
                        .bytes()
                        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.'))
            })
        });
        if well_formed {
            Ok(Self(value))
        } else {
            Err(ValueError::Malformed { kind: KIND })
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The reference without its scheme, which is how it is written to the audit log.
    fn path(&self) -> &str {
        &self.0[REF_SCHEME.len()..]
    }
}

/// The one origin a provider's key may be sent to: `https://host[:port]`, nothing more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundOrigin(String);

impl OutboundOrigin {
    /// # Errors
    /// [`ValueError`] unless `value` is an `https` URL made of a host and an optional port:
    /// no userinfo, path, query or fragment.
    pub fn new(value: &str) -> Result<Self, ValueError> {
        const MALFORMED: ValueError = ValueError::Malformed {
            kind: "OutboundOrigin",
        };
        let authority = value.strip_prefix("https://").ok_or(MALFORMED)?;
        let host = authority
            .rsplit_once(':')
            .map_or(authority, |(host, port)| {
                if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
                    host
                } else {
                    ""
                }
            });
        let host_ok = !host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
            });
        if host_ok {
            Ok(Self(authority.to_owned()))
        } else {
            Err(MALFORMED)
        }
    }

    /// `host[:port]`.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.0
    }
}

/// How the provider expects its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundAuthScheme {
    /// `Authorization: Bearer <key>`.
    Bearer,
    /// The bare key in the named header, e.g. `X-Api-Key`.
    Header(HeaderName),
}

impl OutboundAuthScheme {
    fn header_name(&self) -> &HeaderName {
        match self {
            Self::Bearer => &AUTHORIZATION,
            Self::Header(name) => name,
        }
    }
}

/// Server-side configuration of one provider. Callers cannot change or override any of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundProviderPolicy {
    pub secret_ref: OutboundKeyRef,
    pub origin: OutboundOrigin,
    pub auth: OutboundAuthScheme,
}

/// The secret manager could not produce a key. Carries nothing about the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SecretStoreError {
    #[error("secret reference does not exist")]
    NotFound,
    #[error("secret store is unavailable")]
    Unavailable,
}

/// The secret manager holding third-party API keys. The broker accepts only keys of at least
/// 16 visible ASCII bytes (no whitespace).
pub trait OutboundSecretStore: Send + Sync {
    fn fetch<'a>(
        &'a self,
        key_ref: &'a OutboundKeyRef,
    ) -> BoxFuture<'a, Result<Zeroizing<String>, SecretStoreError>>;
}

/// The provider could not be reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("outbound transport failed")]
pub struct OutboundTransportError;

/// The HTTP client the broker sends through. It is part of the broker: the request it is
/// handed carries the provider key (in a header flagged sensitive), so an implementation must
/// send it to the request's URI as is, follow no redirects, and log neither headers nor body.
pub trait OutboundTransport: Send + Sync {
    fn send(
        &self,
        request: Request<Vec<u8>>,
    ) -> BoxFuture<'_, Result<Response<Vec<u8>>, OutboundTransportError>>;
}

/// Server-side outbound configuration of one client. Only the broker holds it; a caller can
/// neither pass one in nor change it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundClientPolicy {
    pub client_id: ClientId,
    /// `legacy_migration.outbound_key_refs` of that client.
    pub allowed_outbound_refs: BTreeSet<OutboundKeyRef>,
}

/// What an app asks the broker to send. It names a provider; it cannot name a host, a secret,
/// an authentication header or the client it claims to be.
#[derive(Debug, Clone)]
pub struct OutboundRequest {
    /// Key of the provider in the broker's server-side policy table.
    pub provider: String,
    pub method: Method,
    /// Origin-form target on the provider's host: `/v1/shipments?limit=10`.
    pub path_and_query: String,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

/// The provider's answer, reduced to its status, body and a few harmless headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

/// Why no provider response was returned. Carries neither the key nor the reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OutboundError {
    #[error("caller is not a client registered for outbound calls")]
    ClientNotRegistered,
    #[error("no outbound provider is registered under this name")]
    ProviderNotRegistered,
    #[error("client is not allowed to use this outbound key reference")]
    RefNotAllowed,
    #[error("outbound request target or headers are not acceptable")]
    InvalidRequest,
    #[error("outbound key could not be fetched")]
    SecretUnavailable,
    #[error("outbound key does not meet the broker's key requirements")]
    UnusableSecret,
    #[error("provider could not be reached")]
    TransportFailed,
    #[error("provider response was withheld because its body is encoded")]
    ResponseNotInspectable,
    #[error("provider response was withheld because it repeated the outbound key")]
    ResponseExposedSecret,
    #[error("audit log is unavailable")]
    AuditUnavailable,
}

impl OutboundError {
    #[must_use]
    pub fn status(self) -> StatusCode {
        match self {
            Self::ClientNotRegistered | Self::ProviderNotRegistered | Self::RefNotAllowed => {
                StatusCode::FORBIDDEN
            }
            Self::InvalidRequest => StatusCode::BAD_REQUEST,
            Self::TransportFailed | Self::ResponseNotInspectable | Self::ResponseExposedSecret => {
                StatusCode::BAD_GATEWAY
            }
            _ => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

/// An origin-form target that cannot leave the provider's host or smuggle anything.
fn valid_target(target: &str) -> bool {
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    let lowered = path.to_ascii_lowercase();
    target.len() <= MAX_PATH_LEN
        && target.starts_with('/')
        && !target.starts_with("//")
        && target
            .bytes()
            .all(|b| matches!(b, 0x21..=0x7e) && !matches!(b, b'\\' | b'#'))
        && !path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
        && !["%2e", "%2f", "%5c"]
            .iter()
            .any(|escape| lowered.contains(escape))
}

/// Request headers a caller may never set: credentials, the target host, and the framing and
/// hop-by-hop headers the transport generates itself. `HeaderName` is always lower-case, so
/// the match ignores how the caller spelled them.
const FORBIDDEN_REQUEST_HEADERS: [&str; 10] = [
    "authorization",
    "cookie",
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "upgrade",
];

fn forbidden_request_header(name: &HeaderName, key_header: &HeaderName) -> bool {
    name == key_header
        || name.as_str().starts_with("proxy-")
        || FORBIDDEN_REQUEST_HEADERS.contains(&name.as_str())
}

/// The only provider response headers handed back to the app. Everything else is dropped,
/// `Set-Cookie`, `Location`, `WWW-Authenticate` and `Authorization` included.
const RESPONSE_HEADERS: [&str; 7] = [
    "content-type",
    "content-language",
    "cache-control",
    "etag",
    "last-modified",
    "retry-after",
    "x-request-id",
];

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn hex_byte(high: u8, low: u8) -> Option<u8> {
    let high = char::from(high).to_digit(16)?;
    let low = char::from(low).to_digit(16)?;
    u8::try_from(high << 4 | low).ok()
}

fn percent_decoded(bytes: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if !bytes.contains(&b'%') {
        return None;
    }
    let mut decoded = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        if let [b'%', high, low, ..] = &bytes[i..]
            && let Some(byte) = hex_byte(*high, *low)
        {
            decoded.push(byte);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    (decoded.len() < bytes.len()).then_some(decoded)
}

fn json_escape(bytes: &[u8]) -> Option<(char, usize)> {
    let [b'\\', escape, ..] = bytes else {
        return None;
    };
    let value = match *escape {
        b'"' | b'\\' | b'/' => char::from(*escape),
        b'b' => '\u{8}',
        b'f' => '\u{c}',
        b'n' => '\n',
        b'r' => '\r',
        b't' => '\t',
        b'u' => {
            // A scalar is either one BMP escape or a pair of UTF-16 surrogate escapes.
            let units = bytes.as_chunks::<6>().0.iter().take(2).map_while(|chunk| {
                let [b'\\', b'u', a, b, c, d] = chunk else {
                    return None;
                };
                Some(u16::from_be_bytes([hex_byte(*a, *b)?, hex_byte(*c, *d)?]))
            });
            let scalar = char::decode_utf16(units).next()?.ok()?;
            return Some((scalar, 6 * scalar.len_utf16()));
        }
        _ => return None,
    };
    Some((value, 2))
}

/// Headers and binary bodies can contain escaped fragments outside a JSON document.
/// Keep malformed escapes verbatim so they cannot suppress a later valid escape.
fn json_unescaped(bytes: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if !bytes.contains(&b'\\') {
        return None;
    }
    let mut decoded = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        if let Some((ch, consumed)) = json_escape(&bytes[i..]) {
            decoded.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
            i += consumed;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    (decoded.len() < bytes.len()).then_some(decoded)
}

/// The shapes in which a provider could hand the key back, built once per call and wiped
/// afterwards.
struct KeyForms {
    /// The key and its hex encoding, lower-cased; matched against lower-cased text.
    caseless: [Zeroizing<Vec<u8>>; 2],
    /// Base64 of the key at each of the three byte alignments, in both alphabets and without
    /// the first and last characters that depend on neighbouring bytes. This also finds the
    /// key inside a longer encoded string, such as a Base64 `Bearer <key>` header.
    base64: Vec<Zeroizing<Vec<u8>>>,
}

impl KeyForms {
    fn new(key: &[u8]) -> Result<Self, OutboundError> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        if key.len() < MIN_KEY_BYTES || !key.iter().all(u8::is_ascii_graphic) {
            return Err(OutboundError::UnusableSecret);
        }
        let mut base64 = Vec::with_capacity(6);
        for (lead, skip) in [(0, 0), (1, 2), (2, 3)] {
            let mut padded = Zeroizing::new(vec![0u8; lead]);
            padded.extend_from_slice(key);
            let encoded = Zeroizing::new(STANDARD_NO_PAD.encode(padded.as_slice()));
            let end = encoded.len() - usize::from(padded.len() % 3 != 0);
            // Every alignment must be inspectable before dispatch.
            let stable = encoded
                .as_bytes()
                .get(skip..end)
                .filter(|slice| !slice.is_empty())
                .ok_or(OutboundError::UnusableSecret)?;
            let url_safe = stable
                .iter()
                .map(|b| match b {
                    b'+' => b'-',
                    b'/' => b'_',
                    other => *other,
                })
                .collect();
            base64.push(Zeroizing::new(stable.to_vec()));
            base64.push(Zeroizing::new(url_safe));
        }
        let hex = key
            .iter()
            .flat_map(|byte| [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 15)]])
            .collect();
        Ok(Self {
            caseless: [
                Zeroizing::new(key.to_ascii_lowercase()),
                Zeroizing::new(hex),
            ],
            base64,
        })
    }

    /// Inspect each intermediate form, allowing one JSON and one percent layer in either order.
    fn appear_in(&self, text: &[u8]) -> bool {
        self.matches(text)
            || json_unescaped(text).is_some_and(|json| {
                self.matches(&json) || percent_decoded(&json).is_some_and(|raw| self.matches(&raw))
            })
            || percent_decoded(text).is_some_and(|decoded| {
                self.matches(&decoded)
                    || json_unescaped(&decoded).is_some_and(|raw| self.matches(&raw))
            })
    }

    fn matches(&self, text: &[u8]) -> bool {
        let lowered = Zeroizing::new(text.to_ascii_lowercase());
        self.caseless.iter().any(|form| contains(&lowered, form))
            || self.base64.iter().any(|form| contains(text, form))
    }
}

/// Sends provider requests on behalf of apps, with the provider key attached inside.
pub struct OutboundBroker {
    providers: BTreeMap<String, OutboundProviderPolicy>,
    clients: BTreeMap<(RealmId, Audience), OutboundClientPolicy>,
    secrets: Arc<dyn OutboundSecretStore>,
    transport: Arc<dyn OutboundTransport>,
    audit: Arc<dyn AuditSink>,
    clock: Clock,
}

impl OutboundBroker {
    /// Both tables are server configuration, fixed when the broker is built:
    /// `providers` by provider name, and `clients` by the realm and audience a verified
    /// [`Principal`] carries. The gateway normalises every credential of a client to that
    /// client's own audience, so `(realm, aud)` names the calling client without trusting
    /// anything the caller says about itself.
    #[must_use]
    pub fn new(
        providers: BTreeMap<String, OutboundProviderPolicy>,
        clients: BTreeMap<(RealmId, Audience), OutboundClientPolicy>,
        secrets: Arc<dyn OutboundSecretStore>,
        transport: Arc<dyn OutboundTransport>,
        audit: Arc<dyn AuditSink>,
    ) -> Self {
        Self {
            providers,
            clients,
            secrets,
            transport,
            audit,
            clock: system_clock(),
        }
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Sends `request` to its provider for `principal` and returns the provider's response.
    ///
    /// 1. The client is looked up in the broker's own table by `principal.realm` and
    ///    `principal.aud`; it must be registered, the provider must be registered, and the
    ///    client's server-side allow-list must contain the provider's secret reference.
    /// 2. The target must stay on the provider's origin, and the caller may not set
    ///    credentials, `Host`, framing or hop-by-hop headers, any `Proxy-*` header, or the
    ///    provider's key header.
    /// 3. An `outbound.dispatch_attempt` audit event is written. If that fails, nothing is
    ///    fetched or sent.
    /// 4. The key is fetched and the request sent. A response with `Content-Encoding` or
    ///    `Transfer-Encoding`, or one that repeats the key in any common encoding, is
    ///    withheld; of its headers only a fixed harmless set is returned.
    /// 5. `outbound.dispatch_succeeded` or `outbound.dispatch_failed` is written; a response
    ///    whose outcome cannot be audited is not returned.
    ///
    /// A request refused in step 1 or 2 is audited as `outbound.dispatch_refused`.
    ///
    /// # Errors
    /// The [`OutboundError`] naming why no response was returned.
    pub async fn send(
        &self,
        principal: &Principal,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, OutboundError> {
        let client = self
            .clients
            .get(&(principal.realm.clone(), principal.aud.clone()));
        let provider = self.providers.get_key_value(&request.provider);
        let method = match request.method.as_str() {
            standard @ ("GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "CONNECT" | "OPTIONS"
            | "TRACE" | "PATCH") => standard,
            _ => "OTHER",
        };
        let mut fields = metadata([("method", method.to_owned())]);
        if let Some(client) = client {
            fields.insert("client_id".to_owned(), client.client_id.to_string());
        }
        // The registered provider key identifies the route. Both path and query can carry secrets.
        if let Some((provider_id, policy)) = provider {
            fields.insert("provider".to_owned(), provider_id.clone());
            fields.insert(
                "outbound_ref".to_owned(),
                policy.secret_ref.path().to_owned(),
            );
        }

        let admitted = match (client, provider) {
            (None, _) => Err(OutboundError::ClientNotRegistered),
            (_, None) => Err(OutboundError::ProviderNotRegistered),
            (Some(client), Some((_, policy))) => {
                if client.allowed_outbound_refs.contains(&policy.secret_ref) {
                    Self::target(policy, &request).map(|uri| (policy, uri))
                } else {
                    Err(OutboundError::RefNotAllowed)
                }
            }
        };
        let (policy, uri) = match admitted {
            Ok(admitted) => admitted,
            Err(error) => {
                fields.insert("reason".to_owned(), error.to_string());
                // The request is refused whether or not this event can be written.
                let _ = self
                    .record(
                        principal,
                        "outbound.dispatch_refused",
                        AuditOutcome::Deny,
                        fields,
                    )
                    .await;
                return Err(error);
            }
        };

        self.record(
            principal,
            "outbound.dispatch_attempt",
            AuditOutcome::Allow,
            fields.clone(),
        )
        .await
        .map_err(|_| OutboundError::AuditUnavailable)?;

        let result = self.exchange(policy, uri, request).await;
        let (event_type, outcome) = match &result {
            Ok(response) => {
                fields.insert("status".to_owned(), response.status.as_u16().to_string());
                ("outbound.dispatch_succeeded", AuditOutcome::Allow)
            }
            Err(error) => {
                fields.insert("reason".to_owned(), error.to_string());
                ("outbound.dispatch_failed", AuditOutcome::Error)
            }
        };
        let audited = self.record(principal, event_type, outcome, fields).await;
        match (result, audited) {
            (Ok(_), Err(_)) => Err(OutboundError::AuditUnavailable),
            (result, _) => result,
        }
    }

    async fn record(
        &self,
        principal: &Principal,
        event_type: &str,
        outcome: AuditOutcome,
        fields: BTreeMap<String, String>,
    ) -> Result<(), AuditSinkError> {
        emit(
            self.audit.as_ref(),
            AuditRecord {
                occurred_at: (self.clock)(),
                realm_id: principal.realm.clone(),
                tenant_id: principal.tenant_id,
                subject_sub: Some(principal.sub),
                actor_sub: principal.act.as_ref().map(|act| act.current().sub),
                auth_method: principal.auth_method,
                event_type: event_type.to_owned(),
                outcome,
                ip_country: None,
                metadata: fields,
            },
        )
        .await
    }

    /// The URI the request will be sent to, if its target and headers are acceptable.
    fn target(
        policy: &OutboundProviderPolicy,
        request: &OutboundRequest,
    ) -> Result<Uri, OutboundError> {
        let key_header = policy.auth.header_name();
        if !valid_target(&request.path_and_query)
            || request
                .headers
                .keys()
                .any(|name| forbidden_request_header(name, key_header))
        {
            return Err(OutboundError::InvalidRequest);
        }
        let authority = policy.origin.authority();
        let uri: Uri = format!("https://{authority}{}", request.path_and_query)
            .parse()
            .map_err(|_| OutboundError::InvalidRequest)?;
        // Whatever the target looked like, the parsed URI must still be the policy's origin.
        if uri.scheme_str() == Some("https")
            && uri.authority().map(axum::http::uri::Authority::as_str) == Some(authority)
        {
            Ok(uri)
        } else {
            Err(OutboundError::InvalidRequest)
        }
    }

    async fn exchange(
        &self,
        policy: &OutboundProviderPolicy,
        uri: Uri,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, OutboundError> {
        let key = self
            .secrets
            .fetch(&policy.secret_ref)
            .await
            .map_err(|_| OutboundError::SecretUnavailable)?;
        let key_forms = KeyForms::new(key.as_bytes())?;
        let mut credential = match &policy.auth {
            OutboundAuthScheme::Bearer => {
                HeaderValue::from_str(&Zeroizing::new(format!("Bearer {}", key.as_str())))
            }
            OutboundAuthScheme::Header(_) => HeaderValue::from_str(&key),
        }
        .map_err(|_| OutboundError::UnusableSecret)?;
        credential.set_sensitive(true);

        let mut outgoing = Request::new(request.body);
        *outgoing.method_mut() = request.method;
        *outgoing.uri_mut() = uri;
        *outgoing.headers_mut() = request.headers;
        outgoing
            .headers_mut()
            .insert(policy.auth.header_name().clone(), credential);

        let response = self
            .transport
            .send(outgoing)
            .await
            .map_err(|_| OutboundError::TransportFailed)?;
        let (parts, body) = response.into_parts();
        // An encoded body cannot be searched for the key, so it is not passed on at all.
        if parts.headers.contains_key(CONTENT_ENCODING)
            || parts.headers.contains_key(TRANSFER_ENCODING)
        {
            return Err(OutboundError::ResponseNotInspectable);
        }
        // Inspect every header value, including repeated fields, before filtering the response.
        if key_forms.appear_in(&body)
            || parts
                .headers
                .values()
                .any(|value| key_forms.appear_in(value.as_bytes()))
        {
            return Err(OutboundError::ResponseExposedSecret);
        }
        let mut headers = HeaderMap::new();
        for name in RESPONSE_HEADERS {
            let name = HeaderName::from_static(name);
            for value in parts.headers.get_all(&name) {
                headers.append(name.clone(), value.clone());
            }
        }
        Ok(OutboundResponse {
            status: parts.status,
            headers,
            body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::json_unescaped;

    #[test]
    fn json_escapes_decode_one_layer_in_arbitrary_bytes() {
        let input = br#"\"\\\/\b\f\n\r\t\u00e9\uD83d\uDE80\\u002B"#;
        let expected = "\"\\/\u{8}\u{c}\n\r\té🚀\\u002B";
        assert!(json_unescaped(input).is_some_and(|value| value.as_slice() == expected.as_bytes()));

        let malformed = b"\xff\\q\\uD800\\u002b\\uDC00\\u00G0\\u002F\\u0";
        let expected = b"\xff\\q\\uD800+\\uDC00\\u00G0/\\u0";
        assert!(json_unescaped(malformed).is_some_and(|value| value.as_slice() == expected));
    }
}
