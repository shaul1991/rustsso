//! Sign-in through external OIDC and SAML 2.0 identity providers, over HTTP:
//! `/auth/v1/realms/{realm}/idp/{slug}/start` and `/callback`, and `.../saml/{slug}/acs`.
//!
//! The protocol checks are those of `sso-federation`. This module adds the configuration,
//! off unless asked for; the HTTPS transport ([`HttpsBrokerHttp`]); and:
//!
//! - the binding of a sign-in to the browser that started it: a cookie that carries the
//!   `state` (or the SAML request id) under a MAC. An answer without it is refused before the
//!   pending sign-in is touched, so nobody is signed in by following somebody else's link;
//! - the account: the identity `(b2b_oidc:external:<slug>, sub)` is looked up or, where the
//!   provider has a `jit` entry, created together with its subject. **An account is never
//!   linked by e-mail address**, verified or not (`realms.prevent_email_merge`): an address
//!   the realm already knows is `409 account_merge_refused`;
//! - the portal session ([`COOKIE_NAME`]), which owes a second factor if the subject has
//!   TOTP. It carries no passkey verification, so it does not pass a step-up by itself.
//!
//! The subject, its identity, the session and the audit event are one transaction of
//! `rustsso_app` under row-level security. Pending sign-ins live in this process unless
//! [`FederationBrokerRuntime::with_shared_state`] is used: with several instances and without
//! it, an answer that reaches another one is refused. The callback origin must be the
//! one the portal pages are served from, because the session cookie belongs to it: `serve`
//! mounts [`build_federation_broker_router`] together with the portal, and never without it.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::{self, Write as _};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::Path as FsPath;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::rejection::{FormRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, Form, Path, Query, Request, State};
use axum::http::header::{
    ACCEPT, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HOST, LOCATION, REFERRER_POLICY, SET_COOKIE,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{Next, from_fn};
use axum::response::{AppendHeaders, IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hyper_util::rt::TokioIo;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use sso_crypto::SecretBytes;
use sso_crypto::hash::{constant_time_eq, sha256};
use sso_domain::{CountryCode, RealmId};
use sso_federation::{
    AssertionReplayStore, BrokerCallback, BrokerHttp, BrokerHttpRequest, BrokerHttpResponse,
    BrokeredIdentity, ClaimMappingRule, Error, ExternalOidcProvider, InMemorySingleUseStore,
    KeyPin, MAX_CLOCK_SKEW_SECS, MAX_UPSTREAM_BODY_BYTES, OidcProviderKind, OutboundPolicy,
    PendingBrokerAuth, PendingSamlRequest, SamlProviderConfig, SingleUseStore, UpstreamAlg,
    XmlDsigVerifier, XmlSignatureVerifier, begin_saml_request, check_outbound_url,
    complete_broker_auth, is_forbidden_ip, start_broker_auth, validate_saml_assertion,
};
use sso_storage::{
    AuditOutcome, EphemeralNamespace, NewAuditEvent, append_audit_event, begin_realm_tx,
};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::OnceCell;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::crypto::aws_lc_rs as tls_crypto;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use uuid::Uuid;
use webauthn_rs::prelude::Url;
use zeroize::Zeroizing;

use super::ServeError;
use super::keyfile;
use super::shared_state::SharedState;
use crate::portal::{
    COOKIE_NAME, ExternalIdp, IdpProtocol, MFA_PENDING_TTL, PortalError, SESSION_TTL,
};

/// `true` turns the broker on; unset, empty or `false` leaves it off.
pub const ENV_ENABLED: &str = "RUSTSSO_EXTERNAL_IDP_ENABLED";
/// Public origin of the callback routes, e.g. `https://account.example.com`.
pub const ENV_ORIGIN: &str = "RUSTSSO_EXTERNAL_IDP_ORIGIN";
/// Key of the state-binding cookie: 32 bytes as 64 hex digits or 43 base64url characters.
pub const ENV_STATE_KEY: &str = "RUSTSSO_EXTERNAL_IDP_STATE_KEY";
/// The provider file; see [`load_providers`].
pub const ENV_CONFIG_PATH: &str = "RUSTSSO_EXTERNAL_IDP_CONFIG_PATH";
/// `true` lets the origin, and only the origin, be `http://` on a loopback host. The cookies
/// are then not `Secure`. Providers must be public `https://` hosts all the same.
pub const ENV_LOOPBACK_DEV: &str = "RUSTSSO_EXTERNAL_IDP_LOOPBACK_DEV";

/// Largest request body any route reads.
pub const MAX_BODY_BYTES: usize = 256 * 1024;
/// Time one request to a provider may take, from the name lookup to the last byte.
pub const UPSTREAM_TIMEOUT: StdDuration = StdDuration::from_secs(5);

/// Sign-ins of one provider that may be pending at once. A full store refuses new ones.
const MAX_PENDING: usize = 10_000;
const REQUEST_TIMEOUT: StdDuration = StdDuration::from_secs(30);
/// How long the browser keeps the state-binding cookie: as long as the `state` lives.
const BINDING_TTL_SECS: u32 = 600;
const MAX_NEXT_LEN: usize = 512;
/// Where a sign-in ends that named no `next`.
const DEFAULT_NEXT: &str = "/account/security";

/// What a deployment asks the broker to be. The default is off, with nothing configured. It
/// holds secrets and has no `Debug`.
#[derive(Default)]
pub struct FederationBrokerConfig {
    /// Off: every route of the router is `404`.
    pub enabled: bool,
    /// The origin the providers send the browser back to.
    pub callback_base_origin: Option<String>,
    /// Key of the state-binding cookie.
    pub state_hmac_key: Option<[u8; 32]>,
    /// The origin is `http://` on a loopback host ([`ENV_LOOPBACK_DEV`]).
    pub loopback_dev: bool,
    /// The providers, by realm and slug.
    pub providers: BTreeMap<(String, String), ExternalProvider>,
}

/// One entry of the provider file: exactly one of `oidc` and `saml`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalProvider {
    realm: String,
    slug: String,
    /// The name on the button of the sign-in page; the slug unless given.
    display_name: Option<String>,
    /// Without it, only identities the realm already knows can sign in.
    jit: Option<Jit>,
    oidc: Option<OidcEntry>,
    saml: Option<SamlEntry>,
}

/// `subjects.home_region` and `declared_country` of an account created at first sign-in.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Jit {
    home_region: String,
    declared_country: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OidcEntry {
    issuer: String,
    client_id: String,
    client_secret: Zeroizing<String>,
    require_verified_email: Option<bool>,
    #[serde(default)]
    allowed_email_domains: BTreeSet<String>,
    allowed_algs: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SamlEntry {
    tenant_id: Uuid,
    idp_entity_id: String,
    sp_entity_id: String,
    /// The provider's single sign-on service, HTTP-Redirect binding.
    sso_url: String,
    /// The provider's signing certificates, one PEM `CERTIFICATE` block each.
    #[serde(default)]
    certificates: Vec<String>,
    /// Its signing keys, one PEM `PUBLIC KEY` block each, where there is no certificate.
    #[serde(default)]
    public_keys: Vec<String>,
    /// RFC 7638 thumbprints of the provider's signing keys, 64 lower-case hex digits each.
    /// They follow from the certificates and keys. Given next to those, they must be exactly
    /// theirs; alone, they need a verifier of the embedding program.
    #[serde(default)]
    key_pins: Vec<String>,
    #[serde(default)]
    clock_skew_secs: u32,
    #[serde(default)]
    idp_verifies_email: bool,
    #[serde(default)]
    allowed_email_domains: BTreeSet<String>,
}

/// The fixed text of a refusal of `sso-federation`.
fn reason(err: &Error) -> &'static str {
    match err {
        Error::InvalidConfig(reason) | Error::OutboundUrlRefused(reason) => reason,
        _ => "a provider is not usable",
    }
}

impl OidcEntry {
    /// The provider as `sso-federation` takes it. Until its endpoints are discovered, the
    /// issuer stands in for them.
    fn provider(&self, realm: &str, slug: &str) -> Result<ExternalOidcProvider, Error> {
        let secret = SecretBytes::from_slice(self.client_secret.as_bytes());
        let (kind, issuer) = (OidcProviderKind::GenericOidc, self.issuer.as_str());
        let mut provider =
            ExternalOidcProvider::new(kind, slug, realm, issuer, self.client_id.as_str(), secret);
        provider.authorization_endpoint.clone_from(&self.issuer);
        provider.token_endpoint.clone_from(&self.issuer);
        provider.jwks_uri.clone_from(&self.issuer);
        if let Some(algs) = &self.allowed_algs {
            let algs = algs.iter().map(|alg| alg.parse::<UpstreamAlg>());
            provider.allowed_algs = algs.collect::<Result<_, _>>()?;
        }
        provider.require_verified_email = self.require_verified_email.unwrap_or(true);
        let domains = &self.allowed_email_domains;
        provider.allowed_email_domains.clone_from(domains);
        Ok(provider)
    }
}

impl SamlEntry {
    /// Gives `verifier` the certificates and keys of the entry, and the entry their pins. The
    /// verifier may hold the keys of every provider: a response passes only if the key it is
    /// signed with is pinned by the provider it is presented for.
    fn trust(&mut self, verifier: &mut XmlDsigVerifier) -> Result<(), Error> {
        let mut pins = BTreeSet::new();
        for certificate in &self.certificates {
            pins.insert(verifier.add_certificate(certificate.as_bytes())?.to_hex());
        }
        for key in &self.public_keys {
            pins.insert(verifier.add_public_key(key.as_bytes())?.to_hex());
        }
        if pins.is_empty() {
            return Ok(());
        }
        let named: BTreeSet<String> = self.key_pins.iter().cloned().collect();
        if !named.is_empty() && named != pins {
            let reason = "key_pins are not those of the certificates and public_keys";
            return Err(Error::InvalidConfig(reason));
        }
        self.key_pins = pins.into_iter().collect();
        Ok(())
    }

    fn provider(&self, of: &ExternalProvider, origin: &str) -> Result<SamlProviderConfig, Error> {
        let (realm, slug) = (&of.realm, &of.slug);
        let pins = self.key_pins.iter().map(|pin| KeyPin::from_hex(pin));
        let config = SamlProviderConfig {
            provider_id: slug.clone(),
            realm_id: realm.clone(),
            tenant_id: self.tenant_id,
            idp_entity_id: self.idp_entity_id.clone(),
            sp_entity_id: self.sp_entity_id.clone(),
            acs_url: format!("{origin}/auth/v1/realms/{realm}/saml/{slug}/acs"),
            clock_skew_secs: self.clock_skew_secs,
            key_pins: pins
                .collect::<Option<_>>()
                .ok_or(Error::InvalidConfig("key_pins must be 64 hex digits each"))?,
            idp_verifies_email: self.idp_verifies_email,
            allowed_email_domains: self.allowed_email_domains.clone(),
            claim_mapping: ClaimMappingRule::default(),
        };
        if config.key_pins.is_empty()
            || self.idp_entity_id.is_empty()
            || self.clock_skew_secs > MAX_CLOCK_SKEW_SECS
        {
            return Err(Error::InvalidConfig(
                "SAML needs idp_entity_id, key_pins and a clock_skew_secs of at most 60",
            ));
        }
        // Refuses an empty entity id and an origin that is not https.
        config.sp_metadata_xml()?;
        Ok(config)
    }
}

/// Reads the provider file at `path`, a JSON list:
///
/// ```json
/// [{"realm": "eco", "slug": "google", "display_name": "Google", "jit": {"home_region": "EU", "declared_country": "DE"},
///   "oidc": {"issuer": "https://accounts.google.com", "client_id": "", "client_secret": ""}},
///  {"realm": "eco", "slug": "partner", "saml": {
///   "tenant_id": "0193b6f0-7c1e-7a52-9d3b-2f4c8e6a1b05",
///   "certificates": ["-----BEGIN CERTIFICATE-----\\n...\\n-----END CERTIFICATE-----"],
///   "idp_entity_id": "https://idp.example.com/saml", "sso_url": "https://idp.example.com/sso",
///   "sp_entity_id": "https://account.example.com/saml"}}]
/// ```
///
/// A slug is part of the key of every identity its provider vouched for: never give the slug
/// of one provider to another. The file must be a regular file with mode `0600` or `0400`,
/// of at most 64 KiB, and no component of its absolute path may be a symbolic link.
///
/// # Errors
///
/// [`ServeError::InvalidSetting`] naming [`ENV_CONFIG_PATH`]: the file is not such a file, is
/// not of this shape, lists no provider or one twice, or has a provider that is incomplete or
/// whose URLs `policy` does not allow.
pub fn load_providers(
    path: &FsPath,
    policy: OutboundPolicy,
) -> Result<BTreeMap<(String, String), ExternalProvider>, ServeError> {
    let unusable = |reason| ServeError::InvalidSetting(ENV_CONFIG_PATH, reason);
    let raw = keyfile::read_config(path).map_err(unusable)?;
    let entries: Vec<ExternalProvider> = serde_json::from_slice(&raw)
        .map_err(|_| unusable("it is not a JSON list of the documented shape"))?;
    let mut providers = BTreeMap::new();
    let is_slug = |text: &str| RealmId::new(text).is_ok();
    for provider in entries {
        if !is_slug(&provider.realm) || !is_slug(&provider.slug) {
            return Err(unusable("a realm or slug is not a slug"));
        }
        let shown = |name: &String| {
            (1..=64).contains(&name.trim().chars().count()) && !name.chars().any(char::is_control)
        };
        if !provider.display_name.iter().all(shown) {
            return Err(unusable("a display_name is not 1 to 64 characters"));
        }
        if let Some(jit) = &provider.jit
            && !(["KR", "JP", "EU", "US"].contains(&jit.home_region.as_str())
                && CountryCode::new(jit.declared_country.clone()).is_ok())
        {
            return Err(unusable("jit names an unknown region or country"));
        }
        match (&provider.oidc, &provider.saml) {
            (Some(oidc), None) => oidc
                .provider(&provider.realm, &provider.slug)
                .and_then(|oidc| oidc.validate(policy)),
            (None, Some(saml)) => check_outbound_url(&saml.sso_url, policy),
            _ => return Err(unusable("a provider must have either oidc or saml")),
        }
        .map_err(|err| unusable(reason(&err)))?;
        let key = (provider.realm.clone(), provider.slug.clone());
        if providers.insert(key, provider).is_some() {
            return Err(unusable("a provider is listed twice"));
        }
    }
    if providers.is_empty() {
        return Err(unusable("it lists no provider"));
    }
    Ok(providers)
}

/// 32 bytes from 64 hex digits, or from their one base64url spelling without padding.
fn parse_key(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        // The decoder refuses padding and non-zero trailing bits.
        let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(text).ok()?);
        return bytes.as_slice().try_into().ok();
    }
    let mut key = [0_u8; 32];
    for (byte, pair) in key.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        let digit = |at: usize| char::from(pair[at]).to_digit(16);
        *byte = u8::try_from(digit(0)? * 16 + digit(1)?).ok()?;
    }
    Some(key)
}

/// Whether `origin` is exactly the origin a browser would send for it, `https://`, or
/// `http://` on a loopback host with `loopback_dev`.
fn origin_ok(origin: &str, loopback_dev: bool) -> bool {
    Url::parse(origin).is_ok_and(|url| {
        let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        let scheme_ok = match url.scheme() {
            "https" => !loopback_dev,
            "http" => loopback && loopback_dev,
            _ => false,
        };
        scheme_ok && url.origin().ascii_serialization() == origin
    })
}

impl FederationBrokerConfig {
    /// The configuration in the variables `var` looks up (`std::env::var_os`). Off unless
    /// [`ENV_ENABLED`] is `true`, and then complete or refused.
    ///
    /// # Errors
    ///
    /// [`ServeError::MissingSetting`] and [`ServeError::InvalidSetting`].
    pub fn from_vars(var: impl Fn(&str) -> Option<OsString>) -> Result<Self, ServeError> {
        let var = |name: &'static str| {
            let value = var(name).filter(|value| !value.is_empty());
            let text = value.map(OsString::into_string).transpose();
            text.map_err(|_| ServeError::InvalidSetting(name, "it is not UTF-8"))
        };
        let flag = |name: &'static str| match var(name)?.as_deref() {
            None | Some("false") => Ok(false),
            Some("true") => Ok(true),
            Some(_) => Err(ServeError::InvalidSetting(name, "it must be true or false")),
        };
        if !flag(ENV_ENABLED)? {
            return Ok(Self::default());
        }
        let required = |name: &'static str| var(name)?.ok_or(ServeError::MissingSetting(name));
        let loopback_dev = flag(ENV_LOOPBACK_DEV)?;
        let origin = required(ENV_ORIGIN)?;
        let key = parse_key(&Zeroizing::new(required(ENV_STATE_KEY)?)).ok_or(
            ServeError::InvalidSetting(ENV_STATE_KEY, "it must be 32 bytes in hex or base64url"),
        )?;
        let path = required(ENV_CONFIG_PATH)?;
        let config = Self {
            enabled: true,
            callback_base_origin: Some(origin),
            state_hmac_key: Some(key),
            loopback_dev,
            providers: load_providers(FsPath::new(&path), OutboundPolicy::PublicHttpsOnly)?,
        };
        config.checked()?;
        Ok(config)
    }

    /// The origin and the key of an enabled configuration.
    fn checked(&self) -> Result<(&str, &[u8; 32]), ServeError> {
        let origin = self.callback_base_origin.as_deref();
        let origin = origin.ok_or(ServeError::MissingSetting(ENV_ORIGIN))?;
        if !origin_ok(origin, self.loopback_dev) {
            let expected = "it must be https://host[:port], lower case and without a path \
                 (http:// only on a loopback host in loopback dev mode)";
            return Err(ServeError::InvalidSetting(ENV_ORIGIN, expected));
        }
        let key = self.state_hmac_key.as_ref();
        let key = key.ok_or(ServeError::MissingSetting(ENV_STATE_KEY))?;
        if let Some(reason) = keyfile::weakness(key) {
            return Err(ServeError::InvalidSetting(ENV_STATE_KEY, reason));
        }
        Ok((origin, key))
    }
}

/// The production [`BrokerHttp`]: HTTP/1.1 over TLS 1.2 or 1.3 to public addresses, with the
/// Mozilla root certificates.
///
/// A host name is resolved once and every address of the answer is checked: one that is not
/// public refuses the request. The connection is then made to a checked address, not to the
/// name, so a second DNS answer cannot redirect it. A `3xx` is returned as it is and never
/// followed. The whole exchange is bounded by [`UPSTREAM_TIMEOUT`] and the body by
/// [`MAX_UPSTREAM_BODY_BYTES`].
#[derive(Clone)]
pub struct HttpsBrokerHttp {
    tls: TlsConnector,
    policy: OutboundPolicy,
    timeout: StdDuration,
}

fn failed<E>(what: &'static str) -> impl FnOnce(E) -> Error {
    move |_| Error::UpstreamFailed(what)
}

/// `addresses`, unless there is none or `policy` forbids one of them.
fn vetted(
    addresses: impl IntoIterator<Item = SocketAddr>,
    policy: OutboundPolicy,
) -> Result<Vec<SocketAddr>, Error> {
    let addresses: Vec<SocketAddr> = addresses.into_iter().collect();
    let allowed = |ip: IpAddr| {
        !is_forbidden_ip(ip) || (policy == OutboundPolicy::LoopbackTestMode && ip.is_loopback())
    };
    if addresses.is_empty() {
        return Err(Error::UpstreamFailed("the host has no address"));
    }
    if !addresses.iter().all(|address| allowed(address.ip())) {
        return Err(Error::OutboundUrlRefused("address is not public"));
    }
    Ok(addresses)
}

impl HttpsBrokerHttp {
    fn with_policy(policy: OutboundPolicy, timeout: StdDuration) -> Result<Self, ServeError> {
        let roots: RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
        let provider = Arc::new(tls_crypto::default_provider());
        let mut tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| ServeError::Component("the TLS client"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = TlsConnector::from(Arc::new(tls));
        Ok(Self {
            tls,
            policy,
            timeout,
        })
    }

    /// The transport of a deployment.
    ///
    /// # Errors
    ///
    /// [`ServeError::Component`] if TLS cannot be set up.
    pub fn new() -> Result<Self, ServeError> {
        Self::with_policy(OutboundPolicy::PublicHttpsOnly, UPSTREAM_TIMEOUT)
    }

    /// A transport that also reaches loopback addresses, over plain HTTP too: for tests
    /// against a mock provider on this machine. No setting selects it.
    ///
    /// # Errors
    ///
    /// Those of [`Self::new`].
    #[doc(hidden)]
    pub fn loopback_for_tests(timeout: StdDuration) -> Result<Self, ServeError> {
        Self::with_policy(OutboundPolicy::LoopbackTestMode, timeout)
    }

    async fn request(&self, request: BrokerHttpRequest) -> Result<BrokerHttpResponse, Error> {
        check_outbound_url(&request.url, self.policy)?;
        let malformed = || Error::OutboundUrlRefused("malformed URL");
        let url = Url::parse(&request.url).map_err(|_| malformed())?;
        let host = url.host_str().ok_or_else(malformed)?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let port = url.port_or_known_default().ok_or_else(malformed)?;

        let resolved = tokio::net::lookup_host((host, port)).await;
        let addresses = resolved.map_err(failed("the host name does not resolve"))?;
        let addresses = vetted(addresses, self.policy)?;
        let tcp = TcpStream::connect(addresses.as_slice()).await;
        let tcp = tcp.map_err(failed("no connection"))?;
        if url.scheme() == "http" {
            // `check_outbound_url` let it pass, so this is a loopback test.
            return exchange(tcp, &url, request.form).await;
        }
        let name = ServerName::try_from(host.to_owned()).map_err(|_| malformed())?;
        let tls = self.tls.connect(name, tcp).await;
        let tls = tls.map_err(failed("no TLS connection"))?;
        exchange(tls, &url, request.form).await
    }
}

/// One request and its response on `stream`, which is closed afterwards. The body of anything
/// but a `200` is not read: no caller looks at it.
async fn exchange<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: T,
    url: &Url,
    form: Option<SecretBytes>,
) -> Result<BrokerHttpResponse, Error> {
    let host = url.host_str().unwrap_or_default();
    let port = url.port().map(|port| format!(":{port}"));
    let host = host.to_owned() + &port.unwrap_or_default();
    let query = url.query().map(|query| format!("?{query}"));
    let request = Request::builder()
        .uri(format!("{}{}", url.path(), query.unwrap_or_default()))
        .header(HOST, host)
        .header(ACCEPT, "application/json");
    let request = match form {
        None => request.body(Body::empty()),
        Some(form) => request
            .method("POST")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form.expose().to_vec())),
    };
    let request = request.map_err(failed("malformed request"))?;
    let handshake = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await;
    let (mut sender, connection) = handshake.map_err(failed("no HTTP connection"))?;
    // Dropped, and the connection with it, when this future ends or is cancelled.
    let mut driver = JoinSet::new();
    driver.spawn(connection);
    let response = sender.send_request(request).await;
    let response = response.map_err(failed("no response"))?;
    let status = response.status().as_u16();
    let mut body = Vec::new();
    if status == 200 {
        let read = to_bytes(Body::new(response.into_body()), MAX_UPSTREAM_BODY_BYTES).await;
        let read = read.map_err(failed("the response is cut off or too large"))?;
        body = read.to_vec();
    }
    Ok(BrokerHttpResponse { status, body })
}

impl BrokerHttp for HttpsBrokerHttp {
    fn send(
        &self,
        request: BrokerHttpRequest,
    ) -> impl Future<Output = Result<BrokerHttpResponse, Error>> + Send {
        let answered = tokio::time::timeout(self.timeout, self.request(request));
        async { answered.await.map_err(failed("timed out"))? }
    }
}

/// Where the sign-ins that are under way at a provider are remembered.
enum Pending<V> {
    /// In this process: the instance that sent the browser away has to see it come back.
    Here(InMemorySingleUseStore<V>),
    /// In the database, for every instance: `(store, realm, prefix of the keys)`.
    Shared(SharedState, String, String),
}

impl<V> Pending<V> {
    fn here() -> Self {
        Self::Here(InMemorySingleUseStore::new(MAX_PENDING))
    }

    fn shared(store: &SharedState, entry: &ExternalProvider) -> Self {
        let protocol = if entry.saml.is_some() { "saml" } else { "oidc" };
        let prefix = format!("{protocol}:{}", entry.slug);
        Self::Shared(store.clone(), entry.realm.clone(), prefix)
    }
}

impl<V: Serialize + DeserializeOwned + Send> SingleUseStore<V> for Pending<V> {
    async fn put(&self, key: [u8; 32], value: V, expires_at: OffsetDateTime) -> Result<(), Error> {
        let (store, realm, prefix) = match self {
            Self::Here(store) => return store.put(key, value, expires_at).await,
            Self::Shared(store, realm, prefix) => (store, realm, prefix),
        };
        let name = (EphemeralNamespace::IdpTx, prefix.as_str(), key);
        let stored = store.put(realm, name, &json!(value), expires_at).await;
        let stored = stored.map_err(|_| Error::ReplayStoreSaturated)?;
        stored.then_some(()).ok_or(Error::ReplayStoreSaturated)
    }

    async fn take(&self, key: [u8; 32], now: OffsetDateTime) -> Option<V> {
        let (store, realm, prefix) = match self {
            Self::Here(store) => return store.take(key, now).await,
            Self::Shared(store, realm, prefix) => (store, realm, prefix),
        };
        let name = (EphemeralNamespace::IdpTx, prefix.as_str(), key);
        // A database that does not answer is told apart in the log, and refused like a
        // sign-in nobody started.
        let taken = store.take(realm, name).await.ok()??;
        serde_json::from_value(taken).ok()
    }
}

/// A provider with its own stores of pending sign-ins, so that a flood at one does not lock
/// out the users of another. Which store is used follows from `entry`.
struct Provider {
    entry: ExternalProvider,
    pending_oidc: Pending<PendingBrokerAuth>,
    pending_saml: Pending<PendingSamlRequest>,
    /// With the endpoints it published, read once.
    discovered: OnceCell<ExternalOidcProvider>,
}

impl Provider {
    fn auth_method(&self) -> &'static str {
        ["b2b_oidc", "b2b_saml"][usize::from(self.entry.saml.is_some())]
    }
}

struct Inner {
    origin: String,
    secure: bool,
    state_key: hmac::Key,
    email_hash_key: hmac::Key,
    providers: BTreeMap<(String, String), Provider>,
    http: HttpsBrokerHttp,
    /// What `sso-federation` is told about URLs. In loopback dev mode it must accept the
    /// `http://` callback; provider URLs still have to pass the policy of `http`.
    policy: OutboundPolicy,
    /// `rustsso_app`.
    pool: PgPool,
    saml_verifier: Option<Arc<dyn XmlSignatureVerifier>>,
    replay: Arc<AssertionReplayStore>,
}

/// Everything the broker router works with. Cheap to clone.
#[derive(Clone)]
pub struct FederationBrokerRuntime {
    inner: Arc<Inner>,
}

/// No key and no provider.
impl fmt::Debug for FederationBrokerRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FederationBrokerRuntime")
            .finish_non_exhaustive()
    }
}

type St = State<FederationBrokerRuntime>;
type Reply<T = Response> = Result<T, PortalError>;

const NOT_FOUND: PortalError = PortalError(StatusCode::NOT_FOUND, "identity_provider_not_found");
const INVALID_REQUEST: PortalError = PortalError(StatusCode::BAD_REQUEST, "invalid_request");
const INVALID_STATE: PortalError = PortalError(StatusCode::BAD_REQUEST, "invalid_state");
const UNAVAILABLE: PortalError =
    PortalError(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");

/// The answer to a refusal of `sso-federation`; a failure of the server's own is logged.
fn refused(err: &Error) -> PortalError {
    let (status, code) = err.status_and_code();
    if status.is_server_error() {
        // The error names no token, address or subject.
        tracing::warn!(error = %err, "an external sign-in failed");
    }
    PortalError(status, code)
}

impl FederationBrokerRuntime {
    /// The broker `config` describes, on `pool`, which must be connected as `rustsso_app`.
    ///
    /// `email_hash_key` is the key of `identities.email_hash`, the one the portal is given;
    /// `http` is [`HttpsBrokerHttp::new`]. XML signatures are checked by `saml_verifier` or,
    /// without one, by an [`XmlDsigVerifier`] that trusts the certificates and public keys of
    /// the SAML providers in `config`.
    ///
    /// # Errors
    ///
    /// [`ServeError`] unless the configuration is disabled or complete: an origin, a key that
    /// is not a placeholder, at least one provider, an e-mail hash key of 32 bytes or more,
    /// and, without a verifier, a certificate or public key for every SAML provider.
    pub fn new(
        config: FederationBrokerConfig,
        pool: PgPool,
        email_hash_key: &SecretBytes,
        saml_verifier: Option<Arc<dyn XmlSignatureVerifier>>,
        http: HttpsBrokerHttp,
    ) -> Result<Self, ServeError> {
        let unusable = |reason| ServeError::InvalidSetting(ENV_CONFIG_PATH, reason);
        let mut providers = BTreeMap::new();
        let (mut built_in, mut keyed) = (XmlDsigVerifier::default(), false);
        let (mut origin, mut state_key) = (String::new(), [0_u8; 32]);
        if config.enabled {
            let (checked_origin, key) = config.checked()?;
            (origin, state_key) = (checked_origin.to_owned(), *key);
            if config.providers.is_empty() {
                return Err(unusable("it lists no provider"));
            }
            if email_hash_key.expose().len() < super::MIN_KEY_BYTES {
                return Err(ServeError::Component("the e-mail hash key"));
            }
            for (key, mut entry) in config.providers {
                let trusted = entry.saml.as_mut().map(|saml| {
                    keyed |= !(saml.certificates.is_empty() && saml.public_keys.is_empty());
                    saml.trust(&mut built_in)
                });
                let trusted = trusted.unwrap_or(Ok(()));
                trusted.map_err(|err| unusable(reason(&err)))?;
                let unverifiable = |saml: &SamlEntry| {
                    let keyless = saml.certificates.is_empty() && saml.public_keys.is_empty();
                    keyless && saml_verifier.is_none()
                };
                let checked = match (&entry.oidc, &entry.saml) {
                    (_, Some(saml)) if unverifiable(saml) => Err(Error::InvalidConfig(
                        "SAML needs a signature verifier: give the provider's certificates",
                    )),
                    (_, Some(saml)) => saml.provider(&entry, &origin).map(drop),
                    // Loaded for another policy than that of `http`, it may not pass this one.
                    (oidc, None) => oidc.iter().try_for_each(|oidc| {
                        let oidc = oidc.provider(&entry.realm, &entry.slug)?;
                        oidc.validate(http.policy)
                    }),
                };
                checked.map_err(|err| unusable(reason(&err)))?;
                let provider = Provider {
                    entry,
                    pending_oidc: Pending::here(),
                    pending_saml: Pending::here(),
                    discovered: OnceCell::new(),
                };
                providers.insert(key, provider);
            }
        }
        let policies = [http.policy, OutboundPolicy::LoopbackTestMode];
        let inner = Arc::new(Inner {
            policy: policies[usize::from(config.loopback_dev)],
            origin,
            secure: !config.loopback_dev,
            state_key: hmac::Key::new(hmac::HMAC_SHA256, &state_key),
            email_hash_key: hmac::Key::new(hmac::HMAC_SHA256, email_hash_key.expose()),
            providers,
            http,
            pool,
            saml_verifier: saml_verifier
                .or_else(|| keyed.then(|| Arc::new(built_in) as Arc<dyn XmlSignatureVerifier>)),
            replay: Arc::default(),
        });
        Ok(Self { inner })
    }

    /// With the sign-ins under way kept in `store`, which every instance shares. A SAML
    /// response is accepted once by all of them: it answers one request, which `store` gives
    /// out once. Call it before the runtime is cloned.
    #[must_use]
    pub fn with_shared_state(mut self, store: &SharedState) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            for provider in inner.providers.values_mut() {
                provider.pending_oidc = Pending::shared(store, &provider.entry);
                provider.pending_saml = Pending::shared(store, &provider.entry);
            }
        }
        self
    }

    /// The providers of `realm` as the sign-in page offers them.
    #[must_use]
    pub fn external_idps(&self, realm: &str) -> Vec<ExternalIdp> {
        let providers = self
            .inner
            .providers
            .values()
            .map(|provider| &provider.entry);
        let own = providers.filter(|entry| entry.realm == realm);
        own.map(|entry| ExternalIdp {
            slug: entry.slug.clone(),
            display_name: entry.display_name.as_ref().unwrap_or(&entry.slug).clone(),
            protocol: match entry.saml {
                Some(_) => IdpProtocol::Saml,
                None => IdpProtocol::Oidc,
            },
            // A path: the page is on the same origin.
            start_url: Some(format!("/auth/v1/realms/{realm}/idp/{}/start", entry.slug)),
        })
        .collect()
    }

    fn provider(&self, realm: String, slug: String) -> Reply<&Provider> {
        self.inner.providers.get(&(realm, slug)).ok_or(NOT_FOUND)
    }

    /// The provider with the endpoints it published. Every one of them passes the policy of the
    /// transport here, and again when it is requested.
    async fn resolve<'a>(
        &self,
        provider: &'a Provider,
        oidc: &OidcEntry,
    ) -> Reply<&'a ExternalOidcProvider> {
        let http = &self.inner.http;
        let read = || async {
            let known = oidc.provider(&provider.entry.realm, &provider.entry.slug)?;
            known.discover(http, http.policy).await
        };
        let resolved = provider.discovered.get_or_try_init(read).await;
        resolved.map_err(|err| refused(&err))
    }

    fn callback_uri(&self, provider: &Provider) -> String {
        let (origin, realm) = (&self.inner.origin, &provider.entry.realm);
        let slug = &provider.entry.slug;
        format!("{origin}/auth/v1/realms/{realm}/idp/{slug}/callback")
    }

    /// Name and `SameSite` of the state-binding cookie. The SAML response is a cross-site
    /// `POST`, with which a browser sends no `Lax` cookie.
    fn binding_cookie(&self, saml: bool) -> (&'static str, &'static str) {
        match (saml, self.inner.secure) {
            (false, true) => ("__Host-rustsso_idp_state", "Lax; Secure"),
            (false, false) => ("rustsso_idp_state", "Lax"),
            (true, _) => ("__Host-rustsso_saml_state", "None; Secure"),
        }
    }

    /// MAC of a sign-in `id` at `provider` that ends at `next` (both without a `.`).
    fn binding_mac(&self, provider: &Provider, id: &str, next: &str) -> String {
        let (realm, slug) = (&provider.entry.realm, &provider.entry.slug);
        let fields = ["rustsso-idp-v1", realm, slug, id, next];
        URL_SAFE_NO_PAD.encode(keyed(&self.inner.state_key, &fields))
    }

    /// The `Set-Cookie` value that ties the sign-in `id` to this browser.
    fn bind(&self, provider: &Provider, saml: bool, id: &str, next: &str) -> String {
        let ((name, site), next) = (self.binding_cookie(saml), URL_SAFE_NO_PAD.encode(next));
        let mac = self.binding_mac(provider, id, &next);
        format!(
            "{name}={id}.{next}.{mac}; Path=/; HttpOnly; Max-Age={BINDING_TTL_SECS}; SameSite={site}"
        )
    }

    /// The sign-in at the provider `at` this browser started, and where it wants to end up.
    fn bound(&self, at: &Provider, saml: bool, headers: &HeaderMap) -> Reply<(String, String)> {
        let name = self.binding_cookie(saml).0;
        let cookies = headers.get_all(COOKIE).iter();
        let cookies = cookies.filter_map(|header| header.to_str().ok());
        let mut values = cookies
            .flat_map(|all| all.split(';'))
            .filter_map(|pair| pair.trim().strip_prefix(name)?.strip_prefix('='));
        // Two of them is somebody planting one: neither is believed.
        let value = values.next().filter(|_| values.next().is_none());
        let open = || {
            let (id, rest) = value?.split_once('.')?;
            let (next, mac) = rest.split_once('.')?;
            let expected = self.binding_mac(at, id, next);
            if !constant_time_eq(mac.as_bytes(), expected.as_bytes()) {
                return None;
            }
            let next = String::from_utf8(URL_SAFE_NO_PAD.decode(next).ok()?).ok()?;
            Some((id.to_owned(), next))
        };
        open().ok_or(INVALID_STATE)
    }

    /// The end of a sign-in: the browser goes on, with a `GET`, to the second factor or to
    /// `next`, with its session and without the state-binding cookie.
    fn finish(&self, provider: &Provider, (token, owed): (&str, bool), next: &str) -> Response {
        let saml = provider.entry.saml.is_some();
        let status = [StatusCode::FOUND, StatusCode::SEE_OTHER][usize::from(saml)];
        let (name, site) = self.binding_cookie(saml);
        let secure = ["", "; Secure"][usize::from(self.inner.secure)];
        let max_age = session_ttl(owed).whole_seconds();
        let mut location = next.to_owned();
        if owed {
            let mut query = Url::parse("mfa:?").expect("a constant URL");
            query.query_pairs_mut().append_pair("next", next);
            location = format!("/mfa?{}", query.query().unwrap_or_default());
        }
        let session = format!(
            "{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
        );
        let spent = format!("{name}=; Path=/; HttpOnly; Max-Age=0; SameSite={site}");
        let session = (SET_COOKIE, session);
        let headers = [(LOCATION, location), session, (SET_COOKIE, spent)];
        (status, AppendHeaders(headers)).into_response()
    }
}

/// HMAC-SHA256 over the length-prefixed `fields`.
fn keyed(key: &hmac::Key, fields: &[&str]) -> [u8; 32] {
    let mut mac = hmac::Context::with_key(key);
    for field in fields {
        mac.update(&(field.len() as u64).to_be_bytes());
        mac.update(field.as_bytes());
    }
    let mut out = [0_u8; 32];
    out.copy_from_slice(mac.sign().as_ref());
    out
}

/// `next` if a browser can only read it as a path on this origin, `400` otherwise.
fn same_origin(next: String) -> Reply<String> {
    let mut bytes = next.bytes();
    let rooted = bytes.next() == Some(b'/') && !matches!(bytes.next(), Some(b'/' | b'\\'));
    // Browsers drop tabs and line breaks and read `\` as `/`.
    let plain = next.bytes().all(|b| b.is_ascii_graphic() && b != b'\\');
    (rooted && plain && next.len() <= MAX_NEXT_LEN)
        .then_some(next)
        .ok_or(INVALID_REQUEST)
}

#[derive(Deserialize)]
struct StartQuery {
    next: Option<String>,
}

/// `GET .../idp/{slug}/start`: remembers a new sign-in, ties it to this browser, and sends the
/// browser to the provider. `next` is where it ends, a path on this origin.
async fn start(
    State(broker): St,
    Path((realm, slug)): Path<(String, String)>,
    query: Result<Query<StartQuery>, QueryRejection>,
) -> Reply {
    let provider = broker.provider(realm, slug)?;
    let Query(query) = query.map_err(|_| INVALID_REQUEST)?;
    let next = same_origin(query.next.unwrap_or_else(|| DEFAULT_NEXT.to_owned()))?;
    let now = OffsetDateTime::now_utc();
    let (location, cookie) = match (&provider.entry.oidc, &provider.entry.saml) {
        (Some(oidc), _) => {
            let upstream = broker.resolve(provider, oidc).await?;
            let (policy, store) = (broker.inner.policy, &provider.pending_oidc);
            let callback = broker.callback_uri(provider);
            let started = start_broker_auth(upstream, policy, store, &callback, now).await;
            let started = started.map_err(|err| refused(&err))?;
            let cookie = broker.bind(provider, false, &started.state, &next);
            (started.authorization_url, cookie)
        }
        (None, Some(saml)) => {
            let config = saml.provider(&provider.entry, &broker.inner.origin);
            let config = config.map_err(|err| refused(&err))?;
            let id = begin_saml_request(&config, &provider.pending_saml, now).await;
            let id = id.map_err(|err| refused(&err))?;
            let mut url = Url::parse(&saml.sso_url).map_err(|_| UNAVAILABLE)?;
            let request = authn_request(&config, &saml.sso_url, &id, now).ok_or(UNAVAILABLE)?;
            url.query_pairs_mut().append_pair("SAMLRequest", &request);
            (url.into(), broker.bind(provider, true, &id, &next))
        }
        (None, None) => return Err(NOT_FOUND),
    };
    let headers = [(LOCATION, location), (SET_COOKIE, cookie)];
    Ok((StatusCode::FOUND, headers).into_response())
}

/// The `SAMLRequest` parameter of the HTTP-Redirect binding: the request, DEFLATE, base64.
fn authn_request(
    config: &SamlProviderConfig,
    to: &str,
    id: &str,
    now: OffsetDateTime,
) -> Option<String> {
    let escape = |text: &str| {
        let text = text.replace('&', "&amp;").replace('<', "&lt;");
        text.replace('"', "&quot;")
    };
    let (to, acs, sp) = (
        escape(to),
        escape(&config.acs_url),
        escape(&config.sp_entity_id),
    );
    let instant = now.replace_nanosecond(0).ok()?.format(&Rfc3339).ok()?;
    let xml = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
 xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0"
 IssueInstant="{instant}" Destination="{to}" AssertionConsumerServiceURL="{acs}"
 ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"><saml:Issuer>{sp}</saml:Issuer></samlp:AuthnRequest>"#
    );
    // One stored block: valid DEFLATE that needs no compressor. The configuration file is at
    // most 64 KiB, but escaping may lengthen what comes from it.
    let len = u16::try_from(xml.len()).ok()?;
    let mut deflated = vec![1];
    deflated.extend_from_slice(&len.to_le_bytes());
    deflated.extend_from_slice(&(!len).to_le_bytes());
    deflated.extend_from_slice(xml.as_bytes());
    Some(STANDARD.encode(deflated))
}

/// The authorization response. What else a provider adds (`scope`, `session_state`, ...) is
/// ignored; a parameter given twice refuses the request.
#[derive(Deserialize)]
struct CallbackQuery {
    state: Option<String>,
    code: Option<String>,
}

/// `GET .../idp/{slug}/callback`: the browser is back from an OIDC provider. `400 invalid_state`
/// unless it left with this `state`; only then is the pending sign-in spent, for good.
async fn callback(
    State(broker): St,
    Path((realm, slug)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<CallbackQuery>, QueryRejection>,
) -> Reply {
    let provider = broker.provider(realm, slug)?;
    let oidc = provider.entry.oidc.as_ref().ok_or(NOT_FOUND)?;
    let Query(query) = query.map_err(|_| INVALID_REQUEST)?;
    let (state, next) = broker.bound(provider, false, &headers)?;
    let presented = query.state.unwrap_or_default();
    if !constant_time_eq(presented.as_bytes(), state.as_bytes()) {
        return Err(INVALID_STATE);
    }
    let now = OffsetDateTime::now_utc();
    let code = query.code.unwrap_or_default();
    if code.is_empty() {
        // The provider refused (`error=...`), or there is nothing to exchange.
        let key = sha256(state.as_bytes());
        let spent = provider.pending_oidc.take(key, now).await;
        spent.ok_or(INVALID_STATE)?;
        let denied = PortalError(StatusCode::UNAUTHORIZED, "external_sign_in_refused");
        return broker.sign_in(provider, Err(denied), &next).await;
    }
    let upstream = broker.resolve(provider, oidc).await?;
    let callback_uri = broker.callback_uri(provider);
    let answer = BrokerCallback {
        state: &state,
        code: &code,
        callback_uri: &callback_uri,
    };
    let (policy, http) = (broker.inner.policy, &broker.inner.http);
    let store = &provider.pending_oidc;
    let verified = complete_broker_auth(upstream, policy, store, http, answer, now).await;
    if let Err(Error::BrokerStateRejected) = verified {
        // Nothing was pending: a replay, which is not worth an audit event per request.
        return Err(INVALID_STATE);
    }
    let verified = verified.map_err(|err| refused(&err));
    broker.sign_in(provider, verified, &next).await
}

#[derive(Deserialize)]
struct AcsForm {
    #[serde(rename = "SAMLResponse")]
    response: String,
    #[serde(rename = "RelayState")]
    relay_state: Option<String>,
}

/// `POST .../saml/{slug}/acs`: the browser brings a SAML response. Only the answer to a request
/// this browser left with is looked at; a response nobody asked for is refused. `RelayState`
/// may name the path to end at, and nothing but a path.
async fn acs(
    State(broker): St,
    Path((realm, slug)): Path<(String, String)>,
    headers: HeaderMap,
    form: Result<Form<AcsForm>, FormRejection>,
) -> Reply {
    let provider = broker.provider(realm, slug)?;
    let saml = provider.entry.saml.as_ref().ok_or(NOT_FOUND)?;
    let Form(form) = form.map_err(|err| match err.status() {
        status @ StatusCode::PAYLOAD_TOO_LARGE => PortalError(status, "payload_too_large"),
        _ => INVALID_REQUEST,
    })?;
    let relayed = form.relay_state.filter(|state| !state.is_empty());
    let relayed = relayed.map(same_origin).transpose()?;
    let (request_id, next) = broker.bound(provider, true, &headers)?;
    let next = relayed.unwrap_or(next);
    // Some providers wrap the base64 text.
    let mut text = form.response;
    text.retain(|c| !c.is_ascii_whitespace());
    let xml = STANDARD.decode(text).ok();
    let xml = xml.and_then(|xml| String::from_utf8(xml).ok());
    let malformed = PortalError(StatusCode::BAD_REQUEST, "invalid_saml_response");
    let xml = xml.ok_or(malformed)?;

    let config = saml.provider(&provider.entry, &broker.inner.origin);
    let config = config.map_err(|err| refused(&err))?;
    let signatures = broker.inner.saml_verifier.clone().ok_or(UNAVAILABLE)?;
    let (replay, now) = (broker.inner.replay.clone(), OffsetDateTime::now_utc());
    let (store, id) = (&provider.pending_saml, request_id.as_str());
    let verified = validate_saml_assertion(&config, signatures, replay, store, &xml, id, now).await;
    if let Err(err @ Error::SamlAssertionRejected("InResponseTo")) = &verified {
        // Nothing was pending, as for OIDC.
        return Err(refused(err));
    }
    let verified = verified.map(|claims| claims.identity);
    let verified = verified.map_err(|err| refused(&err));
    broker.sign_in(provider, verified, &next).await
}

const PASSKEY_OPTIONAL: &str = "SELECT EXISTS (SELECT 1 FROM realms \
     WHERE realm_id = app_realm_id() AND kind = 'ecosystem' AND mfa_policy = 'optional_step_up')";
/// Serialises first sign-ins: the keys are those `sso-federation` and the portal lock.
const LOCK: &str = "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))";
const KNOWN_IDENTITY: &str = "SELECT sub FROM identities \
     WHERE realm_id = app_realm_id() AND provider = $1 AND provider_sub = $2";
const LOCK_SUBJECT: &str = "SELECT status = 'active' FROM subjects \
     WHERE realm_id = app_realm_id() AND sub = $1 FOR UPDATE";
const EMAIL_KNOWN: &str = "SELECT EXISTS (SELECT 1 FROM identities \
     WHERE realm_id = app_realm_id() AND email_hash = $1)";
const CREATE_ACCOUNT: &str = "WITH subject AS ( \
         INSERT INTO subjects (sub, realm_id, status, home_region, declared_country) \
         VALUES ($1, app_realm_id(), 'active', $2, $3)) \
     INSERT INTO identities \
         (identity_id, realm_id, sub, provider, provider_sub, email_hash, email_verified) \
     VALUES ($4, app_realm_id(), $1, $5, $6, $7, $8)";
const HAS_TOTP: &str = "SELECT EXISTS (SELECT 1 FROM totp_enrollments \
     WHERE realm_id = app_realm_id() AND subject_id = $1 AND status = 'active')";
/// As the portal stores a session, except that no passkey verified the user: the epoch is
/// older than any step-up accepts, and marks the session as federated for `portal_oidc`, which
/// tells clients `created_at` as the time of the sign-in.
const CREATE_SESSION: &str = "INSERT INTO user_portal_sessions \
         (realm_id, subject_id, token_hash, csrf_token_hash, state, session_version, \
          uv_verified_at, expires_at) \
     SELECT app_realm_id(), s.sub, $2, $3, $4, s.session_version, to_timestamp(0), \
            clock_timestamp() + make_interval(secs => $5) \
     FROM subjects s \
     WHERE s.realm_id = app_realm_id() AND s.sub = $1 AND s.status = 'active'";

/// Locks and finds the subject of `identity`, or creates it. The inner error is a decision:
/// it changed nothing and is to be recorded.
async fn subject_of(
    broker: &FederationBrokerRuntime,
    tx: &mut PgConnection,
    provider: &Provider,
    identity: &BrokeredIdentity,
) -> Reply<Result<(Uuid, bool), (Option<Uuid>, PortalError)>> {
    let decided = |sub, err: &Error| Ok(Err((sub, refused(err))));
    let optional = sqlx::query_scalar(PASSKEY_OPTIONAL);
    if !optional.fetch_one(&mut *tx).await? {
        let refusal = PortalError(StatusCode::FORBIDDEN, "passkey_required");
        return Ok(Err((None, refusal)));
    }
    let (realm, slug) = (&provider.entry.realm, &provider.entry.slug);
    // The second `:` keeps it apart from every `b2b_oidc:<fed_id>` of a tenant's own provider,
    // whose `fed_id` cannot have one.
    let name = format!("{}:external:{slug}", provider.auth_method());
    let external_sub = &identity.provider_sub;
    let lock = format!("rustsso:fed:identity:{realm}:{name}:{external_sub}");
    sqlx::query(LOCK).bind(lock).execute(&mut *tx).await?;
    let known = sqlx::query_scalar(KNOWN_IDENTITY).bind(&name);
    let known = known.bind(external_sub).fetch_optional(&mut *tx).await?;
    if let Some(sub) = known {
        let active = sqlx::query_scalar(LOCK_SUBJECT).bind(sub);
        return match active.fetch_optional(&mut *tx).await? {
            Some(true) => Ok(Ok((sub, false))),
            _ => decided(Some(sub), &Error::AccountNotActive),
        };
    }

    let email = identity.email.as_deref();
    let hash = email.map(|email| keyed(&broker.inner.email_hash_key, &["email", realm, email]));
    if let Some(hash) = hash {
        let mut lock = format!("rustsso:fed:email:{realm}:");
        for byte in hash {
            let _ = write!(lock, "{byte:02x}");
        }
        // Its own statement: the next one must see what the previous holder committed.
        sqlx::query(LOCK).bind(lock).execute(&mut *tx).await?;
        let taken = sqlx::query_scalar(EMAIL_KNOWN).bind(hash.as_slice());
        if taken.fetch_one(&mut *tx).await? {
            return decided(None, &Error::MergeRefused);
        }
    }
    let Some(jit) = &provider.entry.jit else {
        let refusal = PortalError(StatusCode::FORBIDDEN, "account_not_provisioned");
        return Ok(Err((None, refusal)));
    };
    let sub = Uuid::now_v7();
    // An address nobody verified is not stored: it must not keep its owner from signing up.
    let hash = hash.filter(|_| identity.email_verified);
    let create = sqlx::query(CREATE_ACCOUNT).bind(sub);
    let create = create.bind(&jit.home_region).bind(&jit.declared_country);
    let create = create.bind(Uuid::now_v7()).bind(name).bind(external_sub);
    let create = create.bind(hash.as_ref().map(<[u8; 32]>::as_slice));
    let create = create.bind(identity.email_verified);
    create.execute(&mut *tx).await?;
    Ok(Ok((sub, true)))
}

/// Stores a session of the locked subject `sub` and returns its token, which only the browser
/// gets, and whether it owes a second factor. Token, CSRF token and digests are those of
/// `portal::session`, which has to recognise them.
async fn open_session(tx: &mut PgConnection, realm: &str, sub: Uuid) -> Reply<(String, bool)> {
    let totp = sqlx::query_scalar(HAS_TOTP).bind(sub);
    let owed: bool = totp.fetch_one(&mut *tx).await?;
    let mut random = [0_u8; 32];
    let filled = SystemRandom::new().fill(&mut random);
    filled.map_err(|_| UNAVAILABLE)?;
    let token = format!("{realm}.{}", URL_SAFE_NO_PAD.encode(random));
    let key = hmac::Key::new(hmac::HMAC_SHA256, token.as_bytes());
    let csrf = URL_SAFE_NO_PAD.encode(hmac::sign(&key, b"rustsso-portal-csrf-v1"));
    let (token_hash, csrf_hash) = (sha256(token.as_bytes()), sha256(csrf.as_bytes()));
    let store = sqlx::query(CREATE_SESSION).bind(sub);
    let store = store.bind(token_hash.as_slice()).bind(csrf_hash.as_slice());
    let store = store.bind(["active", "mfa_pending"][usize::from(owed)]);
    let store = store.bind(session_ttl(owed).as_seconds_f64());
    if store.execute(tx).await?.rows_affected() != 1 {
        return Err(refused(&Error::AccountNotActive));
    }
    Ok((token, owed))
}

fn session_ttl(owed: bool) -> Duration {
    [SESSION_TTL, MFA_PENDING_TTL][usize::from(owed)]
}

impl FederationBrokerRuntime {
    /// Signs in the user `provider` vouched for and sends the browser on to `next`: the
    /// subject, its session and the audit event are one transaction. A refusal, `verified` or
    /// of the account, is recorded and changes nothing else.
    async fn sign_in(
        &self,
        provider: &Provider,
        verified: Reply<BrokeredIdentity>,
        next: &str,
    ) -> Reply {
        let realm = &provider.entry.realm;
        let mut tx = begin_realm_tx(&self.inner.pool, realm).await?;
        let found = match verified {
            Ok(identity) => subject_of(self, &mut tx, provider, &identity).await?,
            Err(refusal) => Err((None, refusal)),
        };
        let (subject_sub, outcome, mut metadata, answer) = match found {
            Ok((sub, created)) => {
                let (token, owed) = open_session(&mut tx, realm, sub).await?;
                let metadata = json!({ "newly_provisioned": created, "mfa_required": owed });
                let answer = Ok(self.finish(provider, (&token, owed), next));
                (Some(sub), AuditOutcome::Allow, metadata, answer)
            }
            Err((sub, refusal)) => {
                let metadata = json!({ "error_code": refusal.1 });
                (sub, AuditOutcome::Deny, metadata, Err(refusal))
            }
        };
        metadata["external_idp"] = json!(provider.entry.slug);
        let event = NewAuditEvent {
            tenant_id: None,
            subject_sub,
            actor_sub: None,
            auth_method: provider.auth_method(),
            event_type: "federation.login",
            outcome,
            ip_country: None,
            metadata,
        };
        append_audit_event(&mut tx, &event).await?;
        tx.commit().await?;
        answer
    }
}

/// The layer of every route: no answer takes longer than [`REQUEST_TIMEOUT`], may be stored,
/// or tells the next page the URL with the `code` in it.
async fn guard(request: Request, next: Next) -> Response {
    let answered = tokio::time::timeout(REQUEST_TIMEOUT, next.run(request)).await;
    let mut response = answered.unwrap_or_else(|_| UNAVAILABLE.into_response());
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}

/// The broker routes. With a disabled configuration each of them is `404`. It sets no
/// fallback, so it can be merged with the portal router.
pub fn build_federation_broker_router(state: FederationBrokerRuntime) -> Router {
    Router::new()
        .route("/auth/v1/realms/{realm}/idp/{slug}/start", get(start))
        .route("/auth/v1/realms/{realm}/idp/{slug}/callback", get(callback))
        .route("/auth/v1/realms/{realm}/saml/{slug}/acs", post(acs))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(from_fn(guard))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_internal_address_in_a_dns_answer_refuses_the_host() {
        let at = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 443);
        let production = OutboundPolicy::PublicHttpsOnly;
        assert!(vetted([at("8.8.8.8"), at("2606:4700::1111")], production).is_ok());
        assert!(vetted([], production).is_err());
        for ip in "127.0.0.1 10.0.0.7 169.254.169.254 ::1 fd00::1 ::ffff:10.0.0.7".split(' ') {
            assert!(vetted([at("8.8.8.8"), at(ip)], production).is_err(), "{ip}");
        }
        // The test mode opens loopback and nothing else.
        assert!(vetted([at("127.0.0.1")], OutboundPolicy::LoopbackTestMode).is_ok());
        assert!(vetted([at("10.0.0.7")], OutboundPolicy::LoopbackTestMode).is_err());
    }
}
