//! Enterprise external OIDC identity-provider broker: authorization-code
//! flow with PKCE against Google, GitHub (OIDC), Okta, Microsoft Entra or any other OpenID
//! provider, ending in a [`BrokeredIdentity`].
//!
//! The broker is pure protocol logic behind two ports. [`SingleUseStore`] holds the pending
//! sign-in of a `state`; [`BrokerHttp`] carries the discovery, token and JWKS requests. This
//! crate links no HTTP client, so a deployment supplies the HTTPS transport; every URL is
//! checked by [`check_outbound_url`] before the transport sees it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::{Future, ready};
use std::str::FromStr;
use std::sync::{Mutex, PoisonError};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sso_crypto::hash::{constant_time_eq, pkce_s256_challenge, sha256};
use sso_crypto::{CryptoError, SecretBytes, VerificationPolicy, VerifyingKey};
use time::{Duration, OffsetDateTime};

use super::ssrf::{OutboundPolicy, check_outbound_url};
use crate::Error;

/// How long a `state` issued by [`start_broker_auth`] may be redeemed.
pub const BROKER_STATE_TTL: Duration = Duration::minutes(10);
/// Clock skew allowed on the `exp`, `iat` and `nbf` of an upstream ID token, in seconds.
pub const BROKER_CLOCK_SKEW_SECS: u32 = 60;
/// Oldest `iat` accepted: the ID token must come from this code exchange, not from an archive.
pub const MAX_ID_TOKEN_AGE: Duration = Duration::minutes(10);
/// Largest discovery, token or JWKS response accepted, in bytes.
pub const MAX_UPSTREAM_BODY_BYTES: usize = 256 * 1024;

const MAX_PROVIDER_SUB_LEN: usize = 255;
const MAX_EMAIL_LEN: usize = 254;
const MAX_CODE_LEN: usize = 2048;

/// Which product an [`ExternalOidcProvider`] is: a label; every kind passes the same checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OidcProviderKind {
    /// Google (`https://accounts.google.com`).
    Google,
    /// GitHub, through an OIDC-conformant issuer.
    GitHubOidc,
    /// Okta.
    Okta,
    /// Microsoft Entra ID.
    MicrosoftEntra,
    /// Any other OpenID Connect provider.
    GenericOidc,
}

/// A signature algorithm an upstream ID token may use. `none` and the symmetric `HS*`
/// family have no variant, so no configuration and no token header can select them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UpstreamAlg {
    /// Ed25519.
    EdDsa,
    /// ECDSA P-256 with SHA-256.
    Es256,
    /// RSASSA-PKCS1-v1_5 with SHA-256, keys of 2048 bits or more.
    Rs256,
}

impl FromStr for UpstreamAlg {
    type Err = Error;

    fn from_str(alg: &str) -> Result<Self, Error> {
        match alg {
            "EdDSA" => Ok(Self::EdDsa),
            "ES256" => Ok(Self::Es256),
            "RS256" => Ok(Self::Rs256),
            _ => Err(Error::InvalidConfig(
                "allowed_algs accepts EdDSA, ES256 and RS256 only",
            )),
        }
    }
}

/// How verified upstream claims become a [`BrokeredIdentity`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClaimMappingRule {
    /// The claim (OIDC) or attribute (SAML) listing the user's groups. `None` maps no group.
    pub groups_claim: Option<String>,
    /// Upstream group to local role. A group without an entry grants nothing.
    pub group_map: BTreeMap<String, String>,
    /// Opt-in to linking a brokered identity to an existing local account with the same
    /// e-mail address. Off by default, and without effect unless the provider asserted the
    /// address as verified: see [`BrokeredIdentity::link_by_verified_email`].
    pub link_by_verified_email: bool,
}

impl ClaimMappingRule {
    pub(crate) fn map<'a>(
        &self,
        (realm_id, provider_id, provider_sub): (&str, &str, &str),
        email: Option<String>,
        email_verified: bool,
        groups: impl IntoIterator<Item = &'a str>,
    ) -> BrokeredIdentity {
        let email_verified = email_verified && email.is_some();
        BrokeredIdentity {
            realm_id: realm_id.to_owned(),
            provider_id: provider_id.to_owned(),
            provider_sub: provider_sub.to_owned(),
            roles: groups
                .into_iter()
                .filter_map(|group| self.group_map.get(group).cloned())
                .collect(),
            link_by_verified_email: self.link_by_verified_email && email_verified,
            email,
            email_verified,
        }
    }
}

/// A user as vouched for by an external identity provider, after every check passed.
///
/// The identity is keyed by `(realm_id, provider_id, provider_sub)`. The e-mail address is
/// an attribute, not a key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BrokeredIdentity {
    /// The realm the provider is registered in.
    pub realm_id: String,
    /// The provider that vouched for the user.
    pub provider_id: String,
    /// The provider's stable identifier of the user (`sub`, or the SAML `NameID`).
    pub provider_sub: String,
    /// The e-mail address, lower-cased, if the provider sent one.
    pub email: Option<String>,
    /// Whether the provider asserted `email` as verified.
    pub email_verified: bool,
    /// Local roles granted by the [`ClaimMappingRule`].
    pub roles: BTreeSet<String>,
    /// Whether the caller may link this identity to an existing local account that has the
    /// same e-mail address. `true` only if the rule opted in **and** `email_verified`. When
    /// `false`, an existing account with this address must never be signed in to.
    pub link_by_verified_email: bool,
}

/// Checks an asserted e-mail address against a provider's policy and returns it lower-cased.
///
/// A domain allow-list is only meaningful for an address the provider verified, so a
/// non-empty `allowed_domains` requires verification as well.
pub(crate) fn admit_email(
    email: Option<&str>,
    verified: bool,
    require_verified: bool,
    allowed_domains: &BTreeSet<String>,
) -> Result<Option<String>, Error> {
    let email = email.map(str::to_ascii_lowercase);
    let domain = email.as_deref().and_then(|email| {
        let (local, domain) = email.split_once('@')?;
        let plain = !email.bytes().any(|b| b <= b' ' || b == 0x7f);
        let shaped = !local.is_empty() && !domain.is_empty() && !domain.contains('@');
        (plain && shaped && email.len() <= MAX_EMAIL_LEN).then_some(domain)
    });
    if email.is_some() && domain.is_none() {
        return Err(Error::InvalidInput("email"));
    }
    let restricted = !allowed_domains.is_empty();
    if (require_verified || restricted) && !(verified && domain.is_some()) {
        return Err(Error::EmailNotVerified);
    }
    let allowed = |domain: &str| {
        allowed_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(domain))
    };
    if restricted && !domain.is_some_and(allowed) {
        return Err(Error::EmailDomainNotAllowed);
    }
    Ok(email)
}

/// 256 bits from the system generator, as 43 base64url characters.
pub(crate) fn random_token() -> Result<String, Error> {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::InvalidConfig("the system random generator failed"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Values that can be redeemed once: the pending sign-in of an OIDC `state`, or of a SAML
/// request id. Keys are SHA-256 digests, so a store never holds a redeemable value.
pub trait SingleUseStore<V: Send>: Send + Sync {
    /// Remembers `value` under `key` until `expires_at`.
    ///
    /// # Errors
    /// [`Error::ReplayStoreSaturated`] if the store cannot take another entry.
    fn put(
        &self,
        key: [u8; 32],
        value: V,
        expires_at: OffsetDateTime,
    ) -> impl Future<Output = Result<(), Error>> + Send;

    /// Removes and returns the value of `key`, atomically: of any number of concurrent
    /// calls, at most one gets it. An entry that expired at or before `now` is removed and
    /// not returned.
    fn take(&self, key: [u8; 32], now: OffsetDateTime) -> impl Future<Output = Option<V>> + Send;
}

/// A [`SingleUseStore`] in this process. Several processes need a shared store instead.
#[derive(Debug)]
pub struct InMemorySingleUseStore<V> {
    capacity: usize,
    entries: Mutex<HashMap<[u8; 32], (OffsetDateTime, V)>>,
}

impl<V> InMemorySingleUseStore<V> {
    /// A store of at most `capacity` pending entries. A full store drops expired entries
    /// and then refuses, instead of forgetting a sign-in that is still pending.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Mutex::default(),
        }
    }
}

impl<V: Send> SingleUseStore<V> for InMemorySingleUseStore<V> {
    fn put(
        &self,
        key: [u8; 32],
        value: V,
        expires_at: OffsetDateTime,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.len() >= self.capacity {
            let now = OffsetDateTime::now_utc();
            entries.retain(|_, (expires_at, _)| *expires_at > now);
        }
        let full = entries.len() >= self.capacity;
        if !full {
            entries.insert(key, (expires_at, value));
        }
        ready((!full).then_some(()).ok_or(Error::ReplayStoreSaturated))
    }

    fn take(&self, key: [u8; 32], now: OffsetDateTime) -> impl Future<Output = Option<V>> + Send {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let live = entries
            .remove(&key)
            .filter(|(expires_at, _)| *expires_at > now);
        ready(live.map(|(_, value)| value))
    }
}

/// One request of the broker to an identity provider.
#[derive(Debug)]
pub struct BrokerHttpRequest {
    /// The URL, already admitted by [`check_outbound_url`].
    pub url: String,
    /// `None`: a `GET`. `Some`: a `POST` of this form body, which carries the secrets.
    pub form: Option<SecretBytes>,
}

/// The answer to a [`BrokerHttpRequest`].
#[derive(Debug)]
pub struct BrokerHttpResponse {
    /// The HTTP status code of the first response.
    pub status: u16,
    /// The response body.
    pub body: Vec<u8>,
}

/// The HTTP transport of the broker. An implementation must:
///
/// - never follow a redirect: return the `3xx` as it is, so that the secrets of a token
///   request are not sent to a second destination (the broker refuses every `3xx`);
/// - connect only to addresses for which [`is_forbidden_ip`](super::ssrf::is_forbidden_ip) is
///   `false`, checking every address a host name resolves to (loopback excepted in
///   [`OutboundPolicy::LoopbackTestMode`]);
/// - verify the server's TLS certificate, and bound the time and the bytes it reads.
pub trait BrokerHttp: Send + Sync {
    /// Sends `request` and returns the first response.
    ///
    /// # Errors
    /// [`Error::UpstreamFailed`] if no response was obtained.
    fn send(
        &self,
        request: BrokerHttpRequest,
    ) -> impl Future<Output = Result<BrokerHttpResponse, Error>> + Send;
}

/// The JSON answer to one request to a `url` that [`check_outbound_url`] admits.
pub(crate) async fn fetch_json<H: BrokerHttp>(
    http: &H,
    policy: OutboundPolicy,
    url: &str,
    form: Option<SecretBytes>,
) -> Result<Value, Error> {
    check_outbound_url(url, policy)?;
    let url = url.to_owned();
    let response = http.send(BrokerHttpRequest { url, form }).await?;
    match response.status {
        200 if response.body.len() <= MAX_UPSTREAM_BODY_BYTES => {
            serde_json::from_slice(&response.body)
                .map_err(|_| Error::UpstreamFailed("the response is not JSON"))
        }
        200 => Err(Error::UpstreamFailed("the response is too large")),
        300..400 => Err(Error::UpstreamFailed("redirects are refused")),
        _ => Err(Error::UpstreamFailed("unexpected HTTP status")),
    }
}

/// `application/x-www-form-urlencoded` pairs, also used as a URL query.
fn form_encode(pairs: &[(&str, &str)]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for (index, (name, value)) in pairs.iter().enumerate() {
        if index > 0 {
            out.push('&');
        }
        out.push_str(name);
        out.push('=');
        for byte in value.bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                out.push(char::from(byte));
            } else {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

/// One external OpenID Connect identity provider of a realm.
///
/// `Debug` prints the client secret as `[REDACTED]`, and its buffer is zeroed on drop.
#[derive(Debug)]
#[non_exhaustive]
pub struct ExternalOidcProvider {
    /// The product; a label only.
    pub kind: OidcProviderKind,
    /// This provider's name inside the realm; part of the key of every brokered identity.
    pub provider_id: String,
    /// The realm the provider is registered in.
    pub realm_id: String,
    /// The issuer identifier: the exact `iss` of every ID token.
    pub issuer: String,
    /// Where the user's browser is sent to sign in.
    pub authorization_endpoint: String,
    /// Where the authorization code is exchanged.
    pub token_endpoint: String,
    /// Where the provider publishes its signing keys.
    pub jwks_uri: String,
    /// This server's client id at the provider: the required `aud`.
    pub client_id: String,
    /// This server's client secret at the provider.
    pub client_secret: SecretBytes,
    /// Requested scopes; must include `openid`.
    pub scopes: Vec<String>,
    /// Refuse a sign-in without `email_verified: true`. On unless turned off explicitly.
    pub require_verified_email: bool,
    /// If not empty, the only e-mail domains that may sign in; implies a verified address.
    pub allowed_email_domains: BTreeSet<String>,
    /// Other audiences an ID token may name next to `client_id`. Empty unless configured.
    pub trusted_audiences: BTreeSet<String>,
    /// The ID token signature algorithms accepted from this provider.
    pub allowed_algs: BTreeSet<UpstreamAlg>,
    /// Groups, roles and the account-linking opt-in.
    pub claim_mapping: ClaimMappingRule,
}

impl ExternalOidcProvider {
    /// A provider with the fail-closed defaults: verified e-mail required, no account
    /// linking, no group mapped, scopes `openid email profile`, every [`UpstreamAlg`]. Set
    /// the three endpoints, or call [`Self::discover`].
    #[must_use]
    pub fn new(
        kind: OidcProviderKind,
        provider_id: impl Into<String>,
        realm_id: impl Into<String>,
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: SecretBytes,
    ) -> Self {
        Self {
            kind,
            provider_id: provider_id.into(),
            realm_id: realm_id.into(),
            issuer: issuer.into(),
            authorization_endpoint: String::new(),
            token_endpoint: String::new(),
            jwks_uri: String::new(),
            client_id: client_id.into(),
            client_secret,
            scopes: ["openid", "email", "profile"].map(String::from).to_vec(),
            require_verified_email: true,
            allowed_email_domains: BTreeSet::new(),
            trusted_audiences: BTreeSet::new(),
            allowed_algs: [UpstreamAlg::EdDsa, UpstreamAlg::Es256, UpstreamAlg::Rs256].into(),
            claim_mapping: ClaimMappingRule::default(),
        }
    }

    /// Reads the three endpoints from `{issuer}/.well-known/openid-configuration`. The
    /// document must name exactly this issuer, and each endpoint must pass the SSRF guard.
    ///
    /// # Errors
    /// [`Error::OutboundUrlRefused`], [`Error::UpstreamFailed`] or [`Error::InvalidConfig`].
    pub async fn discover<H: BrokerHttp>(
        mut self,
        http: &H,
        policy: OutboundPolicy,
    ) -> Result<Self, Error> {
        let issuer = self.issuer.trim_end_matches('/');
        let url = format!("{issuer}/.well-known/openid-configuration");
        let document = fetch_json(http, policy, &url, None).await?;
        let member = |name: &str| document.get(name).and_then(Value::as_str);
        if member("issuer") != Some(self.issuer.as_str()) {
            return Err(Error::UpstreamFailed("discovery names another issuer"));
        }
        let endpoint = |name: &str| member(name).unwrap_or_default().to_owned();
        self.authorization_endpoint = endpoint("authorization_endpoint");
        self.token_endpoint = endpoint("token_endpoint");
        self.jwks_uri = endpoint("jwks_uri");
        self.validate(policy)?;
        Ok(self)
    }

    /// Checks the configuration; [`start_broker_auth`] and [`complete_broker_auth`] call it.
    ///
    /// # Errors
    /// [`Error::InvalidConfig`] for a missing identifier, secret, algorithm or `openid`
    /// scope; [`Error::OutboundUrlRefused`] for an issuer or endpoint the guard refuses.
    pub fn validate(&self, policy: OutboundPolicy) -> Result<(), Error> {
        let identifiers = [&self.provider_id, &self.realm_id, &self.client_id];
        if identifiers.iter().any(|id| id.trim().is_empty()) {
            return Err(Error::InvalidConfig("provider, realm and client ids"));
        }
        if self.client_secret.expose().is_empty() || self.allowed_algs.is_empty() {
            return Err(Error::InvalidConfig("client_secret and allowed_algs"));
        }
        let token = |scope: &String| !scope.is_empty() && !scope.contains(char::is_whitespace);
        if !self.scopes.iter().all(token) || !self.scopes.iter().any(|scope| scope == "openid") {
            return Err(Error::InvalidConfig("scopes must include openid"));
        }
        let endpoints = [&self.authorization_endpoint, &self.token_endpoint];
        [&self.issuer, &self.jwks_uri]
            .iter()
            .chain(&endpoints)
            .try_for_each(|url| check_outbound_url(url, policy))
    }
}

/// What a `state` stands for until the callback redeems it. A shared store keeps it as JSON,
/// in which the PKCE verifier is readable: useless without the code, which only ever travels
/// with the `state` nobody stores.
#[derive(Debug, Serialize, Deserialize)]
pub struct PendingBrokerAuth {
    realm_id: String,
    provider_id: String,
    callback_uri: String,
    nonce: String,
    #[serde(with = "verifier")]
    code_verifier: SecretBytes,
}

/// The PKCE verifier, which is base64url text.
mod verifier {
    use serde::{Deserialize as _, Deserializer, Serializer};
    use sso_crypto::SecretBytes;

    pub(super) fn serialize<S: Serializer>(secret: &SecretBytes, to: S) -> Result<S::Ok, S::Error> {
        let text = std::str::from_utf8(secret.expose()).map_err(serde::ser::Error::custom)?;
        to.serialize_str(text)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<SecretBytes, D::Error> {
        String::deserialize(from).map(|text| SecretBytes::new(text.into_bytes()))
    }
}

/// The beginning of a brokered sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BrokerAuthStart {
    /// Where to send the user's browser.
    pub authorization_url: String,
    /// The `state` of the request; bind it to the browser and check the one that returns.
    pub state: String,
    /// The `nonce` the ID token must repeat.
    pub nonce: String,
    /// The PKCE `S256` challenge; its verifier never leaves the store.
    pub code_challenge: String,
    /// When `state` stops being redeemable.
    pub expires_at: OffsetDateTime,
}

/// The parameters of the provider's redirect back to this server.
#[derive(Debug, Clone, Copy)]
pub struct BrokerCallback<'a> {
    /// The `state` query parameter.
    pub state: &'a str,
    /// The `code` query parameter.
    pub code: &'a str,
    /// The callback URI this request arrived at.
    pub callback_uri: &'a str,
}

/// Starts a sign-in at `provider`: fresh 256-bit `state`, `nonce` and PKCE verifier, stored
/// under the digest of `state` together with the realm, the provider and `callback_uri`,
/// for [`BROKER_STATE_TTL`].
///
/// # Errors
/// Those of [`ExternalOidcProvider::validate`]; [`Error::InvalidInput`] for a callback URI
/// that is not an `https` URL (or a loopback `http` one in test mode);
/// [`Error::ReplayStoreSaturated`] if the store is full.
pub async fn start_broker_auth<S: SingleUseStore<PendingBrokerAuth>>(
    provider: &ExternalOidcProvider,
    policy: OutboundPolicy,
    store: &S,
    callback_uri: &str,
    now: OffsetDateTime,
) -> Result<BrokerAuthStart, Error> {
    provider.validate(policy)?;
    let own_url = callback_uri.starts_with("https://")
        || (policy == OutboundPolicy::LoopbackTestMode && callback_uri.starts_with("http://"));
    if !own_url
        || callback_uri
            .bytes()
            .any(|b| b <= b' ' || b >= 0x7f || b == b'#')
    {
        return Err(Error::InvalidInput("callback_uri"));
    }
    let (state, nonce, code_verifier) = (random_token()?, random_token()?, random_token()?);
    let code_challenge = pkce_s256_challenge(&code_verifier);
    let expires_at = now + BROKER_STATE_TTL;
    let pending = PendingBrokerAuth {
        realm_id: provider.realm_id.clone(),
        provider_id: provider.provider_id.clone(),
        callback_uri: callback_uri.to_owned(),
        nonce: nonce.clone(),
        code_verifier: SecretBytes::new(code_verifier.into_bytes()),
    };
    store
        .put(sha256(state.as_bytes()), pending, expires_at)
        .await?;
    let query = form_encode(&[
        ("response_type", "code"),
        ("client_id", &provider.client_id),
        ("redirect_uri", callback_uri),
        ("scope", &provider.scopes.join(" ")),
        ("state", &state),
        ("nonce", &nonce),
        ("code_challenge", &code_challenge),
        ("code_challenge_method", "S256"),
    ]);
    let endpoint = &provider.authorization_endpoint;
    let separator = if endpoint.contains('?') { '&' } else { '?' };
    Ok(BrokerAuthStart {
        authorization_url: format!("{endpoint}{separator}{query}"),
        state,
        nonce,
        code_challenge,
        expires_at,
    })
}

fn secret_text(secret: &SecretBytes) -> Result<&str, Error> {
    std::str::from_utf8(secret.expose()).map_err(|_| Error::InvalidConfig("client_secret"))
}

/// Completes a sign-in. In order:
///
/// 1. `state` is redeemed, once: unknown, expired, already used, or issued for another
///    realm, provider or callback URI all refuse, and the entry is gone either way;
/// 2. the code is exchanged at the token endpoint with the stored PKCE verifier;
/// 3. the ID token's `alg` must be one of `allowed_algs`, and its signature must verify
///    under a key of that algorithm and `kid` in the provider's JWKS;
/// 4. `iss`, `aud` (only trusted audiences, and `azp` when several), `exp`, `iat`, `nbf` and
///    `nonce` must hold;
/// 5. the e-mail policy (`require_verified_email`, `allowed_email_domains`) must hold;
/// 6. the claims are mapped by the provider's [`ClaimMappingRule`].
///
/// Access and refresh tokens in the token response are not kept.
///
/// # Errors
/// [`Error::BrokerStateRejected`], [`Error::OutboundUrlRefused`], [`Error::UpstreamFailed`],
/// [`Error::IdTokenRejected`], [`Error::EmailNotVerified`], [`Error::EmailDomainNotAllowed`],
/// or a configuration error, for the first check that fails.
pub async fn complete_broker_auth<S: SingleUseStore<PendingBrokerAuth>, H: BrokerHttp>(
    provider: &ExternalOidcProvider,
    policy: OutboundPolicy,
    store: &S,
    http: &H,
    callback: BrokerCallback<'_>,
    now: OffsetDateTime,
) -> Result<BrokeredIdentity, Error> {
    provider.validate(policy)?;
    if callback.code.is_empty() || callback.code.len() > MAX_CODE_LEN {
        return Err(Error::InvalidInput("code"));
    }
    let pending = store
        .take(sha256(callback.state.as_bytes()), now)
        .await
        .ok_or(Error::BrokerStateRejected)?;
    if pending.realm_id != provider.realm_id
        || pending.provider_id != provider.provider_id
        || pending.callback_uri != callback.callback_uri
    {
        return Err(Error::BrokerStateRejected);
    }
    // Borrowed, so the only copy of the secrets is the request body, wiped on drop.
    let form = form_encode(&[
        ("grant_type", "authorization_code"),
        ("code", callback.code),
        ("redirect_uri", callback.callback_uri),
        ("client_id", &provider.client_id),
        ("client_secret", secret_text(&provider.client_secret)?),
        ("code_verifier", secret_text(&pending.code_verifier)?),
    ]);
    let form = Some(SecretBytes::new(form.into_bytes()));
    let tokens = fetch_json(http, policy, &provider.token_endpoint, form).await?;
    let id_token = tokens
        .get("id_token")
        .and_then(Value::as_str)
        .ok_or(Error::UpstreamFailed("the token response has no id_token"))?;
    let jwks = fetch_json(http, policy, &provider.jwks_uri, None).await?;
    let claims = verify_id_token(provider, &jwks, id_token, &pending.nonce, now)
        .map_err(Error::IdTokenRejected)?;

    let sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|sub| !sub.is_empty() && sub.len() <= MAX_PROVIDER_SUB_LEN)
        .ok_or(Error::IdTokenRejected(CryptoError::InvalidClaim("sub")))?;
    // Only the JSON boolean `true` counts: `"true"`, `1` and a missing claim do not.
    let verified = claims.get("email_verified") == Some(&Value::Bool(true));
    let asserted = claims.get("email").and_then(Value::as_str);
    let (required, allowed) = (
        provider.require_verified_email,
        &provider.allowed_email_domains,
    );
    let email = admit_email(asserted, verified, required, allowed)?;
    let rule = &provider.claim_mapping;
    let groups: Vec<&str> = match rule.groups_claim.as_deref().and_then(|c| claims.get(c)) {
        Some(Value::String(group)) => vec![group],
        Some(Value::Array(groups)) => groups.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    let key = (&*provider.realm_id, &*provider.provider_id, sub);
    Ok(rule.map(key, email, verified, groups))
}

fn decode_json(part: &str) -> Result<Value, CryptoError> {
    let bytes = URL_SAFE_NO_PAD.decode(part);
    bytes
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or(CryptoError::MalformedToken)
}

/// Signature and claims of an upstream ID token. Returns the claims.
fn verify_id_token(
    provider: &ExternalOidcProvider,
    jwks: &Value,
    token: &str,
    nonce: &str,
    now: OffsetDateTime,
) -> Result<Value, CryptoError> {
    let header = decode_json(token.split('.').next().unwrap_or_default())?;
    // The header may only pick among the algorithms the provider is registered with, and
    // `none` / `HS*` are not among the ones that can be registered.
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .and_then(|alg| alg.parse::<UpstreamAlg>().ok())
        .filter(|alg| provider.allowed_algs.contains(alg))
        .ok_or(CryptoError::AlgorithmNotAllowed)?;
    if header.get("crit").is_some() {
        return Err(CryptoError::UnsupportedCriticalHeader);
    }
    let kid = header.get("kid").and_then(Value::as_str);
    let kid = kid.ok_or(CryptoError::MissingKid)?;
    let policy = VerificationPolicy::new(provider.issuer.as_str(), provider.client_id.as_str())?
        .with_leeway_secs(BROKER_CLOCK_SKEW_SECS)?;

    let keys = jwks.get("keys").and_then(Value::as_array);
    let named = |jwk: &&Value| jwk.get("kid").and_then(Value::as_str) == Some(kid);
    let mut claims = Err(CryptoError::UnknownKid);
    for jwk in keys.into_iter().flatten().filter(named) {
        claims = match alg {
            UpstreamAlg::Rs256 => verify_rs256(jwk, token),
            // The strict verifier of `sso-crypto`: the key's own algorithm must equal the
            // header's, and `iss`, `aud`, `exp` and `nbf` are checked there as well.
            UpstreamAlg::EdDsa | UpstreamAlg::Es256 => VerifyingKey::from_public_jwk(jwk)
                .and_then(|key| key.verify::<Value>(token, &policy, now)),
        };
        if !matches!(
            claims,
            Err(CryptoError::InvalidSignature | CryptoError::InvalidKey)
        ) {
            break;
        }
    }
    let claims = claims?;
    check_claims(provider, &claims, nonce, now)?;
    Ok(claims)
}

/// RS256 with a public JWK. The claims are returned unchecked.
fn verify_rs256(jwk: &Value, token: &str) -> Result<Value, CryptoError> {
    let text = |name: &str| jwk.get(name).and_then(Value::as_str);
    let private = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];
    if text("kty") != Some("RSA")
        || text("alg").is_some_and(|alg| alg != "RS256")
        || text("use").is_some_and(|usage| usage != "sig")
        || private.iter().any(|name| jwk.get(name).is_some())
    {
        return Err(CryptoError::InvalidKey);
    }
    let number = |name: &str| {
        let decoded = text(name).and_then(|value| URL_SAFE_NO_PAD.decode(value).ok());
        decoded.ok_or(CryptoError::InvalidKey)
    };
    let key = RsaPublicKeyComponents {
        n: number("n")?,
        e: number("e")?,
    };
    let mut parts = token.rsplitn(2, '.');
    let (Some(signature), Some(signed)) = (parts.next(), parts.next()) else {
        return Err(CryptoError::MalformedToken);
    };
    let Some((_, payload)) = signed.split_once('.') else {
        return Err(CryptoError::MalformedToken);
    };
    let signature = URL_SAFE_NO_PAD.decode(signature);
    let signature = signature.map_err(|_| CryptoError::MalformedToken)?;
    // The parameters refuse moduli under 2048 bits.
    key.verify(&RSA_PKCS1_2048_8192_SHA256, signed.as_bytes(), &signature)
        .map_err(|_| CryptoError::InvalidSignature)?;
    decode_json(payload)
}

fn check_claims(
    provider: &ExternalOidcProvider,
    claims: &Value,
    nonce: &str,
    now: OffsetDateTime,
) -> Result<(), CryptoError> {
    let invalid = CryptoError::InvalidClaim;
    let integer = |name: &'static str| {
        claims
            .get(name)
            .and_then(Value::as_i64)
            .ok_or(invalid(name))
    };
    let client_id = provider.client_id.as_str();

    if claims.get("iss").and_then(Value::as_str) != Some(provider.issuer.as_str()) {
        return Err(CryptoError::InvalidIssuer);
    }
    let audiences: Vec<&str> = match claims.get("aud") {
        Some(Value::String(audience)) => vec![audience],
        Some(Value::Array(audiences)) => audiences
            .iter()
            .map(Value::as_str)
            .collect::<Option<_>>()
            .ok_or(invalid("aud"))?,
        _ => return Err(invalid("aud")),
    };
    // Any other audience could replay the token here, whatever `azp` says, unless trusted.
    let trusted = |aud: &&str| *aud == client_id || provider.trusted_audiences.contains(*aud);
    if !audiences.contains(&client_id) || !audiences.iter().all(trusted) {
        return Err(CryptoError::InvalidAudience);
    }
    // With several audiences the token must say it was issued to this client; and an `azp`
    // that names another client is refused however many audiences there are.
    let azp = claims.get("azp").map(Value::as_str);
    if (audiences.len() > 1 && azp.is_none()) || azp.is_some_and(|azp| azp != Some(client_id)) {
        return Err(invalid("azp"));
    }

    let (now, skew) = (now.unix_timestamp(), i64::from(BROKER_CLOCK_SKEW_SECS));
    if now - skew >= integer("exp")? {
        return Err(CryptoError::TokenExpired);
    }
    let issued_at = integer("iat")?;
    if issued_at > now + skew || now - issued_at > MAX_ID_TOKEN_AGE.whole_seconds() {
        return Err(invalid("iat"));
    }
    if claims.get("nbf").is_some() && integer("nbf")? > now + skew {
        return Err(CryptoError::TokenNotYetValid);
    }
    let presented = claims
        .get("nonce")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if nonce.is_empty() || !constant_time_eq(presented.as_bytes(), nonce.as_bytes()) {
        return Err(invalid("nonce"));
    }
    Ok(())
}
