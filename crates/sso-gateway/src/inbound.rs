//! Inbound credential normalisation (`SEC-16`).
//!
//! Exactly one credential per request: a JWT in `Authorization: Bearer`, or a legacy API key in
//! `X-Legacy-Api-Key`. Both end up as the same [`Principal`]; only `auth_method` tells them
//! apart. Anything else is refused, and every outcome is audited.

use std::collections::BTreeSet;
use std::sync::{Arc, PoisonError, RwLock};

use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, HeaderName, StatusCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use sso_crypto::hash::TokenHash;
use sso_crypto::{CryptoError, SigningAlgorithm, VerificationPolicy, VerifyingKey};
use sso_domain::{
    Actor, ActorChain, ActorKind, AuditOutcome, AuditRecord, AuthMethod, Client, LegacyApiKey,
    LegacyKeyError, Principal, RealmId, Scope, TenantId,
};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::BoxFuture;
use crate::audit::{AuditSink, Clock, emit, metadata, system_clock};

/// Header carrying an inbound legacy API key.
pub const LEGACY_API_KEY_HEADER: HeaderName = HeaderName::from_static("x-legacy-api-key");

const MAX_LEGACY_KEY_LEN: usize = 512;

/// The realm and tenant a request is being served for, decided by the server.
///
/// It comes from trusted routing only (the listener, host or route the request arrived on),
/// never from anything the caller sent. The middleware reads it from the request extensions,
/// where the routing layer in front of the gateway puts it, e.g.
/// `router.layer(Extension(RequestBoundary { .. }))`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestBoundary {
    pub realm_id: RealmId,
    /// `None` is a realm-level route: only keys that belong to no tenant are valid on it.
    pub tenant_id: Option<TenantId>,
}

/// The verification keys of the issuer, held locally so no request waits on the network.
///
/// The cache is pinned to one signature algorithm: keys of any other algorithm are never
/// consulted, so a token cannot pick its algorithm even among the allowed ones.
#[derive(Debug)]
pub struct JwksCache {
    algorithm: SigningAlgorithm,
    keys: RwLock<Vec<VerifyingKey>>,
}

impl JwksCache {
    #[must_use]
    pub fn new(algorithm: SigningAlgorithm, keys: Vec<VerifyingKey>) -> Self {
        Self {
            algorithm,
            keys: RwLock::new(keys),
        }
    }

    /// Swaps in the issuer's current key set (JWKS refresh, key rotation).
    pub fn replace(&self, keys: Vec<VerifyingKey>) {
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = keys;
    }

    /// Runs the strict `sso-crypto` verifier against the cached key the token's `kid` names.
    ///
    /// # Errors
    /// The [`CryptoError`] of the first failed check; [`CryptoError::UnknownKid`] when no
    /// cached key of the pinned algorithm has that `kid`.
    pub fn verify<T: DeserializeOwned>(
        &self,
        token: &str,
        policy: &VerificationPolicy,
        now: OffsetDateTime,
    ) -> Result<T, CryptoError> {
        let keys = self.keys.read().unwrap_or_else(PoisonError::into_inner);
        for key in keys.iter().filter(|key| key.algorithm() == self.algorithm) {
            match key.verify(token, policy, now) {
                Err(CryptoError::UnknownKid) => {}
                verdict => return verdict,
            }
        }
        Err(CryptoError::UnknownKid)
    }
}

/// A `legacy_api_keys` row: the domain record, the realm it lives in and its stored digest.
#[derive(Debug, Clone)]
pub struct StoredLegacyKey {
    pub realm_id: RealmId,
    pub key: LegacyApiKey,
    pub key_hash: TokenHash,
}

/// The legacy key store could not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("legacy key store is unavailable")]
pub struct LegacyKeyStoreError;

/// Lookup of legacy API keys by digest. The plaintext key never reaches the store.
///
/// The lookup is scoped to `boundary`: an implementation opens its transaction for exactly
/// that realm and tenant (`begin_tenant_tx`, or `begin_realm_tx` for a realm-level route), so
/// row-level security already hides every other tenant's keys. The gateway re-checks the
/// returned row against the boundary and does not rely on the store for it.
pub trait LegacyKeyStore: Send + Sync {
    fn find_by_hash<'a>(
        &'a self,
        boundary: &'a RequestBoundary,
        key_hash: &'a TokenHash,
    ) -> BoxFuture<'a, Result<Option<StoredLegacyKey>, LegacyKeyStoreError>>;
}

/// Why a request was not authenticated. Carries no credential material.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuthError {
    #[error("no credential was presented")]
    MissingCredentials,
    #[error("more than one credential was presented")]
    AmbiguousCredentials,
    #[error("credential header is malformed")]
    MalformedCredentials,
    #[error("token was rejected: {0}")]
    InvalidToken(CryptoError),
    #[error("token claim is not acceptable: {0}")]
    InvalidClaim(&'static str),
    #[error("request has no trusted realm and tenant boundary")]
    BoundaryMissing,
    #[error("credential does not belong to the realm and tenant of this request")]
    BoundaryMismatch,
    #[error("this client does not accept legacy API keys")]
    LegacyKeysNotAccepted,
    #[error("legacy API key is unknown")]
    UnknownLegacyKey,
    #[error("legacy API key belongs to another client")]
    LegacyKeyClientMismatch,
    #[error("legacy API key was revoked")]
    LegacyKeyRevoked,
    #[error("legacy API key is past its sunset date")]
    LegacyKeySunset,
    #[error("legacy API key is not mapped to exactly one principal")]
    LegacyKeyUnmapped,
    #[error("authentication backend is unavailable")]
    Unavailable,
}

impl AuthError {
    /// 400 for an ambiguous request, 503 when a backend is down, 401 for everything else.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        match self {
            Self::AmbiguousCredentials => StatusCode::BAD_REQUEST,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::UNAUTHORIZED,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ActKindClaim {
    AdminImpersonation,
    AiAgent,
    Service,
}

#[derive(Deserialize)]
struct ActClaim {
    sub: Uuid,
    kind: ActKindClaim,
    /// Realm the actor itself belongs to. Mandatory: an actor of unknown origin is refused.
    realm: String,
    #[serde(default)]
    act: Option<Box<ActClaim>>,
}

#[derive(Deserialize)]
struct AccessClaims {
    sub: Uuid,
    #[serde(default)]
    realm: Option<String>,
    #[serde(default)]
    tenant_id: Option<Uuid>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    act: Option<ActClaim>,
    #[serde(default)]
    imp_ro: bool,
}

enum Credential<'a> {
    Bearer(&'a str),
    LegacyKey(&'a [u8]),
}

/// What the audit event says was presented, whether or not it parsed.
fn presented(headers: &HeaderMap) -> (&'static str, AuthMethod) {
    match (
        headers.contains_key(AUTHORIZATION),
        headers.contains_key(&LEGACY_API_KEY_HEADER),
    ) {
        (true, true) => ("both", AuthMethod::OidcJwt),
        (true, false) => ("bearer", AuthMethod::OidcJwt),
        (false, true) => ("legacy_key", AuthMethod::LegacyApiKey),
        // Nothing was presented; the JWT path is the gateway's default scheme.
        (false, false) => ("none", AuthMethod::OidcJwt),
    }
}

fn extract(headers: &HeaderMap) -> Result<Credential<'_>, AuthError> {
    let mut bearer = headers.get_all(AUTHORIZATION).iter();
    let mut legacy = headers.get_all(&LEGACY_API_KEY_HEADER).iter();
    match (bearer.next(), legacy.next(), bearer.next(), legacy.next()) {
        (None, None, ..) => Err(AuthError::MissingCredentials),
        (Some(value), None, None, _) => {
            let (scheme, token) = value
                .to_str()
                .ok()
                .and_then(|value| value.split_once(' '))
                .ok_or(AuthError::MalformedCredentials)?;
            if scheme.eq_ignore_ascii_case("bearer")
                && !token.is_empty()
                && !token.contains(char::is_whitespace)
            {
                Ok(Credential::Bearer(token))
            } else {
                Err(AuthError::MalformedCredentials)
            }
        }
        (None, Some(value), _, None) => {
            let key = value.as_bytes();
            if key.is_empty() || key.len() > MAX_LEGACY_KEY_LEN {
                Err(AuthError::MalformedCredentials)
            } else {
                Ok(Credential::LegacyKey(key))
            }
        }
        // Both headers, or one of them twice: the gateway does not guess which one counts.
        _ => Err(AuthError::AmbiguousCredentials),
    }
}

/// Normalises the credential of one client's inbound requests.
pub struct AuthNormalizer {
    client: Client,
    policy: VerificationPolicy,
    impersonator_realm: Option<RealmId>,
    jwks: Arc<JwksCache>,
    legacy_keys: Arc<dyn LegacyKeyStore>,
    audit: Arc<dyn AuditSink>,
    clock: Clock,
}

impl AuthNormalizer {
    /// A normaliser for the API of `client`: tokens must come from `issuer` and name
    /// `client.audience`, and legacy keys are taken only while
    /// [`Client::accepts_legacy_keys_at`] holds (`allow_inbound_api_key` with a sunset date).
    ///
    /// Until [`Self::with_impersonator_realm`] is called, tokens carrying an
    /// `admin_impersonation` actor are refused.
    ///
    /// # Errors
    /// [`CryptoError::InvalidPolicy`] if `issuer` is blank.
    pub fn new(
        client: Client,
        issuer: &str,
        jwks: Arc<JwksCache>,
        legacy_keys: Arc<dyn LegacyKeyStore>,
        audit: Arc<dyn AuditSink>,
    ) -> Result<Self, CryptoError> {
        let policy = VerificationPolicy::new(issuer, client.audience.as_str())?;
        Ok(Self {
            client,
            policy,
            impersonator_realm: None,
            jwks,
            legacy_keys,
            audit,
            clock: system_clock(),
        })
    }

    /// Names the one realm impersonating admins may come from (the workforce admin realm).
    #[must_use]
    pub fn with_impersonator_realm(mut self, realm: RealmId) -> Self {
        self.impersonator_realm = Some(realm);
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Authenticates the request these `headers` belong to and audits the outcome.
    ///
    /// `boundary` is the server's own statement of the realm and tenant this request is served
    /// for (see [`RequestBoundary`]). A credential from outside it is refused, and a legacy
    /// key is refused whenever no boundary is known. An accepted request whose audit event
    /// cannot be written is refused as well.
    ///
    /// # Errors
    /// The [`AuthError`] naming why no [`Principal`] was produced.
    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
        boundary: Option<&RequestBoundary>,
    ) -> Result<Principal, AuthError> {
        let now = (self.clock)();
        let (presented, auth_method) = presented(headers);
        let mut key_id = None;
        let result = match extract(headers) {
            _ if boundary.is_some_and(|boundary| boundary.realm_id != self.client.realm_id) => {
                Err(AuthError::BoundaryMismatch)
            }
            Ok(Credential::Bearer(token)) => self.verify_jwt(token, boundary, now),
            Ok(Credential::LegacyKey(key)) => {
                self.verify_legacy_key(key, boundary, now, &mut key_id)
                    .await
            }
            Err(error) => Err(error),
        };

        let mut fields = metadata([
            ("presented", presented.to_owned()),
            ("client_id", self.client.client_id.to_string()),
        ]);
        if let Some(key_id) = key_id {
            fields.insert("legacy_key_id".to_owned(), key_id.to_string());
        }
        if let Err(error) = &result {
            fields.insert("reason".to_owned(), error.to_string());
        }
        let principal = result.as_ref().ok();
        let record = AuditRecord {
            occurred_at: now,
            realm_id: self.client.realm_id.clone(),
            tenant_id: principal.and_then(|principal| principal.tenant_id),
            subject_sub: principal.map(|principal| principal.sub),
            actor_sub: principal
                .and_then(|principal| principal.act.as_ref())
                .map(|act| act.current().sub),
            auth_method,
            event_type: "gateway.authenticate".to_owned(),
            outcome: match &result {
                Ok(_) => AuditOutcome::Allow,
                Err(AuthError::Unavailable) => AuditOutcome::Error,
                Err(_) => AuditOutcome::Deny,
            },
            ip_country: None,
            metadata: fields,
        };
        let audited = emit(self.audit.as_ref(), record).await;
        match (result, audited) {
            (Ok(_), Err(_)) => Err(AuthError::Unavailable),
            (result, _) => result,
        }
    }

    /// Turns the nested `act` claim into a chain, current actor first.
    ///
    /// Refused: an actor that is the subject itself, the same actor twice, an AI agent or
    /// service from another realm than the subject's, and an impersonating admin from any
    /// realm but the configured one. Returns whether an admin is impersonating anywhere.
    fn actor_chain(&self, subject: Uuid, claim: ActClaim) -> Result<(ActorChain, bool), AuthError> {
        const REFUSED: AuthError = AuthError::InvalidClaim("act");
        let mut actors = Vec::new();
        let mut impersonated = false;
        let mut next = Some(Box::new(claim));
        while let Some(claim) = next {
            let (kind, home) = match claim.kind {
                ActKindClaim::AdminImpersonation => {
                    impersonated = true;
                    (
                        ActorKind::AdminImpersonation,
                        self.impersonator_realm.as_ref(),
                    )
                }
                ActKindClaim::AiAgent => (ActorKind::AiAgent, Some(&self.client.realm_id)),
                ActKindClaim::Service => (ActorKind::Service, Some(&self.client.realm_id)),
            };
            if claim.sub == subject || home.is_none_or(|home| home.as_str() != claim.realm) {
                return Err(REFUSED);
            }
            actors.push(Actor {
                sub: claim.sub,
                kind,
            });
            next = claim.act;
        }
        // Rejects an empty, over-deep or repeating (cyclic) chain.
        let chain = ActorChain::new(actors).map_err(|_| REFUSED)?;
        Ok((chain, impersonated))
    }

    fn verify_jwt(
        &self,
        token: &str,
        boundary: Option<&RequestBoundary>,
        now: OffsetDateTime,
    ) -> Result<Principal, AuthError> {
        let claims: AccessClaims = self
            .jwks
            .verify(token, &self.policy, now)
            .map_err(AuthError::InvalidToken)?;
        // `iss` already pins the realm; a `realm` claim may repeat it but never contradict it.
        if claims
            .realm
            .is_some_and(|realm| realm != self.client.realm_id.as_str())
        {
            return Err(AuthError::InvalidClaim("realm"));
        }
        let tenant_id = claims.tenant_id.map(TenantId);
        // A tenant-scoped token is only good on its own tenant's routes.
        if let (Some(route), Some(token)) = (boundary.and_then(|b| b.tenant_id), tenant_id)
            && route != token
        {
            return Err(AuthError::BoundaryMismatch);
        }
        let act = match claims.act {
            Some(claim) => {
                let (chain, impersonated) = self.actor_chain(claims.sub, claim)?;
                // An impersonation token that is not read-only was not issued by this IdP.
                if impersonated && !claims.imp_ro {
                    return Err(AuthError::InvalidClaim("imp_ro"));
                }
                Some(chain)
            }
            None => None,
        };
        let scopes = claims
            .scope
            .as_deref()
            .unwrap_or_default()
            .split(' ')
            .filter(|scope| !scope.is_empty())
            .map(Scope::new)
            .collect::<Result<BTreeSet<_>, _>>()
            .map_err(|_| AuthError::InvalidClaim("scope"))?;
        Ok(Principal {
            sub: claims.sub,
            act,
            realm: self.client.realm_id.clone(),
            tenant_id,
            aud: self.client.audience.clone(),
            scopes,
            auth_method: AuthMethod::OidcJwt,
            imp_ro: claims.imp_ro,
        })
    }

    async fn verify_legacy_key(
        &self,
        presented: &[u8],
        boundary: Option<&RequestBoundary>,
        now: OffsetDateTime,
        key_id: &mut Option<Uuid>,
    ) -> Result<Principal, AuthError> {
        let boundary = boundary.ok_or(AuthError::BoundaryMissing)?;
        if !self.client.accepts_legacy_keys_at(now) {
            return Err(AuthError::LegacyKeysNotAccepted);
        }
        let stored = self
            .legacy_keys
            .find_by_hash(boundary, &TokenHash::of(presented))
            .await
            .map_err(|_| AuthError::Unavailable)?
            .ok_or(AuthError::UnknownLegacyKey)?;
        // Constant-time, and independent of how exactly the store matched the digest.
        if !stored.key_hash.matches(presented) {
            return Err(AuthError::UnknownLegacyKey);
        }
        let key = stored.key;
        *key_id = Some(key.key_id);
        // The row must sit exactly inside the request's boundary, whatever the store returned.
        if stored.realm_id != boundary.realm_id || key.tenant_id != boundary.tenant_id {
            return Err(AuthError::BoundaryMismatch);
        }
        if key.client_id != self.client.client_id {
            return Err(AuthError::LegacyKeyClientMismatch);
        }
        key.check_usable(now).map_err(|error| match error {
            LegacyKeyError::Revoked => AuthError::LegacyKeyRevoked,
            LegacyKeyError::Sunset => AuthError::LegacyKeySunset,
        })?;
        let ((Some(sub), None) | (None, Some(sub))) = (key.mapped_sub, key.mapped_nhi_id) else {
            return Err(AuthError::LegacyKeyUnmapped);
        };
        Ok(Principal {
            sub,
            act: None,
            realm: boundary.realm_id.clone(),
            tenant_id: key.tenant_id,
            aud: self.client.audience.clone(),
            // A key never carries more than its client may be granted.
            scopes: key
                .scopes
                .intersection(&self.client.allowed_scopes)
                .cloned()
                .collect(),
            auth_method: AuthMethod::LegacyApiKey,
            imp_ro: false,
        })
    }
}
