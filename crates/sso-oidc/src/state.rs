//! Shared state of the provider: per realm, the signing keys, the refresh token MAC key and
//! the authorization code store; plus the database pool.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard};

use aws_lc_rs::hmac;
use serde::Serialize;
use sqlx::PgPool;
use sso_crypto::{CryptoError, JwksKeyRing, KeyState, SecretBytes, SigningKey, VerificationPolicy};
use sso_domain::{Audience, ClientId, CountryCode, RealmId};
use sso_storage::begin_realm_tx;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::authorize_session::SpentLoginBindings;
use crate::code::{CodeLimits, RealmCodes};
use crate::error::OAuthError;
use crate::logout::{
    BACKCHANNEL_LOGOUT_EVENT, LogoutDispatcher, LogoutTokenClaims, sign_logout_jwt,
};
use crate::nhi::NhiKeyResolver;
use crate::par_device::{DeviceAuthStore, InMemoryRequestStore, PushedAuthRequestStore};
use crate::replay::{InMemoryJtiReplayStore, JtiReplayStore};
use crate::store::access_token_is_live;
use crate::token_exchange::DelegationLimits;
use crate::tokens::{AccessClaims, IdClaims, JWT_TYP, LOGOUT_TOKEN_TYP, TokenUse, require_typ};

/// Shortest accepted refresh token MAC key.
const MIN_MAC_KEY_LEN: usize = 32;

/// Fresh `DPoP` proofs remembered per realm by the store of this process.
const MAX_DPOP_PROOFS: usize = 100_000;
/// Pushed requests, and device authorizations, held per realm by the store of this process.
const MAX_HELD_REQUESTS: usize = 10_000;

/// Provider settings.
///
/// `nhi_keys` and `logout_dispatcher` are the two things this crate cannot do itself, and
/// each comes with something [`OidcState::new`] insists on:
///
/// - Without `nhi_keys`, `client_credentials` is refused for everyone. With it,
///   `jti_replay_store` must be set.
/// - With `logout_dispatcher`, every realm must have its [`RealmKeys::logout_signing`] key.
///   Without it, a logout that leaves a relying party with a `backchannel_logout_uri`
///   uninformed still ends every session and token here, and is answered with an error.
#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// Public origin of the server, e.g. `https://auth.example.com`. The issuer of a realm is
    /// `{base_url}/realms/{realm}`.
    pub base_url: String,
    /// Absolute lifetime of a refresh token family, counted from the code exchange. Rotation
    /// does not extend it.
    pub refresh_ttl: Duration,
    /// Limits of each realm's authorization code store.
    pub code_limits: CodeLimits,
    /// Where the `jti` of a client assertion (`private_key_jwt`) is claimed, so that the
    /// assertion is accepted once. There is no default: use
    /// [`PgJtiReplayStore`](crate::PgJtiReplayStore), which every instance shares and which
    /// survives a restart. Required with [`Self::nhi_keys`].
    pub jti_replay_store: Option<Arc<dyn JtiReplayStore>>,
    /// Public keys of machine identities.
    pub nhi_keys: Option<Arc<dyn NhiKeyResolver>>,
    /// Transport for Back-Channel Logout tokens.
    pub logout_dispatcher: Option<Arc<dyn LogoutDispatcher>>,
    /// Delay before the second delivery attempt of a logout token; doubled for each
    /// further attempt.
    pub logout_retry_backoff: std::time::Duration,
    /// Pushed authorization requests, the device flow, `resource` and `DPoP`. `false`: their
    /// routes are not mounted, discovery does not name them, and a request that uses one of
    /// them is answered as by a provider that never heard of it. What was bound to a key or
    /// a resource while they were on stays bound.
    pub extensions: bool,
    /// How far a user's authority may be delegated by token exchange.
    pub delegation: DelegationLimits,
    /// Takes `http` resource indicators (RFC 8707) that name this machine. For tests.
    pub allow_loopback_resources: bool,
    /// Where the `jti` of a `DPoP` proof is claimed. `None`: in this process, so a proof
    /// could be replayed at another instance while it is fresh. Set a shared store
    /// ([`PgJtiReplayStore`](crate::PgJtiReplayStore)) when there is more than one.
    pub dpop_replay_store: Option<Arc<dyn JtiReplayStore>>,
    /// Keeps pushed authorization requests. `None`: in this process.
    pub pushed_request_store: Option<Arc<dyn PushedAuthRequestStore>>,
    /// Keeps authorization codes, besides this process. `None`: only here, so the instance
    /// that issued a code has to redeem it. The store is given the SHA-256 of a code, as a
    /// `request_uri` no pushed request has. Set [`Self::dpop_replay_store`] with it: a login
    /// that answered a prompt is claimed there, so that it answers no second one.
    pub code_store: Option<Arc<dyn PushedAuthRequestStore>>,
    /// Keeps device authorizations. `None`: in this process.
    pub device_store: Option<Arc<dyn DeviceAuthStore>>,
    /// The host's page where a user enters a device's code. `None`: no device flow.
    pub device_verification_uri: Option<String>,
}

impl OidcConfig {
    /// Settings for `base_url` with the defaults: 30-day refresh token families, default
    /// code limits, no machine identity keys and no replay store for their assertions, no
    /// logout transport, 500 ms logout retry backoff, no device flow, and everything RFC
    /// 9126 and RFC 9449 need remembered kept in this process.
    #[must_use]
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            refresh_ttl: Duration::days(30),
            code_limits: CodeLimits::default(),
            jti_replay_store: None,
            nhi_keys: None,
            logout_dispatcher: None,
            logout_retry_backoff: std::time::Duration::from_millis(500),
            extensions: true,
            delegation: DelegationLimits::default(),
            allow_loopback_resources: false,
            dpop_replay_store: None,
            pushed_request_store: None,
            code_store: None,
            device_store: None,
            device_verification_uri: None,
        }
    }
}

/// The secrets of one realm. Realms never share any of them.
#[derive(Debug)]
pub struct RealmKeys {
    /// Signs ID and access tokens.
    pub signing: JwksKeyRing,
    /// HMAC-SHA256 key that authenticates refresh tokens and authorization codes, at least
    /// 32 random bytes. It must be the same on every instance and survive restarts: with
    /// another key, every outstanding refresh token of the realm is refused, and a replayed
    /// authorization code is no longer recognized as one this server issued.
    pub mac_key: SecretBytes,
    /// Signs Back-Channel Logout Tokens, whose header says `"typ": "logout+jwt"`. The key
    /// ring signs with a fixed header, so this is the ring's active private key once more:
    /// same `kid`, same public key. Required with [`OidcConfig::logout_dispatcher`].
    pub logout_signing: Option<SigningKey>,
}

/// Why a provider was not built, or a setting was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvalidConfig {
    /// The refresh token MAC key of `realm` is shorter than 32 bytes.
    MacKeyTooShort { realm: String },
    /// [`OidcConfig::nhi_keys`] is set and [`OidcConfig::jti_replay_store`] is not: client
    /// assertions would be accepted with nothing to tell a replay by.
    JtiReplayStoreMissing,
    /// [`OidcConfig::logout_dispatcher`] is set and `realm` has no key to sign Logout
    /// Tokens with.
    LogoutSigningKeyMissing { realm: String },
    /// The logout signing key of `realm` is not, by `kid` and public key, the key the
    /// realm's ring publishes for it: no relying party could verify its Logout Tokens.
    LogoutSigningKeyMismatch { realm: String },
    /// The realm is not served.
    UnknownRealm,
    /// The table of [`PgJtiReplayStore`](crate::PgJtiReplayStore) is not installed, or the
    /// pool's role cannot claim in it.
    JtiReplayTableUnusable,
    /// `rustsso_app` can reach the table of [`PgJtiReplayStore`](crate::PgJtiReplayStore).
    JtiReplayTableExposed,
}

impl fmt::Display for InvalidConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MacKeyTooShort { realm } => {
                write!(f, "realm {realm}: the MAC key is shorter than 32 bytes")
            }
            Self::JtiReplayStoreMissing => {
                f.write_str("machine identity keys are configured without a jti replay store")
            }
            Self::LogoutSigningKeyMissing { realm } => {
                write!(f, "realm {realm}: there is no logout signing key")
            }
            Self::LogoutSigningKeyMismatch { realm } => write!(
                f,
                "realm {realm}: the logout signing key is not the key the realm publishes"
            ),
            Self::UnknownRealm => f.write_str("the realm is not served"),
            Self::JtiReplayTableUnusable => {
                f.write_str("the jti replay table is missing or cannot be used by this role")
            }
            Self::JtiReplayTableExposed => {
                f.write_str("the jti replay table can be reached by rustsso_app")
            }
        }
    }
}

impl std::error::Error for InvalidConfig {}

/// The state `ring` holds `key` in, if it publishes exactly this key: same `kid`, same
/// public key.
fn published_state(ring: &JwksKeyRing, key: &SigningKey) -> Option<KeyState> {
    let own = key.verifying_key().to_jwk().ok()?;
    let published = ring.jwks().ok()?;
    if !published.keys.contains(&own) {
        return None;
    }
    ring.status(key.kid()).map(|status| status.state)
}

/// The signed-in user of the current request.
///
/// This crate does not authenticate users. The host puts this value into the request
/// extensions (from its session cookie, passkey ceremony, ...) before the request reaches
/// `/authorize`. A request without it is answered with `login_required`.
#[derive(Debug, Clone)]
pub struct AuthenticatedSession {
    /// Realm the user signed in to. A session of another realm than the request path is
    /// ignored (`SEC-01`).
    pub realm: RealmId,
    pub sub: Uuid,
    /// `subjects.session_version` at the time the session was established. Once the stored
    /// version has moved on (logout everywhere, recovery, erasure), the session is dead.
    pub session_version: i64,
    /// When the user last actively authenticated.
    pub auth_time: OffsetDateTime,
    /// Authentication context class the session reached, if the host tracks one.
    pub acr: Option<String>,
    /// Country of the request IP. Recorded in the audit log only; access decisions use the
    /// subject's home region.
    pub ip_country: Option<CountryCode>,
}

/// The authenticated caller of `/introspect` (RFC 7662 §2.1).
///
/// The host authenticates the caller (mTLS, a gateway credential, ...) and puts this value
/// into the request extensions. Without it the endpoint answers 401; nothing in the request
/// body can stand in for it.
#[derive(Debug, Clone)]
pub struct IntrospectCaller {
    /// Realm the caller was authenticated for. Any other realm's endpoint answers 403.
    pub realm: RealmId,
    pub kind: IntrospectCallerKind,
}

/// What an introspection caller is, which decides the tokens it may learn about.
#[derive(Debug, Clone)]
pub enum IntrospectCallerKind {
    /// A resource server: access tokens whose `aud` is `audience`, and nothing else.
    ResourceServer { audience: Audience },
    /// A client: the access and refresh tokens issued to `client_id`.
    Client { client_id: ClientId },
}

#[derive(Debug)]
pub(crate) struct Realm {
    ring: RwLock<JwksKeyRing>,
    pub(crate) mac_key: hmac::Key,
    pub(crate) codes: RealmCodes,
    pub(crate) login_bindings: SpentLoginBindings,
    /// By `kid`. Each was the ring's active key, or staged in it, when it was put here.
    logout_signing: RwLock<HashMap<String, SigningKey>>,
}

impl Realm {
    /// A copy of the logout signing key that goes with the ring's active key.
    pub(crate) fn logout_signing_key(&self) -> Option<SigningKey> {
        let ring = self.ring.read().unwrap_or_else(PoisonError::into_inner);
        let keys = self.logout_signing.read();
        let keys = keys.unwrap_or_else(PoisonError::into_inner);
        let key = keys.get(ring.active_kid()?)?;
        SigningKey::from_pkcs8_der(key.kid(), key.algorithm(), key.expose_pkcs8_der()).ok()
    }
}

#[derive(Debug)]
pub(crate) struct Inner {
    base_url: String,
    refresh_ttl: Duration,
    pool: PgPool,
    realms: HashMap<String, Realm>,
    nhi_keys: Option<Arc<dyn NhiKeyResolver>>,
    jti_replays: Option<Arc<dyn JtiReplayStore>>,
    logout_dispatcher: Option<Arc<dyn LogoutDispatcher>>,
    logout_retry_backoff: std::time::Duration,
    pub(crate) extensions: bool,
    pub(crate) delegation: DelegationLimits,
    pub(crate) allow_loopback_resources: bool,
    pub(crate) dpop_replays: Arc<dyn JtiReplayStore>,
    pub(crate) pushed_requests: Arc<dyn PushedAuthRequestStore>,
    pub(crate) shared_codes: Option<Arc<dyn PushedAuthRequestStore>>,
    pub(crate) device_requests: Arc<dyn DeviceAuthStore>,
    pub(crate) device_verification_uri: Option<String>,
}

/// Cheaply cloneable handle given to the router.
#[derive(Debug, Clone)]
pub struct OidcState(Arc<Inner>);

impl OidcState {
    /// `pool` must be connected as the request-handling role `rustsso_app`
    /// (`sso_storage::DbRole::App`): every query runs in a realm transaction and relies on
    /// row-level security, which a superuser or `rustsso_realm_admin` connection would widen.
    ///
    /// `realms` lists the realms to serve, each with its own keys and its own code store.
    ///
    /// # Errors
    /// - [`InvalidConfig::MacKeyTooShort`] if a realm's `mac_key` is shorter than 32 bytes;
    /// - [`InvalidConfig::JtiReplayStoreMissing`] if `config` has `nhi_keys` and no
    ///   `jti_replay_store`;
    /// - with a `logout_dispatcher`, [`InvalidConfig::LogoutSigningKeyMissing`] if a realm
    ///   has no `logout_signing` key;
    /// - [`InvalidConfig::LogoutSigningKeyMismatch`] if a realm's `logout_signing` key is
    ///   not its ring's active key, by `kid` and public key.
    pub fn new(
        config: &OidcConfig,
        pool: PgPool,
        realms: impl IntoIterator<Item = (RealmId, RealmKeys)>,
    ) -> Result<Self, InvalidConfig> {
        if config.nhi_keys.is_some() && config.jti_replay_store.is_none() {
            return Err(InvalidConfig::JtiReplayStoreMissing);
        }
        let realms: HashMap<String, Realm> = realms
            .into_iter()
            .map(|(realm, keys)| {
                let realm = realm.as_str().to_owned();
                let mac_key = keys.mac_key.expose();
                if mac_key.len() < MIN_MAC_KEY_LEN {
                    return Err(InvalidConfig::MacKeyTooShort { realm });
                }
                let mut logout_signing = HashMap::new();
                match keys.logout_signing {
                    Some(key) if published_state(&keys.signing, &key) == Some(KeyState::Active) => {
                        logout_signing.insert(key.kid().to_owned(), key);
                    }
                    Some(_) => return Err(InvalidConfig::LogoutSigningKeyMismatch { realm }),
                    None if config.logout_dispatcher.is_some() => {
                        return Err(InvalidConfig::LogoutSigningKeyMissing { realm });
                    }
                    None => {}
                }
                let realm_state = Realm {
                    ring: RwLock::new(keys.signing),
                    mac_key: hmac::Key::new(hmac::HMAC_SHA256, mac_key),
                    codes: RealmCodes::new(config.code_limits),
                    login_bindings: SpentLoginBindings::default(),
                    logout_signing: RwLock::new(logout_signing),
                };
                Ok((realm, realm_state))
            })
            .collect::<Result<_, _>>()?;
        let dpop_replays = config.dpop_replay_store.clone().unwrap_or_else(|| {
            let served = realms.keys().map(String::as_str);
            Arc::new(InMemoryJtiReplayStore::explicit_single_process_only(
                served,
                MAX_DPOP_PROOFS,
            ))
        });
        let in_memory = Arc::new(InMemoryRequestStore::new(MAX_HELD_REQUESTS));
        let pushed_requests = config.pushed_request_store.clone();
        let device_requests = config.device_store.clone();
        Ok(Self(Arc::new(Inner {
            base_url: config.base_url.trim_end_matches('/').to_owned(),
            refresh_ttl: config.refresh_ttl,
            pool,
            realms,
            nhi_keys: config.nhi_keys.clone(),
            jti_replays: config.jti_replay_store.clone(),
            logout_dispatcher: config.logout_dispatcher.clone(),
            logout_retry_backoff: config.logout_retry_backoff,
            extensions: config.extensions,
            delegation: config.delegation,
            allow_loopback_resources: config.allow_loopback_resources,
            dpop_replays,
            pushed_requests: pushed_requests.unwrap_or_else(|| in_memory.clone()),
            shared_codes: config.code_store.clone(),
            device_requests: device_requests.unwrap_or(in_memory),
            device_verification_uri: config.device_verification_uri.clone(),
        })))
    }

    /// The issuer identifier of `realm`.
    #[must_use]
    pub fn issuer(&self, realm: &str) -> String {
        format!("{}/realms/{realm}", self.0.base_url)
    }

    /// The key ring of `realm`, for staging, activating and retiring keys while serving.
    #[must_use]
    pub fn key_ring(&self, realm: &str) -> Option<&RwLock<JwksKeyRing>> {
        self.0.realms.get(realm).map(|realm| &realm.ring)
    }

    /// A copy of the key `realm` signs with now, for tokens this crate does not issue (a
    /// security event token) and that the same `jwks.json` has to verify. `None` for a realm
    /// that is not served or was given no [`RealmKeys::logout_signing`].
    #[must_use]
    pub fn active_signing_key(&self, realm: &str) -> Option<SigningKey> {
        self.0.realms.get(realm)?.logout_signing_key()
    }

    /// Verifies an access token issued by `realm` for `audience`, without the database.
    ///
    /// Checks the signature under a key the realm currently publishes, `iss` equal to the
    /// realm issuer, `aud` equal to `audience`, `exp` / `nbf`, and `token_use` equal to
    /// `access`. A token that passes may still belong to a session that has ended since;
    /// [`Self::verify_access_token_online`] also checks that.
    ///
    /// # Errors
    /// The [`CryptoError`] of the first failing check. A token of another realm fails with
    /// [`CryptoError::UnknownKid`] or [`CryptoError::InvalidIssuer`] (`SEC-01`), a token for
    /// another audience with [`CryptoError::InvalidAudience`] (`SEC-08`), an ID token with
    /// [`CryptoError::InvalidClaim`].
    pub fn verify_access_token(
        &self,
        realm: &str,
        audience: &str,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<AccessClaims, CryptoError> {
        require_typ(token, JWT_TYP)?;
        let claims: AccessClaims = self.verify_signed(realm, audience, token, now)?;
        if claims.token_use != TokenUse::Access {
            return Err(CryptoError::InvalidClaim("token_use"));
        }
        Ok(claims)
    }

    /// Verifies an ID token of `realm` issued to `client_id`.
    ///
    /// # Errors
    /// As [`Self::verify_access_token`]; an access token or a Logout Token fails with
    /// [`CryptoError::InvalidClaim`].
    pub fn verify_id_token(
        &self,
        realm: &str,
        client_id: &str,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<IdClaims, CryptoError> {
        require_typ(token, JWT_TYP)?;
        let claims: IdClaims = self.verify_signed(realm, client_id, token, now)?;
        if claims.token_use != TokenUse::Id {
            return Err(CryptoError::InvalidClaim("token_use"));
        }
        Ok(claims)
    }

    /// Verifies a Back-Channel Logout Token of `realm` addressed to `client_id`, the way a
    /// relying party must: the header says `"typ": "logout+jwt"`, the signature, `iss`,
    /// `aud` and `exp` hold, `events` has the back-channel logout member, and there is no
    /// `nonce`.
    ///
    /// # Errors
    /// The [`CryptoError`] of the first failing check; any other kind of token fails with
    /// [`CryptoError::InvalidClaim`].
    pub fn verify_logout_token(
        &self,
        realm: &str,
        client_id: &str,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<LogoutTokenClaims, CryptoError> {
        require_typ(token, LOGOUT_TOKEN_TYP)?;
        let claims: serde_json::Value = self.verify_signed(realm, client_id, token, now)?;
        if claims.get("nonce").is_some() {
            return Err(CryptoError::InvalidClaim("nonce"));
        }
        let claims: LogoutTokenClaims =
            serde_json::from_value(claims).map_err(|_| CryptoError::InvalidClaim("claims"))?;
        let event = claims.events.get(BACKCHANNEL_LOGOUT_EVENT);
        if !event.is_some_and(serde_json::Value::is_object) {
            return Err(CryptoError::InvalidClaim("events"));
        }
        Ok(claims)
    }

    /// Signature, `iss`, `aud` and `exp` of a token of `realm`. Says nothing about what kind
    /// of token it is: every caller checks `typ` first and the claims after.
    fn verify_signed<T: serde::de::DeserializeOwned>(
        &self,
        realm: &str,
        audience: &str,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<T, CryptoError> {
        let ring = self.key_ring(realm).ok_or(CryptoError::InvalidIssuer)?;
        let policy = VerificationPolicy::new(self.issuer(realm), audience)?;
        ring.read()
            .unwrap_or_else(PoisonError::into_inner)
            .verify(token, &policy, now)
    }

    /// Hands over the logout signing key that goes with a key of the ring of `realm` (see
    /// [`RealmKeys::logout_signing`]), for key rotation while serving: stage the new key in
    /// the ring, give its copy to this method, then activate it. Logout Tokens are always
    /// signed with the copy of the ring's active key, so no logout falls between two keys.
    /// Copies of keys the ring no longer signs with are dropped here.
    ///
    /// # Errors
    /// [`InvalidConfig::UnknownRealm`] if the realm is not served;
    /// [`InvalidConfig::LogoutSigningKeyMismatch`] if `key` is not, by `kid` and public
    /// key, the ring's active key or one staged in it. Nothing changes then.
    pub fn stage_logout_signing_key(
        &self,
        realm: &str,
        key: SigningKey,
    ) -> Result<(), InvalidConfig> {
        let served = self
            .0
            .realms
            .get(realm)
            .ok_or(InvalidConfig::UnknownRealm)?;
        let ring = served.ring.read().unwrap_or_else(PoisonError::into_inner);
        let signs = |state| matches!(state, Some(KeyState::Staged | KeyState::Active));
        if !signs(published_state(&ring, &key)) {
            return Err(InvalidConfig::LogoutSigningKeyMismatch {
                realm: realm.to_owned(),
            });
        }
        let mut keys = served
            .logout_signing
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        keys.retain(|kid, _| signs(ring.status(kid).map(|status| status.state)));
        keys.insert(key.kid().to_owned(), key);
        Ok(())
    }

    /// A signed Logout Token that verifies against the realm's published keys, or `None`
    /// if the realm has no logout signing key that is its ring's active key.
    pub(crate) fn sign_logout_token(
        &self,
        realm: &str,
        claims: &LogoutTokenClaims,
        now: OffsetDateTime,
    ) -> Option<String> {
        let token = {
            let served = self.0.realms.get(realm)?;
            let ring = served.ring.read().unwrap_or_else(PoisonError::into_inner);
            let keys = served.logout_signing.read();
            let keys = keys.unwrap_or_else(PoisonError::into_inner);
            let key = keys.get(ring.active_kid()?)?;
            if published_state(&ring, key) != Some(KeyState::Active) {
                return None;
            }
            sign_logout_jwt(key, claims).ok()?
        };
        // Only what a relying party can verify with the JWKS is worth sending.
        self.verify_logout_token(realm, &claims.aud, &token, now)
            .is_ok()
            .then_some(token)
    }

    /// [`Self::verify_access_token`], then the database, by the kind of token:
    ///
    /// - session token: the subject is active, its `session_version` is still the token's
    ///   `sv`, and the token's refresh token family (`fid`) is neither revoked nor expired;
    /// - exchanged token: the same for the session it was exchanged from, and every actor
    ///   in `act` is a machine identity that is still usable;
    /// - impersonation token: its impersonation session has neither ended nor expired, and
    ///   the impersonated subject is active and on the token's `sv`;
    /// - `client_credentials` token: the machine identity is neither revoked nor expired,
    ///   and its owner is active.
    ///
    /// A machine identity found without an active owner is revoked for good by the check
    /// that finds it, in the same transaction, before the token is refused (`SEC-19`).
    ///
    /// This is what makes logout, revocation, token reuse detection, authorization code
    /// replay and the end of an impersonation take effect on access tokens at once.
    ///
    /// # Errors
    /// `invalid_token` if either check fails; a server error if the database does.
    pub async fn verify_access_token_online(
        &self,
        realm: &str,
        audience: &str,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<AccessClaims, OAuthError> {
        let claims = self
            .verify_access_token(realm, audience, token, now)
            .map_err(|_| OAuthError::invalid_token())?;
        let mut tx = begin_realm_tx(self.pool(), realm).await?;
        if access_token_is_live(&mut tx, &claims, now).await? {
            return Ok(claims);
        }
        // What the check revoked is committed before the refusal is given.
        tx.commit().await?;
        Err(OAuthError::invalid_token())
    }

    pub(crate) fn realm(&self, realm: &str) -> Result<&Realm, OAuthError> {
        self.0.realms.get(realm).ok_or(OAuthError::unknown_realm())
    }

    pub(crate) fn ring(&self, realm: &str) -> Result<RwLockReadGuard<'_, JwksKeyRing>, OAuthError> {
        Ok(self
            .realm(realm)?
            .ring
            .read()
            .unwrap_or_else(PoisonError::into_inner))
    }

    pub(crate) fn sign(&self, realm: &str, claims: &impl Serialize) -> Result<String, OAuthError> {
        Ok(self.ring(realm)?.sign(claims)?)
    }

    pub(crate) fn pool(&self) -> &PgPool {
        &self.0.pool
    }

    pub(crate) fn refresh_ttl(&self) -> Duration {
        self.0.refresh_ttl
    }

    /// The token endpoint of `realm`: the only `aud` a client assertion may name.
    pub(crate) fn token_endpoint(&self, realm: &str) -> String {
        format!("{}/oauth2/token", self.issuer(realm))
    }

    pub(crate) fn nhi_keys(&self) -> Option<&dyn NhiKeyResolver> {
        self.0.nhi_keys.as_deref()
    }

    pub(crate) fn jti_replays(&self) -> Option<&dyn JtiReplayStore> {
        self.0.jti_replays.as_deref()
    }

    pub(crate) fn inner(&self) -> &Inner {
        &self.0
    }

    pub(crate) fn logout_dispatcher(&self) -> Option<Arc<dyn LogoutDispatcher>> {
        self.0.logout_dispatcher.clone()
    }

    pub(crate) fn logout_retry_backoff(&self) -> std::time::Duration {
        self.0.logout_retry_backoff
    }
}
