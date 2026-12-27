//! The end-user portal together with the interactive OIDC flow: [`crate::portal`] with a
//! consent store behind it, `GET /realms/{realm}/oauth2/authorize` for browsers, RP-initiated
//! `GET /realms/{realm}/oauth2/logout`, and the HTTPS transport for Logout Tokens.
//!
//! Off unless [`ENV_PORTAL_ENABLED`] is `true`, and then a missing or unusable setting keeps
//! the server from starting. The session cookie is host-only, so browsers must reach these
//! routes on the portal origin. `authorize` replaces, and cannot be merged with, the engine's.
//!
//! `sso_oidc` decides: a browser is only ever sent to the portal origin or to an address the
//! engine validated. Pending consents, like the engine's codes, live in this process unless
//! [`PortalOidcParts::shared`] keeps them.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::io::{ErrorKind, Read as _, Write as _};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration as StdDuration;

use aws_lc_rs::{hmac, rand};
use axum::body::Bytes;
use axum::extract::{Path, Query, Request, State};
use axum::http::header::{
    CACHE_CONTROL, COOKIE, LOCATION, REFERRER_POLICY, SET_COOKIE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use sso_crypto::hash::{constant_time_eq, sha256};
use sso_domain::RealmId;
use sso_oidc::{
    AuthorizeStep, BackchannelLogoutDispatcher, BrowserSsoSession,
    ConsentDecision as EngineDecision, ConsentPrompt, ErrorCode, LogoutDelivery,
    LogoutDeliveryStatus, LogoutDispatchError, LogoutPost, LogoutTarget, LogoutTransport,
    OAuthError, OidcState,
};
use sso_storage::{
    AuditOutcome, EphemeralNamespace, NewAuditEvent, StorageError, append_audit_event,
    begin_realm_tx,
};
use sso_webauthn::{TotpKeyring, TotpService};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use uuid::Uuid;
use webauthn_rs::prelude::Url;

use super::admin::ENV_TOTP_ENCRYPTION_KEY;
use super::rate_limit::{MemoryRateLimitStore, RateDecision, RateLimit, RateLimitStore as _};
use super::shared_state::{Name, SharedState};
use super::{ServeError, keyfile};
use crate::portal::{
    COOKIE_NAME, ConsentDecision, ConsentFuture, ConsentRequest, ConsentStore, PortalConfig,
    PortalError, PortalState, SignupMode, behind_the_session, build_portal_router, strict,
};

/// Set to `true`, turns the portal on.
pub const ENV_PORTAL_ENABLED: &str = "RUSTSSO_PORTAL_ENABLED";
/// The origin of the portal pages, as a browser sends it, e.g. `https://account.example.com`.
pub const ENV_PORTAL_ORIGIN: &str = "RUSTSSO_PORTAL_ORIGIN";
/// Set to `true`, lets the origin be `http://` on a loopback host, and only that.
pub const ENV_PORTAL_DEV_LOOPBACK: &str = "RUSTSSO_PORTAL_DEV_LOOPBACK";
/// The key consent ids are authenticated with: 32 random bytes as 64 hex digits or 43
/// characters of base64url. It is never derived from anything else.
pub const ENV_CONSENT_HMAC_KEY: &str = "RUSTSSO_OIDC_CONSENT_HMAC_KEY";

/// Longest query string of an authorization request; it travels through `next` once more.
const MAX_QUERY: usize = 4096;
/// Pending consents of all browsers, and of one session, which starts over beyond that.
const MAX_PENDING: usize = 4096;
const MAX_PENDING_PER_SESSION: usize = 8;
/// Parameter `next` carries the engine's login binding back in. Never shown to the engine.
const RESUME: &str = "rustsso_login";
const CONSENT_PATH: &str = "/auth/v1/consent/";
const REQUEST_TIMEOUT: StdDuration = StdDuration::from_secs(30);
/// Delivery attempts per relying party at logout, and the pause between two.
const LOGOUT_ATTEMPTS: u32 = 3;
const LOGOUT_BACKOFF: StdDuration = StdDuration::from_millis(500);
const DELIVERED: &str = "logout.backchannel.delivered";
const FAILED: &str = "logout.backchannel.failed";

/// Marks the session of the token digest `$1` as seen, if it lives by the portal's own rules
/// and does not still owe its second factor.
const LOAD_SESSION: &str = "UPDATE user_portal_sessions p SET last_seen_at = clock_timestamp() \
     FROM subjects s, realms r \
     WHERE p.realm_id = app_realm_id() AND p.token_hash = $1 AND p.state = 'active' \
       AND p.expires_at > clock_timestamp() \
       AND p.last_seen_at > clock_timestamp() - make_interval(secs => r.session_idle_sec) \
       AND r.realm_id = p.realm_id AND s.realm_id = p.realm_id AND s.sub = p.subject_id \
       AND s.status = 'active' AND s.session_version = p.session_version \
     RETURNING p.*, p.subject_id AS sub, p.mfa_verified_at IS NOT NULL AS mfa, \
               p.uv_verified_at <= to_timestamp(0) AS federated";
const REVOKE_SESSION: &str = "UPDATE user_portal_sessions SET state = 'revoked', revoked_at = now() \
     WHERE realm_id = app_realm_id() AND id = $1 AND state <> 'revoked'";
/// The clients that exchanged a code of the session `$3` of the subject `$1`, and of no other
/// session: the provider records the `sid` with every such exchange. The session began at
/// `$2`, give or take the clocks. Who holds nothing any more is not told.
const SESSION_CLIENTS: &str = "SELECT DISTINCT f.client_id FROM audit_events e \
     JOIN refresh_token_families f ON f.realm_id = e.realm_id AND f.sub = e.subject_sub \
          AND f.family_id::text = e.metadata->>'family_id' \
     WHERE e.realm_id = app_realm_id() AND e.subject_sub = $1 AND e.event_type = 'token.issue' \
       AND e.occurred_at >= $2 - interval '1 minute' AND e.metadata->>'sid' = $3 \
       AND f.expires_at > clock_timestamp()";

type Pairs = Vec<(String, String)>;

/// What a deployment asks the portal to be. Prints no key.
#[derive(Clone, Default)]
pub struct PortalOidcConfig {
    pub enabled: bool,
    pub portal_origin: Option<String>,
    pub loopback_dev: bool,
    /// Without it the TOTP routes are `503`.
    pub totp_encryption_key: Option<[u8; 32]>,
    pub consent_hmac_key: Option<[u8; 32]>,
    /// Who may sign up, by realm: a realm that is not in it is closed. [`Self::resolve`]
    /// leaves it empty; `serve` fills it from `RUSTSSO_PORTAL_SIGNUP_MODES`.
    pub signup_modes: BTreeMap<String, SignupMode>,
}

impl fmt::Debug for PortalOidcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortalOidcConfig")
            .field("enabled", &self.enabled)
            .field("portal_origin", &self.portal_origin)
            .field("signup_modes", &self.signup_modes)
            .finish_non_exhaustive()
    }
}

/// The 32 bytes `text` spells in hex or base64url, as the admin API reads the TOTP key.
pub(super) fn key32(text: &str) -> Option<[u8; 32]> {
    let bytes: Vec<u8> = if text.len() == 64 {
        let digit = |b: &u8| char::from(*b).to_digit(16);
        let byte = |pair: &[u8]| u8::try_from(digit(&pair[0])? << 4 | digit(&pair[1])?).ok();
        let pairs = text.as_bytes().chunks(2);
        pairs.map(byte).collect::<Option<_>>()?
    } else {
        let padded = text.strip_suffix('=').filter(|_| text.len() == 44);
        URL_SAFE_NO_PAD.decode(padded.unwrap_or(text)).ok()?
    };
    bytes.try_into().ok()
}

impl PortalOidcConfig {
    /// [`Self::resolve`] on the environment.
    ///
    /// # Errors
    ///
    /// The same.
    pub fn from_env() -> Result<Option<Self>, ServeError> {
        Self::resolve(|name| std::env::var(name).ok())
    }

    /// The settings `var` gives, by the name of the environment variable. `None` unless
    /// [`ENV_PORTAL_ENABLED`] is `true`; nothing else is looked at then.
    ///
    /// # Errors
    ///
    /// [`ServeError::MissingSetting`] without an origin or a consent key;
    /// [`ServeError::InvalidSetting`] for a switch that is not `true` or `false`, a key that
    /// is not 32 random bytes, or an origin that is not exactly a lower-case one.
    pub fn resolve(
        var: impl Fn(&'static str) -> Option<String>,
    ) -> Result<Option<Self>, ServeError> {
        let var = |name| var(name).filter(|value| !value.is_empty());
        let switch = |name| match var(name).as_deref() {
            None | Some("false") => Ok(false),
            Some("true") => Ok(true),
            Some(_) => Err(ServeError::InvalidSetting(name, "it must be true or false")),
        };
        let key = |name| match var(name) {
            None => Ok(None),
            Some(text) => key32(&text).map(Some).ok_or(ServeError::InvalidSetting(
                name,
                "it must be 32 random bytes in base64url or hex",
            )),
        };
        if !switch(ENV_PORTAL_ENABLED)? {
            return Ok(None);
        }
        let config = Self {
            enabled: true,
            portal_origin: var(ENV_PORTAL_ORIGIN),
            loopback_dev: switch(ENV_PORTAL_DEV_LOOPBACK)?,
            totp_encryption_key: key(ENV_TOTP_ENCRYPTION_KEY)?,
            consent_hmac_key: key(ENV_CONSENT_HMAC_KEY)?,
            signup_modes: BTreeMap::new(),
        };
        config.checked()?;
        Ok(Some(config))
    }

    /// The origin and the consent key of an enabled portal, both judged.
    fn checked(&self) -> Result<(Url, [u8; 32]), ServeError> {
        if !self.enabled {
            return Err(ServeError::MissingSetting(ENV_PORTAL_ENABLED));
        }
        let origin = self.portal_origin.as_deref();
        let origin = origin.ok_or(ServeError::MissingSetting(ENV_PORTAL_ORIGIN))?;
        let exact = |url: &Url| {
            let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
            let allowed = match url.scheme() {
                "https" => !self.loopback_dev,
                "http" => loopback && self.loopback_dev,
                _ => false,
            };
            allowed && url.origin().ascii_serialization() == origin
        };
        let url = Url::parse(origin).ok().filter(exact);
        let url = url.ok_or(ServeError::InvalidSetting(
            ENV_PORTAL_ORIGIN,
            "it must be a lower-case https:// origin without a path (http:// on a loopback \
             host only together with RUSTSSO_PORTAL_DEV_LOOPBACK=true)",
        ))?;
        let key = self.consent_hmac_key;
        let key = key.ok_or(ServeError::MissingSetting(ENV_CONSENT_HMAC_KEY))?;
        let shared = self.totp_encryption_key == Some(key);
        let shared = shared.then_some("it must not be the TOTP encryption key");
        let weakness = shared.or_else(|| keyfile::weakness(&key));
        match weakness {
            Some(reason) => Err(ServeError::InvalidSetting(ENV_CONSENT_HMAC_KEY, reason)),
            None => Ok((url, key)),
        }
    }
}

/// `(realm, client id)` to the post-logout redirect URIs the client registered. The database
/// has no column for them; a client that is not in it can name none.
pub type PostLogoutRedirectUris = BTreeMap<(String, String), Vec<String>>;

/// What the server already has and the portal works with.
pub struct PortalOidcParts {
    /// The origin, `loopback_dev`, `totp`, `consent` and every `signup_mode` in it are
    /// overwritten by what [`PortalOidcConfig`] says.
    pub portal: PortalConfig,
    /// The provider whose token endpoint redeems the codes issued here.
    pub oidc: OidcState,
    /// Connected as `rustsso_app`.
    pub pool: PgPool,
    pub post_logout_redirect_uris: PostLogoutRedirectUris,
    /// [`BackchannelLogoutDispatcher::new`] over an [`HttpsLogoutTransport`].
    pub dispatcher: BackchannelLogoutDispatcher,
    /// Keeps pending consents, if instances share them.
    pub shared: Option<SharedState>,
}

/// Everything [`build_portal_oidc_router`] works with.
#[derive(Clone)]
pub struct PortalOidcRuntime {
    portal: PortalState,
    inner: Arc<Inner>,
}

/// No key.
impl fmt::Debug for PortalOidcRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortalOidcRuntime").finish_non_exhaustive()
    }
}

struct Inner {
    origin: Url,
    secure_cookie: bool,
    realms: BTreeSet<String>,
    oidc: OidcState,
    pool: PgPool,
    consents: Arc<OidcConsentStoreBridge>,
    post_logout_redirect_uris: PostLogoutRedirectUris,
    dispatcher: BackchannelLogoutDispatcher,
    /// A decision holds the portal's connection while the engine takes a second one. Half
    /// the pool may do so at once, so the second is always to be had.
    deciding: Semaphore,
}

impl PortalOidcRuntime {
    /// The portal `config` asks for, on `parts`.
    ///
    /// # Errors
    ///
    /// Those of [`PortalOidcConfig::resolve`]; [`ServeError::InvalidSetting`] for a sign-up
    /// mode of a realm that is not served; [`ServeError::Component`] if the portal refuses
    /// the rest, for example an origin outside the relying party id.
    pub fn new(config: &PortalOidcConfig, parts: PortalOidcParts) -> Result<Self, ServeError> {
        let (origin, consent_key) = config.checked()?;
        let mut portal = parts.portal;
        let realms = &mut portal.realms;
        if config.signup_modes.keys().any(|r| !realms.contains_key(r)) {
            let unknown = "it names a realm the portal does not serve";
            return Err(ServeError::InvalidSetting("signup_modes", unknown));
        }
        for (realm, settings) in realms {
            settings.signup_mode = config.signup_modes.get(realm).copied().unwrap_or_default();
        }
        portal.totp = None;
        if let Some(key) = &config.totp_encryption_key {
            // The id the admin API stores its rows under: both read each other's.
            let named = hmac::Key::new(hmac::HMAC_SHA256, key);
            let id = hmac::sign(&named, b"rustsso-totp-key-id-v1");
            let keyring = TotpKeyring::new(&URL_SAFE_NO_PAD.encode(&id.as_ref()[..12]), key);
            let weak = ServeError::InvalidSetting(ENV_TOTP_ENCRYPTION_KEY, "it is not random");
            let keyring = keyring.map_err(|_| weak)?;
            portal.totp = Some(TotpService::new(parts.pool.clone(), keyring));
        }
        let consents = Arc::new(OidcConsentStoreBridge {
            oidc: parts.oidc.clone(),
            key: hmac::Key::new(hmac::HMAC_SHA256, &consent_key),
            pending: Mutex::default(),
            shared: parts.shared,
        });
        portal.portal_origin = origin.origin().ascii_serialization();
        portal.loopback_dev = config.loopback_dev;
        portal.consent = Some(Arc::clone(&consents) as Arc<dyn ConsentStore>);
        let connections = parts.pool.options().get_max_connections() / 2;
        let inner = Inner {
            origin,
            secure_cookie: !config.loopback_dev,
            realms: portal.realms.keys().cloned().collect(),
            oidc: parts.oidc,
            consents,
            post_logout_redirect_uris: parts.post_logout_redirect_uris,
            dispatcher: parts.dispatcher,
            deciding: Semaphore::new(usize::try_from(connections).unwrap_or(1).max(1)),
            pool: parts.pool.clone(),
        };
        let portal = PortalState::new(portal, parts.pool);
        Ok(Self {
            portal: portal.map_err(|_| ServeError::Component("the portal"))?,
            inner: Arc::new(inner),
        })
    }

    /// The origin of the portal pages.
    #[must_use]
    pub fn origin(&self) -> String {
        self.inner.origin.origin().ascii_serialization()
    }
}

/// The realm and the digest of a session cookie. Proof of nothing until found in the database.
#[derive(Clone)]
struct Browser {
    realm: String,
    token_hash: [u8; 32],
}

tokio::task_local! {
    /// The browser of the consent request being served, which [`ConsentStore`] is not told.
    static BROWSER: Browser;
}

impl Browser {
    /// The browser of the one session cookie in `headers`. Of two, one is planted: none counts.
    fn of(headers: &HeaderMap) -> Option<Self> {
        fn named(pair: &str) -> Option<&str> {
            pair.trim().strip_prefix(COOKIE_NAME)?.strip_prefix('=')
        }
        let cookies = headers.get_all(COOKIE).iter();
        let cookies = cookies.filter_map(|header| header.to_str().ok());
        let mut tokens = cookies.flat_map(|all| all.split(';')).filter_map(named);
        let token = tokens.next().filter(|_| tokens.next().is_none())?;
        let (realm, _) = token.split_once('.').filter(|(_, r)| r.len() == 43)?;
        Some(Self {
            realm: realm.to_owned(),
            token_hash: sha256(token.as_bytes()),
        })
    }

    /// The live session of this browser, in a transaction of its realm.
    async fn session(&self, tx: &mut PgConnection) -> Result<Option<Live>, sqlx::Error> {
        let load = sqlx::query_as(LOAD_SESSION).bind(self.token_hash.as_slice());
        load.fetch_optional(tx).await
    }
}

/// A row of `user_portal_sessions` that is signed in now.
#[derive(sqlx::FromRow)]
struct Live {
    id: Uuid,
    sub: Uuid,
    session_version: i64,
    uv_verified_at: OffsetDateTime,
    mfa: bool,
    /// An external identity provider vouched for the user, and no passkey did.
    federated: bool,
    created_at: OffsetDateTime,
    expires_at: OffsetDateTime,
}

impl Live {
    /// The session as the engine sees it. Its `sid` is the row's id, never the cookie.
    fn sso(&self, realm: RealmId) -> BrowserSsoSession {
        let (mut methods, auth_time) = if self.federated {
            // Signed in when the row was made. By the clock of the database, which must not
            // put the sign-in into the future of this one.
            let signed_in = self.created_at.min(OffsetDateTime::now_utc());
            (vec!["fed"], signed_in)
        } else {
            (vec!["pop", "user"], self.uv_verified_at)
        };
        methods.extend(self.mfa.then_some("mfa"));
        BrowserSsoSession {
            session_id: self.id.to_string(),
            realm_id: realm,
            subject_id: self.sub,
            session_version: self.session_version,
            amr: methods.into_iter().map(str::to_owned).collect(),
            acr: None,
            auth_time,
            expires_at: self.expires_at,
            active_rp_clients: BTreeSet::new(),
        }
    }
}

/// An authorization request that waits for the user's answer.
#[derive(Serialize, Deserialize)]
struct PendingConsent {
    token_hash: [u8; 32],
    pairs: Pairs,
    prompt: ConsentPrompt,
}

/// The portal's [`ConsentStore`] over the engine of `sso_oidc`.
///
/// A consent id is a random number and its MAC over the realm, the subject and the browser
/// session, so it is worth nothing in any other session, also of the same subject. It runs
/// out with the engine's prompt, and the first decision spends it. Only inside
/// [`build_portal_oidc_router`], which says which browser asks, is anything ever pending.
///
/// The engine commits a decision before the portal does. If the portal's transaction then
/// fails, nobody is given the code, and it runs out in a minute.
pub struct OidcConsentStoreBridge {
    oidc: OidcState,
    key: hmac::Key,
    /// By consent id.
    pending: Mutex<HashMap<String, PendingConsent>>,
    /// Holds them instead, for every instance.
    shared: Option<SharedState>,
}

/// Where the consent `id` is in the shared state.
fn consent_name(id: &str) -> Name<'static> {
    let digest = sha256(id.as_bytes());
    (EphemeralNamespace::Consent, "consent", digest)
}

impl OidcConsentStoreBridge {
    fn tag(&self, browser: &Browser, sub: Uuid, nonce: &[u8]) -> hmac::Tag {
        let mut mac = hmac::Context::with_key(&self.key);
        mac.update(b"rustsso/consent-id/v1");
        // The realm comes last: everything before it has a fixed length.
        mac.update(nonce);
        mac.update(sub.as_bytes());
        mac.update(&browser.token_hash);
        mac.update(browser.realm.as_bytes());
        mac.sign()
    }

    /// Keeps `pairs` until the user answers `prompt`; returns the consent id. `None` if there
    /// is no room, or no randomness.
    async fn hold(
        &self,
        browser: &Browser,
        sub: Uuid,
        asked: (Pairs, ConsentPrompt),
    ) -> Option<String> {
        let ((pairs, prompt), now) = (asked, OffsetDateTime::now_utc());
        let mut nonce = [0_u8; 16];
        rand::fill(&mut nonce).ok()?;
        let tag = self.tag(browser, sub, &nonce);
        let id = URL_SAFE_NO_PAD.encode([nonce.as_slice(), tag.as_ref()].concat());
        let token_hash = browser.token_hash;
        if let Some(shared) = &self.shared {
            let expires_at = prompt.expires_at;
            #[rustfmt::skip]
            let consent = json!(PendingConsent { token_hash, pairs, prompt });
            let held = shared.put(&browser.realm, consent_name(&id), &consent, expires_at);
            return held.await.ok().filter(|stored| *stored).map(|_| id);
        }
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        pending.retain(|_, consent| now < consent.prompt.expires_at);
        let own = |consent: &&PendingConsent| consent.token_hash == token_hash;
        if pending.values().filter(own).count() >= MAX_PENDING_PER_SESSION {
            pending.retain(|_, consent| consent.token_hash != token_hash);
        }
        if pending.len() >= MAX_PENDING {
            return None;
        }
        #[rustfmt::skip]
        pending.insert(id.clone(), PendingConsent { token_hash, pairs, prompt });
        Some(id)
    }

    /// The browser being served, if `id` was made for it and `sub`.
    fn addressed(&self, sub: Uuid, id: &str) -> Option<Browser> {
        let browser = BROWSER.try_with(Clone::clone).ok()?;
        let raw = URL_SAFE_NO_PAD.decode(id).ok()?;
        let (nonce, presented) = raw.split_at_checked(16)?;
        let tag = self.tag(&browser, sub, nonce);
        constant_time_eq(tag.as_ref(), presented).then_some(browser)
    }

    async fn look(&self, sub: Uuid, id: &str) -> Option<ConsentRequest> {
        let browser = self.addressed(sub, id)?;
        let prompt = if let Some(shared) = &self.shared {
            let consent = shared.look(&browser.realm, consent_name(id)).await.ok()??;
            let consent: PendingConsent = serde_json::from_value(consent).ok()?;
            consent.prompt
        } else {
            let pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            pending.get(id)?.prompt.clone()
        };
        (OffsetDateTime::now_utc() < prompt.expires_at).then(|| ConsentRequest {
            // The registry keeps no display name.
            client_name: prompt.client_id.clone(),
            client_id: prompt.client_id,
            requested_scopes: prompt.scopes,
        })
    }

    /// Takes the request `id` out, so that no second decision finds it.
    async fn spend(&self, sub: Uuid, id: &str) -> Option<(Browser, PendingConsent)> {
        let browser = self.addressed(sub, id)?;
        if let Some(shared) = &self.shared {
            let consent = shared.take(&browser.realm, consent_name(id)).await.ok()??;
            return Some((browser, serde_json::from_value(consent).ok()?));
        }
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        Some((browser, pending.remove(id)?))
    }

    async fn settle(
        &self,
        tx: &mut PgConnection,
        (sub, id): (Uuid, &str),
        decision: &ConsentDecision,
    ) -> Result<Option<String>, StorageError> {
        let Some((browser, consent)) = self.spend(sub, id).await else {
            return Ok(None);
        };
        // The row stays locked until the portal commits: a sign-out waits, or came first.
        let live = browser.session(tx).await?.filter(|live| live.sub == sub);
        let (Some(live), Ok(realm_id)) = (live, RealmId::new(browser.realm.as_str())) else {
            return Ok(None);
        };
        let (realm, mut session) = (browser.realm.as_str(), live.sso(realm_id));
        let (oidc, now) = (&self.oidc, OffsetDateTime::now_utc());
        let (mut pairs, mut binding) = (consent.pairs, consent.prompt.binding);
        let decision = match decision {
            ConsentDecision::Deny => EngineDecision::Deny,
            ConsentDecision::Approve(granted) => {
                let asked: BTreeSet<&String> = consent.prompt.scopes.iter().collect();
                let granted: BTreeSet<&String> = granted.iter().collect();
                if granted != asked {
                    // The engine grants what a request asks for, so fewer scopes are another
                    // request, with a binding of its own. The login this one may have asked
                    // for was had before its consent page was shown.
                    let scope: Vec<&str> = granted.into_iter().map(String::as_str).collect();
                    let replaced = ["scope", "prompt", "max_age"];
                    pairs.retain(|(name, _)| !replaced.contains(&name.as_str()));
                    pairs.push(("scope".to_owned(), scope.join(" ")));
                    pairs.push(("prompt".to_owned(), "consent".to_owned()));
                    let (fewer, session) = (pairs.clone(), Some(&mut session));
                    let step = oidc.authorize_step(realm, fewer, session, None, now);
                    match step.await {
                        Ok(AuthorizeStep::RequireConsent(prompt)) => binding = prompt.binding,
                        other => return continued(other),
                    }
                }
                EngineDecision::Approve { binding }
            }
        };
        let step = oidc.decide_consent(realm, pairs, &mut session, decision, now);
        continued(step.await)
    }
}

/// Where the browser goes after a decision; `None` if the engine did not take it.
fn continued(step: Result<AuthorizeStep, OAuthError>) -> Result<Option<String>, StorageError> {
    match step {
        Ok(AuthorizeStep::Redirect(location) | AuthorizeStep::ErrorRedirect { location, .. }) => {
            Ok(Some(location.as_str().to_owned()))
        }
        Ok(AuthorizeStep::RequireLogin(_) | AuthorizeStep::RequireConsent(_)) => Ok(None),
        Err(error) if error.code == ErrorCode::InvalidRequest => Ok(None),
        // The trait has no error of the engine's own; the portal answers 503 to this one.
        Err(error) => Err(sqlx::Error::Protocol(error.description.to_owned()).into()),
    }
}

impl ConsentStore for OidcConsentStoreBridge {
    fn pending<'a>(
        &'a self,
        _: &'a mut PgConnection,
        sub: Uuid,
        id: &'a str,
    ) -> ConsentFuture<'a, Option<ConsentRequest>> {
        Box::pin(async move { Ok(self.look(sub, id).await) })
    }

    fn decide<'a>(
        &'a self,
        tx: &'a mut PgConnection,
        sub: Uuid,
        id: &'a str,
        decision: &'a ConsentDecision,
    ) -> ConsentFuture<'a, Option<String>> {
        Box::pin(self.settle(tx, (sub, id), decision))
    }
}

type Reply<T = Response> = Result<T, PortalError>;
type SignedIn = Option<(Browser, Live)>;
/// How the caller was authenticated, the name of the event, its outcome and its metadata.
type Event = (&'static str, &'static str, AuditOutcome, Value);

/// The engine's refusal, answered directly and in the portal's own form.
fn refused(error: OAuthError) -> PortalError {
    PortalError(error.into_response().status(), error.code.as_str())
}

const NOT_FOUND: PortalError = PortalError(StatusCode::NOT_FOUND, "not_found");
const SIGNED_OUT: PortalError = PortalError(StatusCode::UNAUTHORIZED, "unauthenticated");
const INVALID: PortalError = PortalError(StatusCode::BAD_REQUEST, "invalid_request");
const BUSY: PortalError = PortalError(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");

fn see_other(location: &str) -> Response {
    (StatusCode::SEE_OTHER, [(LOCATION, location)]).into_response()
}

fn query_pairs(uri: &Uri) -> Result<Pairs, PortalError> {
    let short = uri.query().unwrap_or_default().len() <= MAX_QUERY;
    let query = Query::try_from_uri(uri).ok().filter(|_| short);
    query.map(|Query(pairs)| pairs).ok_or(INVALID)
}

impl Inner {
    /// `path` on the portal origin with `params` as its query.
    fn page(&self, path: &str, params: &[(&str, &str)]) -> Url {
        let mut url = self.origin.clone();
        url.set_path(path);
        url.query_pairs_mut().extend_pairs(params);
        url
    }

    /// The browser of `headers` and its live session, if it is one of `realm`.
    async fn signed_in(&self, realm: &str, headers: &HeaderMap) -> Result<SignedIn, PortalError> {
        let Some(browser) = Browser::of(headers).filter(|browser| browser.realm == realm) else {
            return Ok(None);
        };
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        let live = browser.session(&mut tx).await?;
        tx.commit().await?;
        Ok(live.map(|live| (browser, live)))
    }

    /// The realm of a request path, if the portal serves it.
    fn realm(&self, realm: &str) -> Result<RealmId, PortalError> {
        let served = self.realms.contains(realm);
        let realm = RealmId::new(realm).ok().filter(|_| served);
        realm.ok_or(NOT_FOUND)
    }

    /// Revokes the session `live`, then tells its relying parties without waiting for them.
    /// Refresh tokens stay: ending those is up to the clients.
    async fn end(self: &Arc<Self>, realm: RealmId, live: &Live, by: &str) -> Reply<()> {
        let mut session = live.sso(realm.clone());
        let mut tx = begin_realm_tx(&self.pool, realm.as_str()).await?;
        let revoke = sqlx::query(REVOKE_SESSION).bind(live.id);
        if revoke.execute(&mut *tx).await?.rows_affected() != 1 {
            // Another request ended it, and tells everybody.
            return Ok(());
        }
        let clients = sqlx::query_scalar(SESSION_CLIENTS).bind(live.sub);
        let clients = clients.bind(live.created_at).bind(live.id.to_string());
        let clients: Vec<String> = clients.fetch_all(&mut *tx).await?;
        let metadata = json!({ "client_id": by, "backchannel_clients": clients });
        let event = (
            "session",
            "portal.end_session",
            AuditOutcome::Allow,
            metadata,
        );
        audit(&mut tx, live.sub, event).await?;
        tx.commit().await?;

        // Off the request from here on: a browser that hangs up keeps nobody from being told.
        session.active_rp_clients = clients.into_iter().collect();
        let (this, sub) = (Arc::clone(self), live.sub);
        tokio::spawn(async move {
            let (realm, now) = (realm.as_str(), OffsetDateTime::now_utc());
            match this.oidc.session_logout_tokens(realm, &session, now).await {
                Ok(deliveries) => this.notify(realm, sub, deliveries).await,
                Err(error) => {
                    let metadata = json!({ "reason": error.description });
                    let event = "logout.backchannel.not_dispatched";
                    this.record(realm, sub, event, metadata).await;
                }
            }
        });
        Ok(())
    }

    /// Delivers the Logout Tokens, more than once if need be, and records how each ended.
    async fn notify(&self, realm: &str, sub: Uuid, mut deliveries: Vec<LogoutDelivery>) {
        use LogoutDeliveryStatus as Status;
        while !deliveries.is_empty() {
            let outcomes = self.dispatcher.deliver_all(deliveries.clone()).await;
            let mut again = Vec::new();
            for (mut delivery, outcome) in deliveries.into_iter().zip(outcomes) {
                let status = outcome.status;
                let settled = matches!(status, Status::Delivered | Status::Refused(_));
                if !settled && delivery.attempt < LOGOUT_ATTEMPTS {
                    delivery.attempt += 1;
                    again.push(delivery);
                    continue;
                }
                let told = status == Status::Delivered;
                let event = if told { DELIVERED } else { FAILED };
                let metadata = json!({
                    "client_id": delivery.client_id, "jti": delivery.jti,
                    "attempts": delivery.attempt, "result": format!("{status:?}"),
                });
                self.record(realm, sub, event, metadata).await;
            }
            deliveries = again;
            if !deliveries.is_empty() {
                tokio::time::sleep(LOGOUT_BACKOFF).await;
            }
        }
    }

    /// One audit event of a Back-Channel Logout, which nothing waits for.
    async fn record(&self, realm: &str, sub: Uuid, event: &'static str, metadata: Value) {
        let (good, bad) = (AuditOutcome::Allow, AuditOutcome::Error);
        let outcome = if event == DELIVERED { good } else { bad };
        let recorded = async {
            let mut tx = begin_realm_tx(&self.pool, realm).await?;
            let event = ("backchannel_logout", event, outcome, metadata);
            audit(&mut tx, sub, event).await?;
            tx.commit().await.map_err(StorageError::from)
        };
        if let Err(error) = recorded.await {
            tracing::error!(%error, "the outcome of a back-channel logout was not recorded");
        }
    }
}

/// Appends an event about `sub`.
async fn audit(tx: &mut PgConnection, sub: Uuid, event: Event) -> Result<(), StorageError> {
    let (auth_method, event_type, outcome, metadata) = event;
    let event = NewAuditEvent {
        tenant_id: None,
        subject_sub: Some(sub),
        actor_sub: None,
        auth_method,
        event_type,
        outcome,
        ip_country: None,
        metadata,
    };
    append_audit_event(tx, &event).await.map(drop)
}

type Rt = State<PortalOidcRuntime>;
type Asked = (Path<String>, HeaderMap, Uri);

/// `GET .../authorize`: sends the browser to the login page, the consent page or the client.
async fn authorize(State(rt): Rt, (Path(realm), headers, uri): Asked) -> Reply {
    let (rt, oidc, realm) = (&rt.inner, &rt.inner.oidc, realm.as_str());
    let realm_id = rt.realm(realm)?;
    let mut pairs = query_pairs(&uri)?;
    let resumed = pairs.iter().position(|(name, _)| name == RESUME);
    let resumed = resumed.map(|at| pairs.remove(at).1);
    let signed_in = rt.signed_in(realm, &headers).await?;
    let mut session = signed_in.as_ref().map(|(_, live)| live.sso(realm_id));

    let now = OffsetDateTime::now_utc();
    let binding = resumed.as_deref();
    let step = oidc.authorize_step(realm, pairs.clone(), session.as_mut(), binding, now);
    let mut step = step.await.map_err(refused)?;
    if let (AuthorizeStep::RequireLogin(prompt), Some(_), Some(_)) = (&step, &session, binding)
        && (prompt.federated_refused || !prompt.acr_values.is_empty())
    {
        // The login just made did not reach the class the client insists on, or was made at
        // an external provider the client does not take. Asking again would go in circles:
        // the client is told instead.
        let mut silent = pairs.clone();
        silent.retain(|(name, _)| name != "prompt");
        silent.push(("prompt".to_owned(), "none".to_owned()));
        let told = oidc.authorize_step(realm, silent, session.as_mut(), None, now);
        step = told.await.map_err(refused)?;
    }
    match (step, signed_in) {
        (AuthorizeStep::Redirect(location) | AuthorizeStep::ErrorRedirect { location, .. }, _) => {
            Ok(see_other(location.as_str()))
        }
        (AuthorizeStep::RequireConsent(prompt), Some((browser, live))) => {
            let id = rt.consents.hold(&browser, live.sub, (pairs, prompt)).await;
            let page = rt.page("/consent", &[("consent_id", &id.ok_or(BUSY)?)]);
            Ok(see_other(page.as_str()))
        }
        (AuthorizeStep::RequireLogin(prompt), _) => {
            pairs.push((RESUME.to_owned(), prompt.binding));
            let pairs: Vec<_> = pairs.iter().map(|(k, v)| (&**k, &**v)).collect();
            let again = rt.page(&format!("/realms/{realm}/oauth2/authorize"), &pairs);
            // A path, not a URL: the login page follows nothing else.
            let next = format!("{}?{}", again.path(), again.query().unwrap_or_default());
            let page = rt.page("/login", &[("realm", realm), ("next", &next)]);
            Ok(see_other(page.as_str()))
        }
        // The engine asks nobody for a consent who is not signed in.
        (AuthorizeStep::RequireConsent(_), None) => Err(INVALID),
    }
}

/// `GET /realms/{realm}/oauth2/logout` (`OpenID` Connect RP-Initiated Logout): ends the
/// browser's session if `id_token_hint` is one of its own ID tokens, and only then removes
/// the cookie: any site can send a browser here, and the one cookie may be a session of another
/// realm. Goes to the registered `post_logout_redirect_uri`, or to the login page without one.
async fn end_session(State(rt): Rt, (Path(realm), headers, uri): Asked) -> Reply {
    let (rt, oidc, realm) = (&rt.inner, &rt.inner.oidc, realm.as_str());
    let realm_id = rt.realm(realm)?;
    let registered = |client: &str| {
        let client = (realm.to_owned(), client.to_owned());
        let uris = rt.post_logout_redirect_uris.get(&client);
        uris.cloned().unwrap_or_default()
    };
    let request = oidc.validate_end_session(realm, query_pairs(&uri)?, registered);
    let request = request.map_err(refused)?;
    let login = rt.page("/login", &[("realm", realm)]);
    let back = request.post_logout_redirect.as_ref();
    let mut response = see_other(back.map_or(login.as_str(), |back| back.as_str()));
    if let Some((_, live)) = rt.signed_in(realm, &headers).await? {
        let sid = live.id.to_string();
        let hint = request.hint.as_ref();
        let hint = hint.filter(|hint| hint.sub == live.sub && hint.sid.as_ref() == Some(&sid));
        let Some(hint) = hint else {
            // Any site can send a browser here. Without the session's own ID token the
            // user is asked, on the page that has the sign-out button.
            return Ok(see_other(
                rt.page("/account/security", &[("realm", realm)]).as_str(),
            ));
        };
        rt.end(realm_id, &live, &hint.aud).await?;
        let secure = if rt.secure_cookie { "; Secure" } else { "" };
        let removed = format!("{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}");
        let removed = HeaderValue::from_str(&removed).map_err(|_| INVALID)?;
        response.headers_mut().insert(SET_COOKIE, removed);
    }
    Ok(response)
}

/// The layer of the two browser routes: a time limit, and answers nobody stores or refers to.
async fn seal(request: Request, next: Next) -> Response {
    let answered = tokio::time::timeout(REQUEST_TIMEOUT, next.run(request)).await;
    let mut response = answered.unwrap_or_else(|_| BUSY.into_response());
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}

/// The layer that tells [`OidcConsentStoreBridge`] which browser asks.
async fn name_browser(State(rt): Rt, request: Request, next: Next) -> Response {
    if !request.uri().path().starts_with(CONSENT_PATH) {
        return next.run(request).await;
    }
    let _permit = match *request.method() {
        Method::POST => rt.inner.deciding.acquire().await.ok(),
        _ => None,
    };
    match Browser::of(request.headers()) {
        Some(browser) => BROWSER.scope(browser, next.run(request)).await,
        None => next.run(request).await,
    }
}

/// The portal router with its consent routes connected, and the two browser routes. It has no
/// fallback of its own, so that it can be merged with the routers of the server.
pub fn build_portal_oidc_router(state: PortalOidcRuntime) -> Router {
    let browser = Router::new()
        .route("/realms/{realm}/oauth2/authorize", get(authorize))
        .route("/realms/{realm}/oauth2/logout", get(end_session))
        .layer(from_fn(seal))
        .with_state(state.clone());
    build_portal_router(state.portal.clone())
        .reset_fallback()
        .layer(from_fn_with_state(state, name_browser))
        .merge(browser)
}

/// How often one session may look up or answer a device code: a user mistypes one, and does
/// not try out many.
const DEVICE_TRIES: RateLimit = RateLimit::new(20, 300);

type Device = State<(Arc<Inner>, Arc<MemoryRateLimitStore>)>;

#[derive(Deserialize)]
struct DeviceQuery {
    user_code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceAnswer {
    user_code: String,
    approve: bool,
}

/// The session of `headers` in `realm`, if it has tries left.
async fn may_answer(
    State((rt, tries)): &Device,
    realm: &str,
    headers: &HeaderMap,
) -> Reply<BrowserSsoSession> {
    let realm_id = rt.realm(realm)?;
    let (_, live) = rt.signed_in(realm, headers).await?.ok_or(SIGNED_OUT)?;
    let counted = tries.hit(&live.id.to_string(), DEVICE_TRIES).await;
    match counted.map_err(|_| BUSY)? {
        RateDecision::Allowed => Ok(live.sso(realm_id)),
        RateDecision::Limited { .. } => {
            Err(PortalError(StatusCode::TOO_MANY_REQUESTS, "rate_limited"))
        }
    }
}

/// `GET /auth/v1/realms/{realm}/device?user_code=`: what the device with this code asks for.
/// `404` for a code that is wrong, expired or answered.
async fn device_request(
    state: Device,
    Path(realm): Path<String>,
    headers: HeaderMap,
    uri: Uri,
) -> Reply {
    let session = may_answer(&state, &realm, &headers).await?;
    let Query(query): Query<DeviceQuery> = Query::try_from_uri(&uri).map_err(|_| INVALID)?;
    let now = OffsetDateTime::now_utc();
    let oidc = &state.0.0.oidc;
    let asked = oidc.device_request(session.realm_id.as_str(), &query.user_code, now);
    let asked = asked.await.map_err(refused)?.ok_or(NOT_FOUND)?;
    let scopes: Vec<&str> = asked.scope.split(' ').collect();
    let left = (asked.expires_at - now).whole_seconds();
    let body = json!({
        "user_code": asked.user_code, "client_id": asked.client_id, "requested_scopes": scopes,
        "resource": asked.resource, "expires_in": left,
    });
    Ok(Json(body).into_response())
}

/// `POST /auth/v1/realms/{realm}/device` with `user_code` and `approve`: the signed-in user's
/// answer, `204`. The engine judges the session and the client as at `/authorize`.
async fn answer_device(
    state: Device,
    Path(realm): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Reply {
    let mut session = may_answer(&state, &realm, &headers).await?;
    let answer: DeviceAnswer = strict(&body)?;
    let (oidc, now) = (&state.0.0.oidc, OffsetDateTime::now_utc());
    let (code, approve) = (answer.user_code.as_str(), answer.approve);
    let decided = oidc.decide_device(&realm, code, &mut session, approve, now);
    decided.await.map_err(refused)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// What the page behind the `verification_uri` of the device flow (RFC 8628) works with. It
/// is behind the session of the portal, its origin and its CSRF token.
pub fn build_device_router(state: &PortalOidcRuntime) -> Router {
    let tries = Arc::new(MemoryRateLimitStore::default());
    let routes = Router::new()
        .route(
            "/auth/v1/realms/{realm}/device",
            get(device_request).post(answer_device),
        )
        .with_state((Arc::clone(&state.inner), tries));
    behind_the_session(state.portal.clone(), routes)
}

/// Carries Logout Tokens over TLS, verified against the Mozilla roots.
///
/// It connects to the address the dispatcher checked, resolves no name, and first puts that
/// address to the dispatcher's rules once more. A redirect is an answer like any other and
/// not followed. One `POST` has [`BackchannelLogoutDispatcher::TIMEOUT`] and reads at most
/// [`Self::MAX_RESPONSE_BYTES`], handshake included.
#[derive(Debug, Clone)]
pub struct HttpsLogoutTransport {
    tls: Arc<ClientConfig>,
    rules: BackchannelLogoutDispatcher,
}

impl HttpsLogoutTransport {
    pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;

    /// # Errors
    ///
    /// [`ServeError::Component`] if the TLS library refuses its own defaults.
    pub fn new() -> Result<Self, ServeError> {
        let roots = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
        let rules = sso_oidc::PlainHttpTransport; // Only ever asked to judge an address.
        Self::with(roots, BackchannelLogoutDispatcher::new(Arc::new(rules)))
    }

    fn with(roots: RootCertStore, rules: BackchannelLogoutDispatcher) -> Result<Self, ServeError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| ServeError::Component("TLS"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tls = Arc::new(tls);
        Ok(Self { tls, rules })
    }

    async fn post(&self, target: &LogoutTarget, body: &str) -> std::io::Result<u16> {
        let refused = |reason| std::io::Error::new(ErrorKind::InvalidInput, reason);
        let plain = |text: &str| text.bytes().all(|b| b.is_ascii_graphic());
        if !target.https || !plain(&target.host) || !plain(&target.path) {
            return Err(refused("not an https target"));
        }
        // An address resolves to itself: this asks no name server.
        let itself = format!("https://{}/", target.addr);
        let judged = self.rules.resolve(&itself).await;
        judged.map_err(|_| refused("not a public address"))?;
        let host = match target.host.strip_prefix('[') {
            Some(v6) => v6.split(']').next(),
            None => target.host.split(':').next(),
        };
        let name = ServerName::try_from(host.unwrap_or_default().to_owned());
        let name = name.map_err(|_| refused("not a host name"))?;
        let tls = ClientConnection::new(Arc::clone(&self.tls), name);
        let mut tls = tls.map_err(std::io::Error::other)?;
        let request = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
            target.path,
            target.host,
            body.len()
        );
        // Kept by the TLS session until the certificate was verified.
        tls.writer().write_all(request.as_bytes())?;

        let mut stream = TcpStream::connect(target.addr).await?;
        // `HTTP/1.1 204`: the status line is all that is looked at.
        let (mut head, mut filled) = ([0_u8; 12], 0);
        let (mut chunk, mut received) = ([0_u8; 4096], 0);
        loop {
            while tls.wants_write() {
                let mut records = Vec::new();
                tls.write_tls(&mut records)?;
                stream.write_all(&records).await?;
            }
            match tls.reader().read(&mut head[filled..]) {
                Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
                Ok(read) => filled += read,
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    let read = stream.read(&mut chunk).await?;
                    received += read;
                    if read == 0 || received > Self::MAX_RESPONSE_BYTES {
                        return Err(ErrorKind::UnexpectedEof.into());
                    }
                    let mut records = &chunk[..read];
                    while !records.is_empty() {
                        tls.read_tls(&mut records)?;
                        tls.process_new_packets().map_err(std::io::Error::other)?;
                    }
                }
                Err(error) => return Err(error),
            }
            if filled == head.len() {
                let status = head.strip_prefix(b"HTTP/1.").map(|rest| &rest[2..]);
                let status = status.and_then(|code| std::str::from_utf8(code).ok()?.parse().ok());
                return status.ok_or_else(|| ErrorKind::InvalidData.into());
            }
        }
    }
}

impl LogoutTransport for HttpsLogoutTransport {
    fn post_form<'a>(&'a self, target: &'a LogoutTarget, body: &'a str) -> LogoutPost<'a> {
        Box::pin(async move {
            let limit = BackchannelLogoutDispatcher::TIMEOUT;
            let posted = tokio::time::timeout(limit, self.post(target, body)).await;
            let posted = posted.unwrap_or_else(|_| Err(ErrorKind::TimedOut.into()));
            posted.map_err(|error| {
                tracing::warn!(%error, "a back-channel logout was not delivered");
                LogoutDispatchError
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{SocketAddr, TcpListener};
    use std::thread::JoinHandle;

    use aws_lc_rs::encoding::{AsDer as _, PublicKeyX509Der};
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection};

    use super::*;

    fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let content = parts.concat();
        let [high, low] = u16::try_from(content.len()).unwrap().to_be_bytes();
        let length: &[u8] = match (high, low) {
            (0, 0..=0x7F) => &[low],
            (0, _) => &[0x81, low],
            _ => &[0x82, high, low],
        };
        [&[tag], length, &content].concat()
    }

    /// A relying party for `rp.invalid` with a certificate of its own, which answers one
    /// request with `status`. Its address, its certificate, and what it was sent.
    fn relying_party(status: &'static str) -> (SocketAddr, RootCertStore, JoinHandle<String>) {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
        let public: PublicKeyX509Der<'_> = key.public_key().as_der().unwrap();
        let algorithm = b"\x30\x0A\x06\x08\x2A\x86\x48\xCE\x3D\x04\x03\x02";
        let years = b"\x30\x1E\x17\x0D200101000000Z\x17\x0D491231235959Z";
        let san = der(0x30, &[&der(0x82, &[b"rp.invalid"])]);
        let san = der(0x30, &[b"\x06\x03\x55\x1D\x11", &der(0x04, &[&san])]);
        let san = der(0xA3, &[&der(0x30, &[&san])]);
        let (version_and_serial, no_name) = (b"\xA0\x03\x02\x01\x02\x02\x01\x01", b"\x30\0");
        let start = [version_and_serial, algorithm.as_slice(), no_name, years].concat();
        let tbs = der(0x30, &[&start, no_name, public.as_ref(), &san]);
        let signature = key.sign(&rand::SystemRandom::new(), &tbs).unwrap();
        let signature = der(0x03, &[b"\0", signature.as_ref()]);
        let cert = CertificateDer::from(der(0x30, &[&tbs, algorithm, &signature]));
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let key = PrivatePkcs8KeyDer::from(key.to_pkcs8v1().unwrap().as_ref().to_vec());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let served = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let tls = ServerConnection::new(Arc::new(config)).unwrap();
            let mut tls = rustls::StreamOwned::new(tls, stream);
            let (mut seen, mut chunk) = (String::new(), [0_u8; 1024]);
            while !seen.ends_with("logout_token=a.b.c") {
                match tls.read(&mut chunk) {
                    Ok(read @ 1..) => seen.push_str(std::str::from_utf8(&chunk[..read]).unwrap()),
                    _ => return seen,
                }
            }
            let answer = format!("HTTP/1.1 {status}\r\nLocation: https://10.0.0.5/\r\n\r\n");
            tls.write_all(answer.as_bytes()).unwrap();
            tls.flush().unwrap();
            seen
        });
        (addr, roots, served)
    }

    async fn send(to: &HttpsLogoutTransport, addr: SocketAddr, host: &str) -> std::io::Result<u16> {
        let (https, host, path) = (true, host.to_owned(), "/bcl".to_owned());
        #[rustfmt::skip]
        let target = LogoutTarget { https, host, addr, path };
        to.post(&target, "logout_token=a.b.c").await
    }

    #[tokio::test]
    async fn https_reaches_the_pinned_address_and_follows_no_redirect() {
        // The name resolves nowhere: only the address given is ever connected to. The token is
        // not sent to another name than the certificate's, nor if nobody vouches for it.
        for (status, host, trusted, code) in [
            ("204 No Content", "rp.invalid:8443", true, Some(204)),
            ("302 Found", "rp.invalid:8443", true, Some(302)),
            ("204 No Content", "other.invalid", true, None),
            ("204 No Content", "rp.invalid", false, None),
        ] {
            let (addr, roots, served) = relying_party(status);
            let rules = BackchannelLogoutDispatcher::loopback_test_mode();
            let mut transport = HttpsLogoutTransport::with(roots, rules).unwrap();
            if !trusted {
                transport.tls = HttpsLogoutTransport::new().unwrap().tls;
            }
            assert_eq!(send(&transport, addr, host).await.ok(), code, "{host}");
            let seen = served.join().unwrap();
            let head = "POST /bcl HTTP/1.1\r\nHost: rp.invalid:8443\r\n";
            assert!(seen.starts_with(head) || (code.is_none() && seen.is_empty()));
        }
    }

    #[tokio::test]
    async fn https_never_connects_to_an_internal_address() {
        let transport = HttpsLogoutTransport::new().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let own = listener.local_addr().unwrap().to_string();
        let (private, metadata) = ("10.0.0.5:443", "169.254.169.254:443");
        let (local, mapped) = ("[fd00::1]:443", "[::ffff:192.168.0.1]:443");
        for addr in [&own, private, metadata, local, mapped] {
            // As after a rebinding: a public name, an internal address.
            let sent = send(&transport, addr.parse().unwrap(), "rp.example.com").await;
            assert_eq!(sent.unwrap_err().kind(), ErrorKind::InvalidInput, "{addr}");
        }
        assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    }
}
