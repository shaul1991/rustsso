//! The end-user portal API: hosted sign-up and sign-in (`/auth/v1/*`, [`auth`]) and the
//! self-service account pages (`/account/v1/*`, [`session`] and [`account`]). `serve` mounts it
//! through [`crate::serve::portal_oidc`]: a deployment that does not ask for it has no such route.
//!
//! Every answer is `Cache-Control: no-store`. Every request that is not a `GET`, `HEAD` or
//! `OPTIONS` must name the portal origin as its `Origin`, exactly, and behind the session
//! must repeat the session's CSRF token in [`CSRF_HEADER`]. A body is one strict JSON
//! object: anything else, a key given twice at any depth, or a field the route does not know
//! is `400 invalid_request`. So is any body at all on a `DELETE`, which is refused before
//! the session is looked at; a `POST` without
//! parameters takes none or `{}`. A refusal is `{"error": "<code>"}` and says no more, also
//! where the router itself refuses (`405 method_not_allowed`, `413 payload_too_large`).
//!
//! A session is an opaque token in the [`COOKIE_NAME`] cookie; the database holds its
//! SHA-256 (`migrations/0006`). All of it runs as `rustsso_app` inside a realm transaction,
//! so row-level security keeps one realm's sessions, invitations and accounts from another.
//! Every change commits together with its audit event, which never carries a token, an
//! invitation or recovery code, a TOTP secret or an `otpauth://` URI.

mod account;
mod auth;
mod session;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use aws_lc_rs::hmac;
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::header::{
    ALLOW, CACHE_CONTROL, COOKIE, ORIGIN, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::de::{DeserializeOwned, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, PgPool};
use sso_crypto::{CryptoError, MasterKek, PiiBinding, PiiCiphertext, PiiKeyRecord, SecretBytes};
use sso_storage::{AuditOutcome, NewAuditEvent, StorageError, append_audit_event};
use sso_webauthn::{
    ReEnrollmentKey, RecoveryService, TotpError, TotpService, WebAuthnConfig, WebAuthnService,
};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use webauthn_rs::prelude::{Url, Webauthn, WebauthnBuilder, WebauthnError};

pub use self::auth::{ConsentDecision, ConsentFuture, ConsentRequest, ConsentStore};
pub use self::session::PortalPrincipal;

/// Name of the session cookie: `HttpOnly`, `SameSite=Lax`, `Path=/`, and `Secure` unless the
/// portal origin is `http://` on a loopback host ([`PortalConfig::loopback_dev`]).
pub const COOKIE_NAME: &str = "rustsso_user";
/// Header a mutating request repeats the session's CSRF token in.
pub const CSRF_HEADER: &str = "x-csrf-token";
/// How long a signed-in session lasts, whatever is done with it.
pub const SESSION_TTL: Duration = Duration::hours(12);
/// How long a session may wait for its second factor.
pub const MFA_PENDING_TTL: Duration = Duration::minutes(10);
/// Oldest passkey user verification or second factor a TOTP change accepts.
pub const STEP_UP_MAX_AGE: Duration = Duration::minutes(15);
/// Largest request body any portal route reads.
pub const MAX_BODY_BYTES: usize = 64 * 1024;

type St = State<PortalState>;
type Me = PortalPrincipal;
type Seg = Path<String>;
type Reply<T = Json<Value>> = Result<T, PortalError>;
/// How the caller was authenticated, the event's name, and the decision.
type Event = (&'static str, &'static str, AuditOutcome);

/// Why a portal request was refused: the HTTP status and the `error` code of the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortalError(pub StatusCode, pub &'static str);

impl PortalError {
    const UNAUTHENTICATED: Self = Self(StatusCode::UNAUTHORIZED, "unauthenticated");
    const INVALID_REQUEST: Self = Self(StatusCode::BAD_REQUEST, "invalid_request");
    const NOT_FOUND: Self = Self(StatusCode::NOT_FOUND, "not_found");
    const UNAVAILABLE: Self = Self(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");

    const fn forbidden(code: &'static str) -> Self {
        Self(StatusCode::FORBIDDEN, code)
    }

    const fn conflict(code: &'static str) -> Self {
        Self(StatusCode::CONFLICT, code)
    }

    /// A failure of the server's own: logged without the request, answered without detail.
    fn internal(err: &dyn fmt::Display) -> Self {
        tracing::error!(error = %err, "the portal could not serve a request");
        Self::UNAVAILABLE
    }
}

impl IntoResponse for PortalError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

macro_rules! internal {
    ($($error:ty),*) => {$(
        impl From<$error> for PortalError {
            fn from(err: $error) -> Self {
                Self::internal(&err)
            }
        }
    )*};
}
internal!(
    sqlx::Error,
    StorageError,
    CryptoError,
    serde_json::Error,
    WebauthnError
);

impl From<sso_webauthn::Error> for PortalError {
    fn from(err: sso_webauthn::Error) -> Self {
        match err.status_and_code() {
            (status, _) if status.is_server_error() => Self::internal(&err),
            (status, code) => Self(status, code),
        }
    }
}

impl From<TotpError> for PortalError {
    fn from(err: TotpError) -> Self {
        match err {
            TotpError::InvalidCode => Self(StatusCode::UNAUTHORIZED, "invalid_totp_code"),
            TotpError::Locked { .. } => Self(StatusCode::TOO_MANY_REQUESTS, "totp_locked_out"),
            TotpError::InvalidInput(_) => Self::INVALID_REQUEST,
            TotpError::AlreadyActive => Self::conflict("totp_already_active"),
            TotpError::NoPendingEnrollment => Self::conflict("totp_no_pending_enrollment"),
            TotpError::NotEnrolled => Self::conflict("totp_not_enrolled"),
            TotpError::SubjectNotFound => Self::UNAUTHENTICATED,
            other => Self::internal(&other),
        }
    }
}

/// Who may create an account in a realm: nobody unless said otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignupMode {
    #[default]
    Closed,
    /// The holder of an unspent invitation of `realm_signup_invites`.
    InviteOnly,
    Open,
}

/// The protocol an [`ExternalIdp`] is federated with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IdpProtocol {
    Oidc,
    Saml,
}

/// An external identity provider the sign-in page may offer. Every field is in the JSON of
/// `GET /auth/v1/realms/{realm}/config`; `start_url` is `null` where there is none.
#[derive(Debug, Clone, Serialize)]
pub struct ExternalIdp {
    /// What the realm calls the provider, as in `identities.provider`.
    pub slug: String,
    pub display_name: String,
    pub protocol: IdpProtocol,
    /// Where the browser goes to sign in with it, once the broker has such a route.
    pub start_url: Option<String>,
}

/// What the portal does for one realm.
#[derive(Debug, Clone)]
pub struct RealmPortal {
    /// The name on the sign-in page, and the issuer an authenticator app shows.
    pub display_name: String,
    pub signup_mode: SignupMode,
    pub external_idps: Vec<ExternalIdp>,
    /// `subjects.home_region` and `declared_country` of an account created here.
    pub home_region: String,
    pub declared_country: String,
}

/// What a deployment asks the portal to be.
pub struct PortalConfig {
    /// The origin the portal pages are served from, exactly as a browser sends it in
    /// `Origin`, e.g. `https://account.example.com`. It must belong to `rp_id`.
    pub portal_origin: String,
    pub rp_id: String,
    /// Lets the origin be `http://` on a loopback host; the cookie is then not `Secure`.
    pub loopback_dev: bool,
    /// The realms the portal serves, by slug. Any other realm is `404 realm_not_found`.
    pub realms: BTreeMap<String, RealmPortal>,
    /// The master key the per-subject PII keys are wrapped with.
    pub pii_kek: MasterKek,
    /// The key of `identities.email_hash` (HMAC-SHA256 over length-prefixed `email`, realm
    /// and address): the one the federation broker hashes with, or the two never meet.
    pub email_hash_key: SecretBytes,
    pub re_enrollment_key: ReEnrollmentKey,
    pub recovery: RecoveryService,
    /// `None` without an encryption key: the TOTP routes are `503 totp_not_configured`.
    pub totp: Option<TotpService>,
    /// Where consent requests live; `None` until the OIDC engine is connected.
    pub consent: Option<Arc<dyn ConsentStore>>,
}

/// Why [`PortalState::new`] refused a configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid portal configuration: {0}")]
pub struct PortalConfigError(&'static str);

/// Everything the portal router works with. Cheap to clone.
#[derive(Clone)]
pub struct PortalState {
    inner: Arc<Inner>,
}

struct Inner {
    origin: String,
    secure_cookie: bool,
    realms: BTreeMap<String, RealmPortal>,
    /// `rustsso_app`.
    pool: PgPool,
    webauthn: WebAuthnService,
    /// The ceremony of a sign-up, whose subject does not exist until it finishes.
    signup: Webauthn,
    pending_signups: Mutex<HashMap<Uuid, auth::PendingSignup>>,
    recovery: RecoveryService,
    totp: Option<TotpService>,
    pii_kek: MasterKek,
    email_hash_key: hmac::Key,
    consent: Option<Arc<dyn ConsentStore>>,
}

impl PortalState {
    /// The portal `config` asks for, on `pool`, which must be connected as `rustsso_app`.
    ///
    /// # Errors
    ///
    /// [`PortalConfigError`] unless the origin is a lower-case `https://host[:port]` without
    /// a path (`http://` on a loopback host, and only then, with `loopback_dev`) that belongs
    /// to the relying party id, and the e-mail hash key is at least 32 bytes.
    pub fn new(config: PortalConfig, pool: PgPool) -> Result<Self, PortalConfigError> {
        let origin = config.portal_origin;
        let malformed = PortalConfigError("the origin must be https://host[:port], lower case");
        let outside = PortalConfigError("the origin does not belong to the relying party id");
        let url = Url::parse(&origin).map_err(|_| malformed)?;
        let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        let allowed = match url.scheme() {
            "https" => !config.loopback_dev,
            "http" => loopback && config.loopback_dev,
            _ => false,
        };
        // Compared byte for byte with what a browser sends.
        if !allowed || url.origin().ascii_serialization() != origin {
            return Err(malformed);
        }
        let hash_key = config.email_hash_key.expose();
        if hash_key.len() < 32 {
            return Err(PortalConfigError(
                "the e-mail hash key is shorter than 32 bytes",
            ));
        }
        let (rp_id, rp_origin, rp_name) = (config.rp_id, origin.clone(), "rustsso".to_owned());
        let signup = WebauthnBuilder::new(&rp_id, &url).and_then(|b| b.rp_name(&rp_name).build());
        let rp = WebAuthnConfig {
            rp_id,
            rp_origin,
            rp_name,
        };
        let webauthn = WebAuthnService::new(pool.clone(), &rp, config.re_enrollment_key);
        let inner = Inner {
            secure_cookie: !config.loopback_dev,
            origin,
            realms: config.realms,
            pool,
            webauthn: webauthn.map_err(|_| outside)?,
            signup: signup.map_err(|_| outside)?,
            pending_signups: Mutex::default(),
            recovery: config.recovery,
            totp: config.totp,
            email_hash_key: hmac::Key::new(hmac::HMAC_SHA256, hash_key),
            pii_kek: config.pii_kek,
            consent: config.consent,
        };
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// The sign-ups between `start` and `finish`.
    fn signups(&self) -> MutexGuard<'_, HashMap<Uuid, auth::PendingSignup>> {
        self.inner
            .pending_signups
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// What the portal does for `realm`, or `404 realm_not_found`.
    fn realm(&self, realm: &str) -> Reply<&RealmPortal> {
        let unknown = PortalError(StatusCode::NOT_FOUND, "realm_not_found");
        self.inner.realms.get(realm).ok_or(unknown)
    }

    /// TOTP, or `503 totp_not_configured`.
    fn totp(&self) -> Reply<&TotpService> {
        let off = PortalError(StatusCode::SERVICE_UNAVAILABLE, "totp_not_configured");
        self.inner.totp.as_ref().ok_or(off)
    }

    /// The `Set-Cookie` value that stores `token` for `max_age`; zero removes it.
    fn cookie(&self, token: &str, max_age: Duration) -> String {
        let secure = ["", "; Secure"][usize::from(self.inner.secure_cookie)];
        let max_age = max_age.whole_seconds();
        format!("{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}")
    }

    /// `identities.email_hash` of `email` (already normalised) in `realm`.
    fn email_hash(&self, realm: &str, email: &str) -> [u8; 32] {
        let mut mac = hmac::Context::with_key(&self.inner.email_hash_key);
        for field in [b"email".as_slice(), realm.as_bytes(), email.as_bytes()] {
            mac.update(&(field.len() as u64).to_be_bytes());
            mac.update(field);
        }
        let mut hash = [0_u8; 32];
        hash.copy_from_slice(mac.sign().as_ref());
        hash
    }
}

const LOAD_PROFILE: &str = "SELECT k.wrapped_dek, v.nonce, v.encrypted_payload \
     FROM pii_vault v JOIN pii_encryption_keys k ON k.sub = v.sub \
     WHERE v.sub = $1 AND k.shredded_at IS NULL";
const STORE_PROFILE: &str = "WITH dek AS ( \
         INSERT INTO pii_encryption_keys (sub, realm_id, wrapped_dek) \
         VALUES ($1, app_realm_id(), $2)) \
     INSERT INTO pii_vault (sub, realm_id, encrypted_payload, nonce) \
     VALUES ($1, app_realm_id(), $3, $4)";

/// What the vault keeps about a subject, encrypted under the subject's own key.
#[derive(Default, Serialize, Deserialize)]
struct Profile {
    email: Option<String>,
    display_name: Option<String>,
}

impl Profile {
    /// The profile of `sub`; empty for a subject without one, or whose key was shredded.
    async fn load(st: &PortalState, tx: &mut PgConnection, realm: &str, sub: Uuid) -> Reply<Self> {
        let stored = sqlx::query_as(LOAD_PROFILE)
            .bind(sub)
            .fetch_optional(tx)
            .await?;
        let Some((wrapped_dek, nonce, encrypted_payload)) = stored else {
            return Ok(Self::default());
        };
        let binding = PiiBinding::new(realm, sub)?;
        let nonce: Vec<u8> = nonce;
        let nonce = nonce
            .try_into()
            .map_err(|_| CryptoError::DecryptionFailed)?;
        let sealed = PiiCiphertext {
            nonce,
            encrypted_payload,
        };
        let key = PiiKeyRecord::from_stored(wrapped_dek, None);
        let plain = key.decrypt(&st.inner.pii_kek, &binding, &sealed)?;
        Ok(serde_json::from_slice(&plain)?)
    }

    /// Stores the profile of the new subject `sub` under a key of its own.
    async fn store(&self, st: &PortalState, tx: &mut PgConnection, who: (&str, Uuid)) -> Reply<()> {
        let (realm, sub) = who;
        let (kek, binding) = (&st.inner.pii_kek, PiiBinding::new(realm, sub)?);
        let key = PiiKeyRecord::generate(kek, &binding)?;
        let sealed = key.encrypt(kek, &binding, &serde_json::to_vec(self)?)?;
        let store = sqlx::query(STORE_PROFILE).bind(sub).bind(key.wrapped_dek());
        let store = store
            .bind(sealed.encrypted_payload)
            .bind(sealed.nonce.as_slice());
        store.execute(tx).await?;
        Ok(())
    }
}

/// Appends `event` about `sub` to the realm of `tx`'s transaction.
async fn audit(tx: &mut PgConnection, sub: Uuid, event: Event, metadata: Value) -> Reply<()> {
    let (auth_method, event_type, outcome) = event;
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
    append_audit_event(tx, &event).await?;
    Ok(())
}

fn rfc3339(time: OffsetDateTime) -> String {
    time.format(&Rfc3339).unwrap_or_default()
}

/// A JSON value in which no object names a key twice.
struct Unique;

impl<'de> DeserializeSeed<'de> for Unique {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

macro_rules! scalars {
    ($($visit:ident($scalar:ty)),*) => {$(
        fn $visit<E>(self, value: $scalar) -> Result<Value, E> {
            Ok(Value::from(value))
        }
    )*};
}

impl<'de> Visitor<'de> for Unique {
    type Value = Value;

    scalars!(visit_bool(bool), visit_i64(i64), visit_u64(u64));
    scalars!(visit_f64(f64), visit_str(&str));

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON without duplicate keys")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(Unique)? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.insert(key, map.next_value_seed(Unique)?).is_some() {
                return Err(serde::de::Error::custom("duplicate key"));
            }
        }
        Ok(Value::Object(object))
    }
}

/// The body as `T`: one JSON object, no key twice, no field `T` does not name. An array is
/// refused although serde would read a struct from one, field by field.
pub(crate) fn strict<T: DeserializeOwned>(body: &[u8]) -> Reply<T> {
    let mut json = serde_json::Deserializer::from_slice(body);
    let value = Unique
        .deserialize(&mut json)
        .and_then(|value| json.end().map(|()| value));
    let object = value.ok().filter(Value::is_object);
    let parsed = object.map(serde_json::from_value);
    parsed
        .and_then(Result::ok)
        .ok_or(PortalError::INVALID_REQUEST)
}

/// Passes a body of a route without parameters: none, or a strict JSON object without
/// fields. Checked before the route looks anything up.
fn no_fields(body: &[u8]) -> Reply<()> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Nothing {}
    if body.is_empty() {
        return Ok(());
    }
    strict::<Nothing>(body).map(drop)
}

/// Passes an id of a path that is 1 to `longest` characters of `[A-Za-z0-9_-]`.
fn opaque(id: &str, longest: usize) -> Reply<()> {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    let shaped = (1..=longest).contains(&id.len()) && id.bytes().all(plain);
    shaped.then_some(()).ok_or(PortalError::INVALID_REQUEST)
}

fn mutates(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// The session token the request carries: the value of the one cookie of that name.
fn session_token(headers: &HeaderMap) -> Option<&str> {
    fn named(pair: &str) -> Option<&str> {
        pair.trim().strip_prefix(COOKIE_NAME)?.strip_prefix('=')
    }
    let cookies = headers.get_all(COOKIE).iter();
    let cookies = cookies.filter_map(|header| header.to_str().ok());
    let mut tokens = cookies.flat_map(|all| all.split(';')).filter_map(named);
    // Two of them is somebody planting one: neither is believed.
    tokens.next().filter(|_| tokens.next().is_none())
}

/// The layer of every portal request, matched or not: a mutating one must name the portal
/// origin as its `Origin`, once and exactly; none takes longer than 30 seconds; no answer
/// may be stored; and what the router refuses on its own (a method a path does not take, a
/// body over [`MAX_BODY_BYTES`]) is refused in the same JSON as everything else.
async fn guard(State(state): St, request: Request, next: Next) -> Response {
    let mut origins = request.headers().get_all(ORIGIN).iter();
    let named = origins.next().map(HeaderValue::as_bytes) == Some(state.inner.origin.as_bytes());
    let mut response = if mutates(request.method()) && !(named && origins.next().is_none()) {
        PortalError::forbidden("origin_mismatch").into_response()
    } else {
        let limit = std::time::Duration::from_secs(30);
        let answered = tokio::time::timeout(limit, next.run(request)).await;
        answered.unwrap_or_else(|_| PortalError::UNAVAILABLE.into_response())
    };
    let status = response.status();
    let code = match status {
        StatusCode::METHOD_NOT_ALLOWED => Some("method_not_allowed"),
        StatusCode::PAYLOAD_TOO_LARGE => Some("payload_too_large"),
        _ => None,
    };
    if let Some(code) = code {
        let allow = response.headers_mut().remove(ALLOW);
        response = PortalError(status, code).into_response();
        response
            .headers_mut()
            .extend(allow.map(|methods| (ALLOW, methods)));
    }
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}

/// The portal router. `serve` mounts it only if it is asked to.
pub fn build_portal_router(state: PortalState) -> Router {
    let (realm, own) = ("/auth/v1/realms/{realm}", "/account/v1");
    let at = |base: &str, path: &str| format!("{base}{path}");
    let consent = get(auth::consent).post(auth::decide_consent);
    let signed_in = Router::new()
        .route("/auth/v1/mfa/verify", post(auth::mfa_verify))
        .route("/auth/v1/consent/{id}", consent)
        .route(&at(own, "/session"), get(session::current))
        .route(&at(own, "/logout"), post(session::logout))
        .route(&at(own, "/sessions/{id}"), delete(session::revoke))
        .route(
            &at(own, "/sessions/revoke-others"),
            post(session::revoke_others),
        )
        .route(&at(own, "/security"), get(account::security))
        .route(
            &at(own, "/passkeys/register/start"),
            post(account::passkey_start),
        )
        .route(
            &at(own, "/passkeys/register/finish"),
            post(account::passkey_finish),
        )
        .route(&at(own, "/passkeys/{id}"), delete(account::passkey_delete))
        .route(
            &at(own, "/recovery-codes/regenerate"),
            post(account::regenerate_codes),
        )
        .route(&at(own, "/totp/enroll/start"), post(account::totp_start))
        .route(
            &at(own, "/totp/enroll/confirm"),
            post(account::totp_confirm),
        )
        .route(&at(own, "/totp/disable"), post(account::totp_disable))
        .route(&at(own, "/external-accounts/{id}"), delete(account::unlink))
        .route_layer(from_fn_with_state(state.clone(), session::authorize));
    Router::new()
        .route(&at(realm, "/config"), get(auth::config))
        .route(&at(realm, "/signup/start"), post(auth::signup_start))
        .route(&at(realm, "/signup/finish"), post(auth::signup_finish))
        .route(&at(realm, "/login/passkey/start"), post(auth::login_start))
        .route(
            &at(realm, "/login/passkey/finish"),
            post(auth::login_finish),
        )
        .merge(signed_in)
        .fallback(|| async { PortalError::NOT_FOUND })
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(from_fn_with_state(state.clone(), guard))
        .with_state(state)
}

/// `routes` of another module behind everything a signed-in route of the portal is behind:
/// the origin, a live session that owes no second factor, its CSRF token and `no-store`.
pub(crate) fn behind_the_session(state: PortalState, routes: Router) -> Router {
    routes
        .route_layer(from_fn_with_state(state.clone(), session::authorize))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(from_fn_with_state(state, guard))
}
