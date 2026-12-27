//! The private admin API, `/admin/v1/*`: a router and a listener of their own.
//!
//! It is off unless a deployment asks for it with [`ENV_ADMIN_LISTEN_ADDR`],
//! [`ENV_ADMIN_RP_ORIGIN`] and [`ENV_ADMIN_COOKIE_SECRET`], all three; some of them, or one
//! that cannot be used, keeps the whole server from starting. No route of it is ever part
//! of [`super::build_app_router`], so a proxy in front of the public listener cannot expose
//! it by accident.
//!
//! | route | |
//! |---|---|
//! | `POST /admin/v1/session/start` | a passkey challenge for the admin origin |
//! | `POST /admin/v1/session/finish` | the assertion, verified with user verification; sets the cookie |
//! | `GET /admin/v1/session` | who is signed in, and the CSRF token |
//! | `POST /admin/v1/session/logout` | revokes the session and clears the cookie |
//! | `GET /admin/v1/status`, `/realms`, `/realms/{realm}/...` | read-only inventory ([`read`]) |
//! | `POST /admin/v1/realms/{realm}/nhi/{uuid}/revoke`, `.../policy-requests/{id}/approve` | the two mutations ([`mutate`]) |
//! | `GET /admin/v1/overview`, `/realms/{realm}/summary` | how far the setup is, and what each realm served here holds ([`overview`]) |
//! | `/admin/v1/realms/{realm}/invites`, `.../organizations` | invitations and organizations of any realm served here ([`access`]) |
//! | `/admin/v1/setup`, `/setup/preview`, `POST /realms`, `/realms/{realm}/config`, `/realms/{realm}/clients/...` | the realms and clients of applications, written directly if a switch is on ([`setup`]) |
//! | `/admin/v1/me/*` | the operator's own passkeys, recovery codes and TOTP ([`me`]) |
//! | `POST /admin/v1/bootstrap/start`, `/finish` | the first operator's passkey, for whoever holds the bootstrap token ([`bootstrap`]) |
//!
//! Only an operator signs in: an active subject of the one `workforce_admin` realm of the
//! configuration, holding a permission of the `admin` namespace in a live membership of an
//! active tenant. Nothing a client says is taken for an authentication: `finish` accepts an
//! assertion for a challenge this router issued, and nothing else. The one exception to a
//! session is the bootstrap of the first operator, which a single-use token opens and which
//! signs nobody in.
//!
//! Every request to a route behind [`auth::authorize`] is judged again in the database
//! before its body is read ([`AdminPrincipal`]). Every request that is not a `GET`, `HEAD`
//! or `OPTIONS` must come from the admin origin, and behind the session must carry its CSRF
//! token. No body is larger than [`super::MAX_BODY_BYTES`], no request outlives
//! [`observe::REQUEST_TIMEOUT`], and no response may be stored.

mod access;
mod auth;
mod bootstrap;
mod me;
mod mutate;
mod overview;
mod read;
mod session;
mod setup;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use aws_lc_rs::hmac;
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::HeaderMap;
use axum::http::header::{COOKIE, ORIGIN};
use axum::middleware::from_fn_with_state;
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sqlx::PgPool;
use sso_crypto::SecretBytes;
use sso_mcp::PseudonymKey;
use sso_policy::PolicyEvaluator;
use sso_policy::model::RealmKind;
use sso_storage::AuditReceipt;
use sso_webauthn::{
    ReEnrollmentKey, RecoveryService, TotpKeyring, TotpService, WebAuthnConfig, WebAuthnService,
};
use time::Duration;
use time::format_description::well_known::Rfc3339;

pub use self::access::{PERMISSION_INVITES_MANAGE, PERMISSION_ORGANIZATIONS_MANAGE};
pub use self::auth::{AdminError, AdminPrincipal, PERMISSION_NAMESPACE};
pub use self::mutate::{PERMISSION_NHI_REVOKE, STEP_UP_MAX_AGE};
pub use self::setup::{PERMISSION_CLIENTS_MANAGE, PERMISSION_REALMS_MANAGE};
use super::ops_runtime::{AuditWebhook, one_event};
use super::{
    HostPorts, MIN_KEY_BYTES, Pools, ServeError, ServeSettings, VerifiedConfig, keyfile, observe,
};

/// Environment variable of the address the admin listener binds, e.g. `127.0.0.1:8081`.
pub const ENV_ADMIN_LISTEN_ADDR: &str = "RUSTSSO_ADMIN_LISTEN_ADDR";
/// Environment variable of the origin the admin console is served from, exactly as a
/// browser sends it in `Origin`, e.g. `https://admin.example.com`. It must belong to the
/// relying party id ([`ENV_ADMIN_RP_ID`]), or no enrolled passkey could sign in there.
pub const ENV_ADMIN_RP_ORIGIN: &str = "RUSTSSO_ADMIN_RP_ORIGIN";
/// Environment variable of the WebAuthn relying party id of the admin API alone, e.g.
/// `admin.example.com`: the host of [`ENV_ADMIN_RP_ORIGIN`] or a parent domain of it. Unset
/// or empty, it is that of the public server, `RUSTSSO_RP_ID`.
///
/// A passkey belongs to the relying party id it was enrolled under for good. Changing this
/// for a deployment that has operators locks out every one whose passkeys are of the old id.
pub const ENV_ADMIN_RP_ID: &str = "RUSTSSO_ADMIN_RP_ID";
/// Environment variable of the key CSRF tokens are derived with: at least 32 bytes of text
/// that is not a placeholder, e.g. the output of `openssl rand -base64 48`. The same on
/// every instance.
pub const ENV_ADMIN_COOKIE_SECRET: &str = "RUSTSSO_ADMIN_COOKIE_SECRET";
/// Environment variable that, set to `true`, lets the admin origin be `http://` on a
/// loopback host, for a console on a developer's machine. The cookie is then
/// [`DEV_COOKIE_NAME`], without `Secure`. Refused together with an `https://` origin, and
/// with a listener that is not on a loopback address.
pub const ENV_ADMIN_DEV_LOOPBACK: &str = "RUSTSSO_ADMIN_DEV_LOOPBACK";
/// Environment variable of the key TOTP secrets are encrypted with at rest: 32 random bytes
/// as 43 characters of base64url or 64 of hex, e.g. the output of `openssl rand -hex 32`.
/// The same on every instance. Unset, the TOTP routes of [`me`] answer 503
/// `totp_not_configured`: no key is ever derived from another secret. Set to anything else
/// than such a key, the server does not start.
pub const ENV_TOTP_ENCRYPTION_KEY: &str = "RUSTSSO_TOTP_ENCRYPTION_KEY";

/// Name of the session cookie: host-only, `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`.
pub const COOKIE_NAME: &str = "__Host-rustsso_admin";
/// Name of the session cookie on a loopback `http://` origin.
pub const DEV_COOKIE_NAME: &str = "rustsso_admin_dev";
/// Header a mutating request repeats the session's CSRF token in.
pub const CSRF_HEADER: &str = "x-csrf-token";
/// How long a session lasts, whatever is done with it.
pub const SESSION_TTL: Duration = Duration::hours(8);

/// What a deployment asks the admin API to be. Prints no secret.
#[derive(Debug)]
pub struct AdminSettings {
    listen_addr: SocketAddr,
    origin: String,
    /// `None`: that of the public server.
    rp_id: Option<String>,
    cookie_secret: SecretBytes,
    loopback_dev: bool,
    totp: Option<TotpKeyring>,
}

/// The keyring of the key `text` spells, stored with new rows under an id that is a digest
/// of the key: a row encrypted with a key that was since replaced names another one.
fn totp_keyring(text: &str) -> Option<TotpKeyring> {
    // Exactly one spelling of each: 64 hex digits and nothing `from_str_radix` would also
    // take (a sign), or the canonical base64url of 32 bytes, with its one `=` or without.
    let digit = |digit: u8| {
        char::from(digit)
            .to_digit(16)
            .and_then(|digit| u8::try_from(digit).ok())
    };
    let key: Option<Vec<u8>> = if text.len() == 64 {
        let pairs = text.as_bytes().chunks(2);
        pairs
            .map(|pair| Some(digit(pair[0])? << 4 | digit(*pair.get(1)?)?))
            .collect()
    } else {
        let unpadded = if text.len() == 44 {
            text.strip_suffix('=')?
        } else {
            text
        };
        URL_SAFE_NO_PAD
            .decode(unpadded)
            .ok()
            .filter(|_| unpadded.len() == 43)
    };
    let key = SecretBytes::new(key?);
    let named = hmac::Key::new(hmac::HMAC_SHA256, key.expose());
    let id = hmac::sign(&named, b"rustsso-totp-key-id-v1");
    TotpKeyring::new(&URL_SAFE_NO_PAD.encode(&id.as_ref()[..12]), key.expose()).ok()
}

/// Whether `rp_id` is a relying party id a page on `host` may use: `host` itself, or a
/// domain above it with a dot in it. A browser also refuses a public suffix such as `co.uk`,
/// which nothing here knows the list of. Only a lower-case DNS name is one: no address, no
/// port, no scheme.
fn is_rp_id_of(rp_id: &str, host: &str) -> bool {
    let label = |label: &str| {
        let allowed = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-';
        (1..=63).contains(&label.len())
            && label.bytes().all(allowed)
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    let numeric = |label: &str| label.bytes().all(|c| c.is_ascii_digit());
    let above = |parent: &str| parent.ends_with('.') && rp_id.contains('.');
    rp_id.len() <= 253
        && rp_id.split('.').all(label)
        && !rp_id.rsplit('.').next().is_some_and(numeric)
        && (rp_id == host || host.strip_suffix(rp_id).is_some_and(above))
}

impl AdminSettings {
    /// The settings in the environment, or `None` if it names none of them.
    ///
    /// # Errors
    ///
    /// Those of [`Self::resolve`].
    pub fn from_env() -> Result<Option<Self>, ServeError> {
        Self::resolve(|name| std::env::var(name).ok())
    }

    /// The settings `var` gives, by the name of the environment variable. `None` if all
    /// five are unset or empty: the admin API stays off.
    ///
    /// # Errors
    ///
    /// [`ServeError::MissingSetting`] if some are set and one of the three required is not;
    /// [`ServeError::InvalidSetting`] for an address that is not `address:port`, an origin
    /// that is not a lower-case `https://host[:port]` (or, only with
    /// [`ENV_ADMIN_DEV_LOOPBACK`], `http://` on a loopback host), that switch with an address
    /// that is not a loopback one, an [`ENV_ADMIN_RP_ID`] that is not a host name the origin
    /// belongs to, and a secret shorter than 32 bytes or made of a repeated pattern; and, whatever else is set, for an [`ENV_TOTP_ENCRYPTION_KEY`] that is not
    /// 32 random bytes.
    pub fn resolve(
        var: impl Fn(&'static str) -> Option<String>,
    ) -> Result<Option<Self>, ServeError> {
        let var = |name| var(name).filter(|value| !value.is_empty());
        let invalid = |name, reason| Err(ServeError::InvalidSetting(name, reason));
        // Judged even if the admin API stays off: a key that is set and unusable is a mistake.
        let totp = var(ENV_TOTP_ENCRYPTION_KEY).map(|text| totp_keyring(&text));
        let totp = match totp {
            Some(None) => {
                let reason = "it must be 32 random bytes in base64url or hex";
                return invalid(ENV_TOTP_ENCRYPTION_KEY, reason);
            }
            Some(keyring) => keyring,
            None => None,
        };
        let names = [
            ENV_ADMIN_LISTEN_ADDR,
            ENV_ADMIN_RP_ORIGIN,
            ENV_ADMIN_COOKIE_SECRET,
            ENV_ADMIN_DEV_LOOPBACK,
            ENV_ADMIN_RP_ID,
        ];
        if names.into_iter().all(|name| var(name).is_none()) {
            return Ok(None);
        }
        let required = |name| var(name).ok_or(ServeError::MissingSetting(name));

        let Ok(listen_addr) = required(ENV_ADMIN_LISTEN_ADDR)?.parse::<SocketAddr>() else {
            return invalid(ENV_ADMIN_LISTEN_ADDR, "it must be an address:port");
        };
        let origin = required(ENV_ADMIN_RP_ORIGIN)?;
        let loopback_dev = match var(ENV_ADMIN_DEV_LOOPBACK).as_deref() {
            None => false,
            Some("true") => true,
            Some(_) => return invalid(ENV_ADMIN_DEV_LOOPBACK, "it must be `true` or unset"),
        };
        // Compared byte for byte with what a browser sends, which is lower case.
        let exact = super::origin_host(&origin).is_some()
            && !origin.bytes().any(|byte| byte.is_ascii_uppercase());
        if !exact || origin.starts_with("https://") == loopback_dev {
            return invalid(
                ENV_ADMIN_RP_ORIGIN,
                "it must be a lower-case https:// origin without a path (http:// on a loopback \
                 host only together with RUSTSSO_ADMIN_DEV_LOOPBACK=true)",
            );
        }
        let rp_id = var(ENV_ADMIN_RP_ID);
        let host = super::origin_host(&origin).unwrap_or_default();
        if rp_id.as_deref().is_some_and(|id| !is_rp_id_of(id, host)) {
            return invalid(
                ENV_ADMIN_RP_ID,
                "it must be the lower-case host name of RUSTSSO_ADMIN_RP_ORIGIN or a parent \
                 domain of it",
            );
        }
        // A cookie without `Secure` is for this machine: nothing else may reach the listener.
        if loopback_dev && !listen_addr.ip().is_loopback() {
            return invalid(
                ENV_ADMIN_LISTEN_ADDR,
                "it must be a loopback address together with RUSTSSO_ADMIN_DEV_LOOPBACK=true",
            );
        }
        let secret = SecretBytes::new(required(ENV_ADMIN_COOKIE_SECRET)?.into_bytes());
        if secret.expose().len() < MIN_KEY_BYTES {
            return invalid(ENV_ADMIN_COOKIE_SECRET, "it is shorter than 32 bytes");
        }
        if let Some(reason) = keyfile::weakness(secret.expose()) {
            return invalid(ENV_ADMIN_COOKIE_SECRET, reason);
        }
        Ok(Some(Self {
            listen_addr,
            origin,
            rp_id,
            cookie_secret: secret,
            loopback_dev,
            totp,
        }))
    }
}

/// What the admin API may say about the registries `serve` read at startup: by realm, how
/// many machine identities have keys, and which audiences have a resource server. `None`
/// for a registry that was not asked for. It holds no key and no digest, and is never read
/// again: what it says is what the server started with.
#[derive(Debug, Clone, Default)]
pub struct Registries {
    nhi: Option<BTreeMap<String, usize>>,
    resource_servers: Option<BTreeMap<String, BTreeSet<String>>>,
}

impl Registries {
    pub(super) fn of(ports: &HostPorts) -> Self {
        let nhi = ports.nhi_keys.as_ref().map(|registry| {
            let identities = registry.identities();
            identities.map(|(realm, count)| (realm.to_owned(), count))
        });
        let resource_servers = ports.resource_servers.as_ref().map(|registry| {
            let mut audiences: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for (realm, audience) in registry.audiences() {
                let of_realm = audiences.entry(realm.to_owned()).or_default();
                of_realm.insert(audience.to_owned());
            }
            audiences
        });
        Self {
            nhi: nhi.map(Iterator::collect),
            resource_servers,
        }
    }
}

/// Everything the admin router works with. Cheap to clone.
#[derive(Clone)]
pub struct AdminState {
    inner: Arc<Inner>,
    /// Told of every audit event this API commits.
    webhook: Option<AuditWebhook>,
    /// The configuration-apply role, if [`setup`] may write.
    apply_pool: Option<PgPool>,
    features: Features,
}

/// What the server beside this API was started with, as [`setup`] tells it.
#[derive(Debug, Clone, Copy, Default)]
struct Features {
    portal: bool,
    dpop: bool,
}

struct Inner {
    listen_addr: SocketAddr,
    origin: String,
    /// The origin of the public server, which every issuer starts with.
    public_base_url: String,
    /// The guardrails a change of [`setup`] must pass.
    evaluator: PolicyEvaluator,
    /// The relying party id of every passkey ceremony of this API.
    rp_id: String,
    realm: String,
    /// The realms the configuration declares, the operators' own among them.
    realms: BTreeMap<String, RealmKind>,
    cookie_name: &'static str,
    secure_cookie: bool,
    csrf_key: hmac::Key,
    /// Its own instance: a challenge of the public sign-in is unknown here, and an assertion
    /// made for another origin does not verify.
    webauthn: WebAuthnService,
    /// Issues recovery codes, where the realm allows them at all ([`me`]).
    recovery: RecoveryService,
    /// `None` without [`ENV_TOTP_ENCRYPTION_KEY`].
    totp: Option<TotpService>,
    /// `rustsso_realm_admin`: sessions, and memberships across the tenants of the realm.
    pool: PgPool,
    /// `rustsso_app`: everything [`read`] answers from, under row-level security.
    app_pool: PgPool,
    readiness: observe::Readiness,
    started: Instant,
    /// Derived from the cookie secret, so the same on every instance and on no other
    /// deployment: what the audit triage names subjects with.
    pseudonym_key: PseudonymKey,
    registries: Registries,
}

/// No key.
impl fmt::Debug for AdminState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminState")
            .field("listen_addr", &self.inner.listen_addr)
            .field("origin", &self.inner.origin)
            .field("realm", &self.inner.realm)
            .finish_non_exhaustive()
    }
}

impl AdminState {
    /// The admin API `admin` asks for, for the server of `serve` and `config`, which read
    /// `registries` when it started.
    ///
    /// # Errors
    ///
    /// [`ServeError::InvalidSetting`] unless `config` declares exactly one `workforce_admin`
    /// realm, the admin origin belongs to the relying party id of `admin` or, if it names
    /// none, of `serve`, and the admin
    /// listener is not the public one.
    pub fn new(
        admin: AdminSettings,
        serve: &ServeSettings,
        config: &VerifiedConfig,
        pools: &Pools,
        re_enrollment: ReEnrollmentKey,
        registries: Registries,
    ) -> Result<Self, ServeError> {
        let invalid = |name, reason| Err(ServeError::InvalidSetting(name, reason));
        let mut realms = config.bundle().realms.values();
        let mut workforce = realms
            .by_ref()
            .filter(|r| r.kind == RealmKind::WorkforceAdmin);
        let (Some(realm), None) = (workforce.next(), workforce.next()) else {
            return invalid(
                ENV_ADMIN_LISTEN_ADDR,
                "the configuration must declare exactly one workforce_admin realm",
            );
        };
        let port = admin.listen_addr.port();
        if port != 0 && port == serve.listen_addr.port() {
            return invalid(ENV_ADMIN_LISTEN_ADDR, "it is the public listener's port");
        }
        let rp_id = admin.rp_id.unwrap_or_else(|| serve.rp_id.clone());
        let webauthn_config = WebAuthnConfig {
            rp_id: rp_id.clone(),
            rp_origin: admin.origin.clone(),
            rp_name: "rustsso admin".to_owned(),
        };
        let passkeys =
            WebAuthnService::new(pools.app.clone(), &webauthn_config, re_enrollment.clone());
        let Ok(webauthn) = passkeys else {
            return invalid(
                ENV_ADMIN_RP_ORIGIN,
                "it does not belong to the relying party id",
            );
        };
        let secret = hmac::Key::new(hmac::HMAC_SHA256, admin.cookie_secret.expose());
        let derived = hmac::sign(&secret, b"rustsso-admin-triage-pseudonym-v1");
        let Ok(pseudonym_key) = PseudonymKey::new(SecretBytes::new(derived.as_ref().to_vec()))
        else {
            return invalid(ENV_ADMIN_COOKIE_SECRET, "no key could be derived from it");
        };
        let (app, realm_admin) = (pools.app.clone(), pools.realm_admin.clone());
        let hours = serve.recovery_cooldown_hours;
        let Ok(recovery) = RecoveryService::new(app, realm_admin, hours, re_enrollment) else {
            return invalid("RUSTSSO_RECOVERY_COOLDOWN_HOURS", "it must be 24-72");
        };
        let totp = admin
            .totp
            .map(|keyring| TotpService::new(pools.app.clone(), keyring));
        let evaluator = PolicyEvaluator::new().map_err(|_| ServeError::Component("sso-policy"))?;
        let declared = config.bundle().realms.iter();
        Ok(Self {
            webhook: None,
            apply_pool: None,
            features: Features::default(),
            inner: Arc::new(Inner {
                listen_addr: admin.listen_addr,
                origin: admin.origin,
                public_base_url: serve.base_url.clone(),
                evaluator,
                rp_id,
                realm: realm.realm_id.clone(),
                realms: declared
                    .map(|(id, realm)| (id.clone(), realm.kind))
                    .collect(),
                cookie_name: if admin.loopback_dev {
                    DEV_COOKIE_NAME
                } else {
                    COOKIE_NAME
                },
                secure_cookie: !admin.loopback_dev,
                csrf_key: secret,
                webauthn,
                recovery,
                totp,
                pool: pools.realm_admin.clone(),
                app_pool: pools.app.clone(),
                readiness: observe::Readiness::new(pools.app.clone(), pools.realm_admin.clone()),
                started: Instant::now(),
                pseudonym_key,
                registries,
            }),
        })
    }

    /// With `webhook` told of the audit events of the admin API.
    #[must_use]
    pub fn with_webhook(mut self, webhook: Option<AuditWebhook>) -> Self {
        self.webhook = webhook;
        self
    }

    /// With [`setup`] writing on `pool`, which passed
    /// [`assert_apply_role`](super::ops_runtime::assert_apply_role).
    pub(super) fn with_direct_setup(mut self, pool: PgPool) -> Self {
        self.apply_pool = Some(pool);
        self
    }

    /// Beside a server that has a `portal` or not, and takes `DPoP` proofs or not.
    pub(super) fn with_features(mut self, portal: bool, dpop: bool) -> Self {
        self.features = Features { portal, dpop };
        self
    }

    /// Offers the committed event `receipt` of `action` to the webhook, if there is one.
    /// Never waits, and a failure is the webhook's own: the event is on record.
    fn notify(&self, action: &'static str, outcome: &'static str, receipt: &AuditReceipt) {
        if let (Some(webhook), Ok(at)) = (&self.webhook, receipt.occurred_at.format(&Rfc3339)) {
            let mut batch = one_event(self.realm(), action, receipt.event_id, &at);
            for event in &mut batch.events {
                event.outcome = outcome;
            }
            webhook.offer(batch);
        }
    }

    /// The address the admin listener is to bind.
    #[must_use]
    pub fn listen_addr(&self) -> SocketAddr {
        self.inner.listen_addr
    }

    /// The realm operators sign in to.
    #[must_use]
    pub fn realm(&self) -> &str {
        &self.inner.realm
    }

    /// Whether the request names the admin origin as its `Origin`, once and exactly.
    fn same_origin(&self, headers: &HeaderMap) -> bool {
        let mut origins = headers.get_all(ORIGIN).iter();
        let first = origins.next();
        first.is_some_and(|origin| origin.as_bytes() == self.inner.origin.as_bytes())
            && origins.next().is_none()
    }

    /// The session token the request carries: the value of the one cookie of that name.
    fn session_token<'a>(&self, headers: &'a HeaderMap) -> Option<&'a str> {
        let cookies = headers.get_all(COOKIE).iter();
        let mut named = cookies
            .filter_map(|header| header.to_str().ok())
            .flat_map(|header| header.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .filter(|(name, _)| *name == self.inner.cookie_name);
        let (_, token) = named.next()?;
        // Two of them is somebody planting one: neither is believed.
        (named.next().is_none() && token.len() == session::TOKEN_CHARS).then_some(token)
    }

    /// The `Set-Cookie` value that stores `token` for `max_age` seconds; 0 removes it.
    fn cookie(&self, token: &str, max_age: i64) -> String {
        let secure = if self.inner.secure_cookie {
            "; Secure"
        } else {
            ""
        };
        format!(
            "{}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}",
            self.inner.cookie_name
        )
    }

    /// The CSRF token of the session `token` opens: nothing but the cookie and the key give
    /// it, so it is neither stored nor guessable from another session's.
    fn csrf_token(&self, token: &str) -> String {
        let mut mac = hmac::Context::with_key(&self.inner.csrf_key);
        mac.update(b"rustsso-admin-csrf-v1\0");
        mac.update(token.as_bytes());
        URL_SAFE_NO_PAD.encode(mac.sign())
    }
}

/// The router of the admin listener: the session routes and, behind the session, the
/// read-only routes of [`read`] and [`overview`], the mutations of [`mutate`], the realms and
/// clients of applications ([`setup`]), the operator's own security settings ([`me`]) and
/// `resources`.
///
/// Every route of `resources` (which must be under `/admin/v1/`) is reached only by a
/// request [`auth::authorize`] let through, and finds its caller as an [`AdminPrincipal`].
pub fn build_admin_router(state: AdminState, resources: Router) -> Router {
    let signed_in = Router::new()
        .route("/admin/v1/session", get(session::current))
        .route("/admin/v1/session/logout", post(session::logout))
        .with_state(state.clone())
        .merge(read::router(state.clone()))
        .merge(overview::router(state.clone()))
        .merge(mutate::router(state.clone()))
        .merge(access::router(state.clone()))
        .merge(setup::router(state.clone()))
        .merge(me::router(state.clone()))
        .merge(resources)
        .route_layer(from_fn_with_state(state.clone(), auth::authorize));
    Router::new()
        .route("/admin/v1/session/start", post(session::start))
        .route("/admin/v1/session/finish", post(session::finish))
        .with_state(state.clone())
        .merge(bootstrap::router(state.clone()))
        .merge(signed_in)
        .fallback(observe::not_found)
        .layer(DefaultBodyLimit::max(super::MAX_BODY_BYTES))
        .layer(from_fn_with_state(state, auth::guard))
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use super::{is_rp_id_of, totp_keyring};

    #[test]
    fn a_relying_party_id_is_the_host_or_a_domain_above_it() {
        let host = "console.admin.example.com";
        for good in [host, "admin.example.com", "example.com"] {
            assert!(is_rp_id_of(good, host), "{good}");
        }
        assert!(is_rp_id_of("localhost", "localhost"));
        let long = "a".repeat(64);
        for (bad, host) in [
            ("", host),
            ("com", host),
            ("ample.com", host),
            (".example.com", host),
            ("example.com.", host),
            ("Example.com", host),
            ("example.com:443", host),
            ("https://example.com", host),
            ("other.example.com", host),
            ("a.console.admin.example.com", host),
            ("localhost", "admin.localhost"),
            ("127.0.0.1", "127.0.0.1"),
            ("0.0.1", "127.0.0.1"),
            ("::1", "::1"),
            ("-a.example.com", "-a.example.com"),
            ("exam_ple.com", "exam_ple.com"),
            (&long, &long),
        ] {
            assert!(!is_rp_id_of(bad, host), "{bad} of {host}");
        }
    }

    #[test]
    fn a_totp_key_is_spelled_one_way_in_hex_and_one_in_base64url() {
        let bytes: Vec<u8> = (1..=32).collect();
        let hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let base64url = URL_SAFE_NO_PAD.encode(&bytes);
        assert_eq!(base64url.len(), 43);
        let padded = format!("{base64url}=");
        for good in [hex, &hex.to_uppercase(), &base64url, &padded] {
            assert!(totp_keyring(good).is_some(), "{good}");
        }

        // A sign in place of a digit, which `u8::from_str_radix` would read as one.
        let signed = [format!("+a{}", &hex[2..]), format!("-a{}", &hex[2..])];
        let inner = format!("{}+f{}", &hex[..30], &hex[32..]);
        let spaced = format!(" {}", &hex[1..]);
        // More padding than the encoding has, and bits the last character must not carry.
        let twice = format!("{base64url}==");
        let short = format!("{}=", &base64url[..42]);
        let last = base64url.as_bytes()[42];
        let loose = format!("{}{}", &base64url[..42], char::from(last + 1));
        let standard = format!("{}+/{}", &base64url[..10], &base64url[12..]);
        let bad = [
            &signed[0], &signed[1], &inner, &spaced, &twice, &short, &loose, &standard,
        ];
        for bad in bad {
            assert!(bad.len() >= 43, "{bad}");
            assert!(totp_keyring(bad).is_none(), "{bad}");
        }
        for bad in [
            "",
            "=",
            &hex[..62],
            &format!("{hex}00"),
            &format!("{base64url}A"),
        ] {
            assert!(totp_keyring(bad).is_none(), "{bad}");
        }
    }
}
