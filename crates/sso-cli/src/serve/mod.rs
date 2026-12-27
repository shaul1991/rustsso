//! `rustsso serve`: the HTTP server that puts the provider crates behind one listener.
//!
//! | routes | from |
//! |---|---|
//! | `/realms/{realm}/.well-known/*`, `/oauth2/*`, `/impersonation/*` | `sso-oidc` |
//! | `/realms/{realm}/webauthn/*`, `/recovery/*`, `/subjects/me/erase` | `sso-webauthn` |
//! | `/realms/{realm}/pdp/evaluate`, `/tenants/{tenant}/delegations/*` | `sso-pdp` |
//! | `/realms/{realm}/tenants/{tenant}/scim/v2/Users/{id}` | `sso-federation` |
//! | `/healthz`, `/readyz`, `/metrics` | [`observe`] |
//! | `/auth/v1/*`, `/account/v1/*`, browser `/oauth2/authorize` and `/oauth2/logout` | [`portal_oidc`], off by default |
//! | `/auth/v1/realms/{realm}/idp/{slug}/*`, `.../saml/{slug}/acs` | [`federation_broker`], off by default |
//! | `/oauth2/par`, `/oauth2/device_authorization`, `/api/authz/forward-auth`, `/realms/{realm}/scim/v2/*`, SSF and protected-resource metadata | [`platform`], off by default |
//!
//! Nothing starts unless everything it needs is in place ([`VerifiedConfig::load`],
//! [`ServeKeys::load`], [`build_services`]):
//!
//! - the configuration directory is read once and passes every guardrail; the server is
//!   built from that copy in memory and the directory is not opened again (except by an
//!   operator who applies an approved change, see [`ops_runtime`]);
//! - both database pools connect as the role they are meant to be and as nothing more:
//!   neither is a superuser, bypasses row-level security or can reach `legal_hold_vault`,
//!   the request-handling pool is in `rustsso_app` and not in `rustsso_realm_admin`, the
//!   other one is in `rustsso_realm_admin`. `/readyz` asks the same on every call;
//! - every realm has a signing key and MAC keys of at least 32 bytes that are not a
//!   placeholder, in regular files only their owner can read, reached through no symbolic
//!   link.
//!
//! # What this server does not do yet
//!
//! The provider crates leave authenticating people to their host: they read the signed-in
//! user, operator or resource server from request extensions (`AuthenticatedSession`,
//! `ImpersonationCaller`, `IntrospectCaller`, `sso_webauthn::Caller`, `sso_pdp::PdpCaller`).
//! This server installs none of them by default, so every route that needs one answers 401
//! (or `login_required`), and never guesses. Each stays closed until a host layer supplies it.
//! XML signatures of SAML providers are checked against the certificates in the provider
//! file, unless an embedding program brings its own ([`HostPorts::with_saml_verifier`]).
//!
//! # What is off unless asked for
//!
//! [`HostPorts`] are the ports a deployment opts in to; `serve` opens none by default.
//! Machine identities are one: `client_credentials` is refused for everyone unless
//! `RUSTSSO_NHI_KEYS_DIR` names their public keys, and then every assertion's `jti` is
//! claimed in the database ([`nhi`]). Resource servers are the other: nobody is an
//! `IntrospectCaller` unless `RUSTSSO_RESOURCE_SERVERS_DIR` names their credentials
//! ([`resource`]). The admin API is the third, and the only one with a listener of its own:
//! no `/admin/v1/*` route exists anywhere unless `RUSTSSO_ADMIN_LISTEN_ADDR`,
//! `RUSTSSO_ADMIN_RP_ORIGIN` and `RUSTSSO_ADMIN_COOKIE_SECRET` are all set, and then only on
//! that listener, never on the public one ([`admin`]).
//!
//! Each of these has a switch of its own, and one that is on and incompletely configured
//! keeps the server from starting:
//!
//! - `RUSTSSO_PORTAL_ENABLED`: the portal of the `ecosystem` realms, which then answers
//!   `GET /oauth2/authorize` in place of `sso-oidc` ([`PortalSettings`]);
//! - `RUSTSSO_EXTERNAL_IDP_ENABLED`: sign-in through external providers, on top of the portal;
//! - `RUSTSSO_ADMIN_POLICY_APPLY_ENABLED`, `RUSTSSO_ADMIN_DIRECT_SETUP_ENABLED`,
//!   `RUSTSSO_JWKS_ROTATION_ENABLED` and `RUSTSSO_AUDIT_WEBHOOK_URL`: operations of the admin API ([`OpsSettings`]);
//! - those of [`platform`]: MCP OAuth, forward-auth, rate limits, shared state, the Shared
//!   Signals transmitter and SCIM provisioning.
//!
//! What they hold between two requests (authorization codes, pending consents, sign-ups and
//! external sign-ins, rotated keys, queued webhook batches) is in the memory of this process:
//! run one instance, or share it with `RUSTSSO_HA_PG_STORE_ENABLED` ([`shared_state`] says
//! what stays local).
//!
//! The listener speaks plain HTTP and expects a TLS-terminating proxy in front of it.

pub mod admin;
pub mod db_keys;
pub mod federation_broker;
pub mod forward_auth;
mod keyfile;
pub mod nhi;
pub mod observe;
pub mod ops_runtime;
pub mod platform;
pub mod portal_oidc;
pub mod rate_limit;
pub mod resource;
pub mod scim;
pub mod shared_state;
pub mod ssf;
mod wiring;

use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware::{from_fn_with_state, map_response};
use axum::response::Response;
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use sqlx::PgPool;
use sqlx::postgres::PgConnectOptions;
use sso_crypto::hash::sha256;
use sso_crypto::{JwksKeyRing, SecretBytes, SigningAlgorithm, SigningKey};
use sso_domain::RealmId;
use sso_federation::{ScimService, XmlSignatureVerifier};
use sso_oidc::{InvalidConfig, OidcConfig, OidcState, RealmKeys};
use sso_pdp::{
    CacheConfig, DecisionCache, DelegatedAdminService, InvalidationListener, PdpService,
    SubjectDigestKey,
};
use sso_policy::{ConfigBundle, PolicyEvaluator};
use sso_webauthn::{
    ErasureService, MIN_COOLDOWN_HOURS, ReEnrollmentKey, RecoveryService, WebAuthnConfig,
    WebAuthnService,
};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

pub use self::admin::{AdminSettings, AdminState, build_admin_router};
use self::federation_broker::{
    FederationBrokerConfig, FederationBrokerRuntime, build_federation_broker_router,
};
pub use self::nhi::{ENV_NHI_KEYS_DIR, NHI_KEYS_FILE, NhiKeyRegistry};
use self::observe::{Metrics, NotReady, Observability, PoolRole, Readiness};
use self::ops_runtime::{OpsAdminRuntime, build_ops_admin_router};
pub use self::platform::{Platform, PlatformSettings};
use self::portal_oidc::{PortalOidcRuntime, build_portal_oidc_router};
pub use self::resource::{ENV_RESOURCE_SERVERS_DIR, RESOURCE_SERVERS_FILE, ResourceServerRegistry};
pub use self::wiring::{
    EMAIL_HASH_KEY_FILE, ENV_APPLY_DATABASE_URL, ENV_PORTAL_DECLARED_COUNTRY,
    ENV_PORTAL_HOME_REGION, ENV_PORTAL_POST_LOGOUT_URIS, ENV_PORTAL_SIGNUP_MODES, OpsSettings,
    PII_KEK_FILE, PortalSettings,
};
use crate::db::{self, DatabaseUrl, DatabaseUrlError};
use crate::gitops;

/// Largest request body any route reads.
pub const MAX_BODY_BYTES: usize = 256 * 1024;

/// Shortest accepted HMAC key (refresh token MAC, re-enrolment tokens, subject digests).
pub const MIN_KEY_BYTES: usize = 32;

/// Longest access token any client may be configured with (`OPA-05`): how long a signing key
/// keeps verifying after it stops signing.
const MAX_ACCESS_TTL: Duration = Duration::seconds(900);

/// Environment variable of the request-handling role's database URL (`rustsso_app`).
pub const ENV_DATABASE_URL: &str = "DATABASE_URL";
/// Environment variable of the `rustsso_realm_admin` database URL.
pub const ENV_REALM_ADMIN_DATABASE_URL: &str = "RUSTSSO_REALM_ADMIN_DATABASE_URL";
/// Environment variable of the most connections the pool of [`ENV_DATABASE_URL`] opens.
pub const ENV_DB_MAX_CONNECTIONS: &str = "RUSTSSO_DB_MAX_CONNECTIONS";
/// Environment variable of the most connections the pool of
/// [`ENV_REALM_ADMIN_DATABASE_URL`] opens.
pub const ENV_REALM_ADMIN_DB_MAX_CONNECTIONS: &str = "RUSTSSO_REALM_ADMIN_DB_MAX_CONNECTIONS";

/// Why the server did not start. Fixed texts and identifiers: no URL, no key, no file
/// content, and no path beyond the name of the file inside the secrets directory.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ServeError {
    /// A required setting is not set.
    #[error("{0} is not set")]
    MissingSetting(&'static str),
    /// A setting has a value that cannot be used.
    #[error("{0} is invalid: {1}")]
    InvalidSetting(&'static str, &'static str),
    /// A database URL is missing or unusable, or the server did not answer.
    #[error("{0}: {1}")]
    Database(&'static str, DatabaseUrlError),
    /// The configuration directory did not pass `check`.
    #[error("the configuration directory did not pass the policy check: {0}")]
    ConfigRejected(String),
    /// A key file is missing, unreadable, reachable by others, a link, too short or a
    /// placeholder.
    #[error("secret {file}: {reason}")]
    Secret {
        /// Path of the file relative to the secrets directory.
        file: String,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// The database is not one this server may serve from.
    #[error("{0}")]
    NotReady(NotReady),
    /// A provider crate refused its configuration.
    #[error("{0} refused its configuration")]
    Component(&'static str),
    /// Machine identity keys were given, and their `jti` replay store cannot be used.
    #[error("machine identities are enabled, but {0}")]
    NhiReplayStore(InvalidConfig),
    /// The listener could not be opened, or stopped with an error.
    #[error("the listener failed: {0}")]
    Listener(std::io::ErrorKind),
}

/// How many connections each of the two [`Pools`] opens at most.
///
/// They are not all a process opens: the listener of the decision cache, and, where they are
/// turned on, the shared state of several instances and the role configuration is written as connect
/// on their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolLimits {
    /// Of [`Pools::app`]: [`ENV_DB_MAX_CONNECTIONS`], 2 to 64, 16 if it is not set.
    pub app: u32,
    /// Of [`Pools::realm_admin`]: [`ENV_REALM_ADMIN_DB_MAX_CONNECTIONS`], 1 to 16, 4 if it
    /// is not set.
    pub realm_admin: u32,
}

impl PoolLimits {
    /// The limits `var` gives, by the name of the environment variable. An empty value is
    /// one that is not set.
    ///
    /// # Errors
    ///
    /// [`ServeError::InvalidSetting`] for a value that is not a plain decimal number within
    /// the bounds.
    pub fn resolve(var: impl Fn(&'static str) -> Option<String>) -> Result<Self, ServeError> {
        let limit = |name, bounds: RangeInclusive<u32>, default, reason| {
            let Some(text) = var(name).filter(|text| !text.is_empty()) else {
                return Ok(default);
            };
            let digits = text.bytes().all(|byte| byte.is_ascii_digit());
            let limit = text.parse().ok().filter(|limit| bounds.contains(limit));
            let limit = limit.filter(|_| digits);
            limit.ok_or(ServeError::InvalidSetting(name, reason))
        };
        Ok(Self {
            app: limit(ENV_DB_MAX_CONNECTIONS, 2..=64, 16, "it must be 2-64")?,
            realm_admin: limit(
                ENV_REALM_ADMIN_DB_MAX_CONNECTIONS,
                1..=16,
                4,
                "it must be 1-16",
            )?,
        })
    }
}

/// What `serve` is told by its environment. Holds no secret, only where they are.
#[derive(Debug, Clone)]
pub struct ServeSettings {
    /// Directory holding `realms/`, `apps/`, `partners/` and `nhi/`.
    pub config_dir: PathBuf,
    /// Directory holding the key files; see [`ServeKeys::load`].
    pub secrets_dir: PathBuf,
    /// Public origin of the server, e.g. `https://auth.example.com`.
    pub base_url: String,
    /// WebAuthn relying party id: the host of `base_url` unless set otherwise. The admin API
    /// may have one of its own ([`admin::ENV_ADMIN_RP_ID`]).
    pub rp_id: String,
    /// Address to listen on.
    pub listen_addr: SocketAddr,
    /// Hours a recovered account stays locked for high-risk actions (24-72).
    pub recovery_cooldown_hours: u8,
}

/// The host of an `https://host[:port]` origin, or of `http://` on a loopback host.
fn origin_host(base_url: &str) -> Option<&str> {
    let (scheme, rest) = base_url.split_once("://")?;
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', ' ']) {
        return None;
    }
    let host = match rest.strip_prefix('[') {
        Some(v6) => v6.split_once(']')?.0,
        None => rest.split(':').next()?,
    };
    let loopback = matches!(host, "localhost" | "127.0.0.1" | "::1");
    match scheme {
        "https" => Some(host),
        "http" if loopback => Some(host),
        _ => None,
    }
    .filter(|host| !host.is_empty())
}

impl ServeSettings {
    /// Reads the settings from the values given on the command line or, where one is absent,
    /// from the environment (`RUSTSSO_CONFIG_DIR`, `RUSTSSO_SECRETS_DIR`, `RUSTSSO_BASE_URL`,
    /// `RUSTSSO_RP_ID`, `RUSTSSO_LISTEN_ADDR`, `RUSTSSO_RECOVERY_COOLDOWN_HOURS`).
    ///
    /// # Errors
    ///
    /// [`ServeError::MissingSetting`] or [`ServeError::InvalidSetting`]. There is no default
    /// for the configuration directory, the secrets directory or the public origin.
    pub fn resolve(
        config_dir: Option<PathBuf>,
        secrets_dir: Option<PathBuf>,
        base_url: Option<String>,
        listen_addr: Option<SocketAddr>,
    ) -> Result<Self, ServeError> {
        let var = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
        let config_dir = config_dir
            .or_else(|| var("RUSTSSO_CONFIG_DIR").map(PathBuf::from))
            .ok_or(ServeError::MissingSetting("RUSTSSO_CONFIG_DIR"))?;
        let secrets_dir = secrets_dir
            .or_else(|| var("RUSTSSO_SECRETS_DIR").map(PathBuf::from))
            .ok_or(ServeError::MissingSetting("RUSTSSO_SECRETS_DIR"))?;
        let base_url = base_url
            .or_else(|| var("RUSTSSO_BASE_URL"))
            .ok_or(ServeError::MissingSetting("RUSTSSO_BASE_URL"))?;
        let base_url = base_url.trim_end_matches('/').to_owned();
        let host = origin_host(&base_url).ok_or(ServeError::InvalidSetting(
            "RUSTSSO_BASE_URL",
            "it must be an https:// origin without a path (http:// only on a loopback host)",
        ))?;
        let rp_id = var("RUSTSSO_RP_ID").unwrap_or_else(|| host.to_owned());
        let listen_addr = match (listen_addr, var("RUSTSSO_LISTEN_ADDR")) {
            (Some(addr), _) => addr,
            (None, Some(text)) => text.parse().map_err(|_| {
                ServeError::InvalidSetting("RUSTSSO_LISTEN_ADDR", "it must be an address:port")
            })?,
            (None, None) => SocketAddr::from(([0, 0, 0, 0], 8080)),
        };
        let recovery_cooldown_hours = match var("RUSTSSO_RECOVERY_COOLDOWN_HOURS") {
            Some(text) => text.parse().map_err(|_| {
                ServeError::InvalidSetting("RUSTSSO_RECOVERY_COOLDOWN_HOURS", "it must be 24-72")
            })?,
            None => MIN_COOLDOWN_HOURS,
        };
        Ok(Self {
            config_dir,
            secrets_dir,
            base_url,
            rp_id,
            listen_addr,
            recovery_cooldown_hours,
        })
    }
}

/// The configuration the server runs with: read from disk exactly once, checked against every
/// guardrail, and kept in memory from then on.
///
/// Everything `serve` takes from the configuration it takes from this value. The directory
/// is not opened again after [`VerifiedConfig::load`] returns, so what was checked and what
/// is served cannot differ, whatever happens to the files in between.
#[derive(Debug, Clone)]
pub struct VerifiedConfig {
    bundle: ConfigBundle,
    config_sha256: String,
    manifest_sha256: String,
}

impl VerifiedConfig {
    /// Reads the bundle in `config_dir` without following symbolic links, and evaluates
    /// `OPA-01`..`OPA-12` on the bytes that were read, as of `now_epoch_sec`.
    ///
    /// # Errors
    ///
    /// [`ServeError::ConfigRejected`] naming the rules that deny, or saying that the
    /// directory is not a readable, consistent bundle.
    pub fn load(config_dir: &Path, now_epoch_sec: i64) -> Result<Self, ServeError> {
        let rejected = |reason: &dyn fmt::Display| ServeError::ConfigRejected(reason.to_string());
        let (snapshot, bundle) = gitops::read_bundle(config_dir).map_err(|err| rejected(&err))?;
        let report = PolicyEvaluator::new()
            .and_then(|evaluator| evaluator.evaluate(&bundle, now_epoch_sec))
            .map_err(|err| rejected(&err))?;
        if !report.is_pass() {
            let rules: BTreeSet<&str> = report
                .violations
                .iter()
                .map(|violation| violation.rule_id.as_str())
                .collect();
            let rules: Vec<&str> = rules.into_iter().collect();
            return Err(ServeError::ConfigRejected(rules.join(", ")));
        }
        Ok(Self {
            config_sha256: bundle.config_sha256().map_err(|err| rejected(&err))?,
            manifest_sha256: snapshot.manifest_sha256().to_owned(),
            bundle,
        })
    }

    /// The checked bundle.
    #[must_use]
    pub fn bundle(&self) -> &ConfigBundle {
        &self.bundle
    }

    /// The ids of the realms it declares.
    #[must_use]
    pub fn realms(&self) -> BTreeSet<String> {
        self.bundle.realms.keys().cloned().collect()
    }

    /// Fingerprint of the bundle, as `check` and `plan` print it.
    #[must_use]
    pub fn config_sha256(&self) -> &str {
        &self.config_sha256
    }

    /// SHA-256 over the paths and raw bytes of the documents that were read.
    #[must_use]
    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }
}

/// Every secret the server holds, loaded once at startup.
pub struct ServeKeys {
    /// Per realm, the signing key ring and the refresh token MAC key.
    pub realms: Vec<(RealmId, RealmKeys)>,
    /// Key of the one-time passkey re-enrolment tokens a recovery issues.
    pub re_enrollment: SecretBytes,
    /// Key that subject ids are digested with on the authorization invalidation channel.
    pub subject_digest: SecretBytes,
}

/// Realm ids only.
impl fmt::Debug for ServeKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let realms: Vec<&str> = self
            .realms
            .iter()
            .map(|(realm, _)| realm.as_str())
            .collect();
        f.debug_struct("ServeKeys")
            .field("realms", &realms)
            .finish_non_exhaustive()
    }
}

fn read_secret(dir: &Path, file: &str) -> Result<Zeroizing<Vec<u8>>, ServeError> {
    keyfile::read(dir, file).map_err(|reason| ServeError::Secret {
        file: file.to_owned(),
        reason,
    })
}

/// Keys the digests that name a subject, a client address or a user code.
const SUBJECT_DIGEST_KEY_FILE: &str = "subject-digest.key";

/// A key of at least [`MIN_KEY_BYTES`] bytes that is not a placeholder, taken as it is in
/// the file.
fn read_hmac_key(dir: &Path, file: &str) -> Result<SecretBytes, ServeError> {
    let bytes = read_secret(dir, file)?;
    let reason = if bytes.len() < MIN_KEY_BYTES {
        Some("the key is shorter than 32 bytes")
    } else {
        keyfile::weakness(&bytes)
    };
    match reason {
        Some(reason) => Err(ServeError::Secret {
            file: file.to_owned(),
            reason,
        }),
        None => Ok(SecretBytes::from_slice(&bytes)),
    }
}

/// The DER of a PKCS#8 private key file, which may be PEM-armoured.
fn pkcs8_der(file: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
    const END: &str = "-----END PRIVATE KEY-----";
    let Ok(text) = std::str::from_utf8(file) else {
        return Some(Zeroizing::new(file.to_vec()));
    };
    let Some(body) = text.trim().strip_prefix(BEGIN) else {
        return Some(Zeroizing::new(file.to_vec()));
    };
    let body = Zeroizing::new(
        body.strip_suffix(END)?
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>(),
    );
    STANDARD.decode(body.as_bytes()).ok().map(Zeroizing::new)
}

/// Loads an Ed25519 signing key and names it by its RFC 7638 thumbprint, as
/// `SigningKey::generate` does, so the `kid` is the same on every instance and after every
/// restart.
fn signing_key(der: &[u8]) -> Option<SigningKey> {
    let algorithm = SigningAlgorithm::EdDsa;
    let unnamed = SigningKey::from_pkcs8_der("unnamed", algorithm, der).ok()?;
    let jwk = serde_json::to_value(unnamed.verifying_key().to_jwk().ok()?).ok()?;
    let x = jwk.get("x")?.as_str()?;
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
    let kid = URL_SAFE_NO_PAD.encode(sha256(canonical.as_bytes()));
    SigningKey::from_pkcs8_der(kid, algorithm, der).ok()
}

impl ServeKeys {
    /// Loads the keys of `realms` from `secrets_dir`:
    ///
    /// - `realms/<realm>/signing.pk8`: the realm's Ed25519 signing key, PKCS#8 DER or PEM;
    /// - `realms/<realm>/mac.key`: its refresh token and authorization code MAC key;
    /// - `re-enrollment.key` and `subject-digest.key`.
    ///
    /// Each of the three kinds of HMAC key is used as the bytes of its file. It must be at
    /// least 32 bytes and must not be a placeholder: one byte or a unit of up to 16 bytes
    /// repeated, or fewer than 8 distinct byte values. All instances of a deployment must be
    /// given the same files.
    ///
    /// Every file must be a regular file with a mode that grants nothing to group or others
    /// (`0600` or `0400`). Neither `secrets_dir`, nor a directory below it, nor a file may
    /// be a symbolic link: nothing is followed. A secret store that hands out links or
    /// group-readable files (a Kubernetes secret volume does both by default) needs the
    /// files copied into place, with their owner and mode set, before the server starts.
    ///
    /// # Errors
    ///
    /// [`ServeError::Secret`] naming the first file that is missing, unreadable or unusable;
    /// [`ServeError::InvalidSetting`] if `realms` is empty.
    pub fn load(secrets_dir: &Path, realms: &BTreeSet<String>) -> Result<Self, ServeError> {
        if realms.is_empty() {
            return Err(ServeError::InvalidSetting(
                "RUSTSSO_CONFIG_DIR",
                "it declares no realm",
            ));
        }
        let now = OffsetDateTime::now_utc();
        let mut loaded = Vec::new();
        for realm in realms {
            let realm_id = RealmId::new(realm.as_str()).map_err(|_| {
                ServeError::InvalidSetting("RUSTSSO_CONFIG_DIR", "a realm id is not a slug")
            })?;
            let file = format!("realms/{realm}/signing.pk8");
            let unusable = |reason| ServeError::Secret {
                file: file.clone(),
                reason,
            };
            let raw = read_secret(secrets_dir, &file)?;
            let der = pkcs8_der(&raw).ok_or(unusable("the PEM armour is malformed"))?;
            let key = signing_key(&der).ok_or(unusable("not an Ed25519 PKCS#8 private key"))?;
            let logout_signing = signing_key(&der);
            let kid = key.kid().to_owned();
            let mut ring = JwksKeyRing::new();
            ring.stage(key)
                .and_then(|()| ring.activate(&kid, now, MAX_ACCESS_TTL))
                .map_err(|_| unusable("the key could not be activated"))?;
            let keys = RealmKeys {
                signing: ring,
                mac_key: read_hmac_key(secrets_dir, &format!("realms/{realm}/mac.key"))?,
                logout_signing,
            };
            loaded.push((realm_id, keys));
        }
        Ok(Self {
            realms: loaded,
            re_enrollment: read_hmac_key(secrets_dir, "re-enrollment.key")?,
            subject_digest: read_hmac_key(secrets_dir, SUBJECT_DIGEST_KEY_FILE)?,
        })
    }
}

/// The two database roles the server connects as.
#[derive(Debug, Clone)]
pub struct Pools {
    /// `rustsso_app`: every request is served from it, under row-level security.
    pub app: PgPool,
    /// `rustsso_realm_admin`: the flows that span tenants (admin recovery, SCIM).
    pub realm_admin: PgPool,
}

/// Everything [`build_app_router`] mounts.
#[derive(Debug, Clone)]
pub struct AppParts {
    /// OAuth 2.1 / OIDC provider.
    pub oidc: OidcState,
    /// Passkeys, recovery, erasure.
    pub webauthn: sso_webauthn::AppState,
    /// Decisions and delegated administration.
    pub pdp: sso_pdp::AppState,
    /// SCIM deprovisioning.
    pub scim: sso_federation::AppState,
    /// Counters and the readiness probe.
    pub observability: Observability,
    /// Keeps the decision cache connected to the database for as long as the router lives.
    pub invalidations: Option<Arc<InvalidationListener>>,
    /// The configuration the services were built from.
    pub config: Arc<VerifiedConfig>,
    /// Who may introspect, if anybody: see [`HostPorts::resource_servers`].
    pub resource_servers: Option<ResourceServerRegistry>,
    /// The admin API, if it is asked for: see [`HostPorts::admin`]. It is not part of
    /// [`build_app_router`]; [`build_admin_router`] serves it, on a listener of its own.
    pub admin: Option<AdminState>,
    /// The portal, if it is asked for: see [`HostPorts::portal`].
    pub portal: Option<PortalOidcRuntime>,
    /// Sign-in through external providers, if it is asked for. Only mounted with a portal.
    pub external_idp: Option<FederationBrokerRuntime>,
    /// Operations of the admin API, if any is turned on: see [`HostPorts::ops`].
    pub ops: Option<OpsAdminRuntime>,
    /// What v1.2 and v1.3 added, if anything is turned on: see [`HostPorts::platform`].
    pub platform: Platform,
}

impl AppParts {
    /// The router of the admin listener, with the operations that are turned on, if there is
    /// an admin API.
    #[must_use]
    pub fn admin_router(&self) -> Option<Router> {
        let ops = self.ops.clone().map(build_ops_admin_router);
        let admin = self.admin.clone();
        let router = admin.map(|state| build_admin_router(state, ops.unwrap_or_default()));
        // Outside the rate limit, so that its refusals carry the headers as well.
        let secured = map_response(|mut response: Response| async {
            observe::secure(&mut response);
            response
        });
        router.map(|router| self.platform.limited(router).layer(secured))
    }
}

/// The ports of the provider crates a deployment opts in to. By default none is open, and
/// what depends on one is refused.
#[derive(Default)]
#[non_exhaustive]
pub struct HostPorts {
    /// Public keys of machine identities. With them `client_credentials` is served, and
    /// every assertion's `jti` is claimed in the database.
    pub nhi_keys: Option<NhiKeyRegistry>,
    /// Credentials of resource servers. With them `/oauth2/introspect` answers the resource
    /// server a request authenticates as, about the tokens of its own audience.
    pub resource_servers: Option<ResourceServerRegistry>,
    /// Settings of the private admin API. With them `/admin/v1/*` is served, on its own
    /// listener, to operators who sign in with a passkey.
    pub admin: Option<AdminSettings>,
    /// The end-user portal of the `ecosystem` realms, with the interactive OIDC flow.
    pub portal: Option<PortalSettings>,
    /// External identity providers. They need the portal, on the same origin.
    pub external_idp: Option<FederationBrokerConfig>,
    /// What checks XML signatures instead of `sso_federation::XmlDsigVerifier` with the
    /// certificates of the provider file. `rustsso serve` leaves it empty.
    pub saml_verifier: Option<Arc<dyn XmlSignatureVerifier>>,
    /// Operations of the admin API and its audit webhook. They need `admin`.
    pub ops: Option<OpsSettings>,
    /// What v1.2 and v1.3 added, each with a switch of its own.
    pub platform: PlatformSettings,
}

/// `None` for a port that is closed; of the ports with secrets only that they are open.
impl fmt::Debug for HostPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostPorts")
            .field("nhi_keys", &self.nhi_keys)
            .field("resource_servers", &self.resource_servers)
            .field("admin", &self.admin)
            .field("portal", &self.portal.as_ref().map(|_| ".."))
            .field("external_idp", &self.external_idp.as_ref().map(|_| ".."))
            .field("saml_verifier", &self.saml_verifier.as_ref().map(|_| ".."))
            .field("ops", &self.ops.as_ref().map(|_| ".."))
            .field("platform", &self.platform)
            .finish()
    }
}

impl HostPorts {
    /// The ports the environment asks for, for a server of `realms` with the keys of
    /// `secrets_dir`: [`ENV_NHI_KEYS_DIR`], [`ENV_RESOURCE_SERVERS_DIR`], the
    /// `RUSTSSO_ADMIN_*` settings, the portal, the external providers and the operations.
    ///
    /// # Errors
    ///
    /// A port that is asked for and cannot be opened: see [`NhiKeyRegistry::load`],
    /// [`ResourceServerRegistry::load`], [`AdminSettings::resolve`],
    /// [`PortalSettings::from_env`], [`FederationBrokerConfig::from_vars`],
    /// [`OpsSettings::from_env`] and [`PlatformSettings::resolve`].
    pub fn from_env(realms: &BTreeSet<String>, secrets_dir: &Path) -> Result<Self, ServeError> {
        Ok(Self {
            nhi_keys: NhiKeyRegistry::from_env(realms)?,
            resource_servers: ResourceServerRegistry::from_env(realms)?,
            admin: AdminSettings::from_env()?,
            portal: PortalSettings::from_env(secrets_dir)?,
            external_idp: wiring::external_idp_from_env()?,
            saml_verifier: None,
            ops: OpsSettings::from_env()?,
            platform: PlatformSettings::resolve(
                |name| std::env::var(name).ok(),
                realms,
                secrets_dir,
            )?,
        })
    }

    /// With `verifier` checking the XML signatures of SAML providers.
    #[must_use]
    pub fn with_saml_verifier(mut self, verifier: Arc<dyn XmlSignatureVerifier>) -> Self {
        self.saml_verifier = Some(verifier);
        self
    }

    /// With `settings` for what v1.2 and v1.3 added.
    #[must_use]
    pub fn with_platform(mut self, settings: PlatformSettings) -> Self {
        self.platform = settings;
        self
    }

    /// With `settings` as the admin API.
    #[must_use]
    pub fn with_admin(mut self, settings: AdminSettings) -> Self {
        self.admin = Some(settings);
        self
    }

    /// With `registry` as the credentials of resource servers.
    #[must_use]
    pub fn with_resource_servers(mut self, registry: ResourceServerRegistry) -> Self {
        self.resource_servers = Some(registry);
        self
    }

    /// With `registry` as the keys of machine identities.
    #[must_use]
    pub fn with_nhi_keys(mut self, registry: NhiKeyRegistry) -> Self {
        self.nhi_keys = Some(registry);
        self
    }
}

/// [`build_services_with`] with no optional port open: what `serve` does when nothing asks
/// for one.
///
/// # Errors
///
/// Those of [`build_services_with`].
pub async fn build_services(
    settings: &ServeSettings,
    config: VerifiedConfig,
    pools: Pools,
    keys: ServeKeys,
    listen: Option<PgConnectOptions>,
) -> Result<AppParts, ServeError> {
    build_services_with(settings, config, pools, keys, listen, HostPorts::default()).await
}

/// Builds the provider services for `config` on `pools` with `keys`, and with `ports`.
///
/// `config` is the checked bundle already in memory: this function reads no file, and
/// `settings.config_dir` is not looked at.
///
/// `listen` are the connection options the authorization cache listens for invalidations
/// with (the request-handling role's); without them decisions are never cached.
///
/// # Errors
///
/// [`ServeError::NotReady`] unless each pool is connected as the role it is meant to be and
/// as nothing more ([`observe::assert_pool_role`]): neither a superuser, nor `BYPASSRLS`,
/// nor within reach of `legal_hold_vault`, the request-handling pool in `rustsso_app` and
/// not in `rustsso_realm_admin`, the realm admin pool in `rustsso_realm_admin`.
/// [`ServeError::InvalidSetting`] if `keys` are not the keys of exactly the realms `config`
/// declares; [`ServeError::Component`] naming the crate that refused its settings or keys;
/// [`ServeError::NhiReplayStore`] if `ports` has machine identity keys and the database has
/// no usable replay store for their assertions; those of [`AdminState::new`] if `ports` has
/// the admin API; and, for the portal, external providers and operations, the setting that is
/// missing, unusable or does not fit the others.
pub async fn build_services_with(
    settings: &ServeSettings,
    config: VerifiedConfig,
    pools: Pools,
    mut keys: ServeKeys,
    listen: Option<PgConnectOptions>,
    ports: HostPorts,
) -> Result<AppParts, ServeError> {
    observe::assert_pool_role(&pools.app, PoolRole::App)
        .await
        .map_err(ServeError::NotReady)?;
    observe::assert_pool_role(&pools.realm_admin, PoolRole::RealmAdmin)
        .await
        .map_err(ServeError::NotReady)?;
    let keyed: BTreeSet<String> = keys
        .realms
        .iter()
        .map(|(realm, _)| realm.as_str().to_owned())
        .collect();
    if keyed != config.realms() || keyed.len() != keys.realms.len() {
        return Err(ServeError::InvalidSetting(
            "RUSTSSO_SECRETS_DIR",
            "the keys are not those of exactly the realms the configuration declares",
        ));
    }

    let registries = admin::Registries::of(&ports);
    let mut oidc_config = OidcConfig::new(settings.base_url.clone());
    if let Some(registry) = ports.nhi_keys {
        nhi::connect(&mut oidc_config, registry, &pools.realm_admin).await?;
    }
    let platform = ports.platform;
    let realm_keys = &mut keys.realms;
    let shared = platform.share(&pools, &config, &mut oidc_config, realm_keys);
    let shared = shared.await?;
    let rotated = wiring::key_to_rotate(ports.ops.as_ref(), &config, &keys.realms)?;
    let oidc = OidcState::new(&oidc_config, pools.app.clone(), keys.realms)
        .map_err(|_| ServeError::Component("sso-oidc"))?;

    let re_enrollment = ReEnrollmentKey::new(&keys.re_enrollment);
    let re_enrollment = re_enrollment.map_err(|_| ServeError::Component("sso-webauthn"))?;
    let admin = match ports.admin {
        Some(admin) => {
            let key = re_enrollment.clone();
            let state = AdminState::new(admin, settings, &config, &pools, key, registries)?;
            Some(state.with_features(ports.portal.is_some(), oidc_config.extensions))
        }
        None => None,
    };
    let rotated = rotated.map(|key| (key, oidc.clone()));
    let db_keys = shared.db_keys.clone();
    let built = wiring::build_ops(ports.ops, admin, settings, &pools, rotated, db_keys);
    let (admin, ops, rotating) = built.await?;
    let host = wiring::PortalHost {
        settings,
        config: &config,
        pools: &pools,
        oidc: &oidc,
        re_enrollment: &re_enrollment,
        shared: shared.state.as_ref(),
    };
    let portal = host.build(ports.portal, ports.external_idp, ports.saml_verifier)?;
    let (portal, external_idp) = portal.map_or((None, None), |(portal, idp)| (Some(portal), idp));
    let host = platform::Host {
        settings,
        config: &config,
        pools: &pools,
        oidc: &oidc,
        portal: portal.as_ref(),
        rotating,
    };
    let platform = host.build(platform, shared)?;
    let webauthn = passkey_services(settings, &pools, re_enrollment)?;
    let (pdp, invalidations) = decision_services(&pools.app, &keys.subject_digest, listen)?;

    Ok(AppParts {
        oidc,
        webauthn,
        pdp,
        scim: sso_federation::AppState {
            scim: ScimService::new(pools.realm_admin.clone()),
        },
        observability: Observability {
            metrics: Arc::new(Metrics::default()),
            readiness: Readiness::new(pools.app, pools.realm_admin),
        },
        invalidations,
        config: Arc::new(config),
        resource_servers: ports.resource_servers,
        admin,
        portal,
        external_idp,
        ops,
        platform,
    })
}

/// Passkeys, recovery and erasure.
fn passkey_services(
    settings: &ServeSettings,
    pools: &Pools,
    re_enrollment: ReEnrollmentKey,
) -> Result<sso_webauthn::AppState, ServeError> {
    let config = WebAuthnConfig {
        rp_id: settings.rp_id.clone(),
        rp_origin: settings.base_url.clone(),
        rp_name: "rustsso".to_owned(),
    };
    let (app, realm_admin) = (pools.app.clone(), pools.realm_admin.clone());
    let refused = |_| ServeError::Component("sso-webauthn");
    let webauthn = WebAuthnService::new(app.clone(), &config, re_enrollment.clone());
    let hours = settings.recovery_cooldown_hours;
    let recovery = RecoveryService::new(app.clone(), realm_admin, hours, re_enrollment);
    Ok(sso_webauthn::AppState {
        webauthn: webauthn.map_err(refused)?,
        recovery: recovery.map_err(refused)?,
        erasure: ErasureService::new(app),
    })
}

/// The decision and delegation services, with a decision cache if it can be told of changes.
fn decision_services(
    pool: &PgPool,
    subject_digest: &SecretBytes,
    listen: Option<PgConnectOptions>,
) -> Result<(sso_pdp::AppState, Option<Arc<InvalidationListener>>), ServeError> {
    let digest_key = SubjectDigestKey::new(subject_digest.expose())
        .map_err(|_| ServeError::Component("sso-pdp"))?;
    let mut decisions = PdpService::new(pool.clone());
    let invalidations = listen.map(|options| {
        let cache = Arc::new(DecisionCache::new(
            CacheConfig::default(),
            digest_key.clone(),
        ));
        decisions = decisions.clone().with_cache(Arc::clone(&cache));
        Arc::new(InvalidationListener::spawn(options, cache))
    });
    let state = sso_pdp::AppState {
        pdp: decisions,
        delegations: DelegatedAdminService::new(pool.clone(), digest_key),
    };
    Ok((state, invalidations))
}

/// The router of the whole server.
///
/// Every request, matched or not, passes [`observe::layer`]: it is bounded by
/// [`observe::REQUEST_TIMEOUT`], answered with the security headers, and counted. No route
/// reads a body larger than [`MAX_BODY_BYTES`]. With resource servers, [`resource::layer`]
/// is the only thing that names the caller of an introspection request.
///
/// With a portal, `GET /oauth2/authorize` is the portal's and every other route of
/// `sso-oidc` stays: no two routers register one method of one path, and only this one has a
/// fallback, which is what axum asks of routers that are merged.
pub fn build_app_router(parts: AppParts) -> Router {
    let observability = parts.observability.clone();
    let probes = Router::new()
        .route("/healthz", get(observe::healthz))
        .route("/readyz", get(observe::readyz))
        .route("/metrics", get(observe::metrics))
        .with_state(observability.clone());
    let provider = match parts.portal {
        // `POST` on this path is the provider's; without a portal a `GET` finds nothing.
        None => sso_oidc::router(parts.oidc)
            .route("/realms/{realm}/oauth2/logout", get(observe::not_found)),
        Some(portal) => sso_oidc::router_without_authorize(parts.oidc)
            .merge(build_portal_oidc_router(portal))
            .merge(
                parts
                    .external_idp
                    .map(build_federation_broker_router)
                    .unwrap_or_default(),
            ),
    };
    let mut app = Router::new()
        .merge(provider)
        .merge(sso_webauthn::router(parts.webauthn))
        .merge(sso_pdp::router(parts.pdp))
        .merge(sso_federation::router(parts.scim))
        .merge(parts.platform.routes())
        .merge(probes)
        .fallback(observe::not_found);
    if let Some(registry) = parts.resource_servers {
        app = app.layer(from_fn_with_state(registry, resource::layer));
    }
    let app = parts.platform.limited(app);
    let mut app = parts
        .platform
        .attached(app)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(from_fn_with_state(observability, observe::layer));
    if let Some(listener) = parts.invalidations {
        // Dropped with the last clone of the router, which switches the cache off.
        app = app.layer(axum::Extension(listener));
    }
    app
}

/// Resolves when the process is asked to stop: SIGTERM, or SIGINT / Ctrl-C.
async fn shutdown_signal() {
    let interrupt = async {
        // If the handler cannot be installed, only SIGTERM stops the server gracefully.
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
    }
}

/// Validates everything, then serves until the process is asked to stop.
///
/// In order: the configuration directory is read once and must pass every guardrail
/// ([`VerifiedConfig::load`]); the pool limits must be within their bounds
/// ([`PoolLimits::resolve`]); both database URLs must be set in the environment
/// ([`ENV_DATABASE_URL`], [`ENV_REALM_ADMIN_DATABASE_URL`]) and connect; the keys of every
/// declared realm must load, and so must the optional ports the environment asks for
/// ([`HostPorts::from_env`]); the services must accept all of it, which includes both pools
/// being connected as the roles they are meant to be. Only then are the listeners opened (the
/// admin one first, if it is asked for, and only that one serves `/admin/v1/*`), and
/// the address each is bound to logged: with port 0 in [`ServeSettings::listen_addr`], that
/// line is where the port the system chose is found. On SIGTERM or SIGINT it stops accepting
/// connections and lets the requests in flight finish.
///
/// # Errors
///
/// The first [`ServeError`]; nothing is served in that case.
pub async fn run(settings: ServeSettings) -> Result<(), ServeError> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    // The only time the configuration directory is opened.
    let config = VerifiedConfig::load(&settings.config_dir, now)?;
    let realms = config.realms();
    let config_sha256 = config.config_sha256().to_owned();

    // A value that is not Unicode is as unusable as any other text that is no number.
    let limits = PoolLimits::resolve(|name| {
        std::env::var_os(name).map(|value| value.to_string_lossy().into_owned())
    })?;
    let app_url = DatabaseUrl::from_env(ENV_DATABASE_URL)
        .map_err(|err| ServeError::Database(ENV_DATABASE_URL, err))?;
    let admin_url = DatabaseUrl::from_env(ENV_REALM_ADMIN_DATABASE_URL)
        .map_err(|err| ServeError::Database(ENV_REALM_ADMIN_DATABASE_URL, err))?;
    let keys = ServeKeys::load(&settings.secrets_dir, &realms)?;
    let opted_in = HostPorts::from_env(&realms, &settings.secrets_dir)?;
    let machine_identities = opted_in.nhi_keys.is_some();
    let resource_servers = opted_in.resource_servers.is_some();
    let listen = app_url
        .options()
        .map_err(|err| ServeError::Database(ENV_DATABASE_URL, err))?;
    let pools = Pools {
        app: db::connect(listen.clone(), limits.app)
            .await
            .map_err(|err| ServeError::Database(ENV_DATABASE_URL, err))?,
        realm_admin: admin_url
            .connect(limits.realm_admin)
            .await
            .map_err(|err| ServeError::Database(ENV_REALM_ADMIN_DATABASE_URL, err))?,
    };
    let parts = build_services_with(&settings, config, pools, keys, Some(listen), opted_in).await?;
    let (portal, external_idp) = (parts.portal.is_some(), parts.external_idp.is_some());
    let operations = parts.ops.is_some();
    let admin = match parts.admin.as_ref().zip(parts.admin_router()) {
        Some((state, router)) => {
            let listener = tokio::net::TcpListener::bind(state.listen_addr()).await;
            let listener = listener.map_err(|err| ServeError::Listener(err.kind()))?;
            let addr = listener.local_addr();
            let addr = addr.map_err(|err| ServeError::Listener(err.kind()))?;
            tracing::info!(%addr, realm = state.realm(), operations, "rustsso admin is serving");
            Some((listener, router))
        }
        None => None,
    };
    let app = build_app_router(parts);

    let listener = tokio::net::TcpListener::bind(settings.listen_addr)
        .await
        .map_err(|err| ServeError::Listener(err.kind()))?;
    // The address it was given, which is not the one asked for if that left the port open.
    let addr = listener
        .local_addr()
        .map_err(|err| ServeError::Listener(err.kind()))?;
    tracing::info!(
        %addr,
        realms = ?realms,
        config_sha256 = %config_sha256,
        machine_identities,
        resource_servers,
        portal,
        external_idp,
        version = env!("CARGO_PKG_VERSION"),
        "rustsso is serving"
    );
    // The rate limiter has to know who asks.
    let app = app.into_make_service_with_connect_info::<SocketAddr>();
    let public = axum::serve(listener, app).with_graceful_shutdown(shutdown_signal());
    let served = match admin {
        Some((listener, router)) => {
            let router = router.into_make_service_with_connect_info::<SocketAddr>();
            let private = axum::serve(listener, router).with_graceful_shutdown(shutdown_signal());
            tokio::try_join!(public.into_future(), private.into_future()).map(|_| ())
        }
        None => public.await,
    };
    served.map_err(|err| ServeError::Listener(err.kind()))?;
    tracing::info!("rustsso stopped");
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn the_public_origin_must_be_https_or_loopback() {
        for (url, host) in [
            ("https://auth.example.com", Some("auth.example.com")),
            ("https://auth.example.com:8443", Some("auth.example.com")),
            ("https://[2001:db8::1]:8443", Some("2001:db8::1")),
            ("http://localhost:8080", Some("localhost")),
            ("http://127.0.0.1:8080", Some("127.0.0.1")),
            ("http://auth.example.com", None),
            ("https://auth.example.com/path", None),
            ("https://user@auth.example.com", None),
            ("https://", None),
            ("auth.example.com", None),
            ("ftp://auth.example.com", None),
        ] {
            assert_eq!(origin_host(url), host, "{url}");
        }
    }

    #[test]
    fn the_pool_limits_are_the_defaults_or_numbers_within_their_bounds() {
        let limits = |app: &str, realm_admin: &str| {
            PoolLimits::resolve(|name| match name {
                ENV_DB_MAX_CONNECTIONS => Some(app.to_owned()),
                ENV_REALM_ADMIN_DB_MAX_CONNECTIONS => Some(realm_admin.to_owned()),
                _ => None,
            })
        };
        let of = |app, realm_admin| Ok(PoolLimits { app, realm_admin });
        assert_eq!(PoolLimits::resolve(|_| None), of(16, 4));
        assert_eq!(limits("", ""), of(16, 4));
        assert_eq!(limits("2", "1"), of(2, 1));
        assert_eq!(limits("64", "16"), of(64, 16));
        assert_eq!(limits("8", ""), of(8, 4));
        for bad in ["0", "-1", "+4", " 4", "4.0", "0x4", "many", "4294967298"] {
            let refused = ServeError::InvalidSetting(ENV_DB_MAX_CONNECTIONS, "it must be 2-64");
            assert_eq!(limits(bad, "4"), Err(refused), "{bad}");
            let name = ENV_REALM_ADMIN_DB_MAX_CONNECTIONS;
            let refused = ServeError::InvalidSetting(name, "it must be 1-16");
            assert_eq!(limits("16", bad), Err(refused), "{bad}");
        }
        assert!(limits("1", "4").is_err() && limits("65", "4").is_err());
        assert!(limits("16", "17").is_err());
    }

    fn secrets_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rustsso-serve-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(dir.join("realms/admin")).unwrap();
        fs::canonicalize(dir).unwrap()
    }

    /// Writes a key file the way a deployment must: readable by its owner only.
    fn write_key(path: PathBuf, content: impl AsRef<[u8]>) {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::remove_file(&path);
        fs::write(&path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn random_key(len: usize) -> Vec<u8> {
        std::iter::repeat_with(|| uuid::Uuid::new_v4().into_bytes())
            .flatten()
            .take(len)
            .collect()
    }

    fn write_all(dir: &Path) -> String {
        let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        write_key(dir.join("realms/admin/signing.pk8"), key.expose_pkcs8_der());
        write_key(dir.join("realms/admin/mac.key"), random_key(32));
        write_key(dir.join("re-enrollment.key"), random_key(32));
        write_key(dir.join("subject-digest.key"), random_key(48));
        key.kid().to_owned()
    }

    fn admin() -> BTreeSet<String> {
        BTreeSet::from(["admin".to_owned()])
    }

    #[test]
    fn keys_load_with_the_thumbprint_as_kid_from_der_and_pem() {
        let dir = secrets_dir();
        let kid = write_all(&dir);
        let keys = ServeKeys::load(&dir, &admin()).unwrap();
        assert_eq!(keys.realms[0].1.signing.active_kid(), Some(kid.as_str()));
        let logout = keys.realms[0].1.logout_signing.as_ref().unwrap();
        assert_eq!(logout.kid(), kid);

        let der = fs::read(dir.join("realms/admin/signing.pk8")).unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(&der)
        );
        write_key(dir.join("realms/admin/signing.pk8"), pem);
        let keys = ServeKeys::load(&dir, &admin()).unwrap();
        assert_eq!(keys.realms[0].1.signing.active_kid(), Some(kid.as_str()));
        // Nothing of a key is printed.
        assert_eq!(
            format!("{keys:?}"),
            r#"ServeKeys { realms: ["admin"], .. }"#
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_missing_short_or_malformed_key_refuses_to_load() {
        let short = |file: &str| ServeError::Secret {
            file: file.to_owned(),
            reason: "the key is shorter than 32 bytes",
        };
        for (file, content, expected) in [
            (
                "realms/admin/mac.key",
                random_key(31),
                short("realms/admin/mac.key"),
            ),
            (
                "re-enrollment.key",
                random_key(31),
                short("re-enrollment.key"),
            ),
            ("subject-digest.key", vec![], short("subject-digest.key")),
            (
                "realms/admin/signing.pk8",
                b"not a key".to_vec(),
                ServeError::Secret {
                    file: "realms/admin/signing.pk8".to_owned(),
                    reason: "not an Ed25519 PKCS#8 private key",
                },
            ),
        ] {
            let dir = secrets_dir();
            write_all(&dir);
            write_key(dir.join(file), content);
            assert_eq!(ServeKeys::load(&dir, &admin()).unwrap_err(), expected);
            fs::remove_dir_all(dir).unwrap();
        }

        let dir = secrets_dir();
        write_all(&dir);
        fs::remove_file(dir.join("re-enrollment.key")).unwrap();
        let err = ServeKeys::load(&dir, &admin()).unwrap_err();
        assert_eq!(
            err.to_string(),
            "secret re-enrollment.key: the file cannot be read"
        );
        // A realm without keys is not served with somebody else's.
        let both = BTreeSet::from(["admin".to_owned(), "ecosystem".to_owned()]);
        assert!(matches!(
            ServeKeys::load(&dir, &both),
            Err(ServeError::Secret { file, .. }) if file == "realms/ecosystem/signing.pk8"
        ));
        assert!(ServeKeys::load(&dir, &BTreeSet::new()).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_placeholder_key_refuses_to_load() {
        let pattern = "the key is one short pattern repeated";
        let few = "the key has fewer than 8 distinct byte values";
        let seven: Vec<u8> = b"0123456012345660123450123456601234564"[..36].to_vec();
        for (file, content, reason) in [
            ("realms/admin/mac.key", vec![0u8; 32], pattern),
            ("re-enrollment.key", vec![0x41; 64], pattern),
            ("subject-digest.key", b"abcd".repeat(8), pattern),
            ("re-enrollment.key", b"changeme".repeat(4), pattern),
            ("realms/admin/mac.key", seven, few),
        ] {
            let dir = secrets_dir();
            write_all(&dir);
            write_key(dir.join(file), content);
            assert_eq!(
                ServeKeys::load(&dir, &admin()).unwrap_err(),
                ServeError::Secret {
                    file: file.to_owned(),
                    reason,
                },
            );
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn a_key_file_others_can_read_or_a_link_refuses_to_load() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        for file in [
            "realms/admin/signing.pk8",
            "realms/admin/mac.key",
            "re-enrollment.key",
            "subject-digest.key",
        ] {
            let dir = secrets_dir();
            write_all(&dir);
            for mode in [0o644, 0o640, 0o604] {
                fs::set_permissions(dir.join(file), fs::Permissions::from_mode(mode)).unwrap();
                let err = ServeKeys::load(&dir, &admin()).unwrap_err();
                assert!(
                    matches!(&err, ServeError::Secret { file: named, reason }
                        if named == file && reason.contains("group or others")),
                    "{file} {mode:o}: {err}"
                );
            }
            fs::set_permissions(dir.join(file), fs::Permissions::from_mode(0o400)).unwrap();
            assert!(ServeKeys::load(&dir, &admin()).is_ok(), "{file}");

            // The same bytes behind a link are not the same file.
            let real = dir.join(format!("{}.real", file.replace('/', "-")));
            fs::rename(dir.join(file), &real).unwrap();
            symlink(&real, dir.join(file)).unwrap();
            let err = ServeKeys::load(&dir, &admin()).unwrap_err();
            assert!(
                matches!(&err, ServeError::Secret { file: named, reason }
                    if named == file && reason.contains("symbolic link")),
                "{file}: {err}"
            );
            fs::remove_dir_all(dir).unwrap();
        }

        // Nor is a secrets directory that is itself a link.
        let dir = secrets_dir();
        write_all(&dir);
        let alias = dir.with_extension("alias");
        symlink(&dir, &alias).unwrap();
        assert!(ServeKeys::load(&alias, &admin()).is_err());
        assert!(ServeKeys::load(&dir, &admin()).is_ok());
        fs::remove_file(alias).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
