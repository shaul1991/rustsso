//! What v1.2 and v1.3 add to the server, each off unless its switch is `true`:
//!
//! | switch | what it adds |
//! |---|---|
//! | [`ENV_MCP_OAUTH_ENABLED`] | `/oauth2/par`, resource indicators, `DPoP`; the device flow and `/.well-known/oauth-protected-resource` where configured |
//! | [`ENV_FORWARD_AUTH_ENABLED`] | `GET /api/authz/forward-auth` ([`super::forward_auth`]) |
//! | [`ENV_RATE_LIMIT_ENABLED`] | `429` on both listeners ([`super::rate_limit`]) |
//! | [`ENV_HA_PG_STORE_ENABLED`] | short-lived state, counters and, with [`ENV_SIGNING_KEY_ENCRYPTION_KEY`], signing keys in PostgreSQL ([`super::shared_state`], [`super::db_keys`]) |
//! | [`ENV_SSF_ENABLED`] | the Shared Signals transmitter ([`super::ssf`]) |
//! | [`ENV_SCIM_ENABLED`] | SCIM 2.0 users and groups ([`super::scim`]) |
//!
//! One that is on and not completely configured keeps the server from starting. A setting
//! whose switch is off is not looked at.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path as FsPath;
use std::sync::Arc;

use axum::Router;
use axum::middleware::from_fn_with_state;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, extract::Path};
use serde::Deserialize;
use sso_crypto::MasterKek;
use sso_domain::{RealmId, Scope};
use sso_oidc::{DelegationLimits, OidcConfig, OidcState, RealmKeys};
use sso_policy::model::RealmKind;
use tokio::task::JoinSet;
use webauthn_rs::prelude::Url;

use super::db_keys::{DbKeys, ENV_SIGNING_KEY_ENCRYPTION_KEY};
use super::forward_auth::{
    ForwardAuthConfig, ForwardAuthPolicy, ForwardAuthState, TargetHeaders,
    build_forward_auth_router,
};
use super::ops_runtime::{HttpsWebhookTransport, RotatingKeys};
use super::portal_oidc::{ENV_PORTAL_ENABLED, PortalOidcRuntime, build_device_router, key32};
use super::rate_limit::{
    MemoryRateLimitStore, NameDigest, RateLimitConfig, RateLimitStore, RateLimiter, enforce,
};
use super::scim::{
    ENV_SCIM_CONFIG_PATH, ENV_SCIM_ENABLED, ScimClient, build_scim_router, load_clients,
};
use super::shared_state::{ENV_HA_PG_STORE_ENABLED, SharedRateLimits, SharedState};
use super::ssf::{ENV_SSF_CONFIG_PATH, ENV_SSF_ENABLED, SsfRuntime, Stream, load_streams};
use super::{
    MAX_ACCESS_TTL, Pools, SUBJECT_DIGEST_KEY_FILE, ServeError, ServeSettings, VerifiedConfig,
    keyfile, observe, read_hmac_key, wiring,
};

/// Set to `true`, turns on what an MCP client needs of its authorization server.
pub const ENV_MCP_OAUTH_ENABLED: &str = "RUSTSSO_MCP_OAUTH_ENABLED";
/// The page where a user enters the code of a device: an `https://` URL on the origin of the
/// portal, which has to be on. The page is the operator's; what it calls is
/// `/auth/v1/realms/{realm}/device`. Without it there is no device flow.
pub const ENV_DEVICE_VERIFICATION_URI: &str = "RUSTSSO_DEVICE_VERIFICATION_URI";
/// The API whose RFC 9728 metadata a realm serves: a JSON object by realm of `resource` and
/// `scopes`.
pub const ENV_PROTECTED_RESOURCES: &str = "RUSTSSO_PROTECTED_RESOURCES";
/// Set to `true`, turns on the forward-auth gateway. Needs the portal.
pub const ENV_FORWARD_AUTH_ENABLED: &str = "RUSTSSO_FORWARD_AUTH_ENABLED";
/// Path of its rules, a JSON file with mode `0600` or `0400`; see [`ForwardAuthFile`].
pub const ENV_FORWARD_AUTH_CONFIG_PATH: &str = "RUSTSSO_FORWARD_AUTH_CONFIG_PATH";
/// Set to `true`, limits how often a client may ask.
pub const ENV_RATE_LIMIT_ENABLED: &str = "RUSTSSO_RATE_LIMIT_ENABLED";
/// A [`RateLimitConfig`] as JSON: other limits than the defaults, and the proxies whose
/// `X-Forwarded-For` is believed. Behind a proxy that is not named, all clients are one.
pub const ENV_RATE_LIMIT_CONFIG: &str = "RUSTSSO_RATE_LIMIT_CONFIG";

/// The rules of the forward-auth gateway:
///
/// ```json
/// {"default_realm": "eco", "allowed_redirect_hosts": ["account.example.com"],
///  "target_headers": "forwarded", "remote_email": false,
///  "rules": [{"host": "account.example.com", "path_prefix": "/wiki", "access": "one_factor"}]}
/// ```
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardAuthFile {
    default_realm: String,
    allowed_redirect_hosts: BTreeSet<String>,
    #[serde(default)]
    target_headers: TargetHeaders,
    /// Send `Remote-Email`, from the vault.
    #[serde(default)]
    remote_email: bool,
    rules: Vec<super::forward_auth::AccessRule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtectedResource {
    resource: String,
    #[serde(default)]
    scopes: Vec<String>,
}

#[derive(Default)]
struct Mcp {
    device_verification_uri: Option<String>,
    resources: BTreeMap<String, ProtectedResource>,
}

struct Ha {
    digest: NameDigest,
    signing_key_encryption_key: Option<[u8; 32]>,
}

/// What a deployment turns on. The default is nothing.
#[derive(Default)]
pub struct PlatformSettings {
    mcp: Option<Mcp>,
    /// With the key of the vault if the rules ask for an address.
    forward_auth: Option<(ForwardAuthFile, Option<MasterKek>)>,
    rate_limit: Option<(RateLimitConfig, NameDigest)>,
    ha: Option<Ha>,
    ssf: Option<Vec<Stream>>,
    scim: Option<Vec<ScimClient>>,
}

/// Only what is on.
impl std::fmt::Debug for PlatformSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlatformSettings")
            .field("mcp", &self.mcp.is_some())
            .field("forward_auth", &self.forward_auth.is_some())
            .field("rate_limit", &self.rate_limit.is_some())
            .field("ha", &self.ha.is_some())
            .field("ssf", &self.ssf.is_some())
            .field("scim", &self.scim.is_some())
            .finish()
    }
}

/// `text` as the URL of a page a browser can be sent to.
fn is_page(text: &str) -> bool {
    Url::parse(text).is_ok_and(|url| {
        let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        let scheme = url.scheme() == "https" || url.scheme() == "http" && loopback;
        scheme && url.fragment().is_none() && url.username().is_empty() && url.password().is_none()
    })
}

impl PlatformSettings {
    /// The settings `var` gives, by the name of the environment variable, for a server of
    /// `realms` with the keys of `secrets_dir`.
    ///
    /// # Errors
    /// [`ServeError::MissingSetting`], [`ServeError::InvalidSetting`] or
    /// [`ServeError::Secret`] for what is on and cannot be used.
    pub fn resolve(
        var: impl Fn(&'static str) -> Option<String>,
        realms: &BTreeSet<String>,
        secrets_dir: &FsPath,
    ) -> Result<Self, ServeError> {
        let var = |name| var(name).filter(|value| !value.is_empty());
        let on = |name| match var(name).as_deref() {
            None | Some("false") => Ok(false),
            Some("true") => Ok(true),
            Some(_) => Err(ServeError::InvalidSetting(name, "it must be true or false")),
        };
        let needed = |name| var(name).ok_or(ServeError::MissingSetting(name));
        let invalid = ServeError::InvalidSetting;
        // A key every instance has.
        let digest = || {
            let key = read_hmac_key(secrets_dir, SUBJECT_DIGEST_KEY_FILE)?;
            Ok::<_, ServeError>(NameDigest::new(&key))
        };
        let mut settings = Self::default();
        if on(ENV_MCP_OAUTH_ENABLED)? {
            let device_verification_uri = var(ENV_DEVICE_VERIFICATION_URI);
            if !device_verification_uri.iter().all(|uri| is_page(uri)) {
                let reason = "it must be an https:// URL";
                return Err(invalid(ENV_DEVICE_VERIFICATION_URI, reason));
            }
            let resources: BTreeMap<String, ProtectedResource> = wiring::json_object(
                ENV_PROTECTED_RESOURCES,
                var(ENV_PROTECTED_RESOURCES),
                "it must be a JSON object of resource and scopes by realm",
            )?;
            if !resources.keys().all(|realm| realms.contains(realm)) {
                let reason = "it names a realm the configuration does not declare";
                return Err(invalid(ENV_PROTECTED_RESOURCES, reason));
            }
            settings.mcp = Some(Mcp {
                device_verification_uri,
                resources,
            });
        }
        if on(ENV_FORWARD_AUTH_ENABLED)? {
            let refused = |reason| invalid(ENV_FORWARD_AUTH_CONFIG_PATH, reason);
            let path = needed(ENV_FORWARD_AUTH_CONFIG_PATH)?;
            let raw = keyfile::read_config(FsPath::new(&path)).map_err(refused)?;
            let file: ForwardAuthFile = serde_json::from_slice(&raw)
                .map_err(|_| refused("it is not a JSON object of the documented shape"))?;
            if file.rules.is_empty() {
                return Err(refused("it has no rule"));
            }
            let kek = file.remote_email.then(|| {
                let key = read_hmac_key(secrets_dir, wiring::PII_KEK_FILE)?;
                MasterKek::from_bytes(key.expose()).map_err(|_| ServeError::Secret {
                    file: wiring::PII_KEK_FILE.to_owned(),
                    reason: "the key is not exactly 32 bytes",
                })
            });
            settings.forward_auth = Some((file, kek.transpose()?));
        }
        if on(ENV_RATE_LIMIT_ENABLED)? {
            let text = var(ENV_RATE_LIMIT_CONFIG).unwrap_or_else(|| "{}".to_owned());
            let config = crate::portal::strict(text.as_bytes()).map_err(|_| {
                invalid(
                    ENV_RATE_LIMIT_CONFIG,
                    "it must be a JSON object of limits and trusted_proxies",
                )
            })?;
            settings.rate_limit = Some((config, digest()?));
        }
        let key = var(ENV_SIGNING_KEY_ENCRYPTION_KEY);
        if on(ENV_HA_PG_STORE_ENABLED)? {
            let key = key.map(|text| {
                let key = key32(&text).ok_or("it must be 32 random bytes in base64url or hex")?;
                keyfile::weakness(&key).map_or(Ok(key), Err)
            });
            let key = key.transpose();
            settings.ha = Some(Ha {
                digest: digest()?,
                signing_key_encryption_key: key
                    .map_err(|reason| invalid(ENV_SIGNING_KEY_ENCRYPTION_KEY, reason))?,
            });
        } else if key.is_some() {
            // Somebody believes that the keys are in the database.
            return Err(ServeError::MissingSetting(ENV_HA_PG_STORE_ENABLED));
        }
        if on(ENV_SSF_ENABLED)? {
            settings.ssf = Some(load_streams(&needed(ENV_SSF_CONFIG_PATH)?)?);
        }
        if on(ENV_SCIM_ENABLED)? {
            let path = needed(ENV_SCIM_CONFIG_PATH)?;
            settings.scim = Some(load_clients(&path, |realm| realms.contains(realm))?);
        }
        Ok(settings)
    }

    /// Makes `oidc` the provider these settings ask for, on state every instance shares if
    /// they ask for that, with `keys` replaced by those in the database if they are there.
    pub(super) async fn share(
        &self,
        pools: &Pools,
        config: &VerifiedConfig,
        oidc: &mut OidcConfig,
        keys: &mut [(RealmId, RealmKeys)],
    ) -> Result<Shared, ServeError> {
        if let Some(mcp) = &self.mcp {
            let page = &mcp.device_verification_uri;
            oidc.device_verification_uri.clone_from(page);
        } else {
            oidc.extensions = false;
            // As before the extensions: a delegated token lives as long as any other.
            oidc.delegation = DelegationLimits {
                max_delegated_ttl: MAX_ACCESS_TTL,
                ..DelegationLimits::default()
            };
        }
        let Some(ha) = &self.ha else {
            return Ok(Shared::default());
        };
        SharedState::check(&pools.app, &config.realms()).await?;
        let state = SharedState::new(&pools.app, ha.digest.clone());
        let store = Arc::new(state.clone());
        oidc.pushed_request_store = Some(store.clone());
        oidc.code_store = Some(store.clone());
        oidc.device_store = Some(store.clone());
        oidc.dpop_replay_store = Some(store);
        let keys_in_db = ha.signing_key_encryption_key;
        let db_keys = keys_in_db.map(|key| DbKeys::new(pools.app.clone(), key));
        if let Some(db_keys) = &db_keys {
            db_keys.adopt(keys).await?;
        }
        Ok(Shared {
            state: Some(state),
            db_keys,
        })
    }
}

/// What the instances share.
#[derive(Default)]
pub(super) struct Shared {
    pub state: Option<SharedState>,
    pub db_keys: Option<DbKeys>,
}

/// Background tasks that end when the server does.
#[derive(Debug, Clone)]
struct Tasks {
    /// Aborted when the last clone goes.
    _running: Arc<JoinSet<()>>,
}

/// The additional routes, layers and tasks. By default there are none.
#[derive(Debug, Clone, Default)]
pub struct Platform {
    routes: Router,
    limiter: Option<RateLimiter>,
    tasks: Option<Tasks>,
}

/// What the additions are built on.
pub(super) struct Host<'a> {
    pub settings: &'a ServeSettings,
    pub config: &'a VerifiedConfig,
    pub pools: &'a Pools,
    pub oidc: &'a OidcState,
    pub portal: Option<&'a PortalOidcRuntime>,
    pub rotating: Option<RotatingKeys>,
}

/// The limited routes that are not there: `mcp` is whether the device flow is on, `None` if
/// all of the extensions are off.
const fn absent_routes(mcp: Option<bool>) -> &'static [&'static str] {
    match mcp {
        None => &["oauth2/par", "oauth2/device_authorization", "device"],
        Some(false) => &["oauth2/device_authorization", "device"],
        Some(true) => &[],
    }
}

impl Host<'_> {
    pub(super) fn build(
        self,
        wanted: PlatformSettings,
        shared: Shared,
    ) -> Result<Platform, ServeError> {
        let (mut routes, mut tasks) = (Router::new(), JoinSet::new());
        let app = &self.pools.app;
        let wanted_mcp = (wanted.mcp.as_ref()).map(|mcp| mcp.device_verification_uri.is_some());
        if let Some(mcp) = wanted.mcp {
            routes = routes.merge(self.mcp(mcp)?);
        }
        if let Some((file, kek)) = wanted.forward_auth {
            routes = routes.merge(self.forward_auth(file, kek)?);
        }
        if let Some(streams) = wanted.ssf {
            let ssf = SsfRuntime::new(&streams, self.oidc.clone())?;
            routes = routes.merge(ssf.router());
            let transport = HttpsWebhookTransport::new()?;
            let mut running = ssf.spawn(app.clone(), &transport);
            tasks.spawn(async move { while running.join_next().await.is_some() {} });
        }
        if let Some(clients) = wanted.scim {
            let base_url = &self.settings.base_url;
            routes = routes.merge(build_scim_router(clients, base_url, app.clone()));
        }
        let realms = self.config.realms();
        let absent = absent_routes(wanted_mcp);
        if wanted.rate_limit.is_none() {
            tracing::warn!(
                "no rate limit: set {ENV_RATE_LIMIT_ENABLED}=true, unless a proxy in front has one"
            );
        }
        let limiter = wanted.rate_limit.map(|(limits, digest)| {
            if limits.trusted_proxies.is_empty() {
                tracing::warn!(
                    "no trusted_proxies: behind a proxy, all clients share one rate limit"
                );
            }
            let anchor = realms.first().filter(|_| shared.state.is_some());
            let store: Arc<dyn RateLimitStore> = match anchor {
                Some(realm) => Arc::new(SharedRateLimits::new(app.clone(), realm.clone())),
                None => Arc::new(MemoryRateLimitStore::default()),
            };
            let limiter = RateLimiter::new(limits, store, digest);
            let limiter = limiter.map(|limiter| limiter.without(absent));
            limiter.map_err(|reason| ServeError::InvalidSetting(ENV_RATE_LIMIT_CONFIG, reason))
        });
        if let Some(state) = shared.state {
            tasks.spawn(state.prune(realms.clone()));
        }
        if let Some(keys) = shared.db_keys {
            let realms = realms.into_iter().collect();
            tasks.spawn(keys.follow(self.oidc.clone(), self.rotating, realms));
        }
        Ok(Platform {
            routes,
            limiter: limiter.transpose()?,
            tasks: (!tasks.is_empty()).then(|| Tasks {
                _running: Arc::new(tasks),
            }),
        })
    }

    fn mcp(&self, mcp: Mcp) -> Result<Router, ServeError> {
        let mut routes = Router::new();
        if let Some(page) = &mcp.device_verification_uri {
            // Nobody else can say who approves a device.
            let portal = self.portal;
            let portal = portal.ok_or(ServeError::MissingSetting(ENV_PORTAL_ENABLED))?;
            let origin = Url::parse(page).map(|url| url.origin().ascii_serialization());
            if origin.ok().as_deref() != Some(portal.origin().as_str()) {
                let reason = "it is not on the origin of the portal (RUSTSSO_PORTAL_ORIGIN)";
                return Err(ServeError::InvalidSetting(
                    ENV_DEVICE_VERIFICATION_URI,
                    reason,
                ));
            }
            routes = routes.merge(build_device_router(portal));
        }
        let mut documents = BTreeMap::new();
        for (realm, of) in mcp.resources {
            let refused = |reason| ServeError::InvalidSetting(ENV_PROTECTED_RESOURCES, reason);
            let scopes: Result<Vec<Scope>, _> = of.scopes.into_iter().map(Scope::new).collect();
            let scopes = scopes.map_err(|_| refused("a scope is none"))?;
            let document = self
                .oidc
                .protected_resource_metadata(&realm, &of.resource, &scopes)
                .map_err(|_| refused("a resource is not an https:// resource indicator"))?;
            documents.insert(realm, document);
        }
        if !documents.is_empty() {
            let documents = Arc::new(documents);
            let serve = async move |Path(realm): Path<String>| match documents.get(&realm) {
                Some(document) => Json(document).into_response(),
                None => observe::not_found().await.into_response(),
            };
            let path = "/realms/{realm}/.well-known/oauth-protected-resource";
            routes = routes.route(path, get(serve));
        }
        Ok(routes)
    }

    fn forward_auth(
        &self,
        file: ForwardAuthFile,
        pii_kek: Option<MasterKek>,
    ) -> Result<Router, ServeError> {
        // The session it judges is the portal's.
        let portal = self.portal;
        let portal = portal.ok_or(ServeError::MissingSetting(ENV_PORTAL_ENABLED))?;
        let declared = self.config.bundle().realms.values();
        let served = declared.filter(|realm| realm.kind == RealmKind::Ecosystem);
        let config = ForwardAuthConfig {
            portal_origin: portal.origin(),
            realms: served.map(|realm| realm.realm_id.clone()).collect(),
            default_realm: file.default_realm,
            allowed_redirect_hosts: file.allowed_redirect_hosts,
            target_headers: file.target_headers,
            policy: ForwardAuthPolicy { rules: file.rules },
            pii_kek,
        };
        let state = ForwardAuthState::new(config, self.pools.app.clone());
        let state = state.map_err(|err| {
            ServeError::InvalidSetting(ENV_FORWARD_AUTH_CONFIG_PATH, err.reason())
        })?;
        Ok(build_forward_auth_router(state))
    }
}

impl Platform {
    /// The additional routes of the public listener.
    pub(super) fn routes(&self) -> Router {
        self.routes.clone()
    }

    /// `router` with the rate limit in front of it, if there is one. The server must record
    /// the address of its peers.
    pub(super) fn limited(&self, router: Router) -> Router {
        match &self.limiter {
            Some(limiter) => router.layer(from_fn_with_state(limiter.clone(), enforce)),
            None => router,
        }
    }

    /// `router`, which keeps the background tasks running for as long as it lives.
    pub(super) fn attached(&self, router: Router) -> Router {
        match self.tasks.clone() {
            Some(tasks) => router.layer(axum::Extension(tasks)),
            None => router,
        }
    }
}
