//! From what the environment asks for to the parts [`super::build_services_with`] assembles:
//! the portal, the external identity providers behind it, and the operations of the admin API.
//!
//! Each is off unless its own switch is `true`, and one that is on and not completely and
//! consistently configured keeps the server from starting.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use sso_crypto::{MasterKek, SecretBytes, SigningKey};
use sso_domain::{CountryCode, RealmId, RedirectUriValidator};
use sso_federation::XmlSignatureVerifier;
use sso_oidc::{BackchannelLogoutDispatcher, OidcState, RealmKeys};
use sso_policy::model::{MfaPolicy, RealmConfig, RealmKind};
use sso_webauthn::{ReEnrollmentKey, RecoveryService};

use super::admin::{AdminState, ENV_ADMIN_LISTEN_ADDR};
use super::db_keys::DbKeys;
use super::federation_broker::{
    self, FederationBrokerConfig, FederationBrokerRuntime, HttpsBrokerHttp,
};
use super::ops_runtime::{
    AuditWebhook, ENV_DIRECT_SETUP_ENABLED, ENV_JWKS_ROTATION_ENABLED, OpsAdminRuntime, OpsParts,
    OpsRuntimeConfig, RotatingKeys, assert_apply_role,
};
use super::portal_oidc::{
    ENV_PORTAL_ENABLED, HttpsLogoutTransport, PortalOidcConfig, PortalOidcParts, PortalOidcRuntime,
    PostLogoutRedirectUris,
};
use super::shared_state::SharedState;
use super::{Pools, ServeError, ServeSettings, VerifiedConfig, read_hmac_key};
use crate::db::DatabaseUrl;
use crate::portal::{PortalConfig, RealmPortal, SignupMode, strict};

/// Who may sign up, by realm: a JSON object of `"closed"`, `"invite_only"` or `"open"`. A
/// realm it does not name is closed.
pub const ENV_PORTAL_SIGNUP_MODES: &str = "RUSTSSO_PORTAL_SIGNUP_MODES";
/// The post-logout redirect URIs, by client id: a JSON object of lists of `https://` URIs. A
/// client it does not name can have the browser sent nowhere after a logout.
pub const ENV_PORTAL_POST_LOGOUT_URIS: &str = "RUSTSSO_PORTAL_POST_LOGOUT_URIS";
/// `subjects.home_region` of an account created at sign-up: `KR`, `JP`, `EU` or `US`. Needed
/// as soon as one realm is not closed; there is no default to be wrong about.
pub const ENV_PORTAL_HOME_REGION: &str = "RUSTSSO_PORTAL_HOME_REGION";
/// `subjects.declared_country` of such an account, ISO 3166-1 alpha-2. Needed likewise.
pub const ENV_PORTAL_DECLARED_COUNTRY: &str = "RUSTSSO_PORTAL_DECLARED_COUNTRY";
/// Environment variable of the database URL of the configuration-apply role.
pub const ENV_APPLY_DATABASE_URL: &str = "RUSTSSO_APPLY_DATABASE_URL";

/// File of the key the per-subject PII keys are wrapped with, in the secrets directory:
/// exactly 32 random bytes. Without it no stored e-mail address can be read again.
pub const PII_KEK_FILE: &str = "pii-kek.key";
/// File of the key of `identities.email_hash`, in the secrets directory: at least 32 bytes.
pub const EMAIL_HASH_KEY_FILE: &str = "email-hash.key";

/// The portal a deployment asks for, with its keys.
pub struct PortalSettings {
    config: PortalOidcConfig,
    post_logout_uris: BTreeMap<String, Vec<String>>,
    /// `home_region` and `declared_country` of an account created here.
    home: Option<(String, String)>,
    pii_kek: MasterKek,
    email_hash_key: SecretBytes,
}

pub(super) fn json_object<T: serde::de::DeserializeOwned>(
    name: &'static str,
    text: Option<String>,
    shape: &'static str,
) -> Result<BTreeMap<String, T>, ServeError> {
    let Some(text) = text else {
        return Ok(BTreeMap::new());
    };
    strict(text.as_bytes()).map_err(|_| ServeError::InvalidSetting(name, shape))
}

impl PortalSettings {
    /// The settings in the environment, with the keys [`PII_KEK_FILE`] and
    /// [`EMAIL_HASH_KEY_FILE`] of `secrets_dir`. `None` unless [`ENV_PORTAL_ENABLED`] is
    /// `true`; nothing else is looked at then.
    ///
    /// # Errors
    ///
    /// Those of [`PortalOidcConfig::resolve`]; [`ServeError::InvalidSetting`] for a sign-up
    /// mode or a post-logout redirect URI that is none; [`ServeError::MissingSetting`] if
    /// somebody may sign up and the region or country of the account is not set;
    /// [`ServeError::Secret`] for a key that is missing or unusable.
    pub fn from_env(secrets_dir: &Path) -> Result<Option<Self>, ServeError> {
        Self::resolve(|name| std::env::var(name).ok(), secrets_dir)
    }

    fn resolve(
        var: impl Fn(&'static str) -> Option<String>,
        secrets_dir: &Path,
    ) -> Result<Option<Self>, ServeError> {
        let var = |name| var(name).filter(|value| !value.is_empty());
        let Some(mut config) = PortalOidcConfig::resolve(var)? else {
            return Ok(None);
        };
        config.signup_modes = json_object(
            ENV_PORTAL_SIGNUP_MODES,
            var(ENV_PORTAL_SIGNUP_MODES),
            "it must be a JSON object of closed, invite_only or open by realm",
        )?;
        let post_logout_uris: BTreeMap<String, Vec<String>> = json_object(
            ENV_PORTAL_POST_LOGOUT_URIS,
            var(ENV_PORTAL_POST_LOGOUT_URIS),
            "it must be a JSON object of lists of URIs by client id",
        )?;
        let usable = |uri: &String| {
            let https = uri.starts_with("https://") || config.loopback_dev;
            https && RedirectUriValidator::validate_shape(uri).is_ok()
        };
        if !post_logout_uris.values().flatten().all(usable) {
            let reason = "a URI is not an exact https:// URI";
            return Err(ServeError::InvalidSetting(
                ENV_PORTAL_POST_LOGOUT_URIS,
                reason,
            ));
        }

        let region = var(ENV_PORTAL_HOME_REGION);
        let country = var(ENV_PORTAL_DECLARED_COUNTRY);
        let regions = ["KR", "JP", "EU", "US"];
        if region.as_deref().is_some_and(|at| !regions.contains(&at)) {
            let reason = "it must be KR, JP, EU or US";
            return Err(ServeError::InvalidSetting(ENV_PORTAL_HOME_REGION, reason));
        }
        if let Some(country) = &country
            && CountryCode::new(country.clone()).is_err()
        {
            let reason = "it must be an ISO 3166-1 alpha-2 code";
            return Err(ServeError::InvalidSetting(
                ENV_PORTAL_DECLARED_COUNTRY,
                reason,
            ));
        }
        let mut modes = config.signup_modes.values();
        let home = if modes.any(|mode| *mode != SignupMode::Closed) {
            let missing = ServeError::MissingSetting;
            let region = region.ok_or(missing(ENV_PORTAL_HOME_REGION))?;
            Some((region, country.ok_or(missing(ENV_PORTAL_DECLARED_COUNTRY))?))
        } else {
            None
        };

        let kek = read_hmac_key(secrets_dir, PII_KEK_FILE)?;
        let pii_kek = MasterKek::from_bytes(kek.expose()).map_err(|_| ServeError::Secret {
            file: PII_KEK_FILE.to_owned(),
            reason: "the key is not exactly 32 bytes",
        })?;
        Ok(Some(Self {
            config,
            post_logout_uris,
            home,
            pii_kek,
            email_hash_key: read_hmac_key(secrets_dir, EMAIL_HASH_KEY_FILE)?,
        }))
    }

    /// The registered URIs by realm and client, each client being one `config` declares in a
    /// realm of `realms`.
    fn post_logout_uris(
        &self,
        config: &VerifiedConfig,
        realms: &BTreeMap<String, RealmPortal>,
    ) -> Result<PostLogoutRedirectUris, ServeError> {
        let registered = self.post_logout_uris.iter().map(|(client, uris)| {
            let app = config.bundle().apps.get(client);
            let app = app.filter(|app| realms.contains_key(&app.realm));
            let unknown = "it names a client the configuration does not declare in a portal realm";
            let unknown = ServeError::InvalidSetting(ENV_PORTAL_POST_LOGOUT_URIS, unknown);
            let app = app.ok_or(unknown)?;
            Ok(((app.realm.clone(), client.clone()), uris.clone()))
        });
        registered.collect()
    }
}

/// The external identity providers a deployment asks for.
pub(super) fn external_idp_from_env() -> Result<Option<FederationBrokerConfig>, ServeError> {
    let config = FederationBrokerConfig::from_vars(|name| std::env::var_os(name))?;
    Ok(Some(config).filter(|config| config.enabled))
}

/// The operations of the admin API a deployment asks for.
#[derive(Debug)]
pub struct OpsSettings {
    /// What is turned on.
    pub config: OpsRuntimeConfig,
    /// The role an approved change is applied as, and the direct setup writes as. Needed with
    /// [`OpsRuntimeConfig::apply_enabled`] and [`OpsRuntimeConfig::direct_setup_enabled`].
    pub apply_url: Option<DatabaseUrl>,
}

impl OpsSettings {
    /// The settings in the environment; `None` if it turns nothing on.
    ///
    /// # Errors
    ///
    /// Those of [`OpsRuntimeConfig::from_env`]; [`ServeError::Database`] if applying or
    /// the direct setup is on and [`ENV_APPLY_DATABASE_URL`] is not set.
    pub fn from_env() -> Result<Option<Self>, ServeError> {
        let config = OpsRuntimeConfig::from_env()?;
        let writes = config.apply_enabled || config.direct_setup_enabled;
        if !(writes || config.jwks_rotation_enabled || config.webhook.is_some()) {
            return Ok(None);
        }
        let apply_url = if writes {
            let url = DatabaseUrl::from_env(ENV_APPLY_DATABASE_URL);
            Some(url.map_err(|err| ServeError::Database(ENV_APPLY_DATABASE_URL, err))?)
        } else {
            None
        };
        Ok(Some(Self { config, apply_url }))
    }
}

/// If `ops` rotates keys, a copy of the one the admin realm signs with, taken before the
/// provider is given it.
pub(super) fn key_to_rotate(
    ops: Option<&OpsSettings>,
    config: &VerifiedConfig,
    realms: &[(RealmId, RealmKeys)],
) -> Result<Option<SigningKey>, ServeError> {
    if !ops.is_some_and(|ops| ops.config.jwks_rotation_enabled) {
        return Ok(None);
    }
    let admin = |realm: &str| {
        let realm = config.bundle().realms.get(realm);
        realm.is_some_and(|realm| realm.kind == RealmKind::WorkforceAdmin)
    };
    let mut keys = realms.iter().filter(|(realm, _)| admin(realm.as_str()));
    let key = keys
        .next()
        .and_then(|(_, keys)| keys.logout_signing.as_ref());
    let copy = key.and_then(|key| {
        SigningKey::from_pkcs8_der(key.kid(), key.algorithm(), key.expose_pkcs8_der()).ok()
    });
    copy.map(Some).ok_or(ServeError::InvalidSetting(
        ENV_JWKS_ROTATION_ENABLED,
        "the admin realm has no signing key to rotate",
    ))
}

/// The operations `ops` turns on for the operators of `admin`, and `admin` telling the
/// webhook, if there is one, of its own audit events. No operation, no routes.
pub(super) async fn build_ops(
    ops: Option<OpsSettings>,
    admin: Option<AdminState>,
    settings: &ServeSettings,
    pools: &Pools,
    keys: Option<(SigningKey, OidcState)>,
    shared_keys: Option<DbKeys>,
) -> Result<
    (
        Option<AdminState>,
        Option<OpsAdminRuntime>,
        Option<RotatingKeys>,
    ),
    ServeError,
> {
    let Some(ops) = ops else {
        return Ok((admin, None, None));
    };
    // Every route of theirs, and every event the webhook is told of, is the admin API's.
    let admin = admin.ok_or(ServeError::MissingSetting(ENV_ADMIN_LISTEN_ADDR))?;
    let webhook: Option<AuditWebhook> = ops.config.spawn_webhook()?;
    let mut admin = admin.with_webhook(webhook.clone());
    let direct = ops.config.direct_setup_enabled;
    let writes = ops.config.apply_enabled || direct;
    let apply = match ops.apply_url.filter(|_| writes) {
        Some(url) => {
            let pool = url.connect(4).await;
            Some(pool.map_err(|err| ServeError::Database(ENV_APPLY_DATABASE_URL, err))?)
        }
        None => None,
    };
    if direct {
        let missing = ServeError::MissingSetting(ENV_APPLY_DATABASE_URL);
        let pool = apply.clone().ok_or(missing)?;
        let judged = assert_apply_role(&pool).await;
        judged.map_err(|err| match err {
            ServeError::InvalidSetting(_, reason) => {
                ServeError::InvalidSetting(ENV_DIRECT_SETUP_ENABLED, reason)
            }
            err => err,
        })?;
        admin = admin.with_direct_setup(pool);
    }
    if !(ops.config.apply_enabled || ops.config.jwks_rotation_enabled) {
        return Ok((Some(admin), None, None));
    }
    let keys = keys.map(|(key, provider)| RotatingKeys::new(admin.realm(), key, provider));
    let keys = keys.transpose()?.map(|keys| keys.with_shared(shared_keys));
    let parts = OpsParts {
        realm_admin: pools.realm_admin.clone(),
        apply,
        config_dir: settings.config_dir.clone(),
        keys: keys.clone(),
        webhook,
    };
    let runtime = OpsAdminRuntime::new(&ops.config, &admin, parts).await?;
    Ok((Some(admin), Some(runtime), keys))
}

/// What the portal and the broker are built on, besides their settings.
pub(super) struct PortalHost<'a> {
    pub settings: &'a ServeSettings,
    pub config: &'a VerifiedConfig,
    pub pools: &'a Pools,
    pub oidc: &'a OidcState,
    pub re_enrollment: &'a ReEnrollmentKey,
    pub shared: Option<&'a SharedState>,
}

type Portal = (PortalOidcRuntime, Option<FederationBrokerRuntime>);

impl PortalHost<'_> {
    /// The portal of every `ecosystem` realm, offering the providers of `external`. The
    /// workforce realm is not one of them: its operators manage their credentials on the
    /// private listener only.
    pub(super) fn build(
        &self,
        portal: Option<PortalSettings>,
        external: Option<FederationBrokerConfig>,
        saml_verifier: Option<Arc<dyn XmlSignatureVerifier>>,
    ) -> Result<Option<Portal>, ServeError> {
        let Some(mut portal) = portal else {
            // A session of the broker is a session of the portal, and useless without it.
            return match external {
                Some(_) => Err(ServeError::MissingSetting(ENV_PORTAL_ENABLED)),
                None => Ok(None),
            };
        };
        let declared = self.config.bundle().realms.values();
        let served = declared.filter(|realm| realm.kind == RealmKind::Ecosystem);
        let (home_region, declared_country) = portal.home.take().unwrap_or_default();
        let mut realms: BTreeMap<String, RealmPortal> = served
            .map(|realm| {
                let settings = RealmPortal {
                    display_name: realm.realm_id.clone(),
                    signup_mode: SignupMode::Closed,
                    external_idps: Vec::new(),
                    home_region: home_region.clone(),
                    declared_country: declared_country.clone(),
                };
                (realm.realm_id.clone(), settings)
            })
            .collect();
        if realms.is_empty() {
            let reason = "the configuration declares no ecosystem realm to serve";
            return Err(ServeError::InvalidSetting(ENV_PORTAL_ENABLED, reason));
        }
        let mut modes = portal.config.signup_modes.keys();
        if modes.any(|realm| !realms.contains_key(realm)) {
            let reason = "it names a realm that is not an ecosystem realm of the configuration";
            return Err(ServeError::InvalidSetting(ENV_PORTAL_SIGNUP_MODES, reason));
        }
        let broker = external
            .map(|external| self.broker(external, &portal, saml_verifier))
            .transpose()?;
        if let Some(broker) = &broker {
            for (realm, settings) in &mut realms {
                settings.external_idps = broker.external_idps(realm);
            }
        }

        let post_logout_redirect_uris = portal.post_logout_uris(self.config, &realms)?;
        let (app, realm_admin) = (self.pools.app.clone(), self.pools.realm_admin.clone());
        let (hours, key) = (
            self.settings.recovery_cooldown_hours,
            self.re_enrollment.clone(),
        );
        let recovery = RecoveryService::new(app.clone(), realm_admin, hours, key.clone());
        let parts = PortalOidcParts {
            portal: PortalConfig {
                portal_origin: String::new(),
                rp_id: self.settings.rp_id.clone(),
                loopback_dev: false,
                realms,
                pii_kek: portal.pii_kek,
                email_hash_key: portal.email_hash_key,
                re_enrollment_key: key,
                recovery: recovery.map_err(|_| ServeError::Component("sso-webauthn"))?,
                totp: None,
                consent: None,
            },
            oidc: self.oidc.clone(),
            pool: app,
            post_logout_redirect_uris,
            dispatcher: BackchannelLogoutDispatcher::new(Arc::new(HttpsLogoutTransport::new()?)),
            shared: self.shared.cloned(),
        };
        let runtime = PortalOidcRuntime::new(&portal.config, parts)?;
        Ok(Some((runtime, broker)))
    }

    fn broker(
        &self,
        external: FederationBrokerConfig,
        portal: &PortalSettings,
        saml_verifier: Option<Arc<dyn XmlSignatureVerifier>>,
    ) -> Result<FederationBrokerRuntime, ServeError> {
        if external.callback_base_origin != portal.config.portal_origin {
            // The session cookie the broker sets belongs to the origin it is set on.
            let reason = "it is not the origin of the portal (RUSTSSO_PORTAL_ORIGIN)";
            return Err(ServeError::InvalidSetting(
                federation_broker::ENV_ORIGIN,
                reason,
            ));
        }
        let signs_in = |realm: &RealmConfig| {
            realm.kind == RealmKind::Ecosystem && realm.mfa_policy == MfaPolicy::OptionalStepUp
        };
        let realms = &self.config.bundle().realms;
        let mut named = external.providers.keys().map(|(realm, _)| realm);
        if !named.all(|realm| realms.get(realm).is_some_and(signs_in)) {
            let reason = "a provider is not of an ecosystem realm with mfa_policy optional_step_up";
            return Err(ServeError::InvalidSetting(
                federation_broker::ENV_CONFIG_PATH,
                reason,
            ));
        }
        let broker = FederationBrokerRuntime::new(
            external,
            self.pools.app.clone(),
            &portal.email_hash_key,
            saml_verifier,
            HttpsBrokerHttp::new()?,
        )?;
        Ok(match self.shared {
            Some(shared) => broker.with_shared_state(shared),
            None => broker,
        })
    }
}
