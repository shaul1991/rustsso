//! Onboarding of a new service: generates and checks configuration documents, checks a
//! discovery document, and holds the guide an agent follows.
//!
//! Everything here is a function of its arguments. Nothing opens a file, a socket or a
//! database connection, and nothing writes: the YAML goes back to the caller, and people
//! review, approve and execute the change it makes.

mod discovery;
mod guide;
mod validate;

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sso_domain::{Audience, CountryCode, RedirectUriValidator, RegionCode, Scope};
use sso_policy::model::{
    AppConfig, AppTier, AuthzConfig, CrossRegionAccess, LegacyMigration, MfaPolicy, OidcConfig,
    PkceMethod, RealmConfig, RealmKind, RegionPolicy, SCHEMA_VERSION, TokenExchange,
    VerificationRequirement,
};
use sso_policy::{ConfigBundle, PolicyEvaluator, Violation};

use crate::Error;

pub(crate) use discovery::check_discovery;
pub use discovery::{CheckDiscoveryParams, DiscoveryCheck, DiscoveryReport};
pub use guide::ConnectNewServiceParams;
pub(crate) use guide::{connect_new_service, read_resource, resources};
pub(crate) use validate::validate;
pub use validate::{DocumentError, ValidateOnboardingParams, ValidationReport};

/// The id the Admin Console's pages to create a realm or a client have in their path.
const RESERVED_ID: &str = "new";
const MAX_REDIRECT_URIS: usize = 16;
const MAX_SCOPES: usize = 64;
const AUTH_METHODS: [&str; 5] = ["apple", "google", "kakao", "naver", "passkey"];
const HUMAN_STEPS: [&str; 5] = [
    "review_yaml",
    "commit_yaml",
    "approve_change",
    "execute_change",
    "verify_login",
];

/// What kind of application is connected. It selects defaults, notes and the snippet, and is
/// not part of the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AppType {
    /// A server-rendered application whose server redeems the code.
    Web,
    /// A browser application with a backend or proxy on its own origin.
    Spa,
    /// An API that accepts access tokens.
    Backend,
    /// An MCP client that acts for a signed-in person, on their machine.
    AiAgent,
}

impl AppType {
    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "web" => Self::Web,
            "spa" => Self::Spa,
            "backend" => Self::Backend,
            "ai_agent" => Self::AiAgent,
            _ => return None,
        })
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Spa => "spa",
            Self::Backend => "backend",
            Self::AiAgent => "ai_agent",
        }
    }
}

/// Arguments of `sso_generate_onboarding`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GenerateOnboardingParams {
    pub app_type: AppType,
    /// Ecosystem realm the app belongs to. Never `admin`.
    pub realm: String,
    /// Id of the app, which is also its OAuth client id.
    pub app_id: String,
    /// Public origin of the rustsso server, e.g. `https://auth.example.com`.
    pub issuer_base_url: String,
    /// Exact redirect URIs (at most 16). Only `backend` may leave this empty; `ai_agent` takes
    /// loopback `http://` URIs only.
    pub redirect_uris: Vec<String>,
    /// Scopes the app may request (1-64).
    pub allowed_scopes: Vec<String>,
    /// Data regions, e.g. `KR`, `EU`.
    pub supported_regions: Vec<String>,
    /// ISO 3166-1 alpha-2 codes of the countries people may sign up from.
    pub allowed_countries: Vec<String>,
    /// `aud` of the app's access tokens. Default `api:<app_id>`.
    #[serde(default)]
    pub audience: Option<String>,
    /// Any of `passkey`, `google`, `apple`, `kakao`, `naver`. Default `["passkey"]`.
    #[serde(default)]
    pub auth_methods: Option<Vec<String>>,
    /// Requirements by region. `EU` and `US` need an entry.
    #[serde(default)]
    pub verification_requirements: BTreeMap<String, VerificationRequirement>,
    /// Also generate the realm's document. Default `false`: the realm exists.
    #[serde(default)]
    pub new_realm: bool,
}

/// One configuration document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OnboardingFile {
    /// `realms/<id>.yaml` or `apps/<id>.yaml`.
    pub path: String,
    /// The YAML text.
    pub content: String,
}

/// Example code for the application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Snippet {
    pub language: &'static str,
    pub code: String,
}

/// What the application needs to know. There is no client secret, because there is none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Integration {
    pub issuer: String,
    pub discovery_url: String,
    pub client_id: String,
    pub token_endpoint_auth_method: &'static str,
    pub env: BTreeMap<&'static str, String>,
    pub snippet: Snippet,
}

/// Result of `sso_generate_onboarding`. While `valid` is `false` there are no files and there
/// is nothing to integrate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GeneratedOnboarding {
    pub valid: bool,
    pub files: Vec<OnboardingFile>,
    pub violations: Vec<Violation>,
    pub integration: Option<Integration>,
    pub human_steps: Vec<&'static str>,
    pub notes: Vec<&'static str>,
}

/// `^[a-z][a-z0-9_-]{0,max-1}$`
fn is_new_id(value: &str, max: usize) -> bool {
    value.len() <= max && value.starts_with(|c: char| c.is_ascii_lowercase()) && is_slug(value)
}

fn is_slug(value: &str) -> bool {
    value
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

fn check(ok: bool, message: &'static str) -> Result<(), Error> {
    ok.then_some(()).ok_or(Error::InvalidArgument(message))
}

fn check_app_id(app_id: &str) -> Result<(), Error> {
    check(
        is_new_id(app_id, 64) && app_id != RESERVED_ID,
        "app_id must match ^[a-z][a-z0-9_-]{0,63}$ and must not be new",
    )
}

fn check_realm(realm: &str) -> Result<(), Error> {
    check(
        is_new_id(realm, 63) && realm != "admin",
        "realm must match ^[a-z][a-z0-9_-]{0,62}$ and must not be admin",
    )
}

/// `https://host[:port]`, or `http://` on a loopback host, and nothing after it.
fn is_origin(url: &str) -> bool {
    RedirectUriValidator::validate_shape(url).is_ok()
        && url
            .split_once("://")
            .is_some_and(|(_, authority)| !authority.contains(['/', '?']))
}

fn check_issuer_base_url(url: &str) -> Result<(), Error> {
    check(
        is_origin(url),
        "issuer_base_url must be an https:// origin (http:// only on loopback) without a path",
    )
}

fn check_redirect_uri(app_type: AppType, uri: &str) -> Result<(), Error> {
    check(
        RedirectUriValidator::validate_shape(uri).is_ok(),
        "each redirect URI must be an exact https:// URI (http:// only on loopback) without \
         wildcard, fragment, user info or path traversal",
    )?;
    // Any other http:// URI has already been refused.
    check(
        app_type != AppType::AiAgent || uri.starts_with("http://"),
        "an ai_agent redirect URI must be http:// on a loopback host; use web for a hosted client",
    )
}

/// `*`, or `admin` as one segment.
fn is_privileged_scope(scope: &str) -> bool {
    scope.contains('*')
        || scope
            .split([':', '.', '/'])
            .any(|segment| segment.eq_ignore_ascii_case("admin"))
}

fn issuer(base_url: &str, realm: &str) -> String {
    format!("{base_url}/realms/{realm}")
}

/// The value rules of a new client. Each refusal names the argument and never repeats it.
fn check_params(params: &GenerateOnboardingParams) -> Result<(), Error> {
    check_app_id(&params.app_id)?;
    check_realm(&params.realm)?;
    check(
        !params.new_realm || params.realm != RESERVED_ID,
        "a new realm must not be called new",
    )?;
    check_issuer_base_url(&params.issuer_base_url)?;
    check(
        params.redirect_uris.len() <= MAX_REDIRECT_URIS,
        "at most 16 redirect_uris are allowed",
    )?;
    check(
        params.app_type == AppType::Backend || !params.redirect_uris.is_empty(),
        "redirect_uris may be empty only for app_type backend",
    )?;
    for uri in &params.redirect_uris {
        check_redirect_uri(params.app_type, uri)?;
    }
    check(
        (1..=MAX_SCOPES).contains(&params.allowed_scopes.len()),
        "allowed_scopes must hold 1 to 64 scopes",
    )?;
    check(
        params
            .allowed_scopes
            .iter()
            .all(|scope| Scope::new(scope.as_str()).is_ok() && !is_privileged_scope(scope)),
        "allowed_scopes must be OAuth scope tokens without a wildcard or an admin segment",
    )?;
    check(
        !params.supported_regions.is_empty()
            && params
                .supported_regions
                .iter()
                .chain(params.verification_requirements.keys())
                .all(|region| RegionCode::new(region.as_str()).is_ok()),
        "supported_regions and verification_requirements must name regions such as KR",
    )?;
    check(
        !params.allowed_countries.is_empty()
            && params
                .allowed_countries
                .iter()
                .all(|country| CountryCode::new(country.as_str()).is_ok()),
        "allowed_countries must be ISO 3166-1 alpha-2 codes",
    )?;
    check(
        params
            .audience
            .as_ref()
            .is_none_or(|audience| Audience::new(audience.as_str()).is_ok()),
        "audience is malformed",
    )?;
    check(
        params.auth_methods.as_ref().is_none_or(|methods| {
            !methods.is_empty() && methods.iter().all(|m| AUTH_METHODS.contains(&m.as_str()))
        }),
        "auth_methods must be one or more of passkey, google, apple, kakao, naver",
    )
}

/// What a new ecosystem realm starts as.
fn new_realm(realm_id: &str) -> RealmConfig {
    RealmConfig {
        schema_version: SCHEMA_VERSION,
        realm_id: realm_id.to_owned(),
        kind: RealmKind::Ecosystem,
        mfa_policy: MfaPolicy::OptionalStepUp,
        session_idle_sec: 1800,
        prevent_email_merge: true,
        allow_self_recovery: false,
        impersonation_max_sec: 900,
        sms_daily_cap: 0,
    }
}

fn new_app(params: &GenerateOnboardingParams) -> AppConfig {
    let set = |values: &[String]| values.iter().cloned().collect::<BTreeSet<_>>();
    AppConfig {
        schema_version: SCHEMA_VERSION,
        app_id: params.app_id.clone(),
        realm: params.realm.clone(),
        tier: AppTier::FirstParty,
        region_policy: RegionPolicy {
            supported_regions: set(&params.supported_regions),
            allowed_countries: set(&params.allowed_countries),
            cross_region_access: CrossRegionAccess::Deny,
        },
        auth_methods: params
            .auth_methods
            .as_deref()
            .map_or_else(|| BTreeSet::from(["passkey".to_owned()]), set),
        verification_requirements: params.verification_requirements.clone(),
        oidc: OidcConfig {
            pkce_required: true,
            pkce_method: PkceMethod::S256,
            audience: params
                .audience
                .clone()
                .unwrap_or_else(|| format!("api:{}", params.app_id)),
            access_token_ttl_sec: 300,
            refresh_token_rotation: true,
            redirect_uris: set(&params.redirect_uris),
            backchannel_logout_uri: None,
            allowed_scopes: set(&params.allowed_scopes),
            token_exchange: TokenExchange::default(),
            pairwise_sector: None,
            consent_required: true,
        },
        authz: AuthzConfig::default(),
        legacy_migration: LegacyMigration::default(),
    }
}

/// The document exactly as it is written everywhere else: no header and no comments.
fn yaml(document: &impl Serialize) -> Result<String, Error> {
    serde_yaml_ng::to_string(document)
        .map_err(|_| Error::InvalidArgument("the document cannot be written as YAML"))
}

/// Evaluates the guardrails. No document kind handled here has a lifetime, so no clock is read.
fn violations(evaluator: &PolicyEvaluator, bundle: &ConfigBundle) -> Result<Vec<Violation>, Error> {
    let report = evaluator
        .evaluate(bundle, 0)
        .map_err(|_| Error::InvalidArgument("the documents could not be evaluated"))?;
    let mut violations = report.violations;
    for violation in &mut violations {
        violation.reason = without_quoted_input(&violation.reason);
    }
    violations.dedup();
    Ok(violations)
}

/// A rule quotes the value it denied. The rule and the resource say enough; the value itself is
/// untrusted text of any length.
fn without_quoted_input(reason: &str) -> String {
    match (reason.find('"'), reason.rfind('"')) {
        (Some(first), Some(last)) if first < last => {
            format!("{}\"[value]\"{}", &reason[..first], &reason[last + 1..])
        }
        _ => reason.to_owned(),
    }
}

/// A string literal that is valid in both TypeScript and Python.
fn literal(value: &str) -> String {
    serde_json::Value::from(value).to_string()
}

fn snippet(app_type: AppType, app: &AppConfig) -> Snippet {
    let (language, template) = match app_type {
        AppType::Web => ("typescript", include_str!("onboarding/web.ts")),
        AppType::Spa => ("typescript", include_str!("onboarding/spa.ts")),
        AppType::Backend => ("python", include_str!("onboarding/backend.py")),
        AppType::AiAgent => ("python", include_str!("onboarding/ai_agent.py")),
    };
    let scopes: Vec<&str> = app.oidc.allowed_scopes.iter().map(String::as_str).collect();
    // Each template has one of the two placeholders.
    let code = if app_type == AppType::Backend {
        template.replace("__AUDIENCE__", &literal(&app.oidc.audience))
    } else {
        template.replace("__SCOPE__", &literal(&scopes.join(" ")))
    };
    Snippet { language, code }
}

fn integration(params: &GenerateOnboardingParams, app: &AppConfig) -> Integration {
    let issuer = issuer(&params.issuer_base_url, &params.realm);
    let mut env = BTreeMap::from([
        ("OIDC_ISSUER", issuer.clone()),
        ("OIDC_CLIENT_ID", params.app_id.clone()),
    ]);
    if let Some(uri) = params.redirect_uris.first() {
        env.insert("OIDC_REDIRECT_URI", uri.clone());
    }
    Integration {
        discovery_url: format!("{issuer}/.well-known/openid-configuration"),
        issuer,
        client_id: params.app_id.clone(),
        token_endpoint_auth_method: "none",
        env,
        snippet: snippet(params.app_type, app),
    }
}

fn notes(params: &GenerateOnboardingParams) -> Vec<&'static str> {
    let mut notes = vec![
        "This is a public client. It has no client secret, and the server would not check one; \
         PKCE S256 protects the authorization code.",
        "Nothing was written or changed. Add the files to the complete configuration bundle: a \
         resource missing from the bundle is planned as a deletion.",
        "Neither the server nor a sign-in was tested. The snippet is a starting point.",
    ];
    if params.new_realm {
        notes.push(
            "A new realm is not served until a person has created its signing.pk8 and mac.key and \
             restarted the server with it.",
        );
    } else {
        notes.push(
            "The realm was assumed to exist with the default ecosystem settings. Check the real \
             bundle with sso_plan_config.",
        );
        notes.push(
            "Only apps/<app_id>.yaml was generated. sso_validate_onboarding needs two documents in \
             its files array: that one, and the realms/<realm>.yaml the bundle already has.",
        );
    }
    match params.app_type {
        AppType::Web => {
            notes.push("Keep the tokens on the server; give the browser a session cookie.");
        }
        AppType::Spa => {
            notes.push("Do not put tokens in web storage.");
            notes.push(
                "The server sends no CORS headers, so a browser on another origin cannot read its \
                 token response. Send the token request through a backend or proxy on the origin \
                 of the app.",
            );
        }
        AppType::Backend => {
            notes.push(
                "Machine callers of this API need a non-human identity (NHI), which a person \
                 registers. This client cannot get a token by itself.",
            );
            notes.push(
                "Introspection needs a resource server credential, which a person registers in \
                 resource-servers.json. It is not a client secret and was not generated.",
            );
        }
        AppType::AiAgent => {
            notes.push(
                "This client lets an agent act for a person who signs in. An autonomous agent is \
                 not an OIDC client but a non-human identity (NHI): it uses client_credentials \
                 with private_key_jwt.",
            );
            notes.push(
                "A person registers the NHI and its public key (docs/quickstart.md, steps 3 and 4).",
            );
        }
    }
    if params.redirect_uris.is_empty() {
        notes.push("Without a redirect URI nobody can sign in through this client; it is an API audience only.");
    } else if !params.allowed_scopes.iter().any(|scope| scope == "openid") {
        notes.push(
            "allowed_scopes has no openid, so the server issues no ID token and an OpenID Connect \
             sign-in, including the one in a snippet, fails.",
        );
    }
    notes
}

/// Generates the documents and the integration data of one new client.
///
/// # Errors
///
/// [`Error::InvalidArgument`] for a value that no new client may have. What the guardrails
/// deny is a result with `valid: false`.
pub(crate) fn generate(
    evaluator: &PolicyEvaluator,
    params: &GenerateOnboardingParams,
) -> Result<GeneratedOnboarding, Error> {
    check_params(params)?;
    let (realm, app) = (new_realm(&params.realm), new_app(params));
    let mut files = Vec::new();
    if params.new_realm {
        files.push(OnboardingFile {
            path: format!("realms/{}.yaml", realm.realm_id),
            content: yaml(&realm)?,
        });
    }
    files.push(OnboardingFile {
        path: format!("apps/{}.yaml", app.app_id),
        content: yaml(&app)?,
    });

    let bundle = ConfigBundle {
        realms: BTreeMap::from([(realm.realm_id.clone(), realm)]),
        apps: BTreeMap::from([(app.app_id.clone(), app.clone())]),
        ..ConfigBundle::default()
    };
    if let Err(err) = bundle.validate() {
        return Err(Error::InvalidArgument(match err {
            sso_policy::Error::InvalidUsProfile { .. } => validate::US_PROFILE,
            _ => "the documents are inconsistent",
        }));
    }
    let violations = violations(evaluator, &bundle)?;
    let valid = violations.is_empty();
    Ok(GeneratedOnboarding {
        valid,
        files: if valid { files } else { Vec::new() },
        violations,
        integration: valid.then(|| integration(params, &app)),
        human_steps: if valid {
            HUMAN_STEPS.to_vec()
        } else {
            Vec::new()
        },
        notes: notes(params),
    })
}
