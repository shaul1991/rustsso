//! Typed shape of the declarative YAML documents.
//!
//! Unknown keys are rejected so a misspelled guardrail (`pkce_requried`) fails the load instead
//! of silently falling back to a default. Set-like lists are `BTreeSet`s, which makes the
//! fingerprint independent of the order they were written in.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use time::{Date, OffsetDateTime};

time::serde::format_description!(iso_date, Date, "[year]-[month]-[day]");

/// The only `schema_version` this crate reads.
pub const SCHEMA_VERSION: u32 = 1;

/// `realms/<realm_id>.yaml`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RealmConfig {
    pub schema_version: u32,
    pub realm_id: String,
    pub kind: RealmKind,
    pub mfa_policy: MfaPolicy,
    pub session_idle_sec: u32,
    pub prevent_email_merge: bool,
    #[serde(default)]
    pub allow_self_recovery: bool,
    #[serde(default = "default_impersonation_max_sec")]
    pub impersonation_max_sec: u32,
    /// SMS messages one subject may trigger per day. `0` means no cap is set, which is only
    /// acceptable while no app in the realm uses `sms_otp`.
    #[serde(default)]
    pub sms_daily_cap: u32,
}

fn default_impersonation_max_sec() -> u32 {
    900
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RealmKind {
    WorkforceAdmin,
    Ecosystem,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MfaPolicy {
    RequiredPasskey,
    OptionalStepUp,
}

/// `apps/<app_id>.yaml`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    pub schema_version: u32,
    pub app_id: String,
    pub realm: String,
    pub tier: AppTier,
    pub region_policy: RegionPolicy,
    /// `passkey`, `password`, `sms_otp`, a social provider, or `b2b_oidc:<id>` / `b2b_saml:<id>`.
    pub auth_methods: BTreeSet<String>,
    /// Keyed by region (`KR`, `EU`, ...).
    #[serde(default)]
    pub verification_requirements: BTreeMap<String, VerificationRequirement>,
    pub oidc: OidcConfig,
    #[serde(default)]
    pub authz: AuthzConfig,
    #[serde(default)]
    pub legacy_migration: LegacyMigration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AppTier {
    FirstParty,
    ThirdPartyUntrusted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegionPolicy {
    pub supported_regions: BTreeSet<String>,
    pub allowed_countries: BTreeSet<String>,
    pub cross_region_access: CrossRegionAccess,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CrossRegionAccess {
    Deny,
    RequireTransferConsent,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VerificationRequirement {
    #[serde(default)]
    pub min_age: Option<u32>,
    /// Version of the GDPR terms a subject must accept; required once `EU` is supported.
    #[serde(default)]
    pub gdpr_terms_version: Option<String>,
    /// Regional terms of service. US support requires this version and a positive `min_age`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_version: Option<String>,
    /// Action -> verification claims (`kr_ci`, ...) the subject must hold to perform it.
    #[serde(default)]
    pub require_claims_on_actions: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    pub pkce_required: bool,
    pub pkce_method: PkceMethod,
    pub audience: String,
    pub access_token_ttl_sec: u32,
    pub refresh_token_rotation: bool,
    pub redirect_uris: BTreeSet<String>,
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    pub allowed_scopes: BTreeSet<String>,
    #[serde(default)]
    pub token_exchange: TokenExchange,
    /// Seed for pairwise `sub`; required for `third_party_untrusted` apps.
    #[serde(default)]
    pub pairwise_sector: Option<String>,
    #[serde(default = "default_true")]
    pub consent_required: bool,
}

pub(crate) fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum PkceMethod {
    S256,
    #[serde(rename = "plain")]
    Plain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TokenExchange {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_target_audiences: BTreeSet<String>,
    #[serde(default = "default_true")]
    pub require_actor_claim: bool,
}

impl Default for TokenExchange {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_target_audiences: BTreeSet::new(),
            require_actor_claim: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthzConfig {
    #[serde(default)]
    pub delegated_admin_enabled: bool,
    #[serde(default)]
    pub cache_ttl_sec: u32,
    /// Actions that always read the authoritative store instead of the decision cache.
    #[serde(default)]
    pub authoritative_actions: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LegacyMigration {
    #[serde(default)]
    pub allow_inbound_api_key: bool,
    /// `YYYY-MM-DD`; required while `allow_inbound_api_key` is on.
    #[serde(default, with = "iso_date::option")]
    #[schemars(with = "Option<String>", extend("format" = "date"))]
    pub sunset_date: Option<Date>,
    /// Secret-store references only (`secret://...`), never key material.
    #[serde(default)]
    pub outbound_key_refs: BTreeSet<String>,
}

/// `partners/<partner_id>.yaml` — a B2B tenant and its external identity provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PartnerConfig {
    pub schema_version: u32,
    pub partner_id: String,
    pub realm: String,
    pub tenant_kind: TenantKind,
    pub home_region: String,
    pub federation: Federation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TenantKind {
    SellerOrg,
    B2bPartner,
    InternalUnit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Federation {
    pub protocol: FederationProtocol,
    pub issuer_url: String,
    /// Secret-store reference for the RP credential, never the secret itself.
    #[serde(default)]
    pub client_secret_ref: Option<String>,
    #[serde(default)]
    pub scim_enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FederationProtocol {
    Oidc,
    Saml2,
}

/// `nhi/<nhi_id>.yaml` — a non-human identity.
///
/// `owner_sub` and `expires_at` are optional here so that leaving them out is reported as an
/// `OPA-08` violation by the policy rather than as a parse error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NhiConfig {
    pub schema_version: u32,
    pub nhi_id: String,
    pub realm: String,
    pub kind: NhiKind,
    pub name: String,
    #[serde(default)]
    pub owner_sub: Option<String>,
    pub allowed_scopes: BTreeSet<String>,
    pub allowed_audiences: BTreeSet<String>,
    #[serde(default)]
    pub trust_issuer: Option<String>,
    #[serde(default)]
    pub trust_subject_pattern: Option<String>,
    /// RFC 3339 timestamp.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<String>", extend("format" = "date-time"))]
    pub expires_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NhiKind {
    M2mClient,
    WorkloadOidc,
    AiAgent,
}
