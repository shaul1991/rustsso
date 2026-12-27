//! What one operator may write without an approval, on top of the policies.

use std::collections::BTreeSet;

use axum::http::StatusCode;
use serde_json::json;
use sso_domain::{Audience, RedirectUriValidator, Scope};
use sso_policy::model::{
    AppConfig, AppTier, AuthzConfig, LegacyMigration, MfaPolicy, PkceMethod, RealmConfig,
    RealmKind, SCHEMA_VERSION, TokenExchange,
};

use super::super::mutate::Refusal;
use super::super::read::realm_slug;
use super::invalid_config;
use super::store::Document;

/// The sign-in methods that may be added here.
const AUTH_METHODS: [&str; 5] = ["passkey", "google", "apple", "kakao", "naver"];
/// The id nothing new gets: the console's pages to create a realm or a client have it as the
/// last segment of their path, so what is called so could not be opened there.
const RESERVED_ID: &str = "new";
const MAX_REDIRECT_URIS: usize = 16;
const MAX_SCOPES: usize = 64;

/// Passes if `wanted` may be written over `current`, or anew if there is none.
///
/// # Errors
///
/// 403 `gitops_only_field` with every field that only an approved change may set so, then
/// 422 `invalid_config` with the first field whose value is out of bounds.
pub(super) fn check(wanted: &Document, current: Option<&Document>) -> Result<(), Refusal> {
    let (gitops_only, invalid) = match (wanted, current) {
        (Document::Realm(wanted), Some(Document::Realm(current))) => {
            (loosened(wanted, current), realm(wanted, true))
        }
        (Document::Realm(wanted), _) => (Vec::new(), realm(wanted, false)),
        (Document::Client(wanted), Some(Document::Client(current))) => (
            reserved(wanted, Some(current)),
            client(wanted, Some(current)),
        ),
        (Document::Client(wanted), _) => (reserved(wanted, None), client(wanted, None)),
    };
    if !gitops_only.is_empty() {
        let body = json!({ "error": "gitops_only_field", "fields": gitops_only });
        return Err(Refusal::Explained(StatusCode::FORBIDDEN, body));
    }
    invalid.map_or(Ok(()), |field| Err(invalid_config(field)))
}

/// The names of the `checks` that hold.
fn named<const N: usize>(checks: [(&'static str, bool); N]) -> Vec<&'static str> {
    let named = checks.into_iter().filter(|(_, holds)| *holds);
    named.map(|(field, _)| field).collect()
}

/// The fields in which `wanted` protects the people of the realm less than `current` does.
fn loosened(wanted: &RealmConfig, current: &RealmConfig) -> Vec<&'static str> {
    let optional = MfaPolicy::OptionalStepUp;
    named([
        (
            "mfa_policy",
            wanted.mfa_policy == optional && current.mfa_policy != optional,
        ),
        (
            "allow_self_recovery",
            wanted.allow_self_recovery && !current.allow_self_recovery,
        ),
        (
            "impersonation_max_sec",
            wanted.impersonation_max_sec > current.impersonation_max_sec,
        ),
    ])
}

/// `exists`: the realm is there already, whatever it is called.
fn realm(wanted: &RealmConfig, exists: bool) -> Option<&'static str> {
    let broken = named([
        ("schema_version", wanted.schema_version != SCHEMA_VERSION),
        (
            "realm_id",
            realm_slug(&wanted.realm_id).is_err() || !exists && wanted.realm_id == RESERVED_ID,
        ),
        ("kind", wanted.kind != RealmKind::Ecosystem),
        ("prevent_email_merge", !wanted.prevent_email_merge),
        (
            "session_idle_sec",
            !(300..=43_200).contains(&wanted.session_idle_sec),
        ),
        (
            "impersonation_max_sec",
            !(1..=900).contains(&wanted.impersonation_max_sec),
        ),
        ("sms_daily_cap", wanted.sms_daily_cap > 20),
    ]);
    broken.first().copied()
}

/// What `wanted` has that `current` has not: everything, if there is no such client yet.
fn added<'a>(
    wanted: &'a BTreeSet<String>,
    current: Option<&'a BTreeSet<String>>,
) -> impl Iterator<Item = &'a String> {
    let there = move |item: &&String| current.is_some_and(|current| current.contains(*item));
    wanted.iter().filter(move |item| !there(item))
}

/// The fields of `wanted` that only an approved change may set: those that differ from
/// `current`, or from the defaults of a new client.
fn reserved(wanted: &AppConfig, current: Option<&AppConfig>) -> Vec<&'static str> {
    let oidc = &wanted.oidc;
    let methods = current.map(|current| &current.auth_methods);
    let other_method =
        added(&wanted.auth_methods, methods).any(|method| !AUTH_METHODS.contains(&method.as_str()));
    let Some(current) = current else {
        return named([
            ("tier", wanted.tier != AppTier::FirstParty),
            (
                "oidc.token_exchange",
                oidc.token_exchange != TokenExchange::default(),
            ),
            ("oidc.pairwise_sector", oidc.pairwise_sector.is_some()),
            ("oidc.consent_required", !oidc.consent_required),
            ("authz", wanted.authz != AuthzConfig::default()),
            (
                "legacy_migration",
                wanted.legacy_migration != LegacyMigration::default(),
            ),
            ("auth_methods", other_method),
        ]);
    };
    let was = &current.oidc;
    named([
        ("tier", wanted.tier != current.tier),
        (
            "oidc.token_exchange",
            oidc.token_exchange != was.token_exchange,
        ),
        (
            "oidc.pairwise_sector",
            oidc.pairwise_sector != was.pairwise_sector,
        ),
        (
            "oidc.consent_required",
            oidc.consent_required != was.consent_required,
        ),
        ("authz", wanted.authz != current.authz),
        (
            "legacy_migration",
            wanted.legacy_migration != current.legacy_migration,
        ),
        ("oidc.audience", oidc.audience != was.audience),
        (
            "verification_requirements",
            wanted.verification_requirements != current.verification_requirements,
        ),
        ("auth_methods", other_method),
    ])
}

/// Whether `scope` may be given to a client here: a scope that is no wildcard and names
/// nothing `admin`.
fn is_plain_scope(scope: &str) -> bool {
    Scope::new(scope).is_ok()
        && !scope.contains('*')
        && !scope
            .split([':', '.', '/'])
            .any(|part| part.eq_ignore_ascii_case("admin"))
}

fn client(wanted: &AppConfig, current: Option<&AppConfig>) -> Option<&'static str> {
    let oidc = &wanted.oidc;
    let is_uri = |uri: &String| RedirectUriValidator::validate_shape(uri).is_ok();
    let logout = oidc.backchannel_logout_uri.as_ref();
    let scopes = current.map(|current| &current.oidc.allowed_scopes);
    // An id with a digit first, or the reserved one, is one that is there already.
    let is_new_id =
        wanted.app_id != RESERVED_ID && wanted.app_id.starts_with(|c: char| c.is_ascii_lowercase());
    let broken = named([
        ("schema_version", wanted.schema_version != SCHEMA_VERSION),
        (
            "app_id",
            super::client_slug(&wanted.app_id).is_err() || current.is_none() && !is_new_id,
        ),
        (
            "oidc.redirect_uris",
            oidc.redirect_uris.len() > MAX_REDIRECT_URIS || !oidc.redirect_uris.iter().all(is_uri),
        ),
        (
            "oidc.backchannel_logout_uri",
            logout.is_some_and(|uri| !uri.starts_with("https://") || !is_uri(uri)),
        ),
        ("oidc.pkce_required", !oidc.pkce_required),
        ("oidc.pkce_method", oidc.pkce_method != PkceMethod::S256),
        ("oidc.refresh_token_rotation", !oidc.refresh_token_rotation),
        (
            "oidc.access_token_ttl_sec",
            !(60..=900).contains(&oidc.access_token_ttl_sec),
        ),
        (
            "oidc.audience",
            Audience::new(oidc.audience.as_str()).is_err(),
        ),
        (
            "oidc.allowed_scopes",
            !(1..=MAX_SCOPES).contains(&oidc.allowed_scopes.len())
                || !added(&oidc.allowed_scopes, scopes).all(|scope| is_plain_scope(scope)),
        ),
        ("auth_methods", wanted.auth_methods.is_empty()),
    ]);
    broken.first().copied()
}
