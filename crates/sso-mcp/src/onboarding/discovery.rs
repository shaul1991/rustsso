//! `sso_check_discovery`: judges a discovery document the caller fetched. Nothing is fetched
//! here, so there is no address a caller could make this server connect to.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sso_domain::RedirectUriValidator;

use super::{check, is_origin, is_slug};
use crate::Error;

/// What the server signs with, and what the snippets accept.
const SIGNING_ALGS: [&str; 2] = ["EdDSA", "ES256"];
const REQUIRED_ENDPOINTS: [&str; 3] = ["authorization_endpoint", "token_endpoint", "jwks_uri"];

/// Arguments of `sso_check_discovery`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckDiscoveryParams {
    /// The issuer you expect: `<base url>/realms/<realm>`.
    pub issuer: String,
    /// The JSON you fetched from `<issuer>/.well-known/openid-configuration`.
    pub metadata: Map<String, Value>,
}

/// One check and its result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DiscoveryCheck {
    pub id: &'static str,
    pub ok: bool,
}

/// Result of `sso_check_discovery`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiscoveryReport {
    /// `true` only if every check passed.
    pub ok: bool,
    /// Whether the server advertises `DPoP`. Not a requirement.
    pub dpop_supported: bool,
    pub checks: Vec<DiscoveryCheck>,
}

/// The origin of `<origin>/realms/<realm>`.
fn issuer_origin(issuer: &str) -> Option<&str> {
    let (origin, realm) = issuer.split_once("/realms/")?;
    let ok = is_origin(origin) && (1..=64).contains(&realm.len()) && is_slug(realm);
    ok.then_some(origin)
}

/// Checks `params.metadata` against `params.issuer`.
///
/// # Errors
///
/// [`Error::InvalidArgument`] if `issuer` is not the issuer of a realm. A document that fails
/// a check, in whatever way, is a result.
pub(crate) fn check_discovery(params: &CheckDiscoveryParams) -> Result<DiscoveryReport, Error> {
    let origin = issuer_origin(&params.issuer);
    check(
        origin.is_some(),
        "issuer must be <base url>/realms/<realm> with an https:// base url (http:// only on \
         loopback)",
    )?;
    let origin = origin.unwrap_or_default();
    let metadata = &params.metadata;
    // `None` unless the member is an array of strings.
    let list = |member: &str| -> Option<Vec<&str>> {
        let items = metadata.get(member)?.as_array()?;
        items.iter().map(Value::as_str).collect()
    };
    let same_origin = |url: &Value| {
        url.as_str().is_some_and(|url| {
            RedirectUriValidator::validate_shape(url).is_ok()
                && url
                    .strip_prefix(origin)
                    .is_some_and(|path| path.starts_with('/'))
        })
    };
    let endpoints_ok = REQUIRED_ENDPOINTS
        .iter()
        .all(|member| metadata.contains_key(*member))
        && metadata
            .iter()
            .filter(|(member, _)| *member == "jwks_uri" || member.ends_with("_endpoint"))
            .all(|(_, url)| same_origin(url));
    let code_flow = list("response_types_supported").is_some_and(|types| types.contains(&"code"))
        // Leaving the grant types out means that the code grant is supported.
        && (!metadata.contains_key("grant_types_supported")
            || list("grant_types_supported")
                .is_some_and(|grants| grants.contains(&"authorization_code")));
    let checks = [
        (
            "issuer_matches",
            metadata.get("issuer").and_then(Value::as_str) == Some(&params.issuer),
        ),
        ("endpoints_same_origin", endpoints_ok),
        ("code_flow", code_flow),
        (
            "pkce_s256_only",
            list("code_challenge_methods_supported").is_some_and(|methods| methods == ["S256"]),
        ),
        (
            "public_client_allowed",
            list("token_endpoint_auth_methods_supported")
                .is_some_and(|methods| methods.contains(&"none")),
        ),
        (
            "signing_alg_supported",
            list("id_token_signing_alg_values_supported").is_some_and(|algs| {
                !algs.is_empty() && algs.iter().all(|alg| SIGNING_ALGS.contains(alg))
            }),
        ),
    ]
    .map(|(id, ok)| DiscoveryCheck { id, ok })
    .to_vec();
    Ok(DiscoveryReport {
        ok: checks.iter().all(|check| check.ok),
        dpop_supported: list("dpop_signing_alg_values_supported")
            .is_some_and(|algs| !algs.is_empty()),
        checks,
    })
}
