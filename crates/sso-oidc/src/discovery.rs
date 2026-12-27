//! `/.well-known/openid-configuration` and `/.well-known/jwks.json`, one pair per realm.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::error::OAuthError;
use crate::par_device::DEVICE_CODE_GRANT;
use crate::state::OidcState;

pub(crate) async fn openid_configuration(
    State(state): State<OidcState>,
    Path(realm): Path<String>,
) -> Result<Json<Value>, OAuthError> {
    state.realm(&realm)?;
    let device_flow = state.inner().device_verification_uri.is_some();
    Ok(Json(metadata(&state.issuer(&realm), device_flow)))
}

fn metadata(issuer: &str, device_flow: bool) -> Value {
    let mut document = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth2/authorize"),
        "token_endpoint": format!("{issuer}/oauth2/token"),
        "introspection_endpoint": format!("{issuer}/oauth2/introspect"),
        "revocation_endpoint": format!("{issuer}/oauth2/revoke"),
        "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": [
            "authorization_code",
            "refresh_token",
            "client_credentials",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ],
        "code_challenge_methods_supported": ["S256"],
        "id_token_signing_alg_values_supported": ["EdDSA", "ES256"],
        "subject_types_supported": ["public"],
        "scopes_supported": ["openid"],
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "token_endpoint_auth_signing_alg_values_supported": ["EdDSA", "ES256"],
        "backchannel_logout_supported": true,
        "backchannel_logout_session_supported": false,
        "claims_supported": ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "acr", "locale"],
        "authorization_response_iss_parameter_supported": true,
        "pushed_authorization_request_endpoint": format!("{issuer}/oauth2/par"),
        "require_pushed_authorization_requests": false,
        "dpop_signing_alg_values_supported": ["EdDSA", "ES256"],
    });
    if device_flow {
        document["device_authorization_endpoint"] =
            json!(format!("{issuer}/oauth2/device_authorization"));
        if let Some(grants) = document["grant_types_supported"].as_array_mut() {
            grants.push(json!(DEVICE_CODE_GRANT));
        }
    }
    document
}

pub(crate) async fn jwks(
    State(state): State<OidcState>,
    Path(realm): Path<String>,
) -> Result<Response, OAuthError> {
    let document = state.ring(&realm)?.jwks_json()?;
    Ok(([(header::CONTENT_TYPE, "application/json")], document).into_response())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::metadata;

    #[test]
    fn metadata_is_rooted_at_the_realm_issuer_and_allows_only_s256() {
        let issuer = "https://auth.example.com/realms/ecosystem";
        let doc = metadata(issuer, false);
        assert_eq!(doc["authorization_response_iss_parameter_supported"], true);
        assert!(doc.get("device_authorization_endpoint").is_none());
        let with_device = metadata(issuer, true);
        let endpoint = format!("{issuer}/oauth2/device_authorization");
        assert_eq!(with_device["device_authorization_endpoint"], endpoint);
        assert_eq!(
            with_device["grant_types_supported"][4],
            super::DEVICE_CODE_GRANT
        );
        assert_eq!(doc["issuer"], issuer);
        assert_eq!(doc["code_challenge_methods_supported"], json!(["S256"]));
        assert_eq!(
            doc["id_token_signing_alg_values_supported"],
            json!(["EdDSA", "ES256"])
        );
        for endpoint in [
            "authorization_endpoint",
            "token_endpoint",
            "introspection_endpoint",
            "revocation_endpoint",
            "jwks_uri",
            "pushed_authorization_request_endpoint",
        ] {
            let url = doc[endpoint].as_str().unwrap();
            assert!(url.starts_with(&format!("{issuer}/")), "{endpoint}: {url}");
        }
    }
}
