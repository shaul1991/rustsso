//! The SCIM 2.0 HTTP surface.

use axum::extract::{Path, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::patch;
use axum::{Json, Router};
use serde_json::{Value, json};
use sso_crypto::SecretBytes;
use uuid::Uuid;

use crate::Error;
use crate::scim::{DeprovisionTrigger, ScimService};

const SCHEMA_ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const SCHEMA_PATCH_OP: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const SCHEMA_USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";

/// State of [`router`].
#[derive(Debug, Clone)]
pub struct AppState {
    /// The SCIM service.
    pub scim: ScimService,
}

/// `PATCH` and `DELETE /realms/{realm}/tenants/{tenant}/scim/v2/Users/{id}`.
///
/// Both need `Authorization: Bearer <the tenant's SCIM token>`. `PATCH` accepts one thing:
/// setting `active` to `false`. `{id}` is the subject id the tenant was given when the user
/// was provisioned.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route(
            "/realms/{realm}/tenants/{tenant}/scim/v2/Users/{id}",
            patch(patch_user).delete(delete_user),
        )
        .with_state(state)
}

struct ScimError(Error);

impl IntoResponse for ScimError {
    fn into_response(self) -> Response {
        let (status, code) = self.0.status_and_code();
        if status.is_server_error() {
            tracing::error!(error = %self.0, "SCIM request failed");
        }
        let body = json!({
            "schemas": [SCHEMA_ERROR],
            "status": status.as_u16().to_string(),
            "detail": code,
        });
        (status, Json(body)).into_response()
    }
}

/// The bearer token, the tenant and the user a request names.
fn target(
    headers: &HeaderMap,
    tenant: &str,
    user: &str,
) -> Result<(SecretBytes, Uuid, Uuid), Error> {
    let token = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|token| !token.is_empty())
        .ok_or(Error::Unauthenticated)?;
    // A tenant that cannot exist has no token, and a user that cannot exist is no user of the
    // caller's tenant: the same 403 as for a user of another tenant.
    let tenant = Uuid::parse_str(tenant).map_err(|_| Error::ScimForbidden)?;
    let user = Uuid::parse_str(user).map_err(|_| Error::ScimForbidden)?;
    Ok((SecretBytes::from_slice(token.as_bytes()), tenant, user))
}

async fn delete_user(
    State(state): State<AppState>,
    Path((realm, tenant, user)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, ScimError> {
    let deleted = async {
        let (token, tenant, user) = target(&headers, &tenant, &user)?;
        state
            .scim
            .deprovision(&realm, tenant, &token, user, DeprovisionTrigger::Delete)
            .await
    };
    deleted.await.map_err(ScimError)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn patch_user(
    State(state): State<AppState>,
    Path((realm, tenant, user)): Path<(String, String, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ScimError> {
    let patched = async {
        let (token, tenant, user) = target(&headers, &tenant, &user)?;
        if !deactivates(&body)? {
            return Err(Error::ScimUnsupported(
                "only setting `active` to false is supported",
            ));
        }
        state
            .scim
            .deprovision(&realm, tenant, &token, user, DeprovisionTrigger::Deactivate)
            .await?;
        Ok(user)
    };
    let user = patched.await.map_err(ScimError)?;
    Ok(Json(json!({
        "schemas": [SCHEMA_USER],
        "id": user,
        "active": false,
    })))
}

/// Whether the `PatchOp` body is exactly "set `active` to false": every operation must be a
/// `replace` of `active` with `false`, in either of the two forms identity providers send
/// (`path: "active"`, or a value object).
fn deactivates(body: &Value) -> Result<bool, Error> {
    let is_patch_op = body
        .get("schemas")
        .and_then(Value::as_array)
        .is_some_and(|schemas| schemas.iter().any(|schema| schema == SCHEMA_PATCH_OP));
    let operations = body
        .get("Operations")
        .and_then(Value::as_array)
        .filter(|operations| is_patch_op && !operations.is_empty())
        .ok_or(Error::InvalidInput("PatchOp"))?;

    // Some identity providers send booleans as strings.
    let is_false = |value: &Value| {
        value == &Value::Bool(false)
            || value.as_str() == Some("False")
            || value.as_str() == Some("false")
    };
    Ok(operations.iter().all(|operation| {
        let replaces = operation
            .get("op")
            .and_then(Value::as_str)
            .is_some_and(|op| op.eq_ignore_ascii_case("replace"));
        let value = operation.get("value");
        let sets_active_false = match operation.get("path").map(Value::as_str) {
            Some(Some("active")) => value.is_some_and(is_false),
            None => value.and_then(Value::as_object).is_some_and(|fields| {
                fields.len() == 1 && fields.get("active").is_some_and(is_false)
            }),
            _ => false,
        };
        replaces && sets_active_false
    }))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{SCHEMA_PATCH_OP, deactivates};
    use crate::Error;

    fn patch(operations: &serde_json::Value) -> serde_json::Value {
        json!({ "schemas": [SCHEMA_PATCH_OP], "Operations": operations })
    }

    #[test]
    fn both_wire_forms_of_active_false_are_recognised() {
        for operations in [
            json!([{ "op": "replace", "path": "active", "value": false }]),
            json!([{ "op": "Replace", "path": "active", "value": "False" }]),
            json!([{ "op": "replace", "value": { "active": false } }]),
        ] {
            assert!(deactivates(&patch(&operations)).unwrap(), "{operations}");
        }
    }

    #[test]
    fn anything_else_is_not_a_deactivation() {
        for operations in [
            json!([{ "op": "replace", "path": "active", "value": true }]),
            json!([{ "op": "replace", "value": { "active": true } }]),
            json!([{ "op": "add", "path": "active", "value": false }]),
            json!([{ "op": "replace", "path": "userName", "value": "x" }]),
            json!([{ "op": "replace", "value": { "active": false, "userName": "x" } }]),
            json!([
                { "op": "replace", "path": "active", "value": false },
                { "op": "replace", "path": "active", "value": true },
            ]),
        ] {
            assert!(!deactivates(&patch(&operations)).unwrap(), "{operations}");
        }
    }

    #[test]
    fn a_body_that_is_not_a_patch_op_is_malformed() {
        for body in [
            json!({}),
            json!({ "Operations": [{ "op": "replace", "path": "active", "value": false }] }),
            patch(&json!([])),
            json!({ "schemas": [SCHEMA_PATCH_OP] }),
        ] {
            assert!(
                matches!(deactivates(&body), Err(Error::InvalidInput(_))),
                "{body}"
            );
        }
    }
}
