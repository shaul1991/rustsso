//! HTTP surface: `/realms/{realm}/pdp/evaluate` and
//! `/realms/{realm}/tenants/{tenant}/delegations/{grant,revoke}`.
//!
//! This router does not authenticate. A layer in front of it (the gateway) verifies the
//! session and inserts a [`PdpCaller`] request extension.
//!
//! Whatever else is wrong with a request, the answers come in this order:
//!
//! 1. 401 without a caller, before path or body are looked at;
//! 2. 403 when the caller's session is bound to another realm or tenant than the path
//!    names, before the body is read at all: such a request gets its 403 however large or
//!    malformed its body is;
//! 3. 413 or 400 for a body that is too large or malformed, which includes 403 for a body
//!    that names another tenant than the caller's (`evaluate` has the tenant in its body);
//! 4. everything else.

use axum::body::{Body, Bytes};
use axum::extract::{FromRequestParts, RawPathParams, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::Error;
use crate::delegation::{
    DelegatedAdminService, GrantReceipt, GrantRequest, RevokeReceipt, RevokeRequest,
};
use crate::evaluate::{Decision, PdpService, Question};
use crate::policy::{PdpCaller, TargetTenant, check_boundary};

/// The services the router calls.
#[derive(Debug, Clone)]
pub struct AppState {
    /// The decision point.
    pub pdp: PdpService,
    /// Grants and revocations.
    pub delegations: DelegatedAdminService,
}

/// Builds the router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/realms/{realm}/pdp/evaluate", post(evaluate))
        .route(
            "/realms/{realm}/tenants/{tenant}/delegations/grant",
            post(grant),
        )
        .route(
            "/realms/{realm}/tenants/{tenant}/delegations/revoke",
            post(revoke),
        )
        .layer(middleware::from_fn(guard))
        .with_state(state)
}

/// The realm, and for the delegation routes the tenant, that the path names.
#[derive(Clone)]
struct Target {
    realm: String,
    tenant: Option<TargetTenant>,
}

/// Runs before any extractor, and so before the body is read.
///
/// An unauthenticated request learns nothing about how its path or body would have been
/// judged. A caller outside the realm or tenant of the path has its body dropped unread:
/// the service then refuses, and records, the request by its boundary alone, and neither
/// the size nor the form of what was sent can turn that 403 into a 413 or a 400.
async fn guard(request: Request, next: Next) -> Response {
    let Some(caller) = request.extensions().get::<PdpCaller>().cloned() else {
        return Error::Unauthenticated.into_response();
    };
    let (mut parts, mut body) = request.into_parts();
    let target = match RawPathParams::from_request_parts(&mut parts, &()).await {
        Ok(params) => {
            let named = |name: &str| params.iter().find(|(key, _)| *key == name);
            Target {
                realm: named("realm").map_or_else(String::new, |(_, realm)| realm.to_owned()),
                tenant: named("tenant").map(|(_, tenant)| tenant_from(Some(tenant))),
            }
        }
        // A path that cannot be decoded names no realm, and so not the caller's.
        Err(_) => Target {
            realm: String::new(),
            tenant: None,
        },
    };
    let principal = &caller.principal;
    let outside = match target.tenant {
        Some(tenant) => check_boundary(principal, &target.realm, tenant).is_err(),
        None => principal.realm.as_str() != target.realm,
    };
    if outside {
        body = Body::empty();
        parts.headers.remove(header::CONTENT_LENGTH);
    }
    parts.extensions.insert(target);
    next.run(Request::from_parts(parts, body)).await
}

/// A tenant id as it appears in a path or body: anything but a UUID names no tenant.
fn tenant_from(text: Option<&str>) -> TargetTenant {
    text.and_then(|text| text.parse().ok())
        .map_or(TargetTenant::Unreadable, TargetTenant::Id)
}

#[derive(Deserialize)]
struct Evaluate {
    app_id: String,
    action: String,
    resource: Option<String>,
}

/// 200 `{"decision":"allow","cached":bool}`, or 403 `{"decision":"deny","reason":code}`.
async fn evaluate(
    State(state): State<AppState>,
    Extension(target): Extension<Target>,
    Extension(caller): Extension<PdpCaller>,
    body: Bytes,
) -> Result<Response, Error> {
    // Nothing here refuses: the service checks the boundary first and only then looks at
    // what could, or could not, be read from the body.
    let body: Option<Value> = serde_json::from_slice(&body).ok();
    let tenant = match body.as_ref().and_then(|body| body.get("tenant_id")) {
        None => TargetTenant::Absent,
        Some(tenant) => tenant_from(tenant.as_str()),
    };
    let fields: Option<Evaluate> = body.and_then(|body| serde_json::from_value(body).ok());
    let question = fields.as_ref().map(|fields| Question {
        app_id: &fields.app_id,
        action: &fields.action,
        resource: fields.resource.as_deref(),
    });
    let decision = state
        .pdp
        .evaluate_checked(&caller, &target.realm, tenant, question)
        .await?;
    Ok(match decision {
        Decision::Allow { cached } => {
            Json(json!({ "decision": "allow", "cached": cached })).into_response()
        }
        Decision::Deny(reason) => {
            let mut body = reason.describe();
            body["decision"] = json!("deny");
            (StatusCode::FORBIDDEN, Json(body)).into_response()
        }
    })
}

#[derive(Deserialize)]
struct Grant {
    grantee_sub: Uuid,
    app_id: String,
    role_key: String,
    permissions: Vec<String>,
}

async fn grant(
    State(state): State<AppState>,
    Extension(target): Extension<Target>,
    Extension(caller): Extension<PdpCaller>,
    body: Bytes,
) -> Result<Json<GrantReceipt>, Error> {
    let request = serde_json::from_slice(&body)
        .ok()
        .map(|body: Grant| GrantRequest {
            grantee_sub: body.grantee_sub,
            app_id: body.app_id,
            role_key: body.role_key,
            permissions: body.permissions,
        });
    let tenant = target.tenant.unwrap_or(TargetTenant::Unreadable);
    let receipt = state
        .delegations
        .grant_checked(&caller, &target.realm, tenant, request.as_ref())
        .await?;
    Ok(Json(receipt))
}

#[derive(Deserialize)]
struct Revoke {
    grantee_sub: Uuid,
    app_id: String,
    role_key: String,
    #[serde(default)]
    end_sessions: bool,
}

async fn revoke(
    State(state): State<AppState>,
    Extension(target): Extension<Target>,
    Extension(caller): Extension<PdpCaller>,
    body: Bytes,
) -> Result<Json<RevokeReceipt>, Error> {
    let request = serde_json::from_slice(&body)
        .ok()
        .map(|body: Revoke| RevokeRequest {
            grantee_sub: body.grantee_sub,
            app_id: body.app_id,
            role_key: body.role_key,
            end_sessions: body.end_sessions,
        });
    let tenant = target.tenant.unwrap_or(TargetTenant::Unreadable);
    let receipt = state
        .delegations
        .revoke_checked(&caller, &target.realm, tenant, request.as_ref())
        .await?;
    Ok(Json(receipt))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt as _;

    use super::{AppState, router};
    use crate::cache::tests::digest_key;
    use crate::{DelegatedAdminService, PdpService};

    // Blocker 9. Answered before any service is called: the pool is never connected.
    #[tokio::test]
    async fn an_unauthenticated_request_is_a_401_whatever_it_sends() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap();
        let app = router(AppState {
            pdp: PdpService::new(pool.clone()),
            delegations: DelegatedAdminService::new(pool, digest_key()),
        });
        let tenant = "00000000-0000-0000-0000-00000000000a";
        let uris = [
            "/realms/eco/pdp/evaluate".to_owned(),
            format!("/realms/eco/tenants/{tenant}/delegations/grant"),
            format!("/realms/eco/tenants/{tenant}/delegations/revoke"),
            // A tenant that is not a UUID, and a realm that is not a slug.
            "/realms/eco/tenants/not-a-uuid/delegations/grant".to_owned(),
            "/realms/NOT%20A%20REALM/pdp/evaluate".to_owned(),
            // A path that does not decode.
            "/realms/%FF/pdp/evaluate".to_owned(),
        ];
        let oversized = "x".repeat(3 << 20);
        let bodies = [
            r#"{"tenant_id":"00000000-0000-0000-0000-00000000000a","app_id":"a","action":"orders:read"}"#,
            // Broken JSON, the wrong shape, nothing at all.
            r#"{"tenant_id": "#,
            r#"["not","an","object"]"#,
            "",
            // Larger than any body the router reads.
            oversized.as_str(),
        ];
        for uri in &uris {
            for body in bodies {
                for content_type in [Some("application/json"), Some("text/plain"), None] {
                    let mut request = Request::builder().method(Method::POST).uri(uri);
                    if let Some(content_type) = content_type {
                        request = request.header("content-type", content_type);
                    }
                    let request = request.body(Body::from(body.to_owned())).unwrap();
                    let response = app.clone().oneshot(request).await.unwrap();
                    assert_eq!(
                        response.status(),
                        StatusCode::UNAUTHORIZED,
                        "{uri} {} bytes {content_type:?}",
                        body.len()
                    );
                }
            }
        }
    }
}
