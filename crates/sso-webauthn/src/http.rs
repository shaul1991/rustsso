//! HTTP surface: `/realms/{realm}/webauthn/...`, `/recovery/...`, `/subjects/me/erase`.
//!
//! This router does not authenticate. A layer in front of it (the gateway) verifies the
//! session and inserts a [`Caller`] request extension. Every route that acts for a subject
//! answers 401 without one and 403 if it belongs to another realm or is delegated: an
//! impersonating admin or an AI agent (`act`), or a read-only impersonation (`imp_ro`), can
//! never enrol or delete a passkey, issue recovery codes, execute a recovery or delete the
//! account.
//!
//! The one exception to "401 without a caller" is passkey registration right after a
//! recovery, when the subject has no session: `register/start` and `register/finish` then
//! take `sub` and the recovery's `re_enrollment_token` in the body instead. The subject gets
//! it in the self-service response or via its verified channel after admin recovery.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, post};
use axum::{Extension, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sso_domain::Principal;
use uuid::Uuid;
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential};

use crate::Error;
use crate::erasure::{ErasureReceipt, ErasureService};
use crate::passkey::{
    AuthenticationChallenge, AuthenticationOutcome, EnrollmentAuthority, RegisteredPasskey,
    RegistrationChallenge, WebAuthnService,
};
use crate::recovery::{RecoveryReceipt, RecoveryService};

/// The verified credential of a request, inserted as a request extension by the layer that
/// verified the session. It keeps `act` and `imp_ro`, so a delegated call is never mistaken
/// for the subject's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// What the credential was normalised into.
    pub principal: Principal,
    /// `subjects.session_version` of `principal.sub` when the session was issued. Passkey
    /// registration is refused once the subject has moved past it.
    pub session_version: i64,
}

/// The services the router calls.
#[derive(Debug, Clone)]
pub struct AppState {
    /// Passkey ceremonies.
    pub webauthn: WebAuthnService,
    /// Recovery codes and recovery completion.
    pub recovery: RecoveryService,
    /// Account deletion.
    pub erasure: ErasureService,
}

/// Builds the router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route(
            "/realms/{realm}/webauthn/register/start",
            post(register_start),
        )
        .route(
            "/realms/{realm}/webauthn/register/finish",
            post(register_finish),
        )
        .route("/realms/{realm}/webauthn/login/start", post(login_start))
        .route("/realms/{realm}/webauthn/login/finish", post(login_finish))
        .route(
            "/realms/{realm}/webauthn/credentials/{credential_id}",
            delete(delete_credential),
        )
        .route("/realms/{realm}/recovery/codes", post(issue_recovery_codes))
        .route("/realms/{realm}/recovery/start", post(recovery_start))
        .route("/realms/{realm}/recovery/complete", post(recovery_complete))
        .route("/realms/{realm}/subjects/me/erase", post(erase_me))
        .with_state(state)
}

/// The caller, if it is signed in to `realm` as itself.
fn signed_in(caller: Option<Extension<Caller>>, realm: &str) -> Result<Caller, Error> {
    let Extension(caller) = caller.ok_or(Error::Unauthenticated)?;
    let principal = &caller.principal;
    if principal.realm.as_str() != realm {
        Err(Error::Forbidden)
    } else if principal.act.is_some() || principal.imp_ro {
        Err(Error::DelegatedCallerForbidden)
    } else {
        Ok(caller)
    }
}

/// How a registration request proves whom it enrols a passkey for: the caller's session, or,
/// for a just-recovered subject without one, `sub` and its re-enrolment token.
#[derive(Deserialize)]
struct ReEnrollment {
    sub: Option<Uuid>,
    re_enrollment_token: Option<String>,
}

impl ReEnrollment {
    fn authority(
        self,
        caller: Option<Extension<Caller>>,
        realm: &str,
    ) -> Result<(Uuid, EnrollmentAuthority), Error> {
        match (self.sub, self.re_enrollment_token, caller) {
            (None, None, caller) => {
                let caller = signed_in(caller, realm)?;
                let session_version = caller.session_version;
                let authority = EnrollmentAuthority::Session { session_version };
                Ok((caller.principal.sub, authority))
            }
            (Some(sub), Some(token), None) => {
                Ok((sub, EnrollmentAuthority::ReEnrollmentToken(token)))
            }
            _ => Err(Error::InvalidInput(
                "re_enrollment_token goes with sub and without a session",
            )),
        }
    }
}

#[derive(Deserialize)]
struct RegisterStart {
    user_name: String,
    display_name: String,
    #[serde(flatten)]
    re_enrollment: ReEnrollment,
}

async fn register_start(
    State(state): State<AppState>,
    Path(realm): Path<String>,
    caller: Option<Extension<Caller>>,
    Json(body): Json<RegisterStart>,
) -> Result<Json<RegistrationChallenge>, Error> {
    let (sub, authority) = body.re_enrollment.authority(caller, &realm)?;
    let challenge = state
        .webauthn
        .start_registration(&realm, sub, &authority, &body.user_name, &body.display_name)
        .await?;
    Ok(Json(challenge))
}

#[derive(Deserialize)]
struct RegisterFinish {
    challenge_id: Uuid,
    credential: RegisterPublicKeyCredential,
    #[serde(default)]
    device_label: String,
    #[serde(flatten)]
    re_enrollment: ReEnrollment,
}

async fn register_finish(
    State(state): State<AppState>,
    Path(realm): Path<String>,
    caller: Option<Extension<Caller>>,
    Json(body): Json<RegisterFinish>,
) -> Result<(StatusCode, Json<RegisteredPasskey>), Error> {
    let (sub, authority) = body.re_enrollment.authority(caller, &realm)?;
    let passkey = state
        .webauthn
        .finish_registration(
            &realm,
            sub,
            &authority,
            body.challenge_id,
            &body.credential,
            &body.device_label,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(passkey)))
}

/// Takes no input beyond the realm: whatever a client sends in the body is not read, so the
/// answer cannot depend on it.
async fn login_start(
    State(state): State<AppState>,
    Path(realm): Path<String>,
) -> Result<Json<AuthenticationChallenge>, Error> {
    Ok(Json(state.webauthn.start_authentication(&realm)?))
}

#[derive(Deserialize)]
struct LoginFinish {
    challenge_id: Uuid,
    credential: PublicKeyCredential,
}

async fn login_finish(
    State(state): State<AppState>,
    Path(realm): Path<String>,
    Json(body): Json<LoginFinish>,
) -> Result<Json<AuthenticationOutcome>, Error> {
    let outcome = state
        .webauthn
        .finish_authentication(&realm, body.challenge_id, &body.credential)
        .await?;
    Ok(Json(outcome))
}

async fn delete_credential(
    State(state): State<AppState>,
    Path((realm, credential_id)): Path<(String, String)>,
    caller: Option<Extension<Caller>>,
) -> Result<StatusCode, Error> {
    let sub = signed_in(caller, &realm)?.principal.sub;
    let credential_id = URL_SAFE_NO_PAD
        .decode(credential_id)
        .map_err(|_| Error::InvalidInput("credential_id"))?;
    state
        .webauthn
        .delete_credential(&realm, sub, &credential_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct RecoveryCodes {
    recovery_codes: Vec<String>,
}

async fn issue_recovery_codes(
    State(state): State<AppState>,
    Path(realm): Path<String>,
    caller: Option<Extension<Caller>>,
) -> Result<(StatusCode, Json<RecoveryCodes>), Error> {
    let sub = signed_in(caller, &realm)?.principal.sub;
    let recovery_codes = state.recovery.issue_recovery_codes(&realm, sub).await?;
    Ok((StatusCode::CREATED, Json(RecoveryCodes { recovery_codes })))
}

/// Tells the client how the account can be recovered; 403 where it cannot be self-recovered.
async fn recovery_start(
    State(state): State<AppState>,
    Path(realm): Path<String>,
) -> Result<Json<Value>, Error> {
    state.recovery.assert_self_recovery_allowed(&realm).await?;
    Ok(Json(json!({ "methods": ["recovery_code"] })))
}

#[derive(Deserialize)]
struct RecoveryComplete {
    sub: Uuid,
    /// Self-service recovery.
    recovery_code: Option<String>,
    /// Operator-driven recovery: the dual-control approval request.
    approval_request_id: Option<Uuid>,
}

async fn recovery_complete(
    State(state): State<AppState>,
    Path(realm): Path<String>,
    caller: Option<Extension<Caller>>,
    Json(body): Json<RecoveryComplete>,
) -> Result<Json<RecoveryReceipt>, Error> {
    let receipt = match (body.recovery_code, body.approval_request_id) {
        (Some(code), None) => {
            state
                .recovery
                .complete_self_recovery(&realm, body.sub, &code)
                .await?
        }
        (None, Some(request_id)) => {
            // The operator receives only the delivery id and expiry.
            let executor = signed_in(caller, &realm)?.principal.sub;
            state
                .recovery
                .complete_admin_recovery(&realm, body.sub, request_id, executor)
                .await?
        }
        _ => {
            return Err(Error::InvalidInput(
                "exactly one of recovery_code and approval_request_id",
            ));
        }
    };
    Ok(Json(receipt))
}

async fn erase_me(
    State(state): State<AppState>,
    Path(realm): Path<String>,
    caller: Option<Extension<Caller>>,
) -> Result<Json<ErasureReceipt>, Error> {
    let sub = signed_in(caller, &realm)?.principal.sub;
    Ok(Json(state.erasure.erase_self(&realm, sub).await?))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use axum::Router;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use serde_json::{Value, json};
    use sqlx::postgres::PgPoolOptions;
    use sso_crypto::SecretBytes;
    use sso_domain::{Actor, ActorChain, ActorKind, Audience, AuthMethod, Principal, RealmId};
    use tower::ServiceExt as _;
    use uuid::Uuid;

    use super::{AppState, Caller, router};
    use crate::{
        ErasureService, ReEnrollmentKey, RecoveryService, WebAuthnConfig, WebAuthnService,
    };

    const SUB: Uuid = Uuid::from_u128(1);

    /// A router whose pool never connects: these requests are refused before any query.
    fn offline_router() -> Router {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .unwrap();
        let config = WebAuthnConfig {
            rp_id: "sso.example.com".into(),
            rp_origin: "https://sso.example.com".into(),
            rp_name: "rustsso".into(),
        };
        let key = ReEnrollmentKey::new(&SecretBytes::new(vec![7; 32])).unwrap();
        router(AppState {
            webauthn: WebAuthnService::new(pool.clone(), &config, key.clone()).unwrap(),
            recovery: RecoveryService::new(pool.clone(), pool.clone(), 24, key).unwrap(),
            erasure: ErasureService::new(pool),
        })
    }

    fn caller(realm: &str) -> Caller {
        Caller {
            principal: Principal {
                sub: SUB,
                act: None,
                realm: RealmId::new(realm).unwrap(),
                tenant_id: None,
                aud: Audience::new("api:sso").unwrap(),
                scopes: BTreeSet::new(),
                auth_method: AuthMethod::OidcJwt,
                imp_ro: false,
            },
            session_version: 1,
        }
    }

    async fn call(
        method: Method,
        path: &str,
        caller: Option<Caller>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json");
        if let Some(caller) = caller {
            request = request.extension(caller);
        }
        let request = request.body(Body::from(body.to_string())).unwrap();
        let response = offline_router().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    /// Every route that acts for the caller: passkey enrolment and deletion, recovery codes,
    /// admin recovery execution and account deletion.
    fn signed_in_routes() -> [(Method, &'static str, Value); 6] {
        let names = json!({ "user_name": "claire", "display_name": "Claire" });
        let finish = json!({
            "challenge_id": Uuid::nil(),
            "credential": {
                "id": "AA",
                "rawId": "AA",
                "type": "public-key",
                "response": { "attestationObject": "AA", "clientDataJSON": "AA" },
            },
        });
        let approval = json!({ "sub": Uuid::from_u128(2), "approval_request_id": Uuid::nil() });
        [
            (Method::POST, "webauthn/register/start", names),
            (Method::POST, "webauthn/register/finish", finish),
            (Method::DELETE, "webauthn/credentials/AA", Value::Null),
            (Method::POST, "recovery/codes", Value::Null),
            (Method::POST, "recovery/complete", approval),
            (Method::POST, "subjects/me/erase", Value::Null),
        ]
    }

    #[tokio::test]
    async fn routes_that_act_for_a_subject_need_a_caller() {
        for (method, path, body) in signed_in_routes() {
            let (status, body) = call(method, &format!("/realms/admin/{path}"), None, body).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
            assert_eq!(body, json!({ "error": "unauthenticated" }), "{path}");
        }
    }

    #[tokio::test]
    async fn a_caller_of_another_realm_is_forbidden() {
        for (method, path, body) in signed_in_routes() {
            let path = format!("/realms/admin/{path}");
            let (status, body) = call(method, &path, Some(caller("ecosystem")), body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
            assert_eq!(body, json!({ "error": "forbidden" }), "{path}");
        }
    }

    // SEC-10: an impersonating admin, an AI agent or a read-only impersonation never acts as
    // the subject on these routes.
    #[tokio::test]
    async fn a_delegated_caller_is_forbidden_on_every_sensitive_route() {
        let acting = |kind| {
            let actor = Actor {
                sub: Uuid::from_u128(9),
                kind,
            };
            let mut caller = caller("admin");
            caller.principal.act = Some(ActorChain::new(vec![actor]).unwrap());
            caller
        };
        let mut read_only = caller("admin");
        read_only.principal.imp_ro = true;
        let mut read_only_impersonation = acting(ActorKind::AdminImpersonation);
        read_only_impersonation.principal.imp_ro = true;

        for delegated in [
            acting(ActorKind::AdminImpersonation),
            acting(ActorKind::AiAgent),
            read_only,
            read_only_impersonation,
        ] {
            for (method, path, body) in signed_in_routes() {
                let path = format!("/realms/admin/{path}");
                let (status, body) = call(method, &path, Some(delegated.clone()), body).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{path} {delegated:?}");
                assert_eq!(
                    body,
                    json!({ "error": "delegated_caller_forbidden" }),
                    "{path}"
                );
            }
        }
    }

    #[tokio::test]
    async fn recovery_completion_takes_exactly_one_proof() {
        for body in [
            json!({ "sub": SUB }),
            json!({ "sub": SUB, "recovery_code": "x", "approval_request_id": Uuid::nil() }),
        ] {
            let (status, body) = call(
                Method::POST,
                "/realms/ecosystem/recovery/complete",
                Some(caller("ecosystem")),
                body,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(body, json!({ "error": "invalid_request" }));
        }
    }

    // SEC-12: nobody executes their own operator-approved recovery.
    #[tokio::test]
    async fn the_subject_cannot_execute_its_own_approved_recovery() {
        let (status, body) = call(
            Method::POST,
            "/realms/admin/recovery/complete",
            Some(caller("admin")),
            json!({ "sub": SUB, "approval_request_id": Uuid::nil() }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body, json!({ "error": "admin_self_recovery_forbidden" }));
    }

    // A re-enrolment token stands in for a session; it does not combine with one, and a
    // delegated session cannot use it to get around the delegation ban.
    #[tokio::test]
    async fn a_re_enrolment_token_goes_with_sub_and_without_a_session() {
        let names = json!({ "user_name": "claire", "display_name": "Claire" });
        let with = |extra: Value| {
            let mut body = names.clone();
            body.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            body
        };
        let path = "/realms/admin/webauthn/register/start";
        let both = json!({ "sub": SUB, "re_enrollment_token": "AA" });
        for (caller, body) in [
            (Some(caller("admin")), with(both.clone())),
            (Some(caller("admin")), with(json!({ "sub": SUB }))),
            (None, with(json!({ "sub": SUB }))),
            (None, with(json!({ "re_enrollment_token": "AA" }))),
        ] {
            let (status, body) = call(Method::POST, path, caller, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(body, json!({ "error": "invalid_request" }));
        }
        // Without a session, a token that does not verify is refused before any query.
        let (status, body) = call(Method::POST, path, None, with(both)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body, json!({ "error": "invalid_re_enrollment_token" }));
    }

    #[tokio::test]
    async fn a_malformed_credential_id_is_a_bad_request() {
        let (status, body) = call(
            Method::DELETE,
            "/realms/admin/webauthn/credentials/not+base64url",
            Some(caller("admin")),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, json!({ "error": "invalid_request" }));
    }
}
