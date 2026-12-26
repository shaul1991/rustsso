//! Admin sessions: issued for a verified passkey assertion, kept as a digest, judged live.

use std::collections::BTreeSet;

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::SET_COOKIE;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgConnection;
use sso_crypto::hash::sha256;
use sso_domain::Permission;
use sso_storage::{
    AuditOutcome, AuditReceipt, NewAuditEvent, append_audit_event, begin_realm_all_tenants_tx,
    begin_realm_tx,
};
use sso_webauthn::AuthenticationChallenge;
use time::OffsetDateTime;
use uuid::Uuid;
use webauthn_rs::prelude::PublicKeyCredential;

use super::auth::{AdminError, AdminPrincipal, PERMISSION_NAMESPACE};
use super::{AdminState, SESSION_TTL};

/// Length of a session token: 32 random bytes in base64url.
pub(super) const TOKEN_CHARS: usize = 43;

const SESSION_START: &str = "admin.session.start";

/// Appends an audit event about `sub` to the realm of `conn`'s transaction. The metadata
/// never names the session: its id is not for the log, and its token is not for anybody.
async fn audit(
    conn: &mut PgConnection,
    sub: Uuid,
    event_type: &str,
    outcome: AuditOutcome,
    metadata: Value,
) -> Result<AuditReceipt, AdminError> {
    let event = NewAuditEvent {
        tenant_id: None,
        subject_sub: Some(sub),
        actor_sub: None,
        auth_method: "passkey",
        event_type,
        outcome,
        ip_country: None,
        metadata,
    };
    Ok(append_audit_event(conn, &event).await?)
}

/// The permissions of `sub` in its live memberships of active tenants of the realm, or
/// [`AdminError::Forbidden`] unless one is of the admin namespace (or covers it).
///
/// `conn` must be an all-tenants transaction of `rustsso_realm_admin`.
async fn operator_permissions(
    conn: &mut PgConnection,
    sub: Uuid,
) -> Result<BTreeSet<Permission>, AdminError> {
    let granted: Vec<Vec<String>> = sqlx::query_scalar(
        "SELECT m.permissions FROM tenant_memberships m \
         JOIN tenants t ON t.realm_id = m.realm_id AND t.tenant_id = m.tenant_id \
         WHERE m.realm_id = app_realm_id() AND m.sub = $1 AND m.revoked_at IS NULL \
           AND t.status = 'active'",
    )
    .bind(sub)
    .fetch_all(conn)
    .await?;
    let permissions: BTreeSet<Permission> = granted
        .into_iter()
        .flatten()
        .filter_map(|permission| Permission::new(permission).ok())
        .collect();
    let operator = |held: &Permission| matches!(held.namespace(), PERMISSION_NAMESPACE | "*");
    if permissions.iter().any(operator) {
        Ok(permissions)
    } else {
        Err(AdminError::Forbidden)
    }
}

/// The operator the session `token` opens, as the database has it now.
///
/// # Errors
///
/// [`AdminError::Unauthenticated`] unless `token` is that of a session that is neither
/// expired nor revoked, in the `workforce_admin` realm of this server, of a subject that is
/// active and still at the `session_version` it signed in at;
/// [`AdminError::Forbidden`] if that subject is no longer an operator;
/// [`AdminError::Unavailable`] if the database cannot say.
pub(super) async fn load(state: &AdminState, token: &str) -> Result<AdminPrincipal, AdminError> {
    type Row = (Uuid, Uuid, OffsetDateTime, OffsetDateTime, OffsetDateTime);
    let inner = &state.inner;
    let mut tx = begin_realm_all_tenants_tx(&inner.pool, &inner.realm).await?;
    let session: Option<Row> = sqlx::query_as(
        "SELECT a.session_id, a.sub, a.auth_time, a.uv_verified_at, a.expires_at \
         FROM admin_sessions a \
         JOIN realms r ON r.realm_id = a.realm_id AND r.kind = 'workforce_admin' \
         JOIN subjects s ON s.realm_id = a.realm_id AND s.sub = a.sub \
         WHERE a.realm_id = app_realm_id() AND a.token_sha256 = $1 \
           AND a.revoked_at IS NULL AND a.expires_at > clock_timestamp() \
           AND s.status = 'active' AND s.session_version = a.session_version",
    )
    .bind(sha256(token.as_bytes()).as_slice())
    .fetch_optional(&mut *tx)
    .await?;
    let Some((session_id, sub, auth_time, uv_verified_at, expires_at)) = session else {
        return Err(AdminError::Unauthenticated);
    };
    let permissions = operator_permissions(&mut tx, sub).await?;
    tx.commit().await?;
    Ok(AdminPrincipal {
        session_id,
        sub,
        realm: inner.realm.clone(),
        permissions,
        auth_time,
        uv_verified_at,
        expires_at,
        csrf_token: state.csrf_token(token),
    })
}

/// `POST /admin/v1/session/start`: a challenge for a discoverable passkey of the admin
/// origin. It reads no account, so it tells nothing about one.
pub(super) async fn start(
    State(state): State<AdminState>,
) -> Result<Json<AuthenticationChallenge>, AdminError> {
    let inner = &state.inner;
    Ok(Json(inner.webauthn.start_authentication(&inner.realm)?))
}

/// What `finish` takes, and all it takes: a body with anything else in it, such as the
/// outcome of a sign-in somewhere else, is not an assertion.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Finish {
    challenge_id: Uuid,
    credential: PublicKeyCredential,
}

/// The `session_version` of `sub` if it is an active subject of `realm`.
async fn active_session_version(state: &AdminState, sub: Uuid) -> Result<Option<i64>, AdminError> {
    let mut tx = begin_realm_tx(&state.inner.pool, &state.inner.realm).await?;
    let version = sqlx::query_scalar(
        "SELECT session_version FROM subjects \
         WHERE realm_id = app_realm_id() AND sub = $1 AND status = 'active'",
    )
    .bind(sub)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(version)
}

/// `POST /admin/v1/session/finish`: verifies the assertion, with user verification, against
/// the passkey the subject enrolled, and signs the operator in.
///
/// The session is bound to the `session_version` the subject was at while the verification
/// held its row locked. The version only ever grows, and it is read before the verification
/// and again, under a lock, in the transaction that stores the session: equal at both ends,
/// it was that in between. A subject that was recovered, signed out or erased while it
/// signed in gets no session.
pub(super) async fn finish(
    State(state): State<AdminState>,
    body: Bytes,
) -> Result<Response, AdminError> {
    let inner = &state.inner;
    let Ok(Finish {
        challenge_id,
        credential,
    }) = serde_json::from_slice(&body)
    else {
        return Err(AdminError::AuthenticationFailed);
    };
    let handle = credential.response.user_handle.as_ref();
    let claimed = handle.and_then(|handle| Uuid::from_slice(handle.as_ref()).ok());
    let before = match claimed {
        Some(sub) => active_session_version(&state, sub).await?,
        None => None,
    };
    // Always called, so that the challenge is spent whatever the response turns out to be.
    let verified = inner
        .webauthn
        .finish_authentication(&inner.realm, challenge_id, &credential);
    let outcome = verified.await?;
    let sub = outcome.sub;
    let Some(session_version) = before.filter(|_| claimed == Some(sub)) else {
        return Err(AdminError::AuthenticationFailed);
    };

    let mut tx = begin_realm_all_tenants_tx(&inner.pool, &inner.realm).await?;
    let current: Option<i64> = sqlx::query_scalar(
        "SELECT session_version FROM subjects \
         WHERE realm_id = app_realm_id() AND sub = $1 AND status = 'active' FOR SHARE",
    )
    .bind(sub)
    .fetch_optional(&mut *tx)
    .await?;
    if current != Some(session_version) {
        return Err(AdminError::AuthenticationFailed);
    }
    if let Err(refused) = operator_permissions(&mut tx, sub).await {
        if refused == AdminError::Forbidden {
            let reason = json!({ "reason": "not_an_operator" });
            let deny = AuditOutcome::Deny;
            let receipt = audit(&mut tx, sub, SESSION_START, deny, reason).await?;
            tx.commit().await?;
            state.notify(SESSION_START, "deny", &receipt);
        }
        return Err(refused);
    }
    let mut random = [0_u8; 32];
    if SystemRandom::new().fill(&mut random).is_err() {
        return Err(AdminError::Unavailable);
    }
    let token = URL_SAFE_NO_PAD.encode(random);
    debug_assert_eq!(token.len(), TOKEN_CHARS);
    sqlx::query(
        "INSERT INTO admin_sessions \
             (session_id, realm_id, sub, token_sha256, session_version, auth_time, \
              uv_verified_at, expires_at) \
         VALUES ($1, app_realm_id(), $2, $3, $4, $5, $5, \
                 clock_timestamp() + make_interval(secs => $6))",
    )
    .bind(Uuid::now_v7())
    .bind(sub)
    .bind(sha256(token.as_bytes()).as_slice())
    .bind(session_version)
    .bind(outcome.auth_time)
    .bind(SESSION_TTL.as_seconds_f64())
    .execute(&mut *tx)
    .await?;
    let allow = AuditOutcome::Allow;
    let receipt = audit(&mut tx, sub, SESSION_START, allow, json!({})).await?;
    tx.commit().await?;
    state.notify(SESSION_START, "allow", &receipt);

    // Read back like any later request would: what is answered is what is stored.
    let principal = load(&state, &token).await?;
    let cookie = state.cookie(&token, SESSION_TTL.whole_seconds());
    Ok(([(SET_COOKIE, cookie)], Json(principal.summary())).into_response())
}

/// `GET /admin/v1/session`: the operator of the request, and the CSRF token its mutating
/// requests must repeat.
pub(super) async fn current(principal: AdminPrincipal) -> Json<Value> {
    Json(principal.summary())
}

/// `POST /admin/v1/session/logout`: revokes the session and removes the cookie.
pub(super) async fn logout(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
) -> Result<Response, AdminError> {
    let mut tx = begin_realm_tx(&state.inner.pool, &principal.realm).await?;
    sqlx::query(
        "UPDATE admin_sessions SET revoked_at = clock_timestamp() \
         WHERE realm_id = app_realm_id() AND session_id = $1 AND revoked_at IS NULL",
    )
    .bind(principal.session_id)
    .execute(&mut *tx)
    .await?;
    let event = "admin.session.logout";
    let allow = AuditOutcome::Allow;
    let receipt = audit(&mut tx, principal.sub, event, allow, json!({})).await?;
    tx.commit().await?;
    state.notify(event, "allow", &receipt);
    let removed = state.cookie("", 0);
    Ok((StatusCode::NO_CONTENT, [(SET_COOKIE, removed)]).into_response())
}
