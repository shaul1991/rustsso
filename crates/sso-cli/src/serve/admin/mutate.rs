//! What an operator may change: the two mutations of `/admin/v1`.
//!
//! | route | answers |
//! |---|---|
//! | `POST /admin/v1/realms/{realm}/nhi/{uuid}/revoke` | `nhi_id`, `realm_id`, `status` (`"revoked"`), `revoked_at`, `already_revoked` |
//! | `POST /admin/v1/realms/{realm}/policy-requests/{id}/approve` | `id`, `realm_id`, `status`, `diff_sha256`, `required_approvals`, `approval_count`, `approved_at` |
//!
//! Both are behind [`super::auth::guard`] (the admin origin) and [`super::auth::authorize`]
//! (a live session and its CSRF token), and then ask for the operator's own realm, the
//! permission of the route, and a user verification no older than [`STEP_UP_MAX_AGE`].
//!
//! Nothing of that is trusted once the change is made. One transaction of
//! `rustsso_realm_admin` locks the session, its subject, the memberships and their tenants
//! `FOR SHARE` and judges them again ([`live_tx`]), locks the target `FOR UPDATE`, changes
//! it and appends the audit event. They commit together or not at all: a change whose audit
//! event cannot be written is not made.
//!
//! Approving is all the second route does. It never executes a change, whatever the count
//! of approvals becomes: executing one is an operation of its own that is off by default
//! ([`crate::serve::ops_runtime`]), and break-glass stays with the offline CLI. Only a
//! person approves (`SEC-24`): a subject that is also a row of `nhi_principals` is 403.
//!
//! A refusal is `{"error": "<code>"}`: those of [`AdminError`], and 404 `not_found`, 403
//! `self_approval_forbidden`, and 409 `request_not_pending`, `request_expired`,
//! `diff_mismatch`, `already_approved_by_caller` or `request_not_approvable`.

use std::fmt;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::de::{self, Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use sso_crypto::hash::constant_time_eq;
use sso_domain::Permission;
use sso_mcp::PERMISSION_POLICY_APPLY_APPROVE;
use sso_storage::{
    AuditOutcome, AuditReceipt, NewAuditEvent, RealmTx, StorageError, append_audit_event,
    begin_realm_all_tenants_tx,
};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::auth::{AdminError, AdminPrincipal};
use super::{AdminState, read};

/// Permission an operator needs to revoke a machine identity.
pub const PERMISSION_NHI_REVOKE: &str = "admin:nhi:revoke";
/// Oldest user verification a mutation accepts.
pub const STEP_UP_MAX_AGE: Duration = Duration::minutes(15);
/// `statement_timeout` and `lock_timeout` of a mutation, as PostgreSQL spells them.
const MUTATION_TIMEOUT: &str = "5s";

const NHI_REVOKED: &str = "admin.nhi.revoked";
const REQUEST_APPROVED: &str = "admin.policy_request.approved";

/// Why a mutation was refused.
#[derive(Debug)]
pub(super) enum Refusal {
    Admin(AdminError),
    Other(StatusCode, &'static str),
    /// With more in its body than the code.
    Explained(StatusCode, Value),
}

pub(super) const NOT_FOUND: Refusal = Refusal::Other(StatusCode::NOT_FOUND, "not_found");

pub(super) const fn conflict(code: &'static str) -> Refusal {
    Refusal::Other(StatusCode::CONFLICT, code)
}

impl<E: Into<AdminError>> From<E> for Refusal {
    fn from(err: E) -> Self {
        Self::Admin(err.into())
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match self {
            Self::Admin(err) => err.into_response(),
            Self::Other(status, code) => (status, Json(json!({ "error": code }))).into_response(),
            Self::Explained(status, body) => (status, Json(body)).into_response(),
        }
    }
}

pub(super) type Answer = Result<Json<Value>, Refusal>;

/// What the request itself must show before the database is asked: the operator's realm,
/// `permission`, and a fresh user verification.
fn gate(principal: &AdminPrincipal, realm: &str, permission: &str) -> Result<(), AdminError> {
    read::in_realm(principal, realm)?;
    principal.require(permission)?;
    if principal.fresh_uv_within(STEP_UP_MAX_AGE) {
        Ok(())
    } else {
        Err(AdminError::StepUpRequired)
    }
}

/// The id `text` spells the one way an answer of this API spells it: lower case, hyphenated.
pub(super) fn strict_uuid(text: &str) -> Result<Uuid, AdminError> {
    let id = Uuid::try_parse(text).ok();
    let id = id.filter(|id| id.as_hyphenated().to_string() == text);
    id.ok_or(AdminError::InvalidRequest)
}

/// The transaction a mutation runs in, opened only if [`judge`] lets `principal` pass.
pub(super) async fn live_tx(
    state: &AdminState,
    principal: &AdminPrincipal,
    permission: &str,
) -> Result<RealmTx, AdminError> {
    let mut tx = begin(&state.inner.pool, &principal.realm).await?;
    judge(&mut tx, principal, permission).await?;
    Ok(tx)
}

/// A transaction of `realm` on `pool`, connected as `rustsso_realm_admin` or a member of it,
/// in which no statement and no lock takes longer than [`MUTATION_TIMEOUT`].
pub(super) async fn begin(pool: &PgPool, realm: &str) -> Result<RealmTx, AdminError> {
    let mut tx = begin_realm_all_tenants_tx(pool, realm).await?;
    sqlx::query(
        "SELECT set_config('statement_timeout', $1, true), set_config('lock_timeout', $1, true)",
    )
    .bind(MUTATION_TIMEOUT)
    .execute(&mut *tx)
    .await?;
    Ok(tx)
}

/// Passes if `principal` is, at this moment and by the clock of the database, what the
/// request said it was: its session unexpired and unrevoked, its subject active and at the
/// session's `session_version`, the user verification fresh, and `permission` held in a live
/// membership of an active tenant. `conn` is in a transaction of its realm, and all of those
/// rows stay locked `FOR SHARE` until that ends.
pub(super) async fn judge(
    conn: &mut PgConnection,
    principal: &AdminPrincipal,
    permission: &str,
) -> Result<(), AdminError> {
    let fresh: Option<bool> = sqlx::query_scalar(
        "SELECT a.uv_verified_at >= clock_timestamp() - make_interval(secs => $3) \
         FROM admin_sessions a \
         JOIN subjects s ON s.realm_id = a.realm_id AND s.sub = a.sub \
         WHERE a.realm_id = app_realm_id() AND a.session_id = $1 AND a.sub = $2 \
           AND a.revoked_at IS NULL AND a.expires_at > clock_timestamp() \
           AND s.status = 'active' AND s.session_version = a.session_version \
           AND EXISTS (SELECT 1 FROM realms r \
                       WHERE r.realm_id = a.realm_id AND r.kind = 'workforce_admin') \
         FOR SHARE OF a, s",
    )
    .bind(principal.session_id)
    .bind(principal.sub)
    .bind(STEP_UP_MAX_AGE.as_seconds_f64())
    .fetch_optional(&mut *conn)
    .await?;
    match fresh {
        None => return Err(AdminError::Unauthenticated),
        Some(false) => return Err(AdminError::StepUpRequired),
        Some(true) => {}
    }
    let granted: Vec<Vec<String>> = sqlx::query_scalar(
        "SELECT m.permissions FROM tenant_memberships m \
         JOIN tenants t ON t.realm_id = m.realm_id AND t.tenant_id = m.tenant_id \
         WHERE m.realm_id = app_realm_id() AND m.sub = $1 AND m.revoked_at IS NULL \
           AND t.status = 'active' \
         FOR SHARE OF m, t",
    )
    .bind(principal.sub)
    .fetch_all(conn)
    .await?;
    let wanted = Permission::new(permission).map_err(|_| AdminError::Forbidden)?;
    let mut held = granted.into_iter().flatten();
    let covers = |held: String| Permission::new(held).is_ok_and(|held| held.covers(&wanted));
    if held.any(covers) {
        Ok(())
    } else {
        Err(AdminError::Forbidden)
    }
}

/// Appends the event of a change `principal` made to the transaction that makes it.
pub(super) async fn audit(
    conn: &mut PgConnection,
    principal: &AdminPrincipal,
    event_type: &str,
    metadata: Value,
) -> Result<AuditReceipt, StorageError> {
    let actor = format!("sub:{}", principal.sub);
    let event = NewAuditEvent {
        tenant_id: None,
        subject_sub: Some(principal.sub),
        actor_sub: Some(&actor),
        auth_method: "passkey",
        event_type,
        outcome: AuditOutcome::Allow,
        ip_country: None,
        metadata,
    };
    append_audit_event(conn, &event).await
}

pub(super) fn rfc3339(at: OffsetDateTime) -> Result<String, AdminError> {
    at.format(&Rfc3339).map_err(|_| AdminError::Unavailable)
}

/// `POST /admin/v1/realms/{realm}/nhi/{uuid}/revoke`: ends a machine identity of the
/// operator's realm, and with it every token it was issued. Asked again, it answers the
/// same with `already_revoked`, and writes nothing.
async fn revoke_nhi(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path((realm, nhi_id)): Path<(String, String)>,
) -> Answer {
    gate(&principal, &realm, PERMISSION_NHI_REVOKE)?;
    let nhi_id = strict_uuid(&nhi_id)?;
    let mut tx = live_tx(&state, &principal, PERMISSION_NHI_REVOKE).await?;
    let found: Option<Option<OffsetDateTime>> = sqlx::query_scalar(
        "SELECT revoked_at FROM nhi_principals \
         WHERE realm_id = app_realm_id() AND nhi_id = $1 FOR UPDATE",
    )
    .bind(nhi_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(before) = found else {
        return Err(NOT_FOUND);
    };
    let mut receipt = None;
    let revoked_at = if let Some(at) = before {
        at
    } else {
        let at: OffsetDateTime = sqlx::query_scalar(
            "UPDATE nhi_principals SET revoked_at = clock_timestamp() \
             WHERE realm_id = app_realm_id() AND nhi_id = $1 AND revoked_at IS NULL \
             RETURNING revoked_at",
        )
        .bind(nhi_id)
        .fetch_one(&mut *tx)
        .await?;
        let metadata = json!({ "nhi_id": nhi_id, "reason": "operator" });
        receipt = Some(audit(&mut tx, &principal, NHI_REVOKED, metadata).await?);
        at
    };
    tx.commit().await?;
    if let Some(receipt) = &receipt {
        state.notify(NHI_REVOKED, "allow", receipt);
    }
    Ok(Json(json!({
        "nhi_id": nhi_id,
        "realm_id": realm,
        "status": "revoked",
        "revoked_at": rfc3339(revoked_at)?,
        "already_revoked": before.is_some(),
    })))
}

/// What `approve` takes, and all it takes.
struct Approve {
    expected_diff_sha256: String,
}

/// From an object that names the digest once and names nothing else. Not from an array,
/// which a derived implementation takes for the struct, and not from an object that says
/// the digest twice, of which a parser that keeps the last would approve another one.
impl<'de> Deserialize<'de> for Approve {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = Approve;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object with `expected_diff_sha256`, once, and nothing else")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Approve, A::Error> {
                let mut expected = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key != "expected_diff_sha256" || expected.is_some() {
                        return Err(de::Error::custom("an unknown or repeated key"));
                    }
                    expected = Some(map.next_value()?);
                }
                let expected_diff_sha256 =
                    expected.ok_or_else(|| de::Error::missing_field("expected_diff_sha256"))?;
                Ok(Approve {
                    expected_diff_sha256,
                })
            }
        }
        deserializer.deserialize_map(Fields)
    }
}

/// `status, diff_sha256, requested_by, target_summary, approved_by_subs`, whether it lapsed.
type RequestRow = (String, String, String, Value, Vec<Uuid>, bool);

/// Whether `caller` filed the request: the subject its `requested_by` ends with, or one of
/// the `requester_subs` it names. `None` for a request that names no requester it can be
/// compared with, which excludes nobody and so is approved by nobody here.
fn is_requester(requested_by: &str, summary: &Value, caller: Uuid) -> Option<bool> {
    let filed_by = requested_by.rsplit_once("sub:").map(|(_, sub)| sub);
    let filed_by = filed_by.and_then(|sub| strict_uuid(sub).ok());
    let named = match summary.get("requester_subs") {
        None => Vec::new(),
        Some(subs) => {
            let subs = subs.as_array()?.iter();
            let subs = subs.map(|sub| Uuid::try_parse(sub.as_str()?).ok());
            subs.collect::<Option<Vec<Uuid>>>()?
        }
    };
    if filed_by.is_none() && named.is_empty() {
        return None;
    }
    Some(filed_by == Some(caller) || named.contains(&caller))
}

/// `POST /admin/v1/realms/{realm}/policy-requests/{id}/approve`: adds the operator's
/// approval to a pending `policy_apply` request of its realm, for the change whose digest
/// it was shown. The request becomes `approved` with the approval that completes its
/// `required_approvals`, and stays `pending` until then. Nothing is executed.
async fn approve_policy_request(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path((realm, id)): Path<(String, String)>,
    body: Bytes,
) -> Answer {
    let permission = PERMISSION_POLICY_APPLY_APPROVE;
    gate(&principal, &realm, permission)?;
    let id = strict_uuid(&id)?;
    let Ok(Approve {
        expected_diff_sha256: expected,
    }) = serde_json::from_slice(&body)
    else {
        return Err(AdminError::InvalidRequest.into());
    };
    let is_hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    if expected.len() != 64 || !expected.bytes().all(is_hex) {
        return Err(AdminError::InvalidRequest.into());
    }

    let mut tx = live_tx(&state, &principal, permission).await?;
    // SEC-24: only a person approves. A subject that is registered as a machine identity
    // is none, whatever it signed in with and whatever it was granted.
    let non_human: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM nhi_principals \
                        WHERE realm_id = app_realm_id() AND nhi_id = $1)",
    )
    .bind(principal.sub)
    .fetch_one(&mut *tx)
    .await?;
    if non_human {
        return Err(AdminError::Forbidden.into());
    }
    let row: Option<RequestRow> = sqlx::query_as(
        "SELECT status, diff_sha256, requested_by, target_summary, approved_by_subs, \
                expires_at <= clock_timestamp() \
         FROM hitl_approval_requests \
         WHERE realm_id = app_realm_id() AND request_id = $1 AND action_kind = 'policy_apply' \
         FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((status, diff_sha256, requested_by, summary, approved_by, lapsed)) = row else {
        return Err(NOT_FOUND);
    };
    if status != "pending" {
        return Err(conflict("request_not_pending"));
    }
    if lapsed {
        return Err(conflict("request_expired"));
    }
    if !constant_time_eq(diff_sha256.as_bytes(), expected.as_bytes()) {
        return Err(conflict("diff_mismatch"));
    }
    let required = summary.get("required_approvals").and_then(Value::as_i64);
    let required = required.filter(|required| (1..=99).contains(required));
    let requester = is_requester(&requested_by, &summary, principal.sub);
    let (Some(required), Some(requester)) = (required, requester) else {
        return Err(conflict("request_not_approvable"));
    };
    if requester {
        let code = "self_approval_forbidden";
        return Err(Refusal::Other(StatusCode::FORBIDDEN, code));
    }
    if approved_by.contains(&principal.sub) {
        return Err(conflict("already_approved_by_caller"));
    }

    // The transition carries its own conditions, judged at the instant it runs.
    let moved: Option<(String, i32)> = sqlx::query_as(
        "UPDATE hitl_approval_requests \
         SET approved_by_subs = array_append(approved_by_subs, $2), \
             status = CASE WHEN cardinality(approved_by_subs) + 1 >= $3 \
                           THEN 'approved' ELSE 'pending' END \
         WHERE realm_id = app_realm_id() AND request_id = $1 AND status = 'pending' \
           AND expires_at > clock_timestamp() AND NOT ($2 = ANY(approved_by_subs)) \
         RETURNING status, cardinality(approved_by_subs)",
    )
    .bind(id)
    .bind(principal.sub)
    .bind(required)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((status, approval_count)) = moved else {
        return Err(conflict("request_expired"));
    };
    let metadata = json!({
        "request_id": id, "diff_sha256": diff_sha256, "status": status,
        "required_approvals": required, "approval_count": approval_count,
    });
    let receipt = audit(&mut tx, &principal, REQUEST_APPROVED, metadata).await?;
    tx.commit().await?;
    state.notify(REQUEST_APPROVED, "allow", &receipt);
    // The table keeps no such time: it is that of the audit event of the same commit.
    let approved_at = (status == "approved").then(|| rfc3339(receipt.occurred_at));
    Ok(Json(json!({
        "id": id,
        "realm_id": realm,
        "status": status,
        "diff_sha256": diff_sha256,
        "required_approvals": required,
        "approval_count": approval_count,
        "approved_at": approved_at.transpose()?,
    })))
}

/// The mutating routes. [`super::build_admin_router`] puts them behind the session.
pub(super) fn router(state: AdminState) -> Router {
    let request = "/admin/v1/realms/{realm}/policy-requests/{id}/approve";
    Router::new()
        .route(
            "/admin/v1/realms/{realm}/nhi/{uuid}/revoke",
            post(revoke_nhi),
        )
        .route(request, post(approve_policy_request))
        .with_state(state)
}
