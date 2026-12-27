//! How far a deployment is set up, and what each of its realms holds.
//!
//! | route | answers |
//! |---|---|
//! | `GET /admin/v1/overview` | `operator_realm`, `admin_rp_id`, `checklist`, and `realm_id`, `kind` and the counts of every realm the configuration declares, by `realm_id` |
//! | `GET /admin/v1/realms/{realm}/summary` | `realm_id`, `kind`, `counts`, the first [`MAX_LISTED`] `clients` by `client_id` and `nhis` by `nhi_id` |
//!
//! Like the inventory of [`super::read`], these are for any operator with a live session, and
//! change nothing. Unlike it they are not of the operator's realm alone: they answer for every
//! realm the configuration declares, and a realm that is not declared is 404 `not_found`
//! before the database is asked. Each realm is read in a transaction of its own, under
//! row-level security: no query sees two of them.
//!
//! The counts are of subjects that are not deleted, of clients, of machine identities and
//! invitations that can still be used, and of organizations. A bootstrap token is not an
//! invitation. A client is listed without its redirect URIs, only how many it has, and a
//! machine identity whether it is live or not.

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::FromRow;
use sso_policy::model::RealmKind;
use sso_storage::RealmTx;
use time::OffsetDateTime;
use time::serde::rfc3339;
use uuid::Uuid;

use super::AdminState;
use super::auth::{AdminError, AdminPrincipal};
use super::mutate::{Answer, NOT_FOUND};
use super::read::{NoQuery, page, read_tx};
use crate::bootstrap::BOOTSTRAP_MARK;

/// Most clients, and most machine identities, a summary lists.
const MAX_LISTED: u32 = 100;

/// What a realm holds, `$1` being the mark of a bootstrap token.
const COUNTS: &str = "SELECT \
     (SELECT count(*) FROM subjects \
      WHERE realm_id = app_realm_id() AND status <> 'deleted') AS subjects, \
     (SELECT count(*) FROM clients WHERE realm_id = app_realm_id()) AS clients, \
     (SELECT count(*) FROM nhi_principals \
      WHERE realm_id = app_realm_id() AND revoked_at IS NULL \
        AND expires_at > clock_timestamp()) AS active_nhis, \
     (SELECT count(*) FROM realm_signup_invites \
      WHERE realm_id = app_realm_id() AND revoked_at IS NULL AND use_count < max_uses \
        AND expires_at > clock_timestamp() \
        AND allowed_email IS DISTINCT FROM $1) AS open_invites, \
     (SELECT count(*) FROM organizations WHERE realm_id = app_realm_id()) AS organizations";

/// Whether the operator `$1` has a passkey, and whether another way to prove who it is.
const OPERATOR: &str = "SELECT \
     EXISTS (SELECT 1 FROM webauthn_credentials \
             WHERE realm_id = app_realm_id() AND sub = $1), \
     EXISTS (SELECT 1 FROM recovery_codes \
             WHERE realm_id = app_realm_id() AND sub = $1 AND used_at IS NULL) \
     OR EXISTS (SELECT 1 FROM totp_enrollments \
                WHERE realm_id = app_realm_id() AND subject_id = $1 AND status = 'active')";

#[derive(Serialize, FromRow)]
struct Counts {
    subjects: i64,
    clients: i64,
    active_nhis: i64,
    open_invites: i64,
    organizations: i64,
}

impl Counts {
    async fn of(tx: &mut RealmTx) -> Result<Self, AdminError> {
        let counts = sqlx::query_as(COUNTS).bind(BOOTSTRAP_MARK);
        Ok(counts.fetch_one(&mut **tx).await?)
    }
}

#[derive(Serialize)]
struct RealmCounts<'a> {
    realm_id: &'a str,
    kind: RealmKind,
    #[serde(flatten)]
    counts: Counts,
}

/// `GET /admin/v1/overview`.
async fn overview(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    asked: Result<Query<NoQuery>, QueryRejection>,
) -> Answer {
    asked.map_err(|_| AdminError::InvalidRequest)?;
    let inner = &state.inner;
    let operator = sqlx::query_as(OPERATOR).bind(principal.sub);
    let mut tx = read_tx(&state, &principal.realm).await?;
    let (passkey, fallback): (bool, bool) = operator.fetch_one(&mut *tx).await?;
    drop(tx);

    let mut realms = Vec::with_capacity(inner.realms.len());
    for (realm_id, &kind) in &inner.realms {
        let counts = Counts::of(&mut read_tx(&state, realm_id).await?).await?;
        realms.push(RealmCounts {
            realm_id,
            kind,
            counts,
        });
    }
    let any = |count: fn(&Counts) -> i64| realms.iter().any(|realm| count(&realm.counts) > 0);
    let application = |realm: &RealmCounts| realm.kind != RealmKind::WorkforceAdmin;
    Ok(Json(json!({
        "operator_realm": inner.realm,
        "admin_rp_id": inner.rp_id,
        "checklist": {
            "operator_passkey_enrolled": passkey,
            "recovery_or_totp_ready": fallback,
            "application_realm_configured": realms.iter().any(application),
            "oidc_client_registered": any(|counts| counts.clients),
            "active_invite_exists": any(|counts| counts.open_invites),
            "nhi_principal_active": any(|counts| counts.active_nhis),
        },
        "realms": realms,
    })))
}

#[derive(Serialize, FromRow)]
struct ClientRow {
    client_id: String,
    tier: String,
    allowed_scopes: Vec<String>,
    redirect_uri_count: i32,
}

#[derive(Serialize, FromRow)]
struct NhiRow {
    nhi_id: Uuid,
    kind: String,
    owner_subject: Uuid,
    audiences: Vec<String>,
    scopes: Vec<String>,
    #[serde(with = "rfc3339")]
    expires_at: OffsetDateTime,
    revoked: bool,
}

/// `rows` as an array of no more bytes than a page has.
fn listed<T: Serialize>(rows: Vec<T>) -> Result<Value, AdminError> {
    Ok(page(rows, MAX_LISTED, |_| String::new())?["items"].take())
}

/// `GET /admin/v1/realms/{realm}/summary`.
async fn summary(
    State(state): State<AdminState>,
    _: AdminPrincipal,
    Path(realm): Path<String>,
    asked: Result<Query<NoQuery>, QueryRejection>,
) -> Answer {
    let kind = *state.inner.realms.get(&realm).ok_or(NOT_FOUND)?;
    asked.map_err(|_| AdminError::InvalidRequest)?;
    let mut tx = read_tx(&state, &realm).await?;
    let counts = Counts::of(&mut tx).await?;
    let clients: Vec<ClientRow> = sqlx::query_as(
        "SELECT client_id, tier, allowed_scopes[1:64] AS allowed_scopes, \
                cardinality(redirect_uris) AS redirect_uri_count \
         FROM clients WHERE realm_id = app_realm_id() \
         ORDER BY client_id COLLATE \"C\" LIMIT $1",
    )
    .bind(i64::from(MAX_LISTED))
    .fetch_all(&mut *tx)
    .await?;
    let nhis: Vec<NhiRow> = sqlx::query_as(
        "SELECT nhi_id, kind, owner_sub AS owner_subject, \
                allowed_audiences[1:64] AS audiences, allowed_scopes[1:64] AS scopes, \
                expires_at, revoked_at IS NOT NULL AS revoked \
         FROM nhi_principals WHERE realm_id = app_realm_id() \
         ORDER BY nhi_id LIMIT $1",
    )
    .bind(i64::from(MAX_LISTED))
    .fetch_all(&mut *tx)
    .await?;
    Ok(Json(json!({
        "realm_id": realm,
        "kind": kind,
        "counts": counts,
        "clients": listed(clients)?,
        "nhis": listed(nhis)?,
    })))
}

/// The two routes. [`super::build_admin_router`] puts them behind the session.
pub(super) fn router(state: AdminState) -> Router {
    Router::new()
        .route("/admin/v1/overview", get(overview))
        .route("/admin/v1/realms/{realm}/summary", get(summary))
        .with_state(state)
}
