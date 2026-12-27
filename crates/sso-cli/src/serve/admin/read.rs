//! What an operator may look at: the read-only routes of `/admin/v1`.
//!
//! | route | answers |
//! |---|---|
//! | `GET /admin/v1/status` | `status`, `database_ready`, `uptime_sec`, `version`, `revision`, `realm`, `active_realm_count`, `nhi_registry{enabled,count}`, `resource_servers{enabled,count}` |
//! | `GET /admin/v1/realms` | page of `realm_id`, `kind`, `mfa_policy`, `session_idle_sec`, `allow_self_recovery`, `impersonation_max_sec`, `created_at` |
//! | `GET /admin/v1/realms/{realm}/clients` | page of `client_id`, `tier`, `audience`, `redirect_uris`, `backchannel_logout_uri`, `allowed_scopes`, `auth_methods`, `access_ttl_sec`, `pairwise`, `updated_at` |
//! | `GET /admin/v1/realms/{realm}/nhi` | page (`source: "database"`) of `nhi_id`, `name`, `kind`, `status`, `owner_subject_id`, `allowed_scopes`, `allowed_audiences`, `expires_at`, `last_used_at`, `revoked_at`, `created_at` |
//! | `GET /admin/v1/realms/{realm}/resource-servers` | `enabled`, `count`, `items` of `resource_id`, `allowed_audiences` |
//! | `GET /admin/v1/realms/{realm}/audit/triage` | [`sso_mcp::AuditTriage`] |
//! | `GET /admin/v1/realms/{realm}/policy-requests` | page of `id`, `status`, `requester_subject_id`, `diff_sha256`, `required_approvals`, `approval_count`, `created_at`, `expires_at` |
//!
//! A page is `{"items": [...], "limit": n, "next_cursor": "..." | null}`: `?limit=` is 1 to
//! [`MAX_PAGE`] ([`DEFAULT_PAGE`] if absent), and `?cursor=` is the `next_cursor` of the page
//! before. A page is cut short of `limit`, with a `next_cursor`, before its rows would take
//! more than [`MAX_PAGE_BYTES`]. Every time is RFC 3339. A parameter that is unknown, out of
//! its bounds or holds a NUL is 400 `invalid_request` on every route, those that take none
//! included, and so is a `{realm}` that is not a realm slug.
//!
//! Every route is behind [`super::auth::authorize`], so nothing here runs for a request
//! without a live session of an operator. An operator's authority is its own realm: any
//! other `{realm}` is 403 before the database is asked, and the unnamed routes answer for
//! that realm alone; [`super::overview`] is what looks further. What is read is read as `rustsso_app`, in a read-only transaction of
//! that realm under row-level security, with a statement timeout.
//!
//! No answer carries a secret, a digest of one, a key, or a row's free-form JSON: each query
//! names its columns, and the two registries are the projection [`super::Registries`] took
//! when the server started.

use std::collections::BTreeSet;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::FromRow;
use sso_domain::{Audience, AuthMethod, Principal, RealmId};
use sso_mcp::{AuditQuery, AuditTriage, MAX_TRIAGE_EVENTS, MAX_TRIAGE_WINDOW, triage_audit};
use sso_storage::{RealmTx, begin_realm_tx};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use time::serde::rfc3339;
use uuid::Uuid;

use super::AdminState;
use super::auth::{AdminError, AdminPrincipal};

/// Most rows a page holds.
pub const MAX_PAGE: u32 = 100;
/// Rows of a page that does not say.
pub const DEFAULT_PAGE: u32 = 50;
/// Events the triage returns if it is not told how many.
const DEFAULT_TRIAGE_EVENTS: u32 = 50;
/// Most bytes the rows of a page serialise to: with what frames them, well under 512 KiB.
pub const MAX_PAGE_BYTES: usize = 448 * 1024;
/// Longest cursor or action prefix that is looked at.
const MAX_PARAMETER_CHARS: usize = 128;
/// `statement_timeout` of a read, as PostgreSQL spells it.
const READ_TIMEOUT: &str = "3s";

type Answer = Result<Json<Value>, AdminError>;

/// `?limit=&cursor=`, and nothing else.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Page {
    limit: Option<u32>,
    cursor: Option<String>,
}

impl Page {
    /// The limit and the cursor asked for, within their bounds.
    pub(super) fn bounds(
        asked: Result<Query<Self>, QueryRejection>,
    ) -> Result<(u32, Option<String>), AdminError> {
        let Ok(Query(Self { limit, cursor })) = asked else {
            return Err(AdminError::InvalidRequest);
        };
        let limit = limit.unwrap_or(DEFAULT_PAGE);
        let cursor_fits = cursor
            .as_ref()
            .is_none_or(|cursor| (1..=MAX_PARAMETER_CHARS).contains(&cursor.len()) && text(cursor));
        if (1..=MAX_PAGE).contains(&limit) && cursor_fits {
            Ok((limit, cursor))
        } else {
            Err(AdminError::InvalidRequest)
        }
    }

    /// [`Self::bounds`] for a list whose cursor is a UUID.
    pub(super) fn by_uuid(
        asked: Result<Query<Self>, QueryRejection>,
    ) -> Result<(u32, Option<Uuid>), AdminError> {
        let (limit, cursor) = Self::bounds(asked)?;
        let cursor = cursor.map(|cursor| Uuid::try_parse(&cursor));
        let cursor = cursor.transpose().map_err(|_| AdminError::InvalidRequest)?;
        Ok((limit, cursor))
    }
}

/// Whether `parameter` can be bound as text: PostgreSQL takes no NUL.
fn text(parameter: &str) -> bool {
    !parameter.contains('\0')
}

/// No query parameter at all.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NoQuery {}

/// The page of at most `limit` of `rows`, which were fetched one beyond it to learn whether
/// more follow; `key` is what the next page starts after. The page ends before the row that
/// would take it beyond [`MAX_PAGE_BYTES`], and the next one starts there.
///
/// # Errors
///
/// [`AdminError::Unavailable`] for a row that is larger than a page by itself.
pub(super) fn page<T: Serialize>(
    rows: Vec<T>,
    limit: u32,
    key: impl Fn(&T) -> String,
) -> Result<Value, AdminError> {
    let (limit, fetched) = (limit as usize, rows.len());
    let (mut items, mut bytes) = (Vec::new(), 0);
    for row in rows.into_iter().take(limit) {
        let item = serde_json::to_vec(&row).map_err(|_| AdminError::Unavailable)?;
        bytes += item.len() + 1;
        if bytes > MAX_PAGE_BYTES {
            break;
        }
        items.push(row);
    }
    if items.is_empty() && fetched > 0 {
        tracing::error!("a row of the admin API is larger than a page");
        return Err(AdminError::Unavailable);
    }
    let next_cursor = items.last().filter(|_| fetched > items.len()).map(key);
    Ok(json!({ "items": items, "limit": limit, "next_cursor": next_cursor }))
}

/// Passes if `realm` is a realm slug and the realm of `principal`.
///
/// # Errors
///
/// [`AdminError::InvalidRequest`], then [`AdminError::Forbidden`].
pub(super) fn in_realm(principal: &AdminPrincipal, realm: &str) -> Result<RealmId, AdminError> {
    let slug = realm_slug(realm)?;
    principal.require_realm(realm)?;
    Ok(slug)
}

/// `realm` if the check constraint of `realms.realm_id` takes it, which is stricter than a
/// [`RealmId`].
pub(super) fn realm_slug(realm: &str) -> Result<RealmId, AdminError> {
    let rest = realm.strip_prefix(|first: char| first.is_ascii_lowercase());
    let is_slug = realm.len() <= 63
        && rest.is_some_and(|rest| {
            let allowed =
                |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-".contains(&c);
            rest.bytes().all(allowed)
        });
    let slug = RealmId::new(realm).ok().filter(|_| is_slug);
    slug.ok_or(AdminError::InvalidRequest)
}

/// A read-only transaction of `realm` as `rustsso_app`, bounded by [`READ_TIMEOUT`].
pub(super) async fn read_tx(state: &AdminState, realm: &str) -> Result<RealmTx, AdminError> {
    let mut tx = begin_realm_tx(&state.inner.app_pool, realm).await?;
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *tx)
        .await?;
    // SET takes no bind parameter; the value is a constant of this module.
    let timeout = format!("SET LOCAL statement_timeout = '{READ_TIMEOUT}'");
    sqlx::query(sqlx::AssertSqlSafe(timeout))
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// `GET /admin/v1/status`: whether the server can work, and what it started with. The
/// counts are those of the operator's realm, read like everything else: a database that
/// does not answer in [`READ_TIMEOUT`] is `degraded`.
async fn status(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    asked: Result<Query<NoQuery>, QueryRejection>,
) -> Answer {
    asked.map_err(|_| AdminError::InvalidRequest)?;
    let inner = &state.inner;
    let realm = principal.realm.as_str();
    let counted = async {
        let mut tx = read_tx(&state, realm).await?;
        let count = sqlx::query_scalar("SELECT count(*) FROM realms WHERE realm_id = $1");
        Ok::<i64, AdminError>(count.bind(realm).fetch_one(&mut *tx).await?)
    };
    let realms = counted.await;
    let ready = inner.readiness.check().await.is_ok() && realms.is_ok();
    let registries = &inner.registries;
    let nhi = registries.nhi.as_ref();
    let resource_servers = registries.resource_servers.as_ref();
    Ok(Json(json!({
        "status": if ready { "ok" } else { "degraded" },
        "database_ready": ready,
        "uptime_sec": inner.started.elapsed().as_secs(),
        "version": env!("CARGO_PKG_VERSION"),
        "revision": option_env!("RUSTSSO_BUILD_REVISION"),
        "realm": realm,
        "active_realm_count": realms.unwrap_or(0),
        "nhi_registry": {
            "enabled": nhi.is_some(),
            "count": nhi.and_then(|counts| counts.get(realm)).copied().unwrap_or(0),
        },
        "resource_servers": {
            "enabled": resource_servers.is_some(),
            "count": resource_servers.and_then(|all| all.get(realm)).map_or(0, BTreeSet::len),
        },
    })))
}

#[derive(Serialize, FromRow)]
struct RealmRow {
    realm_id: String,
    kind: String,
    mfa_policy: String,
    session_idle_sec: i32,
    allow_self_recovery: bool,
    impersonation_max_sec: i32,
    #[serde(with = "rfc3339")]
    created_at: OffsetDateTime,
}

/// `GET /admin/v1/realms`: the realms the operator has authority over, which is its own.
/// `realms` has no row-level security, so the query names the realm itself.
async fn realms(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    asked: Result<Query<Page>, QueryRejection>,
) -> Answer {
    let (limit, cursor) = Page::bounds(asked)?;
    let mut tx = read_tx(&state, &principal.realm).await?;
    let rows: Vec<RealmRow> = sqlx::query_as(
        "SELECT realm_id, kind, mfa_policy, session_idle_sec, allow_self_recovery, \
                impersonation_max_sec, created_at \
         FROM realms \
         WHERE realm_id = $1 AND ($2::text IS NULL OR realm_id COLLATE \"C\" > $2) \
         ORDER BY realm_id COLLATE \"C\" LIMIT $3",
    )
    .bind(&principal.realm)
    .bind(cursor)
    .bind(i64::from(limit) + 1)
    .fetch_all(&mut *tx)
    .await?;
    Ok(Json(page(rows, limit, |realm| realm.realm_id.clone())?))
}

#[derive(Serialize, FromRow)]
struct ClientRow {
    client_id: String,
    tier: String,
    audience: String,
    redirect_uris: Vec<String>,
    backchannel_logout_uri: Option<String>,
    allowed_scopes: Vec<String>,
    auth_methods: Vec<String>,
    access_ttl_sec: i32,
    /// Whether its subjects are pairwise; the sector itself is not shown.
    pairwise: bool,
    #[serde(with = "rfc3339")]
    updated_at: OffsetDateTime,
}

/// `GET /admin/v1/realms/{realm}/clients`: the reconciled clients, by `client_id`.
async fn clients(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path(realm): Path<String>,
    asked: Result<Query<Page>, QueryRejection>,
) -> Answer {
    in_realm(&principal, &realm)?;
    let (limit, cursor) = Page::bounds(asked)?;
    let mut tx = read_tx(&state, &realm).await?;
    let rows: Vec<ClientRow> = sqlx::query_as(
        "SELECT client_id, tier, audience, redirect_uris[1:32] AS redirect_uris, \
                backchannel_logout_uri, allowed_scopes[1:64] AS allowed_scopes, \
                auth_methods[1:16] AS auth_methods, access_ttl_sec, \
                pairwise_sector IS NOT NULL AS pairwise, updated_at \
         FROM clients \
         WHERE realm_id = app_realm_id() AND ($1::text IS NULL OR client_id COLLATE \"C\" > $1) \
         ORDER BY client_id COLLATE \"C\" LIMIT $2",
    )
    .bind(cursor)
    .bind(i64::from(limit) + 1)
    .fetch_all(&mut *tx)
    .await?;
    Ok(Json(page(rows, limit, |client| client.client_id.clone())?))
}

#[derive(Serialize, FromRow)]
struct NhiRow {
    nhi_id: Uuid,
    name: String,
    kind: String,
    /// `active`, `expired` or `revoked`, as of this answer.
    status: String,
    owner_subject_id: Uuid,
    allowed_scopes: Vec<String>,
    allowed_audiences: Vec<String>,
    #[serde(with = "rfc3339")]
    expires_at: OffsetDateTime,
    #[serde(with = "rfc3339::option")]
    last_used_at: Option<OffsetDateTime>,
    #[serde(with = "rfc3339::option")]
    revoked_at: Option<OffsetDateTime>,
    #[serde(with = "rfc3339")]
    created_at: OffsetDateTime,
}

/// `GET /admin/v1/realms/{realm}/nhi`: the machine identities the database has, by
/// `nhi_id`. Those are rows, not the declarations they were reconciled from and not the key
/// registry: whether one can authenticate is not said here.
async fn nhi(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path(realm): Path<String>,
    asked: Result<Query<Page>, QueryRejection>,
) -> Answer {
    in_realm(&principal, &realm)?;
    let (limit, cursor) = Page::by_uuid(asked)?;
    let mut tx = read_tx(&state, &realm).await?;
    let rows: Vec<NhiRow> = sqlx::query_as(
        "SELECT nhi_id, name, kind, \
                CASE WHEN revoked_at IS NOT NULL THEN 'revoked' \
                     WHEN expires_at <= clock_timestamp() THEN 'expired' \
                     ELSE 'active' END AS status, \
                owner_sub AS owner_subject_id, allowed_scopes[1:64] AS allowed_scopes, \
                allowed_audiences[1:64] AS allowed_audiences, expires_at, last_used_at, \
                revoked_at, created_at \
         FROM nhi_principals \
         WHERE realm_id = app_realm_id() AND ($1::uuid IS NULL OR nhi_id > $1) \
         ORDER BY nhi_id LIMIT $2",
    )
    .bind(cursor)
    .bind(i64::from(limit) + 1)
    .fetch_all(&mut *tx)
    .await?;
    let mut answer = page(rows, limit, |nhi| nhi.nhi_id.to_string())?;
    answer["source"] = json!("database");
    Ok(Json(answer))
}

/// `GET /admin/v1/realms/{realm}/resource-servers`: the audiences that had a resource
/// server when the server started. One entry per audience, however many credentials it has.
async fn resource_servers(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path(realm): Path<String>,
    asked: Result<Query<NoQuery>, QueryRejection>,
) -> Answer {
    in_realm(&principal, &realm)?;
    asked.map_err(|_| AdminError::InvalidRequest)?;
    let registry = state.inner.registries.resource_servers.as_ref();
    let audiences = registry.and_then(|all| all.get(&realm));
    let items: Vec<Value> = audiences
        .into_iter()
        .flatten()
        .map(|audience| json!({ "resource_id": audience, "allowed_audiences": [audience] }))
        .collect();
    Ok(Json(json!({
        "enabled": registry.is_some(),
        "count": items.len(),
        "items": items,
    })))
}

/// `?since=&until=&action_prefix=&limit=`, and nothing else.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Window {
    since: Option<String>,
    until: Option<String>,
    action_prefix: Option<String>,
    limit: Option<u32>,
}

/// `GET /admin/v1/realms/{realm}/audit/triage`: what [`triage_audit`] makes of the newest
/// realm-level audit events of the window, which ends now and is seven days long unless
/// `since` and `until` (RFC 3339, with `Z`) say otherwise. Its limits are those of
/// `sso-mcp`: seven days, 1000 rows scanned, 200 events, 3 seconds, 64 KiB; subjects and
/// actors are pseudonyms, and no metadata is read.
async fn audit_triage(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path(realm): Path<String>,
    asked: Result<Query<Window>, QueryRejection>,
) -> Result<Json<AuditTriage>, AdminError> {
    let realm_id = in_realm(&principal, &realm)?;
    let Query(window) = asked.map_err(|_| AdminError::InvalidRequest)?;
    let at = |given: Option<String>| {
        let parsed = given.map(|text| OffsetDateTime::parse(&text, &Rfc3339));
        parsed.transpose().map_err(|_| AdminError::InvalidRequest)
    };
    let until = at(window.until)?.unwrap_or_else(OffsetDateTime::now_utc);
    let since = at(window.since)?.unwrap_or(until - MAX_TRIAGE_WINDOW);
    let limit = window.limit.unwrap_or(DEFAULT_TRIAGE_EVENTS);
    let prefix_fits = window
        .action_prefix
        .as_ref()
        .is_none_or(|prefix| prefix.len() <= MAX_PARAMETER_CHARS && text(prefix));
    if !(1..=MAX_TRIAGE_EVENTS).contains(&limit) || !prefix_fits {
        return Err(AdminError::InvalidRequest);
    }
    let caller = Principal {
        sub: principal.sub,
        act: None,
        realm: realm_id,
        tenant_id: None,
        aud: Audience::new("rustsso-admin").map_err(|_| AdminError::Unavailable)?,
        scopes: BTreeSet::new(),
        auth_method: AuthMethod::Passkey,
        imp_ro: false,
    };
    let query = AuditQuery {
        realm,
        since,
        until,
        action_prefix: window.action_prefix,
        subject_sub: None,
        limit,
    };
    let inner = &state.inner;
    let triaged = triage_audit(&inner.app_pool, &inner.pseudonym_key, &caller, &query).await;
    triaged.map(Json).map_err(|err| match err {
        sso_mcp::Error::InvalidArgument(_) => AdminError::InvalidRequest,
        sso_mcp::Error::Forbidden(_) => AdminError::Forbidden,
        err => {
            tracing::error!(error = %err, "the admin API could not triage the audit log");
            AdminError::Unavailable
        }
    })
}

#[derive(Serialize, FromRow)]
struct PolicyRequest {
    id: Uuid,
    /// As stored, except that one nobody can approve or execute any more is `expired`.
    status: String,
    /// `None` for a requester that is not written as a subject.
    requester_subject_id: Option<Uuid>,
    diff_sha256: String,
    required_approvals: Option<i32>,
    approval_count: i32,
    #[serde(with = "rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "rfc3339")]
    expires_at: OffsetDateTime,
}

/// `GET /admin/v1/realms/{realm}/policy-requests`: the `policy_apply` change requests,
/// newest first. Of what a request is about, only the digest that binds it: neither the
/// changes nor who approved.
async fn policy_requests(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path(realm): Path<String>,
    asked: Result<Query<Page>, QueryRejection>,
) -> Answer {
    in_realm(&principal, &realm)?;
    let (limit, cursor) = Page::by_uuid(asked)?;
    let mut tx = read_tx(&state, &realm).await?;
    let rows: Vec<PolicyRequest> = sqlx::query_as(
        "SELECT request_id AS id, \
                CASE WHEN status IN ('pending', 'approved') AND expires_at <= clock_timestamp() \
                     THEN 'expired' ELSE status END AS status, \
                substring(requested_by from 'sub:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$')::uuid \
                    AS requester_subject_id, \
                diff_sha256, \
                CASE WHEN jsonb_typeof(target_summary -> 'required_approvals') = 'number' \
                     THEN least(greatest((target_summary ->> 'required_approvals')::numeric, 0), 99)::int \
                END AS required_approvals, \
                cardinality(approved_by_subs) AS approval_count, created_at, expires_at \
         FROM hitl_approval_requests \
         WHERE realm_id = app_realm_id() AND action_kind = 'policy_apply' \
           AND ($1::uuid IS NULL OR request_id < $1) \
         ORDER BY request_id DESC LIMIT $2",
    )
    .bind(cursor)
    .bind(i64::from(limit) + 1)
    .fetch_all(&mut *tx)
    .await?;
    Ok(Json(page(rows, limit, |request| request.id.to_string())?))
}

/// The read-only routes. [`super::build_admin_router`] puts them behind the session.
pub(super) fn router(state: AdminState) -> Router {
    Router::new()
        .route("/admin/v1/status", get(status))
        .route("/admin/v1/realms", get(realms))
        .route("/admin/v1/realms/{realm}/clients", get(clients))
        .route("/admin/v1/realms/{realm}/nhi", get(nhi))
        .route(
            "/admin/v1/realms/{realm}/resource-servers",
            get(resource_servers),
        )
        .route("/admin/v1/realms/{realm}/audit/triage", get(audit_triage))
        .route(
            "/admin/v1/realms/{realm}/policy-requests",
            get(policy_requests),
        )
        .with_state(state)
}
