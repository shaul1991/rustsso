//! Who may come in: the invitations and the organizations of a realm.
//!
//! | route | answers |
//! |---|---|
//! | `GET /admin/v1/realms/{realm}/invites` | page of `id`, `allowed_email`, `max_uses`, `use_count`, `expires_at`, `revoked_at`, `created_at`, newest first |
//! | `POST /admin/v1/realms/{realm}/invites` | one of these, and `code`, which is never readable again |
//! | `DELETE /admin/v1/realms/{realm}/invites/{id}` | the invitation, revoked |
//! | `GET /admin/v1/realms/{realm}/organizations` | page of `id`, `slug`, `display_name`, `status`, `created_at`, by slug |
//! | `POST /admin/v1/realms/{realm}/organizations` | one of these |
//!
//! Everywhere else an operator's authority ends at its own realm. Here it cannot: only an
//! `ecosystem` realm takes invitations, and operators are subjects of the `workforce_admin`
//! realm. So these routes take any realm the configuration declares, and always ask for the
//! permission by name, to read as well as to change: [`PERMISSION_INVITES_MANAGE`],
//! [`PERMISSION_ORGANIZATIONS_MANAGE`]. A realm that is not declared is 403 like any other
//! that is not the operator's, before the database is asked.
//!
//! A change also needs the admin origin, the CSRF token of the session and a user
//! verification no older than [`STEP_UP_MAX_AGE`]. It holds the operator's session, subject
//! and memberships locked while it is made ([`super::mutate::live_tx`]), in a transaction of
//! its own that has the audit event of the target realm. The event of the operator's realm
//! follows in the first transaction: if that fails the request is 503 and the change stays,
//! with its own event on record.
//!
//! A refusal is `{"error": "<code>"}`: those of [`AdminError`], 404 `not_found`, and 409
//! `realm_not_invitable` or `slug_taken`.

use std::future::Future;

use axum::body::Bytes;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::Serialize;
use serde_json::{Value, json};
use sso_storage::{
    AuditOutcome, NewAuditEvent, Organization, OrganizationStatus, PgOrganizationStore,
    StorageError, append_audit_event, begin_realm_tx,
};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::auth::{AdminError, AdminPrincipal};
use super::me::Members;
use super::mutate::{Answer, NOT_FOUND, Refusal, audit, conflict, live_tx, strict_uuid};
use super::read::{Page, page, read_tx, realm_slug};
use super::{AdminState, STEP_UP_MAX_AGE};
use crate::bootstrap::{BootstrapError, InviteService};

/// Permission an operator needs to see, create and revoke invitations.
pub const PERMISSION_INVITES_MANAGE: &str = "admin:invites:manage";
/// Permission an operator needs to see and create organizations.
pub const PERMISSION_ORGANIZATIONS_MANAGE: &str = "admin:organizations:manage";

const INVITE_CREATED: &str = "admin.invite.created";
const INVITE_REVOKED: &str = "admin.invite.revoked";
const ORGANIZATION_CREATED: &str = "admin.organization.created";

/// Passes if `principal` holds `permission` and `realm` is one this server was configured
/// with.
fn may(
    state: &AdminState,
    principal: &AdminPrincipal,
    realm: &str,
    permission: &str,
) -> Result<(), AdminError> {
    realm_slug(realm)?;
    if !state.inner.realms.contains_key(realm) {
        return Err(AdminError::Forbidden);
    }
    principal.require(permission)
}

/// [`may`], for a change.
fn may_change(
    state: &AdminState,
    principal: &AdminPrincipal,
    realm: &str,
    permission: &str,
) -> Result<(), AdminError> {
    may(state, principal, realm, permission)?;
    let fresh = principal.fresh_uv_within(STEP_UP_MAX_AGE);
    fresh.then_some(()).ok_or(AdminError::StepUpRequired)
}

/// Makes `change` while the authority of `principal` is locked, then records `event` in the
/// operator's realm with the metadata `describe` gives.
async fn changed<T>(
    state: &AdminState,
    principal: &AdminPrincipal,
    (permission, event): (&str, &'static str),
    change: impl Future<Output = Result<T, Refusal>>,
    describe: impl FnOnce(&T) -> Value,
) -> Result<T, Refusal> {
    let mut tx = live_tx(state, principal, permission).await?;
    let made = change.await?;
    let receipt = audit(&mut tx, principal, event, describe(&made)).await?;
    tx.commit().await?;
    state.notify(event, "allow", &receipt);
    Ok(made)
}

fn refused(err: BootstrapError) -> Refusal {
    match err {
        BootstrapError::RealmNotInvitable => conflict("realm_not_invitable"),
        BootstrapError::InviteNotFound => NOT_FOUND,
        BootstrapError::InvalidInput(_) => AdminError::InvalidRequest.into(),
        BootstrapError::Storage(err) => err.into(),
        _ => AdminError::Unavailable.into(),
    }
}

async fn list_invites(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path(realm): Path<String>,
    asked: Result<Query<Page>, QueryRejection>,
) -> Answer {
    may(&state, &principal, &realm, PERMISSION_INVITES_MANAGE)?;
    let (limit, after) = Page::by_uuid(asked)?;
    let invites = InviteService::new(state.inner.app_pool.clone(), Some(principal.sub));
    let rows = invites.page_of_invites(&realm, after, Some(limit + 1));
    let rows = rows.await.map_err(refused)?;
    Ok(Json(page(rows, limit, |invite| invite.id.to_string())?))
}

/// `{ allowed_email, max_uses, ttl_secs }`: the last two are required.
async fn create_invite(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path(realm): Path<String>,
    body: Bytes,
) -> Answer {
    may_change(&state, &principal, &realm, PERMISSION_INVITES_MANAGE)?;
    let mut members = Members::of(&body, &["allowed_email", "max_uses", "ttl_secs"])?;
    if members.0.get("allowed_email").is_some_and(Value::is_null) {
        members.0.remove("allowed_email");
    }
    let email = members.text("allowed_email")?;
    let number = |name: &str| {
        let number = members.0.get(name).and_then(Value::as_u64);
        number.and_then(|number| u32::try_from(number).ok())
    };
    let (Some(max_uses), Some(ttl)) = (number("max_uses"), number("ttl_secs")) else {
        return Err(AdminError::InvalidRequest.into());
    };
    let invites = InviteService::new(state.inner.app_pool.clone(), Some(principal.sub));
    let create = async {
        let ttl = Duration::seconds(i64::from(ttl));
        let created = invites.create_invite(&realm, email.as_deref(), max_uses, ttl);
        created.await.map_err(refused)
    };
    let named = (PERMISSION_INVITES_MANAGE, INVITE_CREATED);
    let created = changed(
        &state,
        &principal,
        named,
        create,
        |created| json!({ "realm_id": realm, "invite_id": created.invite.id }),
    );
    let created = created.await?;
    let mut answer = json!(created.invite);
    answer["code"] = json!(created.code.expose());
    Ok(Json(answer))
}

async fn revoke_invite(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path((realm, id)): Path<(String, String)>,
    body: Bytes,
) -> Answer {
    may_change(&state, &principal, &realm, PERMISSION_INVITES_MANAGE)?;
    if !body.is_empty() {
        return Err(AdminError::InvalidRequest.into());
    }
    let id = strict_uuid(&id)?;
    let invites = InviteService::new(state.inner.app_pool.clone(), Some(principal.sub));
    let revoke = async { invites.revoke_invite(&realm, id).await.map_err(refused) };
    let named = (PERMISSION_INVITES_MANAGE, INVITE_REVOKED);
    let revoked = changed(
        &state,
        &principal,
        named,
        revoke,
        |_| json!({ "realm_id": realm, "invite_id": id }),
    );
    Ok(Json(json!(revoked.await?)))
}

/// An organization as the console shows it.
#[derive(Serialize)]
struct Row {
    id: Uuid,
    slug: String,
    display_name: String,
    status: &'static str,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
}

impl From<Organization> for Row {
    fn from(of: Organization) -> Self {
        Self {
            id: of.id,
            slug: of.slug,
            display_name: of.display_name,
            status: match of.status {
                OrganizationStatus::Active => "active",
                OrganizationStatus::Disabled => "disabled",
            },
            created_at: of.created_at,
        }
    }
}

async fn list_organizations(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path(realm): Path<String>,
    asked: Result<Query<Page>, QueryRejection>,
) -> Answer {
    may(&state, &principal, &realm, PERMISSION_ORGANIZATIONS_MANAGE)?;
    let (limit, after) = Page::bounds(asked)?;
    let mut tx = read_tx(&state, &realm).await?;
    let rows = PgOrganizationStore::new(&mut tx)
        .list(after.as_deref(), limit + 1)
        .await?;
    let rows: Vec<Row> = rows.into_iter().map(Row::from).collect();
    Ok(Json(page(rows, limit, |row| row.slug.clone())?))
}

/// `{ slug, display_name }`, both required.
async fn create_organization(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path(realm): Path<String>,
    body: Bytes,
) -> Answer {
    may_change(&state, &principal, &realm, PERMISSION_ORGANIZATIONS_MANAGE)?;
    let mut members = Members::of(&body, &["slug", "display_name"])?;
    let (slug, name) = (members.text("slug")?, members.text("display_name")?);
    let (Some(slug), Some(name)) = (slug, name) else {
        return Err(AdminError::InvalidRequest.into());
    };
    let name = name.trim();
    if slug.contains('\0') || name.chars().any(char::is_control) {
        return Err(AdminError::InvalidRequest.into());
    }
    let create = async {
        let mut tx = begin_realm_tx(&state.inner.app_pool, &realm).await?;
        let created = PgOrganizationStore::new(&mut tx).create(&slug, name).await;
        let created = created.map_err(|err| match err {
            StorageError::Conflict => conflict("slug_taken"),
            StorageError::InvalidInput(_) => AdminError::InvalidRequest.into(),
            err => err.into(),
        })?;
        let actor = principal.sub.to_string();
        let event = NewAuditEvent {
            tenant_id: None,
            subject_sub: None,
            actor_sub: Some(&actor),
            auth_method: "admin_session",
            event_type: "realm.organization.create",
            outcome: AuditOutcome::Allow,
            ip_country: None,
            metadata: json!({ "organization_id": created.id, "slug": created.slug }),
        };
        append_audit_event(&mut tx, &event).await?;
        tx.commit().await?;
        Ok(created)
    };
    let named = (PERMISSION_ORGANIZATIONS_MANAGE, ORGANIZATION_CREATED);
    let created = changed(
        &state,
        &principal,
        named,
        create,
        |created| json!({ "realm_id": realm, "organization_id": created.id }),
    );
    Ok(Json(json!(Row::from(created.await?))))
}

pub(super) fn router(state: AdminState) -> Router {
    Router::new()
        .route(
            "/admin/v1/realms/{realm}/invites",
            get(list_invites).post(create_invite),
        )
        .route(
            "/admin/v1/realms/{realm}/invites/{id}",
            delete(revoke_invite),
        )
        .route(
            "/admin/v1/realms/{realm}/organizations",
            get(list_organizations).post(create_organization),
        )
        .with_state(state)
}
