//! The SQL of this crate. Every function expects a tenant transaction of `sso-storage`.
//!
//! Row-level security already pins the realm and tenant; the statements name them again so
//! that they stay correct on a connection that bypasses it.
//!
//! Memberships are always read for one app: permissions held in another app of the same
//! tenant are never added in.

use serde_json::Value;
use sqlx::PgConnection;
use sso_storage::{AuditOutcome, NewAuditEvent, append_audit_event};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Error;
use crate::policy::{PdpCaller, Snapshot, auth_method_name};

/// Reads everything a decision depends on in one statement, i.e. from one snapshot.
pub(crate) async fn snapshot(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    app_id: &str,
    sub: Uuid,
) -> Result<Snapshot, Error> {
    type Row = (
        Option<String>,
        Option<String>,
        Option<i64>,
        Option<OffsetDateTime>,
        i64,
        Vec<String>,
    );
    let row: Row = sqlx::query_as(
        "SELECT \
           (SELECT status FROM tenants \
             WHERE realm_id = app_realm_id() AND tenant_id = $1), \
           (SELECT status FROM subjects WHERE realm_id = app_realm_id() AND sub = $2), \
           (SELECT session_version FROM subjects \
             WHERE realm_id = app_realm_id() AND sub = $2), \
           (SELECT max(locked_until) FROM recovery_cooldowns \
             WHERE realm_id = app_realm_id() AND sub = $2 AND locked_until > clock_timestamp()), \
           (SELECT count(*) FROM tenant_memberships \
             WHERE realm_id = app_realm_id() AND tenant_id = $1 AND sub = $2 AND app_id = $3 \
               AND revoked_at IS NULL), \
           ARRAY(SELECT DISTINCT permission \
                   FROM tenant_memberships m \
                  CROSS JOIN LATERAL unnest(m.permissions) AS permission \
                  WHERE m.realm_id = app_realm_id() AND m.tenant_id = $1 AND m.sub = $2 \
                    AND m.app_id = $3 AND m.revoked_at IS NULL)",
    )
    .bind(tenant_id)
    .bind(sub)
    .bind(app_id)
    .fetch_one(conn)
    .await?;
    Ok(Snapshot {
        tenant_status: row.0,
        subject_status: row.1,
        session_version: row.2,
        locked_until: row.3,
        memberships: row.4,
        permissions: row.5,
    })
}

/// Serialises the delegation changes of one tenant until the transaction ends.
///
/// Two changes in opposite directions between the same two subjects would otherwise each
/// hold a share lock on its grantor's memberships and wait for the other's.
pub(crate) async fn lock_tenant_delegations(
    conn: &mut PgConnection,
    tenant_id: Uuid,
) -> Result<(), Error> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('rustsso.delegation:' || $1::text, 0))",
    )
    .bind(tenant_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Share-locks the tenant's row and returns its status, or `None` if there is no such tenant.
pub(crate) async fn lock_tenant(
    conn: &mut PgConnection,
    tenant_id: Uuid,
) -> Result<Option<String>, Error> {
    Ok(sqlx::query_scalar(
        "SELECT status FROM tenants \
         WHERE realm_id = app_realm_id() AND tenant_id = $1 FOR SHARE",
    )
    .bind(tenant_id)
    .fetch_optional(conn)
    .await?)
}

/// Locks the subject's row (`FOR UPDATE` if `exclusive`, else `FOR SHARE`) and returns its
/// status and `session_version`, or `None` if the realm has no such subject.
pub(crate) async fn lock_subject(
    conn: &mut PgConnection,
    sub: Uuid,
    exclusive: bool,
) -> Result<Option<(String, i64)>, Error> {
    let statement = if exclusive {
        "SELECT status, session_version FROM subjects \
         WHERE realm_id = app_realm_id() AND sub = $1 FOR UPDATE"
    } else {
        "SELECT status, session_version FROM subjects \
         WHERE realm_id = app_realm_id() AND sub = $1 FOR SHARE"
    };
    Ok(sqlx::query_as(statement)
        .bind(sub)
        .fetch_optional(conn)
        .await?)
}

/// End of the subject's active recovery cooldown, if any. Compared with the wall clock, not
/// the transaction start: a lock may have been waited for.
pub(crate) async fn active_cooldown(
    conn: &mut PgConnection,
    sub: Uuid,
) -> Result<Option<OffsetDateTime>, Error> {
    Ok(sqlx::query_scalar(
        "SELECT max(locked_until) FROM recovery_cooldowns \
         WHERE realm_id = app_realm_id() AND sub = $1 AND locked_until > clock_timestamp()",
    )
    .bind(sub)
    .fetch_one(conn)
    .await?)
}

/// Share-locks the live memberships of `sub` in the tenant and returns app and permissions
/// of each.
pub(crate) async fn lock_live_memberships(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    sub: Uuid,
) -> Result<Vec<(String, Vec<String>)>, Error> {
    Ok(sqlx::query_as(
        "SELECT app_id, permissions FROM tenant_memberships \
         WHERE realm_id = app_realm_id() AND tenant_id = $1 AND sub = $2 \
           AND revoked_at IS NULL FOR SHARE",
    )
    .bind(tenant_id)
    .bind(sub)
    .fetch_all(conn)
    .await?)
}

/// Appends an audit event about `subject_sub` to the realm (and tenant) of the transaction.
/// `actor_sub` is whoever acted, when that is not the subject.
pub(crate) async fn audit(
    conn: &mut PgConnection,
    caller: &PdpCaller,
    subject_sub: Uuid,
    actor_sub: Option<Uuid>,
    event_type: &str,
    outcome: AuditOutcome,
    metadata: Value,
) -> Result<(), Error> {
    let actor_sub = actor_sub.map(|actor| actor.to_string());
    let event = NewAuditEvent {
        tenant_id: None,
        subject_sub: Some(subject_sub),
        actor_sub: actor_sub.as_deref(),
        auth_method: auth_method_name(caller.principal.auth_method),
        event_type,
        outcome,
        ip_country: None,
        metadata,
    };
    append_audit_event(conn, &event).await?;
    Ok(())
}
