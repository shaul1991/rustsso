//! Statements shared by the services: the subject row lock, refresh-token revocation, audit.
//!
//! Every transaction of this crate that changes what a subject may do first takes
//! `SELECT ... FOR UPDATE` on its `subjects` row, like `sso-webauthn` and `sso-oidc` do, so
//! such changes never interleave. Timestamps written under that lock come from
//! `clock_timestamp()`: the lock may have been waited for, and `now()` is the transaction's
//! start.

use serde_json::Value;
use sqlx::PgConnection;
use sso_storage::{AuditOutcome, NewAuditEvent, append_audit_event};
use uuid::Uuid;

use crate::Error;

/// Locks the subject's row until the transaction ends and returns its status and
/// `session_version`, or `None` if the realm of the transaction has no such subject.
pub(crate) async fn lock_subject(
    conn: &mut PgConnection,
    sub: Uuid,
) -> Result<Option<(String, i64)>, Error> {
    Ok(sqlx::query_as(
        "SELECT status, session_version FROM subjects \
         WHERE realm_id = app_realm_id() AND sub = $1 FOR UPDATE",
    )
    .bind(sub)
    .fetch_optional(conn)
    .await?)
}

/// [`lock_subject`], failing with [`Error::SubjectNotFound`] unless the subject is active.
/// Returns its `session_version`.
pub(crate) async fn lock_active_subject(conn: &mut PgConnection, sub: Uuid) -> Result<i64, Error> {
    match lock_subject(conn, sub).await? {
        Some((status, session_version)) if status == "active" => Ok(session_version),
        _ => Err(Error::SubjectNotFound),
    }
}

/// Revokes the subject's live refresh-token families, all of them or those of one client;
/// returns how many.
pub(crate) async fn revoke_refresh_families(
    conn: &mut PgConnection,
    sub: Uuid,
    client_id: Option<&str>,
    reason: &str,
) -> Result<u64, Error> {
    Ok(sqlx::query(
        "UPDATE refresh_token_families \
         SET revoked = TRUE, revoke_reason = $3, updated_at = clock_timestamp() \
         WHERE realm_id = app_realm_id() AND sub = $1 AND NOT revoked \
           AND ($2::text IS NULL OR client_id = $2)",
    )
    .bind(sub)
    .bind(client_id)
    .bind(reason)
    .execute(conn)
    .await?
    .rows_affected())
}

/// `SEC-19`: revokes the machine identities `sub` owns, for good; returns how many. Called
/// when the subject stops being active, in the same transaction and after its row was
/// locked. Reactivating the subject does not clear `revoked_at`.
pub(crate) async fn revoke_owned_nhis(conn: &mut PgConnection, sub: Uuid) -> Result<u64, Error> {
    Ok(sqlx::query(
        "UPDATE nhi_principals SET revoked_at = clock_timestamp() \
         WHERE realm_id = app_realm_id() AND owner_sub = $1 AND revoked_at IS NULL",
    )
    .bind(sub)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Takes a transaction-scoped advisory lock named by `key`.
pub(crate) async fn advisory_lock(conn: &mut PgConnection, key: &str) -> Result<(), Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(key)
        .execute(conn)
        .await?;
    Ok(())
}

/// An audit event of this crate.
pub(crate) struct Audit<'a> {
    pub tenant_id: Option<Uuid>,
    pub sub: Option<Uuid>,
    pub auth_method: &'a str,
    pub event_type: &'a str,
    pub outcome: AuditOutcome,
    pub ip_country: Option<&'a str>,
    pub metadata: Value,
}

/// Appends `event` to the realm of the transaction `conn` belongs to.
pub(crate) async fn audit(conn: &mut PgConnection, event: Audit<'_>) -> Result<(), Error> {
    let event = NewAuditEvent {
        tenant_id: event.tenant_id,
        subject_sub: event.sub,
        actor_sub: None,
        auth_method: event.auth_method,
        event_type: event.event_type,
        outcome: event.outcome,
        ip_country: event.ip_country,
        metadata: event.metadata,
    };
    append_audit_event(conn, &event).await?;
    Ok(())
}
