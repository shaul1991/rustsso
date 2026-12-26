//! Audit events written by this crate.

use serde_json::Value;
use sqlx::PgConnection;
use sso_storage::{AuditOutcome, NewAuditEvent, append_audit_event};
use uuid::Uuid;

use crate::Error;

/// Appends an event about `sub` to the realm of the transaction `conn` belongs to.
pub(crate) async fn record(
    conn: &mut PgConnection,
    sub: Uuid,
    auth_method: &str,
    event_type: &str,
    outcome: AuditOutcome,
    metadata: Value,
) -> Result<(), Error> {
    let event = NewAuditEvent {
        tenant_id: None,
        subject_sub: Some(sub),
        actor_sub: None,
        auth_method,
        event_type,
        outcome,
        ip_country: None,
        metadata,
    };
    append_audit_event(conn, &event).await?;
    Ok(())
}
