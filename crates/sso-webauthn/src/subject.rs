//! The subject row lock that serialises everything depending on a subject's state.
//!
//! Every transaction of this crate that changes a subject's credentials, recovery state or
//! status first takes `SELECT ... FOR UPDATE` on its `subjects` row. Erasure and recovery
//! therefore never interleave with a registration, a sign-in, a cooldown check or each other:
//! whichever commits first is fully visible to the next.

use sqlx::PgConnection;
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

/// Revokes every live refresh-token family of the subject; returns how many.
pub(crate) async fn revoke_refresh_families(
    conn: &mut PgConnection,
    sub: Uuid,
    reason: &str,
) -> Result<u64, Error> {
    Ok(sqlx::query(
        "UPDATE refresh_token_families \
         SET revoked = TRUE, revoke_reason = $2, updated_at = now() \
         WHERE sub = $1 AND NOT revoked",
    )
    .bind(sub)
    .bind(reason)
    .execute(conn)
    .await?
    .rows_affected())
}

/// `SEC-19`: revokes the machine identities the subject owns, for good; returns how many.
pub(crate) async fn revoke_owned_nhis(conn: &mut PgConnection, sub: Uuid) -> Result<u64, Error> {
    Ok(sqlx::query(
        "UPDATE nhi_principals SET revoked_at = clock_timestamp() \
         WHERE owner_sub = $1 AND revoked_at IS NULL",
    )
    .bind(sub)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Removes every passkey of the subject; returns how many.
pub(crate) async fn delete_passkeys(conn: &mut PgConnection, sub: Uuid) -> Result<u64, Error> {
    Ok(
        sqlx::query("DELETE FROM webauthn_credentials WHERE sub = $1")
            .bind(sub)
            .execute(conn)
            .await?
            .rows_affected(),
    )
}
