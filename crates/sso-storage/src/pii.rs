//! Crypto-shredding of per-subject PII keys.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::StorageError;

/// Result of [`shred_pii_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShredOutcome {
    /// The key was destroyed by this call.
    Shredded,
    /// The key had been destroyed before.
    AlreadyShredded,
    /// The subject has no key in the realm of the transaction.
    KeyNotFound,
}

/// Destroys the wrapped data-encryption key of `sub`, which makes the subject's `pii_vault`
/// ciphertext permanently undecryptable. The database refuses to undo this.
///
/// `conn` must be a transaction opened with `begin_realm_tx` for the subject's realm; commit
/// it together with the audit event and the subject status change of the account deletion.
///
/// # Errors
///
/// Returns [`StorageError::Database`] if a statement fails.
pub async fn shred_pii_key(
    conn: &mut PgConnection,
    sub: Uuid,
) -> Result<ShredOutcome, StorageError> {
    let shredded = sqlx::query(
        "UPDATE pii_encryption_keys SET wrapped_dek = ''::bytea, shredded_at = now() \
         WHERE sub = $1 AND shredded_at IS NULL",
    )
    .bind(sub)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if shredded == 1 {
        return Ok(ShredOutcome::Shredded);
    }
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pii_encryption_keys WHERE sub = $1)")
            .bind(sub)
            .fetch_one(conn)
            .await?;
    Ok(if exists {
        ShredOutcome::AlreadyShredded
    } else {
        ShredOutcome::KeyNotFound
    })
}
