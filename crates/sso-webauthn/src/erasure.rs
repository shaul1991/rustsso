//! Account deletion by crypto-shredding (`SEC-13`).

use serde::Serialize;
use serde_json::json;
use sqlx::PgPool;
use sso_storage::{AuditOutcome, ShredOutcome, begin_realm_tx, shred_pii_key};
use uuid::Uuid;

use crate::cooldown::CooldownGuard;
use crate::subject::{delete_passkeys, lock_subject, revoke_owned_nhis, revoke_refresh_families};
use crate::{Error, audit};

/// What an erasure did.
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ErasureReceipt {
    /// Whether this call destroyed the subject's PII key. `false` if it was destroyed before
    /// or the subject never had one.
    pub pii_key_shredded: bool,
    /// Refresh-token families revoked by this call.
    pub refresh_families_revoked: u64,
    /// Passkeys removed by this call.
    pub passkeys_removed: u64,
    /// Recovery codes removed by this call.
    pub recovery_codes_removed: u64,
}

impl std::fmt::Debug for ErasureReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ErasureReceipt([REDACTED])")
    }
}

/// The right to erasure.
#[derive(Debug, Clone)]
pub struct ErasureService {
    pool: PgPool,
    cooldown: CooldownGuard,
}

impl ErasureService {
    /// `pool` must be connected as the application role, which has no privilege on
    /// `legal_hold_vault`: statutory-retention records are out of this service's reach.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            cooldown: CooldownGuard::new(pool.clone()),
            pool,
        }
    }

    /// Erases `sub` in one transaction, under the subject's row lock:
    ///
    /// 1. destroys the wrapped PII key, which makes the `pii_vault` ciphertext permanently
    ///    undecryptable;
    /// 2. marks the subject `deleted` and bumps `session_version`, which ends its sessions;
    /// 3. revokes every refresh-token family and removes passkeys and recovery codes.
    ///
    /// Every other writer of this crate takes the same lock and requires an active subject,
    /// so nothing can add a passkey or a recovery code during or after the erasure.
    /// `legal_hold_vault` is not touched. Erasing an already erased subject is a no-op.
    ///
    /// This is the operator and legal-request route; a subject deleting its own account goes
    /// through [`Self::erase_self`].
    ///
    /// # Errors
    ///
    /// [`Error::SubjectNotFound`] if `realm` has no such subject.
    pub async fn erase_subject(&self, realm: &str, sub: Uuid) -> Result<ErasureReceipt, Error> {
        self.erase(realm, sub, false).await
    }

    /// [`Self::erase_subject`] requested by the subject itself. Deleting an account cannot be
    /// undone, so it is refused during a recovery cooldown; the check and the erasure share
    /// the transaction and the subject lock.
    ///
    /// # Errors
    ///
    /// [`Error::SubjectNotFound`] if `realm` has no such subject; [`Error::InCooldown`] while
    /// the subject is locked after a recovery.
    pub async fn erase_self(&self, realm: &str, sub: Uuid) -> Result<ErasureReceipt, Error> {
        self.erase(realm, sub, true).await
    }

    async fn erase(
        &self,
        realm: &str,
        sub: Uuid,
        respect_cooldown: bool,
    ) -> Result<ErasureReceipt, Error> {
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        let Some((status, _)) = lock_subject(&mut tx, sub).await? else {
            return Err(Error::SubjectNotFound);
        };
        if respect_cooldown && status == "active" {
            let allowed = CooldownGuard::assert_not_in_cooldown_tx(&mut tx, sub, "subject:erase");
            if let Err(err) = allowed.await {
                return Err(self.cooldown.refused(tx, realm, sub, err).await);
            }
        }

        let shred = shred_pii_key(&mut tx, sub).await?;
        sqlx::query(
            "UPDATE subjects \
             SET status = 'deleted', deleted_at = now(), session_version = session_version + 1 \
             WHERE sub = $1 AND status <> 'deleted'",
        )
        .bind(sub)
        .execute(&mut *tx)
        .await?;
        let refresh_families_revoked =
            revoke_refresh_families(&mut tx, sub, "subject_erased").await?;
        let passkeys_removed = delete_passkeys(&mut tx, sub).await?;
        let recovery_codes_removed = sqlx::query("DELETE FROM recovery_codes WHERE sub = $1")
            .bind(sub)
            .execute(&mut *tx)
            .await?
            .rows_affected();

        let receipt = ErasureReceipt {
            pii_key_shredded: shred == ShredOutcome::Shredded,
            refresh_families_revoked,
            passkeys_removed,
            recovery_codes_removed,
        };
        // The machine identities of an erased owner are orphans: they end with it.
        let mut metadata = json!(receipt);
        metadata["nhi_revoked"] = json!(revoke_owned_nhis(&mut tx, sub).await?);
        audit::record(
            &mut tx,
            sub,
            "session",
            "subject.erase",
            AuditOutcome::Allow,
            metadata,
        )
        .await?;
        tx.commit().await?;
        Ok(receipt)
    }
}
