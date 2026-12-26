//! The high-risk action lock that follows an account recovery (`SEC-12`).

use serde_json::json;
use sqlx::{PgConnection, PgPool};
use sso_storage::{AuditOutcome, RealmTx, begin_realm_tx};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::subject::lock_active_subject;
use crate::{Error, audit};

/// Refuses high-risk actions (payout, key change, passkey deletion, ...) while the subject is
/// inside a recovery cooldown.
///
/// The guard does not decide which actions are high-risk: call it for every action that is.
///
/// A service whose guarded change runs in a transaction uses the two halves separately, so
/// that it never holds two connections of one pool:
///
/// 1. [`Self::assert_not_in_cooldown_tx`] inside its transaction;
/// 2. on [`Error::InCooldown`], roll that transaction back and release its connection, then
///    [`Self::record_block`].
#[derive(Debug, Clone)]
pub struct CooldownGuard {
    pool: PgPool,
}

impl CooldownGuard {
    /// `pool` must be connected as the application role.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Passes if `sub` is an active subject of the transaction's realm with no active
    /// cooldown, and keeps that true until the transaction ends.
    ///
    /// `conn` must be a realm transaction of `sso-storage`. The check takes the subject's row
    /// lock (`SELECT ... FOR UPDATE`), which every recovery, erasure and credential change of
    /// this crate takes too. Make the guarded change in the same transaction: a recovery
    /// either committed before this call and is seen here, or waits for the commit.
    ///
    /// Uses no connection but `conn` and writes nothing.
    ///
    /// # Errors
    ///
    /// [`Error::InCooldown`] (HTTP 403) while a cooldown is active; report it with
    /// [`Self::record_block`] once the transaction is over. [`Error::SubjectNotFound`] unless
    /// the subject is active.
    pub async fn assert_not_in_cooldown_tx(
        conn: &mut PgConnection,
        sub: Uuid,
        action: &str,
    ) -> Result<(), Error> {
        lock_active_subject(conn, sub).await?;
        // Compared with the wall clock, not the transaction start: the lock may have been
        // waited for.
        let locked_until: Option<OffsetDateTime> = sqlx::query_scalar(
            "SELECT max(locked_until) FROM recovery_cooldowns \
             WHERE sub = $1 AND locked_until > clock_timestamp()",
        )
        .bind(sub)
        .fetch_one(conn)
        .await?;
        match locked_until {
            None => Ok(()),
            Some(locked_until) => Err(Error::InCooldown {
                action: action.to_owned(),
                locked_until,
            }),
        }
    }

    /// Writes the `recovery.cooldown_block` audit event for a refusal of `sub` in `realm`.
    /// Does nothing for an error other than [`Error::InCooldown`].
    ///
    /// Call it after the transaction that was refused has been rolled back and its connection
    /// released: this takes a connection from the pool.
    ///
    /// # Errors
    ///
    /// A storage error if the event could not be written.
    pub async fn record_block(&self, realm: &str, sub: Uuid, refusal: &Error) -> Result<(), Error> {
        let Error::InCooldown {
            action,
            locked_until,
        } = refusal
        else {
            return Ok(());
        };
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        audit::record(
            &mut tx,
            sub,
            "session",
            "recovery.cooldown_block",
            AuditOutcome::Deny,
            json!({ "action": action, "locked_until": locked_until.unix_timestamp() }),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The check, in a transaction of its own, and the audit event if it refuses.
    ///
    /// This is a point-in-time answer: a recovery may complete right after it. Use the two
    /// halves wherever the guarded change runs in a database transaction.
    ///
    /// # Errors
    ///
    /// Same as [`Self::assert_not_in_cooldown_tx`].
    pub async fn assert_not_in_cooldown(
        &self,
        realm: &str,
        sub: Uuid,
        action: &str,
    ) -> Result<(), Error> {
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        match Self::assert_not_in_cooldown_tx(&mut tx, sub, action).await {
            Ok(()) => Ok(()),
            Err(refusal) => Err(self.refused(tx, realm, sub, refusal).await),
        }
    }

    /// Ends the refused transaction `tx`, then records the block. Returns the error to
    /// report: `refusal`, or the storage failure if either step failed.
    pub(crate) async fn refused(
        &self,
        tx: RealmTx,
        realm: &str,
        sub: Uuid,
        refusal: Error,
    ) -> Error {
        if let Err(err) = tx.rollback().await {
            return err.into();
        }
        match self.record_block(realm, sub, &refusal).await {
            Ok(()) => refusal,
            Err(err) => err,
        }
    }
}
