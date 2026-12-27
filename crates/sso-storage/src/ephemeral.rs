//! Single-use and short-lived state shared by every replica.

#![expect(
    clippy::missing_errors_doc,
    reason = "a database error is documented once, on the store"
)]

use std::time::Duration;

use serde_json::Value;
use sqlx::PgPool;

use crate::error::{Result, Write};
use crate::{RealmTx, begin_realm_tx};

/// What an entry is for. The same key in two namespaces is two entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum EphemeralNamespace {
    /// A pending consent decision.
    Consent,
    /// Binds a login to the browser that started it.
    LoginBinding,
    /// A sign-in that is under way at an external identity provider.
    IdpTx,
    /// SAML assertion ids that were accepted.
    SamlReplay,
    /// Pushed authorization requests (RFC 9126).
    ParUri,
    /// Device authorization grants (RFC 8628).
    DeviceCode,
    /// `DPoP` proof ids that were accepted (RFC 9449).
    DpopJti,
}

/// What [`PgEphemeralStore::update`] makes of an entry.
#[derive(Debug, Clone, PartialEq)]
pub enum EphemeralStep {
    /// Nothing changes.
    Keep,
    /// The entry has this payload from now on, until it expires as before.
    Replace(Value),
    /// The entry is consumed.
    Spend,
}

/// `ephemeral_state_entries`: entries that expire and are consumed at most once.
///
/// Keys are stored as they are passed: pass the digest of a secret, never the secret.
///
/// Every method can also fail with [`StorageError::Database`].
#[derive(Debug, Clone)]
pub struct PgEphemeralStore {
    pool: PgPool,
}

/// Locks an entry and returns its payload if it is live once the lock is held. The two are
/// separate statements: what a statement asks before it waits for a lock, `now()` included,
/// is not asked again when it gets it, and the entry may expire meanwhile.
async fn lock_live(
    tx: &mut RealmTx,
    namespace: EphemeralNamespace,
    key: &str,
) -> Result<Option<Value>> {
    sqlx::query(
        "SELECT 1 FROM ephemeral_state_entries \
         WHERE realm_id = app_realm_id() AND namespace = $1 AND state_key = $2 FOR UPDATE",
    )
    .bind(namespace)
    .bind(key)
    .execute(&mut **tx)
    .await?;
    Ok(sqlx::query_scalar(
        "SELECT payload FROM ephemeral_state_entries \
         WHERE realm_id = app_realm_id() AND namespace = $1 AND state_key = $2 \
           AND consumed_at IS NULL AND expires_at > clock_timestamp()",
    )
    .bind(namespace)
    .bind(key)
    .fetch_optional(&mut **tx)
    .await?)
}

impl PgEphemeralStore {
    /// `pool` must be connected as `rustsso_app`.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Stores `payload` for `ttl`. Returns `false`, and changes nothing, if the key is taken
    /// by an entry that has not expired, consumed or not. For the replay namespaces that is
    /// the whole check: `false` means the id was seen before.
    ///
    /// # Errors
    ///
    /// [`StorageError::InvalidInput`] for a zero `ttl` or a key that is empty or longer than
    /// 512 characters, [`StorageError::NotFound`] for an unknown realm.
    pub async fn put(
        &self,
        realm_id: &str,
        namespace: EphemeralNamespace,
        key: &str,
        payload: &Value,
        ttl: Duration,
    ) -> Result<bool> {
        let mut tx = begin_realm_tx(&self.pool, realm_id).await?;
        let stored = sqlx::query(
            "INSERT INTO ephemeral_state_entries AS e \
                 (realm_id, namespace, state_key, payload, expires_at) \
             VALUES (app_realm_id(), $1, $2, $3, now() + make_interval(secs => $4)) \
             ON CONFLICT (realm_id, namespace, state_key) DO UPDATE \
             SET payload = EXCLUDED.payload, expires_at = EXCLUDED.expires_at, \
                 created_at = EXCLUDED.created_at, consumed_at = NULL \
             WHERE e.expires_at <= now()",
        )
        .bind(namespace)
        .bind(key)
        .bind(payload)
        .bind(ttl.as_secs_f64())
        .run(&mut tx)
        .await?;
        tx.commit().await?;
        Ok(stored == 1)
    }

    /// Consumes a live entry and returns its payload. Of any number of concurrent calls, on
    /// any replica, exactly one gets it; the others, like every later call, get `None`.
    ///
    /// # Errors
    ///
    /// [`StorageError::Database`] if a statement fails. If the commit itself fails, the
    /// entry may be spent although no payload was returned.
    pub async fn consume_once(
        &self,
        realm_id: &str,
        namespace: EphemeralNamespace,
        key: &str,
    ) -> Result<Option<Value>> {
        let mut tx = begin_realm_tx(&self.pool, realm_id).await?;
        let payload = lock_live(&mut tx, namespace, key).await?;
        if payload.is_some() {
            sqlx::query(
                "UPDATE ephemeral_state_entries SET consumed_at = now() \
                 WHERE realm_id = app_realm_id() AND namespace = $1 AND state_key = $2",
            )
            .bind(namespace)
            .bind(key)
            .run(&mut tx)
            .await?;
            tx.commit().await?;
        }
        Ok(payload)
    }

    /// Changes a live entry in one atomic step: `change` is given the payload, with the row
    /// locked, and says what becomes of the entry. `None` if there is no live entry.
    pub async fn update<T: Send>(
        &self,
        realm_id: &str,
        namespace: EphemeralNamespace,
        key: &str,
        change: impl FnOnce(Value) -> (EphemeralStep, T) + Send,
    ) -> Result<Option<T>> {
        let mut tx = begin_realm_tx(&self.pool, realm_id).await?;
        let Some(payload) = lock_live(&mut tx, namespace, key).await? else {
            return Ok(None);
        };
        let (step, outcome) = change(payload);
        let (payload, spend) = match step {
            EphemeralStep::Keep => return Ok(Some(outcome)),
            EphemeralStep::Replace(payload) => (Some(payload), false),
            EphemeralStep::Spend => (None, true),
        };
        sqlx::query(
            "UPDATE ephemeral_state_entries \
             SET payload = COALESCE($3, payload), \
                 consumed_at = CASE WHEN $4 THEN now() END \
             WHERE realm_id = app_realm_id() AND namespace = $1 AND state_key = $2",
        )
        .bind(namespace)
        .bind(key)
        .bind(payload)
        .bind(spend)
        .run(&mut tx)
        .await?;
        tx.commit().await?;
        Ok(Some(outcome))
    }

    /// The payload of an entry that is neither expired nor consumed. Never authorize a
    /// single-use step on it: only [`Self::consume_once`] decides a race.
    pub async fn get_active(
        &self,
        realm_id: &str,
        namespace: EphemeralNamespace,
        key: &str,
    ) -> Result<Option<Value>> {
        let mut tx = begin_realm_tx(&self.pool, realm_id).await?;
        Ok(sqlx::query_scalar(
            "SELECT payload FROM ephemeral_state_entries \
             WHERE realm_id = app_realm_id() AND namespace = $1 AND state_key = $2 \
               AND consumed_at IS NULL AND expires_at > now()",
        )
        .bind(namespace)
        .bind(key)
        .fetch_optional(&mut *tx)
        .await?)
    }

    /// Deletes the expired entries of the realm and returns how many there were. Safe to run
    /// at any time and on several replicas: the database lets nothing else be deleted.
    pub async fn prune_expired(&self, realm_id: &str) -> Result<u64> {
        let mut tx = begin_realm_tx(&self.pool, realm_id).await?;
        let pruned = sqlx::query(
            "DELETE FROM ephemeral_state_entries \
             WHERE realm_id = app_realm_id() AND expires_at <= now()",
        )
        .run(&mut tx)
        .await?;
        tx.commit().await?;
        Ok(pruned)
    }
}
