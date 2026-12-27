//! Attempt counters shared by every replica.

use std::time::Duration;

use sqlx::PgPool;

use crate::begin_realm_tx;
use crate::error::{Result, StorageError};

/// A fixed-window limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitPolicy {
    /// Attempts allowed per window, at least 1.
    pub limit: u32,
    /// Length of the window, which starts with its first attempt.
    pub window: Duration,
    /// How long the attempt over the limit blocks the bucket. The block always lasts at least
    /// until the window ends, so zero means exactly that.
    pub block_for: Duration,
}

/// The answer to one attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitDecision {
    pub allowed: bool,
    /// Attempts left in the window.
    pub remaining: u32,
    /// Seconds until the block ends, rounded up; 0 for an allowed attempt.
    pub retry_after_secs: u64,
}

// `blocked` is an unexpired block; `over` is a finished window or a finished block, after
// which the bucket starts again. Every expression reads the row as the statement locked it, so
// concurrent attempts are counted one after the other.
const CHECK_AND_INCREMENT: &str = "\
    INSERT INTO auth_rate_limit_buckets AS b (realm_id, bucket_key, window_start, count, updated_at) \
    VALUES (app_realm_id(), $1, now(), 1, now()) \
    ON CONFLICT (realm_id, bucket_key) DO UPDATE \
    SET (window_start, count, blocked_until, updated_at) = ( \
        SELECT CASE WHEN over THEN now() ELSE b.window_start END, \
               CASE WHEN over THEN 1 WHEN blocked THEN b.count ELSE LEAST(b.count + 1, $2) END, \
               CASE WHEN over THEN NULL \
                    WHEN blocked THEN b.blocked_until \
                    WHEN b.count >= $2 \
                        THEN GREATEST(b.window_start + make_interval(secs => $3), \
                                      now() + make_interval(secs => $4)) END, \
               now() \
        FROM (SELECT COALESCE(b.blocked_until > now(), FALSE) AS blocked, \
                     COALESCE(b.blocked_until, b.window_start + make_interval(secs => $3)) \
                         <= now() AS over) AS bucket) \
    RETURNING b.blocked_until IS NULL, GREATEST($2 - b.count, 0), \
              COALESCE(CEIL(EXTRACT(EPOCH FROM b.blocked_until - now())), 0)::BIGINT";

/// `auth_rate_limit_buckets`: throttling and brute-force counters.
#[derive(Debug, Clone)]
pub struct PgRateLimitStore {
    pool: PgPool,
}

impl PgRateLimitStore {
    /// `pool` must be connected as `rustsso_app`.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Counts one attempt in `bucket_key` and decides it, in one statement: no number of
    /// concurrent attempts gets more than `limit` through. A refused attempt neither counts
    /// nor prolongs the block.
    ///
    /// `bucket_key` is stored as it is passed: pass the digest of an address or account name.
    ///
    /// # Errors
    ///
    /// [`StorageError::InvalidInput`] for a zero limit or window or an empty key,
    /// [`StorageError::NotFound`] for an unknown realm, [`StorageError::Database`] if a
    /// statement fails. A caller that guards a sign-in must refuse the attempt on an error.
    pub async fn check_and_increment(
        &self,
        realm_id: &str,
        bucket_key: &str,
        policy: RateLimitPolicy,
    ) -> Result<RateLimitDecision> {
        let limit = i32::try_from(policy.limit).unwrap_or(0);
        if limit == 0 || policy.window.is_zero() {
            return Err(StorageError::InvalidInput("rate limit policy"));
        }
        let mut tx = begin_realm_tx(&self.pool, realm_id).await?;
        let (allowed, remaining, retry_after): (bool, i32, i64) =
            sqlx::query_as(CHECK_AND_INCREMENT)
                .bind(bucket_key)
                .bind(limit)
                .bind(policy.window.as_secs_f64())
                .bind(policy.block_for.as_secs_f64())
                .fetch_one(&mut *tx)
                .await
                .map_err(StorageError::from_write)?;
        tx.commit().await?;
        Ok(RateLimitDecision {
            allowed,
            remaining: remaining.unsigned_abs(),
            retry_after_secs: retry_after.unsigned_abs(),
        })
    }
}
