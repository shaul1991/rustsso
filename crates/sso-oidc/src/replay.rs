//! Where a client assertion's `jti` is claimed, so that the assertion is accepted once.
//!
//! [`JtiReplayStore`] is the contract: one atomic "claim this `(realm, client, jti)` unless
//! it is already claimed". It is the only authority on replay. The audit log is not: any
//! writer of audit rows could then spend an identity's `jti` values in advance.
//!
//! There is no default. A provider that accepts client assertions is given its store through
//! [`OidcConfig::jti_replay_store`](crate::OidcConfig), and is not built without one.
//!
//! [`PgJtiReplayStore`] is the one to use: a table every instance shares and that outlives
//! a restart, in a schema the request-handling role `rustsso_app` cannot reach. The primary
//! key decides which of any number of concurrent claims wins.
//!
//! [`InMemoryJtiReplayStore`] remembers within one process only, and says so in the name of
//! its constructor. It is a ledger per realm, each behind its own lock, so one realm cannot
//! slow or fill another. The clock is read after the lock is taken, and never runs backwards
//! here, so entries enter the queue in the order they expire and are collected from its
//! front, a bounded number per call. Whether the assertion is inside its validity window is
//! decided on that same reading, so no assertion can still be valid once its entry is gone.
//! Nothing is ever dropped to make room: at the limit, new assertions are refused (503).

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, PoisonError};

use sqlx::PgPool;
use sso_crypto::hash::sha256;
use time::OffsetDateTime;

use crate::state::InvalidConfig;

/// Why a `jti` was not claimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayOrFull {
    /// It is already claimed, or it can no longer be told apart from one that was: the
    /// assertion it came with must be refused.
    Replayed,
    /// The store cannot remember another one right now. Nothing was forgotten to make room;
    /// the request is refused as temporarily unavailable.
    Full,
}

/// The future of one claim.
pub type JtiClaim<'a> = Pin<Box<dyn Future<Output = Result<(), ReplayOrFull>> + Send + 'a>>;

/// The authority on whether a client assertion was presented before.
///
/// An implementation must make the claim atomic on the key `(realm_id, client_id, jti)`: of
/// any number of concurrent claims of one key, on any number of instances, exactly one gets
/// `Ok`. It must remember a claim at least until `expires_at`, and must not answer `Ok` for
/// a key it may have forgotten early: when in doubt it answers [`ReplayOrFull`].
pub trait JtiReplayStore: Send + Sync + fmt::Debug {
    /// Claims `jti` of `client_id` in `realm_id`, once. `expires_at` is the assertion's `exp`.
    fn claim_jti_once<'a>(
        &'a self,
        realm_id: &'a str,
        client_id: &'a str,
        jti: &'a str,
        expires_at: OffsetDateTime,
    ) -> JtiClaim<'a>;
}

/// SHA-256 over the client and the `jti`, which is all a store keeps of an assertion.
fn assertion_id(client_id: &str, jti: &str) -> AssertionId {
    // Length-prefixed, so that no two (client, jti) pairs share an input.
    let mut key = Vec::with_capacity(8 + client_id.len() + jti.len());
    key.extend_from_slice(&(client_id.len() as u64).to_be_bytes());
    key.extend_from_slice(client_id.as_bytes());
    key.extend_from_slice(jti.as_bytes());
    sha256(&key)
}

/// Creates the schema and table of [`PgJtiReplayStore`], and leaves `rustsso_realm_admin`
/// as the only role besides their owner that can use them. Safe to run again.
const INSTALL: &str = "\
CREATE SCHEMA IF NOT EXISTS rustsso_oidc;
CREATE TABLE IF NOT EXISTS rustsso_oidc.nhi_jti_claims (
    realm_id         TEXT        NOT NULL,
    assertion_sha256 BYTEA       NOT NULL CHECK (octet_length(assertion_sha256) = 32),
    expires_at       TIMESTAMPTZ NOT NULL,
    claimed_at       TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (realm_id, assertion_sha256)
);
CREATE INDEX IF NOT EXISTS nhi_jti_claims_expires_at
    ON rustsso_oidc.nhi_jti_claims (expires_at);
REVOKE ALL ON SCHEMA rustsso_oidc FROM PUBLIC, rustsso_app, rustsso_legal_hold;
REVOKE ALL ON rustsso_oidc.nhi_jti_claims
    FROM PUBLIC, rustsso_app, rustsso_legal_hold, rustsso_realm_admin;
GRANT USAGE ON SCHEMA rustsso_oidc TO rustsso_realm_admin;
GRANT SELECT, INSERT, DELETE ON rustsso_oidc.nhi_jti_claims TO rustsso_realm_admin;
";

/// Whether `rustsso_app` can reach the table in any way, or could become a role that can.
const EXPOSED: &str = "\
SELECT has_schema_privilege('rustsso_app', 'rustsso_oidc', 'USAGE, CREATE')
    OR has_table_privilege('rustsso_app', 'rustsso_oidc.nhi_jti_claims',
        'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
    OR pg_has_role('rustsso_app', 'rustsso_realm_admin', 'MEMBER')
    OR pg_has_role('rustsso_app', tableowner, 'MEMBER')
    OR pg_has_role('rustsso_app', nspowner, 'MEMBER')
FROM pg_tables JOIN pg_namespace ON nspname = schemaname
WHERE schemaname = 'rustsso_oidc' AND tablename = 'nhi_jti_claims'";

/// The primary key admits one row per assertion. An assertion the database already holds
/// expired is not recorded at all, and so is answered like a spent one.
const CLAIM: &str = "\
INSERT INTO rustsso_oidc.nhi_jti_claims (realm_id, assertion_sha256, expires_at)
SELECT $1::text, $2::bytea, $3::timestamptz WHERE $3 > clock_timestamp()
ON CONFLICT (realm_id, assertion_sha256) DO NOTHING";

/// Removes a bounded number of rows that expired a while ago. A row is only ever removed
/// after the insert above has stopped accepting its assertion; the margin covers a database
/// clock that is set back.
const SWEEP: &str = "\
DELETE FROM rustsso_oidc.nhi_jti_claims
WHERE (realm_id, assertion_sha256) IN (
    SELECT realm_id, assertion_sha256 FROM rustsso_oidc.nhi_jti_claims
    WHERE expires_at < clock_timestamp() - interval '10 minutes'
    ORDER BY expires_at LIMIT 64)";

/// The [`JtiReplayStore`] for production: claims live in the table
/// `rustsso_oidc.nhi_jti_claims`, shared by every instance and kept across restarts.
///
/// The table is outside the provider's own reach. The provider's pool is `rustsso_app`, the
/// role every request handler runs as; this store has its own pool, connected as
/// `rustsso_realm_admin`, and `rustsso_app` has no privilege on the schema. So nothing that
/// can only write what a request handler writes (audit rows included) can claim, forge or
/// delete a `jti`.
///
/// A claim is one `INSERT ... ON CONFLICT DO NOTHING` on the primary key: of any number of
/// concurrent claims, on any number of instances, one inserts the row. If the database
/// cannot be asked, the claim is refused (503), never assumed.
#[derive(Debug, Clone)]
pub struct PgJtiReplayStore {
    pool: PgPool,
}

impl PgJtiReplayStore {
    /// Creates the schema and the table and sets their privileges. Idempotent; run it at
    /// deployment, next to the migrations and before [`Self::open`], on a pool connected as
    /// the role that owns the schema (the one that runs the migrations).
    ///
    /// # Errors
    /// The database error, e.g. if that role may not create a schema.
    pub async fn install(owner_pool: &PgPool) -> Result<(), sqlx::Error> {
        sqlx::raw_sql(INSTALL).execute(owner_pool).await?;
        Ok(())
    }

    /// The store on `pool`, which must be connected as `rustsso_realm_admin`
    /// (`sso_storage::DbRole::RealmAdmin`) and must not be the provider's own pool.
    ///
    /// # Errors
    /// [`InvalidConfig::JtiReplayTableUnusable`] if the table is missing or `pool` cannot
    /// claim in it; [`InvalidConfig::JtiReplayTableExposed`] if `rustsso_app` can reach it.
    pub async fn open(pool: PgPool) -> Result<Self, InvalidConfig> {
        let exposed: Option<bool> = sqlx::query_scalar(EXPOSED)
            .fetch_optional(&pool)
            .await
            .map_err(|_| InvalidConfig::JtiReplayTableUnusable)?;
        match exposed {
            None => return Err(InvalidConfig::JtiReplayTableUnusable),
            Some(true) => return Err(InvalidConfig::JtiReplayTableExposed),
            Some(false) => {}
        }
        // What a claim and its sweep need of the role `pool` is connected as.
        let usable = sqlx::query_scalar(
            "SELECT has_schema_privilege('rustsso_oidc', 'USAGE') \
             AND has_table_privilege('rustsso_oidc.nhi_jti_claims', 'SELECT') \
             AND has_table_privilege('rustsso_oidc.nhi_jti_claims', 'INSERT') \
             AND has_table_privilege('rustsso_oidc.nhi_jti_claims', 'DELETE')",
        )
        .fetch_one(&pool)
        .await;
        if !matches!(usable, Ok(true)) {
            return Err(InvalidConfig::JtiReplayTableUnusable);
        }
        Ok(Self { pool })
    }
}

impl JtiReplayStore for PgJtiReplayStore {
    fn claim_jti_once<'a>(
        &'a self,
        realm_id: &'a str,
        client_id: &'a str,
        jti: &'a str,
        expires_at: OffsetDateTime,
    ) -> JtiClaim<'a> {
        Box::pin(async move {
            let inserted = sqlx::query(CLAIM)
                .bind(realm_id)
                .bind(assertion_id(client_id, jti).as_slice())
                .bind(expires_at)
                .execute(&self.pool)
                .await
                .map_err(|_| ReplayOrFull::Full)?
                .rows_affected();
            // Housekeeping. The claim above is already decided and does not depend on it; a
            // sweep that fails leaves rows for the next one.
            let _swept = sqlx::query(SWEEP).execute(&self.pool).await;
            if inserted == 1 {
                Ok(())
            } else {
                Err(ReplayOrFull::Replayed)
            }
        })
    }
}

/// A [`JtiReplayStore`] that lives in this process: one bounded ledger per realm.
///
/// It forgets every claim when the process ends and shares none with another instance, so a
/// captured assertion can be replayed after a restart or against a second instance for as
/// long as it is valid. Use [`PgJtiReplayStore`] wherever that matters.
#[derive(Debug)]
pub struct InMemoryJtiReplayStore {
    realms: HashMap<String, JtiLedger>,
}

impl InMemoryJtiReplayStore {
    /// A store for exactly `realms`, each remembering up to `capacity` unexpired claims.
    /// Claims for any other realm are refused.
    ///
    /// Only for a deployment that is one process and accepts replays across its restarts,
    /// and for tests.
    #[must_use]
    pub fn explicit_single_process_only<'a>(
        realms: impl IntoIterator<Item = &'a str>,
        capacity: usize,
    ) -> Self {
        Self {
            realms: realms
                .into_iter()
                .map(|realm| (realm.to_owned(), JtiLedger::new(capacity)))
                .collect(),
        }
    }
}

impl JtiReplayStore for InMemoryJtiReplayStore {
    fn claim_jti_once<'a>(
        &'a self,
        realm_id: &'a str,
        client_id: &'a str,
        jti: &'a str,
        expires_at: OffsetDateTime,
    ) -> JtiClaim<'a> {
        let claimed = self
            .realms
            .get(realm_id)
            .map_or(Err(ReplayOrFull::Full), |ledger| {
                let id = assertion_id(client_id, jti);
                let clock = || OffsetDateTime::now_utc().unix_timestamp();
                match ledger.admit(id, None, expires_at.unix_timestamp(), clock) {
                    Admission::Fresh => Ok(()),
                    // Outside its window an assertion is worth nothing; nothing is kept
                    // for it, so it is never told apart from a spent one.
                    Admission::Replayed | Admission::OutsideWindow => Err(ReplayOrFull::Replayed),
                    Admission::Saturated => Err(ReplayOrFull::Full),
                }
            });
        Box::pin(std::future::ready(claimed))
    }
}

/// Longest accepted lifetime of an assertion (`exp` from now, and `exp - iat`), in seconds.
pub(crate) const MAX_ASSERTION_LIFETIME_SECS: i64 = 300;

/// How far in the future `iat` may lie: the client's clock may run a little ahead.
pub(crate) const IAT_LEEWAY_SECS: i64 = 5;

/// Expired entries collected per call. More than one, so a backlog shrinks.
const SWEEP_BUDGET: usize = 64;

/// SHA-256 over the client and the `jti` of an assertion.
pub(crate) type AssertionId = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    /// First presentation; now remembered until it has expired.
    Fresh,
    /// Presented before.
    Replayed,
    /// Expired, not valid yet, or valid for longer than [`MAX_ASSERTION_LIFETIME_SECS`].
    OutsideWindow,
    /// The realm's ledger is full of assertions that have not expired yet.
    Saturated,
}

#[derive(Debug, Default)]
struct Inner {
    seen: HashSet<AssertionId>,
    /// `(unix time after which the entry is dropped, id)`, soonest first.
    order: VecDeque<(i64, AssertionId)>,
    /// Latest clock reading. Later readings are raised to it.
    high_water: i64,
}

#[derive(Debug)]
pub(crate) struct JtiLedger {
    inner: Mutex<Inner>,
    capacity: usize,
}

impl JtiLedger {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            capacity,
        }
    }

    /// Admits the assertion `id`, valid from `iat` (if it says) until `exp`, at most once.
    /// `clock` returns the current unix time and is called while the realm's lock is held.
    pub(crate) fn admit(
        &self,
        id: AssertionId,
        iat: Option<i64>,
        exp: i64,
        clock: impl FnOnce() -> i64,
    ) -> Admission {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let now = clock().max(inner.high_water);
        inner.high_water = now;
        for _ in 0..SWEEP_BUDGET {
            match inner.order.front() {
                Some(&(until, expired)) if until <= now => {
                    inner.order.pop_front();
                    inner.seen.remove(&expired);
                }
                _ => break,
            }
        }

        let latest = now.saturating_add(MAX_ASSERTION_LIFETIME_SECS);
        let window_ok = exp > now
            && exp <= latest
            && iat.is_none_or(|iat| {
                iat <= now.saturating_add(IAT_LEEWAY_SECS)
                    && exp.saturating_sub(iat) <= MAX_ASSERTION_LIFETIME_SECS
            });
        if !window_ok {
            return Admission::OutsideWindow;
        }
        // An entry not collected yet has `until >= exp > now`, or it is this same id.
        if inner.seen.contains(&id) {
            return Admission::Replayed;
        }
        if inner.seen.len() >= self.capacity {
            return Admission::Saturated;
        }
        inner.seen.insert(id);
        // `exp <= latest`, so the entry outlives the assertion; `now` never decreases, so
        // the queue stays ordered.
        inner.order.push_back((latest, id));
        Admission::Fresh
    }
}

#[cfg(test)]
mod tests {
    use time::OffsetDateTime;

    use super::{
        Admission, InMemoryJtiReplayStore, JtiLedger, JtiReplayStore, MAX_ASSERTION_LIFETIME_SECS,
        ReplayOrFull, SWEEP_BUDGET,
    };

    const T0: i64 = 1_800_000_000;

    fn id(n: u32) -> [u8; 32] {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&n.to_be_bytes());
        id
    }

    #[test]
    fn an_assertion_is_admitted_exactly_once() {
        let cache = JtiLedger::new(8);
        assert_eq!(
            cache.admit(id(1), Some(T0), T0 + 60, || T0),
            Admission::Fresh
        );
        for later in [T0, T0 + 1, T0 + 59] {
            assert_eq!(
                cache.admit(id(1), Some(T0), T0 + 60, || later),
                Admission::Replayed
            );
        }
        // Once expired it is refused for that, whether or not the entry is still there.
        for later in [T0 + 60, T0 + 61, T0 + MAX_ASSERTION_LIFETIME_SECS + 1] {
            assert_eq!(
                cache.admit(id(1), Some(T0), T0 + 60, || later),
                Admission::OutsideWindow
            );
        }
        // Another assertion is unaffected.
        let later = T0 + MAX_ASSERTION_LIFETIME_SECS + 1;
        assert_eq!(
            cache.admit(id(2), Some(later), later + 60, || later),
            Admission::Fresh
        );
    }

    #[test]
    fn the_validity_window_is_at_most_five_minutes_and_must_be_open() {
        let cache = JtiLedger::new(8);
        let cases = [
            // Expired, exactly at `exp` included.
            (Some(T0 - 60), T0, false),
            (Some(T0 - 60), T0 - 1, false),
            // `exp` further than five minutes away.
            (Some(T0), T0 + MAX_ASSERTION_LIFETIME_SECS + 1, false),
            (None, T0 + MAX_ASSERTION_LIFETIME_SECS + 1, false),
            // Issued in the future, beyond the leeway.
            (Some(T0 + 6), T0 + 60, false),
            // Lifetime longer than five minutes although `exp` is near.
            (Some(T0 - 400), T0 + 10, false),
            (Some(T0), T0 + MAX_ASSERTION_LIFETIME_SECS, true),
            (Some(T0 + 5), T0 + 60, true),
            (None, T0 + 1, true),
        ];
        for (n, (iat, exp, admitted)) in cases.into_iter().enumerate() {
            let outcome = cache.admit(id(u32::try_from(n).unwrap()), iat, exp, || T0);
            let expected = if admitted {
                Admission::Fresh
            } else {
                Admission::OutsideWindow
            };
            assert_eq!(outcome, expected, "iat {iat:?} exp {exp}");
        }
    }

    #[test]
    fn a_full_cache_refuses_instead_of_forgetting() {
        let cache = JtiLedger::new(3);
        for n in 0..3 {
            assert_eq!(cache.admit(id(n), None, T0 + 100, || T0), Admission::Fresh);
        }
        assert_eq!(
            cache.admit(id(9), None, T0 + 100, || T0 + 1),
            Admission::Saturated
        );
        // Nothing was evicted to make room: all three are still known.
        for n in 0..3 {
            assert_eq!(
                cache.admit(id(n), None, T0 + 100, || T0 + 2),
                Admission::Replayed
            );
        }
        // Room comes back only when entries have aged out.
        let later = T0 + MAX_ASSERTION_LIFETIME_SECS;
        assert_eq!(
            cache.admit(id(9), None, later + 100, || later),
            Admission::Fresh
        );
    }

    #[test]
    fn a_clock_that_steps_back_does_not_reopen_an_assertion() {
        let cache = JtiLedger::new(8);
        assert_eq!(cache.admit(id(1), None, T0 + 10, || T0), Admission::Fresh);
        // Time passes: the assertion expires and its entry is collected.
        let later = T0 + MAX_ASSERTION_LIFETIME_SECS + 1;
        assert_eq!(
            cache.admit(id(2), None, later + 10, || later),
            Admission::Fresh
        );
        // The wall clock is set back to before the first assertion expired.
        assert_eq!(
            cache.admit(id(1), None, T0 + 10, || T0 + 1),
            Admission::OutsideWindow
        );
    }

    #[test]
    fn expired_entries_are_collected_a_bounded_number_per_call() {
        let total = SWEEP_BUDGET * 3;
        let cache = JtiLedger::new(total);
        for n in 0..total {
            let n = u32::try_from(n).unwrap();
            assert_eq!(cache.admit(id(n), None, T0 + 1, || T0), Admission::Fresh);
        }
        let later = T0 + MAX_ASSERTION_LIFETIME_SECS;
        let remembered = || cache.inner.lock().unwrap().seen.len();
        assert_eq!(
            cache.admit(id(10_000), None, later + 1, || later),
            Admission::Fresh
        );
        assert_eq!(remembered(), total - SWEEP_BUDGET + 1);
        assert_eq!(
            cache.admit(id(10_001), None, later + 1, || later),
            Admission::Fresh
        );
        assert_eq!(remembered(), total - 2 * SWEEP_BUDGET + 2);
    }

    #[tokio::test]
    async fn the_memory_store_claims_a_jti_once_per_realm_and_client() {
        let store = InMemoryJtiReplayStore::explicit_single_process_only(["admin", "ecosystem"], 2);
        let soon = OffsetDateTime::now_utc() + time::Duration::seconds(60);
        let claim = |realm, client, jti| store.claim_jti_once(realm, client, jti, soon);
        assert_eq!(claim("ecosystem", "a", "1").await, Ok(()));
        assert_eq!(
            claim("ecosystem", "a", "1").await,
            Err(ReplayOrFull::Replayed)
        );
        // Another client, another realm, and a pair that only concatenates to the same text.
        assert_eq!(claim("ecosystem", "b", "1").await, Ok(()));
        assert_eq!(claim("admin", "a", "1").await, Ok(()));
        assert_eq!(claim("admin", "a1", "").await, Ok(()));
        // Full: refused, and what was claimed stays claimed. The other realm is unaffected
        // until it is full itself.
        assert_eq!(claim("ecosystem", "c", "1").await, Err(ReplayOrFull::Full));
        assert_eq!(
            claim("ecosystem", "b", "1").await,
            Err(ReplayOrFull::Replayed)
        );
        assert_eq!(claim("admin", "c", "1").await, Err(ReplayOrFull::Full));
        // A realm the store was not built for has no ledger.
        assert_eq!(claim("nowhere", "a", "1").await, Err(ReplayOrFull::Full));
        // An assertion that has expired is never claimable.
        let past = OffsetDateTime::now_utc() - time::Duration::seconds(1);
        let fresh = InMemoryJtiReplayStore::explicit_single_process_only(["admin"], 2);
        let expired = fresh.claim_jti_once("admin", "a", "1", past).await;
        assert_eq!(expired, Err(ReplayOrFull::Replayed));
    }
}
