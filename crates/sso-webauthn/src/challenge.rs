//! Pending WebAuthn ceremonies: serialised server-side state, five-minute TTL, single use.
//!
//! Registration (signed-in callers) and authentication (anybody) each have a pool with its
//! own entry and byte quota, so a flood of public sign-in attempts cannot take the room that
//! registrations need.
//!
//! Each pool keeps its entries in a map and their ids in a queue ordered by expiry. Every
//! `put` and `take` first pops the expired front of the queue, so expired state is reclaimed
//! in amortised constant time and never by scanning the map. State is serialised through a
//! writer that stops at the entry's byte budget, before anything larger is allocated.
//!
//! The state lives in this process. A deployment with several instances must route both
//! halves of a ceremony to the same instance until the schema gains a table for it.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::Error;

/// How long a started ceremony may be finished.
pub const CHALLENGE_TTL: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ceremony {
    Registration,
    Authentication,
}

/// Quota of one pool.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// Pending ceremonies.
    pub(crate) entries: usize,
    /// Sum of the serialised states, in bytes.
    pub(crate) bytes: usize,
    /// One serialised state, in bytes.
    pub(crate) entry_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            entries: 10_000,
            bytes: 16 * 1024 * 1024,
            entry_bytes: 64 * 1024,
        }
    }
}

/// Ids of taken entries the expiry queue may hold beyond twice the live ones.
const COMPACT_SLACK: usize = 64;

#[derive(Debug)]
struct Pending {
    realm: String,
    sub: Uuid,
    state: Vec<u8>,
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct Pool {
    entries: HashMap<Uuid, Pending>,
    /// Ids by expiry, oldest first: the TTL is constant, so insertion order is expiry order.
    /// An id stays here after its entry was taken, until it expires or `compact` drops it.
    expiry: VecDeque<(Instant, Uuid)>,
    bytes: usize,
}

impl Pool {
    /// Drops every entry that expired by `now`.
    fn reap(&mut self, now: Instant) {
        while let Some(&(expires_at, id)) = self.expiry.front() {
            if expires_at > now {
                break;
            }
            self.expiry.pop_front();
            self.remove(id);
        }
    }

    fn remove(&mut self, id: Uuid) -> Option<Pending> {
        let entry = self.entries.remove(&id)?;
        self.bytes -= entry.state.len();
        Some(entry)
    }

    /// Drops the ids of taken entries once they outnumber the live ones. Each pass removes at
    /// least as many ids as it keeps, so its cost is paid for by the takes that preceded it.
    fn compact(&mut self) {
        if self.expiry.len() > 2 * self.entries.len() + COMPACT_SLACK {
            let entries = &self.entries;
            self.expiry.retain(|(_, id)| entries.contains_key(id));
        }
    }
}

/// A writer that refuses to grow past `remaining` bytes.
struct BoundedWriter {
    buffer: Vec<u8>,
    remaining: usize,
}

impl io::Write for BoundedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.remaining {
            return Err(io::ErrorKind::WriteZero.into());
        }
        self.remaining -= bytes.len();
        self.buffer.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// In-memory store of started ceremonies.
#[derive(Debug, Default)]
pub(crate) struct ChallengeStore {
    limits: Limits,
    registration: Mutex<Pool>,
    authentication: Mutex<Pool>,
}

impl ChallengeStore {
    #[cfg(test)]
    fn with_limits(limits: Limits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    fn pool(&self, ceremony: Ceremony) -> std::sync::MutexGuard<'_, Pool> {
        match ceremony {
            Ceremony::Registration => &self.registration,
            Ceremony::Authentication => &self.authentication,
        }
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
    }

    /// Stores `state` and returns the id the client must present to finish.
    pub(crate) fn put<S: Serialize>(
        &self,
        ceremony: Ceremony,
        realm: &str,
        sub: Uuid,
        state: &S,
    ) -> Result<Uuid, Error> {
        self.put_with_clock(ceremony, realm, sub, state, Instant::now)
    }

    fn put_with_clock<S: Serialize>(
        &self,
        ceremony: Ceremony,
        realm: &str,
        sub: Uuid,
        state: &S,
        clock: impl FnOnce() -> Instant,
    ) -> Result<Uuid, Error> {
        let mut pool = self.pool(ceremony);
        // Sample in insertion order, so the queue stays ordered even under contention.
        let now = clock();
        pool.reap(now);
        // What this entry may take: its own cap, or less if the pool is nearly full.
        let budget = self.limits.entry_bytes.min(self.limits.bytes - pool.bytes);
        if pool.entries.len() >= self.limits.entries || budget == 0 {
            return Err(Error::TooManyPendingChallenges);
        }
        let mut writer = BoundedWriter {
            buffer: Vec::new(),
            remaining: budget,
        };
        match serde_json::to_writer(&mut writer, state) {
            Ok(()) => {}
            Err(err) if err.is_io() => return Err(Error::TooManyPendingChallenges),
            Err(err) => return Err(err.into()),
        }
        let id = Uuid::new_v4();
        let expires_at = now + CHALLENGE_TTL;
        pool.bytes += writer.buffer.len();
        pool.expiry.push_back((expires_at, id));
        pool.entries.insert(
            id,
            Pending {
                realm: realm.to_owned(),
                sub,
                state: writer.buffer,
                expires_at,
            },
        );
        Ok(id)
    }

    /// Removes the ceremony `id` and returns its subject and state.
    ///
    /// The entry is consumed whatever the outcome, so a challenge can be answered once. It is
    /// returned only if it is unexpired and was started for the same ceremony and realm and,
    /// when `sub` is given, the same subject.
    pub(crate) fn take<S: DeserializeOwned>(
        &self,
        id: Uuid,
        ceremony: Ceremony,
        realm: &str,
        sub: Option<Uuid>,
    ) -> Result<(Uuid, S), Error> {
        self.take_with_clock(id, ceremony, realm, sub, Instant::now)
    }

    fn take_with_clock<S: DeserializeOwned>(
        &self,
        id: Uuid,
        ceremony: Ceremony,
        realm: &str,
        sub: Option<Uuid>,
        clock: impl FnOnce() -> Instant,
    ) -> Result<(Uuid, S), Error> {
        let entry = {
            let mut pool = self.pool(ceremony);
            let now = clock();
            pool.reap(now);
            let entry = pool.remove(id);
            pool.compact();
            entry
                .filter(|entry| entry.expires_at > now)
                .ok_or(Error::InvalidChallenge)?
        };
        if entry.realm != realm || sub.is_some_and(|s| s != entry.sub) {
            return Err(Error::InvalidChallenge);
        }
        Ok((entry.sub, serde_json::from_slice(&entry.state)?))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Barrier, TryLockError};
    use std::time::{Duration, Instant};

    use uuid::Uuid;

    use super::{CHALLENGE_TTL, COMPACT_SLACK, Ceremony, ChallengeStore, Limits};
    use crate::Error;

    const SUB: Uuid = Uuid::from_u128(7);
    const REG: Ceremony = Ceremony::Registration;
    const AUTH: Ceremony = Ceremony::Authentication;

    fn small(entries: usize, bytes: usize) -> ChallengeStore {
        ChallengeStore::with_limits(Limits {
            entries,
            bytes,
            entry_bytes: 64,
        })
    }

    fn put(store: &ChallengeStore, ceremony: Ceremony, now: Instant) -> Result<Uuid, Error> {
        store.put_with_clock(ceremony, "ecosystem", SUB, &"state", || now)
    }

    fn take(
        store: &ChallengeStore,
        id: Uuid,
        ceremony: Ceremony,
        realm: &str,
        sub: Option<Uuid>,
        now: Instant,
    ) -> Result<(Uuid, String), Error> {
        store.take_with_clock(id, ceremony, realm, sub, || now)
    }

    fn usage(store: &ChallengeStore, ceremony: Ceremony) -> (usize, usize) {
        let pool = store.pool(ceremony);
        (pool.entries.len(), pool.bytes)
    }

    #[test]
    fn a_challenge_is_consumed_by_its_first_use() {
        let store = ChallengeStore::default();
        let now = Instant::now();
        let id = put(&store, REG, now).unwrap();
        let taken = take(&store, id, REG, "ecosystem", Some(SUB), now);
        assert_eq!(taken.unwrap(), (SUB, "state".to_owned()));
        let again = take(&store, id, REG, "ecosystem", Some(SUB), now);
        assert!(matches!(again, Err(Error::InvalidChallenge)));
        assert_eq!(usage(&store, REG), (0, 0));
    }

    #[test]
    fn a_challenge_expires_after_five_minutes() {
        assert_eq!(CHALLENGE_TTL, Duration::from_secs(300));
        let store = ChallengeStore::default();
        let now = Instant::now();

        let id = put(&store, REG, now).unwrap();
        let just_in_time = (now + CHALLENGE_TTL)
            .checked_sub(Duration::from_nanos(1))
            .unwrap();
        assert!(take(&store, id, REG, "ecosystem", None, just_in_time).is_ok());

        let id = put(&store, REG, now).unwrap();
        let expired = take(&store, id, REG, "ecosystem", None, now + CHALLENGE_TTL);
        assert!(matches!(expired, Err(Error::InvalidChallenge)));
    }

    #[test]
    fn concurrent_puts_sample_the_clock_in_queue_order() {
        let store = small(8, 1024);
        let start = Barrier::new(8);
        let tick = AtomicU64::new(0);
        let now = Instant::now();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    start.wait();
                    store
                        .put_with_clock(AUTH, "ecosystem", SUB, &"state", || {
                            assert!(matches!(
                                store.authentication.try_lock(),
                                Err(TryLockError::WouldBlock)
                            ));
                            now + Duration::from_secs(tick.fetch_add(1, Ordering::Relaxed))
                        })
                        .unwrap();
                });
            }
        });
        let pool = store.pool(AUTH);
        assert_eq!(pool.expiry.len(), 8);
        assert!(pool.expiry.iter().map(|(expiry, _)| expiry).is_sorted());
    }

    #[test]
    fn take_samples_once_under_lock_and_reclaims_at_the_expiry_boundary() {
        let store = small(2, 1024);
        let now = Instant::now();
        let id = put(&store, REG, now).unwrap();
        put(&store, REG, now).unwrap();
        let result = store.take_with_clock::<String>(id, REG, "ecosystem", None, || {
            assert!(matches!(
                store.registration.try_lock(),
                Err(TryLockError::WouldBlock)
            ));
            now + CHALLENGE_TTL
        });
        assert!(matches!(result, Err(Error::InvalidChallenge)));
        assert_eq!(usage(&store, REG), (0, 0));
        assert_eq!(queued(&store, REG), 0);
    }

    #[test]
    fn a_mismatched_attempt_is_refused_and_still_burns_the_challenge() {
        let now = Instant::now();
        let other = Uuid::from_u128(8);
        for (realm, sub) in [("admin", Some(SUB)), ("ecosystem", Some(other))] {
            let store = ChallengeStore::default();
            let id = put(&store, REG, now).unwrap();
            let wrong = take(&store, id, REG, realm, sub, now);
            assert!(matches!(wrong, Err(Error::InvalidChallenge)));
            let right = take(&store, id, REG, "ecosystem", Some(SUB), now);
            assert!(matches!(right, Err(Error::InvalidChallenge)));
        }
        // The other ceremony's pool does not know the id at all.
        let store = ChallengeStore::default();
        let id = put(&store, REG, now).unwrap();
        let wrong = take(&store, id, AUTH, "ecosystem", Some(SUB), now);
        assert!(matches!(wrong, Err(Error::InvalidChallenge)));
    }

    // A flood of public sign-in attempts must not take the room registrations need.
    #[test]
    fn the_sign_in_pool_cannot_exhaust_the_registration_pool() {
        let store = small(3, 1024);
        let now = Instant::now();
        for _ in 0..3 {
            put(&store, AUTH, now).unwrap();
        }
        let full = put(&store, AUTH, now);
        assert!(matches!(full, Err(Error::TooManyPendingChallenges)));
        for _ in 0..3 {
            put(&store, REG, now).unwrap();
        }
        let full = put(&store, REG, now);
        assert!(matches!(full, Err(Error::TooManyPendingChallenges)));
    }

    #[test]
    fn a_pool_is_bounded_by_total_and_per_entry_bytes() {
        // "state" serialises to 7 bytes; three fit into 21, a fourth does not.
        let store = small(1000, 21);
        let now = Instant::now();
        for _ in 0..3 {
            put(&store, AUTH, now).unwrap();
        }
        assert_eq!(usage(&store, AUTH), (3, 21));
        let full = put(&store, AUTH, now);
        assert!(matches!(full, Err(Error::TooManyPendingChallenges)));
        assert_eq!(
            usage(&store, AUTH),
            (3, 21),
            "a refused entry costs nothing"
        );

        let oversized = "x".repeat(65);
        let refused = store.put_with_clock(REG, "ecosystem", SUB, &oversized, || now);
        assert!(matches!(refused, Err(Error::TooManyPendingChallenges)));
        assert_eq!(usage(&store, REG), (0, 0));
    }

    fn queued(store: &ChallengeStore, ceremony: Ceremony) -> usize {
        store.pool(ceremony).expiry.len()
    }

    #[test]
    fn expired_entries_are_reclaimed_by_the_next_put_or_take() {
        let now = Instant::now();
        let later = now + CHALLENGE_TTL;

        // By an insert, which finds room in a pool that was full.
        let store = small(3, 1024);
        for _ in 0..3 {
            put(&store, AUTH, now).unwrap();
        }
        put(&store, AUTH, later).unwrap();
        assert_eq!(usage(&store, AUTH), (1, 7));
        assert_eq!(queued(&store, AUTH), 1);

        // By a take alone, with no insert after the expiry: here of an id that never existed.
        let store = small(3, 1024);
        for _ in 0..3 {
            put(&store, AUTH, now).unwrap();
        }
        let fresh = put(&store, REG, later).unwrap();
        let unknown = take(&store, Uuid::from_u128(1), AUTH, "ecosystem", None, later);
        assert!(matches!(unknown, Err(Error::InvalidChallenge)));
        assert_eq!(usage(&store, AUTH), (0, 0));
        assert_eq!(queued(&store, AUTH), 0);
        assert_eq!(usage(&store, REG), (1, 7), "the other pool is its own");
        assert!(take(&store, fresh, REG, "ecosystem", None, later).is_ok());

        // Only what has expired goes.
        let store = small(100, 1024);
        put(&store, AUTH, now).unwrap();
        let second = put(&store, AUTH, now + Duration::from_secs(1)).unwrap();
        let _ = take(&store, Uuid::from_u128(1), AUTH, "ecosystem", None, later);
        assert_eq!(usage(&store, AUTH), (1, 7));
        assert!(take(&store, second, AUTH, "ecosystem", None, later).is_ok());
    }

    // Answered challenges leave their id in the expiry queue; it must not grow without bound.
    #[test]
    fn the_expiry_queue_stays_proportional_to_the_live_entries() {
        let store = ChallengeStore::default();
        let now = Instant::now();
        let kept = put(&store, AUTH, now).unwrap();
        for _ in 0..10_000 {
            let id = put(&store, AUTH, now).unwrap();
            take(&store, id, AUTH, "ecosystem", None, now).unwrap();
        }
        assert_eq!(usage(&store, AUTH), (1, 7));
        assert!(queued(&store, AUTH) <= 2 + COMPACT_SLACK + 1);
        assert!(take(&store, kept, AUTH, "ecosystem", None, now).is_ok());
    }

    /// Serialises to as many bytes as it is asked to, without holding them.
    struct Endless(usize);

    impl serde::Serialize for Endless {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.collect_seq(std::iter::repeat_n(0_u8, self.0))
        }
    }

    // State larger than the entry cap is refused when the cap is reached, not after the whole
    // of it was buffered: this one would not fit in memory.
    #[test]
    fn oversized_state_is_refused_before_it_is_buffered() {
        let store = ChallengeStore::default();
        let now = Instant::now();
        let refused = store.put_with_clock(REG, "ecosystem", SUB, &Endless(usize::MAX / 2), || now);
        assert!(matches!(refused, Err(Error::TooManyPendingChallenges)));
        assert_eq!(usage(&store, REG), (0, 0));
        assert_eq!(queued(&store, REG), 0);

        // The budget of an entry shrinks to what the pool has left.
        let store = small(1000, 10);
        put(&store, AUTH, now).unwrap();
        let refused =
            store.put_with_clock(AUTH, "ecosystem", SUB, &Endless(usize::MAX / 2), || now);
        assert!(matches!(refused, Err(Error::TooManyPendingChallenges)));
        let refused = put(&store, AUTH, now);
        assert!(
            matches!(refused, Err(Error::TooManyPendingChallenges)),
            "3 bytes are left"
        );
        assert_eq!(usage(&store, AUTH), (1, 7));
    }
}
