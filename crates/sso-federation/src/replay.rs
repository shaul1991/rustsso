//! One-time use of SAML assertion ids.

use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};

use sso_crypto::hash::sha256;

use crate::Error;
use crate::keyed::{MonotonicClock, RealmShards, SystemClock};

/// How long a consumed assertion id is remembered. Longer than any assertion is accepted for
/// (`saml::MAX_ASSERTION_LIFETIME` plus the largest clock skew), so an id can be forgotten
/// only after the assertion itself has expired.
pub const REPLAY_RETENTION: Duration = Duration::from_mins(15);

/// Default number of assertion ids remembered per realm.
pub const DEFAULT_REPLAY_CAPACITY: usize = 100_000;

#[derive(Default)]
struct RealmReplay {
    seen: HashSet<[u8; 32]>,
    /// Insertion order is expiry order, because every entry is kept for the same time.
    expiries: VecDeque<(Instant, [u8; 32])>,
}

/// Remembers which SAML assertion ids were consumed, per realm.
///
/// - Each realm has its own lock and its own capacity: a flood in one realm neither blocks
///   nor evicts another.
/// - The clock is read while the realm's lock is held, so entries are queued in expiry order
///   and expired ones are reclaimed from the front in O(1) each.
/// - A full realm refuses new assertions ([`Error::ReplayStoreSaturated`], HTTP 503) instead
///   of forgetting one that is still valid.
///
/// The store lives in this process. With several server processes, route a tenant's SAML
/// callbacks to one of them or put a shared store behind the same contract.
pub struct AssertionReplayStore<C = SystemClock> {
    clock: C,
    capacity: usize,
    realms: RealmShards<RealmReplay>,
}

impl AssertionReplayStore<SystemClock> {
    /// A store that remembers up to `capacity_per_realm` assertion ids per realm.
    #[must_use]
    pub fn new(capacity_per_realm: usize) -> Self {
        Self::with_clock(capacity_per_realm, SystemClock)
    }
}

impl Default for AssertionReplayStore<SystemClock> {
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_CAPACITY)
    }
}

impl<C: MonotonicClock> AssertionReplayStore<C> {
    /// [`AssertionReplayStore::new`] with a caller-supplied clock.
    #[must_use]
    pub fn with_clock(capacity_per_realm: usize, clock: C) -> Self {
        Self {
            clock,
            capacity: capacity_per_realm,
            realms: RealmShards::new(),
        }
    }

    /// Marks `assertion_id` as used in `realm`.
    ///
    /// # Errors
    /// [`Error::SamlReplay`] if the id was consumed within [`REPLAY_RETENTION`];
    /// [`Error::ReplayStoreSaturated`] if the realm's store is full.
    pub fn consume(&self, realm: &str, assertion_id: &str) -> Result<(), Error> {
        let key = sha256(assertion_id.as_bytes());
        self.realms
            .with(realm, RealmReplay::default, |state| {
                let now = self.clock.now();
                while let Some((expires, expired)) = state.expiries.front().copied() {
                    if expires > now {
                        break;
                    }
                    state.expiries.pop_front();
                    state.seen.remove(&expired);
                }
                if state.seen.contains(&key) {
                    return Err(Error::SamlReplay);
                }
                if state.seen.len() >= self.capacity {
                    return Err(Error::ReplayStoreSaturated);
                }
                state.seen.insert(key);
                state.expiries.push_back((now + REPLAY_RETENTION, key));
                Ok(())
            })
            .unwrap_or(Err(Error::ReplayStoreSaturated))
    }
}

impl<C> std::fmt::Debug for AssertionReplayStore<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AssertionReplayStore")
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::{AssertionReplayStore, REPLAY_RETENTION};
    use crate::Error;
    use crate::keyed::tests::ManualClock;

    #[test]
    fn an_assertion_id_is_accepted_once_per_realm() {
        let store = AssertionReplayStore::new(8);
        assert!(store.consume("eco", "_a1").is_ok());
        assert!(matches!(
            store.consume("eco", "_a1"),
            Err(Error::SamlReplay)
        ));
        assert!(store.consume("eco", "_a2").is_ok());
        // Another realm is another namespace.
        assert!(store.consume("admin", "_a1").is_ok());
    }

    #[test]
    fn a_full_realm_refuses_without_evicting_and_without_affecting_other_realms() {
        let store = AssertionReplayStore::new(2);
        store.consume("eco", "_1").unwrap();
        store.consume("eco", "_2").unwrap();
        assert!(matches!(
            store.consume("eco", "_3"),
            Err(Error::ReplayStoreSaturated)
        ));
        // Nothing was forgotten to make room.
        assert!(matches!(store.consume("eco", "_1"), Err(Error::SamlReplay)));
        assert!(matches!(store.consume("eco", "_2"), Err(Error::SamlReplay)));
        assert!(store.consume("admin", "_3").is_ok());
    }

    #[test]
    fn entries_are_reclaimed_only_after_the_retention_time() {
        let clock = Arc::new(ManualClock::new());
        let store = AssertionReplayStore::with_clock(2, Arc::clone(&clock));
        store.consume("eco", "_1").unwrap();
        clock.advance(Duration::from_secs(60));
        store.consume("eco", "_2").unwrap();

        clock.advance(
            REPLAY_RETENTION
                .checked_sub(Duration::from_secs(61))
                .unwrap(),
        );
        assert!(matches!(store.consume("eco", "_1"), Err(Error::SamlReplay)));
        assert!(matches!(
            store.consume("eco", "_3"),
            Err(Error::ReplayStoreSaturated)
        ));

        // `_1` expires, which frees exactly one slot; `_2` is still remembered.
        clock.advance(Duration::from_secs(1));
        store.consume("eco", "_3").unwrap();
        assert!(matches!(store.consume("eco", "_2"), Err(Error::SamlReplay)));
        assert!(matches!(
            store.consume("eco", "_4"),
            Err(Error::ReplayStoreSaturated)
        ));
    }
}
