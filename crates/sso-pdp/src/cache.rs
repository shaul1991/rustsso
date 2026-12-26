//! Short-lived cache of allow decisions for low-risk actions (`SEC-18`).
//!
//! Only an allow is ever stored, and only for an action that is not high-risk: a deny and
//! every high-risk decision always come from the database.
//!
//! Two independent limits keep an allow from outliving the facts it was decided from:
//!
//! - an entry lives for [`MAX_TTL`] (one second) at most, whatever happens;
//! - the cache serves and stores only while its listener keeps proving, by a heartbeat that
//!   travels the invalidation channel itself, that notifications are arriving
//!   ([`crate::InvalidationListener`]). Without a fresh proof the cache is empty and every
//!   decision comes from the database.
//!
//! Subjects are held by their keyed digest ([`SubjectDigest`]), never by id.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use sso_domain::Permission;
use uuid::Uuid;

use crate::invalidation::{SubjectDigest, SubjectDigestKey};

/// Longest time an allow may be served without asking the database again.
pub const MAX_TTL: Duration = Duration::from_secs(1);

/// How long one heartbeat keeps the cache serving. A heartbeat is sent every
/// [`HEARTBEAT_INTERVAL`], so this tolerates two lost in a row.
pub const HEARTBEAT_LEASE: Duration = Duration::from_millis(750);

/// How often the listener proves that the invalidation channel delivers.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(250);

/// Realms beyond this many are not cached at all.
const MAX_REALMS: usize = 1024;

/// Limits of a [`DecisionCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheConfig {
    /// Lifetime of an entry. Capped at [`MAX_TTL`].
    pub ttl: Duration,
    /// Most entries kept per realm; the oldest are dropped first.
    pub max_entries_per_realm: usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            ttl: MAX_TTL,
            max_entries_per_realm: 10_000,
        }
    }
}

/// What an allow was decided for. Deliberately not `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct CacheKey {
    pub realm: String,
    pub subject: SubjectDigest,
    pub entry: EntryKey,
}

/// The part of a [`CacheKey`] below realm and subject.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct EntryKey {
    pub tenant_id: Uuid,
    pub app_id: String,
    pub session_version: i64,
    pub action: Permission,
}

/// Proof that a lookup missed, taken just before the database is read and handed back to
/// `DecisionCache::store` with the decision. It records the two things the decision is
/// only as good as:
///
/// - the realm's invalidation generation: once anything in the realm was invalidated, the
///   ticket is void, so a decision read before a revocation cannot be stored after it;
/// - when the read started: the entry expires [`CacheConfig::ttl`] after that, however
///   long the database took to answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ticket {
    epoch: u64,
    read_started_at: Instant,
}

/// Result of `DecisionCache::lookup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lookup {
    /// A live allow is cached.
    Hit,
    /// Nothing is cached; the decision may be stored with the ticket.
    Miss(Ticket),
    /// The cache is not serving: decide from the database and store nothing.
    Unavailable,
}

#[derive(Default)]
struct RealmCache {
    /// Bumped by every invalidation in the realm.
    epoch: u64,
    /// Subject to its allowed actions, in every tenant, and when each expires.
    subjects: HashMap<SubjectDigest, HashMap<EntryKey, Instant>>,
    /// Keys in the order they were stored, which is expiry order except where a slow read was
    /// stored after a faster one that started later. Nothing relies on the order: a lookup
    /// compares the entry's own expiry, and such a key is reaped at most one TTL late.
    /// A key stays here after its entry was invalidated or replaced; it is then skipped,
    /// because its expiry no longer matches. Never longer than `max_entries_per_realm`.
    order: VecDeque<(Instant, SubjectDigest, EntryKey)>,
    /// How many keys were ever taken off `order`: the whole cost of expiry and eviction.
    #[cfg(test)]
    popped: usize,
}

impl RealmCache {
    /// Drops the oldest key, and its entry unless that was replaced since.
    fn pop_oldest(&mut self) {
        let Some((expires_at, subject, entry)) = self.order.pop_front() else {
            return;
        };
        #[cfg(test)]
        {
            self.popped += 1;
        }
        if let Some(entries) = self.subjects.get_mut(&subject) {
            if entries.get(&entry) == Some(&expires_at) {
                entries.remove(&entry);
            }
            if entries.is_empty() {
                self.subjects.remove(&subject);
            }
        }
    }

    /// Drops what expired by `now`. Each key is popped once, so the cost is paid for by the
    /// store that pushed it.
    fn reap(&mut self, now: Instant) {
        while self.order.front().is_some_and(|entry| entry.0 <= now) {
            self.pop_oldest();
        }
    }

    fn invalidate_all(&mut self) {
        self.epoch += 1;
        self.subjects.clear();
        self.order.clear();
    }

    fn len(&self) -> usize {
        self.subjects.values().map(HashMap::len).sum()
    }
}

/// Cache of allow decisions, isolated per realm: each realm has its own lock and its own
/// entry limit, so a busy realm neither blocks nor evicts another.
pub struct DecisionCache {
    config: CacheConfig,
    digest_key: SubjectDigestKey,
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
    /// When the newest received heartbeat was sent. `None` while switched off.
    proven_at: Mutex<Option<Instant>>,
    realms: RwLock<HashMap<String, Arc<Mutex<RealmCache>>>>,
}

impl std::fmt::Debug for DecisionCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecisionCache")
            .field("config", &self.config)
            .field("live", &self.is_live())
            .finish_non_exhaustive()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic while a lock was held leaves at worst an entry without its expiry key or the
    // reverse, both of which the code tolerates.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl DecisionCache {
    /// An empty cache that serves nothing until a listener's heartbeat arrives. `digest_key`
    /// must be the key the services announce changes with.
    #[must_use]
    pub fn new(config: CacheConfig, digest_key: SubjectDigestKey) -> Self {
        Self::with_clock(config, digest_key, Box::new(Instant::now))
    }

    fn with_clock(
        config: CacheConfig,
        digest_key: SubjectDigestKey,
        clock: Box<dyn Fn() -> Instant + Send + Sync>,
    ) -> Self {
        Self {
            config: CacheConfig {
                ttl: config.ttl.min(MAX_TTL),
                ..config
            },
            digest_key,
            clock,
            proven_at: Mutex::new(None),
            realms: RwLock::new(HashMap::new()),
        }
    }

    /// The cache's clock.
    pub(crate) fn now(&self) -> Instant {
        (self.clock)()
    }

    pub(crate) fn digest(&self, realm: &str, sub: Uuid) -> SubjectDigest {
        self.digest_key.digest(realm, sub)
    }

    /// `true` while a heartbeat sent within [`HEARTBEAT_LEASE`] has been received, i.e.
    /// while the cache serves and stores.
    #[must_use]
    pub fn is_live(&self) -> bool {
        let now = self.now();
        lock(&self.proven_at)
            .is_some_and(|sent| now.saturating_duration_since(sent) <= HEARTBEAT_LEASE)
    }

    /// [`Self::is_live`], switching the cache off and emptying it the first time the answer
    /// is no.
    fn check_live(&self) -> bool {
        let now = self.now();
        let lapsed = {
            let mut proven_at = lock(&self.proven_at);
            match *proven_at {
                Some(sent) if now.saturating_duration_since(sent) <= HEARTBEAT_LEASE => {
                    return true;
                }
                Some(_) => {
                    *proven_at = None;
                    true
                }
                None => false,
            }
        };
        if lapsed {
            self.clear();
        }
        false
    }

    /// Number of entries, expired ones included until they are reaped.
    #[must_use]
    pub fn len(&self) -> usize {
        self.all_realms()
            .iter()
            .map(|realm| lock(realm).len())
            .sum()
    }

    /// `true` when nothing is cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn all_realms(&self) -> Vec<Arc<Mutex<RealmCache>>> {
        let realms = self.realms.read().unwrap_or_else(PoisonError::into_inner);
        realms.values().cloned().collect()
    }

    fn existing_realm(&self, realm: &str) -> Option<Arc<Mutex<RealmCache>>> {
        let realms = self.realms.read().unwrap_or_else(PoisonError::into_inner);
        realms.get(realm).cloned()
    }

    /// The realm's cache, created on first use. `None` once [`MAX_REALMS`] exist.
    fn realm(&self, realm: &str) -> Option<Arc<Mutex<RealmCache>>> {
        if let Some(found) = self.existing_realm(realm) {
            return Some(found);
        }
        let mut realms = self.realms.write().unwrap_or_else(PoisonError::into_inner);
        if !realms.contains_key(realm) && realms.len() >= MAX_REALMS {
            return None;
        }
        Some(realms.entry(realm.to_owned()).or_default().clone())
    }

    /// Looks `key` up. The clock is read under the realm's lock, so expiry order and lock
    /// order agree.
    pub(crate) fn lookup(&self, key: &CacheKey) -> Lookup {
        if !self.check_live() {
            return Lookup::Unavailable;
        }
        let Some(realm) = self.realm(&key.realm) else {
            return Lookup::Unavailable;
        };
        let mut realm = lock(&realm);
        // Checked again under the lock: switching off clears the realm after the check.
        if !self.is_live() {
            return Lookup::Unavailable;
        }
        let now = self.now();
        realm.reap(now);
        let hit = realm
            .subjects
            .get(&key.subject)
            .and_then(|entries| entries.get(&key.entry))
            .is_some_and(|expires_at| *expires_at > now);
        if hit {
            Lookup::Hit
        } else {
            Lookup::Miss(Ticket {
                epoch: realm.epoch,
                read_started_at: now,
            })
        }
    }

    /// Stores an allow for `key` that was read from the database after `ticket` was issued.
    ///
    /// The entry expires [`CacheConfig::ttl`] after the read started, not after this call:
    /// what is cached is never older than that, however slow the database was. Nothing is
    /// stored if that moment has already passed, if the realm saw an invalidation since the
    /// ticket was issued, or if the cache is not serving.
    pub(crate) fn store(&self, key: &CacheKey, ticket: Ticket) {
        if self.config.max_entries_per_realm == 0 || self.config.ttl.is_zero() {
            return;
        }
        let Some(realm) = self.existing_realm(&key.realm) else {
            return;
        };
        let mut realm = lock(&realm);
        if !self.is_live() || realm.epoch != ticket.epoch {
            return;
        }
        let now = self.now();
        let expires_at = ticket.read_started_at + self.config.ttl;
        if expires_at <= now {
            return;
        }
        realm.reap(now);
        // A decision read later is already cached for longer.
        let known = realm
            .subjects
            .get(&key.subject)
            .and_then(|entries| entries.get(&key.entry));
        if known.is_some_and(|known| *known >= expires_at) {
            return;
        }
        while realm.order.len() >= self.config.max_entries_per_realm {
            realm.pop_oldest();
        }
        realm
            .subjects
            .entry(key.subject)
            .or_default()
            .insert(key.entry.clone(), expires_at);
        realm
            .order
            .push_back((expires_at, key.subject, key.entry.clone()));
    }

    /// Drops every entry of `sub` in `tenant_id`.
    pub fn invalidate_subject(&self, realm: &str, tenant_id: Uuid, sub: Uuid) {
        self.invalidate_digest(realm, Some(tenant_id), self.digest(realm, sub));
    }

    /// Drops every entry of `sub` in every tenant of `realm`.
    pub fn invalidate_subject_everywhere(&self, realm: &str, sub: Uuid) {
        self.invalidate_digest(realm, None, self.digest(realm, sub));
    }

    /// Drops the subject's entries in `tenant_id`, or in every tenant of the realm.
    pub(crate) fn invalidate_digest(
        &self,
        realm: &str,
        tenant_id: Option<Uuid>,
        subject: SubjectDigest,
    ) {
        let Some(realm) = self.existing_realm(realm) else {
            return;
        };
        let mut realm = lock(&realm);
        realm.epoch += 1;
        match tenant_id {
            None => {
                realm.subjects.remove(&subject);
            }
            Some(tenant_id) => {
                if let Some(entries) = realm.subjects.get_mut(&subject) {
                    entries.retain(|entry, _| entry.tenant_id != tenant_id);
                    if entries.is_empty() {
                        realm.subjects.remove(&subject);
                    }
                }
            }
        }
    }

    /// Drops every entry of `tenant_id`.
    pub fn invalidate_tenant(&self, realm: &str, tenant_id: Uuid) {
        if let Some(realm) = self.existing_realm(realm) {
            let mut realm = lock(&realm);
            realm.epoch += 1;
            realm.subjects.retain(|_, entries| {
                entries.retain(|entry, _| entry.tenant_id != tenant_id);
                !entries.is_empty()
            });
        }
    }

    /// Drops everything, in every realm.
    pub fn clear(&self) {
        for realm in self.all_realms() {
            lock(&realm).invalidate_all();
        }
    }

    /// Stops serving and drops everything: the invalidation channel is not being listened to.
    pub(crate) fn suspend(&self) {
        *lock(&self.proven_at) = None;
        self.clear();
    }

    /// Records a heartbeat that was sent at `sent_at` (by this cache's clock) and has now
    /// come back over the invalidation channel: every change committed before `sent_at` has
    /// been applied. Starts from empty if the cache was not serving.
    pub(crate) fn heartbeat(&self, sent_at: Instant) {
        if !self.check_live() {
            // Whatever is here was stored before a gap in which changes may have been missed.
            self.clear();
        }
        let mut proven_at = lock(&self.proven_at);
        if proven_at.is_none_or(|earlier| earlier < sent_at) {
            *proven_at = Some(sent_at);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use sso_domain::Permission;
    use uuid::Uuid;

    use super::{
        CacheConfig, CacheKey, DecisionCache, EntryKey, HEARTBEAT_INTERVAL, HEARTBEAT_LEASE,
        Lookup, MAX_REALMS, MAX_TTL, Ticket, lock,
    };
    use crate::invalidation::SubjectDigestKey;

    const TTL: Duration = Duration::from_millis(600);

    pub(crate) fn digest_key() -> SubjectDigestKey {
        SubjectDigestKey::new(&[7; 32]).unwrap()
    }

    /// A cache on a clock of its own, and the handle that advances that clock. Advancing
    /// also delivers a heartbeat, unless `beat` is false.
    struct Rig {
        cache: DecisionCache,
        now: Arc<Mutex<Instant>>,
    }

    impl Rig {
        fn new(max_entries_per_realm: usize) -> Self {
            let now = Arc::new(Mutex::new(Instant::now()));
            let clock = Arc::clone(&now);
            let config = CacheConfig {
                ttl: TTL,
                max_entries_per_realm,
            };
            let clock = Box::new(move || *clock.lock().unwrap());
            let cache = DecisionCache::with_clock(config, digest_key(), clock);
            cache.heartbeat(cache.now());
            Self { cache, now }
        }

        /// Time passes with the listener healthy.
        fn advance(&self, by: Duration) {
            *self.now.lock().unwrap() += by;
            self.cache.heartbeat(self.cache.now());
        }

        /// Time passes and no heartbeat arrives.
        fn stall(&self, by: Duration) {
            *self.now.lock().unwrap() += by;
        }

        fn order_len(&self, realm: &str) -> usize {
            lock(&self.cache.existing_realm(realm).unwrap()).order.len()
        }

        fn popped(&self, realm: &str) -> usize {
            lock(&self.cache.existing_realm(realm).unwrap()).popped
        }
    }

    pub(crate) fn key(cache: &DecisionCache, realm: &str, tenant: u128, sub: u128) -> CacheKey {
        key_for(cache, realm, tenant, sub, "commerce", "orders:read")
    }

    fn key_for(
        cache: &DecisionCache,
        realm: &str,
        tenant: u128,
        sub: u128,
        app: &str,
        action: &str,
    ) -> CacheKey {
        CacheKey {
            realm: realm.to_owned(),
            subject: cache.digest(realm, Uuid::from_u128(sub)),
            entry: EntryKey {
                tenant_id: Uuid::from_u128(tenant),
                app_id: app.to_owned(),
                session_version: 1,
                action: Permission::new(action).unwrap(),
            },
        }
    }

    fn miss(cache: &DecisionCache, key: &CacheKey) -> Ticket {
        match cache.lookup(key) {
            Lookup::Miss(ticket) => ticket,
            other => panic!("expected a miss, got {other:?}"),
        }
    }

    pub(crate) fn put(cache: &DecisionCache, key: &CacheKey) {
        let ticket = miss(cache, key);
        cache.store(key, ticket);
    }

    fn is_hit(cache: &DecisionCache, key: &CacheKey) -> bool {
        cache.lookup(key) == Lookup::Hit
    }

    // Blocker 7: the cache hit, and its end at the TTL.
    #[test]
    fn an_allow_is_served_until_its_ttl() {
        let rig = Rig::new(100);
        let cache = &rig.cache;
        let read = key(cache, "eco", 1, 1);
        put(cache, &read);
        assert!(is_hit(cache, &read));

        // Everything in the key is part of the decision, the app included (blocker 4).
        let mut other_version = read.clone();
        other_version.entry.session_version = 2;
        let others = [
            key_for(cache, "eco", 1, 1, "commerce", "orders:write"),
            key_for(cache, "eco", 1, 1, "billing", "orders:read"),
            key(cache, "eco", 1, 2),
            key(cache, "eco", 2, 1),
            key(cache, "other", 1, 1),
            other_version,
        ];
        for (n, other) in others.iter().enumerate() {
            assert!(matches!(cache.lookup(other), Lookup::Miss(_)), "#{n}");
        }

        rig.advance(TTL.saturating_sub(Duration::from_millis(1)));
        assert!(is_hit(cache, &read));
        rig.advance(Duration::from_millis(1));
        assert!(matches!(cache.lookup(&read), Lookup::Miss(_)));
        assert!(cache.is_empty());
    }

    // Blocker 7: whatever is configured, an allow is gone within a second.
    #[test]
    fn the_ttl_never_exceeds_one_second() {
        assert_eq!(MAX_TTL, Duration::from_secs(1));
        assert_eq!(CacheConfig::default().ttl, MAX_TTL);
        for asked in [Duration::from_secs(3600), Duration::from_millis(1001)] {
            let config = CacheConfig {
                ttl: asked,
                max_entries_per_realm: 1,
            };
            assert_eq!(DecisionCache::new(config, digest_key()).config.ttl, MAX_TTL);
        }
        // The lease is shorter still, and leaves room for two lost heartbeats.
        assert!(HEARTBEAT_LEASE < MAX_TTL);
        assert!(HEARTBEAT_INTERVAL * 3 <= HEARTBEAT_LEASE);
    }

    #[test]
    fn entries_are_bounded_per_realm_and_the_oldest_goes_first() {
        let rig = Rig::new(3);
        let cache = &rig.cache;
        for sub in 1..=5 {
            put(cache, &key(cache, "eco", 1, sub));
        }
        assert_eq!(cache.len(), 3);
        for (sub, cached) in [(1, false), (2, false), (3, true), (4, true), (5, true)] {
            assert_eq!(
                is_hit(cache, &key(cache, "eco", 1, sub)),
                cached,
                "sub {sub}"
            );
        }
        // Another realm has its own budget and is not evicted by this one.
        put(cache, &key(cache, "other", 1, 1));
        assert_eq!(cache.len(), 4);
        assert!(is_hit(cache, &key(cache, "eco", 1, 3)));
    }

    // Blocker 7: expiry and eviction cost one pop per stored key, never a scan.
    #[test]
    fn expiry_is_amortised_constant_time() {
        const CAPACITY: usize = 64;
        let rig = Rig::new(CAPACITY);
        let cache = &rig.cache;
        let mut stores = 0;
        for round in 0..20_u128 {
            for sub in 0..40 {
                // Some keys repeat within and across rounds, some are new.
                let key = key(cache, "eco", 1, sub + (round % 3) * 20);
                if let Lookup::Miss(ticket) = cache.lookup(&key) {
                    cache.store(&key, ticket);
                    stores += 1;
                }
                assert!(rig.order_len("eco") <= CAPACITY);
            }
            rig.advance(TTL / 3);
        }
        assert!(stores > CAPACITY);
        // One pop per store at most: nothing was ever rescanned.
        assert!(
            rig.popped("eco") <= stores,
            "{} > {stores}",
            rig.popped("eco")
        );

        // After the TTL a single lookup leaves nothing behind, entry or expiry key.
        rig.advance(TTL);
        let _ = cache.lookup(&key(cache, "eco", 9, 9));
        assert!(cache.is_empty());
        assert_eq!(rig.order_len("eco"), 0);
        assert_eq!(rig.popped("eco"), stores);
    }

    #[test]
    fn storing_the_same_key_again_does_not_grow_the_cache_or_expire_early() {
        let rig = Rig::new(4);
        let cache = &rig.cache;
        let read = key(cache, "eco", 1, 1);
        // Two requests missed, the second half a TTL after the first; the first to finish
        // is the one that started last.
        let first = miss(cache, &read);
        rig.advance(TTL / 2);
        let second = miss(cache, &read);
        cache.store(&read, second);
        cache.store(&read, first);
        assert_eq!(cache.len(), 1);
        // The first read's expiry passes; the entry of the second stays for its own.
        rig.advance(TTL / 2);
        assert!(is_hit(cache, &read));
        rig.advance(TTL / 2);
        assert!(matches!(cache.lookup(&read), Lookup::Miss(_)));
    }

    // An entry is as old as the read behind it, not as the moment it was stored.
    #[test]
    fn an_entry_expires_a_ttl_after_its_read_started() {
        let rig = Rig::new(100);
        let cache = &rig.cache;
        let (slow, late, fast) = (
            key(cache, "eco", 1, 1),
            key(cache, "eco", 1, 2),
            key(cache, "eco", 1, 3),
        );
        let tickets = [miss(cache, &slow), miss(cache, &late)];

        // The database took two thirds of the TTL to answer: a third is left.
        let third = TTL / 3;
        rig.advance(third * 2);
        cache.store(&slow, tickets[0]);
        put(cache, &fast);
        assert!(is_hit(cache, &slow));
        rig.advance(third.saturating_sub(Duration::from_millis(1)));
        assert!(is_hit(cache, &slow));
        rig.advance(Duration::from_millis(1));
        assert!(matches!(cache.lookup(&slow), Lookup::Miss(_)));
        // The read that started later is still served, for its own TTL.
        assert!(is_hit(cache, &fast));

        // An answer that arrives when the TTL is already over is not stored at all, to
        // the millisecond.
        let before = cache.len();
        cache.store(&late, tickets[1]);
        assert_eq!(cache.len(), before);
        assert!(matches!(cache.lookup(&late), Lookup::Miss(_)));
        let ticket = miss(cache, &late);
        rig.advance(TTL);
        cache.store(&late, ticket);
        assert!(matches!(cache.lookup(&late), Lookup::Miss(_)));
        let ticket = miss(cache, &late);
        rig.advance(TTL.saturating_sub(Duration::from_millis(1)));
        cache.store(&late, ticket);
        assert!(is_hit(cache, &late));
        rig.advance(Duration::from_millis(1));
        assert!(matches!(cache.lookup(&late), Lookup::Miss(_)));

        // Out of order as they are, every key is reaped in the end.
        rig.advance(TTL);
        let _ = cache.lookup(&key(cache, "eco", 9, 9));
        assert!(cache.is_empty());
        assert_eq!(rig.order_len("eco"), 0);
    }

    // The generation is captured with the ticket, before the read: a change during the
    // read voids it, and so does one after the read but before the store.
    #[test]
    fn a_read_that_spans_an_invalidation_is_not_stored_even_when_slow() {
        let rig = Rig::new(100);
        let cache = &rig.cache;
        let read = key(cache, "eco", 1, 1);
        let (tenant, sub) = (Uuid::from_u128(1), Uuid::from_u128(1));

        let ticket = miss(cache, &read);
        rig.advance(TTL / 4);
        cache.invalidate_subject("eco", tenant, sub);
        rig.advance(TTL / 4);
        cache.store(&read, ticket);
        assert!(cache.is_empty());
        // A ticket taken after the invalidation is good.
        let ticket = miss(cache, &read);
        cache.invalidate_tenant("other", tenant);
        cache.store(&read, ticket);
        assert!(is_hit(cache, &read));
    }

    #[test]
    fn invalidation_removes_exactly_what_it_names() {
        let rig = Rig::new(100);
        let cache = &rig.cache;
        let keys = [
            key(cache, "eco", 1, 1),
            key_for(cache, "eco", 1, 1, "billing", "invoices:read"),
            key(cache, "eco", 1, 2),
            key(cache, "eco", 2, 1),
            key(cache, "other", 1, 1),
        ];
        let fill = || {
            cache.clear();
            for key in &keys {
                put(cache, key);
            }
        };
        let hits = || keys.each_ref().map(|key| is_hit(cache, key));
        let (tenant, sub) = (Uuid::from_u128(1), Uuid::from_u128(1));

        fill();
        cache.invalidate_subject("eco", tenant, sub);
        assert_eq!(hits(), [false, false, true, true, true]);

        // Blocker 6: the subject in every tenant of the realm, and in no other realm.
        fill();
        cache.invalidate_subject_everywhere("eco", sub);
        assert_eq!(hits(), [false, false, true, false, true]);

        fill();
        cache.invalidate_tenant("eco", tenant);
        assert_eq!(hits(), [false, false, false, true, true]);

        fill();
        cache.clear();
        assert_eq!(hits(), [false; 5]);
        assert!(cache.is_empty());
    }

    // SEC-18: a decision read before a revocation must not be cached after it.
    #[test]
    fn a_decision_that_raced_an_invalidation_is_not_stored() {
        let rig = Rig::new(100);
        let cache = &rig.cache;
        let read = key(cache, "eco", 1, 1);
        let (tenant, sub) = (Uuid::from_u128(1), Uuid::from_u128(1));
        let invalidations: [&dyn Fn(); 5] = [
            &|| cache.invalidate_subject("eco", tenant, sub),
            &|| cache.invalidate_subject_everywhere("eco", sub),
            // Any invalidation in the realm voids the ticket, whoever it names.
            &|| cache.invalidate_tenant("eco", Uuid::from_u128(9)),
            &|| cache.clear(),
            &|| {
                cache.suspend();
                cache.heartbeat(cache.now());
            },
        ];
        for invalidate in invalidations {
            let ticket = miss(cache, &read);
            invalidate();
            cache.store(&read, ticket);
            assert!(matches!(cache.lookup(&read), Lookup::Miss(_)));
        }
        // Another realm's invalidation does not.
        let ticket = miss(cache, &read);
        put(cache, &key(cache, "other", 1, 1));
        cache.invalidate_tenant("other", tenant);
        cache.store(&read, ticket);
        assert!(is_hit(cache, &read));
    }

    // SEC-18: without a listener the cache can not learn about a revocation, so it is off.
    #[test]
    fn a_cache_without_a_listener_serves_and_stores_nothing() {
        let fresh = DecisionCache::new(CacheConfig::default(), digest_key());
        assert!(!fresh.is_live());
        assert_eq!(fresh.lookup(&key(&fresh, "eco", 1, 1)), Lookup::Unavailable);

        let rig = Rig::new(100);
        let cache = &rig.cache;
        let (read, other) = (key(cache, "eco", 1, 1), key(cache, "eco", 1, 2));
        put(cache, &read);
        let ticket = miss(cache, &other);
        cache.suspend();
        assert!(cache.is_empty());
        assert_eq!(cache.lookup(&read), Lookup::Unavailable);
        cache.store(&other, ticket);
        assert!(cache.is_empty());

        cache.heartbeat(cache.now());
        assert!(matches!(cache.lookup(&read), Lookup::Miss(_)));
    }

    // Blocker 7: a listener that is connected but silent is no better than none.
    #[test]
    fn a_missing_or_late_heartbeat_switches_the_cache_off_and_empties_it() {
        let rig = Rig::new(100);
        let cache = &rig.cache;
        let (read, other) = (key(cache, "eco", 1, 1), key(cache, "eco", 1, 2));
        // The entry is stored late in the lease, so that it is its heartbeat and not its
        // TTL that runs out.
        let late = Duration::from_millis(100);
        rig.stall(HEARTBEAT_LEASE.saturating_sub(late));
        put(cache, &read);
        let ticket = miss(cache, &other);

        // Up to the lease the last heartbeat still counts.
        rig.stall(late);
        assert!(cache.is_live());
        assert!(is_hit(cache, &read));
        // One millisecond later, well inside the entry's TTL, it does not.
        rig.stall(Duration::from_millis(1));
        assert!(!cache.is_live());
        assert_eq!(cache.lookup(&read), Lookup::Unavailable);
        assert!(cache.is_empty(), "the lapse must empty the cache");
        cache.store(&other, ticket);
        assert!(cache.is_empty());

        // A heartbeat that took longer than the lease to arrive proves nothing.
        let sent = cache.now();
        rig.stall(HEARTBEAT_LEASE + Duration::from_millis(1));
        cache.heartbeat(sent);
        assert!(!cache.is_live());
        assert_eq!(cache.lookup(&read), Lookup::Unavailable);

        // A timely one switches it back on, from empty, and voids earlier tickets.
        cache.heartbeat(cache.now());
        assert!(cache.is_live());
        cache.store(&other, ticket);
        assert!(matches!(cache.lookup(&other), Lookup::Miss(_)));
        // An older heartbeat arriving late does not move the proof backwards.
        let newest = cache.now();
        rig.stall(Duration::from_millis(100));
        cache.heartbeat(newest.checked_sub(Duration::from_millis(500)).unwrap());
        rig.stall(HEARTBEAT_LEASE.saturating_sub(Duration::from_millis(100)));
        assert!(cache.is_live());
    }

    #[test]
    fn the_number_of_realms_is_bounded() {
        let rig = Rig::new(1);
        let cache = &rig.cache;
        for n in 0..MAX_REALMS {
            let key = key(cache, &format!("r{n}"), 1, 1);
            assert!(matches!(cache.lookup(&key), Lookup::Miss(_)));
        }
        let extra = key(cache, "one-too-many", 1, 1);
        assert_eq!(cache.lookup(&extra), Lookup::Unavailable);
        assert!(matches!(
            cache.lookup(&key(cache, "r0", 1, 1)),
            Lookup::Miss(_)
        ));
    }
}
