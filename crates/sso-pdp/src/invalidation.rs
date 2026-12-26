//! Announcing permission changes over PostgreSQL `LISTEN/NOTIFY`, and applying them to the
//! cache (`SEC-18`).

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use aws_lc_rs::hmac;
use serde::{Deserialize, Serialize};
use sqlx::postgres::{PgConnectOptions, PgListener, PgPoolOptions};
use sqlx::{PgConnection, PgPool};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::cache::{HEARTBEAT_INTERVAL, HEARTBEAT_LEASE};
use crate::{DecisionCache, Error};

/// The `NOTIFY` channel of permission changes.
pub const INVALIDATION_CHANNEL: &str = "rustsso_authz_invalidation";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MIN_BACKOFF: Duration = Duration::from_millis(50);
const MAX_BACKOFF: Duration = Duration::from_secs(5);
/// Heartbeats in flight that are remembered; older ones are too late to count anyway.
const MAX_PENDING_HEARTBEATS: usize = 16;

const MIN_KEY_LEN: usize = 32;
const DIGEST_LEN: usize = 16;
const REALM_KEY_LABEL: &[u8] = b"rustsso.pdp.subject-digest.v1\0";

/// The secret that subject ids are digested with before they are put on the invalidation
/// channel or into the cache. Every node of a deployment must use the same one.
#[derive(Clone)]
pub struct SubjectDigestKey(hmac::Key);

impl SubjectDigestKey {
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] if `secret` is shorter than 32 bytes.
    pub fn new(secret: &[u8]) -> Result<Self, Error> {
        if secret.len() < MIN_KEY_LEN {
            return Err(Error::InvalidConfig(
                "the subject digest key must be at least 32 bytes",
            ));
        }
        Ok(Self(hmac::Key::new(hmac::HMAC_SHA256, secret)))
    }

    /// `HMAC-SHA256(realm key, sub)`, truncated to 16 bytes, where the realm key is itself
    /// derived from the secret and the realm id. The same subject id therefore has unrelated
    /// digests in two realms, and none can be turned back into the id without the secret.
    pub(crate) fn digest(&self, realm: &str, sub: Uuid) -> SubjectDigest {
        let mut derive = hmac::Context::with_key(&self.0);
        derive.update(REALM_KEY_LABEL);
        derive.update(realm.as_bytes());
        let realm_key = hmac::Key::new(hmac::HMAC_SHA256, derive.sign().as_ref());
        let tag = hmac::sign(&realm_key, sub.as_bytes());
        let mut digest = [0; DIGEST_LEN];
        digest.copy_from_slice(&tag.as_ref()[..DIGEST_LEN]);
        SubjectDigest(digest)
    }
}

impl fmt::Debug for SubjectDigestKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SubjectDigestKey([REDACTED])")
    }
}

/// A subject id under a [`SubjectDigestKey`]: what stands for the subject outside the
/// database.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct SubjectDigest([u8; DIGEST_LEN]);

impl SubjectDigest {
    fn to_hex(self) -> String {
        use std::fmt::Write as _;
        self.0.iter().fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
    }

    fn from_hex(hex: &str) -> Option<Self> {
        if hex.len() != 2 * DIGEST_LEN
            || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        let mut digest = [0; DIGEST_LEN];
        for (index, byte) in digest.iter_mut().enumerate() {
            *byte = u8::from_str_radix(hex.get(2 * index..2 * index + 2)?, 16).ok()?;
        }
        Some(Self(digest))
    }
}

/// A permission change, as sent on [`INVALIDATION_CHANNEL`].
///
/// It names the realm, the tenant and a keyed digest of the subject. It carries no subject
/// id, no permission, no name and no credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invalidation {
    realm_id: String,
    /// `None`: every tenant of the realm.
    tenant_id: Option<Uuid>,
    /// Hex digest of the subject; `None`: every subject of the tenant.
    subject: Option<String>,
}

impl Invalidation {
    /// The permissions of `sub` in `tenant_id` changed.
    #[must_use]
    pub fn subject_in_tenant(
        key: &SubjectDigestKey,
        realm: &str,
        tenant_id: Uuid,
        sub: Uuid,
    ) -> Self {
        Self {
            realm_id: realm.to_owned(),
            tenant_id: Some(tenant_id),
            subject: Some(key.digest(realm, sub).to_hex()),
        }
    }

    /// Something that every decision about `sub` depends on changed: its `session_version`
    /// or its status. Reaches the subject's entries in every tenant of the realm.
    #[must_use]
    pub fn subject_everywhere(key: &SubjectDigestKey, realm: &str, sub: Uuid) -> Self {
        Self {
            realm_id: realm.to_owned(),
            tenant_id: None,
            subject: Some(key.digest(realm, sub).to_hex()),
        }
    }

    /// Something that every decision in `tenant_id` depends on changed, such as its status.
    #[must_use]
    pub fn tenant(realm: &str, tenant_id: Uuid) -> Self {
        Self {
            realm_id: realm.to_owned(),
            tenant_id: Some(tenant_id),
            subject: None,
        }
    }

    /// Queues the notification on `conn`. Inside a transaction PostgreSQL delivers it when,
    /// and only if, the transaction commits, so call this in the transaction of the change.
    ///
    /// # Errors
    ///
    /// A storage error if the statement fails.
    pub async fn publish(&self, conn: &mut PgConnection) -> Result<(), Error> {
        // Serialising strings and a UUID cannot fail; an empty payload would in any case
        // make every listener drop its whole cache.
        let payload = serde_json::to_string(self).unwrap_or_default();
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(INVALIDATION_CHANNEL)
            .bind(payload)
            .execute(conn)
            .await?;
        Ok(())
    }
}

impl DecisionCache {
    /// Applies a notification payload. One that cannot be read, or that names neither a
    /// tenant nor a subject, drops the whole cache.
    pub(crate) fn apply_notification(&self, payload: &str) {
        let Ok(invalidation) = serde_json::from_str::<Invalidation>(payload) else {
            tracing::warn!("unreadable authorization invalidation; dropping the cache");
            return self.clear();
        };
        let realm = invalidation.realm_id.as_str();
        match (invalidation.tenant_id, invalidation.subject.as_deref()) {
            (tenant_id, Some(hex)) => match SubjectDigest::from_hex(hex) {
                Some(subject) => self.invalidate_digest(realm, tenant_id, subject),
                None => self.clear(),
            },
            (Some(tenant_id), None) => self.invalidate_tenant(realm, tenant_id),
            (None, None) => self.clear(),
        }
    }
}

/// Suspends the cache when the listener task ends, however it ends.
struct SuspendOnDrop(Arc<DecisionCache>);

impl Drop for SuspendOnDrop {
    fn drop(&mut self) {
        self.0.suspend();
    }
}

/// Stops the heartbeat sender with the connection it belongs to.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The background task that keeps a [`DecisionCache`] in step with the database.
///
/// It holds connections of its own, never one of a service pool: one that listens and one
/// that, every [`HEARTBEAT_INTERVAL`], sends a heartbeat notification to the first. A
/// heartbeat that comes back proves that every change committed before it was sent has been
/// applied, and keeps the cache serving for [`HEARTBEAT_LEASE`] from when it was sent.
///
/// When the connection is lost, or simply nothing comes back in time, the cache is emptied
/// and switched off, and the listener reconnects. It is switched back on, empty, by the
/// first heartbeat over the new connection.
///
/// Dropping the handle stops the task and switches the cache off.
#[derive(Debug)]
pub struct InvalidationListener {
    cache: Arc<DecisionCache>,
    connections: Arc<AtomicU64>,
    task: JoinHandle<()>,
}

impl InvalidationListener {
    /// Starts listening with dedicated connections opened from `options`. Must be called
    /// inside a Tokio runtime.
    #[must_use]
    pub fn spawn(options: PgConnectOptions, cache: Arc<DecisionCache>) -> Self {
        let connections = Arc::new(AtomicU64::new(0));
        let task = tokio::spawn(run(options, Arc::clone(&cache), Arc::clone(&connections)));
        Self {
            cache,
            connections,
            task,
        }
    }

    /// How many times the listener has (re)connected so far.
    #[must_use]
    pub fn connections(&self) -> u64 {
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for InvalidationListener {
    fn drop(&mut self) {
        self.task.abort();
        // The task switches the cache off as it is dropped; this covers the time until then.
        self.cache.suspend();
    }
}

/// Heartbeats that were sent and have not come back yet: sequence number and send time.
type Pending = Arc<Mutex<VecDeque<(u64, Instant)>>>;

async fn run(options: PgConnectOptions, cache: Arc<DecisionCache>, connections: Arc<AtomicU64>) {
    let _off_at_exit = SuspendOnDrop(Arc::clone(&cache));
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(CONNECT_TIMEOUT)
        .connect_lazy_with(options);
    // Heartbeats travel on a channel of this listener's own, so that no other node, and no
    // earlier connection of this one, can keep this cache alive.
    let mut backoff = MIN_BACKOFF;
    loop {
        cache.suspend();
        let heartbeat_channel = format!("rustsso_authz_heartbeat_{}", Uuid::now_v7().simple());
        if let Ok(mut listener) = listen(&pool, &heartbeat_channel).await {
            connections.fetch_add(1, Ordering::SeqCst);
            backoff = MIN_BACKOFF;
            let pending = Pending::default();
            let _sender = AbortOnDrop(tokio::spawn(send_heartbeats(
                pool.clone(),
                heartbeat_channel.clone(),
                Arc::clone(&cache),
                Arc::clone(&pending),
            )));
            // Not even a heartbeat within the lease means the channel is not delivering,
            // whatever the connection looks like.
            while let Ok(Ok(Some(notification))) =
                tokio::time::timeout(HEARTBEAT_LEASE, listener.try_recv()).await
            {
                if notification.channel() == heartbeat_channel {
                    if let Some(sent_at) = take_pending(&pending, notification.payload()) {
                        cache.heartbeat(sent_at);
                    }
                } else {
                    cache.apply_notification(notification.payload());
                }
            }
            cache.suspend();
            tracing::warn!("authorization invalidation listener lost; cache is off");
        } else {
            tracing::warn!("authorization invalidation listener cannot connect");
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

async fn listen(pool: &PgPool, heartbeat_channel: &str) -> Result<PgListener, sqlx::Error> {
    let mut listener = PgListener::connect_with(pool).await?;
    // A lost connection ends this listener; `run` starts a new one after switching the
    // cache off, rather than having notifications dropped in between unnoticed.
    listener.eager_reconnect(false);
    listener
        .listen_all([INVALIDATION_CHANNEL, heartbeat_channel])
        .await?;
    Ok(listener)
}

/// Sends a numbered heartbeat every [`HEARTBEAT_INTERVAL`], remembering when.
async fn send_heartbeats(
    pool: PgPool,
    channel: String,
    cache: Arc<DecisionCache>,
    pending: Pending,
) {
    let mut ticks = tokio::time::interval(HEARTBEAT_INTERVAL);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut sequence = 0_u64;
    loop {
        ticks.tick().await;
        sequence = sequence.wrapping_add(1);
        {
            let mut pending = pending.lock().unwrap_or_else(PoisonError::into_inner);
            if pending.len() >= MAX_PENDING_HEARTBEATS {
                pending.pop_front();
            }
            // Stamped before sending: the time the notification takes counts against it.
            pending.push_back((sequence, cache.now()));
        }
        let sent = sqlx::query("SELECT pg_notify($1, $2)")
            .bind(&channel)
            .bind(sequence.to_string())
            .execute(&pool);
        // A heartbeat that cannot be sent is simply one that does not come back.
        let _ = tokio::time::timeout(HEARTBEAT_LEASE, sent).await;
    }
}

/// The send time of the heartbeat `payload` names, forgetting it and every earlier one.
/// A payload that names no heartbeat in flight changes nothing.
fn take_pending(pending: &Pending, payload: &str) -> Option<Instant> {
    let sequence: u64 = payload.parse().ok()?;
    let mut pending = pending.lock().unwrap_or_else(PoisonError::into_inner);
    let position = pending.iter().position(|(sent, _)| *sent == sequence)?;
    let sent_at = pending[position].1;
    pending.drain(..=position);
    Some(sent_at)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use uuid::Uuid;

    use super::{Invalidation, Pending, SubjectDigest, SubjectDigestKey, take_pending};
    use crate::cache::tests::{digest_key, key, put};
    use crate::cache::{CacheConfig, DecisionCache, Lookup};

    const SUB: Uuid = Uuid::from_u128(2);
    const TENANT: Uuid = Uuid::from_u128(1);

    /// A serving cache holding: `SUB` in tenant 1, `SUB` in tenant 2, subject 3 in tenant 1,
    /// and `SUB` in tenant 1 of another realm. Returns which of them are still cached.
    fn survivors(notify: impl Fn(&DecisionCache)) -> [bool; 4] {
        let cache = DecisionCache::new(CacheConfig::default(), digest_key());
        cache.heartbeat(cache.now());
        let keys = [
            key(&cache, "eco", 1, 2),
            key(&cache, "eco", 2, 2),
            key(&cache, "eco", 1, 3),
            key(&cache, "other", 1, 2),
        ];
        for key in &keys {
            put(&cache, key);
        }
        notify(&cache);
        keys.each_ref().map(|key| cache.lookup(key) == Lookup::Hit)
    }

    fn payload(invalidation: &Invalidation) -> String {
        serde_json::to_string(invalidation).unwrap()
    }

    // Blocker 8.
    #[test]
    fn a_subject_is_named_by_a_keyed_digest_only() {
        let key = digest_key();
        let digest = key.digest("eco", SUB).to_hex();
        assert_eq!(digest.len(), 32);
        assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(digest, key.digest("eco", SUB).to_hex(), "deterministic");
        // Another realm, another subject and another key each give an unrelated digest.
        let other_key = SubjectDigestKey::new(&[8; 32]).unwrap();
        for different in [
            key.digest("other", SUB),
            key.digest("eco", Uuid::from_u128(3)),
            other_key.digest("eco", SUB),
        ] {
            assert_ne!(different.to_hex(), digest);
        }
        assert_eq!(SubjectDigest::from_hex(&digest).unwrap().to_hex(), digest);

        let payloads = [
            payload(&Invalidation::subject_in_tenant(&key, "eco", TENANT, SUB)),
            payload(&Invalidation::subject_everywhere(&key, "eco", SUB)),
        ];
        for payload in payloads {
            let sub = SUB.to_string();
            assert!(!payload.contains(&sub), "{payload}");
            assert!(!payload.contains(&sub.replace('-', "")), "{payload}");
            assert!(payload.contains(&digest), "{payload}");
            let value: serde_json::Value = serde_json::from_str(&payload).unwrap();
            let fields: Vec<&String> = value.as_object().unwrap().keys().collect();
            assert_eq!(fields, ["realm_id", "subject", "tenant_id"]);
        }

        assert!(SubjectDigestKey::new(&[7; 31]).is_err());
        assert_eq!(format!("{key:?}"), "SubjectDigestKey([REDACTED])");
    }

    #[test]
    fn a_notification_invalidates_what_it_names() {
        let key = digest_key();
        let apply = |invalidation: Invalidation| {
            survivors(|cache| cache.apply_notification(&payload(&invalidation)))
        };
        assert_eq!(
            apply(Invalidation::subject_in_tenant(&key, "eco", TENANT, SUB)),
            [false, true, true, true]
        );
        // Blocker 6: the subject's entries in every tenant of the realm.
        assert_eq!(
            apply(Invalidation::subject_everywhere(&key, "eco", SUB)),
            [false, false, true, true]
        );
        assert_eq!(
            apply(Invalidation::tenant("eco", TENANT)),
            [false, true, false, true]
        );
        // A digest made with another key matches nobody.
        let foreign = SubjectDigestKey::new(&[8; 32]).unwrap();
        assert_eq!(
            apply(Invalidation::subject_everywhere(&foreign, "eco", SUB)),
            [true; 4]
        );
    }

    #[test]
    fn an_unreadable_notification_drops_everything() {
        let tenant = r#""tenant_id":"00000000-0000-0000-0000-000000000001""#;
        let garbage = [
            String::new(),
            "not json".to_owned(),
            "{}".to_owned(),
            r#"{"realm_id":"eco"}"#.to_owned(),
            r#"{"realm_id":"eco","tenant_id":null,"subject":null}"#.to_owned(),
            r#"{"realm_id":"eco","tenant_id":"x","subject":null}"#.to_owned(),
            format!(r#"{{"realm_id":"eco",{tenant},"subject":"abc"}}"#),
            format!(
                r#"{{"realm_id":"eco",{tenant},"subject":"{}"}}"#,
                "G".repeat(32)
            ),
            format!(r#"{{"realm_id":"eco",{tenant},"subject":null,"v2":true}}"#),
            // The previous payload format, with a plain subject id.
            format!(r#"{{"realm_id":"eco",{tenant},"sub":"{SUB}","session_version":1}}"#),
        ];
        for payload in garbage {
            let left = survivors(|cache| cache.apply_notification(&payload));
            assert_eq!(left, [false; 4], "{payload}");
        }
    }

    #[test]
    fn a_heartbeat_counts_once_and_only_if_it_was_sent() {
        let sent_at = Instant::now();
        let pending: Pending = Arc::new(Mutex::new(VecDeque::from([
            (3, sent_at),
            (4, sent_at),
            (5, sent_at),
        ])));
        // A number that is not in flight is ignored, and forgets nothing.
        for forged in ["", "x", "-1", "2", "6"] {
            assert_eq!(take_pending(&pending, forged), None, "{forged:?}");
        }
        // Answering 4 forgets 3, which can no longer arrive in order.
        assert_eq!(take_pending(&pending, "4"), Some(sent_at));
        assert_eq!(take_pending(&pending, "4"), None);
        assert_eq!(take_pending(&pending, "3"), None);
        assert_eq!(take_pending(&pending, "5"), Some(sent_at));
    }
}
