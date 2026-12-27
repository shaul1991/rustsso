//! What instances of one deployment share through PostgreSQL (`RUSTSSO_HA_PG_STORE_ENABLED`):
//! the adapters of `sso-storage`'s ephemeral entries and counters to the ports of the
//! provider crates.
//!
//! An entry is found by a digest and is worth nothing to who reads the table: no code,
//! device code, `user_code` or `request_uri` is stored. The digest of a `user_code`, which is
//! short enough to be guessed, is keyed. The answer of a store that fails is a refusal.
//! Expired entries are deleted every [`PRUNE_EVERY`]; what expired is refused before that,
//! by the clock of the database.
//!
//! **Not shared**: a passkey sign-up that is under way at the portal, which has to finish on
//! the instance it started on, and what the audit webhook and the SSF transmitter have queued.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration as StdDuration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgPool;
use sso_crypto::hash::sha256;
use sso_oidc::{
    BrowserSsoSession, DeviceAuthStore, DevicePoll, DeviceRequest, JtiClaim, JtiReplayStore,
    PushedAuthRequestStore, PushedRequest, ReplayOrFull, RequestStoreError, StoreFuture,
};
use sso_storage::{
    EphemeralNamespace, EphemeralStep, PgEphemeralStore, PgRateLimitStore, RateLimitPolicy,
    StorageError, begin_realm_tx,
};
use time::{Duration, OffsetDateTime};

use super::ServeError;
use super::rate_limit::{
    HitFuture, NameDigest, RateDecision, RateLimit, RateLimitStore, RateLimitUnavailable,
};

/// Set to `true`, keeps in PostgreSQL what is otherwise in the memory of one process.
pub const ENV_HA_PG_STORE_ENABLED: &str = "RUSTSSO_HA_PG_STORE_ENABLED";

/// How often expired entries are deleted.
pub const PRUNE_EVERY: StdDuration = StdDuration::from_secs(60);
/// Live entries of one kind this instance puts into one realm. One more is refused.
const MAX_HELD: usize = 10_000;
/// The same for `DPoP` proofs, of which every token request brings one.
const MAX_PROOFS: usize = 100_000;
/// Connections of the pool the entries are read and written on.
const CONNECTIONS: u32 = 8;
/// How far the clocks of the instances and of the database may be apart.
const CLOCK_SKEW: Duration = Duration::seconds(60);
/// As in `sso_oidc::par_device`.
const POLL_INTERVAL: Duration = Duration::seconds(5);
const DEVICE_GRACE: Duration = Duration::minutes(1);

/// The store did not answer. The error is in the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unavailable;

fn unavailable(error: &StorageError) -> Unavailable {
    tracing::error!(%error, "the shared state did not answer");
    Unavailable
}

/// Namespace, kind and digest of an entry.
pub type Name<'a> = (EphemeralNamespace, &'a str, [u8; 32]);

fn key((_, kind, digest): Name<'_>) -> String {
    format!("{kind}:{}", URL_SAFE_NO_PAD.encode(digest))
}

/// When what this instance put expires, by realm and kind.
type Held = HashMap<(String, String), Vec<OffsetDateTime>>;

/// Single-use entries every instance sees. Cheap to clone.
#[derive(Debug, Clone)]
pub struct SharedState {
    store: PgEphemeralStore,
    held: Arc<Mutex<Held>>,
    digest: NameDigest,
}

impl SharedState {
    /// `pool` must be connected as `rustsso_app`. The entries get a small pool of their own
    /// with its options: requests that hold a connection of `pool` ask for them, and must
    /// not wait for each other. `digest` must be the same on every instance.
    #[must_use]
    pub fn new(pool: &PgPool, digest: NameDigest) -> Self {
        let options = pool.options().clone().min_connections(0);
        let options = options.max_connections(CONNECTIONS);
        let own = options.connect_lazy_with(pool.connect_options().as_ref().clone());
        Self {
            store: PgEphemeralStore::new(own),
            held: Arc::default(),
            digest,
        }
    }

    /// Whether there is room for one more of the kind, which then is taken.
    fn room(&self, realm: &str, kind: &str, expires_at: OffsetDateTime) -> bool {
        let now = OffsetDateTime::now_utc();
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let held = held.entry((realm.to_owned(), kind.to_owned())).or_default();
        let most = if kind == PROOF { MAX_PROOFS } else { MAX_HELD };
        if held.len() >= most {
            held.retain(|at| now < *at);
        }
        let room = held.len() < most;
        if room {
            held.push(expires_at);
        }
        room
    }

    /// Keeps `payload` until `expires_at`; `false` if the name is taken.
    ///
    /// # Errors
    /// [`Unavailable`], also if this instance has put too many, and for what has expired.
    pub async fn put(
        &self,
        realm: &str,
        name: Name<'_>,
        payload: &Value,
        expires_at: OffsetDateTime,
    ) -> Result<bool, Unavailable> {
        let ttl = StdDuration::try_from(expires_at - OffsetDateTime::now_utc());
        let ttl = ttl.map_err(|_| Unavailable)?;
        if !self.room(realm, name.1, expires_at) {
            tracing::warn!(realm, kind = name.1, "too many requests are under way");
            return Err(Unavailable);
        }
        let stored = self
            .store
            .put(realm, name.0, &key(name), payload, ttl)
            .await;
        stored.map_err(|err| unavailable(&err))
    }

    /// Takes the entry out: of any number of calls, on any instance, one gets it.
    ///
    /// # Errors
    /// [`Unavailable`].
    pub async fn take(&self, realm: &str, name: Name<'_>) -> Result<Option<Value>, Unavailable> {
        let taken = self.store.consume_once(realm, name.0, &key(name)).await;
        taken.map_err(|err| unavailable(&err))
    }

    /// The entry, which stays.
    ///
    /// # Errors
    /// [`Unavailable`].
    pub async fn look(&self, realm: &str, name: Name<'_>) -> Result<Option<Value>, Unavailable> {
        let found = self.store.get_active(realm, name.0, &key(name)).await;
        found.map_err(|err| unavailable(&err))
    }

    async fn update<T: Send>(
        &self,
        realm: &str,
        name: Name<'_>,
        change: impl FnOnce(Value) -> (EphemeralStep, T) + Send,
    ) -> Result<Option<T>, Unavailable> {
        let updated = self.store.update(realm, name.0, &key(name), change).await;
        updated.map_err(|err| unavailable(&err))
    }

    /// Checks that every one of `realms` is in the database: an entry belongs to a row there.
    ///
    /// # Errors
    /// [`ServeError::InvalidSetting`] if one is not, or migration `0007` is missing.
    pub async fn check(pool: &PgPool, realms: &BTreeSet<String>) -> Result<(), ServeError> {
        let refused = |reason| ServeError::InvalidSetting(ENV_HA_PG_STORE_ENABLED, reason);
        for realm in realms {
            let known = async {
                let mut tx = begin_realm_tx(pool, realm).await?;
                let known = "SELECT EXISTS (SELECT 1 FROM realms WHERE realm_id = app_realm_id()) \
                             AND NOT EXISTS (SELECT 1 FROM ephemeral_state_entries WHERE FALSE)";
                let known = sqlx::query_scalar(known).fetch_one(&mut *tx).await;
                known.map_err(StorageError::from)
            };
            match known.await {
                Ok(true) => {}
                Ok(false) => {
                    return Err(refused(
                        "a realm of the configuration is not in the database",
                    ));
                }
                Err(error) => {
                    tracing::error!(%error, "the tables of the shared state cannot be used");
                    return Err(refused(
                        "the database has no usable ephemeral_state_entries",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Deletes what has expired in `realms`, every [`PRUNE_EVERY`], for as long as it is
    /// polled. Every instance may do so.
    pub async fn prune(self, realms: BTreeSet<String>) {
        loop {
            tokio::time::sleep(PRUNE_EVERY).await;
            for realm in &realms {
                if let Err(error) = self.store.prune_expired(realm).await {
                    tracing::warn!(%error, realm, "expired entries were not deleted");
                }
            }
        }
    }
}

impl From<Unavailable> for RequestStoreError {
    fn from(_: Unavailable) -> Self {
        Self::Unavailable
    }
}

/// A pushed request, or an authorization code under the name `sso_oidc` gives it.
#[derive(Serialize, Deserialize)]
struct Pushed {
    client_id: String,
    params: Vec<(String, String)>,
}

/// Codes and pushed requests are counted apart: anybody may push a request, and must not
/// use up the room of the codes.
fn pushed_name(request_uri: &str) -> Name<'static> {
    let code = request_uri.starts_with("code:");
    let kind = if code { "code" } else { "par" };
    (
        EphemeralNamespace::ParUri,
        kind,
        sha256(request_uri.as_bytes()),
    )
}

impl PushedAuthRequestStore for SharedState {
    fn push(&self, request: PushedRequest, _: OffsetDateTime) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            let pushed = json!(Pushed {
                client_id: request.client_id,
                params: request.params,
            });
            let name = pushed_name(&request.request_uri);
            let stored = self.put(&request.realm, name, &pushed, request.expires_at);
            let stored = stored.await?;
            stored.then_some(()).ok_or(RequestStoreError::Conflict)
        })
    }

    fn get(
        &self,
        realm: &str,
        client_id: &str,
        request_uri: &str,
        spend: bool,
        now: OffsetDateTime,
    ) -> StoreFuture<'_, Option<PushedRequest>> {
        let [realm, client_id, request_uri] = [realm, client_id, request_uri].map(str::to_owned);
        Box::pin(async move {
            let own = |payload| {
                let pushed: Option<Pushed> = serde_json::from_value(payload).ok();
                pushed.filter(|pushed| pushed.client_id == client_id)
            };
            let name = pushed_name(&request_uri);
            let found = if spend {
                let taken = self.update(&realm, name, |payload| match own(payload) {
                    Some(pushed) => (EphemeralStep::Spend, Some(pushed)),
                    // Somebody else's: left alone.
                    None => (EphemeralStep::Keep, None),
                });
                taken.await?.flatten()
            } else {
                self.look(&realm, name).await?.and_then(own)
            };
            Ok(found.map(|pushed| PushedRequest {
                request_uri,
                realm,
                client_id: pushed.client_id,
                params: pushed.params,
                // The database has judged that already.
                expires_at: now,
            }))
        })
    }
}

#[derive(Serialize, Deserialize)]
enum Answer {
    Refused,
    Approved(Box<BrowserSsoSession>),
}

/// A device authorization.
#[derive(Serialize, Deserialize)]
struct Device {
    /// Without its user code.
    request: DeviceRequest,
    answer: Option<Answer>,
    interval_secs: i64,
    last_poll_ms: Option<i64>,
}

fn unix_ms(at: OffsetDateTime) -> i64 {
    i64::try_from(at.unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
}

impl Device {
    fn waits(&self, now: OffsetDateTime) -> bool {
        self.answer.is_none() && now < self.request.expires_at
    }

    /// One poll of the device: what it is told, and what becomes of the entry.
    fn poll(mut self, client_id: &str, now: OffsetDateTime) -> (EphemeralStep, DevicePoll) {
        if self.request.client_id != client_id {
            return (EphemeralStep::Keep, DevicePoll::Unknown);
        }
        if now >= self.request.expires_at {
            return (EphemeralStep::Keep, DevicePoll::Expired);
        }
        match self.answer.take() {
            Some(Answer::Refused) => (EphemeralStep::Spend, DevicePoll::Denied),
            Some(Answer::Approved(session)) => {
                let approved = Box::new((self.request, *session));
                (EphemeralStep::Spend, DevicePoll::Approved(approved))
            }
            None => {
                let now = unix_ms(now);
                let next = |last: i64| last.saturating_add(self.interval_secs * 1000);
                let early = self.last_poll_ms.is_some_and(|last| now < next(last));
                self.last_poll_ms = Some(now);
                let told = if early {
                    self.interval_secs += POLL_INTERVAL.whole_seconds();
                    DevicePoll::SlowDown
                } else {
                    DevicePoll::Pending
                };
                (EphemeralStep::Replace(json!(self)), told)
            }
        }
    }
}

const fn device_name(device_code_sha256: [u8; 32]) -> Name<'static> {
    let namespace = EphemeralNamespace::DeviceCode;
    (namespace, "device", device_code_sha256)
}

impl SharedState {
    /// Where the digest of the device code is found by what the user types.
    fn user_name(&self, user_code: &str) -> Name<'static> {
        let digest = self.digest.of("user-code", user_code);
        (EphemeralNamespace::DeviceCode, "user", digest)
    }

    async fn by_user_code(
        &self,
        realm: &str,
        user_code: &str,
    ) -> Result<Option<Name<'static>>, Unavailable> {
        let digest = self.look(realm, self.user_name(user_code)).await?;
        let digest = digest.and_then(|digest| serde_json::from_value(digest).ok());
        Ok(digest.map(device_name))
    }
}

impl DeviceAuthStore for SharedState {
    fn open(
        &self,
        device_code_sha256: [u8; 32],
        mut request: DeviceRequest,
        _: OffsetDateTime,
    ) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            let (realm, until) = (request.realm.clone(), request.expires_at);
            // Who asks for the request by its user code knows it; nobody else is told.
            let by_user = self.user_name(&std::mem::take(&mut request.user_code));
            // The user code first: whoever gets it makes the entry it leads to.
            let digest = json!(device_code_sha256);
            if !self.put(&realm, by_user, &digest, until).await? {
                return Err(RequestStoreError::Conflict);
            }
            let device = json!(Device {
                request,
                answer: None,
                interval_secs: POLL_INTERVAL.whole_seconds(),
                last_poll_ms: None,
            });
            let name = device_name(device_code_sha256);
            let stored = self.put(&realm, name, &device, until + DEVICE_GRACE);
            let stored = stored.await?;
            stored.then_some(()).ok_or(RequestStoreError::Unavailable)
        })
    }

    fn pending(
        &self,
        realm: &str,
        user_code: &str,
        now: OffsetDateTime,
    ) -> StoreFuture<'_, Option<DeviceRequest>> {
        let [realm, user_code] = [realm, user_code].map(str::to_owned);
        Box::pin(async move {
            let Some(name) = self.by_user_code(&realm, &user_code).await? else {
                return Ok(None);
            };
            let device = self.look(&realm, name).await?;
            let device: Option<Device> = device.and_then(|d| serde_json::from_value(d).ok());
            let device = device.filter(|device| device.waits(now));
            Ok(device.map(|device| DeviceRequest {
                user_code,
                ..device.request
            }))
        })
    }

    fn decide(
        &self,
        realm: &str,
        user_code: &str,
        approval: Option<BrowserSsoSession>,
        now: OffsetDateTime,
    ) -> StoreFuture<'_, bool> {
        let [realm, user_code] = [realm, user_code].map(str::to_owned);
        Box::pin(async move {
            let Some(name) = self.by_user_code(&realm, &user_code).await? else {
                return Ok(false);
            };
            let decided = self.update(&realm, name, |payload| {
                let device: Option<Device> = serde_json::from_value(payload).ok();
                let Some(mut device) = device.filter(|device| device.waits(now)) else {
                    return (EphemeralStep::Keep, false);
                };
                let approved = approval.map(|session| Answer::Approved(Box::new(session)));
                device.answer = Some(approved.unwrap_or(Answer::Refused));
                (EphemeralStep::Replace(json!(device)), true)
            });
            Ok(decided.await?.unwrap_or(false))
        })
    }

    fn poll(
        &self,
        realm: &str,
        client_id: &str,
        device_code_sha256: [u8; 32],
        now: OffsetDateTime,
    ) -> StoreFuture<'_, DevicePoll> {
        let [realm, client_id] = [realm, client_id].map(str::to_owned);
        Box::pin(async move {
            let name = device_name(device_code_sha256);
            let polled = self.update(&realm, name, |payload| {
                match serde_json::from_value::<Device>(payload) {
                    Ok(device) => device.poll(&client_id, now),
                    Err(_) => (EphemeralStep::Keep, DevicePoll::Unknown),
                }
            });
            Ok(polled.await?.unwrap_or(DevicePoll::Unknown))
        })
    }
}

/// Kind of a `DPoP` proof, or of a login that answered a prompt.
const PROOF: &str = "proof";

/// `DPoP` proofs: the claims of client assertions have a table of their own.
impl JtiReplayStore for SharedState {
    fn claim_jti_once<'a>(
        &'a self,
        realm_id: &'a str,
        client_id: &'a str,
        jti: &'a str,
        expires_at: OffsetDateTime,
    ) -> JtiClaim<'a> {
        Box::pin(async move {
            let named = json!([client_id, jti]).to_string();
            let digest = sha256(named.as_bytes());
            let name = (EphemeralNamespace::DpopJti, PROOF, digest);
            let until = expires_at + CLOCK_SKEW;
            match self.put(realm_id, name, &json!({}), until).await {
                Ok(true) => Ok(()),
                Ok(false) => Err(ReplayOrFull::Replayed),
                Err(Unavailable) => Err(ReplayOrFull::Full),
            }
        })
    }
}

/// The counters of the rate limiter in the database. Its windows are fixed, not sliding: one
/// starts with its first request, and whoever goes over the limit waits for its end.
#[derive(Debug, Clone)]
pub struct SharedRateLimits {
    store: PgRateLimitStore,
    /// The rows are of a realm, and a client address is of none: all are of this one.
    realm: String,
}

impl SharedRateLimits {
    /// `pool` must be connected as `rustsso_app`; `realm` must be in the database, and the
    /// same on every instance.
    #[must_use]
    pub fn new(pool: PgPool, realm: String) -> Self {
        let store = PgRateLimitStore::new(pool);
        Self { store, realm }
    }
}

impl RateLimitStore for SharedRateLimits {
    fn hit<'a>(&'a self, key: &'a str, limit: RateLimit) -> HitFuture<'a> {
        Box::pin(async move {
            let policy = RateLimitPolicy {
                limit: limit.max_requests,
                window: StdDuration::from_secs(limit.window_secs.into()),
                block_for: StdDuration::ZERO,
            };
            let decided = self.store.check_and_increment(&self.realm, key, policy);
            let decided = decided.await.map_err(|error| {
                unavailable(&error);
                RateLimitUnavailable
            })?;
            Ok(if decided.allowed {
                RateDecision::Allowed
            } else {
                let retry_after = StdDuration::from_secs(decided.retry_after_secs);
                RateDecision::Limited { retry_after }
            })
        })
    }
}
