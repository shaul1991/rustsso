//! The Shared Signals transmitter, off unless [`ENV_SSF_ENABLED`] is `true`: CAEP events as
//! signed security event tokens, pushed (RFC 8935) to the receivers in the configuration, and
//! `GET /realms/{realm}/.well-known/ssf-configuration` for each realm that has one.
//!
//! What happened is read from `audit_events`, every [`POLL_EVERY`]:
//!
//! | audit event | event token |
//! |---|---|
//! | a portal session was signed out or revoked | `session-revoked` of that session (`sid`) |
//! | everything of a user ended: logout everywhere, recovery, erasure, deprovisioning | `session-revoked` of the user |
//! | a passkey or an authenticator app was added or removed | `credential-change` of the user |
//!
//! Only `sub`, `sid` and closed vocabulary leave. `sub` is the subject id of the realm: name
//! no receiver that may not know it. The server does not record what kind of authenticator a
//! passkey is on, and reports each as `fido2-platform`.
//!
//! **Delivery is best effort.** Each stream has a queue in memory; what is queued when the
//! process ends, what does not fit, and what happens while no transmitter runs is not sent.
//! Every process that has it on sends everything: turn it on in one instance. Streams are
//! managed in the configuration, and the metadata names no endpoint for it.

use std::collections::{BTreeMap, HashMap};
use std::path::Path as FsPath;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use axum::extract::{Path, State};
use axum::http::header::CACHE_CONTROL;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use sqlx::PgPool;
use sso_crypto::SecretBytes;
use sso_domain::RealmId;
use sso_mcp::{
    CredentialChangeType, CredentialType, DeliveryOutcome, EventType, InitiatingEntity, PushAuth,
    SetBuilder, SetSigner, SignedSet, SsfError, SsfEvent, SsfPushEndpoint, SsfPushTransmitter,
    SsfStreamConfig, SsfStreamManager, SsfTransmitterMetadata, Subject, WebhookDispatcher,
    WebhookTransport,
};
use sso_oidc::OidcState;
use sso_storage::{StorageError, begin_realm_tx};
use time::{Duration, OffsetDateTime};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{ServeError, keyfile, observe};

/// Set to `true`, turns the transmitter on. The public origin must be `https://`.
pub const ENV_SSF_ENABLED: &str = "RUSTSSO_SSF_ENABLED";
/// Path of a file with a JSON list of [`Stream`], mode `0600` or `0400`.
pub const ENV_SSF_CONFIG_PATH: &str = "RUSTSSO_SSF_CONFIG_PATH";

/// How often the audit log is read.
pub const POLL_EVERY: StdDuration = StdDuration::from_secs(2);
/// How long a transaction may take from its audit event to its commit and still be seen.
const LATE: Duration = Duration::seconds(60);
/// How long after a sign-out its session may be marked as revoked: the same request does it.
const SAME_REQUEST: Duration = Duration::seconds(30);
/// Events read at once.
const BATCH: i64 = 500;
/// Event tokens that wait for one receiver; one more is dropped, and logged.
const QUEUE: usize = 1024;

/// One receiver, as the configuration file has it:
///
/// ```json
/// [{"realm": "eco", "stream_id": "crm", "endpoint_url": "https://crm.example.com/events",
///   "audience": "https://crm.example.com", "events": ["session-revoked", "credential-change"],
///   "bearer_token": "<token the receiver issued>"}]
/// ```
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stream {
    pub realm: String,
    /// Unique in the realm; the subject of nothing but the stream itself.
    pub stream_id: String,
    pub endpoint_url: String,
    /// `aud` of its event tokens.
    pub audience: String,
    pub events: Vec<StreamEvent>,
    /// Sent as `Authorization: Bearer`. Without it, and without `hmac_secret`, the signature
    /// of the token is all the receiver has to go by.
    pub bearer_token: Option<Zeroizing<String>>,
    /// Key of the `X-RustSSO-Signature` header, at least 32 bytes.
    pub hmac_secret: Option<Zeroizing<String>>,
}

/// The event types this server has something to say about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StreamEvent {
    SessionRevoked,
    CredentialChange,
}

impl Stream {
    fn config(&self, realm: RealmId) -> Result<SsfStreamConfig, SsfError> {
        let secret = |text: &Zeroizing<String>| SecretBytes::from_slice(text.as_bytes());
        let auth = match (&self.bearer_token, &self.hmac_secret) {
            (None, None) => PushAuth::None,
            (Some(token), None) => PushAuth::Bearer(secret(token)),
            (None, Some(key)) => PushAuth::HmacSignature(secret(key)),
            (Some(_), Some(_)) => {
                let both = "a stream has both a bearer_token and an hmac_secret";
                return Err(SsfError::InvalidConfig(both));
            }
        };
        let endpoint = SsfPushEndpoint::new(&self.endpoint_url, auth)?;
        let events = self.events.iter().map(|event| match event {
            StreamEvent::SessionRevoked => EventType::SessionRevoked,
            StreamEvent::CredentialChange => EventType::CredentialChange,
        });
        SsfStreamConfig::new(realm, &self.stream_id, endpoint, &self.audience, events)
    }
}

/// The streams in the file at `path`.
///
/// # Errors
/// [`ServeError::InvalidSetting`] naming [`ENV_SSF_CONFIG_PATH`].
pub fn load_streams(path: &str) -> Result<Vec<Stream>, ServeError> {
    let refused = |reason| ServeError::InvalidSetting(ENV_SSF_CONFIG_PATH, reason);
    let raw = keyfile::read_config(FsPath::new(path)).map_err(refused)?;
    let streams: Vec<Stream> = serde_json::from_slice(&raw)
        .map_err(|_| refused("it is not a JSON list of the documented shape"))?;
    let some = !streams.is_empty();
    some.then_some(streams).ok_or(refused("it lists no stream"))
}

/// The streams by realm, each realm with its metadata.
type Realms = BTreeMap<String, (SsfStreamManager, SsfTransmitterMetadata)>;

/// The transmitter of the realms that have a stream. Cheap to clone.
#[derive(Clone)]
pub struct SsfRuntime {
    realms: Arc<Realms>,
    provider: OidcState,
}

impl SsfRuntime {
    /// `provider` signs for the realms of `streams`: the event tokens verify with the keys of
    /// its `jwks.json`.
    ///
    /// # Errors
    /// [`ServeError::InvalidSetting`] for a stream of a realm that is not served, a stream
    /// that cannot be used, and an issuer that is not `https://`.
    pub fn new(streams: &[Stream], provider: OidcState) -> Result<Self, ServeError> {
        let refused = |reason| ServeError::InvalidSetting(ENV_SSF_CONFIG_PATH, reason);
        let mut realms = Realms::new();
        for stream in streams {
            let served = provider.key_ring(&stream.realm).is_some();
            let id = RealmId::new(stream.realm.as_str()).ok().filter(|_| served);
            let id = id.ok_or(refused("a realm is not one of the configuration"))?;
            let issuer = provider.issuer(&stream.realm);
            let jwks = format!("{issuer}/.well-known/jwks.json");
            let metadata = SsfTransmitterMetadata::without_management(&issuer, &jwks);
            let metadata = metadata.map_err(|_| {
                let reason = "the transmitter needs an https:// RUSTSSO_BASE_URL";
                ServeError::InvalidSetting(ENV_SSF_ENABLED, reason)
            })?;
            let config = stream.config(id.clone()).map_err(|error| {
                tracing::error!(stream = stream.stream_id, %error, "a stream cannot be used");
                refused("a stream has an endpoint, a credential, an audience or an id that cannot be used")
            })?;
            let realm = realms.entry(stream.realm.clone());
            let (manager, _) = realm.or_insert_with(|| (SsfStreamManager::new(id), metadata));
            let added = manager.add(config);
            added.map_err(|_| refused("two streams of a realm have the same stream_id"))?;
        }
        Ok(Self {
            realms: Arc::new(realms),
            provider,
        })
    }

    /// The metadata route.
    pub fn router(&self) -> Router {
        Router::new()
            .route(
                "/realms/{realm}/.well-known/ssf-configuration",
                get(metadata),
            )
            .with_state(self.clone())
    }

    /// Starts the tasks: one that reads the audit log on `pool`, connected as `rustsso_app`,
    /// and one per stream that delivers over `transport`. They end with the answer.
    pub fn spawn<T>(&self, pool: PgPool, transport: &T) -> JoinSet<()>
    where
        T: WebhookTransport + Clone + Send + Sync + 'static,
    {
        let mut tasks = JoinSet::new();
        let mut queues = HashMap::new();
        for (realm, (manager, _)) in self.realms.iter() {
            let types = [EventType::SessionRevoked, EventType::CredentialChange];
            let ids = types.iter().flat_map(|one| manager.subscribers(*one));
            for id in ids.map(|stream| stream.stream_id().to_owned()) {
                let key = (realm.clone(), id);
                if queues.contains_key(&key) {
                    continue;
                }
                let (queue, waiting) = mpsc::channel(QUEUE);
                let transmitter =
                    SsfPushTransmitter::new(WebhookDispatcher::new(transport.clone()));
                tasks.spawn(deliver(
                    self.realms.clone(),
                    key.clone(),
                    transmitter,
                    waiting,
                ));
                queues.insert(key, queue);
            }
        }
        let this = self.clone();
        tasks.spawn(async move {
            let mut log = AuditLog::new(pool);
            loop {
                tokio::time::sleep(POLL_EVERY).await;
                for realm in this.realms.keys() {
                    match log.read(realm, &this.provider.issuer(realm)).await {
                        Ok(events) => this.queue(realm, &events, &queues),
                        Err(error) => tracing::error!(realm, %error, "no events were read"),
                    }
                }
            }
        });
        tasks
    }

    /// Signs each of `events` for every stream that carries it, and queues it there.
    fn queue(&self, realm: &str, events: &[SetBuilder], queues: &Queues) {
        let Some((manager, _)) = self.realms.get(realm).filter(|_| !events.is_empty()) else {
            return;
        };
        let keyed = self.provider.active_signing_key(realm).and_then(|key| {
            let id = RealmId::new(realm).ok()?;
            SetSigner::new(id, &self.provider.issuer(realm), key).ok()
        });
        let Some(signer) = keyed else {
            tracing::error!(realm, "there is no key to sign security events with");
            return;
        };
        for event in events {
            for stream in manager.subscribers(event.event.event_type()) {
                let id = stream.stream_id();
                let set = event.sign(&signer, stream, OffsetDateTime::now_utc());
                let queue = queues.get(&(realm.to_owned(), id.to_owned()));
                let accepted = match (set, queue) {
                    (Ok(set), Some(queue)) => queue.try_send(set).is_ok(),
                    _ => false,
                };
                if !accepted {
                    tracing::warn!(realm, stream = id, "a security event was dropped");
                }
            }
        }
    }
}

type Queues = HashMap<(String, String), mpsc::Sender<SignedSet>>;

async fn deliver<T: WebhookTransport>(
    realms: Arc<Realms>,
    (realm, id): (String, String),
    transmitter: SsfPushTransmitter<T>,
    mut waiting: mpsc::Receiver<SignedSet>,
) {
    let stream = realms.get(&realm).and_then(|(all, _)| all.get(&id));
    let Some(stream) = stream else { return };
    while let Some(set) = waiting.recv().await {
        let pushed = transmitter.push(stream, &set, OffsetDateTime::now_utc());
        let pushed = pushed.await;
        let accepted = pushed.as_ref();
        if !accepted.is_ok_and(|receipt| receipt.outcome == DeliveryOutcome::Accepted) {
            // A receipt or a refusal: neither holds the URL, the credential or the token.
            tracing::warn!(realm, stream = id, outcome = ?pushed, "a security event was not delivered");
        }
    }
}

async fn metadata(State(ssf): State<SsfRuntime>, Path(realm): Path<String>) -> Response {
    match ssf.realms.get(&realm) {
        Some((_, metadata)) => {
            let head = [(CACHE_CONTROL, "public, max-age=300")];
            (head, Json(metadata)).into_response()
        }
        None => observe::not_found().await.into_response(),
    }
}

/// Everything of the subject ended.
const ALL_ENDED: [&str; 4] = [
    "session.logout",
    "recovery.complete",
    "subject.erase",
    "scim.user_deprovisioned",
];
/// One portal session ended, or some.
const SOME_ENDED: [&str; 4] = [
    "portal.logout",
    "portal.session.revoke",
    "portal.session.revoke_others",
    "portal.end_session",
];
const CREDENTIALS: [(&str, CredentialType, CredentialChangeType); 4] = {
    use {CredentialChangeType as Change, CredentialType as Type};
    [
        ("passkey.register", Type::Fido2Platform, Change::Create),
        ("passkey.delete", Type::Fido2Platform, Change::Delete),
        ("totp.enrollment_confirmed", Type::App, Change::Create),
        ("totp.disabled", Type::App, Change::Delete),
    ]
};

/// Events of the last while this one has not returned, by the clock of the database.
const UNREAD: &str = "SELECT event_id, occurred_at, subject_sub, event_type FROM audit_events \
     WHERE realm_id = app_realm_id() AND occurred_at >= $1 AND outcome = 'allow' \
       AND subject_sub IS NOT NULL AND event_type = ANY ($2) AND event_id <> ALL ($3) \
     ORDER BY event_id LIMIT $4";
/// The sessions of `$1` that ended with the event at `$2`.
const ENDED: &str = "SELECT id FROM user_portal_sessions \
     WHERE realm_id = app_realm_id() AND subject_id = $1 AND state = 'revoked' \
       AND revoked_at >= $2 AND revoked_at <= $2 + make_interval(secs => $3)";

/// The audit log from when this was made on, as security events.
pub struct AuditLog {
    pool: PgPool,
    since: OffsetDateTime,
    /// What was returned, until it is too old to be read again: events, and sessions, which
    /// two events may name.
    events: HashMap<i64, OffsetDateTime>,
    sessions: HashMap<Uuid, OffsetDateTime>,
}

impl AuditLog {
    /// `pool` must be connected as `rustsso_app`.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            since: OffsetDateTime::now_utc(),
            events: HashMap::new(),
            sessions: HashMap::new(),
        }
    }

    /// The events of `realm`, whose issuer is `issuer`, that were not returned yet. An event
    /// is seen if it is committed within a minute.
    ///
    /// # Errors
    /// [`StorageError`]; the events are returned by the next call then.
    pub async fn read(
        &mut self,
        realm: &str,
        issuer: &str,
    ) -> Result<Vec<SetBuilder>, StorageError> {
        let since = self.since.max(OffsetDateTime::now_utc() - LATE);
        // By then nothing that old is read again.
        self.events.retain(|_, at| *at >= since - LATE);
        self.sessions.retain(|_, at| *at >= since - LATE);
        let credentials = CREDENTIALS.iter().map(|(name, _, _)| *name);
        let types = ALL_ENDED.iter().chain(&SOME_ENDED).copied();
        let types: Vec<&str> = types.chain(credentials).collect();
        let seen: Vec<i64> = self.events.keys().copied().collect();
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        let unread: Vec<(i64, OffsetDateTime, Uuid, String)> = sqlx::query_as(UNREAD)
            .bind(since)
            .bind(types)
            .bind(seen)
            .bind(BATCH)
            .fetch_all(&mut *tx)
            .await?;
        let mut found = Vec::new();
        let (mut events, mut sessions) = (Vec::new(), Vec::new());
        for (event_id, at, sub, name) in unread {
            events.push((event_id, at));
            let user = Subject::IssSub {
                iss: issuer.to_owned(),
                sub: sub.to_string(),
            };
            let cause = Uuid::now_v7();
            let mut tell = |subject, event| {
                found.push(SetBuilder {
                    subject,
                    event,
                    txn: Some(cause),
                    occurred_at: Some(at),
                    initiated_by: match name.as_str() {
                        "scim.user_deprovisioned" => Some(InitiatingEntity::Admin),
                        "session.logout" | "subject.erase" => None,
                        _ => Some(InitiatingEntity::User),
                    },
                });
            };
            let credential = CREDENTIALS.iter().find(|(known, _, _)| *known == name);
            if let Some((_, credential_type, change_type)) = credential {
                let event = SsfEvent::CredentialChange {
                    credential_type: *credential_type,
                    change_type: *change_type,
                    fido2_aaguid: None,
                };
                tell(user, event);
            } else if ALL_ENDED.contains(&name.as_str()) {
                tell(user, SsfEvent::SessionRevoked {});
            } else {
                let ended = sqlx::query_scalar(ENDED).bind(sub).bind(at);
                let ended = ended.bind(SAME_REQUEST.as_seconds_f64());
                let ended: Vec<Uuid> = ended.fetch_all(&mut *tx).await?;
                for id in ended {
                    let told = |(known, _): &(Uuid, _)| *known == id;
                    if self.sessions.contains_key(&id) || sessions.iter().any(told) {
                        continue;
                    }
                    sessions.push((id, at));
                    let session = Subject::session(&id.to_string(), Some(user.clone()));
                    tell(session, SsfEvent::SessionRevoked {});
                }
            }
        }
        self.events.extend(events);
        self.sessions.extend(sessions);
        Ok(found)
    }
}
