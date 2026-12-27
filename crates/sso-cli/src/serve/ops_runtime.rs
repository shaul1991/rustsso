//! The operations an operator may run from the private admin API, and the audit webhook.
//! Everything here is off unless a deployment turns it on ([`OpsRuntimeConfig`]).
//!
//! | route | needs | answers |
//! |---|---|---|
//! | `POST /admin/v1/realms/{realm}/policy-requests/{id}/apply` | [`ENV_POLICY_APPLY_ENABLED`], `admin:policy_apply:execute` | `id`, `realm_id`, `status` (`"applied"`), `diff_sha256`, `applied_at` |
//! | `GET /admin/v1/keys/jwks-status` | [`ENV_JWKS_ROTATION_ENABLED`], `admin:keys:read` | `realm_id`, `rotation_enabled`, `keys` of `kid`, `algorithm`, `state`, `created_at`, `rotated_at` |
//! | `POST /admin/v1/keys/rotate` | [`ENV_JWKS_ROTATION_ENABLED`], `admin:keys:rotate` | `new_active_kid`, `previous_kid`, `published_jwks_count` |
//! | `POST /admin/v1/keys/{kid}/retire` | the same | `kid`, `state` (`"retired"`), `published_jwks_count` |
//!
//! A route whose switch is off is not mounted: 404 for everybody, signed in or not.
//!
//! [`build_ops_admin_router`] is the `resources` of [`super::admin::build_admin_router`],
//! which puts it behind the admin origin, the session, the CSRF token and `no-store`; mounted
//! anywhere else, every route is 401. The mutations then ask for the operator's own realm,
//! the permission, a user verification within [`STEP_UP_MAX_AGE`] and a person (`SEC-24`),
//! and judge all of that again in a transaction before anything is changed. An apply does so
//! once it holds the lock on the request, and once more before it commits.
//!
//! **Database role of an apply.** [`PgChangeApplier`] writes `realms`, which the migrations
//! let neither `rustsso_app` nor `rustsso_realm_admin` do. It runs as a role of its own, and
//! [`OpsAdminRuntime::new`] refuses a pool that lacks any of this or is more than this:
//!
//! ```sql
//! CREATE ROLE rustsso_apply LOGIN IN ROLE rustsso_realm_admin; -- NOSUPERUSER NOBYPASSRLS
//! GRANT INSERT, UPDATE ON realms TO rustsso_apply;
//! GRANT INSERT ON reconcile_snapshots TO rustsso_apply;
//! ```
//!
//! [`ENV_DIRECT_SETUP_ENABLED`] adds no route here: those are always there, in
//! [`super::admin`], and write as this same role.
//!
//! **Limits of a rotation.** Unless the signing keys are in the database ([`super::db_keys`]),
//! the new key lives in the memory of this process only: a restart signs with `signing.pk8`
//! again, and another instance never learns of it. Use it on a single instance then. It signs at once, so relying parties must fetch the JWKS again when they
//! see an unknown `kid`.

use std::fmt::{self, Write as _};
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use sqlx::PgPool;
use sso_crypto::hash::constant_time_eq;
use sso_crypto::{
    CryptoError, JwksKeyRing, KeyRotationManager, KeyState, SecretBytes, SigningAlgorithm,
    SigningKey, VerifyingKey,
};
use sso_domain::{Audience, AuthMethod, Permission, Principal, RealmId};
use sso_mcp::{
    AllowedRoots, AuditTriage, ExecutorSession, HitlGateService, MAX_TRIAGE_RESPONSE_BYTES,
    MAX_TRIAGE_SCAN_ROWS, MAX_TRIAGE_WINDOW, PERMISSION_POLICY_APPLY_EXECUTE, PgChangeApplier,
    TRIAGE_STATEMENT_TIMEOUT_MS, TriageBudget, TriagedEvent, WEBHOOK_TIMEOUT, WebhookDispatcher,
    WebhookEndpoint, WebhookError, WebhookRequest, WebhookTransport,
};
use sso_oidc::OidcState;
use sso_policy::PolicyEvaluator;
use sso_storage::{
    AuditOutcome, NewAuditEvent, RealmTx, SigningKeyRecord, StorageError, append_audit_event,
    begin_realm_all_tenants_tx,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::admin::{AdminError, AdminPrincipal, AdminState, STEP_UP_MAX_AGE};
use super::db_keys::{self, DbKeys};
use super::observe::{self, PoolRole};
use super::{MAX_ACCESS_TTL, ServeError, keyfile};

/// Environment variable that, set to `true`, lets an operator execute an approved change.
pub const ENV_POLICY_APPLY_ENABLED: &str = "RUSTSSO_ADMIN_POLICY_APPLY_ENABLED";
/// Environment variable that, set to `true`, lets an operator create and change the realms and
/// clients of applications from the admin API ([`super::admin`]), without an approval.
pub const ENV_DIRECT_SETUP_ENABLED: &str = "RUSTSSO_ADMIN_DIRECT_SETUP_ENABLED";
/// Environment variable that, set to `true`, lets an operator rotate and retire signing keys.
pub const ENV_JWKS_ROTATION_ENABLED: &str = "RUSTSSO_JWKS_ROTATION_ENABLED";
/// Environment variable of the `https://` URL audit events are sent to.
pub const ENV_AUDIT_WEBHOOK_URL: &str = "RUSTSSO_AUDIT_WEBHOOK_URL";
/// Environment variable of the key they are signed with: at least 32 bytes of text that is
/// not a placeholder.
pub const ENV_AUDIT_WEBHOOK_SECRET: &str = "RUSTSSO_AUDIT_WEBHOOK_SECRET";

/// Permission an operator needs to see the state of the signing keys.
pub const PERMISSION_KEYS_READ: &str = "admin:keys:read";
/// Permission an operator needs to rotate or retire a signing key.
pub const PERMISSION_KEYS_ROTATE: &str = "admin:keys:rotate";

/// Batches that wait for the webhook worker; one more is dropped and counted.
pub const WEBHOOK_QUEUE: usize = 256;
/// Most bytes read from a webhook endpoint, its TLS handshake included, before its status.
const MAX_WEBHOOK_RESPONSE_BYTES: usize = 64 * 1024;
/// Bounds every statement of a mutation, and its wait for a lock.
const MUTATION_TIMEOUTS: &str = "SET LOCAL statement_timeout = '5s'; SET LOCAL lock_timeout = '5s'";

/// The audit event [`PgChangeApplier`] appends.
const CHANGE_APPLIED: &str = "hitl.change_applied";

/// What a deployment turns on. The default is nothing. `Debug` prints neither the webhook
/// secret nor the path of its URL, which may carry a token of the receiver.
#[derive(Debug, Clone, Default)]
pub struct OpsRuntimeConfig {
    /// [`ENV_POLICY_APPLY_ENABLED`].
    pub apply_enabled: bool,
    /// [`ENV_DIRECT_SETUP_ENABLED`]. Writes as the same role as an apply.
    pub direct_setup_enabled: bool,
    /// [`ENV_JWKS_ROTATION_ENABLED`].
    pub jwks_rotation_enabled: bool,
    /// [`ENV_AUDIT_WEBHOOK_URL`] and [`ENV_AUDIT_WEBHOOK_SECRET`]: `https://` only. That every
    /// address it resolves to is public is checked by [`WebhookDispatcher`] at each delivery.
    pub webhook: Option<Arc<WebhookEndpoint>>,
}

impl OpsRuntimeConfig {
    /// The configuration in the environment.
    ///
    /// # Errors
    /// Those of [`Self::resolve`].
    pub fn from_env() -> Result<Self, ServeError> {
        Self::resolve(|name| std::env::var(name).ok())
    }

    /// The configuration `var` gives, by the name of the environment variable.
    ///
    /// # Errors
    /// [`ServeError::InvalidSetting`] for a switch that is neither `true` nor `false`, and
    /// for a webhook URL or secret that cannot be used; [`ServeError::MissingSetting`] for
    /// one of these two without the other.
    pub fn resolve(var: impl Fn(&'static str) -> Option<String>) -> Result<Self, ServeError> {
        let var = |name| var(name).filter(|value| !value.is_empty());
        let switch = |name| match var(name).as_deref() {
            None | Some("false") => Ok(false),
            Some("true") => Ok(true),
            Some(_) => Err(ServeError::InvalidSetting(name, "it must be true or false")),
        };
        let secret = var(ENV_AUDIT_WEBHOOK_SECRET).map(Zeroizing::new);
        let webhook = match (var(ENV_AUDIT_WEBHOOK_URL), secret) {
            (None, None) => None,
            (Some(_), None) => return Err(ServeError::MissingSetting(ENV_AUDIT_WEBHOOK_SECRET)),
            (None, Some(_)) => return Err(ServeError::MissingSetting(ENV_AUDIT_WEBHOOK_URL)),
            (Some(url), Some(secret)) => Some(Arc::new(endpoint(&url, secret.as_bytes())?)),
        };
        Ok(Self {
            apply_enabled: switch(ENV_POLICY_APPLY_ENABLED)?,
            direct_setup_enabled: switch(ENV_DIRECT_SETUP_ENABLED)?,
            jwks_rotation_enabled: switch(ENV_JWKS_ROTATION_ENABLED)?,
            webhook,
        })
    }

    /// Starts the worker of the configured webhook, if there is one, over
    /// [`HttpsWebhookTransport`]. Must be called inside a Tokio runtime.
    ///
    /// # Errors
    /// Those of [`HttpsWebhookTransport::new`].
    pub fn spawn_webhook(&self) -> Result<Option<AuditWebhook>, ServeError> {
        let Some(endpoint) = self.webhook.clone() else {
            return Ok(None);
        };
        let dispatcher = WebhookDispatcher::new(HttpsWebhookTransport::new()?);
        Ok(Some(AuditWebhook::spawn(endpoint, dispatcher)))
    }
}

fn endpoint(url: &str, secret: &[u8]) -> Result<WebhookEndpoint, ServeError> {
    let weak = |reason| ServeError::InvalidSetting(ENV_AUDIT_WEBHOOK_SECRET, reason);
    let endpoint = WebhookEndpoint::new(url, SecretBytes::from_slice(secret));
    let endpoint = endpoint.map_err(|err| match err {
        WebhookError::WeakSecret => weak("it is shorter than 32 bytes"),
        WebhookError::EndpointNotAllowed(reason) => {
            ServeError::InvalidSetting(ENV_AUDIT_WEBHOOK_URL, reason)
        }
        WebhookError::PayloadTooLarge => ServeError::Component("the audit webhook"),
    })?;
    keyfile::weakness(secret).map_or(Ok(endpoint), |reason| Err(weak(reason)))
}

/// HTTP/1.1 over TLS to the address the dispatcher checked.
///
/// It connects to [`WebhookRequest::addr`] and never resolves the host, which is only what
/// the certificate must be for: a second DNS answer cannot move a delivery. A redirect is
/// reported as the `3xx` it is, which the dispatcher counts as a failed delivery; nothing
/// here reads its `Location`. Plain HTTP is refused.
#[derive(Debug, Clone)]
pub struct HttpsWebhookTransport {
    tls: Arc<ClientConfig>,
}

impl HttpsWebhookTransport {
    /// Trusts the Mozilla root certificates.
    ///
    /// # Errors
    /// As [`Self::with_roots`].
    pub fn new() -> Result<Self, ServeError> {
        let roots = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
        Self::with_roots(roots)
    }

    /// Trusts `roots` and nothing else.
    ///
    /// # Errors
    /// [`ServeError::Component`] if the TLS library has no usable protocol version.
    pub fn with_roots(roots: RootCertStore) -> Result<Self, ServeError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| ServeError::Component("the webhook TLS client"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self { tls: Arc::new(tls) })
    }

    async fn exchange(&self, request: &WebhookRequest<'_>) -> Result<u16, String> {
        fn failed(err: impl fmt::Display) -> String {
            err.to_string()
        }
        let name = ServerName::try_from(request.host.to_owned()).map_err(failed)?;
        let mut tls = ClientConnection::new(Arc::clone(&self.tls), name).map_err(failed)?;
        // The dispatcher bounds the body; the default buffer is smaller than that bound.
        tls.set_buffer_limit(None);
        tls.writer().write_all(&message(request)).map_err(failed)?;

        let mut tcp = TcpStream::connect(request.addr).await.map_err(failed)?;
        let (mut outgoing, mut incoming) = (Vec::new(), [0_u8; 4096]);
        let (mut received, mut response) = (0, Vec::new());
        loop {
            outgoing.clear();
            while tls.wants_write() {
                tls.write_tls(&mut outgoing).map_err(failed)?;
            }
            tcp.write_all(&outgoing).await.map_err(failed)?;
            let read = tcp.read(&mut incoming).await.map_err(failed)?;
            if read == 0 {
                return Err("the connection was closed before a response".to_owned());
            }
            received += read;
            if received > MAX_WEBHOOK_RESPONSE_BYTES {
                return Err("the endpoint sent too much before a status".to_owned());
            }
            let mut unread = &incoming[..read];
            while !unread.is_empty() {
                tls.read_tls(&mut unread).map_err(failed)?;
                let ready = tls.process_new_packets().map_err(failed)?;
                let start = response.len();
                response.resize(start + ready.plaintext_bytes_to_read(), 0);
                let read = tls.reader().read_exact(&mut response[start..]);
                read.map_err(failed)?;
                if response.len() >= STATUS_LINE {
                    return status(&response).ok_or_else(|| "the response is not HTTP".to_owned());
                }
            }
        }
    }
}

/// Bytes of `HTTP/1.1 200 `.
const STATUS_LINE: usize = 13;

/// The status in the first [`STATUS_LINE`] bytes of a response. The rest is not looked at.
fn status(response: &[u8]) -> Option<u16> {
    let line = response.get(..STATUS_LINE)?;
    let framed =
        line.starts_with(b"HTTP/1.") && line[8] == b' ' && matches!(line[12], b' ' | b'\r');
    let digits = std::str::from_utf8(&line[9..12]).ok()?;
    let status = digits.parse().ok().filter(|_| framed)?;
    (100..=599).contains(&status).then_some(status)
}

/// The request as it goes on the wire. The endpoint and the dispatcher made every part of
/// it, and none of them can hold a line break.
fn message(request: &WebhookRequest<'_>) -> Vec<u8> {
    let host = match request.host {
        v6 if v6.contains(':') => format!("[{v6}]"),
        name => name.to_owned(),
    };
    let (path, port, length) = (request.path, request.addr.port(), request.body.len());
    let mut head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Length: {length}\r\n\
         Connection: close\r\n"
    );
    for (name, value) in request.headers {
        let _ = write!(head, "{name}: {value}\r\n");
    }
    head.push_str("\r\n");
    [head.as_bytes(), request.body].concat()
}

impl WebhookTransport for HttpsWebhookTransport {
    async fn post(&self, request: &WebhookRequest<'_>) -> Result<u16, String> {
        if !request.https {
            return Err("the webhook transport only speaks HTTPS".to_owned());
        }
        // Connecting, sending and reading share one deadline.
        let answer = tokio::time::timeout(WEBHOOK_TIMEOUT, self.exchange(request)).await;
        answer.unwrap_or_else(|_| Err("the endpoint did not answer in time".to_owned()))
    }
}

/// What became of the batches a webhook was offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WebhookStats {
    /// Accepted by the endpoint.
    pub delivered: u64,
    /// Sent and not accepted, or not sent because the destination is not allowed.
    pub failed: u64,
    /// Not queued: [`WEBHOOK_QUEUE`] batches were waiting already.
    pub dropped: u64,
}

/// The queue in front of the one task that signs and delivers audit batches.
///
/// Delivery is best effort: what is queued when the process ends is lost, and so is what
/// does not fit. `audit_events` stays the record. The task ends with the last clone.
#[derive(Clone)]
pub struct AuditWebhook {
    queue: mpsc::Sender<AuditTriage>,
    stats: Arc<Mutex<WebhookStats>>,
}

impl AuditWebhook {
    /// Starts the task that delivers to `endpoint` through `dispatcher`.
    #[must_use]
    pub fn spawn<T>(endpoint: Arc<WebhookEndpoint>, dispatcher: WebhookDispatcher<T>) -> Self
    where
        T: WebhookTransport + Send + 'static,
    {
        let (queue, mut batches) = mpsc::channel::<AuditTriage>(WEBHOOK_QUEUE);
        let stats = Arc::new(Mutex::new(WebhookStats::default()));
        let tally = Arc::clone(&stats);
        tokio::spawn(async move {
            while let Some(batch) = batches.recv().await {
                let sent = dispatcher.dispatch(&endpoint, &batch, OffsetDateTime::now_utc());
                let sent = sent.await;
                let delivered = sent.as_ref().is_ok_and(|receipt| receipt.delivered);
                if !delivered {
                    // A receipt or a refusal: neither holds the URL, the secret or the batch.
                    tracing::warn!(outcome = ?sent, "an audit batch was not delivered");
                }
                let mut tally = lock(&tally);
                tally.delivered += u64::from(delivered);
                tally.failed += u64::from(!delivered);
            }
        });
        Self { queue, stats }
    }

    /// Queues `batch` and returns at once. `false` if it was dropped.
    pub fn offer(&self, batch: AuditTriage) -> bool {
        let queued = self.queue.try_send(batch).is_ok();
        if !queued {
            let mut stats = lock(&self.stats);
            stats.dropped += 1;
            let dropped = stats.dropped;
            tracing::warn!(dropped, "the audit webhook dropped a batch");
        }
        queued
    }

    /// The counters so far.
    #[must_use]
    pub fn stats(&self) -> WebhookStats {
        *lock(&self.stats)
    }
}

/// The batch of one committed event that was allowed to an operator. It names no subject:
/// `event_id` finds the row, and `auth_method` is what that row says.
#[must_use]
pub fn one_event(realm: &str, action: &'static str, event_id: i64, at: &str) -> AuditTriage {
    // `PgChangeApplier` writes this event itself; an operator's session writes every other.
    let auth_method = match action {
        CHANGE_APPLIED => "config_apply",
        _ => "passkey",
    };
    AuditTriage {
        realm_id: realm.to_owned(),
        since: at.to_owned(),
        until: at.to_owned(),
        budget: TriageBudget {
            max_window_days: MAX_TRIAGE_WINDOW.whole_days(),
            max_scan_rows: MAX_TRIAGE_SCAN_ROWS,
            max_response_bytes: MAX_TRIAGE_RESPONSE_BYTES,
            statement_timeout_ms: i64::from(TRIAGE_STATEMENT_TIMEOUT_MS),
        },
        scanned_rows: 1,
        truncated: false,
        anomalies_truncated: false,
        counts: Vec::new(),
        anomalies: Vec::new(),
        events: vec![TriagedEvent {
            event_id,
            created_at: at.to_owned(),
            action,
            outcome: "allow",
            auth_method,
            subject_pseudonym: None,
            actor_pseudonym: None,
        }],
    }
}

struct Keys {
    manager: KeyRotationManager,
    /// Every `kid` of the manager in the order they became active; the last one signs.
    kids: Vec<String>,
}

/// The signing keys of the admin realm, rotated while the provider signs with them. Cheap to
/// clone.
///
/// Whoever signs or publishes takes a read lock, and a rotation swaps the keys under one
/// write lock: a reader finds the old active key or the new one, and never none.
#[derive(Clone)]
pub struct RotatingKeys {
    keys: Arc<RwLock<Keys>>,
    /// Serves the realm. Its key ring goes through every change the manager does.
    provider: OidcState,
    /// Held from the judgement of a change, over its audit event, until it is made.
    turn: Arc<tokio::sync::Mutex<()>>,
    /// Where every instance finds the keys, if they are shared.
    shared: Option<DbKeys>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

fn write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

/// The keys `ring` publishes that sign no longer, and until when it does.
fn retiring_keys(ring: &JwksKeyRing) -> Result<Vec<(VerifyingKey, OffsetDateTime)>, CryptoError> {
    let mut retiring = Vec::new();
    for jwk in ring.jwks()?.keys {
        let status = jwk
            .common
            .key_id
            .as_deref()
            .and_then(|kid| ring.status(kid));
        let status = status.filter(|status| status.state == KeyState::Retiring);
        if let Some(until) = status.and_then(|status| status.retire_after) {
            let jwk = serde_json::to_value(&jwk).map_err(|_| CryptoError::OperationFailed)?;
            retiring.push((VerifyingKey::from_public_jwk(&jwk)?, until));
        }
    }
    Ok(retiring)
}

impl RotatingKeys {
    /// `key`, which must be the one `provider` signs with for `realm`: a copy of
    /// [`sso_oidc::RealmKeys::logout_signing`], taken before the provider was given it. The
    /// keys that `provider` publishes besides it, of before a restart, are taken over.
    ///
    /// # Errors
    /// [`ServeError::InvalidSetting`] if it is another key.
    pub fn new(realm: &str, key: SigningKey, provider: OidcState) -> Result<Self, ServeError> {
        let kid = key.kid().to_owned();
        let foreign = || {
            let (name, reason) = (ENV_JWKS_ROTATION_ENABLED, "it is not the key of the realm");
            ServeError::InvalidSetting(name, reason)
        };
        let (mut manager, mut kids) = (KeyRotationManager::new(realm, MAX_ACCESS_TTL), vec![]);
        {
            let ring = read(provider.key_ring(realm).ok_or_else(foreign)?);
            if ring.active_kid() != Some(&*kid) {
                return Err(foreign());
            }
            for (key, until) in retiring_keys(&ring).map_err(|_| foreign())? {
                kids.push(key.kid().to_owned());
                let admitted = manager.admit_retiring(key, until);
                admitted.map_err(|_| foreign())?;
            }
        }
        let started = manager.stage_next_key(key);
        let started = started.and_then(|()| manager.promote_next_key(OffsetDateTime::now_utc()));
        started.map_err(|_| foreign())?;
        kids.push(kid);
        Ok(Self {
            keys: Arc::new(RwLock::new(Keys { manager, kids })),
            provider,
            turn: Arc::default(),
            shared: None,
        })
    }

    /// With every rotation and retirement made in `keys` first.
    #[must_use]
    pub fn with_shared(mut self, keys: Option<DbKeys>) -> Self {
        self.shared = keys;
        self
    }

    /// Waits for a change that is being made, and keeps another from being made.
    pub(super) async fn turn(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.turn.lock().await
    }

    /// What `ask` learns from the keys as they are now: it can sign with the active key,
    /// verify, and read the `jwks.json` of the active and the verify-only keys.
    pub fn with<T>(&self, ask: impl FnOnce(&KeyRotationManager) -> T) -> T {
        ask(&read(&self.keys).manager)
    }

    fn ring(&self, realm: &str) -> Result<&RwLock<JwksKeyRing>, CryptoError> {
        self.provider.key_ring(realm).ok_or(CryptoError::UnknownKid)
    }

    /// Makes `key` the signing key as of `now`, and the previous one verify-only. This writes
    /// no audit event: a host that calls it has to.
    ///
    /// # Errors
    /// [`CryptoError::DuplicateKid`] for a key the realm has held before.
    pub fn promote(&self, key: SigningKey, now: OffsetDateTime) -> Result<(), CryptoError> {
        let mut keys = write(&self.keys);
        let kid = key.kid().to_owned();
        db_keys::activate(&self.provider, keys.manager.realm(), &key, now)?;
        keys.manager.stage_next_key(key)?;
        keys.manager.promote_next_key(now)?;
        keys.kids.push(kid);
        Ok(())
    }

    /// Takes over a key of another instance that signs no longer, as the provider does.
    pub(super) fn admit_retiring(
        &self,
        key: VerifyingKey,
        until: OffsetDateTime,
    ) -> Result<(), CryptoError> {
        let mut keys = write(&self.keys);
        let kid = key.kid().to_owned();
        keys.manager.admit_retiring(key, until)?;
        // Before the last one, which signs.
        let last = keys.kids.len().saturating_sub(1);
        keys.kids.insert(last, kid);
        Ok(())
    }

    /// The keys that go if `kid` is retired at `now`: `kid`, and every other one whose grace
    /// window is over as well, because the manager retires those together.
    fn due_with(&self, kid: &str, now: OffsetDateTime) -> Result<Vec<String>, Refusal> {
        let keys = read(&self.keys);
        let status = keys.manager.status(kid).ok_or_else(not_found)?;
        match status.state {
            KeyState::Active => return Err(conflict("cannot_retire_active_key")),
            KeyState::Retired => return Err(conflict("already_retired")),
            // A token it signed may still be in flight.
            _ if status.retire_after.is_none_or(|at| now < at) => {
                return Err(conflict("grace_window_open"));
            }
            KeyState::Staged | KeyState::Retiring => {}
        }
        let due = |kid: &&String| {
            let status = keys.manager.status(kid);
            let retiring = status.filter(|status| status.state == KeyState::Retiring);
            retiring.is_some_and(|status| status.retire_after.is_some_and(|at| at <= now))
        };
        Ok(keys.kids.iter().filter(due).cloned().collect())
    }

    /// Retires what [`Self::due_with`] named for the same `now`, here and in the provider.
    pub(super) fn retire_due(&self, now: OffsetDateTime) -> Result<(), CryptoError> {
        let mut keys = write(&self.keys);
        let retired = keys.manager.retire_expired_keys(now)?;
        let mut ring = write(self.ring(keys.manager.realm())?);
        retired.iter().try_for_each(|kid| ring.retire(kid, now))
    }

    fn published_count(&self) -> usize {
        let keys = read(&self.keys);
        let state = |kid: &String| keys.manager.status(kid).map(|status| status.state);
        let published = |kid: &&String| state(kid).is_some_and(|state| state != KeyState::Retired);
        keys.kids.iter().filter(published).count()
    }

    /// `kid`, `algorithm`, `state` and two times of every key, oldest first. A key is made
    /// when it is activated (for the first one: when the server loaded it), and stops signing
    /// when the one after it starts.
    ///
    /// Shared keys are those of the database, whatever this instance has seen of them.
    async fn status(&self) -> Result<Vec<Value>, AdminError> {
        if let Some(shared) = &self.shared {
            let realm = self.with(|keys| keys.realm().to_owned());
            let keys = shared.list(&realm).await?;
            return keys.iter().map(record).collect();
        }
        let keys = read(&self.keys);
        let started = |index: usize| {
            let kid = keys.kids.get(index);
            let status = kid.and_then(|kid| keys.manager.status(kid));
            let at = status.and_then(|status| status.activated_at);
            at.map(rfc3339).transpose()
        };
        let row = |(index, kid): (usize, &String)| {
            let status = keys.manager.status(kid).ok_or(AdminError::Unavailable)?;
            let state = match status.state {
                KeyState::Active => "active",
                KeyState::Staged | KeyState::Retiring => "verify_only",
                KeyState::Retired => "retired",
            };
            Ok(json!({
                "kid": kid, "algorithm": status.algorithm.as_str(), "state": state,
                "created_at": started(index)?, "rotated_at": started(index + 1)?,
            }))
        };
        keys.kids.iter().enumerate().map(row).collect()
    }
}

/// A key of the database, as [`RotatingKeys::status`] shows it.
fn record(key: &SigningKeyRecord) -> Result<Value, AdminError> {
    use sso_storage::{SigningAlgorithm as Algorithm, SigningKeyState as State};
    Ok(json!({
        "kid": key.kid,
        "algorithm": match key.algorithm {
            Algorithm::EdDsa => "EdDSA",
            Algorithm::Es256 => "ES256",
        },
        "state": match key.state {
            State::Active => "active",
            State::VerifyOnly => "verify_only",
            State::Retired => "retired",
        },
        "created_at": rfc3339(key.created_at)?,
        "rotated_at": key.rotated_at.map(rfc3339).transpose()?,
    }))
}

/// What the operations run on. A part that its switch does not turn on is ignored.
pub struct OpsParts {
    /// Connected as `rustsso_realm_admin`.
    pub realm_admin: PgPool,
    /// Connected as the configuration-apply role of the module documentation. Needed with
    /// [`OpsRuntimeConfig::apply_enabled`].
    pub apply: Option<PgPool>,
    /// The bundle to apply. It is read again at every apply, and only a bundle that is byte
    /// for byte the approved one is applied. The directory itself is opened once, at start:
    /// change the files in it, do not swap it.
    pub config_dir: PathBuf,
    /// Needed with [`OpsRuntimeConfig::jwks_rotation_enabled`].
    pub keys: Option<RotatingKeys>,
    /// Told of every operation that was committed.
    pub webhook: Option<AuditWebhook>,
}

struct Runtime {
    parts: OpsParts,
    /// The gate and the bundle it executes, if applying is turned on.
    apply: Option<(HitlGateService, String)>,
    rotation_enabled: bool,
}

/// State of [`build_ops_admin_router`]. Cheap to clone.
#[derive(Clone)]
pub struct OpsAdminRuntime(Arc<Runtime>);

/// No key.
impl fmt::Debug for OpsAdminRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpsAdminRuntime").finish_non_exhaustive()
    }
}

/// Compares what the connected role may do with what it should, column by column where
/// PostgreSQL grants by column: the privileges of `rustsso_realm_admin` and the three of the
/// module documentation, and on the three tables no migration lets that role change never more
/// than those, whatever it was granted since. Effective privileges: those of a role it is a
/// member of without inheriting them do not count, and no other membership is allowed because
/// `SET ROLE` would reach it. The first answer is "something is missing", the second
/// "something is too much".
const APPLY_PRIVILEGES: &str = "\
WITH tables AS ( \
    SELECT c.oid, c.relname AS name, n.nspname = 'public' \
               AND c.relname IN ('realms', 'reconcile_snapshots', 'audit_events') AS guarded \
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
    WHERE c.relkind IN ('r', 'p') AND n.nspname <> 'information_schema' \
      AND n.nspname NOT LIKE 'pg\\_%' \
), privileges AS ( \
    SELECT t.name, t.guarded, p.privilege, \
           has_column_privilege(current_user, t.oid, a.attnum, p.privilege) AS held, \
           has_column_privilege('rustsso_realm_admin', t.oid, a.attnum, p.privilege) AS base \
    FROM tables t JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum > 0 AND NOT a.attisdropped, \
         (VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('REFERENCES')) AS p (privilege) \
    UNION ALL \
    SELECT t.name, t.guarded, p.privilege, has_table_privilege(current_user, t.oid, p.privilege), \
           has_table_privilege('rustsso_realm_admin', t.oid, p.privilege) \
    FROM tables t, (VALUES ('DELETE'), ('TRUNCATE'), ('TRIGGER')) AS p (privilege) \
), judged AS ( \
    SELECT held, CASE \
        WHEN NOT guarded THEN base \
        WHEN privilege = 'SELECT' THEN TRUE \
        WHEN name = 'realms' THEN privilege IN ('INSERT', 'UPDATE') \
        WHEN name = 'reconcile_snapshots' THEN privilege = 'INSERT' \
        ELSE privilege = 'INSERT' AND base END AS wanted \
    FROM privileges \
) \
SELECT (SELECT coalesce(bool_or(wanted AND NOT held), TRUE) FROM judged), \
       (SELECT coalesce(bool_or(held AND NOT wanted), TRUE) FROM judged) \
       OR EXISTS (SELECT 1 FROM pg_roles r WHERE r.rolname IN (current_user, session_user) \
                  AND (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb \
                       OR r.rolreplication)) \
       OR EXISTS (SELECT 1 FROM pg_roles r \
                  WHERE r.rolname NOT IN (current_user, 'rustsso_realm_admin') \
                    AND pg_has_role(current_user, r.oid, 'MEMBER'))";

/// Checks that `pool` may apply configuration and nothing beyond: confined like
/// `rustsso_realm_admin` and a member of it ([`observe::assert_pool_role`]), with exactly the
/// privileges of that role, `INSERT` and `UPDATE` on `realms` and `INSERT` on
/// `reconcile_snapshots` in effect.
///
/// # Errors
/// [`ServeError::NotReady`] or [`ServeError::InvalidSetting`].
pub async fn assert_apply_role(pool: &PgPool) -> Result<(), ServeError> {
    let confined = observe::assert_pool_role(pool, PoolRole::RealmAdmin).await;
    confined.map_err(ServeError::NotReady)?;
    let judged = sqlx::query_as(APPLY_PRIVILEGES).fetch_one(pool).await;
    let unavailable = |_| ServeError::NotReady(observe::NotReady::DatabaseUnavailable);
    let reason = match judged.map_err(unavailable)? {
        (true, _) => {
            "the apply role may not do all that rustsso_realm_admin may (does it INHERIT?), \
             INSERT and UPDATE realms and INSERT reconcile_snapshots"
        }
        (false, true) => "the apply role may do more than apply configuration",
        (false, false) => return Ok(()),
    };
    Err(ServeError::InvalidSetting(ENV_POLICY_APPLY_ENABLED, reason))
}

impl OpsAdminRuntime {
    /// The operations `config` turns on, for the operators of `admin`.
    ///
    /// # Errors
    /// [`ServeError::InvalidSetting`] if a switch is on and its part is missing, unusable or
    /// of another realm than the operators'; those of [`assert_apply_role`].
    pub async fn new(
        config: &OpsRuntimeConfig,
        admin: &AdminState,
        parts: OpsParts,
    ) -> Result<Self, ServeError> {
        let refused = |name, reason| Err(ServeError::InvalidSetting(name, reason));
        let apply = match &parts.apply {
            _ if !config.apply_enabled => None,
            None => return refused(ENV_POLICY_APPLY_ENABLED, "there is no apply role to run as"),
            Some(pool) => {
                assert_apply_role(pool).await?;
                let dir = std::fs::canonicalize(&parts.config_dir).unwrap_or_default();
                let (Ok(roots), Some(bundle)) = (AllowedRoots::new([&dir]), dir.to_str()) else {
                    let reason = "the configuration directory cannot be opened";
                    return refused(ENV_POLICY_APPLY_ENABLED, reason);
                };
                let evaluator = PolicyEvaluator::new();
                let evaluator = evaluator.map_err(|_| ServeError::Component("sso-policy"))?;
                let (admin, apply) = (parts.realm_admin.clone(), pool.clone());
                let gate = HitlGateService::new(admin, apply, roots, evaluator);
                Some((gate, bundle.to_owned()))
            }
        };
        let theirs = |keys: &RotatingKeys| keys.with(|keys| keys.realm() != admin.realm());
        if config.jwks_rotation_enabled && parts.keys.is_none() {
            return refused(ENV_JWKS_ROTATION_ENABLED, "there are no keys to rotate");
        }
        // An operator's authority ends at its realm, and so do the keys it may rotate.
        if parts.keys.as_ref().is_some_and(theirs) {
            return refused(ENV_JWKS_ROTATION_ENABLED, "the keys are of another realm");
        }
        Ok(Self(Arc::new(Runtime {
            parts,
            apply,
            rotation_enabled: config.jwks_rotation_enabled,
        })))
    }

    /// The keys, if they may be rotated.
    fn rotatable(&self) -> Result<&RotatingKeys, Refusal> {
        let keys = self.0.parts.keys.as_ref();
        let keys = keys.filter(|_| self.0.rotation_enabled);
        keys.ok_or_else(not_found)
    }

    fn notify(&self, realm: &str, action: &'static str, (event_id, at): Event) {
        if let (Some(webhook), Ok(at)) = (&self.0.parts.webhook, rfc3339(at)) {
            webhook.offer(one_event(realm, action, event_id, &at));
        }
    }
}

/// `{"error": "<code>"}` with a status.
#[derive(Debug)]
struct Refusal(StatusCode, String);

fn conflict(code: &str) -> Refusal {
    Refusal(StatusCode::CONFLICT, code.to_owned())
}

fn not_found() -> Refusal {
    Refusal(StatusCode::NOT_FOUND, "not_found".to_owned())
}

impl<E: Into<AdminError>> From<E> for Refusal {
    fn from(err: E) -> Self {
        let err = err.into();
        Self(err.status(), err.to_string())
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

type Answer = Result<Json<Value>, Refusal>;
/// `event_id` and `occurred_at` of an audit event.
type Event = (i64, OffsetDateTime);

fn rfc3339(at: OffsetDateTime) -> Result<String, AdminError> {
    at.format(&Rfc3339).map_err(|_| AdminError::Unavailable)
}

/// What the request itself must show before the database is asked.
fn require_fresh(principal: &AdminPrincipal, permission: &str) -> Result<(), AdminError> {
    principal.require(permission)?;
    let fresh = principal.fresh_uv_within(STEP_UP_MAX_AGE);
    fresh.then_some(()).ok_or(AdminError::StepUpRequired)
}

/// A transaction of `rustsso_realm_admin`, opened only if `principal` is by the clock of the
/// database what the request said it was, and is a person. Its session, subject, memberships
/// and tenants stay locked `FOR SHARE` until the transaction ends. The rule is that of the
/// mutations in `admin::mutate`, whose copy is private to that module.
async fn live_tx(
    pool: &PgPool,
    principal: &AdminPrincipal,
    permission: &str,
) -> Result<RealmTx, AdminError> {
    let mut tx = begin_realm_all_tenants_tx(pool, &principal.realm).await?;
    let bounded = sqlx::raw_sql(MUTATION_TIMEOUTS);
    bounded.execute(&mut *tx).await?;
    // SEC-24: a subject registered as a machine identity is no person, whatever it signed in
    // with and whatever it was granted.
    let session: Option<(bool, bool)> = sqlx::query_as(
        "SELECT a.uv_verified_at >= clock_timestamp() - make_interval(secs => $3), EXISTS \
                (SELECT 1 FROM nhi_principals n WHERE n.realm_id = a.realm_id AND n.nhi_id = a.sub) \
         FROM admin_sessions a \
         JOIN subjects s ON s.realm_id = a.realm_id AND s.sub = a.sub \
         WHERE a.realm_id = app_realm_id() AND a.session_id = $1 AND a.sub = $2 \
           AND a.revoked_at IS NULL AND a.expires_at > clock_timestamp() \
           AND s.status = 'active' AND s.session_version = a.session_version \
           AND EXISTS (SELECT 1 FROM realms r \
                       WHERE r.realm_id = a.realm_id AND r.kind = 'workforce_admin') \
         FOR SHARE OF a, s",
    )
    .bind(principal.session_id)
    .bind(principal.sub)
    .bind(STEP_UP_MAX_AGE.as_seconds_f64())
    .fetch_optional(&mut *tx)
    .await?;
    match session {
        None => return Err(AdminError::Unauthenticated),
        Some((_, true)) => return Err(AdminError::Forbidden),
        Some((false, _)) => return Err(AdminError::StepUpRequired),
        Some((true, false)) => {}
    }
    let granted = "SELECT m.permissions FROM tenant_memberships m \
                   JOIN tenants t ON t.realm_id = m.realm_id AND t.tenant_id = m.tenant_id \
                   WHERE m.realm_id = app_realm_id() AND m.sub = $1 AND m.revoked_at IS NULL \
                     AND t.status = 'active' FOR SHARE OF m, t";
    let granted = sqlx::query_scalar(granted).bind(principal.sub);
    let granted: Vec<Vec<String>> = granted.fetch_all(&mut *tx).await?;
    let wanted = Permission::new(permission).map_err(|_| AdminError::Forbidden)?;
    let covers = |held: String| Permission::new(held).is_ok_and(|held| held.covers(&wanted));
    let allowed = granted.into_iter().flatten().any(covers);
    allowed.then_some(tx).ok_or(AdminError::Forbidden)
}

/// Appends the event of a change `principal` makes to the transaction that allows it.
async fn audit(
    tx: &mut RealmTx,
    principal: &AdminPrincipal,
    event_type: &str,
    metadata: Value,
) -> Result<Event, AdminError> {
    let actor = format!("sub:{}", principal.sub);
    let event = NewAuditEvent {
        tenant_id: None,
        subject_sub: Some(principal.sub),
        actor_sub: Some(&actor),
        auth_method: "passkey",
        event_type,
        outcome: AuditOutcome::Allow,
        ip_country: None,
        metadata,
    };
    let receipt = append_audit_event(tx, &event).await?;
    Ok((receipt.event_id, receipt.occurred_at))
}

/// What `apply` takes, and all it takes. The derived implementation refuses an unknown and a
/// repeated key, but takes an array for the struct; [`object`] does not.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    expected_diff_sha256: String,
}

/// `body` as a `T` spelled as a JSON object.
fn object<T: DeserializeOwned>(body: &[u8]) -> Result<T, AdminError> {
    let body = body.trim_ascii_start();
    let braced = body.starts_with(b"{");
    let parsed = braced.then(|| serde_json::from_slice(body).ok());
    parsed.flatten().ok_or(AdminError::InvalidRequest)
}

/// Passes for no body at all and for `{}`.
fn empty(body: &[u8]) -> Result<(), AdminError> {
    let empty = body.is_empty() || object::<Map<String, Value>>(body)?.is_empty();
    empty.then_some(()).ok_or(AdminError::InvalidRequest)
}

/// How the refusal of an execution is answered. What only the operator of the server can
/// mend goes to the log, and the caller learns that it did not work.
fn refused(err: &sso_mcp::Error) -> Refusal {
    use sso_mcp::Error;
    let code = match err {
        Error::Forbidden(_) => return AdminError::Forbidden.into(),
        Error::SessionEnded => return AdminError::Unauthenticated.into(),
        Error::StepUpRequired => return AdminError::StepUpRequired.into(),
        Error::RequestNotFound => return not_found(),
        Error::DiffMismatch => "diff_mismatch",
        Error::Refused(_) | Error::NoChanges => "request_not_executable",
        Error::PolicyDenied { .. } | Error::Config(_) => "policy_denied",
        // `<code>: <text>`, as `PgChangeApplier` documents it.
        Error::Apply(reason) => match reason.split(':').next().unwrap_or_default() {
            "stale_digest" | "digest_mismatch" => "diff_mismatch",
            "not_approved" | "expired" | "quorum_not_met" => "request_not_executable",
            "target_mismatch" => "target_drifted",
            "unsupported_change" => "unsupported_change",
            _ => "",
        },
        _ => "",
    };
    if code.is_empty() {
        tracing::error!(error = %err, "an approved change could not be applied");
        return AdminError::Unavailable.into();
    }
    conflict(code)
}

/// Status, digest and whether it has lapsed, of the `policy_apply` request `id`.
async fn request_row(
    tx: &mut RealmTx,
    id: Uuid,
) -> Result<Option<(String, String, bool)>, AdminError> {
    let row = "SELECT status, diff_sha256, expires_at <= clock_timestamp() \
               FROM hitl_approval_requests WHERE realm_id = app_realm_id() \
                 AND request_id = $1 AND action_kind = 'policy_apply'";
    let row = sqlx::query_as(row).bind(id);
    Ok(row.fetch_optional(&mut **tx).await?)
}

/// `POST /admin/v1/realms/{realm}/policy-requests/{id}/apply`: executes an approved
/// `policy_apply` request of the operator's realm, once, if the bundle in the configuration
/// directory is the change that was approved and the operator was shown.
///
/// [`HitlGateService::execute_approved_change_in_session`] with [`PgChangeApplier`] judges
/// and writes in one transaction of the apply role: the operator and its session, the
/// approval, its quorum, the digest, the live rows, the snapshot and the audit events. What
/// is asked before it here only names the refusal.
async fn apply_policy_request(
    State(state): State<OpsAdminRuntime>,
    principal: AdminPrincipal,
    Path((realm, id)): Path<(String, String)>,
    body: Bytes,
) -> Answer {
    let permission = PERMISSION_POLICY_APPLY_EXECUTE;
    let Some((gate, bundle)) = &state.0.apply else {
        return Err(not_found());
    };
    principal.require_realm(&realm)?;
    require_fresh(&principal, permission)?;
    let parsed = Uuid::try_parse(&id).ok();
    let parsed = parsed.filter(|parsed| parsed.as_hyphenated().to_string() == id);
    let id = parsed.ok_or(AdminError::InvalidRequest)?;
    let expected = object::<Expected>(&body)?.expected_diff_sha256;
    if expected.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(AdminError::InvalidRequest.into());
    }
    let applier = PgChangeApplier::for_request(id, &expected);
    let applier = applier.map_err(|_| AdminError::InvalidRequest)?;

    // Open until the change is made: the session cannot be revoked in between.
    let mut live = live_tx(&state.0.parts.realm_admin, &principal, permission).await?;
    let row = request_row(&mut live, id).await?;
    let (status, diff_sha256, lapsed) = row.ok_or_else(not_found)?;
    match status.as_str() {
        "approved" => {}
        "executed" => return Err(conflict("already_applied")),
        _ => return Err(conflict("request_not_approved")),
    }
    if lapsed {
        return Err(conflict("request_expired"));
    }
    if !constant_time_eq(diff_sha256.as_bytes(), expected.as_bytes()) {
        return Err(conflict("diff_mismatch"));
    }

    let executor = Principal {
        sub: principal.sub,
        act: None,
        realm: RealmId::new(realm.as_str()).map_err(|_| AdminError::Forbidden)?,
        tenant_id: None,
        aud: Audience::new("api:sso-admin").map_err(|_| AdminError::Unavailable)?,
        scopes: std::collections::BTreeSet::new(),
        auth_method: AuthMethod::Passkey,
        imp_ro: false,
    };
    let session = ExecutorSession {
        session_id: principal.session_id,
        max_uv_age: STEP_UP_MAX_AGE,
    };
    let executed =
        gate.execute_approved_change_in_session(&executor, session, id, bundle, &applier);
    if let Err(err) = executed.await {
        use sso_mcp::Error::{Forbidden, SessionEnded, StepUpRequired};
        if matches!(err, Forbidden(_) | SessionEnded | StepUpRequired) {
            return Err(refused(&err));
        }
        // Of two that run at once the second finds the approval consumed.
        let row = request_row(&mut live, id).await?;
        if row.is_some_and(|(status, ..)| status == "executed") {
            return Err(conflict("already_applied"));
        }
        return Err(refused(&err));
    }

    // Committed. Nothing below may turn the answer into a failure.
    let event = "SELECT event_id, occurred_at FROM audit_events \
                 WHERE realm_id = app_realm_id() AND event_type = 'hitl.change_applied' \
                   AND occurred_at >= now() - interval '1 hour' AND metadata->>'request_id' = $1";
    let event = sqlx::query_as(event).bind(id.to_string());
    let applied_at = match event.fetch_one(&mut *live).await {
        Ok(event @ (_, at)) => {
            state.notify(&realm, CHANGE_APPLIED, event);
            at
        }
        Err(err) => {
            tracing::warn!(error = %err, "the audit event of an applied change was not read back");
            OffsetDateTime::now_utc()
        }
    };
    let applied_at = rfc3339(applied_at)?;
    Ok(Json(json!({
        "id": id, "realm_id": realm, "status": "applied",
        "diff_sha256": diff_sha256, "applied_at": applied_at,
    })))
}

/// `GET /admin/v1/keys/jwks-status`: which keys there are. No key material, public or not.
async fn jwks_status(State(state): State<OpsAdminRuntime>, principal: AdminPrincipal) -> Answer {
    principal.require(PERMISSION_KEYS_READ)?;
    let (realm, keys) = (&principal.realm, state.rotatable()?.status().await?);
    let answer = json!({ "realm_id": realm, "rotation_enabled": true, "keys": keys });
    Ok(Json(answer))
}

/// `POST /admin/v1/keys/rotate`: a new key signs from now on, and the previous one verifies
/// until the last token it signed has expired. The audit event is committed first, and with
/// the key if that is in the database: a rotation that cannot be recorded is not made.
async fn rotate_keys(
    State(state): State<OpsAdminRuntime>,
    principal: AdminPrincipal,
    body: Bytes,
) -> Answer {
    let keys = state.rotatable()?;
    require_fresh(&principal, PERMISSION_KEYS_ROTATE)?;
    empty(&body)?;
    let _turn = keys.turn.lock().await;
    let pool = &state.0.parts.realm_admin;
    let mut tx = live_tx(pool, &principal, PERMISSION_KEYS_ROTATE).await?;
    let previous = keys.with(|keys| keys.active_kid().map(str::to_owned));
    let previous = previous.ok_or(AdminError::Unavailable)?;
    let key = SigningKey::generate(SigningAlgorithm::EdDsa).map_err(|err| unavailable(&err))?;
    let kid = key.kid().to_owned();
    let action = "admin.keys.rotated";
    let metadata = json!({ "new_active_kid": kid, "previous_kid": previous });
    let event = if let Some(shared) = &keys.shared {
        // One transaction for the key and its event. `tx` only holds the session until then:
        // its role has no access to the keys.
        let mut change = change_tx(shared, &principal.realm).await?;
        let rotated = shared.rotate_in(&mut change, &principal.realm, &key, Some(&previous));
        rotated.await.map_err(|err| shared_refusal(&err))?;
        let event = audit(&mut change, &principal, action, metadata).await?;
        change.commit().await?;
        event
    } else {
        let event = audit(&mut tx, &principal, action, metadata).await?;
        tx.commit().await?;
        event
    };
    keys.promote(key, OffsetDateTime::now_utc())
        .map_err(|err| unavailable(&err))?;
    state.notify(&principal.realm, action, event);
    let count = keys.published_count();
    Ok(Json(json!({
        "new_active_kid": kid, "previous_kid": previous, "published_jwks_count": count,
    })))
}

/// `POST /admin/v1/keys/{kid}/retire`: a verify-only key whose grace window is over leaves
/// the JWKS and verifies nothing any more. Every other key that is due goes with it, each
/// with an audit event of its own.
async fn retire_key(
    State(state): State<OpsAdminRuntime>,
    principal: AdminPrincipal,
    Path(kid): Path<String>,
    body: Bytes,
) -> Answer {
    let keys = state.rotatable()?;
    require_fresh(&principal, PERMISSION_KEYS_ROTATE)?;
    empty(&body)?;
    let _turn = keys.turn.lock().await;
    let pool = &state.0.parts.realm_admin;
    let mut tx = live_tx(pool, &principal, PERMISSION_KEYS_ROTATE).await?;
    let now = OffsetDateTime::now_utc();
    let action = "admin.keys.retired";
    let mut events = Vec::new();
    // As in [`rotate_keys`]: `tx` holds the session, and is not what changes shared keys.
    let (mut change, due) = if let Some(shared) = &keys.shared {
        let mut change = change_tx(shared, &principal.realm).await?;
        let retired = shared.retire_in(&mut change, &kid).await;
        let retired = retired.map_err(|err| shared_refusal(&err))?;
        if retired.is_empty() {
            return Err(conflict("already_retired"));
        }
        (Some(change), retired)
    } else {
        (None, keys.due_with(&kid, now)?)
    };
    for due in due {
        let metadata = json!({ "kid": due, "requested_kid": kid });
        let recorded = change.as_mut().unwrap_or(&mut tx);
        events.push(audit(recorded, &principal, action, metadata).await?);
    }
    change.unwrap_or(tx).commit().await?;
    keys.retire_due(now).map_err(|err| unavailable(&err))?;
    for event in events {
        state.notify(&principal.realm, action, event);
    }
    let count = keys.published_count();
    let answer = json!({ "kid": kid, "state": "retired", "published_jwks_count": count });
    Ok(Json(answer))
}

/// A transaction that changes the keys in the database, bounded like every other change.
async fn change_tx(shared: &DbKeys, realm: &str) -> Result<RealmTx, AdminError> {
    let mut tx = shared.begin(realm).await?;
    sqlx::raw_sql(MUTATION_TIMEOUTS).execute(&mut *tx).await?;
    Ok(tx)
}

/// Why the keys in the database stay as they are.
fn shared_refusal(err: &StorageError) -> Refusal {
    match err {
        StorageError::Conflict => conflict("rotated_elsewhere"),
        StorageError::SigningKeyInGrace => conflict("grace_window_open"),
        StorageError::SigningKeyActive => conflict("cannot_retire_active_key"),
        StorageError::NotFound => not_found(),
        err => {
            tracing::error!(error = %err, "a signing key in the database could not be changed");
            AdminError::Unavailable.into()
        }
    }
}

fn unavailable(err: &CryptoError) -> AdminError {
    tracing::error!(error = %err, "a signing key could not be changed");
    AdminError::Unavailable
}

/// The routes of this module, for [`super::admin::build_admin_router`] to put behind the
/// session. Only what is turned on has a route: the rest is 404 before anybody is asked who
/// they are.
pub fn build_ops_admin_router(state: OpsAdminRuntime) -> Router {
    let mut router = Router::new();
    if state.0.apply.is_some() {
        let apply = "/admin/v1/realms/{realm}/policy-requests/{id}/apply";
        router = router.route(apply, post(apply_policy_request));
    }
    if state.0.rotation_enabled {
        router = router
            .route("/admin/v1/keys/jwks-status", get(jwks_status))
            .route("/admin/v1/keys/rotate", post(rotate_keys))
            .route("/admin/v1/keys/{kid}/retire", post(retire_key));
    }
    router.with_state(state)
}
