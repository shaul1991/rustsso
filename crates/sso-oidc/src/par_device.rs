//! Pushed authorization requests (RFC 9126) and the device authorization grant (RFC 8628).
//!
//! Both keep a request for a moment between two endpoints, in [`InMemoryRequestStore`]
//! (bounded; full, it refuses and drops nothing) or, for more than one instance, in a shared
//! [`PushedAuthRequestStore`] and [`DeviceAuthStore`].
//!
//! **PAR.** The `request_uri` belongs to one client and is spent when the authorization ends
//! (a code, or the user's refusal). A login or consent page in between reads it again and has
//! to be finished within its 90 seconds. What the browser sends next to `request_uri` can
//! only tighten the request: a narrower `scope`, a further `prompt`.
//!
//! **Device flow.** Off unless
//! [`OidcConfig::device_verification_uri`](crate::OidcConfig::device_verification_uri)
//! names the host's page. That page signs the user in, shows what
//! [`OidcState::device_request`] returns, protects its form against CSRF, limits how often
//! one user may guess a code, and reports the answer to [`OidcState::decide_device`].

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard, PoisonError};

use aws_lc_rs::rand;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sso_crypto::hash::sha256;
use sso_domain::ClientTier;
use sso_storage::{AuditOutcome, begin_realm_tx};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::authorize::{Rejection, validate, words};
use crate::browser_login::BrowserSsoSession;
use crate::client::load_client;
use crate::code::CodeGrant;
use crate::error::{ErrorCode, OAuthError, no_store};
use crate::exchange::region_admits;
use crate::grant::{TokenResponse, issue_for_code};
use crate::mcp_oauth::{authorized_resource, granted_resource, parse_resource};
use crate::params::{FormPairs, Params};
use crate::state::OidcState;
use crate::store::{Audit, audit, load_active_subject};
use crate::tokens::parse_scope;

pub(crate) const DEVICE_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const REQUEST_URI_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";
const PUSHED_TTL: Duration = Duration::seconds(90);
/// Most bytes of names and values one pushed request may hold.
const MAX_PUSHED_BYTES: usize = 16 * 1024;

const DEVICE_TTL: Duration = Duration::minutes(10);
/// How long an expired device code is still told apart from an unknown one.
const DEVICE_GRACE: Duration = Duration::minutes(1);
const POLL_INTERVAL: Duration = Duration::seconds(5);
/// No vowels, so no words, and nothing that looks like something else (RFC 8628 §6.1).
const USER_CODE_ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
const USER_CODE_LEN: usize = 8;

/// Why a store did not take a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestStoreError {
    /// No room, or the store cannot be asked. Nothing was dropped to make room.
    Unavailable,
    /// The user code is in use.
    Conflict,
}

impl From<RequestStoreError> for OAuthError {
    fn from(_: RequestStoreError) -> Self {
        let code = ErrorCode::TemporarilyUnavailable;
        Self::new(code, "the authorization service is at capacity")
    }
}

pub type StoreFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, RequestStoreError>> + Send + 'a>>;

/// A pushed authorization request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedRequest {
    pub request_uri: String,
    pub realm: String,
    pub client_id: String,
    pub params: Vec<(String, String)>,
    pub expires_at: OffsetDateTime,
}

/// Keeps pushed requests by `request_uri`.
pub trait PushedAuthRequestStore: Send + Sync + fmt::Debug {
    fn push(&self, request: PushedRequest, now: OffsetDateTime) -> StoreFuture<'_, ()>;

    /// The request, removed if `spend`: of any number of concurrent calls that spend it,
    /// exactly one gets it. One that expired or belongs to another realm or client is
    /// answered like one that never was, and left alone.
    fn get(
        &self,
        realm: &str,
        client_id: &str,
        request_uri: &str,
        spend: bool,
        now: OffsetDateTime,
    ) -> StoreFuture<'_, Option<PushedRequest>>;
}

/// What a device asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRequest {
    pub realm: String,
    pub client_id: String,
    /// `XXXX-XXXX`, as the device displays it.
    pub user_code: String,
    /// Space-separated.
    pub scope: String,
    pub resource: Option<String>,
    #[serde(with = "time::serde::timestamp::microseconds")]
    pub expires_at: OffsetDateTime,
}

/// The answer to one poll of a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevicePoll {
    /// Never issued to this client in this realm, or already exchanged.
    Unknown,
    Expired,
    Pending,
    /// Polled sooner than the interval allows, which is five seconds longer from now on.
    SlowDown,
    Denied,
    /// With the session of the user who approved it. Handed out once: the code is spent.
    Approved(Box<(DeviceRequest, BrowserSsoSession)>),
}

/// Keeps device authorizations. Every method is one atomic step on its entry.
pub trait DeviceAuthStore: Send + Sync + fmt::Debug {
    /// Keeps `request` under the SHA-256 of its device code and under its user code, which
    /// is unique in the realm; [`RequestStoreError::Conflict`] if it is taken.
    fn open(
        &self,
        device_code_sha256: [u8; 32],
        request: DeviceRequest,
        now: OffsetDateTime,
    ) -> StoreFuture<'_, ()>;

    /// The unexpired request that waits for an answer under `user_code`.
    fn pending(
        &self,
        realm: &str,
        user_code: &str,
        now: OffsetDateTime,
    ) -> StoreFuture<'_, Option<DeviceRequest>>;

    /// Records the answer (`None`: refused) if the request still waits for one, and says
    /// whether it did.
    fn decide(
        &self,
        realm: &str,
        user_code: &str,
        approval: Option<BrowserSsoSession>,
        now: OffsetDateTime,
    ) -> StoreFuture<'_, bool>;

    fn poll(
        &self,
        realm: &str,
        client_id: &str,
        device_code_sha256: [u8; 32],
        now: OffsetDateTime,
    ) -> StoreFuture<'_, DevicePoll>;
}

#[derive(Debug)]
struct DeviceEntry {
    request: DeviceRequest,
    /// `Pending`, `Denied` or `Approved`.
    answer: DevicePoll,
    interval: Duration,
    last_poll: Option<OffsetDateTime>,
}

impl DeviceEntry {
    fn waits(&self, realm: &str, user_code: &str, now: OffsetDateTime) -> bool {
        self.request.realm == realm
            && self.request.user_code == user_code
            && self.answer == DevicePoll::Pending
            && now < self.request.expires_at
    }
}

/// [`PushedAuthRequestStore`] and [`DeviceAuthStore`] within one process. New requests and
/// user codes walk the whole map, which the capacity keeps short.
#[derive(Debug)]
pub struct InMemoryRequestStore {
    capacity: usize,
    pushed: Mutex<HashMap<String, PushedRequest>>,
    devices: Mutex<HashMap<[u8; 32], DeviceEntry>>,
}

impl InMemoryRequestStore {
    /// At most `capacity` pushed requests and as many device authorizations per realm.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            pushed: Mutex::default(),
            devices: Mutex::default(),
        }
    }
}

// Never held across an `.await`.
fn lock<T>(entries: &Mutex<T>) -> MutexGuard<'_, T> {
    entries.lock().unwrap_or_else(PoisonError::into_inner)
}

fn ready<'a, T: Send + 'a>(outcome: Result<T, RequestStoreError>) -> StoreFuture<'a, T> {
    Box::pin(std::future::ready(outcome))
}

impl PushedAuthRequestStore for InMemoryRequestStore {
    fn push(&self, request: PushedRequest, now: OffsetDateTime) -> StoreFuture<'_, ()> {
        let mut pushed = lock(&self.pushed);
        pushed.retain(|_, held| now < held.expires_at);
        let of_realm = pushed.values().filter(|held| held.realm == request.realm);
        if of_realm.count() >= self.capacity {
            return ready(Err(RequestStoreError::Unavailable));
        }
        pushed.insert(request.request_uri.clone(), request);
        ready(Ok(()))
    }

    fn get(
        &self,
        realm: &str,
        client_id: &str,
        request_uri: &str,
        spend: bool,
        now: OffsetDateTime,
    ) -> StoreFuture<'_, Option<PushedRequest>> {
        let mut pushed = lock(&self.pushed);
        let found = pushed.get(request_uri).filter(|held| {
            held.realm == realm && held.client_id == client_id && now < held.expires_at
        });
        let found = found.cloned();
        if spend && found.is_some() {
            pushed.remove(request_uri);
        }
        ready(Ok(found))
    }
}

impl DeviceAuthStore for InMemoryRequestStore {
    fn open(
        &self,
        device_code_sha256: [u8; 32],
        request: DeviceRequest,
        now: OffsetDateTime,
    ) -> StoreFuture<'_, ()> {
        let mut devices = lock(&self.devices);
        devices.retain(|_, held| now < held.request.expires_at + DEVICE_GRACE);
        let of_realm = || (devices.values()).filter(|held| held.request.realm == request.realm);
        if of_realm().count() >= self.capacity {
            return ready(Err(RequestStoreError::Unavailable));
        }
        if of_realm().any(|held| held.request.user_code == request.user_code) {
            return ready(Err(RequestStoreError::Conflict));
        }
        let entry = DeviceEntry {
            request,
            answer: DevicePoll::Pending,
            interval: POLL_INTERVAL,
            last_poll: None,
        };
        devices.insert(device_code_sha256, entry);
        ready(Ok(()))
    }

    fn pending(
        &self,
        realm: &str,
        user_code: &str,
        now: OffsetDateTime,
    ) -> StoreFuture<'_, Option<DeviceRequest>> {
        let devices = lock(&self.devices);
        let found = devices.values().find(|e| e.waits(realm, user_code, now));
        ready(Ok(found.map(|entry| entry.request.clone())))
    }

    fn decide(
        &self,
        realm: &str,
        user_code: &str,
        approval: Option<BrowserSsoSession>,
        now: OffsetDateTime,
    ) -> StoreFuture<'_, bool> {
        let mut devices = lock(&self.devices);
        let found = (devices.values_mut()).find(|e| e.waits(realm, user_code, now));
        ready(Ok(found.is_some_and(|entry| {
            entry.answer = approval.map_or(DevicePoll::Denied, |approval| {
                DevicePoll::Approved(Box::new((entry.request.clone(), approval)))
            });
            true
        })))
    }

    fn poll(
        &self,
        realm: &str,
        client_id: &str,
        device_code_sha256: [u8; 32],
        now: OffsetDateTime,
    ) -> StoreFuture<'_, DevicePoll> {
        let mut devices = lock(&self.devices);
        let entry = (devices.get_mut(&device_code_sha256))
            .filter(|e| e.request.realm == realm && e.request.client_id == client_id);
        ready(Ok(match entry {
            None => DevicePoll::Unknown,
            Some(entry) if now >= entry.request.expires_at => DevicePoll::Expired,
            Some(entry) if entry.answer == DevicePoll::Pending => {
                let early = (entry.last_poll).is_some_and(|last| now < last + entry.interval);
                entry.last_poll = Some(now);
                if early {
                    entry.interval += POLL_INTERVAL;
                    DevicePoll::SlowDown
                } else {
                    DevicePoll::Pending
                }
            }
            Some(_) => (devices.remove(&device_code_sha256))
                .map_or(DevicePoll::Unknown, |entry| entry.answer),
        }))
    }
}

/// 256 random bits, base64url.
fn random_handle() -> Result<String, OAuthError> {
    let mut bytes = [0_u8; 32];
    rand::fill(&mut bytes).map_err(|_| OAuthError::server_error())?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub(crate) async fn push(
    State(state): State<OidcState>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    form: FormPairs,
) -> Response {
    let now = OffsetDateTime::now_utc();
    match push_request(&state, &realm, &headers, form, now).await {
        Ok(answer) => no_store((StatusCode::CREATED, Json(answer))),
        Err(error) => error.into_response(),
    }
}

async fn push_request(
    state: &OidcState,
    realm: &str,
    headers: &HeaderMap,
    form: FormPairs,
    now: OffsetDateTime,
) -> Result<Value, OAuthError> {
    state.realm(realm)?;
    let params = Params::from_form(form)?;
    if params.get("request_uri").is_some() {
        return Err(OAuthError::invalid_request("request_uri cannot be pushed"));
    }
    let client_id = params.require("client_id")?.to_owned();
    let mut tx = begin_realm_tx(state.pool(), realm).await?;
    let client = load_client(&mut tx, &client_id)
        .await?
        .ok_or(OAuthError::invalid_client())?;
    drop(tx);
    // Nobody is redirected from here, so the client is told directly.
    let valid = validate(&client, &params, state.inner().allow_loopback_resources);
    valid.map_err(|rejection| match rejection {
        Rejection::Direct(error) => error,
        Rejection::Redirect { error, .. } => OAuthError::new(error, "the request is refused"),
    })?;
    // RFC 9449 §10.1: a proof made here binds the code as `dpop_jkt` does.
    let endpoint = format!("{}/oauth2/par", state.issuer(realm));
    let proven = state.proven_key(realm, headers, &endpoint, now).await?;
    let named = params.get("dpop_jkt").map(str::to_owned);
    if proven.is_some() && named.is_some() && proven != named {
        return Err(OAuthError::new(
            ErrorCode::InvalidDpopProof,
            "dpop_jkt names another key than the DPoP proof",
        ));
    }
    let mut pairs = params.into_pairs();
    pairs.retain(|(name, _)| name != "dpop_jkt");
    pairs.extend(proven.or(named).map(|jkt| ("dpop_jkt".to_owned(), jkt)));
    let size: usize = pairs.iter().map(|(k, v)| k.len() + v.len()).sum();
    if size > MAX_PUSHED_BYTES {
        return Err(OAuthError::invalid_request("the request is too large"));
    }
    let request_uri = format!("{REQUEST_URI_PREFIX}{}", random_handle()?);
    let request = PushedRequest {
        request_uri: request_uri.clone(),
        realm: realm.to_owned(),
        client_id,
        params: pairs,
        expires_at: now + PUSHED_TTL,
    };
    state.inner().pushed_requests.push(request, now).await?;
    Ok(json!({"request_uri": request_uri, "expires_in": PUSHED_TTL.whole_seconds()}))
}

/// The request `params` stands for: itself, or the pushed one its `request_uri` names.
/// `spend` it when the authorization ends.
pub(crate) async fn resolve_pushed(
    state: &OidcState,
    realm: &str,
    params: Params,
    spend: bool,
    now: OffsetDateTime,
) -> Result<Params, OAuthError> {
    let Some(uri) = params.get("request_uri") else {
        return Ok(params);
    };
    let client_id = params.require("client_id")?;
    let store = &state.inner().pushed_requests;
    let pushed = store.get(realm, client_id, uri, spend, now);
    let unknown = OAuthError::invalid_request("the request_uri is unknown, spent or expired");
    let mut pairs = pushed.await?.ok_or(unknown)?.params;
    for (name, value) in &mut pairs {
        match (name.as_str(), params.get(name)) {
            ("scope", Some(narrower)) => {
                if !words(Some(narrower)).all(|w| words(Some(value)).any(|held| held == w)) {
                    return Err(OAuthError::invalid_request("scope exceeds the request"));
                }
                narrower.clone_into(value);
            }
            ("prompt", Some(further)) => *value = format!("{value} {further}"),
            _ => {}
        }
    }
    if let Some(prompt) = params.get("prompt")
        && !pairs.iter().any(|(name, _)| name == "prompt")
    {
        pairs.push(("prompt".to_owned(), prompt.to_owned()));
    }
    Params::from_pairs(pairs)
}

/// Eight letters of [`USER_CODE_ALPHABET`], each equally likely.
fn new_user_code() -> Result<String, OAuthError> {
    let mut letters = String::with_capacity(USER_CODE_LEN + 1);
    while letters.len() < USER_CODE_LEN {
        let mut bytes = [0_u8; 16];
        rand::fill(&mut bytes).map_err(|_| OAuthError::server_error())?;
        // 240 is the largest multiple of 20 in a byte: no letter is favoured.
        let fair = bytes.into_iter().filter(|byte| *byte < 240);
        letters.extend(fair.map(|b| char::from(USER_CODE_ALPHABET[usize::from(b % 20)])));
    }
    letters.truncate(USER_CODE_LEN);
    letters.insert(USER_CODE_LEN / 2, '-');
    Ok(letters)
}

/// What a user typed, as `XXXX-XXXX`: case, spaces and dashes do not matter.
fn normalize_user_code(typed: &str) -> Option<String> {
    let letters = typed.chars().filter(|c| !matches!(c, ' ' | '-'));
    let mut code: String = letters.take(USER_CODE_LEN + 1).collect();
    code.make_ascii_uppercase();
    if code.len() != USER_CODE_LEN || !code.bytes().all(|b| USER_CODE_ALPHABET.contains(&b)) {
        return None;
    }
    code.insert(USER_CODE_LEN / 2, '-');
    Some(code)
}

/// The host's page, if the device flow is on.
fn device_page(state: &OidcState) -> Result<&str, OAuthError> {
    let off = OAuthError::new(ErrorCode::UnsupportedGrantType, "there is no device flow");
    state.inner().device_verification_uri.as_deref().ok_or(off)
}

pub(crate) async fn device_authorization(
    State(state): State<OidcState>,
    Path(realm): Path<String>,
    form: FormPairs,
) -> Response {
    match open_device(&state, &realm, form, OffsetDateTime::now_utc()).await {
        Ok(answer) => no_store(Json(answer)),
        Err(error) => error.into_response(),
    }
}

async fn open_device(
    state: &OidcState,
    realm: &str,
    form: FormPairs,
    now: OffsetDateTime,
) -> Result<Value, OAuthError> {
    state.realm(realm)?;
    let page = device_page(state)?;
    let params = Params::from_form(form)?;
    let mut tx = begin_realm_tx(state.pool(), realm).await?;
    let client = load_client(&mut tx, params.require("client_id")?)
        .await?
        .ok_or(OAuthError::invalid_client())?;
    drop(tx);
    // As at `/authorize`: an untrusted client gets nothing rather than a global `sub`.
    if client.tier != ClientTier::FirstParty {
        let code = ErrorCode::UnauthorizedClient;
        return Err(OAuthError::new(code, "the client may not use this grant"));
    }
    let scope = params.require("scope")?;
    if !parse_scope(scope).is_some_and(|scope| scope.is_subset(&client.allowed_scopes)) {
        let code = ErrorCode::InvalidScope;
        return Err(OAuthError::new(code, "scope exceeds the client's"));
    }
    let resource = authorized_resource(&client, &params, state.inner().allow_loopback_resources)?;

    let device_code = random_handle()?;
    let mut request = DeviceRequest {
        realm: realm.to_owned(),
        client_id: client.client_id.as_str().to_owned(),
        user_code: new_user_code()?,
        scope: scope.to_owned(),
        resource: resource.map(|uri| uri.as_str().to_owned()),
        expires_at: now + DEVICE_TTL,
    };
    let (store, key) = (
        &state.inner().device_requests,
        sha256(device_code.as_bytes()),
    );
    // One in 25 billion codes per code outstanding is taken: once more is enough.
    match store.open(key, request.clone(), now).await {
        Err(RequestStoreError::Conflict) => {
            request.user_code = new_user_code()?;
            store.open(key, request.clone(), now).await?;
        }
        // A code that was not stored is not handed out.
        opened => opened?,
    }
    let user_code = request.user_code;
    let separator = if page.contains('?') { '&' } else { '?' };
    Ok(json!({
        "device_code": device_code,
        "user_code": user_code,
        "verification_uri": page,
        "verification_uri_complete": format!("{page}{separator}user_code={user_code}"),
        "expires_in": DEVICE_TTL.whole_seconds(),
        "interval": POLL_INTERVAL.whole_seconds(),
    }))
}

/// The `device_code` grant: one poll.
pub(crate) async fn redeem_device_code(
    state: &OidcState,
    realm: &str,
    params: &Params,
    proven: Option<&str>,
    now: OffsetDateTime,
) -> Result<TokenResponse, OAuthError> {
    device_page(state)?;
    let client_id = params.require("client_id")?;
    let code = sha256(params.require("device_code")?.as_bytes());
    let mut tx = begin_realm_tx(state.pool(), realm).await?;
    let client = load_client(&mut tx, client_id)
        .await?
        .ok_or(OAuthError::invalid_client())?;
    let polled = state
        .inner()
        .device_requests
        .poll(realm, client_id, code, now);
    let refused = |code, why| Err(OAuthError::new(code, why));
    let (request, session) = match polled.await? {
        DevicePoll::Approved(approved) => *approved,
        DevicePoll::Pending => return refused(ErrorCode::AuthorizationPending, "no answer yet"),
        DevicePoll::SlowDown => return refused(ErrorCode::PollingTooFast, "poll less often"),
        DevicePoll::Denied => return refused(ErrorCode::AccessDenied, "the user refused"),
        DevicePoll::Expired => return refused(ErrorCode::ExpiredToken, "the code has expired"),
        DevicePoll::Unknown => return Err(OAuthError::invalid_grant()),
    };
    let subject = load_active_subject(&mut tx, session.subject_id).await?;
    let loopback = state.inner().allow_loopback_resources;
    let bound = request.resource.map(|uri| parse_resource(&uri, loopback));
    let bound = bound.transpose()?;
    let grant = CodeGrant {
        client_id: request.client_id,
        redirect_uri: String::new(),
        code_challenge: String::new(),
        sub: session.subject_id,
        session_version: session.session_version,
        family_id: Uuid::now_v7(),
        scope: parse_scope(&request.scope).ok_or(OAuthError::server_error())?,
        nonce: None,
        auth_time: session.auth_time,
        acr: session.acr,
        amr: session.amr,
        sid: Some(session.session_id),
        locale: subject.ok_or(OAuthError::invalid_grant())?.locale,
        resource: granted_resource(&client, params, bound.as_ref(), loopback)?,
        dpop_jkt: None,
    };
    issue_for_code(state, realm, tx, "device_code", &grant, proven, now).await
}

impl OidcState {
    /// The device request that waits for an answer under the code a user typed, for the
    /// host's page to show. `None` for a code that is wrong, expired or answered.
    ///
    /// # Errors
    /// Unknown realm, the device flow is off, or the store failed.
    pub async fn device_request(
        &self,
        realm: &str,
        user_code: &str,
        now: OffsetDateTime,
    ) -> Result<Option<DeviceRequest>, OAuthError> {
        self.realm(realm)?;
        device_page(self)?;
        let Some(code) = normalize_user_code(user_code) else {
            return Ok(None);
        };
        Ok(self
            .inner()
            .device_requests
            .pending(realm, &code, now)
            .await?)
    }

    /// Records the signed-in user's answer to a device request. An approval passes the
    /// checks of `/authorize`: a live session on the current session version, a sign-in
    /// method the client takes, and the client's region policy. The client joins the
    /// session's `active_rp_clients`: store the session.
    ///
    /// # Errors
    /// `invalid_request` if no such request waits; `login_required`,
    /// `unmet_authentication_requirements` or `access_denied` if this user may not answer it.
    pub async fn decide_device(
        &self,
        realm: &str,
        user_code: &str,
        session: &mut BrowserSsoSession,
        approve: bool,
        now: OffsetDateTime,
    ) -> Result<(), OAuthError> {
        let nothing = || OAuthError::invalid_request("no device request waits under this code");
        let refused = |code| OAuthError::new(code, "the user may not approve this device");
        let request = self.device_request(realm, user_code, now).await?;
        let request = request.ok_or_else(nothing)?;
        if !session.is_live(realm, now) {
            return Err(refused(ErrorCode::LoginRequired));
        }
        let mut tx = begin_realm_tx(self.pool(), realm).await?;
        let client = load_client(&mut tx, &request.client_id)
            .await?
            .ok_or_else(nothing)?;
        let subject = load_active_subject(&mut tx, session.subject_id)
            .await?
            .filter(|subject| subject.session_version == session.session_version)
            .ok_or(refused(ErrorCode::LoginRequired))?;
        if approve {
            if !client.accepts(&session.amr) {
                return Err(refused(ErrorCode::UnmetAuthenticationRequirements));
            }
            if !region_admits(&mut tx, &client, &subject, session.subject_id, now).await? {
                return Err(refused(ErrorCode::AccessDenied));
            }
        }
        let (allow, deny) = (AuditOutcome::Allow, AuditOutcome::Deny);
        let event = Audit {
            event_type: "oauth.device",
            outcome: if approve { allow } else { deny },
            sub: Some(session.subject_id),
            auth_method: "session",
            ip_country: None,
            metadata: json!({"client_id": request.client_id, "scope": request.scope}),
        };
        // Recorded first: no approval takes effect without its audit event.
        audit(&mut tx, event).await?;
        tx.commit().await?;
        let approval = approve.then(|| session.clone());
        let decided =
            (self.inner().device_requests).decide(realm, &request.user_code, approval, now);
        if !decided.await? {
            return Err(nothing());
        }
        if approve {
            session.active_rp_clients.insert(request.client_id);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use sso_domain::RealmId;
    use time::{Duration, OffsetDateTime};
    use uuid::Uuid;

    use super::{
        BrowserSsoSession, DEVICE_TTL, DeviceAuthStore, DevicePoll, DeviceRequest,
        InMemoryRequestStore, PUSHED_TTL, PushedAuthRequestStore, PushedRequest,
        RequestStoreError as E, new_user_code, normalize_user_code,
    };

    const T0: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;
    const CODE: [u8; 32] = [7; 32];
    const USER_CODE: &str = "BCDF-GHJK";

    fn after(seconds: i64) -> OffsetDateTime {
        T0 + Duration::seconds(seconds)
    }

    #[tokio::test]
    async fn a_pushed_request_is_spent_once_by_its_client_and_a_full_realm_refuses() {
        let store = InMemoryRequestStore::new(2);
        let push = |uri: &str, realm: &str, at| {
            let request = PushedRequest {
                request_uri: uri.to_owned(),
                realm: realm.to_owned(),
                client_id: "app".to_owned(),
                params: Vec::new(),
                expires_at: after(at) + PUSHED_TTL,
            };
            store.push(request, after(at))
        };
        push("u1", "r", 0).await.unwrap();
        push("u2", "r", 0).await.unwrap();
        // Nothing is dropped to make room, and another realm has its own.
        assert_eq!(push("u3", "r", 89).await, Err(E::Unavailable));
        assert_eq!(push("u3", "s", 0).await, Ok(()));
        let get = async |realm, client, uri, spend, at| {
            let found = store.get(realm, client, uri, spend, after(at)).await;
            found.unwrap().is_some()
        };
        assert!(!get("s", "app", "u1", true, 0).await);
        assert!(!get("r", "thief", "u1", true, 0).await);
        assert!(!get("r", "app", "u1", true, 90).await);
        assert!(get("r", "app", "u1", false, 89).await);
        assert!(get("r", "app", "u1", true, 89).await);
        assert!(!get("r", "app", "u1", true, 89).await);
        assert_eq!(push("u4", "r", 90).await, Ok(()));
    }

    fn device() -> DeviceRequest {
        DeviceRequest {
            realm: "r".to_owned(),
            client_id: "tv".to_owned(),
            user_code: USER_CODE.to_owned(),
            scope: "openid".to_owned(),
            resource: None,
            expires_at: T0 + DEVICE_TTL,
        }
    }

    #[tokio::test]
    async fn polling_too_fast_slows_down_and_the_interval_keeps_growing() {
        let store = InMemoryRequestStore::new(1);
        store.open(CODE, device(), T0).await.unwrap();
        for (at, answer) in [
            (0, DevicePoll::Pending),
            (5, DevicePoll::Pending),
            (9, DevicePoll::SlowDown),
            // The interval is ten seconds now, then fifteen.
            (18, DevicePoll::SlowDown),
            (33, DevicePoll::Pending),
            (600, DevicePoll::Expired),
        ] {
            assert_eq!(store.poll("r", "tv", CODE, after(at)).await, Ok(answer));
        }
        for (realm, client) in [("r", "other"), ("s", "tv")] {
            let foreign = store.poll(realm, client, CODE, T0).await;
            assert_eq!(foreign, Ok(DevicePoll::Unknown));
        }
        let full = store.open([8; 32], device(), after(659)).await;
        assert_eq!(full, Err(E::Unavailable));
        assert_eq!(store.open([8; 32], device(), after(660)).await, Ok(()));
    }

    #[tokio::test]
    async fn an_answer_is_taken_once_and_handed_out_once() {
        let approval = || BrowserSsoSession {
            session_id: "sid-1".to_owned(),
            realm_id: RealmId::new("r").unwrap(),
            subject_id: Uuid::from_u128(1),
            session_version: 1,
            amr: Vec::new(),
            acr: None,
            auth_time: T0,
            expires_at: after(900),
            active_rp_clients: [].into(),
        };
        let store = InMemoryRequestStore::new(9);
        let poll = |at| store.poll("r", "tv", CODE, after(at));
        let decide = |approval, at| store.decide("r", USER_CODE, approval, after(at));
        store.open(CODE, device(), T0).await.unwrap();
        assert_eq!(store.open([8; 32], device(), T0).await, Err(E::Conflict));
        assert_eq!(store.pending("r", USER_CODE, T0).await, Ok(Some(device())));
        assert_eq!(store.pending("s", USER_CODE, T0).await, Ok(None));
        assert_eq!(decide(Some(approval()), 600).await, Ok(false));
        assert_eq!(decide(Some(approval()), 2).await, Ok(true));
        assert_eq!(decide(None, 3).await, Ok(false));
        assert_eq!(store.pending("r", USER_CODE, T0).await, Ok(None));
        let approved = DevicePoll::Approved(Box::new((device(), approval())));
        assert_eq!(poll(4).await, Ok(approved));
        assert_eq!(poll(10).await, Ok(DevicePoll::Unknown));

        store.open(CODE, device(), T0).await.unwrap();
        assert_eq!(decide(None, 1).await, Ok(true));
        assert_eq!(poll(2).await, Ok(DevicePoll::Denied));
        assert_eq!(poll(8).await, Ok(DevicePoll::Unknown));
    }

    #[test]
    fn user_codes_are_eight_safe_letters_and_forgiving_to_type() {
        for _ in 0..200 {
            let code = new_user_code().unwrap();
            assert_eq!((code.len(), code.find('-')), (9, Some(4)), "{code}");
            assert_eq!(normalize_user_code(&code), Some(code));
        }
        for typed in ["bcdfghjk", "bcdf ghjk", " BCDF-GHJK ", "b-c-d-f-g-h-j-k"] {
            assert_eq!(normalize_user_code(typed).as_deref(), Some(USER_CODE));
        }
        for bad in "|BCDF-GHJ|BCDF-GHJKL|ACDF-GHJK|BCDF_GHJK|ßCDFGHJK".split('|') {
            assert_eq!(normalize_user_code(bad), None, "{bad}");
        }
    }
}
