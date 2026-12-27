//! `OpenID` Shared Signals Framework (SSF) 1.0 push transmitter and CAEP 1.0 events.
//!
//! - **Token**: a security event token (SET, RFC 8417) is a JWT with `typ: secevent+jwt` whose
//!   subject is `sub_id`. SSF forbids `exp` and `sub`, so that no SET is taken for a login.
//! - **What is sent**: closed vocabularies, UUIDs and identifiers that pass [`is_opaque`].
//!   The free-text members of CAEP (`reason_admin`, `reason_user`, `friendly_name`) and the
//!   X.509 names do not exist here.
//! - **Where it goes**: through the guard and the [`WebhookTransport`] of the audit webhook.
//! - **Receiving**: [`verify_set`] checks a SET of another issuer and returns the typed event.
//!
//! Streams live in memory and events of a paused stream are not queued: persisting both is up
//! to the process that serves.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sso_crypto::hash::sha256;
use sso_crypto::{CryptoError, SecretBytes, SigningKey, VerifyingKey};
use sso_domain::RealmId;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::snapshot::hex;
use crate::webhook::{MIN_SECRET_BYTES, signature};
use crate::{DeliveryOutcome, WebhookDispatcher, WebhookEndpoint, WebhookError, WebhookTransport};

mod jws;
#[cfg(test)]
mod tests;

/// Largest compact SET that is signed or verified.
pub const MAX_SET_BYTES: usize = 64 * 1024;
/// How far in the future the `iat` of a received SET may be.
const CLOCK_SKEW_SECS: i64 = 60;

/// The claims a token-claims-change event may announce: authentication context and
/// authorization labels. Profile claims (`email`, `name`, `phone_number`, ...) are personal.
const SHAREABLE_CLAIMS: &str = "acr amr auth_time entitlements groups permissions role roles scope";

/// Why a SET was not built, sent or accepted. No variant carries a value of the token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SsfError {
    #[error("invalid SSF configuration: {0}")]
    InvalidConfig(&'static str),
    /// An outgoing value may be personal data or a secret, or says nothing.
    #[error("refused to put {0} in a security event token: not an opaque value")]
    NotShareable(&'static str),
    #[error("the realm or the stream is not the one this was made for")]
    StreamMismatch,
    #[error("the stream id is already in use")]
    DuplicateStream,
    #[error("no such stream")]
    UnknownStream,
    #[error("the stream is not enabled: {0:?}")]
    StreamNotEnabled(StreamStatus),
    #[error("the stream does not carry this event type")]
    NotSubscribed,
    #[error("the security event token is too large")]
    TooLarge,
    /// The push destination was refused, or its signing secret is too short.
    #[error(transparent)]
    Endpoint(#[from] WebhookError),
    /// The token is malformed or not signed by a trusted key, or signing failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("the token is not typed as a security event token")]
    WrongType,
    /// `iat` is further back than the replay window, or in the future.
    #[error("the security event token was not issued within the accepted window")]
    OutsideWindow,
    /// The event type is not one of [`EventType`], or there is not exactly one event.
    #[error("unsupported security event")]
    UnsupportedEvent,
    /// `sub_id` is not one of the [`Subject`] formats.
    #[error("unsupported subject identifier")]
    UnsupportedSubject,
    /// This SET was accepted before. RFC 8935 has the receiver answer `202` again.
    #[error("the security event token was already received")]
    Replayed,
    /// The receiver should answer `503`, so that the transmitter tries again.
    #[error("the replay cache is full")]
    ReplayCacheFull,
}

/// Whether `text` has the shape of an opaque identifier or label.
///
/// E-mail addresses, spaces, IP addresses, phone numbers (7 to 15 digits with or without
/// separators) and JWTs are not. It recognises shapes, not meaning: callers pass generated
/// identifiers, never a username or a session cookie.
fn is_opaque(text: &str) -> bool {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"-._:|/".contains(&b);
    let digits = text.bytes().filter(u8::is_ascii_digit).count();
    let numeric = !text.contains(|c: char| !(c.is_ascii_digit() || c == '-' || c == '.'));
    (1..=255).contains(&text.len())
        && text.bytes().all(allowed)
        && text.parse::<IpAddr>().is_err()
        && !(numeric && (7..=15).contains(&digits))
        && !text.starts_with("eyJ")
}

/// An `https://` URL with a host and without credentials, query or fragment.
fn require_https(what: &'static str, url: &str) -> Result<(), SsfError> {
    let plain = |b: u8| b.is_ascii_graphic() && !b"@?#\"\\".contains(&b);
    let valid = |rest: &str| !rest.is_empty() && !rest.starts_with('/') && rest.bytes().all(plain);
    let refused = SsfError::InvalidConfig(what);
    let https = url.strip_prefix("https://").is_some_and(valid);
    https.then_some(()).ok_or(refused)
}

/// The principal an event is about, as in `sub_id`: an RFC 9493 subject identifier, or the SSF
/// complex subject that names a session. `Debug` hides the identifiers.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case")]
pub enum Subject {
    /// `iss_sub`: a user as `iss` names them in `sub`.
    IssSub { iss: String, sub: String },
    /// `opaque`: an identifier both sides already share.
    Opaque { id: String },
    /// One session. RFC 9493 has no session format, so this is `complex` with the members SSF
    /// defines. [`Self::session`] builds it.
    #[serde(rename = "complex")]
    Session {
        /// The public session id (`sid`) as an `opaque` subject, never the session secret.
        session: Box<Self>,
        /// The user the session belongs to.
        #[serde(skip_serializing_if = "Option::is_none")]
        user: Option<Box<Self>>,
    },
}

impl fmt::Debug for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Subject([REDACTED])")
    }
}

impl Subject {
    /// The session with this public id, and its user if the receiver knows them.
    #[must_use]
    pub fn session(id: &str, user: Option<Self>) -> Self {
        Self::Session {
            session: Box::new(Self::Opaque { id: id.to_owned() }),
            user: user.map(Box::new),
        }
    }

    /// Whether every identifier is `valid`, and a session `opaque` and its user `iss_sub`.
    fn check(&self, valid: fn(&str) -> bool) -> bool {
        match self {
            Self::IssSub { iss, sub } => valid(iss) && valid(sub),
            Self::Opaque { id } => valid(id),
            Self::Session { session, user } => {
                let is_user = |user: &Self| matches!(user, Self::IssSub { .. });
                matches!(**session, Self::Opaque { .. })
                    && session.check(valid)
                    && user.iter().all(|user| is_user(user) && user.check(valid))
            }
        }
    }
}

/// The CAEP event types this module sends and receives, and the SSF verification event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EventType {
    SessionRevoked,
    CredentialChange,
    AssuranceLevelChange,
    TokenClaimsChange,
    /// Every stream carries it, subscribed or not.
    Verification,
}

impl EventType {
    /// The event type URI, the key in the `events` claim.
    #[must_use]
    pub fn uri(self) -> String {
        let (profile, name) = match self {
            Self::SessionRevoked => ("caep", "session-revoked"),
            Self::CredentialChange => ("caep", "credential-change"),
            Self::AssuranceLevelChange => ("caep", "assurance-level-change"),
            Self::TokenClaimsChange => ("caep", "token-claims-change"),
            Self::Verification => ("ssf", "verification"),
        };
        format!("https://schemas.openid.net/secevent/{profile}/event-type/{name}")
    }
}

/// CAEP `credential_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialType {
    Password,
    Pin,
    X509,
    Fido2Platform,
    Fido2Roaming,
    FidoU2f,
    VerifiableCredential,
    PhoneVoice,
    PhoneSms,
    App,
    /// A type this version does not know. Only ever received.
    #[serde(other, skip_serializing)]
    Other,
}

/// CAEP `change_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CredentialChangeType {
    Create,
    Revoke,
    Update,
    Delete,
}

/// CAEP `change_direction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AssuranceDirection {
    Increase,
    Decrease,
}

/// CAEP `initiating_entity`: who caused the event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InitiatingEntity {
    Admin,
    User,
    Policy,
    System,
}

/// An event and its type-specific members, in the form of the `events` claim: one member
/// named by the event type URI. `Debug` prints the type only.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub enum SsfEvent {
    /// The credential of the subject changed.
    #[serde(rename = "https://schemas.openid.net/secevent/caep/event-type/credential-change")]
    CredentialChange {
        credential_type: CredentialType,
        change_type: CredentialChangeType,
        /// Authenticator model of a FIDO2 credential.
        #[serde(skip_serializing_if = "Option::is_none")]
        fido2_aaguid: Option<Uuid>,
    },
    /// The session was authenticated more, or less, strongly than before.
    #[serde(rename = "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change")]
    AssuranceLevelChange {
        /// Vocabulary of the levels: `NIST-AAL`, `RFC8176`, ... or an agreed alias.
        namespace: String,
        current_level: String,
        /// Level before, if known.
        #[serde(skip_serializing_if = "Option::is_none")]
        previous_level: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        change_direction: Option<AssuranceDirection>,
    },
    /// Claims in tokens already issued to the subject are out of date.
    #[serde(rename = "https://schemas.openid.net/secevent/caep/event-type/token-claims-change")]
    TokenClaimsChange { claims: BTreeMap<String, Value> },
    /// Proves that the stream works.
    #[serde(rename = "https://schemas.openid.net/secevent/ssf/event-type/verification")]
    Verification {
        /// Echo of the receiver's verification request.
        #[serde(skip_serializing_if = "Option::is_none")]
        state: Option<String>,
    },
    /// The session, or every session of the subject, is over.
    #[serde(rename = "https://schemas.openid.net/secevent/caep/event-type/session-revoked")]
    SessionRevoked {},
}

impl fmt::Debug for SsfEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SsfEvent({:?})", self.event_type())
    }
}

impl SsfEvent {
    #[must_use]
    pub const fn event_type(&self) -> EventType {
        match self {
            Self::SessionRevoked {} => EventType::SessionRevoked,
            Self::CredentialChange { .. } => EventType::CredentialChange,
            Self::AssuranceLevelChange { .. } => EventType::AssuranceLevelChange,
            Self::TokenClaimsChange { .. } => EventType::TokenClaimsChange,
            Self::Verification { .. } => EventType::Verification,
        }
    }

    /// Whether an outgoing event says something, in closed vocabulary and labels only.
    fn is_shareable(&self) -> bool {
        let label = |item: &Value| item.as_str().is_some_and(is_opaque);
        let claim = |(name, value): (&String, &Value)| {
            SHAREABLE_CLAIMS.split(' ').any(|known| known == name)
                && match (name.as_str(), value) {
                    ("auth_time", at) => at.is_i64(),
                    (_, Value::String(text)) => text.split(' ').all(is_opaque),
                    (_, Value::Array(items)) => items.iter().all(label),
                    _ => false,
                }
        };
        match self {
            Self::SessionRevoked {} => true,
            Self::CredentialChange {
                credential_type, ..
            } => *credential_type != CredentialType::Other,
            Self::AssuranceLevelChange {
                namespace,
                current_level,
                previous_level,
                ..
            } => {
                let mut labels = [namespace, current_level].into_iter().chain(previous_level);
                labels.all(|label| is_opaque(label))
            }
            Self::TokenClaimsChange { claims } => !claims.is_empty() && claims.iter().all(claim),
            // The receiver chose `state` and gets back what it sent.
            Self::Verification { state } => state.as_ref().is_none_or(|state| state.len() <= 1024),
        }
    }
}

/// The members any CAEP event may have.
#[derive(Deserialize)]
struct EventContext {
    event_timestamp: Option<i64>,
    initiating_entity: Option<InitiatingEntity>,
}

/// Signs the SETs of one realm.
#[derive(Debug)]
pub struct SetSigner {
    realm: RealmId,
    issuer: String,
    key: SigningKey,
}

impl SetSigner {
    /// `issuer` is that of the realm's SSF metadata, whose JWKS must have the public `key`.
    ///
    /// # Errors
    /// [`SsfError::InvalidConfig`] if `issuer` is not a plain `https` URL.
    pub fn new(realm: RealmId, issuer: &str, key: SigningKey) -> Result<Self, SsfError> {
        require_https("the issuer must be an https URL", issuer)?;
        let issuer = issuer.to_owned();
        Ok(Self { realm, issuer, key })
    }
}

/// What a SET says. The optional parts are set on the fields.
#[derive(Debug, Clone)]
pub struct SetBuilder {
    pub subject: Subject,
    pub event: SsfEvent,
    /// The same for every SET that has the same underlying cause.
    pub txn: Option<Uuid>,
    /// When it happened, as opposed to when the SET is issued.
    pub occurred_at: Option<OffsetDateTime>,
    pub initiated_by: Option<InitiatingEntity>,
}

impl SetBuilder {
    /// A SET without the optional parts.
    #[must_use]
    pub const fn new(subject: Subject, event: SsfEvent) -> Self {
        Self {
            subject,
            event,
            txn: None,
            occurred_at: None,
            initiated_by: None,
        }
    }

    /// The verification event of the stream it is signed for. `state` is what the receiver
    /// sent with its request, `None` if the transmitter verifies on its own.
    #[must_use]
    pub const fn verification(state: Option<String>) -> Self {
        // `sign` puts the stream in place of the subject.
        let stream = Subject::Opaque { id: String::new() };
        Self::new(stream, SsfEvent::Verification { state })
    }

    /// Signs the SET for `stream`, issued at `now` with a fresh `jti`.
    ///
    /// # Errors
    /// [`SsfError::StreamMismatch`], [`SsfError::NotSubscribed`]; [`SsfError::NotShareable`];
    /// [`SsfError::TooLarge`]; [`SsfError::Crypto`] if signing fails.
    pub fn sign(
        &self,
        signer: &SetSigner,
        stream: &SsfStreamConfig,
        now: OffsetDateTime,
    ) -> Result<SignedSet, SsfError> {
        if signer.realm != stream.realm {
            return Err(SsfError::StreamMismatch);
        }
        let event_type = self.event.event_type();
        if !stream.carries(event_type) {
            return Err(SsfError::NotSubscribed);
        }
        if !self.event.is_shareable() {
            return Err(SsfError::NotShareable("the event"));
        }
        let failed = |_| CryptoError::OperationFailed;
        let mut events = serde_json::to_value(&self.event).map_err(failed)?;
        let sub_id = if event_type == EventType::Verification {
            json!({"format": "opaque", "id": stream.stream_id})
        } else {
            if !self.subject.check(is_opaque) {
                return Err(SsfError::NotShareable("the subject"));
            }
            let payload = &mut events[&event_type.uri()];
            if let Some(at) = self.occurred_at {
                payload["event_timestamp"] = at.unix_timestamp().into();
            }
            if let Some(entity) = self.initiated_by {
                payload["initiating_entity"] = json!(entity);
            }
            json!(self.subject)
        };
        let jti = Uuid::now_v7();
        let mut claims = json!({
            "iss": signer.issuer,
            "aud": stream.audience,
            "iat": now.unix_timestamp(),
            "jti": jti,
            "sub_id": sub_id,
            "events": events,
        });
        if let Some(txn) = self.txn {
            claims["txn"] = json!(txn);
        }
        let token = jws::sign(&signer.key, &claims)?;
        if token.len() > MAX_SET_BYTES {
            return Err(SsfError::TooLarge);
        }
        Ok(SignedSet {
            realm: stream.realm.clone(),
            stream_id: stream.stream_id.clone(),
            generation: stream.generation,
            audience: stream.audience.clone(),
            jti,
            event_type,
            token,
        })
    }
}

/// A signed SET for one configuration of one stream. Keep it to send the same SET again
/// later: it is refused by a stream that has taken the place of the one it was signed for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSet {
    realm: RealmId,
    stream_id: String,
    generation: u64,
    audience: String,
    jti: Uuid,
    event_type: EventType,
    token: String,
}

impl SignedSet {
    #[must_use]
    pub const fn jti(&self) -> Uuid {
        self.jti
    }

    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }
}

/// The document at `/.well-known/ssf-configuration` (SSF 1.0 §7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SsfTransmitterMetadata {
    spec_version: &'static str,
    issuer: String,
    jwks_uri: String,
    delivery_methods_supported: [&'static str; 1],
    #[serde(skip_serializing_if = "Option::is_none")]
    configuration_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verification_endpoint: Option<String>,
}

impl SsfTransmitterMetadata {
    /// Metadata of a transmitter that signs as `issuer` and delivers by push.
    ///
    /// # Errors
    /// [`SsfError::InvalidConfig`] if one of them is not a plain `https` URL.
    pub fn new(
        issuer: &str,
        jwks_uri: &str,
        configuration_endpoint: &str,
        verification_endpoint: &str,
    ) -> Result<Self, SsfError> {
        for url in [configuration_endpoint, verification_endpoint] {
            require_https("metadata URLs must be plain https URLs", url)?;
        }
        Ok(Self {
            configuration_endpoint: Some(configuration_endpoint.to_owned()),
            verification_endpoint: Some(verification_endpoint.to_owned()),
            ..Self::without_management(issuer, jwks_uri)?
        })
    }

    /// Metadata of a transmitter whose streams its operator configures: it names no endpoint
    /// a receiver could manage or verify a stream at.
    ///
    /// # Errors
    /// As [`Self::new`].
    pub fn without_management(issuer: &str, jwks_uri: &str) -> Result<Self, SsfError> {
        for url in [issuer, jwks_uri] {
            require_https("metadata URLs must be plain https URLs", url)?;
        }
        Ok(Self {
            spec_version: "1_0",
            issuer: issuer.to_owned(),
            jwks_uri: jwks_uri.to_owned(),
            delivery_methods_supported: ["urn:ietf:rfc:8935"],
            configuration_endpoint: None,
            verification_endpoint: None,
        })
    }

    /// Path to serve the document at. The path of the issuer goes behind the well-known part.
    #[must_use]
    pub fn well_known_path(&self) -> String {
        let after_scheme = &self.issuer["https://".len()..];
        let path = after_scheme.find('/').map_or("", |at| &after_scheme[at..]);
        let path = path.trim_end_matches('/');
        format!("/.well-known/ssf-configuration{path}")
    }
}

const SIGNATURE: &str = "X-RustSSO-Signature";

/// How a push request authenticates, besides the signed SET. `Debug` hides the secret.
#[derive(Debug)]
pub enum PushAuth {
    /// The signed SET is enough.
    None,
    /// `Authorization: Bearer <token>`, a token the receiver issued.
    Bearer(SecretBytes),
    /// `X-RustSSO-Signature`, the HMAC of the audit webhook; at least 32 bytes.
    HmacSignature(SecretBytes),
}

/// Where a stream is pushed to. `Debug` hides the path and the secret.
#[derive(Debug)]
pub struct SsfPushEndpoint {
    endpoint: WebhookEndpoint,
    auth_header: Option<&'static str>,
}

impl SsfPushEndpoint {
    /// A production endpoint, held to the rules of [`crate::WebhookEndpoint::new`].
    ///
    /// # Errors
    /// [`SsfError::Endpoint`] if the URL is not allowed or the HMAC secret is short,
    /// [`SsfError::InvalidConfig`] if the bearer token does not fit a header.
    pub fn new(url: &str, auth: PushAuth) -> Result<Self, SsfError> {
        Self::parse(url, auth, false)
    }

    /// A test endpoint: plain HTTP allowed, loopback addresses only. Never for production.
    ///
    /// # Errors
    /// As [`Self::new`].
    pub fn loopback_test(url: &str, auth: PushAuth) -> Result<Self, SsfError> {
        Self::parse(url, auth, true)
    }

    fn parse(url: &str, auth: PushAuth, loopback_test: bool) -> Result<Self, SsfError> {
        let (auth_header, secret, min_secret) = match auth {
            PushAuth::None => (None, SecretBytes::new(Vec::new()), 0),
            PushAuth::Bearer(token) => {
                // RFC 6750 `b64token`; in particular no line break.
                let allowed = |b: &u8| b.is_ascii_alphanumeric() || b"-._~+/=".contains(b);
                if token.expose().is_empty() || !token.expose().iter().all(allowed) {
                    return Err(SsfError::InvalidConfig("the bearer token is malformed"));
                }
                (Some("Authorization"), token, 0)
            }
            PushAuth::HmacSignature(secret) => (Some(SIGNATURE), secret, MIN_SECRET_BYTES),
        };
        Ok(Self {
            endpoint: WebhookEndpoint::parse(url, secret, loopback_test, min_secret)?,
            auth_header,
        })
    }
}

/// Whether a stream transmits (SSF 1.0 §8.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamStatus {
    /// Events are sent.
    Enabled,
    /// Nothing is sent; the caller may hold events and send them later.
    Paused,
    /// Nothing is sent and nothing is held.
    Disabled,
}

/// Numbers the stream configurations this process has made, in order.
static GENERATIONS: AtomicU64 = AtomicU64::new(0);

/// One receiver's push stream in one realm.
#[derive(Debug)]
pub struct SsfStreamConfig {
    realm: RealmId,
    stream_id: String,
    /// No other configuration has it, not even one of the same realm and id.
    generation: u64,
    endpoint: SsfPushEndpoint,
    audience: String,
    events: BTreeSet<EventType>,
    status: StreamStatus,
}

impl SsfStreamConfig {
    /// An enabled stream that carries `events` and the verification event.
    ///
    /// # Errors
    /// [`SsfError::NotShareable`] for a stream id that is not opaque (it is sent as a subject);
    /// [`SsfError::InvalidConfig`] for a blank audience or without any CAEP event type.
    pub fn new(
        realm: RealmId,
        stream_id: &str,
        endpoint: SsfPushEndpoint,
        audience: &str,
        events: impl IntoIterator<Item = EventType>,
    ) -> Result<Self, SsfError> {
        if !is_opaque(stream_id) {
            return Err(SsfError::NotShareable("the stream id"));
        }
        if audience.is_empty() || !audience.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(SsfError::InvalidConfig("the audience is malformed"));
        }
        let mut events: BTreeSet<EventType> = events.into_iter().collect();
        events.remove(&EventType::Verification);
        if events.is_empty() {
            return Err(SsfError::InvalidConfig("the stream carries no event type"));
        }
        Ok(Self {
            realm,
            stream_id: stream_id.to_owned(),
            generation: GENERATIONS.fetch_add(1, Ordering::Relaxed),
            endpoint,
            audience: audience.to_owned(),
            events,
            status: StreamStatus::Enabled,
        })
    }

    /// The stream id, unique in the realm.
    #[must_use]
    pub fn stream_id(&self) -> &str {
        &self.stream_id
    }

    /// Whether the stream transmits.
    #[must_use]
    pub const fn status(&self) -> StreamStatus {
        self.status
    }

    /// Whether events of this type go over the stream.
    #[must_use]
    pub fn carries(&self, event_type: EventType) -> bool {
        event_type == EventType::Verification || self.events.contains(&event_type)
    }
}

/// The streams of one realm.
#[derive(Debug)]
pub struct SsfStreamManager {
    realm: RealmId,
    streams: BTreeMap<String, SsfStreamConfig>,
}

impl SsfStreamManager {
    /// A realm without streams.
    #[must_use]
    pub const fn new(realm: RealmId) -> Self {
        let streams = BTreeMap::new();
        Self { realm, streams }
    }

    /// Adds `stream`.
    ///
    /// # Errors
    /// [`SsfError::StreamMismatch`], [`SsfError::DuplicateStream`].
    pub fn add(&mut self, stream: SsfStreamConfig) -> Result<(), SsfError> {
        if stream.realm != self.realm {
            return Err(SsfError::StreamMismatch);
        }
        if self.streams.contains_key(&stream.stream_id) {
            return Err(SsfError::DuplicateStream);
        }
        self.streams.insert(stream.stream_id.clone(), stream);
        Ok(())
    }

    /// The stream with this id.
    #[must_use]
    pub fn get(&self, stream_id: &str) -> Option<&SsfStreamConfig> {
        self.streams.get(stream_id)
    }

    /// Changes whether a stream transmits.
    ///
    /// # Errors
    /// [`SsfError::UnknownStream`].
    pub fn set_status(&mut self, stream_id: &str, status: StreamStatus) -> Result<(), SsfError> {
        let stream = self.streams.get_mut(stream_id);
        stream.ok_or(SsfError::UnknownStream)?.status = status;
        Ok(())
    }

    /// Deletes a stream and returns it.
    pub fn remove(&mut self, stream_id: &str) -> Option<SsfStreamConfig> {
        self.streams.remove(stream_id)
    }

    /// The streams an event of this type concerns, by id. A disabled stream is left out; a
    /// paused one is not, so that the caller can hold the event for it.
    pub fn subscribers(&self, event_type: EventType) -> impl Iterator<Item = &SsfStreamConfig> {
        self.streams.values().filter(move |stream| {
            stream.status != StreamStatus::Disabled && stream.carries(event_type)
        })
    }
}

/// What became of one push. Nothing in it is random or timed: the same SET and the same
/// answers give the same receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SsfDeliveryReceipt {
    pub stream_id: String,
    /// `jti` of the SET.
    pub jti: Uuid,
    pub outcome: DeliveryOutcome,
    /// The last response status, if any attempt got one.
    pub status: Option<u16>,
    pub attempts: u32,
    /// SHA-256 of the compact SET.
    pub set_sha256: String,
}

/// Pushes SETs (RFC 8935) through `T`.
#[derive(Debug, Clone)]
pub struct SsfPushTransmitter<T> {
    dispatcher: WebhookDispatcher<T>,
}

impl<T: WebhookTransport> SsfPushTransmitter<T> {
    /// Uses the transport, the attempts and the backoff of `dispatcher`.
    pub const fn new(dispatcher: WebhookDispatcher<T>) -> Self {
        Self { dispatcher }
    }

    /// Posts `set` to the endpoint of `stream`. `now` is the time in the HMAC header.
    ///
    /// Only `202` is success. `429`, `5xx`, a timeout and a failed connection are retried
    /// while attempts remain; everything else, a redirect included, is final.
    ///
    /// # Errors
    /// [`SsfError::StreamMismatch`], [`SsfError::NotSubscribed`],
    /// [`SsfError::StreamNotEnabled`], or [`SsfError::Endpoint`] if the host resolves to an
    /// address that is not allowed. Nothing was sent then.
    pub async fn push(
        &self,
        stream: &SsfStreamConfig,
        set: &SignedSet,
        now: OffsetDateTime,
    ) -> Result<SsfDeliveryReceipt, SsfError> {
        // The same id may name another receiver by now: what waited for the last one is not
        // for this one.
        let signed_for = (&set.realm, &set.stream_id, set.generation, &set.audience);
        let current = (
            &stream.realm,
            &stream.stream_id,
            stream.generation,
            &stream.audience,
        );
        if signed_for != current {
            return Err(SsfError::StreamMismatch);
        }
        if !stream.carries(set.event_type) {
            return Err(SsfError::NotSubscribed);
        }
        if stream.status != StreamStatus::Enabled {
            return Err(SsfError::StreamNotEnabled(stream.status));
        }
        let body = set.token.as_bytes();
        let mut headers = vec![
            ("Content-Type", "application/secevent+jwt".to_owned()),
            ("Accept", "application/json".to_owned()),
            ("User-Agent", "rustsso-ssf/1".to_owned()),
        ];
        let target = &stream.endpoint;
        if let Some(name) = target.auth_header {
            let secret = target.endpoint.secret();
            let value = if name == SIGNATURE {
                signature(secret, now.unix_timestamp(), body)
            } else {
                format!("Bearer {}", String::from_utf8_lossy(secret.expose()))
            };
            headers.push((name, value));
        }
        let judge = |status| match status {
            202 => DeliveryOutcome::Accepted,
            429 | 500..=599 => DeliveryOutcome::Exhausted,
            _ => DeliveryOutcome::Rejected,
        };
        let (outcome, status, attempts) = self
            .dispatcher
            .post(&target.endpoint, &headers, body, judge)
            .await?;
        Ok(SsfDeliveryReceipt {
            stream_id: stream.stream_id.clone(),
            jti: set.jti,
            outcome,
            status,
            attempts,
            set_sha256: hex(&sha256(body)),
        })
    }
}

/// Remembers the SETs that were accepted, for as long as they could be accepted again.
///
/// A SET does not expire, so the cache also bounds its age: one issued longer than `window`
/// ago is refused, which is what allows forgetting its `jti`. The memory is of one process;
/// several instances behind one endpoint each keep their own.
#[derive(Debug)]
pub struct JtiReplayCache {
    window_secs: i64,
    capacity: usize,
    /// SHA-256 over issuer, audience and `jti`, to the last second it must be remembered.
    seen: Mutex<HashMap<[u8; 32], i64>>,
}

impl JtiReplayCache {
    /// Accepts SETs up to `window` old and remembers at most `capacity` of them.
    #[must_use]
    pub fn new(window: Duration, capacity: usize) -> Self {
        Self {
            window_secs: i64::try_from(window.as_secs()).unwrap_or(i64::MAX),
            capacity,
            seen: Mutex::new(HashMap::new()),
        }
    }

    fn in_window(&self, iat: i64, now: i64) -> bool {
        iat <= now.saturating_add(CLOCK_SKEW_SECS) && now <= iat.saturating_add(self.window_secs)
    }

    fn record(&self, id: [u8; 32], iat: i64, now: i64) -> Result<(), SsfError> {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if seen.contains_key(&id) {
            return Err(SsfError::Replayed);
        }
        if seen.len() >= self.capacity {
            seen.retain(|_, until| *until >= now);
        }
        if seen.len() >= self.capacity {
            return Err(SsfError::ReplayCacheFull);
        }
        seen.insert(id, iat.saturating_add(self.window_secs));
        Ok(())
    }
}

/// The plain claims of a received SET. Unknown ones are ignored, as SSF demands.
#[derive(Deserialize)]
struct SetClaims {
    iss: String,
    aud: Value,
    iat: i64,
    jti: String,
    txn: Option<String>,
    events: BTreeMap<String, Map<String, Value>>,
}

/// A SET that passed [`verify_set`].
#[derive(Debug, Clone, PartialEq)]
pub struct ReceivedSet {
    pub jti: String,
    pub issued_at: OffsetDateTime,
    pub txn: Option<String>,
    pub subject: Subject,
    pub event: SsfEvent,
    /// When it happened, if the transmitter said so.
    pub occurred_at: Option<OffsetDateTime>,
    pub initiated_by: Option<InitiatingEntity>,
}

/// Verifies a SET of another issuer and returns its event, once.
///
/// `keys` are the keys `issuer` publishes; the token only selects one by `kid`. `audience` is
/// the `aud` that issuer knows this receiver by. A SET is recorded only when every other
/// check passed, so a forged one can neither fill the cache nor block the real one.
///
/// # Errors
/// The [`SsfError`] of the first check that fails.
pub fn verify_set(
    token: &str,
    keys: &[VerifyingKey],
    (issuer, audience): (&str, &str),
    replay: &JtiReplayCache,
    now: OffsetDateTime,
) -> Result<ReceivedSet, SsfError> {
    if issuer.is_empty() || audience.is_empty() {
        return Err(SsfError::InvalidConfig("issuer and audience are required"));
    }
    if token.len() > MAX_SET_BYTES {
        return Err(SsfError::TooLarge);
    }
    let claims = jws::verify(token, keys)?;
    for name in ["exp", "sub"] {
        if claims.contains_key(name) {
            return Err(CryptoError::InvalidClaim(name).into());
        }
    }
    let part = |name: &str| claims.get(name).cloned().unwrap_or_default();
    let (sub_id, event) = (part("sub_id"), part("events"));
    let invalid = |name| SsfError::from(CryptoError::InvalidClaim(name));
    let claims: SetClaims =
        serde_json::from_value(Value::Object(claims)).map_err(|_| invalid("claims"))?;
    if claims.iss != issuer {
        return Err(CryptoError::InvalidIssuer.into());
    }
    if !match &claims.aud {
        Value::Array(all) => all.iter().any(|one| one == audience),
        one => one == audience,
    } {
        return Err(CryptoError::InvalidAudience.into());
    }
    if !replay.in_window(claims.iat, now.unix_timestamp()) {
        return Err(SsfError::OutsideWindow);
    }
    if claims.jti.is_empty() {
        return Err(invalid("jti"));
    }
    let subject = serde_json::from_value(sub_id).ok();
    let subject = subject
        .filter(|subject: &Subject| subject.check(|id| !id.is_empty()))
        .ok_or(SsfError::UnsupportedSubject)?;
    // Refuses an unknown event type, and more or less than one event.
    let event: SsfEvent = serde_json::from_value(event).map_err(|_| SsfError::UnsupportedEvent)?;
    if matches!(&event, SsfEvent::TokenClaimsChange { claims } if claims.is_empty()) {
        return Err(SsfError::UnsupportedEvent);
    }
    let payload = claims.events.into_values().next().unwrap_or_default();
    let context: EventContext =
        serde_json::from_value(payload.into()).map_err(|_| invalid("event context"))?;
    let time = |unix| OffsetDateTime::from_unix_timestamp(unix).map_err(|_| invalid("time"));
    let issued_at = time(claims.iat)?;
    let occurred_at = context.event_timestamp.map(time).transpose()?;
    let id = json!([issuer, audience, claims.jti]).to_string();
    replay.record(sha256(id.as_bytes()), claims.iat, now.unix_timestamp())?;
    Ok(ReceivedSet {
        jti: claims.jti,
        issued_at,
        txn: claims.txn,
        subject,
        event,
        occurred_at,
        initiated_by: context.initiating_entity,
    })
}
