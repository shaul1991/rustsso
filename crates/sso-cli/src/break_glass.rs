//! Offline break-glass recovery (`REQ-12`, `SEC-24`).
//!
//! Somebody writes a [`Challenge`]: who is to be recovered, in which realm, under which
//! incident, and until when (at most 15 minutes). Custodians, each holding one Ed25519 key
//! that never leaves their machine, sign it. [`invoke`] accepts the challenge when at least
//! the threshold (never fewer than two) of distinct custodians signed exactly that
//! challenge, it has not expired, and it was not used before (which a ledger only the
//! break-glass database role can write says); in the same database
//! transaction it then recovers the subject (active again, every session and refresh token
//! invalidated, recovery cooldowns lifted) and writes the `break_glass.invoked` audit event.
//! The [`Receipt`] exists only once all of that is committed.
//!
//! Whose signatures count is not the caller's choice: the custodians of a realm come from a
//! [`CustodianRegistry`], which for the CLI is the [`DeploymentRegistry`], a file at one
//! fixed path that only root can write. No single key, no file an operator brings along,
//! and nothing an AI agent holds, can authorise a recovery.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use sso_domain::REDACTED;
use sso_storage::{
    AuditOutcome, NewAuditEvent, RealmTx, StorageError, append_audit_event,
    begin_realm_all_tenants_tx,
};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Longest a challenge may be valid for.
pub const MAX_CHALLENGE_TTL: Duration = Duration::minutes(15);
/// Fewest custodian signatures that can ever authorise a break-glass.
pub const MIN_THRESHOLD: usize = 2;
/// Fewest custodians a realm must have.
pub const MIN_CUSTODIANS: usize = 3;
/// Where the custodians of a deployment are registered. Not configurable.
pub const DEPLOYMENT_REGISTRY_PATH: &str = "/etc/rustsso/break-glass/custodians.json";

const CHALLENGE_VERSION: u32 = 2;
const REGISTRY_VERSION: u32 = 1;
const SIGNING_DOMAIN: &str = "rustsso-break-glass-v2";
const MAX_REGISTRY_BYTES: u64 = 64 * 1024;
/// How long the recovery waits for a row somebody else holds before it gives up, whole.
const LOCK_TIMEOUT_MS: u32 = 5000;
/// How far ahead of the verifier's clock a challenge may claim to have been issued.
const CLOCK_SKEW: Duration = Duration::seconds(60);

/// Why a break-glass step was refused. No variant carries key material or caller input.
#[derive(Debug, thiserror::Error)]
pub enum BreakGlassError {
    #[error("invalid challenge: {0}")]
    InvalidChallenge(&'static str),
    #[error(
        "invalid incident reference: expected an identifier such as INC-2026-0001 \
         (3 to 64 of A-Z, 0-9, '-' and '_', starting with a letter)"
    )]
    InvalidIncidentRef,
    #[error("the incident reference given is not the one the custodians signed")]
    IncidentRefMismatch,
    #[error("the challenge has expired")]
    Expired,
    #[error("the challenge is not valid yet")]
    NotYetValid,
    #[error("invalid custodian registry: {0}")]
    InvalidTrustAnchors(&'static str),
    #[error("the custodian registry of this deployment cannot be used: {0}")]
    RegistryUnavailable(&'static str),
    #[error("no custodians are registered for the realm")]
    RealmNotRegistered,
    #[error("signature by an unknown custodian")]
    UnknownCustodian,
    #[error("the same custodian signed more than once")]
    DuplicateCustodian,
    #[error("a signature does not verify")]
    InvalidSignature,
    #[error("{got} custodian signature(s), {required} required")]
    InsufficientSignatures { got: usize, required: usize },
    #[error("the challenge was already used")]
    AlreadyUsed,
    #[error("the subject does not exist in the realm")]
    SubjectNotFound,
    #[error("invalid custodian key")]
    InvalidKey,
    #[error("the database connection must be made as rustsso_realm_admin")]
    RealmAdminRoleRequired,
    #[error(
        "the database role may not record a used challenge: it must be the break-glass role \
         of the deployment, a member of rustsso_realm_admin with INSERT on break_glass_consumed"
    )]
    LedgerRoleRequired,
    /// The transaction did not commit, so nothing was recovered or recorded.
    #[error("the recovery transaction failed; nothing was changed ({0})")]
    Database(String),
}

/// What a `sqlx` error may say on a terminal: its class, never its text, which can quote
/// connection parameters.
fn database_failure(err: &sqlx::Error) -> String {
    match err
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
    {
        Some(code) => format!("database error {code}"),
        None => "database unavailable".to_owned(),
    }
}

impl From<sqlx::Error> for BreakGlassError {
    fn from(err: sqlx::Error) -> Self {
        Self::Database(database_failure(&err))
    }
}

impl From<StorageError> for BreakGlassError {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::Database(err) => err.into(),
            StorageError::InvalidRealmId => Self::InvalidChallenge("realm is not a realm id"),
            StorageError::RealmAdminRoleRequired => Self::RealmAdminRoleRequired,
            _ => Self::Database("storage error".to_owned()),
        }
    }
}

/// The one thing a break-glass does; the `action` of its audit events.
pub const ACTION: &str = "admin_recovery";

/// Reference to the incident a break-glass is invoked under, e.g. `INC-2026-0001`.
///
/// `^[A-Z][A-Z0-9_-]{2,63}$` and nothing else: no spaces, no sentences, no line breaks. An
/// emergency is when people paste passwords and tokens into a "reason" field, and that text
/// would be signed, printed and written to an audit log that cannot be erased. The
/// explanation belongs in the incident record this refers to.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IncidentRef(String);

impl IncidentRef {
    /// # Errors
    ///
    /// [`BreakGlassError::InvalidIncidentRef`], which does not repeat the input.
    pub fn parse(value: &str) -> Result<Self, BreakGlassError> {
        let mut bytes = value.bytes();
        let ok = (3..=64).contains(&value.len())
            && bytes.next().is_some_and(|b| b.is_ascii_uppercase())
            && bytes
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if ok {
            Ok(Self(value.to_owned()))
        } else {
            Err(BreakGlassError::InvalidIncidentRef)
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for IncidentRef {
    type Error = BreakGlassError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<IncidentRef> for String {
    fn from(value: IncidentRef) -> Self {
        value.0
    }
}

impl fmt::Display for IncidentRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

// A validated identifier, so it may be shown.
impl fmt::Debug for IncidentRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IncidentRef({})", self.0)
    }
}

/// The statement the custodians sign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub version: u32,
    pub challenge_id: Uuid,
    pub realm: String,
    pub subject_sub: Uuid,
    pub incident_ref: IncidentRef,
    #[serde(with = "time::serde::timestamp")]
    pub issued_at: OffsetDateTime,
    #[serde(with = "time::serde::timestamp")]
    pub expires_at: OffsetDateTime,
}

fn is_realm_id(realm: &str) -> bool {
    let mut chars = realm.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        && realm.len() <= 63
}

impl Challenge {
    /// A new challenge valid from `now` for `ttl`.
    ///
    /// # Errors
    ///
    /// [`BreakGlassError::InvalidChallenge`] for a malformed realm or a lifetime outside of
    /// one second to [`MAX_CHALLENGE_TTL`].
    pub fn new(
        realm: &str,
        subject_sub: Uuid,
        incident_ref: IncidentRef,
        now: OffsetDateTime,
        ttl: Duration,
    ) -> Result<Self, BreakGlassError> {
        // Whole seconds, so that the JSON form and the signed form agree.
        let issued_at = now.replace_nanosecond(0).unwrap_or(now);
        let challenge = Self {
            version: CHALLENGE_VERSION,
            challenge_id: Uuid::new_v4(),
            realm: realm.to_owned(),
            subject_sub,
            incident_ref,
            issued_at,
            expires_at: issued_at + ttl,
        };
        challenge.check_shape()?;
        Ok(challenge)
    }

    /// Everything about a challenge that does not depend on the clock.
    fn check_shape(&self) -> Result<(), BreakGlassError> {
        if self.version != CHALLENGE_VERSION {
            return Err(BreakGlassError::InvalidChallenge("unsupported version"));
        }
        if !is_realm_id(&self.realm) {
            return Err(BreakGlassError::InvalidChallenge("realm is not a realm id"));
        }
        let ttl = self.expires_at - self.issued_at;
        if ttl < Duration::SECOND || ttl > MAX_CHALLENGE_TTL {
            return Err(BreakGlassError::InvalidChallenge(
                "the lifetime must be between one second and 15 minutes",
            ));
        }
        Ok(())
    }

    /// [`Self::check_shape`] and the validity window, as of `now`.
    fn check_at(&self, now: OffsetDateTime) -> Result<(), BreakGlassError> {
        self.check_shape()?;
        if self.issued_at > now + CLOCK_SKEW {
            return Err(BreakGlassError::NotYetValid);
        }
        if now >= self.expires_at {
            return Err(BreakGlassError::Expired);
        }
        Ok(())
    }

    /// The bytes a custodian signs: a domain tag and every field on its own line. No field
    /// can contain a line break (realm and incident reference are identifiers), so two
    /// different challenges never give the same bytes.
    #[must_use]
    pub fn signing_input(&self) -> Vec<u8> {
        format!(
            "{SIGNING_DOMAIN}\nversion={}\nchallenge_id={}\nrealm={}\nsubject_sub={}\n\
             action={ACTION}\nincident_ref={}\nissued_at={}\nexpires_at={}",
            self.version,
            self.challenge_id,
            self.realm,
            self.subject_sub,
            self.incident_ref,
            self.issued_at.unix_timestamp(),
            self.expires_at.unix_timestamp(),
        )
        .into_bytes()
    }
}

/// One custodian's signature over a challenge.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodianSignature {
    pub key_id: String,
    /// Base64 of the 64-byte Ed25519 signature.
    pub signature: String,
}

// Who signed, not the signature: a log line must not be enough to replay an authorisation
// that is still valid, and a `key_id` from a file somebody handed in is not printed raw.
impl fmt::Debug for CustodianSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key_id = if is_key_id(&self.key_id) {
            self.key_id.as_str()
        } else {
            REDACTED
        };
        f.debug_struct("CustodianSignature")
            .field("key_id", &key_id)
            .field("signature", &REDACTED)
            .finish()
    }
}

fn is_key_id(key_id: &str) -> bool {
    !key_id.is_empty()
        && key_id.len() <= 64
        && key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A custodian's private key. Never printed, and the PKCS#8 bytes it was read from are
/// zeroed by the caller's [`Zeroizing`] buffer.
pub struct CustodianKey(Ed25519KeyPair);

impl fmt::Debug for CustodianKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl CustodianKey {
    /// Reads an Ed25519 private key in PKCS#8, either DER or PEM (`BEGIN PRIVATE KEY`), as
    /// written by `openssl genpkey -algorithm ed25519`.
    ///
    /// # Errors
    ///
    /// [`BreakGlassError::InvalidKey`], which says nothing about the content.
    pub fn from_pkcs8(file: &Zeroizing<Vec<u8>>) -> Result<Self, BreakGlassError> {
        let der = match std::str::from_utf8(file) {
            Ok(text) if text.contains("-----BEGIN PRIVATE KEY-----") => {
                let body: Zeroizing<String> = Zeroizing::new(
                    text.lines()
                        .filter(|line| !line.starts_with("-----"))
                        .map(str::trim)
                        .collect(),
                );
                Zeroizing::new(
                    STANDARD
                        .decode(body.as_bytes())
                        .map_err(|_| BreakGlassError::InvalidKey)?,
                )
            }
            _ => file.clone(),
        };
        Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
            .map(Self)
            .map_err(|_| BreakGlassError::InvalidKey)
    }

    /// Base64 of the 32-byte public key, as it goes into the custodian registry.
    #[must_use]
    pub fn public_key(&self) -> String {
        STANDARD.encode(self.0.public_key().as_ref())
    }

    /// Signs `challenge` as custodian `key_id`, unless it is malformed or not valid at `now`.
    ///
    /// # Errors
    ///
    /// What [`Challenge`] validation refuses: a custodian does not sign a challenge that
    /// could not be invoked. [`BreakGlassError::InvalidTrustAnchors`] for a `key_id` that is
    /// not a short identifier.
    pub fn sign(
        &self,
        key_id: &str,
        challenge: &Challenge,
        now: OffsetDateTime,
    ) -> Result<CustodianSignature, BreakGlassError> {
        if !is_key_id(key_id) {
            return Err(BreakGlassError::InvalidTrustAnchors(
                "a key id is not a short identifier",
            ));
        }
        challenge.check_at(now)?;
        let signature = self.0.sign(&challenge.signing_input());
        Ok(CustodianSignature {
            key_id: key_id.to_owned(),
            signature: STANDARD.encode(signature.as_ref()),
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryFile {
    version: u32,
    realms: BTreeMap<String, RealmEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RealmEntry {
    threshold: usize,
    custodians: Vec<CustodianEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CustodianEntry {
    key_id: String,
    public_key: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    digest.as_ref().iter().fold(String::new(), |mut hex, byte| {
        use fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

/// The custodians of one realm whose signatures count, and how many of them are needed.
#[derive(Clone, PartialEq, Eq)]
pub struct TrustAnchors {
    threshold: usize,
    keys: BTreeMap<String, [u8; 32]>,
    registry_sha256: String,
}

// Ids and the threshold. Public keys are not secret, but no key of any kind is printed.
impl fmt::Debug for TrustAnchors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustAnchors")
            .field("threshold", &self.threshold)
            .field("key_ids", &self.keys.keys().collect::<Vec<_>>())
            .field("registry_sha256", &self.registry_sha256)
            .finish()
    }
}

impl TrustAnchors {
    fn from_entry(entry: RealmEntry, registry_sha256: &str) -> Result<Self, BreakGlassError> {
        let invalid = BreakGlassError::InvalidTrustAnchors;
        let mut keys = BTreeMap::new();
        let mut distinct = BTreeSet::new();
        for custodian in entry.custodians {
            if !is_key_id(&custodian.key_id) {
                return Err(invalid("a key id is not a short identifier"));
            }
            let public_key: [u8; 32] = STANDARD
                .decode(&custodian.public_key)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(invalid("a public key is not 32 bytes of base64"))?;
            // One person holding one key under two names must not count twice.
            if !distinct.insert(public_key) {
                return Err(invalid("a public key is listed twice"));
            }
            if keys.insert(custodian.key_id, public_key).is_some() {
                return Err(invalid("a key id is listed twice"));
            }
        }
        if keys.len() < MIN_CUSTODIANS {
            return Err(invalid("at least three custodians are required"));
        }
        if entry.threshold < MIN_THRESHOLD || entry.threshold > keys.len() {
            return Err(invalid(
                "the threshold must be at least 2 and at most the number of custodians",
            ));
        }
        Ok(Self {
            threshold: entry.threshold,
            keys,
            registry_sha256: registry_sha256.to_owned(),
        })
    }

    /// Signatures needed.
    #[must_use]
    pub fn threshold(&self) -> usize {
        self.threshold
    }

    /// SHA-256 of the registry these anchors come from; recorded in every audit event.
    #[must_use]
    pub fn registry_sha256(&self) -> &str {
        &self.registry_sha256
    }
}

/// The source of truth for whose signatures authorise a break-glass in a realm.
///
/// An implementation must be fixed by the deployment and out of reach of whoever invokes the
/// break-glass. The CLI uses [`DeploymentRegistry`] and offers no way to name another.
pub trait CustodianRegistry {
    /// The custodians of `realm`.
    ///
    /// # Errors
    ///
    /// [`BreakGlassError::RealmNotRegistered`] if the realm has none.
    fn custodians(&self, realm: &str) -> Result<&TrustAnchors, BreakGlassError>;
}

/// The custodian registry of a deployment: per realm, a threshold and the custodians' public
/// keys.
///
/// ```json
/// {"version": 1, "realms": {"admin": {"threshold": 2, "custodians": [
///     {"key_id": "alice", "public_key": "<base64 of 32 bytes>"}, ...]}}}
/// ```
///
/// [`DeploymentRegistry::load`] reads it from [`DEPLOYMENT_REGISTRY_PATH`] and from nowhere
/// else. Every realm needs at least three custodians and a threshold of at least two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentRegistry {
    realms: BTreeMap<String, TrustAnchors>,
    sha256: String,
}

impl DeploymentRegistry {
    /// Parses a registry document.
    ///
    /// # Errors
    ///
    /// [`BreakGlassError::InvalidTrustAnchors`] if any realm of it is not acceptable: one bad
    /// entry invalidates the file.
    pub fn parse(file: &[u8]) -> Result<Self, BreakGlassError> {
        let invalid = BreakGlassError::InvalidTrustAnchors;
        let parsed: RegistryFile =
            serde_json::from_slice(file).map_err(|_| invalid("not a custodian registry"))?;
        if parsed.version != REGISTRY_VERSION {
            return Err(invalid("unsupported version"));
        }
        let sha256 = sha256_hex(file);
        let mut realms = BTreeMap::new();
        for (realm, entry) in parsed.realms {
            if !is_realm_id(&realm) {
                return Err(invalid("a realm is not a realm id"));
            }
            realms.insert(realm, TrustAnchors::from_entry(entry, &sha256)?);
        }
        if realms.is_empty() {
            return Err(invalid("no realm is registered"));
        }
        Ok(Self { realms, sha256 })
    }

    /// Loads the registry of this deployment from [`DEPLOYMENT_REGISTRY_PATH`].
    ///
    /// The file, and every directory on the way to it from `/`, must be owned by root and
    /// writable by nobody else, and none of them may be a symbolic link: each is opened
    /// relative to its parent with `O_NOFOLLOW` and checked on the open handle, so what was
    /// checked is what is read. Whoever runs the CLI without being root therefore cannot
    /// substitute custodians. If the binary was built with `RUSTSSO_CUSTODIAN_REGISTRY_SHA256`
    /// set, the file must also have exactly that SHA-256.
    ///
    /// # Errors
    ///
    /// [`BreakGlassError::RegistryUnavailable`] or [`BreakGlassError::InvalidTrustAnchors`].
    pub fn load() -> Result<Self, BreakGlassError> {
        let components: Vec<&str> = DEPLOYMENT_REGISTRY_PATH
            .split('/')
            .filter(|component| !component.is_empty())
            .collect();
        Self::load_from(
            std::path::Path::new("/"),
            &components,
            0,
            option_env!("RUSTSSO_CUSTODIAN_REGISTRY_SHA256"),
        )
    }

    /// [`Self::load`] with its constants as parameters. Private: there is no public way to
    /// load a registry from a path of the caller's choosing.
    #[cfg(unix)]
    fn load_from(
        base: &std::path::Path,
        components: &[&str],
        owner_uid: u32,
        pinned_sha256: Option<&str>,
    ) -> Result<Self, BreakGlassError> {
        use std::fs::File;
        use std::io::Read as _;
        use std::os::unix::fs::MetadataExt as _;

        use rustix::fs::{Mode, OFlags, open, openat};

        let unavailable = BreakGlassError::RegistryUnavailable;
        // Owned by the expected user, and neither group nor others may write.
        let trusted = |file: &File, is_dir: bool| {
            file.metadata().is_ok_and(|meta| {
                meta.uid() == owner_uid
                    && meta.mode() & 0o022 == 0
                    && if is_dir {
                        meta.is_dir()
                    } else {
                        meta.is_file()
                    }
            })
        };
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let Some((file_name, dirs)) = components.split_last() else {
            return Err(unavailable("it is not configured"));
        };

        let mut dir = File::from(
            open(base, dir_flags, Mode::empty()).map_err(|_| unavailable("it does not exist"))?,
        );
        for name in dirs {
            if !trusted(&dir, true) {
                return Err(unavailable("a directory of its path is not root-only"));
            }
            dir = File::from(
                openat(&dir, *name, dir_flags, Mode::empty())
                    .map_err(|_| unavailable("it does not exist"))?,
            );
        }
        if !trusted(&dir, true) {
            return Err(unavailable("a directory of its path is not root-only"));
        }
        let file = File::from(
            openat(&dir, *file_name, file_flags, Mode::empty())
                .map_err(|_| unavailable("it does not exist"))?,
        );
        if !trusted(&file, false) {
            return Err(unavailable("the file is not a root-only regular file"));
        }
        let mut bytes = Vec::new();
        file.take(MAX_REGISTRY_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| unavailable("it cannot be read"))?;
        if bytes.len() as u64 > MAX_REGISTRY_BYTES {
            return Err(unavailable("the file is too large"));
        }
        let registry = Self::parse(&bytes)?;
        if pinned_sha256.is_some_and(|pin| !pin.eq_ignore_ascii_case(&registry.sha256)) {
            return Err(unavailable(
                "the file is not the one this build is pinned to",
            ));
        }
        Ok(registry)
    }

    #[cfg(not(unix))]
    fn load_from(
        _base: &std::path::Path,
        _components: &[&str],
        _owner_uid: u32,
        _pinned_sha256: Option<&str>,
    ) -> Result<Self, BreakGlassError> {
        Err(BreakGlassError::RegistryUnavailable(
            "this platform cannot verify who may write it",
        ))
    }

    /// SHA-256 of the registry file.
    #[must_use]
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

impl CustodianRegistry for DeploymentRegistry {
    fn custodians(&self, realm: &str) -> Result<&TrustAnchors, BreakGlassError> {
        self.realms
            .get(realm)
            .ok_or(BreakGlassError::RealmNotRegistered)
    }
}

/// A challenge that enough custodians signed, as of the instant it was verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorization {
    pub signer_key_ids: BTreeSet<String>,
    pub threshold: usize,
}

/// Verifies that `signatures` authorise `challenge` at `now`.
///
/// Every signature must be by a custodian in `anchors`, no custodian may appear twice, every
/// signature must verify, and there must be at least the threshold of them. One bad signature
/// refuses the whole set, however many good ones accompany it.
///
/// # Errors
///
/// The first [`BreakGlassError`] found.
pub fn verify(
    challenge: &Challenge,
    signatures: &[CustodianSignature],
    anchors: &TrustAnchors,
    now: OffsetDateTime,
) -> Result<Authorization, BreakGlassError> {
    challenge.check_at(now)?;

    let message = challenge.signing_input();
    let mut signers = BTreeSet::new();
    for signature in signatures {
        let public_key = anchors
            .keys
            .get(&signature.key_id)
            .ok_or(BreakGlassError::UnknownCustodian)?;
        if !signers.insert(signature.key_id.clone()) {
            return Err(BreakGlassError::DuplicateCustodian);
        }
        let bytes = STANDARD
            .decode(&signature.signature)
            .map_err(|_| BreakGlassError::InvalidSignature)?;
        UnparsedPublicKey::new(&ED25519, public_key)
            .verify(&message, &bytes)
            .map_err(|_| BreakGlassError::InvalidSignature)?;
    }
    let required = anchors.threshold.max(MIN_THRESHOLD);
    if signers.len() < required {
        return Err(BreakGlassError::InsufficientSignatures {
            got: signers.len(),
            required,
        });
    }
    Ok(Authorization {
        signer_key_ids: signers,
        threshold: required,
    })
}

/// What a committed break-glass did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Receipt {
    pub receipt_id: Uuid,
    pub challenge_id: Uuid,
    pub realm: String,
    pub subject_sub: Uuid,
    pub incident_ref: IncidentRef,
    pub signer_key_ids: BTreeSet<String>,
    #[serde(with = "time::serde::timestamp")]
    pub executed_at: OffsetDateTime,
    /// `subjects.status` before the recovery; it is `active` now.
    pub previous_status: String,
    /// The subject's new session version: every session issued before it is invalid.
    pub session_version: i64,
    pub revoked_refresh_families: u64,
    pub lifted_cooldowns: u64,
    /// The `break_glass.invoked` row in `audit_events` that records this recovery.
    pub audit_event_id: i64,
}

/// What the recovery changed, for the audit event and the receipt.
struct Recovery {
    previous_status: String,
    session_version: i64,
    revoked_refresh_families: u64,
    lifted_cooldowns: u64,
}

/// Verifies the challenge and, in the same transaction, recovers the subject and records it.
///
/// One transaction in the challenge's realm, serialised per challenge. `pool` must log in as
/// the break-glass role of the deployment: a member of `rustsso_realm_admin` that, unlike
/// `rustsso_app` and `rustsso_realm_admin` themselves, may insert into `break_glass_consumed`.
///
/// 1. [`verify`] at `clock_timestamp()` against the custodians `registry` names for the
///    realm: enough distinct custodians signed exactly this challenge and it has not expired.
/// 2. The subject row is locked (`FOR UPDATE`). The lock may have been waited for, so the
///    database clock is read again and the challenge must still be unexpired.
/// 3. Only the `challenge_id` is added to `break_glass_consumed`. Its primary key prevents
///    replay. Request-handling roles have no access to this ledger, and nothing they can
///    write, including the audit log, decides whether a challenge was used or is authorised.
/// 4. The recovery: the subject becomes `active`, its `session_version` is incremented, all
///    of its refresh token families are revoked, and its running recovery cooldowns end now.
/// 5. The `break_glass.invoked` audit event is written.
///
/// The receipt is returned only after the commit; if any step fails, none of it happened. A
/// refusal is recorded as `break_glass.denied` when the database allows it.
///
/// # Errors
///
/// [`BreakGlassError::IncidentRefMismatch`] unless `incident_ref` repeats the signed one;
/// what `registry` and [`verify`] refuse; [`BreakGlassError::RealmAdminRoleRequired`];
/// [`BreakGlassError::LedgerRoleRequired`]; [`BreakGlassError::SubjectNotFound`];
/// [`BreakGlassError::Expired`]; [`BreakGlassError::AlreadyUsed`];
/// [`BreakGlassError::Database`].
pub async fn invoke(
    pool: &PgPool,
    registry: &impl CustodianRegistry,
    challenge: &Challenge,
    signatures: &[CustodianSignature],
    incident_ref: &IncidentRef,
) -> Result<Receipt, BreakGlassError> {
    challenge.check_shape()?;
    if *incident_ref != challenge.incident_ref {
        return Err(BreakGlassError::IncidentRefMismatch);
    }
    let anchors = registry.custodians(&challenge.realm)?;
    let mut tx = begin_realm_all_tenants_tx(pool, &challenge.realm).await?;
    // SET takes no bind parameter; the value is a constant of this module.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SET LOCAL lock_timeout = '{LOCK_TIMEOUT_MS}'"
    )))
    .execute(&mut *tx)
    .await?;
    // The first eight bytes of a random id: two invocations of one challenge wait here.
    let lock_key = i64::from_be_bytes(
        challenge.challenge_id.as_bytes()[..8]
            .try_into()
            .unwrap_or_default(),
    );
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(lock_key)
        .execute(&mut *tx)
        .await?;
    // Without the ledger there is no telling a used challenge from a new one: refuse
    // before anything is looked at, rather than fail at the insert.
    let may_consume: bool =
        sqlx::query_scalar("SELECT has_table_privilege('break_glass_consumed', 'INSERT')")
            .fetch_one(&mut *tx)
            .await?;
    if !may_consume {
        return Err(BreakGlassError::LedgerRoleRequired);
    }
    let now: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await?;

    let judged = match verify(challenge, signatures, anchors, now) {
        Ok(authorization) => lock_and_consume(&mut tx, challenge)
            .await
            .map(|(previous_status, locked_at)| (authorization, previous_status, locked_at)),
        Err(err) => Err(err),
    };
    let (authorization, previous_status, executed_at) = match judged {
        Ok(judged) => judged,
        // A database failure is not a refusal to record: the transaction is rolled back.
        Err(err @ BreakGlassError::Database(_)) => return Err(err),
        Err(err) => return Err(record_denial(pool, tx, challenge, anchors, err).await),
    };

    let recovery = recover(&mut tx, challenge.subject_sub, previous_status).await?;
    let receipt_id = Uuid::new_v4();
    let signers: Vec<&str> = authorization
        .signer_key_ids
        .iter()
        .map(String::as_str)
        .collect();
    let actor = format!("break_glass:{}", signers.join("+"));
    let event = NewAuditEvent {
        tenant_id: None,
        subject_sub: Some(challenge.subject_sub),
        actor_sub: Some(&actor),
        auth_method: "break_glass",
        event_type: "break_glass.invoked",
        outcome: AuditOutcome::Allow,
        ip_country: None,
        metadata: json!({
            "challenge_id": challenge.challenge_id,
            "receipt_id": receipt_id,
            "action": ACTION,
            "incident_ref": challenge.incident_ref,
            "signer_key_ids": authorization.signer_key_ids,
            "threshold": authorization.threshold,
            "custodian_registry_sha256": anchors.registry_sha256,
            "challenge_expires_at": challenge.expires_at.unix_timestamp(),
            "previous_status": recovery.previous_status,
            "session_version": recovery.session_version,
            "revoked_refresh_families": recovery.revoked_refresh_families,
            "lifted_cooldowns": recovery.lifted_cooldowns,
        }),
    };
    let audited = append_audit_event(&mut tx, &event).await?;
    tx.commit().await?;
    Ok(Receipt {
        receipt_id,
        challenge_id: challenge.challenge_id,
        realm: challenge.realm.clone(),
        subject_sub: challenge.subject_sub,
        incident_ref: challenge.incident_ref.clone(),
        signer_key_ids: authorization.signer_key_ids,
        executed_at,
        previous_status: recovery.previous_status,
        session_version: recovery.session_version,
        revoked_refresh_families: recovery.revoked_refresh_families,
        lifted_cooldowns: recovery.lifted_cooldowns,
        audit_event_id: audited.event_id,
    })
}

/// Locks the subject, checks the expiry again and marks the challenge as used; returns the
/// subject's status and the instant, by the database clock, at which the lock was held.
///
/// The subject is looked at first: a refusal for a missing subject or an expired challenge
/// is recorded and committed, and must not consume the challenge.
async fn lock_and_consume(
    conn: &mut PgConnection,
    challenge: &Challenge,
) -> Result<(String, OffsetDateTime), BreakGlassError> {
    let status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM subjects WHERE realm_id = app_realm_id() AND sub = $1 FOR UPDATE",
    )
    .bind(challenge.subject_sub)
    .fetch_optional(&mut *conn)
    .await?;
    // A deleted subject's keys are shredded; there is nothing to recover.
    let Some(status) = status.filter(|status| status != "deleted") else {
        return Err(BreakGlassError::SubjectNotFound);
    };

    // The row lock above can have been waited for, for up to the lock timeout. A statement
    // of its own, so that the time is read after the lock was granted: what the custodians
    // signed is valid until `expires_at` and not a moment longer.
    let locked_at: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *conn)
        .await?;
    if locked_at >= challenge.expires_at {
        return Err(BreakGlassError::Expired);
    }

    // An untargeted conflict needs only INSERT, so the offline role cannot read the ledger.
    let consumed = sqlx::query(
        "INSERT INTO break_glass_consumed (challenge_id) VALUES ($1) ON CONFLICT DO NOTHING",
    )
    .bind(challenge.challenge_id)
    .execute(&mut *conn)
    .await?;
    if consumed.rows_affected() == 1 {
        Ok((status, locked_at))
    } else {
        Err(BreakGlassError::AlreadyUsed)
    }
}

/// The recovery itself. The caller holds the `FOR UPDATE` lock on the subject row.
async fn recover(
    conn: &mut PgConnection,
    sub: Uuid,
    previous_status: String,
) -> Result<Recovery, BreakGlassError> {
    let session_version: i64 = sqlx::query_scalar(
        "UPDATE subjects SET status = 'active', session_version = session_version + 1 \
         WHERE realm_id = app_realm_id() AND sub = $1 AND status <> 'deleted' \
         RETURNING session_version",
    )
    .bind(sub)
    .fetch_one(&mut *conn)
    .await?;
    let revoked = sqlx::query(
        "UPDATE refresh_token_families \
         SET revoked = TRUE, revoke_reason = 'break_glass', updated_at = clock_timestamp() \
         WHERE realm_id = app_realm_id() AND sub = $1 AND NOT revoked",
    )
    .bind(sub)
    .execute(&mut *conn)
    .await?;
    // The rows stay as history; `locked_until` must remain later than `created_at`.
    let lifted = sqlx::query(
        "UPDATE recovery_cooldowns \
         SET locked_until = GREATEST(clock_timestamp(), created_at + interval '1 microsecond') \
         WHERE realm_id = app_realm_id() AND sub = $1 AND locked_until > clock_timestamp()",
    )
    .bind(sub)
    .execute(&mut *conn)
    .await?;
    Ok(Recovery {
        previous_status,
        session_version,
        revoked_refresh_families: revoked.rows_affected(),
        lifted_cooldowns: lifted.rows_affected(),
    })
}

/// Records a refusal as `break_glass.denied` if the database allows it, and hands the reason
/// back. Whatever the refused transaction did is rolled back first. Signatures of a refused
/// attempt prove nothing, so the ids they claim are not recorded as actors.
async fn record_denial(
    pool: &PgPool,
    tx: RealmTx,
    challenge: &Challenge,
    anchors: &TrustAnchors,
    err: BreakGlassError,
) -> BreakGlassError {
    let _ = tx.rollback().await;
    let Ok(mut tx) = begin_realm_all_tenants_tx(pool, &challenge.realm).await else {
        return err;
    };
    let event = NewAuditEvent {
        tenant_id: None,
        subject_sub: Some(challenge.subject_sub),
        actor_sub: Some("break_glass"),
        auth_method: "break_glass",
        event_type: "break_glass.denied",
        outcome: AuditOutcome::Deny,
        ip_country: None,
        metadata: json!({
            "challenge_id": challenge.challenge_id,
            "action": ACTION,
            "incident_ref": challenge.incident_ref,
            "refusal": err.to_string(),
            "custodian_registry_sha256": anchors.registry_sha256,
        }),
    };
    if append_audit_event(&mut tx, &event).await.is_ok() {
        let _ = tx.commit().await;
    }
    err
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::rand::SystemRandom;

    use super::*;

    const T0: OffsetDateTime = time::macros::datetime!(2026-12-26 12:00 UTC);

    fn incident() -> IncidentRef {
        IncidentRef::parse("INC-2026-0001").unwrap()
    }

    fn key() -> (CustodianKey, Zeroizing<Vec<u8>>) {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let bytes = Zeroizing::new(pkcs8.as_ref().to_vec());
        (CustodianKey::from_pkcs8(&bytes).unwrap(), bytes)
    }

    fn registry_json(realm: &str, threshold: usize, keys: &[(&str, &CustodianKey)]) -> Vec<u8> {
        let custodians: Vec<_> = keys
            .iter()
            .map(|(id, key)| json!({ "key_id": id, "public_key": key.public_key() }))
            .collect();
        json!({
            "version": 1,
            "realms": { realm: { "threshold": threshold, "custodians": custodians } },
        })
        .to_string()
        .into_bytes()
    }

    struct Custodians {
        alice: CustodianKey,
        bob: CustodianKey,
        carol: CustodianKey,
        registry: DeploymentRegistry,
    }

    impl Custodians {
        fn anchors(&self) -> &TrustAnchors {
            self.registry.custodians("admin").unwrap()
        }
    }

    fn custodians() -> Custodians {
        let (alice, bob, carol) = (key().0, key().0, key().0);
        let file = registry_json(
            "admin",
            2,
            &[("alice", &alice), ("bob", &bob), ("carol", &carol)],
        );
        Custodians {
            registry: DeploymentRegistry::parse(&file).unwrap(),
            alice,
            bob,
            carol,
        }
    }

    fn challenge() -> Challenge {
        let ttl = Duration::minutes(10);
        Challenge::new("admin", Uuid::from_u128(7), incident(), T0, ttl).unwrap()
    }

    // SEC-24: two different offline keys of three authorise; fewer never do.
    #[test]
    fn two_of_three_distinct_custodians_authorise() {
        let c = custodians();
        let challenge = challenge();
        let alice = c.alice.sign("alice", &challenge, T0).unwrap();
        let carol = c.carol.sign("carol", &challenge, T0).unwrap();
        let bob = c.bob.sign("bob", &challenge, T0).unwrap();

        let two = verify(&challenge, &[alice.clone(), carol.clone()], c.anchors(), T0);
        let signers = two.unwrap().signer_key_ids;
        assert_eq!(
            signers,
            BTreeSet::from(["alice".to_owned(), "carol".to_owned()])
        );
        let three = verify(&challenge, &[alice.clone(), bob, carol], c.anchors(), T0);
        assert_eq!(three.unwrap().signer_key_ids.len(), 3);

        for too_few in [vec![], vec![alice]] {
            let got = too_few.len();
            let result = verify(&challenge, &too_few, c.anchors(), T0);
            assert!(
                matches!(
                    result,
                    Err(BreakGlassError::InsufficientSignatures { got: g, required: 2 }) if g == got
                ),
                "{result:?}"
            );
        }
    }

    #[test]
    fn one_custodian_cannot_count_twice() {
        let c = custodians();
        let challenge = challenge();
        let alice = c.alice.sign("alice", &challenge, T0).unwrap();

        let repeated = verify(&challenge, &[alice.clone(), alice.clone()], c.anchors(), T0);
        assert!(
            matches!(repeated, Err(BreakGlassError::DuplicateCustodian)),
            "{repeated:?}"
        );

        // Alice's key signing under Bob's name does not verify against Bob's public key.
        let as_bob = c.alice.sign("bob", &challenge, T0).unwrap();
        let forged = verify(&challenge, &[alice.clone(), as_bob], c.anchors(), T0);
        assert!(
            matches!(forged, Err(BreakGlassError::InvalidSignature)),
            "{forged:?}"
        );

        // A key outside the registry does not count, even next to two that do.
        let mallory = key().0.sign("mallory", &challenge, T0).unwrap();
        let bob = c.bob.sign("bob", &challenge, T0).unwrap();
        let unknown = verify(&challenge, &[alice, bob, mallory], c.anchors(), T0);
        assert!(
            matches!(unknown, Err(BreakGlassError::UnknownCustodian)),
            "{unknown:?}"
        );
    }

    // SEC-24: keys the caller brings along authorise nothing, however many sign.
    #[test]
    fn only_registered_custodians_of_the_realm_count() {
        let c = custodians();
        let challenge = challenge();
        let (m1, m2, m3) = (key().0, key().0, key().0);
        // A complete, well-formed quorum of unregistered keys under unregistered names.
        let strangers = [
            m1.sign("mallory-1", &challenge, T0).unwrap(),
            m2.sign("mallory-2", &challenge, T0).unwrap(),
            m3.sign("mallory-3", &challenge, T0).unwrap(),
        ];
        let result = verify(&challenge, &strangers, c.anchors(), T0);
        assert!(
            matches!(result, Err(BreakGlassError::UnknownCustodian)),
            "{result:?}"
        );
        // The same keys under the registered names.
        let impostors = [
            m1.sign("alice", &challenge, T0).unwrap(),
            m2.sign("bob", &challenge, T0).unwrap(),
        ];
        let result = verify(&challenge, &impostors, c.anchors(), T0);
        assert!(
            matches!(result, Err(BreakGlassError::InvalidSignature)),
            "{result:?}"
        );

        // Custodians are per realm: the registry has none for a realm it does not name, and
        // the custodians of one realm are not those of another.
        assert!(matches!(
            c.registry.custodians("ecosystem"),
            Err(BreakGlassError::RealmNotRegistered)
        ));
        let other = registry_json("ecosystem", 2, &[("x", &m1), ("y", &m2), ("z", &m3)]);
        let other = DeploymentRegistry::parse(&other).unwrap();
        let admin_quorum = [
            c.alice.sign("alice", &challenge, T0).unwrap(),
            c.bob.sign("bob", &challenge, T0).unwrap(),
        ];
        let result = verify(
            &challenge,
            &admin_quorum,
            other.custodians("ecosystem").unwrap(),
            T0,
        );
        assert!(
            matches!(result, Err(BreakGlassError::UnknownCustodian)),
            "{result:?}"
        );
        assert_ne!(other.sha256(), c.registry.sha256());
    }

    #[test]
    fn an_expired_or_overlong_challenge_is_refused() {
        let c = custodians();
        let challenge = challenge();
        let signatures = [
            c.alice.sign("alice", &challenge, T0).unwrap(),
            c.bob.sign("bob", &challenge, T0).unwrap(),
        ];
        let at = |now| verify(&challenge, &signatures, c.anchors(), now);
        assert!(at(T0 + Duration::minutes(10) - Duration::SECOND).is_ok());
        assert!(matches!(
            at(T0 + Duration::minutes(10)),
            Err(BreakGlassError::Expired)
        ));
        assert!(matches!(
            at(T0 + Duration::days(1)),
            Err(BreakGlassError::Expired)
        ));
        assert!(matches!(
            at(T0 - Duration::minutes(2)),
            Err(BreakGlassError::NotYetValid)
        ));

        // Custodians do not sign an expired challenge, and nobody mints one for an hour.
        let late = c.alice.sign("alice", &challenge, T0 + Duration::hours(1));
        assert!(matches!(late, Err(BreakGlassError::Expired)), "{late:?}");
        for ttl in [Duration::ZERO, Duration::minutes(15) + Duration::SECOND] {
            let minted = Challenge::new("admin", Uuid::nil(), incident(), T0, ttl);
            assert!(
                matches!(minted, Err(BreakGlassError::InvalidChallenge(_))),
                "{ttl}"
            );
        }
        // A hand-edited expiry is refused for its length, before any signature is looked at.
        let stretched = Challenge {
            expires_at: T0 + Duration::hours(8),
            ..challenge.clone()
        };
        let result = verify(&stretched, &signatures, c.anchors(), T0);
        assert!(
            matches!(result, Err(BreakGlassError::InvalidChallenge(_))),
            "{result:?}"
        );
    }

    #[test]
    fn every_field_of_the_challenge_is_signed() {
        let c = custodians();
        let challenge = challenge();
        let signatures = [
            c.alice.sign("alice", &challenge, T0).unwrap(),
            c.bob.sign("bob", &challenge, T0).unwrap(),
        ];
        let tampered = [
            Challenge {
                incident_ref: IncidentRef::parse("INC-2026-0002").unwrap(),
                ..challenge.clone()
            },
            Challenge {
                subject_sub: Uuid::from_u128(8),
                ..challenge.clone()
            },
            Challenge {
                realm: "ecosystem".into(),
                ..challenge.clone()
            },
            Challenge {
                challenge_id: Uuid::from_u128(1),
                ..challenge.clone()
            },
            Challenge {
                expires_at: challenge.expires_at + Duration::MINUTE,
                ..challenge.clone()
            },
        ];
        for changed in tampered {
            let result = verify(&changed, &signatures, c.anchors(), T0);
            assert!(
                matches!(result, Err(BreakGlassError::InvalidSignature)),
                "{changed:?}"
            );
        }
        let old_version = Challenge {
            version: 1,
            ..challenge
        };
        let result = verify(&old_version, &signatures, c.anchors(), T0);
        assert!(
            matches!(result, Err(BreakGlassError::InvalidChallenge(_))),
            "{result:?}"
        );
    }

    // SEC-24: the incident reference is an identifier. Nothing a person would type as a
    // reason in a hurry, and nothing secret-shaped, is one.
    #[test]
    fn an_incident_ref_is_a_strict_identifier() {
        for ok in [
            "INC-2026-0001",
            "INC",
            "SEV1_2026-12-26",
            &format!("A{}", "9".repeat(63)),
        ] {
            assert_eq!(IncidentRef::parse(ok).unwrap().as_str(), ok);
        }
        let rejected = [
            "",
            "IN",
            "inc-2026-0001",
            "1NC-2026",
            "-INC",
            "INC 2026",
            "INC-2026-0042 ",
            " INC-2026-0042",
            "INC-2026-0042\n",
            "INC\nrealm=ecosystem",
            "every admin passkey was lost in the HSM failure",
            "password=hunter2",
            "INC-2026;DROP",
            "INC/2026",
            "INC.2026",
            "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
            "Bearer-abc.def",
            "INC-２０２６",
            "ÍNC-2026",
            &format!("A{}", "9".repeat(64)),
        ];
        for bad in rejected {
            let result = IncidentRef::parse(bad);
            let Err(err) = result else {
                panic!("{bad:?} was accepted");
            };
            assert!(matches!(err, BreakGlassError::InvalidIncidentRef));
            // The refusal does not repeat what was typed.
            let shown = format!("{err} {err:?}");
            assert!(bad.len() < 3 || !shown.contains(bad), "{shown}");
            assert!(!shown.contains("hunter2"));

            // Neither does a challenge file carrying it parse.
            let mut file = serde_json::to_value(challenge()).unwrap();
            file["incident_ref"] = json!(bad);
            assert!(
                serde_json::from_value::<Challenge>(file).is_err(),
                "{bad:?}"
            );
        }
        // The old free-text field is not a field of a challenge any more.
        let mut file = serde_json::to_value(challenge()).unwrap();
        file["reason"] = json!("testing");
        assert!(serde_json::from_value::<Challenge>(file).is_err());

        let round_trip: Challenge =
            serde_json::from_str(&serde_json::to_string(&challenge()).unwrap()).unwrap();
        assert_eq!(round_trip.incident_ref, incident());
        assert_eq!(format!("{:?}", incident()), "IncidentRef(INC-2026-0001)");
    }

    #[test]
    fn a_registry_never_allows_a_single_key() {
        let (a, b, c) = (key().0, key().0, key().0);
        let invalid = |file: Vec<u8>| {
            let parsed = DeploymentRegistry::parse(&file);
            assert!(
                matches!(parsed, Err(BreakGlassError::InvalidTrustAnchors(_))),
                "{parsed:?}"
            );
        };
        let all = [("a", &a), ("b", &b), ("c", &c)];
        let three = DeploymentRegistry::parse(&registry_json("admin", 3, &all)).unwrap();
        assert_eq!(three.custodians("admin").unwrap().threshold(), 3);
        for threshold in [0, 1, 4] {
            invalid(registry_json("admin", threshold, &all));
        }
        invalid(registry_json("admin", 2, &[("a", &a), ("b", &b)]));
        // The same key under two names, and the same name twice.
        invalid(registry_json(
            "admin",
            2,
            &[("a", &a), ("b", &b), ("c", &a)],
        ));
        invalid(registry_json(
            "admin",
            2,
            &[("a", &a), ("a", &b), ("c", &c)],
        ));
        invalid(registry_json(
            "admin",
            2,
            &[("a b", &a), ("b", &b), ("c", &c)],
        ));
        invalid(registry_json("Not A Realm", 2, &all));
        invalid(b"{}".to_vec());
        invalid(br#"{"version":1,"realms":{}}"#.to_vec());
        invalid(br#"{"version":2,"realms":{}}"#.to_vec());
        // The single-realm file of the previous format.
        invalid(br#"{"threshold":2,"custodians":[{"key_id":"a","public_key":"AAAA"}]}"#.to_vec());
    }

    #[cfg(unix)]
    mod deployment_file {
        use std::fs;
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
        use std::path::PathBuf;

        use super::*;

        const PATH: [&str; 3] = ["rustsso", "break-glass", "custodians.json"];

        /// `<tmp>/rustsso/break-glass/custodians.json`, owned by whoever runs the test.
        struct Deployed {
            base: PathBuf,
            uid: u32,
            sha256: String,
        }

        impl Deployed {
            fn new(name: &str) -> Self {
                let base = std::env::temp_dir()
                    .canonicalize()
                    .unwrap()
                    .join(format!("rustsso-registry-{name}-{}", std::process::id()));
                let _ = fs::remove_dir_all(&base);
                fs::create_dir_all(base.join("rustsso/break-glass")).unwrap();
                let mut deployed = Self {
                    uid: fs::metadata(&base).unwrap().uid(),
                    sha256: String::new(),
                    base,
                };
                for path in ["", "rustsso", "rustsso/break-glass"] {
                    deployed.chmod(path, 0o755);
                }
                let c = custodians();
                let (a, b, d) = (&c.alice, &c.bob, &c.carol);
                let file = registry_json("admin", 2, &[("alice", a), ("bob", b), ("carol", d)]);
                fs::write(deployed.file(), &file).unwrap();
                deployed.chmod("rustsso/break-glass/custodians.json", 0o644);
                deployed.sha256 = sha256_hex(&file);
                deployed
            }

            fn file(&self) -> PathBuf {
                self.base.join("rustsso/break-glass/custodians.json")
            }

            fn chmod(&self, relative: &str, mode: u32) {
                let path = self.base.join(relative);
                fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
            }

            fn load(&self, pin: Option<&str>) -> Result<DeploymentRegistry, BreakGlassError> {
                DeploymentRegistry::load_from(&self.base, &PATH, self.uid, pin)
            }

            fn unavailable(&self, what: &str) {
                let result = self.load(None);
                assert!(
                    matches!(result, Err(BreakGlassError::RegistryUnavailable(_))),
                    "{what}: {result:?}"
                );
            }
        }

        impl Drop for Deployed {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.base);
            }
        }

        #[test]
        fn a_root_only_registry_is_loaded_and_pinned() {
            let d = Deployed::new("ok");
            let registry = d.load(None).unwrap();
            assert_eq!(registry.sha256(), d.sha256);
            assert_eq!(registry.custodians("admin").unwrap().threshold(), 2);
            assert_eq!(
                registry.custodians("admin").unwrap().registry_sha256(),
                d.sha256
            );
            d.load(Some(&d.sha256)).unwrap();
            d.load(Some(&d.sha256.to_uppercase())).unwrap();

            // One byte of the file changed: the pin of the build no longer matches.
            let mut file = fs::read(d.file()).unwrap();
            file.push(b'\n');
            fs::write(d.file(), file).unwrap();
            d.load(None).unwrap();
            let pinned = d.load(Some(&d.sha256));
            assert!(
                matches!(pinned, Err(BreakGlassError::RegistryUnavailable(_))),
                "{pinned:?}"
            );
        }

        #[test]
        fn a_registry_somebody_else_could_write_is_refused() {
            let d = Deployed::new("perms");
            let json = "rustsso/break-glass/custodians.json";
            for (path, mode) in [
                (json, 0o664),
                (json, 0o646),
                (json, 0o666),
                ("rustsso/break-glass", 0o775),
                ("rustsso/break-glass", 0o757),
                ("rustsso", 0o777),
                ("", 0o777),
            ] {
                let before = fs::metadata(d.base.join(path)).unwrap().mode() & 0o777;
                d.chmod(path, mode);
                d.unavailable(&format!("{path:?} with mode {mode:o}"));
                d.chmod(path, before);
                d.load(None).unwrap();
            }
            // Owned by somebody other than the expected user (root, in a deployment).
            let other = DeploymentRegistry::load_from(&d.base, &PATH, d.uid + 1, None);
            assert!(
                matches!(other, Err(BreakGlassError::RegistryUnavailable(_))),
                "{other:?}"
            );
        }

        #[test]
        fn a_registry_behind_a_link_or_missing_is_refused() {
            let d = Deployed::new("links");
            let elsewhere = d.base.join("elsewhere.json");
            fs::copy(d.file(), &elsewhere).unwrap();

            // The file is a link to an equally well-formed registry.
            fs::remove_file(d.file()).unwrap();
            d.unavailable("missing file");
            symlink(&elsewhere, d.file()).unwrap();
            d.unavailable("linked file");
            fs::remove_file(d.file()).unwrap();

            // A directory of the path is a link.
            fs::rename(&elsewhere, d.file()).unwrap();
            d.load(None).unwrap();
            fs::rename(d.base.join("rustsso"), d.base.join("real")).unwrap();
            d.unavailable("missing directory");
            symlink(d.base.join("real"), d.base.join("rustsso")).unwrap();
            d.unavailable("linked directory");
            fs::remove_file(d.base.join("rustsso")).unwrap();
            fs::rename(d.base.join("real"), d.base.join("rustsso")).unwrap();

            // Not a regular file, too large, or not a registry.
            fs::remove_file(d.file()).unwrap();
            fs::create_dir(d.file()).unwrap();
            d.unavailable("a directory in place of the file");
            fs::remove_dir(d.file()).unwrap();
            fs::write(d.file(), vec![b' '; 64 * 1024 + 1]).unwrap();
            d.unavailable("oversized file");
            fs::write(d.file(), b"{}").unwrap();
            let garbage = d.load(None);
            assert!(
                matches!(garbage, Err(BreakGlassError::InvalidTrustAnchors(_))),
                "{garbage:?}"
            );
        }

        // The path the CLI reads is a constant; on a machine without a deployment (or where
        // it is not root's) there is no registry, and so no break-glass.
        #[test]
        fn the_deployment_path_is_fixed() {
            assert_eq!(
                DEPLOYMENT_REGISTRY_PATH,
                "/etc/rustsso/break-glass/custodians.json"
            );
            if !std::path::Path::new(DEPLOYMENT_REGISTRY_PATH).exists() {
                let loaded = DeploymentRegistry::load();
                assert!(
                    matches!(loaded, Err(BreakGlassError::RegistryUnavailable(_))),
                    "{loaded:?}"
                );
            }
        }
    }

    #[test]
    fn keys_and_signatures_are_never_printed() {
        let (key, der) = key();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(&*der)
        );
        let from_pem = CustodianKey::from_pkcs8(&Zeroizing::new(pem.into_bytes())).unwrap();
        assert_eq!(from_pem.public_key(), key.public_key());
        assert_eq!(format!("{key:?}"), REDACTED);
        assert_eq!(format!("{key:#?}"), REDACTED);

        let garbage = CustodianKey::from_pkcs8(&Zeroizing::new(b"not a key".to_vec()));
        let rendered = format!("{garbage:?} {}", garbage.as_ref().unwrap_err());
        assert!(matches!(garbage, Err(BreakGlassError::InvalidKey)));
        assert!(!rendered.contains("not a key"));

        // A signature's Debug names the signer and nothing else.
        let signature = key.sign("alice", &challenge(), T0).unwrap();
        let private = STANDARD.encode(&*der);
        for shown in [format!("{signature:?}"), format!("{signature:#?}")] {
            assert!(
                shown.contains("alice") && shown.contains(REDACTED),
                "{shown}"
            );
            assert!(!shown.contains(&signature.signature), "{shown}");
            assert!(!shown.contains(&private), "{shown}");
        }
        assert!(
            !serde_json::to_string(&signature)
                .unwrap()
                .contains(&private)
        );
        // A key id nobody validated (a hand-written signature file) is not echoed either.
        let hostile = CustodianSignature {
            key_id: "password=hunter2".into(),
            signature: "c2VjcmV0".into(),
        };
        let shown = format!("{hostile:?}");
        assert!(
            !shown.contains("hunter2") && !shown.contains("c2VjcmV0"),
            "{shown}"
        );
        assert!(key.sign("password=hunter2", &challenge(), T0).is_err());

        // Trust anchors show ids, not keys; errors carry neither.
        let c = custodians();
        let shown = format!("{:?} {:?}", c.registry, c.anchors());
        assert!(shown.contains("alice") && shown.contains("threshold"));
        for key in [&c.alice, &c.bob, &c.carol] {
            assert!(!shown.contains(&key.public_key()), "{shown}");
        }
        let refused = verify(&challenge(), &[hostile], c.anchors(), T0).unwrap_err();
        let shown = format!("{refused} {refused:?}");
        assert!(
            !shown.contains("hunter2") && !shown.contains("c2VjcmV0"),
            "{shown}"
        );
    }

    #[test]
    fn database_failures_are_reported_by_class_only() {
        let err =
            sqlx::Error::Configuration("postgres://rustsso:s3cr3t-pw@db.internal/rustsso".into());
        let rendered = BreakGlassError::from(err).to_string();
        assert!(
            !rendered.contains("s3cr3t-pw") && !rendered.contains("db.internal"),
            "{rendered}"
        );
        assert!(rendered.contains("nothing was changed"));
        let role = BreakGlassError::from(StorageError::RealmAdminRoleRequired);
        assert!(matches!(role, BreakGlassError::RealmAdminRoleRequired));
    }
}
