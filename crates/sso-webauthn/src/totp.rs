//! RFC 6238 TOTP (authenticator apps) as a second factor.
//!
//! - The 20-byte shared secret is stored only as AES-256-GCM ciphertext. Realm, subject and
//!   key id are the associated data, so a row copied to another subject or realm does not
//!   decrypt. The encryption keys come from the caller ([`TotpKeyring`]); there is no default.
//! - Codes are HMAC-SHA1, six digits, 30-second steps: what every authenticator app supports.
//! - A code is accepted only for a time step later than the last accepted one, under the row
//!   lock, so no code is accepted twice, concurrently or not.
//! - [`TOTP_MAX_FAILED_ATTEMPTS`] wrong codes in a row lock the enrolment for
//!   [`TOTP_LOCKOUT`].
//!
//! Every state change and its audit event share one realm transaction, which first locks the
//! subject's row and then the enrolment's.

use std::fmt;
use std::sync::Arc;

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use sso_crypto::SecretBytes;
use sso_storage::{AuditOutcome, NewAuditEvent, StorageError, append_audit_event, begin_realm_tx};
use subtle::ConstantTimeEq;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Digits of a code.
pub const TOTP_DIGITS: u32 = 6;
/// Length of a time step, in seconds.
pub const TOTP_PERIOD_SECS: i64 = 30;
/// Time steps accepted before and after the current one, unless configured otherwise.
pub const TOTP_DEFAULT_SKEW_STEPS: u8 = 1;
/// The widest skew [`TotpService::with_skew_steps`] accepts.
pub const TOTP_MAX_SKEW_STEPS: u8 = 2;
/// Wrong codes in a row that lock the enrolment.
pub const TOTP_MAX_FAILED_ATTEMPTS: i32 = 5;
/// How long the enrolment stays locked after that.
pub const TOTP_LOCKOUT: Duration = Duration::minutes(5);

const SECRET_LEN: usize = 20;
const KEY_LEN: usize = 32;
const MAX_LABEL_CHARS: usize = 128;
const AAD_DOMAIN: &[u8] = b"rustsso/totp-secret/v1";

/// Every failure of [`TotpService`]. No variant carries a secret, a key or a code.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TotpError {
    /// A key, a key id, the skew or the clock is unusable.
    #[error("invalid TOTP configuration: {0}")]
    InvalidConfig(&'static str),
    /// A request field is malformed.
    #[error("invalid request: {0}")]
    InvalidInput(&'static str),
    /// The subject does not exist in the realm, or is not active.
    #[error("subject not found or not active")]
    SubjectNotFound,
    /// The subject already has an active enrolment; disable it first.
    #[error("TOTP is already active")]
    AlreadyActive,
    /// There is no enrolment waiting for its first code.
    #[error("no pending TOTP enrolment")]
    NoPendingEnrollment,
    /// The subject has no active enrolment (or, when disabling, none at all).
    #[error("TOTP is not enabled")]
    NotEnrolled,
    /// The code is wrong, or was used before.
    #[error("invalid TOTP code")]
    InvalidCode,
    /// Too many wrong codes; no code is checked until `locked_until`.
    #[error("TOTP is locked until {locked_until}")]
    Locked {
        /// End of the lock.
        locked_until: OffsetDateTime,
    },
    /// The stored secret does not decrypt: its key is not in the keyring, or the row was
    /// altered or belongs to another subject or realm.
    #[error("the stored TOTP secret cannot be decrypted")]
    SecretUnavailable,
    /// The storage layer failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// The system random generator or the cipher failed.
    #[error("cryptographic operation failed")]
    Crypto,
}

impl From<sqlx::Error> for TotpError {
    fn from(err: sqlx::Error) -> Self {
        Self::Storage(StorageError::Database(err))
    }
}

/// The RFC 4226 HOTP value of `counter` under `secret` (HMAC-SHA1), with `digits` digits
/// (1 to 9).
#[must_use]
pub fn hotp_sha1(secret: &[u8], counter: u64, digits: u32) -> u32 {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let mac = tag.as_ref();
    let offset = usize::from(mac[mac.len() - 1] & 0x0f);
    let truncated = u32::from_be_bytes([
        mac[offset] & 0x7f,
        mac[offset + 1],
        mac[offset + 2],
        mac[offset + 3],
    ]);
    10_u32
        .checked_pow(digits)
        .map_or(truncated, |modulus| truncated % modulus)
}

/// The RFC 6238 TOTP value at `unix_time` under `secret`: HMAC-SHA1, 30-second steps from the
/// Unix epoch, `digits` digits.
#[must_use]
pub fn totp_sha1(secret: &[u8], unix_time: u64, digits: u32) -> u32 {
    hotp_sha1(secret, unix_time / TOTP_PERIOD_SECS.unsigned_abs(), digits)
}

/// The AES-256-GCM keys that protect stored secrets: one that encrypts new enrolments, and
/// any number of older ones that still decrypt (key rotation).
///
/// The keys are zeroed on drop and `Debug` prints only their ids.
pub struct TotpKeyring {
    /// The first entry encrypts.
    keys: Vec<(String, SecretBytes)>,
}

impl TotpKeyring {
    /// A keyring that encrypts and decrypts with `key`, stored with new rows as `key_id`.
    ///
    /// # Errors
    ///
    /// [`TotpError::InvalidConfig`] unless `key` is 32 bytes that are not all equal and
    /// `key_id` is 1 to 64 characters of `[A-Za-z0-9._-]`.
    pub fn new(key_id: &str, key: &[u8]) -> Result<Self, TotpError> {
        Self { keys: Vec::new() }.with_decrypt_only(key_id, key)
    }

    /// Adds a key that decrypts rows stored under `key_id` and encrypts nothing.
    ///
    /// # Errors
    ///
    /// As [`Self::new`], and if `key_id` is already in the keyring.
    pub fn with_decrypt_only(mut self, key_id: &str, key: &[u8]) -> Result<Self, TotpError> {
        let id_ok = (1..=64).contains(&key_id.len())
            && key_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !id_ok {
            return Err(TotpError::InvalidConfig("malformed key id"));
        }
        if self.key(key_id).is_some() {
            return Err(TotpError::InvalidConfig("duplicate key id"));
        }
        // A buffer nobody filled (all zero, all 0xff, ...) is not a key.
        if key.len() != KEY_LEN || key.iter().all(|&b| b == key[0]) {
            return Err(TotpError::InvalidConfig("the key must be 32 random bytes"));
        }
        self.keys
            .push((key_id.to_owned(), SecretBytes::from_slice(key)));
        Ok(self)
    }

    fn key(&self, key_id: &str) -> Option<&[u8]> {
        let (_, key) = self.keys.iter().find(|(id, _)| id == key_id)?;
        Some(key.expose())
    }

    /// Encrypts `secret` for the subject under the first key. Returns key id, nonce and
    /// `ciphertext || tag`.
    fn seal(
        &self,
        realm: &str,
        sub: Uuid,
        secret: &[u8],
    ) -> Result<(&str, [u8; NONCE_LEN], Vec<u8>), TotpError> {
        let (key_id, key) = self.keys.first().ok_or(TotpError::Crypto)?;
        let cipher =
            RandomizedNonceKey::new(&AES_256_GCM, key.expose()).map_err(|_| TotpError::Crypto)?;
        // Sized up front so appending the tag never reallocates and strands a plaintext copy.
        let mut in_out = Zeroizing::new(Vec::with_capacity(secret.len() + AES_256_GCM.tag_len()));
        in_out.extend_from_slice(secret);
        let nonce = cipher
            .seal_in_place_append_tag(Aad::from(aad(realm, sub, key_id)), &mut *in_out)
            .map_err(|_| TotpError::Crypto)?;
        Ok((key_id, *nonce.as_ref(), std::mem::take(&mut *in_out)))
    }

    /// Decrypts a stored secret. Fails unless realm, subject and key id are the ones it was
    /// encrypted for.
    fn open(
        &self,
        realm: &str,
        sub: Uuid,
        key_id: &str,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, TotpError> {
        let unavailable = TotpError::SecretUnavailable;
        let (Some(key), Ok(nonce)) = (self.key(key_id), <[u8; NONCE_LEN]>::try_from(nonce)) else {
            return Err(unavailable);
        };
        let Ok(cipher) = RandomizedNonceKey::new(&AES_256_GCM, key) else {
            return Err(unavailable);
        };
        let mut in_out = Zeroizing::new(ciphertext.to_vec());
        let opened = cipher.open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad(realm, sub, key_id)),
            &mut in_out,
        );
        let Ok(plaintext) = opened else {
            return Err(unavailable);
        };
        let len = plaintext.len();
        in_out.truncate(len);
        Ok(in_out)
    }
}

impl fmt::Debug for TotpKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids: Vec<&str> = self.keys.iter().map(|(id, _)| id.as_str()).collect();
        f.debug_struct("TotpKeyring")
            .field("key_ids", &ids)
            .finish_non_exhaustive()
    }
}

/// Associated data of a stored secret. Every field is fixed-width or length-prefixed, so two
/// different (realm, subject, key id) never encode to the same bytes.
fn aad(realm: &str, sub: Uuid, key_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + 8 + realm.len() + 16 + 8 + key_id.len());
    aad.extend_from_slice(AAD_DOMAIN);
    for field in [realm.as_bytes(), sub.as_bytes(), key_id.as_bytes()] {
        aad.extend_from_slice(&u64::try_from(field.len()).unwrap_or(u64::MAX).to_be_bytes());
        aad.extend_from_slice(field);
    }
    aad
}

/// RFC 4648 Base32 without padding, as authenticator apps expect it.
fn base32(bytes: &[u8]) -> Zeroizing<String> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Zeroizing::new(String::with_capacity(bytes.len().div_ceil(5) * 8));
    for chunk in bytes.chunks(5) {
        let mut block = [0_u8; 8];
        block[3..3 + chunk.len()].copy_from_slice(chunk);
        let block = u64::from_be_bytes(block);
        for index in 0..(chunk.len() * 8).div_ceil(5) {
            let quintet = (block >> (35 - 5 * index)) & 31;
            out.push(char::from(
                ALPHABET[usize::try_from(quintet).unwrap_or_default()],
            ));
        }
    }
    out
}

/// Appends `text` to `out`, percent-encoding (RFC 3986) everything but unreserved characters.
fn push_percent_encoded(out: &mut String, text: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 15)]));
        }
    }
}

/// An issuer or account name of an `otpauth://` label: 1 to 128 characters, no control
/// character and no `:`, which separates the two.
fn check_label(label: &str, problem: &'static str) -> Result<(), TotpError> {
    let ok = (1..=MAX_LABEL_CHARS).contains(&label.chars().count())
        && label == label.trim()
        && !label.chars().any(|c| c.is_control() || c == ':');
    if ok {
        Ok(())
    } else {
        Err(TotpError::InvalidInput(problem))
    }
}

/// What the subject's authenticator app needs, returned once by
/// [`TotpService::start_enrollment`] and stored nowhere in this form.
///
/// Zeroed on drop; `Debug` prints `[REDACTED]`. Deliberately not `Clone` or `Serialize`.
pub struct TotpProvisioning {
    secret_base32: Zeroizing<String>,
    otpauth_uri: Zeroizing<String>,
}

impl TotpProvisioning {
    fn new(secret: &[u8], issuer: &str, account_label: &str) -> Self {
        let secret_base32 = base32(secret);
        // Never grown past its capacity, so no copy of the secret is left behind.
        let capacity = 96 + secret_base32.len() + 3 * (2 * issuer.len() + account_label.len());
        let mut uri = Zeroizing::new(String::with_capacity(capacity));
        uri.push_str("otpauth://totp/");
        push_percent_encoded(&mut uri, issuer);
        uri.push(':');
        push_percent_encoded(&mut uri, account_label);
        uri.push_str("?secret=");
        uri.push_str(&secret_base32);
        uri.push_str("&issuer=");
        push_percent_encoded(&mut uri, issuer);
        uri.push_str("&algorithm=SHA1&digits=6&period=30");
        Self {
            secret_base32,
            otpauth_uri: uri,
        }
    }

    /// The secret in Base32 without padding, for typing into an app by hand.
    #[must_use]
    pub fn secret_base32(&self) -> &str {
        &self.secret_base32
    }

    /// The `otpauth://totp/...` URI to show as a QR code.
    #[must_use]
    pub fn otpauth_uri(&self) -> &str {
        &self.otpauth_uri
    }
}

impl fmt::Debug for TotpProvisioning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// State of an enrolment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpState {
    /// Started; the first code has not been presented.
    Pending,
    /// Confirmed; codes are accepted.
    Active,
    /// Turned off; the secret is gone.
    Disabled,
}

impl TotpState {
    /// The value of the `status` column.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Disabled => "disabled",
        }
    }

    fn parse(status: &str) -> Option<Self> {
        [Self::Pending, Self::Active, Self::Disabled]
            .into_iter()
            .find(|state| state.as_str() == status)
    }
}

/// What may be shown about a subject's enrolment. Carries no secret and no ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TotpStatus {
    /// Codes of the subject are accepted (the enrolment is active).
    pub enrolled: bool,
    /// State of the enrolment, or `None` if the subject never started one.
    pub status: Option<TotpState>,
    /// When the enrolment was confirmed.
    pub confirmed_at: Option<OffsetDateTime>,
    /// Start of the time step of the last accepted code.
    pub last_used_at: Option<OffsetDateTime>,
    /// End of the lock after too many wrong codes, while it lasts.
    pub locked_until: Option<OffsetDateTime>,
}

type Clock = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// A locked enrolment row.
struct Enrollment {
    id: Uuid,
    state: Option<TotpState>,
    ciphertext: Vec<u8>,
    nonce: Vec<u8>,
    key_id: String,
    last_used_step: Option<i64>,
    failed_attempts: i32,
    locked_until: Option<OffsetDateTime>,
}

/// TOTP enrolment and verification.
#[derive(Clone)]
pub struct TotpService {
    pool: PgPool,
    keyring: Arc<TotpKeyring>,
    skew_steps: u8,
    clock: Clock,
}

impl fmt::Debug for TotpService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpService")
            .field("keyring", &self.keyring)
            .field("skew_steps", &self.skew_steps)
            .finish_non_exhaustive()
    }
}

impl TotpService {
    /// `pool` must be connected as the application role. Codes of the current time step and
    /// of [`TOTP_DEFAULT_SKEW_STEPS`] before and after it are accepted.
    #[must_use]
    pub fn new(pool: PgPool, keyring: TotpKeyring) -> Self {
        Self {
            pool,
            keyring: Arc::new(keyring),
            skew_steps: TOTP_DEFAULT_SKEW_STEPS,
            clock: Arc::new(OffsetDateTime::now_utc),
        }
    }

    /// Accepts codes up to `steps` time steps before and after the current one.
    ///
    /// # Errors
    ///
    /// [`TotpError::InvalidConfig`] above [`TOTP_MAX_SKEW_STEPS`].
    pub fn with_skew_steps(mut self, steps: u8) -> Result<Self, TotpError> {
        if steps > TOTP_MAX_SKEW_STEPS {
            return Err(TotpError::InvalidConfig("the skew is too wide"));
        }
        self.skew_steps = steps;
        Ok(self)
    }

    /// Reads the time from `clock`, not from the system. For tests.
    #[must_use]
    pub fn with_clock(
        mut self,
        clock: impl Fn() -> OffsetDateTime + Send + Sync + 'static,
    ) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// Starts an enrolment of `sub` with a new random secret, replacing a pending or disabled
    /// one. `issuer` and `account_label` are what the authenticator app displays.
    ///
    /// The returned value is the only time the secret leaves this service. Codes are not
    /// accepted until [`Self::confirm_enrollment`].
    ///
    /// # Errors
    ///
    /// [`TotpError::AlreadyActive`] while an enrolment is active;
    /// [`TotpError::InvalidInput`] for a malformed label; [`TotpError::SubjectNotFound`].
    pub async fn start_enrollment(
        &self,
        realm: &str,
        sub: Uuid,
        issuer: &str,
        account_label: &str,
    ) -> Result<TotpProvisioning, TotpError> {
        check_label(issuer, "malformed issuer")?;
        check_label(account_label, "malformed account label")?;
        let mut secret = Zeroizing::new([0_u8; SECRET_LEN]);
        SystemRandom::new()
            .fill(&mut *secret)
            .map_err(|_| TotpError::Crypto)?;
        let (key_id, nonce, ciphertext) = self.keyring.seal(realm, sub, &*secret)?;
        let now = (self.clock)();

        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        lock_active_subject(&mut tx, sub).await?;
        let previous = lock_enrollment(&mut tx, sub)
            .await?
            .and_then(|row| row.state);
        if previous == Some(TotpState::Active) {
            return Err(TotpError::AlreadyActive);
        }
        sqlx::query(
            "INSERT INTO totp_enrollments AS t \
                 (id, realm_id, subject_id, status, secret_ciphertext, secret_nonce, key_id, \
                  issuer, account_label, created_at, updated_at) \
             VALUES ($1, app_realm_id(), $2, 'pending', $3, $4, $5, $6, $7, $8, $8) \
             ON CONFLICT (realm_id, subject_id) DO UPDATE SET \
                 status = 'pending', secret_ciphertext = EXCLUDED.secret_ciphertext, \
                 secret_nonce = EXCLUDED.secret_nonce, key_id = EXCLUDED.key_id, \
                 issuer = EXCLUDED.issuer, account_label = EXCLUDED.account_label, \
                 last_used_step = NULL, failed_attempts = 0, locked_until = NULL, \
                 confirmed_at = NULL, disabled_at = NULL, updated_at = EXCLUDED.updated_at \
             WHERE t.status <> 'active'",
        )
        .bind(Uuid::now_v7())
        .bind(sub)
        .bind(ciphertext)
        .bind(nonce.as_slice())
        .bind(key_id)
        .bind(issuer)
        .bind(account_label)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        let metadata = json!({ "key_id": key_id, "replaced": previous.map(TotpState::as_str) });
        let event = "totp.enrollment_started";
        audit(
            &mut tx,
            sub,
            "session",
            event,
            AuditOutcome::Allow,
            metadata,
        )
        .await?;
        tx.commit().await?;
        Ok(TotpProvisioning::new(&*secret, issuer, account_label))
    }

    /// Activates the pending enrolment of `sub` if `code` is a current code of its secret,
    /// which proves the authenticator app holds it. That code is spent.
    ///
    /// # Errors
    ///
    /// [`TotpError::NoPendingEnrollment`]; otherwise as [`Self::verify_code`].
    pub async fn confirm_enrollment(
        &self,
        realm: &str,
        sub: Uuid,
        code: &str,
    ) -> Result<(), TotpError> {
        self.check_code(realm, sub, code, TotpState::Pending).await
    }

    /// Checks `code` against the active enrolment of `sub`.
    ///
    /// A code is accepted once: its time step has to be later than the step of the last
    /// accepted code, and concurrent calls take turns on the row lock.
    ///
    /// # Errors
    ///
    /// [`TotpError::InvalidCode`] for a wrong or already used code; the
    /// [`TOTP_MAX_FAILED_ATTEMPTS`]th in a row locks the enrolment, and until the lock ends
    /// every call fails with [`TotpError::Locked`] whatever the code.
    /// [`TotpError::NotEnrolled`] without an active enrolment; [`TotpError::InvalidInput`]
    /// unless `code` is six digits (not counted as an attempt);
    /// [`TotpError::SecretUnavailable`]; [`TotpError::SubjectNotFound`].
    pub async fn verify_code(&self, realm: &str, sub: Uuid, code: &str) -> Result<(), TotpError> {
        self.check_code(realm, sub, code, TotpState::Active).await
    }

    async fn check_code(
        &self,
        realm: &str,
        sub: Uuid,
        code: &str,
        expected: TotpState,
    ) -> Result<(), TotpError> {
        let confirming = expected == TotpState::Pending;
        let event = if confirming {
            "totp.enrollment_confirmed"
        } else {
            "totp.verified"
        };
        let well_formed = code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit());
        let Some(code) = code.parse::<u32>().ok().filter(|_| well_formed) else {
            return Err(TotpError::InvalidInput("the code must be six digits"));
        };
        let now = (self.clock)();
        let Ok(now_step) = u64::try_from(now.unix_timestamp() / TOTP_PERIOD_SECS) else {
            return Err(TotpError::InvalidConfig("the clock is before 1970"));
        };

        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        lock_active_subject(&mut tx, sub).await?;
        let row = lock_enrollment(&mut tx, sub).await?;
        let Some(row) = row.filter(|row| row.state == Some(expected)) else {
            return Err(if confirming {
                TotpError::NoPendingEnrollment
            } else {
                TotpError::NotEnrolled
            });
        };
        if let Some(locked_until) = row.locked_until.filter(|until| *until > now) {
            let metadata = json!({ "reason": "locked" });
            audit(&mut tx, sub, "totp", event, AuditOutcome::Deny, metadata).await?;
            tx.commit().await?;
            return Err(TotpError::Locked { locked_until });
        }

        let secret = self
            .keyring
            .open(realm, sub, &row.key_id, &row.nonce, &row.ciphertext)?;
        let last_used = row.last_used_step.and_then(|step| u64::try_from(step).ok());
        let matched = matching_step(&secret, code, now_step, self.skew_steps, last_used)
            .and_then(|step| i64::try_from(step).ok());
        drop(secret);

        let Some(step) = matched else {
            let failed = row.failed_attempts.saturating_add(1);
            // The count starts over with the lock, so the lock is the whole penalty.
            let locks = failed >= TOTP_MAX_FAILED_ATTEMPTS;
            sqlx::query(
                "UPDATE totp_enrollments \
                 SET failed_attempts = $2, locked_until = $3, updated_at = $4 WHERE id = $1",
            )
            .bind(row.id)
            .bind(if locks { 0 } else { failed })
            .bind(locks.then(|| now + TOTP_LOCKOUT))
            .bind(now)
            .execute(&mut *tx)
            .await?;
            let metadata =
                json!({ "reason": "invalid", "failed_attempts": failed, "locked": locks });
            audit(&mut tx, sub, "totp", event, AuditOutcome::Deny, metadata).await?;
            tx.commit().await?;
            return Err(TotpError::InvalidCode);
        };

        let updated = sqlx::query(
            "UPDATE totp_enrollments \
             SET status = 'active', confirmed_at = COALESCE(confirmed_at, $3), \
                 last_used_step = $2, failed_attempts = 0, locked_until = NULL, updated_at = $3 \
             WHERE id = $1 AND (last_used_step IS NULL OR last_used_step < $2)",
        )
        .bind(row.id)
        .bind(step)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(TotpError::InvalidCode);
        }
        let metadata = json!({ "step": step });
        audit(&mut tx, sub, "totp", event, AuditOutcome::Allow, metadata).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Turns TOTP off for `sub` and destroys the stored secret. Also cancels a pending
    /// enrolment. Enrolling again starts from a new secret.
    ///
    /// Whether the caller may do this (a fresh sign-in, no recovery cooldown) is for the
    /// caller to decide.
    ///
    /// # Errors
    ///
    /// [`TotpError::NotEnrolled`] if there is nothing to disable;
    /// [`TotpError::SubjectNotFound`].
    pub async fn disable_totp(&self, realm: &str, sub: Uuid) -> Result<(), TotpError> {
        let now = (self.clock)();
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        lock_active_subject(&mut tx, sub).await?;
        let row = lock_enrollment(&mut tx, sub).await?;
        let Some((id, state)) = row
            .and_then(|row| Some((row.id, row.state?)))
            .filter(|(_, state)| *state != TotpState::Disabled)
        else {
            return Err(TotpError::NotEnrolled);
        };
        sqlx::query(
            "UPDATE totp_enrollments \
             SET status = 'disabled', secret_ciphertext = ''::bytea, secret_nonce = ''::bytea, \
                 failed_attempts = 0, locked_until = NULL, disabled_at = $2, updated_at = $2 \
             WHERE id = $1",
        )
        .bind(id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        let metadata = json!({ "previous": state.as_str() });
        audit(
            &mut tx,
            sub,
            "session",
            "totp.disabled",
            AuditOutcome::Allow,
            metadata,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The enrolment of `sub` as it may be shown to the subject or an operator.
    ///
    /// # Errors
    ///
    /// A storage error.
    pub async fn get_status(&self, realm: &str, sub: Uuid) -> Result<TotpStatus, TotpError> {
        type Row = (
            String,
            Option<OffsetDateTime>,
            Option<i64>,
            Option<OffsetDateTime>,
        );
        let now = (self.clock)();
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        let row: Option<Row> = sqlx::query_as(
            "SELECT status, confirmed_at, last_used_step, locked_until FROM totp_enrollments \
             WHERE realm_id = app_realm_id() AND subject_id = $1",
        )
        .bind(sub)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        let Some((status, confirmed_at, last_used_step, locked_until)) = row else {
            return Ok(TotpStatus::default());
        };
        let status = TotpState::parse(&status);
        Ok(TotpStatus {
            enrolled: status == Some(TotpState::Active),
            status,
            confirmed_at,
            last_used_at: last_used_step.and_then(|step| {
                OffsetDateTime::from_unix_timestamp(step.checked_mul(TOTP_PERIOD_SECS)?).ok()
            }),
            locked_until: locked_until.filter(|until| *until > now),
        })
    }
}

/// The latest time step within `skew` of `now_step` whose code is `code` and which is later
/// than `last_used`. Every step of the window is computed and compared in constant time.
fn matching_step(
    secret: &[u8],
    code: u32,
    now_step: u64,
    skew: u8,
    last_used: Option<u64>,
) -> Option<u64> {
    let skew = u64::from(skew);
    let mut matched = None;
    for step in now_step.saturating_sub(skew)..=now_step.saturating_add(skew) {
        let equal = bool::from(hotp_sha1(secret, step, TOTP_DIGITS).ct_eq(&code));
        if equal && last_used.is_none_or(|last| step > last) {
            matched = Some(step);
        }
    }
    matched
}

/// Locks the subject's row until the transaction ends, as every writer of this crate does
/// first (see `subject`), and fails unless the subject is active.
async fn lock_active_subject(conn: &mut PgConnection, sub: Uuid) -> Result<(), TotpError> {
    let status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM subjects WHERE realm_id = app_realm_id() AND sub = $1 FOR UPDATE",
    )
    .bind(sub)
    .fetch_optional(conn)
    .await?;
    match status.as_deref() {
        Some("active") => Ok(()),
        _ => Err(TotpError::SubjectNotFound),
    }
}

/// Locks the subject's enrolment row, if any, until the transaction ends.
async fn lock_enrollment(
    conn: &mut PgConnection,
    sub: Uuid,
) -> Result<Option<Enrollment>, TotpError> {
    type Row = (
        Uuid,
        String,
        Vec<u8>,
        Vec<u8>,
        String,
        Option<i64>,
        i32,
        Option<OffsetDateTime>,
    );
    let row: Option<Row> = sqlx::query_as(
        "SELECT id, status, secret_ciphertext, secret_nonce, key_id, last_used_step, \
                failed_attempts, locked_until \
         FROM totp_enrollments WHERE realm_id = app_realm_id() AND subject_id = $1 FOR UPDATE",
    )
    .bind(sub)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|row| Enrollment {
        id: row.0,
        state: TotpState::parse(&row.1),
        ciphertext: row.2,
        nonce: row.3,
        key_id: row.4,
        last_used_step: row.5,
        failed_attempts: row.6,
        locked_until: row.7,
    }))
}

/// Appends an event about `sub` to the realm of the transaction `conn` belongs to.
async fn audit(
    conn: &mut PgConnection,
    sub: Uuid,
    auth_method: &str,
    event_type: &str,
    outcome: AuditOutcome,
    metadata: Value,
) -> Result<(), TotpError> {
    let event = NewAuditEvent {
        tenant_id: None,
        subject_sub: Some(sub),
        actor_sub: None,
        auth_method,
        event_type,
        outcome,
        ip_country: None,
        metadata,
    };
    append_audit_event(conn, &event).await?;
    Ok(())
}
