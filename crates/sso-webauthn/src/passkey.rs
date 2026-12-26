//! Passkey registration and sign-in with mandatory user verification.

use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::types::Json;
use sso_storage::{AuditOutcome, RealmTx, begin_realm_tx};
use time::OffsetDateTime;
use uuid::Uuid;
use webauthn_rs::prelude::{
    Credential, DiscoverableAuthentication, Passkey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Url, Webauthn, WebauthnBuilder, WebauthnError,
};

use crate::challenge::{Ceremony, ChallengeStore};
use crate::cooldown::CooldownGuard;
use crate::reenrollment::ReEnrollmentKey;
use crate::subject::lock_active_subject;
use crate::{Error, audit};

/// `amr` of a passkey sign-in: a hardware-held key plus user verification.
pub const AMR_PASSKEY_UV: [&str; 2] = ["hwk", "uv"];
/// `acr` of a passkey sign-in: phishing-resistant (`OpenID` EAP ACR Values 1.0).
pub const ACR_PASSKEY_UV: &str = "phr";

const MAX_NAME_CHARS: usize = 128;
const MAX_DEVICE_LABEL_CHARS: usize = 64;

/// Relying-party settings, shared by every realm served from the same origin.
#[derive(Debug, Clone)]
pub struct WebAuthnConfig {
    /// Relying-party id: the origin's domain or a registrable suffix of it.
    pub rp_id: String,
    /// Origin the browser reports, e.g. `https://sso.example.com`.
    pub rp_origin: String,
    /// Name shown by the authenticator.
    pub rp_name: String,
}

/// What entitles a request to enrol a passkey for a subject.
#[derive(Clone, PartialEq, Eq)]
pub enum EnrollmentAuthority {
    /// A session of the subject, issued while the subject was at this `session_version`.
    /// It is refused once the subject has moved on: a recovery, sign-out or erasure ended it.
    Session {
        /// `subjects.session_version` when the session was issued.
        session_version: i64,
    },
    /// The re-enrolment token of the subject's last recovery. It enrols one passkey, for a
    /// subject that has none, and is spent by doing so.
    ReEnrollmentToken(String),
}

impl fmt::Debug for EnrollmentAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session { session_version } => f
                .debug_struct("Session")
                .field("session_version", session_version)
                .finish(),
            Self::ReEnrollmentToken(_) => f.write_str("ReEnrollmentToken([REDACTED])"),
        }
    }
}

/// A started registration: send `options` to `navigator.credentials.create()`.
#[derive(Debug, Serialize)]
pub struct RegistrationChallenge {
    /// Present this to finish the ceremony, within [`crate::CHALLENGE_TTL`] and once.
    pub challenge_id: Uuid,
    /// The `PublicKeyCredentialCreationOptions` (`{"publicKey": ...}`), with user verification
    /// and a discoverable credential required.
    pub options: Value,
}

/// A started sign-in: send `options` to `navigator.credentials.get()`.
#[derive(Debug, Serialize)]
pub struct AuthenticationChallenge {
    /// Present this to finish the ceremony, within [`crate::CHALLENGE_TTL`] and once.
    pub challenge_id: Uuid,
    /// The `PublicKeyCredentialRequestOptions` (`{"publicKey": ...}`), with user verification
    /// required and no `allowCredentials`: the authenticator offers its discoverable
    /// credentials for this relying party.
    pub options: Value,
}

/// A stored passkey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegisteredPasskey {
    /// The credential id in base64url, as the browser reports it in `PublicKeyCredential.id`.
    pub credential_id: String,
    /// Label chosen by the user.
    pub device_label: String,
}

/// A verified passkey sign-in, usable as first factor or as step-up MFA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthenticationOutcome {
    /// The authenticated subject.
    pub sub: Uuid,
    /// Authentication methods: always [`AMR_PASSKEY_UV`].
    pub amr: [&'static str; 2],
    /// Authentication context class: always [`ACR_PASSKEY_UV`].
    pub acr: &'static str,
    /// When the assertion was verified.
    #[serde(with = "time::serde::timestamp")]
    pub auth_time: OffsetDateTime,
}

/// Passkey ceremonies.
///
/// User verification (PIN or biometric) is required in every ceremony of every realm, which
/// covers the admin realm and passkey-only accounts; a response without it is rejected.
///
/// Every write locks the subject's row first (see `subject`), so it cannot interleave with an
/// erasure or a recovery of the same subject.
#[derive(Debug, Clone)]
pub struct WebAuthnService {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    webauthn: Webauthn,
    pool: PgPool,
    cooldown: CooldownGuard,
    challenges: ChallengeStore,
    re_enrollment_key: ReEnrollmentKey,
}

impl WebAuthnService {
    /// `pool` must be connected as the application role. `re_enrollment_key` must be the key
    /// the `RecoveryService` issues its tokens with.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] if the origin is not a URL or does not belong to `rp_id`.
    pub fn new(
        pool: PgPool,
        config: &WebAuthnConfig,
        re_enrollment_key: ReEnrollmentKey,
    ) -> Result<Self, Error> {
        let origin = Url::parse(&config.rp_origin)
            .map_err(|err| Error::InvalidConfig(format!("rp_origin: {err}")))?;
        let webauthn = WebauthnBuilder::new(&config.rp_id, &origin)
            .and_then(|builder| builder.rp_name(&config.rp_name).build())
            .map_err(|err| Error::InvalidConfig(err.to_string()))?;
        Ok(Self {
            inner: Arc::new(Inner {
                webauthn,
                cooldown: CooldownGuard::new(pool.clone()),
                pool,
                challenges: ChallengeStore::default(),
                re_enrollment_key,
            }),
        })
    }

    /// The `session_version` the subject must be at for `authority` to hold. Checks what can
    /// be checked without the database: a re-enrolment token's signature, binding and expiry.
    fn required_session_version(
        &self,
        realm: &str,
        sub: Uuid,
        authority: &EnrollmentAuthority,
    ) -> Result<i64, Error> {
        match authority {
            EnrollmentAuthority::Session { session_version } => Ok(*session_version),
            EnrollmentAuthority::ReEnrollmentToken(token) => {
                let now = OffsetDateTime::now_utc();
                self.inner.re_enrollment_key.verify(realm, sub, token, now)
            }
        }
    }

    /// Passes if `sub` is active, still at `session_version`, and may enrol a passkey now;
    /// holds the subject lock.
    ///
    /// A session may enrol the first passkey at any time, and further ones outside a recovery
    /// cooldown. A re-enrolment token enrols the first passkey only.
    async fn assert_may_enrol(
        tx: &mut RealmTx,
        sub: Uuid,
        authority: &EnrollmentAuthority,
        session_version: i64,
    ) -> Result<(), Error> {
        let current = lock_active_subject(tx, sub).await?;
        let has_passkey: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM webauthn_credentials WHERE sub = $1)")
                .bind(sub)
                .fetch_one(&mut **tx)
                .await?;
        match authority {
            EnrollmentAuthority::Session { .. } if current != session_version => {
                Err(Error::SessionSuperseded)
            }
            EnrollmentAuthority::Session { .. } if has_passkey => {
                CooldownGuard::assert_not_in_cooldown_tx(tx, sub, "passkey:register").await
            }
            EnrollmentAuthority::ReEnrollmentToken(_)
                if current != session_version || has_passkey =>
            {
                Err(Error::InvalidReEnrollmentToken)
            }
            _ => Ok(()),
        }
    }

    /// Starts registering a passkey for `sub`, on the strength of `authority`.
    ///
    /// `user_name` and `display_name` are shown by the authenticator and are not stored here.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidReEnrollmentToken`] or [`Error::SessionSuperseded`] if `authority`
    /// does not hold for the subject's current `session_version`;
    /// [`Error::SubjectNotFound`] unless `sub` is an active subject of `realm`;
    /// [`Error::InCooldown`] if the subject already has a passkey and is inside a recovery
    /// cooldown; [`Error::InvalidInput`] for a blank or oversized name.
    pub async fn start_registration(
        &self,
        realm: &str,
        sub: Uuid,
        authority: &EnrollmentAuthority,
        user_name: &str,
        display_name: &str,
    ) -> Result<RegistrationChallenge, Error> {
        for name in [user_name, display_name] {
            if name.trim().is_empty() || name.chars().count() > MAX_NAME_CHARS {
                return Err(Error::InvalidInput("user_name / display_name"));
            }
        }
        let session_version = self.required_session_version(realm, sub, authority)?;
        let mut tx = begin_realm_tx(&self.inner.pool, realm).await?;
        if let Err(err) = Self::assert_may_enrol(&mut tx, sub, authority, session_version).await {
            return Err(self.inner.cooldown.refused(tx, realm, sub, err).await);
        }
        let registered: Vec<Vec<u8>> =
            sqlx::query_scalar("SELECT credential_id FROM webauthn_credentials WHERE sub = $1")
                .bind(sub)
                .fetch_all(&mut *tx)
                .await?;
        tx.rollback().await?;

        let (options, state) = self
            .inner
            .webauthn
            .start_passkey_registration(sub, user_name, display_name, Some(registered))
            .map_err(Error::RegistrationRejected)?;
        // Sign-in asks for no particular credential, so the passkey must be discoverable.
        let mut options = serde_json::to_value(options)?;
        let selection = &mut options["publicKey"]["authenticatorSelection"];
        selection["residentKey"] = json!("required");
        selection["requireResidentKey"] = json!(true);
        let challenge_id = self
            .inner
            .challenges
            .put(Ceremony::Registration, realm, sub, &state)?;
        Ok(RegistrationChallenge {
            challenge_id,
            options,
        })
    }

    /// Verifies the authenticator's response and stores the new passkey.
    ///
    /// The challenge is consumed before anything else is looked at, so no failure of this
    /// call leaves it usable. `authority` is judged again, in the transaction that stores the
    /// passkey and under the subject's row lock: the subject must still be at the
    /// `session_version` the session or token was issued for. A re-enrolment token is spent
    /// in that transaction by raising `session_version`, so it enrols exactly one passkey.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidChallenge`] unless `challenge_id` was started for this realm and
    /// subject, is unexpired and unused; [`Error::InvalidInput`] for an oversized label;
    /// [`Error::UserVerificationRequired`] or [`Error::RegistrationRejected`] if the response
    /// does not verify; [`Error::InvalidReEnrollmentToken`], [`Error::SessionSuperseded`],
    /// [`Error::SubjectNotFound`] and [`Error::InCooldown`] as for
    /// [`Self::start_registration`]; [`Error::CredentialAlreadyRegistered`] if the credential
    /// id is taken.
    pub async fn finish_registration(
        &self,
        realm: &str,
        sub: Uuid,
        authority: &EnrollmentAuthority,
        challenge_id: Uuid,
        credential: &RegisterPublicKeyCredential,
        device_label: &str,
    ) -> Result<RegisteredPasskey, Error> {
        let (_, state): (_, PasskeyRegistration) =
            self.inner
                .challenges
                .take(challenge_id, Ceremony::Registration, realm, Some(sub))?;
        if device_label.chars().count() > MAX_DEVICE_LABEL_CHARS
            || device_label.chars().any(char::is_control)
        {
            return Err(Error::InvalidInput("device_label"));
        }
        let session_version = self.required_session_version(realm, sub, authority)?;
        let passkey = self
            .inner
            .webauthn
            .finish_passkey_registration(credential, &state)
            .map_err(|err| match err {
                WebauthnError::UserNotVerified => Error::UserVerificationRequired,
                other => Error::RegistrationRejected(other),
            })?;

        let mut tx = begin_realm_tx(&self.inner.pool, realm).await?;
        if let Err(err) = Self::assert_may_enrol(&mut tx, sub, authority, session_version).await {
            return Err(self.inner.cooldown.refused(tx, realm, sub, err).await);
        }
        if let EnrollmentAuthority::ReEnrollmentToken(token) = authority {
            // The token may have expired while waiting for the subject lock. A separate
            // statement observes the wall clock after that wait, unlike now().
            let db_now: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(&mut *tx)
                .await?;
            self.inner
                .re_enrollment_key
                .verify(realm, sub, token, db_now)?;
        }
        // The credential id is unique across realms.
        let inserted = sqlx::query(
            "INSERT INTO webauthn_credentials \
                 (credential_id, realm_id, sub, passkey_json, uv_verified, device_label) \
             VALUES ($1, app_realm_id(), $2, $3, TRUE, $4) \
             ON CONFLICT (credential_id) DO NOTHING",
        )
        .bind(passkey.cred_id().as_slice())
        .bind(sub)
        .bind(Json(&passkey))
        .bind(device_label)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if inserted != 1 {
            return Err(Error::CredentialAlreadyRegistered);
        }
        let by_token = matches!(authority, EnrollmentAuthority::ReEnrollmentToken(_));
        if by_token {
            // Spends the token: it is bound to the version this leaves behind.
            sqlx::query("UPDATE subjects SET session_version = session_version + 1 WHERE sub = $1")
                .bind(sub)
                .execute(&mut *tx)
                .await?;
        }
        let auth_method = if by_token {
            "re_enrollment_token"
        } else {
            "session"
        };
        audit::record(
            &mut tx,
            sub,
            auth_method,
            "passkey.register",
            AuditOutcome::Allow,
            json!({ "device_label": device_label }),
        )
        .await?;
        tx.commit().await?;
        Ok(RegisteredPasskey {
            credential_id: URL_SAFE_NO_PAD.encode(passkey.cred_id()),
            device_label: device_label.to_owned(),
        })
    }

    /// Starts a passkey sign-in (or step-up) in `realm`.
    ///
    /// The answer names no subject and no credential: `allowCredentials` is empty and the
    /// authenticator picks among its discoverable credentials. It is built without looking
    /// at any account, so it cannot tell a caller whether an account exists, is active or
    /// how many passkeys it has. Who signs in is learnt from the response, in
    /// [`Self::finish_authentication`].
    ///
    /// # Errors
    ///
    /// [`Error::TooManyPendingChallenges`] if the sign-in pool is full.
    pub fn start_authentication(&self, realm: &str) -> Result<AuthenticationChallenge, Error> {
        let (options, state) = self
            .inner
            .webauthn
            .start_discoverable_authentication()
            .map_err(|_| Error::AuthenticationFailed)?;
        let mut options = serde_json::to_value(options)?;
        // The library presets conditional mediation (autofill); that choice is the client's.
        if let Some(options) = options.as_object_mut() {
            options.remove("mediation");
        }
        let challenge_id =
            self.inner
                .challenges
                .put(Ceremony::Authentication, realm, Uuid::nil(), &state)?;
        Ok(AuthenticationChallenge {
            challenge_id,
            options,
        })
    }

    /// Verifies the authenticator's assertion.
    ///
    /// The response names the subject (its user handle) and the credential. After the
    /// assertion verifies against that stored passkey, the subject row and then the credential
    /// row are locked. The credential id and public key must still match the verified pair.
    /// The signature counter is compared with the stored one: unless both
    /// are zero (an authenticator without a counter), the new value must be strictly greater.
    /// Anything else is a replay or a cloned authenticator and is refused.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidChallenge`] unless `challenge_id` was started for this realm, is
    /// unexpired and unused; [`Error::UserVerificationRequired`] if the authenticator did not
    /// verify the user; [`Error::AuthenticationFailed`] if the response names no active
    /// subject with that credential, the assertion does not verify, or the signature counter
    /// did not advance. Refusals of a response that names a stored credential are written to
    /// the audit log.
    pub async fn finish_authentication(
        &self,
        realm: &str,
        challenge_id: Uuid,
        credential: &PublicKeyCredential,
    ) -> Result<AuthenticationOutcome, Error> {
        let (_, state): (_, DiscoverableAuthentication) =
            self.inner
                .challenges
                .take(challenge_id, Ceremony::Authentication, realm, None)?;
        let Ok((sub, credential_id)) = self
            .inner
            .webauthn
            .identify_discoverable_authentication(credential)
        else {
            return Err(Error::AuthenticationFailed);
        };
        let mut tx = begin_realm_tx(&self.inner.pool, realm).await?;
        let known: Option<Json<Passkey>> = sqlx::query_scalar(
            "SELECT c.passkey_json FROM webauthn_credentials c \
             JOIN subjects s ON s.sub = c.sub \
             WHERE c.credential_id = $1 AND c.sub = $2 AND s.status = 'active'",
        )
        .bind(credential_id)
        .bind(sub)
        .fetch_optional(&mut *tx)
        .await?;
        // Not audited: nothing here shows that the caller holds anything of a real account.
        let Some(Json(known)) = known else {
            return Err(Error::AuthenticationFailed);
        };

        let verified = self
            .inner
            .webauthn
            .finish_discoverable_authentication_v2(credential, state, &known);
        let result = match verified {
            // The library already requires verification; this keeps the guarantee local.
            Ok(result) if result.user_verified() => result,
            Ok(_) | Err(WebauthnError::UserNotVerified) => {
                let err = Error::UserVerificationRequired;
                return Err(refuse(tx, sub, "user_verification_required", err).await);
            }
            Err(_) => {
                let err = Error::AuthenticationFailed;
                return Err(refuse(tx, sub, "assertion_rejected", err).await);
            }
        };

        // Subject first, then credential: the lock order of every writer in this crate.
        if lock_active_subject(&mut tx, sub).await.is_err() {
            let err = Error::AuthenticationFailed;
            return Err(refuse(tx, sub, "subject_not_active", err).await);
        }
        let stored: Option<Json<Passkey>> = sqlx::query_scalar(
            "SELECT passkey_json FROM webauthn_credentials \
             WHERE credential_id = $1 AND sub = $2 FOR UPDATE",
        )
        .bind(result.cred_id().as_slice())
        .bind(sub)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(Json(mut passkey)) = stored else {
            let err = Error::AuthenticationFailed;
            return Err(refuse(tx, sub, "credential_removed", err).await);
        };
        // A concurrent replacement can reuse the id and even the same counter.
        if passkey.cred_id() != known.cred_id()
            || passkey.get_public_key() != known.get_public_key()
        {
            let err = Error::AuthenticationFailed;
            return Err(refuse(tx, sub, "credential_replaced", err).await);
        }
        let stored_counter = Credential::from(passkey.clone()).counter;
        if !counter_advanced(stored_counter, result.counter()) {
            let err = Error::AuthenticationFailed;
            return Err(refuse(tx, sub, "sign_counter_not_advanced", err).await);
        }

        passkey.update_credential(&result);
        sqlx::query(
            "UPDATE webauthn_credentials SET passkey_json = $2, last_used_at = now() \
             WHERE credential_id = $1",
        )
        .bind(result.cred_id().as_slice())
        .bind(Json(&passkey))
        .execute(&mut *tx)
        .await?;
        audit::record(
            &mut tx,
            sub,
            "passkey",
            "passkey.authenticate",
            AuditOutcome::Allow,
            json!({ "amr": AMR_PASSKEY_UV, "acr": ACR_PASSKEY_UV }),
        )
        .await?;
        tx.commit().await?;
        Ok(AuthenticationOutcome {
            sub,
            amr: AMR_PASSKEY_UV,
            acr: ACR_PASSKEY_UV,
            auth_time: OffsetDateTime::now_utc(),
        })
    }

    /// Deletes one of the subject's passkeys. Refused during a recovery cooldown.
    ///
    /// # Errors
    ///
    /// [`Error::SubjectNotFound`] unless the subject is active; [`Error::InCooldown`] while
    /// it is locked after a recovery; [`Error::CredentialNotFound`] if it has no such
    /// credential.
    pub async fn delete_credential(
        &self,
        realm: &str,
        sub: Uuid,
        credential_id: &[u8],
    ) -> Result<(), Error> {
        let mut tx = begin_realm_tx(&self.inner.pool, realm).await?;
        let allowed = CooldownGuard::assert_not_in_cooldown_tx(&mut tx, sub, "passkey:delete");
        if let Err(err) = allowed.await {
            return Err(self.inner.cooldown.refused(tx, realm, sub, err).await);
        }
        let deleted =
            sqlx::query("DELETE FROM webauthn_credentials WHERE credential_id = $1 AND sub = $2")
                .bind(credential_id)
                .bind(sub)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        if deleted != 1 {
            return Err(Error::CredentialNotFound);
        }
        audit::record(
            &mut tx,
            sub,
            "session",
            "passkey.delete",
            AuditOutcome::Allow,
            json!({}),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

/// Whether an assertion's signature counter is acceptable against the stored one: both zero
/// (the authenticator has no counter), or strictly greater.
fn counter_advanced(stored: u32, presented: u32) -> bool {
    (stored == 0 && presented == 0) || presented > stored
}

/// Commits an audit event for a refused sign-in and returns the error to report: `err`, or
/// the storage failure if the event could not be written. Nothing else was written in `tx`.
async fn refuse(mut tx: RealmTx, sub: Uuid, reason: &'static str, err: Error) -> Error {
    let logged = async {
        audit::record(
            &mut tx,
            sub,
            "passkey",
            "passkey.authenticate",
            AuditOutcome::Deny,
            json!({ "reason": reason }),
        )
        .await?;
        tx.commit().await?;
        Ok::<_, Error>(())
    };
    logged.await.err().unwrap_or(err)
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sqlx::postgres::PgPoolOptions;
    use sso_crypto::SecretBytes;

    use super::{WebAuthnConfig, WebAuthnService, counter_advanced};
    use crate::{Error, ReEnrollmentKey};

    /// A service whose pool never connects.
    fn service(rp_id: &str, rp_origin: &str) -> Result<WebAuthnService, Error> {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .unwrap();
        let config = WebAuthnConfig {
            rp_id: rp_id.into(),
            rp_origin: rp_origin.into(),
            rp_name: "rustsso".into(),
        };
        let key = ReEnrollmentKey::new(&SecretBytes::new(vec![7; 32])).unwrap();
        WebAuthnService::new(pool, &config, key)
    }

    #[tokio::test]
    async fn the_configuration_is_validated() {
        assert!(service("sso.example.com", "https://sso.example.com").is_ok());
        assert!(service("example.com", "https://sso.example.com").is_ok());
        for (rp_id, rp_origin) in [
            ("sso.example.com", "https://evil.example.net"),
            ("sso.example.com", "not a url"),
        ] {
            assert!(
                matches!(service(rp_id, rp_origin), Err(Error::InvalidConfig(_))),
                "{rp_id} {rp_origin}"
            );
        }
    }

    // Starting a sign-in reads no account, so its answer cannot depend on one: it is built
    // here with a pool that cannot reach a database.
    #[tokio::test]
    async fn starting_a_sign_in_names_no_credential_and_reads_no_account() {
        let service = service("sso.example.com", "https://sso.example.com").unwrap();
        let first = service.start_authentication("ecosystem").unwrap();
        let second = service.start_authentication("admin").unwrap();
        assert_ne!(first.challenge_id, second.challenge_id);
        for challenge in [first, second] {
            let mut options = challenge.options;
            let challenge = options["publicKey"]["challenge"].take();
            assert_eq!(
                challenge.as_str().map(str::len),
                Some(43),
                "32 random bytes"
            );
            assert_eq!(
                options,
                json!({ "publicKey": {
                    "challenge": null,
                    "timeout": 300_000,
                    "rpId": "sso.example.com",
                    "allowCredentials": [],
                    "userVerification": "required",
                    "extensions": { "uvm": true },
                } })
            );
        }
    }

    #[test]
    fn a_signature_counter_must_strictly_advance_unless_unsupported() {
        assert!(counter_advanced(0, 0), "authenticator without a counter");
        assert!(counter_advanced(0, 1));
        assert!(counter_advanced(5, 6));
        assert!(counter_advanced(5, u32::MAX));
        for (stored, presented) in [(5, 5), (5, 4), (5, 0), (1, 0), (u32::MAX, u32::MAX)] {
            assert!(!counter_advanced(stored, presented), "{stored} {presented}");
        }
    }
}
