//! What an operator manages about its own sign-in: `/admin/v1/me/*`.
//!
//! | route | answers |
//! |---|---|
//! | `GET /admin/v1/me/security` | `subject_id`, `realm_id`, `passkeys`, `recovery_codes`, `totp` |
//! | `POST /admin/v1/me/passkeys/register/start` | `challenge_id`, `options` |
//! | `POST /admin/v1/me/passkeys/register/finish` | `credential_id`, `label`, `created_at` |
//! | `DELETE /admin/v1/me/passkeys/{credential_id}` | `credential_id`, `deleted` |
//! | `POST /admin/v1/me/recovery-codes/regenerate` | `codes`, `count`, `generated_at` |
//! | `POST /admin/v1/me/totp/enroll/start` | `otpauth_uri`, `secret_base32`, `issuer`, `account_name`, `digits`, `period_seconds`, `algorithm` |
//! | `POST /admin/v1/me/totp/enroll/confirm` | `enabled`, `enabled_at` |
//! | `POST /admin/v1/me/totp/verify` | `verified`, `verified_at` |
//! | `POST /admin/v1/me/totp/disable` | `enabled`, `disabled_at` |
//!
//! Every route is behind [`super::auth::guard`] and [`super::auth::authorize`]: a live
//! session of an operator and, to change anything, the admin origin and the session's CSRF
//! token. Every change but `totp/verify` also asks for a user verification no older than
//! [`STEP_UP_MAX_AGE`], judged by the clock of the database ([`step_up`]). No route names a
//! subject or a realm: each acts on the operator of the session, in its realm, as
//! `rustsso_app` under row-level security.
//!
//! A body is a JSON object of the members the route knows (an empty body is an empty
//! object), in which no object at any depth says a member twice, and whose `credential` and
//! `credential.response` name only what a registration answer has; anything else is 400
//! `invalid_request`.
//!
//! Deleting a passkey is one transaction of this module: it locks the subject and its
//! passkeys, refuses the last one (409 `last_passkey_forbidden`), deletes, and appends
//! `admin.me.passkey.deleted`, together or not at all. The other changes are made by
//! `sso-webauthn`, each in a transaction of its own that also appends that crate's event
//! (`passkey.register`, `recovery.codes_issued`, `totp.*`), so none is made unaudited. The
//! `admin.me.*` event of such a change is appended right after it, in a second transaction:
//! if that fails the request is answered 503, and the change stays, with its first event.
//!
//! Recovery codes are those of `sso-webauthn`, which issues none in a `workforce_admin`
//! realm (`SEC-12`): there the route answers 403 `admin_self_recovery_forbidden`.
//!
//! Without [`super::ENV_TOTP_ENCRYPTION_KEY`] the four TOTP changes answer 503
//! `totp_not_configured`. No secret, code or `otpauth://` URI is ever logged or audited.

use std::collections::BTreeSet;
use std::fmt;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value, json};
use sqlx::PgConnection;
use sso_storage::{
    AuditOutcome, AuditReceipt, NewAuditEvent, RealmTx, StorageError, append_audit_event,
    begin_realm_tx,
};
use sso_webauthn::{
    CooldownGuard, EnrollmentAuthority, TOTP_DIGITS, TOTP_PERIOD_SECS, TotpError, TotpService,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;
use webauthn_rs::prelude::RegisterPublicKeyCredential;

use super::auth::{AdminError, AdminPrincipal};
use super::{AdminState, STEP_UP_MAX_AGE};

/// Longest label of a passkey, in characters.
const MAX_LABEL_CHARS: usize = 64;
/// `statement_timeout` and `lock_timeout` of the deletion, as PostgreSQL spells them.
const MUTATION_TIMEOUT: &str = "5s";

/// Why a request was refused.
#[derive(Debug)]
pub(super) enum Refusal {
    Admin(AdminError),
    Other(StatusCode, &'static str),
}

const fn conflict(code: &'static str) -> Refusal {
    Refusal::Other(StatusCode::CONFLICT, code)
}

// One by one, and not for `sso_webauthn::Error`: `AdminError` takes that for a failed
// sign-in, which nothing here is ([`passkey_refusal`]).
impl From<AdminError> for Refusal {
    fn from(err: AdminError) -> Self {
        Self::Admin(err)
    }
}

impl From<sqlx::Error> for Refusal {
    fn from(err: sqlx::Error) -> Self {
        Self::Admin(err.into())
    }
}

impl From<StorageError> for Refusal {
    fn from(err: StorageError) -> Self {
        Self::Admin(err.into())
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match self {
            Self::Admin(err) => err.into_response(),
            Self::Other(status, code) => (status, Json(json!({ "error": code }))).into_response(),
        }
    }
}

pub(super) type Answer = Result<Json<Value>, Refusal>;

/// What `sso-webauthn` refused, by its own status and code; 503 for what is not the caller's.
pub(super) fn passkey_refusal(err: &sso_webauthn::Error) -> Refusal {
    let (status, code) = err.status_and_code();
    if status.is_server_error() {
        tracing::error!(error = %err, "a change of an operator's own credentials failed");
        return AdminError::Unavailable.into();
    }
    Refusal::Other(status, code)
}

/// What the TOTP service refused. A wrong or used code is `wrong`.
fn totp_refusal(err: &TotpError, wrong: StatusCode) -> Refusal {
    match err {
        TotpError::InvalidInput(_) => AdminError::InvalidRequest.into(),
        TotpError::SubjectNotFound => AdminError::Unauthenticated.into(),
        TotpError::AlreadyActive => conflict("totp_already_enabled"),
        TotpError::NoPendingEnrollment => conflict("totp_not_pending"),
        TotpError::NotEnrolled => conflict("totp_not_enabled"),
        TotpError::InvalidCode => Refusal::Other(wrong, "invalid_totp_code"),
        TotpError::Locked { .. } => {
            Refusal::Other(StatusCode::TOO_MANY_REQUESTS, "totp_locked_out")
        }
        other => {
            tracing::error!(error = %other, "a TOTP change of an operator failed");
            AdminError::Unavailable.into()
        }
    }
}

/// Any JSON value in which no object, however deep, says a member twice. A parser that keeps
/// the last of two would read another request than the one that was looked at.
struct Unrepeated;

impl<'de> Deserialize<'de> for Unrepeated {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Any;
        impl<'de> Visitor<'de> for Any {
            type Value = Unrepeated;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON without a repeated member")
            }

            fn visit_bool<E>(self, _: bool) -> Result<Unrepeated, E> {
                Ok(Unrepeated)
            }

            fn visit_i64<E>(self, _: i64) -> Result<Unrepeated, E> {
                Ok(Unrepeated)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Unrepeated, E> {
                Ok(Unrepeated)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Unrepeated, E> {
                Ok(Unrepeated)
            }

            fn visit_str<E>(self, _: &str) -> Result<Unrepeated, E> {
                Ok(Unrepeated)
            }

            fn visit_unit<E>(self) -> Result<Unrepeated, E> {
                Ok(Unrepeated)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Unrepeated, A::Error> {
                while seq.next_element::<Unrepeated>()?.is_some() {}
                Ok(Unrepeated)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Unrepeated, A::Error> {
                let mut said = BTreeSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !said.insert(key) {
                        return Err(de::Error::custom("a repeated member"));
                    }
                    map.next_value::<Unrepeated>()?;
                }
                Ok(Unrepeated)
            }
        }
        deserializer.deserialize_any(Any)
    }
}

/// Whether `value` is an object that names no member but `allowed`.
fn names_only(value: Option<&Value>, allowed: &[&str]) -> bool {
    let members = value.and_then(Value::as_object);
    members.is_some_and(|members| members.keys().all(|key| allowed.contains(&key.as_str())))
}

/// What a browser's registration answer names (WebAuthn `RegistrationResponseJSON`).
const CREDENTIAL_MEMBERS: [&str; 7] = [
    "id",
    "rawId",
    "type",
    "response",
    "extensions",
    "clientExtensionResults",
    "authenticatorAttachment",
];
/// What its `response` names (`AuthenticatorAttestationResponseJSON`).
const ATTESTATION_MEMBERS: [&str; 6] = [
    "attestationObject",
    "clientDataJSON",
    "transports",
    "authenticatorData",
    "publicKey",
    "publicKeyAlgorithm",
];

/// The members of a JSON object body.
pub(super) struct Members(pub(super) Map<String, Value>);

impl Members {
    /// The members of `body`, which names none but `allowed`, and says nothing twice at any
    /// depth. An empty body has none. Not from an array, nor from anything else but an object.
    pub(super) fn of(body: &[u8], allowed: &[&str]) -> Result<Self, AdminError> {
        if body.is_empty() {
            return Ok(Self(Map::new()));
        }
        let unrepeated = serde_json::from_slice::<Unrepeated>(body).is_ok();
        let value = serde_json::from_slice::<Value>(body)
            .ok()
            .filter(|_| unrepeated);
        match value.filter(|value| names_only(Some(value), allowed)) {
            Some(Value::Object(members)) => Ok(Self(members)),
            _ => Err(AdminError::InvalidRequest),
        }
    }

    /// The string `key` is, or `None` if the body does not name it.
    pub(super) fn text(&mut self, key: &str) -> Result<Option<String>, AdminError> {
        match self.0.remove(key) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text)),
            Some(_) => Err(AdminError::InvalidRequest),
        }
    }

    /// The `challenge_id` and the `credential` of a registration answer.
    pub(super) fn registration(
        &mut self,
    ) -> Result<(Uuid, RegisterPublicKeyCredential), AdminError> {
        let challenge_id = self.text("challenge_id")?;
        let challenge_id = challenge_id.and_then(|id| Uuid::try_parse(&id).ok());
        // Nothing webauthn-rs would silently pass over: its types ignore what they do not know.
        let credential = self.0.remove("credential").filter(|credential| {
            names_only(Some(credential), &CREDENTIAL_MEMBERS)
                && names_only(credential.get("response"), &ATTESTATION_MEMBERS)
        });
        let credential = credential.and_then(|credential| serde_json::from_value(credential).ok());
        challenge_id
            .zip(credential)
            .ok_or(AdminError::InvalidRequest)
    }

    /// The label of a passkey: trimmed, empty if the body names none.
    pub(super) fn label(&mut self) -> Result<String, AdminError> {
        let label = self.text("label")?.unwrap_or_default();
        let label = label.trim();
        if label.chars().count() > MAX_LABEL_CHARS || label.chars().any(char::is_control) {
            return Err(AdminError::InvalidRequest);
        }
        Ok(label.to_owned())
    }
}

pub(super) fn rfc3339(at: OffsetDateTime) -> Result<String, AdminError> {
    at.format(&Rfc3339).map_err(|_| AdminError::Unavailable)
}

/// The `session_version` the session of `principal` was issued at, if that session is, at
/// this moment and by the clock of the database, unexpired and unrevoked, of a subject that
/// is active and still at that version, and verified its user within [`STEP_UP_MAX_AGE`].
async fn step_up(state: &AdminState, principal: &AdminPrincipal) -> Result<i64, AdminError> {
    let mut tx = begin_realm_tx(&state.inner.pool, &principal.realm).await?;
    let session: Option<(i64, bool)> = sqlx::query_as(
        "SELECT a.session_version, \
                a.uv_verified_at >= clock_timestamp() - make_interval(secs => $3) \
         FROM admin_sessions a \
         JOIN subjects s ON s.realm_id = a.realm_id AND s.sub = a.sub \
         WHERE a.realm_id = app_realm_id() AND a.session_id = $1 AND a.sub = $2 \
           AND a.revoked_at IS NULL AND a.expires_at > clock_timestamp() \
           AND s.status = 'active' AND s.session_version = a.session_version",
    )
    .bind(principal.session_id)
    .bind(principal.sub)
    .bind(STEP_UP_MAX_AGE.as_seconds_f64())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    match session {
        None => Err(AdminError::Unauthenticated),
        Some((_, false)) => Err(AdminError::StepUpRequired),
        Some((session_version, true)) => Ok(session_version),
    }
}

/// A transaction of `rustsso_app` that sees the realm of `principal` and nothing else.
async fn own_tx(state: &AdminState, principal: &AdminPrincipal) -> Result<RealmTx, AdminError> {
    Ok(begin_realm_tx(&state.inner.app_pool, &principal.realm).await?)
}

/// Appends the event of a change `principal` made of itself to the transaction of `conn`.
/// `metadata` must carry no secret.
async fn audit(
    conn: &mut PgConnection,
    principal: &AdminPrincipal,
    event_type: &str,
    metadata: Value,
) -> Result<AuditReceipt, StorageError> {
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
    append_audit_event(conn, &event).await
}

/// [`audit`], in a transaction of its own, for a change `sso-webauthn` has just committed
/// with its own event: when it was recorded.
async fn record(
    state: &AdminState,
    principal: &AdminPrincipal,
    event_type: &'static str,
    metadata: Value,
) -> Result<OffsetDateTime, AdminError> {
    let mut tx = own_tx(state, principal).await?;
    let receipt = audit(&mut tx, principal, event_type, metadata).await?;
    tx.commit().await?;
    state.notify(event_type, "allow", &receipt);
    Ok(receipt.occurred_at)
}

/// `credential_id, device_label, created_at, last_used_at`, and the two backup flags.
type PasskeyRow = (
    Vec<u8>,
    String,
    OffsetDateTime,
    Option<OffsetDateTime>,
    bool,
    bool,
);
/// `status, confirmed_at, last_used_step, digits, period_sec`.
type TotpRow = (String, Option<OffsetDateTime>, Option<i64>, i16, i16);

/// `GET /admin/v1/me/security`: the operator's own passkeys, how many recovery codes it has
/// left, and the state of its TOTP enrolment. No key, digest, ciphertext or code.
async fn security(State(state): State<AdminState>, principal: AdminPrincipal) -> Answer {
    let mut tx = own_tx(&state, &principal).await?;
    let passkeys: Vec<PasskeyRow> = sqlx::query_as(
        "SELECT credential_id, device_label, created_at, last_used_at, \
                COALESCE((passkey_json #>> '{cred,backup_eligible}')::boolean, false), \
                COALESCE((passkey_json #>> '{cred,backup_state}')::boolean, false) \
         FROM webauthn_credentials WHERE realm_id = app_realm_id() AND sub = $1 \
         ORDER BY created_at, credential_id",
    )
    .bind(principal.sub)
    .fetch_all(&mut *tx)
    .await?;
    let codes: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT code_id, used_at IS NULL FROM recovery_codes \
         WHERE realm_id = app_realm_id() AND sub = $1",
    )
    .bind(principal.sub)
    .fetch_all(&mut *tx)
    .await?;
    let totp: Option<TotpRow> = sqlx::query_as(
        "SELECT status, confirmed_at, last_used_step, digits, period_sec FROM totp_enrollments \
         WHERE realm_id = app_realm_id() AND subject_id = $1",
    )
    .bind(principal.sub)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut listed = Vec::with_capacity(passkeys.len());
    for (id, label, created_at, last_used_at, backup_eligible, backup_state) in passkeys {
        listed.push(json!({
            "credential_id": URL_SAFE_NO_PAD.encode(id),
            "label": Some(label).filter(|label| !label.is_empty()),
            "created_at": rfc3339(created_at)?,
            "last_used_at": last_used_at.map(rfc3339).transpose()?,
            "backup_eligible": backup_eligible,
            "backup_state": backup_state,
        }));
    }
    // The table keeps no such time: a code's id is a UUIDv7, which carries when it was made.
    let generated = codes.iter().filter_map(|(id, _)| {
        let (seconds, nanos) = id.get_timestamp()?.to_unix();
        let at = OffsetDateTime::from_unix_timestamp(i64::try_from(seconds).ok()?).ok()?;
        Some(at + time::Duration::nanoseconds(i64::from(nanos)))
    });
    let last_generated_at = generated.max().map(rfc3339).transpose()?;
    let active = matches!(&totp, Some(row) if row.0 == "active");
    let pending = matches!(&totp, Some(row) if row.0 == "pending");
    let (_, confirmed_at, last_used_step, digits, period) =
        totp.unwrap_or_else(|| (String::new(), None, None, 6, 30));
    let last_used_at = last_used_step.filter(|_| active).and_then(|step| {
        OffsetDateTime::from_unix_timestamp(step.checked_mul(i64::from(period))?).ok()
    });
    Ok(Json(json!({
        "subject_id": principal.sub,
        "realm_id": principal.realm,
        "passkeys": listed,
        "recovery_codes": {
            "remaining_count": codes.iter().filter(|(_, unused)| *unused).count(),
            "last_generated_at": last_generated_at,
        },
        "totp": {
            "enrolled": active,
            "pending_enrollment": pending,
            "enabled_at": confirmed_at.filter(|_| active).map(rfc3339).transpose()?,
            "digits": digits,
            "period_seconds": period,
            "last_used_at": last_used_at.map(rfc3339).transpose()?,
            "configured": state.inner.totp.is_some(),
        },
    })))
}

/// `POST /admin/v1/me/passkeys/register/start`: a challenge for another passkey of the
/// operator, which excludes the authenticators it has enrolled already.
async fn register_start(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    body: Bytes,
) -> Answer {
    let session_version = step_up(&state, &principal).await?;
    Members::of(&body, &["label"])?.label()?;
    let authority = EnrollmentAuthority::Session { session_version };
    let (realm, sub) = (principal.realm.as_str(), principal.sub);
    let name = sub.to_string();
    let passkeys = &state.inner.webauthn;
    let started = passkeys.start_registration(realm, sub, &authority, &name, "rustsso operator");
    let challenge = started.await.map_err(|err| passkey_refusal(&err))?;
    Ok(Json(json!({
        "challenge_id": challenge.challenge_id,
        "options": challenge.options,
    })))
}

/// `POST /admin/v1/me/passkeys/register/finish`: verifies the authenticator's answer to a
/// challenge of [`register_start`] and stores the passkey for the operator.
async fn register_finish(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    body: Bytes,
) -> Answer {
    let session_version = step_up(&state, &principal).await?;
    let mut members = Members::of(&body, &["challenge_id", "label", "credential"])?;
    let label = members.label()?;
    let (challenge_id, credential) = members.registration()?;
    let authority = EnrollmentAuthority::Session { session_version };
    let (realm, sub) = (principal.realm.as_str(), principal.sub);
    let passkeys = &state.inner.webauthn;
    let finished =
        passkeys.finish_registration(realm, sub, &authority, challenge_id, &credential, &label);
    let registered = finished.await.map_err(|err| passkey_refusal(&err))?;

    let id = registered.credential_id;
    let mut tx = own_tx(&state, &principal).await?;
    let created_at: Option<OffsetDateTime> = sqlx::query_scalar(
        "SELECT created_at FROM webauthn_credentials \
         WHERE realm_id = app_realm_id() AND sub = $1 AND credential_id = $2",
    )
    .bind(sub)
    .bind(URL_SAFE_NO_PAD.decode(&id).unwrap_or_default())
    .fetch_optional(&mut *tx)
    .await?;
    let label = Some(label).filter(|label| !label.is_empty());
    let metadata = json!({ "credential_id": id, "label": label });
    let event = "admin.me.passkey.registered";
    let receipt = audit(&mut tx, &principal, event, metadata).await?;
    tx.commit().await?;
    state.notify(event, "allow", &receipt);
    Ok(Json(json!({
        "credential_id": id,
        "label": label,
        "created_at": rfc3339(created_at.unwrap_or(receipt.occurred_at))?,
    })))
}

/// `DELETE /admin/v1/me/passkeys/{credential_id}`: removes one of the operator's passkeys,
/// never the last: an operator without one could not sign in again, and nothing in the admin
/// realm recovers an account by itself.
async fn delete_passkey(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path(id): Path<String>,
    body: Bytes,
) -> Answer {
    // The path says all there is to say: a body, whatever it is, is not this request.
    if !body.is_empty() {
        return Err(AdminError::InvalidRequest.into());
    }
    step_up(&state, &principal).await?;
    let spelled = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-');
    if !(8..=256).contains(&id.len()) || !id.bytes().all(spelled) {
        return Err(AdminError::InvalidRequest.into());
    }
    let not_found = Refusal::Other(StatusCode::NOT_FOUND, "not_found");
    // What is spelled like an id and is not the encoding of one is nobody's passkey.
    let Ok(credential_id) = URL_SAFE_NO_PAD.decode(&id) else {
        return Err(not_found);
    };

    let (realm, sub) = (principal.realm.as_str(), principal.sub);
    let mut tx = own_tx(&state, &principal).await?;
    sqlx::query(
        "SELECT set_config('statement_timeout', $1, true), set_config('lock_timeout', $1, true)",
    )
    .bind(MUTATION_TIMEOUT)
    .execute(&mut *tx)
    .await?;
    // Locks the subject's row, as every writer of `sso-webauthn` does first: two deletions
    // of one subject take turns, and the second counts what the first left.
    let allowed = CooldownGuard::assert_not_in_cooldown_tx(&mut tx, sub, "passkey:delete");
    if let Err(refusal) = allowed.await {
        tx.rollback().await?;
        let guard = CooldownGuard::new(state.inner.app_pool.clone());
        let recorded = guard.record_block(realm, sub, &refusal).await;
        return Err(passkey_refusal(recorded.as_ref().err().unwrap_or(&refusal)));
    }
    let held: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT credential_id FROM webauthn_credentials \
         WHERE realm_id = app_realm_id() AND sub = $1 FOR UPDATE",
    )
    .bind(sub)
    .fetch_all(&mut *tx)
    .await?;
    if !held.contains(&credential_id) {
        return Err(not_found);
    }
    if held.len() <= 1 {
        return Err(conflict("last_passkey_forbidden"));
    }
    sqlx::query(
        "DELETE FROM webauthn_credentials \
         WHERE realm_id = app_realm_id() AND sub = $1 AND credential_id = $2",
    )
    .bind(sub)
    .bind(&credential_id)
    .execute(&mut *tx)
    .await?;
    let metadata = json!({ "credential_id": id, "remaining": held.len() - 1 });
    let event = "admin.me.passkey.deleted";
    let receipt = audit(&mut tx, &principal, event, metadata).await?;
    tx.commit().await?;
    state.notify(event, "allow", &receipt);
    Ok(Json(json!({ "credential_id": id, "deleted": true })))
}

/// `POST /admin/v1/me/recovery-codes/regenerate`: replaces the operator's recovery codes
/// and answers the new ones, once. Refused where the realm has no self-service recovery.
async fn regenerate_recovery_codes(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    body: Bytes,
) -> Answer {
    step_up(&state, &principal).await?;
    Members::of(&body, &[])?;
    let recovery = &state.inner.recovery;
    let issued = recovery.issue_recovery_codes(&principal.realm, principal.sub);
    let codes = issued.await.map_err(|err| passkey_refusal(&err))?;
    let event = "admin.me.recovery_codes.regenerated";
    let metadata = json!({ "count": codes.len() });
    let generated_at = record(&state, &principal, event, metadata).await?;
    Ok(Json(json!({
        "count": codes.len(),
        "codes": codes,
        "generated_at": rfc3339(generated_at)?,
    })))
}

/// The TOTP service, if the deployment gave it a key.
fn totp(state: &AdminState) -> Result<&TotpService, Refusal> {
    let unconfigured = Refusal::Other(StatusCode::SERVICE_UNAVAILABLE, "totp_not_configured");
    state.inner.totp.as_ref().ok_or(unconfigured)
}

/// The `code` of a body that names nothing else, or `None` if it does not name one.
fn code(body: &[u8]) -> Result<Option<String>, AdminError> {
    Members::of(body, &["code"])?.text("code")
}

/// `POST /admin/v1/me/totp/enroll/start`: a new secret for the operator's authenticator
/// app, answered once. No code is accepted before [`totp_enroll_confirm`].
async fn totp_enroll_start(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    body: Bytes,
) -> Answer {
    step_up(&state, &principal).await?;
    Members::of(&body, &[])?;
    let totp = totp(&state)?;
    // What the app shows: where the operator signs in, and as whom. A label takes no `:`.
    let host = super::super::origin_host(&state.inner.origin);
    let issuer = host.filter(|host| !host.contains(':')).unwrap_or("rustsso");
    let account = format!("{}/{}", principal.realm, principal.sub);
    let started = totp.start_enrollment(&principal.realm, principal.sub, issuer, &account);
    let provisioning = started
        .await
        .map_err(|err| totp_refusal(&err, StatusCode::BAD_REQUEST))?;
    let event = "admin.me.totp.enroll_started";
    record(&state, &principal, event, json!({})).await?;
    Ok(Json(json!({
        "otpauth_uri": provisioning.otpauth_uri(),
        "secret_base32": provisioning.secret_base32(),
        "issuer": issuer,
        "account_name": account,
        "digits": TOTP_DIGITS,
        "period_seconds": TOTP_PERIOD_SECS,
        "algorithm": "SHA1",
    })))
}

/// `POST /admin/v1/me/totp/enroll/confirm`: turns TOTP on with a first code of the secret
/// [`totp_enroll_start`] answered. That code is spent.
async fn totp_enroll_confirm(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    body: Bytes,
) -> Answer {
    step_up(&state, &principal).await?;
    let code = code(&body)?.ok_or(AdminError::InvalidRequest)?;
    let totp = totp(&state)?;
    let (realm, sub) = (principal.realm.as_str(), principal.sub);
    let confirmed = totp.confirm_enrollment(realm, sub, &code).await;
    confirmed.map_err(|err| totp_refusal(&err, StatusCode::BAD_REQUEST))?;
    let recorded = record(&state, &principal, "admin.me.totp.enabled", json!({})).await?;
    let status = totp.get_status(realm, sub).await;
    let status = status.map_err(|err| totp_refusal(&err, StatusCode::BAD_REQUEST))?;
    let enabled_at = status.confirmed_at.unwrap_or(recorded);
    Ok(Json(
        json!({ "enabled": true, "enabled_at": rfc3339(enabled_at)? }),
    ))
}

/// `POST /admin/v1/me/totp/verify`: checks a code of the operator's enrolment. A code is
/// accepted once. The one change that asks for no fresh user verification.
async fn totp_verify(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    body: Bytes,
) -> Answer {
    let code = code(&body)?.ok_or(AdminError::InvalidRequest)?;
    let totp = totp(&state)?;
    let verified = totp
        .verify_code(&principal.realm, principal.sub, &code)
        .await;
    verified.map_err(|err| totp_refusal(&err, StatusCode::UNAUTHORIZED))?;
    let verified_at = record(&state, &principal, "admin.me.totp.verified", json!({})).await?;
    Ok(Json(
        json!({ "verified": true, "verified_at": rfc3339(verified_at)? }),
    ))
}

/// `POST /admin/v1/me/totp/disable`: turns TOTP off and destroys its secret, or cancels an
/// enrolment that was not confirmed. A `code`, if the body names one, must be good first.
async fn totp_disable(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    body: Bytes,
) -> Answer {
    step_up(&state, &principal).await?;
    let code = code(&body)?;
    let totp = totp(&state)?;
    let (realm, sub) = (principal.realm.as_str(), principal.sub);
    let wrong = StatusCode::UNAUTHORIZED;
    if let Some(code) = code {
        let verified = totp.verify_code(realm, sub, &code).await;
        verified.map_err(|err| totp_refusal(&err, wrong))?;
    }
    let disabled = totp.disable_totp(realm, sub).await;
    disabled.map_err(|err| totp_refusal(&err, wrong))?;
    let disabled_at = record(&state, &principal, "admin.me.totp.disabled", json!({})).await?;
    Ok(Json(
        json!({ "enabled": false, "disabled_at": rfc3339(disabled_at)? }),
    ))
}

/// The routes of the operator's own security settings. [`super::build_admin_router`] puts
/// them behind the session.
pub(super) fn router(state: AdminState) -> Router {
    Router::new()
        .route("/admin/v1/me/security", get(security))
        .route("/admin/v1/me/passkeys/register/start", post(register_start))
        .route(
            "/admin/v1/me/passkeys/register/finish",
            post(register_finish),
        )
        .route(
            "/admin/v1/me/passkeys/{credential_id}",
            delete(delete_passkey),
        )
        .route(
            "/admin/v1/me/recovery-codes/regenerate",
            post(regenerate_recovery_codes),
        )
        .route("/admin/v1/me/totp/enroll/start", post(totp_enroll_start))
        .route(
            "/admin/v1/me/totp/enroll/confirm",
            post(totp_enroll_confirm),
        )
        .route("/admin/v1/me/totp/verify", post(totp_verify))
        .route("/admin/v1/me/totp/disable", post(totp_disable))
        .with_state(state)
}
