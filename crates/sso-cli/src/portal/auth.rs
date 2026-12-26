//! Hosted sign-up and sign-in, the second factor, and OAuth consent.
//!
//! A sign-up creates nothing until it finishes: the passkey ceremony is held in memory, and
//! one transaction then spends the invitation, stores the subject, its profile, its passkey
//! and its session, and appends the audit event. A sign-in of a subject with TOTP gets an
//! `mfa_pending` session; `POST /auth/v1/mfa/verify` revokes it and issues a new one in one
//! transaction, so the token from before the second factor never becomes a signed-in one.

use std::fmt::Write as _;
use std::future::Future;
use std::pin::Pin;
use std::time::Instant;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgConnection;
use sqlx::types::Json as Jsonb;
use sso_crypto::hash::sha256;
use sso_storage::{AuditOutcome, StorageError, begin_realm_tx};
use sso_webauthn::{AuthenticationChallenge, CHALLENGE_TTL};
use time::OffsetDateTime;
use uuid::Uuid;
use webauthn_rs::prelude::{
    Passkey, PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential, WebauthnError,
};

use super::{
    Me, PortalError, PortalState, Profile, Reply, Seg, SignupMode, St, audit, opaque, session,
    strict,
};

/// Sign-ups that may be between `start` and `finish` at once.
const MAX_PENDING_SIGNUPS: usize = 4096;
const INVALID_INVITE: PortalError = PortalError::forbidden("invalid_invite_code");
const UNAUTHORIZED: StatusCode = StatusCode::UNAUTHORIZED;

/// Whether the invitation with the code digest `$1` can be used by the address `$2`.
const INVITE_USABLE: &str = "SELECT EXISTS (SELECT 1 FROM realm_signup_invites \
     WHERE realm_id = app_realm_id() AND code_hash = $1 AND revoked_at IS NULL \
       AND expires_at > clock_timestamp() AND use_count < max_uses \
       AND (allowed_email IS NULL OR allowed_email = $2))";
/// Spends one use of it: one statement that itself requires a use to be left, so of two
/// sign-ups racing for the last one, one changes no row.
const SPEND_INVITE: &str = "UPDATE realm_signup_invites SET use_count = use_count + 1 \
     WHERE realm_id = app_realm_id() AND code_hash = $1 AND revoked_at IS NULL \
       AND expires_at > clock_timestamp() AND use_count < max_uses \
       AND (allowed_email IS NULL OR allowed_email = $2)";
/// The lock the federation broker takes for the same address, so an address is given to
/// one account whichever way two first sign-ins arrive.
const LOCK_EMAIL: &str = "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))";
const EMAIL_KNOWN: &str = "SELECT EXISTS (SELECT 1 FROM identities \
     WHERE realm_id = app_realm_id() AND email_hash = $1)";
/// The subject, its identity and its passkey. The credential id is unique across realms:
/// a taken one stores no row.
const CREATE_ACCOUNT: &str = "WITH subject AS ( \
         INSERT INTO subjects (sub, realm_id, status, home_region, declared_country) \
         VALUES ($1, app_realm_id(), 'active', $2, $3)), \
     identity AS ( \
         INSERT INTO identities (identity_id, realm_id, sub, provider, provider_sub, email_hash) \
         VALUES ($4, app_realm_id(), $1, 'passkey', $1::text, $5)) \
     INSERT INTO webauthn_credentials \
         (credential_id, realm_id, sub, passkey_json, uv_verified, device_label) \
     VALUES ($6, app_realm_id(), $1, $7, TRUE, $8) ON CONFLICT (credential_id) DO NOTHING";
const SESSION_VERSION: &str = "SELECT session_version FROM subjects \
     WHERE realm_id = app_realm_id() AND sub = $1 AND status = 'active'";
const HAS_TOTP: &str = "SELECT EXISTS (SELECT 1 FROM totp_enrollments \
     WHERE realm_id = app_realm_id() AND subject_id = $1 AND status = 'active')";
const SPEND_RECOVERY_CODE: &str = "UPDATE recovery_codes SET used_at = now() \
     WHERE realm_id = app_realm_id() AND sub = $1 AND code_hash = $2 AND used_at IS NULL";
const UNUSED_RECOVERY_CODES: &str = "SELECT count(*) FROM recovery_codes \
     WHERE realm_id = app_realm_id() AND sub = $1 AND used_at IS NULL";

/// A started sign-up. Nothing of it is in the database.
pub(super) struct PendingSignup {
    realm: String,
    sub: Uuid,
    email: String,
    display_name: String,
    /// SHA-256 of the invitation code, in an `invite_only` realm.
    invite: Option<[u8; 32]>,
    registration: PasskeyRegistration,
    expires: Instant,
}

/// `GET /auth/v1/realms/{realm}/config`: what the sign-in page of `realm` may offer.
pub(super) async fn config(State(state): St, Path(realm): Seg) -> Reply {
    let portal = state.realm(&realm)?;
    Ok(Json(json!({
        "realm_slug": realm,
        "display_name": portal.display_name,
        "signup_mode": portal.signup_mode,
        "passkey_enabled": true,
        "totp_configured": state.inner.totp.is_some(),
        "external_idps": portal.external_idps,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignupStart {
    email: String,
    display_name: Option<String>,
    invite_code: Option<String>,
}

/// `POST /auth/v1/realms/{realm}/signup/start`: a passkey registration challenge for an
/// account that does not exist yet. `403 signup_disabled` in a closed realm, and
/// `403 invalid_invite_code` in an `invite_only` one without a usable invitation.
pub(super) async fn signup_start(State(state): St, Path(realm): Seg, body: Bytes) -> Reply {
    let inner = &state.inner;
    let mode = state.realm(&realm)?.signup_mode;
    if mode == SignupMode::Closed {
        return Err(PortalError::forbidden("signup_disabled"));
    }
    let body: SignupStart = strict(&body)?;
    // The one spelling the address is hashed, bound to an invitation and stored in.
    let email = body.email.trim().to_lowercase();
    let shaped = |(local, domain): (&str, &str)| !local.is_empty() && domain.contains('.');
    let plain = |c: char| !(c.is_control() || c.is_whitespace() || c == ':');
    let email_ok = email.rsplit_once('@').is_some_and(shaped) && email.chars().all(plain);
    let display_name = body.display_name.unwrap_or_else(|| email.clone());
    let display_name = display_name.trim().to_owned();
    let name_ok = !display_name.is_empty() && !display_name.chars().any(char::is_control);
    if !email_ok || email.len() > 254 || !name_ok || display_name.chars().count() > 128 {
        return Err(PortalError::INVALID_REQUEST);
    }
    let mut invite = None;
    if mode == SignupMode::InviteOnly {
        let hash = sha256(body.invite_code.unwrap_or_default().trim().as_bytes());
        let mut tx = begin_realm_tx(&inner.pool, &realm).await?;
        let usable = sqlx::query_scalar(INVITE_USABLE)
            .bind(hash.as_slice())
            .bind(&email);
        if !usable.fetch_one(&mut *tx).await? {
            return Err(INVALID_INVITE);
        }
        invite = Some(hash);
    }

    let sub = Uuid::now_v7();
    let started = inner
        .signup
        .start_passkey_registration(sub, &email, &display_name, None);
    let (options, registration) = started?;
    let mut options = serde_json::to_value(options)?;
    // Sign-in asks for no particular credential, so the passkey must be discoverable.
    let selection = &mut options["publicKey"]["authenticatorSelection"];
    selection["residentKey"] = json!("required");
    selection["requireResidentKey"] = json!(true);

    let (challenge_id, now) = (Uuid::new_v4(), Instant::now());
    let expires = now + CHALLENGE_TTL;
    let pending = PendingSignup {
        realm,
        sub,
        email,
        display_name,
        invite,
        registration,
        expires,
    };
    let mut signups = state.signups();
    signups.retain(|_, signup| signup.expires > now);
    if signups.len() >= MAX_PENDING_SIGNUPS {
        let full = "too_many_pending_challenges";
        return Err(PortalError(StatusCode::SERVICE_UNAVAILABLE, full));
    }
    signups.insert(challenge_id, pending);
    Ok(Json(
        json!({ "challenge_id": challenge_id, "subject_id": sub, "options": options }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignupFinish {
    challenge_id: Uuid,
    credential: RegisterPublicKeyCredential,
    label: Option<String>,
}

/// Creates the account of a finished sign-up in `tx`: takes the e-mail address, which the
/// realm must not know yet, and a use of the invitation, then stores the subject, its
/// identity and its passkey.
async fn create_account(
    state: &PortalState,
    tx: &mut PgConnection,
    signup: &PendingSignup,
    (passkey, label): (&Passkey, &str),
) -> Reply<()> {
    let (realm, sub, email) = (signup.realm.as_str(), signup.sub, signup.email.as_str());
    let email_hash = state.email_hash(realm, email);
    let mut lock = format!("rustsso:fed:email:{realm}:");
    for byte in email_hash {
        let _ = write!(lock, "{byte:02x}");
    }
    // Its own statement: the next one must see what the previous holder committed.
    sqlx::query(LOCK_EMAIL).bind(lock).execute(&mut *tx).await?;
    let known = sqlx::query_scalar(EMAIL_KNOWN).bind(email_hash.as_slice());
    if known.fetch_one(&mut *tx).await? {
        return Err(PortalError::conflict("email_already_registered"));
    }
    if let Some(invite) = signup.invite {
        let spend = sqlx::query(SPEND_INVITE)
            .bind(invite.as_slice())
            .bind(email);
        if spend.execute(&mut *tx).await?.rows_affected() != 1 {
            return Err(INVALID_INVITE);
        }
    }
    let portal = state.realm(realm)?;
    let create = sqlx::query(CREATE_ACCOUNT)
        .bind(sub)
        .bind(&portal.home_region);
    let create = create.bind(&portal.declared_country).bind(Uuid::now_v7());
    let create = create
        .bind(email_hash.as_slice())
        .bind(passkey.cred_id().as_slice());
    let create = create.bind(Jsonb(passkey)).bind(label);
    if create.execute(&mut *tx).await?.rows_affected() != 1 {
        return Err(PortalError::conflict("credential_already_registered"));
    }
    Ok(())
}

/// `POST /auth/v1/realms/{realm}/signup/finish`: verifies the new passkey, with user
/// verification, and creates the account, signed in.
///
/// The challenge is spent before anything else is looked at. Of two sign-ups racing for the
/// last use of an invitation, one gets `403 invalid_invite_code` and leaves nothing behind.
/// `409 email_already_registered` if the realm knows the address.
pub(super) async fn signup_finish(
    State(state): St,
    Path(realm): Seg,
    headers: HeaderMap,
    body: Bytes,
) -> Reply<Response> {
    let inner = &state.inner;
    let mode = state.realm(&realm)?.signup_mode;
    let body: SignupFinish = strict(&body)?;
    let taken = state.signups().remove(&body.challenge_id);
    let live = |signup: &PendingSignup| signup.realm == realm && signup.expires > Instant::now();
    let invalid = PortalError(StatusCode::BAD_REQUEST, "invalid_challenge");
    let signup = taken.filter(live).ok_or(invalid)?;
    let label = body.label.unwrap_or_default();
    if label.chars().count() > 64 || label.chars().any(char::is_control) {
        return Err(PortalError::INVALID_REQUEST);
    }
    let verified = inner
        .signup
        .finish_passkey_registration(&body.credential, &signup.registration);
    let passkey = verified.map_err(|err| match err {
        WebauthnError::UserNotVerified => PortalError(UNAUTHORIZED, "user_verification_required"),
        _ => PortalError(StatusCode::BAD_REQUEST, "registration_rejected"),
    })?;

    let sub = signup.sub;
    let mut tx = begin_realm_tx(&inner.pool, &realm).await?;
    create_account(&state, &mut tx, &signup, (&passkey, &label)).await?;
    let (email, display_name) = (Some(signup.email), Some(signup.display_name));
    let profile = Profile {
        email,
        display_name,
    };
    profile.store(&state, &mut tx, (&realm, sub)).await?;
    let kind = (false, false, OffsetDateTime::now_utc());
    let issued = session::issue(&mut tx, (&realm, sub, None), kind, &headers).await?;
    let metadata = json!({ "signup_mode": mode, "invited": signup.invite.is_some() });
    let event = ("passkey", "portal.signup", AuditOutcome::Allow);
    audit(&mut tx, sub, event, metadata).await?;
    tx.commit().await?;
    let body = json!({
        "subject_id": sub,
        "realm_id": realm,
        "email": profile.email,
        "display_name": profile.display_name,
        "csrf_token": issued.1,
        "mfa_required": false,
    });
    Ok(issued.respond(&state, body))
}

/// The e-mail address is accepted and not looked at: the challenge names no account.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginStart {
    #[serde(rename = "email")]
    _email: Option<String>,
}

/// `POST /auth/v1/realms/{realm}/login/passkey/start`: a challenge for a discoverable
/// passkey. It reads no account, so it tells nothing about one.
pub(super) async fn login_start(
    State(state): St,
    Path(realm): Seg,
    body: Bytes,
) -> Reply<Json<AuthenticationChallenge>> {
    state.realm(&realm)?;
    if !body.is_empty() {
        strict::<LoginStart>(&body)?;
    }
    Ok(Json(state.inner.webauthn.start_authentication(&realm)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginFinish {
    challenge_id: Uuid,
    credential: PublicKeyCredential,
}

/// `POST /auth/v1/realms/{realm}/login/passkey/finish`: verifies the assertion, with user
/// verification, and opens a session: `mfa_pending` if the subject has an active TOTP
/// enrolment, signed in otherwise.
///
/// The session is bound to the `session_version` read before the verification, and stored
/// only if the subject is still at it: one that was recovered or erased meanwhile gets none.
pub(super) async fn login_finish(
    State(state): St,
    Path(realm): Seg,
    headers: HeaderMap,
    body: Bytes,
) -> Reply<Response> {
    let (inner, _) = (&state.inner, state.realm(&realm)?);
    let body: LoginFinish = strict(&body)?;
    let handle = body.credential.response.user_handle.as_ref();
    let claimed = handle.and_then(|handle| Uuid::from_slice(handle.as_ref()).ok());
    let mut tx = begin_realm_tx(&inner.pool, &realm).await?;
    let before = sqlx::query_scalar(SESSION_VERSION).bind(claimed);
    let before: Option<i64> = before.fetch_optional(&mut *tx).await?;
    tx.commit().await?;
    // Always called, so that the challenge is spent whatever the response turns out to be.
    let verified =
        inner
            .webauthn
            .finish_authentication(&realm, body.challenge_id, &body.credential);
    let outcome = verified.await?;
    let sub = outcome.sub;
    let failed = PortalError(UNAUTHORIZED, "authentication_failed");
    let version = before.filter(|_| claimed == Some(sub)).ok_or(failed)?;

    let mut tx = begin_realm_tx(&inner.pool, &realm).await?;
    let totp: bool = sqlx::query_scalar(HAS_TOTP)
        .bind(sub)
        .fetch_one(&mut *tx)
        .await?;
    let (who, kind) = (
        (realm.as_str(), sub, Some(version)),
        (totp, false, outcome.auth_time),
    );
    let issued = session::issue(&mut tx, who, kind, &headers).await?;
    let event = ("passkey", "portal.login", AuditOutcome::Allow);
    audit(&mut tx, sub, event, json!({ "mfa_required": totp })).await?;
    let profile = Profile::load(&state, &mut tx, &realm, sub).await?;
    tx.commit().await?;
    let available: &[&str] = if totp { &session::AVAILABLE_MFA } else { &[] };
    let body = json!({
        "subject_id": sub,
        "realm_id": realm,
        "email": profile.email,
        "csrf_token": issued.1,
        "mfa_required": totp,
        "available_mfa": available,
    });
    Ok(issued.respond(&state, body))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MfaVerify {
    method: String,
    code: String,
}

/// `POST /auth/v1/mfa/verify`: the second factor of the session.
///
/// A TOTP is checked by `sso-webauthn` (once per code, and locked after too many wrong
/// ones: `401 invalid_totp_code`, `429 totp_locked_out`). A recovery code is spent by one
/// statement, hashed as `sso-webauthn` stores it (`401 invalid_recovery_code`). Then, in one
/// transaction, the session of the request is revoked, a new signed-in one is stored and the
/// audit event appended: the token the request came with is dead whatever happens next.
pub(super) async fn mfa_verify(
    State(state): St,
    me: Me,
    headers: HeaderMap,
    body: Bytes,
) -> Reply<Response> {
    let body: MfaVerify = strict(&body)?;
    let (realm, sub) = (me.realm.as_str(), me.sub);
    let method = match body.method.as_str() {
        "totp" => "totp",
        "recovery_code" => "recovery_code",
        _ => return Err(PortalError::INVALID_REQUEST),
    };
    if method == "totp" {
        state.totp()?.verify_code(realm, sub, &body.code).await?;
    }
    let mut tx = begin_realm_tx(&state.inner.pool, realm).await?;
    if method == "recovery_code" {
        // Separators and case do not matter, as where the codes are issued.
        let typed = body
            .code
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-');
        let typed: String = typed.map(|c| c.to_ascii_lowercase()).collect();
        let hash = sha256(typed.as_bytes());
        let spend = sqlx::query(SPEND_RECOVERY_CODE)
            .bind(sub)
            .bind(hash.as_slice());
        if spend.execute(&mut *tx).await?.rows_affected() != 1 {
            let event = (method, "portal.mfa.verify", AuditOutcome::Deny);
            audit(&mut tx, sub, event, json!({})).await?;
            tx.commit().await?;
            return Err(PortalError(UNAUTHORIZED, "invalid_recovery_code"));
        }
    }
    // Of two requests with one session, the second finds it revoked and gets nothing.
    let own = (Some(me.session_id), None);
    if session::revoke_sessions(&mut tx, sub, own).await? != 1 {
        return Err(PortalError::UNAUTHENTICATED);
    }
    let (who, kind) = (
        (realm, sub, Some(me.session_version)),
        (false, true, me.uv_verified_at),
    );
    let issued = session::issue(&mut tx, who, kind, &headers).await?;
    let event = (method, "portal.mfa.verify", AuditOutcome::Allow);
    audit(&mut tx, sub, event, json!({})).await?;
    let remaining = sqlx::query_scalar(UNUSED_RECOVERY_CODES).bind(sub);
    let remaining: i64 = remaining.fetch_one(&mut *tx).await?;
    tx.commit().await?;
    let body = json!({
        "authenticated": true,
        "csrf_token": issued.1,
        "remaining_recovery_codes": remaining,
    });
    Ok(issued.respond(&state, body))
}

/// A consent a client is waiting for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConsentRequest {
    pub client_id: String,
    /// The name to show for the client.
    pub client_name: String,
    pub requested_scopes: Vec<String>,
}

/// What the subject said: these scopes, all of them among the requested ones and at least
/// one, or nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsentDecision {
    Approve(Vec<String>),
    Deny,
}

/// What a [`ConsentStore`] answers.
pub type ConsentFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, StorageError>> + Send + 'a>>;

/// Where pending consent requests live: the seam the OIDC authorization engine plugs into.
///
/// Both methods get the connection of a realm transaction of `rustsso_app` for the realm the
/// subject is signed in to. [`Self::decide`] must write through it and nothing else: the
/// portal commits it together with the audit event of the decision, or not at all.
pub trait ConsentStore: Send + Sync {
    /// The request `id` if it is pending and addressed to `sub`.
    fn pending<'a>(
        &'a self,
        tx: &'a mut PgConnection,
        sub: Uuid,
        id: &'a str,
    ) -> ConsentFuture<'a, Option<ConsentRequest>>;

    /// Records `decision` on the request, which [`Self::pending`] returned in the same
    /// transaction, and answers the URI the browser continues at; `None` if the request is
    /// no longer pending.
    fn decide<'a>(
        &'a self,
        tx: &'a mut PgConnection,
        sub: Uuid,
        id: &'a str,
        decision: &'a ConsentDecision,
    ) -> ConsentFuture<'a, Option<String>>;
}

type Pending<'s> = (&'s dyn ConsentStore, ConsentRequest);

/// The store and the pending request `id` of `sub`. `400 invalid_request` for an id that is
/// not 1 to 128 characters of `[A-Za-z0-9_-]`; `404 not_found` without a store, and for any
/// request that is not pending or not this subject's.
async fn pending<'s>(
    state: &'s PortalState,
    tx: &mut PgConnection,
    sub: Uuid,
    id: &str,
) -> Reply<Pending<'s>> {
    opaque(id, 128)?;
    let store = state
        .inner
        .consent
        .as_deref()
        .ok_or(PortalError::NOT_FOUND)?;
    let request = store.pending(tx, sub, id).await?;
    Ok((store, request.ok_or(PortalError::NOT_FOUND)?))
}

/// `GET /auth/v1/consent/{id}`: what a client asks the signed-in subject for, and the CSRF
/// token of the session, which the page needs to answer and has lost if it was loaded anew.
pub(super) async fn consent(State(state): St, me: Me, Path(id): Seg) -> Reply {
    let mut tx = begin_realm_tx(&state.inner.pool, &me.realm).await?;
    let (_, request) = pending(&state, &mut tx, me.sub, &id).await?;
    let mut body = serde_json::to_value(request)?;
    body["consent_id"] = json!(id);
    body["csrf_token"] = json!(me.csrf_token);
    Ok(Json(body))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decide {
    decision: String,
    granted_scopes: Option<Vec<String>>,
}

/// `POST /auth/v1/consent/{id}`: approves, with all or some of the requested scopes, or
/// denies. `409 consent_not_pending` if it was decided meanwhile.
pub(super) async fn decide_consent(State(state): St, me: Me, Path(id): Seg, body: Bytes) -> Reply {
    let body: Decide = strict(&body)?;
    let mut tx = begin_realm_tx(&state.inner.pool, &me.realm).await?;
    let (store, request) = pending(&state, &mut tx, me.sub, &id).await?;
    let asked = |scope: &String| request.requested_scopes.contains(scope);
    let (granted, outcome) = match (body.decision.as_str(), body.granted_scopes) {
        ("deny", None) => (Vec::new(), AuditOutcome::Deny),
        ("approve", granted) => {
            let granted = granted.unwrap_or_else(|| request.requested_scopes.clone());
            (granted, AuditOutcome::Allow)
        }
        _ => return Err(PortalError::INVALID_REQUEST),
    };
    let approved = outcome == AuditOutcome::Allow;
    if approved && (granted.is_empty() || !granted.iter().all(asked)) {
        return Err(PortalError::INVALID_REQUEST);
    }
    let metadata = json!({ "client_id": request.client_id, "scopes": granted });
    let mut answer = json!({ "decision": body.decision, "granted_scopes": granted });
    let decision = if approved {
        ConsentDecision::Approve(granted)
    } else {
        ConsentDecision::Deny
    };
    let decided = store.decide(&mut tx, me.sub, &id, &decision).await?;
    let gone = PortalError::conflict("consent_not_pending");
    answer["redirect_uri"] = json!(decided.ok_or(gone)?);
    let event = ("session", "portal.consent.decide", outcome);
    audit(&mut tx, me.sub, event, metadata).await?;
    tx.commit().await?;
    Ok(Json(answer))
}
