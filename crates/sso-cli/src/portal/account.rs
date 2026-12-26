//! The self-service account pages: what a signed-in subject sees and changes about its own
//! sign-in methods. Every route is behind [`super::session::authorize`], so the subject is
//! always the session's and never a parameter; none is open to an `mfa_pending` session.
//!
//! Passkeys, recovery codes and TOTP are those of `sso-webauthn`, which locks the subject's
//! row and audits each change in its own transaction. What this module removes itself (a
//! passkey, a linked account) it removes under that same row lock, after counting what
//! would be left, with the audit event in the same transaction.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::{Value, json};
use sso_storage::{AuditOutcome, begin_realm_tx};
use sso_webauthn::{
    CooldownGuard, RegistrationChallenge, TOTP_DIGITS, TOTP_PERIOD_SECS, TotpState, TotpStatus,
};
use time::OffsetDateTime;
use uuid::Uuid;
use webauthn_rs::prelude::RegisterPublicKeyCredential;

use super::{
    Me, PortalError, PortalState, Profile, Reply, Seg, St, audit, no_fields, opaque, rfc3339,
    strict,
};

/// The subject's passkeys, recovery codes, linked accounts and live sessions, as the page
/// shows them: built by the database, so in one snapshot. `$1` the subject, `$2` the session.
/// A session is listed if it is signed in and a request with it would be let in now, by the
/// conditions of [`super::session`]'s `LOAD`: unexpired, not idle for longer than the realm
/// allows, and at the `session_version` its active subject is at.
const SECURITY_VIEW: &str = "SELECT json_build_object( \
    'passkeys', (SELECT coalesce(json_agg(json_build_object( \
            'credential_id', translate(replace(rtrim(encode(credential_id, 'base64'), '='), \
                                               E'\\n', ''), '+/', '-_'), \
            'label', device_label, 'created_at', created_at, 'last_used_at', last_used_at) \
            ORDER BY created_at), '[]') \
        FROM webauthn_credentials WHERE realm_id = app_realm_id() AND sub = $1), \
    'recovery_codes', json_build_object( \
        'remaining_count', (SELECT count(*) FROM recovery_codes \
            WHERE realm_id = app_realm_id() AND sub = $1 AND used_at IS NULL), \
        'last_generated_at', (SELECT max(occurred_at) FROM audit_events \
            WHERE realm_id = app_realm_id() AND subject_sub = $1 \
              AND event_type = 'recovery.codes_issued')), \
    'external_accounts', (SELECT coalesce(json_agg(json_build_object( \
            'id', identity_id, 'provider', provider, 'linked_at', created_at) \
            ORDER BY created_at), '[]') \
        FROM identities WHERE realm_id = app_realm_id() AND sub = $1 \
          AND provider NOT IN ('passkey', 'password')), \
    'sessions', (SELECT coalesce(json_agg(json_build_object( \
            'session_id', p.id, 'current', p.id = $2, \
            'user_agent_summary', p.user_agent_summary, 'created_at', p.created_at, \
            'last_seen_at', p.last_seen_at, 'expires_at', p.expires_at) \
            ORDER BY p.created_at), '[]') \
        FROM user_portal_sessions p, subjects s, realms r \
        WHERE p.realm_id = app_realm_id() AND p.subject_id = $1 AND p.state = 'active' \
          AND p.expires_at > clock_timestamp() \
          AND p.last_seen_at > clock_timestamp() - make_interval(secs => r.session_idle_sec) \
          AND r.realm_id = p.realm_id AND s.realm_id = p.realm_id AND s.sub = p.subject_id \
          AND s.status = 'active' AND s.session_version = p.session_version))";
/// Whether the credential `$2` is one of the subject `$1`'s passkeys, and how many it has.
const COUNT_PASSKEYS: &str = "SELECT count(*) FILTER (WHERE credential_id = $2) = 1, count(*) \
     FROM webauthn_credentials WHERE realm_id = app_realm_id() AND sub = $1";
const DELETE_PASSKEY: &str = "DELETE FROM webauthn_credentials \
     WHERE realm_id = app_realm_id() AND sub = $1 AND credential_id = $2";
/// The provider of the linked account `$2` of the subject `$1` (`NULL` if it has none
/// such), and how many other linked accounts and how many passkeys it has.
const COUNT_AUTH_METHODS: &str = "SELECT max(provider) FILTER (WHERE identity_id = $2), \
            count(*) FILTER (WHERE identity_id <> $2), \
            (SELECT count(*) FROM webauthn_credentials \
             WHERE realm_id = app_realm_id() AND sub = $1) \
     FROM identities WHERE realm_id = app_realm_id() AND sub = $1 \
       AND provider NOT IN ('passkey', 'password')";
const UNLINK: &str = "DELETE FROM identities \
     WHERE realm_id = app_realm_id() AND sub = $1 AND identity_id = $2";

/// `GET /account/v1/security`: the subject's sign-in methods and live sessions.
pub(super) async fn security(State(state): St, me: Me) -> Reply {
    let (realm, sub) = (me.realm.as_str(), me.sub);
    let mut tx = begin_realm_tx(&state.inner.pool, realm).await?;
    let profile = Profile::load(&state, &mut tx, realm, sub).await?;
    let view = sqlx::query_scalar(SECURITY_VIEW)
        .bind(sub)
        .bind(me.session_id);
    let mut view: Value = view.fetch_one(&mut *tx).await?;
    tx.commit().await?;
    let totp = match &state.inner.totp {
        Some(totp) => totp.get_status(realm, sub).await?,
        None => TotpStatus::default(),
    };
    view["subject_id"] = json!(sub);
    view["realm_id"] = json!(realm);
    view["email"] = json!(profile.email);
    view["display_name"] = json!(profile.display_name);
    view["totp"] = json!({
        "enrolled": totp.enrolled,
        "pending_enrollment": totp.status == Some(TotpState::Pending),
        "enabled_at": totp.confirmed_at.filter(|_| totp.enrolled).map(rfc3339),
        "digits": TOTP_DIGITS,
        "period_seconds": TOTP_PERIOD_SECS,
        "last_used_at": totp.last_used_at.map(rfc3339),
        "configured": state.inner.totp.is_some(),
    });
    Ok(Json(view))
}

/// What an authenticator shows for the account: its e-mail address and display name, or
/// its id for a subject without a profile.
async fn account_names(state: &PortalState, me: &Me) -> Reply<(String, String)> {
    let mut tx = begin_realm_tx(&state.inner.pool, &me.realm).await?;
    let profile = Profile::load(state, &mut tx, &me.realm, me.sub).await?;
    let name = profile.email.unwrap_or_else(|| me.sub.to_string());
    let shown = profile.display_name.unwrap_or_else(|| name.clone());
    Ok((name, shown))
}

/// `POST /account/v1/passkeys/register/start`: a challenge for one more passkey.
pub(super) async fn passkey_start(
    State(state): St,
    me: Me,
    body: Bytes,
) -> Reply<Json<RegistrationChallenge>> {
    no_fields(&body)?;
    let (name, shown) = account_names(&state, &me).await?;
    let (webauthn, by) = (&state.inner.webauthn, me.authority());
    let started = webauthn.start_registration(&me.realm, me.sub, &by, &name, &shown);
    Ok(Json(started.await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyFinish {
    challenge_id: Uuid,
    credential: RegisterPublicKeyCredential,
    label: Option<String>,
}

/// `POST /account/v1/passkeys/register/finish`: verifies and stores the new passkey.
pub(super) async fn passkey_finish(State(state): St, me: Me, body: Bytes) -> Reply {
    let body: PasskeyFinish = strict(&body)?;
    let (webauthn, by, label) = (
        &state.inner.webauthn,
        me.authority(),
        body.label.unwrap_or_default(),
    );
    let (realm, id, credential) = (me.realm.as_str(), body.challenge_id, &body.credential);
    let finished = webauthn.finish_registration(realm, me.sub, &by, id, credential, &label);
    let passkey = finished.await?;
    Ok(Json(
        json!({ "credential_id": passkey.credential_id, "label": passkey.device_label }),
    ))
}

/// `DELETE /account/v1/passkeys/{id}`: removes one of the subject's passkeys, but never the
/// last: `409 last_passkey_forbidden`. The count and the deletion happen under the subject's
/// row lock, so two requests cannot each remove "the other" passkey. An id that is not 1 to
/// 256 characters of `[A-Za-z0-9_-]` is `400 invalid_request`.
pub(super) async fn passkey_delete(State(state): St, me: Me, Path(id): Seg) -> Reply<StatusCode> {
    opaque(&id, 256)?;
    let id = URL_SAFE_NO_PAD
        .decode(&id)
        .map_err(|_| PortalError::NOT_FOUND)?;
    let mut tx = begin_realm_tx(&state.inner.pool, &me.realm).await?;
    // Locks the subject's row `FOR UPDATE`, like every writer of its credentials.
    CooldownGuard::assert_not_in_cooldown_tx(&mut tx, me.sub, "passkey:delete").await?;
    let count = sqlx::query_as(COUNT_PASSKEYS).bind(me.sub).bind(&id);
    let (owned, passkeys): (bool, i64) = count.fetch_one(&mut *tx).await?;
    if !owned {
        return Err(PortalError::NOT_FOUND);
    }
    if passkeys <= 1 {
        return Err(PortalError::conflict("last_passkey_forbidden"));
    }
    let delete = sqlx::query(DELETE_PASSKEY).bind(me.sub).bind(&id);
    delete.execute(&mut *tx).await?;
    let event = ("session", "passkey.delete", AuditOutcome::Allow);
    audit(&mut tx, me.sub, event, json!({ "remaining": passkeys - 1 })).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /account/v1/recovery-codes/regenerate`: replaces the subject's recovery codes. The
/// answer is the only time the new ones are shown.
pub(super) async fn regenerate_codes(State(state): St, me: Me, body: Bytes) -> Reply {
    no_fields(&body)?;
    let codes = state
        .inner
        .recovery
        .issue_recovery_codes(&me.realm, me.sub)
        .await?;
    let generated_at = rfc3339(OffsetDateTime::now_utc());
    Ok(Json(
        json!({ "count": codes.len(), "codes": codes, "generated_at": generated_at }),
    ))
}

/// `POST /account/v1/totp/enroll/start`: a new TOTP secret for the subject's authenticator
/// app, shown here and never again. Like the two routes after it: `503 totp_not_configured`
/// without an encryption key, and `403 step_up_required` unless the passkey or the second
/// factor was verified recently.
pub(super) async fn totp_start(State(state): St, me: Me, body: Bytes) -> Reply {
    no_fields(&body)?;
    let totp = state.totp()?;
    me.fresh()?;
    let issuer = state.realm(&me.realm)?.display_name.trim();
    let (label, _) = account_names(&state, &me).await?;
    let provisioning = totp
        .start_enrollment(&me.realm, me.sub, issuer, &label)
        .await?;
    Ok(Json(json!({
        "secret_base32": provisioning.secret_base32(),
        "otpauth_uri": provisioning.otpauth_uri(),
        "digits": TOTP_DIGITS,
        "period_seconds": TOTP_PERIOD_SECS,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TotpConfirm {
    code: String,
}

/// `POST /account/v1/totp/enroll/confirm`: activates the pending enrolment with its first
/// code. From the next sign-in on, the subject owes a second factor.
pub(super) async fn totp_confirm(State(state): St, me: Me, body: Bytes) -> Reply {
    let totp = state.totp()?;
    me.fresh()?;
    let body: TotpConfirm = strict(&body)?;
    totp.confirm_enrollment(&me.realm, me.sub, &body.code)
        .await?;
    Ok(Json(json!({ "enrolled": true })))
}

/// `POST /account/v1/totp/disable`: turns TOTP off and destroys the stored secret.
pub(super) async fn totp_disable(State(state): St, me: Me, body: Bytes) -> Reply {
    no_fields(&body)?;
    let totp = state.totp()?;
    me.fresh()?;
    totp.disable_totp(&me.realm, me.sub).await?;
    Ok(Json(json!({ "enrolled": false })))
}

/// `DELETE /account/v1/external-accounts/{id}`: unlinks one of the subject's own external
/// accounts (`404 not_found` for any other), unless nothing would be left to sign in with:
/// `409 last_auth_method_forbidden`.
pub(super) async fn unlink(State(state): St, me: Me, Path(id): Seg) -> Reply<StatusCode> {
    let id = Uuid::parse_str(&id).map_err(|_| PortalError::NOT_FOUND)?;
    let mut tx = begin_realm_tx(&state.inner.pool, &me.realm).await?;
    CooldownGuard::assert_not_in_cooldown_tx(&mut tx, me.sub, "external_account:unlink").await?;
    let count = sqlx::query_as(COUNT_AUTH_METHODS).bind(me.sub).bind(id);
    let (provider, others, passkeys): (Option<String>, i64, i64) =
        count.fetch_one(&mut *tx).await?;
    let provider = provider.ok_or(PortalError::NOT_FOUND)?;
    if others + passkeys == 0 {
        return Err(PortalError::conflict("last_auth_method_forbidden"));
    }
    sqlx::query(UNLINK)
        .bind(me.sub)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let event = (
        "session",
        "portal.external_account.unlink",
        AuditOutcome::Allow,
    );
    audit(&mut tx, me.sub, event, json!({ "provider": provider })).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
