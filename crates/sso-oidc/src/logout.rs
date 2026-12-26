//! Single logout (`POST /realms/{realm}/oauth2/logout`) with `OpenID` Connect Back-Channel
//! Logout 1.0.
//!
//! Ending a subject's sessions is one transaction: the subject row is locked `FOR UPDATE`,
//! its `session_version` goes up by one, every refresh token family it has is revoked, and
//! impersonation sessions it runs as an operator are ended. From the commit on, its old
//! sessions, refresh tokens, access tokens and tokens exchanged from them are dead: all of
//! them carry the old session version (`SEC-15`).
//!
//! Each relying party the subject had a session with, and that registered a
//! `backchannel_logout_uri`, is then sent a Logout Token: a JWT signed by the realm whose
//! header says `"typ": "logout+jwt"`, with the `events` claim of the specification, `aud` =
//! its client id, a `jti`, two minutes to live and no `nonce`. Delivery goes through the
//! host's [`LogoutDispatcher`], after the commit and off the request, with retries and
//! exponential backoff; each outcome is audited. A relying party that cannot be reached
//! delays nothing here: its tokens are already refused.
//!
//! A relying party no Logout Token can go to at all (the provider has no transport, or the
//! realm has no logout signing key that is its ring's active key) does not hold the logout
//! back either: the sessions end, the gap is audited in the same transaction, and the
//! request is answered with `server_error` rather than a 200.
//!
//! Who may end whose sessions is the host's decision, passed in as a request extension: an
//! [`AuthenticatedSession`] ends its own subject's sessions, a [`ForcedLogout`] those of the
//! subject it names.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair};
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sso_crypto::{CryptoError, SigningAlgorithm, SigningKey};
use sso_domain::RealmId;
use sso_storage::{AuditOutcome, RealmTx, begin_realm_tx};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::error::{ErrorCode, OAuthError, no_store};
use crate::state::{AuthenticatedSession, OidcState};
use crate::store::{Audit, CODE_TOMBSTONE_REASON, audit, audit_acted};
use crate::tokens::{LOGOUT_TOKEN_TYP, Sensitive};

/// The member of `events` that makes a JWT a Logout Token.
pub const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// Lifetime of a Logout Token.
const LOGOUT_TOKEN_TTL: Duration = Duration::seconds(120);

/// Delivery attempts per relying party. With the default backoff they span a few seconds,
/// well inside the token's lifetime.
const MAX_ATTEMPTS: u32 = 4;

/// Longest one delivery attempt may take.
const ATTEMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

const MAX_REASON_LEN: usize = 500;

/// An operator-ordered logout of `sub`, authorized by the host.
///
/// The host authenticates the operator, decides that it may end this subject's sessions and
/// puts this value into the request extensions.
#[derive(Debug, Clone)]
pub struct ForcedLogout {
    /// Realm of the subject. Any other realm's endpoint answers 403.
    pub realm: RealmId,
    /// The subject whose sessions end.
    pub sub: Uuid,
    /// Who ordered it. Recorded as the actor of the audit event.
    pub operator_sub: Uuid,
    /// Why. Recorded in the audit event; must not be blank.
    pub reason: String,
}

/// One Logout Token on its way to one relying party.
#[derive(Debug, Clone)]
pub struct LogoutDelivery {
    pub realm: String,
    pub client_id: String,
    /// The client's registered `backchannel_logout_uri`.
    pub uri: String,
    /// The signed Logout Token, to be sent as the `logout_token` form parameter.
    pub logout_token: Sensitive,
    /// The token's `jti`: the same on every attempt.
    pub jti: Uuid,
    /// 1 for the first attempt.
    pub attempt: u32,
}

/// The transport could not deliver. Details stay with the host; here it means: try again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogoutDispatchError;

/// The future of one delivery attempt.
pub type LogoutDispatch<'a> =
    Pin<Box<dyn Future<Output = Result<(), LogoutDispatchError>> + Send + 'a>>;

/// Sends Logout Tokens to relying parties (an HTTPS `POST` of `logout_token=...` to
/// `delivery.uri`). `Ok` means the relying party answered 200 or 204.
pub trait LogoutDispatcher: Send + Sync + std::fmt::Debug {
    fn dispatch<'a>(&'a self, delivery: &'a LogoutDelivery) -> LogoutDispatch<'a>;
}

/// Claims of a Logout Token. There is deliberately no `nonce` field: the specification
/// forbids it, so that a Logout Token can never pass for an ID token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoutTokenClaims {
    pub iss: String,
    pub sub: Uuid,
    /// The relying party's client id.
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: Uuid,
    /// The browser session that ended, when the logout is that of one session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// `{"http://schemas.openid.net/event/backchannel-logout": {}}`.
    pub events: Value,
}

/// Signs `claims` as a compact JWS whose header is `{alg, kid, typ: "logout+jwt"}`.
///
/// `sso-crypto` signs with a fixed `typ: "JWT"` header and keeps the ring's private keys to
/// itself, so the Logout Token is assembled and signed here, with the same algorithms.
pub(crate) fn sign_logout_jwt(
    key: &SigningKey,
    claims: &LogoutTokenClaims,
) -> Result<String, CryptoError> {
    let failed = |_| CryptoError::OperationFailed;
    let header = json!({
        "alg": key.algorithm().as_str(),
        "kid": key.kid(),
        "typ": LOGOUT_TOKEN_TYP,
    });
    let payload = serde_json::to_vec(claims).map_err(|_| CryptoError::OperationFailed)?;
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(payload)
    );
    let pkcs8 = key.expose_pkcs8_der();
    let signature = match key.algorithm() {
        SigningAlgorithm::EdDsa => {
            let pair = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(failed)?;
            URL_SAFE_NO_PAD.encode(pair.sign(input.as_bytes()))
        }
        SigningAlgorithm::Es256 => {
            // The fixed-length `r || s` form JWS asks for.
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8)
                .map_err(failed)?;
            let signature = pair
                .sign(&SystemRandom::new(), input.as_bytes())
                .map_err(|_| CryptoError::OperationFailed)?;
            URL_SAFE_NO_PAD.encode(signature)
        }
    };
    Ok(format!("{input}.{signature}"))
}

/// Whose sessions end, and on whose word.
enum Cause {
    /// The subject, signed in on this session version.
    Own {
        session_version: i64,
    },
    Forced {
        operator_sub: Uuid,
        reason: String,
    },
}

pub(crate) async fn logout(
    State(state): State<OidcState>,
    Path(realm): Path<String>,
    session: Option<Extension<AuthenticatedSession>>,
    forced: Option<Extension<ForcedLogout>>,
) -> Response {
    let now = OffsetDateTime::now_utc();
    let session = session.map(|Extension(session)| session);
    let forced = forced.map(|Extension(forced)| forced);
    match end_sessions(&state, &realm, session, forced, now).await {
        Ok((answer, deliveries)) => {
            for (dispatcher, delivery) in deliveries {
                tokio::spawn(deliver(state.clone(), dispatcher, answer.sub, delivery));
            }
            if answer.unnotified > 0 {
                // The sessions are over and that is committed; what is not done is telling
                // every relying party, and the caller is not told otherwise.
                return OAuthError::new(
                    ErrorCode::ServerError,
                    "the sessions were ended, but not every relying party could be notified",
                )
                .into_response();
            }
            no_store(Json(json!({
                "sessions_revoked": answer.families_revoked,
                "backchannel_logout_queued": answer.queued,
            })))
        }
        Err(error) => error.into_response(),
    }
}

struct Ended {
    sub: Uuid,
    families_revoked: u64,
    queued: usize,
    /// Relying parties with a `backchannel_logout_uri` that no Logout Token goes to.
    unnotified: usize,
}

/// A Logout Token and the transport it goes out on.
type Outgoing = (Arc<dyn LogoutDispatcher>, LogoutDelivery);

/// Why a relying party gets no Logout Token.
const NO_DISPATCHER: &str = "no_logout_dispatcher";
const NO_SIGNING_KEY: &str = "no_logout_signing_key";

fn unauthenticated() -> OAuthError {
    OAuthError::new(ErrorCode::InvalidToken, "there is no session to end")
}

/// Whose sessions the request ends: `(realm of the caller, subject, cause)`.
fn authority(
    session: Option<AuthenticatedSession>,
    forced: Option<ForcedLogout>,
) -> Result<(RealmId, Uuid, Cause), OAuthError> {
    match (session, forced) {
        (Some(session), None) => Ok((
            session.realm,
            session.sub,
            Cause::Own {
                session_version: session.session_version,
            },
        )),
        (None, Some(forced)) => {
            let reason = forced.reason.trim();
            if reason.is_empty()
                || reason.len() > MAX_REASON_LEN
                || reason.chars().any(char::is_control)
            {
                return Err(OAuthError::invalid_request(
                    "a forced logout needs a reason",
                ));
            }
            let cause = Cause::Forced {
                operator_sub: forced.operator_sub,
                reason: reason.to_owned(),
            };
            Ok((forced.realm, forced.sub, cause))
        }
        (None, None) => Err(unauthenticated()),
        // Two authorities for one request: this endpoint does not guess which one counts.
        (Some(_), Some(_)) => Err(OAuthError::invalid_request(
            "the request is both a logout and a forced logout",
        )),
    }
}

/// What ending the sessions changed.
struct Revoked {
    session_version: i64,
    families: u64,
    impersonations: u64,
}

/// Locks the subject, checks that `cause` may end its sessions, and ends them: the session
/// version moves on and every refresh token family is revoked.
async fn revoke_sessions(
    tx: &mut RealmTx,
    sub: Uuid,
    cause: &Cause,
    now: OffsetDateTime,
) -> Result<Revoked, OAuthError> {
    // The lock every token issuance of this subject queues behind (they take `FOR SHARE`).
    let locked: Option<(String, i64)> =
        sqlx::query_as("SELECT status, session_version FROM subjects WHERE sub = $1 FOR UPDATE")
            .bind(sub)
            .fetch_optional(&mut **tx)
            .await?;
    let Some((status, current_version)) = locked else {
        return Err(unauthenticated());
    };
    if let Cause::Own { session_version } = cause
        // A session that has already ended cannot end the ones that came after it.
        && (status != "active" || *session_version != current_version)
    {
        return Err(unauthenticated());
    }

    let session_version: i64 = sqlx::query_scalar(
        "UPDATE subjects SET session_version = session_version + 1 WHERE sub = $1 \
         RETURNING session_version",
    )
    .bind(sub)
    .fetch_one(&mut **tx)
    .await?;
    let families = sqlx::query(
        "UPDATE refresh_token_families \
         SET revoked = TRUE, revoke_reason = 'logout', updated_at = $2 \
         WHERE sub = $1 AND NOT revoked",
    )
    .bind(sub)
    .bind(now)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    // An operator who signs out stops impersonating.
    let impersonations = sqlx::query(
        "UPDATE impersonation_sessions SET revoked_at = clock_timestamp() \
         WHERE realm_id = app_realm_id() AND actor_sub = $1 AND revoked_at IS NULL",
    )
    .bind(sub)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(Revoked {
        session_version,
        families,
        impersonations,
    })
}

/// A signed Logout Token for every relying party that may still hold a session of `sub`:
/// one whose family has not run out, whether it was revoked just now or earlier. The second
/// list names the relying parties that get none, and why: there is no transport, or the
/// realm has no logout signing key that is its ring's active key.
async fn logout_tokens(
    state: &OidcState,
    realm: &str,
    tx: &mut RealmTx,
    sub: Uuid,
    now: OffsetDateTime,
) -> Result<(Vec<Outgoing>, Vec<(String, &'static str)>), OAuthError> {
    let relying_parties: Vec<(String, String)> = sqlx::query_as(
        "SELECT DISTINCT c.client_id, c.backchannel_logout_uri \
         FROM clients c JOIN refresh_token_families f ON f.client_id = c.client_id \
         WHERE f.sub = $1 AND f.expires_at > $2 AND c.backchannel_logout_uri IS NOT NULL \
           AND f.revoke_reason IS DISTINCT FROM $3 \
         ORDER BY c.client_id",
    )
    .bind(sub)
    .bind(now)
    .bind(CODE_TOMBSTONE_REASON)
    .fetch_all(&mut **tx)
    .await?;
    let issuer = state.issuer(realm);
    let dispatcher = state.logout_dispatcher();
    let mut deliveries = Vec::new();
    let mut unnotified = Vec::new();
    for (client_id, uri) in relying_parties {
        let Some(dispatcher) = &dispatcher else {
            unnotified.push((client_id, NO_DISPATCHER));
            continue;
        };
        let jti = Uuid::now_v7();
        let claims = LogoutTokenClaims {
            iss: issuer.clone(),
            sub,
            aud: client_id.clone(),
            iat: now.unix_timestamp(),
            exp: (now + LOGOUT_TOKEN_TTL).unix_timestamp(),
            jti,
            sid: None,
            events: json!({BACKCHANNEL_LOGOUT_EVENT: {}}),
        };
        let Some(token) = state.sign_logout_token(realm, &claims, now) else {
            unnotified.push((client_id, NO_SIGNING_KEY));
            continue;
        };
        let delivery = LogoutDelivery {
            realm: realm.to_owned(),
            logout_token: Sensitive::new(token),
            client_id,
            uri,
            jti,
            attempt: 1,
        };
        deliveries.push((Arc::clone(dispatcher), delivery));
    }
    Ok((deliveries, unnotified))
}

async fn end_sessions(
    state: &OidcState,
    realm: &str,
    session: Option<AuthenticatedSession>,
    forced: Option<ForcedLogout>,
    now: OffsetDateTime,
) -> Result<(Ended, Vec<Outgoing>), OAuthError> {
    state.realm(realm)?;
    let (caller_realm, sub, cause) = authority(session, forced)?;
    if caller_realm.as_str() != realm {
        return Err(OAuthError::new(
            ErrorCode::Forbidden,
            "the caller is not authorized for this realm",
        ));
    }

    let mut tx = begin_realm_tx(state.pool(), realm).await?;
    let revoked = revoke_sessions(&mut tx, sub, &cause, now).await?;
    let (deliveries, unnotified) = logout_tokens(state, realm, &mut tx, sub, now).await?;
    // A relying party that cannot be told is on record in the same transaction as the
    // logout that it missed. The logout itself is not held back for it: a session that
    // should end ends, and the request is answered with an error afterwards.
    for (client_id, reason) in &unnotified {
        let event = Audit {
            event_type: "logout.backchannel.not_dispatched",
            outcome: AuditOutcome::Error,
            sub: Some(sub),
            auth_method: "backchannel_logout",
            ip_country: None,
            metadata: json!({"client_id": client_id, "reason": reason}),
        };
        audit(&mut tx, event).await?;
    }

    let notified: Vec<&str> = deliveries
        .iter()
        .map(|(_, delivery)| delivery.client_id.as_str())
        .collect();
    let mut event = Audit {
        event_type: "session.logout",
        outcome: AuditOutcome::Allow,
        sub: Some(sub),
        auth_method: "session",
        ip_country: None,
        metadata: json!({
            "forced": matches!(cause, Cause::Forced { .. }),
            "session_version": revoked.session_version,
            "families_revoked": revoked.families,
            "impersonations_ended": revoked.impersonations,
            "backchannel_clients": notified,
        }),
    };
    match cause {
        Cause::Own { .. } => audit(&mut tx, event).await?,
        Cause::Forced {
            operator_sub,
            reason,
        } => {
            event.auth_method = "operator";
            event.metadata["reason"] = json!(reason);
            audit_acted(&mut tx, event, operator_sub).await?;
        }
    }
    tx.commit().await?;
    let ended = Ended {
        sub,
        families_revoked: revoked.families,
        queued: deliveries.len(),
        unnotified: unnotified.len(),
    };
    Ok((ended, deliveries))
}

/// Delivers one Logout Token: up to [`MAX_ATTEMPTS`] attempts, the pause between them
/// doubling each time, then one audit event saying how it ended.
async fn deliver(
    state: OidcState,
    dispatcher: Arc<dyn LogoutDispatcher>,
    sub: Uuid,
    mut delivery: LogoutDelivery,
) {
    let mut pause = state.logout_retry_backoff();
    let delivered = loop {
        let attempt = tokio::time::timeout(ATTEMPT_TIMEOUT, dispatcher.dispatch(&delivery));
        if matches!(attempt.await, Ok(Ok(()))) {
            break true;
        }
        if delivery.attempt == MAX_ATTEMPTS {
            break false;
        }
        tokio::time::sleep(pause).await;
        pause = pause.saturating_mul(2);
        delivery.attempt += 1;
    };
    let (event_type, outcome) = if delivered {
        ("logout.backchannel.delivered", AuditOutcome::Allow)
    } else {
        ("logout.backchannel.failed", AuditOutcome::Error)
    };
    let event = Audit {
        event_type,
        outcome,
        sub: Some(sub),
        auth_method: "backchannel_logout",
        ip_country: None,
        metadata: json!({
            "client_id": delivery.client_id,
            "jti": delivery.jti,
            "attempts": delivery.attempt,
        }),
    };
    // Nothing waits for this task. If the outcome cannot be recorded, the logout itself is
    // already committed and audited; the relying party's own session is what remains.
    let _recorded = async {
        let mut tx = begin_realm_tx(state.pool(), &delivery.realm).await?;
        audit(&mut tx, event).await?;
        tx.commit().await?;
        Ok::<(), OAuthError>(())
    }
    .await;
}
