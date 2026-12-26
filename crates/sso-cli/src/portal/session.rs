//! Portal sessions: issued for a verified passkey, kept as a digest, judged live.
//!
//! The cookie is `<realm>.<32 random bytes in base64url>`: the realm says which row-level
//! security context to look the digest up in, and is part of what is hashed. The CSRF token
//! is an HMAC of a fixed label under the cookie value, so the page learns it only from an
//! answer of this API, and the database keeps only its SHA-256.

use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use axum::Json;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::header::{SET_COOKIE, USER_AGENT};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sqlx::PgConnection;
use sso_crypto::hash::{constant_time_eq, sha256};
use sso_storage::{AuditOutcome, begin_realm_tx};
use sso_webauthn::EnrollmentAuthority;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::{
    CSRF_HEADER, MFA_PENDING_TTL, Me, PortalError, PortalState, Profile, Reply, SESSION_TTL,
    STEP_UP_MAX_AGE, Seg, St, audit, mutates, no_fields, rfc3339, session_token,
};

/// A session of `$1`, stored only if that subject is active and, when `$9` is given, still
/// at that `session_version`.
const INSERT: &str = "INSERT INTO user_portal_sessions \
         (realm_id, subject_id, token_hash, csrf_token_hash, state, session_version, \
          mfa_verified_at, uv_verified_at, user_agent_summary, expires_at) \
     SELECT app_realm_id(), s.sub, $2, $3, $4, s.session_version, \
            CASE WHEN $5 THEN clock_timestamp() END, $6, $7, \
            clock_timestamp() + make_interval(secs => $8) \
     FROM subjects s \
     WHERE s.realm_id = app_realm_id() AND s.sub = $1 AND s.status = 'active' \
       AND ($9::bigint IS NULL OR s.session_version = $9)";
/// The live sessions of `$1`: the one named `$2`, or all but `$3`.
const REVOKE: &str = "UPDATE user_portal_sessions \
     SET state = 'revoked', revoked_at = clock_timestamp() \
     WHERE realm_id = app_realm_id() AND subject_id = $1 AND state <> 'revoked' \
       AND ($2::uuid IS NULL OR id = $2) AND ($3::uuid IS NULL OR id <> $3)";
/// The session of the token digest `$1`, marked as seen, if it is unexpired, unrevoked and
/// not idle for longer than the realm allows, and its subject is active and where it was.
const LOAD: &str = "UPDATE user_portal_sessions p SET last_seen_at = clock_timestamp() \
     FROM subjects s, realms r \
     WHERE p.realm_id = app_realm_id() AND p.token_hash = $1 AND p.state <> 'revoked' \
       AND p.expires_at > clock_timestamp() \
       AND p.last_seen_at > clock_timestamp() - make_interval(secs => r.session_idle_sec) \
       AND r.realm_id = p.realm_id AND s.realm_id = p.realm_id AND s.sub = p.subject_id \
       AND s.status = 'active' AND s.session_version = p.session_version \
     RETURNING p.id AS session_id, p.subject_id AS sub, p.realm_id AS realm, \
               p.state = 'mfa_pending' AS mfa_pending, p.session_version, \
               p.mfa_verified_at, p.uv_verified_at, p.created_at, p.expires_at";

/// The second factors of a session that owes one: it owes one because of an active TOTP
/// enrolment, and a recovery code stands in for the authenticator app.
pub(super) const AVAILABLE_MFA: [&str; 2] = ["totp", "recovery_code"];

/// The subject a request comes from: an extractor for every route behind the session.
///
/// It is built by [`authorize`] from the database for this request alone, so what it says
/// was true when the request arrived ([`LOAD`]).
#[derive(Clone, sqlx::FromRow)]
pub struct PortalPrincipal {
    /// The session, as `user_portal_sessions.id`. Not the cookie.
    pub session_id: Uuid,
    pub sub: Uuid,
    pub realm: String,
    /// The second factor is still owed: only it and signing out are open.
    pub mfa_pending: bool,
    pub session_version: i64,
    pub mfa_verified_at: Option<OffsetDateTime>,
    /// When its authenticator last verified it (PIN or biometric).
    pub uv_verified_at: OffsetDateTime,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    #[sqlx(skip)]
    pub(super) csrf_token: String,
}

impl PortalPrincipal {
    /// Passes if a passkey user verification or a second factor is at most
    /// [`STEP_UP_MAX_AGE`] old; `403 step_up_required` otherwise.
    pub(super) fn fresh(&self) -> Reply<()> {
        let latest = self.mfa_verified_at.max(Some(self.uv_verified_at));
        let recent = latest.is_some_and(|at| OffsetDateTime::now_utc() - at <= STEP_UP_MAX_AGE);
        let stale = PortalError::forbidden("step_up_required");
        recent.then_some(()).ok_or(stale)
    }

    /// What lets this session enrol a passkey: the `session_version` it signed in at.
    pub(super) fn authority(&self) -> EnrollmentAuthority {
        let session_version = self.session_version;
        EnrollmentAuthority::Session { session_version }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for PortalPrincipal {
    type Rejection = PortalError;

    /// Fails closed on a route that was mounted outside [`authorize`].
    fn from_request_parts(parts: &mut Parts, _: &S) -> impl Future<Output = Reply<Self>> + Send {
        let principal = parts.extensions.get::<Self>().cloned();
        std::future::ready(principal.ok_or(PortalError::UNAUTHENTICATED))
    }
}

/// The CSRF token of the session `token` opens.
fn csrf_of(token: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, token.as_bytes());
    URL_SAFE_NO_PAD.encode(hmac::sign(&key, b"rustsso-portal-csrf-v1"))
}

/// A session that was just stored: its token, which only the browser gets, its CSRF token,
/// and how long it lasts.
pub(super) struct Issued(String, pub(super) String, Duration);

impl Issued {
    /// `body` with the cookie that opens the session.
    pub(super) fn respond(self, state: &PortalState, body: Value) -> Response {
        let cookie = state.cookie(&self.0, self.2);
        ([(SET_COOKIE, cookie)], Json(body)).into_response()
    }
}

/// Stores a new session of the subject `who` names (realm, subject and, if known, the
/// `session_version` it was at when it proved who it is) in `tx`. `kind` says whether the
/// second factor is still owed or was just verified, and when the passkey verified the user.
///
/// # Errors
///
/// [`PortalError::UNAUTHENTICATED`] unless the subject is active and at that version: one
/// that was recovered, signed out or erased in the meantime gets no session.
pub(super) async fn issue(
    tx: &mut PgConnection,
    (realm, sub, version): (&str, Uuid, Option<i64>),
    (pending, mfa_verified, uv_verified_at): (bool, bool, OffsetDateTime),
    headers: &HeaderMap,
) -> Reply<Issued> {
    let mut random = [0_u8; 32];
    let filled = SystemRandom::new().fill(&mut random);
    filled.map_err(|_| PortalError::UNAVAILABLE)?;
    let token = format!("{realm}.{}", URL_SAFE_NO_PAD.encode(random));
    let csrf_token = csrf_of(&token);
    let (state, ttl) =
        [("active", SESSION_TTL), ("mfa_pending", MFA_PENDING_TTL)][usize::from(pending)];
    // Printable ASCII only, and no more of it than the column takes.
    let agent = headers
        .get(USER_AGENT)
        .and_then(|agent| agent.to_str().ok());
    let printable = |c: &char| c.is_ascii_graphic() || *c == ' ';
    let agent = agent.map(|agent| {
        agent
            .chars()
            .filter(printable)
            .take(128)
            .collect::<String>()
    });
    let (token_hash, csrf_hash) = (sha256(token.as_bytes()), sha256(csrf_token.as_bytes()));
    let insert = sqlx::query(INSERT).bind(sub).bind(token_hash.as_slice());
    let insert = insert
        .bind(csrf_hash.as_slice())
        .bind(state)
        .bind(mfa_verified);
    let insert = insert
        .bind(uv_verified_at)
        .bind(agent)
        .bind(ttl.as_seconds_f64());
    if insert.bind(version).execute(tx).await?.rows_affected() != 1 {
        return Err(PortalError::UNAUTHENTICATED);
    }
    Ok(Issued(token, csrf_token, ttl))
}

/// Revokes live sessions of `sub`: the one named `only`, or all but `except`. Returns how
/// many. A session of another subject or realm is never among them.
pub(super) async fn revoke_sessions(
    tx: &mut PgConnection,
    sub: Uuid,
    (only, except): (Option<Uuid>, Option<Uuid>),
) -> Reply<u64> {
    let revoke = sqlx::query(REVOKE).bind(sub).bind(only).bind(except);
    Ok(revoke.execute(tx).await?.rows_affected())
}

/// The subject the session `token` opens, as the database has it now.
async fn load(state: &PortalState, token: &str) -> Reply<PortalPrincipal> {
    // 32 random bytes are 43 characters of base64url.
    let realm = token
        .split_once('.')
        .filter(|(_, random)| random.len() == 43);
    let realm = realm
        .map(|(realm, _)| realm)
        .filter(|realm| state.inner.realms.contains_key(*realm));
    let realm = realm.ok_or(PortalError::UNAUTHENTICATED)?;
    let mut tx = begin_realm_tx(&state.inner.pool, realm).await?;
    let digest = sha256(token.as_bytes());
    let session = sqlx::query_as(LOAD)
        .bind(digest.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    let session: PortalPrincipal = session.ok_or(PortalError::UNAUTHENTICATED)?;
    let csrf_token = csrf_of(token);
    Ok(PortalPrincipal {
        csrf_token,
        ..session
    })
}

/// The layer of every route behind the session. A `DELETE` takes no body: one that has any
/// is `400 invalid_request` before the session is looked up, so it reads nothing from the
/// database and does not count as the session being seen. Before anything else of a body is
/// read, the cookie must open a live session ([`load`]); a mutating request must repeat the session's
/// CSRF token in [`CSRF_HEADER`]; and a session that still owes its second factor reaches
/// `POST /auth/v1/mfa/verify` and `POST /account/v1/logout` and nothing else. Its refusal
/// of `GET /account/v1/session` is still `403 mfa_required`, but also names the session's
/// CSRF token and the factors it may use, so that the second-factor page can ask for them
/// again after the browser loaded it anew.
pub(super) async fn authorize(
    State(state): St,
    mut request: Request,
    next: Next,
) -> Reply<Response> {
    if request.method() == Method::DELETE {
        let (parts, body) = request.into_parts();
        // Nothing may come: the first byte is over the limit.
        let none = to_bytes(body, 0).await;
        none.map_err(|_| PortalError::INVALID_REQUEST)?;
        request = Request::from_parts(parts, Body::empty());
    }
    let token = session_token(request.headers()).ok_or(PortalError::UNAUTHENTICATED)?;
    let me = load(&state, token).await?;
    let mut presented = request.headers().get_all(CSRF_HEADER).iter();
    let csrf = presented.next().filter(|_| presented.next().is_none());
    let matches = |value: &[u8]| constant_time_eq(value, me.csrf_token.as_bytes());
    if mutates(request.method()) && !csrf.is_some_and(|value| matches(value.as_bytes())) {
        return Err(PortalError::forbidden("csrf_mismatch"));
    }
    let open_while_pending = ["/auth/v1/mfa/verify", "/account/v1/logout"];
    let path = request.uri().path();
    if me.mfa_pending && !open_while_pending.contains(&path) {
        let mut owed = json!({ "error": "mfa_required" });
        if path == "/account/v1/session" && request.method() == Method::GET {
            owed["csrf_token"] = json!(me.csrf_token);
            owed["available_mfa"] = json!(AVAILABLE_MFA);
        }
        return Ok((StatusCode::FORBIDDEN, Json(owed)).into_response());
    }
    request.extensions_mut().insert(me);
    Ok(next.run(request).await)
}

/// `GET /account/v1/session`: who is signed in, and the CSRF token.
pub(super) async fn current(State(state): St, me: Me) -> Reply {
    let mut tx = begin_realm_tx(&state.inner.pool, &me.realm).await?;
    let profile = Profile::load(&state, &mut tx, &me.realm, me.sub).await?;
    Ok(Json(json!({
        "subject_id": me.sub,
        "realm_id": me.realm,
        "realm_slug": me.realm,
        "email": profile.email,
        "display_name": profile.display_name,
        "mfa_verified": me.mfa_verified_at.is_some(),
        "created_at": rfc3339(me.created_at),
        "expires_at": rfc3339(me.expires_at),
        "csrf_token": me.csrf_token,
    })))
}

/// Revokes what `which` selects of the principal's sessions ([`revoke_sessions`]), with the
/// audit event `event`; returns how many.
async fn revoke_audited(
    state: &PortalState,
    me: &Me,
    event: &'static str,
    which: (Option<Uuid>, Option<Uuid>),
) -> Reply<u64> {
    let mut tx = begin_realm_tx(&state.inner.pool, &me.realm).await?;
    let revoked = revoke_sessions(&mut tx, me.sub, which).await?;
    let (event, metadata) = (
        ("session", event, AuditOutcome::Allow),
        json!({ "revoked": revoked }),
    );
    audit(&mut tx, me.sub, event, metadata).await?;
    tx.commit().await?;
    Ok(revoked)
}

/// `POST /account/v1/logout`: revokes the session and removes the cookie.
pub(super) async fn logout(State(state): St, me: Me, body: Bytes) -> Reply<Response> {
    no_fields(&body)?;
    let own = (Some(me.session_id), None);
    revoke_audited(&state, &me, "portal.logout", own).await?;
    let removed = state.cookie("", Duration::ZERO);
    Ok((StatusCode::NO_CONTENT, [(SET_COOKIE, removed)]).into_response())
}

/// `DELETE /account/v1/sessions/{id}`: revokes one of the subject's own sessions.
/// `404 not_found` for anything else, which includes a session of somebody else.
pub(super) async fn revoke(State(state): St, me: Me, Path(id): Seg) -> Reply<StatusCode> {
    let only = Uuid::parse_str(&id).map_err(|_| PortalError::NOT_FOUND)?;
    let one = (Some(only), None);
    let revoked = revoke_audited(&state, &me, "portal.session.revoke", one).await?;
    (revoked == 1)
        .then_some(StatusCode::NO_CONTENT)
        .ok_or(PortalError::NOT_FOUND)
}

/// `POST /account/v1/sessions/revoke-others`: revokes every session of the subject but this.
pub(super) async fn revoke_others(State(state): St, me: Me, body: Bytes) -> Reply {
    no_fields(&body)?;
    let others = (None, Some(me.session_id));
    let revoked = revoke_audited(&state, &me, "portal.session.revoke_others", others).await?;
    Ok(Json(json!({ "revoked_count": revoked })))
}
