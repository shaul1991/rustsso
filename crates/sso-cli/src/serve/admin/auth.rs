//! Who an admin request comes from, decided again on every request.

use std::collections::BTreeSet;
use std::fmt;

use axum::Json;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, REFERRER_POLICY, STRICT_TRANSPORT_SECURITY,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use sso_crypto::hash::constant_time_eq;
use sso_domain::Permission;
use sso_storage::StorageError;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::{AdminState, CSRF_HEADER, observe, session};

/// Namespace of the permissions that make a subject an operator, e.g. `admin:clients:read`.
pub const PERMISSION_NAMESPACE: &str = "admin";

/// Why an admin request was refused. The body is `{"error": "<code>"}` and says no more.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AdminError {
    /// No session, or one that is expired, revoked, or older than the subject's
    /// `session_version`, or whose subject is no longer active.
    #[error("unauthenticated")]
    Unauthenticated,
    /// The body is not an assertion that verifies for a challenge of this router.
    #[error("authentication_failed")]
    AuthenticationFailed,
    /// The authenticator did not verify the user.
    #[error("user_verification_required")]
    UserVerificationRequired,
    /// The subject is not an operator, lacks the permission, or asked about another realm.
    #[error("forbidden")]
    Forbidden,
    /// A mutating request without the admin origin as its `Origin`.
    #[error("origin_mismatch")]
    OriginMismatch,
    /// A mutating request without the session's CSRF token.
    #[error("csrf_mismatch")]
    CsrfMismatch,
    /// The user verification of the session is older than the action allows.
    #[error("step_up_required")]
    StepUpRequired,
    /// The realm in the path is not a realm slug, or a query parameter is unknown, malformed
    /// or out of its bounds. Nothing was read.
    #[error("invalid_request")]
    InvalidRequest,
    /// The database did not answer, or the request took too long. Nothing was let through.
    #[error("temporarily_unavailable")]
    Unavailable,
}

impl AdminError {
    /// The HTTP status of the refusal.
    #[must_use]
    pub fn status(self) -> StatusCode {
        match self {
            Self::Unauthenticated | Self::AuthenticationFailed | Self::UserVerificationRequired => {
                StatusCode::UNAUTHORIZED
            }
            Self::Forbidden | Self::OriginMismatch | Self::CsrfMismatch | Self::StepUpRequired => {
                StatusCode::FORBIDDEN
            }
            Self::InvalidRequest => StatusCode::BAD_REQUEST,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

impl IntoResponse for AdminError {
    fn into_response(self) -> Response {
        (self.status(), Json(json!({ "error": self.to_string() }))).into_response()
    }
}

impl From<sqlx::Error> for AdminError {
    fn from(err: sqlx::Error) -> Self {
        tracing::error!(error = %err, "the admin API could not ask the database");
        Self::Unavailable
    }
}

impl From<StorageError> for AdminError {
    fn from(err: StorageError) -> Self {
        tracing::error!(error = %err, "the admin API could not ask the database");
        Self::Unavailable
    }
}

/// A refused sign-in is one of two things to its caller, whatever went wrong inside.
impl From<sso_webauthn::Error> for AdminError {
    fn from(err: sso_webauthn::Error) -> Self {
        match err.status_and_code() {
            (status, _) if status.is_server_error() => {
                tracing::error!(error = %err, "the admin sign-in failed");
                Self::Unavailable
            }
            (_, "user_verification_required") => Self::UserVerificationRequired,
            _ => Self::AuthenticationFailed,
        }
    }
}

/// The operator a request comes from: an extractor for every route behind the session.
///
/// It is built by [`authorize`] from the database for this request alone, so what it says
/// was true when the request arrived: the session is unexpired and unrevoked, the subject
/// is active and at the `session_version` it signed in at, and `permissions` are those of
/// its live memberships in active tenants of [`Self::realm`], with one of the
/// [`PERMISSION_NAMESPACE`] namespace among them.
#[derive(Clone, PartialEq, Eq)]
pub struct AdminPrincipal {
    /// The session, as `admin_sessions.session_id`. Not the cookie.
    pub session_id: Uuid,
    /// The operator.
    pub sub: Uuid,
    /// The `workforce_admin` realm it is a subject of. Its authority ends there.
    pub realm: String,
    /// Everything it is granted.
    pub permissions: BTreeSet<Permission>,
    /// When it signed in.
    pub auth_time: OffsetDateTime,
    /// When its authenticator last verified it (PIN or biometric).
    pub uv_verified_at: OffsetDateTime,
    /// When the session ends.
    pub expires_at: OffsetDateTime,
    pub(super) csrf_token: String,
}

/// Everything but the CSRF token, which a log line must not carry.
impl fmt::Debug for AdminPrincipal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminPrincipal")
            .field("session_id", &self.session_id)
            .field("sub", &self.sub)
            .field("realm", &self.realm)
            .field("permissions", &self.permissions)
            .field("auth_time", &self.auth_time)
            .field("uv_verified_at", &self.uv_verified_at)
            .field("expires_at", &self.expires_at)
            .field("csrf_token", &"[REDACTED]")
            .finish()
    }
}

impl AdminPrincipal {
    /// Whether a permission it holds covers `permission`. `false` for one that is malformed.
    #[must_use]
    pub fn has(&self, permission: &str) -> bool {
        Permission::new(permission)
            .is_ok_and(|wanted| self.permissions.iter().any(|held| held.covers(&wanted)))
    }

    /// Passes if it holds `permission`.
    ///
    /// # Errors
    ///
    /// [`AdminError::Forbidden`].
    pub fn require(&self, permission: &str) -> Result<(), AdminError> {
        if self.has(permission) {
            Ok(())
        } else {
            Err(AdminError::Forbidden)
        }
    }

    /// Passes if `realm` is the realm it signed in to. Holding a permission is no authority
    /// over another realm: a route that names a realm must ask this as well.
    ///
    /// # Errors
    ///
    /// [`AdminError::Forbidden`].
    pub fn require_realm(&self, realm: &str) -> Result<(), AdminError> {
        if self.realm == realm {
            Ok(())
        } else {
            Err(AdminError::Forbidden)
        }
    }

    /// Whether its authenticator verified it no longer than `max_age` ago. A sensitive
    /// mutation that gets `false` answers [`AdminError::StepUpRequired`].
    #[must_use]
    pub fn fresh_uv_within(&self, max_age: Duration) -> bool {
        let age = OffsetDateTime::now_utc() - self.uv_verified_at;
        age <= max_age
    }

    /// What `GET /admin/v1/session` answers.
    pub(super) fn summary(&self) -> Value {
        json!({
            "sub": self.sub,
            "realm": self.realm,
            "permissions": self.permissions.iter().map(Permission::as_str).collect::<Vec<_>>(),
            "auth_time": self.auth_time.unix_timestamp(),
            "uv_verified_at": self.uv_verified_at.unix_timestamp(),
            "expires_at": self.expires_at.unix_timestamp(),
            "csrf_token": self.csrf_token,
        })
    }
}

impl<S: Send + Sync> FromRequestParts<S> for AdminPrincipal {
    type Rejection = AdminError;

    /// Fails closed on a route that was mounted outside [`authorize`].
    fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> impl Future<Output = Result<Self, AdminError>> + Send {
        let principal = parts.extensions.get::<Self>().cloned();
        std::future::ready(principal.ok_or(AdminError::Unauthenticated))
    }
}

fn mutates(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// The layer of every admin request, matched or not: a mutating one must come from the
/// admin origin, none takes longer than [`observe::REQUEST_TIMEOUT`], and no answer may be
/// stored or framed.
pub(super) async fn guard(
    State(state): State<AdminState>,
    request: Request,
    next: Next,
) -> Response {
    let mut response = if mutates(request.method()) && !state.same_origin(request.headers()) {
        AdminError::OriginMismatch.into_response()
    } else {
        tokio::time::timeout(observe::REQUEST_TIMEOUT, next.run(request))
            .await
            .unwrap_or_else(|_| AdminError::Unavailable.into_response())
    };
    for (name, value) in [
        (CACHE_CONTROL, "no-store"),
        (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (X_FRAME_OPTIONS, "DENY"),
        (REFERRER_POLICY, "no-referrer"),
        (
            CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'",
        ),
        (
            STRICT_TRANSPORT_SECURITY,
            "max-age=31536000; includeSubDomains",
        ),
    ] {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    response
}

/// The layer of every route behind the session. Before anything of the body is read, the
/// cookie must open a live session of a subject that is still an operator
/// ([`session::load`]): 401 if not signed in, 403 if signed in without authority. A
/// mutating request must then repeat the session's CSRF token in [`CSRF_HEADER`].
pub(super) async fn authorize(
    State(state): State<AdminState>,
    mut request: Request,
    next: Next,
) -> Result<Response, AdminError> {
    let token = state.session_token(request.headers());
    let principal = session::load(&state, token.ok_or(AdminError::Unauthenticated)?).await?;
    if mutates(request.method()) {
        let mut presented = request.headers().get_all(CSRF_HEADER).iter();
        let matches = presented.next().is_some_and(|value| {
            constant_time_eq(value.as_bytes(), principal.csrf_token.as_bytes())
        });
        if !matches || presented.next().is_some() {
            return Err(AdminError::CsrfMismatch);
        }
    }
    request.extensions_mut().insert(principal);
    Ok(next.run(request).await)
}
