//! OAuth error responses (RFC 6749 §5.2). Descriptions are fixed strings: no request input,
//! database detail or key material is ever echoed back.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use sso_crypto::CryptoError;
use sso_storage::StorageError;

/// The `error` value of an OAuth / `OpenID` Connect error response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    InvalidRequest,
    InvalidClient,
    InvalidGrant,
    InvalidScope,
    /// RFC 8693: the requested audience is unknown or not allowed for the client.
    InvalidTarget,
    UnauthorizedClient,
    UnsupportedGrantType,
    UnsupportedResponseType,
    AccessDenied,
    LoginRequired,
    ConsentRequired,
    /// RFC 9470: the session does not meet the requested `acr_values`.
    UnmetAuthenticationRequirements,
    /// A bearer token that does not verify, or whose session has ended.
    InvalidToken,
    /// An authenticated caller that may not use this endpoint here (HTTP 403).
    Forbidden,
    /// RFC 9449: a `DPoP` proof is missing, does not verify, or was used before.
    InvalidDpopProof,
    /// RFC 9396.
    InvalidAuthorizationDetails,
    /// RFC 8628: the user has not answered yet.
    AuthorizationPending,
    /// RFC 8628 `slow_down`, a token error response (HTTP 400), unlike [`Self::SlowDown`].
    PollingTooFast,
    /// RFC 8628: the device code has expired.
    ExpiredToken,
    /// Too many authorization requests for one subject (HTTP 429).
    SlowDown,
    /// The realm's authorization code store is full (HTTP 503).
    TemporarilyUnavailable,
    ServerError,
    /// The path names a realm this server does not serve.
    UnknownRealm,
}

impl ErrorCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient => "invalid_client",
            Self::InvalidGrant => "invalid_grant",
            Self::InvalidScope => "invalid_scope",
            Self::InvalidTarget => "invalid_target",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::UnsupportedResponseType => "unsupported_response_type",
            Self::AccessDenied | Self::Forbidden => "access_denied",
            Self::LoginRequired => "login_required",
            Self::ConsentRequired => "consent_required",
            Self::UnmetAuthenticationRequirements => "unmet_authentication_requirements",
            Self::InvalidToken => "invalid_token",
            Self::InvalidDpopProof => "invalid_dpop_proof",
            Self::InvalidAuthorizationDetails => "invalid_authorization_details",
            Self::AuthorizationPending => "authorization_pending",
            Self::ExpiredToken => "expired_token",
            Self::SlowDown | Self::PollingTooFast => "slow_down",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
            Self::ServerError => "server_error",
            Self::UnknownRealm => "not_found",
        }
    }

    const fn status(self) -> StatusCode {
        match self {
            Self::InvalidClient | Self::InvalidToken => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::SlowDown => StatusCode::TOO_MANY_REQUESTS,
            Self::TemporarilyUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::ServerError => StatusCode::INTERNAL_SERVER_ERROR,
            Self::UnknownRealm => StatusCode::NOT_FOUND,
            _ => StatusCode::BAD_REQUEST,
        }
    }
}

/// An error answered directly with a JSON body (never by redirect).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OAuthError {
    pub code: ErrorCode,
    pub description: &'static str,
}

impl OAuthError {
    #[must_use]
    pub const fn new(code: ErrorCode, description: &'static str) -> Self {
        Self { code, description }
    }

    pub(crate) const fn invalid_request(description: &'static str) -> Self {
        Self::new(ErrorCode::InvalidRequest, description)
    }

    pub(crate) const fn invalid_grant() -> Self {
        // One message for every cause, so a caller cannot tell an unknown grant from a
        // revoked, expired or replayed one.
        Self::new(ErrorCode::InvalidGrant, "the grant is invalid")
    }

    pub(crate) const fn invalid_client() -> Self {
        Self::new(ErrorCode::InvalidClient, "unknown client")
    }

    pub(crate) const fn invalid_token() -> Self {
        Self::new(ErrorCode::InvalidToken, "the token is not valid")
    }

    pub(crate) const fn server_error() -> Self {
        Self::new(ErrorCode::ServerError, "internal error")
    }

    pub(crate) const fn unknown_realm() -> Self {
        Self::new(ErrorCode::UnknownRealm, "unknown realm")
    }
}

impl IntoResponse for OAuthError {
    fn into_response(self) -> Response {
        let body = Json(json!({
            "error": self.code.as_str(),
            "error_description": self.description,
        }));
        no_store((self.code.status(), body))
    }
}

impl From<StorageError> for OAuthError {
    fn from(_: StorageError) -> Self {
        Self::server_error()
    }
}

impl From<sqlx::Error> for OAuthError {
    fn from(_: sqlx::Error) -> Self {
        Self::server_error()
    }
}

impl From<CryptoError> for OAuthError {
    fn from(_: CryptoError) -> Self {
        Self::server_error()
    }
}

/// Marks a response as uncacheable (RFC 6749 §5.1).
pub(crate) fn no_store(response: impl IntoResponse) -> Response {
    let mut response = response.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}
