//! The crate's error type and its HTTP mapping.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use sso_storage::StorageError;
use time::OffsetDateTime;

/// Every failure this crate reports. No variant carries a recovery code or key material.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The relying-party settings were rejected by `webauthn-rs`, or the cooldown is outside
    /// 24-72 hours.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// The request carries no authenticated caller.
    #[error("authentication required")]
    Unauthenticated,
    /// The caller's session predates the subject's current `session_version`: a recovery,
    /// sign-out or erasure ended it.
    #[error("the session has been superseded")]
    SessionSuperseded,
    /// The re-enrolment token is malformed, forged, expired, used, bound to another subject,
    /// or was issued before the subject's current `session_version`.
    #[error("invalid or used re-enrolment token")]
    InvalidReEnrollmentToken,
    /// No verified out-of-band delivery could be staged. The recovery is rolled back.
    #[error("re-enrolment delivery unavailable")]
    ReEnrollmentDeliveryUnavailable,
    /// The caller is authenticated for another realm, or may not act on this subject.
    #[error("caller may not perform this action")]
    Forbidden,
    /// The caller acts for someone else (`act` present) or is a read-only impersonation.
    #[error("delegated callers may not perform this action")]
    DelegatedCallerForbidden,
    /// A request field is malformed.
    #[error("invalid request: {0}")]
    InvalidInput(&'static str),

    /// The realm does not exist.
    #[error("unknown realm")]
    RealmNotFound,
    /// The subject does not exist in the realm, or is not active.
    #[error("subject not found or not active")]
    SubjectNotFound,

    /// The ceremony state is unknown, expired, already consumed, or belongs to another realm,
    /// subject or ceremony.
    #[error("challenge is unknown, expired or already used")]
    InvalidChallenge,
    /// Too many ceremonies are pending; try again later.
    #[error("too many pending challenges")]
    TooManyPendingChallenges,
    /// The authenticator's registration response did not verify.
    #[error("passkey registration was rejected")]
    RegistrationRejected(#[source] webauthn_rs::prelude::WebauthnError),
    /// The credential id is already registered.
    #[error("credential is already registered")]
    CredentialAlreadyRegistered,
    /// The subject has no such credential.
    #[error("credential not found")]
    CredentialNotFound,
    /// The assertion did not verify, or the subject has no usable passkey.
    #[error("passkey authentication failed")]
    AuthenticationFailed,
    /// The authenticator did not verify the user (PIN or biometric).
    #[error("user verification is required")]
    UserVerificationRequired,

    /// The subject recovered the account recently; high-risk actions are locked.
    #[error("`{action}` is locked until {locked_until} after an account recovery")]
    InCooldown {
        /// The refused action.
        action: String,
        /// End of the lock.
        locked_until: OffsetDateTime,
    },
    /// Self-service recovery is never available in a workforce admin realm.
    #[error("the admin realm does not allow self-service recovery")]
    AdminSelfRecoveryForbidden,
    /// The realm has `allow_self_recovery` turned off.
    #[error("the realm does not allow self-service recovery")]
    SelfRecoveryDisabled,
    /// The recovery code is wrong or was used before.
    #[error("invalid recovery code")]
    InvalidRecoveryCode,
    /// The dual-control approval is missing or does not cover this recovery.
    #[error("admin recovery is not approved: {reason}")]
    AdminRecoveryNotApproved {
        /// Why the approval was refused.
        reason: &'static str,
    },

    /// The storage layer failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// A stored or pending value could not be (de)serialised.
    #[error(transparent)]
    Serialization(#[from] serde_json::Error),
    /// The system random generator failed.
    #[error("random generator failed")]
    Random,
}

impl From<sqlx::Error> for Error {
    fn from(err: sqlx::Error) -> Self {
        Self::Storage(StorageError::Database(err))
    }
}

impl Error {
    /// HTTP status and the stable `error` code of the JSON body.
    #[must_use]
    pub fn status_and_code(&self) -> (StatusCode, &'static str) {
        match self {
            Self::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated"),
            Self::AuthenticationFailed => (StatusCode::UNAUTHORIZED, "authentication_failed"),
            Self::UserVerificationRequired => {
                (StatusCode::UNAUTHORIZED, "user_verification_required")
            }
            Self::InvalidRecoveryCode => (StatusCode::UNAUTHORIZED, "invalid_recovery_code"),
            Self::SessionSuperseded => (StatusCode::UNAUTHORIZED, "session_superseded"),
            Self::InvalidReEnrollmentToken => {
                (StatusCode::UNAUTHORIZED, "invalid_re_enrollment_token")
            }
            Self::ReEnrollmentDeliveryUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "re_enrollment_delivery_unavailable",
            ),
            Self::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
            Self::DelegatedCallerForbidden => (StatusCode::FORBIDDEN, "delegated_caller_forbidden"),
            Self::InCooldown { .. } => (StatusCode::FORBIDDEN, "recovery_cooldown"),
            Self::AdminSelfRecoveryForbidden => {
                (StatusCode::FORBIDDEN, "admin_self_recovery_forbidden")
            }
            Self::SelfRecoveryDisabled => (StatusCode::FORBIDDEN, "self_recovery_disabled"),
            Self::AdminRecoveryNotApproved { .. } => {
                (StatusCode::FORBIDDEN, "admin_recovery_not_approved")
            }
            Self::InvalidInput(_) => (StatusCode::BAD_REQUEST, "invalid_request"),
            Self::InvalidChallenge => (StatusCode::BAD_REQUEST, "invalid_challenge"),
            Self::RegistrationRejected(_) => (StatusCode::BAD_REQUEST, "registration_rejected"),
            Self::RealmNotFound => (StatusCode::NOT_FOUND, "realm_not_found"),
            Self::SubjectNotFound => (StatusCode::NOT_FOUND, "subject_not_found"),
            Self::CredentialNotFound => (StatusCode::NOT_FOUND, "credential_not_found"),
            Self::CredentialAlreadyRegistered => {
                (StatusCode::CONFLICT, "credential_already_registered")
            }
            Self::TooManyPendingChallenges => (
                StatusCode::SERVICE_UNAVAILABLE,
                "too_many_pending_challenges",
            ),
            // A realm id that is not a slug names no realm.
            Self::Storage(StorageError::InvalidRealmId) => {
                (StatusCode::NOT_FOUND, "realm_not_found")
            }
            Self::InvalidConfig(_) | Self::Storage(_) | Self::Serialization(_) | Self::Random => {
                (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
            }
        }
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, code) = self.status_and_code();
        let mut body = json!({ "error": code });
        if status.is_server_error() {
            tracing::error!(error = %self, "request failed");
        } else if let Self::InCooldown { locked_until, .. } = &self {
            body["locked_until"] = json!(locked_until.unix_timestamp());
        }
        (status, Json(body)).into_response()
    }
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use time::OffsetDateTime;

    use super::Error;

    // SEC-12: every refusal of a recovery or of a locked action is a 403.
    #[test]
    fn recovery_refusals_are_forbidden() {
        for err in [
            Error::InCooldown {
                action: "payout:execute".into(),
                locked_until: OffsetDateTime::UNIX_EPOCH,
            },
            Error::AdminSelfRecoveryForbidden,
            Error::SelfRecoveryDisabled,
            Error::AdminRecoveryNotApproved { reason: "test" },
        ] {
            assert_eq!(err.status_and_code().0, StatusCode::FORBIDDEN, "{err}");
        }
    }

    #[test]
    fn internal_failures_do_not_describe_themselves_to_the_client() {
        let (status, code) =
            Error::Storage(sso_storage::StorageError::RealmAdminRoleRequired).status_and_code();
        assert_eq!(
            (status, code),
            (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        );
    }
}
