//! The crate's error type, the reasons of a refusal, and their HTTP mapping.
//!
//! Nothing here carries or prints request input or a database message: every `Display` and
//! `Debug` text is fixed.

use std::fmt;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use sso_storage::StorageError;
use time::OffsetDateTime;

/// Why a request was refused. Every reason is a deny: none of them is retried as an allow.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DenyReason {
    /// The caller is signed in to another realm than the one it asked about.
    CrossRealm,
    /// The caller's session is not bound to the tenant it asked about.
    CrossTenant,
    /// The tenant does not exist in the realm, or is suspended.
    TenantInactive,
    /// The caller does not exist in the realm, or is suspended or deleted.
    SubjectInactive,
    /// The caller's session predates the subject's current `session_version`.
    SessionSuperseded,
    /// The caller has no live membership in the tenant for the app.
    NoMembership,
    /// A high-risk action was attempted on someone's behalf (`act`) or by a read-only
    /// impersonation (`imp_ro`).
    DelegatedCaller,
    /// A high-risk action was attempted during the lock that follows an account recovery.
    RecoveryCooldown {
        /// End of the lock.
        locked_until: OffsetDateTime,
    },
    /// A high-risk action was attempted without a recent strong authentication.
    StepUpRequired,
    /// The caller's credential does not carry the action as a scope.
    MissingScope,
    /// No live membership of the caller in the app covers the action.
    MissingPermission,
    /// Grantor and grantee are the same subject.
    SelfDelegation,
    /// The grantee does not exist in the realm, or is not active.
    GranteeInactive,
    /// The grantee has no live membership in the tenant.
    GranteeNotMember,
    /// The permissions include the internal `admin` namespace, which is never delegated.
    InternalAdminDelegation,
    /// At least one permission is outside what the grantor holds in the app and carries as
    /// a scope.
    ExceedsCeiling,
}

impl DenyReason {
    /// The stable code used in HTTP bodies and audit metadata.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::CrossRealm => "cross_realm",
            Self::CrossTenant => "cross_tenant",
            Self::TenantInactive => "tenant_inactive",
            Self::SubjectInactive => "subject_inactive",
            Self::SessionSuperseded => "session_superseded",
            Self::NoMembership => "no_membership",
            Self::DelegatedCaller => "delegated_caller_forbidden",
            Self::RecoveryCooldown { .. } => "recovery_cooldown",
            Self::StepUpRequired => "step_up_required",
            Self::MissingScope => "missing_scope",
            Self::MissingPermission => "missing_permission",
            Self::SelfDelegation => "self_delegation",
            Self::GranteeInactive => "grantee_inactive",
            Self::GranteeNotMember => "grantee_not_member",
            Self::InternalAdminDelegation => "internal_admin_delegation",
            Self::ExceedsCeiling => "exceeds_permission_ceiling",
        }
    }

    /// `{"reason": code}`, plus `locked_until` (Unix seconds) for a cooldown.
    pub(crate) fn describe(&self) -> Value {
        let mut body = json!({ "reason": self.code() });
        if let Self::RecoveryCooldown { locked_until } = self {
            body["locked_until"] = json!(locked_until.unix_timestamp());
        }
        body
    }
}

/// What kind of storage failure occurred. The database's own message is deliberately not
/// kept: it can quote statements and values.
#[derive(Clone, PartialEq, Eq)]
pub struct StorageFailure {
    kind: &'static str,
    /// The five-character SQLSTATE, when the database reported one.
    sqlstate: Option<String>,
}

impl StorageFailure {
    /// The SQLSTATE the database reported, if any.
    #[must_use]
    pub fn sqlstate(&self) -> Option<&str> {
        self.sqlstate.as_deref()
    }

    fn is_invalid_realm(&self) -> bool {
        self.kind == "invalid_realm_id"
    }
}

impl From<StorageError> for StorageFailure {
    fn from(err: StorageError) -> Self {
        let (kind, sqlstate) = match &err {
            StorageError::InvalidRealmId => ("invalid_realm_id", None),
            StorageError::Database(sqlx::Error::Database(db)) => {
                // A SQLSTATE is five characters of [0-9A-Z]; anything else is not one.
                let code = db.code().map(std::borrow::Cow::into_owned).filter(|code| {
                    code.len() == 5 && code.bytes().all(|b| b.is_ascii_alphanumeric())
                });
                ("database", code)
            }
            StorageError::Database(sqlx::Error::PoolTimedOut) => ("pool_timed_out", None),
            StorageError::Database(_) => ("connection", None),
            _ => ("storage", None),
        };
        Self { kind, sqlstate }
    }
}

impl fmt::Debug for StorageFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageFailure")
            .field("kind", &self.kind)
            .field("sqlstate", &self.sqlstate)
            .finish()
    }
}

/// Every failure this crate reports.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The request carries no authenticated caller.
    #[error("authentication required")]
    Unauthenticated,
    /// A request field is malformed. Names the field, never its value.
    #[error("invalid request field `{0}`")]
    InvalidInput(&'static str),
    /// A service was configured with an unusable value.
    #[error("invalid configuration: {0}")]
    InvalidConfig(&'static str),
    /// The request was refused.
    #[error("denied: {}", .0.code())]
    Denied(DenyReason),
    /// The grantee has no live membership with that app and role in the tenant.
    #[error("membership not found")]
    MembershipNotFound,
    /// The storage layer failed. Nothing was allowed.
    #[error("storage failure ({})", .0.kind)]
    Storage(StorageFailure),
}

impl From<StorageError> for Error {
    fn from(err: StorageError) -> Self {
        Self::Storage(err.into())
    }
}

impl From<sqlx::Error> for Error {
    fn from(err: sqlx::Error) -> Self {
        StorageError::Database(err).into()
    }
}

impl Error {
    /// HTTP status and the stable `error` code of the JSON body.
    #[must_use]
    pub fn status_and_code(&self) -> (StatusCode, &'static str) {
        match self {
            Self::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated"),
            Self::InvalidInput(_) => (StatusCode::BAD_REQUEST, "invalid_request"),
            Self::Denied(reason) => (StatusCode::FORBIDDEN, reason.code()),
            Self::MembershipNotFound => (StatusCode::NOT_FOUND, "membership_not_found"),
            // A realm id that is not a slug names no realm.
            Self::Storage(failure) if failure.is_invalid_realm() => {
                (StatusCode::NOT_FOUND, "realm_not_found")
            }
            Self::Storage(_) | Self::InvalidConfig(_) => {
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
        } else if let Self::Denied(DenyReason::RecoveryCooldown { locked_until }) = &self {
            body["locked_until"] = json!(locked_until.unix_timestamp());
        }
        (status, Json(body)).into_response()
    }
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use sso_storage::StorageError;
    use time::OffsetDateTime;

    use super::{DenyReason, Error};

    #[test]
    fn every_refusal_is_a_403_with_its_own_code() {
        let reasons = [
            DenyReason::CrossRealm,
            DenyReason::CrossTenant,
            DenyReason::TenantInactive,
            DenyReason::SubjectInactive,
            DenyReason::SessionSuperseded,
            DenyReason::NoMembership,
            DenyReason::DelegatedCaller,
            DenyReason::RecoveryCooldown {
                locked_until: OffsetDateTime::UNIX_EPOCH,
            },
            DenyReason::StepUpRequired,
            DenyReason::MissingScope,
            DenyReason::MissingPermission,
            DenyReason::SelfDelegation,
            DenyReason::GranteeInactive,
            DenyReason::GranteeNotMember,
            DenyReason::InternalAdminDelegation,
            DenyReason::ExceedsCeiling,
        ];
        let mut codes = std::collections::BTreeSet::new();
        for reason in reasons {
            let (status, code) = Error::Denied(reason.clone()).status_and_code();
            assert_eq!(status, StatusCode::FORBIDDEN, "{reason:?}");
            assert!(codes.insert(code), "duplicate code {code}");
        }
    }

    #[test]
    fn storage_failures_never_look_like_a_decision() {
        let err = Error::from(StorageError::RealmAdminRoleRequired);
        assert_eq!(
            err.status_and_code(),
            (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        );
        let err = Error::from(StorageError::InvalidRealmId);
        assert_eq!(err.status_and_code().0, StatusCode::NOT_FOUND);
        assert_eq!(
            Error::Unauthenticated.status_and_code().0,
            StatusCode::UNAUTHORIZED
        );
    }

    // Blocker 10: what the database or the driver said never reaches a log line.
    #[test]
    fn a_storage_error_keeps_no_message() {
        const LEAK: &str = "SELECT secret FROM subjects WHERE sub = 'f3a9'";
        let errors = [
            Error::from(sqlx::Error::Protocol(LEAK.into())),
            Error::from(sqlx::Error::ColumnNotFound(LEAK.into())),
            Error::from(StorageError::SensitiveAuditMetadata { key: LEAK.into() }),
        ];
        for err in errors {
            for rendered in [format!("{err}"), format!("{err:?}"), format!("{err:#?}")] {
                assert!(!rendered.contains("SELECT"), "{rendered}");
                assert!(!rendered.contains("f3a9"), "{rendered}");
            }
        }
        assert_eq!(
            Error::InvalidInput("action").to_string(),
            "invalid request field `action`"
        );
    }
}
