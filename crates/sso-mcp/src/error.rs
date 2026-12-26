//! Errors of the control plane and the status an HTTP or MCP front end reports for them.

use sso_policy::Violation;
use sso_storage::StorageError;

/// Why a control-plane call was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bundle directory is missing, is not below an allowed configuration root, or
    /// contains a symbolic link. The cases are deliberately not told apart.
    #[error("bundle directory is not an allowed configuration directory")]
    PathNotAllowed,

    /// The caller may not do this, whatever the state of the request.
    #[error("forbidden: {0}")]
    Forbidden(&'static str),

    /// The session the caller acts in is not live any more: signed out, expired, or of a
    /// subject that was suspended or signed out everywhere.
    #[error("the session has ended")]
    SessionEnded,

    /// The session is live, but its last user verification is too old for this.
    #[error("a fresh user verification is required")]
    StepUpRequired,

    /// The configuration was evaluated and denied; nothing was planned or recorded.
    #[error("policy check failed: {}", rule_ids.join(", "))]
    PolicyDenied {
        /// Distinct ids of the rules that denied, e.g. `OPA-01`.
        rule_ids: Vec<String>,
        /// Every denied condition.
        violations: Vec<Violation>,
    },

    /// The bundle equals the applied configuration, so there is nothing to approve.
    #[error("the configuration is already applied; there is nothing to change")]
    NoChanges,

    /// No approval request with this id exists in the caller's realm.
    #[error("approval request not found")]
    RequestNotFound,

    /// The change about to run is not, byte for byte, the change that was approved.
    #[error("the change to execute differs from the change that was approved")]
    DiffMismatch,

    /// The approval request does not authorise this approval or execution.
    #[error("approval request refused: {0}")]
    Refused(&'static str),

    /// A malformed argument.
    #[error("invalid argument: {0}")]
    InvalidArgument(&'static str),

    /// The latest applied snapshot does not carry consistent resource fingerprints, so no
    /// plan can be computed against it.
    #[error("the recorded applied configuration is unreadable")]
    AppliedStateUnreadable,

    /// The bundle could not be loaded or evaluated.
    #[error(transparent)]
    Config(sso_policy::Error),

    /// The applier failed; the whole execution was rolled back.
    #[error("applying the change failed: {0}")]
    Apply(String),

    /// Storage layer failure.
    #[error(transparent)]
    Storage(#[from] StorageError),

    /// Database failure.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

impl Error {
    /// The HTTP status a front end answers with.
    #[must_use]
    pub fn status_code(&self) -> u16 {
        match self {
            Self::SessionEnded => 401,
            Self::PathNotAllowed | Self::Forbidden(_) | Self::StepUpRequired => 403,
            Self::RequestNotFound => 404,
            Self::Refused(_) | Self::DiffMismatch | Self::NoChanges => 409,
            Self::PolicyDenied { .. } | Self::Config(_) => 422,
            Self::InvalidArgument(_) => 400,
            Self::AppliedStateUnreadable
            | Self::Apply(_)
            | Self::Storage(_)
            | Self::Database(_) => 500,
        }
    }
}

impl From<sso_policy::Error> for Error {
    fn from(err: sso_policy::Error) -> Self {
        match err {
            sso_policy::Error::PolicyViolations { violations } => {
                let mut rule_ids: Vec<String> =
                    violations.iter().map(|v| v.rule_id.clone()).collect();
                rule_ids.sort();
                rule_ids.dedup();
                Self::PolicyDenied {
                    rule_ids,
                    violations,
                }
            }
            other => Self::Config(other),
        }
    }
}
