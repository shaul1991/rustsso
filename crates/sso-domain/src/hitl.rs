//! Human-in-the-loop approval requests (`REQ-12`).

use std::collections::BTreeSet;

use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Sha256Hex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HitlActionKind {
    Impersonate,
    JwksRetire,
    PolicyApply,
    AdminRecovery,
    BulkRevoke,
}

impl HitlActionKind {
    /// Distinct human approvers needed; operator-driven account recovery is dual control.
    #[must_use]
    pub fn required_approvals(self) -> usize {
        match self {
            Self::AdminRecovery => 2,
            _ => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HitlStatus {
    Pending,
    Approved,
    Rejected,
    Expired,
    Executed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HitlApprovalRequest {
    pub request_id: Uuid,
    pub action_kind: HitlActionKind,
    /// AI agent or admin that proposed the action.
    pub requested_by: String,
    /// Digest of the exact change the approvers were shown.
    pub diff_sha256: Sha256Hex,
    pub status: HitlStatus,
    pub approved_by_subs: BTreeSet<Uuid>,
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum HitlError {
    #[error("the change to execute differs from the change that was approved")]
    DiffMismatch,
    #[error("request is not in the approved state")]
    NotApproved,
    #[error("approval has expired")]
    Expired,
    #[error("not enough distinct approvers")]
    InsufficientApprovals,
}

impl HitlApprovalRequest {
    /// Confirms the change about to run is byte-identical to the one that was approved.
    ///
    /// # Errors
    /// Returns [`HitlError::DiffMismatch`] when the digests differ.
    pub fn verify_diff_sha256(&self, executing_diff: &Sha256Hex) -> Result<(), HitlError> {
        if &self.diff_sha256 == executing_diff {
            Ok(())
        } else {
            Err(HitlError::DiffMismatch)
        }
    }

    /// Full gate before an approved action runs: state, expiry, approver count and diff.
    ///
    /// # Errors
    /// Returns the first [`HitlError`] found.
    pub fn authorize_execution(
        &self,
        now: OffsetDateTime,
        executing_diff: &Sha256Hex,
    ) -> Result<(), HitlError> {
        if self.status != HitlStatus::Approved {
            return Err(HitlError::NotApproved);
        }
        if now >= self.expires_at {
            return Err(HitlError::Expired);
        }
        if self.approved_by_subs.len() < self.action_kind.required_approvals() {
            return Err(HitlError::InsufficientApprovals);
        }
        self.verify_diff_sha256(executing_diff)
    }
}

#[cfg(test)]
mod tests {
    use time::Duration;

    use super::*;

    const T0: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;

    fn digest(byte: &str) -> Sha256Hex {
        Sha256Hex::new(&byte.repeat(32)).unwrap()
    }

    fn request(kind: HitlActionKind, approvers: &[u128]) -> HitlApprovalRequest {
        HitlApprovalRequest {
            request_id: Uuid::from_u128(1),
            action_kind: kind,
            requested_by: "agent:triage".into(),
            diff_sha256: digest("ab"),
            status: HitlStatus::Approved,
            approved_by_subs: approvers.iter().copied().map(Uuid::from_u128).collect(),
            expires_at: T0 + Duration::minutes(10),
        }
    }

    // SEC-24: a tampered diff must not run.
    #[test]
    fn tampered_diff_is_refused() {
        let req = request(HitlActionKind::PolicyApply, &[1]);
        assert_eq!(req.verify_diff_sha256(&digest("AB")), Ok(()));
        assert_eq!(
            req.verify_diff_sha256(&digest("cd")),
            Err(HitlError::DiffMismatch)
        );
        assert_eq!(
            req.authorize_execution(T0, &digest("cd")),
            Err(HitlError::DiffMismatch)
        );
        assert_eq!(req.authorize_execution(T0, &digest("ab")), Ok(()));
    }

    #[test]
    fn only_live_approved_requests_execute() {
        let diff = digest("ab");
        for status in [
            HitlStatus::Pending,
            HitlStatus::Rejected,
            HitlStatus::Expired,
            HitlStatus::Executed,
        ] {
            let req = HitlApprovalRequest {
                status,
                ..request(HitlActionKind::PolicyApply, &[1])
            };
            assert_eq!(
                req.authorize_execution(T0, &diff),
                Err(HitlError::NotApproved)
            );
        }
        let req = request(HitlActionKind::PolicyApply, &[1]);
        assert_eq!(
            req.authorize_execution(T0 + Duration::minutes(10), &diff),
            Err(HitlError::Expired)
        );
    }

    #[test]
    fn admin_recovery_needs_two_distinct_approvers() {
        let diff = digest("ab");
        assert_eq!(
            request(HitlActionKind::AdminRecovery, &[1, 1]).authorize_execution(T0, &diff),
            Err(HitlError::InsufficientApprovals)
        );
        assert_eq!(
            request(HitlActionKind::AdminRecovery, &[1, 2]).authorize_execution(T0, &diff),
            Ok(())
        );
        assert_eq!(
            request(HitlActionKind::PolicyApply, &[]).authorize_execution(T0, &diff),
            Err(HitlError::InsufficientApprovals)
        );
    }
}
