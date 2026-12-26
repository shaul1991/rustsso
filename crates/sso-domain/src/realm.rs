//! Dual-realm isolation (`REQ-01`).

use std::ops::Deref;

use thiserror::Error;

use crate::RealmId;

/// Hard ceiling for an impersonation session (`REQ-04`: 15 minutes).
pub const IMPERSONATION_MAX_SEC: u32 = 900;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RealmKind {
    WorkforceAdmin,
    Ecosystem,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MfaPolicy {
    RequiredPasskey,
    OptionalStepUp,
}

/// Unvalidated realm settings; turn into a [`Realm`] with [`Realm::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealmSpec {
    pub realm_id: RealmId,
    pub kind: RealmKind,
    pub mfa_policy: MfaPolicy,
    pub session_idle_sec: u32,
    pub prevent_email_merge: bool,
    pub allow_self_recovery: bool,
    pub impersonation_max_sec: u32,
    pub sms_daily_cap: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RealmError {
    #[error("automatic e-mail based account merging must stay disabled")]
    EmailMergeNotPrevented,
    #[error("the workforce admin realm requires passkey MFA")]
    AdminMfaRelaxed,
    #[error("the workforce admin realm cannot allow self-service recovery")]
    AdminSelfRecovery,
    #[error("impersonation sessions are limited to {IMPERSONATION_MAX_SEC} seconds")]
    ImpersonationTooLong,
    #[error("session idle timeout must be positive")]
    ZeroSessionIdle,
}

/// A realm whose settings satisfy the fixed security invariants. Read fields through `Deref`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Realm(RealmSpec);

impl Realm {
    /// # Errors
    /// Returns [`RealmError`] when `spec` weakens an invariant that no realm may weaken.
    pub fn new(spec: RealmSpec) -> Result<Self, RealmError> {
        if !spec.prevent_email_merge {
            return Err(RealmError::EmailMergeNotPrevented);
        }
        if spec.impersonation_max_sec > IMPERSONATION_MAX_SEC {
            return Err(RealmError::ImpersonationTooLong);
        }
        if spec.session_idle_sec == 0 {
            return Err(RealmError::ZeroSessionIdle);
        }
        if spec.kind == RealmKind::WorkforceAdmin {
            if spec.mfa_policy != MfaPolicy::RequiredPasskey {
                return Err(RealmError::AdminMfaRelaxed);
            }
            if spec.allow_self_recovery {
                return Err(RealmError::AdminSelfRecovery);
            }
        }
        Ok(Self(spec))
    }
}

impl Deref for Realm {
    type Target = RealmSpec;

    fn deref(&self) -> &RealmSpec {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admin() -> RealmSpec {
        RealmSpec {
            realm_id: RealmId::new("admin").unwrap(),
            kind: RealmKind::WorkforceAdmin,
            mfa_policy: MfaPolicy::RequiredPasskey,
            session_idle_sec: 900,
            prevent_email_merge: true,
            allow_self_recovery: false,
            impersonation_max_sec: 900,
            sms_daily_cap: 0,
        }
    }

    #[test]
    fn accepts_a_strict_admin_realm() {
        let realm = Realm::new(admin()).unwrap();
        assert_eq!(realm.kind, RealmKind::WorkforceAdmin);
    }

    #[test]
    fn rejects_weakened_settings() {
        let cases = [
            (
                RealmSpec {
                    prevent_email_merge: false,
                    ..admin()
                },
                RealmError::EmailMergeNotPrevented,
            ),
            (
                RealmSpec {
                    mfa_policy: MfaPolicy::OptionalStepUp,
                    ..admin()
                },
                RealmError::AdminMfaRelaxed,
            ),
            (
                RealmSpec {
                    allow_self_recovery: true,
                    ..admin()
                },
                RealmError::AdminSelfRecovery,
            ),
            (
                RealmSpec {
                    impersonation_max_sec: 901,
                    ..admin()
                },
                RealmError::ImpersonationTooLong,
            ),
            (
                RealmSpec {
                    session_idle_sec: 0,
                    ..admin()
                },
                RealmError::ZeroSessionIdle,
            ),
        ];
        for (spec, expected) in cases {
            assert_eq!(Realm::new(spec), Err(expected));
        }
    }

    #[test]
    fn ecosystem_realm_may_relax_mfa_and_recovery() {
        let spec = RealmSpec {
            realm_id: RealmId::new("ecosystem").unwrap(),
            kind: RealmKind::Ecosystem,
            mfa_policy: MfaPolicy::OptionalStepUp,
            allow_self_recovery: true,
            ..admin()
        };
        assert!(Realm::new(spec).is_ok());
    }
}
