//! Non-human identities and legacy API keys (`REQ-07`, `REQ-09`).

use std::collections::BTreeSet;

use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Audience, ClientId, RealmId, Scope, TenantId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NhiKind {
    M2mClient,
    WorkloadOidc,
    AiAgent,
}

/// A machine identity. It always has a human owner and an expiry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NhiPrincipal {
    pub nhi_id: Uuid,
    pub realm_id: RealmId,
    pub kind: NhiKind,
    pub name: String,
    pub owner_sub: Uuid,
    pub allowed_scopes: BTreeSet<Scope>,
    pub allowed_audiences: BTreeSet<Audience>,
    pub expires_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum NhiError {
    #[error("non-human identity was revoked")]
    Revoked,
    #[error("non-human identity has expired")]
    Expired,
    #[error("non-human identity is orphaned: its owner is no longer active")]
    Orphaned,
}

impl NhiPrincipal {
    /// Gate for issuing a token to, or accepting a call from, this identity.
    ///
    /// `owner_active` is the current status of `owner_sub`, looked up by the caller.
    ///
    /// # Errors
    /// Returns [`NhiError`] when the identity is revoked, expired or orphaned.
    pub fn check_usable(&self, now: OffsetDateTime, owner_active: bool) -> Result<(), NhiError> {
        if self.revoked_at.is_some() {
            Err(NhiError::Revoked)
        } else if now >= self.expires_at {
            Err(NhiError::Expired)
        } else if !owner_active {
            Err(NhiError::Orphaned)
        } else {
            Ok(())
        }
    }
}

/// Inbound API key kept alive only until its sunset date. The key hash stays in storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyApiKey {
    pub key_id: Uuid,
    pub client_id: ClientId,
    pub tenant_id: Option<TenantId>,
    pub mapped_sub: Option<Uuid>,
    pub mapped_nhi_id: Option<Uuid>,
    pub scopes: BTreeSet<Scope>,
    pub sunset_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LegacyKeyError {
    #[error("legacy API key was revoked")]
    Revoked,
    #[error("legacy API key is past its sunset date")]
    Sunset,
}

impl LegacyApiKey {
    /// # Errors
    /// Returns [`LegacyKeyError`] when the key is revoked or past `sunset_at`.
    pub fn check_usable(&self, now: OffsetDateTime) -> Result<(), LegacyKeyError> {
        if self.revoked_at.is_some() {
            Err(LegacyKeyError::Revoked)
        } else if now >= self.sunset_at {
            Err(LegacyKeyError::Sunset)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use time::Duration;

    use super::*;

    const T0: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;

    fn nhi() -> NhiPrincipal {
        NhiPrincipal {
            nhi_id: Uuid::from_u128(1),
            realm_id: RealmId::new("ecosystem").unwrap(),
            kind: NhiKind::AiAgent,
            name: "triage-agent".into(),
            owner_sub: Uuid::from_u128(2),
            allowed_scopes: BTreeSet::new(),
            allowed_audiences: BTreeSet::new(),
            expires_at: T0 + Duration::days(90),
            revoked_at: None,
        }
    }

    // SEC-19.
    #[test]
    fn nhi_is_blocked_when_expired_orphaned_or_revoked() {
        assert_eq!(nhi().check_usable(T0, true), Ok(()));
        assert_eq!(nhi().check_usable(T0, false), Err(NhiError::Orphaned));
        assert_eq!(
            nhi().check_usable(T0 + Duration::days(90), true),
            Err(NhiError::Expired)
        );
        let revoked = NhiPrincipal {
            revoked_at: Some(T0),
            ..nhi()
        };
        assert_eq!(revoked.check_usable(T0, true), Err(NhiError::Revoked));
    }

    // SEC-16.
    #[test]
    fn legacy_key_stops_at_sunset_or_revocation() {
        let key = LegacyApiKey {
            key_id: Uuid::from_u128(1),
            client_id: ClientId::new("legacy-app").unwrap(),
            tenant_id: None,
            mapped_sub: None,
            mapped_nhi_id: Some(Uuid::from_u128(3)),
            scopes: BTreeSet::new(),
            sunset_at: T0 + Duration::days(30),
            revoked_at: None,
        };
        assert_eq!(key.check_usable(T0), Ok(()));
        assert_eq!(
            key.check_usable(T0 + Duration::days(30)),
            Err(LegacyKeyError::Sunset)
        );
        let revoked = LegacyApiKey {
            revoked_at: Some(T0),
            ..key
        };
        assert_eq!(revoked.check_usable(T0), Err(LegacyKeyError::Revoked));
    }
}
