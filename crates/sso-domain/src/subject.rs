//! Subjects and what hangs off them (`REQ-01`, `REQ-11`). No PII is modelled here.

use std::collections::BTreeSet;

use time::OffsetDateTime;
use uuid::Uuid;

use crate::{ClientId, CountryCode, RealmId, RegionCode, Scope};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubjectStatus {
    Active,
    Suspended,
    Deleted,
}

/// Immutable user identity. E-mail, phone and name live in the encrypted PII vault, not here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub sub: Uuid,
    pub realm_id: RealmId,
    pub status: SubjectStatus,
    /// Where the account's data lives. Access decisions use this, never the request IP.
    pub home_region: RegionCode,
    pub declared_country: CountryCode,
    pub locale: String,
    /// Bumped to invalidate every outstanding session and cached permission at once.
    pub session_version: u64,
}

impl Subject {
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.status == SubjectStatus::Active
    }

    /// A session minted at `token_session_version` is still valid for this subject.
    #[must_use]
    pub fn accepts_session(&self, token_session_version: u64) -> bool {
        self.is_active() && token_session_version == self.session_version
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityProvider {
    Passkey,
    Password,
    Google,
    Apple,
    Kakao,
    Naver,
    Line,
    /// B2B OIDC federation, keyed by federation id.
    B2bOidc(String),
    /// B2B SAML federation, keyed by federation id.
    B2bSaml(String),
}

/// One login method of a subject. Unique per `(realm_id, provider, provider_sub)`; two identities
/// sharing an e-mail address are never merged implicitly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub identity_id: Uuid,
    pub realm_id: RealmId,
    pub sub: Uuid,
    pub provider: IdentityProvider,
    pub provider_sub: String,
    pub email_verified: bool,
    /// Set only when the user authenticated with both sides and asked for the link.
    pub linked_explicitly: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerificationClaimKind {
    KrCi,
    KrDi,
    GlobalIdv,
    AgeVerified,
}

/// Country-specific verified attribute, kept apart from the global `sub`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationClaim {
    pub claim_id: Uuid,
    pub realm_id: RealmId,
    pub sub: Uuid,
    pub kind: VerificationClaimKind,
    pub country_code: CountryCode,
    pub verified_at: OffsetDateTime,
    pub expires_at: Option<OffsetDateTime>,
}

impl VerificationClaim {
    #[must_use]
    pub fn is_valid_at(&self, now: OffsetDateTime) -> bool {
        self.verified_at <= now && self.expires_at.is_none_or(|expires| now < expires)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsentKind {
    Terms,
    Privacy,
    AgeGate,
    CrossBorderTransfer,
    ThirdPartyOauth,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentRecord {
    pub consent_id: Uuid,
    pub realm_id: RealmId,
    pub sub: Uuid,
    /// `None` for platform-wide terms; `Some` for an app-specific or transfer consent.
    pub client_id: Option<ClientId>,
    pub country_code: CountryCode,
    pub kind: ConsentKind,
    pub version: String,
    pub scopes: BTreeSet<Scope>,
    pub granted_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
}

impl ConsentRecord {
    #[must_use]
    pub fn is_active_at(&self, now: OffsetDateTime) -> bool {
        self.granted_at <= now && self.revoked_at.is_none_or(|revoked| now < revoked)
    }
}

#[cfg(test)]
mod tests {
    use time::Duration;

    use super::*;

    fn subject(status: SubjectStatus) -> Subject {
        Subject {
            sub: Uuid::from_u128(1),
            realm_id: RealmId::new("ecosystem").unwrap(),
            status,
            home_region: RegionCode::new("KR").unwrap(),
            declared_country: CountryCode::new("KR").unwrap(),
            locale: "ko-KR".into(),
            session_version: 3,
        }
    }

    #[test]
    fn session_version_bump_invalidates_old_sessions() {
        let active = subject(SubjectStatus::Active);
        assert!(active.accepts_session(3));
        assert!(!active.accepts_session(2));
        assert!(!subject(SubjectStatus::Suspended).accepts_session(3));
        assert!(!subject(SubjectStatus::Deleted).accepts_session(3));
    }

    #[test]
    fn claims_and_consents_respect_their_time_window() {
        let t0 = OffsetDateTime::UNIX_EPOCH;
        let claim = VerificationClaim {
            claim_id: Uuid::from_u128(1),
            realm_id: RealmId::new("ecosystem").unwrap(),
            sub: Uuid::from_u128(2),
            kind: VerificationClaimKind::KrCi,
            country_code: CountryCode::new("KR").unwrap(),
            verified_at: t0,
            expires_at: Some(t0 + Duration::days(1)),
        };
        assert!(claim.is_valid_at(t0));
        assert!(!claim.is_valid_at(t0 - Duration::seconds(1)));
        assert!(!claim.is_valid_at(t0 + Duration::days(1)));

        let consent = ConsentRecord {
            consent_id: Uuid::from_u128(1),
            realm_id: RealmId::new("ecosystem").unwrap(),
            sub: Uuid::from_u128(2),
            client_id: None,
            country_code: CountryCode::new("KR").unwrap(),
            kind: ConsentKind::CrossBorderTransfer,
            version: "2026-01".into(),
            scopes: BTreeSet::new(),
            granted_at: t0,
            revoked_at: Some(t0 + Duration::hours(1)),
        };
        assert!(consent.is_active_at(t0));
        assert!(!consent.is_active_at(t0 + Duration::hours(1)));
    }
}
