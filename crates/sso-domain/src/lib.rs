//! Pure domain model and invariants (no I/O).
//!
//! Every type here is plain data plus total functions: no clock, no network, no storage. Callers
//! pass `now` and any looked-up facts (owner status, consent) in as arguments. Nothing in this
//! crate holds PII or secret material; hashes and ciphertext live in the storage layer.

mod audit;
mod ceiling;
mod client;
mod exchange;
mod hitl;
mod net;
mod nhi;
mod primitives;
mod principal;
mod realm;
mod subject;

pub use audit::{
    AuditError, AuditEvent, AuditOutcome, AuditRecord, REDACTED, contains_secret, is_sensitive_key,
    mask_secrets,
};
pub use ceiling::{CeilingError, GranterAuthority, PermissionCeiling};
pub use client::{
    AccessDecision, Client, ClientError, ClientTier, CrossRegionAccess, RedirectUriError,
    RedirectUriValidator, RegionPolicy,
};
pub use exchange::{ExchangeError, TokenExchangePolicy};
pub use hitl::{HitlActionKind, HitlApprovalRequest, HitlError, HitlStatus};
pub use net::is_public_ip;
pub use nhi::{LegacyApiKey, LegacyKeyError, NhiError, NhiKind, NhiPrincipal};
pub use primitives::{
    Audience, ClientId, CountryCode, Permission, RealmId, RegionCode, Scope, Sha256Hex, TenantId,
    ValueError,
};
pub use principal::{
    ActionDenied, Actor, ActorChain, ActorChainError, ActorKind, AuthMethod, MAX_ACT_DEPTH,
    Principal, is_sensitive_action,
};
pub use realm::{IMPERSONATION_MAX_SEC, MfaPolicy, Realm, RealmError, RealmKind, RealmSpec};
pub use subject::{
    ConsentKind, ConsentRecord, Identity, IdentityProvider, Subject, SubjectStatus,
    VerificationClaim, VerificationClaimKind,
};
