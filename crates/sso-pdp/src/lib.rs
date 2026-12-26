//! Authorization decision point and delegated administration (`REQ-08`).
//!
//! - [`PdpService`] (`SEC-17`, `SEC-18`): may this caller perform this action in this app of
//!   this tenant? Fail-closed: the answer is an allow only when the caller's realm and
//!   tenant, the subject, its session, its membership for the app, its scopes and its
//!   permissions all say so. A high-risk action ([`ActionPolicy`]) is additionally refused
//!   to delegated callers (`act`, `imp_ro`), during a recovery cooldown and without a recent
//!   step-up ([`StepUp`]), and is always decided from the database.
//! - [`DelegatedAdminService`] (`SEC-17`): callers that hold the delegation permission in an
//!   app grant and revoke memberships there, never beyond what they hold in that app and
//!   carry as scopes (`sso_domain::PermissionCeiling`).
//! - [`DecisionCache`] and [`InvalidationListener`] (`SEC-18`): allows of low-risk actions
//!   are cached for at most a second ([`MAX_TTL`]) and dropped the moment a grant or
//!   revocation commits, announced over PostgreSQL `LISTEN/NOTIFY` with the subject named
//!   by a keyed digest only ([`SubjectDigestKey`]). The cache is empty and off whenever the
//!   listener's heartbeat is not coming back.
//! - [`router`]: the HTTP surface.
//!
//! Every database access runs inside a tenant transaction of `sso-storage`, so row-level
//! security applies, and no operation holds more than one connection of its pool at a time.
//!
//! Nothing here prints what a caller sent or what the database said: the request, caller
//! and error types have `Debug` and `Display` texts that are fixed.
//!
//! What the cache does not hear about: changes made by other crates (a tenant suspended, a
//! subject suspended or recovered) unless their transaction publishes an [`Invalidation`].
//! A cached allow of a low-risk action can outlive such a change by [`MAX_TTL`] at most;
//! high-risk actions never can.

mod cache;
mod delegation;
mod error;
mod evaluate;
mod http;
mod invalidation;
mod policy;
mod store;

pub use cache::{CacheConfig, DecisionCache, HEARTBEAT_INTERVAL, HEARTBEAT_LEASE, MAX_TTL};
pub use delegation::{
    DelegatedAdminService, EVENT_GRANT_DENIED, EVENT_GRANTED, EVENT_REVOKE_DENIED, EVENT_REVOKED,
    GrantReceipt, GrantRequest, MAX_PERMISSIONS_PER_GRANT, PERMISSION_DELEGATION_GRANT,
    PERMISSION_DELEGATION_REVOKE, RevokeReceipt, RevokeRequest,
};
pub use error::{DenyReason, Error, StorageFailure};
pub use evaluate::{Decision, EVENT_DECISION, EvaluationRequest, PdpService};
pub use http::{AppState, router};
pub use invalidation::{
    INVALIDATION_CHANNEL, Invalidation, InvalidationListener, SubjectDigestKey,
};
pub use policy::{ActionPolicy, MAX_STEP_UP_AGE, PdpCaller, StepUp};
