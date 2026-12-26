//! Legacy API key to JWT normalization and outbound key broker.
//!
//! - [`AuthNormalizer`]: turns `Authorization: Bearer <JWT>` or `X-Legacy-Api-Key` into the one
//!   internal [`sso_domain::Principal`] (`SEC-16`).
//! - [`ActGuard`]: stops delegated callers (`act` claim, `imp_ro`) before a sensitive action
//!   reaches the upstream (`SEC-20`).
//! - [`OutboundBroker`]: sends provider requests with the third-party API key attached inside,
//!   so the calling app never holds it (`REQ-07`).
//! - [`authenticate`], [`guard_act`], [`protect`]: the Axum middleware around the first two.
//!
//! This crate does no logging. Everything it reports goes through an [`AuditSink`] as an
//! [`sso_domain::AuditEvent`], and no error type or response body carries a key, a token or a
//! header value.

mod act_guard;
mod audit;
mod inbound;
mod middleware;
mod outbound;

use std::future::Future;
use std::pin::Pin;

pub use act_guard::{
    ActDenied, ActGuard, ActionResolver, DigestedRequest, GuardedRequest, HITL_APPROVAL_HEADER,
    HitlApproval, HitlApprovalContext, HitlApprovalVerifier, PresentedApproval, RouteAction,
    is_sensitive_for_delegates, request_sha256,
};
pub use audit::{AuditSink, AuditSinkError, Clock, system_clock};
pub use inbound::{
    AuthError, AuthNormalizer, JwksCache, LEGACY_API_KEY_HEADER, LegacyKeyStore,
    LegacyKeyStoreError, RequestBoundary, StoredLegacyKey,
};
pub use middleware::{authenticate, guard_act, protect};
pub use outbound::{
    OutboundAuthScheme, OutboundBroker, OutboundClientPolicy, OutboundError, OutboundKeyRef,
    OutboundOrigin, OutboundProviderPolicy, OutboundRequest, OutboundResponse, OutboundSecretStore,
    OutboundTransport, OutboundTransportError, SecretStoreError,
};

/// The future returned by the storage and verifier ports of this crate.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
