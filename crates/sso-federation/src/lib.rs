//! Social / B2B OIDC federation and SCIM 2.0 provisioning.
//!
//! - [`PairwiseSubGenerator`] and [`ConsentService`] (`SEC-21`): untrusted third-party
//!   clients get a per-client subject identifier and only the scopes the subject consented
//!   to; withdrawing consent revokes the client's refresh tokens in the same transaction.
//! - [`FederationBroker`] (`SEC-22`): sign-in through a tenant's own OIDC or SAML identity
//!   provider, restricted to the tenant's e-mail domains. Identities are keyed by
//!   `(provider, provider_sub)`; accounts are never merged by e-mail address.
//! - Opt-in SAML 2.0 inside the broker, built only from the tenant's registered identity
//!   provider: DTDs and entities refused before parsing, single-use assertion ids
//!   ([`AssertionReplayStore`]), and signature verification behind a port
//!   ([`SamlSignatureVerifier`]) that is handed the exact assertion bytes to verify and
//!   fails closed when absent. [`XmlDsigVerifier`] is the built-in implementation of the port.
//! - Enterprise identity-provider brokering: [`start_broker_auth`] /
//!   [`complete_broker_auth`] run the OIDC authorization-code flow with PKCE against an
//!   [`ExternalOidcProvider`], and [`validate_saml_assertion`] bridges a SAML 2.0 response
//!   of a [`SamlProviderConfig`]. Both end in a [`BrokeredIdentity`], which never permits
//!   linking to an existing account by an e-mail address the provider did not verify.
//! - [`SpiffeAuthenticator`]: workloads authenticate as OAuth clients with a SPIFFE JWT-SVID,
//!   checked against the trust domains, keys and SPIFFE ID patterns pinned for the realm.
//! - [`ScimService`] and [`router`]: SCIM 2.0 deprovisioning with per-tenant bearer tokens,
//!   which ends the user's memberships, sessions and refresh tokens in one transaction.
//! - [`RegionalComplianceEvaluator`], [`KrIdentityService`] (`REQ-11`): opt-in country,
//!   terms and Korean CI requirements, decided from the subject's home region and declared
//!   country and never from the request's IP address.
//! - [`SmsRateLimiter`] (`SEC-23`): per-number, per-address and per-realm daily SMS limits.
//! - [`ImpossibleTravelDetector`]: asks for a second factor when two sign-ins are too far
//!   apart; it never blocks.
//!
//! Every database access runs inside a realm or tenant transaction of `sso-storage`, so
//! row-level security applies. Every change to what a subject may do first locks the
//! subject's row and stamps `clock_timestamp()`, and no call holds two connections of one
//! pool at a time. Secrets (salts, SCIM tokens, CI / DI, phone numbers) are wiped on drop
//! and print as `[REDACTED]`.

mod broker;
mod consent;
mod error;
mod http;
mod keyed;
mod kr;
mod pairwise;
mod region;
mod replay;
mod saml;
mod saml_bridge;
mod scim;
mod sms;
mod spiffe;
mod store;
mod travel;
mod trust;
mod xml_dsig;

pub use broker::external::{
    BROKER_CLOCK_SKEW_SECS, BROKER_STATE_TTL, BrokerAuthStart, BrokerCallback, BrokerHttp,
    BrokerHttpRequest, BrokerHttpResponse, BrokeredIdentity, ClaimMappingRule,
    ExternalOidcProvider, InMemorySingleUseStore, MAX_ID_TOKEN_AGE, MAX_UPSTREAM_BODY_BYTES,
    OidcProviderKind, PendingBrokerAuth, SingleUseStore, UpstreamAlg, complete_broker_auth,
    start_broker_auth,
};
pub use broker::ssrf::{OutboundPolicy, check_outbound_url, is_forbidden_ip};
pub use broker::{FederatedIdp, FederatedLogin, FederationBroker, IdpProtocol};
pub use consent::{ConsentRevocation, ConsentService};
pub use error::{Error, SmsLimitScope};
pub use http::{AppState, router};
pub use keyed::{KeyedHasher, MIN_KEY_LEN, MonotonicClock, SystemClock};
pub use kr::{KrIdentity, KrIdentityService, KrIdentityVerifier, KrVerificationRejected};
pub use pairwise::PairwiseSubGenerator;
pub use region::{
    RegionDecision, RegionDenial, RegionalComplianceEvaluator, RegionalComplianceService,
    RegionalPolicy, SIGNUP_ACTION, SubjectRegionFacts,
};
pub use replay::{AssertionReplayStore, DEFAULT_REPLAY_CAPACITY, REPLAY_RETENTION};
pub use saml::{
    MAX_ASSERTION_LIFETIME, MAX_CLOCK_SKEW_SECS, MAX_RESPONSE_BYTES, SamlSignatureInvalid,
    SamlSignatureVerifier, SamlSpConfig, SignedAssertion,
};
pub use saml_bridge::{
    PendingSamlRequest, SAML_REQUEST_TTL, SamlAssertionClaims, SamlProviderConfig,
    XmlSignatureVerifier, begin_saml_request, validate_saml_assertion,
};
pub use scim::{DeprovisionReceipt, DeprovisionTrigger, ScimService, scim_token_sha256_hex};
pub use sms::{
    DEFAULT_TRACKED_KEYS, PhoneNumber, SmsLimits, SmsPermit, SmsRateLimiter, SmsRequest,
};
pub use spiffe::{
    DEFAULT_MAX_SVID_TTL, JWT_SPIFFE_ASSERTION_TYPE, MAX_SPIFFE_ID_LEN, MAX_SVID_TTL,
    SVID_CLOCK_SKEW_SECS, SpiffeAuthenticator, SpiffeId, SpiffeIdPattern, SpiffeTrustBundle,
    TrustDomain, WorkloadIdentity,
};
pub use travel::{
    DEFAULT_MAX_SPEED_KMH, DEFAULT_MIN_DISTANCE_KM, ImpossibleTravelDetector,
    ImpossibleTravelService, LoginLocation, TravelDecision,
};
pub use trust::{FederatedKeyResolver, IdpTrustContext, KeyPin};
pub use xml_dsig::XmlDsigVerifier;
