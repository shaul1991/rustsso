//! OAuth 2.1 / `OpenID` Connect provider core.
//!
//! Each realm is a separate provider under `/realms/{realm}`: its own issuer, its own signing
//! keys, and database access confined to that realm by row-level security. A token, code or
//! session of one realm means nothing in another (`SEC-01`).
//!
//! | endpoint | |
//! |---|---|
//! | `GET  /realms/{realm}/.well-known/openid-configuration` | discovery |
//! | `GET  /realms/{realm}/.well-known/jwks.json` | public keys (`staged`, `active`, `retiring`) |
//! | `GET  /realms/{realm}/oauth2/authorize` | authorization code + PKCE `S256` |
//! | `POST /realms/{realm}/oauth2/token` | `authorization_code`, `refresh_token`, `client_credentials` (machine identities, `private_key_jwt`), RFC 8693 token exchange |
//! | | RFC 8628 `device_code`; with a `DPoP` proof (RFC 9449) every token is bound to its key |
//! | `POST /realms/{realm}/oauth2/par` | pushed authorization requests (RFC 9126) |
//! | `POST /realms/{realm}/oauth2/device_authorization` | RFC 8628, if the host has a page for it |
//! | `POST /realms/{realm}/oauth2/introspect` | RFC 7662 |
//! | `POST /realms/{realm}/oauth2/revoke` | RFC 7009 |
//! | `POST /realms/{realm}/oauth2/logout` | single logout + Back-Channel Logout |
//! | `POST /realms/{realm}/impersonation/start`, `/stop` | read-only admin impersonation |
//!
//! Authentication of people is the host's job: of users at `/authorize` and `/logout`
//! ([`AuthenticatedSession`], [`ForcedLogout`]), of callers at `/introspect`
//! ([`IntrospectCaller`]) and of operators at `/impersonation` ([`ImpersonationCaller`]).
//! The host also supplies the public keys of machine identities ([`NhiKeyResolver`]) and the
//! transport for Logout Tokens ([`LogoutDispatcher`]).
//!
//! A host with its own login and consent pages drives the interactive flow through
//! [`OidcState::authorize_step`] and [`OidcState::decide_consent`] with a
//! [`BrowserSsoSession`], and the logout of one browser session through
//! [`OidcState::validate_end_session`], [`OidcState::session_logout_tokens`] and a
//! [`BackchannelLogoutDispatcher`].

mod authorize;
mod authorize_session;
mod backchannel;
mod browser_login;
mod client;
mod code;
mod discovery;
mod dpop_rar;
mod error;
mod exchange;
mod grant;
mod identity;
mod impersonation;
mod introspect;
mod logout;
mod mcp_oauth;
mod nhi;
mod par_device;
mod params;
mod replay;
mod scopes;
mod state;
mod store;
mod token_exchange;
mod tokens;

#[cfg(test)]
mod tests;

use axum::Router;
use axum::routing::{get, post};

pub use authorize_session::ConsentDecision;
pub use backchannel::{
    BackchannelLogoutDispatcher, EndSession, LogoutDeliveryStatus, LogoutPost, LogoutTarget,
    LogoutTransport, LogoutUriRefusal, PlainHttpTransport, RpLogoutOutcome,
};
pub use browser_login::{
    AuthorizeStep, BrowserSessionAdapter, BrowserSsoSession, ConsentPrompt, LoginPrompt,
    RedirectUrl,
};
pub use code::CodeLimits;
pub use dpop_rar::{AuthorizationDetail, AuthorizationDetails, Confirmation, DpopProof};
pub use error::{ErrorCode, OAuthError};
pub use identity::{LoginResolution, resolve_login};
pub use impersonation::{
    IMPERSONATION_REVOKE_PERMISSION, IMPERSONATION_START_PERMISSION, ImpersonationCaller,
    ImpersonationIntent, IncidentRef,
};
pub use logout::{
    BACKCHANNEL_LOGOUT_EVENT, ForcedLogout, LogoutDelivery, LogoutDispatch, LogoutDispatchError,
    LogoutDispatcher, LogoutTokenClaims,
};
pub use mcp_oauth::{
    ClientMetadata, ClientMetadataError, ClientMetadataFetch, ClientMetadataFetcher,
    MAX_CLIENT_METADATA_BYTES, ProtectedResourceMetadata,
};
pub use nhi::NhiKeyResolver;
pub use par_device::{
    DeviceAuthStore, DevicePoll, DeviceRequest, InMemoryRequestStore, PushedAuthRequestStore,
    PushedRequest, RequestStoreError, StoreFuture,
};
pub use replay::{
    InMemoryJtiReplayStore, JtiClaim, JtiReplayStore, PgJtiReplayStore, ReplayOrFull,
};
pub use state::{
    AuthenticatedSession, IntrospectCaller, IntrospectCallerKind, InvalidConfig, OidcConfig,
    OidcState, RealmKeys,
};
pub use token_exchange::DelegationLimits;
pub use tokens::{
    AccessClaims, ActClaim, ActKind, GrantKind, IdClaims, LOGOUT_TOKEN_TYP, NhiKindClaim,
    Sensitive, TokenUse,
};

/// The provider's routes.
pub fn router(state: OidcState) -> Router {
    let authorize = get(authorize::authorize).with_state(state.clone());
    router_without_authorize(state).route("/realms/{realm}/oauth2/authorize", authorize)
}

/// The provider's routes except `GET /realms/{realm}/oauth2/authorize`: for a host that
/// answers that one itself, through [`OidcState::authorize_step`].
pub fn router_without_authorize(state: OidcState) -> Router {
    let mut extensions = Router::new();
    if state.inner().extensions {
        extensions = extensions.route("/realms/{realm}/oauth2/par", post(par_device::push));
        // Without a page to send the user to there is no device flow: no such route either.
        if state.inner().device_verification_uri.is_some() {
            extensions = extensions.route(
                "/realms/{realm}/oauth2/device_authorization",
                post(par_device::device_authorization),
            );
        }
    }
    extensions
        .route(
            "/realms/{realm}/.well-known/openid-configuration",
            get(discovery::openid_configuration),
        )
        .route(
            "/realms/{realm}/.well-known/jwks.json",
            get(discovery::jwks),
        )
        .route("/realms/{realm}/oauth2/token", post(grant::token))
        .route(
            "/realms/{realm}/oauth2/introspect",
            post(introspect::introspect),
        )
        .route("/realms/{realm}/oauth2/revoke", post(introspect::revoke))
        .route("/realms/{realm}/oauth2/logout", post(logout::logout))
        .route(
            "/realms/{realm}/impersonation/start",
            post(impersonation::start),
        )
        .route(
            "/realms/{realm}/impersonation/stop",
            post(impersonation::stop),
        )
        .with_state(state)
}
