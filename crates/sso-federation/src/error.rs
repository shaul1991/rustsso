//! The crate's error type and its HTTP mapping.

use axum::http::StatusCode;
use sso_crypto::CryptoError;
use sso_storage::StorageError;

/// Which SMS limit refused a send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SmsLimitScope {
    /// Sends to one phone number within a minute.
    PhonePerMinute,
    /// Sends to one phone number within an hour.
    PhonePerHour,
    /// Sends requested from one client address within an hour.
    IpPerHour,
    /// Sends of the whole realm within one UTC day (`realms.sms_daily_cap`).
    RealmDaily,
}

impl SmsLimitScope {
    /// The stable name used in audit metadata and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PhonePerMinute => "phone_per_minute",
            Self::PhonePerHour => "phone_per_hour",
            Self::IpPerHour => "ip_per_hour",
            Self::RealmDaily => "realm_daily",
        }
    }
}

/// Every failure this crate reports.
///
/// No variant carries a token, a salt, a phone number, an e-mail address, CI/DI, or the
/// identifier of a subject the caller did not name.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A secret is too short, or a stored identity provider / policy configuration is malformed.
    #[error("invalid configuration: {0}")]
    InvalidConfig(&'static str),
    /// A request field is malformed.
    #[error("invalid request: {0}")]
    InvalidInput(&'static str),

    /// The realm does not exist.
    #[error("unknown realm")]
    RealmNotFound,
    /// The subject does not exist in the realm, or is not active.
    #[error("subject not found or not active")]
    SubjectNotFound,
    /// The client does not exist in the realm.
    #[error("unknown client")]
    ClientNotFound,
    /// The tenant has no such identity provider, or the tenant is not active.
    #[error("unknown identity provider")]
    IdpNotFound,

    /// A third-party client asked for scopes the subject has not consented to.
    #[error("consent is required for {} scope(s)", missing.len())]
    ConsentRequired {
        /// The requested scopes without an active consent, sorted.
        missing: Vec<String>,
    },
    /// A consent was offered for a scope the client is not registered for.
    #[error("the client is not registered for a requested scope")]
    ScopeNotAllowed,

    /// The external identity provider's ID token failed the strict verification.
    #[error("the identity provider's ID token was rejected")]
    IdTokenRejected(#[source] CryptoError),
    /// The e-mail domain asserted by the identity provider is not on the tenant's whitelist.
    #[error("the e-mail domain is not allowed for this identity provider")]
    EmailDomainNotAllowed,
    /// Another login method of the realm already uses this e-mail address. Accounts are never
    /// merged by e-mail; the existing account is not identified.
    #[error("an account with this e-mail address exists; automatic merge is refused")]
    MergeRefused,
    /// The federated identity maps to a subject that is suspended or deleted.
    #[error("the account is not active")]
    AccountNotActive,

    /// The `state` of a brokered sign-in is unknown, expired, already used, or was issued for
    /// another realm, provider or callback.
    #[error("the sign-in state is unknown, expired or already used")]
    BrokerStateRejected,
    /// A discovery, token or JWKS URL names a destination the broker does not contact.
    #[error("outbound URL refused: {0}")]
    OutboundUrlRefused(&'static str),
    /// The external identity provider's endpoint did not answer as the protocol requires.
    #[error("the identity provider's endpoint failed: {0}")]
    UpstreamFailed(&'static str),
    /// The identity provider did not assert a verified e-mail address where one is required.
    #[error("the identity provider did not assert a verified e-mail address")]
    EmailNotVerified,

    /// The tenant removed the user (SCIM deprovisioning); the subject is still active in
    /// another tenant, but may not sign in to this one.
    #[error("the tenant removed this user")]
    TenantAccessRevoked,
    /// The caller acts for someone else (delegation or read-only impersonation); consent is
    /// the subject's own to give and to withdraw.
    #[error("consent cannot be changed on behalf of the subject")]
    DelegatedCallerForbidden,
    /// The caller's session is no longer the subject's current one.
    #[error("the session is no longer valid")]
    SessionSuperseded,

    /// SAML is not enabled for the tenant's identity provider.
    #[error("SAML is not enabled for this identity provider")]
    SamlDisabled,
    /// The document carries a DTD or an entity declaration.
    #[error("XML with a DTD or entity declaration is refused")]
    SamlXxeRejected,
    /// The document is not a well-formed SAML 2.0 response of the accepted shape.
    #[error("malformed SAML response: {0}")]
    SamlMalformed(&'static str),
    /// No signature verifier is configured, or the signature did not verify.
    #[error("the SAML signature was not verified")]
    SamlSignatureUnverified,
    /// A SAML condition does not hold.
    #[error("SAML assertion rejected: {0}")]
    SamlAssertionRejected(&'static str),
    /// The assertion id was presented before.
    #[error("the SAML assertion was already used")]
    SamlReplay,
    /// The replay store cannot take another entry; refusing is the only safe answer.
    #[error("the assertion replay store is full")]
    ReplayStoreSaturated,

    /// A workload's JWT-SVID failed a check: its form, signature, claims or SPIFFE ID.
    #[error("the workload's JWT-SVID was rejected")]
    SvidRejected(#[source] CryptoError),
    /// The JWT-SVID was presented before.
    #[error("the workload's JWT-SVID was already used")]
    SvidReplay,

    /// The request carries no SCIM bearer token.
    #[error("authentication required")]
    Unauthenticated,
    /// The SCIM token is not a live token of this tenant, SCIM is not enabled for it, or the
    /// user is not a user of this tenant. One answer for all of them: which subject ids exist
    /// in other tenants is not the caller's to learn.
    #[error("the SCIM request is not allowed for this tenant")]
    ScimForbidden,
    /// The SCIM request is well-formed but asks for something this server does not do.
    #[error("unsupported SCIM operation: {0}")]
    ScimUnsupported(&'static str),

    /// SMS one-time codes are turned off for the realm.
    #[error("SMS is not enabled for this realm")]
    SmsDisabled,
    /// An SMS limit is exhausted.
    #[error("SMS rate limit exceeded ({})", scope.as_str())]
    SmsRateLimited {
        /// The limit that refused.
        scope: SmsLimitScope,
    },
    /// The in-process SMS counters cannot take another key; refusing is the only safe answer.
    #[error("the SMS rate limiter is full")]
    SmsLimiterSaturated,

    /// The identity-verification provider did not confirm the person.
    #[error("identity verification failed")]
    KrVerificationFailed,
    /// The verified identity is already bound to another account.
    #[error("the verified identity is bound to another account")]
    KrIdentityAlreadyBound,

    /// The storage layer failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
}

impl From<sqlx::Error> for Error {
    fn from(err: sqlx::Error) -> Self {
        Self::Storage(StorageError::Database(err))
    }
}

impl Error {
    /// HTTP status and the stable machine-readable code.
    #[must_use]
    pub fn status_and_code(&self) -> (StatusCode, &'static str) {
        match self {
            Self::InvalidInput(_) => (StatusCode::BAD_REQUEST, "invalid_request"),
            Self::ScopeNotAllowed => (StatusCode::BAD_REQUEST, "invalid_scope"),
            Self::SamlXxeRejected | Self::SamlMalformed(_) => {
                (StatusCode::BAD_REQUEST, "invalid_saml_response")
            }
            Self::ScimUnsupported(_) => (StatusCode::BAD_REQUEST, "unsupported_scim_operation"),
            Self::BrokerStateRejected => (StatusCode::BAD_REQUEST, "invalid_state"),

            Self::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated"),
            Self::SvidRejected(_) | Self::SvidReplay => {
                (StatusCode::UNAUTHORIZED, "invalid_client")
            }
            Self::SessionSuperseded => (StatusCode::UNAUTHORIZED, "session_superseded"),
            Self::IdTokenRejected(_) => (StatusCode::UNAUTHORIZED, "id_token_rejected"),
            Self::SamlSignatureUnverified | Self::SamlAssertionRejected(_) | Self::SamlReplay => {
                (StatusCode::UNAUTHORIZED, "saml_assertion_rejected")
            }

            Self::ConsentRequired { .. } => (StatusCode::FORBIDDEN, "consent_required"),
            Self::EmailDomainNotAllowed => (StatusCode::FORBIDDEN, "email_domain_not_allowed"),
            Self::AccountNotActive => (StatusCode::FORBIDDEN, "account_not_active"),
            Self::TenantAccessRevoked => (StatusCode::FORBIDDEN, "tenant_access_revoked"),
            Self::DelegatedCallerForbidden => (StatusCode::FORBIDDEN, "delegation_not_allowed"),
            Self::SamlDisabled => (StatusCode::FORBIDDEN, "saml_disabled"),
            Self::EmailNotVerified => (StatusCode::FORBIDDEN, "email_not_verified"),
            Self::ScimForbidden => (StatusCode::FORBIDDEN, "forbidden"),
            Self::SmsDisabled => (StatusCode::FORBIDDEN, "sms_disabled"),
            Self::KrVerificationFailed => (StatusCode::FORBIDDEN, "identity_verification_failed"),

            Self::RealmNotFound | Self::Storage(StorageError::InvalidRealmId) => {
                (StatusCode::NOT_FOUND, "realm_not_found")
            }
            Self::SubjectNotFound => (StatusCode::NOT_FOUND, "subject_not_found"),
            Self::ClientNotFound => (StatusCode::NOT_FOUND, "client_not_found"),
            Self::IdpNotFound => (StatusCode::NOT_FOUND, "identity_provider_not_found"),

            Self::MergeRefused => (StatusCode::CONFLICT, "account_merge_refused"),
            Self::KrIdentityAlreadyBound => (StatusCode::CONFLICT, "identity_already_bound"),

            Self::SmsRateLimited { .. } => (StatusCode::TOO_MANY_REQUESTS, "sms_rate_limited"),

            Self::UpstreamFailed(_) => (StatusCode::BAD_GATEWAY, "identity_provider_unavailable"),

            Self::ReplayStoreSaturated | Self::SmsLimiterSaturated => {
                (StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
            }

            Self::InvalidConfig(_) | Self::OutboundUrlRefused(_) | Self::Storage(_) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use super::{Error, SmsLimitScope};

    #[test]
    fn refusals_map_to_the_documented_statuses() {
        let cases = [
            (
                Error::ConsentRequired {
                    missing: vec!["profile".into()],
                },
                StatusCode::FORBIDDEN,
            ),
            (Error::ScimForbidden, StatusCode::FORBIDDEN),
            (Error::TenantAccessRevoked, StatusCode::FORBIDDEN),
            (Error::DelegatedCallerForbidden, StatusCode::FORBIDDEN),
            (Error::SessionSuperseded, StatusCode::UNAUTHORIZED),
            (Error::SmsDisabled, StatusCode::FORBIDDEN),
            (Error::SamlDisabled, StatusCode::FORBIDDEN),
            (Error::EmailDomainNotAllowed, StatusCode::FORBIDDEN),
            (Error::MergeRefused, StatusCode::CONFLICT),
            (Error::SamlXxeRejected, StatusCode::BAD_REQUEST),
            (Error::SamlReplay, StatusCode::UNAUTHORIZED),
            (Error::SamlSignatureUnverified, StatusCode::UNAUTHORIZED),
            (Error::ReplayStoreSaturated, StatusCode::SERVICE_UNAVAILABLE),
            (Error::SmsLimiterSaturated, StatusCode::SERVICE_UNAVAILABLE),
        ];
        for (err, status) in cases {
            assert_eq!(err.status_and_code().0, status, "{err}");
        }
        for scope in [
            SmsLimitScope::PhonePerMinute,
            SmsLimitScope::PhonePerHour,
            SmsLimitScope::IpPerHour,
            SmsLimitScope::RealmDaily,
        ] {
            let err = Error::SmsRateLimited { scope };
            assert_eq!(err.status_and_code().0, StatusCode::TOO_MANY_REQUESTS);
        }
    }

    #[test]
    fn consent_errors_count_scopes_without_listing_them_in_the_message() {
        let err = Error::ConsentRequired {
            missing: vec!["payments:read".into(), "profile".into()],
        };
        assert_eq!(err.to_string(), "consent is required for 2 scope(s)");
    }
}
