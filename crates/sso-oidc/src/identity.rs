//! Which subject a login belongs to (`SEC-02`).
//!
//! A login is identified by `(provider, provider_sub)` and nothing else. An e-mail address
//! shared with an existing account never attaches a new login to that account, verified or
//! not: e-mail providers recycle addresses and social providers differ in what "verified"
//! means, so matching on it would hand the account to whoever controls the address today.

use std::borrow::Cow;

use serde_json::json;
use sqlx::PgConnection;
use sso_domain::IdentityProvider;
use sso_storage::AuditOutcome;
use uuid::Uuid;

use crate::error::OAuthError;
use crate::store::{Audit, audit};

/// Result of [`resolve_login`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginResolution {
    /// This exact login is already linked to `sub`.
    Known { sub: Uuid },
    /// Nothing in the realm matches; the caller may create a new subject.
    New,
    /// The login is new, but its e-mail address is used by an existing account's login.
    /// The existing subject is deliberately not returned. The caller may create a separate
    /// account or ask the user to sign in to the existing one and link explicitly.
    MergeRefused,
}

/// Resolves a login inside the realm transaction `conn`, and records a refused merge in the
/// audit log (commit the transaction to keep the record).
///
/// `email_hash` is the realm's lookup hash of the address the provider reported, if any.
///
/// # Errors
/// Returns a server error if a statement fails.
pub async fn resolve_login(
    conn: &mut PgConnection,
    provider: &IdentityProvider,
    provider_sub: &str,
    email_hash: Option<&[u8]>,
) -> Result<LoginResolution, OAuthError> {
    let provider = provider_name(provider);
    let known: Option<Uuid> =
        sqlx::query_scalar("SELECT sub FROM identities WHERE provider = $1 AND provider_sub = $2")
            .bind(provider.as_ref())
            .bind(provider_sub)
            .fetch_optional(&mut *conn)
            .await?;
    if let Some(sub) = known {
        return Ok(LoginResolution::Known { sub });
    }
    let Some(email_hash) = email_hash else {
        return Ok(LoginResolution::New);
    };
    let email_in_use: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM identities WHERE email_hash = $1)")
            .bind(email_hash)
            .fetch_one(&mut *conn)
            .await?;
    if !email_in_use {
        return Ok(LoginResolution::New);
    }
    let refused = Audit {
        event_type: "identity.merge_refused",
        outcome: AuditOutcome::Deny,
        sub: None,
        auth_method: "federated_login",
        ip_country: None,
        metadata: json!({"provider": provider, "reason": "email_matches_existing_account"}),
    };
    audit(conn, refused).await?;
    Ok(LoginResolution::MergeRefused)
}

/// The value stored in `identities.provider`.
fn provider_name(provider: &IdentityProvider) -> Cow<'static, str> {
    match provider {
        IdentityProvider::Passkey => "passkey".into(),
        IdentityProvider::Password => "password".into(),
        IdentityProvider::Google => "google".into(),
        IdentityProvider::Apple => "apple".into(),
        IdentityProvider::Kakao => "kakao".into(),
        IdentityProvider::Naver => "naver".into(),
        IdentityProvider::Line => "line".into(),
        IdentityProvider::B2bOidc(id) => format!("b2b_oidc:{id}").into(),
        IdentityProvider::B2bSaml(id) => format!("b2b_saml:{id}").into(),
    }
}
