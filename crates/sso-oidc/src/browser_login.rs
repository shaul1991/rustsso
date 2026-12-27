//! What the interactive `/oauth2/authorize` flow says to its host: the browser session it
//! is given, and the step it answers with.
//!
//! The engine ([`crate::OidcState::authorize_step`]) renders nothing: an [`AuthorizeStep`]
//! is plain data for the host's pages. No value here is HTML: client ids and scopes are
//! validated identifiers, and what the client sent as `state` or `nonce` only ever leaves
//! percent-encoded inside a [`RedirectUrl`], never inside a prompt.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sso_domain::RealmId;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::authorize::{redirect_location, words};
use crate::error::ErrorCode;
use crate::state::AuthenticatedSession;

/// One signed-in browser, whatever it signed in with.
///
/// The host keeps it (cookie, session table) and hands it to the engine on every request;
/// the engine adds a relying party to [`Self::active_rp_clients`] when it issues that
/// client a code, and the host stores the session again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserSsoSession {
    /// Opaque and unguessable. Becomes `sid` in ID tokens and Logout Tokens.
    pub session_id: String,
    /// A session of another realm than the request path is no session (`SEC-01`).
    #[serde(with = "realm_text")]
    pub realm_id: RealmId,
    pub subject_id: Uuid,
    /// `subjects.session_version` when the session was established. Once the stored version
    /// has moved on, the session is dead.
    pub session_version: i64,
    /// How the user authenticated (RFC 8176), e.g. `["hwk", "user"]` or `["pwd", "otp", "mfa"]`.
    /// A session that rests on an external identity provider must carry `fed`: a client
    /// that lists no external provider in `auth_methods` is not given a code for it.
    pub amr: Vec<String>,
    /// The authentication context class reached, if the host tracks one.
    pub acr: Option<String>,
    /// When the user last actively authenticated.
    #[serde(with = "time::serde::timestamp::microseconds")]
    pub auth_time: OffsetDateTime,
    #[serde(with = "time::serde::timestamp::microseconds")]
    pub expires_at: OffsetDateTime,
    /// Client ids of the relying parties this session signed in to: who is told at logout.
    pub active_rp_clients: BTreeSet<String>,
}

/// A [`RealmId`] as its text, checked again when it is read.
mod realm_text {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    use sso_domain::RealmId;

    pub(super) fn serialize<S: Serializer>(realm: &RealmId, to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(realm.as_str())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<RealmId, D::Error> {
        RealmId::new(String::deserialize(from)?).map_err(D::Error::custom)
    }
}

impl BrowserSsoSession {
    /// Whether the session is one of `realm` and has not run out.
    #[must_use]
    pub fn is_live(&self, realm: &str, now: OffsetDateTime) -> bool {
        self.realm_id.as_str() == realm && now < self.expires_at
    }

    /// The session as the rest of the provider sees a signed-in user.
    #[must_use]
    pub fn authenticated(&self) -> AuthenticatedSession {
        AuthenticatedSession {
            realm: self.realm_id.clone(),
            sub: self.subject_id,
            session_version: self.session_version,
            auth_time: self.auth_time,
            acr: self.acr.clone(),
            ip_country: None,
        }
    }
}

/// Turns the host's own record of a sign-in (a passkey assertion, a password + TOTP
/// ceremony, a federated login) into a [`BrowserSsoSession`]. `None` means: nobody is
/// signed in. Implementing it for each kind of session is all a host needs to plug one in.
pub trait BrowserSessionAdapter {
    fn browser_sso_session(&self) -> Option<BrowserSsoSession>;
}

impl BrowserSessionAdapter for BrowserSsoSession {
    fn browser_sso_session(&self) -> Option<BrowserSsoSession> {
        Some(self.clone())
    }
}

/// The `prompt` parameter (OIDC Core §3.1.2.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Prompt {
    /// No user interface: what would need one is an error for the client.
    pub none: bool,
    pub login: bool,
    pub consent: bool,
}

impl Prompt {
    /// `None` for a value this provider does not know, and for `none` next to anything else.
    pub(crate) fn parse(value: Option<&str>) -> Option<Self> {
        let mut prompt = Self::default();
        for word in words(value) {
            match word {
                "none" => prompt.none = true,
                "login" => prompt.login = true,
                "consent" => prompt.consent = true,
                _ => return None,
            }
        }
        (!prompt.none || !(prompt.login || prompt.consent)).then_some(prompt)
    }
}

/// An absolute URL to send the user agent to with `303 See Other`.
///
/// It is always a URI the client registered, byte for byte, with parameters appended to its
/// query; every appended value is percent-encoded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct RedirectUrl(String);

impl RedirectUrl {
    /// `registered_uri` must have passed the exact-match check of the caller.
    pub(crate) fn new(registered_uri: &str, params: &[(&str, &str)]) -> Self {
        Self(redirect_location(registered_uri, params))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The user must (re-)authenticate before the request can go on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoginPrompt {
    /// A session exists and does not satisfy the request (`prompt=login`, `max_age`,
    /// `acr_values`): signing in again, or stepping up, is required even so.
    pub reauthenticate: bool,
    /// The classes the client asked for; empty if it asked for none.
    pub acr_values: Vec<String>,
    /// The client does not take the way this session signed in: at an external identity
    /// provider, or with a password. Only a sign-in with one of the client's own methods helps.
    pub method_refused: bool,
    /// Pass it when running the same request again after the login: a random id and a MAC
    /// over it, the request and the time of this prompt. Good once, for ten minutes.
    pub binding: String,
}

/// What to ask the user, and the proof that it was asked for exactly this request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentPrompt {
    pub client_id: String,
    /// Where the code goes if the user agrees: the client's registered redirect URI.
    pub redirect_uri: String,
    /// The requested scopes, sorted.
    pub scopes: Vec<String>,
    /// The API the client wants to use them at, if it is not its own (RFC 8707).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// Goes back with the approval (a hidden form field): a MAC over the session and the
    /// request, so an approval can only ever be spent on the request it was shown for.
    pub binding: String,
    /// After this the binding is refused and the user is asked again.
    #[serde(with = "time::serde::timestamp")]
    pub expires_at: OffsetDateTime,
}

/// What the host does next for an authorization request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizeStep {
    /// Show the login, then run the request again with [`LoginPrompt::binding`].
    RequireLogin(LoginPrompt),
    /// Show the consent page, then call [`crate::OidcState::decide_consent`].
    RequireConsent(ConsentPrompt),
    /// Success: the redirect carries the authorization code.
    Redirect(RedirectUrl),
    /// The request failed after its redirect URI was established; the client is told.
    ErrorRedirect {
        location: RedirectUrl,
        error: ErrorCode,
    },
}

#[cfg(test)]
mod tests {
    use super::{Prompt, RedirectUrl};

    #[test]
    fn prompt_none_stands_alone_and_unknown_values_are_refused() {
        let parse = |value| Prompt::parse(Some(value));
        assert_eq!(Prompt::parse(None), Some(Prompt::default()));
        assert!(parse("none").is_some_and(|prompt| prompt.none));
        assert!(parse("login consent").is_some_and(|prompt| prompt.login && prompt.consent));
        for refused in ["none login", "consent none", "select_account", "NONE"] {
            assert_eq!(parse(refused), None, "{refused}");
        }
    }

    #[test]
    fn hostile_values_leave_only_percent_encoded() {
        let hostile = "\"><script>alert(1)</script>&x=1\r\nLocation: https://evil.example";
        let url = RedirectUrl::new("https://app.example.com/cb?a=1", &[("state", hostile)]);
        let (target, appended) = url.as_str().split_once("&state=").unwrap();
        assert_eq!(target, "https://app.example.com/cb?a=1");
        let safe = |b: u8| b.is_ascii_alphanumeric() || b"-._~%".contains(&b);
        assert!(appended.bytes().all(safe), "{appended}");
    }
}
