//! Authorization endpoint (`GET /realms/{realm}/oauth2/authorize`), authorization code flow
//! with PKCE `S256` only.
//!
//! Until the client and its redirect URI are established, every failure is answered with a
//! plain 400: nothing is ever redirected to an address the client did not register
//! (`SEC-05`). After that, failures go back to the client as `error` redirects.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use axum::Extension;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::Response;
use serde_json::json;
use sso_domain::{AccessDecision, Audience, ClientTier, RedirectUriValidator, Scope};
use sso_storage::{AuditOutcome, RealmTx, begin_realm_tx};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::client::{RegisteredClient, load_client};
use crate::code::{CodeGrant, issue};
use crate::dpop_rar::is_sha256_base64url;
use crate::error::{ErrorCode, OAuthError, no_store};
use crate::mcp_oauth::authorized_resource;
use crate::par_device::resolve_pushed;
use crate::params::Params;
use crate::state::{AuthenticatedSession, OidcState};
use crate::store::{ActiveSubject, Audit, audit, has_transfer_consent, load_active_subject};
use crate::tokens::{AuthorizationCode, Binding, parse_scope};

/// Longest `nonce` kept with a code; bounds what one pending code can hold.
const MAX_NONCE_LEN: usize = 255;

/// A request that passed every check that needs only the client registration.
#[derive(Debug, Clone)]
pub(crate) struct AuthorizeRequest {
    pub(crate) redirect_uri: String,
    pub(crate) state: Option<String>,
    pub(crate) scope: BTreeSet<Scope>,
    pub(crate) code_challenge: String,
    pub(crate) nonce: Option<String>,
    pub(crate) max_age: Option<Duration>,
    pub(crate) acr_values: Vec<String>,
    /// RFC 8707: the API the tokens are for; without one, the client's own.
    pub(crate) resource: Option<Audience>,
    /// RFC 9449 §10: the thumbprint of the key the code is to be redeemed with.
    pub(crate) dpop_jkt: Option<String>,
    /// First well-formed tag of `ui_locales`.
    pub(crate) locale: Option<String>,
    /// `prompt=login`, or `max_age=0`, which asks for the same (OIDC Core §3.1.2.1).
    pub(crate) force_login: bool,
}

#[derive(Debug)]
pub(crate) enum Rejection {
    /// Answered with a JSON error; the user agent is not redirected.
    Direct(OAuthError),
    /// Reported to the client's registered redirect URI.
    Redirect {
        redirect_uri: String,
        state: Option<String>,
        error: ErrorCode,
    },
}

impl<E: Into<OAuthError>> From<E> for Rejection {
    fn from(error: E) -> Self {
        Self::Direct(error.into())
    }
}

impl Rejection {
    fn into_response(self, issuer: &str) -> Response {
        match self {
            Self::Direct(error) => axum::response::IntoResponse::into_response(error),
            Self::Redirect {
                redirect_uri,
                state,
                error,
            } => {
                let mut params = vec![("error", error.as_str())];
                if let Some(state) = &state {
                    params.push(("state", state));
                }
                params.push(("iss", issuer));
                redirect_to(&redirect_uri, &params)
            }
        }
    }
}

pub(crate) async fn authorize(
    State(state): State<OidcState>,
    Path(realm): Path<String>,
    session: Option<Extension<AuthenticatedSession>>,
    query: Result<Query<Vec<(String, String)>>, QueryRejection>,
) -> Response {
    let issuer = state.issuer(&realm);
    let session = session.map(|Extension(session)| session);
    let outcome = match query {
        Ok(Query(pairs)) => {
            run(
                &state,
                &realm,
                &issuer,
                session,
                pairs,
                OffsetDateTime::now_utc(),
            )
            .await
        }
        Err(_) => Err(OAuthError::invalid_request("malformed query string").into()),
    };
    outcome.unwrap_or_else(|rejection| rejection.into_response(&issuer))
}

async fn run(
    state: &OidcState,
    realm: &str,
    issuer: &str,
    session: Option<AuthenticatedSession>,
    pairs: Vec<(String, String)>,
    now: OffsetDateTime,
) -> Result<Response, Rejection> {
    state.realm(realm)?;
    let params = Params::from_pairs(pairs)?.known_to(state.inner().extensions);
    // This endpoint asks nobody anything: the request ends here, so a pushed one is spent.
    let params = resolve_pushed(state, realm, params, true, now).await?;
    let client_id = params.require("client_id")?;
    let mut tx = begin_realm_tx(state.pool(), realm).await?;
    let client = load_client(&mut tx, client_id)
        .await?
        .ok_or(OAuthError::invalid_request("unknown client"))?;
    let request = validate(&client, &params, state.inner().allow_loopback_resources)?;
    let deny = |error| Rejection::Redirect {
        redirect_uri: request.redirect_uri.clone(),
        state: request.state.clone(),
        error,
    };

    let session = usable_session(session, realm, &request, now).map_err(deny)?;
    let Some(subject) = load_active_subject(&mut tx, session.sub).await? else {
        return Err(deny(ErrorCode::AccessDenied));
    };
    // The session was established under an earlier session version: it has been ended
    // (logout everywhere, recovery, erasure) and must not mint anything.
    if subject.session_version != session.session_version {
        return Err(deny(ErrorCode::LoginRequired));
    }
    let ip_country = session
        .ip_country
        .as_ref()
        .map(sso_domain::CountryCode::as_str);
    let record = |event_type, outcome, reason: &str| Audit {
        event_type,
        outcome,
        sub: Some(session.sub),
        auth_method: "session",
        ip_country,
        metadata: json!({"client_id": client.client_id.as_str(), "reason": reason}),
    };

    let decision = region_decision(&mut tx, &client, &subject, &session, now).await?;
    if decision != AccessDecision::Allow {
        let (error, reason) = match decision {
            AccessDecision::RequireTransferConsent => {
                (ErrorCode::ConsentRequired, "transfer_consent_required")
            }
            _ => (ErrorCode::AccessDenied, "home_region_not_supported"),
        };
        audit(
            &mut tx,
            record("oauth.authorize", AuditOutcome::Deny, reason),
        )
        .await?;
        tx.commit().await?;
        return Err(deny(error));
    }

    // Too many codes for this subject, or a full store, is answered directly (429 / 503).
    let store = state.realm(realm)?;
    let family_id = Uuid::now_v7();
    let binding = Binding {
        realm,
        client_id: client.client_id.as_str(),
    };
    let code = AuthorizationCode::mint(&store.mac_key, binding, family_id, session.sub)?;
    issue(
        state,
        realm,
        &code,
        CodeGrant {
            client_id: client.client_id.as_str().to_owned(),
            redirect_uri: request.redirect_uri.clone(),
            code_challenge: request.code_challenge.clone(),
            sub: session.sub,
            session_version: subject.session_version,
            family_id,
            scope: request.scope.clone(),
            nonce: request.nonce.clone(),
            auth_time: session.auth_time,
            acr: session.acr.clone(),
            amr: Vec::new(),
            sid: None,
            locale: request.locale.clone().unwrap_or(subject.locale),
            resource: request.resource.clone(),
            dpop_jkt: request.dpop_jkt.clone(),
        },
        now,
    )
    .await?;
    audit(
        &mut tx,
        record("oauth.authorize", AuditOutcome::Allow, "code_issued"),
    )
    .await?;
    tx.commit().await?;

    let mut answer = vec![("code", code.as_str())];
    if let Some(state) = &request.state {
        answer.push(("state", state));
    }
    answer.push(("iss", issuer));
    Ok(redirect_to(&request.redirect_uri, &answer))
}

/// Checks the request against the client registration. No I/O.
pub(crate) fn validate(
    client: &RegisteredClient,
    params: &Params,
    allow_loopback_resources: bool,
) -> Result<AuthorizeRequest, Rejection> {
    let redirect_uri = params.require("redirect_uri")?;
    RedirectUriValidator::validate_exact(&client.redirect_uris, redirect_uri)
        .map_err(|_| OAuthError::invalid_request("redirect_uri is not registered"))?;
    let state = params.get("state").map(str::to_owned);
    let reject = |error| Rejection::Redirect {
        redirect_uri: redirect_uri.to_owned(),
        state: state.clone(),
        error,
    };

    if params.get("response_type") != Some("code") {
        return Err(reject(ErrorCode::UnsupportedResponseType));
    }
    // SEC-06: `plain`, any other method, and a missing or malformed challenge are refused.
    let code_challenge = params
        .get("code_challenge")
        .filter(|challenge| {
            params.get("code_challenge_method") == Some("S256") && is_sha256_base64url(challenge)
        })
        .ok_or_else(|| reject(ErrorCode::InvalidRequest))?;
    // Untrusted third-party clients need consent and pairwise subjects, which this endpoint
    // does not implement yet; they get nothing rather than a global `sub`.
    if client.tier != ClientTier::FirstParty {
        return Err(reject(ErrorCode::UnauthorizedClient));
    }
    let scope = params
        .get("scope")
        .and_then(parse_scope)
        .filter(|scope| !scope.is_empty() && scope.is_subset(&client.allowed_scopes))
        .ok_or_else(|| reject(ErrorCode::InvalidScope))?;
    let resource = authorized_resource(client, params, allow_loopback_resources)
        .map_err(|error| reject(error.code))?;
    let dpop_jkt = params.get("dpop_jkt").map(str::to_owned);
    if !dpop_jkt.as_deref().is_none_or(is_sha256_base64url) {
        return Err(reject(ErrorCode::InvalidRequest));
    }
    let max_age = match params.get("max_age") {
        None => None,
        Some(seconds) => Some(Duration::seconds(i64::from(
            seconds
                .parse::<u32>()
                .map_err(|_| reject(ErrorCode::InvalidRequest))?,
        ))),
    };

    let nonce = params.get("nonce").map(str::to_owned);
    if nonce
        .as_ref()
        .is_some_and(|nonce| nonce.len() > MAX_NONCE_LEN)
    {
        return Err(reject(ErrorCode::InvalidRequest));
    }

    Ok(AuthorizeRequest {
        redirect_uri: redirect_uri.to_owned(),
        state: state.clone(),
        scope,
        code_challenge: code_challenge.to_owned(),
        nonce,
        max_age,
        acr_values: words(params.get("acr_values")).map(str::to_owned).collect(),
        resource,
        dpop_jkt,
        locale: words(params.get("ui_locales"))
            .find(|tag| is_language_tag(tag))
            .map(str::to_owned),
        force_login: words(params.get("prompt")).any(|prompt| prompt == "login")
            || max_age == Some(Duration::ZERO),
    })
}

pub(crate) fn words(value: Option<&str>) -> impl Iterator<Item = &str> {
    value
        .unwrap_or_default()
        .split(' ')
        .filter(|word| !word.is_empty())
}

fn is_language_tag(tag: &str) -> bool {
    tag.len() <= 35
        && tag.starts_with(|c: char| c.is_ascii_alphabetic())
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// The session, if it belongs to this realm and satisfies `prompt`, `max_age` and
/// `acr_values`. This endpoint cannot sign a user in, so an unmet requirement is an error
/// for the client to act on (send the user to the host's login or step-up).
pub(crate) fn usable_session(
    session: Option<AuthenticatedSession>,
    realm: &str,
    request: &AuthorizeRequest,
    now: OffsetDateTime,
) -> Result<AuthenticatedSession, ErrorCode> {
    let session = session
        .filter(|session| session.realm.as_str() == realm)
        .ok_or(ErrorCode::LoginRequired)?;
    let age = now - session.auth_time;
    if request.force_login
        || age.is_negative()
        || request.max_age.is_some_and(|max_age| age > max_age)
    {
        return Err(ErrorCode::LoginRequired);
    }
    let acr_met = request.acr_values.is_empty()
        || session
            .acr
            .as_ref()
            .is_some_and(|acr| request.acr_values.contains(acr));
    if acr_met {
        Ok(session)
    } else {
        Err(ErrorCode::UnmetAuthenticationRequirements)
    }
}

/// Region policy of the client against the subject's home region. The request IP country is
/// handed over only because the policy's signature asks for it; it does not affect the result.
pub(crate) async fn region_decision(
    tx: &mut RealmTx,
    client: &RegisteredClient,
    subject: &ActiveSubject,
    session: &AuthenticatedSession,
    now: OffsetDateTime,
) -> Result<AccessDecision, OAuthError> {
    let ip_country = session.ip_country.as_ref();
    let policy = &client.region_policy;
    let decision = policy.evaluate_access(&subject.home_region, ip_country, false);
    if decision != AccessDecision::RequireTransferConsent {
        return Ok(decision);
    }
    let consented = has_transfer_consent(tx, session.sub, client.client_id.as_str(), now).await?;
    Ok(policy.evaluate_access(&subject.home_region, ip_country, consented))
}

/// `redirect_uri` with `params` appended to its query, each value percent-encoded.
pub(crate) fn redirect_location(redirect_uri: &str, params: &[(&str, &str)]) -> String {
    let mut location = String::from(redirect_uri);
    let mut separator = if redirect_uri.contains('?') { '&' } else { '?' };
    for (name, value) in params {
        location.push(separator);
        location.push_str(name);
        location.push('=');
        for byte in value.bytes() {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                location.push(char::from(byte));
            } else {
                let _ = write!(location, "%{byte:02X}");
            }
        }
        separator = '&';
    }
    location
}

/// `303 See Other` to `redirect_uri` with `params` appended to its query.
fn redirect_to(redirect_uri: &str, params: &[(&str, &str)]) -> Response {
    let location = redirect_location(redirect_uri, params);
    no_store((StatusCode::SEE_OTHER, [(header::LOCATION, location)]))
}

#[cfg(test)]
mod tests;
