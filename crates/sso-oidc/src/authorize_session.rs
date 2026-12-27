//! The interactive `/oauth2/authorize` flow: login, consent, authorization code.
//!
//! The host owns the pages and the browser session; this engine owns every decision. A
//! request is validated exactly as on the non-interactive endpoint (`crate::authorize`):
//! until the client and its registered redirect URI are established, a failure is an
//! [`OAuthError`] the host answers directly, and nothing is ever redirected (`SEC-05`).
//! After that the answer is an [`AuthorizeStep`].
//!
//! Consent is per `(realm, subject, client, scopes)`: a `consent_records` row of kind
//! `third_party_oauth` whose scopes cover the request, not withdrawn. Without one the user
//! is asked ([`AuthorizeStep::RequireConsent`]), or with `prompt=none` the client is told
//! `consent_required`. An approval must come back with the [`ConsentPrompt::binding`] of
//! the very request it was shown for; then the consent is recorded and a single-use,
//! 60-second authorization code is issued.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use aws_lc_rs::{hmac, rand};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use sso_crypto::hash::constant_time_eq;
use sso_domain::{AccessDecision, Audience};
use sso_storage::{AuditOutcome, RealmTx, begin_realm_tx};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::authorize::{AuthorizeRequest, Rejection, region_decision, usable_session, validate};
use crate::browser_login::{
    AuthorizeStep, BrowserSsoSession, ConsentPrompt, LoginPrompt, Prompt, RedirectUrl,
};
use crate::client::load_client;
use crate::code::{CodeGrant, issue};
use crate::error::{ErrorCode, OAuthError};
use crate::par_device::resolve_pushed;
use crate::params::Params;
use crate::state::OidcState;
use crate::store::{Audit, audit, load_active_subject};
use crate::tokens::{AuthorizationCode, Binding, scope_string};

/// How long a login or consent page may stay open.
const PROMPT_TTL: Duration = Duration::minutes(10);
const CONSENT_DOMAIN: &[u8] = b"rustsso/consent-binding/v1";
const LOGIN_DOMAIN: &[u8] = b"rustsso/login-binding/v1";
const MAX_SPENT: usize = 100_000;
/// `consent_records.version` of a scope consent given through this flow.
const CONSENT_VERSION: &str = "oauth-scopes-v1";

/// The user's answer to a [`ConsentPrompt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsentDecision {
    /// `binding` is [`ConsentPrompt::binding`], as the consent form posted it back.
    Approve {
        binding: String,
    },
    Deny,
}

/// The login bindings of one realm that were spent, by their random id, in this process.
/// Instances that share their authorization codes also claim each in
/// [`OidcConfig::dpop_replay_store`](crate::OidcConfig::dpop_replay_store).
#[derive(Debug, Default)]
pub(crate) struct SpentLoginBindings(Mutex<HashMap<String, i128>>);

impl SpentLoginBindings {
    /// Spends `id`, atomically. `false` if it was spent before, or there is no room even
    /// without those that expired before `cutoff`: the user then logs in again.
    fn spend(&self, id: &str, stamp: i128, cutoff: i128) -> bool {
        let mut spent = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if spent.len() >= MAX_SPENT {
            spent.retain(|_, at| *at > cutoff);
        }
        spent.len() < MAX_SPENT && spent.insert(id.to_owned(), stamp).is_none()
    }
}

/// The request a login or consent prompt was shown for. Every field is length-prefixed
/// into the MAC, absent ones apart from empty ones, so no two requests share a binding.
struct BoundRequest<'a> {
    key: &'a hmac::Key,
    realm: &'a str,
    client_id: &'a str,
    request: &'a AuthorizeRequest,
    prompt: Option<&'a str>,
    max_age: Option<&'a str>,
}

impl BoundRequest<'_> {
    /// `"{stamp}.{tag}"`. For a login prompt `session` is the random id of the binding.
    fn seal(&self, domain: &[u8], session: &str, stamp: i128) -> String {
        let opt = |value: Option<&str>| value.map_or_else(String::new, |v| format!("={v}"));
        let request = self.request;
        let fields = [
            self.realm,
            session,
            &stamp.to_string(),
            self.client_id,
            &request.redirect_uri,
            &request.code_challenge,
            &scope_string(&request.scope),
            &opt(request.nonce.as_deref()),
            &opt(request.state.as_deref()),
            &opt(self.prompt),
            &opt(self.max_age),
            &opt(request.resource.as_ref().map(Audience::as_str)),
            &opt(request.dpop_jkt.as_deref()),
        ];
        let mut mac = hmac::Context::with_key(self.key);
        mac.update(domain);
        for field in fields {
            mac.update(&u64::try_from(field.len()).unwrap_or(u64::MAX).to_be_bytes());
            mac.update(field.as_bytes());
        }
        format!("{stamp}.{}", URL_SAFE_NO_PAD.encode(mac.sign()))
    }

    /// The stamp of `presented`, if that is the binding of exactly this request.
    fn stamp(&self, domain: &[u8], session: &str, presented: &str) -> Option<i128> {
        let stamp = presented.split_once('.')?.0.parse().ok()?;
        let sealed = self.seal(domain, session, stamp);
        constant_time_eq(sealed.as_bytes(), presented.as_bytes()).then_some(stamp)
    }
}

impl OidcState {
    /// Runs an authorization request (`pairs`: the query, as ordered pairs) for the browser
    /// whose session is `session`, and says what the host does next.
    ///
    /// On [`AuthorizeStep::Redirect`] the client has been added to the session's
    /// `active_rp_clients`: store the session.
    ///
    /// `login_binding`: [`LoginPrompt::binding`], when run again after that login.
    ///
    /// # Errors
    /// An [`OAuthError`] to answer directly, never by redirect: unknown realm or client, an
    /// unregistered `redirect_uri`, a repeated parameter, the code store at a limit, the
    /// database.
    pub async fn authorize_step(
        &self,
        realm: &str,
        pairs: Vec<(String, String)>,
        session: Option<&mut BrowserSsoSession>,
        login_binding: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<AuthorizeStep, OAuthError> {
        let step = self.step(realm, pairs, session, None, login_binding, now);
        let outcome = step.await;
        self.settle(realm, outcome)
    }

    /// Applies the user's answer to the consent page of the request `pairs`.
    ///
    /// # Errors
    /// As [`Self::authorize_step`]; and `invalid_request` if the approval's binding is not
    /// that of this request and session, or has run out. Nothing is recorded or issued then.
    pub async fn decide_consent(
        &self,
        realm: &str,
        pairs: Vec<(String, String)>,
        session: &mut BrowserSsoSession,
        decision: ConsentDecision,
        now: OffsetDateTime,
    ) -> Result<AuthorizeStep, OAuthError> {
        let step = self.step(realm, pairs, Some(session), Some(decision), None, now);
        let outcome = step.await;
        self.settle(realm, outcome)
    }

    fn settle(
        &self,
        realm: &str,
        outcome: Result<AuthorizeStep, Rejection>,
    ) -> Result<AuthorizeStep, OAuthError> {
        match outcome {
            Ok(step) => Ok(step),
            Err(Rejection::Direct(error)) => Err(error),
            Err(Rejection::Redirect {
                redirect_uri,
                state,
                error,
            }) => {
                let issuer = self.issuer(realm);
                let mut params = vec![("error", error.as_str())];
                params.extend(state.as_deref().map(|state| ("state", state)));
                params.push(("iss", &issuer));
                Ok(AuthorizeStep::ErrorRedirect {
                    location: RedirectUrl::new(&redirect_uri, &params),
                    error,
                })
            }
        }
    }

    #[allow(clippy::too_many_lines)] // One decision, top to bottom; splitting it hides the order.
    async fn step(
        &self,
        realm: &str,
        pairs: Vec<(String, String)>,
        session: Option<&mut BrowserSsoSession>,
        decision: Option<ConsentDecision>,
        login_binding: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<AuthorizeStep, Rejection> {
        let store = self.realm(realm)?;
        let params = Params::from_pairs(pairs)?.known_to(self.inner().extensions);
        // Only read for now: a login or consent page may bring the same request back.
        let asked = params.clone();
        let params = resolve_pushed(self, realm, params, false, now).await?;
        let client_id = params.require("client_id")?;
        let mut tx = begin_realm_tx(self.pool(), realm).await?;
        let client = load_client(&mut tx, client_id)
            .await?
            .ok_or(OAuthError::invalid_request("unknown client"))?;
        let request = validate(&client, &params, self.inner().allow_loopback_resources)?;
        let client_id = client.client_id.as_str();
        let bound = BoundRequest {
            key: &store.mac_key,
            realm,
            client_id,
            request: &request,
            prompt: params.get("prompt"),
            max_age: params.get("max_age"),
        };
        // `prompt=login` and `max_age` ask for one login in this flow (OIDC Core §3.1.2.1):
        // done if the session authenticated after the recent login prompt of this very
        // request; and a consent page (binding checked below) is only shown once both are met.
        let nanos = OffsetDateTime::unix_timestamp_nanos;
        let mut fresh = (session.as_ref().zip(login_binding)).is_some_and(|(session, binding)| {
            let (id, sealed) = binding.split_once('.').unwrap_or_default();
            let (asked, cutoff) = (
                bound.stamp(LOGIN_DOMAIN, id, sealed),
                nanos(now - PROMPT_TTL),
            );
            // Spent last and once: a binding that got a session past its prompt gets no other.
            let unspent = |at| store.login_bindings.spend(id, at, cutoff);
            asked.is_some_and(|at| at <= nanos(session.auth_time) && cutoff < at && unspent(at))
        });
        if let (true, Some(_), Some(binding)) = (fresh, &self.inner().shared_codes, login_binding) {
            // Another instance may have seen it: the store they claim proofs in decides.
            let (id, _) = binding.split_once('.').unwrap_or_default();
            let claims = &self.inner().dpop_replays;
            let claim = claims.claim_jti_once(realm, "login-binding", id, now + PROMPT_TTL);
            fresh = claim.await.is_ok();
        }
        let mut checked = request.clone();
        if decision.is_some() || fresh {
            (checked.force_login, checked.max_age) = (false, None);
        }
        let deny = |error| Rejection::Redirect {
            redirect_uri: request.redirect_uri.clone(),
            state: request.state.clone(),
            error,
        };
        let prompt =
            Prompt::parse(params.get("prompt")).ok_or_else(|| deny(ErrorCode::InvalidRequest))?;
        if decision == Some(ConsentDecision::Deny) {
            resolve_pushed(self, realm, asked, true, now).await?;
            return Err(deny(ErrorCode::AccessDenied));
        }

        // Login: a live session of this realm, on the subject's current session version,
        // that meets `prompt`, `max_age` and `acr_values`, and signed in with a method the
        // client takes.
        let session = session.filter(|session| session.is_live(realm, now));
        let subject = match &session {
            Some(session) => load_active_subject(&mut tx, session.subject_id)
                .await?
                .filter(|subject| subject.session_version == session.session_version),
            None => None,
        };
        let usable = match (&session, &subject) {
            // Another federated sign-in would not do either: it is told apart in the prompt.
            (Some(session), Some(_)) if !client.accepts(&session.amr) => {
                Err(ErrorCode::UnmetAuthenticationRequirements)
            }
            (Some(session), Some(_)) => {
                usable_session(Some(session.authenticated()), realm, &checked, now)
            }
            _ => Err(ErrorCode::LoginRequired),
        };
        let (session, subject, seen) = match (session, subject, usable) {
            (Some(session), Some(subject), Ok(seen)) => (session, subject, seen),
            (_, _, Err(error)) if prompt.none || decision.is_some() => return Err(deny(error)),
            (session, subject, _) => {
                let mut id = [0_u8; 16];
                rand::fill(&mut id).map_err(|_| OAuthError::server_error())?;
                let id = URL_SAFE_NO_PAD.encode(id);
                return Ok(AuthorizeStep::RequireLogin(LoginPrompt {
                    reauthenticate: session.is_some() && subject.is_some(),
                    acr_values: request.acr_values.clone(),
                    method_refused: session.is_some_and(|session| !client.accepts(&session.amr)),
                    binding: format!("{id}.{}", bound.seal(LOGIN_DOMAIN, &id, nanos(now))),
                }));
            }
        };
        let record = |event_type, outcome, reason: &str| Audit {
            event_type,
            outcome,
            sub: Some(session.subject_id),
            auth_method: "session",
            ip_country: None,
            metadata: json!({"client_id": client_id, "reason": reason, "scope": scope_string(&request.scope)}),
        };

        let region = region_decision(&mut tx, &client, &subject, &seen, now).await?;
        if region != AccessDecision::Allow {
            let (error, reason) = match region {
                AccessDecision::RequireTransferConsent => {
                    (ErrorCode::ConsentRequired, "transfer_consent_required")
                }
                _ => (ErrorCode::AccessDenied, "home_region_not_supported"),
            };
            let event = record("oauth.authorize", AuditOutcome::Deny, reason);
            audit(&mut tx, event).await?;
            tx.commit().await?;
            return Err(deny(error));
        }

        // Consent: given now with the binding of this very request, or on record.
        let scopes: Vec<String> = request.scope.iter().map(|s| s.as_str().into()).collect();
        let (sub, version) = (session.subject_id, session.session_version);
        let who = format!("{sub}/{version}/{}", session.session_id);
        if let Some(ConsentDecision::Approve { binding }) = &decision {
            let expires_at = bound.stamp(CONSENT_DOMAIN, &who, binding);
            if expires_at.is_none_or(|at| i128::from(now.unix_timestamp()) >= at) {
                return Err(OAuthError::invalid_request(
                    "the consent was not given for this request",
                )
                .into());
            }
            record_consent(&mut tx, session.subject_id, client_id, &scopes, now).await?;
            let event = record("oauth.consent", AuditOutcome::Allow, "granted");
            audit(&mut tx, event).await?;
        } else if prompt.consent
            || !has_scope_consent(&mut tx, session.subject_id, client_id, &scopes, now).await?
        {
            if prompt.none {
                return Err(deny(ErrorCode::ConsentRequired));
            }
            let expires_at = now + PROMPT_TTL;
            let stamp = i128::from(expires_at.unix_timestamp());
            return Ok(AuthorizeStep::RequireConsent(ConsentPrompt {
                client_id: client_id.to_owned(),
                redirect_uri: request.redirect_uri.clone(),
                binding: bound.seal(CONSENT_DOMAIN, &who, stamp),
                scopes,
                resource: request.resource.as_ref().map(|uri| uri.as_str().to_owned()),
                expires_at,
            }));
        }

        resolve_pushed(self, realm, asked, true, now).await?;

        // Too many codes for this subject, or a full store, is answered directly (429 / 503).
        let family_id = Uuid::now_v7();
        let binding = Binding { realm, client_id };
        let code = AuthorizationCode::mint(&store.mac_key, binding, family_id, session.subject_id)?;
        let grant = CodeGrant {
            client_id: client_id.to_owned(),
            redirect_uri: request.redirect_uri.clone(),
            code_challenge: request.code_challenge.clone(),
            sub: session.subject_id,
            session_version: subject.session_version,
            family_id,
            scope: request.scope.clone(),
            nonce: request.nonce.clone(),
            auth_time: session.auth_time,
            acr: session.acr.clone(),
            amr: session.amr.clone(),
            sid: Some(session.session_id.clone()),
            locale: request.locale.clone().unwrap_or(subject.locale),
            resource: request.resource.clone(),
            dpop_jkt: request.dpop_jkt.clone(),
        };
        issue(self, realm, &code, grant, now).await?;
        let event = record("oauth.authorize", AuditOutcome::Allow, "code_issued");
        audit(&mut tx, event).await?;
        tx.commit().await?;

        session.active_rp_clients.insert(client_id.to_owned());
        let issuer = self.issuer(realm);
        let mut answer = vec![("code", code.as_str())];
        answer.extend(request.state.as_deref().map(|state| ("state", state)));
        answer.push(("iss", &issuer));
        let location = RedirectUrl::new(&request.redirect_uri, &answer);
        Ok(AuthorizeStep::Redirect(location))
    }
}

/// Whether the subject agreed to give `client_id` at least `scopes` and has not withdrawn it.
async fn has_scope_consent(
    tx: &mut RealmTx,
    sub: Uuid,
    client_id: &str,
    scopes: &[String],
    now: OffsetDateTime,
) -> Result<bool, OAuthError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM consent_records \
         WHERE sub = $1 AND client_id = $2 AND consent_kind = 'third_party_oauth' \
           AND scopes @> $3 AND granted_at <= $4 AND (revoked_at IS NULL OR revoked_at > $4))",
    )
    .bind(sub)
    .bind(client_id)
    .bind(scopes)
    .bind(now)
    .fetch_one(&mut **tx)
    .await?)
}

async fn record_consent(
    tx: &mut RealmTx,
    sub: Uuid,
    client_id: &str,
    scopes: &[String],
    now: OffsetDateTime,
) -> Result<(), OAuthError> {
    sqlx::query(
        "INSERT INTO consent_records \
             (consent_id, realm_id, sub, client_id, country_code, consent_kind, version, \
              scopes, granted_at) \
         SELECT $1, realm_id, sub, $3, declared_country, 'third_party_oauth', $4, $5, $6 \
         FROM subjects WHERE sub = $2",
    )
    .bind(Uuid::now_v7())
    .bind(sub)
    .bind(client_id)
    .bind(CONSENT_VERSION)
    .bind(scopes)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
