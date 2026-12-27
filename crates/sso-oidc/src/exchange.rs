//! RFC 8693 token exchange (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`).
//!
//! A client that holds a user's access token (issued for its own audience) trades it for a
//! token for another API of the same realm. The new token can only be narrower:
//!
//! - same subject, same realm; a target audience on the client's `allowed_exchange_auds`
//!   list (named as `audience` or as `resource`, RFC 8707), which a target of another realm
//!   can never satisfy (`SEC-14`);
//! - scope within the subject token's scope, the target client's `allowed_scopes` and, when
//!   an actor is named, the actor's own scope. Asking for more is refused, never trimmed;
//! - an `actor_token` (the access token of a machine identity of this realm, issued for the
//!   target audience) adds that identity to the front of `act`. A token that already
//!   carries `act` can only be exchanged by naming the next actor. The chain is at most
//!   [`MAX_ACT_DEPTH`] deep, names nobody twice and never the subject;
//! - a token that carries `act` gets no sensitive scope (`scopes::is_sensitive_scope`);
//! - it lives no longer than the subject token, the actor token or the target's token
//!   lifetime, nor, with `act`, than [`DelegationLimits`](crate::DelegationLimits) allows,
//!   and no refresh token comes with it;
//! - a subject or actor token bound to a `DPoP` key needs a proof of that key.
//!
//! The subject's status and session version, the session's refresh token family and the
//! actor are checked under `FOR SHARE` in the transaction that also writes the audit event,
//! so a logout either waits for this exchange or has already refused it. The new token stays
//! tied to that session: logout and revocation end it too (`SEC-15`).

use std::collections::BTreeSet;

use serde_json::json;
use sso_crypto::CryptoError;
use sso_domain::{
    AccessDecision, Actor, ActorChain, ActorKind, AuthMethod, ExchangeError, Principal, RealmId,
    Scope, TokenExchangePolicy,
};
use sso_storage::{AuditOutcome, RealmTx, begin_realm_tx};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::client::{RegisteredClient, load_client, load_client_by_audience};
use crate::dpop_rar::{Confirmation, unproven_key};
use crate::error::{ErrorCode, OAuthError};
use crate::grant::{ACCESS_TOKEN_TYPE, TokenResponse};
use crate::mcp_oauth::{invalid_target, requested_audience};
use crate::params::Params;
use crate::scopes::is_sensitive_scope;
use crate::state::OidcState;
use crate::store::{
    ActiveSubject, Audit, access_token_is_live, audit, audit_acted, has_transfer_consent, lock_nhi,
    share_active_subject, share_live_family,
};
use crate::tokens::{
    AccessClaims, ActClaim, ActKind, GrantKind, MAX_ACT_DEPTH, TokenBinding, TokenUse, parse_scope,
    scope_string,
};

pub(crate) const TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// RFC 8693 §2.2.2: one answer for a subject or actor token that is unacceptable for any
/// reason (unverifiable, expired, of another realm or audience, or of an ended session).
fn invalid_token() -> OAuthError {
    OAuthError::invalid_request("the subject or actor token is not valid")
}

fn invalid_scope() -> OAuthError {
    OAuthError::new(
        ErrorCode::InvalidScope,
        "scope exceeds what the subject token allows for this audience",
    )
}

fn invalid_actor_chain() -> OAuthError {
    OAuthError::invalid_request("the act chain is not acceptable")
}

/// `value` must be the access token type, if it is there at all.
fn expect_access_token_type(value: Option<&str>) -> Result<(), OAuthError> {
    match value {
        None | Some(ACCESS_TOKEN_TYPE) => Ok(()),
        Some(_) => Err(OAuthError::invalid_request(
            "only the access_token token type is supported",
        )),
    }
}

const fn actor_kind(kind: ActKind) -> ActorKind {
    match kind {
        ActKind::AdminImpersonation => ActorKind::AdminImpersonation,
        ActKind::AiAgent => ActorKind::AiAgent,
        ActKind::Service => ActorKind::Service,
    }
}

const fn act_kind(kind: ActorKind) -> ActKind {
    match kind {
        ActorKind::AdminImpersonation => ActKind::AdminImpersonation,
        ActorKind::AiAgent => ActKind::AiAgent,
        ActorKind::Service => ActKind::Service,
    }
}

/// The `act` claim of a token as a chain. `Err` unless every actor belongs to `realm` and
/// the chain is one the domain accepts (not empty, not too deep, nobody twice).
fn chain_of(act: &ActClaim, realm: &str) -> Result<ActorChain, OAuthError> {
    let actors = act.actors(MAX_ACT_DEPTH).ok_or_else(invalid_actor_chain)?;
    if actors.iter().any(|actor| actor.realm != realm) {
        return Err(invalid_actor_chain());
    }
    ActorChain::new(
        actors
            .iter()
            .map(|actor| Actor {
                sub: actor.sub,
                kind: actor_kind(actor.kind),
            })
            .collect(),
    )
    .map_err(|_| invalid_actor_chain())
}

/// The chain as a nested `act` claim, current actor outermost.
fn act_claim(chain: &ActorChain, realm: &str) -> Option<ActClaim> {
    chain.actors().iter().rev().fold(None, |inner, actor| {
        Some(ActClaim {
            sub: actor.sub,
            kind: act_kind(actor.kind),
            realm: realm.to_owned(),
            act: inner.map(Box::new),
        })
    })
}

/// Why an exchange that got as far as two authentic tokens was refused, for the audit log.
struct Refusal {
    reason: &'static str,
    error: OAuthError,
}

impl Refusal {
    const fn new(reason: &'static str, error: OAuthError) -> Self {
        Self { reason, error }
    }
}

impl From<ExchangeError> for Refusal {
    fn from(error: ExchangeError) -> Self {
        match error {
            ExchangeError::CrossRealm => Self::new("cross_realm", invalid_target()),
            ExchangeError::InvalidTarget => Self::new("audience_not_allowed", invalid_target()),
            ExchangeError::SubjectAudienceMismatch => {
                Self::new("subject_audience_mismatch", invalid_token())
            }
            ExchangeError::InvalidScope { .. } => Self::new("scope_exceeded", invalid_scope()),
            ExchangeError::ActDepthExceeded => {
                Self::new("act_depth_exceeded", invalid_actor_chain())
            }
            ExchangeError::InvalidActorChain => {
                Self::new("act_chain_invalid", invalid_actor_chain())
            }
        }
    }
}

/// The verified actor token of the request.
struct ActingNhi {
    actor: Actor,
    scope: BTreeSet<Scope>,
    exp: i64,
}

/// The request parameters, as far as they can be checked on their own.
struct Form<'a> {
    client_id: &'a str,
    subject_token: &'a str,
    actor_token: Option<&'a str>,
    audience: &'a str,
    scope: Option<BTreeSet<Scope>>,
}

impl<'a> Form<'a> {
    fn parse(params: &'a Params, allow_loopback: bool) -> Result<Self, OAuthError> {
        let client_id = params.require("client_id")?;
        let subject_token = params.require("subject_token")?;
        expect_access_token_type(Some(params.require("subject_token_type")?))?;
        expect_access_token_type(params.get("requested_token_type"))?;
        let actor_token = match (params.get("actor_token"), params.get("actor_token_type")) {
            (Some(token), Some(token_type)) => {
                expect_access_token_type(Some(token_type))?;
                Some(token)
            }
            (None, None) => None,
            // RFC 8693 §2.1: the type is required with the token and forbidden without it.
            _ => {
                return Err(OAuthError::invalid_request(
                    "actor_token and actor_token_type go together",
                ));
            }
        };
        let scope = match params.get("scope") {
            None => None,
            Some(scope) => Some(
                parse_scope(scope)
                    .filter(|scope| !scope.is_empty())
                    .ok_or_else(invalid_scope)?,
            ),
        };
        Ok(Self {
            client_id,
            subject_token,
            actor_token,
            audience: requested_audience(params, allow_loopback)?,
            scope,
        })
    }
}

pub(crate) async fn exchange(
    state: &OidcState,
    realm: &str,
    params: &Params,
    proven: Option<String>,
    now: OffsetDateTime,
) -> Result<TokenResponse, OAuthError> {
    let form = Form::parse(params, state.inner().allow_loopback_resources)?;
    let realm_id = RealmId::new(realm).map_err(|_| OAuthError::unknown_realm())?;

    let mut tx = begin_realm_tx(state.pool(), realm).await?;
    let source = load_client(&mut tx, form.client_id)
        .await?
        .ok_or(OAuthError::invalid_client())?;
    // Row-level security shows this realm's clients only: an audience of another realm is
    // as unknown as one that does not exist.
    let target = load_client_by_audience(&mut tx, form.audience)
        .await?
        .ok_or_else(invalid_target)?;

    // The subject token must have been issued by this realm for the exchanging client's own
    // API, and stand for a user session: its own, or one it was exchanged from.
    // Impersonation and machine tokens are not exchangeable.
    let subject = state
        .verify_access_token(realm, source.audience.as_str(), form.subject_token, now)
        .map_err(|_| invalid_token())?;
    require_bound_key(&subject, proven.as_deref())?;
    let Some(
        TokenBinding::Session {
            family_id,
            session_version,
            ..
        }
        | TokenBinding::Exchange {
            family_id,
            session_version,
            ..
        },
    ) = subject.binding()
    else {
        return Err(invalid_token());
    };
    let person = share_active_subject(&mut tx, subject.sub)
        .await?
        .filter(|person| person.session_version == session_version)
        .ok_or_else(invalid_token)?;
    if !share_live_family(&mut tx, family_id, subject.sub, now).await? {
        return Err(invalid_token());
    }
    if !access_token_is_live(&mut tx, &subject, now).await? {
        // What the check revoked (`SEC-19`) is committed before the refusal is given.
        tx.commit().await?;
        return Err(invalid_token());
    }

    // The actor: a machine identity of this realm, holding a token for the target API.
    let acting = match form.actor_token {
        None => None,
        Some(token) => {
            let acting = verify_actor(state, realm, &mut tx, &target, token, now);
            let Some((acting, claims)) = acting.await? else {
                tx.commit().await?;
                return Err(invalid_token());
            };
            require_bound_key(&claims, proven.as_deref())?;
            Some(acting)
        }
    };

    let mut decision = decide(&Request {
        realm: &realm_id,
        source: &source,
        target: &target,
        subject: &subject,
        acting: acting.as_ref(),
        requested: form.scope.as_ref(),
    });
    if let Ok(granted) = &decision
        && (granted.act.as_ref()).is_some_and(|chain| !state.inner().delegation.admits(chain))
    {
        decision = Err(ExchangeError::ActDepthExceeded.into());
    }
    if decision.is_ok() {
        // An exchange must not get a user into an app their region is shut out of.
        if !region_admits(&mut tx, &target, &person, subject.sub, now).await? {
            decision = Err(Refusal::new("region_policy", region_refused()));
        }
    }
    let granted = match decision {
        Ok(granted) => granted,
        Err(refusal) => {
            let actor = acting.as_ref().map(|acting| acting.actor.sub);
            return Err(refuse(tx, &source, &subject, &target, actor, refusal).await);
        }
    };

    let (limits, delegated) = (&state.inner().delegation, granted.act.is_some());
    let inputs = [subject.exp].into_iter().chain(acting.map(|a| a.exp));
    let expires_at = limits.expires_at(now, target.access_ttl_secs, delegated, inputs);
    let lifetime = Lifetime {
        issued_at: now.unix_timestamp(),
        expires_at: expires_at.ok_or_else(invalid_token)?,
    };
    let session = (family_id, session_version);
    let cnf = proven.map(|jkt| Confirmation { jkt });
    issue(state, tx, &source, &granted, session, lifetime, cnf).await
}

/// A token bound to a key is exchanged only by whoever proves that key in this request:
/// otherwise a stolen one, useless by itself, could be traded for one that is not bound.
fn require_bound_key(claims: &AccessClaims, proven: Option<&str>) -> Result<(), OAuthError> {
    match &claims.cnf {
        Some(cnf) if proven != Some(cnf.jkt.as_str()) => Err(unproven_key()),
        _ => Ok(()),
    }
}

pub(crate) fn region_refused() -> OAuthError {
    OAuthError::new(
        ErrorCode::AccessDenied,
        "the target is not available in the subject's region",
    )
}

/// Whether the region policy of the API `target` lets `person` (`sub`) in.
pub(crate) async fn region_admits(
    tx: &mut RealmTx,
    target: &RegisteredClient,
    person: &ActiveSubject,
    sub: Uuid,
    now: OffsetDateTime,
) -> Result<bool, OAuthError> {
    let policy = &target.region_policy;
    let mut access = policy.evaluate_access(&person.home_region, None, false);
    if access == AccessDecision::RequireTransferConsent {
        let consented = has_transfer_consent(tx, sub, target.client_id.as_str(), now).await?;
        access = policy.evaluate_access(&person.home_region, None, consented);
    }
    Ok(access == AccessDecision::Allow)
}

#[derive(Clone, Copy)]
struct Lifetime {
    issued_at: i64,
    expires_at: i64,
}

/// Signs the token for `granted`, audits the exchange and commits.
async fn issue(
    state: &OidcState,
    mut tx: RealmTx,
    source: &RegisteredClient,
    granted: &Principal,
    (family_id, session_version): (Uuid, i64),
    lifetime: Lifetime,
    cnf: Option<Confirmation>,
) -> Result<TokenResponse, OAuthError> {
    let realm = granted.realm.as_str();
    let jti = Uuid::now_v7();
    let claims = AccessClaims {
        iss: state.issuer(realm),
        sub: granted.sub,
        aud: granted.aud.as_str().to_owned(),
        exp: lifetime.expires_at,
        iat: lifetime.issued_at,
        nbf: lifetime.issued_at,
        jti,
        client_id: source.client_id.as_str().to_owned(),
        scope: scope_string(&granted.scopes),
        sv: Some(session_version),
        fid: Some(family_id),
        token_use: TokenUse::Access,
        gty: GrantKind::TokenExchange,
        act: granted
            .act
            .as_ref()
            .and_then(|chain| act_claim(chain, realm)),
        imp_ro: false,
        imp_id: None,
        nhi_kind: None,
        cnf,
    };
    let access_token = state.sign(realm, &claims)?;

    let event = Audit {
        event_type: "exchange.issued",
        outcome: AuditOutcome::Allow,
        sub: Some(granted.sub),
        auth_method: "token_exchange",
        ip_country: None,
        metadata: json!({
            "client_id": source.client_id.as_str(),
            "audience": granted.aud.as_str(),
            "scopes": granted.scopes.iter().map(Scope::as_str).collect::<Vec<_>>(),
            "act": actor_subs(granted.act.as_ref()),
            "family_id": family_id,
            "jti": jti,
        }),
    };
    match granted.act.as_ref().map(ActorChain::current) {
        Some(actor) => audit_acted(&mut tx, event, actor.sub).await?,
        None => audit(&mut tx, event).await?,
    }
    tx.commit().await?;
    Ok(TokenResponse::access_only(
        access_token,
        Some(ACCESS_TOKEN_TYPE),
        lifetime.expires_at - lifetime.issued_at,
        &granted.scopes,
        claims.cnf.is_some(),
    ))
}

fn actor_subs(chain: Option<&ActorChain>) -> Vec<Uuid> {
    chain.map_or_else(Vec::new, |chain| {
        chain.actors().iter().map(|actor| actor.sub).collect()
    })
}

/// Verifies `token` as the access token of a machine identity of this realm issued for the
/// target API, and locks the identity `FOR SHARE` while it is still usable.
///
/// `None` for a genuine token whose identity is not usable. If it is an orphan it was
/// revoked in `tx` on the way (`SEC-19`), so the caller commits `tx` before it refuses.
async fn verify_actor(
    state: &OidcState,
    realm: &str,
    tx: &mut RealmTx,
    target: &RegisteredClient,
    token: &str,
    now: OffsetDateTime,
) -> Result<Option<(ActingNhi, AccessClaims)>, OAuthError> {
    let claims = match state.verify_access_token(realm, target.audience.as_str(), token, now) {
        Ok(claims) => claims,
        Err(CryptoError::InvalidAudience) => return Err(invalid_target()),
        Err(_) => return Err(invalid_token()),
    };
    let (Some(TokenBinding::Nhi), Some(kind)) = (claims.binding(), claims.nhi_kind) else {
        return Err(invalid_token());
    };
    let usable = lock_nhi(tx, claims.sub)
        .await?
        .is_some_and(|nhi| nhi.usable() && nhi.kind == kind);
    if !usable || !access_token_is_live(tx, &claims, now).await? {
        return Ok(None);
    }
    let acting = ActingNhi {
        actor: Actor {
            sub: claims.sub,
            kind: actor_kind(kind.act_kind()),
        },
        scope: parse_scope(&claims.scope).ok_or_else(invalid_token)?,
        exp: claims.exp,
    };
    Ok(Some((acting, claims)))
}

/// Everything the decision depends on, already authenticated.
struct Request<'a> {
    realm: &'a RealmId,
    source: &'a RegisteredClient,
    target: &'a RegisteredClient,
    subject: &'a AccessClaims,
    acting: Option<&'a ActingNhi>,
    requested: Option<&'a BTreeSet<Scope>>,
}

/// Decides the exchange. Pure: no clock, no database.
fn decide(request: &Request<'_>) -> Result<Principal, Refusal> {
    let Request {
        realm,
        source,
        target,
        subject,
        acting,
        requested,
    } = request;
    let malformed = || Refusal::new("subject_token_malformed", invalid_token());
    let held = parse_scope(&subject.scope).ok_or_else(malformed)?;
    let act = match &subject.act {
        None => None,
        Some(act) => Some(
            chain_of(act, realm.as_str())
                .map_err(|error| Refusal::new("act_chain_invalid", error))?,
        ),
    };
    // Whoever holds a delegated token is acting for the subject: it has to say who it is.
    if act.is_some() && acting.is_none() {
        return Err(Refusal::new(
            "actor_token_required",
            OAuthError::invalid_request("a delegated token is exchanged with an actor_token"),
        ));
    }
    let delegated = act.is_some() || acting.is_some();

    // The most this exchange may grant.
    let ceiling: BTreeSet<Scope> = held
        .intersection(&target.allowed_scopes)
        .filter(|scope| acting.is_none_or(|acting| acting.scope.contains(*scope)))
        .filter(|scope| !(delegated && is_sensitive_scope(scope)))
        .cloned()
        .collect();
    let scope = match requested {
        // Asked for by name: all of it must be grantable, nothing is quietly dropped.
        Some(requested) if requested.is_subset(&ceiling) => (*requested).clone(),
        Some(requested) => {
            let reason = if delegated && requested.iter().any(is_sensitive_scope) {
                "sensitive_scope_under_delegation"
            } else {
                "scope_exceeded"
            };
            return Err(Refusal::new(reason, invalid_scope()));
        }
        None if ceiling.is_empty() => return Err(Refusal::new("no_scope", invalid_scope())),
        None => ceiling,
    };

    let principal = Principal {
        sub: subject.sub,
        act,
        realm: (*realm).clone(),
        tenant_id: None,
        aud: source.audience.clone(),
        scopes: held,
        auth_method: AuthMethod::OidcJwt,
        imp_ro: subject.imp_ro,
    };
    let granted = TokenExchangePolicy::validate_exchange(
        &source.to_domain(realm),
        &principal,
        &target.to_domain(realm),
        &scope,
        acting.map(|acting| acting.actor),
    )?;
    if granted
        .act
        .as_ref()
        .is_some_and(|chain| chain.depth() > MAX_ACT_DEPTH)
    {
        return Err(ExchangeError::ActDepthExceeded.into());
    }
    Ok(granted)
}

/// Audits the refusal, commits, and hands back the error to answer with.
async fn refuse(
    mut tx: RealmTx,
    source: &RegisteredClient,
    subject: &AccessClaims,
    target: &RegisteredClient,
    actor: Option<Uuid>,
    refusal: Refusal,
) -> OAuthError {
    let event = Audit {
        event_type: "exchange.denied",
        outcome: AuditOutcome::Deny,
        sub: Some(subject.sub),
        auth_method: "token_exchange",
        ip_country: None,
        metadata: json!({
            "client_id": source.client_id.as_str(),
            "audience": target.audience.as_str(),
            "reason": refusal.reason,
        }),
    };
    let audited = match actor {
        Some(actor) => audit_acted(&mut tx, event, actor).await,
        None => audit(&mut tx, event).await,
    };
    let committed = match audited {
        Ok(()) => tx.commit().await.map_err(OAuthError::from),
        Err(error) => Err(error),
    };
    // A refusal that could not be recorded is still a refusal.
    committed.map_or_else(|error| error, |()| refusal.error)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use sso_domain::{
        Actor, ActorKind, Audience, ClientId, ClientTier, CrossRegionAccess, RealmId, RegionPolicy,
        Scope,
    };
    use uuid::Uuid;

    use super::{ActingNhi, Request, act_claim, chain_of, decide};
    use crate::client::RegisteredClient;
    use crate::error::ErrorCode;
    use crate::tokens::{AccessClaims, ActClaim, ActKind, GrantKind, TokenUse};

    const SUBJECT: u128 = 1;

    fn scopes(list: &[&str]) -> BTreeSet<Scope> {
        list.iter()
            .map(|scope| Scope::new(*scope).unwrap())
            .collect()
    }

    fn client(id: &str, allowed_scopes: &[&str], exchange_auds: &[&str]) -> RegisteredClient {
        RegisteredClient {
            client_id: ClientId::new(id).unwrap(),
            tier: ClientTier::FirstParty,
            audience: Audience::new(format!("api:{id}")).unwrap(),
            redirect_uris: Vec::new(),
            allowed_scopes: scopes(allowed_scopes),
            region_policy: RegionPolicy {
                supported_regions: BTreeSet::new(),
                allowed_countries: BTreeSet::new(),
                cross_region_access: CrossRegionAccess::Deny,
            },
            access_ttl_secs: 300,
            allowed_exchange_auds: exchange_auds
                .iter()
                .map(|audience| Audience::new(*audience).unwrap())
                .collect(),
            auth_methods: Vec::new(),
        }
    }

    const ALL: [&str; 5] = [
        "orders:read",
        "orders:write",
        "payout:execute",
        "admin:users",
        "passkey:register",
    ];

    fn superapp() -> RegisteredClient {
        client("superapp", &ALL, &["api:settlement"])
    }

    fn settlement() -> RegisteredClient {
        client("settlement", &ALL, &[])
    }

    fn subject(scope: &str, act: Option<ActClaim>) -> AccessClaims {
        AccessClaims {
            iss: "https://auth.example.com/realms/ecosystem".to_owned(),
            sub: Uuid::from_u128(SUBJECT),
            aud: "api:superapp".to_owned(),
            exp: 2,
            iat: 1,
            nbf: 1,
            jti: Uuid::from_u128(99),
            client_id: "superapp".to_owned(),
            scope: scope.to_owned(),
            sv: Some(1),
            fid: Some(Uuid::from_u128(50)),
            token_use: TokenUse::Access,
            gty: if act.is_some() {
                GrantKind::TokenExchange
            } else {
                GrantKind::Session
            },
            act,
            imp_ro: false,
            imp_id: None,
            nhi_kind: None,
            cnf: None,
        }
    }

    fn agent(n: u128, scope: &[&str]) -> ActingNhi {
        ActingNhi {
            actor: Actor {
                sub: Uuid::from_u128(n),
                kind: ActorKind::AiAgent,
            },
            scope: scopes(scope),
            exp: 2,
        }
    }

    /// Actors `subs`, current first, all of `realm`.
    fn chain(subs: &[u128], realm: &str) -> Option<ActClaim> {
        subs.iter().rev().fold(None, |inner, sub| {
            Some(ActClaim {
                sub: Uuid::from_u128(*sub),
                kind: ActKind::AiAgent,
                realm: realm.to_owned(),
                act: inner.map(Box::new),
            })
        })
    }

    /// The granted scopes and actors (outermost first), or the refusal's reason and code.
    type Outcome = Result<(BTreeSet<Scope>, Vec<u128>), (&'static str, ErrorCode)>;

    struct Case<'a> {
        subject: AccessClaims,
        acting: Option<ActingNhi>,
        requested: Option<&'a [&'a str]>,
        target: RegisteredClient,
    }

    impl Case<'_> {
        fn run(&self) -> Outcome {
            let realm = RealmId::new("ecosystem").unwrap();
            let source = superapp();
            let requested = self.requested.map(scopes);
            decide(&Request {
                realm: &realm,
                source: &source,
                target: &self.target,
                subject: &self.subject,
                acting: self.acting.as_ref(),
                requested: requested.as_ref(),
            })
            .map(|granted| {
                assert_eq!(granted.sub, Uuid::from_u128(SUBJECT));
                assert_eq!(granted.aud, self.target.audience);
                let actors = granted.act.map_or_else(Vec::new, |chain| {
                    chain
                        .actors()
                        .iter()
                        .map(|actor| actor.sub.as_u128())
                        .collect()
                });
                (granted.scopes, actors)
            })
            .map_err(|refusal| (refusal.reason, refusal.error.code))
        }
    }

    fn case<'a>(scope: &str, requested: Option<&'a [&'a str]>) -> Case<'a> {
        Case {
            subject: subject(scope, None),
            acting: None,
            requested,
            target: settlement(),
        }
    }

    #[test]
    fn a_narrower_scope_is_granted_and_the_default_is_the_whole_ceiling() {
        let held = "orders:read orders:write payout:execute";
        assert_eq!(
            case(held, Some(&["orders:read"])).run(),
            Ok((scopes(&["orders:read"]), vec![]))
        );
        // Without an actor nothing is delegated: the user's own sensitive scope may move.
        assert_eq!(
            case(held, None).run(),
            Ok((
                scopes(&["orders:read", "orders:write", "payout:execute"]),
                vec![]
            ))
        );
        // The target's registration caps it too.
        let narrow_target = Case {
            target: client("settlement", &["orders:read"], &[]),
            ..case(held, None)
        };
        assert_eq!(narrow_target.run(), Ok((scopes(&["orders:read"]), vec![])));
    }

    /// `SEC-14`: asking for more than the subject token holds, or than the target allows,
    /// is refused outright, even when part of the request would have been fine.
    #[test]
    fn a_wider_scope_is_refused_not_trimmed() {
        let refused = Err(("scope_exceeded", ErrorCode::InvalidScope));
        for requested in [
            &["orders:write"][..],
            &["orders:read", "orders:write"],
            &["orders:read", "admin:users"],
            &["openid"],
        ] {
            assert_eq!(
                case("orders:read", Some(requested)).run(),
                refused,
                "{requested:?}"
            );
        }
        let narrow_target = Case {
            target: client("settlement", &["orders:read"], &[]),
            ..case("orders:read orders:write", Some(&["orders:write"]))
        };
        assert_eq!(narrow_target.run(), refused);
        // Nothing in common with the target: there is nothing to grant.
        let disjoint = Case {
            target: client("settlement", &["ledger:read"], &[]),
            ..case("orders:read", None)
        };
        assert_eq!(disjoint.run(), Err(("no_scope", ErrorCode::InvalidScope)));
    }

    #[test]
    fn a_target_off_the_allow_list_is_refused() {
        let unlisted = Case {
            target: client("shipping", &ALL, &[]),
            ..case("orders:read", Some(&["orders:read"]))
        };
        assert_eq!(
            unlisted.run(),
            Err(("audience_not_allowed", ErrorCode::InvalidTarget))
        );
    }

    #[test]
    fn an_actor_is_recorded_and_caps_the_scope_with_its_own() {
        let held = "orders:read orders:write";
        let delegated = Case {
            acting: Some(agent(7, &["orders:read", "ledger:read"])),
            ..case(held, None)
        };
        assert_eq!(delegated.run(), Ok((scopes(&["orders:read"]), vec![7])));
        // What the agent itself may not do, it may not do for the user either.
        let beyond_the_agent = Case {
            acting: Some(agent(7, &["orders:read"])),
            ..case(held, Some(&["orders:write"]))
        };
        assert_eq!(
            beyond_the_agent.run(),
            Err(("scope_exceeded", ErrorCode::InvalidScope))
        );
    }

    /// `SEC-10` / `SEC-20`: a token that carries `act` never gets a sensitive scope, however
    /// much the user and the agent both hold.
    #[test]
    fn sensitive_scopes_are_never_delegated() {
        let held = "orders:read payout:execute admin:users passkey:register";
        let everything = ALL;
        for sensitive in ["payout:execute", "admin:users", "passkey:register"] {
            let asked = [sensitive];
            let delegated = Case {
                acting: Some(agent(7, &everything)),
                ..case(held, Some(&asked))
            };
            assert_eq!(
                delegated.run(),
                Err(("sensitive_scope_under_delegation", ErrorCode::InvalidScope)),
                "{sensitive}"
            );
        }
        // By default they are simply not part of what a delegate can get.
        let defaulted = Case {
            acting: Some(agent(7, &everything)),
            ..case(held, None)
        };
        assert_eq!(defaulted.run(), Ok((scopes(&["orders:read"]), vec![7])));
        // The same holds when the delegation happened in an earlier hop.
        let inherited = Case {
            subject: subject(held, chain(&[5], "ecosystem")),
            acting: Some(agent(7, &everything)),
            ..case(held, Some(&["payout:execute"]))
        };
        assert_eq!(
            inherited.run(),
            Err(("sensitive_scope_under_delegation", ErrorCode::InvalidScope))
        );
    }

    #[test]
    fn the_act_chain_grows_at_the_front_up_to_three_deep() {
        let two = Case {
            subject: subject("orders:read", chain(&[5], "ecosystem")),
            acting: Some(agent(6, &["orders:read"])),
            ..case("orders:read", None)
        };
        assert_eq!(two.run(), Ok((scopes(&["orders:read"]), vec![6, 5])));
        let three = Case {
            subject: subject("orders:read", chain(&[6, 5], "ecosystem")),
            acting: Some(agent(7, &["orders:read"])),
            ..case("orders:read", None)
        };
        assert_eq!(three.run(), Ok((scopes(&["orders:read"]), vec![7, 6, 5])));
        let four = Case {
            subject: subject("orders:read", chain(&[7, 6, 5], "ecosystem")),
            acting: Some(agent(8, &["orders:read"])),
            ..case("orders:read", None)
        };
        assert_eq!(
            four.run(),
            Err(("act_depth_exceeded", ErrorCode::InvalidRequest))
        );
        // A subject token that arrives deeper than this provider ever issues.
        let too_deep = Case {
            subject: subject("orders:read", chain(&[8, 7, 6, 5], "ecosystem")),
            acting: Some(agent(9, &["orders:read"])),
            ..case("orders:read", None)
        };
        assert_eq!(
            too_deep.run(),
            Err(("act_chain_invalid", ErrorCode::InvalidRequest))
        );
    }

    #[test]
    fn cycles_self_reference_and_foreign_actors_are_refused() {
        let refused = Err(("act_chain_invalid", ErrorCode::InvalidRequest));
        // The actor is already in the chain, at either end.
        for repeated in [5, 6] {
            let cyclic = Case {
                subject: subject("orders:read", chain(&[6, 5], "ecosystem")),
                acting: Some(agent(repeated, &["orders:read"])),
                ..case("orders:read", None)
            };
            assert_eq!(cyclic.run(), refused, "{repeated}");
        }
        // The subject acting for itself, directly or by way of an existing chain.
        let own = Case {
            acting: Some(agent(SUBJECT, &["orders:read"])),
            ..case("orders:read", None)
        };
        assert_eq!(own.run(), refused);
        let own_nested = Case {
            subject: subject("orders:read", chain(&[5, SUBJECT], "ecosystem")),
            acting: Some(agent(6, &["orders:read"])),
            ..case("orders:read", None)
        };
        assert_eq!(own_nested.run(), refused);
        // The same actor twice in the token that is presented.
        let repeated = Case {
            subject: subject("orders:read", chain(&[5, 5], "ecosystem")),
            acting: Some(agent(6, &["orders:read"])),
            ..case("orders:read", None)
        };
        assert_eq!(repeated.run(), refused);
        // An actor of another realm.
        let foreign = Case {
            subject: subject("orders:read", chain(&[5], "admin")),
            acting: Some(agent(6, &["orders:read"])),
            ..case("orders:read", None)
        };
        assert_eq!(foreign.run(), refused);
    }

    #[test]
    fn a_delegated_token_is_only_exchanged_by_a_named_actor() {
        let anonymous = Case {
            subject: subject("orders:read", chain(&[5], "ecosystem")),
            ..case("orders:read", None)
        };
        assert_eq!(
            anonymous.run(),
            Err(("actor_token_required", ErrorCode::InvalidRequest))
        );
    }

    #[test]
    fn act_claims_and_chains_convert_both_ways() {
        let claim = chain(&[7, 6, 5], "ecosystem").unwrap();
        let actors = chain_of(&claim, "ecosystem").unwrap();
        assert_eq!(actors.current().sub, Uuid::from_u128(7));
        assert_eq!(act_claim(&actors, "ecosystem"), Some(claim.clone()));
        assert!(chain_of(&claim, "admin").is_err());
    }
}
