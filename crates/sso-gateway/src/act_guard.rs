//! Pre-emptive block of sensitive and out-of-scope actions under delegation (`SEC-20`).
//!
//! The guard only removes delegated callers from requests they must not make: sensitive
//! actions, and actions the token's `scope` does not name. It never grants anything: a
//! request it lets through still has to be authorised by the PDP. It does not depend on one
//! either: a gateway with no PDP behind it still keeps a delegate inside its scope.

use std::fmt;
use std::sync::Arc;

use axum::http::{HeaderName, Method, StatusCode};
use sso_crypto::hash::sha256;
use sso_domain::{
    ActorChain, ActorKind, AuditOutcome, AuditRecord, Permission, Principal, RealmId, TenantId,
    is_sensitive_action,
};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::BoxFuture;
use crate::audit::{AuditSink, Clock, emit, metadata, system_clock};

/// Header carrying a human-in-the-loop approval token for one sensitive AI agent action.
pub const HITL_APPROVAL_HEADER: HeaderName = HeaderName::from_static("x-hitl-approval");

/// What a route does and to what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteAction {
    pub action: Permission,
    /// The thing acted on, as the route identifies it (e.g. `payouts/po-42`). Part of what a
    /// HITL approval is bound to; empty for routes that act on no single resource.
    pub resource_id: String,
}

/// Maps a request to the action it performs, e.g. `POST /payouts/po-42` to `payout:execute`.
///
/// This is the route table of the protected API. A delegated caller is refused on every
/// route it does not declare, reads included, so return `None` only for unknown routes.
pub trait ActionResolver: Send + Sync {
    fn resolve(&self, method: &Method, path: &str) -> Option<RouteAction>;
}

impl<F> ActionResolver for F
where
    F: Fn(&Method, &str) -> Option<RouteAction> + Send + Sync,
{
    fn resolve(&self, method: &Method, path: &str) -> Option<RouteAction> {
        self(method, path)
    }
}

/// Segments that make an action sensitive wherever they appear: anything that touches how the
/// user proves who they are.
const AUTHENTICATOR_SEGMENTS: [&str; 6] = [
    "webauthn",
    "mfa",
    "totp",
    "recovery",
    "authenticator",
    "authenticators",
];
/// Credential nouns; only an explicit read of them is harmless.
const CREDENTIAL_SEGMENTS: [&str; 4] = ["passkey", "passkeys", "credential", "credentials"];
const READ_VERBS: [&str; 3] = ["read", "list", "get"];

/// Classifies `action` as one a delegated caller must never perform.
///
/// Everything [`sso_domain::is_sensitive_action`] names, plus, at any position so an app
/// prefix cannot hide it: every `webauthn`, `mfa`, `totp`, `recovery` or `authenticator`
/// action, and every `passkey` or `credential` action that does not end in `read`, `list` or
/// `get` (so registering, enrolling, adding, replacing, rotating and recovering a passkey are
/// all sensitive, and so is any verb this list has never heard of).
#[must_use]
pub fn is_sensitive_for_delegates(action: &Permission) -> bool {
    if is_sensitive_action(action) {
        return true;
    }
    let mut touches_credential = false;
    let mut last = "";
    for segment in action.as_str().split(':') {
        if AUTHENTICATOR_SEGMENTS.contains(&segment) {
            return true;
        }
        touches_credential |= CREDENTIAL_SEGMENTS.contains(&segment);
        last = segment;
    }
    touches_credential && !READ_VERBS.contains(&last)
}

/// What a HITL approval binds a request by. See [`request_sha256`].
#[derive(Clone, Copy)]
pub struct DigestedRequest<'a> {
    pub method: &'a Method,
    pub path: &'a str,
    /// The query string exactly as sent, without the `?`. Absent and empty are the same.
    pub query: Option<&'a str>,
    /// The request's single `Content-Type` value, if it has one.
    pub content_type: Option<&'a str>,
    pub body: &'a [u8],
}

/// Only for unquoted values, where every semicolon separates parameters.
fn normalize_unquoted_content_type(value: &str) -> String {
    let mut parts = value.split(';').map(|part| part.trim_matches([' ', '\t']));
    let mut normalized = parts.next().unwrap_or_default().to_ascii_lowercase();
    for parameter in parts {
        normalized.push(';');
        normalized.push_str(parameter);
    }
    normalized
}

/// The digest a HITL approval binds a request by: SHA-256 over a domain tag followed by the
/// method, path, query, `Content-Type` and body, each prefixed with its length as a big-endian
/// `u64`. A byte before the `Content-Type` field distinguishes absent (0), normalised unquoted
/// (1) and verbatim quoted (2) values.
///
/// The body is only bound as bytes. That is sound because [`crate::guard_act`] refuses, on a
/// request carrying an approval, every header that would change what those bytes mean:
/// `Content-Encoding`, `Transfer-Encoding`, a repeated `Content-Type` and method overrides.
#[must_use]
pub fn request_sha256(request: &DigestedRequest<'_>) -> [u8; 32] {
    fn field(bytes: &mut Vec<u8>, value: &[u8]) {
        bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
        bytes.extend_from_slice(value);
    }
    // A quoted semicolon or space may be data. A distinct tag also excludes old approvals
    // issued when whitespace inside a quoted parameter could be lost.
    let (kind, content_type) = match request.content_type {
        None => (0, String::new()),
        Some(value) if value.contains('"') => (2, value.to_owned()),
        Some(value) => (1, normalize_unquoted_content_type(value)),
    };
    let mut bytes = b"rustsso.hitl.request.v1".to_vec();
    field(&mut bytes, request.method.as_str().as_bytes());
    field(&mut bytes, request.path.as_bytes());
    field(&mut bytes, request.query.unwrap_or_default().as_bytes());
    bytes.push(kind);
    field(&mut bytes, content_type.as_bytes());
    field(&mut bytes, request.body);
    sha256(&bytes)
}

/// The `X-Hitl-Approval` header of a request, as the guard sees it.
///
/// `Debug` never prints the token.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PresentedApproval<'a> {
    Absent,
    /// Sent empty, with whitespace, or more than once.
    Malformed,
    /// The request cannot be pinned down for an approval: its body is encoded, chunked, too
    /// large or of ambiguous type, or a header asks the upstream to treat it as another
    /// method.
    Unbindable,
    Token {
        /// Credential material: never log or store it.
        token: &'a str,
        /// [`request_sha256`] of the request exactly as it will reach the upstream.
        request_sha256: &'a [u8; 32],
    },
}

impl fmt::Debug for PresentedApproval<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Absent => "Absent",
            Self::Malformed => "Malformed",
            Self::Unbindable => "Unbindable",
            Self::Token { .. } => "Token([REDACTED])",
        })
    }
}

/// The request the guard is deciding on. `Debug` never prints the approval token.
#[derive(Clone, Copy)]
pub struct GuardedRequest<'a> {
    pub method: &'a Method,
    pub path: &'a str,
    pub approval: PresentedApproval<'a>,
}

impl fmt::Debug for GuardedRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardedRequest")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("approval", &self.approval)
            .finish()
    }
}

/// Everything an approval must have been given for. A verifier accepts a token only if the
/// approved request matches every field.
///
/// Holds no token, and `Debug` prints the identifying fields only.
#[derive(Clone, Copy)]
pub struct HitlApprovalContext<'a> {
    pub realm_id: &'a RealmId,
    pub tenant_id: Option<TenantId>,
    /// The subject the action is performed for.
    pub sub: Uuid,
    /// Who is acting, current actor first.
    pub actor_chain: &'a ActorChain,
    pub action: &'a Permission,
    pub resource_id: &'a str,
    /// [`request_sha256`] of the request: method, target, content type and body.
    pub request_sha256: &'a [u8; 32],
    pub now: OffsetDateTime,
}

impl fmt::Debug for HitlApprovalContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HitlApprovalContext")
            .field("realm_id", &self.realm_id)
            .field("tenant_id", &self.tenant_id)
            .field("sub", &self.sub)
            .field("actor_chain", &self.actor_chain)
            .field("action", &self.action)
            .field("resource_id", &self.resource_id)
            .finish_non_exhaustive()
    }
}

/// A human approval that covered exactly the request being made, now spent.
///
/// Holds the request id only, never the token that was redeemed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HitlApproval {
    /// `hitl_approval_requests.request_id`, recorded in the audit event.
    pub request_id: Uuid,
}

impl fmt::Debug for HitlApproval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HitlApproval")
            .field("request_id", &self.request_id)
            .finish()
    }
}

/// Redeems pre-approved HITL tokens. `token` is credential material: never log or store it.
///
/// `consume` must, atomically:
/// 1. find the live, approved, unexpired request `token` stands for;
/// 2. confirm it was approved for exactly this `context` — same realm, tenant, subject, actor
///    chain, action, resource and request digest;
/// 3. mark it executed, so the same token never succeeds again.
///
/// It returns `Some` only when all three happened, and `None` for anything else, including a
/// failed lookup, a mismatch in any single field and a token that was already consumed. A
/// consumed approval stays consumed even if the request later fails.
pub trait HitlApprovalVerifier: Send + Sync {
    fn consume<'a>(
        &'a self,
        token: &'a str,
        context: &'a HitlApprovalContext<'a>,
    ) -> BoxFuture<'a, Option<HitlApproval>>;
}

/// Why the guard stopped a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ActDenied {
    #[error("sensitive actions cannot be performed on someone's behalf")]
    ActorPresent,
    #[error("read-only impersonation cannot write or perform sensitive actions")]
    ReadOnlyImpersonation,
    #[error("delegated callers cannot use a route with no declared action")]
    UndeclaredRoute,
    #[error("the action is outside the scope delegated to the caller")]
    OutsideDelegatedScope,
    #[error("approval header is empty, repeated or malformed")]
    MalformedApproval,
    #[error("request cannot be bound to an approval")]
    UnbindableRequest,
    #[error("audit log is unavailable")]
    AuditUnavailable,
}

impl ActDenied {
    #[must_use]
    pub fn status(self) -> StatusCode {
        match self {
            Self::MalformedApproval | Self::UnbindableRequest => StatusCode::BAD_REQUEST,
            Self::AuditUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::FORBIDDEN,
        }
    }
}

/// Stops delegated callers before a sensitive or out-of-scope request reaches the upstream.
pub struct ActGuard {
    actions: Arc<dyn ActionResolver>,
    hitl: Option<Arc<dyn HitlApprovalVerifier>>,
    audit: Arc<dyn AuditSink>,
    clock: Clock,
}

impl ActGuard {
    /// A guard with no HITL verifier: every sensitive action under delegation is refused.
    #[must_use]
    pub fn new(actions: Arc<dyn ActionResolver>, audit: Arc<dyn AuditSink>) -> Self {
        Self {
            actions,
            hitl: None,
            audit,
            clock: system_clock(),
        }
    }

    /// Lets an AI agent through on a sensitive action when `verifier` redeems the approval
    /// token sent in [`HITL_APPROVAL_HEADER`]. Admin impersonation and `imp_ro` never qualify.
    #[must_use]
    pub fn with_hitl_verifier(mut self, verifier: Arc<dyn HitlApprovalVerifier>) -> Self {
        self.hitl = Some(verifier);
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Decides whether `principal` may send `request` upstream.
    ///
    /// A malformed approval header, or one on a request that cannot be bound, is refused for
    /// every caller. Otherwise callers acting for
    /// themselves pass, and under delegation (`act` or `imp_ro`):
    /// - a route with no declared action is refused, whatever the method;
    /// - `imp_ro` refuses every write (any method other than `GET`/`HEAD`/`OPTIONS`/`TRACE`)
    ///   and every sensitive action;
    /// - a sensitive action ([`Principal::check_sensitive_action`] or
    ///   [`is_sensitive_for_delegates`]) is refused, unless the current actor is an AI agent,
    ///   no admin is impersonating anywhere in the chain, and the HITL verifier consumes the
    ///   presented approval for exactly this request;
    /// - any other action is refused unless the token's `scope` names it, as an exact string
    ///   ([`ActDenied::OutsideDelegatedScope`]). A delegate holding `orders:read` reads
    ///   orders and nothing else, whether or not a PDP is consulted afterwards.
    ///
    /// Refusals, and passes granted by a HITL approval, are audited.
    ///
    /// # Errors
    /// The [`ActDenied`] naming why the request must not go upstream.
    pub async fn authorize(
        &self,
        principal: &Principal,
        request: &GuardedRequest<'_>,
    ) -> Result<(), ActDenied> {
        let delegated = principal.act.is_some() || principal.imp_ro;
        let refused_outright = match request.approval {
            PresentedApproval::Malformed => Some(ActDenied::MalformedApproval),
            PresentedApproval::Unbindable => Some(ActDenied::UnbindableRequest),
            PresentedApproval::Absent | PresentedApproval::Token { .. } => None,
        };
        if !delegated && refused_outright.is_none() {
            return Ok(());
        }
        let route = self.actions.resolve(request.method, request.path);
        let denied = match (refused_outright, &route) {
            (Some(denied), _) => denied,
            (None, None) => ActDenied::UndeclaredRoute,
            (None, Some(route)) => {
                let sensitive = principal.check_sensitive_action(&route.action).is_err()
                    || is_sensitive_for_delegates(&route.action);
                if principal.imp_ro && (sensitive || !request.method.is_safe()) {
                    // `imp_ro` outranks `act` so that no approval can lift it.
                    ActDenied::ReadOnlyImpersonation
                } else if sensitive {
                    ActDenied::ActorPresent
                } else if !scope_names(principal, &route.action) {
                    ActDenied::OutsideDelegatedScope
                } else {
                    return Ok(());
                }
            }
        };

        let now = (self.clock)();
        let approval = match (denied, &route) {
            (ActDenied::ActorPresent, Some(route)) => {
                self.hitl_approval(principal, route, request.approval, now)
                    .await
            }
            _ => None,
        };
        let actor = principal.act.as_ref().map(ActorChain::current);
        let mut fields = metadata([
            ("method", request.method.as_str().to_owned()),
            (
                "actor_kind",
                actor
                    .map_or("none", |actor| actor_kind(actor.kind))
                    .to_owned(),
            ),
        ]);
        if let Some(route) = &route {
            // Dotted, because the audit masker reads `credential:` or `token:` as the start of a
            // secret and would blank the rest of the action name.
            fields.insert("action".to_owned(), route.action.as_str().replace(':', "."));
            fields.insert("resource_id".to_owned(), route.resource_id.clone());
        }
        match approval {
            Some(approval) => {
                fields.insert(
                    "hitl_request_id".to_owned(),
                    approval.request_id.to_string(),
                );
            }
            None => {
                fields.insert("reason".to_owned(), denied.to_string());
            }
        }
        let audited = emit(
            self.audit.as_ref(),
            AuditRecord {
                occurred_at: now,
                realm_id: principal.realm.clone(),
                tenant_id: principal.tenant_id,
                subject_sub: Some(principal.sub),
                actor_sub: actor.map(|actor| actor.sub),
                auth_method: principal.auth_method,
                event_type: "gateway.act_guard".to_owned(),
                outcome: if approval.is_some() {
                    AuditOutcome::Allow
                } else {
                    AuditOutcome::Deny
                },
                ip_country: None,
                metadata: fields,
            },
        )
        .await;
        match (approval, audited) {
            (Some(_), Ok(())) => Ok(()),
            (Some(_), Err(_)) => Err(ActDenied::AuditUnavailable),
            (None, _) => Err(denied),
        }
    }

    async fn hitl_approval(
        &self,
        principal: &Principal,
        route: &RouteAction,
        approval: PresentedApproval<'_>,
        now: OffsetDateTime,
    ) -> Option<HitlApproval> {
        let PresentedApproval::Token {
            token,
            request_sha256,
        } = approval
        else {
            return None;
        };
        let chain = principal.act.as_ref()?;
        let agent_only = chain.current().kind == ActorKind::AiAgent
            && chain
                .actors()
                .iter()
                .all(|actor| actor.kind != ActorKind::AdminImpersonation);
        if !agent_only || principal.imp_ro {
            return None;
        }
        let context = HitlApprovalContext {
            realm_id: &principal.realm,
            tenant_id: principal.tenant_id,
            sub: principal.sub,
            actor_chain: chain,
            action: &route.action,
            resource_id: &route.resource_id,
            request_sha256,
            now,
        };
        self.hitl.as_ref()?.consume(token, &context).await
    }
}

/// Whether one of the principal's scopes is `action`, compared as exact strings: scopes are
/// never patterns, so `orders:read` names `orders:read` only.
fn scope_names(principal: &Principal, action: &Permission) -> bool {
    principal
        .scopes
        .iter()
        .any(|scope| scope.as_str() == action.as_str())
}

fn actor_kind(kind: ActorKind) -> &'static str {
    match kind {
        ActorKind::AdminImpersonation => "admin_impersonation",
        ActorKind::AiAgent => "ai_agent",
        ActorKind::Service => "service",
    }
}
