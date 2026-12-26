//! The decision point (`SEC-17`, `SEC-18`).

use std::fmt;
use std::sync::Arc;

use serde_json::{Value, json};
use sqlx::PgPool;
use sso_domain::RealmId;
use sso_storage::{AuditOutcome, RealmTx, begin_realm_tx, begin_tenant_tx};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::cache::{CacheKey, DecisionCache, EntryKey, Lookup};
use crate::policy::{
    ActionPolicy, PdpCaller, TargetTenant, check_boundary, check_name, check_resource, decide,
    has_scope, parse_action,
};
use crate::{DenyReason, Error, store};

/// Audit event written for every deny and for every allow of a high-risk action.
pub const EVENT_DECISION: &str = "pdp.decision";

/// What is being asked: may the caller perform `action` in app `app_id` of `tenant_id`?
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EvaluationRequest<'a> {
    /// Realm the action would be performed in.
    pub realm: &'a str,
    /// Tenant the action would be performed in.
    pub tenant_id: Uuid,
    /// App the action belongs to: `tenant_memberships.app_id`, compared exactly. Only the
    /// caller's memberships for this app count.
    pub app_id: &'a str,
    /// The action, e.g. `orders:read`. Not a wildcard.
    pub action: &'a str,
    /// What the action is performed on. Opaque; only written to the audit log.
    pub resource: Option<&'a str>,
}

/// Prints none of the request: it is caller-supplied text.
impl fmt::Debug for EvaluationRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EvaluationRequest").finish_non_exhaustive()
    }
}

/// The fields of a request below realm and tenant, not yet validated.
#[derive(Clone, Copy)]
pub(crate) struct Question<'a> {
    pub app_id: &'a str,
    pub action: &'a str,
    pub resource: Option<&'a str>,
}

/// The answer of [`PdpService::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// The action is allowed.
    Allow {
        /// `true` if the answer came from the cache rather than the database.
        cached: bool,
    },
    /// The action is refused.
    Deny(DenyReason),
}

impl Decision {
    /// `true` for an allow.
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }
}

/// Decides whether a caller may perform an action.
#[derive(Debug, Clone)]
pub struct PdpService {
    pool: PgPool,
    policy: Arc<ActionPolicy>,
    cache: Option<Arc<DecisionCache>>,
}

impl PdpService {
    /// A decision point with the default [`ActionPolicy`] that asks the database every time.
    /// `pool` must be connected as the application role.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            policy: Arc::default(),
            cache: None,
        }
    }

    /// Replaces the policy that says which actions are high-risk.
    #[must_use]
    pub fn with_policy(mut self, policy: ActionPolicy) -> Self {
        self.policy = Arc::new(policy);
        self
    }

    /// Serves repeated allows of low-risk actions from `cache`. The cache only takes effect
    /// while an [`crate::InvalidationListener`] keeps it connected to the database.
    #[must_use]
    pub fn with_cache(mut self, cache: Arc<DecisionCache>) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Decides `request` for `caller`. Allows only when all of the following hold, and
    /// denies when any of them cannot be established:
    ///
    /// 1. the caller's session is bound to exactly that realm and tenant;
    /// 2. the tenant is active, the subject is active, the session is of the subject's
    ///    current `session_version`, and the subject has a live membership in the tenant
    ///    for the app;
    /// 3. for a high-risk action ([`ActionPolicy`]): the caller is the subject itself (no
    ///    `act`, no `imp_ro`), is not inside a recovery cooldown, and authenticated
    ///    strongly and recently ([`crate::StepUp`]);
    /// 4. the caller's credential carries the action as a scope, and a live membership for
    ///    the app holds a permission that covers it.
    ///
    /// Step 1 comes before the request is validated: a caller outside its realm or tenant
    /// is refused whatever it sent. Steps 2-4 are read from the database in one statement,
    /// except that a repeated allow of a low-risk action may be answered from the cache.
    /// Every deny, and every allow of a high-risk action, is written to the audit log as
    /// [`EVENT_DECISION`] before it is returned.
    ///
    /// Uses one connection of the pool at a time.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] for a malformed app, action or resource, and a storage error
    /// if the database could not be read or the audit event could not be written. An error
    /// is never an allow.
    pub async fn evaluate(
        &self,
        caller: &PdpCaller,
        request: EvaluationRequest<'_>,
    ) -> Result<Decision, Error> {
        let question = Question {
            app_id: request.app_id,
            action: request.action,
            resource: request.resource,
        };
        let tenant = TargetTenant::Id(request.tenant_id);
        self.evaluate_checked(caller, request.realm, tenant, Some(question))
            .await
    }

    /// [`Self::evaluate`] for a request as it arrives: the tenant may be unreadable or
    /// absent, and `question` is `None` if the rest could not be read at all.
    pub(crate) async fn evaluate_checked(
        &self,
        caller: &PdpCaller,
        realm: &str,
        tenant: TargetTenant,
        question: Option<Question<'_>>,
    ) -> Result<Decision, Error> {
        let principal = &caller.principal;
        let tenant_id = match check_boundary(principal, realm, tenant) {
            Ok(tenant_id) => tenant_id,
            Err(Error::Denied(reason)) => {
                // Recorded where the caller is signed in: it has no standing in the target.
                let mut tx = begin_callers_tx(&self.pool, caller).await?;
                let mut metadata = reason.describe();
                describe_target(&mut metadata, realm, tenant.id());
                audit_decision(&mut tx, caller, AuditOutcome::Deny, metadata).await?;
                tx.commit().await?;
                return Ok(Decision::Deny(reason));
            }
            Err(err) => return Err(err),
        };
        let question = question.ok_or(Error::InvalidInput("body"))?;
        check_name(question.app_id, "app_id")?;
        let action = parse_action(question.action)?;
        check_resource(question.resource)?;
        let describe = |denied: Option<&DenyReason>| {
            let mut metadata = denied.map_or_else(|| json!({}), DenyReason::describe);
            describe_target(&mut metadata, realm, Some(tenant_id));
            metadata["app_id"] = json!(question.app_id);
            metadata["action"] = json!(action.as_str());
            if let Some(resource) = question.resource {
                metadata["resource"] = json!(resource);
            }
            metadata
        };

        let high_risk = self.policy.is_high_risk(&action);
        let mut cacheable = None;
        if let Some(cache) = &self.cache
            && !high_risk
            && has_scope(principal, &action)
        {
            let key = CacheKey {
                realm: realm.to_owned(),
                subject: cache.digest(realm, principal.sub),
                entry: EntryKey {
                    tenant_id,
                    app_id: question.app_id.to_owned(),
                    session_version: caller.session_version,
                    action: action.clone(),
                },
            };
            // On a miss the ticket records this moment and the realm's invalidation
            // generation, before the database is read: the entry will expire a TTL from
            // now, and is not stored at all if that has passed or anything changed.
            match cache.lookup(&key) {
                Lookup::Hit => return Ok(Decision::Allow { cached: true }),
                Lookup::Miss(ticket) => cacheable = Some((cache, key, ticket)),
                Lookup::Unavailable => {}
            }
        }

        let mut tx = begin_tenant_tx(&self.pool, realm, tenant_id).await?;
        let snapshot = store::snapshot(&mut tx, tenant_id, question.app_id, principal.sub).await?;
        let now = OffsetDateTime::now_utc();
        match decide(caller, &action, &snapshot, &self.policy, now) {
            Ok(()) => {
                if high_risk {
                    audit_decision(&mut tx, caller, AuditOutcome::Allow, describe(None)).await?;
                }
                tx.commit().await?;
                if let Some((cache, key, ticket)) = cacheable {
                    cache.store(&key, ticket);
                }
                Ok(Decision::Allow { cached: false })
            }
            Err(reason) => {
                let metadata = describe(Some(&reason));
                audit_decision(&mut tx, caller, AuditOutcome::Deny, metadata).await?;
                tx.commit().await?;
                Ok(Decision::Deny(reason))
            }
        }
    }
}

/// A transaction in the realm, and tenant if any, that the caller is signed in to.
pub(crate) async fn begin_callers_tx(pool: &PgPool, caller: &PdpCaller) -> Result<RealmTx, Error> {
    let realm = caller.principal.realm.as_str();
    Ok(match caller.principal.tenant_id {
        Some(tenant) => begin_tenant_tx(pool, realm, tenant.0).await?,
        None => begin_realm_tx(pool, realm).await?,
    })
}

/// Adds the realm and tenant a request named. The realm is whatever the caller sent, so it
/// is recorded only if it is a well-formed id.
pub(crate) fn describe_target(metadata: &mut Value, realm: &str, tenant_id: Option<Uuid>) {
    metadata["target_realm_id"] = json!(RealmId::new(realm).ok().map(|_| realm));
    metadata["target_tenant_id"] = json!(tenant_id);
}

async fn audit_decision(
    tx: &mut RealmTx,
    caller: &PdpCaller,
    outcome: AuditOutcome,
    metadata: Value,
) -> Result<(), Error> {
    let principal = &caller.principal;
    let actor = principal.act.as_ref().map(|chain| chain.current().sub);
    store::audit(
        tx,
        caller,
        principal.sub,
        actor,
        EVENT_DECISION,
        outcome,
        metadata,
    )
    .await
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::EvaluationRequest;

    // Blocker 10.
    #[test]
    fn debug_prints_nothing_of_the_request() {
        let request = EvaluationRequest {
            realm: "realm-in-the-url",
            tenant_id: Uuid::from_u128(0xABCD),
            app_id: "app-from-the-body",
            action: "payout:execute",
            resource: Some("account/4111-1111"),
        };
        let rendered = format!("{request:?} {request:#?}");
        for leak in ["realm-in", "abcd", "app-from", "payout", "4111"] {
            assert!(!rendered.contains(leak), "{leak}: {rendered}");
        }
    }
}
