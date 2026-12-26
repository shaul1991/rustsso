//! `REQ-08`: authorization decisions. Scope and permission, the tenant boundary, per-app
//! isolation, step-up, the permission ceiling of delegated administration, and a decision
//! cache that a revocation empties through `LISTEN`/`NOTIFY`.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use sso_domain::{
    Actor, ActorChain, ActorKind, Audience, AuthMethod, Principal, RealmId, Scope, TenantId,
};
use sso_pdp::{
    AppState, CacheConfig, DecisionCache, DelegatedAdminService, InvalidationListener,
    PERMISSION_DELEGATION_GRANT, PERMISSION_DELEGATION_REVOKE, PdpCaller, PdpService, StepUp,
    SubjectDigestKey,
};
use time::OffsetDateTime;
use tower::ServiceExt as _;
use uuid::Uuid;

use super::doubles::Double;
use super::fixture::{ECOSYSTEM, Fixture};
use super::{Failed, Probe, Step};

/// How long a revocation may take to reach a node that cached the allow.
const INVALIDATION_SLA: Duration = Duration::from_secs(1);
const DELEGATION: [&str; 2] = [PERMISSION_DELEGATION_GRANT, PERMISSION_DELEGATION_REVOKE];

/// One decision point node.
struct Node<'a> {
    fx: &'a Fixture,
    router: Router,
    /// Kept alive for as long as the node answers.
    _listener: Option<InvalidationListener>,
}

impl<'a> Node<'a> {
    /// A node of the request-handling role; with `caching`, one whose cache is kept in step
    /// by a listener that is connected on return.
    ///
    /// `digest_key` is the deployment's: the node that revokes and the node that cached must
    /// name a subject the same way.
    async fn new(fx: &'a Fixture, digest_key: &[u8], caching: bool) -> Result<Self, Failed> {
        let key = || SubjectDigestKey::new(digest_key).step("the decision point is configured");
        let mut pdp = PdpService::new(fx.app.clone());
        let mut listener = None;
        if caching {
            let config = CacheConfig {
                ttl: Duration::from_secs(30),
                max_entries_per_realm: 1000,
            };
            let cache = Arc::new(DecisionCache::new(config, key()?));
            pdp = pdp.with_cache(Arc::clone(&cache));
            let spawned =
                InvalidationListener::spawn(fx.listen_options.clone(), Arc::clone(&cache));
            let started = Instant::now();
            while spawned.connections() < 1 || !cache.is_live() {
                if started.elapsed() > Duration::from_secs(20) {
                    return Err(Failed("the invalidation listener connects"));
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            listener = Some(spawned);
        }
        let state = AppState {
            pdp,
            delegations: DelegatedAdminService::new(fx.app.clone(), key()?),
        };
        Ok(Self {
            fx,
            router: sso_pdp::router(state),
            _listener: listener,
        })
    }

    async fn post(
        &self,
        uri: &str,
        caller: Option<&PdpCaller>,
        body: Value,
    ) -> Result<(StatusCode, Value), Failed> {
        const CHECK: &str = "the decision point answers";
        let mut request = Request::post(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .step(CHECK)?;
        if let Some(caller) = caller {
            let doubles = &self.fx.doubles;
            doubles.as_host(Double::PdpCaller, &mut request, caller.clone());
        }
        let response = self.router.clone().oneshot(request).await.step(CHECK)?;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.step(CHECK)?;
        Ok((
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        ))
    }

    /// Asks whether `caller` may perform `action` in `app` of `tenant`: `Ok(cached)` for an
    /// allow, `Err(reason)` for a deny.
    async fn ask(
        &self,
        tenant: Uuid,
        caller: &PdpCaller,
        app: &str,
        action: &str,
    ) -> Result<Result<bool, String>, Failed> {
        let body = json!({
            "tenant_id": tenant,
            "app_id": app,
            "action": action,
            "resource": "order/42",
        });
        let uri = format!("/realms/{ECOSYSTEM}/pdp/evaluate");
        let (status, body) = self.post(&uri, Some(caller), body).await?;
        match (status, body["decision"].as_str()) {
            (StatusCode::OK, Some("allow")) => Ok(Ok(body["cached"].as_bool().unwrap_or(false))),
            (StatusCode::FORBIDDEN, Some("deny")) => {
                Ok(Err(body["reason"].as_str().unwrap_or_default().to_owned()))
            }
            _ => Err(Failed("the decision point decides")),
        }
    }

    async fn denied(
        &self,
        tenant: Uuid,
        caller: &PdpCaller,
        app: &str,
        action: &str,
        reason: &str,
    ) -> Result<bool, Failed> {
        Ok(self.ask(tenant, caller, app, action).await? == Err(reason.to_owned()))
    }

    async fn allowed(
        &self,
        tenant: Uuid,
        caller: &PdpCaller,
        action: &str,
    ) -> Result<bool, Failed> {
        Ok(self.ask(tenant, caller, "commerce", action).await?.is_ok())
    }

    /// Grants `permissions` to `grantee` as role `staff` of `commerce`: the status and the
    /// error code, if any.
    async fn grant(
        &self,
        tenant: Uuid,
        caller: &PdpCaller,
        grantee: Uuid,
        permissions: &[&str],
    ) -> Result<(StatusCode, Value), Failed> {
        let uri = format!("/realms/{ECOSYSTEM}/tenants/{tenant}/delegations/grant");
        let body = json!({
            "grantee_sub": grantee,
            "app_id": "commerce",
            "role_key": "staff",
            "permissions": permissions,
        });
        let (status, body) = self.post(&uri, Some(caller), body).await?;
        Ok((status, body["error"].clone()))
    }

    async fn tenant(&self) -> Result<Uuid, Failed> {
        let tenant = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO tenants (tenant_id, realm_id, kind, home_region, status) \
             VALUES ($1, $2, 'seller_org', 'KR', 'active')",
        )
        .bind(tenant)
        .bind(ECOSYSTEM)
        .execute(&self.fx.owner)
        .await
        .step("a tenant is created")?;
        Ok(tenant)
    }

    /// A live membership `(app, role)` of `sub` in `tenant`.
    async fn membership(
        &self,
        tenant: Uuid,
        sub: Uuid,
        (app, role): (&str, &str),
        permissions: &[&str],
    ) -> Result<(), Failed> {
        let permissions: Vec<String> = permissions.iter().map(|p| (*p).to_owned()).collect();
        sqlx::query(
            "INSERT INTO tenant_memberships \
                 (membership_id, realm_id, tenant_id, sub, app_id, role_key, permissions, \
                  granted_by_sub) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $4)",
        )
        .bind(Uuid::now_v7())
        .bind(ECOSYSTEM)
        .bind(tenant)
        .bind(sub)
        .bind(app)
        .bind(role)
        .bind(permissions)
        .execute(&self.fx.owner)
        .await
        .step("a membership is created")?;
        Ok(())
    }
}

/// `scopes`, and the delegation scopes.
fn with_delegation<'a>(scopes: &[&'a str]) -> Vec<&'a str> {
    [&DELEGATION[..], scopes].concat()
}

/// An authentication by `amr`, `seconds_ago`.
fn authenticated(amr: &[&str], seconds_ago: i64) -> StepUp {
    StepUp {
        amr: amr.iter().map(|method| (*method).to_owned()).collect(),
        auth_time: OffsetDateTime::now_utc() - time::Duration::seconds(seconds_ago),
    }
}

/// `sub` itself, signed in to `tenant` on its first session version with a passkey just now.
fn caller(tenant: Uuid, sub: Uuid, scopes: &[&str]) -> Result<PdpCaller, Failed> {
    const CHECK: &str = "a caller is described";
    Ok(PdpCaller {
        principal: Principal {
            sub,
            act: None,
            realm: RealmId::new(ECOSYSTEM).step(CHECK)?,
            tenant_id: Some(TenantId(tenant)),
            aud: Audience::new("api:commerce").step(CHECK)?,
            scopes: scopes
                .iter()
                .map(|scope| Scope::new(*scope))
                .collect::<Result<BTreeSet<_>, _>>()
                .step(CHECK)?,
            auth_method: AuthMethod::OidcJwt,
            imp_ro: false,
        },
        session_version: 1,
        step_up: Some(authenticated(&["hwk", "uv"], 0)),
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "one requirement, checked step by step"
)]
pub(super) async fn req_08(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    // The subject digest key of a deployment comes from its key files.
    let digest_key = fx.doubles.stand_in(
        Double::DeploymentKeys,
        [Uuid::new_v4().into_bytes(), Uuid::new_v4().into_bytes()].concat(),
    );
    let node = Node::new(fx, &digest_key, false).await?;
    let scopes = [
        "orders:read",
        "payout:execute",
        "products:read",
        "invoices:read",
    ];

    // Fail-closed: no caller, no decision.
    let (status, _) = node
        .post(
            &format!("/realms/{ECOSYSTEM}/pdp/evaluate"),
            None,
            json!({}),
        )
        .await?;
    probe.ensure(
        status == StatusCode::UNAUTHORIZED,
        "a decision request without an authenticated caller gets 401",
    )?;

    // Scope and permission.
    let tenant = node.tenant().await?;
    let owner_sub = fx.subject(ECOSYSTEM).await?;
    node.membership(
        tenant,
        owner_sub,
        ("commerce", "owner"),
        &with_delegation(&["orders:*", "payout:execute"]),
    )
    .await?;
    node.membership(tenant, owner_sub, ("billing", "viewer"), &["invoices:read"])
        .await?;
    let owner = caller(tenant, owner_sub, &with_delegation(&scopes))?;
    probe.ensure(
        node.allowed(tenant, &owner, "orders:read").await?
            && node.allowed(tenant, &owner, "payout:execute").await?,
        "an action is allowed when the credential carries its scope and the membership its permission",
    )?;
    let no_scope = caller(tenant, owner_sub, &["orders:*"])?;
    probe.ensure(
        node.denied(
            tenant,
            &owner,
            "commerce",
            "products:read",
            "missing_permission",
        )
        .await?
            && node
                .denied(
                    tenant,
                    &no_scope,
                    "commerce",
                    "orders:read",
                    "missing_scope",
                )
                .await?,
        "scope without permission and permission without scope are both denied",
    )?;

    // The tenant boundary.
    let other_tenant = node.tenant().await?;
    let stranger = fx.subject(ECOSYSTEM).await?;
    let (status, _) = node
        .post(
            &format!("/realms/{ECOSYSTEM}/pdp/evaluate"),
            Some(&owner),
            json!({ "tenant_id": other_tenant, "app_id": "commerce", "action": "orders:read",
                    "resource": "order/42" }),
        )
        .await?;
    let outsider = caller(tenant, stranger, &scopes)?;
    probe.ensure(
        status == StatusCode::FORBIDDEN
            && node
                .denied(
                    tenant,
                    &outsider,
                    "commerce",
                    "orders:read",
                    "no_membership",
                )
                .await?,
        "a caller is denied in a tenant it is not signed in to or has no membership in",
    )?;

    // Per-app isolation.
    probe.ensure(
        node.ask(tenant, &owner, "billing", "invoices:read")
            .await?
            .is_ok()
            && node
                .denied(
                    tenant,
                    &owner,
                    "billing",
                    "orders:read",
                    "missing_permission",
                )
                .await?
            && node
                .denied(
                    tenant,
                    &owner,
                    "billing",
                    "payout:execute",
                    "missing_permission",
                )
                .await?
            && node
                .denied(
                    tenant,
                    &owner,
                    "commerce",
                    "invoices:read",
                    "missing_permission",
                )
                .await?
            && node
                .denied(tenant, &owner, "crm", "orders:read", "no_membership")
                .await?,
        "a permission held in one app does not count in another",
    )?;

    // Step-up and delegation on high-risk actions.
    let mut needs_step_up = true;
    for step_up in [
        None,
        Some(authenticated(&["pwd"], 0)),
        Some(authenticated(&["hwk"], 0)),
        Some(authenticated(&["hwk", "uv"], 301)),
    ] {
        let weak = PdpCaller {
            step_up,
            ..owner.clone()
        };
        needs_step_up &= node
            .denied(
                tenant,
                &weak,
                "commerce",
                "payout:execute",
                "step_up_required",
            )
            .await?
            && node.allowed(tenant, &weak, "orders:read").await?;
    }
    probe.ensure(
        needs_step_up,
        "a high-risk action needs a fresh strong authentication; everything else goes on",
    )?;
    let mut agent = owner.clone();
    agent.principal.act = Some(
        ActorChain::new(vec![Actor {
            sub: Uuid::now_v7(),
            kind: ActorKind::AiAgent,
        }])
        .step("an actor chain is valid")?,
    );
    let mut read_only = owner.clone();
    read_only.principal.imp_ro = true;
    probe.ensure(
        node.ask(tenant, &agent, "commerce", "payout:execute")
            .await?
            .is_err()
            && node
                .ask(tenant, &read_only, "commerce", "payout:execute")
                .await?
                .is_err()
            && node.allowed(tenant, &agent, "orders:read").await?,
        "a delegated or read-only caller is denied high-risk actions",
    )?;
    let stale = PdpCaller {
        session_version: 0,
        ..owner.clone()
    };
    probe.ensure(
        node.ask(tenant, &stale, "commerce", "orders:read")
            .await?
            .is_err(),
        "a session of another session version is denied",
    )?;

    // The permission ceiling.
    let staff = fx.subject(ECOSYSTEM).await?;
    node.membership(tenant, staff, ("commerce", "member"), &[])
        .await?;
    let carried = [
        "orders:read",
        "orders:write",
        "finance:read",
        "admin:users:read",
        "payout:execute",
    ];
    let grantor = caller(tenant, owner_sub, &with_delegation(&carried))?;
    let mut over_ceiling = true;
    for (permissions, code) in [
        (
            &["orders:read", "finance:read"][..],
            "exceeds_permission_ceiling",
        ),
        (&["finance:read"][..], "exceeds_permission_ceiling"),
        (&["admin:users:read"][..], "internal_admin_delegation"),
        (&["*"][..], "internal_admin_delegation"),
    ] {
        let answer = node.grant(tenant, &grantor, staff, permissions).await?;
        over_ceiling &= answer == (StatusCode::FORBIDDEN, json!(code));
    }
    probe.ensure(
        over_ceiling,
        "a grant beyond what the grantor holds, or of the internal admin namespace, is refused",
    )?;
    let plain = caller(tenant, staff, &with_delegation(&carried))?;
    let (status, _) = node
        .grant(tenant, &plain, stranger, &["orders:read"])
        .await?;
    probe.ensure(
        status == StatusCode::FORBIDDEN,
        "a member without the delegation permission cannot grant anything",
    )?;
    let (status, _) = node
        .grant(tenant, &grantor, staff, &["orders:read", "payout:execute"])
        .await?;
    let staff_caller = caller(tenant, staff, &["orders:read", "payout:execute"])?;
    probe.ensure(
        status == StatusCode::OK && node.allowed(tenant, &staff_caller, "orders:read").await?,
        "a grant within the ceiling takes effect at once",
    )?;

    // The cache, and its invalidation over LISTEN/NOTIFY.
    let caching = Node::new(fx, &digest_key, true).await?;
    let mut high_risk_cached = false;
    for _ in 0..2 {
        let answer = caching
            .ask(tenant, &staff_caller, "commerce", "payout:execute")
            .await?;
        high_risk_cached |= answer != Ok(false);
    }
    probe.ensure(
        !high_risk_cached,
        "a high-risk allow is decided from the database every time, never from the cache",
    )?;
    let started = Instant::now();
    loop {
        // Not stored while another notification reaches the realm: ask until it is.
        if caching
            .ask(tenant, &staff_caller, "commerce", "orders:read")
            .await?
            == Ok(true)
        {
            break;
        }
        if started.elapsed() > Duration::from_secs(10) {
            return Err(Failed("a low-risk allow is answered from the cache"));
        }
    }
    probe.ensure(true, "a low-risk allow is answered from the cache")?;

    // Revoked on the other node: the caching node must hear of it.
    let uri = format!("/realms/{ECOSYSTEM}/tenants/{tenant}/delegations/revoke");
    let body = json!({
        "grantee_sub": staff,
        "app_id": "commerce",
        "role_key": "staff",
        "end_sessions": false,
    });
    let (status, _) = node.post(&uri, Some(&grantor), body).await?;
    let revoked = Instant::now();
    probe.ensure(
        status == StatusCode::OK,
        "a grantor revokes what it granted",
    )?;
    probe.ensure(
        caching
            .denied(
                tenant,
                &staff_caller,
                "commerce",
                "payout:execute",
                "missing_permission",
            )
            .await?,
        "after the revocation the high-risk action is denied by the very next request",
    )?;
    loop {
        if caching
            .ask(tenant, &staff_caller, "commerce", "orders:read")
            .await?
            .is_err()
        {
            break;
        }
        if revoked.elapsed() > INVALIDATION_SLA {
            return Err(Failed(
                "the cached allow is invalidated over LISTEN/NOTIFY within a second",
            ));
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    probe.ensure(
        revoked.elapsed() <= INVALIDATION_SLA,
        "the cached allow is invalidated over LISTEN/NOTIFY within a second",
    )
}
