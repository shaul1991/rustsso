//! SEC-17 / SEC-18 against a live PostgreSQL 16, through the HTTP router.
//!
//! `DATABASE_URL` must name a role that owns the schema and may create roles (a superuser in
//! CI). The services themselves connect as the non-superuser role `rustsso_app`.
//!
//! Without `DATABASE_URL` at build time these tests are reported as ignored. In CI that is a
//! failure: see `live_tests_are_not_skipped_in_ci`.

use std::collections::BTreeSet;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgListener, PgPoolOptions};
use sso_domain::{
    Actor, ActorChain, ActorKind, Audience, AuthMethod, Principal, RealmId, Scope, TenantId,
};
use sso_pdp::{
    AppState, CacheConfig, DecisionCache, DelegatedAdminService, EVENT_DECISION,
    EVENT_GRANT_DENIED, EVENT_GRANTED, EVENT_REVOKE_DENIED, EVENT_REVOKED, INVALIDATION_CHANNEL,
    InvalidationListener, MAX_TTL, PERMISSION_DELEGATION_GRANT, PERMISSION_DELEGATION_REVOKE,
    PdpCaller, PdpService, StepUp, SubjectDigestKey, router,
};
use sso_storage::{DbRole, begin_realm_tx, begin_tenant_tx, provision_login_role, run_migrations};
use time::OffsetDateTime;
use tokio::sync::OnceCell;
use tower::ServiceExt as _;
use uuid::Uuid;

// Realms of this test binary, so that it never changes the rows other crates' tests rely on.
const ECO: &str = "pdp-ecosystem";
const OTHER: &str = "pdp-other";
/// Used by one test only, which reads everything that is announced in it.
const WIRE: &str = "pdp-wire";

/// What the nodes ask for. The cache does not go along with it: see [`MAX_TTL`].
const CONFIGURED_TTL: Duration = Duration::from_secs(30);
/// SEC-18: how soon after a revocation a cached allow must be gone.
const INVALIDATION_SLA: Duration = Duration::from_secs(1);
/// What a caller needs, as permission and as scope, to grant and to revoke.
const DELEGATION: [&str; 2] = [PERMISSION_DELEGATION_GRANT, PERMISSION_DELEGATION_REVOKE];

static APP_PASSWORD: OnceCell<String> = OnceCell::const_new();

fn database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL must point at a PostgreSQL 16 database")
}

async fn owner_pool() -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url())
        .await
        .expect("connect as the DATABASE_URL role")
}

/// Migrates, seeds this binary's realms and enables login for `rustsso_app`, once.
async fn app_password() -> &'static str {
    APP_PASSWORD
        .get_or_init(|| async {
            let owner = owner_pool().await;
            run_migrations(&owner).await.expect("apply migrations");
            sqlx::query(
                "INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec) VALUES \
                     ('pdp-ecosystem', 'ecosystem', 'optional_step_up', 3600), \
                     ('pdp-other', 'ecosystem', 'optional_step_up', 3600), \
                     ('pdp-wire', 'ecosystem', 'optional_step_up', 3600) \
                 ON CONFLICT (realm_id) DO NOTHING",
            )
            .execute(&owner)
            .await
            .expect("seed realms");
            let password = Uuid::new_v4().simple().to_string();
            provision_login_role(&owner, DbRole::App, &password)
                .await
                .unwrap();
            owner.close().await;
            password
        })
        .await
}

async fn app_options() -> PgConnectOptions {
    PgConnectOptions::from_str(&database_url())
        .expect("parse DATABASE_URL")
        .username(DbRole::App.name())
        .password(app_password().await)
}

/// The key every node of the deployment shares.
fn digest_key() -> SubjectDigestKey {
    SubjectDigestKey::new(&[7; 32]).unwrap()
}

/// One PDP node: the router, its services and, if it caches, its cache and listener.
struct Harness {
    app: PgPool,
    router: Router,
    cache: Arc<DecisionCache>,
    listener: Option<InvalidationListener>,
    /// `application_name` of the listener's connections.
    listener_name: String,
}

/// A node that decides everything from the database.
async fn harness() -> Harness {
    harness_with(6, false).await
}

/// A node with a cache kept in step by a listener, which is connected on return.
async fn caching_harness() -> Harness {
    harness_with(6, true).await
}

async fn harness_with(max_connections: u32, caching: bool) -> Harness {
    let app = PgPoolOptions::new()
        .max_connections(max_connections)
        .connect_with(app_options().await)
        .await
        .expect("connect as rustsso_app");
    let bypasses_rls: bool = sqlx::query_scalar(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&app)
    .await
    .unwrap();
    assert!(
        !bypasses_rls,
        "the services must not run as a role that bypasses RLS"
    );

    let config = CacheConfig {
        ttl: CONFIGURED_TTL,
        max_entries_per_realm: 1000,
    };
    let cache = Arc::new(DecisionCache::new(config, digest_key()));
    let listener_name = format!("pdp-listener-{}", Uuid::new_v4().simple());
    let mut pdp = PdpService::new(app.clone());
    let mut listener = None;
    if caching {
        pdp = pdp.with_cache(Arc::clone(&cache));
        let options = app_options().await.application_name(&listener_name);
        listener = Some(InvalidationListener::spawn(options, Arc::clone(&cache)));
    }
    let state = AppState {
        pdp,
        delegations: DelegatedAdminService::new(app.clone(), digest_key()),
    };
    let harness = Harness {
        app,
        router: router(state),
        cache,
        listener,
        listener_name,
    };
    if caching {
        harness.wait_for_connection(1).await;
    }
    harness
}

/// The subject itself, signed in to `tenant` of `realm` by a session issued at version 1,
/// with a verified passkey just now.
fn caller(realm: &str, tenant: Uuid, sub: Uuid, scopes: &[&str]) -> PdpCaller {
    let scopes: BTreeSet<Scope> = scopes.iter().map(|s| Scope::new(*s).unwrap()).collect();
    PdpCaller {
        principal: Principal {
            sub,
            act: None,
            realm: RealmId::new(realm).unwrap(),
            tenant_id: Some(TenantId(tenant)),
            aud: Audience::new("api:commerce").unwrap(),
            scopes,
            auth_method: AuthMethod::OidcJwt,
            imp_ro: false,
        },
        session_version: 1,
        step_up: Some(authenticated(&["hwk", "uv"], 0)),
    }
}

/// [`caller`], whose credential also carries the delegation scopes.
fn admin(realm: &str, tenant: Uuid, sub: Uuid, scopes: &[&str]) -> PdpCaller {
    caller(realm, tenant, sub, &[&DELEGATION[..], scopes].concat())
}

/// An authentication by `amr`, `seconds_ago`.
fn authenticated(amr: &[&str], seconds_ago: i64) -> StepUp {
    StepUp {
        amr: amr.iter().map(|method| (*method).to_owned()).collect(),
        auth_time: OffsetDateTime::now_utc() - time::Duration::seconds(seconds_ago),
    }
}

/// `caller`, driven by an AI agent.
fn acting(mut caller: PdpCaller) -> PdpCaller {
    let agent = Actor {
        sub: Uuid::now_v7(),
        kind: ActorKind::AiAgent,
    };
    caller.principal.act = Some(ActorChain::new(vec![agent]).unwrap());
    caller
}

/// `caller`, as a read-only impersonation.
fn read_only(mut caller: PdpCaller) -> PdpCaller {
    caller.principal.imp_ro = true;
    caller
}

const SUSPEND_SUBJECT: &str = "UPDATE subjects SET status = 'suspended' WHERE sub = $1";
const SUSPEND_TENANT: &str = "UPDATE tenants SET status = 'suspended' WHERE tenant_id = $1";
const NEXT_SESSION_VERSION: &str = "UPDATE subjects SET session_version = 2 WHERE sub = $1";
const REVOKE_MEMBERSHIPS: &str =
    "UPDATE tenant_memberships SET revoked_at = clock_timestamp() WHERE sub = $1";
const DROP_DELEGATION_PERMISSIONS: &str =
    "UPDATE tenant_memberships SET permissions = ARRAY['products:*'] WHERE sub = $1";

impl Harness {
    async fn seed_subject(&self, realm: &str) -> Uuid {
        let sub = Uuid::now_v7();
        let mut tx = begin_realm_tx(&self.app, realm).await.unwrap();
        sqlx::query(
            "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country) \
             VALUES ($1, $2, 'active', 'KR', 'KR')",
        )
        .bind(sub)
        .bind(realm)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        sub
    }

    async fn seed_tenant(&self, realm: &str) -> Uuid {
        let tenant = Uuid::now_v7();
        let mut tx = begin_tenant_tx(&self.app, realm, tenant).await.unwrap();
        sqlx::query(
            "INSERT INTO tenants (tenant_id, realm_id, kind, home_region, status) \
             VALUES ($1, $2, 'seller_org', 'KR', 'active')",
        )
        .bind(tenant)
        .bind(realm)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        tenant
    }

    /// A live membership `(app, role)` of `sub` in `tenant`.
    async fn seed_app_membership(
        &self,
        realm: &str,
        tenant: Uuid,
        sub: Uuid,
        (app, role): (&str, &str),
        permissions: &[&str],
    ) {
        let mut tx = begin_tenant_tx(&self.app, realm, tenant).await.unwrap();
        sqlx::query(
            "INSERT INTO tenant_memberships \
                 (membership_id, realm_id, tenant_id, sub, app_id, role_key, permissions, \
                  granted_by_sub) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $4)",
        )
        .bind(Uuid::now_v7())
        .bind(realm)
        .bind(tenant)
        .bind(sub)
        .bind(app)
        .bind(role)
        .bind(permissions)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    /// A live membership `(commerce, role)` of `sub` in `tenant`.
    async fn seed_membership(
        &self,
        realm: &str,
        tenant: Uuid,
        sub: Uuid,
        role: &str,
        permissions: &[&str],
    ) {
        self.seed_app_membership(realm, tenant, sub, ("commerce", role), permissions)
            .await;
    }

    /// A new tenant of `realm` and a new subject holding `permissions` in it as `owner`.
    async fn seed_member(&self, realm: &str, permissions: &[&str]) -> (Uuid, Uuid) {
        let tenant = self.seed_tenant(realm).await;
        let sub = self.seed_subject(realm).await;
        self.seed_membership(realm, tenant, sub, "owner", permissions)
            .await;
        (tenant, sub)
    }

    /// [`Self::seed_member`], holding the delegation permissions as well.
    async fn seed_admin(&self, realm: &str, permissions: &[&str]) -> (Uuid, Uuid) {
        self.seed_member(realm, &[permissions, &DELEGATION[..]].concat())
            .await
    }

    /// A new subject that is a member of `tenant` and holds nothing in it yet.
    async fn seed_colleague(&self, realm: &str, tenant: Uuid) -> Uuid {
        let sub = self.seed_subject(realm).await;
        self.seed_membership(realm, tenant, sub, "member", &[])
            .await;
        sub
    }

    /// Runs `statement` with `id` as `$1` in a transaction of `tenant` in [`ECO`], without
    /// announcing anything.
    async fn execute(&self, tenant: Uuid, statement: &'static str, id: Uuid) {
        let mut tx = begin_tenant_tx(&self.app, ECO, tenant).await.unwrap();
        let done = sqlx::query(statement)
            .bind(id)
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_eq!(done.rows_affected(), 1, "{statement}");
        tx.commit().await.unwrap();
    }

    /// Puts `sub` into a recovery cooldown that ends `ends_in_hours` from now (negative: it
    /// has ended).
    async fn seed_cooldown(&self, sub: Uuid, ends_in_hours: i32) {
        let mut tx = begin_realm_tx(&self.app, ECO).await.unwrap();
        sqlx::query(
            "INSERT INTO recovery_cooldowns \
                 (cooldown_id, realm_id, sub, reason, locked_until, created_at) \
             VALUES ($1, $2, $3, 'account_recovery', now() + make_interval(hours => $4), \
                     now() - INTERVAL '100 hours')",
        )
        .bind(Uuid::now_v7())
        .bind(ECO)
        .bind(sub)
        .bind(ends_in_hours)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    /// Audit events of `event_type` with `outcome` about `sub`, as seen from `tenant`.
    async fn audit_count(
        &self,
        realm: &str,
        tenant: Uuid,
        sub: Uuid,
        event_type: &str,
        outcome: &str,
    ) -> i64 {
        let mut tx = begin_tenant_tx(&self.app, realm, tenant).await.unwrap();
        sqlx::query_scalar(
            "SELECT count(*) FROM audit_events \
             WHERE subject_sub = $1 AND event_type = $2 AND outcome = $3",
        )
        .bind(sub)
        .bind(event_type)
        .bind(outcome)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
    }

    /// The newest audit event of `event_type` about `sub` in `tenant` of [`ECO`]: outcome,
    /// actor, metadata.
    async fn last_audit(
        &self,
        tenant: Uuid,
        sub: Uuid,
        event_type: &str,
    ) -> (String, Option<String>, Value) {
        let mut tx = begin_tenant_tx(&self.app, ECO, tenant).await.unwrap();
        sqlx::query_as(
            "SELECT outcome, actor_sub, metadata FROM audit_events \
             WHERE subject_sub = $1 AND event_type = $2 ORDER BY event_id DESC LIMIT 1",
        )
        .bind(sub)
        .bind(event_type)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
    }

    /// Live memberships of `sub` in `tenant` of [`ECO`], other than the bare `member` one of
    /// [`Self::seed_colleague`]: `(role_key, permissions, granted_by_sub)`.
    async fn memberships(&self, tenant: Uuid, sub: Uuid) -> Vec<(String, Vec<String>, Uuid)> {
        let mut tx = begin_tenant_tx(&self.app, ECO, tenant).await.unwrap();
        sqlx::query_as(
            "SELECT role_key, permissions, granted_by_sub FROM tenant_memberships \
             WHERE sub = $1 AND revoked_at IS NULL AND role_key <> 'member' ORDER BY role_key",
        )
        .bind(sub)
        .fetch_all(&mut *tx)
        .await
        .unwrap()
    }

    /// Sends `body` as it is.
    async fn post_raw(
        &self,
        uri: &str,
        caller: Option<&PdpCaller>,
        body: String,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        if let Some(caller) = caller {
            request.extensions_mut().insert(caller.clone());
        }
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, body)
    }

    async fn post(
        &self,
        uri: &str,
        caller: Option<&PdpCaller>,
        body: Value,
    ) -> (StatusCode, Value) {
        self.post_raw(uri, caller, body.to_string()).await
    }

    /// Asks whether `caller` may perform `action` in `app` of `tenant` of `realm`.
    async fn evaluate_in(
        &self,
        realm: &str,
        tenant: Uuid,
        caller: &PdpCaller,
        app: &str,
        action: &str,
    ) -> (StatusCode, Value) {
        let uri = format!("/realms/{realm}/pdp/evaluate");
        let body = json!({
            "tenant_id": tenant,
            "app_id": app,
            "action": action,
            "resource": "order/42",
        });
        self.post(&uri, Some(caller), body).await
    }

    /// [`Self::evaluate_in`] the app `commerce`.
    async fn evaluate(
        &self,
        realm: &str,
        tenant: Uuid,
        caller: &PdpCaller,
        action: &str,
    ) -> (StatusCode, Value) {
        self.evaluate_in(realm, tenant, caller, "commerce", action)
            .await
    }

    /// Asserts a deny with `reason` in [`ECO`].
    async fn assert_denied(&self, tenant: Uuid, caller: &PdpCaller, action: &str, reason: &str) {
        let (status, body) = self.evaluate(ECO, tenant, caller, action).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{action}: {body}");
        assert_eq!(body["decision"], "deny", "{action}: {body}");
        assert_eq!(body["reason"], reason, "{action}: {body}");
    }

    /// Asserts an allow in [`ECO`] and returns whether it came from the cache.
    async fn assert_allowed(&self, tenant: Uuid, caller: &PdpCaller, action: &str) -> bool {
        let (status, body) = self.evaluate(ECO, tenant, caller, action).await;
        assert_eq!(status, StatusCode::OK, "{action}: {body}");
        assert_eq!(body["decision"], "allow", "{action}: {body}");
        body["cached"].as_bool().unwrap()
    }

    /// Grants `permissions` as role `staff` of `app`; returns the status and the `error`
    /// code or, for a success, the membership's permissions.
    async fn grant_in(
        &self,
        (realm, tenant, app): (&str, Uuid, &str),
        caller: &PdpCaller,
        grantee: Uuid,
        permissions: &[&str],
    ) -> (StatusCode, Value) {
        let uri = format!("/realms/{realm}/tenants/{tenant}/delegations/grant");
        let body = json!({
            "grantee_sub": grantee,
            "app_id": app,
            "role_key": "staff",
            "permissions": permissions,
        });
        let (status, body) = self.post(&uri, Some(caller), body).await;
        let key = if status == StatusCode::OK {
            "permissions"
        } else {
            "error"
        };
        (status, body[key].clone())
    }

    /// [`Self::grant_in`] the app `commerce`.
    async fn grant(
        &self,
        realm: &str,
        tenant: Uuid,
        caller: &PdpCaller,
        grantee: Uuid,
        permissions: &[&str],
    ) -> (StatusCode, Value) {
        self.grant_in((realm, tenant, "commerce"), caller, grantee, permissions)
            .await
    }

    /// Revokes role `role` of `app`; returns the status and the body.
    async fn revoke_in(
        &self,
        (realm, tenant, app): (&str, Uuid, &str),
        caller: &PdpCaller,
        grantee: Uuid,
        role: &str,
        end_sessions: bool,
    ) -> (StatusCode, Value) {
        let uri = format!("/realms/{realm}/tenants/{tenant}/delegations/revoke");
        let body = json!({
            "grantee_sub": grantee,
            "app_id": app,
            "role_key": role,
            "end_sessions": end_sessions,
        });
        self.post(&uri, Some(caller), body).await
    }

    /// [`Self::revoke_in`] the app `commerce` of [`ECO`].
    async fn revoke(
        &self,
        tenant: Uuid,
        caller: &PdpCaller,
        grantee: Uuid,
        role: &str,
        end_sessions: bool,
    ) -> (StatusCode, Value) {
        self.revoke_in(
            (ECO, tenant, "commerce"),
            caller,
            grantee,
            role,
            end_sessions,
        )
        .await
    }

    /// [`Self::revoke`], as the status and the `error` code.
    async fn revoke_refused(
        &self,
        tenant: Uuid,
        caller: &PdpCaller,
        grantee: Uuid,
        role: &str,
    ) -> (StatusCode, Value) {
        let (status, body) = self.revoke(tenant, caller, grantee, role, false).await;
        (status, body["error"].clone())
    }

    /// Asks until the allow of `orders:read`, which must not be cached yet, is answered from
    /// the cache, and returns a moment before it was stored. Caching it can take more than
    /// one request: a decision is not stored if any notification, such as another test's,
    /// reached the realm while it was being made.
    async fn warm(&self, tenant: Uuid, caller: &PdpCaller) -> Instant {
        let started = Instant::now();
        let mut asked = None;
        loop {
            let asking = Instant::now();
            if self.assert_allowed(tenant, caller, "orders:read").await {
                return asked.expect("the allow was cached before it was asked for");
            }
            asked = Some(asking);
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "the allow was never cached"
            );
        }
    }

    /// Waits until the listener has connected `times` times and the cache is serving.
    async fn wait_for_connection(&self, times: u64) {
        let listener = self.listener.as_ref().expect("a caching harness");
        let started = Instant::now();
        while listener.connections() < times || !self.cache.is_live() {
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "the listener did not connect"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Waits for `caller` to be denied `orders:read`, which must happen within `limit`.
    async fn wait_for_deny(&self, tenant: Uuid, caller: &PdpCaller, limit: Duration) -> Value {
        let started = Instant::now();
        loop {
            let (status, body) = self.evaluate(ECO, tenant, caller, "orders:read").await;
            if status == StatusCode::FORBIDDEN {
                return body;
            }
            assert!(
                started.elapsed() < limit,
                "still allowed from the cache after {limit:?}"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

fn forbidden(code: &str) -> (StatusCode, Value) {
    (StatusCode::FORBIDDEN, json!(code))
}

#[test]
fn live_tests_are_not_skipped_in_ci() {
    if std::env::var_os("CI").is_some() {
        assert!(
            cfg!(live_pg) && std::env::var_os("DATABASE_URL").is_some(),
            "CI must run the live PostgreSQL tests: DATABASE_URL was not set at build and run time"
        );
    }
}

// Blocker 9, first: no caller, no answer about anything else.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn every_route_answers_401_without_a_caller() {
    let h = harness().await;
    let tenant = Uuid::now_v7();
    let sub = Uuid::now_v7();
    let grant = json!({ "grantee_sub": sub, "app_id": "commerce", "role_key": "staff",
                        "permissions": ["orders:read"] });
    let requests = [
        (
            format!("/realms/{ECO}/pdp/evaluate"),
            json!({ "tenant_id": tenant, "app_id": "commerce", "action": "orders:read" })
                .to_string(),
        ),
        (
            format!("/realms/{ECO}/tenants/{tenant}/delegations/grant"),
            grant.to_string(),
        ),
        (
            format!("/realms/{ECO}/tenants/{tenant}/delegations/revoke"),
            json!({ "grantee_sub": sub, "app_id": "commerce", "role_key": "staff" }).to_string(),
        ),
        // Requests that are malformed as well: still a 401, not a 400 or a 403.
        (
            format!("/realms/{ECO}/pdp/evaluate"),
            r#"{"tenant_id": "#.to_owned(),
        ),
        (
            format!("/realms/{ECO}/tenants/not-a-tenant/delegations/grant"),
            "[]".to_owned(),
        ),
        (
            format!("/realms/{OTHER}/tenants/{tenant}/delegations/revoke"),
            String::new(),
        ),
    ];
    for (uri, body) in requests {
        let (status, answer) = h.post_raw(&uri, None, body.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri} {body}: {answer}");
        assert_eq!(answer, json!({ "error": "unauthenticated" }));
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn an_action_is_allowed_only_with_scope_and_permission() {
    let h = harness().await;
    let (tenant, sub) = h.seed_member(ECO, &["orders:*", "payout:execute"]).await;
    let scopes = ["orders:read", "payout:execute", "products:read"];
    let member = caller(ECO, tenant, sub, &scopes);

    assert!(!h.assert_allowed(tenant, &member, "orders:read").await);
    assert!(!h.assert_allowed(tenant, &member, "payout:execute").await);
    // Scope without permission, and permission without scope.
    h.assert_denied(tenant, &member, "products:read", "missing_permission")
        .await;
    h.assert_denied(tenant, &member, "orders:write", "missing_scope")
        .await;
    // A wildcard scope is just a string that is not the action.
    let wildcard = caller(ECO, tenant, sub, &["orders:*"]);
    h.assert_denied(tenant, &wildcard, "orders:read", "missing_scope")
        .await;

    // Every deny and the high-risk allow were audited; the low-risk allow was not.
    let denies = h
        .audit_count(ECO, tenant, sub, EVENT_DECISION, "deny")
        .await;
    let allows = h
        .audit_count(ECO, tenant, sub, EVENT_DECISION, "allow")
        .await;
    assert_eq!((denies, allows), (3, 1));
    let (outcome, actor, metadata) = h.last_audit(tenant, sub, EVENT_DECISION).await;
    assert_eq!((outcome.as_str(), actor), ("deny", None));
    assert_eq!(
        metadata,
        json!({
            "reason": "missing_scope",
            "app_id": "commerce",
            "action": "orders:read",
            "resource": "order/42",
            "target_realm_id": ECO,
            "target_tenant_id": tenant,
        })
    );

    // A malformed or wildcard action is not a question.
    for action in ["orders:*", "*", "Orders Read", ""] {
        let (status, body) = h.evaluate(ECO, tenant, &member, action).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{action:?}: {body}");
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn another_tenant_or_realm_is_always_denied() {
    let h = harness().await;
    let (tenant_a, sub) = h.seed_member(ECO, &["orders:read"]).await;
    let (tenant_b, _) = h.seed_member(ECO, &["orders:read"]).await;
    // The subject is a member of tenant B too: the session's tenant is what counts.
    h.seed_membership(ECO, tenant_b, sub, "staff", &["orders:read"])
        .await;
    let in_a = caller(ECO, tenant_a, sub, &["orders:read"]);

    assert!(!h.assert_allowed(tenant_a, &in_a, "orders:read").await);
    h.assert_denied(tenant_b, &in_a, "orders:read", "cross_tenant")
        .await;
    // A realm-level session has no tenant at all.
    let mut realm_level = in_a.clone();
    realm_level.principal.tenant_id = None;
    h.assert_denied(tenant_a, &realm_level, "orders:read", "cross_tenant")
        .await;

    // The same subject id and tenant id, asked about in another realm.
    let (status, body) = h.evaluate(OTHER, tenant_a, &in_a, "orders:read").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason"], "cross_realm");
    // A session of another realm, asking about this one.
    let foreign = caller(OTHER, tenant_a, sub, &["orders:read"]);
    h.assert_denied(tenant_a, &foreign, "orders:read", "cross_realm")
        .await;

    // Refusals are recorded where the caller is signed in. The realm-level session's is a
    // realm-level event, which no tenant sees.
    for (realm, tenant, expected) in [(ECO, tenant_a, 2), (OTHER, tenant_a, 1), (ECO, tenant_b, 0)]
    {
        let denies = h
            .audit_count(realm, tenant, sub, EVENT_DECISION, "deny")
            .await;
        assert_eq!(denies, expected, "{realm}");
    }
}

// Blocker 9: who is asking, then where, and only then what.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn the_boundary_is_checked_before_the_request_is_validated() {
    let h = harness().await;
    let (tenant, sub) = h.seed_admin(ECO, &["orders:*"]).await;
    let (elsewhere, _) = h.seed_member(ECO, &["orders:*"]).await;
    let staff = h.seed_colleague(ECO, tenant).await;
    let member = admin(ECO, tenant, sub, &["orders:read"]);
    let broken = r#"{"grantee_sub": "#;

    // Evaluate: the tenant is in the body.
    let evaluate = async |realm: &str, body: Value| {
        let uri = format!("/realms/{realm}/pdp/evaluate");
        let (status, answer) = h.post(&uri, Some(&member), body).await;
        let code = if status == StatusCode::FORBIDDEN {
            answer["reason"].clone()
        } else {
            answer["error"].clone()
        };
        (status, code)
    };
    let invalid = (StatusCode::BAD_REQUEST, json!("invalid_request"));
    let empty_action =
        |tenant: Value| json!({ "tenant_id": tenant, "app_id": "commerce", "action": "" });
    assert_eq!(
        evaluate(ECO, empty_action(json!(elsewhere))).await,
        forbidden("cross_tenant")
    );
    assert_eq!(
        evaluate(ECO, empty_action(json!("not-a-tenant"))).await,
        forbidden("cross_tenant")
    );
    assert_eq!(
        evaluate(ECO, json!({ "tenant_id": 7 })).await,
        forbidden("cross_tenant")
    );
    assert_eq!(
        evaluate(OTHER, empty_action(json!(tenant))).await,
        forbidden("cross_realm")
    );
    assert_eq!(evaluate(OTHER, json!([])).await, forbidden("cross_realm"));
    assert_eq!(
        evaluate("NOT%20A%20REALM", json!({})).await,
        forbidden("cross_realm")
    );
    // Inside the boundary the same requests are malformed.
    assert_eq!(evaluate(ECO, empty_action(json!(tenant))).await, invalid);
    assert_eq!(evaluate(ECO, json!({ "tenant_id": tenant })).await, invalid);
    assert_eq!(
        evaluate(ECO, json!({ "action": "orders:read" })).await,
        invalid
    );
    assert_eq!(evaluate(ECO, json!([])).await, invalid);

    // Delegation: the tenant is in the path.
    for route in ["grant", "revoke"] {
        let send = async |realm: &str, tenant: &str, body: String| {
            let uri = format!("/realms/{realm}/tenants/{tenant}/delegations/{route}");
            let (status, answer) = h.post_raw(&uri, Some(&member), body).await;
            (status, answer["error"].clone())
        };
        let unnamed =
            json!({ "grantee_sub": staff, "app_id": "", "role_key": "", "permissions": [] });
        for body in [broken.to_owned(), String::new(), unnamed.to_string()] {
            assert_eq!(
                send(ECO, &elsewhere.to_string(), body.clone()).await,
                forbidden("cross_tenant"),
                "{route} {body}"
            );
            assert_eq!(
                send(ECO, "not-a-tenant", body.clone()).await,
                forbidden("cross_tenant"),
                "{route} {body}"
            );
            assert_eq!(
                send(OTHER, &tenant.to_string(), body.clone()).await,
                forbidden("cross_realm"),
                "{route} {body}"
            );
            assert_eq!(
                send(ECO, &tenant.to_string(), body.clone()).await,
                invalid,
                "{route} {body}"
            );
        }
    }
    // Every refusal was recorded for the caller; the malformed requests were not decisions.
    let denies = h
        .audit_count(ECO, tenant, sub, EVENT_DECISION, "deny")
        .await;
    assert_eq!(denies, 6);
    for event in [EVENT_GRANT_DENIED, EVENT_REVOKE_DENIED] {
        // The body of a caller outside the boundary is not read, so none of the nine
        // refusals names the grantee it may have held.
        let about_caller = h.audit_count(ECO, tenant, sub, event, "deny").await;
        let about_grantee = h.audit_count(ECO, tenant, staff, event, "deny").await;
        assert_eq!((about_caller, about_grantee), (9, 0), "{event}");
    }
}

// A caller outside the realm or tenant of the path is refused before its body is read: no
// body, however large, turns the 403 into a 413.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn the_boundary_is_checked_before_the_body_is_read() {
    let h = harness().await;
    let (tenant, sub) = h.seed_admin(ECO, &["orders:*"]).await;
    let (elsewhere, _) = h.seed_member(ECO, &["orders:*"]).await;
    let member = admin(ECO, tenant, sub, &["orders:read"]);
    // Well over what the router reads, and not JSON either.
    let oversized = "x".repeat(8 << 20);
    let send = async |uri: String| {
        let (status, answer) = h.post_raw(&uri, Some(&member), oversized.clone()).await;
        let code = if answer["error"].is_null() {
            answer["reason"].clone()
        } else {
            answer["error"].clone()
        };
        (status, code)
    };

    // Inside the boundary the body is read, and is too large.
    let too_large = (StatusCode::PAYLOAD_TOO_LARGE, Value::Null);
    assert_eq!(send(format!("/realms/{ECO}/pdp/evaluate")).await, too_large);
    for route in ["grant", "revoke"] {
        let uri = format!("/realms/{ECO}/tenants/{tenant}/delegations/{route}");
        assert_eq!(send(uri).await, too_large, "{route}");
    }

    // Outside it, it is not.
    for realm in [OTHER, "NOT%20A%20REALM", "%FF"] {
        let answer = send(format!("/realms/{realm}/pdp/evaluate")).await;
        assert_eq!(answer, forbidden("cross_realm"), "{realm}");
    }
    for route in ["grant", "revoke"] {
        for (realm, tenant, code) in [
            (ECO, elsewhere.to_string(), "cross_tenant"),
            (ECO, "not-a-tenant".to_owned(), "cross_tenant"),
            (OTHER, tenant.to_string(), "cross_realm"),
            (OTHER, elsewhere.to_string(), "cross_realm"),
            ("%FF", tenant.to_string(), "cross_realm"),
        ] {
            let uri = format!("/realms/{realm}/tenants/{tenant}/delegations/{route}");
            assert_eq!(send(uri).await, forbidden(code), "{route} {realm} {tenant}");
        }
    }
    // A realm-level session has no tenant to be inside of.
    let mut realm_level = member.clone();
    realm_level.principal.tenant_id = None;
    let uri = format!("/realms/{ECO}/tenants/{tenant}/delegations/grant");
    let (status, answer) = h
        .post_raw(&uri, Some(&realm_level), oversized.clone())
        .await;
    assert_eq!((status, answer["error"].clone()), forbidden("cross_tenant"));

    // Every one of these refusals was recorded.
    let denies = h
        .audit_count(ECO, tenant, sub, EVENT_DECISION, "deny")
        .await;
    assert_eq!(denies, 3);
    for event in [EVENT_GRANT_DENIED, EVENT_REVOKE_DENIED] {
        let denies = h.audit_count(ECO, tenant, sub, event, "deny").await;
        assert_eq!(denies, 5, "{event}");
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn inactive_or_stale_state_is_denied() {
    let h = harness().await;
    let scope = &["orders:read"];
    let denied = async |tenant: Uuid, sub: Uuid, reason: &str| {
        let caller = caller(ECO, tenant, sub, scope);
        h.assert_denied(tenant, &caller, "orders:read", reason)
            .await;
    };

    // No membership; a subject that does not exist; one of another realm.
    let tenant = h.seed_tenant(ECO).await;
    let outsider = h.seed_subject(ECO).await;
    denied(tenant, outsider, "no_membership").await;
    denied(tenant, Uuid::now_v7(), "subject_inactive").await;
    denied(tenant, h.seed_subject(OTHER).await, "subject_inactive").await;
    // A tenant that does not exist.
    denied(Uuid::now_v7(), outsider, "tenant_inactive").await;

    // A revoked membership.
    let (tenant, sub) = h.seed_member(ECO, scope).await;
    let member = caller(ECO, tenant, sub, scope);
    assert!(!h.assert_allowed(tenant, &member, "orders:read").await);
    h.execute(tenant, REVOKE_MEMBERSHIPS, sub).await;
    denied(tenant, sub, "no_membership").await;

    // A session older, or newer, than the subject's session_version.
    let (tenant, sub) = h.seed_member(ECO, scope).await;
    h.execute(tenant, NEXT_SESSION_VERSION, sub).await;
    denied(tenant, sub, "session_superseded").await;
    let mut session = caller(ECO, tenant, sub, scope);
    session.session_version = 3;
    h.assert_denied(tenant, &session, "orders:read", "session_superseded")
        .await;
    session.session_version = 2;
    assert!(!h.assert_allowed(tenant, &session, "orders:read").await);

    // A suspended subject, then a suspended tenant.
    h.execute(tenant, SUSPEND_SUBJECT, sub).await;
    h.assert_denied(tenant, &session, "orders:read", "subject_inactive")
        .await;
    let (tenant, sub) = h.seed_member(ECO, scope).await;
    h.execute(tenant, SUSPEND_TENANT, tenant).await;
    denied(tenant, sub, "tenant_inactive").await;
}

const HIGH_RISK: [&str; 6] = [
    "payout:execute",
    "key:rotate",
    "role:grant",
    "permission:update",
    "passkey:delete",
    "delete:account",
];

/// A member holding, and carrying as scopes, every high-risk action and `orders:read`.
async fn seed_privileged(h: &Harness) -> (Uuid, Uuid, PdpCaller) {
    let mut held = HIGH_RISK.to_vec();
    held.push("orders:read");
    let (tenant, sub) = h.seed_member(ECO, &held).await;
    (tenant, sub, caller(ECO, tenant, sub, &held))
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn delegated_callers_are_denied_high_risk_actions() {
    let h = harness().await;
    let (tenant, sub, own) = seed_privileged(&h).await;

    for delegated in [acting(own.clone()), read_only(own.clone())] {
        for action in HIGH_RISK {
            h.assert_denied(tenant, &delegated, action, "delegated_caller_forbidden")
                .await;
        }
        assert!(!h.assert_allowed(tenant, &delegated, "orders:read").await);
    }
    for action in HIGH_RISK {
        assert!(!h.assert_allowed(tenant, &own, action).await);
    }
    let denies = h
        .audit_count(ECO, tenant, sub, EVENT_DECISION, "deny")
        .await;
    let allows = h
        .audit_count(ECO, tenant, sub, EVENT_DECISION, "allow")
        .await;
    assert_eq!((denies, allows), (12, 6));

    // The agent's refusal names the agent as the actor.
    let agent = acting(own);
    let agent_sub = agent.principal.act.as_ref().unwrap().current().sub;
    h.assert_denied(
        tenant,
        &agent,
        "payout:execute",
        "delegated_caller_forbidden",
    )
    .await;
    let (_, actor, _) = h.last_audit(tenant, sub, EVENT_DECISION).await;
    assert_eq!(actor, Some(agent_sub.to_string()));
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_recovery_cooldown_denies_high_risk_actions() {
    let h = harness().await;
    let (tenant, sub, own) = seed_privileged(&h).await;

    // A cooldown that has ended locks nothing.
    h.seed_cooldown(sub, -1).await;
    assert!(!h.assert_allowed(tenant, &own, "payout:execute").await);

    h.seed_cooldown(sub, 24).await;
    for action in HIGH_RISK {
        let (status, body) = h.evaluate(ECO, tenant, &own, action).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{action}: {body}");
        assert_eq!(body["reason"], "recovery_cooldown", "{action}");
        assert!(body["locked_until"].as_i64().unwrap() > 0, "{body}");
    }
    assert!(!h.assert_allowed(tenant, &own, "orders:read").await);
    let denies = h
        .audit_count(ECO, tenant, sub, EVENT_DECISION, "deny")
        .await;
    assert_eq!(denies, 6);
    let (_, _, metadata) = h.last_audit(tenant, sub, EVENT_DECISION).await;
    assert_eq!(metadata["reason"], "recovery_cooldown");
    assert!(metadata["locked_until"].is_i64(), "{metadata}");

    // Somebody else's cooldown is not this subject's.
    let (other_tenant, _, other) = seed_privileged(&h).await;
    assert!(
        !h.assert_allowed(other_tenant, &other, "payout:execute")
            .await
    );
}

// Blocker 5: a high-risk action needs an authentication that was strong and is recent.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_high_risk_action_needs_a_fresh_step_up() {
    let h = harness().await;
    let (tenant, sub, own) = seed_privileged(&h).await;
    let with = |step_up: Option<StepUp>| PdpCaller {
        step_up,
        ..own.clone()
    };

    let insufficient = [
        // The credential says nothing about the authentication.
        None,
        // A password; half a passkey; an empty claim.
        Some(authenticated(&["pwd"], 0)),
        Some(authenticated(&["hwk"], 0)),
        Some(authenticated(&["uv", "pwd"], 0)),
        Some(authenticated(&[], 0)),
        // Strong, but too long ago, or dated in the future.
        Some(authenticated(&["hwk", "uv"], 301)),
        Some(authenticated(&["mfa"], 86_400)),
        Some(authenticated(&["mfa"], -600)),
    ];
    let attempts = insufficient.len();
    for step_up in insufficient {
        let weak = with(step_up);
        for action in HIGH_RISK {
            h.assert_denied(tenant, &weak, action, "step_up_required")
                .await;
        }
        // Everything else goes on as before.
        assert!(!h.assert_allowed(tenant, &weak, "orders:read").await);
    }
    let denies = h
        .audit_count(ECO, tenant, sub, EVENT_DECISION, "deny")
        .await;
    assert_eq!(usize::try_from(denies).unwrap(), attempts * HIGH_RISK.len());
    let (_, _, metadata) = h.last_audit(tenant, sub, EVENT_DECISION).await;
    assert_eq!(metadata["reason"], "step_up_required");

    for amr in [&["mfa"][..], &["hwk", "uv"], &["pwd", "otp", "mfa"]] {
        let strong = with(Some(authenticated(amr, 240)));
        for action in HIGH_RISK {
            assert!(!h.assert_allowed(tenant, &strong, action).await);
        }
    }

    // Granting and revoking are high-risk actions themselves.
    let (tenant, owner_sub) = h.seed_admin(ECO, &["orders:*"]).await;
    let staff = h.seed_colleague(ECO, tenant).await;
    h.seed_membership(ECO, tenant, staff, "clerk", &["orders:read"])
        .await;
    let owner = admin(ECO, tenant, owner_sub, &["orders:read"]);
    for step_up in [None, Some(authenticated(&["hwk", "uv"], 301))] {
        let weak = PdpCaller {
            step_up,
            ..owner.clone()
        };
        let answer = h.grant(ECO, tenant, &weak, staff, &["orders:read"]).await;
        assert_eq!(answer, forbidden("step_up_required"));
        let answer = h.revoke_refused(tenant, &weak, staff, "clerk").await;
        assert_eq!(answer, forbidden("step_up_required"));
    }
    assert_eq!(h.memberships(tenant, staff).await.len(), 1);
    let answer = h.grant(ECO, tenant, &owner, staff, &["orders:read"]).await;
    assert_eq!(answer.0, StatusCode::OK);
}

// Blocker 4: what a subject holds in one app says nothing about another.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn permissions_of_one_app_do_not_count_in_another() {
    let h = caching_harness().await;
    let (tenant, sub) = h.seed_admin(ECO, &["orders:*", "payout:execute"]).await;
    h.seed_app_membership(ECO, tenant, sub, ("billing", "viewer"), &["invoices:read"])
        .await;
    let scopes = ["orders:read", "invoices:read", "payout:execute"];
    let member = admin(ECO, tenant, sub, &scopes);
    let ask = async |app: &str, action: &str| {
        let (status, body) = h.evaluate_in(ECO, tenant, &member, app, action).await;
        (status, body["reason"].clone())
    };
    let allowed = (StatusCode::OK, Value::Null);

    assert_eq!(ask("billing", "invoices:read").await, allowed);
    assert_eq!(ask("commerce", "payout:execute").await, allowed);
    // The permission exists, in the other app.
    assert_eq!(
        ask("billing", "orders:read").await,
        forbidden("missing_permission")
    );
    assert_eq!(
        ask("billing", "payout:execute").await,
        forbidden("missing_permission")
    );
    assert_eq!(
        ask("commerce", "invoices:read").await,
        forbidden("missing_permission")
    );
    // An app the subject has no membership for at all.
    assert_eq!(ask("crm", "orders:read").await, forbidden("no_membership"));
    // A cached allow answers for its own app only.
    h.warm(tenant, &member).await;
    assert_eq!(
        ask("billing", "orders:read").await,
        forbidden("missing_permission")
    );
    assert_eq!(ask("crm", "orders:read").await, forbidden("no_membership"));

    // Delegation: the right to delegate in commerce is no right to delegate in billing.
    let staff = h.seed_colleague(ECO, tenant).await;
    h.seed_app_membership(
        ECO,
        tenant,
        staff,
        ("billing", "viewer"),
        &["invoices:read"],
    )
    .await;
    let billing = (ECO, tenant, "billing");
    for permission in ["invoices:read", "orders:read"] {
        let answer = h.grant_in(billing, &member, staff, &[permission]).await;
        assert_eq!(answer, forbidden("missing_permission"), "{permission}");
    }
    let (status, body) = h.revoke_in(billing, &member, staff, "viewer", false).await;
    assert_eq!(
        (status, body["error"].clone()),
        forbidden("missing_permission")
    );
    // And the right to delegate in billing does not reach what is held in commerce.
    let biller = h.seed_subject(ECO).await;
    h.seed_membership(ECO, tenant, biller, "buyer", &["orders:*"])
        .await;
    let held = [&["invoices:read"][..], &DELEGATION[..]].concat();
    h.seed_app_membership(ECO, tenant, biller, ("billing", "lead"), &held)
        .await;
    let biller = admin(ECO, tenant, biller, &["orders:read", "invoices:read"]);
    let answer = h.grant_in(billing, &biller, staff, &["orders:read"]).await;
    assert_eq!(answer, forbidden("exceeds_permission_ceiling"));
    let answer = h
        .grant_in((ECO, tenant, "commerce"), &biller, staff, &["orders:read"])
        .await;
    assert_eq!(answer, forbidden("missing_permission"));
    // A role of the same name in commerce is not the one in billing.
    h.seed_membership(ECO, tenant, staff, "viewer", &["orders:*"])
        .await;
    let (status, body) = h.revoke_in(billing, &biller, staff, "viewer", false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let left = h.memberships(tenant, staff).await;
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(left[0].1, ["orders:*"]);
    let answer = h
        .grant_in(billing, &biller, staff, &["invoices:read"])
        .await;
    assert_eq!(answer, (StatusCode::OK, json!(["invoices:read"])));
}

// SEC-17: one permission outside the grantor's own is enough to refuse the whole grant.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec17_a_grant_beyond_the_grantors_permissions_is_refused() {
    let h = harness().await;
    let (tenant, owner_sub) = h.seed_admin(ECO, &["products:*", "finance:read"]).await;
    // The credential carries everything that is asked for below: what refuses is the
    // database.
    let carried = [
        "products:write",
        "products:read",
        "products",
        "finance:write",
        "finance:read",
        "finance:*",
        "orders:read",
    ];
    let owner = admin(ECO, tenant, owner_sub, &carried);
    let staff = h.seed_colleague(ECO, tenant).await;

    let refused: [(&[&str], &str); 7] = [
        (
            &["products:write", "finance:write"],
            "exceeds_permission_ceiling",
        ),
        (&["finance:*"], "exceeds_permission_ceiling"),
        (&["orders:read"], "exceeds_permission_ceiling"),
        (&["products"], "exceeds_permission_ceiling"),
        (
            &["products:read", "admin:users:read"],
            "internal_admin_delegation",
        ),
        (&["admin"], "internal_admin_delegation"),
        (&["*"], "internal_admin_delegation"),
    ];
    for (permissions, code) in refused {
        let answer = h.grant(ECO, tenant, &owner, staff, permissions).await;
        assert_eq!(answer, forbidden(code), "{permissions:?}");
    }
    assert_eq!(h.memberships(tenant, staff).await.len(), 0);
    let denies = h
        .audit_count(ECO, tenant, staff, EVENT_GRANT_DENIED, "deny")
        .await;
    assert_eq!(denies, 7);
    let (_, actor, metadata) = h.last_audit(tenant, staff, EVENT_GRANT_DENIED).await;
    assert_eq!(actor, Some(owner_sub.to_string()));
    assert_eq!(metadata["reason"], "internal_admin_delegation");
    assert_eq!(metadata["permissions"], json!(["*"]));

    // Even a grantor that holds everything cannot hand out the admin namespace.
    let (root_tenant, root_sub) = h.seed_admin(ECO, &["*", "admin:*"]).await;
    let root = admin(ECO, root_tenant, root_sub, &["admin:users:read"]);
    let root_staff = h.seed_colleague(ECO, root_tenant).await;
    let answer = h
        .grant(ECO, root_tenant, &root, root_staff, &["admin:users:read"])
        .await;
    assert_eq!(answer, forbidden("internal_admin_delegation"));

    // Blocker 2: the ceiling is what the grantor holds and its credential carries. This
    // session carries one permission of the many the grantor holds.
    let narrow = admin(ECO, tenant, owner_sub, &["products:read"]);
    for permissions in [
        &["products:write"][..],
        &["finance:read"],
        &["products:read", "finance:read"],
        // The pattern it holds, but carries only one action of.
        &["products:*"],
    ] {
        let answer = h.grant(ECO, tenant, &narrow, staff, permissions).await;
        assert_eq!(
            answer,
            forbidden("exceeds_permission_ceiling"),
            "{permissions:?}"
        );
    }
    assert_eq!(h.memberships(tenant, staff).await.len(), 0);
    let answer = h
        .grant(ECO, tenant, &narrow, staff, &["products:read"])
        .await;
    assert_eq!(answer, (StatusCode::OK, json!(["products:read"])));

    // Within the ceiling. A second grant to the same role adds to it.
    let all = ["finance:read", "products:read", "products:write"];
    let answer = h.grant(ECO, tenant, &owner, staff, &all[..1]).await;
    assert_eq!(answer, (StatusCode::OK, json!(&all[..2])));
    let answer = h.grant(ECO, tenant, &owner, staff, &all[1..]).await;
    assert_eq!(answer, (StatusCode::OK, json!(all)));
    let stored = [(
        "staff".to_owned(),
        all.map(str::to_owned).to_vec(),
        owner_sub,
    )];
    assert_eq!(h.memberships(tenant, staff).await, stored);
    let grants = h
        .audit_count(ECO, tenant, staff, EVENT_GRANTED, "allow")
        .await;
    assert_eq!(grants, 3);
    let (_, actor, metadata) = h.last_audit(tenant, staff, EVENT_GRANTED).await;
    assert_eq!(actor, Some(owner_sub.to_string()));
    assert_eq!(metadata["app_id"], "commerce");
    assert_eq!(metadata["role_key"], "staff");
    assert_eq!(metadata["permissions"], json!(&all[1..]));

    // Nobody grants to itself.
    let answer = h
        .grant(ECO, tenant, &owner, owner_sub, &["products:read"])
        .await;
    assert_eq!(answer, forbidden("self_delegation"));

    // Malformed requests.
    for permissions in [&[][..], &["Products:Write"], &["a:*:b"]] {
        let answer = h.grant(ECO, tenant, &owner, staff, permissions).await;
        assert_eq!(answer.0, StatusCode::BAD_REQUEST, "{permissions:?}");
    }
}

// Blocker 1: being a member, even one that holds much, is not being allowed to delegate.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn delegation_needs_the_delegation_permission_and_scope() {
    let h = harness().await;
    let (tenant, owner_sub) = h.seed_admin(ECO, &["products:*"]).await;
    let staff = h.seed_colleague(ECO, tenant).await;
    h.seed_membership(ECO, tenant, staff, "clerk", &["products:read"])
        .await;
    let read = &["products:read"];
    let attempt = async |by: &PdpCaller| {
        let granted = h.grant(ECO, tenant, by, staff, read).await;
        let revoked = h.revoke_refused(tenant, by, staff, "clerk").await;
        (granted, revoked)
    };
    let both = |code: &str| (forbidden(code), forbidden(code));

    // An ordinary member holding everything there is to hand out, whatever its credential
    // claims.
    let peer = h.seed_subject(ECO).await;
    h.seed_membership(ECO, tenant, peer, "manager", &["products:*", "orders:*"])
        .await;
    let peer_caller = admin(ECO, tenant, peer, read);
    assert_eq!(attempt(&peer_caller).await, both("missing_permission"));
    // A wildcard that happens to cover the delegation permission is not held either way
    // without the scope; and the owner's own session without the scopes is refused too.
    let unscoped = caller(ECO, tenant, owner_sub, read);
    assert_eq!(attempt(&unscoped).await, both("missing_scope"));
    let wildcard = caller(ECO, tenant, owner_sub, &["delegation:*", "products:read"]);
    assert_eq!(attempt(&wildcard).await, both("missing_scope"));
    assert_eq!(h.memberships(tenant, staff).await.len(), 1);
    for (event, expected) in [(EVENT_GRANT_DENIED, 3), (EVENT_REVOKE_DENIED, 3)] {
        let denies = h.audit_count(ECO, tenant, staff, event, "deny").await;
        assert_eq!(denies, expected, "{event}");
    }

    // The two directions are separate permissions, and separate scopes.
    let granter = h.seed_subject(ECO).await;
    let held = ["products:*", PERMISSION_DELEGATION_GRANT];
    h.seed_membership(ECO, tenant, granter, "granter", &held)
        .await;
    let granter = admin(ECO, tenant, granter, read);
    let answer = h.revoke_refused(tenant, &granter, staff, "clerk").await;
    assert_eq!(answer, forbidden("missing_permission"));
    let answer = h.grant(ECO, tenant, &granter, staff, read).await;
    assert_eq!(answer.0, StatusCode::OK);

    let revoker = h.seed_subject(ECO).await;
    let held = ["products:*", PERMISSION_DELEGATION_REVOKE];
    h.seed_membership(ECO, tenant, revoker, "revoker", &held)
        .await;
    let revoker = admin(ECO, tenant, revoker, read);
    let answer = h.grant(ECO, tenant, &revoker, staff, read).await;
    assert_eq!(answer, forbidden("missing_permission"));
    let scoped_to_grant = caller(
        ECO,
        tenant,
        owner_sub,
        &[PERMISSION_DELEGATION_GRANT, "products:read"],
    );
    let answer = h
        .revoke_refused(tenant, &scoped_to_grant, staff, "clerk")
        .await;
    assert_eq!(answer, forbidden("missing_scope"));
    let (status, body) = h.revoke(tenant, &revoker, staff, "clerk", false).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The right to delegate is handed on like any other permission: explicitly, by one
    // that holds it and whose session carries it.
    let staff_caller = admin(ECO, tenant, staff, read);
    let intern = h.seed_colleague(ECO, tenant).await;
    let answer = h.grant(ECO, tenant, &staff_caller, intern, read).await;
    assert_eq!(answer, forbidden("missing_permission"));
    let owner = admin(ECO, tenant, owner_sub, read);
    let answer = h
        .grant(ECO, tenant, &owner, staff, &[PERMISSION_DELEGATION_GRANT])
        .await;
    assert_eq!(answer.0, StatusCode::OK);
    let answer = h.grant(ECO, tenant, &staff_caller, intern, read).await;
    assert_eq!(answer.0, StatusCode::OK);
    // Still no further than what it holds itself.
    let wider = admin(ECO, tenant, staff, &["products:write"]);
    let answer = h
        .grant(ECO, tenant, &wider, intern, &["products:write"])
        .await;
    assert_eq!(answer, forbidden("exceeds_permission_ceiling"));
}

// SEC-17: seller A's owner has no say in seller B, whatever it claims.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec17_a_grant_in_another_tenant_or_realm_is_refused() {
    let h = harness().await;
    let (tenant_a, owner_a) = h.seed_admin(ECO, &["products:*"]).await;
    let (tenant_b, _) = h.seed_admin(ECO, &["products:*"]).await;
    let staff = h.seed_colleague(ECO, tenant_b).await;
    let read = &["products:read"];

    // A session of tenant A, used on tenant B's URL.
    let in_a = admin(ECO, tenant_a, owner_a, read);
    let answer = h.grant(ECO, tenant_b, &in_a, staff, read).await;
    assert_eq!(answer, forbidden("cross_tenant"));
    // A session that claims tenant B, where the subject holds nothing.
    let claims_b = admin(ECO, tenant_b, owner_a, read);
    let answer = h.grant(ECO, tenant_b, &claims_b, staff, read).await;
    assert_eq!(answer, forbidden("no_membership"));
    // Another realm's URL, and another realm's session.
    let answer = h.grant(OTHER, tenant_a, &in_a, staff, read).await;
    assert_eq!(answer, forbidden("cross_realm"));
    let foreign = admin(OTHER, tenant_a, owner_a, read);
    let answer = h.grant(ECO, tenant_a, &foreign, staff, read).await;
    assert_eq!(answer, forbidden("cross_realm"));
    // A grantee of another realm, one that does not exist, and a suspended one.
    let suspended = h.seed_colleague(ECO, tenant_a).await;
    h.execute(tenant_a, SUSPEND_SUBJECT, suspended).await;
    for grantee in [h.seed_subject(OTHER).await, Uuid::now_v7(), suspended] {
        let answer = h.grant(ECO, tenant_a, &in_a, grantee, read).await;
        assert_eq!(answer, forbidden("grantee_inactive"));
    }

    assert_eq!(h.memberships(tenant_a, staff).await.len(), 0);
    assert_eq!(h.memberships(tenant_b, staff).await.len(), 0);
    // Refusals are recorded where the caller is signed in, and those at the boundary about
    // the caller: what it sent was not read. Tenant B sees only the attempt made with a
    // session of its own, which got far enough to name the grantee.
    for (realm, tenant, by_boundary, inside) in [
        (ECO, tenant_a, 2, 0),
        (ECO, tenant_b, 0, 1),
        (OTHER, tenant_a, 1, 0),
    ] {
        let about_caller = h
            .audit_count(realm, tenant, owner_a, EVENT_GRANT_DENIED, "deny")
            .await;
        let about_grantee = h
            .audit_count(realm, tenant, staff, EVENT_GRANT_DENIED, "deny")
            .await;
        assert_eq!(
            (about_caller, about_grantee),
            (by_boundary, inside),
            "{realm}"
        );
    }
}

// Blocker 3: a grant admits nobody to the tenant, and a revocation reaches nobody outside.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn the_grantee_must_be_a_member_of_the_tenant() {
    let h = harness().await;
    let (tenant_a, owner_a) = h.seed_admin(ECO, &["products:*"]).await;
    let read = &["products:read"];
    let owner = admin(ECO, tenant_a, owner_a, read);

    // Active subjects of the realm: one that belongs nowhere, the owner of another tenant
    // (holding the very role that is named), and one that used to belong here.
    let outsider = h.seed_subject(ECO).await;
    let (tenant_b, neighbour) = h.seed_admin(ECO, &["products:*"]).await;
    let former = h.seed_subject(ECO).await;
    h.seed_membership(ECO, tenant_a, former, "owner", read)
        .await;
    h.execute(tenant_a, REVOKE_MEMBERSHIPS, former).await;
    for grantee in [outsider, neighbour, former] {
        let answer = h.grant(ECO, tenant_a, &owner, grantee, read).await;
        assert_eq!(answer, forbidden("grantee_not_member"));
        let answer = h.revoke_refused(tenant_a, &owner, grantee, "owner").await;
        assert_eq!(answer, forbidden("grantee_not_member"));
        let (status, body) = h.revoke(tenant_a, &owner, grantee, "owner", true).await;
        assert_eq!(
            (status, body["error"].clone()),
            forbidden("grantee_not_member")
        );
        assert_eq!(h.memberships(tenant_a, grantee).await.len(), 0);
        for event in [EVENT_GRANT_DENIED, EVENT_REVOKE_DENIED] {
            let (_, actor, metadata) = h.last_audit(tenant_a, grantee, event).await;
            assert_eq!(actor, Some(owner_a.to_string()));
            assert_eq!(metadata["reason"], "grantee_not_member", "{event}");
        }
    }
    // The neighbour's standing at home is untouched, sessions included.
    assert_eq!(h.memberships(tenant_b, neighbour).await.len(), 1);
    let at_home = caller(ECO, tenant_b, neighbour, read);
    assert!(!h.assert_allowed(tenant_b, &at_home, "products:read").await);

    // A member of the tenant, of whatever app, can be granted to; a member without the
    // named role has no such membership.
    let colleague = h.seed_subject(ECO).await;
    h.seed_app_membership(ECO, tenant_a, colleague, ("billing", "viewer"), &[])
        .await;
    let answer = h.revoke_refused(tenant_a, &owner, colleague, "staff").await;
    assert_eq!(
        answer,
        (StatusCode::NOT_FOUND, json!("membership_not_found"))
    );
    let answer = h.grant(ECO, tenant_a, &owner, colleague, read).await;
    assert_eq!(answer, (StatusCode::OK, json!(read)));
}

/// Seeds an owner and a staff member, lets `spoil` change the owner's session or standing,
/// and asserts that both a grant and a revocation by the owner are then refused with `code`,
/// audited, and change nothing.
async fn assert_standing_lost(
    h: &Harness,
    code: &str,
    spoil: impl AsyncFnOnce(&Harness, Uuid, &mut PdpCaller),
) {
    let (tenant, owner_sub) = h.seed_admin(ECO, &["products:*"]).await;
    let staff = h.seed_subject(ECO).await;
    h.seed_membership(ECO, tenant, staff, "staff", &["products:read"])
        .await;
    let mut owner = admin(ECO, tenant, owner_sub, &["products:write"]);
    spoil(h, tenant, &mut owner).await;

    let answer = h
        .grant(ECO, tenant, &owner, staff, &["products:write"])
        .await;
    assert_eq!(answer, forbidden(code), "grant");
    let (status, body) = h.revoke(tenant, &owner, staff, "staff", true).await;
    assert_eq!((status, body["error"].clone()), forbidden(code), "revoke");

    let unchanged = [("staff".to_owned(), vec!["products:read".to_owned()], staff)];
    assert_eq!(h.memberships(tenant, staff).await, unchanged, "{code}");
    for event in [EVENT_GRANT_DENIED, EVENT_REVOKE_DENIED] {
        let denies = h.audit_count(ECO, tenant, staff, event, "deny").await;
        assert_eq!(denies, 1, "{code}: {event}");
        let (_, _, metadata) = h.last_audit(tenant, staff, event).await;
        assert_eq!(metadata["reason"], code);
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_grantor_that_lost_its_standing_cannot_grant_or_revoke() {
    let h = harness().await;

    assert_standing_lost(&h, "tenant_inactive", async |h, tenant, _| {
        h.execute(tenant, SUSPEND_TENANT, tenant).await;
    })
    .await;
    assert_standing_lost(&h, "no_membership", async |h, tenant, owner| {
        h.execute(tenant, REVOKE_MEMBERSHIPS, owner.principal.sub)
            .await;
    })
    .await;
    assert_standing_lost(&h, "subject_inactive", async |h, tenant, owner| {
        h.execute(tenant, SUSPEND_SUBJECT, owner.principal.sub)
            .await;
    })
    .await;
    assert_standing_lost(&h, "session_superseded", async |h, tenant, owner| {
        h.execute(tenant, NEXT_SESSION_VERSION, owner.principal.sub)
            .await;
    })
    .await;
    assert_standing_lost(&h, "recovery_cooldown", async |h, _, owner| {
        h.seed_cooldown(owner.principal.sub, 24).await;
    })
    .await;
    assert_standing_lost(&h, "delegated_caller_forbidden", async |_, _, owner| {
        *owner = acting(owner.clone());
    })
    .await;
    assert_standing_lost(&h, "delegated_caller_forbidden", async |_, _, owner| {
        *owner = read_only(owner.clone());
    })
    .await;
    assert_standing_lost(&h, "step_up_required", async |_, _, owner| {
        owner.step_up = None;
    })
    .await;
    assert_standing_lost(&h, "missing_scope", async |_, _, owner| {
        let scopes = &mut owner.principal.scopes;
        scopes.retain(|scope| !DELEGATION.contains(&scope.as_str()));
    })
    .await;
    assert_standing_lost(&h, "missing_permission", async |h, tenant, owner| {
        h.execute(tenant, DROP_DELEGATION_PERMISSIONS, owner.principal.sub)
            .await;
    })
    .await;

    // A cooldown that has ended, by contrast, is no obstacle.
    let (tenant, owner_sub) = h.seed_admin(ECO, &["products:*"]).await;
    h.seed_cooldown(owner_sub, -1).await;
    let staff = h.seed_colleague(ECO, tenant).await;
    let owner = admin(ECO, tenant, owner_sub, &["products:read"]);
    let answer = h
        .grant(ECO, tenant, &owner, staff, &["products:read"])
        .await;
    assert_eq!(answer.0, StatusCode::OK);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_revocation_is_bounded_by_the_ceiling_too() {
    let h = harness().await;
    let (tenant, owner_sub) = h.seed_admin(ECO, &["products:*", "finance:read"]).await;
    // What is taken away need not be carried by the session: the delegation scope is.
    let owner = admin(ECO, tenant, owner_sub, &[]);
    let manager = h.seed_subject(ECO).await;
    let held = ["products:read", PERMISSION_DELEGATION_REVOKE];
    h.seed_membership(ECO, tenant, manager, "manager", &held)
        .await;
    let manager_caller = admin(ECO, tenant, manager, &["products:read"]);

    // The manager cannot remove the owner, whose role holds more than the manager does.
    let answer = h
        .revoke_refused(tenant, &manager_caller, owner_sub, "owner")
        .await;
    assert_eq!(answer, forbidden("exceeds_permission_ceiling"));
    assert_eq!(h.memberships(tenant, owner_sub).await.len(), 1);
    let denies = h
        .audit_count(ECO, tenant, owner_sub, EVENT_REVOKE_DENIED, "deny")
        .await;
    assert_eq!(denies, 1);
    // Nor can anyone remove a role of the admin namespace, which is outside delegation.
    let operator = h.seed_subject(ECO).await;
    h.seed_membership(ECO, tenant, operator, "operator", &["admin:users:read"])
        .await;
    let answer = h.revoke_refused(tenant, &owner, operator, "operator").await;
    assert_eq!(answer, forbidden("internal_admin_delegation"));

    // No such live membership.
    let (status, body) = h
        .revoke(tenant, &owner, manager, "no-such-role", false)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"], "membership_not_found");

    // The owner removes the manager, without ending its sessions.
    assert!(
        !h.assert_allowed(tenant, &manager_caller, "products:read")
            .await
    );
    let (status, body) = h.revoke(tenant, &owner, manager, "manager", false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["session_version"], 1);
    assert!(body["revoked_at"].as_i64().unwrap() > 0, "{body}");
    assert_eq!(h.memberships(tenant, manager).await.len(), 0);
    h.assert_denied(tenant, &manager_caller, "products:read", "no_membership")
        .await;
    let (outcome, actor, metadata) = h.last_audit(tenant, manager, EVENT_REVOKED).await;
    assert_eq!(outcome, "allow");
    assert_eq!(actor, Some(owner_sub.to_string()));
    assert_eq!(metadata["permissions"], json!(held));
    assert_eq!(metadata["sessions_ended"], false);
    // Nobody is left to revoke from.
    let answer = h.revoke_refused(tenant, &owner, manager, "manager").await;
    assert_eq!(answer, forbidden("grantee_not_member"));

    // Ending the sessions as well: the old session stops working even for the role that
    // was not revoked.
    let clerk = h.seed_subject(ECO).await;
    h.seed_membership(ECO, tenant, clerk, "clerk", &["products:read"])
        .await;
    h.seed_membership(ECO, tenant, clerk, "auditor", &["finance:read"])
        .await;
    let clerk_caller = caller(ECO, tenant, clerk, &["finance:read"]);
    assert!(
        !h.assert_allowed(tenant, &clerk_caller, "finance:read")
            .await
    );
    let (status, body) = h.revoke(tenant, &owner, clerk, "clerk", true).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["session_version"], 2);
    h.assert_denied(tenant, &clerk_caller, "finance:read", "session_superseded")
        .await;
    // Revoking the same role again finds nothing.
    let (status, _) = h.revoke(tenant, &owner, clerk, "clerk", false).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A suspended grantee can still be revoked.
    h.execute(tenant, SUSPEND_SUBJECT, clerk).await;
    let (status, body) = h.revoke(tenant, &owner, clerk, "auditor", false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

// SEC-18: a revocation reaches another node's cache through LISTEN/NOTIFY.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec18_a_revocation_invalidates_the_cache_at_once() {
    // The node that answers, and the node the administrator happens to reach.
    let node = caching_harness().await;
    let admin_node = harness().await;

    let (tenant, owner_sub) = node.seed_admin(ECO, &["orders:*", "payout:execute"]).await;
    let scopes = ["orders:read", "payout:execute"];
    let owner = admin(ECO, tenant, owner_sub, &scopes);
    let staff = node.seed_colleague(ECO, tenant).await;
    let staff_caller = caller(ECO, tenant, staff, &scopes);
    let answer = admin_node.grant(ECO, tenant, &owner, staff, &scopes).await;
    assert_eq!(answer.0, StatusCode::OK);

    // The high-risk allow is never cached.
    for _ in 0..2 {
        let cached = node
            .assert_allowed(tenant, &staff_caller, "payout:execute")
            .await;
        assert!(!cached);
    }
    // The low-risk one is, and does not answer for a session without the scope.
    let stored = node.warm(tenant, &staff_caller).await;
    let unscoped = caller(ECO, tenant, staff, &[]);
    node.assert_denied(tenant, &unscoped, "orders:read", "missing_scope")
        .await;

    let (status, body) = admin_node
        .revoke(tenant, &owner, staff, "staff", false)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let revoked = Instant::now();

    // High-risk: denied by the very next request.
    node.assert_denied(
        tenant,
        &staff_caller,
        "payout:execute",
        "missing_permission",
    )
    .await;
    // Low-risk: denied as soon as the notification arrived, which is well before the entry
    // would have expired by itself.
    let body = node
        .wait_for_deny(tenant, &staff_caller, INVALIDATION_SLA)
        .await;
    assert!(
        revoked.elapsed() < INVALIDATION_SLA,
        "{:?}",
        revoked.elapsed()
    );
    assert!(stored.elapsed() < MAX_TTL, "{:?}", stored.elapsed());
    assert_eq!(body["reason"], "missing_permission");
    node.assert_denied(tenant, &staff_caller, "orders:read", "missing_permission")
        .await;

    // A new grant takes effect at once too: a deny is never cached.
    let answer = admin_node
        .grant(ECO, tenant, &owner, staff, &["orders:read"])
        .await;
    assert_eq!(answer.0, StatusCode::OK);
    let cached = node
        .assert_allowed(tenant, &staff_caller, "orders:read")
        .await;
    assert!(!cached);
}

// Blocker 6: ending a subject's sessions ends them in every tenant, so the allows cached
// for any of its tenants go at once, not only those of the tenant the revocation was in.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn ending_sessions_invalidates_the_cache_of_every_tenant() {
    let node = caching_harness().await;
    let admin_node = harness().await;

    let (tenant_a, owner_a) = node.seed_admin(ECO, &["orders:*"]).await;
    let owner = admin(ECO, tenant_a, owner_a, &[]);
    let (tenant_b, _) = node.seed_member(ECO, &["orders:*"]).await;
    let staff = node.seed_subject(ECO).await;
    for tenant in [tenant_a, tenant_b] {
        node.seed_membership(ECO, tenant, staff, "staff", &["orders:read"])
            .await;
    }
    // The session in tenant B is the one being served from the cache.
    let in_b = caller(ECO, tenant_b, staff, &["orders:read"]);
    let stored = node.warm(tenant_b, &in_b).await;

    // In tenant A, on another node, the subject is removed and its sessions are ended.
    let (status, body) = admin_node
        .revoke(tenant_a, &owner, staff, "staff", true)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["session_version"], 2);
    let revoked = Instant::now();

    let body = node.wait_for_deny(tenant_b, &in_b, INVALIDATION_SLA).await;
    assert!(
        revoked.elapsed() < INVALIDATION_SLA,
        "{:?}",
        revoked.elapsed()
    );
    // Not because the entry expired.
    assert!(stored.elapsed() < MAX_TTL, "{:?}", stored.elapsed());
    assert_eq!(body["reason"], "session_superseded");
    // A session issued since is served, and cached, again.
    let mut renewed = in_b.clone();
    renewed.session_version = 2;
    node.warm(tenant_b, &renewed).await;
    node.assert_denied(tenant_b, &in_b, "orders:read", "session_superseded")
        .await;
}

// SEC-18 and blocker 8: the notification names the subject by a keyed digest, and is sent
// only once the change is committed.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec18_the_notification_names_no_subject_and_no_permission() {
    let h = harness().await;
    let (tenant, owner_sub) = h.seed_admin(WIRE, &["orders:*"]).await;
    let owner = admin(WIRE, tenant, owner_sub, &["orders:read", "finance:read"]);
    let staff = h.seed_colleague(WIRE, tenant).await;

    let listening = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(app_options().await)
        .await
        .unwrap();
    let mut wire = PgListener::connect_with(&listening).await.unwrap();
    wire.listen(INVALIDATION_CHANNEL).await.unwrap();
    // Other tests notify on the same channel, about their own realms.
    let mut next = async || {
        loop {
            let notification = tokio::time::timeout(Duration::from_secs(10), wire.recv())
                .await
                .expect("a notification")
                .unwrap();
            let raw = notification.payload().to_owned();
            let payload: Value = serde_json::from_str(&raw).unwrap();
            if payload["realm_id"] == WIRE {
                return (raw, payload);
            }
        }
    };
    let assert_anonymous = |raw: &str, payload: &Value| {
        let fields: Vec<&String> = payload.as_object().unwrap().keys().collect();
        assert_eq!(fields, ["realm_id", "subject", "tenant_id"], "{raw}");
        let digest = payload["subject"].as_str().unwrap();
        assert_eq!(digest.len(), 32, "{raw}");
        assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()), "{raw}");
        let lowered = raw.to_lowercase();
        for sub in [staff, owner_sub] {
            for id in [sub.hyphenated().to_string(), sub.simple().to_string()] {
                assert_eq!(lowered.matches(&id).count(), 0, "{raw}");
                // Not even the random half of the id, in case it were cut or re-encoded.
                assert_eq!(lowered.matches(&id[id.len() - 12..]).count(), 0, "{raw}");
            }
        }
        for word in ["orders", "staff", "commerce", "version"] {
            assert_eq!(lowered.matches(word).count(), 0, "{raw}");
        }
    };

    // A refused grant announces nothing: the grant after it is the first notification.
    let wire_commerce = (WIRE, tenant, "commerce");
    let answer = h
        .grant_in(wire_commerce, &owner, staff, &["finance:read"])
        .await;
    assert_eq!(answer, forbidden("exceeds_permission_ceiling"));
    let answer = h
        .grant_in(wire_commerce, &owner, staff, &["orders:read"])
        .await;
    assert_eq!(answer.0, StatusCode::OK);
    let (raw, granted) = next().await;
    assert_anonymous(&raw, &granted);
    assert_eq!(granted["tenant_id"], json!(tenant));

    // Ending the sessions is announced for the whole realm, under the same digest.
    let (status, _) = h
        .revoke_in(wire_commerce, &owner, staff, "staff", true)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (raw, revoked) = next().await;
    assert_anonymous(&raw, &revoked);
    assert_eq!(revoked["tenant_id"], Value::Null);
    assert_eq!(revoked["subject"], granted["subject"]);
}

// Blocker 7: whatever the node asked for, a cached allow is gone a second after it was
// stored, heard about or not.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_cached_allow_outlives_an_unannounced_change_by_a_second_at_most() {
    assert!(CONFIGURED_TTL > MAX_TTL && MAX_TTL <= Duration::from_secs(1));
    let node = caching_harness().await;
    let (tenant, sub) = node.seed_member(ECO, &["orders:read"]).await;
    let member = caller(ECO, tenant, sub, &["orders:read"]);
    node.warm(tenant, &member).await;
    // The entry exists by now, so it is gone a second from now at the latest.
    let cached_by = Instant::now();

    // A change nobody announces: the cached allow is all that is left of the membership.
    node.execute(tenant, REVOKE_MEMBERSHIPS, sub).await;
    let body = node
        .wait_for_deny(tenant, &member, MAX_TTL + Duration::from_secs(2))
        .await;
    // The margin is for the request that found it gone.
    let margin = Duration::from_millis(500);
    assert!(
        cached_by.elapsed() < MAX_TTL + margin,
        "{:?}",
        cached_by.elapsed()
    );
    assert_eq!(body["reason"], "no_membership");
}

// SEC-18 and blocker 7: a cache that can no longer hear about revocations stops serving.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec18_losing_the_listener_empties_the_cache() {
    let node = caching_harness().await;
    let (tenant, sub) = node.seed_member(ECO, &["orders:read"]).await;
    let member = caller(ECO, tenant, sub, &["orders:read"]);
    node.warm(tenant, &member).await;
    let listener = node.listener.as_ref().unwrap();

    // The listener's connections die: the one that listens and the one that proves it does.
    let owner = owner_pool().await;
    let killed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
          WHERE application_name = $1) AS killed",
    )
    .bind(&node.listener_name)
    .fetch_one(&owner)
    .await
    .unwrap();
    assert!(killed >= 1, "{killed}");

    // The node notices, and from then on decides from the database.
    let started = Instant::now();
    while node.cache.is_live() && listener.connections() < 2 {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the node went on serving from its cache"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    // It reconnects on its own, starts from empty, and hears about revocations again.
    node.wait_for_connection(2).await;
    assert!(node.cache.is_empty());
    assert!(!node.assert_allowed(tenant, &member, "orders:read").await);
    let (tenant, owner_sub) = node.seed_admin(ECO, &["orders:read"]).await;
    let staff = node.seed_subject(ECO).await;
    node.seed_membership(ECO, tenant, staff, "staff", &["orders:read"])
        .await;
    let staff_caller = caller(ECO, tenant, staff, &["orders:read"]);
    let stored = node.warm(tenant, &staff_caller).await;
    let owner_caller = admin(ECO, tenant, owner_sub, &[]);
    let (status, body) = node
        .revoke(tenant, &owner_caller, staff, "staff", false)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    node.wait_for_deny(tenant, &staff_caller, INVALIDATION_SLA)
        .await;
    assert!(stored.elapsed() < MAX_TTL, "{:?}", stored.elapsed());

    // Stopping the listener switches the cache off for good.
    let Harness {
        cache, listener, ..
    } = node;
    drop(listener);
    assert!(!cache.is_live());
    assert!(cache.is_empty());
}

// Blocker 10: a failure says that it happened, and nothing about the database.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_failure_says_nothing_about_the_database() {
    let h = harness().await;
    let (tenant, owner_sub) = h.seed_admin(ECO, &["orders:*"]).await;
    let owner = admin(ECO, tenant, owner_sub, &["orders:read"]);
    let staff = h.seed_colleague(ECO, tenant).await;

    // A realm the database has never heard of: a foreign-key violation while the refusal
    // is being recorded.
    let nowhere = admin("pdp-nowhere", tenant, owner_sub, &["orders:read"]);
    let unknown_realm = h
        .evaluate("pdp-nowhere", tenant, &nowhere, "orders:read")
        .await;
    // And a database that cannot be reached at all.
    h.app.close().await;
    let answers = [
        unknown_realm,
        h.evaluate(ECO, tenant, &owner, "orders:read").await,
        h.post(
            &format!("/realms/{ECO}/tenants/{tenant}/delegations/grant"),
            Some(&owner),
            json!({ "grantee_sub": staff, "app_id": "commerce", "role_key": "staff",
                    "permissions": ["orders:read"] }),
        )
        .await,
        h.revoke(tenant, &owner, staff, "member", true).await,
    ];
    for (status, body) in answers {
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body, json!({ "error": "internal_error" }));
    }
}

// Two administrators removing each other at the same moment: one wins, and the other is
// refused rather than chosen as the victim of a database deadlock.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn opposite_revocations_do_not_deadlock() {
    let h = harness().await;
    for _ in 0..5 {
        let (tenant, a) = h.seed_admin(ECO, &["orders:*"]).await;
        let b = h.seed_subject(ECO).await;
        let held = [&["orders:*"][..], &DELEGATION[..]].concat();
        h.seed_membership(ECO, tenant, b, "owner", &held).await;
        let (as_a, as_b) = (admin(ECO, tenant, a, &[]), admin(ECO, tenant, b, &[]));

        let both = async {
            tokio::join!(
                h.revoke(tenant, &as_a, b, "owner", false),
                h.revoke(tenant, &as_b, a, "owner", false),
            )
        };
        let ((first, _), (second, _)) = tokio::time::timeout(Duration::from_secs(10), both)
            .await
            .expect("opposite revocations deadlocked");
        let mut statuses = [first, second];
        statuses.sort();
        assert_eq!(statuses, [StatusCode::OK, StatusCode::FORBIDDEN]);
        let left = h.memberships(tenant, a).await.len() + h.memberships(tenant, b).await.len();
        assert_eq!(left, 1);
    }
}

// No operation holds a second connection of its pool, refused or not.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_pool_of_one_connection_is_enough() {
    let h = harness_with(1, true).await;
    let flows = async {
        let (tenant, owner_sub) = h.seed_admin(ECO, &["orders:*", "payout:execute"]).await;
        let scopes = ["orders:read", "payout:execute", "finance:read"];
        let owner = admin(ECO, tenant, owner_sub, &scopes);
        let staff = h.seed_colleague(ECO, tenant).await;
        let elsewhere = Uuid::now_v7();

        // Allows: from the database, from the cache, audited.
        h.warm(tenant, &owner).await;
        assert!(!h.assert_allowed(tenant, &owner, "payout:execute").await);
        // Denies: decided in the database, and before it is asked.
        h.assert_denied(tenant, &owner, "orders:write", "missing_scope")
            .await;
        h.assert_denied(elsewhere, &owner, "orders:read", "cross_tenant")
            .await;
        let agent = acting(owner.clone());
        h.assert_denied(
            tenant,
            &agent,
            "payout:execute",
            "delegated_caller_forbidden",
        )
        .await;

        // Delegation: refused before the transaction, refused inside it, and made.
        let read = &["orders:read"];
        let answer = h.grant(ECO, elsewhere, &owner, staff, read).await;
        assert_eq!(answer, forbidden("cross_tenant"));
        let answer = h.grant(ECO, tenant, &agent, staff, read).await;
        assert_eq!(answer, forbidden("delegated_caller_forbidden"));
        let answer = h.grant(ECO, tenant, &owner, staff, &["finance:read"]).await;
        assert_eq!(answer, forbidden("exceeds_permission_ceiling"));
        let outsider = h.seed_subject(ECO).await;
        let answer = h.grant(ECO, tenant, &owner, outsider, read).await;
        assert_eq!(answer, forbidden("grantee_not_member"));
        let answer = h.grant(ECO, tenant, &owner, staff, read).await;
        assert_eq!(answer.0, StatusCode::OK);
        let (status, _) = h.revoke(tenant, &owner, staff, "no-such-role", false).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        h.seed_cooldown(owner_sub, 24).await;
        let (status, body) = h.revoke(tenant, &owner, staff, "staff", true).await;
        assert_eq!(
            (status, body["error"].clone()),
            forbidden("recovery_cooldown")
        );
        h.assert_denied(tenant, &owner, "payout:execute", "recovery_cooldown")
            .await;

        // Many at once still share the one connection.
        let (tenant, sub) = h.seed_member(ECO, &["orders:read"]).await;
        let member = caller(ECO, tenant, sub, &["orders:read", "orders:write"]);
        let mut requests = tokio::task::JoinSet::new();
        for n in 0..16 {
            let (router, member) = (h.router.clone(), member.clone());
            let action = ["orders:read", "orders:write"][n % 2];
            let body = json!({ "tenant_id": tenant, "app_id": "commerce", "action": action });
            requests.spawn(async move {
                let mut request = Request::builder()
                    .method(Method::POST)
                    .uri(format!("/realms/{ECO}/pdp/evaluate"))
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap();
                request.extensions_mut().insert(member);
                (n % 2, router.oneshot(request).await.unwrap().status())
            });
        }
        while let Some(answer) = requests.join_next().await {
            let (kind, status) = answer.unwrap();
            let expected = [StatusCode::OK, StatusCode::FORBIDDEN][kind];
            assert_eq!(status, expected);
        }
    };
    tokio::time::timeout(Duration::from_secs(30), flows)
        .await
        .expect("an operation waited for a second connection");
    assert_eq!(h.app.size(), 1);
}
