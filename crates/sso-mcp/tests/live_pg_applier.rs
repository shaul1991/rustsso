//! `PgChangeApplier` against a live PostgreSQL 16, through the approval gate and on its own.
//!
//! Same setup as `live_pg_hitl.rs`: `DATABASE_URL` names the schema owner, the services
//! connect as non-superuser roles, and without `DATABASE_URL` at build time the tests are
//! reported as ignored, which fails in CI. This binary keeps to its own realms, and to an
//! apply role that may additionally write `realms`, as the applier requires.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sso_domain::{Audience, AuthMethod, Principal, RealmId};
use sso_mcp::{
    AllowedRoots, ChangeApplier, ConfigPlanner, Error, HitlGateService,
    PERMISSION_POLICY_APPLY_APPROVE, PERMISSION_POLICY_APPLY_EXECUTE, PgChangeApplier,
};
use sso_policy::{ConfigBundle, PolicyEvaluator};
use sso_storage::{
    DbRole, begin_realm_all_tenants_tx, begin_tenant_tx, provision_login_role, run_migrations,
};
use tokio::sync::{Mutex, MutexGuard, OnceCell};
use uuid::Uuid;

const ADMIN: &str = "ops-admin";
const ECO: &str = "ops-eco";
const APPLY_ROLE: &str = "rustsso_ops_test_apply";
const APPROVE: &[&str] = &[PERMISSION_POLICY_APPLY_APPROVE];
const EXECUTE: &[&str] = &[PERMISSION_POLICY_APPLY_EXECUTE];
/// The realm rows as `realms/*.yaml` of [`Harness::bundle`] declares them.
const SEED_REALMS: &str = "INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec, \
         allow_self_recovery, impersonation_max_sec, sms_daily_cap) VALUES \
         ('ops-admin', 'workforce_admin', 'required_passkey', 900, FALSE, 900, 0), \
         ('ops-eco', 'ecosystem', 'optional_step_up', 1800, TRUE, 900, 5) \
     ON CONFLICT (realm_id) DO UPDATE SET session_idle_sec = EXCLUDED.session_idle_sec";

/// `app, realm_admin, apply` passwords.
static BOOTSTRAP: OnceCell<[String; 3]> = OnceCell::const_new();
/// The applied configuration is one global state; tests that plan against it take turns.
static APPLIED_STATE: Mutex<()> = Mutex::const_new(());

fn database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL must point at a PostgreSQL 16 database")
}

async fn owner_pool() -> PgPool {
    let pool = PgPoolOptions::new().max_connections(2);
    pool.connect(&database_url())
        .await
        .expect("connect as the DATABASE_URL role")
}

async fn role_pool(role: &str, password: &str) -> PgPool {
    let options = PgConnectOptions::from_str(&database_url()).unwrap();
    let options = options.username(role).password(password);
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(options)
        .await
        .unwrap();
    let bypasses_rls: bool = sqlx::query_scalar(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!bypasses_rls, "{role} must not bypass RLS");
    pool
}

/// Migrates and enables login for the roles of this binary, once.
async fn bootstrap() -> &'static [String; 3] {
    let init = || async {
        let owner = owner_pool().await;
        run_migrations(&owner).await.expect("apply migrations");
        sqlx::query(SEED_REALMS).execute(&owner).await.unwrap();
        let passwords = [(); 3].map(|()| Uuid::new_v4().simple().to_string());
        provision_login_role(&owner, DbRole::App, &passwords[0])
            .await
            .unwrap();
        provision_login_role(&owner, DbRole::RealmAdmin, &passwords[1])
            .await
            .unwrap();
        // The configuration-apply role of a deployment: rustsso_realm_admin plus the
        // reconcile history and the realm definitions. Not a superuser, so RLS applies.
        for statement in [
            format!(
                "DO $$ BEGIN \
                   IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{APPLY_ROLE}') THEN \
                     CREATE ROLE {APPLY_ROLE} LOGIN IN ROLE rustsso_realm_admin; \
                   END IF; \
                 END $$"
            ),
            format!("GRANT INSERT ON reconcile_snapshots TO {APPLY_ROLE}"),
            format!("GRANT INSERT, UPDATE ON realms TO {APPLY_ROLE}"),
            format!("ALTER ROLE {APPLY_ROLE} PASSWORD '{}'", passwords[2]),
        ] {
            let statement = sqlx::query(sqlx::AssertSqlSafe(statement));
            statement
                .execute(&owner)
                .await
                .expect("provision the apply role");
        }
        owner.close().await;
        passwords
    };
    BOOTSTRAP.get_or_init(init).await
}

struct Harness {
    owner: PgPool,
    app: PgPool,
    apply: PgPool,
    planner: ConfigPlanner,
    gate: HitlGateService,
    root: PathBuf,
    _turn: MutexGuard<'static, ()>,
}

fn template(file: &str) -> String {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config");
    fs::read_to_string(examples.join(file)).unwrap()
}

fn new_app() -> String {
    format!("ops-app-{}", Uuid::new_v4().simple())
}

/// Services on their own roles, and this binary's two realms recorded as the applied state.
async fn harness() -> Harness {
    let [app, realm_admin, apply] = bootstrap().await;
    let turn = APPLIED_STATE.lock().await;
    let owner = owner_pool().await;
    let app = role_pool(DbRole::App.name(), app).await;
    let realm_admin = role_pool(DbRole::RealmAdmin.name(), realm_admin).await;
    let apply = role_pool(APPLY_ROLE, apply).await;
    let root = std::env::temp_dir().join(format!("rustsso-ops-{}", Uuid::new_v4()));
    fs::create_dir_all(&root).unwrap();
    let root = fs::canonicalize(root).unwrap();
    let roots = AllowedRoots::new([&root]).unwrap();
    let evaluator = PolicyEvaluator::new().unwrap();
    let h = Harness {
        planner: ConfigPlanner::new(app.clone(), roots.clone(), evaluator.clone(), 3600).unwrap(),
        gate: HitlGateService::new(realm_admin, apply.clone(), roots, evaluator),
        owner,
        app,
        apply,
        root,
        _turn: turn,
    };
    sqlx::query(SEED_REALMS).execute(&h.owner).await.unwrap();
    let baseline = ConfigBundle::load_dir(h.bundle("baseline", &[], 1800)).unwrap();
    let fingerprints = baseline.fingerprints().unwrap().into_iter();
    let fingerprints: serde_json::Map<String, Value> = fingerprints
        .map(|(key, sha)| (key.to_string(), sha.into()))
        .collect();
    sqlx::query(
        "INSERT INTO reconcile_snapshots \
             (snapshot_id, source_ref, config_sha256, status, summary, applied_by, applied_at) \
         VALUES ($1, 'test:ops-baseline', $2, 'applied', $3, 'test', clock_timestamp())",
    )
    .bind(Uuid::now_v7())
    .bind(baseline.config_sha256().unwrap())
    .bind(json!({ "fingerprints": fingerprints }))
    .execute(&h.owner)
    .await
    .unwrap();
    h
}

impl Harness {
    /// A bundle of this binary's two realms and `apps`, below the allowed root.
    fn bundle(&self, name: &str, apps: &[&str], eco_idle_sec: u32) -> String {
        let dir = self.root.join(name);
        for kind in ["realms", "apps"] {
            fs::create_dir_all(dir.join(kind)).unwrap();
        }
        let admin = template("realms/admin.yaml").replace("realm_id: admin", "realm_id: ops-admin");
        let eco = template("realms/ecosystem.yaml")
            .replace("realm_id: ecosystem", "realm_id: ops-eco")
            .replace(
                "session_idle_sec: 1800",
                &format!("session_idle_sec: {eco_idle_sec}"),
            );
        fs::write(dir.join("realms/ops-admin.yaml"), admin).unwrap();
        fs::write(dir.join("realms/ops-eco.yaml"), eco).unwrap();
        for app in apps {
            let yaml = template("apps/miniapp-global-tool.yaml")
                .replace("miniapp-global-tool", app)
                .replace("realm: ecosystem", "realm: ops-eco");
            fs::write(dir.join(format!("apps/{app}.yaml")), yaml).unwrap();
        }
        dir.to_str().unwrap().to_owned()
    }

    /// A new person of the admin realm with a live membership carrying `permissions`.
    async fn operator(&self, permissions: &[&str]) -> Principal {
        let (sub, tenant_id) = (Uuid::now_v7(), Uuid::now_v7());
        let mut tx = begin_tenant_tx(&self.app, ADMIN, tenant_id).await.unwrap();
        for statement in [
            "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country) \
             VALUES ($1, 'ops-admin', 'active', 'KR', 'KR')",
            "INSERT INTO tenants (tenant_id, realm_id, kind, home_region, status) \
             VALUES ($2, 'ops-admin', 'internal_unit', 'KR', 'active')",
            "INSERT INTO tenant_memberships (membership_id, realm_id, tenant_id, sub, app_id, \
                                             role_key, permissions, granted_by_sub) \
             VALUES ($3, 'ops-admin', $2, $1, 'sso-admin', 'config-operator', $4, $1)",
        ] {
            let statement = sqlx::query(statement).bind(sub).bind(tenant_id);
            let statement = statement.bind(Uuid::now_v7()).bind(permissions);
            statement.execute(&mut *tx).await.unwrap();
        }
        tx.commit().await.unwrap();
        Principal {
            sub,
            act: None,
            realm: RealmId::new(ADMIN).unwrap(),
            tenant_id: None,
            aud: Audience::new("api:sso").unwrap(),
            scopes: BTreeSet::new(),
            auth_method: AuthMethod::Passkey,
            imp_ro: false,
        }
    }

    /// Files `bundle` and has `approvers` new people approve it. Returns the request, its
    /// digest and the last approver.
    async fn approved(&self, bundle: &str, approvers: usize) -> (Uuid, String, Uuid) {
        let requester = self.operator(&[]).await;
        let proposed = self
            .planner
            .propose_change(&requester, bundle, "git:ops")
            .await
            .unwrap();
        let (request_id, diff) = (proposed.request_id, proposed.change.diff_sha256);
        let mut last = requester.sub;
        for _ in 0..approvers {
            let approver = self.operator(APPROVE).await;
            self.gate
                .approve_request(&approver, request_id, &diff)
                .await
                .unwrap();
            last = approver.sub;
        }
        (request_id, diff, last)
    }

    /// Executes `request_id` through the gate, with an applier bound to `bound` and `diff`.
    async fn execute_as(
        &self,
        request_id: Uuid,
        bundle: &str,
        bound: Uuid,
        diff: &str,
    ) -> Result<(), Error> {
        let executor = self.operator(EXECUTE).await;
        let applier = PgChangeApplier::for_request(bound, diff).unwrap();
        let gate = &self.gate;
        let executed = gate.execute_approved_change(&executor, request_id, bundle, &applier);
        executed.await.map(drop)
    }

    async fn execute(&self, request_id: Uuid, bundle: &str, diff: &str) -> Result<(), Error> {
        self.execute_as(request_id, bundle, request_id, diff).await
    }

    /// Runs the applier alone, as the apply role, on the plan of `bundle` against the applied
    /// state, and commits what it applied. A refusal is returned as its code.
    async fn standalone(&self, request_id: Uuid, diff: &str, bundle: &str) -> Result<(), String> {
        let caller = self.operator(&[]).await;
        let change = self.planner.plan_config(&caller, bundle).await.unwrap();
        let desired = ConfigBundle::load_dir(bundle).unwrap();
        let applier = PgChangeApplier::for_request(request_id, diff).unwrap();
        let tx = begin_realm_all_tenants_tx(&self.apply, ADMIN).await;
        let mut tx = tx.unwrap();
        match applier.apply(&mut tx, &desired, &change.plan).await {
            Ok(()) => tx.commit().await.map_err(|err| err.to_string()),
            Err(refusal) => Err(refusal.split(':').next().unwrap().to_owned()),
        }
    }

    async fn refusal(&self, request_id: Uuid, diff: &str, bundle: &str) -> String {
        self.standalone(request_id, diff, bundle).await.unwrap_err()
    }

    /// Number of `hitl.change_applied` audit events of a request.
    async fn applied(&self, request_id: Uuid) -> i64 {
        let count = sqlx::query_scalar(
            "SELECT count(*) FROM audit_events WHERE realm_id = 'ops-admin' \
             AND event_type = 'hitl.change_applied' AND metadata->>'request_id' = $1",
        );
        let count = count.bind(request_id.to_string());
        count.fetch_one(&self.owner).await.unwrap()
    }

    async fn owner_sql(&self, statement: &'static str, app: &str, value: &str) {
        let statement = sqlx::query(statement).bind(app).bind(value);
        statement.execute(&self.owner).await.unwrap();
    }

    /// `status`, number of execution snapshots and of `hitl.change_executed` audit events.
    async fn trace(&self, request_id: Uuid) -> (String, i64, i64) {
        sqlx::query_as(
            "SELECT status, \
                 (SELECT count(*) FROM reconcile_snapshots WHERE summary->>'request_id' = $2), \
                 (SELECT count(*) FROM audit_events WHERE realm_id = 'ops-admin' \
                     AND event_type = 'hitl.change_executed' AND outcome = 'allow' \
                     AND metadata->>'request_id' = $2) \
             FROM hitl_approval_requests WHERE request_id = $1",
        )
        .bind(request_id)
        .bind(request_id.to_string())
        .fetch_one(&self.owner)
        .await
        .unwrap()
    }

    /// `realm_id, tier, audience, access_ttl_sec, config_sha256, EU min_age` of a live client.
    async fn client(&self, app: &str) -> Option<(String, String, String, i32, String, Value)> {
        sqlx::query_as(
            "SELECT realm_id, tier, audience, access_ttl_sec, config_sha256, \
                    COALESCE(verification_rules->'EU'->'min_age', 'null') FROM clients WHERE client_id = $1",
        )
        .bind(app)
        .fetch_optional(&self.owner)
        .await
        .unwrap()
    }

    async fn set_eco_idle_sec(&self, seconds: i32) {
        let drift = sqlx::query("UPDATE realms SET session_idle_sec = $1 WHERE realm_id = $2");
        let drift = drift.bind(seconds).bind(ECO);
        drift.execute(&self.owner).await.unwrap();
    }

    async fn eco_idle_sec(&self) -> i32 {
        let idle = sqlx::query_scalar("SELECT session_idle_sec FROM realms WHERE realm_id = $1");
        idle.bind(ECO).fetch_one(&self.owner).await.unwrap()
    }
}

fn assert_apply_failed(result: Result<(), Error>, code: &str) {
    match result {
        Err(Error::Apply(reason)) => assert!(reason.starts_with(code), "{reason}"),
        other => panic!("expected the applier to fail with {code}, got {other:?}"),
    }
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

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn an_approved_change_is_written_to_the_live_tables_exactly_once() {
    let h = harness().await;
    let app = new_app();
    let bundle = h.bundle("create", &[&app], 1800);
    let (request_id, diff, _) = h.approved(&bundle, 1).await;
    assert_eq!(h.client(&app).await, None);

    h.execute(request_id, &bundle, &diff).await.unwrap();
    let declared = ConfigBundle::load_dir(&bundle)
        .unwrap()
        .fingerprints()
        .unwrap();
    let sha = declared
        .iter()
        .find(|(key, _)| key.id == app)
        .unwrap()
        .1
        .clone();
    let row = (
        ECO.to_owned(),
        "third_party_untrusted".to_owned(),
        format!("api:{app}"),
        300,
        sha,
    );
    let (realm, tier, audience, ttl, sha) = row;
    assert_eq!(
        h.client(&app).await,
        Some((realm, tier, audience, ttl, sha, json!(16)))
    );
    assert_eq!(h.trace(request_id).await, ("executed".to_owned(), 1, 1));

    // Once: the gate refuses a second execution, and so does the applier on its own.
    match h.execute(request_id, &bundle, &diff).await {
        Err(Error::Refused(reason)) => assert_eq!(reason, "request is not in the approved state"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(
        h.refusal(request_id, &diff, &bundle).await,
        "already_applied"
    );
    assert_eq!(h.applied(request_id).await, 1);
    assert_eq!(h.trace(request_id).await, ("executed".to_owned(), 1, 1));

    // A realm policy change and the deletion of the app, in one high-risk change.
    let bundle = h.bundle("retire", &[], 2400);
    let (request_id, diff, _) = h.approved(&bundle, 2).await;

    // The realm drifts after the approval: the update was approved for a realm idling at
    // 1800, so it fails, and neither the drifted value nor the app is touched.
    h.set_eco_idle_sec(1200).await;
    let drifted = h.execute(request_id, &bundle, &diff).await;
    assert_apply_failed(drifted, "target_mismatch");
    assert_eq!(h.eco_idle_sec().await, 1200);
    assert!(h.client(&app).await.is_some());
    assert_eq!(h.trace(request_id).await, ("approved".to_owned(), 0, 0));

    h.set_eco_idle_sec(1800).await;
    h.execute(request_id, &bundle, &diff).await.unwrap();
    assert_eq!((h.client(&app).await, h.eco_idle_sec().await), (None, 2400));
    assert_eq!(h.trace(request_id).await, ("executed".to_owned(), 1, 1));
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn the_applier_judges_the_locked_request_itself_and_fails_closed() {
    let h = harness().await;
    let app = new_app();
    let bundle = h.bundle("judged", &[&app], 1800);
    let untouched = ("approved".to_owned(), 0, 0);

    let (pending, diff, _) = h.approved(&bundle, 0).await;
    assert_eq!(h.refusal(pending, &diff, &bundle).await, "not_approved");
    assert_eq!(
        h.refusal(Uuid::now_v7(), &diff, &bundle).await,
        "request_not_found"
    );

    // The gate accepts the request, the applier was told to expect another change: nothing
    // is written and the approval the gate had consumed is restored by the rollback.
    let (request_id, _, approver) = h.approved(&bundle, 1).await;
    assert_apply_failed(
        h.execute(request_id, &bundle, &"0".repeat(64)).await,
        "stale_digest",
    );
    assert_eq!(
        h.refusal(request_id, &"0".repeat(64), &bundle).await,
        "stale_digest"
    );
    assert_eq!(
        (h.client(&app).await, h.trace(request_id).await),
        (None, untouched.clone())
    );

    // SEC-24: an approver that turns out to be a non-human identity does not count.
    sqlx::query(
        "INSERT INTO nhi_principals (nhi_id, realm_id, kind, name, owner_sub, allowed_scopes, \
                                     allowed_audiences, expires_at) \
         VALUES ($1, 'ops-admin', 'ai_agent', $2, $1, '{}', '{}', now() + interval '1 day')",
    )
    .bind(approver)
    .bind(format!("agent-{approver}"))
    .execute(&h.owner)
    .await
    .unwrap();
    assert_eq!(
        h.refusal(request_id, &diff, &bundle).await,
        "quorum_not_met"
    );
    sqlx::query("DELETE FROM nhi_principals WHERE nhi_id = $1")
        .bind(approver)
        .execute(&h.owner)
        .await
        .unwrap();

    sqlx::query(
        "UPDATE hitl_approval_requests SET expires_at = created_at + interval '1 microsecond' \
         WHERE request_id = $1",
    )
    .bind(request_id)
    .execute(&h.owner)
    .await
    .unwrap();
    assert_eq!(h.refusal(request_id, &diff, &bundle).await, "expired");
    assert_eq!(
        (h.client(&app).await, h.trace(request_id).await),
        (None, untouched)
    );
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_partial_failure_rolls_back_and_leaves_the_approval_usable() {
    let h = harness().await;
    let unique = Uuid::new_v4().simple().to_string();
    let (first, second) = (format!("ops-a-{unique}"), format!("ops-b-{unique}"));
    let bundle = h.bundle("partial", &[&first, &second], 1800);
    let (request_id, diff, _) = h.approved(&bundle, 1).await;

    // Drift: a live client that is not declared already uses the second app's audience, so
    // the second insert fails after the first one succeeded.
    sqlx::query(
        "INSERT INTO clients (client_id, realm_id, tier, audience, redirect_uris, \
                              allowed_scopes, auth_methods, config_sha256) \
         VALUES ($1, 'ops-eco', 'first_party', $2, '{}', '{}', '{}', repeat('0', 64))",
    )
    .bind(format!("ops-squatter-{unique}"))
    .bind(format!("api:{second}"))
    .execute(&h.owner)
    .await
    .unwrap();
    assert_apply_failed(h.execute(request_id, &bundle, &diff).await, "database");
    assert_eq!(
        (h.client(&first).await, h.client(&second).await),
        (None, None)
    );
    assert_eq!(h.trace(request_id).await, ("approved".to_owned(), 0, 0));

    // With the drift gone, the same approval executes.
    sqlx::query("DELETE FROM clients WHERE client_id = $1")
        .bind(format!("ops-squatter-{unique}"))
        .execute(&h.owner)
        .await
        .unwrap();
    h.execute(request_id, &bundle, &diff).await.unwrap();
    assert!(h.client(&first).await.is_some() && h.client(&second).await.is_some());
    assert_eq!(h.trace(request_id).await, ("executed".to_owned(), 1, 1));
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_plan_of_another_request_is_refused_and_no_request_is_applied_twice() {
    let h = harness().await;
    let (a, b) = (new_app(), new_app());
    let (bundle_a, bundle_b) = (h.bundle("a", &[&a], 1800), h.bundle("b", &[&b], 1800));
    let (id_a, diff_a, _) = h.approved(&bundle_a, 1).await;
    let (id_b, diff_b, _) = h.approved(&bundle_b, 1).await;

    // Both are approved. An applier bound to A is handed the plan of B, by the gate
    // executing B and on its own: B is not written and neither approval is consumed.
    let mixed = h.execute_as(id_b, &bundle_b, id_a, &diff_a).await;
    assert_apply_failed(mixed, "digest_mismatch");
    assert_eq!(h.refusal(id_a, &diff_a, &bundle_b).await, "digest_mismatch");
    assert_eq!(h.refusal(id_b, &diff_a, &bundle_b).await, "stale_digest");
    assert_eq!(h.refusal(id_a, &diff_b, &bundle_b).await, "stale_digest");
    for id in [id_a, id_b] {
        assert_eq!(h.trace(id).await, ("approved".to_owned(), 0, 0));
        assert_eq!(h.applied(id).await, 0);
    }
    assert_eq!((h.client(&a).await, h.client(&b).await), (None, None));

    // On its own the applier consumes the approval and leaves an audit event, so a second
    // call, and the gate after it, find the request used.
    h.standalone(id_a, &diff_a, &bundle_a).await.unwrap();
    assert!(h.client(&a).await.is_some());
    assert_eq!(h.trace(id_a).await.0, "executed");
    assert_eq!(h.refusal(id_a, &diff_a, &bundle_a).await, "already_applied");
    match h.execute(id_a, &bundle_a, &diff_a).await {
        Err(Error::Refused(reason)) => assert_eq!(reason, "request is not in the approved state"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(h.applied(id_a).await, 1);
    assert_eq!(
        (h.trace(id_b).await.0, h.client(&b).await),
        ("approved".to_owned(), None)
    );
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_create_never_overwrites_and_a_delete_never_reaches_another_realm() {
    const BACK: &str = "UPDATE clients SET realm_id = 'ops-eco', config_sha256 = $2 \
                        WHERE client_id = $1";
    const MOVE: &str = "UPDATE clients SET realm_id = 'ops-admin', config_sha256 = $2 \
                        WHERE client_id = $1";
    let h = harness().await;
    let app = new_app();
    let squatter = format!("api:squatter-{app}");

    // A live client already has the id of the app to create: it stays as it is.
    h.owner_sql(
        "INSERT INTO clients (client_id, realm_id, tier, audience, redirect_uris, \
                              allowed_scopes, auth_methods, config_sha256) \
         VALUES ($1, 'ops-eco', 'first_party', $2, '{}', '{}', '{}', repeat('0', 64))",
        &app,
        &squatter,
    )
    .await;
    let create = h.bundle("create", &[&app], 1800);
    let (request_id, diff, _) = h.approved(&create, 1).await;
    assert_apply_failed(h.execute(request_id, &create, &diff).await, "database");
    let live = h.client(&app).await.unwrap();
    assert_eq!(
        (live.1.as_str(), live.2, live.4),
        ("first_party", squatter.clone(), "0".repeat(64))
    );
    assert_eq!(h.trace(request_id).await, ("approved".to_owned(), 0, 0));
    h.owner_sql(
        "DELETE FROM clients WHERE client_id = $1 AND audience = $2",
        &app,
        &squatter,
    )
    .await;
    h.execute(request_id, &create, &diff).await.unwrap();

    // An update rewrites that row, found by its realm and the fingerprint it had.
    let update = h.bundle("update", &[&app], 1800);
    let yaml = Path::new(&update).join(format!("apps/{app}.yaml"));
    let longer = fs::read_to_string(&yaml).unwrap();
    let longer = longer.replace("access_token_ttl_sec: 300", "access_token_ttl_sec: 600");
    fs::write(&yaml, longer).unwrap();
    let (request_id, diff, _) = h.approved(&update, 1).await;
    h.execute(request_id, &update, &diff).await.unwrap();
    let applied_sha = h.client(&app).await.unwrap().4;
    assert_eq!(h.client(&app).await.unwrap().3, 600);

    // The client is moved to another realm, fingerprint unchanged. The approved deletion
    // was computed for the ecosystem client, so it fails and the moved row is untouched.
    h.owner_sql(MOVE, &app, &applied_sha).await;
    let delete = h.bundle("delete", &[], 1800);
    let (request_id, diff, _) = h.approved(&delete, 2).await;
    assert_apply_failed(
        h.execute(request_id, &delete, &diff).await,
        "target_mismatch",
    );
    let live = h.client(&app).await.unwrap();
    assert_eq!((live.0.as_str(), &live.4), (ADMIN, &applied_sha));
    assert_eq!(h.trace(request_id).await, ("approved".to_owned(), 0, 0));

    // Back in its realm but changed since the plan: still not the row that was approved.
    h.owner_sql(BACK, &app, &"e".repeat(64)).await;
    assert_apply_failed(
        h.execute(request_id, &delete, &diff).await,
        "target_mismatch",
    );
    assert!(h.client(&app).await.is_some());
    h.owner_sql(BACK, &app, &applied_sha).await;
    h.execute(request_id, &delete, &diff).await.unwrap();
    assert_eq!(h.client(&app).await, None);
    assert_eq!(
        (h.trace(request_id).await, h.applied(request_id).await),
        (("executed".to_owned(), 1, 1), 1)
    );
}

/// Columns an app declaration decides, each edited by hand. The stored
/// `config_sha256` stays what it was, as it does when somebody runs an `UPDATE`.
const EDITS: [&str; 6] = [
    "UPDATE clients SET access_ttl_sec = 120 WHERE client_id = $1 AND $2 = ''",
    "UPDATE clients SET redirect_uris = redirect_uris || '{https://evil.example/cb}' \
     WHERE client_id = $1 AND $2 = ''",
    "UPDATE clients SET allowed_scopes = allowed_scopes || '{admin:all}' \
     WHERE client_id = $1 AND $2 = ''",
    "UPDATE clients SET auth_methods = '{password}' WHERE client_id = $1 AND $2 = ''",
    "UPDATE clients SET region_policy_json = '{}' WHERE client_id = $1 AND $2 = ''",
    "UPDATE clients SET backchannel_logout_uri = 'https://evil.example/' \
     WHERE client_id = $1 AND $2 = ''",
];

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_client_edited_by_hand_is_not_overwritten_or_deleted() {
    const FORGET: &str = "UPDATE reconcile_snapshots SET summary = summary - 'apps' \
                          WHERE summary->'app_realms' ? $1 AND $2 = ''";
    const RESTORE: &str = "UPDATE clients c SET (access_ttl_sec, redirect_uris, allowed_scopes, \
             auth_methods, region_policy_json, backchannel_logout_uri) = (s.access_ttl_sec, \
             s.redirect_uris, s.allowed_scopes, s.auth_methods, s.region_policy_json, \
             s.backchannel_logout_uri) \
         FROM jsonb_populate_record(NULL::clients, $2::jsonb) s WHERE c.client_id = $1";
    let h = harness().await;
    let row = async |app: &str| -> String {
        let row = "SELECT (to_jsonb(c) - 'updated_at')::text FROM clients c WHERE client_id = $1";
        let row = sqlx::query_scalar(row).bind(app);
        row.fetch_one(&h.owner).await.unwrap()
    };
    // With the declaration an execution recorded, and for a row nothing recorded.
    for recorded in [true, false] {
        let app = new_app();
        let create = h.bundle("create", &[&app], 1800);
        let (request_id, diff, _) = h.approved(&create, 1).await;
        h.execute(request_id, &create, &diff).await.unwrap();
        if !recorded {
            h.owner_sql(FORGET, &app, "").await;
        }
        let as_applied = row(&app).await;

        let update = h.bundle("update", &[&app], 1800);
        let yaml = Path::new(&update).join(format!("apps/{app}.yaml"));
        let shorter = fs::read_to_string(&yaml).unwrap();
        let shorter = shorter.replace("access_token_ttl_sec: 300", "access_token_ttl_sec: 240");
        fs::write(&yaml, shorter).unwrap();
        let (request_id, diff, _) = h.approved(&update, 1).await;
        for edit in EDITS {
            h.owner_sql(edit, &app, "").await;
            let edited = row(&app).await;
            assert_ne!(edited, as_applied);
            let refused = h.execute(request_id, &update, &diff).await;
            assert_apply_failed(refused, "target_mismatch");
            assert_eq!(row(&app).await, edited, "{edit}");
            assert_eq!(h.trace(request_id).await, ("approved".to_owned(), 0, 0));
            if edit == EDITS[0] {
                assert_eq!(h.client(&app).await.unwrap().3, 120);
            }
            h.owner_sql(RESTORE, &app, &as_applied).await;
        }

        // The row is what was approved again: the same approval executes.
        assert_eq!(row(&app).await, as_applied);
        h.execute(request_id, &update, &diff).await.unwrap();
        assert_eq!(h.client(&app).await.unwrap().3, 240);

        let delete = h.bundle("delete", &[], 1800);
        let (request_id, diff, _) = h.approved(&delete, 2).await;
        let as_applied = row(&app).await;
        h.owner_sql(EDITS[0], &app, "").await;
        let refused = h.execute(request_id, &delete, &diff).await;
        assert_apply_failed(refused, "target_mismatch");
        assert_eq!(h.client(&app).await.unwrap().3, 120);
        h.owner_sql(RESTORE, &app, &as_applied).await;
        h.execute(request_id, &delete, &diff).await.unwrap();
        assert_eq!(h.client(&app).await, None);
    }
}
