//! The realms and clients an operator writes from the admin API without an approval: who may,
//! what may be written, and that `GitOps` goes on from there.
//!
//! The routers are the ones `serve` builds, each on a database of its own on the PostgreSQL 16
//! named by `DATABASE_URL`, as a role that owns the schema and may create roles and databases.
//! What is written is written by a configuration-apply role as `serve::ops_runtime` documents.
#![cfg(unix)]

use std::collections::BTreeSet;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration as StdDuration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::Request;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool, Postgres, Transaction};
use sso_cli::db::DatabaseUrl;
use sso_cli::gitops::{AppliedState, PlanOutcome, plan_dir, read_applied};
use sso_cli::serve::admin::{
    ENV_ADMIN_COOKIE_SECRET, ENV_ADMIN_LISTEN_ADDR, ENV_ADMIN_RP_ORIGIN, PERMISSION_CLIENTS_MANAGE,
    PERMISSION_REALMS_MANAGE,
};
use sso_cli::serve::ops_runtime::{
    ENV_DIRECT_SETUP_ENABLED, ENV_POLICY_APPLY_ENABLED, OpsRuntimeConfig,
};
use sso_cli::serve::{
    AdminSettings, ENV_APPLY_DATABASE_URL, HostPorts, OpsSettings, Pools, ServeError, ServeKeys,
    ServeSettings, VerifiedConfig, build_app_router, build_services_with,
};
use sso_crypto::hash::pkce_s256_challenge;
use sso_crypto::{SigningAlgorithm, SigningKey};
use sso_domain::{Audience, AuthMethod, Principal, RealmId};
use sso_mcp::{
    AllowedRoots, ConfigPlanner, KNOWN_ACTIONS, PERMISSION_POLICY_APPLY_APPROVE,
    PERMISSION_POLICY_APPLY_EXECUTE,
};
use sso_oidc::AuthenticatedSession;
use sso_policy::{ConfigBundle, PolicyEvaluator};
use sso_storage::{DbRole, provision_login_role, run_migrations};
use tempfile::TempDir;
use time::OffsetDateTime;
use tokio::sync::{Mutex, OnceCell};
use tower::ServiceExt as _;
use uuid::Uuid;

const ORIGIN: &str = "https://admin.example.com";
const BASE: &str = "https://auth.example.com";
const EXAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/config");
const REALMS: &str = "/admin/v1/realms";
const CLIENTS: &str = "/admin/v1/realms/ecosystem/clients";
const PREVIEW: &str = "/admin/v1/setup/preview";
const BOTH: [&str; 2] = [PERMISSION_REALMS_MANAGE, PERMISSION_CLIENTS_MANAGE];
/// Applying an approved change as well.
const EVERYTHING: [&str; 3] = [
    PERMISSION_REALMS_MANAGE,
    PERMISSION_CLIENTS_MANAGE,
    PERMISSION_POLICY_APPLY_EXECUTE,
];
/// What an apply is serialised with, here and in `sso-mcp`.
const LOCK: i64 = 0x7273_736f_2d63_6667;

/// The reference documents and fingerprints every producer of YAML is held to.
const SHOP_YAML: &str = "\
schema_version: 1
realm_id: shop
kind: ecosystem
mfa_policy: optional_step_up
session_idle_sec: 1800
prevent_email_merge: true
allow_self_recovery: true
impersonation_max_sec: 900
sms_daily_cap: 0
";
const SHOP_WEB_YAML: &str = "\
schema_version: 1
app_id: shop-web
realm: shop
tier: first_party
region_policy:
  supported_regions:
  - KR
  allowed_countries:
  - KR
  cross_region_access: deny
auth_methods:
- passkey
verification_requirements: {}
oidc:
  pkce_required: true
  pkce_method: S256
  audience: api:shop-web
  access_token_ttl_sec: 300
  refresh_token_rotation: true
  redirect_uris:
  - http://localhost:3000/auth/callback
  - https://shop.example.com/auth/callback
  backchannel_logout_uri: null
  allowed_scopes:
  - openid
  - shop:orders:read
  token_exchange:
    enabled: false
    allowed_target_audiences: []
    require_actor_claim: true
  pairwise_sector: null
  consent_required: true
authz:
  delegated_admin_enabled: false
  cache_ttl_sec: 0
  authoritative_actions: []
legacy_migration:
  allow_inbound_api_key: false
  sunset_date: null
  outbound_key_refs: []
";
const SHOP_SHA: &str = "71125464debdefceabc4353e5fd7f62e6310345a9317b17b516d6bb901c323bf";
const SHOP_WEB_SHA: &str = "c6cf42ce381dea5a33853a7ec3b16ca4e302906ae6fc473e798d659590c480b6";
const SHOP_BUNDLE_SHA: &str = "4a97234c11343e480607b8b5681904e213409a72b88e9f5414005537b17e436d";

/// The roles belong to the server, not to a database: one password for all, set in turn.
static LOGIN: OnceCell<String> = OnceCell::const_new();
static ROLES: Mutex<()> = Mutex::const_new(());

fn secret() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn yaml(text: &str) -> Value {
    serde_yaml_ng::from_str(text).unwrap()
}

/// The realm of [`SHOP_YAML`] as `id`.
fn realm(id: &str) -> Value {
    let mut realm = yaml(SHOP_YAML);
    realm["realm_id"] = json!(id);
    realm
}

/// The client of [`SHOP_WEB_YAML`] as `id` of `realm`.
fn client(realm: &str, id: &str) -> Value {
    let mut client = yaml(SHOP_WEB_YAML);
    client["realm"] = json!(realm);
    client["app_id"] = json!(id);
    client["oidc"]["audience"] = json!(format!("api:{id}"));
    client
}

fn create(config: &Value) -> Value {
    json!({ "config": config })
}

fn update(config: &Value, expected: &Value) -> Value {
    json!({ "config": config, "expected_config_sha256": expected })
}

/// `config` with the field at `path` set to `value`.
fn with(config: &Value, path: &str, value: Value) -> Value {
    let mut config = config.clone();
    *config.pointer_mut(path).unwrap() = value;
    config
}

fn config_of(realm: &str) -> String {
    format!("{REALMS}/{realm}/config")
}

fn client_of(realm: &str, client: &str) -> String {
    format!("{REALMS}/{realm}/clients/{client}/config")
}

/// `<status> <code>` of a refusal.
fn refused((status, body): &(u16, Value)) -> String {
    format!("{status} {}", body["error"].as_str().unwrap_or_default())
}

/// A database of its own, with the realms of the operators and of the applications.
struct Database {
    server: PgPool,
    owner: PgPool,
    options: PgConnectOptions,
    name: String,
    /// The configuration-apply role.
    apply: String,
}

impl Database {
    async fn new(operators: &str) -> Self {
        let url = std::env::var("DATABASE_URL").expect("a disposable PostgreSQL 16");
        let options: PgConnectOptions = url.parse().unwrap();
        let pool = |most| PgPoolOptions::new().max_connections(most);
        let server = pool(1).connect_with(options.clone()).await.unwrap();
        let name = format!("rustsso_v15_{}", &secret()[..12]);
        let options = options.database(&name);
        let password = LOGIN.get_or_init(async || secret()).await;
        let _turn = ROLES.lock().await;
        let create = AssertSqlSafe(format!("CREATE DATABASE {name}"));
        sqlx::query(create).execute(&server).await.unwrap();
        let owner = pool(4).connect_with(options.clone()).await.unwrap();
        run_migrations(&owner).await.unwrap();
        for role in [DbRole::App, DbRole::RealmAdmin] {
            provision_login_role(&owner, role, password).await.unwrap();
        }
        let database = Self {
            server,
            owner,
            options: options.password(password),
            apply: format!("{name}_apply"),
            name,
        };
        let apply = &database.apply;
        database
            .sql(&format!(
                "INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec,
                                     allow_self_recovery, sms_daily_cap)
                 VALUES ('{operators}', 'workforce_admin', 'required_passkey', 900, false, 0),
                        ('ecosystem', 'ecosystem', 'optional_step_up', 1800, true, 5);
                 CREATE ROLE {apply} LOGIN PASSWORD '{password}' IN ROLE rustsso_realm_admin;
                 GRANT INSERT, UPDATE ON realms TO {apply};
                 GRANT INSERT ON reconcile_snapshots TO {apply}"
            ))
            .await;
        database
    }

    async fn sql(&self, statements: &str) {
        let statements = sqlx::raw_sql(AssertSqlSafe(statements.to_owned()));
        statements.execute(&self.owner).await.unwrap();
    }

    /// The one value `query` selects.
    async fn one(&self, query: &str) -> Value {
        let query = AssertSqlSafe(format!("SELECT to_jsonb(x) FROM ({query}) AS q (x)"));
        let value = sqlx::query_scalar(query).fetch_optional(&self.owner);
        value.await.unwrap().unwrap_or_default()
    }

    /// Everything a request here could have written.
    async fn written(&self) -> Value {
        self.one(
            "SELECT jsonb_build_array(
                (SELECT jsonb_agg(r ORDER BY realm_id) FROM realms r),
                (SELECT jsonb_agg(c ORDER BY client_id) FROM clients c),
                (SELECT count(*) FROM reconcile_snapshots),
                (SELECT count(*) FROM audit_events))",
        )
        .await
    }

    fn pool(&self, role: &str) -> PgPool {
        let pool = PgPoolOptions::new().max_connections(4);
        pool.connect_lazy_with(self.options.clone().username(role))
    }

    fn url(&self, role: &str) -> String {
        let (host, port) = (self.options.get_host(), self.options.get_port());
        let password = LOGIN.get().unwrap();
        format!("postgres://{role}:{password}@{host}:{port}/{}", self.name)
    }

    /// A transaction that holds the advisory lock `key`.
    async fn hold(&self, key: i64) -> Transaction<'static, Postgres> {
        let mut holder = self.owner.begin().await.unwrap();
        let hold = sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(key);
        hold.execute(&mut *holder).await.unwrap();
        holder
    }

    /// Waits until `count` transactions in this database wait for a lock of the type `kind`.
    async fn until_waiting(&self, kind: &str, count: i64) {
        let waiting = format!(
            "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a USING (pid)
             WHERE a.datname = current_database() AND NOT l.granted AND l.locktype = '{kind}'"
        );
        for _ in 0..400 {
            if self.one(&waiting).await == json!(count) {
                return;
            }
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
        panic!("{count} never waited for a lock of the type {kind}");
    }

    async fn drop(self) {
        self.owner.close().await;
        for statement in [
            format!("DROP DATABASE {} WITH (FORCE)", self.name),
            format!("DROP ROLE {}", self.apply),
        ] {
            let statement = sqlx::query(AssertSqlSafe(statement));
            statement.execute(&self.server).await.unwrap();
        }
    }
}

/// The configuration and the keys of a deployment of `operators` and `ecosystem`.
fn deployment(operators: &str) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    let write = |file: String, content: &[u8]| {
        let path = dir.path().join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    };
    fs::create_dir_all(dir.path().join("config/apps")).unwrap();
    for (from, id) in [("admin", operators), ("ecosystem", "ecosystem")] {
        let realm = fs::read_to_string(format!("{EXAMPLES}/realms/{from}.yaml")).unwrap();
        let realm = realm.replace(&format!("realm_id: {from}"), &format!("realm_id: {id}"));
        write(format!("config/realms/{id}.yaml"), realm.as_bytes());
        let signing = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let signing = signing.expose_pkcs8_der();
        write(format!("secrets/realms/{id}/signing.pk8"), signing);
        write(format!("secrets/realms/{id}/mac.key"), secret().as_bytes());
    }
    for file in ["re-enrollment", "subject-digest"] {
        write(format!("secrets/{file}.key"), secret().as_bytes());
    }
    dir
}

/// A signed-in operator: its subject, its `Cookie` header and its CSRF token.
struct Operator(Uuid, String, String);

/// The two listeners of a deployment.
struct Console {
    db: Database,
    dir: TempDir,
    operators: &'static str,
    admin: Router,
    public: Router,
}

impl Console {
    /// One in which the direct setup is on, and applying an approved change is too.
    async fn new() -> Self {
        let console = Self::with(
            "admin",
            &[ENV_DIRECT_SETUP_ENABLED, ENV_POLICY_APPLY_ENABLED],
        );
        console.await
    }

    /// One whose operators are of the realm `operators`, with these switches on.
    async fn with(operators: &'static str, switches: &[&str]) -> Self {
        let db = Database::new(operators).await;
        let dir = deployment(operators);
        let built = Self::build(&db, &dir, switches, &db.apply).await.unwrap();
        let [admin, public] = built;
        Self {
            db,
            dir,
            operators,
            admin,
            public,
        }
    }

    async fn build(
        db: &Database,
        dir: &TempDir,
        switches: &[&str],
        apply: &str,
    ) -> Result<[Router; 2], ServeError> {
        let root = dir.path().canonicalize().unwrap();
        let settings = ServeSettings {
            config_dir: root.join("config"),
            secrets_dir: root.join("secrets"),
            base_url: BASE.to_owned(),
            rp_id: "example.com".to_owned(),
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            recovery_cooldown_hours: 24,
        };
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let config = VerifiedConfig::load(&settings.config_dir, now).unwrap();
        let keys = ServeKeys::load(&settings.secrets_dir, &config.realms()).unwrap();
        let cookie_secret = secret();
        let admin = AdminSettings::resolve(|name| match name {
            ENV_ADMIN_LISTEN_ADDR => Some("127.0.0.1:0".to_owned()),
            ENV_ADMIN_RP_ORIGIN => Some(ORIGIN.to_owned()),
            ENV_ADMIN_COOKIE_SECRET => Some(cookie_secret.clone()),
            _ => None,
        });
        let mut host = HostPorts::default().with_admin(admin.unwrap().unwrap());
        let on = |name: &str| switches.contains(&name).then(|| "true".to_owned());
        host.ops = Some(OpsSettings {
            config: OpsRuntimeConfig::resolve(on).unwrap(),
            apply_url: Some(DatabaseUrl::new(db.url(apply))),
        });
        let pools = Pools {
            app: db.pool(DbRole::App.name()),
            realm_admin: db.pool(DbRole::RealmAdmin.name()),
        };
        let parts = build_services_with(&settings, config, pools, keys, None, host).await?;
        Ok([parts.admin_router().unwrap(), build_app_router(parts)])
    }

    fn config_dir(&self) -> PathBuf {
        self.dir.path().canonicalize().unwrap().join("config")
    }

    /// Records the configuration directory as what was applied last.
    async fn baseline(&self) {
        let bundle = ConfigBundle::load_dir(self.config_dir()).unwrap();
        let fingerprints = bundle.fingerprints().unwrap().into_iter();
        let fingerprints = fingerprints.map(|(key, sha)| (key.to_string(), Value::from(sha)));
        let summary = json!({ "fingerprints": fingerprints.collect::<serde_json::Map<_, _>>() });
        let sha = bundle.config_sha256().unwrap();
        let sql = format!(
            "INSERT INTO reconcile_snapshots
                (snapshot_id, source_ref, config_sha256, status, summary, applied_by, applied_at)
             VALUES (gen_random_uuid(), 'test', '{sha}', 'applied', '{summary}', 'test',
                     clock_timestamp())"
        );
        self.db.sql(&sql).await;
    }

    /// Commits the `file` of an answer to the configuration directory.
    fn commit(&self, answer: &Value) {
        let path = self
            .config_dir()
            .join(answer["file"]["path"].as_str().unwrap());
        fs::write(path, answer["file"]["content"].as_str().unwrap()).unwrap();
    }

    /// What applying the configuration directory would change.
    async fn plan(&self) -> Vec<String> {
        let applied: AppliedState = read_applied(&self.db.owner).await.unwrap();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        match plan_dir(&self.config_dir(), &[], &applied, now) {
            PlanOutcome::Planned(plan) => plan
                .changes
                .iter()
                .map(|change| format!("{:?} {}", change.action, change.resource))
                .collect(),
            other => panic!("{other:?}"),
        }
    }

    /// An operator holding `permissions`, with the session a passkey sign-in leaves.
    async fn operator(&self, permissions: &[&str]) -> Operator {
        let (sub, realm) = (Uuid::now_v7(), self.operators);
        let token = format!("{}{}", sub.simple(), "0".repeat(11));
        let permissions = permissions.join(",");
        self.db
            .sql(&format!(
                "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country)
                 VALUES ('{sub}', '{realm}', 'active', 'KR', 'KR');
                 INSERT INTO tenants (tenant_id, realm_id, kind, home_region, status)
                 VALUES ('{sub}', '{realm}', 'internal_unit', 'KR', 'active');
                 INSERT INTO tenant_memberships (membership_id, realm_id, tenant_id, sub, app_id,
                                                 role_key, permissions, granted_by_sub)
                 VALUES ('{sub}', '{realm}', '{sub}', '{sub}', 'console', 'op',
                         string_to_array('{permissions}', ','), '{sub}');
                 INSERT INTO admin_sessions (session_id, realm_id, sub, token_sha256,
                                             session_version, auth_time, uv_verified_at, expires_at)
                 VALUES ('{sub}', '{realm}', '{sub}', sha256('{token}'::bytea), 1, now(), now(),
                         now() + interval '1 hour')"
            ))
            .await;
        let mut operator = Operator(sub, format!("__Host-rustsso_admin={token}"), String::new());
        let (status, session) = self.get(&operator, "/admin/v1/session").await;
        assert_eq!(status, 200, "{session}");
        operator.2 = session["csrf_token"].as_str().unwrap().into();
        operator
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, Value) {
        let mut request = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Body::from(body.to_owned())).unwrap();
        let answer = self.admin.clone().oneshot(request).await.unwrap();
        assert_eq!(answer.headers()["cache-control"], "no-store", "{path}");
        let status = answer.status().as_u16();
        let body = to_bytes(answer.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    async fn get(&self, by: &Operator, path: &str) -> (u16, Value) {
        self.send("GET", path, &[("cookie", &by.1)], "").await
    }

    /// Sends `body` to `path`: a `POST`, or a `PUT` where there is a configuration already.
    async fn write(&self, by: &Operator, path: &str, body: &Value) -> (u16, Value) {
        let method = if path.ends_with("/config") {
            "PUT"
        } else {
            "POST"
        };
        let headers = [
            ("origin", ORIGIN),
            ("cookie", &*by.1),
            ("x-csrf-token", &*by.2),
        ];
        self.send(method, path, &headers, &body.to_string()).await
    }

    async fn read(&self, by: &Operator, path: &str) -> Value {
        let (status, body) = self.get(by, path).await;
        assert_eq!(status, 200, "{path}: {body}");
        body
    }

    /// [`Self::write`], which must succeed with `result`.
    async fn save(&self, by: &Operator, path: &str, body: &Value, result: &str) -> Value {
        let (status, answer) = self.write(by, path, body).await;
        assert_eq!(
            (status, &answer["result"]),
            (200, &json!(result)),
            "{path}: {answer}"
        );
        assert_eq!(answer["snapshot_id"].is_null(), result == "unchanged");
        answer
    }

    async fn refuse(&self, by: &Operator, path: &str, body: &Value, refusal: &str) -> Value {
        let answer = self.write(by, path, body).await;
        assert_eq!(refused(&answer), refusal, "{path} {body} {}", answer.1);
        answer.1
    }

    /// Files the configuration directory for approval and has `approvals` people approve it.
    async fn approved(&self, approvals: usize) -> (String, Value) {
        let dir = self.config_dir();
        let roots = AllowedRoots::new([&dir]).unwrap();
        let app = self.db.pool(DbRole::App.name());
        let planner = ConfigPlanner::new(app, roots, PolicyEvaluator::new().unwrap(), 3600);
        let requester = Principal {
            sub: self.operator(&["admin:audit:read"]).await.0,
            act: None,
            realm: RealmId::new(self.operators).unwrap(),
            tenant_id: None,
            aud: Audience::new("api:sso").unwrap(),
            scopes: BTreeSet::new(),
            auth_method: AuthMethod::Passkey,
            imp_ro: false,
        };
        let planner = planner.unwrap();
        let filed = planner.propose_change(&requester, dir.to_str().unwrap(), "git:v15");
        let filed = filed.await.unwrap();
        let id = filed.request_id;
        for _ in 0..approvals {
            let by = self.operator(&[PERMISSION_POLICY_APPLY_APPROVE]).await.0;
            self.db
                .sql(&format!(
                    "UPDATE hitl_approval_requests SET status = 'approved',
                         approved_by_subs = approved_by_subs || '{by}'::uuid
                     WHERE request_id = '{id}'"
                ))
                .await;
        }
        (
            format!("{REALMS}/{}/policy-requests/{id}/apply", self.operators),
            json!({ "expected_diff_sha256": filed.change.diff_sha256 }),
        )
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn t1_01_no_realm_of_operators_is_read_or_written() {
    let console = Console::with("staff", &[ENV_DIRECT_SETUP_ENABLED]).await;
    let operator = console.operator(&["admin:*"]).await;
    // The operator's own; one the database alone knows for what it is; and the reserved name,
    // whatever its row says.
    let others = "INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec)
                  VALUES ('ops2', 'workforce_admin', 'required_passkey', 900),
                         ('admin', 'ecosystem', 'optional_step_up', 1800);
                  INSERT INTO clients (client_id, realm_id, tier, audience, redirect_uris,
                                       allowed_scopes, auth_methods, config_sha256)
                  SELECT 'of-' || realm_id, realm_id, 'first_party', realm_id, '{}', '{openid}',
                         '{passkey}', repeat('0', 64) FROM realms";
    console.db.sql(others).await;
    let before = console.db.written().await;
    let sha = json!("0".repeat(64));
    for id in ["staff", "ops2", "admin"] {
        let (realm, client) = (realm(id), client(id, &format!("of-{id}")));
        let mut workforce = realm.clone();
        workforce["kind"] = json!("workforce_admin");
        let client_path = client_of(id, &format!("of-{id}"));
        let ready = client_path.replace("/config", "/readiness");
        for path in [&config_of(id), &client_path, &ready] {
            let answer = console.get(&operator, path).await;
            assert_eq!(refused(&answer), "403 realm_protected", "{path}");
        }
        for (path, body) in [
            (REALMS, create(&realm)),
            (REALMS, create(&workforce)),
            (&config_of(id), update(&realm, &sha)),
            (&config_of(id), update(&workforce, &sha)),
            (&format!("{REALMS}/{id}/clients"), create(&client)),
            (&client_path, update(&client, &sha)),
            (PREVIEW, json!({ "realm": realm })),
            (PREVIEW, json!({ "client": client })),
        ] {
            let refusal = "403 realm_protected";
            console.refuse(&operator, path, &body, refusal).await;
        }
    }
    assert_eq!(console.db.written().await, before);
    // Nor is any of them listed.
    let setup = console.read(&operator, "/admin/v1/setup").await;
    let listed = json!([{ "realm_id": "ecosystem", "served": true, "client_count": 1 }]);
    assert_eq!(setup["realms"], listed);
    console.db.drop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "one scenario, start to finish")]
async fn t1_02_only_an_operator_who_may_and_still_may_writes() {
    let console = Console::new().await;
    let operator = console.operator(&BOTH).await;
    let shop = create(&realm("shop"));
    let app = create(&client("ecosystem", "app"));
    let sha = json!("0".repeat(64));
    let (realm_path, client_path) = (config_of("ecosystem"), client_of("ecosystem", "app"));
    let writes = [
        (REALMS, shop.clone(), PERMISSION_CLIENTS_MANAGE),
        (
            &realm_path,
            update(&realm("ecosystem"), &sha),
            PERMISSION_CLIENTS_MANAGE,
        ),
        (CLIENTS, app.clone(), PERMISSION_REALMS_MANAGE),
        (
            &client_path,
            update(&app["config"], &sha),
            PERMISSION_REALMS_MANAGE,
        ),
    ];
    let stale = console.operator(&BOTH).await;
    let of = |by: &Operator| format!("WHERE sub = '{}'", by.0);
    let old = "UPDATE admin_sessions SET uv_verified_at = now() - interval '16 minutes'";
    console.db.sql(&format!("{old} {}", of(&stale))).await;
    // SEC-24: whatever a machine identity was granted, it is no person.
    let machine = console.operator(&BOTH).await;
    let id = machine.0;
    let register = format!(
        "INSERT INTO nhi_principals (nhi_id, realm_id, kind, name, owner_sub, allowed_scopes,
                                     allowed_audiences, expires_at)
         VALUES ('{id}', 'admin', 'ai_agent', 'agent', '{id}', '{{a:b}}', '{{api:x}}',
                 now() + interval '1 day')"
    );
    console.db.sql(&register).await;
    let before = console.db.written().await;
    for (path, body, other) in &writes {
        let other = console.operator(&[other, "admin:audit:read"]).await;
        console.refuse(&other, path, body, "403 forbidden").await;
        console.refuse(&machine, path, body, "403 forbidden").await;
        let refusal = "403 step_up_required";
        console.refuse(&stale, path, body, refusal).await;
        let method = if path.ends_with("/config") {
            "PUT"
        } else {
            "POST"
        };
        let (cookie, csrf) = (("cookie", &*operator.1), ("x-csrf-token", &*operator.2));
        let origin = ("origin", ORIGIN);
        let cases: [(&[(&str, &str)], &str); 5] = [
            (&[cookie, csrf], "403 origin_mismatch"),
            (&[("origin", BASE), cookie, csrf], "403 origin_mismatch"),
            (&[origin, cookie], "403 csrf_mismatch"),
            (
                &[origin, cookie, ("x-csrf-token", "x")],
                "403 csrf_mismatch",
            ),
            (&[origin, csrf], "401 unauthenticated"),
        ];
        for (headers, refusal) in cases {
            let answer = console.send(method, path, headers, &body.to_string()).await;
            assert_eq!(refused(&answer), refusal, "{path}");
        }
        let asked = format!("{path}?a=1");
        let answer = console
            .send(method, &asked, &[origin, cookie, csrf], &body.to_string())
            .await;
        assert_eq!(refused(&answer), "400 invalid_request", "{asked}");
    }
    let realms_only = console.operator(&[PERMISSION_REALMS_MANAGE]).await;
    for path in [&client_path, &client_path.replace("/config", "/readiness")] {
        let answer = console.get(&realms_only, path).await;
        assert_eq!(refused(&answer), "403 forbidden");
    }
    let preview = json!({ "realm": realm("shop"), "client": client("shop", "app") });
    console
        .refuse(&realms_only, PREVIEW, &preview, "403 forbidden")
        .await;

    // What is lost while the write waits for its turn counts.
    for (lose, refusal) in [
        (
            "UPDATE admin_sessions SET revoked_at = now()",
            "401 unauthenticated",
        ),
        (
            "UPDATE tenant_memberships SET revoked_at = now()",
            "403 forbidden",
        ),
        (
            "UPDATE subjects SET session_version = 2",
            "401 unauthenticated",
        ),
        (old, "403 step_up_required"),
    ] {
        for (path, body) in [(REALMS, &shop), (CLIENTS, &app)] {
            let operator = console.operator(&BOTH).await;
            let holder = console.db.hold(LOCK).await;
            let release = async {
                console.db.until_waiting("advisory", 1).await;
                console.db.sql(&format!("{lose} {}", of(&operator))).await;
                holder.commit().await.unwrap();
            };
            let (answer, ()) = tokio::join!(console.write(&operator, path, body), release);
            assert_eq!(refused(&answer), refusal, "{lose}");
        }
    }
    assert_eq!(console.db.written().await, before);
    console.db.drop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "one scenario, start to finish")]
async fn t1_03_a_write_that_cannot_be_recorded_is_not_made() {
    let console = Console::new().await;
    let operator = console.operator(&BOTH).await;
    let (app, shop) = (client("ecosystem", "kept"), realm("kept"));
    let kept = console
        .save(&operator, CLIENTS, &create(&app), "created")
        .await;
    let kept = kept["config_sha256"].clone();
    let shop_sha = console
        .save(&operator, REALMS, &create(&shop), "created")
        .await;
    let shop_sha = shop_sha["config_sha256"].clone();
    let app = with(&app, "/oidc/access_token_ttl_sec", json!(600));
    let shop = with(&shop, "/session_idle_sec", json!(3600));
    let (client_path, realm_path) = (client_of("ecosystem", "kept"), config_of("kept"));
    let new = client("ecosystem", "fresh");
    // The path, the body, what is recorded in the realm and in that of the operator, and how
    // many fields changed.
    let writes = [
        (
            CLIENTS,
            create(&new),
            "realm.client.create",
            "admin.client.created",
            20,
        ),
        (
            REALMS,
            create(&realm("fresh")),
            "realm.config.create",
            "admin.realm.created",
            9,
        ),
        (
            &client_path,
            update(&app, &kept),
            "realm.client.update",
            "admin.client.updated",
            1,
        ),
        (
            &realm_path,
            update(&shop, &shop_sha),
            "realm.config.update",
            "admin.realm.updated",
            1,
        ),
    ];
    let reject = "CREATE FUNCTION reject() RETURNS trigger LANGUAGE plpgsql AS
                  $$ BEGIN RAISE EXCEPTION 'rejected'; END $$";
    console.db.sql(reject).await;
    let before = console.db.written().await;
    for (path, body, theirs, ours, _) in &writes {
        let event = |kind| format!("audit_events FOR EACH ROW WHEN (NEW.event_type = '{kind}')");
        let snapshot = "reconcile_snapshots FOR EACH ROW".to_owned();
        for on in [event(theirs), event(ours), snapshot] {
            let trigger = format!("CREATE TRIGGER reject BEFORE INSERT ON {on}");
            console
                .db
                .sql(&format!("{trigger} EXECUTE FUNCTION reject()"))
                .await;
            let refusal = "503 temporarily_unavailable";
            console.refuse(&operator, path, body, refusal).await;
            let table = on.split(' ').next().unwrap();
            console
                .db
                .sql(&format!("DROP TRIGGER reject ON {table}"))
                .await;
            assert_eq!(console.db.written().await, before, "{path} {on}");
        }
    }
    // It was that and nothing else. The events name what changed, and hold none of it.
    for (path, body, theirs, ours, fields) in &writes {
        // The audit triage of `sso-mcp` knows both by these very names.
        assert!(KNOWN_ACTIONS.contains(theirs) && KNOWN_ACTIONS.contains(ours));
        let result = if path.ends_with("/config") {
            "updated"
        } else {
            "created"
        };
        let made = console.save(&operator, path, body, result).await;
        let snapshot = &made["snapshot_id"];
        let mut expected = json!({
            "realm_id": made["realm_id"], "snapshot_id": snapshot,
            "before_sha256": body.get("expected_config_sha256"),
            "after_sha256": made["config_sha256"],
        });
        if let Some(client) = made.get("client_id") {
            expected["client_id"] = client.clone();
        }
        let target = made["realm_id"].as_str().unwrap();
        for (event, realm, method) in [
            (theirs, target, "admin_session"),
            (ours, "admin", "passkey"),
        ] {
            let recorded = format!(
                "SELECT metadata FROM audit_events WHERE event_type = '{event}'
                 AND realm_id = '{realm}' AND auth_method = '{method}' AND outcome = 'allow'
                 AND actor_sub LIKE '%{}' AND metadata->>'snapshot_id' = {}",
                operator.0,
                snapshot.to_string().replace('"', "'")
            );
            let mut metadata = console.db.one(&recorded).await;
            assert!(!metadata.is_null(), "{recorded}");
            let changed = metadata.as_object_mut().unwrap().remove("changed_fields");
            assert_eq!(metadata, expected);
            let changed = changed.unwrap();
            assert_eq!(changed.as_array().unwrap().len(), *fields, "{changed}");
            if **path == client_path {
                assert_eq!(changed, json!(["oidc.access_token_ttl_sec"]));
            }
        }
    }
    // Every snapshot has all that the ones before it had, and says where it is from.
    let latest = "SELECT to_jsonb(s) FROM reconcile_snapshots s ORDER BY applied_at DESC LIMIT 1";
    let latest = console.db.one(latest).await;
    let summary = &latest["summary"];
    assert_eq!(latest["source_ref"], "admin-console");
    assert_eq!(latest["applied_by"], json!(format!("sub:{}", operator.0)));
    assert_eq!(summary["origin"], "admin_console");
    assert_eq!(summary["approved_by_subs"], json!([]));
    let known = summary["fingerprints"].as_object().unwrap().keys();
    let known: Vec<_> = known.map(String::as_str).collect();
    let all = [
        "apps/fresh",
        "apps/kept",
        "realms/ecosystem",
        "realms/fresh",
        "realms/kept",
    ];
    assert_eq!(known, all);
    assert_eq!(summary["apps"], json!({ "kept": app, "fresh": new }));
    let realms = json!({ "kept": "ecosystem", "fresh": "ecosystem" });
    assert_eq!(summary["app_realms"], realms);
    console.db.drop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn t1_04_of_two_creates_at_once_one_creates() {
    let console = Console::new().await;
    let (one, two) = (console.operator(&BOTH).await, console.operator(&BOTH).await);
    let (app, shop) = (client("ecosystem", "app"), realm("shop"));
    let longer = |realm: &Value| with(realm, "/session_idle_sec", json!(3600));
    let slower = |client: &Value| with(client, "/oidc/access_token_ttl_sec", json!(600));
    let (app2, shop2) = (client("ecosystem", "app2"), realm("shop2"));
    for (path, first, second, code) in [
        (CLIENTS, &app, &app, None),
        (REALMS, &shop, &shop, None),
        (CLIENTS, &app2, &slower(&app2), Some("409 client_id_taken")),
        (REALMS, &shop2, &longer(&shop2), Some("409 realm_exists")),
    ] {
        let (first, second) = (create(first), create(second));
        let holder = console.db.hold(LOCK).await;
        let release = async {
            console.db.until_waiting("advisory", 2).await;
            holder.commit().await.unwrap();
        };
        let (a, b, ()) = tokio::join!(
            console.write(&one, path, &first),
            console.write(&two, path, &second),
            release
        );
        let (won, lost) = if a.1["result"] == "created" {
            (a, b)
        } else {
            (b, a)
        };
        assert_eq!(
            (won.0, &won.1["result"]),
            (200, &json!("created")),
            "{won:?}"
        );
        if let Some(code) = code {
            assert_eq!(refused(&lost), code);
            // It is told no more than that.
            assert_eq!(lost.1.as_object().unwrap().len(), 1);
        } else {
            assert_eq!((lost.0, &lost.1["result"]), (200, &json!("unchanged")));
            assert_eq!(lost.1["snapshot_id"], Value::Null);
            assert_eq!(lost.1["config_sha256"], won.1["config_sha256"]);
        }
    }
    let written = console.db.written().await;
    // Of four that were made, four snapshots and two events each.
    assert_eq!((&written[2], &written[3]), (&json!(4), &json!(8)));
    console.db.drop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn t1_05_gitops_goes_on_from_what_was_written() {
    let console = Console::new().await;
    let operator = console.operator(&EVERYTHING).await;
    console.baseline().await;
    assert_eq!(console.plan().await, Vec::<String>::new());
    let (app, web) = (client("ecosystem", "app"), client("shop", "shop-web"));
    let shop_clients = format!("{REALMS}/shop/clients");
    for (path, config) in [
        (REALMS, &realm("shop")),
        (CLIENTS, &app),
        (&shop_clients, &web),
    ] {
        let made = console
            .save(&operator, path, &create(config), "created")
            .await;
        assert_eq!(
            console.plan().await.len(),
            1,
            "it is not in the directory yet"
        );
        console.commit(&made);
        assert_eq!(console.plan().await, Vec::<String>::new());
    }
    // So does one that was changed.
    let sha = console
        .read(&operator, &client_of("ecosystem", "app"))
        .await["config_sha256"]
        .clone();
    let app = with(&app, "/oidc/access_token_ttl_sec", json!(600));
    let path = client_of("ecosystem", "app");
    let made = console
        .save(&operator, &path, &update(&app, &sha), "updated")
        .await;
    console.commit(&made);
    assert_eq!(console.plan().await, Vec::<String>::new());

    // An approved change of it, and of what has no column at that.
    let app = with(&app, "/authz/cache_ttl_sec", json!(30));
    let app = with(
        &app,
        "/oidc/redirect_uris",
        json!(["https://app.example.com/cb"]),
    );
    let file = json!({ "file": { "path": "apps/app.yaml",
                                 "content": serde_yaml_ng::to_string(&app).unwrap() } });
    console.commit(&file);
    assert_eq!(console.plan().await, ["Update apps/app"]);
    let (apply, body) = console.approved(2).await;
    let (status, answer) = console.write(&operator, &apply, &body).await;
    assert_eq!(
        (status, &answer["status"]),
        (200, &json!("applied")),
        "{answer}"
    );
    assert_eq!(console.plan().await, Vec::<String>::new());
    let now = console.read(&operator, &path).await;
    assert_eq!((&now["source"], &now["config"]), (&json!("applied"), &app));
    assert_eq!(now["assumed_fields"], json!([]));

    // And that is what the next write here starts from.
    let app = with(&app, "/oidc/allowed_scopes", json!(["openid"]));
    let body = update(&app, &now["config_sha256"]);
    let made = console.save(&operator, &path, &body, "updated").await;
    assert_eq!(made["config"], app);
    console.commit(&made);
    assert_eq!(console.plan().await, Vec::<String>::new());
    console.db.drop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn t1_06_a_write_and_an_apply_take_turns() {
    let console = Console::new().await;
    let operator = console.operator(&EVERYTHING).await;
    console.baseline().await;
    let app = client("ecosystem", "app");
    let made = console
        .save(&operator, CLIENTS, &create(&app), "created")
        .await;
    console.commit(&made);
    let file = |app: &Value| {
        let content = serde_yaml_ng::to_string(app).unwrap();
        json!({ "file": { "path": "apps/app.yaml", "content": content } })
    };
    let slower = with(&app, "/oidc/access_token_ttl_sec", json!(600));
    console.commit(&file(&slower));

    // What was approved before a write is approved no more: it was judged against another
    // configuration.
    let (stale, body) = console.approved(2).await;
    let other = create(&client("ecosystem", "other"));
    let other = console.save(&operator, CLIENTS, &other, "created").await;
    console.commit(&other);
    let refusal = "409 diff_mismatch";
    console.refuse(&operator, &stale, &body, refusal).await;
    let path = client_of("ecosystem", "app");
    assert_eq!(console.read(&operator, &path).await["config"], app);

    // The apply is first, and stopped at the row it changes: the write waits for it.
    let row = "SELECT client_id FROM clients WHERE client_id = 'app' FOR UPDATE";
    let (apply, body) = console.approved(2).await;
    let mut holder = console.db.owner.begin().await.unwrap();
    sqlx::query(row).execute(&mut *holder).await.unwrap();
    let third = create(&client("ecosystem", "third"));
    let write = async {
        console.db.until_waiting("transactionid", 1).await;
        let release = async {
            console.db.until_waiting("advisory", 1).await;
            holder.commit().await.unwrap();
        };
        tokio::join!(console.write(&operator, CLIENTS, &third), release).0
    };
    let (applied, third) = tokio::join!(console.write(&operator, &apply, &body), write);
    assert_eq!(
        (applied.0, &applied.1["status"]),
        (200, &json!("applied")),
        "{applied:?}"
    );
    assert_eq!(
        (third.0, &third.1["result"]),
        (200, &json!("created")),
        "{third:?}"
    );
    console.commit(&third.1);
    assert_eq!(
        console.plan().await,
        Vec::<String>::new(),
        "neither lost the other"
    );

    // The write is first: the apply waits, and finds that it was approved for less.
    let quick = with(&app, "/oidc/access_token_ttl_sec", json!(60));
    console.commit(&file(&quick));
    let (apply, body) = console.approved(2).await;
    let sha = console.read(&operator, &path).await["config_sha256"].clone();
    let middle = with(&app, "/oidc/access_token_ttl_sec", json!(120));
    let middle = update(&middle, &sha);
    let mut holder = console.db.owner.begin().await.unwrap();
    sqlx::query(row).execute(&mut *holder).await.unwrap();
    let late = async {
        console.db.until_waiting("transactionid", 1).await;
        let release = async {
            console.db.until_waiting("advisory", 1).await;
            holder.commit().await.unwrap();
        };
        tokio::join!(console.write(&operator, &apply, &body), release).0
    };
    let (written, late) = tokio::join!(console.write(&operator, &path, &middle), late);
    assert_eq!(
        (written.0, &written.1["result"]),
        (200, &json!("updated")),
        "{written:?}"
    );
    assert_eq!(refused(&late), "409 diff_mismatch");
    let now = console.read(&operator, &path).await;
    assert_eq!(
        (&now["source"], &now["config"]),
        (&json!("applied"), &middle["config"])
    );
    console.db.drop().await;
}

/// A client nobody applied: `columns` are the values of its tier, audiences it may exchange
/// for, sign-in methods and `region_policy_json`.
fn by_hand(id: &str, columns: &str) -> String {
    format!(
        "INSERT INTO clients (client_id, realm_id, audience, redirect_uris, allowed_scopes,
                              config_sha256, tier, allowed_exchange_auds, auth_methods,
                              region_policy_json)
         VALUES ('{id}', 'ecosystem', 'api:{id}', '{{https://{id}.example.com/cb}}', '{{openid}}',
                 repeat('0', 64), {columns})"
    )
}

/// The `region_policy_json` of the reference client, as SQL.
const KR_ONLY: &str = r#"'{"supported_regions": ["KR"], "allowed_countries": ["KR"],
                           "cross_region_access": "deny"}'"#;

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "one scenario, start to finish")]
async fn t1_07_what_was_not_written_here_is_told_apart_and_not_overwritten() {
    let console = Console::new().await;
    let operator = console.operator(&BOTH).await;
    let plain = format!("'first_party', '{{}}', '{{passkey}}', {KR_ONLY}");
    let exchanging = format!("'first_party', '{{api:hand}}', '{{passkey}}', {KR_ONLY}");
    console.db.sql(&by_hand("hand", &plain)).await;
    console.db.sql(&by_hand("exchanging", &exchanging)).await;
    let assumed = json!([
        "authz",
        "legacy_migration",
        "oidc.consent_required",
        "oidc.pkce_method",
        "oidc.pkce_required",
        "oidc.refresh_token_rotation",
        "oidc.token_exchange.allowed_target_audiences",
        "oidc.token_exchange.enabled",
        "oidc.token_exchange.require_actor_claim",
    ]);
    let hand = console
        .read(&operator, &client_of("ecosystem", "hand"))
        .await;
    assert_eq!(hand["source"], "unmanaged");
    assert_eq!(hand["assumed_fields"], assumed);
    let mut expected = client("ecosystem", "hand");
    expected["oidc"]["redirect_uris"] = json!(["https://hand.example.com/cb"]);
    expected["oidc"]["allowed_scopes"] = json!(["openid"]);
    assert_eq!(hand["config"], expected);
    let exchanging = console
        .read(&operator, &client_of("ecosystem", "exchanging"))
        .await;
    let mut fewer = assumed.as_array().unwrap().clone();
    fewer.drain(6..8);
    assert_eq!(exchanging["assumed_fields"], json!(fewer));
    let exchange = &exchanging["config"]["oidc"]["token_exchange"];
    assert_eq!(exchange["enabled"], true);
    assert_eq!(exchange["allowed_target_audiences"], json!(["api:hand"]));
    let eco = console.read(&operator, &config_of("ecosystem")).await;
    assert_eq!(
        (&eco["source"], &eco["assumed_fields"]),
        (&json!("unmanaged"), &json!([]))
    );

    // Written over, it is what was applied, and nothing about it is assumed.
    let path = client_of("ecosystem", "hand");
    let config = with(&expected, "/oidc/access_token_ttl_sec", json!(600));
    let body = update(&config, &hand["config_sha256"]);
    let mine = console.save(&operator, &path, &body, "updated").await;
    assert_eq!(
        (&mine["source"], &mine["assumed_fields"]),
        (&json!("applied"), &json!([]))
    );
    let mut now = console.read(&operator, &path).await;
    now["result"] = mine["result"].clone();
    now["snapshot_id"] = mine["snapshot_id"].clone();
    assert_eq!(now, mine);

    // Whatever column somebody changes by hand, and the digest at that, it has drifted.
    let shop = console
        .save(&operator, REALMS, &create(&realm("shop")), "created")
        .await;
    let shop_path = config_of("shop");
    for (table, set, reset, path, config) in [
        (
            "clients",
            "redirect_uris = '{https://evil.example.com/cb}'",
            "redirect_uris = '{https://hand.example.com/cb}'",
            &path,
            &config,
        ),
        (
            "clients",
            "access_ttl_sec = 900",
            "access_ttl_sec = 600",
            &path,
            &config,
        ),
        (
            "clients",
            "config_sha256 = repeat('1', 64)",
            &format!(
                "config_sha256 = '{}'",
                mine["config_sha256"].as_str().unwrap()
            ),
            &path,
            &config,
        ),
        (
            "realms",
            "allow_self_recovery = false",
            "allow_self_recovery = true",
            &shop_path,
            &shop["config"],
        ),
    ] {
        let row = if table == "clients" {
            "client_id = 'hand'"
        } else {
            "realm_id = 'shop'"
        };
        console
            .db
            .sql(&format!("UPDATE {table} SET {set} WHERE {row}"))
            .await;
        let before = console.db.written().await;
        let now = console.read(&operator, path).await;
        assert_eq!(now["source"], "drifted", "{set}");
        let assumed = if table == "clients" {
            &assumed
        } else {
            &json!([])
        };
        assert_eq!(now["assumed_fields"], *assumed);
        let changed = if table == "clients" {
            with(config, "/oidc/access_token_ttl_sec", json!(300))
        } else {
            with(config, "/session_idle_sec", json!(600))
        };
        for config in [&changed, &now["config"]] {
            let body = update(config, &now["config_sha256"]);
            let refusal = "409 config_drifted";
            console.refuse(&operator, path, &body, refusal).await;
        }
        assert_eq!(console.db.written().await, before);
        console
            .db
            .sql(&format!("UPDATE {table} SET {reset} WHERE {row}"))
            .await;
        assert_eq!(console.read(&operator, path).await["source"], "applied");
    }
    // Nor is one that was deleted by hand made again.
    console
        .db
        .sql("DELETE FROM clients WHERE client_id = 'hand'")
        .await;
    let refusal = "409 config_drifted";
    console
        .refuse(&operator, CLIENTS, &create(&config), refusal)
        .await;

    // What is no declaration stops everything in its realm.
    let broken = "'first_party', '{}', '{passkey}', '{\"supported_regions\": 1}'";
    console.db.sql(&by_hand("broken", broken)).await;
    let answer = console
        .get(&operator, &client_of("ecosystem", "broken"))
        .await;
    assert_eq!(refused(&answer), "409 config_unreadable");
    let new = create(&client("ecosystem", "fresh"));
    let refusal = "409 config_unreadable";
    console.refuse(&operator, CLIENTS, &new, refusal).await;
    let sql = "INSERT INTO reconcile_snapshots
                   (snapshot_id, source_ref, config_sha256, status, summary, applied_by, applied_at)
               VALUES (gen_random_uuid(), 'x', repeat('0', 64), 'applied',
                       '{\"fingerprints\": {\"realms/shop\": \"x\"}}', 'x', clock_timestamp())";
    console.db.sql(sql).await;
    let refusal = "409 applied_state_unreadable";
    console
        .refuse(&operator, REALMS, &create(&realm("fresh")), refusal)
        .await;
    console.db.drop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "one scenario, start to finish")]
async fn t1_08_every_rule_refuses() {
    let console = Console::new().await;
    let operator = console.operator(&BOTH).await;
    let (app, shop) = (client("ecosystem", "app"), realm("shop"));
    let made = console
        .save(&operator, CLIENTS, &create(&app), "created")
        .await;
    let app_sha = made["config_sha256"].clone();
    let shop_sha = console
        .save(&operator, REALMS, &create(&shop), "created")
        .await;
    let shop_sha = shop_sha["config_sha256"].clone();
    // One of what only GitOps can make: untrusted, with a scope and a way in of its own.
    let untrusted = format!("'first_party', '{{}}', '{{passkey,sms_otp}}', {KR_ONLY}");
    console.db.sql(&by_hand("tool", &untrusted)).await;
    let own = "UPDATE clients SET tier = 'third_party_untrusted',
                   pairwise_sector = 'tool.example.com',
                   allowed_scopes = '{openid,shop:admin:read}' WHERE client_id = 'tool'";
    console.db.sql(own).await;
    let before = console.db.written().await;
    let (app_path, shop_path) = (client_of("ecosystem", "app"), config_of("shop"));

    let many = |count: usize, item: &dyn Fn(usize) -> String| {
        Value::from((0..count).map(item).collect::<Vec<_>>())
    };
    let uris = many(17, &|n| format!("https://a.example.com/{n}"));
    let scopes = many(65, &|n| format!("shop:s{n}"));
    let new = client("ecosystem", "fresh");
    let invalid = async |path: &str, body: Value, field: &str| {
        let refusal = "422 invalid_config";
        let answer = console.refuse(&operator, path, &body, refusal).await;
        assert_eq!(answer["field"], field, "{body}");
        let kind = if body["config"].get("app_id").is_some() {
            "client"
        } else {
            "realm"
        };
        // A preview says the same, of what is there already too.
        let preview = json!({ kind: body["config"] });
        let same = console.refuse(&operator, PREVIEW, &preview, refusal).await;
        assert_eq!(same, answer);
    };
    for (path, value, field) in [
        ("/realm_id", json!("1shop"), "realm_id"),
        ("/realm_id", json!("Shop"), "realm_id"),
        // The console creates a realm at `/setup/realms/new`, and a client at `.../clients/new`.
        ("/realm_id", json!("new"), "realm_id"),
        ("/realm_id", json!("a".repeat(64)), "realm_id"),
        ("/kind", json!("workforce_admin"), "kind"),
        ("/prevent_email_merge", json!(false), "prevent_email_merge"),
        ("/session_idle_sec", json!(299), "session_idle_sec"),
        ("/session_idle_sec", json!(43_201), "session_idle_sec"),
        ("/impersonation_max_sec", json!(0), "impersonation_max_sec"),
        (
            "/impersonation_max_sec",
            json!(901),
            "impersonation_max_sec",
        ),
        ("/sms_daily_cap", json!(21), "sms_daily_cap"),
        ("/schema_version", json!(2), "schema_version"),
    ] {
        invalid(REALMS, create(&with(&realm("fresh"), path, value)), field).await;
    }
    for (path, value, field) in [
        ("/app_id", json!("1new"), "app_id"),
        ("/app_id", json!("new"), "app_id"),
        ("/app_id", json!("a".repeat(65)), "app_id"),
        ("/oidc/redirect_uris", uris, "oidc.redirect_uris"),
        (
            "/oidc/redirect_uris",
            json!(["http://a.example.com/"]),
            "oidc.redirect_uris",
        ),
        (
            "/oidc/redirect_uris",
            json!(["https://*.example.com/"]),
            "oidc.redirect_uris",
        ),
        (
            "/oidc/redirect_uris",
            json!(["https://a.example.com/#x"]),
            "oidc.redirect_uris",
        ),
        (
            "/oidc/redirect_uris",
            json!(["com.example.app:/cb"]),
            "oidc.redirect_uris",
        ),
        (
            "/oidc/backchannel_logout_uri",
            json!("http://localhost/out"),
            "oidc.backchannel_logout_uri",
        ),
        ("/oidc/pkce_required", json!(false), "oidc.pkce_required"),
        ("/oidc/pkce_method", json!("plain"), "oidc.pkce_method"),
        (
            "/oidc/refresh_token_rotation",
            json!(false),
            "oidc.refresh_token_rotation",
        ),
        (
            "/oidc/access_token_ttl_sec",
            json!(59),
            "oidc.access_token_ttl_sec",
        ),
        (
            "/oidc/access_token_ttl_sec",
            json!(901),
            "oidc.access_token_ttl_sec",
        ),
        ("/oidc/audience", json!("two words"), "oidc.audience"),
        ("/oidc/allowed_scopes", json!([]), "oidc.allowed_scopes"),
        ("/oidc/allowed_scopes", scopes, "oidc.allowed_scopes"),
        (
            "/oidc/allowed_scopes",
            json!(["shop:*"]),
            "oidc.allowed_scopes",
        ),
        (
            "/oidc/allowed_scopes",
            json!(["admin:shop:read"]),
            "oidc.allowed_scopes",
        ),
        (
            "/oidc/allowed_scopes",
            json!(["shop.admin"]),
            "oidc.allowed_scopes",
        ),
        (
            "/oidc/allowed_scopes",
            json!(["shop/Admin/read"]),
            "oidc.allowed_scopes",
        ),
        ("/auth_methods", json!([]), "auth_methods"),
        // An address in the United States takes a profile a bundle cannot be read without.
        (
            "/region_policy/supported_regions",
            json!(["US"]),
            "verification_requirements",
        ),
    ] {
        invalid(CLIENTS, create(&with(&new, path, value)), field).await;
    }
    invalid(
        &app_path,
        update(
            &with(&app, "/oidc/allowed_scopes", json!(["openid", "x:admin"])),
            &app_sha,
        ),
        "oidc.allowed_scopes",
    )
    .await;
    let idle = with(&shop, "/session_idle_sec", json!(1));
    invalid(&shop_path, update(&idle, &shop_sha), "session_idle_sec").await;

    // What takes an approval, of a new client and of one that is there.
    let gitops_only = async |path: &str, body: Value, fields: Value| {
        let refusal = "403 gitops_only_field";
        let answer = console.refuse(&operator, path, &body, refusal).await;
        assert_eq!(answer["fields"], fields, "{body}");
    };
    let exchange = json!({ "enabled": true, "allowed_target_audiences": ["api:app"],
                           "require_actor_claim": true });
    let key = json!({ "allow_inbound_api_key": false, "sunset_date": null,
                      "outbound_key_refs": ["k"] });
    for (path, value, field) in [
        ("/tier", json!("third_party_untrusted"), "tier"),
        ("/oidc/token_exchange", exchange, "oidc.token_exchange"),
        (
            "/oidc/pairwise_sector",
            json!("a.example.com"),
            "oidc.pairwise_sector",
        ),
        (
            "/oidc/consent_required",
            json!(false),
            "oidc.consent_required",
        ),
        ("/authz/delegated_admin_enabled", json!(true), "authz"),
        ("/legacy_migration", key, "legacy_migration"),
        (
            "/auth_methods",
            json!(["passkey", "sms_otp"]),
            "auth_methods",
        ),
    ] {
        let fields = json!([field]);
        let body = create(&with(&new, path, value.clone()));
        gitops_only(CLIENTS, body, fields.clone()).await;
        let body = update(&with(&app, path, value), &app_sha);
        gitops_only(&app_path, body, fields).await;
    }
    let both = with(&app, "/oidc/audience", json!("api:else"));
    let both = with(
        &both,
        "/verification_requirements",
        json!({ "KR": { "min_age": 14 } }),
    );
    let fields = json!(["oidc.audience", "verification_requirements"]);
    gitops_only(&app_path, update(&both, &app_sha), fields).await;
    let strict = with(&shop, "/mfa_policy", json!("required_passkey"));
    let strict = with(&strict, "/allow_self_recovery", json!(false));
    let strict = with(&strict, "/impersonation_max_sec", json!(600));

    // What the policies refuse is told as they tell it, and a preview tells it as well.
    let europe = with(
        &new,
        "/region_policy/supported_regions",
        json!(["KR", "EU"]),
    );
    let refusal = "422 policy_violation";
    let answer = console
        .refuse(&operator, CLIENTS, &create(&europe), refusal)
        .await;
    let violations = answer["violations"].as_array().unwrap();
    assert_eq!(violations.len(), 2, "{answer}");
    let reason = "EU support requires verification_requirements.EU.gdpr_terms_version";
    let first = json!({ "rule": "OPA-11", "resource": "apps/fresh", "message": reason });
    assert!(violations.contains(&first), "{answer}");
    let preview = console
        .write(&operator, PREVIEW, &json!({ "client": europe }))
        .await;
    let told = json!({ "valid": false, "files": [], "violations": violations });
    assert_eq!(preview, (200, told));
    // The clients of a realm are what a change of it must leave as good as they were.
    let eco = console.read(&operator, &config_of("ecosystem")).await;
    let unpaid = with(&eco["config"], "/sms_daily_cap", json!(0));
    let body = update(&unpaid, &eco["config_sha256"]);
    let answer = console
        .refuse(&operator, &config_of("ecosystem"), &body, refusal)
        .await;
    assert_eq!(answer["violations"][0]["resource"], "apps/tool");

    // What somebody else has is said to be taken, and not by whom.
    let shop_clients = format!("{REALMS}/shop/clients");
    let mut heard = with(&client("shop", "heard"), "/oidc/audience", json!("api:app"));
    for (path, body, code) in [
        (
            &*shop_clients,
            create(&client("shop", "app")),
            "client_id_taken",
        ),
        (&shop_clients, create(&heard), "audience_taken"),
        (
            CLIENTS,
            create(&with(&new, "/oidc/audience", json!("api:app"))),
            "audience_taken",
        ),
        (
            CLIENTS,
            create(&with(&app, "/auth_methods", json!(["google"]))),
            "client_id_taken",
        ),
        (REALMS, create(&strict), "realm_exists"),
    ] {
        let refusal = format!("409 {code}");
        let answer = console.refuse(&operator, path, &body, &refusal).await;
        assert_eq!(answer, json!({ "error": code }));
    }

    // Neither is anything but the two documents taken.
    heard["note"] = json!("x");
    let mut deep = new.clone();
    deep["oidc"]["client_secret"] = json!("x");
    let twice = create(&new).to_string();
    let twice = twice.replacen("\"tier\"", "\"tier\":\"first_party\",\"tier\"", 1);
    let headers = [
        ("origin", ORIGIN),
        ("cookie", &*operator.1),
        ("x-csrf-token", &*operator.2),
    ];
    for body in [
        "",
        "null",
        "[]",
        "{}",
        &twice,
        &format!("{}{{}}", create(&new)),
    ] {
        let answer = console.send("POST", CLIENTS, &headers, body).await;
        assert_eq!(refused(&answer), "400 invalid_request", "{body}");
    }
    for (path, body) in [
        (&*shop_clients, create(&heard)),
        (CLIENTS, create(&deep)),
        (CLIENTS, create(&client("shop", "fresh"))),
        (CLIENTS, update(&new, &app_sha)),
        (CLIENTS, create(&with(&new, "/oidc/audience", json!("a\0")))),
        (&app_path, create(&app)),
        (&app_path, update(&new, &app_sha)),
        (&app_path, update(&app, &json!("0".repeat(63)))),
        (&shop_path, update(&realm("fresh"), &shop_sha)),
        ("/admin/v1/realms/Shop/clients", create(&new)),
        (PREVIEW, json!({})),
        (PREVIEW, json!({ "realm": shop, "client": app })),
    ] {
        let refusal = "400 invalid_request";
        console.refuse(&operator, path, &body, refusal).await;
    }
    for (path, body) in [
        (
            "/admin/v1/realms/none/clients",
            create(&client("none", "fresh")),
        ),
        (&client_of("ecosystem", "fresh"), update(&new, &app_sha)),
        (&config_of("none"), update(&realm("none"), &app_sha)),
        (PREVIEW, json!({ "client": client("none", "fresh") })),
    ] {
        console
            .refuse(&operator, path, &body, "404 not_found")
            .await;
    }
    let old = json!("0".repeat(64));
    let changed = with(&app, "/oidc/access_token_ttl_sec", json!(600));
    let refusal = "409 config_changed";
    console
        .refuse(&operator, &app_path, &update(&changed, &old), refusal)
        .await;
    // What is there already is no change, whatever it was thought to be.
    console
        .save(&operator, &app_path, &update(&app, &old), "unchanged")
        .await;
    console
        .save(&operator, &shop_path, &update(&shop, &old), "unchanged")
        .await;
    assert_eq!(console.db.written().await, before);

    // The guardrails may be raised here, and not lowered again.
    let body = update(&strict, &shop_sha);
    let strict_sha = console.save(&operator, &shop_path, &body, "updated").await;
    let strict_sha = &strict_sha["config_sha256"];
    let fields = json!(["mfa_policy", "allow_self_recovery", "impersonation_max_sec"]);
    gitops_only(&shop_path, update(&shop, strict_sha), fields).await;
    // An untrusted client may be changed in what is left, and keeps what it has.
    let tool_path = client_of("ecosystem", "tool");
    let tool = console.read(&operator, &tool_path).await;
    let slower = with(&tool["config"], "/oidc/access_token_ttl_sec", json!(600));
    let body = update(&slower, &tool["config_sha256"]);
    let slower = console.save(&operator, &tool_path, &body, "updated").await;
    assert_eq!(slower["config"]["tier"], "third_party_untrusted");
    // A client of the realm that breaks a rule already is no reason to refuse another.
    let europe = KR_ONLY.replacen("KR", "EU", 1);
    let broken = format!("'first_party', '{{}}', '{{passkey}}', {europe}");
    console.db.sql(&by_hand("broken", &broken)).await;
    console
        .save(&operator, CLIENTS, &create(&new), "created")
        .await;
    console.db.drop().await;
}

/// What the provider answers a `GET` of `path`: its status and where it redirects to.
async fn provider(
    console: &Console,
    path: &str,
    session: Option<AuthenticatedSession>,
) -> (u16, String) {
    let mut request = Request::builder().uri(path).body(Body::empty()).unwrap();
    if let Some(session) = session {
        request.extensions_mut().insert(session);
    }
    let answer = console.public.clone().oneshot(request).await.unwrap();
    let location = answer.headers().get("location");
    let location = location.map_or("", |to| to.to_str().unwrap()).to_owned();
    (answer.status().as_u16(), location)
}

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "one scenario, start to finish")]
async fn t1_09_a_client_works_as_soon_as_it_is_there() {
    let console = Console::new().await;
    let operator = console.operator(&BOTH).await;
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let callback = "https://shop.example.com/auth/callback";
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    let query = query.extend_pairs([
        ("response_type", "code"),
        ("client_id", "app"),
        ("redirect_uri", callback),
        ("scope", "openid shop:orders:read"),
        ("state", "state-0123456789"),
        ("nonce", "nonce-0123456789"),
        ("code_challenge", &pkce_s256_challenge(verifier)),
        ("code_challenge_method", "S256"),
    ]);
    let authorize = format!("/realms/ecosystem/oauth2/authorize?{}", query.finish());
    let ready = client_of("ecosystem", "app").replace("/config", "/readiness");
    assert_eq!(provider(&console, &authorize, None).await.0, 400);
    let answer = console.get(&operator, &ready).await;
    assert_eq!(refused(&answer), "404 not_found");

    let app = client("ecosystem", "app");
    let made = console
        .save(&operator, CLIENTS, &create(&app), "created")
        .await;
    let issuer = "https://auth.example.com/realms/ecosystem";
    assert_eq!(made["served"], true);
    assert_eq!(made["issuer"], issuer);
    let discovery = format!("{issuer}/.well-known/openid-configuration");
    assert_eq!(made["discovery_url"], json!(discovery));
    assert_eq!(made["token_endpoint_auth_method"], "none");
    let (status, to) = provider(&console, &authorize, None).await;
    assert_eq!(status, 303);
    assert!(
        to.starts_with(callback) && to.contains("error=login_required"),
        "{to}"
    );
    let quiet = json!({
        "realm_served": true, "client_registered": true, "redirect_uri_count": 2,
        "portal_enabled": false, "last_code_issued_at": null, "last_token_issued_at": null,
        "window_hours": 24, "login_verified": false,
    });
    assert_eq!(console.read(&operator, &ready).await, quiet);

    // Somebody signs in.
    let sub = Uuid::now_v7();
    let person = format!(
        "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country)
         VALUES ('{sub}', 'ecosystem', 'active', 'KR', 'KR')"
    );
    console.db.sql(&person).await;
    let session = AuthenticatedSession {
        realm: RealmId::new("ecosystem").unwrap(),
        sub,
        session_version: 1,
        auth_time: OffsetDateTime::now_utc(),
        acr: None,
        ip_country: None,
    };
    let (status, to) = provider(&console, &authorize, Some(session)).await;
    assert_eq!(status, 303);
    let to = url::Url::parse(&to).unwrap();
    let code = to.query_pairs().find(|(name, _)| name == "code");
    let code = code.unwrap_or_else(|| panic!("{to}")).1;
    let half = console.read(&operator, &ready).await;
    assert!(half["last_code_issued_at"].is_string());
    assert_eq!(
        (&half["last_token_issued_at"], &half["login_verified"]),
        (&Value::Null, &json!(false))
    );
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    let form = form.extend_pairs([
        ("grant_type", "authorization_code"),
        ("client_id", "app"),
        ("redirect_uri", callback),
        ("code_verifier", verifier),
        ("code", &*code),
    ]);
    let request = Request::post("/realms/ecosystem/oauth2/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form.finish()))
        .unwrap();
    let answer = console.public.clone().oneshot(request).await.unwrap();
    assert_eq!(answer.status(), 200);
    let done = console.read(&operator, &ready).await;
    assert_eq!(done["login_verified"], true);
    assert!(done["last_token_issued_at"].is_string());
    assert!(!done.to_string().contains(&sub.to_string()));
    // That was a day ago.
    let old = "ALTER TABLE audit_events DISABLE TRIGGER audit_events_worm_row;
               UPDATE audit_events SET occurred_at = occurred_at - interval '25 hours'
               WHERE realm_id = 'ecosystem'";
    console.db.sql(old).await;
    assert_eq!(console.read(&operator, &ready).await, quiet);

    // A realm made here is there, and served after a restart.
    console
        .save(&operator, REALMS, &create(&realm("shop")), "created")
        .await;
    let clients = format!("{REALMS}/shop/clients");
    let web = client("shop", "shop-web");
    let made = console
        .save(&operator, &clients, &create(&web), "created")
        .await;
    assert_eq!(made["served"], false);
    let setup = console.read(&operator, "/admin/v1/setup").await;
    let expected = json!({
        "direct_setup_enabled": true, "can_manage_realms": true, "can_manage_clients": true,
        "public_base_url": BASE, "portal_enabled": false, "dpop_supported": setup["dpop_supported"],
        "realms": [{ "realm_id": "ecosystem", "served": true, "client_count": 1 },
                   { "realm_id": "shop", "served": false, "client_count": 1 }],
        "realms_truncated": false,
    });
    assert_eq!(setup, expected);
    assert!(setup["dpop_supported"].is_boolean());
    console.db.drop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn t1_10_it_is_off_unless_it_is_turned_on_with_the_role_it_takes() {
    let console = Console::with("admin", &[]).await;
    let operator = console.operator(&BOTH).await;
    let (shop, app) = (realm("shop"), client("ecosystem", "app"));
    let sha = json!("0".repeat(64));
    let before = console.db.written().await;
    for (path, body) in [
        (REALMS, create(&shop)),
        (&config_of("ecosystem"), update(&realm("ecosystem"), &sha)),
        (CLIENTS, create(&app)),
        (&client_of("ecosystem", "app"), update(&app, &sha)),
        (REALMS, json!({})),
    ] {
        let refusal = "409 direct_setup_disabled";
        console.refuse(&operator, path, &body, refusal).await;
    }
    // Whoever may not write is told that first.
    let other = console.operator(&["admin:audit:read"]).await;
    console
        .refuse(&other, REALMS, &create(&shop), "403 forbidden")
        .await;
    let setup = console.read(&operator, "/admin/v1/setup").await;
    assert_eq!(setup["direct_setup_enabled"], false);
    console.read(&operator, &config_of("ecosystem")).await;
    let asked = json!({ "realm": shop, "client": client("shop", "shop-web") });
    let (status, preview) = console.write(&operator, PREVIEW, &asked).await;
    assert_eq!((status, &preview["valid"]), (200, &json!(true)));
    assert_eq!(console.db.written().await, before);

    // Roles that may do too little, and too much.
    let over = format!("{}_over", console.db.name);
    let password = LOGIN.get().unwrap();
    let grants = format!(
        "CREATE ROLE {over} LOGIN PASSWORD '{password}' IN ROLE rustsso_realm_admin;
         GRANT INSERT, UPDATE, DELETE ON realms TO {over};
         GRANT INSERT ON reconcile_snapshots TO {over}"
    );
    console.db.sql(&grants).await;
    let direct = [ENV_DIRECT_SETUP_ENABLED];
    for role in [DbRole::RealmAdmin.name(), &over] {
        let built = Console::build(&console.db, &console.dir, &direct, role).await;
        let refused = built.err().unwrap();
        assert!(
            matches!(
                refused,
                ServeError::InvalidSetting(ENV_DIRECT_SETUP_ENABLED, _)
            ),
            "{role}: {refused}"
        );
    }

    // `serve` itself: each of these ends before it listens, and says what is wrong.
    let root = console.dir.path().canonicalize().unwrap();
    let path = |sub: &str| root.join(sub).to_str().unwrap().to_owned();
    let base = [
        ("DATABASE_URL", console.db.url(DbRole::App.name())),
        (
            "RUSTSSO_REALM_ADMIN_DATABASE_URL",
            console.db.url(DbRole::RealmAdmin.name()),
        ),
        ("RUSTSSO_CONFIG_DIR", path("config")),
        ("RUSTSSO_SECRETS_DIR", path("secrets")),
        ("RUSTSSO_BASE_URL", BASE.to_owned()),
        ("RUSTSSO_RP_ID", "example.com".to_owned()),
    ];
    let admin = [
        (ENV_ADMIN_LISTEN_ADDR, "127.0.0.1:0".to_owned()),
        (ENV_ADMIN_RP_ORIGIN, "https://admin.example.com".to_owned()),
        (ENV_ADMIN_COOKIE_SECRET, secret()),
    ];
    let url = |role: &str| (ENV_APPLY_DATABASE_URL, console.db.url(role));
    let on = (ENV_DIRECT_SETUP_ENABLED, "true".to_owned());
    let maybe = (ENV_DIRECT_SETUP_ENABLED, "1".to_owned());
    let good = url(&console.db.apply);
    for (more, culprit) in [
        (
            [&admin[..], std::slice::from_ref(&on)].concat(),
            ENV_APPLY_DATABASE_URL,
        ),
        (
            [&admin[..], &[on.clone(), url(&over)]].concat(),
            ENV_DIRECT_SETUP_ENABLED,
        ),
        (
            [&admin[..], &[maybe, good.clone()]].concat(),
            ENV_DIRECT_SETUP_ENABLED,
        ),
        (vec![on, good], ENV_ADMIN_LISTEN_ADDR),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_rustsso"))
            .args(["serve", "--listen", "127.0.0.1:0"])
            .env_clear()
            .envs(base.iter().cloned().chain(more))
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{culprit}");
        assert!(
            said.contains(culprit) && !said.contains("is serving"),
            "{said}"
        );
        assert!(!said.contains(&**password));
    }
    let gone = format!("DROP OWNED BY {over}; DROP ROLE {over}");
    console.db.sql(&gone).await;
    console.db.drop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn t1_11_the_reference_documents_are_written_to_the_byte() {
    let console = Console::new().await;
    let operator = console.operator(&BOTH).await;
    let (shop, web) = (yaml(SHOP_YAML), yaml(SHOP_WEB_YAML));
    let files = json!([
        { "path": "realms/shop.yaml", "content": SHOP_YAML },
        { "path": "apps/shop-web.yaml", "content": SHOP_WEB_YAML },
    ]);
    let asked = json!({ "realm": shop, "client": web });
    let preview = console.write(&operator, PREVIEW, &asked).await;
    let told = json!({ "valid": true, "files": files, "violations": [] });
    assert_eq!(preview, (200, told));

    let clients = format!("{REALMS}/shop/clients");
    for (path, config, view, sha, file) in [
        (REALMS, &shop, config_of("shop"), SHOP_SHA, &files[0]),
        (
            &clients,
            &web,
            client_of("shop", "shop-web"),
            SHOP_WEB_SHA,
            &files[1],
        ),
    ] {
        let made = console
            .save(&operator, path, &create(config), "created")
            .await;
        for answer in [&made, &console.read(&operator, &view).await] {
            assert_eq!(answer["config_sha256"], sha);
            assert_eq!((&answer["file"], &answer["config"]), (file, config));
        }
    }
    let recorded = "SELECT config_sha256 FROM clients WHERE client_id = 'shop-web'";
    assert_eq!(console.db.one(recorded).await, SHOP_WEB_SHA);
    // The two are all there is in the snapshot, whose digest is that of the bundle of both.
    let latest = "SELECT config_sha256 FROM reconcile_snapshots ORDER BY applied_at DESC LIMIT 1";
    assert_eq!(console.db.one(latest).await, SHOP_BUNDLE_SHA);
    let dir = tempfile::tempdir().unwrap();
    for file in files.as_array().unwrap() {
        let path = dir.path().join(file["path"].as_str().unwrap());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, file["content"].as_str().unwrap()).unwrap();
    }
    let bundle = ConfigBundle::load_dir(dir.path()).unwrap();
    assert_eq!(bundle.config_sha256().unwrap(), SHOP_BUNDLE_SHA);
    // An API that nobody signs in to has no redirect URI.
    let mut api = with(&web, "/oidc/redirect_uris", json!([]));
    api["app_id"] = json!("shop-api");
    api["oidc"]["audience"] = json!("api:shop-api");
    console
        .save(&operator, &clients, &create(&api), "created")
        .await;
    console.db.drop().await;
}
