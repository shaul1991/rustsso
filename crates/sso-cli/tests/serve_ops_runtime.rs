//! The operations of the private admin API and the audit webhook: off by default, refused
//! without authority, and audited in the transaction that allows them.
//!
//! The routers are the ones `serve` builds, on the PostgreSQL 16 named by `DATABASE_URL` as
//! a role that owns the schema and may create roles. The webhook is received on loopback.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};

use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::Request;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use sso_cli::serve::admin::{ENV_ADMIN_COOKIE_SECRET, ENV_ADMIN_LISTEN_ADDR, ENV_ADMIN_RP_ORIGIN};
use sso_cli::serve::ops_runtime::{
    AuditWebhook, ENV_AUDIT_WEBHOOK_SECRET, ENV_AUDIT_WEBHOOK_URL, ENV_JWKS_ROTATION_ENABLED,
    ENV_POLICY_APPLY_ENABLED, HttpsWebhookTransport, OpsAdminRuntime, OpsParts, OpsRuntimeConfig,
    PERMISSION_KEYS_READ, PERMISSION_KEYS_ROTATE, RotatingKeys, WEBHOOK_QUEUE, assert_apply_role,
    build_ops_admin_router, one_event,
};
use sso_cli::serve::{
    AdminSettings, HostPorts, Pools, ServeError, ServeKeys, ServeSettings, VerifiedConfig,
    build_admin_router, build_services_with,
};
use sso_crypto::{
    JwksKeyRing, KeyRotationManager, SecretBytes, SigningAlgorithm, SigningKey, VerificationPolicy,
};
use sso_domain::{Audience, AuthMethod, Principal, RealmId};
use sso_mcp::{
    AllowedRoots, AuditTriage, ConfigPlanner, LoopbackHttpTransport,
    PERMISSION_POLICY_APPLY_APPROVE, PERMISSION_POLICY_APPLY_EXECUTE, WebhookDispatcher,
    WebhookEndpoint, WebhookError, WebhookRequest, WebhookTransport,
};
use sso_oidc::{OidcState, RealmKeys};
use sso_policy::{ConfigBundle, PolicyEvaluator};
use sso_storage::{DbRole, provision_login_role, run_migrations};
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use tokio::sync::{Mutex, OnceCell};
use tower::ServiceExt as _;
use uuid::Uuid;

const ORIGIN: &str = "https://admin.ops.invalid";
const ISSUER: &str = "https://i.invalid";
const ROTATE: &str = "/admin/v1/keys/rotate";
const STATUS: &str = "/admin/v1/keys/jwks-status";
const SECRET: &str = "whsec-0123456789abcdef0123456789abcdef";
/// The configuration-apply role as the module documents it.
const APPLY_ROLE: &str = "rustsso_ops_runtime_apply";
const EXECUTE: &str = PERMISSION_POLICY_APPLY_EXECUTE;

const EXAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/config");

static LOGIN: OnceCell<String> = OnceCell::const_new();
/// The applied configuration is one global state; tests that plan against it take turns.
static APPLIED: Mutex<()> = Mutex::const_new(());

fn secret() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// `owner, app, realm_admin, apply`, each connected as itself.
async fn pools() -> [PgPool; 4] {
    let url = std::env::var("DATABASE_URL").expect("this needs a disposable PostgreSQL 16");
    let options: PgConnectOptions = url.parse().unwrap();
    let pool = || PgPoolOptions::new().max_connections(4);
    let owner = pool().connect_with(options.clone()).await.unwrap();
    let password = LOGIN.get_or_init(|| async {
        run_migrations(&owner).await.unwrap();
        let password = format!("ops{}", Uuid::new_v4().simple());
        for role in [DbRole::App, DbRole::RealmAdmin] {
            provision_login_role(&owner, role, &password).await.unwrap();
        }
        let statements = format!(
            "INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec, allow_self_recovery)
             VALUES ('admin', 'workforce_admin', 'required_passkey', 900, false),
                    ('ecosystem', 'ecosystem', 'optional_step_up', 1800, true)
             ON CONFLICT (realm_id) DO NOTHING;
             DO $$ BEGIN
               IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{APPLY_ROLE}') THEN
                 CREATE ROLE {APPLY_ROLE} LOGIN IN ROLE rustsso_realm_admin;
               END IF;
             END $$;
             GRANT INSERT, UPDATE ON realms TO {APPLY_ROLE};
             GRANT INSERT ON reconcile_snapshots TO {APPLY_ROLE};
             ALTER ROLE {APPLY_ROLE} PASSWORD '{password}'"
        );
        let statements = sqlx::raw_sql(AssertSqlSafe(statements));
        statements.execute(&owner).await.unwrap();
        password
    });
    let password = password.await;
    let role = |name| pool().connect_lazy_with(options.clone().username(name).password(password));
    let (app, admin) = (DbRole::App.name(), DbRole::RealmAdmin.name());
    [owner, role(app), role(admin), role(APPLY_ROLE)]
}

fn new_key() -> SigningKey {
    SigningKey::generate(SigningAlgorithm::EdDsa).unwrap()
}

/// The keys of both realms as `serve` loads them, and a copy of each signing key.
fn served_keys() -> (ServeKeys, [SigningKey; 2]) {
    let random = || SecretBytes::new(secret().into_bytes());
    let (keys, realms) = ([new_key(), new_key()], ["admin", "ecosystem"]);
    let copy = |key: &SigningKey| {
        SigningKey::from_pkcs8_der(key.kid(), key.algorithm(), key.expose_pkcs8_der()).unwrap()
    };
    let realms = realms.into_iter().zip(&keys).map(|(realm, key)| {
        let mut signing = JwksKeyRing::new();
        signing.stage(copy(key)).unwrap();
        let (now, ttl) = (OffsetDateTime::now_utc(), Duration::minutes(15));
        signing.activate(key.kid(), now, ttl).unwrap();
        let served = RealmKeys {
            signing,
            mac_key: random(),
            logout_signing: Some(copy(key)),
        };
        (RealmId::new(realm).unwrap(), served)
    });
    let served = ServeKeys {
        realms: realms.collect(),
        re_enrollment: random(),
        subject_digest: random(),
    };
    (served, keys)
}

/// `<status> <code>` of a refusal.
fn refused((status, body): &(u16, Value)) -> String {
    format!("{status} {}", body["error"].as_str().unwrap_or_default())
}

/// A signed-in operator: its subject, its `Cookie` header and its CSRF token.
struct Operator(Uuid, String, String);

/// The admin listener with the operations mounted, a bundle to apply and the provider.
struct Console {
    pools: [PgPool; 4],
    router: Router,
    keys: RotatingKeys,
    provider: OidcState,
    bundle: TempDir,
}

impl Console {
    async fn new(on: bool, webhook: Option<AuditWebhook>) -> Self {
        let all = [ENV_POLICY_APPLY_ENABLED, ENV_JWKS_ROTATION_ENABLED];
        Self::with(if on { &all } else { &[] }, webhook).await
    }

    /// With these switches on.
    async fn with(switches: &[&str], webhook: Option<AuditWebhook>) -> Self {
        let pools = pools().await;
        let bundle = tempfile::tempdir().unwrap();
        fs::create_dir_all(bundle.path().join("apps")).unwrap();
        fs::create_dir_all(bundle.path().join("realms")).unwrap();
        for file in ["realms/admin.yaml", "realms/ecosystem.yaml"] {
            fs::copy(Path::new(EXAMPLES).join(file), bundle.path().join(file)).unwrap();
        }
        let settings = ServeSettings {
            config_dir: bundle.path().canonicalize().unwrap(),
            secrets_dir: PathBuf::new(),
            base_url: "https://auth.ops.invalid".to_owned(),
            rp_id: "ops.invalid".to_owned(),
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            recovery_cooldown_hours: 24,
        };
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let verified = VerifiedConfig::load(&settings.config_dir, now).unwrap();
        let (served, [ours, theirs]) = served_keys();
        let cookie_secret = secret();
        let admin = AdminSettings::resolve(|name| match name {
            ENV_ADMIN_LISTEN_ADDR => Some("127.0.0.1:0".to_owned()),
            ENV_ADMIN_RP_ORIGIN => Some(ORIGIN.to_owned()),
            ENV_ADMIN_COOKIE_SECRET => Some(cookie_secret.clone()),
            _ => None,
        });
        let ports = HostPorts::default().with_admin(admin.unwrap().unwrap());
        let [_, app, realm_admin, apply] = pools.clone();
        let connected = Pools { app, realm_admin };
        let built = build_services_with(&settings, verified, connected, served, None, ports);
        let services = built.await.unwrap();
        let (admin, provider) = (services.admin.unwrap(), services.oidc);
        let rotating = |realm, key| RotatingKeys::new(realm, key, provider.clone());
        let (keys, other) = (rotating("admin", ours), rotating("ecosystem", theirs));
        let (keys, other, none) = (keys.unwrap(), other.unwrap(), None);
        assert!(rotating("admin", new_key()).is_err(), "not the served key");
        let switch = |name: &str| switches.contains(&name).then(|| "true".to_owned());
        let config = OpsRuntimeConfig::resolve(switch).unwrap();
        let given = |role: &PgPool, keys: Option<&RotatingKeys>| OpsParts {
            realm_admin: pools[2].clone(),
            apply: Some(role.clone()),
            config_dir: settings.config_dir.clone(),
            keys: keys.cloned(),
            webhook: webhook.clone(),
        };
        // A switch without what it needs keeps the runtime from being built.
        let (mine, theirs) = (Some(&keys), Some(&other));
        let lacking = [(&pools[2], mine), (&apply, none), (&apply, theirs)];
        for (pool, keys) in lacking.into_iter().filter(|_| switches.len() == 2) {
            let refused = OpsAdminRuntime::new(&config, &admin, given(pool, keys)).await;
            assert!(matches!(refused, Err(ServeError::InvalidSetting(..))));
        }
        let runtime = OpsAdminRuntime::new(&config, &admin, given(&apply, Some(&keys))).await;
        let runtime = runtime.unwrap();
        Self {
            router: build_admin_router(admin, build_ops_admin_router(runtime)),
            pools,
            keys,
            provider,
            bundle,
        }
    }

    async fn sql(&self, statement: &str, id: Uuid, text: &str) {
        let statement = sqlx::query(AssertSqlSafe(statement.to_owned()));
        let statement = statement.bind(id).bind(text);
        statement.execute(&self.pools[0]).await.unwrap();
    }

    /// How many audit events of `kind` carry `value` in their metadata.
    async fn events(&self, kind: &str, value: &str) -> i64 {
        let count = "SELECT count(*) FROM audit_events WHERE event_type = $1 \
                     AND EXISTS (SELECT 1 FROM jsonb_each_text(metadata) WHERE value = $2)";
        let count = sqlx::query_scalar(count).bind(kind).bind(value);
        count.fetch_one(&self.pools[0]).await.unwrap()
    }

    /// An operator holding `permissions`, with the session a passkey sign-in leaves.
    async fn operator(&self, permissions: &[&str]) -> Operator {
        let sub = Uuid::now_v7();
        let token = format!("{}{}", sub.simple(), "0".repeat(11));
        let signed_in = "WITH person AS (INSERT INTO subjects (sub, realm_id, status, home_region, declared_country)
                VALUES ($1, 'admin', 'active', 'KR', 'KR')), unit AS (
                INSERT INTO tenants (tenant_id, realm_id, kind, home_region, status)
                VALUES ($1, 'admin', 'internal_unit', 'KR', 'active')), member AS (
                INSERT INTO tenant_memberships (membership_id, realm_id, tenant_id, sub, app_id,
                                                role_key, permissions, granted_by_sub)
                VALUES ($1, 'admin', $1, $1, 'console', 'op', string_to_array($2, ','), $1))
             INSERT INTO admin_sessions (session_id, realm_id, sub, token_sha256, session_version,
                                         auth_time, uv_verified_at, expires_at)
             VALUES ($1, 'admin', $1, sha256(rpad(replace($1::text, '-', ''), 43, '0')::bytea),
                     1, now(), now(), now() + interval '1 hour')";
        self.sql(signed_in, sub, &permissions.join(",")).await;
        let mut operator = Operator(sub, format!("__Host-rustsso_admin={token}"), String::new());
        let (status, session) = self.get(&operator, "/admin/v1/session").await;
        assert_eq!(status, 200, "{session}");
        operator.2 = session["csrf_token"].as_str().unwrap().into();
        operator
    }

    /// What the admin listener answers a `POST` of `body` with `headers`, or a `GET` of `None`.
    async fn send(&self, path: &str, headers: &[(&str, &str)], body: Option<&str>) -> (u16, Value) {
        let mut request = Request::builder().uri(path);
        request = request.method(body.map_or("GET", |_| "POST"));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let body = Body::from(body.unwrap_or_default().to_owned());
        let answer = self.router.clone().oneshot(request.body(body).unwrap());
        let answer = answer.await.unwrap();
        assert_eq!(answer.headers()["cache-control"], "no-store", "{path}");
        let status = answer.status().as_u16();
        let body = to_bytes(answer.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    async fn get(&self, by: &Operator, path: &str) -> (u16, Value) {
        self.send(path, &[("cookie", &by.1)], None).await
    }

    async fn post(&self, by: &Operator, path: &str, body: &str) -> (u16, Value) {
        let (cookie, csrf) = (("cookie", &*by.1), ("x-csrf-token", &*by.2));
        let headers = [("origin", ORIGIN), cookie, csrf];
        self.send(path, &headers, Some(body)).await
    }

    /// Posts `body` as `by`: it is refused with `refusal`, `<status> <code>`.
    async fn refuse(&self, by: &Operator, path: &str, body: &str, refusal: &str) {
        let answer = self.post(by, path, body).await;
        assert_eq!(refused(&answer), refusal, "{path} {body}");
    }

    /// What every mutation refuses, with a `body` it would otherwise take: a request without
    /// the origin, the CSRF token or a session, and an operator without the permission, a
    /// fresh user verification, or a human being behind it.
    async fn guarded(&self, permission: &str, path: &str, body: &str) {
        let operator = self.operator(&[permission]).await;
        let (cookie, csrf) = (("cookie", &*operator.1), ("x-csrf-token", &*operator.2));
        let (origin, other) = (("origin", ORIGIN), ("origin", "https://ops.invalid"));
        let cases: [(&[(&str, &str)], &str); 4] = [
            (&[cookie, csrf], "403 origin_mismatch"),
            (&[other, cookie, csrf], "403 origin_mismatch"),
            (&[origin, cookie], "403 csrf_mismatch"),
            (&[origin, csrf], "401 unauthenticated"),
        ];
        for (headers, refusal) in cases {
            let answer = self.send(path, headers, Some(body)).await;
            assert_eq!(refused(&answer), refusal, "{path}");
        }
        let reader = self.operator(&[PERMISSION_KEYS_READ]).await;
        self.refuse(&reader, path, body, "403 forbidden").await;
        let machine = "INSERT INTO nhi_principals (nhi_id, realm_id, kind, name, owner_sub,
                           allowed_scopes, allowed_audiences, expires_at)
                       VALUES ($1, 'admin', 'ai_agent', $2, $1, '{a:b}', '{api:x}',
                               now() + interval '1 day')";
        let agent = self.operator(&[permission]).await;
        self.sql(machine, agent.0, &agent.0.to_string()).await;
        self.refuse(&agent, path, body, "403 forbidden").await;
        let stale = "UPDATE admin_sessions SET uv_verified_at = now() - interval '16 minutes'
                     WHERE sub = $1 AND $2 = ''";
        self.sql(stale, operator.0, "").await;
        let stale = "403 step_up_required";
        self.refuse(&operator, path, body, stale).await;
    }

    /// Records the bundle as applied, adds a realm and an app to it and files that change:
    /// the request, its digest and the new app.
    async fn file(&self) -> (Uuid, String, String) {
        let dir = self.bundle.path().canonicalize().unwrap();
        let applied = ConfigBundle::load_dir(&dir).unwrap();
        let fingerprints = applied.fingerprints().unwrap().into_iter();
        let fingerprints = fingerprints.map(|(key, sha)| (key.to_string(), Value::from(sha)));
        let summary = json!({ "fingerprints": fingerprints.collect::<serde_json::Map<_, _>>(),
                              "config_sha256": applied.config_sha256().unwrap() });
        let baseline = "INSERT INTO reconcile_snapshots
                (snapshot_id, source_ref, config_sha256, status, summary, applied_by, applied_at)
             VALUES ($1, 'test:ops', $2::jsonb->>'config_sha256', 'applied', $2::jsonb, 'test',
                     clock_timestamp())";
        let summary = summary.to_string();
        self.sql(baseline, Uuid::now_v7(), &summary).await;

        let id = format!("ops-{}", Uuid::new_v4().simple());
        let app = Path::new(EXAMPLES).join("apps/miniapp-global-tool.yaml");
        for (from, kind) in [(dir.join("realms/ecosystem.yaml"), "realms"), (app, "apps")] {
            let yaml = fs::read_to_string(from).unwrap();
            let yaml = yaml.replace("realm_id: ecosystem", &format!("realm_id: {id}"));
            let yaml = yaml.replace("realm: ecosystem", &format!("realm: {id}"));
            let yaml = yaml.replace("miniapp-global-tool", &id);
            fs::write(dir.join(kind).join(format!("{id}.yaml")), yaml).unwrap();
        }
        let roots = AllowedRoots::new([&dir]).unwrap();
        let evaluator = PolicyEvaluator::new().unwrap();
        let planner = ConfigPlanner::new(self.pools[1].clone(), roots, evaluator, 3600).unwrap();
        let requester = Principal {
            sub: self.operator(&[PERMISSION_KEYS_READ]).await.0,
            act: None,
            realm: RealmId::new("admin").unwrap(),
            tenant_id: None,
            aud: Audience::new("api:sso").unwrap(),
            scopes: std::collections::BTreeSet::new(),
            auth_method: AuthMethod::Passkey,
            imp_ro: false,
        };
        let filed = planner.propose_change(&requester, dir.to_str().unwrap(), "git:ops");
        let filed = filed.await.unwrap();
        (filed.request_id, filed.change.diff_sha256, id)
    }

    /// Has one more operator approve `request`.
    async fn approve(&self, request: Uuid) {
        let by = self.operator(&[PERMISSION_POLICY_APPLY_APPROVE]).await.0;
        let approve = "UPDATE hitl_approval_requests SET status = 'approved',
                           approved_by_subs = approved_by_subs || $2::uuid WHERE request_id = $1";
        self.sql(approve, request, &by.to_string()).await;
    }
}

fn apply_path(request: Uuid) -> String {
    format!("/admin/v1/realms/admin/policy-requests/{request}/apply")
}

#[test]
fn everything_is_off_by_default_and_a_webhook_that_cannot_be_trusted_is_refused() {
    let resolve = |vars: &[(&'static str, &str)]| {
        OpsRuntimeConfig::resolve(|name| {
            let set = vars.iter().find(|(var, _)| *var == name);
            set.map(|(_, value)| (*value).to_owned())
        })
    };
    let off = resolve(&[]).unwrap();
    assert!(!off.apply_enabled && !off.jwks_rotation_enabled);
    assert!(off.webhook.is_none());

    let (url, key) = (ENV_AUDIT_WEBHOOK_URL, ENV_AUDIT_WEBHOOK_SECRET);
    let good = "https://siem.example.com/in?token=receiver-token";
    let (apply, rotation) = (ENV_POLICY_APPLY_ENABLED, ENV_JWKS_ROTATION_ENABLED);
    let yes = "true";
    let on = [(apply, yes), (rotation, yes), (url, good), (key, SECRET)];
    let on = resolve(&on).unwrap();
    assert!(on.apply_enabled && on.jwks_rotation_enabled);
    let printed = format!("{on:?} {on:#?}");
    assert!(on.webhook.is_some() && !printed.contains("whsec"));
    assert!(!printed.contains("receiver-token"));

    let (short, repeated) = (&SECRET[..31], "ab".repeat(20));
    let (plain, loopback) = ("http://siem.example.com/in", "http://127.0.0.1/in");
    for (vars, culprit) in [
        (vec![(apply, "1")], apply),
        (vec![(rotation, "on")], rotation),
        (vec![(url, good)], key),
        (vec![(url, good), (key, short)], key),
        (vec![(url, good), (key, &repeated)], key),
        (vec![(key, SECRET)], url),
        (vec![(url, plain), (key, SECRET)], url),
        (vec![(url, loopback), (key, SECRET)], url),
        (vec![(url, "https://me:pw@a.example/"), (key, SECRET)], url),
    ] {
        let refused = resolve(&vars).unwrap_err();
        let printed = format!("{refused:?} {refused}");
        assert!(printed.contains(culprit), "{vars:?}: {printed}");
        assert!(!printed.contains("whsec"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_apply_role_may_write_realms_and_disabled_operations_refuse() {
    let console = Console::new(false, None).await;
    // The exact privileges: neither role of the server can write a realm, on PostgreSQL 16.
    let [owner, app, realm_admin, apply] = &console.pools;
    for (pool, may) in [(app, false), (realm_admin, false), (apply, true)] {
        for write in [
            "UPDATE realms SET sms_daily_cap = sms_daily_cap WHERE false",
            "INSERT INTO realms SELECT * FROM realms WHERE false",
            "INSERT INTO reconcile_snapshots SELECT * FROM reconcile_snapshots WHERE false",
        ] {
            let written = sqlx::query(write).execute(pool).await;
            let refused = written.is_err_and(|err| err.to_string().contains("permission denied"));
            assert_eq!(refused, !may, "{write}");
        }
        assert_eq!(assert_apply_role(pool).await.is_ok(), may);
    }
    // More than it is refused as well: the owner of the schema is a superuser here.
    let refused = assert_apply_role(owner).await;
    assert!(matches!(refused, Err(ServeError::NotReady(_))));

    let all = [EXECUTE, PERMISSION_KEYS_READ, PERMISSION_KEYS_ROTATE];
    let operator = console.operator(&all).await;
    let apply = apply_path(Uuid::now_v7());
    let refuse = async |path: &str, code| console.refuse(&operator, path, "", code).await;
    for path in [&apply, ROTATE, "/admin/v1/keys/a/retire"] {
        refuse(path, "404 not_found").await;
    }
    let (status, body) = console.get(&operator, STATUS).await;
    assert_eq!((status, &body["error"]), (404, &json!("not_found")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_route_that_is_switched_off_is_missing_before_anybody_is_asked_who_they_are() {
    let apply = apply_path(Uuid::now_v7());
    let keys = [
        (STATUS, None),
        (ROTATE, Some("{}")),
        ("/admin/v1/keys/a/retire", Some("{}")),
    ];
    let applying = [(&*apply, Some("{}"))];
    for (on, there, missing) in [
        (ENV_POLICY_APPLY_ENABLED, &applying[..], &keys[..]),
        (ENV_JWKS_ROTATION_ENABLED, &keys[..], &applying[..]),
    ] {
        let console = Console::with(&[on], None).await;
        // Without the permission of the routes that are off, and with it.
        let may = [
            console.operator(&[EXECUTE]).await,
            console
                .operator(&[PERMISSION_KEYS_READ, PERMISSION_KEYS_ROTATE])
                .await,
        ];
        let origin = ("origin", ORIGIN);
        for (path, body) in missing {
            let nobody = console.send(path, &[origin], *body).await;
            assert_eq!(refused(&nobody), "404 not_found", "{path}");
            for Operator(_, cookie, csrf) in &may {
                let headers = [origin, ("cookie", &**cookie), ("x-csrf-token", &**csrf)];
                let answer = console.send(path, &headers, *body).await;
                assert_eq!(refused(&answer), "404 not_found", "{path}");
            }
        }
        for (path, body) in there {
            let nobody = console.send(path, &[origin], *body).await;
            assert_eq!(refused(&nobody), "401 unauthenticated", "{path}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_approved_change_is_applied_once_and_nothing_else_is() {
    let _turn = APPLIED.lock().await;
    let console = Console::new(true, None).await;
    let operator = console.operator(&[EXECUTE]).await;
    let (request, diff, id) = console.file().await;
    let path = apply_path(request);
    let expecting = |diff: &str| json!({ "expected_diff_sha256": diff }).to_string();
    let good = expecting(&diff);
    let live = async || -> (i64, i64) {
        let live = "SELECT (SELECT count(*) FROM realms WHERE realm_id = $1),
                           (SELECT count(*) FROM clients WHERE client_id = $1 AND realm_id = $1)";
        let live = sqlx::query_as(live).bind(&id);
        live.fetch_one(&console.pools[0]).await.unwrap()
    };

    let refuse = async |path: &str, body: &str, code| {
        console.refuse(&operator, path, body, code).await;
    };
    let refused_as = async |code| refuse(&path, &good, code).await;
    refused_as("409 request_not_approved").await;
    console.approve(request).await;
    // Creating a realm takes two people, whatever the status of the request says.
    refused_as("409 request_not_executable").await;
    console.approve(request).await;

    console.guarded(EXECUTE, &path, &good).await;
    let twice = format!(r#"{{"expected_diff_sha256":"{diff}","expected_diff_sha256":"{diff}"}}"#);
    let more = format!(r#"{{"expected_diff_sha256":"{diff}","force":true}}"#);
    let (array, upper) = (format!(r#"["{diff}"]"#), expecting(&"A".repeat(64)));
    let trailing = format!("{good}{good}");
    for body in ["", "{}", "null", &twice, &more, &array, &upper, &trailing] {
        refuse(&path, body, "400 invalid_request").await;
    }
    let elsewhere = path.replace("/admin/policy", "/ecosystem/policy");
    let (unknown, other) = (apply_path(Uuid::now_v7()), expecting(&"a".repeat(64)));
    refuse(&path, &other, "409 diff_mismatch").await;
    refuse(&elsewhere, &good, "403 forbidden").await;
    refuse(&unknown, &good, "404 not_found").await;
    // One more byte in the directory than was approved.
    let file = console.bundle.path().join(format!("apps/{id}.yaml"));
    let approved = fs::read_to_string(&file).unwrap();
    fs::write(&file, format!("{approved}\n")).unwrap();
    refused_as("409 diff_mismatch").await;
    fs::write(&file, approved).unwrap();
    assert_eq!(live().await, (0, 0));
    let request_id = request.to_string();
    let applied = console.events("hitl.change_applied", &request_id);
    assert_eq!(applied.await, 0);

    // Two at once: one of them applies it.
    let (one, two) = tokio::join!(
        console.post(&operator, &path, &good),
        console.post(&operator, &path, &good)
    );
    let (won, lost) = if one.0 == 200 { (one, two) } else { (two, one) };
    let applied_at = won.1["applied_at"].clone();
    assert!(applied_at.is_string());
    let answer = json!({ "id": request, "realm_id": "admin", "status": "applied",
                         "diff_sha256": diff, "applied_at": applied_at });
    assert_eq!(won, (200, answer));
    assert_eq!(refused(&lost), "409 already_applied");
    refused_as("409 already_applied").await;
    assert_eq!(live().await, (1, 1));
    for event in ["hitl.change_applied", "hitl.change_executed"] {
        assert_eq!(console.events(event, &request_id).await, 1, "{event}");
    }
}

/// Waits until a statement of the apply role waits for a lock.
async fn until_blocked(owner: &PgPool) {
    let blocked = "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                   WHERE usename = $1 AND wait_event_type = 'Lock')";
    for _ in 0..500 {
        let blocked = sqlx::query_scalar(blocked).bind(APPLY_ROLE);
        if blocked.fetch_one(owner).await.unwrap() {
            return;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    panic!("the apply never waited for the request");
}

#[tokio::test(flavor = "multi_thread")]
async fn what_an_operator_loses_while_the_apply_waits_for_the_request_counts() {
    // In three seconds the verification is 15 minutes old, or the session over.
    const AGEING: &str = "UPDATE admin_sessions SET uv_verified_at = clock_timestamp()
                              - interval '15 minutes' + interval '3 seconds'
                          WHERE sub = $1 AND $2 = ''";
    const EXPIRING: &str = "UPDATE admin_sessions SET expires_at = clock_timestamp()
                                + interval '3 seconds' WHERE sub = $1 AND $2 = ''";
    const MACHINE: &str = "INSERT INTO nhi_principals (nhi_id, realm_id, kind, name, owner_sub,
                               allowed_scopes, allowed_audiences, expires_at)
                           VALUES ($1, 'admin', 'ai_agent', $1::text, $1, '{a:b}', '{api:x}',
                                   now() + ('1 day' || $2)::interval)";
    let _turn = APPLIED.lock().await;
    let (addr, received) = receiver(None, "200 OK", 1);
    let console = Console::new(true, Some(plain_webhook(addr))).await;
    let owner = &console.pools[0];
    let (request, diff, id) = console.file().await;
    console.approve(request).await;
    console.approve(request).await;
    let path = apply_path(request);
    let body = json!({ "expected_diff_sha256": diff }).to_string();

    for (before, meanwhile, refusal) in [
        (Some(AGEING), None, "403 step_up_required"),
        (Some(EXPIRING), None, "401 unauthenticated"),
        (None, Some(MACHINE), "403 forbidden"),
    ] {
        let operator = console.operator(&[EXECUTE]).await;
        let mut holder = owner.begin().await.unwrap();
        let hold = "SELECT 1 FROM hitl_approval_requests WHERE request_id = $1 FOR UPDATE";
        let hold = sqlx::query(hold).bind(request);
        hold.execute(&mut *holder).await.unwrap();
        if let Some(before) = before {
            console.sql(before, operator.0, "").await;
        }
        let release = async {
            until_blocked(owner).await;
            match meanwhile {
                Some(meanwhile) => console.sql(meanwhile, operator.0, "").await,
                None => tokio::time::sleep(StdDuration::from_millis(3200)).await,
            }
            holder.commit().await.unwrap();
        };
        let (answer, ()) = tokio::join!(console.post(&operator, &path, &body), release);
        assert_eq!(refused(&answer), refusal);
        let nothing = "SELECT (SELECT count(*) FROM realms WHERE realm_id = $1)
                            + (SELECT count(*) FROM clients WHERE client_id = $1)
                            + (SELECT count(*) FROM hitl_approval_requests
                               WHERE request_id = $2 AND status <> 'approved')";
        let nothing = sqlx::query_scalar::<_, i64>(nothing)
            .bind(&id)
            .bind(request);
        assert_eq!(nothing.fetch_one(owner).await.unwrap(), 0, "{refusal}");
    }
    let request_id = request.to_string();
    let denied = "hitl.change_execution_denied";
    assert_eq!(console.events(denied, &request_id).await, 3);

    // The approval is as good as before, and the webhook says of it what the database does.
    let operator = console.operator(&[EXECUTE]).await;
    let (status, applied) = console.post(&operator, &path, &body).await;
    assert_eq!(status, 200, "{applied}");
    let batch = signed_body(&received.join().unwrap()[0]);
    let event = &batch["batch"]["events"][0];
    let recorded = "SELECT event_id, auth_method FROM audit_events
                    WHERE event_type = 'hitl.change_applied' AND metadata->>'request_id' = $1";
    let recorded: (i64, String) = sqlx::query_as(recorded)
        .bind(&request_id)
        .fetch_one(owner)
        .await
        .unwrap();
    assert_eq!(recorded.1, "config_apply");
    assert_eq!(
        (&event["event_id"], &event["auth_method"]),
        (&json!(recorded.0), &json!(recorded.1))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_apply_role_with_less_or_more_than_it_needs_is_refused() {
    let [owner, ..] = pools().await;
    let url = std::env::var("DATABASE_URL").unwrap();
    let options: PgConnectOptions = url.parse().unwrap();
    let enough = "GRANT INSERT, UPDATE ON realms TO {role}; \
                  GRANT INSERT ON reconcile_snapshots TO {role};";
    let (little, much) = ("may not do all", "may do more");
    for (attributes, grants, refusal) in [
        ("", "", None),
        // A member that does not inherit holds nothing of the role it is a member of.
        ("NOINHERIT", "", Some(little)),
        ("", "REVOKE UPDATE ON realms FROM {role}", Some(little)),
        ("", "GRANT DELETE ON realms TO {role}", Some(much)),
        ("", "GRANT DELETE ON audit_events TO {role}", Some(much)),
        ("", "GRANT TRUNCATE ON clients TO {role}", Some(much)),
        (
            "",
            "GRANT UPDATE (summary) ON reconcile_snapshots TO {role}",
            Some(much),
        ),
        ("", "GRANT rustsso_app TO {role}", Some(much)),
        ("CREATEROLE", "", Some(much)),
        ("BYPASSRLS", "", Some("not confined")),
        ("SUPERUSER", "", Some("not confined")),
    ] {
        let role = format!("ops_apply_{}", Uuid::new_v4().simple());
        let password = secret();
        let create = format!(
            "CREATE ROLE {{role}} LOGIN {attributes} PASSWORD '{password}' \
                 IN ROLE rustsso_realm_admin; {enough} {grants}"
        );
        let run = async |sql: String| {
            let sql = sqlx::raw_sql(AssertSqlSafe(sql.replace("{role}", &role)));
            sql.execute(&owner).await.unwrap();
        };
        run(create).await;
        let login = options.clone().username(&role).password(&password);
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy_with(login);
        let judged = assert_apply_role(&pool).await;
        pool.close().await;
        run("DROP OWNED BY {role}; DROP ROLE {role}".to_owned()).await;
        let said = judged.err().map(|err| err.to_string());
        match (&said, refusal) {
            (None, None) => {}
            (Some(said), Some(refusal)) if said.contains(refusal) => {}
            _ => panic!("{attributes} {grants}: {said:?}"),
        }
    }
}

fn token(sign: impl Fn(&Value) -> String) -> String {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    sign(&json!({ "iss": ISSUER, "aud": "api:x", "sub": "s", "iat": now, "exp": now + 600 }))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_reaches_the_provider_and_no_token_in_flight_is_lost() {
    let (addr, received) = receiver(None, "200 OK", 1);
    let webhook = plain_webhook(addr);
    let console = Console::new(true, Some(webhook.clone())).await;
    console.guarded(PERMISSION_KEYS_ROTATE, ROTATE, "{}").await;
    let operator = console.operator(&[PERMISSION_KEYS_ROTATE]).await;
    for body in ["[]", "null", r#"{"a":1}"#] {
        let refusal = "400 invalid_request";
        console.refuse(&operator, ROTATE, body, refusal).await;
    }
    assert_eq!(console.get(&operator, STATUS).await.0, 403);
    let ring = || console.provider.key_ring("admin").unwrap().read().unwrap();
    let policy = VerificationPolicy::new(ISSUER, "api:x").unwrap();
    let before = token(|claims| ring().sign(claims).unwrap());
    let old = ring().active_kid().unwrap().to_owned();

    let (status, answer) = console.post(&operator, ROTATE, "").await;
    let new = ring().active_kid().unwrap().to_owned();
    let expected = json!({ "new_active_kid": new, "previous_kid": old, "published_jwks_count": 2 });
    assert_eq!((status, answer), (200, expected));
    assert_ne!(new, old);
    assert_eq!(console.events("admin.keys.rotated", &new).await, 1);
    let managed = console.keys.with(KeyRotationManager::jwks_json);
    for jwks in [ring().jwks_json(), managed] {
        let jwks = jwks.unwrap();
        assert_eq!(jwks.matches(r#""kid":"#).count(), 2);
        assert!(jwks.contains(&old) && jwks.contains(&new));
    }
    let after = token(|claims| console.keys.with(|keys| keys.sign(claims)).unwrap());
    for token in [&before, &after] {
        let now = OffsetDateTime::now_utc();
        ring().verify::<Value>(token, &policy, now).unwrap();
        let verified = |keys: &KeyRotationManager| keys.verify::<Value>(token, &policy, now);
        console.keys.with(verified).unwrap();
    }

    // The committed event reached the receiver, signed, and says nothing about anybody.
    while webhook.stats().delivered == 0 {
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    let request = received.join().unwrap().remove(0);
    let batch = signed_body(&request);
    assert_eq!(batch["batch"]["events"][0]["action"], "admin.keys.rotated");
    assert!(!request.contains(&operator.0.to_string()) && !request.contains("whsec"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_is_retired_after_its_grace_window_and_never_while_it_signs() {
    let console = Console::new(true, None).await;
    let ring = || console.provider.key_ring("admin").unwrap().read().unwrap();
    let old = token(|claims| ring().sign(claims).unwrap());
    // Rotated an hour ago, so the first key is past its window and the second one signs.
    let hour_ago = OffsetDateTime::now_utc() - Duration::hours(1);
    console.keys.promote(new_key(), hour_ago).unwrap();
    let both = [PERMISSION_KEYS_ROTATE, PERMISSION_KEYS_READ];
    let operator = console.operator(&both).await;
    let (_, rotated) = console.post(&operator, ROTATE, "{}").await;
    let (_, status) = console.get(&operator, STATUS).await;
    let row = |index: usize, field: &str| status["keys"][index][field].as_str().map(str::to_owned);
    let shown = [0, 1, 2].map(|index| row(index, "state").unwrap());
    assert_eq!(shown, ["verify_only", "verify_only", "active"]);
    assert_eq!(row(2, "kid").as_deref(), rotated["new_active_kid"].as_str());
    assert_eq!(row(1, "rotated_at"), row(2, "created_at"));
    assert_eq!(row(2, "rotated_at"), None);
    let fields: Vec<_> = status["keys"][0].as_object().unwrap().keys().collect();
    let public = ["algorithm", "created_at", "kid", "rotated_at", "state"];
    assert_eq!(fields, public);

    let retire = |index| format!("/admin/v1/keys/{}/retire", row(index, "kid").unwrap());
    console.guarded(both[0], &retire(0), "").await;
    let refuse = async |path: &str, code| console.refuse(&operator, path, "", code).await;
    refuse(&retire(2), "409 cannot_retire_active_key").await;
    refuse(&retire(1), "409 grace_window_open").await;
    refuse("/admin/v1/keys/unknown/retire", "404 not_found").await;
    let policy = VerificationPolicy::new(ISSUER, "api:x").unwrap();
    let now = OffsetDateTime::now_utc();
    let verifies = || {
        let kept = |keys: &KeyRotationManager| keys.verify::<Value>(&old, &policy, now).is_ok();
        let served = ring().verify::<Value>(&old, &policy, now).is_ok();
        [console.keys.with(kept), served]
    };
    assert_eq!(verifies(), [true, true]);

    let first = row(0, "kid").unwrap();
    let answer = console.post(&operator, &retire(0), "{}").await;
    let expected = json!({ "kid": first, "state": "retired", "published_jwks_count": 2 });
    assert_eq!(answer, (200, expected));
    assert_eq!(verifies(), [false, false]);
    assert!(!ring().jwks_json().unwrap().contains(&first));
    assert_eq!(console.events("admin.keys.retired", &first).await, 1);
    refuse(&retire(0), "409 already_retired").await;
    let (_, status) = console.get(&operator, STATUS).await;
    assert_eq!(status["keys"][0]["state"], "retired");
}

/// Answers `count` connections with `status` and returns the requests, over TLS if asked.
fn receiver(
    tls: Option<Arc<ServerConfig>>,
    status: &'static str,
    count: usize,
) -> (SocketAddr, std::thread::JoinHandle<Vec<String>>) {
    fn answer(mut stream: impl Read + Write, status: &str) -> std::io::Result<String> {
        let (mut request, mut byte) = (Vec::new(), [0_u8]);
        while !request.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte)?;
            request.push(byte[0]);
        }
        let head = String::from_utf8(request).unwrap();
        let length = head.split("Content-Length: ").nth(1).unwrap();
        let mut body = vec![0; length.lines().next().unwrap().parse().unwrap()];
        stream.read_exact(&mut body)?;
        let location = "Location: http://169.254.169.254/";
        // In one write: a client that has read the status line may be gone before a second.
        let response = format!("HTTP/1.1 {status}\r\n{location}\r\n\r\n");
        stream.write_all(response.as_bytes())?;
        stream.flush()?;
        Ok(head + std::str::from_utf8(&body).unwrap())
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let serve = move || {
        let streams = listener.incoming().take(count).map(Result::unwrap);
        let requests = streams.map(|tcp| match &tls {
            Some(tls) => {
                let tls = ServerConnection::new(Arc::clone(tls)).unwrap();
                answer(StreamOwned::new(tls, tcp), status)
            }
            None => answer(tcp, status),
        });
        requests.map(Result::unwrap_or_default).collect()
    };
    (addr, std::thread::spawn(serve))
}

/// The JSON body of `request`, whose signature must be the one of [`SECRET`].
fn signed_body(request: &str) -> Value {
    let (head, body) = request.split_once("\r\n\r\n").unwrap();
    let signature = head.split("X-RustSSO-Signature: t=").nth(1).unwrap();
    let signature = signature.lines().next().unwrap();
    let (at, mac) = signature.split_once(",v1=").unwrap();
    let key = hmac::Key::new(hmac::HMAC_SHA256, SECRET.as_bytes());
    let signed = hmac::sign(&key, format!("{at}.{body}").as_bytes());
    let bytes = signed.as_ref().iter();
    let expected = bytes.fold(String::new(), |hex, byte| format!("{hex}{byte:02x}"));
    assert_eq!(mac, expected);
    serde_json::from_str(body).unwrap()
}

fn key() -> SecretBytes {
    SecretBytes::from_slice(SECRET.as_bytes())
}

fn plain_webhook(addr: SocketAddr) -> AuditWebhook {
    let endpoint = WebhookEndpoint::loopback_test(&format!("http://{addr}/siem"), key());
    let dispatcher = WebhookDispatcher::new(LoopbackHttpTransport);
    AuditWebhook::spawn(Arc::new(endpoint.unwrap()), dispatcher)
}

fn batch() -> AuditTriage {
    one_event("admin", "admin.keys.rotated", 1, "2026-01-01T00:00:00Z")
}

/// A self-signed certificate for `siem.invalid` and 127.0.0.1, and a server that has it.
fn certified() -> (RootCertStore, Arc<ServerConfig>) {
    // DER around a P-256 key: v3, serial 1, ecdsa-with-SHA256, empty names, 2025 to 2049.
    const HEAD: &[u8] = b"\x30\x81\xb0\xa0\x03\x02\x01\x02\x02\x01\x01\
        \x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\0\
        \x30\x1e\x17\x0d250101000000Z\x17\x0d490101000000Z\x30\0\
        \x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\
        \x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\0";
    const NAMES: &[u8] = b"\xa3\x21\x30\x1f\x30\x1d\x06\x03\x55\x1d\x11\x04\x16\
        \x30\x14\x82\x0csiem.invalid\x87\x04\x7f\0\0\x01";
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
    let mut signed = [HEAD, key.public_key().as_ref(), NAMES].concat();
    signed[2] = u8::try_from(signed.len() - 3).unwrap();
    let signature = key.sign(&SystemRandom::new(), &signed).unwrap();
    let signature = signature.as_ref();
    let short = u8::try_from(signature.len() + 1).unwrap();
    let algorithm = &HEAD[11..23];
    let content = [&signed, algorithm, &[0x03, short, 0], signature].concat();
    let long = u16::try_from(content.len()).unwrap().to_be_bytes();
    let certificate = [&[0x30, 0x82], &long[..], &content].concat();
    let certificate = CertificateDer::from(certificate);
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    let private = PrivateKeyDer::try_from(key.to_pkcs8v1().unwrap().as_ref().to_vec()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], private);
    (roots, Arc::new(config.unwrap()))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_https_transport_is_pinned_verified_and_follows_no_redirect() {
    let (roots, tls) = certified();
    let transport = HttpsWebhookTransport::with_roots(roots).unwrap();
    let body = "x".repeat(200_000);
    let request = |addr, https, host| WebhookRequest {
        addr,
        https,
        host,
        path: "/in",
        headers: &[],
        body: body.as_bytes(),
    };
    // `.invalid` never resolves: the address in the request is the one that is used, and
    // the certificate must still be the one of the host.
    let (addr, received) = receiver(Some(Arc::clone(&tls)), "204 No Content", 3);
    let public_roots = HttpsWebhookTransport::new().unwrap();
    for (transport, https, host, answer) in [
        (&transport, true, "siem.invalid", Some(204)),
        (&transport, true, "other.invalid", None),
        (&public_roots, true, "siem.invalid", None),
        (&transport, false, "siem.invalid", None),
    ] {
        let posted = transport.post(&request(addr, https, host)).await;
        assert_eq!(posted.ok(), answer, "{host}");
    }
    let requests = received.join().unwrap();
    assert!(requests[0].starts_with("POST /in HTTP/1.1\r\nHost: siem.invalid:"));
    assert!(requests[0].ends_with(&body) && requests[1].is_empty() && requests[2].is_empty());

    // Through the dispatcher: signed, and a redirect ends the delivery after one attempt.
    let (addr, received) = receiver(Some(tls), "302 Found", 1);
    let url = format!("https://127.0.0.1:{}/in", addr.port());
    let endpoint = WebhookEndpoint::loopback_test(&url, key()).unwrap();
    let dispatcher = WebhookDispatcher::new(transport);
    let now = OffsetDateTime::now_utc();
    let receipt = dispatcher.dispatch(&endpoint, &batch(), now).await.unwrap();
    let outcome = (receipt.delivered, receipt.status, receipt.attempts);
    assert_eq!(outcome, (false, Some(302), 1));
    signed_body(&received.join().unwrap()[0]);

    // A production endpoint goes to public addresses only.
    let private = "127.0.0.1 10.0.0.1 169.254.169.254 [::1] [fd00::1] localhost";
    for host in private.split(' ') {
        let endpoint = WebhookEndpoint::new(&format!("https://{host}/in"), key()).unwrap();
        let refused = dispatcher.dispatch(&endpoint, &batch(), now).await;
        let refused = refused.unwrap_err();
        assert!(matches!(refused, WebhookError::EndpointNotAllowed(_)));
    }
}

#[tokio::test]
async fn a_full_queue_drops_and_never_waits() {
    let webhook = plain_webhook(SocketAddr::from(([127, 0, 0, 1], 9)));
    let started = Instant::now();
    let offered = (0..WEBHOOK_QUEUE + 10).map(|_| webhook.offer(batch()));
    let queued = offered.filter(|queued| *queued).count();
    assert!(started.elapsed() < StdDuration::from_secs(1));
    // Nothing was awaited, so the worker has taken none of them yet.
    assert_eq!(queued, WEBHOOK_QUEUE);
    assert_eq!(webhook.stats().dropped, 10);
}
