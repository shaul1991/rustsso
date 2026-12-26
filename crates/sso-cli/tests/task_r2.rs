//! R2: `serve` authenticates resource servers at `/oauth2/introspect` when it is told who
//! they are, and only then. A resource server is whoever presents a registered secret; what
//! it may learn about is what the registry binds that secret to, never what a request says.
//!
//! The router is the one `serve` builds (`build_services` / `build_services_with` and
//! `build_app_router`) on a live PostgreSQL 16 named by `DATABASE_URL`, a role that owns the
//! schema and may create roles.
#![cfg(unix)]

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sso_cli::serve::{
    HostPorts, NHI_KEYS_FILE, NhiKeyRegistry, Pools, RESOURCE_SERVERS_FILE, ResourceServerRegistry,
    ServeError, ServeKeys, ServeSettings, VerifiedConfig, build_app_router, build_services,
    build_services_with,
};
use sso_crypto::hash::sha256;
use sso_crypto::{JwksKeyRing, SecretBytes, SigningAlgorithm, SigningKey};
use sso_domain::RealmId;
use sso_oidc::{PgJtiReplayStore, RealmKeys};
use sso_storage::{DbRole, provision_login_role, run_migrations};
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use tokio::sync::OnceCell;
use tower::ServiceExt as _;
use url::form_urlencoded;
use uuid::Uuid;

const ECO: &str = "ecosystem";
const BASE_URL: &str = "https://auth.r2.invalid";
const TOKEN_PATH: &str = "/realms/ecosystem/oauth2/token";

static LOGINS: OnceCell<[PgConnectOptions; 2]> = OnceCell::const_new();

/// A resource server's secret, as its operator generates it.
fn secret() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn hex(bytes: &[u8]) -> String {
    let digits = bytes.iter().flat_map(|byte| [byte >> 4, byte & 0xf]);
    digits
        .map(|digit| char::from_digit(digit.into(), 16).unwrap())
        .collect()
}

/// The registry entry of a resource server of `realm` for `audience` holding `secret`.
fn entry(realm: &str, audience: &str, secret: &str) -> Value {
    json!({"realm": realm, "audience": audience, "secret_sha256": hex(&sha256(secret.as_bytes()))})
}

fn bearer(secret: &str) -> (&'static str, String) {
    ("authorization", format!("Bearer {secret}"))
}

struct Db {
    owner: PgPool,
    app: PgPool,
    admin: PgPool,
    /// Audiences of two APIs of `ecosystem`.
    orders: String,
    billing: String,
}

struct Agent {
    id: Uuid,
    owner: Uuid,
    key: SigningKey,
}

impl Db {
    async fn new() -> Self {
        let url = std::env::var("DATABASE_URL").expect("R2 needs a disposable PostgreSQL 16");
        let connect = |options: PgConnectOptions| async move {
            let pool = PgPoolOptions::new().max_connections(4);
            pool.connect_with(options).await.unwrap()
        };
        let owner = connect(url.parse().unwrap()).await;
        let [app, admin] = LOGINS
            .get_or_init(|| async {
                run_migrations(&owner).await.unwrap();
                PgJtiReplayStore::install(&owner).await.unwrap();
                sqlx::query(
                    "INSERT INTO realms
                        (realm_id, kind, mfa_policy, session_idle_sec, allow_self_recovery)
                     VALUES ('admin', 'workforce_admin', 'required_passkey', 900, false),
                            ('ecosystem', 'ecosystem', 'optional_step_up', 1800, true)
                     ON CONFLICT (realm_id) DO NOTHING",
                )
                .execute(&owner)
                .await
                .unwrap();
                let login = async |role: DbRole| {
                    let password = Uuid::new_v4().simple().to_string();
                    provision_login_role(&owner, role, &password).await.unwrap();
                    let options = url.parse::<PgConnectOptions>().unwrap();
                    options.username(role.name()).password(&password)
                };
                [login(DbRole::App).await, login(DbRole::RealmAdmin).await]
            })
            .await;
        let run = Uuid::new_v4().simple().to_string();
        let db = Self {
            app: connect(app.clone()).await,
            admin: connect(admin.clone()).await,
            owner,
            orders: format!("api:orders-{run}"),
            billing: format!("api:billing-{run}"),
        };
        for (name, audience) in [("orders", &db.orders), ("billing", &db.billing)] {
            sqlx::query(
                "INSERT INTO clients
                    (client_id, realm_id, tier, audience, redirect_uris, allowed_scopes,
                     allowed_exchange_auds, region_policy_json, auth_methods, access_ttl_sec,
                     config_sha256)
                 VALUES ($1, 'ecosystem', 'first_party', $2, '{https://app.example.org/callback}',
                         '{openid,orders:read}', '{}', $3, '{passkey}', 900, repeat('0', 64))",
            )
            .bind(format!("r2-{name}-{run}"))
            .bind(audience)
            .bind(json!({"supported_regions": ["KR"], "cross_region_access": "deny"}))
            .execute(&db.owner)
            .await
            .unwrap();
        }
        db
    }

    /// A machine identity of `ecosystem` that may call both APIs.
    async fn agent(&self) -> Agent {
        let agent = Agent {
            id: Uuid::now_v7(),
            owner: Uuid::now_v7(),
            key: SigningKey::generate(SigningAlgorithm::EdDsa).unwrap(),
        };
        sqlx::query(
            "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country, locale)
             VALUES ($1, 'ecosystem', 'active', 'KR', 'KR', 'ko-KR')",
        )
        .bind(agent.owner)
        .execute(&self.owner)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO nhi_principals
                (nhi_id, realm_id, kind, name, owner_sub, allowed_scopes, allowed_audiences,
                 expires_at)
             VALUES ($1, 'ecosystem', 'ai_agent', $2, $3, '{orders:read}', $4,
                     now() + interval '1 day')",
        )
        .bind(agent.id)
        .bind(format!("agent-{}", agent.id))
        .bind(agent.owner)
        .bind(vec![self.orders.clone(), self.billing.clone()])
        .execute(&self.owner)
        .await
        .unwrap();
        agent
    }

    /// What `serve` does at start, with `ports`: a new provider, a new router.
    async fn serve(&self, ports: Option<HostPorts>) -> Router {
        let settings = ServeSettings {
            config_dir: Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../examples/config")
                .canonicalize()
                .unwrap(),
            secrets_dir: PathBuf::new(),
            base_url: BASE_URL.to_owned(),
            rp_id: "auth.r2.invalid".to_owned(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            recovery_cooldown_hours: 24,
        };
        let now = OffsetDateTime::now_utc();
        let config = VerifiedConfig::load(&settings.config_dir, now.unix_timestamp()).unwrap();
        let key = || {
            SecretBytes::new(
                [Uuid::new_v4(), Uuid::new_v4()]
                    .map(Uuid::into_bytes)
                    .concat(),
            )
        };
        let realm_keys = |realm: &str| {
            let signing_key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
            let kid = signing_key.kid().to_owned();
            let mut signing = JwksKeyRing::new();
            signing.stage(signing_key).unwrap();
            signing.activate(&kid, now, Duration::minutes(15)).unwrap();
            let keys = RealmKeys {
                signing,
                mac_key: key(),
                logout_signing: None,
            };
            (RealmId::new(realm).unwrap(), keys)
        };
        let keys = ServeKeys {
            realms: vec![realm_keys("admin"), realm_keys(ECO)],
            re_enrollment: key(),
            subject_digest: key(),
        };
        let pools = Pools {
            app: self.app.clone(),
            realm_admin: self.admin.clone(),
        };
        let built = match ports {
            // The entry point every caller before R1 uses, unchanged.
            None => build_services(&settings, config, pools, keys, None).await,
            Some(ports) => build_services_with(&settings, config, pools, keys, None, ports).await,
        };
        build_app_router(built.unwrap())
    }

    /// A server that knows the keys of `agents` and, if given, the resource servers of
    /// `registry`.
    async fn serve_with(&self, agents: &[&Agent], registry: Option<&Value>) -> Router {
        let keys: Vec<Value> = agents
            .iter()
            .map(|agent| {
                let jwk = agent.key.verifying_key().to_jwk().unwrap();
                json!({"realm": ECO, "nhi_id": agent.id, "keys": [jwk]})
            })
            .collect();
        let dir = dir_with(NHI_KEYS_FILE, &Value::Array(keys).to_string());
        let nhi = NhiKeyRegistry::load(&dir.path().canonicalize().unwrap(), &realms()).unwrap();
        let mut ports = HostPorts::default().with_nhi_keys(nhi);
        if let Some(registry) = registry {
            let dir = dir_with(RESOURCE_SERVERS_FILE, &registry.to_string());
            ports = ports.with_resource_servers(load(dir.path()).unwrap());
        }
        self.serve(Some(ports)).await
    }
}

fn realms() -> BTreeSet<String> {
    BTreeSet::from(["admin".to_owned(), ECO.to_owned()])
}

/// A directory holding `file` with `content`, readable by its owner only.
fn dir_with(file: &str, content: &str) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(file);
    fs::write(&path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    dir
}

fn load(dir: &Path) -> Result<ResourceServerRegistry, ServeError> {
    ResourceServerRegistry::load(&dir.canonicalize().unwrap(), &realms())
}

async fn post(
    router: &Router,
    path: &str,
    form: String,
    headers: &[(&str, String)],
) -> (StatusCode, Value) {
    let mut request =
        Request::post(path).header("content-type", "application/x-www-form-urlencoded");
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    let request = request.body(Body::from(form)).unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

/// An access token of `agent` for `audience`, from `client_credentials`.
async fn token(router: &Router, agent: &Agent, audience: &str) -> String {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let claims = json!({
        "iss": agent.id, "sub": agent.id, "jti": Uuid::new_v4(), "iat": now, "exp": now + 60,
        "aud": format!("{BASE_URL}{TOKEN_PATH}"),
    });
    let form = form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "client_credentials")
        .append_pair("audience", audience)
        .append_pair("scope", "orders:read")
        .append_pair("client_assertion", &agent.key.sign(&claims).unwrap())
        .append_pair(
            "client_assertion_type",
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        )
        .finish();
    let (status, body) = post(router, TOKEN_PATH, form, &[]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["access_token"].as_str().unwrap().to_owned()
}

/// `POST /realms/{realm}/oauth2/introspect` for `token`, with `headers`.
async fn introspect(
    router: &Router,
    realm: &str,
    token: &str,
    headers: &[(&str, String)],
) -> (StatusCode, Value) {
    let path = format!("/realms/{realm}/oauth2/introspect");
    post(router, &path, format!("token={token}"), headers).await
}

/// Refused as nobody: 401, and not a word about the token.
#[track_caller]
fn assert_unauthenticated(answer: &(StatusCode, Value), what: &str) {
    assert_eq!(answer.0, StatusCode::UNAUTHORIZED, "{what}: {}", answer.1);
    assert_eq!(answer.1["error"], "invalid_client", "{what}");
    assert!(answer.1.get("active").is_none(), "{what}: {}", answer.1);
}

/// Answered, and with nothing but `{"active": false}`.
#[track_caller]
fn assert_inactive(answer: &(StatusCode, Value), what: &str) {
    assert_eq!(answer.0, StatusCode::OK, "{what}: {}", answer.1);
    assert_eq!(answer.1, json!({"active": false}), "{what}");
}

#[tokio::test]
async fn introspection_stays_closed_unless_serve_is_given_resource_servers() {
    let db = Db::new().await;
    let agent = db.agent().await;
    let orders = secret();
    assert!(format!("{:?}", HostPorts::default()).contains("resource_servers: None"));

    // Machine identities on, resource servers off: tokens are issued, nobody may ask.
    let closed = db.serve_with(&[&agent], None).await;
    let access = token(&closed, &agent, &db.orders).await;
    let credential = [bearer(&orders)];
    for (what, router) in [
        ("default serve", db.serve(None).await),
        ("no ports", db.serve(Some(HostPorts::default())).await),
        ("machine identities only", closed),
    ] {
        assert_unauthenticated(&introspect(&router, ECO, &access, &[]).await, what);
        assert_unauthenticated(&introspect(&router, ECO, &access, &credential).await, what);
    }

    // Resource servers on, machine identities off: the other port stays as it was.
    let registry = dir_with(
        RESOURCE_SERVERS_FILE,
        &json!([entry(ECO, &db.orders, &orders)]).to_string(),
    );
    let ports = HostPorts::default().with_resource_servers(load(registry.path()).unwrap());
    assert!(format!("{ports:?}").contains("nhi_keys: None"));
    let router = db.serve(Some(ports)).await;
    let get = |path: &'static str| {
        let request = Request::get(path).body(Body::empty()).unwrap();
        router.clone().oneshot(request)
    };
    assert_eq!(get("/healthz").await.unwrap().status(), StatusCode::OK);
    assert_eq!(get("/readyz").await.unwrap().status(), StatusCode::OK);
    assert_unauthenticated(
        &introspect(&router, ECO, &access, &[]).await,
        "no credential",
    );
    // Issued by a server with other signing keys: authenticated, and told nothing.
    assert_inactive(
        &introspect(&router, ECO, &access, &credential).await,
        "a token this server did not sign",
    );
}

#[tokio::test]
async fn a_resource_server_learns_about_the_tokens_of_its_own_audience_only() {
    let db = Db::new().await;
    let agent = db.agent().await;
    let (orders, billing, admin) = (secret(), secret(), secret());
    let registry = json!([
        entry(ECO, &db.orders, &orders),
        entry(ECO, &db.billing, &billing),
        entry("admin", &db.orders, &admin),
    ]);
    let router = db.serve_with(&[&agent], Some(&registry)).await;
    let for_orders = token(&router, &agent, &db.orders).await;
    let for_billing = token(&router, &agent, &db.billing).await;

    let (status, answer) = introspect(&router, ECO, &for_orders, &[bearer(&orders)]).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["active"], true, "{answer}");
    assert_eq!(answer["sub"], json!(agent.id));
    assert_eq!(answer["aud"], json!(db.orders));
    assert_eq!(answer["scope"], "orders:read");
    assert_eq!(answer["nhi_kind"], "ai_agent");
    let now = OffsetDateTime::now_utc().unix_timestamp();
    assert!(
        (now + 1..=now + 300).contains(&answer["exp"].as_i64().unwrap()),
        "{answer}"
    );
    // The scheme is not case-sensitive (RFC 9110 §11.1).
    let lowercase = [("authorization", format!("bearer {billing}"))];
    let (_, answer) = introspect(&router, ECO, &for_billing, &lowercase).await;
    assert_eq!(answer["aud"], json!(db.billing), "{answer}");

    // Somebody else's audience: nothing, not even that the token exists.
    assert_inactive(
        &introspect(&router, ECO, &for_billing, &[bearer(&orders)]).await,
        "orders asks about a billing token",
    );
    assert_inactive(
        &introspect(&router, ECO, &for_orders, &[bearer(&billing)]).await,
        "billing asks about an orders token",
    );

    // What a request says about its sender counts for nothing, with or without a credential.
    let claimed = |audience: &str| {
        [
            ("x-introspect-caller", format!("resource-server:{audience}")),
            ("x-audience", audience.to_owned()),
            ("x-realm", ECO.to_owned()),
            ("x-resource-server", audience.to_owned()),
            ("x-forwarded-user", audience.to_owned()),
        ]
    };
    assert_unauthenticated(
        &introspect(&router, ECO, &for_orders, &claimed(&db.orders)).await,
        "self-declared caller",
    );
    let mut spoofed = claimed(&db.billing).to_vec();
    spoofed.push(bearer(&orders));
    assert_inactive(
        &introspect(&router, ECO, &for_billing, &spoofed).await,
        "orders declares itself billing",
    );
    let path = format!("/realms/{ECO}/oauth2/introspect?audience={}", db.billing);
    let form = format!(
        "token={for_billing}&audience={0}&resource={0}&client_id=billing&client_secret={billing}",
        db.billing
    );
    assert_inactive(
        &post(&router, &path, form.clone(), &[bearer(&orders)]).await,
        "orders asks for billing in the body",
    );
    assert_unauthenticated(
        &post(&router, &path, form, &[]).await,
        "a secret in the body",
    );

    // A credential is the registered secret, whole, in one `Authorization: Bearer`.
    let digest = hex(&sha256(orders.as_bytes()));
    let basic = STANDARD.encode(format!("orders:{orders}"));
    for (what, headers) in [
        ("an unregistered secret", vec![bearer(&secret())]),
        ("a truncated secret", vec![bearer(&orders[..63])]),
        ("a padded secret", vec![bearer(&format!("{orders}0"))]),
        ("its digest", vec![bearer(&digest)]),
        ("no secret", vec![("authorization", "Bearer ".to_owned())]),
        ("no scheme", vec![("authorization", orders.clone())]),
        (
            "another scheme",
            vec![("authorization", format!("Basic {basic}"))],
        ),
        ("another header", vec![("x-api-key", orders.clone())]),
        ("two credentials", vec![bearer(&orders), bearer(&billing)]),
        ("the same one twice", vec![bearer(&orders), bearer(&orders)]),
    ] {
        assert_unauthenticated(&introspect(&router, ECO, &for_orders, &headers).await, what);
    }

    // A credential is good in the realm it was registered for, and in no other.
    for (what, realm, secret) in [
        ("an ecosystem server at admin", "admin", &orders),
        ("an admin server at ecosystem", ECO, &admin),
    ] {
        let (status, answer) = introspect(&router, realm, &for_orders, &[bearer(secret)]).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {answer}");
        assert!(answer.get("active").is_none(), "{what}: {answer}");
    }
    assert_unauthenticated(
        &introspect(&router, "admin", &for_orders, &[]).await,
        "admin",
    );
}

#[tokio::test]
async fn a_revoked_identity_or_one_whose_owner_is_inactive_has_no_active_token() {
    let db = Db::new().await;
    let (revoked, orphan) = (db.agent().await, db.agent().await);
    let orders = secret();
    let registry = json!([entry(ECO, &db.orders, &orders)]);
    let router = db.serve_with(&[&revoked, &orphan], Some(&registry)).await;
    let credential = [bearer(&orders)];
    let revoked_token = token(&router, &revoked, &db.orders).await;
    let orphan_token = token(&router, &orphan, &db.orders).await;
    for access in [&revoked_token, &orphan_token] {
        let (_, answer) = introspect(&router, ECO, access, &credential).await;
        assert_eq!(answer["active"], true, "{answer}");
    }

    sqlx::query("UPDATE nhi_principals SET revoked_at = now() WHERE nhi_id = $1")
        .bind(revoked.id)
        .execute(&db.owner)
        .await
        .unwrap();
    assert_inactive(
        &introspect(&router, ECO, &revoked_token, &credential).await,
        "revoked",
    );

    let owner_status = async |status: &str| {
        sqlx::query("UPDATE subjects SET status = $2 WHERE sub = $1")
            .bind(orphan.owner)
            .bind(status)
            .execute(&db.owner)
            .await
            .unwrap();
    };
    owner_status("suspended").await;
    assert_inactive(
        &introspect(&router, ECO, &orphan_token, &credential).await,
        "owner suspended",
    );
    // Being asked revoked the orphan, and its owner coming back does not undo that.
    owner_status("active").await;
    let revoked_at: Option<OffsetDateTime> =
        sqlx::query_scalar("SELECT revoked_at FROM nhi_principals WHERE nhi_id = $1")
            .bind(orphan.id)
            .fetch_one(&db.owner)
            .await
            .unwrap();
    assert!(revoked_at.is_some());
    let restarted = db.serve_with(&[&revoked, &orphan], Some(&registry)).await;
    for access in [&revoked_token, &orphan_token] {
        assert_inactive(
            &introspect(&router, ECO, access, &credential).await,
            "for good",
        );
        // Signed by the keys of the server that is gone.
        assert_inactive(
            &introspect(&restarted, ECO, access, &credential).await,
            "after a restart",
        );
    }
}

#[test]
fn the_registry_is_read_under_the_rules_of_every_other_key_file() {
    let orders = secret();
    let content = json!([entry(ECO, "api:orders", &orders)]).to_string();
    let dir = dir_with(RESOURCE_SERVERS_FILE, &content);
    let file = dir.path().join(RESOURCE_SERVERS_FILE);
    let registry = load(dir.path()).unwrap();
    // Neither a digest nor whom it belongs to is printed.
    let ports = HostPorts::default().with_resource_servers(registry.clone());
    let printed = format!("{registry:?} {ports:?}");
    assert!(printed.contains("ecosystem"), "{printed}");
    for hidden in [hex(&sha256(orders.as_bytes())), "api:orders".to_owned()] {
        assert!(!printed.contains(&hidden), "{printed}");
    }

    let refused = |dir: &Path, expected: &str| match load(dir) {
        Err(ServeError::Secret { file, reason }) if file == RESOURCE_SERVERS_FILE => {
            assert!(reason.contains(expected), "{reason}");
        }
        other => panic!("{expected}: {other:?}"),
    };
    // Nothing but read and write, and for the owner only.
    for mode in [0o644, 0o640, 0o604, 0o610, 0o601, 0o700, 0o500] {
        fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        refused(dir.path(), "group or others");
    }
    fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(load(dir.path()).is_ok());

    // At most 64 KiB, however valid the content is.
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&file, format!("{content}{}", " ".repeat(64 * 1024))).unwrap();
    refused(dir.path(), "too large");
    fs::write(&file, format!("{content}{}", " ".repeat(1024))).unwrap();
    assert!(load(dir.path()).is_ok());

    // The same bytes behind a link are not the same file, nor is a linked directory.
    let real = dir.path().join("real.json");
    fs::rename(&file, &real).unwrap();
    symlink(&real, &file).unwrap();
    refused(dir.path(), "symbolic link");
    fs::remove_file(&file).unwrap();
    refused(dir.path(), "cannot be read");
    fs::create_dir(&file).unwrap();
    refused(dir.path(), "not a regular file");
    fs::remove_dir(&file).unwrap();
    fs::rename(&real, &file).unwrap();
    let canonical = dir.path().canonicalize().unwrap();
    let alias = canonical.join("alias");
    symlink(&canonical, &alias).unwrap();
    assert!(matches!(
        ResourceServerRegistry::load(&alias, &realms()),
        Err(ServeError::Secret { .. })
    ));
    // Nor one that is reached through a link further up, however the file itself looks.
    let nested = canonical.join("real/servers");
    fs::create_dir_all(&nested).unwrap();
    fs::copy(&file, nested.join(RESOURCE_SERVERS_FILE)).unwrap();
    symlink(canonical.join("real"), canonical.join("link")).unwrap();
    assert!(ResourceServerRegistry::load(&nested, &realms()).is_ok());
    for through in [canonical.join("link/servers"), alias.join("real/servers")] {
        assert_eq!(fs::canonicalize(&through).unwrap(), nested);
        match ResourceServerRegistry::load(&through, &realms()) {
            Err(ServeError::Secret { reason, .. }) => {
                assert!(reason.contains("symbolic link"), "{reason}");
            }
            other => panic!("{}: {other:?}", through.display()),
        }
    }
    // A path with `..` in it is not walked at all, even where it leads back.
    fs::create_dir(canonical.join("sub")).unwrap();
    assert!(matches!(
        ResourceServerRegistry::load(&canonical.join("sub/.."), &realms()),
        Err(ServeError::InvalidSetting(..))
    ));
    assert!(ResourceServerRegistry::load(&canonical, &realms()).is_ok());
}

#[test]
fn a_registry_that_is_not_exactly_digests_bound_to_served_realms_refuses_to_load() {
    let (a, b) = (secret(), secret());
    let digest = hex(&sha256(a.as_bytes()));
    let with = |field: &str, value: Value| {
        let mut entry = entry(ECO, "api:orders", &a);
        entry[field] = value;
        json!([entry])
    };
    for (expected, registry) in [
        ("JSON", json!({"ecosystem": {}})),
        ("JSON", with("note", json!("unexpected"))),
        // A secret itself has no place in the file.
        ("JSON", with("secret", json!(a))),
        ("JSON", json!([{"realm": ECO, "audience": "api:orders"}])),
        ("realm", with("realm", json!("elsewhere"))),
        ("audience", with("audience", json!(""))),
        ("audience", with("audience", json!("api:*"))),
        ("audience", with("audience", json!("api orders"))),
        ("SHA-256", with("secret_sha256", json!("api:orders"))),
        ("SHA-256", with("secret_sha256", json!(digest[..62]))),
        (
            "SHA-256",
            with("secret_sha256", json!(format!("{digest}00"))),
        ),
        (
            "SHA-256",
            with("secret_sha256", json!(format!("+{}", &digest[1..]))),
        ),
        (
            "SHA-256",
            with("secret_sha256", json!(digest.replace(&digest[..1], "g"))),
        ),
        // One secret speaks for one resource server.
        (
            "twice",
            json!([entry(ECO, "api:orders", &a), entry(ECO, "api:billing", &a)]),
        ),
        (
            "twice",
            json!([
                entry(ECO, "api:orders", &a),
                entry("admin", "api:orders", &a)
            ]),
        ),
        (
            "twice",
            json!([
                entry(ECO, "api:orders", &a),
                with("secret_sha256", json!(digest.to_uppercase()))[0]
            ]),
        ),
    ] {
        let dir = dir_with(RESOURCE_SERVERS_FILE, &registry.to_string());
        match load(dir.path()) {
            Err(ServeError::Secret { file, reason }) => {
                assert_eq!(file, RESOURCE_SERVERS_FILE);
                assert!(reason.contains(expected), "{expected}: {reason}");
            }
            other => panic!("{expected}: {other:?}"),
        }
    }
    assert!(load(dir_with(RESOURCE_SERVERS_FILE, "not json").path()).is_err());

    // Two secrets for one audience (a rotation) and an empty registry are both fine.
    let rotation = json!([entry(ECO, "api:orders", &a), entry(ECO, "api:orders", &b)]);
    assert!(load(dir_with(RESOURCE_SERVERS_FILE, &rotation.to_string()).path()).is_ok());
    assert!(load(dir_with(RESOURCE_SERVERS_FILE, "[]").path()).is_ok());
}
