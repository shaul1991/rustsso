//! End to end: `rustsso verify --all` proving `REQ-01`..`REQ-12` on a live PostgreSQL 16, the
//! router of `rustsso serve` (`/healthz`, `/readyz`, `/metrics`, discovery, JWKS), its
//! fail-closed start and graceful stop, and the `schema`, `plan` and `drift` commands.
//!
//! The tests that need the database are ignored without `DATABASE_URL`, and CI fails if it is
//! missing there. Each of them works in a database of its own on that server and drops it.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::str::FromStr as _;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, Executor as _, PgPool};
use sso_cli::serve::observe::NotReady;
use sso_cli::serve::{
    MAX_BODY_BYTES, Pools, ServeError, ServeKeys, ServeSettings, VerifiedConfig, build_app_router,
    build_services,
};
use sso_crypto::{SigningAlgorithm, SigningKey};
use sso_policy::ConfigBundle;
use tokio::sync::Mutex;
use tower::ServiceExt as _;
use uuid::Uuid;

const BASE_URL: &str = "https://auth.e2e.invalid";
/// What a deployment would never want to see in an output of this binary.
const PASSWORD_MARK: &str = "e2epw";

/// Creating databases and roles touches the cluster-wide catalogue, which the migrations of
/// two fresh databases must not do at the same moment.
static CLUSTER: Mutex<()> = Mutex::const_new(());

fn database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL")
}

/// The reference configuration, by a path with no `..` and no symbolic link in it: `verify`
/// refuses any other.
fn examples_dir() -> PathBuf {
    fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config")).unwrap()
}

/// A directory of this test's own, removed when the value goes out of scope: some of them hold
/// generated key files.
struct Scratch(PathBuf);

impl std::ops::Deref for Scratch {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch_dir() -> Scratch {
    let dir = std::env::temp_dir().join(format!("rustsso-e2e-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    // Canonical: key files and schema files are not reached through a symbolic link, and
    // the temporary directory is one on some systems.
    Scratch(fs::canonicalize(dir).unwrap())
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// Runs the binary with exactly the environment given: no variable of this process that the
/// binary reads leaks into it.
fn rustsso(args: &[&str], env: &[(&str, &str)]) -> Output {
    command(args, env).output().expect("run rustsso")
}

fn command(args: &[&str], env: &[(&str, &str)]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rustsso"));
    command.args(args);
    for name in [
        "DATABASE_URL",
        "RUSTSSO_REALM_ADMIN_DATABASE_URL",
        "RUSTSSO_CONFIG_DIR",
        "RUSTSSO_SECRETS_DIR",
        "RUSTSSO_BASE_URL",
        "RUSTSSO_RP_ID",
        "RUSTSSO_LISTEN_ADDR",
        "RUSTSSO_RECOVERY_COOLDOWN_HOURS",
        "RUSTSSO_LOG",
    ] {
        command.env_remove(name);
    }
    command.envs(env.iter().copied());
    command
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn printed(output: &Output) -> String {
    format!("{}{}", stdout(output), stderr(output))
}

fn is_sha256(value: &Value) -> bool {
    value.as_str().is_some_and(|text| {
        text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// A migrated database of one test, with login roles for the request-handling role and the
/// realm admin role, as a deployment has them.
struct Db {
    server: PgPool,
    owner: PgPool,
    name: String,
    options: PgConnectOptions,
    app_url: String,
    admin_url: String,
    /// A login role that was given both group roles: what a deployment must not do.
    both_url: String,
}

impl Db {
    async fn create() -> Self {
        let _cluster = CLUSTER.lock().await;
        let base = PgConnectOptions::from_str(&database_url()).expect("DATABASE_URL");
        let server = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(base.clone())
            .await
            .expect("connect with DATABASE_URL");
        let id = Uuid::new_v4().simple().to_string();
        let name = format!("rustsso_e2e_{}", &id[..12]);
        server
            .execute(AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .await
            .expect("create the test database");
        let options = base.clone().database(&name);
        let owner = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(options.clone())
            .await
            .unwrap();
        sso_storage::run_migrations(&owner).await.expect("migrate");
        sqlx::query(
            "INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec) VALUES \
                 ('admin', 'workforce_admin', 'required_passkey', 900), \
                 ('ecosystem', 'ecosystem', 'optional_step_up', 1800)",
        )
        .execute(&owner)
        .await
        .unwrap();
        let mut urls = Vec::new();
        for (suffix, group) in [
            ("app", "rustsso_app"),
            ("realm_admin", "rustsso_realm_admin"),
            ("both", "rustsso_app, rustsso_realm_admin"),
        ] {
            let role = format!("{name}_{suffix}");
            let password = format!("{PASSWORD_MARK}{}", Uuid::new_v4().simple());
            owner
                .execute(AssertSqlSafe(format!(
                    "CREATE ROLE {role} LOGIN PASSWORD '{password}' IN ROLE {group}"
                )))
                .await
                .expect("create a login role");
            urls.push(format!(
                "postgres://{role}:{password}@{}:{}/{name}",
                base.get_host(),
                base.get_port()
            ));
        }
        let both_url = urls.pop().unwrap();
        let admin_url = urls.pop().unwrap();
        let app_url = urls.pop().unwrap();
        Self {
            server,
            owner,
            name,
            options,
            app_url,
            admin_url,
            both_url,
        }
    }

    /// `DATABASE_URL` pointed at this database, still as its own role.
    fn owner_url(&self) -> String {
        let (server, _) = database_url().rsplit_once('/').map_or_else(
            || (database_url(), String::new()),
            |(server, database)| (server.to_owned(), database.to_owned()),
        );
        format!("{server}/{}", self.name)
    }

    async fn pool(&self, url: &str) -> PgPool {
        PgPoolOptions::new()
            .max_connections(4)
            .connect(url)
            .await
            .expect("connect as a login role")
    }

    /// Records the configuration in `dir` as the latest applied state.
    async fn record_applied(&self, dir: &Path) {
        let bundle = ConfigBundle::load_dir(dir).unwrap();
        let fingerprints: serde_json::Map<String, Value> = bundle
            .fingerprints()
            .unwrap()
            .into_iter()
            .map(|(key, sha)| (key.to_string(), Value::from(sha)))
            .collect();
        sqlx::query(
            "INSERT INTO reconcile_snapshots \
                 (snapshot_id, source_ref, config_sha256, status, summary, applied_by, applied_at) \
             VALUES ($1, 'test:baseline', $2, 'applied', $3, 'test', clock_timestamp())",
        )
        .bind(Uuid::now_v7())
        .bind(bundle.config_sha256().unwrap())
        .bind(json!({ "fingerprints": fingerprints }))
        .execute(&self.owner)
        .await
        .unwrap();
    }

    async fn drop(self) {
        self.owner.close().await;
        let _cluster = CLUSTER.lock().await;
        for statement in [
            format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.name),
            format!("DROP ROLE IF EXISTS {}_app", self.name),
            format!("DROP ROLE IF EXISTS {}_realm_admin", self.name),
            format!("DROP ROLE IF EXISTS {}_both", self.name),
        ] {
            self.server
                .execute(AssertSqlSafe(statement))
                .await
                .expect("drop the test database");
        }
        self.server.close().await;
    }
}

/// Writes a key file the way a deployment must: readable and writable by its owner only.
fn write_key(path: &Path, content: impl AsRef<[u8]>) {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = fs::remove_file(path);
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// A secrets directory as `serve` expects it, for the realms of the reference configuration.
fn secrets_dir() -> Scratch {
    let dir = scratch_dir();
    for realm in ["admin", "ecosystem"] {
        let keys = dir.join("realms").join(realm);
        fs::create_dir_all(&keys).unwrap();
        let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        write_key(&keys.join("signing.pk8"), key.expose_pkcs8_der());
        write_key(&keys.join("mac.key"), random_key());
    }
    write_key(&dir.join("re-enrollment.key"), random_key());
    write_key(&dir.join("subject-digest.key"), random_key());
    dir
}

/// The reference configuration, read and checked once.
fn verified_config() -> VerifiedConfig {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    VerifiedConfig::load(&examples_dir(), now).expect("the reference configuration passes")
}

fn random_key() -> Vec<u8> {
    [Uuid::new_v4().into_bytes(), Uuid::new_v4().into_bytes()].concat()
}

fn settings(secrets_dir: &Path) -> ServeSettings {
    ServeSettings {
        config_dir: examples_dir(),
        secrets_dir: secrets_dir.to_owned(),
        base_url: BASE_URL.to_owned(),
        rp_id: "auth.e2e.invalid".to_owned(),
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        recovery_cooldown_hours: 24,
    }
}

fn realms() -> BTreeSet<String> {
    BTreeSet::from(["admin".to_owned(), "ecosystem".to_owned()])
}

async fn get(router: &Router, path: &str) -> (StatusCode, HeaderMap, String) {
    send(router, Request::get(path).body(Body::empty()).unwrap()).await
}

async fn send(router: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let response = router.clone().oneshot(request).await.unwrap();
    let (status, headers) = (response.status(), response.headers().clone());
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

/// The opener, resource and cache policy of a response.
fn isolation(headers: &HeaderMap) -> [Option<&str>; 3] {
    let names = [
        "cross-origin-opener-policy",
        "cross-origin-resource-policy",
        "cache-control",
    ];
    names.map(|name| headers.get(name).map(|value| value.to_str().unwrap()))
}

/// [`isolation`] of discovery and the JWKS, which do not say that they may be kept.
const PUBLISHED: [Option<&str>; 3] = [Some("same-origin"), Some("same-origin"), Some("no-store")];

#[test]
fn live_tests_are_not_skipped_in_ci() {
    if std::env::var_os("CI").is_some() {
        assert!(
            cfg!(live_pg) && std::env::var_os("DATABASE_URL").is_some(),
            "CI must run the live PostgreSQL tests: DATABASE_URL was not set at build and run time"
        );
    }
}

// ---------------------------------------------------------------------------------------
// verify --all
// ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
#[expect(clippy::too_many_lines, reason = "one scenario, start to finish")]
async fn verify_all_passes_all_twelve_requirements() {
    // A database of this test first: its migrations make sure the three group roles exist
    // before the run, so that the run has to leave them alone.
    let db = Db::create().await;
    let cluster = CLUSTER.lock().await;
    let url = database_url();
    let examples = examples_dir();
    let server = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    // Every role and database on the server that is not a test database of this file.
    let inventory = || async {
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT 'role ' || rolname FROM pg_roles WHERE rolname NOT LIKE '%\\_e2e\\_%' \
             UNION ALL \
             SELECT 'database ' || datname FROM pg_database WHERE datname NOT LIKE '%\\_e2e\\_%' \
             ORDER BY 1",
        )
        .fetch_all(&server)
        .await
        .unwrap();
        names
    };
    let before = inventory().await;
    for group in ["rustsso_app", "rustsso_realm_admin", "rustsso_legal_hold"] {
        assert!(before.contains(&format!("role {group}")), "{before:?}");
    }

    // Cluster-wide DDL is not run on a server nobody called disposable.
    let unconfirmed = ["verify", "--all", "--json", "--config-dir", text(&examples)];
    let refused = rustsso(&unconfirmed, &[("DATABASE_URL", &url)]);
    assert_eq!(refused.status.code(), Some(2), "{}", printed(&refused));
    assert!(
        stderr(&refused).contains("--allow-ephemeral-ddl") && stdout(&refused).is_empty(),
        "{}",
        printed(&refused)
    );
    assert_eq!(inventory().await, before);

    let args = [
        "verify",
        "--all",
        "--json",
        "--allow-ephemeral-ddl",
        "--config-dir",
        text(&examples),
    ];
    let output = rustsso(&args, &[("DATABASE_URL", &url)]);
    let report: Value = serde_json::from_str(&stdout(&output))
        .unwrap_or_else(|_| panic!("not a JSON report: {}", printed(&output)));
    assert_eq!(output.status.code(), Some(0), "{report:#}");
    assert_eq!(report["status"], "PASS", "{report:#}");
    assert_eq!(
        (&report["passed"], &report["failed"]),
        (&json!(12), &json!(0))
    );

    let requirements = report["requirements"].as_array().unwrap();
    let ids: Vec<&str> = requirements
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    let expected: Vec<String> = (1..=12).map(|n| format!("REQ-{n:02}")).collect();
    assert_eq!(ids, expected);
    for requirement in requirements.iter().chain([&report["serve"]]) {
        assert_eq!(requirement["status"], "PASS", "{requirement:#}");
        assert!(requirement.get("failed_check").is_none(), "{requirement:#}");
        // A requirement that checked nothing proved nothing.
        assert!(
            requirement["checks"].as_array().unwrap().len() >= 5,
            "{requirement:#}"
        );
        // What stood in for a port of the host is named, and only then is it not `live`.
        let doubles = requirement["doubles"].as_array().unwrap();
        let mode = if doubles.is_empty() {
            "live"
        } else {
            "live_with_doubles"
        };
        assert_eq!(requirement["mode"], mode, "{requirement:#}");
    }
    let doubles_of = |id: &str| -> Vec<&str> {
        let requirement = requirements.iter().find(|r| r["id"] == id).unwrap();
        let doubles = requirement["doubles"].as_array().unwrap();
        doubles.iter().map(|d| d.as_str().unwrap()).collect()
    };
    assert!(doubles_of("REQ-06").contains(&"in_memory_logout_outbox"));
    assert!(doubles_of("REQ-07").contains(&"mock_outbound_transport"));
    // `REQ-01` signs its user in through the fixture, not through the host, and says so.
    // Every entry names exactly what its checks used: the run itself fails an entry whose
    // checks used anything else, so a report that passes with these lists is a report
    // whose lists are true.
    let session = "host_session_extension";
    let keys = "in_process_deployment_keys";
    let principal = "host_authenticated_principal";
    let gateway = [
        "host_request_boundary_extension",
        "in_memory_audit_sink",
        "in_process_upstream",
        "legacy_key_store_adapter",
        "in_process_action_resolver",
    ];
    let declared: [(&str, Vec<&str>); 12] = [
        ("REQ-01", vec![session, keys]),
        ("REQ-02", vec![session, keys]),
        ("REQ-03", vec![]),
        (
            "REQ-04",
            [
                &["host_impersonation_caller_extension"][..],
                &gateway,
                &[keys],
            ]
            .concat(),
        ),
        (
            "REQ-05",
            vec![
                session,
                "host_passkey_caller_extension",
                keys,
                "software_passkey_authenticator",
                "in_process_master_kek",
            ],
        ),
        (
            "REQ-06",
            vec![
                session,
                "in_memory_nhi_key_resolver",
                "in_memory_logout_outbox",
                keys,
            ],
        ),
        (
            "REQ-07",
            [
                &[session, principal][..],
                &gateway,
                &[
                    keys,
                    "in_memory_outbound_secret_store",
                    "mock_outbound_transport",
                ],
            ]
            .concat(),
        ),
        ("REQ-08", vec!["host_pdp_caller_extension", keys]),
        (
            "REQ-09",
            [
                &[session][..],
                &gateway,
                &["in_memory_nhi_key_resolver", keys],
            ]
            .concat(),
        ),
        (
            "REQ-10",
            vec![
                session,
                principal,
                keys,
                "in_process_oidc_partner_idp",
                "in_process_saml_partner_idp",
                "static_federated_key_resolver",
                "pinned_saml_signature_verifier",
                "caller_supplied_geolocation",
            ],
        ),
        ("REQ-11", vec![keys, "caller_supplied_geolocation"]),
        (
            "REQ-12",
            vec![
                principal,
                "counting_change_applier",
                "in_process_custodian_keys",
            ],
        ),
    ];
    for (id, doubles) in &declared {
        assert_eq!(&doubles_of(id), doubles, "{id}");
    }
    let first = requirements.iter().find(|r| r["id"] == "REQ-01").unwrap();
    assert_eq!(first["mode"], "live_with_doubles", "{first:#}");

    // The server itself, over HTTP: nothing stands in for anything but the key files.
    let serve = &report["serve"];
    assert_eq!(
        (&serve["id"], &serve["mode"], &serve["doubles"]),
        (
            &json!("SERVE"),
            &json!("live_with_doubles"),
            &json!(["in_process_deployment_keys"])
        )
    );
    let over_http: Vec<&str> = serve["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|check| check.as_str().unwrap())
        .collect();
    for about in [
        "/healthz",
        "/readyz answers 200",
        "/readyz answers 503",
        "/metrics",
        "discovery and JWKS",
        "answer 401",
        "holds rustsso_realm_admin",
        "superuser",
        "stops gracefully",
    ] {
        assert!(
            over_http.iter().any(|check| check.contains(about)),
            "no check about {about}: {over_http:#?}"
        );
    }

    // The report can be pasted anywhere: no connection string, no credential, no token.
    let everything = printed(&output);
    let password = url
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('@'))
        .and_then(|(userinfo, _)| userinfo.split_once(':'))
        .map(|(_, password)| password.to_owned());
    if let Some(password) = password.filter(|password| password.len() >= 6) {
        assert!(!everything.contains(&password));
    }
    for secret in ["postgres://", "eyJ", "BEGIN PRIVATE KEY", "scim_"] {
        assert!(!everything.contains(secret), "{secret}");
    }

    // Everything the run created is gone again, and nothing that was there was touched:
    // the same roles and databases as before, the three group roles among them.
    assert_eq!(inventory().await, before, "verify changed the cluster");

    // The same run as text says the same about modes.
    let args = [
        "verify",
        "--all",
        "--allow-ephemeral-ddl",
        "--config-dir",
        text(&examples),
    ];
    let output = rustsso(&args, &[("DATABASE_URL", &url)]);
    let said = stdout(&output);
    assert_eq!(output.status.code(), Some(0), "{}", printed(&output));
    assert!(said.contains("PASS  SERVE  "), "{said}");
    assert!(said.contains("        mode    live\n"), "{said}");
    assert!(
        said.contains(
            "        mode    live_with_doubles: host_pdp_caller_extension, \
             in_process_deployment_keys\n"
        ),
        "{said}"
    );
    assert!(
        said.ends_with("verify --all: 12/12 requirements passed, server over HTTP passed\n"),
        "{said}"
    );
    assert_eq!(inventory().await, before, "verify changed the cluster");

    server.close().await;
    drop(cluster);
    db.drop().await;
}

/// Every role and database on the server that is not a test database of this file.
async fn cluster_inventory(server: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT 'role ' || rolname FROM pg_roles WHERE rolname NOT LIKE '%\\_e2e\\_%' \
         UNION ALL \
         SELECT 'database ' || datname FROM pg_database WHERE datname NOT LIKE '%\\_e2e\\_%' \
         ORDER BY 1",
    )
    .fetch_all(server)
    .await
    .unwrap()
}

/// A configuration directory reached through a symbolic link, at its end or anywhere above
/// it, is refused before the run creates anything: resolving the link first and checking
/// the result would let a link pass as the directory it points to.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn verify_refuses_a_configuration_directory_reached_through_a_symbolic_link() {
    let cluster = CLUSTER.lock().await;
    let url = database_url();
    let server = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    let before = cluster_inventory(&server).await;

    let root = scratch_dir();
    let real = root.join("real");
    copy_tree(&examples_dir(), &real.join("config"));
    // The directory itself is a link; a directory above it is a link; a file in it is one.
    let alias = root.join("alias");
    std::os::unix::fs::symlink(real.join("config"), &alias).unwrap();
    let parent_alias = root.join("parent-alias");
    std::os::unix::fs::symlink(&real, &parent_alias).unwrap();
    let linked_file = root.join("linked-file");
    copy_tree(&examples_dir(), &linked_file);
    let outside = root.join("outside.yaml");
    fs::write(&outside, b"realms: []\n").unwrap();
    std::os::unix::fs::symlink(&outside, linked_file.join("planted.yaml")).unwrap();

    // A link followed by `..`. Taken out by name, `detour/../config` is `root/config`: a
    // complete reference configuration. What it really names is the parent of what the
    // link points to: `elsewhere/config`, which is something else. Neither is read.
    copy_tree(&examples_dir(), &root.join("config"));
    fs::create_dir_all(root.join("elsewhere/target")).unwrap();
    copy_tree(&examples_dir(), &root.join("elsewhere/config"));
    fs::remove_dir_all(root.join("elsewhere/config/apps")).unwrap();
    std::os::unix::fs::symlink(root.join("elsewhere/target"), root.join("detour")).unwrap();
    let detour = root.join("detour/../config");
    assert_eq!(
        fs::canonicalize(&detour).unwrap(),
        root.join("elsewhere/config")
    );
    // `..` with no link near it is refused the same way: nothing tells the two apart.
    let plain = real.join("config/../config");

    for dir in [
        alias,
        parent_alias.join("config"),
        linked_file,
        detour,
        plain,
    ] {
        let args = [
            "verify",
            "--all",
            "--json",
            "--allow-ephemeral-ddl",
            "--config-dir",
            text(&dir),
        ];
        let refused = rustsso(&args, &[("DATABASE_URL", &url)]);
        assert_eq!(refused.status.code(), Some(2), "{}", printed(&refused));
        assert!(
            stderr(&refused).contains("may not contain `..`")
                && stderr(&refused).contains("may be a symbolic link")
                && stdout(&refused).is_empty(),
            "{}: {}",
            dir.display(),
            printed(&refused)
        );
        assert_eq!(
            cluster_inventory(&server).await,
            before,
            "{}",
            dir.display()
        );
    }

    // The same documents, reached through no link, are a configuration the run accepts:
    // it is the link that was refused. Stopped as soon as its database shows up.
    let direct = real.join("config");
    let args = [
        "verify",
        "--all",
        "--allow-ephemeral-ddl",
        "--config-dir",
        text(&direct),
    ];
    let (code, said) = stop_verify(&server, &args, &url, "-TERM", Duration::ZERO).await;
    assert_eq!(code, Some(2), "{said}");
    assert!(said.contains("the run was interrupted"), "{said}");
    assert_eq!(cluster_inventory(&server).await, before);

    server.close().await;
    drop(cluster);
}

/// Starts `verify`, waits until the scratch database of the run exists, waits `after` more,
/// sends `signal`, and returns the exit code and everything the run printed.
#[cfg(unix)]
async fn stop_verify(
    server: &PgPool,
    args: &[&str],
    url: &str,
    signal: &str,
    after: Duration,
) -> (Option<i32>, String) {
    let mut child = command(args, &[("DATABASE_URL", url)])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rustsso");
    let started = Instant::now();
    loop {
        let created: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_database WHERE datname LIKE 'rustsso\\_verify\\_%'",
        )
        .fetch_one(server)
        .await
        .unwrap();
        if created > 0 {
            break;
        }
        let exited = child.try_wait().unwrap().is_some();
        if exited || started.elapsed() > Duration::from_secs(60) {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            panic!("no scratch database appeared: {}", printed(&output));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(after).await;
    let sent = Command::new("kill")
        .args([signal, &child.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success(), "the run was gone before {signal}");
    let code = wait_for_exit(&mut child, Duration::from_secs(120));
    let output = child.wait_with_output().unwrap();
    (code, printed(&output))
}

/// `SIGTERM` is what a supervisor and `timeout` send. Whenever it arrives after the run
/// began to create things, the run removes all of them before it ends: no scratch
/// database, no role of the run, and the group roles it did not create still there.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn verify_stopped_by_a_signal_leaves_nothing_on_the_server() {
    // The group roles exist before the runs, as on any server that has a deployment.
    let db = Db::create().await;
    let cluster = CLUSTER.lock().await;
    let url = database_url();
    let server = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    let before = cluster_inventory(&server).await;
    for group in ["rustsso_app", "rustsso_realm_admin", "rustsso_legal_hold"] {
        assert!(before.contains(&format!("role {group}")), "{before:?}");
    }
    let examples = examples_dir();
    let args = [
        "verify",
        "--all",
        "--json",
        "--allow-ephemeral-ddl",
        "--config-dir",
        text(&examples),
    ];

    // While the database is being prepared, once its roles are being created, and in the
    // middle of the requirements.
    for (signal, after) in [
        ("-TERM", Duration::ZERO),
        ("-TERM", Duration::from_millis(150)),
        ("-TERM", Duration::from_millis(700)),
        ("-INT", Duration::from_millis(300)),
    ] {
        let (code, said) = stop_verify(&server, &args, &url, signal, after).await;
        let at = format!("{signal} after {after:?}: {said}");
        // Stopped by the run itself, with its own exit code, not killed by the signal.
        assert_eq!(code, Some(2), "{at}");
        assert!(
            said.contains(
                "verify could not run: the run was interrupted; the database and roles it \
                 had created were removed"
            ),
            "{at}"
        );
        assert!(!said.contains("\"requirements\""), "{at}");
        let left: Vec<String> = cluster_inventory(&server)
            .await
            .into_iter()
            .filter(|name| !before.contains(name))
            .collect();
        assert_eq!(left, [] as [&str; 0], "{at}");
        assert_eq!(cluster_inventory(&server).await, before, "{at}");
    }

    server.close().await;
    drop(cluster);
    db.drop().await;
}

#[test]
fn verify_fails_closed_without_a_usable_database() {
    let examples = examples_dir();
    let args = [
        "verify",
        "--all",
        "--allow-ephemeral-ddl",
        "--config-dir",
        text(&examples),
    ];
    let missing = rustsso(&args, &[]);
    assert_eq!(missing.status.code(), Some(2), "{}", printed(&missing));
    assert!(stderr(&missing).contains("DATABASE_URL is not set"));
    assert!(!stdout(&missing).contains("PASS"));

    // Nobody listens on port 1. The refusal does not repeat the connection string.
    let url = format!("postgres://someone:{PASSWORD_MARK}-unreachable@127.0.0.1:1/nowhere");
    for url in [url.as_str(), "not a url"] {
        let refused = rustsso(&args, &[("DATABASE_URL", url)]);
        assert_eq!(refused.status.code(), Some(2), "{}", printed(&refused));
        assert!(!printed(&refused).contains(PASSWORD_MARK));
        assert!(!stdout(&refused).contains("PASS"));
    }

    // Without the confirmation nothing is even connected to: the refusal is about the
    // confirmation, whatever the URL is.
    let unconfirmed = ["verify", "--all", "--config-dir", text(&examples)];
    let refused = rustsso(&unconfirmed, &[("DATABASE_URL", url.as_str())]);
    assert_eq!(refused.status.code(), Some(2), "{}", printed(&refused));
    assert!(
        stderr(&refused).contains("--allow-ephemeral-ddl"),
        "{}",
        printed(&refused)
    );
    assert!(!printed(&refused).contains(PASSWORD_MARK));

    // `--all` is the only mode and must be asked for; the URL is not taken as an argument.
    assert_ne!(rustsso(&["verify"], &[]).status.code(), Some(0));
    let flag = rustsso(&["verify", "--all", "--database-url", "postgres://x"], &[]);
    assert_ne!(flag.status.code(), Some(0));
}

// ---------------------------------------------------------------------------------------
// The router of `serve`
// ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
#[expect(clippy::too_many_lines, reason = "one scenario, start to finish")]
async fn the_app_router_serves_probes_metrics_discovery_and_jwks() {
    let db = Db::create().await;
    let secrets = secrets_dir();
    let pools = Pools {
        app: db.pool(&db.app_url).await,
        realm_admin: db.pool(&db.admin_url).await,
    };
    let app_pool = pools.app.clone();
    let keys = ServeKeys::load(&secrets, &realms()).unwrap();
    let parts = build_services(&settings(&secrets), verified_config(), pools, keys, None)
        .await
        .unwrap();
    let router = build_app_router(parts);

    // Liveness: fixed, and it says nothing about the deployment.
    let (status, headers, body) = get(&router, "/healthz").await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, r#"{"status":"ok"}"#)
    );
    for (name, value) in [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        ("cache-control", "no-store"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
    ] {
        assert_eq!(
            headers.get(name).and_then(|v| v.to_str().ok()),
            Some(value),
            "{name}"
        );
    }
    assert!(headers.contains_key("content-security-policy"));
    assert!(headers.contains_key("strict-transport-security"));

    let (status, _, body) = get(&router, "/readyz").await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, r#"{"status":"ready"}"#)
    );

    // Discovery and JWKS, per realm, under the public origin.
    let mut kids = BTreeSet::new();
    for realm in ["admin", "ecosystem"] {
        let issuer = format!("{BASE_URL}/realms/{realm}");
        let path = format!("/realms/{realm}/.well-known/openid-configuration");
        let (status, headers, body) = get(&router, &path).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(isolation(&headers), PUBLISHED);
        let document: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(document["issuer"], issuer);
        assert_eq!(
            document["jwks_uri"],
            format!("{issuer}/.well-known/jwks.json")
        );
        assert_eq!(
            document["code_challenge_methods_supported"],
            json!(["S256"])
        );

        let (status, headers, body) =
            get(&router, &format!("/realms/{realm}/.well-known/jwks.json")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(isolation(&headers), PUBLISHED);
        let jwks: Value = serde_json::from_str(&body).unwrap();
        let published = jwks["keys"].as_array().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(
            (&published[0]["kty"], &published[0]["crv"]),
            (&json!("OKP"), &json!("Ed25519"))
        );
        assert!(
            published[0].get("d").is_none(),
            "a private key member was published"
        );
        kids.insert(published[0]["kid"].as_str().unwrap().to_owned());
    }
    assert_eq!(kids.len(), 2, "each realm signs with its own key");
    let (status, ..) = get(&router, "/realms/nowhere/.well-known/openid-configuration").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // No session layer is installed: whatever needs a caller is refused, not served.
    let evaluate = Request::post("/realms/ecosystem/pdp/evaluate")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    assert_eq!(send(&router, evaluate).await.0, StatusCode::UNAUTHORIZED);
    let erase = Request::post("/realms/ecosystem/subjects/me/erase")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&router, erase).await.0, StatusCode::UNAUTHORIZED);
    let scim = Request::delete(format!(
        "/realms/ecosystem/tenants/{}/scim/v2/Users/{}",
        Uuid::new_v4(),
        Uuid::new_v4()
    ));
    assert_eq!(
        send(&router, scim.body(Body::empty()).unwrap()).await.0,
        StatusCode::UNAUTHORIZED
    );

    // Bodies are bounded, and unknown paths get one fixed answer.
    // The same request, padded with whitespace past the limit, is not read: the small one
    // is parsed (and lacks its fields), the large one is cut off before that.
    let login_finish = |padding: usize| {
        Request::post("/realms/ecosystem/webauthn/login/finish")
            .header("content-type", "application/json")
            .body(Body::from(format!("{{}}{}", " ".repeat(padding))))
            .unwrap()
    };
    assert_eq!(
        send(&router, login_finish(16)).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let (oversized, _, body) = send(&router, login_finish(MAX_BODY_BYTES)).await;
    assert_eq!(oversized, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    let (status, headers, body) = get(&router, "/.env?token=s3cr3t-in-a-query").await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#)
    );
    assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
    let same = Some("same-origin");
    assert_eq!(isolation(&headers), [same, same, Some("no-store")]);

    // A redirect keeps the popup it is followed in connected to the page that opened it.
    sqlx::query("INSERT INTO clients (client_id, realm_id, tier, audience, redirect_uris, allowed_scopes, allowed_exchange_auds, region_policy_json, auth_methods, config_sha256) VALUES ('popup', 'ecosystem', 'first_party', 'api:popup', '{https://app.e2e.invalid/cb}', '{openid}', '{}', $1, '{passkey}', repeat('0', 64))")
        .bind(json!({"supported_regions": ["KR"], "cross_region_access": "deny"}))
        .execute(&db.owner)
        .await
        .unwrap();
    let authorize = "/realms/ecosystem/oauth2/authorize?response_type=code&client_id=popup\
         &redirect_uri=https%3A%2F%2Fapp.e2e.invalid%2Fcb&scope=openid&state=s1\
         &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";
    let (status, headers, body) = get(&router, authorize).await;
    assert!(status.is_redirection(), "{status} {body}");
    assert_eq!(isolation(&headers), [None, same, Some("no-store")]);

    // Metrics: counts by method, route template and status. Nothing a caller typed.
    let (status, headers, metrics) = get(&router, "/metrics").await;
    assert_eq!(status, StatusCode::OK);
    let content_type = headers.get("content-type").unwrap().to_str().unwrap();
    assert!(content_type.starts_with("text/plain"), "{content_type}");
    for line in [
        r#"rustsso_http_requests_total{method="GET",route="/healthz",status="200"} 1"#,
        r#"rustsso_http_requests_total{method="GET",route="/readyz",status="200"} 1"#,
        r#"rustsso_http_requests_total{method="GET",route="/realms/{realm}/.well-known/jwks.json",status="200"} 2"#,
        r#"rustsso_http_requests_total{method="POST",route="/realms/{realm}/pdp/evaluate",status="401"} 1"#,
        r#"rustsso_http_requests_total{method="POST",route="/realms/{realm}/webauthn/login/finish",status="413"} 1"#,
        r#"rustsso_http_requests_total{method="GET",route="unmatched",status="404"} 1"#,
    ] {
        assert!(metrics.contains(line), "missing {line}\n{metrics}");
    }
    assert!(metrics.contains("rustsso_uptime_seconds "));
    assert!(metrics.contains("rustsso_build_info{"));
    for leak in [
        "s3cr3t",
        ".env",
        "nowhere",
        "ecosystem",
        PASSWORD_MARK,
        "postgres",
        &db.name,
    ] {
        assert!(!metrics.contains(leak), "{leak} in\n{metrics}");
    }

    // The database goes away: not ready, and the answer does not say why.
    app_pool.close().await;
    let (status, _, body) = get(&router, "/readyz").await;
    assert_eq!(
        (status, body.as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"status":"unavailable"}"#
        )
    );
    assert_eq!(get(&router, "/healthz").await.0, StatusCode::OK);

    drop(router);
    db.drop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn services_are_not_built_on_a_role_that_reaches_the_legal_hold_vault() {
    let db = Db::create().await;
    let secrets = secrets_dir();
    // The schema owner: it bypasses row-level security and owns the vault.
    let owner = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(db.options.clone())
        .await
        .unwrap();
    let pools = Pools {
        app: owner.clone(),
        realm_admin: db.pool(&db.admin_url).await,
    };
    let keys = ServeKeys::load(&secrets, &realms()).unwrap();
    let refused = build_services(&settings(&secrets), verified_config(), pools, keys, None).await;
    assert!(
        matches!(
            refused,
            Err(ServeError::NotReady(NotReady::LegalHoldVaultExposed))
        ),
        "{:?}",
        refused.err()
    );
    owner.close().await;
    db.drop().await;
}

/// Builds the services on `app` and `realm_admin`, with fresh keys from `secrets`.
async fn build_on(
    secrets: &Path,
    app: &PgPool,
    realm_admin: &PgPool,
) -> Result<Router, ServeError> {
    let pools = Pools {
        app: app.clone(),
        realm_admin: realm_admin.clone(),
    };
    let keys = ServeKeys::load(secrets, &realms()).unwrap();
    build_services(&settings(secrets), verified_config(), pools, keys, None)
        .await
        .map(build_app_router)
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
#[expect(clippy::too_many_lines, reason = "one scenario, start to finish")]
async fn a_pool_with_the_wrong_role_gets_no_server_and_readyz_notices_one_going_wrong() {
    let db = Db::create().await;
    let secrets = secrets_dir();
    let (app, admin) = (db.pool(&db.app_url).await, db.pool(&db.admin_url).await);
    let both = db.pool(&db.both_url).await;
    let owner = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(db.options.clone())
        .await
        .unwrap();
    // Logged in with both group roles, acting as `rustsso_app`: `RESET ROLE` undoes that.
    let disguised = PgPoolOptions::new()
        .max_connections(2)
        .after_connect(|connection, _| {
            Box::pin(async move {
                connection.execute("SET ROLE rustsso_app").await?;
                Ok(())
            })
        })
        .connect(&db.both_url)
        .await
        .unwrap();

    for (what, app_pool, admin_pool, expected) in [
        (
            "the request-handling pool is a superuser",
            &owner,
            &admin,
            NotReady::LegalHoldVaultExposed,
        ),
        (
            "the request-handling pool was also granted rustsso_realm_admin",
            &both,
            &admin,
            NotReady::AppRoleMisconfigured,
        ),
        (
            "the request-handling pool logged in as a role that holds rustsso_realm_admin",
            &disguised,
            &admin,
            NotReady::AppRoleMisconfigured,
        ),
        (
            "the request-handling pool is the realm admin role",
            &admin,
            &admin,
            NotReady::AppRoleMisconfigured,
        ),
        (
            "the realm admin pool is a superuser",
            &app,
            &owner,
            NotReady::RealmAdminNotConfined,
        ),
        (
            "the realm admin pool is the request-handling role",
            &app,
            &app,
            NotReady::RealmAdminRoleMisconfigured,
        ),
    ] {
        let refused = build_on(&secrets, app_pool, admin_pool).await;
        assert!(
            matches!(&refused, Err(ServeError::NotReady(reason)) if *reason == expected),
            "{what}: {:?}",
            refused.err()
        );
    }

    // Rightly set up, it serves and is ready. Then the roles change under it.
    let router = build_on(&secrets, &app, &admin).await.unwrap();
    let ready = |expected: bool, what: String| {
        let router = router.clone();
        let name = db.name.clone();
        async move {
            let (status, _, body) = get(&router, "/readyz").await;
            if expected {
                assert_eq!(
                    (status, body.as_str()),
                    (StatusCode::OK, r#"{"status":"ready"}"#),
                    "{what}"
                );
            } else {
                // One fixed body: not which pool, not which role, not what the database said.
                assert_eq!(
                    (status, body.as_str()),
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        r#"{"status":"unavailable"}"#
                    ),
                    "{what}"
                );
                assert!(!body.contains("rustsso") && !body.contains(&name), "{what}");
            }
        }
    };
    ready(true, "as deployed".to_owned()).await;
    let (app_role, admin_role) = (
        format!("{}_app", db.name),
        format!("{}_realm_admin", db.name),
    );
    for (wrong, right) in [
        (
            format!("GRANT rustsso_realm_admin TO {app_role}"),
            format!("REVOKE rustsso_realm_admin FROM {app_role}"),
        ),
        (
            format!("ALTER ROLE {app_role} SUPERUSER"),
            format!("ALTER ROLE {app_role} NOSUPERUSER"),
        ),
        (
            format!("ALTER ROLE {app_role} BYPASSRLS"),
            format!("ALTER ROLE {app_role} NOBYPASSRLS"),
        ),
        (
            format!("REVOKE rustsso_app FROM {app_role}"),
            format!("GRANT rustsso_app TO {app_role}"),
        ),
        (
            format!("GRANT SELECT ON legal_hold_vault TO {app_role}"),
            format!("REVOKE SELECT ON legal_hold_vault FROM {app_role}"),
        ),
        (
            format!("ALTER ROLE {admin_role} SUPERUSER"),
            format!("ALTER ROLE {admin_role} NOSUPERUSER"),
        ),
        (
            format!("ALTER ROLE {admin_role} BYPASSRLS"),
            format!("ALTER ROLE {admin_role} NOBYPASSRLS"),
        ),
        (
            format!("REVOKE rustsso_realm_admin FROM {admin_role}"),
            format!("GRANT rustsso_realm_admin TO {admin_role}"),
        ),
        (
            format!("GRANT rustsso_legal_hold TO {admin_role}"),
            format!("REVOKE rustsso_legal_hold FROM {admin_role}"),
        ),
    ] {
        owner.execute(AssertSqlSafe(wrong.clone())).await.unwrap();
        ready(false, wrong).await;
        owner.execute(AssertSqlSafe(right.clone())).await.unwrap();
        ready(true, right).await;
    }

    drop(router);
    for pool in [app, admin, both, disguised, owner] {
        pool.close().await;
    }
    db.drop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn the_configuration_is_read_once_and_served_from_memory() {
    let db = Db::create().await;
    let secrets = secrets_dir();
    let root = scratch_dir();
    let config_dir = root.join("config");
    copy_tree(&examples_dir(), &config_dir);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let config = VerifiedConfig::load(&config_dir, now).unwrap();
    assert_eq!(config.realms(), realms());
    assert!(is_sha256(&json!(config.config_sha256())));

    // What was checked is what is served: the files change into something `check` refuses,
    // and then they are gone altogether.
    let app = config_dir.join("apps/miniapp-commerce.yaml");
    let yaml = fs::read_to_string(&app).unwrap();
    fs::write(
        &app,
        yaml.replace("pkce_required: true", "pkce_required: false"),
    )
    .unwrap();
    let rejected = VerifiedConfig::load(&config_dir, now).unwrap_err();
    assert!(
        matches!(&rejected, ServeError::ConfigRejected(rules) if rules.contains("OPA-")),
        "{rejected}"
    );
    fs::remove_dir_all(&config_dir).unwrap();
    assert!(VerifiedConfig::load(&config_dir, now).is_err());

    // Building the server opens no configuration file: there is none left to open.
    let mut settings = settings(&secrets);
    settings.config_dir.clone_from(&config_dir);
    let pools = Pools {
        app: db.pool(&db.app_url).await,
        realm_admin: db.pool(&db.admin_url).await,
    };
    let keys = ServeKeys::load(&secrets, &config.realms()).unwrap();
    let parts = build_services(&settings, config, pools.clone(), keys, None)
        .await
        .unwrap();
    assert_eq!(parts.config.realms(), realms());
    let router = build_app_router(parts);
    for realm in ["admin", "ecosystem"] {
        let path = format!("/realms/{realm}/.well-known/openid-configuration");
        assert_eq!(get(&router, &path).await.0, StatusCode::OK, "{realm}");
    }
    assert_eq!(get(&router, "/readyz").await.0, StatusCode::OK);

    // Keys of other realms than the configuration declares are not keys of this server.
    let one_realm = BTreeSet::from(["admin".to_owned()]);
    let keys = ServeKeys::load(&secrets, &one_realm).unwrap();
    let mismatch = build_services(&settings, verified_config(), pools.clone(), keys, None).await;
    assert!(
        matches!(
            mismatch,
            Err(ServeError::InvalidSetting("RUSTSSO_SECRETS_DIR", _))
        ),
        "{:?}",
        mismatch.err()
    );

    drop(router);
    pools.app.close().await;
    pools.realm_admin.close().await;
    db.drop().await;
}

// ---------------------------------------------------------------------------------------
// The `serve` command
// ---------------------------------------------------------------------------------------

/// What is wrong, the environment that has it, and what the refusal must name.
type RefusedStart<'a> = (&'a str, Vec<(&'a str, &'a str)>, &'a str);

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// One HTTP/1.1 request over a fresh connection: the status line and the body.
fn http_get(port: u16, path: &str) -> Option<(String, String)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .ok()?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    let (head, body) = response.split_once("\r\n\r\n")?;
    Some((head.lines().next()?.to_owned(), body.to_owned()))
}

fn wait_for_exit(child: &mut Child, limit: Duration) -> Option<i32> {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code();
        }
        if started.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
#[expect(clippy::too_many_lines, reason = "one scenario, start to finish")]
async fn serve_starts_only_when_everything_is_in_place_and_stops_on_sigterm() {
    let db = Db::create().await;
    let secrets = secrets_dir();
    let examples = examples_dir();
    let port = free_port();
    let listen = format!("127.0.0.1:{port}");
    // WebAuthn takes a host name as its relying party id, not an address.
    let base_url = format!("http://localhost:{port}");
    let owner_url = db.owner_url();
    let good = [
        ("DATABASE_URL", db.app_url.as_str()),
        ("RUSTSSO_REALM_ADMIN_DATABASE_URL", db.admin_url.as_str()),
        ("RUSTSSO_CONFIG_DIR", text(&examples)),
        ("RUSTSSO_SECRETS_DIR", text(&secrets)),
        ("RUSTSSO_BASE_URL", base_url.as_str()),
        ("RUSTSSO_LISTEN_ADDR", listen.as_str()),
    ];
    let without = |name: &str| -> Vec<(&str, &str)> {
        good.iter()
            .copied()
            .filter(|(key, _)| *key != name)
            .collect()
    };
    let with = |name: &'static str, value: &'static str| -> Vec<(&str, &str)> {
        let mut env = without(name);
        env.push((name, value));
        env
    };

    // Fail closed: each of these alone keeps the listener shut.
    let violating_root = scratch_dir();
    let violating = violating_root.join("config");
    copy_tree(&examples, &violating);
    let app = violating.join("apps/miniapp-commerce.yaml");
    let yaml = fs::read_to_string(&app).unwrap();
    fs::write(
        &app,
        yaml.replace("pkce_required: true", "pkce_required: false"),
    )
    .unwrap();
    let weak = secrets_dir();
    write_key(&weak.join("re-enrollment.key"), &random_key()[..31]);
    let keyless = secrets_dir();
    fs::remove_file(keyless.join("realms/ecosystem/signing.pk8")).unwrap();
    let placeholder = secrets_dir();
    write_key(&placeholder.join("subject-digest.key"), [0_u8; 32]);
    let readable = secrets_dir();
    {
        use std::os::unix::fs::PermissionsExt as _;
        let key = readable.join("realms/admin/mac.key");
        fs::set_permissions(key, fs::Permissions::from_mode(0o640)).unwrap();
    }
    let linked = secrets_dir();
    {
        let key = linked.join("realms/admin/signing.pk8");
        fs::rename(&key, linked.join("elsewhere.pk8")).unwrap();
        std::os::unix::fs::symlink(linked.join("elsewhere.pk8"), key).unwrap();
    }
    let violating = text(&violating).to_owned();
    let (weak, keyless) = (text(&weak).to_owned(), text(&keyless).to_owned());
    let with_secrets =
        |dir: &Path| -> Vec<(&str, String)> { vec![("RUSTSSO_SECRETS_DIR", text(dir).to_owned())] };
    let secret_cases = [
        (
            "a placeholder key",
            with_secrets(&placeholder),
            "subject-digest.key: the key is one short pattern repeated",
        ),
        (
            "a key file the group can read",
            with_secrets(&readable),
            "realms/admin/mac.key: the file is accessible to group or others",
        ),
        (
            "a key file that is a symbolic link",
            with_secrets(&linked),
            "realms/admin/signing.pk8: the file is a symbolic link",
        ),
        (
            "a request-handling role that also holds rustsso_realm_admin",
            vec![("DATABASE_URL", db.both_url.clone())],
            "must not be a member of rustsso_realm_admin",
        ),
        (
            "a realm admin URL of the request-handling role",
            vec![("RUSTSSO_REALM_ADMIN_DATABASE_URL", db.app_url.clone())],
            "it must be a member of rustsso_realm_admin",
        ),
    ];
    let mut exposed = without("DATABASE_URL");
    exposed.push(("DATABASE_URL", owner_url.as_str()));
    let mut rejected = without("RUSTSSO_CONFIG_DIR");
    rejected.push(("RUSTSSO_CONFIG_DIR", violating.as_str()));
    let mut short_key = without("RUSTSSO_SECRETS_DIR");
    short_key.push(("RUSTSSO_SECRETS_DIR", weak.as_str()));
    let mut no_key = without("RUSTSSO_SECRETS_DIR");
    no_key.push(("RUSTSSO_SECRETS_DIR", keyless.as_str()));
    let mut cases: Vec<RefusedStart<'_>> = vec![
        ("no DATABASE_URL", without("DATABASE_URL"), "DATABASE_URL"),
        (
            "no realm admin URL",
            without("RUSTSSO_REALM_ADMIN_DATABASE_URL"),
            "RUSTSSO_REALM_ADMIN_DATABASE_URL",
        ),
        (
            "no secrets directory",
            without("RUSTSSO_SECRETS_DIR"),
            "RUSTSSO_SECRETS_DIR",
        ),
        (
            "no public origin",
            without("RUSTSSO_BASE_URL"),
            "RUSTSSO_BASE_URL",
        ),
        (
            "a plain-HTTP public origin",
            with("RUSTSSO_BASE_URL", "http://auth.example.com"),
            "RUSTSSO_BASE_URL",
        ),
        ("a configuration that fails check", rejected, "OPA-"),
        ("an HMAC key under 32 bytes", short_key, "re-enrollment.key"),
        ("a missing signing key", no_key, "signing.pk8"),
        (
            "a role that reaches the legal hold vault",
            exposed,
            "legal_hold_vault",
        ),
    ];
    for (what, replaced, names) in &secret_cases {
        let mut env = without(replaced[0].0);
        env.push((replaced[0].0, replaced[0].1.as_str()));
        cases.push((what, env, names));
    }
    for (what, env, names) in cases {
        let mut child = command(&["serve"], &env)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let code = wait_for_exit(&mut child, Duration::from_secs(30));
        let output = child.wait_with_output().unwrap();
        assert_eq!(code, Some(1), "{what}: {}", printed(&output));
        let said = printed(&output);
        assert!(said.contains("serve refused to start"), "{what}: {said}");
        assert!(said.contains(names), "{what}: {said}");
        assert!(
            !said.contains(PASSWORD_MARK) && !said.contains("postgres://"),
            "{what}: {said}"
        );
        assert!(
            http_get(port, "/healthz").is_none(),
            "{what}: the listener was opened"
        );
    }

    // Everything in place: it serves.
    let mut child = command(&["serve"], &good)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let started = Instant::now();
    let health = loop {
        if let Some(answer) = http_get(port, "/healthz") {
            break answer;
        }
        if child.try_wait().unwrap().is_some() {
            let output = child.wait_with_output().unwrap();
            panic!("serve exited before it listened: {}", printed(&output));
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "serve did not start listening"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(
        health,
        (
            "HTTP/1.1 200 OK".to_owned(),
            r#"{"status":"ok"}"#.to_owned()
        )
    );
    let ready = http_get(port, "/readyz").unwrap();
    assert_eq!(
        ready,
        (
            "HTTP/1.1 200 OK".to_owned(),
            r#"{"status":"ready"}"#.to_owned()
        )
    );
    let (status, discovery) =
        http_get(port, "/realms/ecosystem/.well-known/openid-configuration").unwrap();
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert!(
        discovery.contains(&format!(r#""issuer":"{base_url}/realms/ecosystem""#)),
        "{discovery}"
    );
    let (status, metrics) = http_get(port, "/metrics").unwrap();
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert!(
        metrics.contains(r#"route="/readyz",status="200"} 1"#),
        "{metrics}"
    );

    // SIGTERM: a clean exit, and nothing secret was ever logged.
    let pid = child.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );
    let code = wait_for_exit(&mut child, Duration::from_secs(30));
    let output = child.wait_with_output().unwrap();
    assert_eq!(code, Some(0), "{}", printed(&output));
    let logged = printed(&output);
    assert!(
        logged.contains("rustsso is serving") && logged.contains("rustsso stopped"),
        "{logged}"
    );
    assert!(
        !logged.contains(PASSWORD_MARK) && !logged.contains("postgres://"),
        "{logged}"
    );
    assert!(http_get(port, "/healthz").is_none());

    db.drop().await;
}

// ---------------------------------------------------------------------------------------
// schema, plan, drift
// ---------------------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn schema_prints_or_writes_the_schema_of_every_document_kind() {
    let printed = rustsso(&["schema"], &[]);
    assert_eq!(printed.status.code(), Some(0), "{}", stderr(&printed));
    let schemas: Value = serde_json::from_str(&stdout(&printed)).unwrap();
    let kinds: Vec<&String> = schemas.as_object().unwrap().keys().collect();
    assert_eq!(kinds, ["apps", "nhi", "partners", "realms"]);
    for schema in schemas.as_object().unwrap().values() {
        assert!(schema.get("properties").is_some() || schema.get("$defs").is_some());
    }

    let out_root = scratch_dir();
    let out = out_root.join("schemas");
    let written = rustsso(&["schema", "--out", text(&out)], &[]);
    assert_eq!(written.status.code(), Some(0), "{}", stderr(&written));
    for kind in ["apps", "nhi", "partners", "realms"] {
        let file = fs::read_to_string(out.join(format!("{kind}.schema.json"))).unwrap();
        let schema: Value = serde_json::from_str(&file).unwrap();
        assert_eq!(schema, schemas[kind], "{kind}");
    }

    // Nothing that exists is written over: a second run changes no byte and says so.
    fs::write(out.join("apps.schema.json"), b"edited by hand").unwrap();
    let again = rustsso(&["schema", "--out", text(&out)], &[]);
    assert_eq!(again.status.code(), Some(1), "{}", stderr(&again));
    assert!(
        stderr(&again).contains("already exists"),
        "{}",
        stderr(&again)
    );
    assert_eq!(stdout(&again), "");
    assert_eq!(
        fs::read(out.join("apps.schema.json")).unwrap(),
        b"edited by hand"
    );

    // A symbolic link where a file would go is not followed: its target stays as it is,
    // and no other file appears either.
    let victim = out_root.join("victim");
    fs::write(&victim, b"untouched").unwrap();
    let planted = out_root.join("planted");
    fs::create_dir(&planted).unwrap();
    std::os::unix::fs::symlink(&victim, planted.join("realms.schema.json")).unwrap();
    let followed = rustsso(&["schema", "--out", text(&planted)], &[]);
    assert_eq!(followed.status.code(), Some(1), "{}", stderr(&followed));
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");
    assert_eq!(fs::read_dir(&planted).unwrap().count(), 1);

    // Nor is a link where the directory would be.
    let alias = out_root.join("alias");
    std::os::unix::fs::symlink(&planted, &alias).unwrap();
    let through = rustsso(&["schema", "--out", text(&alias)], &[]);
    assert_eq!(through.status.code(), Some(1), "{}", stderr(&through));
    assert_eq!(fs::read_dir(&planted).unwrap().count(), 1);

    // Nor is a link anywhere above it: nothing is created or written past the link, however
    // deep below it the directory would be, and the refusal says why.
    let real = out_root.join("real");
    fs::create_dir(&real).unwrap();
    let parent_alias = out_root.join("parent-alias");
    std::os::unix::fs::symlink(&real, &parent_alias).unwrap();
    for below in ["schemas", "a/b/schemas"] {
        let out = parent_alias.join(below);
        let through = rustsso(&["schema", "--out", text(&out)], &[]);
        assert_eq!(through.status.code(), Some(1), "{}", stderr(&through));
        assert!(
            stderr(&through).contains("symbolic link"),
            "{}",
            stderr(&through)
        );
        assert_eq!(fs::read_dir(&real).unwrap().count(), 0, "{below}");
    }
    // A link followed by `..`. Taken out by name, `detour/../out` is `out_root/out`; what it
    // really names is `elsewhere/out`, the parent of what the link points to. Nothing is
    // written in either place, and `..` is refused where no link is near it as well.
    fs::create_dir_all(out_root.join("elsewhere/target")).unwrap();
    std::os::unix::fs::symlink(out_root.join("elsewhere/target"), out_root.join("detour")).unwrap();
    for out in [
        out_root.join("detour/../out"),
        out_root.join("detour/../elsewhere-new/out"),
        real.join("../out"),
        real.join("a/../out"),
    ] {
        let through = rustsso(&["schema", "--out", text(&out)], &[]);
        assert_eq!(through.status.code(), Some(1), "{}", stderr(&through));
        assert!(stderr(&through).contains("`..`"), "{}", stderr(&through));
        assert_eq!(stdout(&through), "");
    }
    assert!(!out_root.join("out").exists());
    assert!(!out_root.join("elsewhere-new").exists());
    assert_eq!(fs::read_dir(out_root.join("elsewhere")).unwrap().count(), 1);
    assert_eq!(fs::read_dir(&real).unwrap().count(), 0);

    // The same place reached through no link is written.
    let direct = rustsso(&["schema", "--out", text(&real.join("a/b/schemas"))], &[]);
    assert_eq!(direct.status.code(), Some(0), "{}", stderr(&direct));
    assert_eq!(fs::read_dir(real.join("a/b/schemas")).unwrap().count(), 4);

    // A path that cannot become a directory is an error, not a silent success.
    let blocked_root = scratch_dir();
    let blocked = blocked_root.join("file");
    fs::write(&blocked, b"").unwrap();
    let failed = rustsso(&["schema", "--out", text(&blocked.join("below"))], &[]);
    assert_ne!(failed.status.code(), Some(0));
}

#[test]
fn plan_prints_the_change_and_its_digests_and_refuses_violations() {
    let examples = examples_dir();
    let planned = rustsso(&["plan", text(&examples)], &[]);
    assert_eq!(planned.status.code(), Some(0), "{}", stderr(&planned));
    let plan: Value = serde_json::from_str(&stdout(&planned)).unwrap();
    assert!(
        is_sha256(&plan["config_sha256"]) && is_sha256(&plan["diff_sha256"]),
        "{plan:#}"
    );
    assert!(plan["applied_config_sha256"].is_null());
    let changes = plan["changes"].as_array().unwrap();
    assert!(!changes.is_empty() && changes.iter().all(|change| change["action"] == "create"));
    // The same bytes plan to the same digests.
    let again: Value =
        serde_json::from_str(&stdout(&rustsso(&["plan", text(&examples)], &[]))).unwrap();
    assert_eq!(again, plan);

    let violating_root = scratch_dir();
    let violating = violating_root.join("config");
    copy_tree(&examples, &violating);
    let app = violating.join("apps/miniapp-commerce.yaml");
    let yaml = fs::read_to_string(&app).unwrap();
    fs::write(
        &app,
        yaml.replace("pkce_required: true", "pkce_required: false"),
    )
    .unwrap();
    let refused = rustsso(&["plan", text(&violating)], &[]);
    assert_eq!(refused.status.code(), Some(1), "{}", stderr(&refused));
    assert!(stderr(&refused).contains("OPA-") && stdout(&refused).is_empty());

    let missing = rustsso(&["plan", text(&scratch_dir().join("missing"))], &[]);
    assert_eq!(missing.status.code(), Some(2));
    assert_eq!(stdout(&missing), "");

    // The connection string is read from the environment only, and never repeated.
    let flag = rustsso(
        &["plan", text(&examples), "--database-url", "postgres://x"],
        &[],
    );
    assert_ne!(flag.status.code(), Some(0));
    let url = format!("postgres://someone:{PASSWORD_MARK}-unreachable@127.0.0.1:1/nowhere");
    let unreachable = rustsso(&["plan", text(&examples)], &[("DATABASE_URL", &url)]);
    assert_eq!(
        unreachable.status.code(),
        Some(2),
        "{}",
        printed(&unreachable)
    );
    assert!(!printed(&unreachable).contains(PASSWORD_MARK));
}

/// Exit code 2 of `drift` means one thing, that there is drift, so nothing else may exit
/// with it: not a typo, not a missing argument, not a command that does not exist.
#[test]
fn a_command_line_that_cannot_be_parsed_exits_with_one_never_with_two() {
    let examples = examples_dir();
    let unusable: [&[&str]; 14] = [
        &["drift"],
        &["drift", "--bogus"],
        &["drift", "--bogus", text(&examples)],
        &["drift", text(&examples), "one-too-many"],
        &["drift", "--config-dir", text(&examples)],
        &["drift", "--database-url", "postgres://x", text(&examples)],
        &["drfit", text(&examples)],
        &[],
        &["--bogus"],
        &["plan"],
        &["schema", "--out"],
        &["verify"],
        &["serve", "--listen", "not-an-address"],
        &["break-glass", "nonsense"],
    ];
    for args in unusable {
        let output = rustsso(args, &[]);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{args:?}: {}",
            printed(&output)
        );
        assert_eq!(stdout(&output), "", "{args:?}");
        assert!(!stderr(&output).is_empty(), "{args:?}");
    }
    // Asking for help or the version is not an error.
    let helps: [&[&str]; 4] = [&["--help"], &["--version"], &["drift", "--help"], &["help"]];
    for args in helps {
        let output = rustsso(args, &[]);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{args:?}: {}",
            printed(&output)
        );
        assert!(!stdout(&output).is_empty(), "{args:?}");
    }
    // A well-formed `drift` that cannot be answered is 1 as well (see the test below), and
    // 2 is reached only by the comparison itself, in
    // `plan_and_drift_compare_with_the_latest_applied_snapshot`.
    let unanswerable = rustsso(&["drift", text(&examples)], &[]);
    assert_eq!(unanswerable.status.code(), Some(1));
}

#[test]
fn drift_cannot_be_judged_without_a_database() {
    let examples = examples_dir();
    let missing = rustsso(&["drift", text(&examples)], &[]);
    assert_eq!(missing.status.code(), Some(1), "{}", printed(&missing));
    assert!(stderr(&missing).contains("DATABASE_URL is not set"));

    let url = format!("postgres://someone:{PASSWORD_MARK}-unreachable@127.0.0.1:1/nowhere");
    let unreachable = rustsso(&["drift", text(&examples)], &[("DATABASE_URL", &url)]);
    assert_eq!(
        unreachable.status.code(),
        Some(1),
        "{}",
        printed(&unreachable)
    );
    assert!(!printed(&unreachable).contains(PASSWORD_MARK));
    assert_eq!(stdout(&unreachable), "");

    let flag = rustsso(
        &["drift", text(&examples), "--database-url", "postgres://x"],
        &[],
    );
    assert_ne!(flag.status.code(), Some(0));
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn plan_and_drift_compare_with_the_latest_applied_snapshot() {
    let db = Db::create().await;
    let examples = examples_dir();
    // Reading the applied state is all these commands do, so the request-handling role is
    // enough for them.
    let env = [("DATABASE_URL", db.app_url.as_str())];
    let json = |output: &Output| -> Value {
        serde_json::from_str(&stdout(output)).unwrap_or_else(|_| panic!("{}", printed(output)))
    };

    // Nothing applied yet: everything is drift.
    let fresh = rustsso(&["drift", text(&examples)], &env);
    assert_eq!(fresh.status.code(), Some(2), "{}", printed(&fresh));
    let report = json(&fresh);
    assert_eq!(report["drift"], true);
    assert!(report["applied_config_sha256"].is_null() && report["applied_snapshot_id"].is_null());

    db.record_applied(&examples).await;
    let settled = rustsso(&["drift", text(&examples)], &env);
    assert_eq!(settled.status.code(), Some(0), "{}", printed(&settled));
    let report = json(&settled);
    assert_eq!(report["drift"], false);
    assert_eq!(
        report["desired_config_sha256"],
        report["applied_config_sha256"]
    );
    assert!(is_sha256(&report["applied_config_sha256"]));
    assert_eq!(report["changes"], json!([]));
    let planned = rustsso(&["plan", text(&examples)], &env);
    assert_eq!(planned.status.code(), Some(0), "{}", printed(&planned));
    let plan = json(&planned);
    assert_eq!(plan["changes"], json!([]));
    assert_eq!(
        plan["applied_config_sha256"],
        report["applied_config_sha256"]
    );

    // The directory moves on: drift, and the plan says what would change.
    let changed_root = scratch_dir();
    let changed = changed_root.join("config");
    copy_tree(&examples, &changed);
    fs::remove_file(changed.join("partners/partner-b2b-acme.yaml")).unwrap();
    let drifted = rustsso(&["drift", text(&changed)], &env);
    assert_eq!(drifted.status.code(), Some(2), "{}", printed(&drifted));
    let report = json(&drifted);
    assert_eq!(report["drift"], true);
    assert_ne!(
        report["desired_config_sha256"],
        report["applied_config_sha256"]
    );
    let differences = report["changes"].as_array().unwrap();
    assert_eq!(differences.len(), 1, "{report:#}");
    assert_eq!(differences[0]["action"], "delete");
    let planned = rustsso(&["plan", text(&changed)], &env);
    assert_eq!(planned.status.code(), Some(0), "{}", printed(&planned));
    let moved = json(&planned);
    assert_eq!(moved["changes"], report["changes"]);
    assert_eq!(moved["required_approvals"], 2);
    assert_ne!(moved["diff_sha256"], plan["diff_sha256"]);

    // A directory that cannot be read is an error, not "no drift".
    let missing = rustsso(&["drift", text(&scratch_dir().join("missing"))], &env);
    assert_eq!(missing.status.code(), Some(1), "{}", printed(&missing));
    for output in [&fresh, &settled, &drifted, &missing] {
        assert!(!printed(output).contains(PASSWORD_MARK));
    }

    db.drop().await;
}
