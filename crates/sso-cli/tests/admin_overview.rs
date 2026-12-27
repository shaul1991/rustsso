//! The admin API with a relying party id of its own, the limits of the database pools, and
//! the two routes that look across the realms of a deployment.
//!
//! The router is the one `serve` builds, on a database of its own on the PostgreSQL 16 named
//! by `DATABASE_URL`, as a role that owns the schema and may create roles and databases.
#![cfg(unix)]

use std::fs;
use std::io::{BufRead as _, BufReader};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use sso_cli::bootstrap::{AdminBootstrap, BootstrapService};
use sso_cli::serve::admin::{
    ENV_ADMIN_COOKIE_SECRET, ENV_ADMIN_LISTEN_ADDR, ENV_ADMIN_RP_ID, ENV_ADMIN_RP_ORIGIN,
};
use sso_cli::serve::{
    AdminSettings, AppParts, ENV_DB_MAX_CONNECTIONS, ENV_REALM_ADMIN_DB_MAX_CONNECTIONS, HostPorts,
    Pools, ServeError, ServeKeys, ServeSettings, VerifiedConfig, build_app_router,
    build_services_with,
};
use sso_crypto::hash::sha256;
use sso_crypto::{SigningAlgorithm, SigningKey};
use sso_storage::{DbRole, provision_login_role, run_migrations};
use tempfile::TempDir;
use time::OffsetDateTime;
use tower::ServiceExt as _;
use uuid::Uuid;

/// The relying party id of the public server covers the admin origin too, so that the admin
/// API works with either.
const PUBLIC_RP_ID: &str = "v14.invalid";
const PUBLIC_ORIGIN: &str = "https://auth.v14.invalid";
const ADMIN_RP_ID: &str = "console.v14.invalid";
const ADMIN_ORIGIN: &str = "https://console.v14.invalid";
const OVERVIEW: &str = "/admin/v1/overview";
const SUMMARY: &str = "/admin/v1/realms/ecosystem/summary";
/// Written into every column that no answer may carry.
const LEAK: &str = "v14-leak";

type Env = Vec<(&'static str, String)>;

fn secret() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn config_dir() -> PathBuf {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config");
    examples.canonicalize().unwrap()
}

fn secrets_dir() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    let write = |file: &str, content: &[u8]| {
        let path = dir.path().join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    };
    for realm in ["admin", "ecosystem"] {
        let signing = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        write(
            &format!("realms/{realm}/signing.pk8"),
            signing.expose_pkcs8_der(),
        );
        write(&format!("realms/{realm}/mac.key"), secret().as_bytes());
    }
    write("re-enrollment.key", secret().as_bytes());
    write("subject-digest.key", secret().as_bytes());
    dir
}

/// The admin API on [`ADMIN_ORIGIN`], with `rp_id` if one is given.
fn admin_env(rp_id: Option<&str>) -> Env {
    let mut env = vec![
        (ENV_ADMIN_LISTEN_ADDR, "127.0.0.1:0".to_owned()),
        (ENV_ADMIN_RP_ORIGIN, ADMIN_ORIGIN.to_owned()),
        (ENV_ADMIN_COOKIE_SECRET, secret()),
    ];
    env.extend(rp_id.map(|rp_id| (ENV_ADMIN_RP_ID, rp_id.to_owned())));
    env
}

fn resolve(env: &Env) -> Result<Option<AdminSettings>, ServeError> {
    AdminSettings::resolve(|name| {
        let set = env.iter().find(|(other, _)| *other == name);
        set.map(|(_, value)| value.clone())
    })
}

/// Runs `rustsso serve` with `env` and nothing else until it listens, and stops it then.
///
/// # Errors
///
/// Everything it printed, if it exited without listening; it must have exited with 1.
fn serve(env: &Env) -> Result<(), String> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rustsso"));
    command
        .args(["serve", "--listen", "127.0.0.1:0"])
        .env_clear()
        .envs(env.iter().map(|(name, value)| (name, value)))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let stderr = BufReader::new(child.stderr.take().unwrap());
    let mut log = String::new();
    for line in stderr.lines().map_while(Result::ok) {
        if line.contains("rustsso is serving") {
            child.kill().unwrap();
            child.wait().unwrap();
            return Ok(());
        }
        log.push_str(&line);
    }
    assert_eq!(child.wait().unwrap().code(), Some(1), "{log}");
    Err(log)
}

/// The environment of a deployment whose two roles connect to `urls`.
fn deployment(secrets: &TempDir, urls: [String; 2]) -> Env {
    let text = |path: PathBuf| path.to_str().unwrap().to_owned();
    let [app, realm_admin] = urls;
    vec![
        ("DATABASE_URL", app),
        ("RUSTSSO_REALM_ADMIN_DATABASE_URL", realm_admin),
        ("RUSTSSO_CONFIG_DIR", text(config_dir())),
        (
            "RUSTSSO_SECRETS_DIR",
            text(secrets.path().canonicalize().unwrap()),
        ),
        ("RUSTSSO_BASE_URL", PUBLIC_ORIGIN.to_owned()),
        ("RUSTSSO_RP_ID", PUBLIC_RP_ID.to_owned()),
    ]
}

/// A software authenticator that answers ceremonies of `rp_id` on the admin origin, with
/// user verification.
struct SoftPasskey {
    key: EcdsaKeyPair,
    credential_id: [u8; 32],
    user_handle: Value,
}

impl SoftPasskey {
    fn client_data(kind: &str, options: &Value) -> Vec<u8> {
        let data = json!({
            "type": kind, "challenge": options["challenge"], "origin": ADMIN_ORIGIN,
            "crossOrigin": false,
        });
        data.to_string().into_bytes()
    }

    fn authenticator_data(rp_id: &str, flags: u8) -> Vec<u8> {
        [sha256(rp_id.as_bytes()).as_slice(), &[flags, 0, 0, 0, 0]].concat()
    }

    /// A new authenticator and its credential for creation `options`, "none" attestation.
    fn enrol(rp_id: &str, options: &Value) -> (Self, Value) {
        let passkey = Self {
            key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap(),
            credential_id: sha256(Uuid::new_v4().as_bytes()),
            user_handle: options["user"]["id"].clone(),
        };
        let public_key = passkey.key.public_key().as_ref(); // 0x04 || x || y
        let auth_data = [
            Self::authenticator_data(rp_id, 0x45).as_slice(),
            &[0_u8; 16], // AAGUID
            &32_u16.to_be_bytes(),
            &passkey.credential_id,
            &[0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20],
            &public_key[1..33],
            &[0x22, 0x58, 0x20],
            &public_key[33..65],
        ]
        .concat();
        // CBOR {"fmt": "none", "attStmt": {}, "authData": bytes}; the data is 164 bytes.
        let head = b"\xA3\x63fmt\x64none\x67attStmt\xA0\x68authData\x58\xA4";
        let attestation = [head.as_slice(), &auth_data].concat();
        let client_data = Self::client_data("webauthn.create", options);
        let id = URL_SAFE_NO_PAD.encode(passkey.credential_id);
        let credential = json!({
            "id": id, "rawId": id, "type": "public-key",
            "response": {
                "attestationObject": URL_SAFE_NO_PAD.encode(attestation),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
            },
            "extensions": {},
        });
        (passkey, credential)
    }

    fn assertion(&self, rp_id: &str, options: &Value) -> Value {
        let client_data = Self::client_data("webauthn.get", options);
        let auth_data = Self::authenticator_data(rp_id, 0x05);
        let signed = [auth_data.as_slice(), &sha256(&client_data)].concat();
        let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        let id = URL_SAFE_NO_PAD.encode(self.credential_id);
        json!({
            "id": id, "rawId": id, "type": "public-key",
            "response": {
                "authenticatorData": URL_SAFE_NO_PAD.encode(auth_data),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "signature": URL_SAFE_NO_PAD.encode(signature.as_ref()),
                "userHandle": self.user_handle,
            },
            "extensions": {},
        })
    }
}

/// A database of its own with the two realms of the configuration and one, `undeclared`,
/// that the configuration does not know.
struct Database {
    server: PgPool,
    name: String,
    options: PgConnectOptions,
    owner: PgPool,
    passwords: [String; 2],
}

impl Database {
    async fn new() -> Self {
        let url = std::env::var("DATABASE_URL").expect("a disposable PostgreSQL 16");
        let options: PgConnectOptions = url.parse().unwrap();
        let pool = || PgPoolOptions::new().max_connections(2);
        let server = pool().connect_with(options.clone()).await.unwrap();
        let name = format!("rustsso_v14_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let create = AssertSqlSafe(format!("CREATE DATABASE {name}"));
        sqlx::query(create).execute(&server).await.unwrap();
        let options = options.database(&name);
        let owner = pool().connect_with(options.clone()).await.unwrap();
        run_migrations(&owner).await.unwrap();
        let login = async |role: DbRole| {
            let password = format!("v14pw{}", Uuid::new_v4().simple());
            provision_login_role(&owner, role, &password).await.unwrap();
            password
        };
        let passwords = [login(DbRole::App).await, login(DbRole::RealmAdmin).await];
        let database = Self {
            server,
            name,
            options,
            owner,
            passwords,
        };
        let realms = "INSERT INTO realms
                (realm_id, kind, mfa_policy, session_idle_sec, allow_self_recovery)
             VALUES ('ecosystem', 'ecosystem', 'optional_step_up', 1800, true),
                    ('undeclared', 'ecosystem', 'optional_step_up', 1800, true)";
        database.sql(realms).await;
        database
    }

    async fn sql(&self, statement: impl Into<String>) {
        let query = sqlx::query(AssertSqlSafe(statement.into()));
        query.execute(&self.owner).await.unwrap();
    }

    fn pools(&self) -> Pools {
        let role = |role: DbRole, password: &str| {
            let options = self.options.clone().username(role.name());
            // The least a deployment may give each of them.
            let most = if role == DbRole::App { 2 } else { 1 };
            let pool = PgPoolOptions::new().max_connections(most);
            pool.connect_lazy_with(options.password(password))
        };
        Pools {
            app: role(DbRole::App, &self.passwords[0]),
            realm_admin: role(DbRole::RealmAdmin, &self.passwords[1]),
        }
    }

    fn urls(&self) -> [String; 2] {
        let (host, port) = (self.options.get_host(), self.options.get_port());
        let url = |role: DbRole, password: &str| {
            let (role, name) = (role.name(), &self.name);
            format!("postgres://{role}:{password}@{host}:{port}/{name}")
        };
        [
            url(DbRole::App, &self.passwords[0]),
            url(DbRole::RealmAdmin, &self.passwords[1]),
        ]
    }

    /// What `serve` builds from this deployment with `admin` in its environment.
    async fn build(&self, secrets: &TempDir, admin: &Env) -> AppParts {
        let settings = ServeSettings {
            config_dir: config_dir(),
            secrets_dir: secrets.path().canonicalize().unwrap(),
            base_url: PUBLIC_ORIGIN.to_owned(),
            rp_id: PUBLIC_RP_ID.to_owned(),
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            recovery_cooldown_hours: 24,
        };
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let config = VerifiedConfig::load(&settings.config_dir, now).unwrap();
        let keys = ServeKeys::load(&settings.secrets_dir, &config.realms()).unwrap();
        let ports = HostPorts::default().with_admin(resolve(admin).unwrap().unwrap());
        let built = build_services_with(&settings, config, self.pools(), keys, None, ports);
        built.await.unwrap()
    }

    async fn drop(self) {
        self.owner.close().await;
        let name = &self.name;
        let drop = AssertSqlSafe(format!("DROP DATABASE {name} WITH (FORCE)"));
        sqlx::query(drop).execute(&self.server).await.unwrap();
    }
}

/// The admin listener, and the session requests to it are made in: none if both are empty.
struct Console {
    admin: Router,
    cookie: String,
    csrf: String,
}

impl Console {
    /// What `request` is answered, its session cookie if it sets one, and the body.
    async fn send(&self, request: Request<Body>) -> (u16, Option<String>, Value) {
        let path = request.uri().to_string();
        let response = self.admin.clone().oneshot(request).await.unwrap();
        assert_eq!(response.headers()["cache-control"], "no-store", "{path}");
        let status = response.status().as_u16();
        let cookie = response.headers().get("set-cookie");
        let cookie = cookie.map(|cookie| cookie.to_str().unwrap().split(';').next().unwrap());
        let cookie = cookie.map(str::to_owned);
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (
            status,
            cookie,
            serde_json::from_slice(&bytes).unwrap_or_default(),
        )
    }

    async fn get(&self, path: &str) -> (u16, Value) {
        let request = Request::get(path).header("cookie", &self.cookie);
        let (status, _, body) = self.send(request.body(Body::empty()).unwrap()).await;
        (status, body)
    }

    async fn read(&self, path: &str) -> Value {
        let (status, body) = self.get(path).await;
        assert_eq!(status, 200, "{path}: {body}");
        assert!(!body.to_string().contains(LEAK), "{path}: {body}");
        body
    }

    async fn post(&self, path: &str, body: &Value) -> (u16, Option<String>, Value) {
        let request = Request::post(path)
            .header("origin", ADMIN_ORIGIN)
            .header("cookie", &self.cookie)
            .header("x-csrf-token", &self.csrf);
        self.send(request.body(Body::from(body.to_string())).unwrap())
            .await
    }

    /// Signs in with `passkey`, whose authenticator takes the page for one of `rp_id`.
    async fn sign_in(&self, passkey: &SoftPasskey, rp_id: &str) -> (u16, Option<String>, Value) {
        let (_, _, started) = self.post("/admin/v1/session/start", &json!({})).await;
        let options = &started["options"]["publicKey"];
        assert_eq!(options["rpId"], ADMIN_RP_ID);
        let credential = passkey.assertion(rp_id, options);
        let body = json!({ "challenge_id": started["challenge_id"], "credential": credential });
        self.post("/admin/v1/session/finish", &body).await
    }
}

/// What the overview says is done, in the order of the checklist.
fn checklist(overview: &Value) -> [bool; 6] {
    let checklist = &overview["checklist"];
    assert_eq!(checklist.as_object().unwrap().len(), 6, "{overview}");
    [
        "operator_passkey_enrolled",
        "recovery_or_totp_ready",
        "application_realm_configured",
        "oidc_client_registered",
        "active_invite_exists",
        "nhi_principal_active",
    ]
    .map(|item| checklist[item].as_bool().unwrap())
}

fn counts(subjects: u32, clients: u32, nhis: u32, invites: u32, organizations: u32) -> Value {
    json!({
        "subjects": subjects, "clients": clients, "active_nhis": nhis,
        "open_invites": invites, "organizations": organizations,
    })
}

fn row(realm: &str, kind: &str, mut counts: Value) -> Value {
    counts["realm_id"] = json!(realm);
    counts["kind"] = json!(kind);
    counts
}

fn insert_subject(sub: Uuid, realm: &str) -> String {
    format!(
        "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country)
         VALUES ('{sub}', '{realm}', 'active', 'KR', 'KR')"
    )
}

/// `count` clients of `realm`, each with two redirect URIs that hold a password.
fn insert_clients(realm: &str, count: u32) -> String {
    format!(
        "INSERT INTO clients
            (client_id, realm_id, tier, audience, redirect_uris, allowed_scopes,
             pairwise_sector, auth_methods, config_sha256)
         SELECT '{realm}-' || lpad(n::text, 3, '0'), '{realm}', 'first_party',
                'api:{realm}:{LEAK}:' || n,
                ARRAY['https://u:{LEAK}@app.invalid/cb', 'https://app.invalid/{LEAK}'],
                ARRAY['openid'], '{LEAK}', ARRAY['passkey'], repeat('c', 64)
         FROM generate_series(1, {count}) n"
    )
}

/// The machine identity `id` of `realm`, which expires `lifetime` from now.
fn insert_nhi(id: Uuid, realm: &str, owner: Uuid, lifetime: &str) -> String {
    format!(
        "INSERT INTO nhi_principals
            (nhi_id, realm_id, kind, name, owner_sub, allowed_scopes, allowed_audiences,
             trust_issuer, created_at, expires_at)
         VALUES ('{id}', '{realm}', 'm2m_client', '{LEAK}-{id}', '{owner}', ARRAY['read'],
                 ARRAY['api:example'], 'https://{LEAK}.invalid', now() - interval '10 days',
                 date_trunc('second', now()) + interval '{lifetime}')"
    )
}

/// An invitation of `realm` for two uses, with what `columns` and `values` say besides.
fn insert_invite(realm: &str, expires: &str, columns: &str, values: &str) -> String {
    format!(
        "INSERT INTO realm_signup_invites (realm_id, code_hash, max_uses, expires_at {columns})
         VALUES ('{realm}', sha256(gen_random_uuid()::text::bytea), 2,
                 now() + interval '{expires}' {values})"
    )
}

#[test]
fn an_admin_relying_party_id_must_be_one_of_the_admin_origin() {
    for good in [None, Some(""), Some(ADMIN_RP_ID), Some(PUBLIC_RP_ID)] {
        assert!(resolve(&admin_env(good)).unwrap().is_some(), "{good:?}");
    }
    for bad in [
        "auth.v14.invalid",
        "other.invalid",
        "invalid",
        ADMIN_ORIGIN,
        "Console.v14.invalid",
    ] {
        let refused = resolve(&admin_env(Some(bad)));
        let named = matches!(refused, Err(ServeError::InvalidSetting(ENV_ADMIN_RP_ID, _)));
        assert!(named, "{bad}");
    }
    // By itself it asks for an admin API that lacks everything else.
    let alone = resolve(&vec![(ENV_ADMIN_RP_ID, ADMIN_RP_ID.to_owned())]);
    let missing = ServeError::MissingSetting(ENV_ADMIN_LISTEN_ADDR);
    assert_eq!(alone.unwrap_err(), missing);
}

#[test]
fn serve_refuses_an_unusable_relying_party_id_or_pool_limit_before_it_connects() {
    let secrets = secrets_dir();
    let nowhere = || "postgres://nobody@127.0.0.1:1/nowhere".to_owned();
    let base = [
        deployment(&secrets, [nowhere(), nowhere()]),
        admin_env(None),
    ]
    .concat();
    for (name, value) in [
        (ENV_ADMIN_RP_ID, "auth.v14.invalid"),
        (ENV_DB_MAX_CONNECTIONS, "1"),
        (ENV_DB_MAX_CONNECTIONS, "65"),
        (ENV_DB_MAX_CONNECTIONS, "many"),
        (ENV_REALM_ADMIN_DB_MAX_CONNECTIONS, "0"),
        (ENV_REALM_ADMIN_DB_MAX_CONNECTIONS, "17"),
    ] {
        let env = [base.clone(), vec![(name, value.to_owned())]].concat();
        let said = serve(&env).expect_err(name);
        assert!(said.contains(&format!("{name} is invalid")), "{said}");
    }
    // With usable ones it gets as far as the database.
    let said = serve(&base).expect_err("there is no database");
    assert!(said.contains("cannot connect to the database"), "{said}");
}

/// Enrols the first operator with the bootstrap token and signs in, all of it under the
/// relying party id of the admin API.
async fn first_operator(database: &Database, admin: Router) -> (Console, Uuid) {
    let mut console = Console {
        admin,
        cookie: String::new(),
        csrf: String::new(),
    };
    let request = AdminBootstrap {
        realm: "admin".to_owned(),
        home_region: "KR".to_owned(),
        declared_country: "KR".to_owned(),
    };
    let bootstrap = BootstrapService::new(database.owner.clone());
    let receipt = bootstrap.create_admin_bootstrap(&request).await.unwrap();
    let token = receipt.token.expose();
    let start = json!({ "token": token });
    let (_, _, started) = console.post("/admin/v1/bootstrap/start", &start).await;
    let options = &started["options"]["publicKey"];
    assert_eq!(options["rp"]["id"], ADMIN_RP_ID, "{started}");
    let (passkey, credential) = SoftPasskey::enrol(ADMIN_RP_ID, options);
    let finish = json!({
        "token": token, "challenge_id": started["challenge_id"], "credential": credential,
        "label": "first",
    });
    let (status, _, body) = console.post("/admin/v1/bootstrap/finish", &finish).await;
    assert_eq!(status, 200, "{body}");

    // An answer given to a page of the public relying party is none to the admin API.
    let (status, _, body) = console.sign_in(&passkey, PUBLIC_RP_ID).await;
    assert_eq!((status, error_of(&body)), (401, "authentication_failed"));
    let (status, cookie, session) = console.sign_in(&passkey, ADMIN_RP_ID).await;
    assert_eq!(status, 200, "{session}");
    console.cookie = cookie.unwrap();
    let csrf = session["csrf_token"].as_str().unwrap();
    csrf.clone_into(&mut console.csrf);
    (console, receipt.operator)
}

fn error_of(body: &Value) -> &str {
    body["error"].as_str().unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_overview_says_what_is_there_realm_by_realm() {
    let (database, secrets) = (Database::new().await, secrets_dir());
    // Without an id of its own the admin API has that of the public server.
    let shared = database.build(&secrets, &admin_env(None)).await;
    let console = Console {
        admin: shared.admin_router().unwrap(),
        cookie: String::new(),
        csrf: String::new(),
    };
    let (_, _, started) = console.post("/admin/v1/session/start", &json!({})).await;
    assert_eq!(started["options"]["publicKey"]["rpId"], PUBLIC_RP_ID);

    let parts = database
        .build(&secrets, &admin_env(Some(ADMIN_RP_ID)))
        .await;
    let admin = parts.admin_router().unwrap();
    let start = Request::post("/realms/admin/webauthn/login/start").body(Body::from("{}"));
    let public = build_app_router(parts).oneshot(start.unwrap()).await;
    let public = public.unwrap();
    assert_eq!(public.status(), StatusCode::OK);
    let public = to_bytes(public.into_body(), 1 << 20).await.unwrap();
    let public: Value = serde_json::from_slice(&public).unwrap();
    assert_eq!(public["options"]["publicKey"]["rpId"], PUBLIC_RP_ID);

    let (console, operator) = first_operator(&database, admin.clone()).await;
    let register = "/admin/v1/me/passkeys/register/start";
    let (_, _, second) = console.post(register, &json!({})).await;
    assert_eq!(second["options"]["publicKey"]["rp"]["id"], ADMIN_RP_ID);

    strangers_read_nothing(&console, admin).await;
    overview_follows_the_rows(&database, &console, operator).await;
    the_summary_is_bounded(&database, &console).await;

    // The binary takes the same settings, with pools as small as they may be.
    let mut env = deployment(&secrets, database.urls());
    env.extend(admin_env(Some(ADMIN_RP_ID)));
    env.push((ENV_DB_MAX_CONNECTIONS, "2".to_owned()));
    env.push((ENV_REALM_ADMIN_DB_MAX_CONNECTIONS, "1".to_owned()));
    serve(&env).unwrap();
    database.drop().await;
}

async fn strangers_read_nothing(console: &Console, admin: Router) {
    let mut stranger = Console {
        admin,
        cookie: String::new(),
        csrf: String::new(),
    };
    for cookie in [
        "",
        "__Host-rustsso_admin=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ] {
        cookie.clone_into(&mut stranger.cookie);
        for path in [OVERVIEW, SUMMARY, "/admin/v1/realms/undeclared/summary"] {
            let refused = (401, json!({ "error": "unauthenticated" }));
            assert_eq!(stranger.get(path).await, refused, "{path}");
        }
    }
    // `undeclared` is a realm of the database and not of the configuration.
    for realm in ["undeclared", "nowhere", "Ecosystem", "%2e%2e"] {
        let path = format!("/admin/v1/realms/{realm}/summary");
        let answer = console.get(&path).await;
        assert_eq!(answer, (404, json!({ "error": "not_found" })), "{path}");
    }
    for path in [OVERVIEW, SUMMARY] {
        let answer = console.get(&format!("{path}?realm=undeclared")).await;
        assert_eq!(answer, (400, json!({ "error": "invalid_request" })));
        let (status, ..) = console.post(path, &json!({})).await;
        assert_eq!(status, 405, "{path}");
    }
}

/// Each item of the checklist turns with the rows it is about, and with no others.
#[expect(clippy::too_many_lines, reason = "one scenario, start to finish")]
async fn overview_follows_the_rows(database: &Database, console: &Console, operator: Uuid) {
    let events = "SELECT count(*) FROM audit_events";
    let events = async || -> i64 {
        let count = sqlx::query_scalar(events).fetch_one(&database.owner);
        count.await.unwrap()
    };
    let expect = async |changed: &str, items: [bool; 6], rows: [Value; 2]| {
        let overview = console.read(OVERVIEW).await;
        assert_eq!(checklist(&overview), items, "{changed}: {overview}");
        assert_eq!(overview["realms"], json!(rows), "{changed}");
    };
    let admin = |counts| row("admin", "workforce_admin", counts);
    let eco = |counts| row("ecosystem", "ecosystem", counts);
    let before = events().await;

    // Rows of a realm that is not declared, and ones that no longer count.
    let (owner, stranger, colleague) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    database.sql(insert_subject(stranger, "undeclared")).await;
    database.sql(insert_clients("undeclared", 1)).await;
    let nhi = insert_nhi(Uuid::now_v7(), "undeclared", stranger, "30 days");
    database.sql(nhi).await;
    database
        .sql(insert_invite("undeclared", "1 day", "", ""))
        .await;
    for (expires, columns, values) in [
        ("-1 day", "", ""),
        ("1 day", ", revoked_at", ", now()"),
        ("1 day", ", use_count", ", 2"),
    ] {
        let spent = insert_invite("ecosystem", expires, columns, values);
        database.sql(spent).await;
    }
    let bootstrap = insert_invite(
        "admin",
        "1 day",
        ", allowed_email",
        ", 'bootstrap:operator'",
    );
    database.sql(bootstrap).await;
    let none = [true, false, true, false, false, false];
    let empty = || counts(0, 0, 0, 0, 0);
    let rows = [admin(counts(1, 0, 0, 0, 0)), eco(empty())];
    expect("nothing", none, rows).await;
    let overview = console.read(OVERVIEW).await;
    let whole = json!({
        "operator_realm": "admin", "admin_rp_id": ADMIN_RP_ID,
        "checklist": overview["checklist"], "realms": overview["realms"],
    });
    assert_eq!(overview, whole);

    // The ways back in are the operator's own: a colleague's do not count, nor a spent code.
    database.sql(insert_subject(colleague, "admin")).await;
    let code = |sub: Uuid, used: &str| {
        format!(
            "INSERT INTO recovery_codes (code_id, realm_id, sub, code_hash, used_at)
             VALUES (gen_random_uuid(), 'admin', '{sub}', '{LEAK}{used}', {used})"
        )
    };
    database.sql(code(colleague, "NULL")).await;
    database.sql(code(operator, "now()")).await;
    let rows = || [admin(counts(2, 0, 0, 0, 0)), eco(empty())];
    expect("others' codes", none, rows()).await;
    database.sql(code(operator, "NULL")).await;
    let mut items = none;
    items[1] = true;
    expect("a recovery code", items, rows()).await;
    database.sql("DELETE FROM recovery_codes").await;
    let totp = format!(
        "INSERT INTO totp_enrollments
            (id, realm_id, subject_id, status, secret_ciphertext, secret_nonce, key_id, issuer,
             account_label)
         VALUES (gen_random_uuid(), 'admin', '{operator}', 'pending', repeat('x', 36)::bytea,
                 repeat('x', 12)::bytea, 'key', 'v14', 'op')"
    );
    database.sql(totp).await;
    expect("a pending TOTP", none, rows()).await;
    let confirm = "UPDATE totp_enrollments
                   SET status = 'active', confirmed_at = now(), last_used_step = 1";
    database.sql(confirm).await;
    expect("a TOTP", items, rows()).await;

    // Each of the rest, in the realm it is in.
    database.sql(insert_subject(owner, "ecosystem")).await;
    database.sql(insert_clients("ecosystem", 1)).await;
    items[3] = true;
    let rows = |eco_counts| [admin(counts(2, 0, 0, 0, 0)), eco(eco_counts)];
    expect("a client", items, rows(counts(1, 1, 0, 0, 0))).await;
    database
        .sql(insert_invite("ecosystem", "1 day", ", use_count", ", 1"))
        .await;
    items[4] = true;
    expect("an invitation", items, rows(counts(1, 1, 0, 1, 0))).await;
    let [live, revoked, expired] = [1, 2, 3].map(Uuid::from_u128);
    for (id, lifetime) in [(revoked, "30 days"), (expired, "-1 day")] {
        let nhi = insert_nhi(id, "ecosystem", owner, lifetime);
        database.sql(nhi).await;
    }
    let revoke = format!("UPDATE nhi_principals SET revoked_at = now() WHERE nhi_id = '{revoked}'");
    database.sql(revoke).await;
    expect("dead identities", items, rows(counts(1, 1, 0, 1, 0))).await;
    database
        .sql(insert_nhi(live, "ecosystem", owner, "30 days"))
        .await;
    items[5] = true;
    expect("an identity", items, rows(counts(1, 1, 1, 1, 0))).await;
    let organization = "INSERT INTO organizations (realm_id, slug, display_name)
                        VALUES ('ecosystem', 'acme', 'v14-leak')";
    database.sql(organization).await;
    let deleted = format!(
        "UPDATE subjects SET status = 'deleted', deleted_at = now() WHERE sub = '{colleague}'"
    );
    database.sql(deleted).await;
    let full = counts(1, 1, 1, 1, 1);
    let rows = [admin(counts(1, 0, 0, 0, 0)), eco(full.clone())];
    expect("everything", items, rows.clone()).await;
    // Whoever is signed in keeps the session when its passkey goes.
    database.sql("DELETE FROM webauthn_credentials").await;
    items[0] = false;
    expect("no passkey", items, rows).await;

    let summary = console.read(SUMMARY).await;
    let nhi = |id: Uuid, revoked: bool, expires_at: &Value| {
        json!({
            "nhi_id": id, "kind": "m2m_client", "owner_subject": owner,
            "audiences": ["api:example"], "scopes": ["read"], "expires_at": expires_at,
            "revoked": revoked,
        })
    };
    let end_of = |at: usize| {
        let end = &summary["nhis"][at]["expires_at"];
        let text = end.as_str().unwrap();
        assert!(text.ends_with('Z') && text.len() == 20, "{text}");
        end
    };
    let expected = json!({
        "realm_id": "ecosystem", "kind": "ecosystem", "counts": full,
        "clients": [{
            "client_id": "ecosystem-001", "tier": "first_party", "allowed_scopes": ["openid"],
            "redirect_uri_count": 2,
        }],
        "nhis": [
            nhi(live, false, end_of(0)),
            nhi(revoked, true, end_of(1)),
            nhi(expired, false, end_of(2)),
        ],
    });
    assert_eq!(summary, expected);
    let own = console.read("/admin/v1/realms/admin/summary").await;
    let expected = json!({
        "realm_id": "admin", "kind": "workforce_admin", "counts": counts(1, 0, 0, 0, 0),
        "clients": [], "nhis": [],
    });
    assert_eq!(own, expected);
    assert_eq!(events().await, before, "reading leaves nothing behind");
}

/// The lists end at a hundred, in order; the counts do not.
async fn the_summary_is_bounded(database: &Database, console: &Console) {
    database.sql("DELETE FROM clients").await;
    database.sql(insert_clients("ecosystem", 105)).await;
    let copies = "INSERT INTO nhi_principals
            (nhi_id, realm_id, kind, name, owner_sub, allowed_scopes, allowed_audiences,
             created_at, expires_at)
         SELECT gen_random_uuid(), realm_id, kind, name || n, owner_sub, allowed_scopes,
                allowed_audiences, created_at, expires_at
         FROM nhi_principals, generate_series(1, 105) n
         WHERE realm_id = 'ecosystem' AND revoked_at IS NULL AND expires_at > now()";
    database.sql(copies).await;
    let summary = console.read(SUMMARY).await;
    assert_eq!(summary["counts"], counts(1, 105, 106, 1, 1));
    for (list, id) in [("clients", "client_id"), ("nhis", "nhi_id")] {
        let rows = summary[list].as_array().unwrap().iter();
        let ids: Vec<&str> = rows.map(|row| row[id].as_str().unwrap()).collect();
        assert_eq!(ids.len(), 100, "{list}");
        assert!(ids.is_sorted(), "{list}");
    }
    assert_eq!(summary["clients"][99]["client_id"], "ecosystem-100");
}
