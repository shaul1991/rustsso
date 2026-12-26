//! C0: the private admin API. Off unless asked for, on a listener of its own, and open only
//! to an operator who signs in with a passkey and user verification, judged again in the
//! database on every request.
//!
//! The routers are the ones `serve` builds, on the PostgreSQL 16 named by `DATABASE_URL` as
//! a role that owns the schema and may create roles; one test runs the binary itself.
#![cfg(unix)]

use std::fs;
use std::io::{BufRead as _, BufReader};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::Path as RoutePath;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sso_cli::serve::admin::{
    AdminError, AdminPrincipal, COOKIE_NAME, ENV_ADMIN_COOKIE_SECRET, ENV_ADMIN_DEV_LOOPBACK,
    ENV_ADMIN_LISTEN_ADDR, ENV_ADMIN_RP_ORIGIN,
};
use sso_cli::serve::{
    AdminSettings, HostPorts, Pools, ServeError, ServeKeys, ServeSettings, VerifiedConfig,
    build_admin_router, build_app_router, build_services_with,
};
use sso_crypto::hash::sha256;
use sso_crypto::{SecretBytes, SigningAlgorithm, SigningKey};
use sso_storage::{DbRole, provision_login_role, run_migrations};
use sso_webauthn::{EnrollmentAuthority, ReEnrollmentKey, WebAuthnConfig, WebAuthnService};
use tempfile::TempDir;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::OnceCell;
use tower::ServiceExt as _;
use uuid::Uuid;

const RP_ID: &str = "c0.invalid";
const PUBLIC_ORIGIN: &str = "https://auth.c0.invalid";
const ADMIN_ORIGIN: &str = "https://admin.c0.invalid";
const USER_PRESENT: u8 = 0x01;
const UV: u8 = USER_PRESENT | 0x04;

/// The passwords of the two login roles, set once.
static LOGINS: OnceCell<[String; 2]> = OnceCell::const_new();

fn secret() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// What a deployment sets to ask for the admin API on `origin`.
fn admin_env(origin: &str) -> Vec<(&'static str, String)> {
    vec![
        (ENV_ADMIN_LISTEN_ADDR, "127.0.0.1:0".to_owned()),
        (ENV_ADMIN_RP_ORIGIN, origin.to_owned()),
        (ENV_ADMIN_COOKIE_SECRET, secret()),
    ]
}

fn resolve(env: &[(&'static str, String)]) -> Result<Option<AdminSettings>, ServeError> {
    AdminSettings::resolve(|name| {
        let set = env.iter().find(|(other, _)| *other == name);
        set.map(|(_, value)| value.clone())
    })
}

/// `env` with `name` set to `value`, or unset.
fn with(
    mut env: Vec<(&'static str, String)>,
    name: &'static str,
    value: Option<&str>,
) -> Vec<(&'static str, String)> {
    env.retain(|(other, _)| *other != name);
    env.extend(value.map(|value| (name, value.to_owned())));
    env
}

/// A secrets directory with the keys of both realms of `examples/config`.
fn secrets_dir() -> TempDir {
    let secrets = tempfile::tempdir().unwrap();
    let write = |path: PathBuf, content: &[u8]| {
        fs::write(&path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    };
    for realm in ["admin", "ecosystem"] {
        let keys = secrets.path().join("realms").join(realm);
        fs::create_dir_all(&keys).unwrap();
        let signing = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        write(keys.join("signing.pk8"), signing.expose_pkcs8_der());
        write(keys.join("mac.key"), secret().as_bytes());
    }
    write(
        secrets.path().join("re-enrollment.key"),
        secret().as_bytes(),
    );
    write(
        secrets.path().join("subject-digest.key"),
        secret().as_bytes(),
    );
    secrets
}

fn config_dir() -> PathBuf {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config");
    examples.canonicalize().unwrap()
}

/// A software authenticator: a P-256 key that answers ceremonies with the flags and the
/// origin it is told to report.
struct SoftPasskey {
    key: EcdsaKeyPair,
    credential_id: [u8; 32],
    user_handle: Value,
}

impl SoftPasskey {
    fn id(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.credential_id)
    }

    fn client_data(kind: &str, options: &Value, origin: &str) -> Vec<u8> {
        let data = json!({
            "type": kind, "challenge": options["challenge"], "origin": origin,
            "crossOrigin": false,
        });
        data.to_string().into_bytes()
    }

    fn authenticator_data(flags: u8) -> Vec<u8> {
        let mut data = sha256(RP_ID.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&0_u32.to_be_bytes());
        data
    }

    /// A new authenticator and its credential for creation `options`, "none" attestation.
    fn enrol(options: &Value) -> (Self, Value) {
        let passkey = Self {
            key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap(),
            credential_id: sha256(Uuid::new_v4().as_bytes()),
            user_handle: options["user"]["id"].clone(),
        };
        let public_key = passkey.key.public_key().as_ref(); // 0x04 || x || y
        let mut auth_data = Self::authenticator_data(UV | 0x40);
        auth_data.extend_from_slice(&[0_u8; 16]); // AAGUID
        auth_data.extend_from_slice(&32_u16.to_be_bytes());
        auth_data.extend_from_slice(&passkey.credential_id);
        auth_data.extend_from_slice(&[0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
        auth_data.extend_from_slice(&public_key[1..33]);
        auth_data.extend_from_slice(&[0x22, 0x58, 0x20]);
        auth_data.extend_from_slice(&public_key[33..65]);
        // CBOR {"fmt": "none", "attStmt": {}, "authData": bytes}; the data is 164 bytes.
        let mut attestation = vec![0xA3, 0x63];
        attestation.extend_from_slice(b"fmt\x64none\x67attStmt\xA0\x68authData\x58\xA4");
        attestation.extend_from_slice(&auth_data);
        let client_data = Self::client_data("webauthn.create", options, PUBLIC_ORIGIN);
        let credential = json!({
            "id": passkey.id(), "rawId": passkey.id(), "type": "public-key",
            "response": {
                "attestationObject": URL_SAFE_NO_PAD.encode(attestation),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
            },
            "extensions": {},
        });
        (passkey, credential)
    }

    /// The credential for request `options`, as a browser on `origin` would return it.
    fn assertion(&self, options: &Value, flags: u8, origin: &str) -> Value {
        let client_data = Self::client_data("webauthn.get", options, origin);
        let auth_data = Self::authenticator_data(flags);
        let signed = [auth_data.as_slice(), &sha256(&client_data)].concat();
        let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        json!({
            "id": self.id(), "rawId": self.id(), "type": "public-key",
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

/// A subject with an enrolled passkey.
struct Operator {
    sub: Uuid,
    passkey: SoftPasskey,
}

/// A signed-in operator: the `Cookie` header of its session, and its CSRF token.
struct Session {
    cookie: String,
    csrf: String,
}

type Answer = (StatusCode, HeaderMap, Value);

async fn call(
    router: &Router,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: String,
) -> Answer {
    let mut request = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request.header("content-type", "application/json");
    let response = router
        .clone()
        .oneshot(request.body(Body::from(body)).unwrap());
    let response = response.await.unwrap();
    let (status, headers) = (response.status(), response.headers().clone());
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Routes as the later slices will mount them: behind the session, asking the principal.
fn resources() -> Router {
    let in_realm = |principal: AdminPrincipal, RoutePath(realm): RoutePath<String>| async move {
        principal.require_realm(&realm).map(|()| "ok")
    };
    let sensitive = |principal: AdminPrincipal, _body: Bytes| async move {
        principal.require("admin:clients:write")?;
        if principal.fresh_uv_within(time::Duration::minutes(5)) {
            Ok("ok")
        } else {
            Err(AdminError::StepUpRequired)
        }
    };
    Router::new()
        .route("/admin/v1/realms/{realm}/probe", get(in_realm))
        .route("/admin/v1/probe", post(sensitive))
}

/// The server as `serve` assembles it, with the admin API asked for.
struct Console {
    owner: PgPool,
    options: PgConnectOptions,
    passwords: [String; 2],
    pools: Pools,
    admin: Router,
    public: Router,
    /// The public sign-in service, which is where an operator enrols its passkey.
    passkeys: WebAuthnService,
    secrets: TempDir,
}

impl Console {
    async fn new() -> Self {
        let url = std::env::var("DATABASE_URL").expect("C0 needs a disposable PostgreSQL 16");
        let options: PgConnectOptions = url.parse().unwrap();
        let pool = || PgPoolOptions::new().max_connections(4);
        let owner = pool().connect_with(options.clone()).await.unwrap();
        let logins = LOGINS.get_or_init(|| async {
            run_migrations(&owner).await.unwrap();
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
                let password = format!("c0pw{}", Uuid::new_v4().simple());
                provision_login_role(&owner, role, &password).await.unwrap();
                password
            };
            [login(DbRole::App).await, login(DbRole::RealmAdmin).await]
        });
        let passwords = logins.await.clone();
        let role = |role: DbRole, password: &str| {
            let options = options.clone().username(role.name()).password(password);
            pool().connect_lazy_with(options)
        };
        let pools = Pools {
            app: role(DbRole::App, &passwords[0]),
            realm_admin: role(DbRole::RealmAdmin, &passwords[1]),
        };
        let secrets = secrets_dir();
        let key = ReEnrollmentKey::new(&SecretBytes::new(secret().into_bytes())).unwrap();
        let rp = WebAuthnConfig {
            rp_id: RP_ID.into(),
            rp_origin: PUBLIC_ORIGIN.into(),
            rp_name: "c0".into(),
        };
        let passkeys = WebAuthnService::new(pools.app.clone(), &rp, key).unwrap();
        let mut console = Self {
            owner,
            options,
            passwords,
            pools,
            admin: Router::new(),
            public: Router::new(),
            passkeys,
            secrets,
        };
        let parts = console
            .build(Some(admin_env(ADMIN_ORIGIN)), 8080)
            .await
            .unwrap();
        let admin = parts.admin.clone().expect("the admin API was asked for");
        assert_eq!(admin.realm(), "admin");
        console.admin = build_admin_router(admin, resources());
        console.public = build_app_router(parts);
        console
    }

    /// What `serve` builds from this deployment with `admin` in its environment.
    async fn build(
        &self,
        admin: Option<Vec<(&'static str, String)>>,
        public_port: u16,
    ) -> Result<sso_cli::serve::AppParts, ServeError> {
        let settings = ServeSettings {
            config_dir: config_dir(),
            secrets_dir: self.secrets.path().canonicalize().unwrap(),
            base_url: PUBLIC_ORIGIN.to_owned(),
            rp_id: RP_ID.to_owned(),
            listen_addr: SocketAddr::from(([127, 0, 0, 1], public_port)),
            recovery_cooldown_hours: 24,
        };
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let config = VerifiedConfig::load(&settings.config_dir, now).unwrap();
        let keys = ServeKeys::load(&settings.secrets_dir, &config.realms()).unwrap();
        let ports = match admin {
            Some(env) => HostPorts::default().with_admin(resolve(&env).unwrap().unwrap()),
            None => HostPorts::default(),
        };
        build_services_with(&settings, config, self.pools.clone(), keys, None, ports).await
    }

    async fn sql(&self, statement: &'static str, sub: Uuid) -> u64 {
        let done = sqlx::query(statement).bind(sub).execute(&self.owner).await;
        done.unwrap().rows_affected()
    }

    /// An active subject of `realm` with a passkey and, if `permissions` are given, a live
    /// membership of an active tenant of that realm granting them.
    async fn operator(&self, realm: &str, permissions: &[&str]) -> Operator {
        let (sub, tenant) = (Uuid::now_v7(), Uuid::now_v7());
        sqlx::query(
            "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country, locale)
             VALUES ($1, $2, 'active', 'KR', 'KR', 'ko-KR')",
        )
        .bind(sub)
        .bind(realm)
        .execute(&self.owner)
        .await
        .unwrap();
        if !permissions.is_empty() {
            sqlx::query(
                "WITH unit AS (
                    INSERT INTO tenants (tenant_id, realm_id, kind, home_region, status)
                    VALUES ($1, $2, 'internal_unit', 'KR', 'active'))
                 INSERT INTO tenant_memberships
                    (membership_id, realm_id, tenant_id, sub, app_id, role_key, permissions,
                     granted_by_sub)
                 VALUES ($1, $2, $1, $3, 'console', 'operator', $4, $3)",
            )
            .bind(tenant)
            .bind(realm)
            .bind(sub)
            .bind(
                permissions
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
            )
            .execute(&self.owner)
            .await
            .unwrap();
        }
        let authority = EnrollmentAuthority::Session { session_version: 1 };
        let started = self
            .passkeys
            .start_registration(realm, sub, &authority, "op", "Op");
        let started = started.await.unwrap();
        let (passkey, credential) = SoftPasskey::enrol(&started.options["publicKey"]);
        let credential = serde_json::from_value(credential).unwrap();
        let id = started.challenge_id;
        let finished =
            self.passkeys
                .finish_registration(realm, sub, &authority, id, &credential, "key");
        finished.await.unwrap();
        Operator { sub, passkey }
    }

    /// A request to the admin listener. Whatever it answers may not be stored.
    async fn admin(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: String,
    ) -> Answer {
        let answer = call(&self.admin, method, path, headers, body).await;
        assert_eq!(answer.1["cache-control"], "no-store", "{path}");
        answer
    }

    async fn post(&self, path: &str, body: &Value) -> Answer {
        let from_console = [("origin", ADMIN_ORIGIN)];
        self.admin(Method::POST, path, &from_console, body.to_string())
            .await
    }

    /// A challenge of the admin sign-in: its id and its request options.
    async fn challenge(&self) -> (Value, Value) {
        let (status, _, started) = self.post("/admin/v1/session/start", &json!({})).await;
        assert_eq!(status, StatusCode::OK, "{started}");
        let options = &started["options"]["publicKey"];
        assert_eq!(options["userVerification"], "required");
        assert_eq!(options["rpId"], RP_ID);
        (started["challenge_id"].clone(), options.clone())
    }

    /// A whole admin sign-in of `passkey`, reporting `flags` from `origin`.
    async fn sign_in_as(&self, passkey: &SoftPasskey, flags: u8, origin: &str) -> Answer {
        let (challenge_id, options) = self.challenge().await;
        let credential = passkey.assertion(&options, flags, origin);
        let body = json!({ "challenge_id": challenge_id, "credential": credential });
        self.post("/admin/v1/session/finish", &body).await
    }

    async fn sign_in(&self, operator: &Operator) -> Session {
        let (status, headers, summary) = self.sign_in_as(&operator.passkey, UV, ADMIN_ORIGIN).await;
        assert_eq!(status, StatusCode::OK, "{summary}");
        let cookie = headers["set-cookie"].to_str().unwrap();
        Session {
            cookie: cookie.split(';').next().unwrap().to_owned(),
            csrf: summary["csrf_token"].as_str().unwrap().to_owned(),
        }
    }

    async fn whoami(&self, session: &Session) -> (StatusCode, Value) {
        let cookie = [("cookie", session.cookie.as_str())];
        let answer = self.admin(Method::GET, "/admin/v1/session", &cookie, String::new());
        let (status, _, body) = answer.await;
        (status, body)
    }

    /// A mutating request of `session` with `headers` besides its cookie: status and error.
    async fn mutate(
        &self,
        session: &Session,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (u16, Value) {
        let headers = [&[("cookie", session.cookie.as_str())], headers].concat();
        let (status, _, body) = self.admin(Method::POST, path, &headers, "{}".into()).await;
        (status.as_u16(), body["error"].clone())
    }

    async fn sessions_of(&self, sub: Uuid) -> i64 {
        let count = sqlx::query_scalar("SELECT count(*) FROM admin_sessions WHERE sub = $1");
        count.bind(sub).fetch_one(&self.owner).await.unwrap()
    }
}

#[track_caller]
fn assert_refused(answer: &Answer, status: StatusCode, error: &str, what: &str) {
    assert_eq!(
        (answer.0, answer.2["error"].as_str()),
        (status, Some(error)),
        "{what}"
    );
    assert!(
        !answer.1.contains_key("set-cookie"),
        "{what}: a cookie was set"
    );
}

#[test]
fn the_admin_settings_are_all_or_nothing() {
    assert!(resolve(&[]).unwrap().is_none(), "nothing set: off");
    let blank = admin_env(ADMIN_ORIGIN)
        .into_iter()
        .map(|(name, _)| (name, String::new()));
    assert!(
        resolve(&blank.collect::<Vec<_>>()).unwrap().is_none(),
        "all empty: off"
    );
    let full = || admin_env(ADMIN_ORIGIN);
    assert!(resolve(&full()).unwrap().is_some());
    let dev = with(
        with(full(), ENV_ADMIN_RP_ORIGIN, Some("http://localhost:5173")),
        ENV_ADMIN_DEV_LOOPBACK,
        Some("true"),
    );
    assert!(
        resolve(&dev).unwrap().is_some(),
        "loopback http, asked for explicitly"
    );

    for name in [
        ENV_ADMIN_LISTEN_ADDR,
        ENV_ADMIN_RP_ORIGIN,
        ENV_ADMIN_COOKIE_SECRET,
    ] {
        for unset in [None, Some("")] {
            let err = resolve(&with(full(), name, unset)).unwrap_err();
            assert_eq!(err, ServeError::MissingSetting(name), "{unset:?}");
        }
    }
    // The loopback switch is for a loopback origin, and is not left on beside a real one.
    let left_on = resolve(&with(full(), ENV_ADMIN_DEV_LOOPBACK, Some("true")));
    assert!(matches!(
        left_on,
        Err(ServeError::InvalidSetting(ENV_ADMIN_RP_ORIGIN, _))
    ));
    let lone = [(ENV_ADMIN_DEV_LOOPBACK, "true".to_owned())];
    assert!(matches!(resolve(&lone), Err(ServeError::MissingSetting(_))));
    for (name, value) in [
        (ENV_ADMIN_LISTEN_ADDR, "localhost"),
        (ENV_ADMIN_LISTEN_ADDR, "127.0.0.1"),
        (ENV_ADMIN_RP_ORIGIN, "http://admin.c0.invalid"),
        (ENV_ADMIN_RP_ORIGIN, "http://localhost:5173"),
        (ENV_ADMIN_RP_ORIGIN, "https://admin.c0.invalid/"),
        (ENV_ADMIN_RP_ORIGIN, "https://Admin.c0.invalid"),
        (ENV_ADMIN_RP_ORIGIN, "admin.c0.invalid"),
        (ENV_ADMIN_COOKIE_SECRET, "0123456789abcdef0123456789abcde"),
        (
            ENV_ADMIN_COOKIE_SECRET,
            "changemechangemechangemechangemechangeme",
        ),
        (
            ENV_ADMIN_COOKIE_SECRET,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        (ENV_ADMIN_DEV_LOOPBACK, "1"),
    ] {
        let err = resolve(&with(full(), name, Some(value))).unwrap_err();
        assert!(
            matches!(err, ServeError::InvalidSetting(named, _) if named == name),
            "{value}: {err}"
        );
        assert!(!err.to_string().contains(value) || name != ENV_ADMIN_COOKIE_SECRET);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_admin_api_is_off_by_default_and_never_on_the_public_router() {
    let console = Console::new().await;
    let off = console.build(None, 8080).await.unwrap();
    assert!(off.admin.is_none(), "nobody asked for the admin API");
    for public in [build_app_router(off), console.public.clone()] {
        for (method, path) in [
            (Method::GET, "/admin/v1/session"),
            (Method::POST, "/admin/v1/session/start"),
            (Method::POST, "/admin/v1/session/finish"),
            (Method::POST, "/admin/v1/session/logout"),
        ] {
            let origin = [("origin", ADMIN_ORIGIN)];
            let (status, ..) = call(&public, method, path, &origin, "{}".into()).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        }
    }
    // And the admin listener serves nothing of the public server.
    let (status, _, body) = console
        .admin(Method::GET, "/admin/v1/session", &[], String::new())
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("unauthenticated"))
    );
    for path in [
        "/healthz",
        "/metrics",
        "/realms/admin/.well-known/openid-configuration",
    ] {
        let (status, ..) = console.admin(Method::GET, path, &[], String::new()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }

    // An origin no enrolled passkey could sign in at, and the public listener's port.
    let foreign = console
        .build(Some(admin_env("https://admin.other.invalid")), 8080)
        .await;
    assert!(matches!(
        foreign,
        Err(ServeError::InvalidSetting(ENV_ADMIN_RP_ORIGIN, _))
    ));
    let same_port = with(
        admin_env(ADMIN_ORIGIN),
        ENV_ADMIN_LISTEN_ADDR,
        Some("0.0.0.0:8080"),
    );
    let same_port = console.build(Some(same_port), 8080).await;
    assert!(matches!(
        same_port,
        Err(ServeError::InvalidSetting(ENV_ADMIN_LISTEN_ADDR, _))
    ));
}

/// A running `rustsso serve`: where it says it listens. Killed when dropped.
struct Served {
    child: Child,
    public: SocketAddr,
    admin: Option<SocketAddr>,
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Runs `rustsso serve` with `env` and nothing else until it listens or exits.
///
/// # Errors
///
/// Everything it printed, if it exited without listening; it must have exited with 1.
fn serve(env: &[(&'static str, String)]) -> Result<Served, String> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rustsso"));
    command
        .args(["serve", "--listen", "127.0.0.1:0"])
        .env_clear();
    command.envs(env.iter().map(|(name, value)| (name, value)));
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let stderr = BufReader::new(child.stderr.take().unwrap());
    let (mut log, mut admin) = (String::new(), None);
    for line in stderr.lines().map_while(Result::ok) {
        let addr = line
            .split_whitespace()
            .find_map(|field| field.strip_prefix("addr=")?.parse().ok());
        if line.contains("rustsso admin is serving") {
            admin = addr;
        } else if line.contains("rustsso is serving") {
            let public = addr.expect("serve says where it listens");
            return Ok(Served {
                child,
                public,
                admin,
            });
        }
        log.push_str(&line);
    }
    assert_eq!(child.wait().unwrap().code(), Some(1), "{log}");
    Err(log)
}

/// The status of `GET path` on `addr`, over a connection of its own, and its headers.
async fn get_from(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nhost: c0.invalid\r\nconnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    let head = response.split("\r\n\r\n").next().unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, head.to_ascii_lowercase())
}

/// The environment of a deployment on `console`'s database that asks for nothing.
fn deployment(console: &Console) -> Vec<(&'static str, String)> {
    let (host, port) = (console.options.get_host(), console.options.get_port());
    let database = console.options.get_database().unwrap();
    let url = |role: DbRole, password: &str| {
        let role = role.name();
        format!("postgres://{role}:{password}@{host}:{port}/{database}")
    };
    let [app, admin] = &console.passwords;
    let dir = |path: PathBuf| path.canonicalize().unwrap().to_str().unwrap().to_owned();
    vec![
        ("DATABASE_URL", url(DbRole::App, app)),
        (
            "RUSTSSO_REALM_ADMIN_DATABASE_URL",
            url(DbRole::RealmAdmin, admin),
        ),
        ("RUSTSSO_CONFIG_DIR", dir(config_dir())),
        (
            "RUSTSSO_SECRETS_DIR",
            dir(console.secrets.path().to_owned()),
        ),
        ("RUSTSSO_BASE_URL", PUBLIC_ORIGIN.to_owned()),
        ("RUSTSSO_RP_ID", RP_ID.to_owned()),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_binds_the_admin_listener_only_when_it_is_fully_configured() {
    const WEAK: &str = "c0weak-c0weak-c0weak-c0weak-c0weak-";
    let console = Console::new().await;
    let base = deployment(&console);
    let asked = [base.clone(), admin_env(ADMIN_ORIGIN)].concat();

    // Nothing asked for: one listener, without the admin API.
    let off = serve(&base).unwrap();
    assert_eq!(off.admin, None);
    assert_eq!(get_from(off.public, "/admin/v1/session").await.0, 404);
    drop(off);

    // Asked for by halves, or with something unusable: no listener at all.
    for (name, value, reason) in [
        (ENV_ADMIN_RP_ORIGIN, None, "_RP_ORIGIN is not set"),
        (ENV_ADMIN_COOKIE_SECRET, None, "_COOKIE_SECRET is not set"),
        (ENV_ADMIN_LISTEN_ADDR, None, "_LISTEN_ADDR is not set"),
        (
            ENV_ADMIN_LISTEN_ADDR,
            Some("nowhere"),
            "_LISTEN_ADDR is invalid",
        ),
        (
            ENV_ADMIN_RP_ORIGIN,
            Some("http://admin.c0.invalid"),
            "_RP_ORIGIN is invalid",
        ),
        (
            ENV_ADMIN_RP_ORIGIN,
            Some("https://admin.other.invalid"),
            "relying party id",
        ),
        (
            ENV_ADMIN_COOKIE_SECRET,
            Some(WEAK),
            "_COOKIE_SECRET is invalid",
        ),
    ] {
        let Err(said) = serve(&with(asked.clone(), name, value)) else {
            panic!("serve started with {name}={value:?}")
        };
        assert!(
            said.contains("serve refused to start") && said.contains(reason),
            "{said}"
        );
        assert!(
            !said.contains("c0weak") && !said.contains("postgres://"),
            "{said}"
        );
    }

    // Asked for in full: two listeners, and `/admin/v1/*` on the private one only.
    let on = serve(&asked).unwrap();
    let admin = on.admin.expect("serve says where the admin API listens");
    assert_ne!(admin.port(), on.public.port());
    assert_eq!(get_from(on.public, "/admin/v1/session").await.0, 404);
    assert_eq!(get_from(on.public, "/healthz").await.0, 200);
    let (status, head) = get_from(admin, "/admin/v1/session").await;
    assert!(
        status == 401 && head.contains("cache-control: no-store"),
        "{head}"
    );
    assert_eq!(get_from(admin, "/healthz").await.0, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_operator_signs_in_with_a_passkey_and_user_verification() {
    let console = Console::new().await;
    let operator = console
        .operator("admin", &["admin:clients:read", "commerce:read"])
        .await;
    let before = OffsetDateTime::now_utc().unix_timestamp();
    let (status, headers, summary) = console
        .sign_in_as(&operator.passkey, UV, ADMIN_ORIGIN)
        .await;
    assert_eq!(status, StatusCode::OK, "{summary}");

    let cookie = headers["set-cookie"].to_str().unwrap();
    let (pair, attributes) = cookie.split_once("; ").unwrap();
    let token = pair
        .strip_prefix(&format!("{COOKIE_NAME}="))
        .expect("a __Host- cookie");
    assert_eq!(token.len(), 43, "32 random bytes");
    assert_eq!(
        attributes,
        "Path=/; HttpOnly; SameSite=Strict; Max-Age=28800; Secure"
    );

    let csrf = summary["csrf_token"].as_str().unwrap();
    assert!(csrf.len() == 43 && csrf != token);
    assert_eq!(summary["sub"], json!(operator.sub));
    assert_eq!(summary["realm"], "admin");
    assert_eq!(
        summary["permissions"],
        json!(["admin:clients:read", "commerce:read"])
    );
    let at = |field: &str| summary[field].as_i64().unwrap();
    assert!((before..=before + 60).contains(&at("auth_time")));
    assert_eq!(at("uv_verified_at"), at("auth_time"));
    assert!((before + 28_800..=before + 28_860).contains(&at("expires_at")));

    let session = Session {
        cookie: pair.to_owned(),
        csrf: csrf.to_owned(),
    };
    assert_eq!(
        console.whoami(&session).await,
        (StatusCode::OK, summary.clone())
    );
    let other = console.sign_in(&operator).await;
    assert!(
        other.cookie != session.cookie && other.csrf != session.csrf,
        "per session"
    );

    // The database holds the digest of the token and nothing the token can be read from.
    let stored = "SELECT count(*) FILTER (WHERE token_sha256 = $2),
                         count(*) FILTER (WHERE a::text LIKE '%' || $3 || '%')
                  FROM admin_sessions a WHERE sub = $1";
    let stored = sqlx::query_as(stored)
        .bind(operator.sub)
        .bind(sha256(token.as_bytes()).to_vec());
    let found: (i64, i64) = stored.bind(token).fetch_one(&console.owner).await.unwrap();
    assert_eq!(found, (1, 0));
    // And the public request-handling role cannot read a session at all.
    let peek = sqlx::query("SELECT 1 FROM admin_sessions")
        .fetch_all(&console.pools.app)
        .await;
    assert!(peek.unwrap_err().to_string().contains("permission denied"));
    let audited = "SELECT count(*) FROM audit_events WHERE subject_sub = $1
                   AND event_type = 'admin.session.start' AND outcome = 'allow'";
    let audited: i64 = sqlx::query_scalar(audited)
        .bind(operator.sub)
        .fetch_one(&console.owner)
        .await
        .unwrap();
    assert_eq!(audited, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_is_judged_in_the_database_on_every_request() {
    let console = Console::new().await;
    for (change, status, error) in [
        (
            "UPDATE subjects SET session_version = session_version + 1 WHERE sub = $1",
            401,
            "unauthenticated",
        ),
        (
            "UPDATE subjects SET status = 'suspended' WHERE sub = $1",
            401,
            "unauthenticated",
        ),
        (
            "UPDATE admin_sessions SET revoked_at = now() WHERE sub = $1",
            401,
            "unauthenticated",
        ),
        (
            "UPDATE admin_sessions SET created_at = now() - interval '9 hours',
                 expires_at = now() - interval '1 second' WHERE sub = $1",
            401,
            "unauthenticated",
        ),
        (
            "UPDATE tenant_memberships SET revoked_at = now() WHERE sub = $1",
            403,
            "forbidden",
        ),
        (
            "UPDATE tenant_memberships SET permissions = '{commerce:read}' WHERE sub = $1",
            403,
            "forbidden",
        ),
        (
            "UPDATE tenants SET status = 'suspended' WHERE tenant_id IN
                 (SELECT tenant_id FROM tenant_memberships WHERE sub = $1)",
            403,
            "forbidden",
        ),
    ] {
        let operator = console.operator("admin", &["admin:*"]).await;
        let session = console.sign_in(&operator).await;
        assert_eq!(console.whoami(&session).await.0, StatusCode::OK, "{change}");
        assert_eq!(console.sql(change, operator.sub).await, 1, "{change}");
        let (now, body) = console.whoami(&session).await;
        assert_eq!(
            (now.as_u16(), body["error"].as_str()),
            (status, Some(error)),
            "{change}"
        );
        // Nor does it mutate anything, with everything else a mutation needs.
        let headers = [
            ("origin", ADMIN_ORIGIN),
            ("x-csrf-token", session.csrf.as_str()),
        ];
        let refused = console.mutate(&session, "/admin/v1/probe", &headers).await;
        assert_eq!(refused, (status, json!(error)), "{change}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_but_a_verified_assertion_signs_in() {
    let console = Console::new().await;
    let operator = console.operator("admin", &["admin:*"]).await;
    let finish = async |body: Value| console.post("/admin/v1/session/finish", &body).await;
    let unauthorized = StatusCode::UNAUTHORIZED;

    // The outcome of a sign-in, as the public endpoint answers it, is not a sign-in.
    let (challenge_id, options) = console.challenge().await;
    let outcome =
        json!({ "sub": operator.sub, "amr": ["hwk", "uv"], "acr": "phr", "auth_time": 1 });
    assert_refused(
        &finish(outcome.clone()).await,
        unauthorized,
        "authentication_failed",
        "outcome",
    );
    let credential = operator.passkey.assertion(&options, UV, ADMIN_ORIGIN);
    let mut dressed = json!({ "challenge_id": challenge_id, "credential": credential });
    dressed["outcome"] = outcome;
    assert_refused(
        &finish(dressed.clone()).await,
        unauthorized,
        "authentication_failed",
        "extra",
    );
    // Without the extra it is an assertion, once.
    dressed.as_object_mut().unwrap().remove("outcome");
    assert_eq!(finish(dressed.clone()).await.0, StatusCode::OK);
    assert_refused(
        &finish(dressed).await,
        unauthorized,
        "authentication_failed",
        "replayed",
    );

    let no_uv = console
        .sign_in_as(&operator.passkey, USER_PRESENT, ADMIN_ORIGIN)
        .await;
    assert_refused(
        &no_uv,
        unauthorized,
        "user_verification_required",
        "no user verification",
    );
    let elsewhere = console
        .sign_in_as(&operator.passkey, UV, PUBLIC_ORIGIN)
        .await;
    assert_refused(
        &elsewhere,
        unauthorized,
        "authentication_failed",
        "another origin",
    );

    // A challenge of the public sign-in is not one of the admin sign-in.
    let path = "/realms/admin/webauthn/login/start";
    let (_, _, public) = call(&console.public, Method::POST, path, &[], "{}".into()).await;
    let credential = operator
        .passkey
        .assertion(&public["options"]["publicKey"], UV, ADMIN_ORIGIN);
    let body = json!({ "challenge_id": public["challenge_id"], "credential": credential });
    assert_refused(
        &finish(body).await,
        unauthorized,
        "authentication_failed",
        "public challenge",
    );
    assert_eq!(console.sessions_of(operator.sub).await, 1);

    // A subject that is not an operator, whatever else it may do.
    for permissions in [&[][..], &["commerce:*", "administrator:read"][..]] {
        let user = console.operator("admin", permissions).await;
        let answer = console.sign_in_as(&user.passkey, UV, ADMIN_ORIGIN).await;
        assert_refused(
            &answer,
            StatusCode::FORBIDDEN,
            "forbidden",
            "not an operator",
        );
        assert_eq!(console.sessions_of(user.sub).await, 0);
    }
    // An administrator of another realm is nobody here.
    let foreign = console.operator("ecosystem", &["admin:*"]).await;
    let answer = console.sign_in_as(&foreign.passkey, UV, ADMIN_ORIGIN).await;
    assert_refused(
        &answer,
        unauthorized,
        "authentication_failed",
        "another realm",
    );
    // Nor is an operator that was suspended, or whose sessions were all ended meanwhile.
    let suspended = console.operator("admin", &["admin:*"]).await;
    console
        .sql(
            "UPDATE subjects SET status = 'suspended' WHERE sub = $1",
            suspended.sub,
        )
        .await;
    let answer = console
        .sign_in_as(&suspended.passkey, UV, ADMIN_ORIGIN)
        .await;
    assert_refused(&answer, unauthorized, "authentication_failed", "suspended");
    assert_eq!(
        console.sessions_of(foreign.sub).await + console.sessions_of(suspended.sub).await,
        0
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mutation_needs_the_admin_origin_the_csrf_token_and_the_authority() {
    let console = Console::new().await;
    let operator = console.operator("admin", &["admin:clients:*"]).await;
    let (session, other) = (
        console.sign_in(&operator).await,
        console.sign_in(&operator).await,
    );
    let (origin, csrf) = (
        ("origin", ADMIN_ORIGIN),
        ("x-csrf-token", session.csrf.as_str()),
    );
    let probe = "/admin/v1/probe";
    for (headers, error) in [
        (vec![csrf], "origin_mismatch"),
        (vec![("origin", PUBLIC_ORIGIN), csrf], "origin_mismatch"),
        (vec![("origin", "null"), csrf], "origin_mismatch"),
        (
            vec![("origin", "https://admin.c0.invalid.evil.example"), csrf],
            "origin_mismatch",
        ),
        (vec![origin, origin, csrf], "origin_mismatch"),
        (vec![origin], "csrf_mismatch"),
        (vec![origin, ("x-csrf-token", "")], "csrf_mismatch"),
        (
            vec![origin, ("x-csrf-token", other.csrf.as_str())],
            "csrf_mismatch",
        ),
        (vec![origin, csrf, csrf], "csrf_mismatch"),
    ] {
        let refused = console.mutate(&session, probe, &headers).await;
        assert_eq!(refused, (403, json!(error)), "{headers:?}");
    }
    assert_eq!(
        console.mutate(&session, probe, &[origin, csrf]).await.0,
        200
    );
    // Without a session the token of one is worth nothing, and neither is a planted cookie.
    let nobody = Session {
        cookie: "other=1".into(),
        csrf: session.csrf.clone(),
    };
    assert_eq!(
        console.mutate(&nobody, probe, &[origin, csrf]).await,
        (401, json!("unauthenticated"))
    );
    let twice = Session {
        cookie: format!("{0}; {0}", session.cookie),
        csrf: String::new(),
    };
    assert_eq!(console.whoami(&twice).await.0, StatusCode::UNAUTHORIZED);
    // Signing in is a mutation too.
    let (status, ..) = console
        .admin(Method::POST, "/admin/v1/session/start", &[], "{}".into())
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A body over the cap is not read, whoever sends it.
    let headers = [("cookie", session.cookie.as_str()), origin, csrf];
    let large = "x".repeat(256 * 1024 + 1);
    let (status, ..) = console.admin(Method::POST, probe, &headers, large).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // Authority: its own realm only, the permission asked for, and a recent verification.
    let cookie = [("cookie", session.cookie.as_str())];
    for (realm, status) in [
        ("admin", StatusCode::OK),
        ("ecosystem", StatusCode::FORBIDDEN),
    ] {
        let path = format!("/admin/v1/realms/{realm}/probe");
        let (answered, ..) = console
            .admin(Method::GET, &path, &cookie, String::new())
            .await;
        assert_eq!(answered, status, "{realm}");
    }
    let reader = console.operator("admin", &["admin:clients:read"]).await;
    let reading = console.sign_in(&reader).await;
    let headers = [origin, ("x-csrf-token", reading.csrf.as_str())];
    assert_eq!(
        console.mutate(&reading, probe, &headers).await,
        (403, json!("forbidden"))
    );
    let aged =
        "UPDATE admin_sessions SET uv_verified_at = now() - interval '6 minutes' WHERE sub = $1";
    assert_eq!(console.sql(aged, operator.sub).await, 2);
    let stale = console.mutate(&session, probe, &[origin, csrf]).await;
    assert_eq!(stale, (403, json!("step_up_required")));
}

#[tokio::test(flavor = "multi_thread")]
async fn logging_out_ends_the_session_at_once() {
    let console = Console::new().await;
    let operator = console.operator("admin", &["admin:*"]).await;
    let (session, other) = (
        console.sign_in(&operator).await,
        console.sign_in(&operator).await,
    );
    let (origin, csrf) = (
        ("origin", ADMIN_ORIGIN),
        ("x-csrf-token", session.csrf.as_str()),
    );
    let logout = "/admin/v1/session/logout";
    // Not by a request another site could make.
    assert_eq!(console.mutate(&session, logout, &[csrf]).await.0, 403);
    assert_eq!(console.mutate(&session, logout, &[origin]).await.0, 403);
    assert_eq!(console.whoami(&session).await.0, StatusCode::OK);

    let headers = [("cookie", session.cookie.as_str()), origin, csrf];
    let (status, headers, _) = console
        .admin(Method::POST, logout, &headers, String::new())
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let removed = format!("{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0; Secure");
    assert_eq!(headers["set-cookie"], removed.as_str());
    let (status, body) = console.whoami(&session).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("unauthenticated"))
    );
    assert_eq!(
        console.mutate(&session, logout, &[origin, csrf]).await.0,
        401
    );
    // That session, and no other.
    assert_eq!(console.whoami(&other).await.0, StatusCode::OK);
    let revoked = "SELECT count(*) FROM admin_sessions WHERE sub = $1 AND revoked_at IS NOT NULL";
    let revoked: i64 = sqlx::query_scalar(revoked)
        .bind(operator.sub)
        .fetch_one(&console.owner)
        .await
        .unwrap();
    assert_eq!(revoked, 1);
}
