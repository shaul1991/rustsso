//! `rustsso serve` with everything 1.1 adds, as a deployment runs it: nothing of it is there by
//! default, all of it together is one server, and half of it is none.
//!
//! Every server is the binary itself with exactly the environment a test gives it, on ports of
//! the system's choosing and on the PostgreSQL 16 named by `DATABASE_URL` as a role that owns
//! the schema and may create roles. The browser is a software passkey and a cookie.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead as _, BufReader};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Request};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use sso_cli::serve::{
    EMAIL_HASH_KEY_FILE, ENV_APPLY_DATABASE_URL, ENV_PORTAL_DECLARED_COUNTRY,
    ENV_PORTAL_HOME_REGION, ENV_PORTAL_POST_LOGOUT_URIS, ENV_PORTAL_SIGNUP_MODES, PII_KEK_FILE,
};
use sso_crypto::hash::{pkce_s256_challenge, sha256};
use sso_crypto::{SigningAlgorithm, SigningKey};
use sso_storage::{DbRole, provision_login_role, run_migrations};
use tempfile::TempDir;
use tokio::net::TcpStream;
use tokio::sync::OnceCell;
use url::Url;
use uuid::Uuid;

const RP_ID: &str = "v11.invalid";
/// The origin of the portal pages, and of the issuer.
const ORIGIN: &str = "https://account.v11.invalid";
const ADMIN_ORIGIN: &str = "https://admin.v11.invalid";
const CALLBACK: &str = "https://app.v11.invalid/cb";
const SIGNED_OUT: &str = "https://app.v11.invalid/signed-out";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
/// The configuration-apply role, as `serve::ops_runtime` documents it.
const APPLY_ROLE: &str = "rustsso_v11_wiring_apply";
const CONFIG: &str = "/auth/v1/realms/ecosystem/config";
const ADMIN_JWKS: &str = "/realms/admin/.well-known/jwks.json";
const ROTATE: &str = "/admin/v1/keys/rotate";

const PORTAL: &str = "RUSTSSO_PORTAL_ENABLED";
const PORTAL_ORIGIN: &str = "RUSTSSO_PORTAL_ORIGIN";
const CONSENT_KEY: &str = "RUSTSSO_OIDC_CONSENT_HMAC_KEY";
const IDP: &str = "RUSTSSO_EXTERNAL_IDP_ENABLED";
const IDP_ORIGIN: &str = "RUSTSSO_EXTERNAL_IDP_ORIGIN";
const IDP_KEY: &str = "RUSTSSO_EXTERNAL_IDP_STATE_KEY";
const IDP_FILE: &str = "RUSTSSO_EXTERNAL_IDP_CONFIG_PATH";
const ADMIN_LISTEN: &str = "RUSTSSO_ADMIN_LISTEN_ADDR";
const APPLY: &str = "RUSTSSO_ADMIN_POLICY_APPLY_ENABLED";
const ROTATION: &str = "RUSTSSO_JWKS_ROTATION_ENABLED";
const WEBHOOK_URL: &str = "RUSTSSO_AUDIT_WEBHOOK_URL";
const WEBHOOK_SECRET: &str = "RUSTSSO_AUDIT_WEBHOOK_SECRET";

/// The password of every login role of this file, set once.
static LOGIN: OnceCell<String> = OnceCell::const_new();

fn random_key() -> String {
    URL_SAFE_NO_PAD.encode(sha256(Uuid::new_v4().as_bytes()))
}

fn write_private(path: &Path, content: impl AsRef<[u8]>) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// A deployment: its environment, and the directory with its configuration and secrets.
struct Site {
    env: BTreeMap<&'static str, String>,
    dir: TempDir,
    owner: PgPool,
    /// A client of `ecosystem`, in the configuration and in the database.
    client: String,
}

impl Site {
    /// One that asks for the admin API, and for nothing else that is optional.
    async fn new() -> Self {
        let url = std::env::var("DATABASE_URL").expect("this needs a disposable PostgreSQL 16");
        let options: PgConnectOptions = url.parse().unwrap();
        let pool = PgPoolOptions::new().max_connections(2);
        let owner = pool.connect_with(options.clone()).await.unwrap();
        let init = || async {
            run_migrations(&owner).await.unwrap();
            let password = format!("v11{}", Uuid::new_v4().simple());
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
        };
        let password = LOGIN.get_or_init(init).await;
        let database = |role: &str| {
            let (host, port) = (options.get_host(), options.get_port());
            let name = options.get_database().unwrap();
            format!("postgres://{role}:{password}@{host}:{port}/{name}")
        };

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let client = format!("v11-{}", Uuid::new_v4().simple());
        let (config, secrets) = (root.join("config"), root.join("secrets"));
        for sub in ["realms", "apps"] {
            fs::create_dir_all(config.join(sub)).unwrap();
        }
        let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config");
        for file in ["realms/admin.yaml", "realms/ecosystem.yaml"] {
            fs::copy(examples.join(file), config.join(file)).unwrap();
        }
        let app = fs::read_to_string(examples.join("apps/miniapp-global-tool.yaml")).unwrap();
        let app = app.replace("miniapp-global-tool", &client);
        fs::write(config.join(format!("apps/{client}.yaml")), app).unwrap();
        sqlx::query("INSERT INTO clients (client_id, realm_id, tier, audience, redirect_uris, allowed_scopes, region_policy_json, auth_methods, config_sha256) VALUES ($1, 'ecosystem', 'first_party', 'api:' || $1, $2, '{openid,orders:read}', $3, '{passkey}', repeat('0', 64))")
            .bind(&client).bind(vec![CALLBACK.to_owned()])
            .bind(json!({"supported_regions": ["KR"], "cross_region_access": "deny"}))
            .execute(&owner).await.unwrap();

        for realm in ["admin", "ecosystem"] {
            let keys = secrets.join("realms").join(realm);
            fs::create_dir_all(&keys).unwrap();
            let signing = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
            write_private(&keys.join("signing.pk8"), signing.expose_pkcs8_der());
            write_private(&keys.join("mac.key"), random_key());
        }
        for file in ["re-enrollment.key", "subject-digest.key"] {
            write_private(&secrets.join(file), random_key());
        }
        let path = |path: &Path| path.to_str().unwrap().to_owned();
        let env = BTreeMap::from([
            ("DATABASE_URL", database(DbRole::App.name())),
            (
                "RUSTSSO_REALM_ADMIN_DATABASE_URL",
                database(DbRole::RealmAdmin.name()),
            ),
            ("RUSTSSO_CONFIG_DIR", path(&config)),
            ("RUSTSSO_SECRETS_DIR", path(&secrets)),
            ("RUSTSSO_BASE_URL", ORIGIN.to_owned()),
            ("RUSTSSO_RP_ID", RP_ID.to_owned()),
            (ADMIN_LISTEN, "127.0.0.1:0".to_owned()),
            ("RUSTSSO_ADMIN_RP_ORIGIN", ADMIN_ORIGIN.to_owned()),
            ("RUSTSSO_ADMIN_COOKIE_SECRET", random_key()),
        ]);
        Self {
            env,
            dir,
            owner,
            client,
        }
    }

    /// One that asks for everything. `providers` are its external identity providers.
    async fn full() -> Self {
        let mut site = Self::new().await;
        let secrets = site.dir.path().join("secrets");
        write_private(&secrets.join(PII_KEK_FILE), sha256(random_key().as_bytes()));
        write_private(&secrets.join(EMAIL_HASH_KEY_FILE), random_key());
        let oidc =
            json!({ "issuer": "https://idp.v11.invalid", "client_id": "c", "client_secret": "s" });
        site.providers(&json!([
            { "realm": "ecosystem", "slug": "corp", "display_name": "Corp ID", "oidc": oidc },
            { "realm": "ecosystem", "slug": "plain", "oidc": oidc },
        ]));
        let app = &site.env["DATABASE_URL"];
        let apply = app.replacen(DbRole::App.name(), APPLY_ROLE, 1);
        let file = site.dir.path().canonicalize().unwrap().join("idp.json");
        site.env.extend([
            (PORTAL, "true".to_owned()),
            (PORTAL_ORIGIN, ORIGIN.to_owned()),
            (CONSENT_KEY, random_key()),
            (
                ENV_PORTAL_SIGNUP_MODES,
                json!({ "ecosystem": "open" }).to_string(),
            ),
            (ENV_PORTAL_HOME_REGION, "KR".to_owned()),
            (ENV_PORTAL_DECLARED_COUNTRY, "KR".to_owned()),
            (
                ENV_PORTAL_POST_LOGOUT_URIS,
                json!({ site.client.as_str(): [SIGNED_OUT] }).to_string(),
            ),
            (IDP, "true".to_owned()),
            (IDP_ORIGIN, ORIGIN.to_owned()),
            (IDP_KEY, random_key()),
            (IDP_FILE, file.to_str().unwrap().to_owned()),
            (APPLY, "true".to_owned()),
            (ENV_APPLY_DATABASE_URL, apply),
            (ROTATION, "true".to_owned()),
            // It resolves nowhere: a delivery is attempted, fails and is logged.
            (WEBHOOK_URL, "https://siem.v11.invalid/in".to_owned()),
            (WEBHOOK_SECRET, random_key()),
        ]);
        site
    }

    fn providers(&self, providers: &Value) {
        write_private(&self.dir.path().join("idp.json"), providers.to_string());
    }

    /// Runs `rustsso serve` with `changes` to this environment until it listens or exits;
    /// `None` unsets a variable. If it exited, its code and everything it printed.
    fn try_start(&self, changes: &[(&'static str, Option<&str>)]) -> Result<Server, (i32, String)> {
        let mut env = self.env.clone();
        for (name, value) in changes {
            env.remove(name);
            env.extend(value.map(|value| (*name, value.to_owned())));
        }
        let mut child = Command::new(env!("CARGO_BIN_EXE_rustsso"))
            .args(["serve", "--listen", "127.0.0.1:0"])
            .env_clear()
            .envs(env)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = BufReader::new(child.stderr.take().unwrap());
        let (send, lines) = mpsc::channel();
        std::thread::spawn(move || {
            let mut lines = stderr.lines().map_while(Result::ok);
            lines.try_for_each(|line| send.send(line))
        });
        let nowhere = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut server = Server {
            child,
            lines,
            public: nowhere,
            admin: nowhere,
        };
        let mut said = String::new();
        loop {
            let line = match server.lines.recv_timeout(Duration::from_secs(60)) {
                Ok(line) => line,
                Err(RecvTimeoutError::Disconnected) => {
                    let code = server.child.wait().unwrap().code();
                    return Err((code.expect("an exit code"), said));
                }
                Err(RecvTimeoutError::Timeout) => panic!("neither listened nor exited: {said}"),
            };
            let mut fields = line.split_whitespace();
            let addr = fields.find_map(|field| field.strip_prefix("addr=")?.parse().ok());
            if line.contains("rustsso admin is serving") {
                server.admin = addr.unwrap();
            } else if line.contains("rustsso is serving") {
                server.public = addr.unwrap();
                return Ok(server);
            }
            said.push_str(&line);
        }
    }

    fn start(&self) -> Server {
        let started = self.try_start(&[]);
        started.unwrap_or_else(|(code, said)| panic!("serve exited with {code}: {said}"))
    }

    /// An operator holding `permissions`, with the session a passkey sign-in leaves.
    async fn operator(&self, server: &Server, permissions: &str) -> Session {
        let sub = Uuid::now_v7();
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
        let signed_in = sqlx::query(signed_in).bind(sub).bind(permissions);
        signed_in.execute(&self.owner).await.unwrap();
        let mut session = Session {
            cookie: format!("__Host-rustsso_admin={}{}", sub.simple(), "0".repeat(11)),
            csrf: String::new(),
        };
        let answer = get(server.admin, "/admin/v1/session", Some(&session)).await;
        assert_eq!(answer.status, 200, "{}", answer.body);
        answer.body["csrf_token"]
            .as_str()
            .unwrap()
            .clone_into(&mut session.csrf);
        session
    }
}

/// A running `rustsso serve`, killed when dropped.
struct Server {
    child: Child,
    lines: Receiver<String>,
    public: SocketAddr,
    admin: SocketAddr,
}

impl Server {
    /// Waits for a line with `text` in the log.
    fn logs(&self, text: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = self.lines.recv_timeout(left);
            if line
                .unwrap_or_else(|_| panic!("no `{text}` in the log"))
                .contains(text)
            {
                return;
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A signed-in browser: its `Cookie` header, and the CSRF token of the session.
struct Session {
    cookie: String,
    csrf: String,
}

struct Answer {
    status: u16,
    headers: HeaderMap,
    body: Value,
}

impl Answer {
    fn location(&self) -> Url {
        assert_eq!(self.status, 303, "{}", self.body);
        self.headers["location"].to_str().unwrap().parse().unwrap()
    }

    #[track_caller]
    fn refused(&self, status: u16, error: &str) {
        assert_eq!((self.status, &self.body["error"]), (status, &json!(error)));
    }
}

fn param(url: &Url, name: &str) -> Option<String> {
    let pair = url.query_pairs().find(|(key, _)| key == name);
    pair.map(|(_, value)| value.into_owned())
}

/// `url` without its query.
fn target(url: &Url) -> &str {
    url.as_str().split('?').next().unwrap()
}

/// One request over a connection of its own.
async fn http(addr: SocketAddr, request: Request<Body>) -> Answer {
    let io = TokioIo::new(TcpStream::connect(addr).await.unwrap());
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(connection);
    let response = sender.send_request(request).await.unwrap();
    let (status, headers) = (response.status().as_u16(), response.headers().clone());
    // The layer of the whole server, whichever router answered.
    assert_eq!(headers["x-frame-options"], "DENY");
    let body = to_bytes(Body::new(response.into_body()), 1 << 20).await;
    let body = serde_json::from_slice(&body.unwrap()).unwrap_or(Value::Null);
    Answer {
        status,
        headers,
        body,
    }
}

async fn get(addr: SocketAddr, path: &str, who: Option<&Session>) -> Answer {
    let cookie = who.map_or("", |who| &who.cookie);
    let request = Request::get(path).header("host", "x");
    let request = request.header("cookie", cookie).body(Body::empty());
    http(addr, request.unwrap()).await
}

/// A `POST` of `body` as a page of `origin` makes it.
async fn post(
    (addr, origin): (SocketAddr, &str),
    path: &str,
    who: Option<&Session>,
    body: &Value,
) -> Answer {
    let (cookie, csrf) = who.map_or(("", ""), |who| (&who.cookie, &who.csrf));
    let request = Request::post(path).header("host", "x");
    let request = request.header("origin", origin).header("cookie", cookie);
    let request = request.header("x-csrf-token", csrf);
    let request = request.header("content-type", "application/json");
    http(addr, request.body(Body::from(body.to_string())).unwrap()).await
}

/// The `kid`s `path` publishes, in no order.
async fn kids(server: &Server, path: &str) -> Vec<String> {
    let answer = get(server.public, path, None).await;
    assert_eq!(answer.status, 200);
    let keys = answer.body["keys"].as_array().unwrap().iter();
    keys.map(|key| key["kid"].as_str().unwrap().to_owned())
        .collect()
}

/// `path?pairs` below the ecosystem realm.
fn oauth(endpoint: &str, pairs: &[(&str, &str)]) -> String {
    let base = format!("{ORIGIN}/realms/ecosystem/oauth2/{endpoint}");
    let url = Url::parse_with_params(&base, pairs).unwrap();
    format!("{}?{}", url.path(), url.query().unwrap())
}

fn authorize(client: &str) -> String {
    let pairs = [
        ("response_type", "code"),
        ("client_id", client),
        ("redirect_uri", CALLBACK),
        ("scope", "openid orders:read"),
        ("state", "s1"),
        ("code_challenge", &pkce_s256_challenge(VERIFIER)),
        ("code_challenge_method", "S256"),
    ];
    oauth("authorize", &pairs)
}

/// A P-256 key that answers passkey ceremonies as a browser on [`ORIGIN`].
struct SoftPasskey {
    key: EcdsaKeyPair,
    id: [u8; 32],
    user_handle: OnceLock<Value>,
}

fn client_data(kind: &str, options: &Value) -> Vec<u8> {
    let data = json!({ "type": kind, "challenge": options["challenge"], "origin": ORIGIN });
    data.to_string().into_bytes()
}

fn authenticator_data(flags: u8) -> Vec<u8> {
    [sha256(RP_ID.as_bytes()).as_slice(), &[flags, 0, 0, 0, 0]].concat()
}

impl SoftPasskey {
    fn new() -> Self {
        Self {
            key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap(),
            id: sha256(Uuid::new_v4().as_bytes()),
            user_handle: OnceLock::new(),
        }
    }

    fn credential(&self, response: &Value) -> Value {
        let id = URL_SAFE_NO_PAD.encode(self.id);
        let kind = "public-key";
        json!({ "id": id, "rawId": id, "type": kind, "extensions": {}, "response": response })
    }

    fn enrol(&self, options: &Value) -> Value {
        self.user_handle.set(options["user"]["id"].clone()).unwrap();
        let point = self.key.public_key().as_ref(); // 0x04 || x || y
        let auth_data = [
            authenticator_data(0x45).as_slice(),
            &[0_u8; 16],
            &[0, 32],
            &self.id,
            &[0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20],
            &point[1..33],
            &[0x22, 0x58, 0x20],
            &point[33..65],
        ]
        .concat();
        // CBOR {"fmt": "none", "attStmt": {}, "authData": bytes}; the data is 164 bytes.
        let head = b"\xA3\x63fmt\x64none\x67attStmt\xA0\x68authData\x58\xA4".as_slice();
        self.credential(&json!({
            "attestationObject": URL_SAFE_NO_PAD.encode([head, &auth_data].concat()),
            "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data("webauthn.create", options)),
        }))
    }

    fn assertion(&self, options: &Value) -> Value {
        let client_data = client_data("webauthn.get", options);
        let auth_data = authenticator_data(0x05);
        let signed = [auth_data.as_slice(), &sha256(&client_data)].concat();
        let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        self.credential(&json!({
            "authenticatorData": URL_SAFE_NO_PAD.encode(auth_data),
            "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
            "signature": URL_SAFE_NO_PAD.encode(signature.as_ref()),
            "userHandle": self.user_handle.get(),
        }))
    }
}

/// `start` and `finish` of a ceremony at `path`, which `answer` completes: the session.
async fn ceremony(
    server: &Server,
    path: &str,
    body: Value,
    answer: impl Fn(&Value) -> Value,
) -> Session {
    let page = (server.public, ORIGIN);
    let path = |step| format!("/auth/v1/realms/ecosystem/{path}/{step}");
    let started = post(page, &path("start"), None, &body).await.body;
    let credential = answer(&started["options"]["publicKey"]);
    let body = json!({ "challenge_id": started["challenge_id"], "credential": credential });
    let finished = post(page, &path("finish"), None, &body).await;
    assert_eq!(finished.status, 200, "{}", finished.body);
    let cookie = finished.headers["set-cookie"].to_str().unwrap();
    Session {
        cookie: cookie.split(';').next().unwrap().to_owned(),
        csrf: finished.body["csrf_token"].as_str().unwrap().to_owned(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn by_default_nothing_of_it_is_there() {
    let site = Site::new().await;
    let off: Vec<_> = [PORTAL, IDP, APPLY, ROTATION]
        .map(|name| (name, Some("false")))
        .to_vec();
    // The switches decide, not what lies around: a leftover setting changes nothing.
    let leftover = [
        off.as_slice(),
        &[
            (PORTAL_ORIGIN, Some("nonsense")),
            (ENV_PORTAL_SIGNUP_MODES, Some("nonsense")),
            (ENV_APPLY_DATABASE_URL, Some("nonsense")),
        ],
    ]
    .concat();
    for changes in [&[][..], &leftover] {
        let server = site
            .try_start(changes)
            .unwrap_or_else(|said| panic!("{said:?}"));
        let id = Uuid::now_v7();
        let apply = format!("/admin/v1/realms/admin/policy-requests/{id}/apply");
        let (public, private) = ((server.public, ORIGIN), (server.admin, ADMIN_ORIGIN));
        for path in [
            CONFIG,
            "/auth/v1/realms/ecosystem/login/passkey/start",
            "/auth/v1/consent/x",
            "/auth/v1/realms/ecosystem/idp/corp/start",
            "/auth/v1/realms/ecosystem/idp/corp/callback",
            "/auth/v1/realms/ecosystem/saml/corp/acs",
            "/idp/corp/start",
            "/account/v1/session",
            "/account/v1/security",
            "/admin/v1/keys/jwks-status",
            ROTATE,
            &apply,
        ] {
            get(server.public, path, None)
                .await
                .refused(404, "not_found");
            let posted = post(public, path, None, &json!({})).await;
            posted.refused(404, "not_found");
        }
        // Nor on the private listener, for an operator who could do anything.
        let operator = site.operator(&server, "admin:*").await;
        for path in [ROTATE, "/admin/v1/keys/x/retire", &apply] {
            let posted = post(private, path, Some(&operator), &json!({})).await;
            posted.refused(404, "not_found");
        }
        let status = get(server.admin, "/admin/v1/keys/jwks-status", Some(&operator)).await;
        status.refused(404, "not_found");

        // What was there answers as before: nobody is signed in, and nobody can be.
        let asked = get(server.public, &authorize(&site.client), None).await;
        let back: Url = asked.headers["location"].to_str().unwrap().parse().unwrap();
        assert_eq!(target(&back), CALLBACK);
        assert_eq!(param(&back, "error").as_deref(), Some("login_required"));
        let logout = get(server.public, &oauth("logout", &[("a", "b")]), None).await;
        logout.refused(404, "not_found");
        let logout = post(public, "/realms/ecosystem/oauth2/logout", None, &json!({})).await;
        assert_eq!(logout.status, 401, "the provider's own is still there");
        assert_eq!(kids(&server, ADMIN_JWKS).await.len(), 1);
        assert_eq!(get(server.public, "/readyz", None).await.status, 200);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_browser_signs_in_consents_and_signs_out_on_the_one_server() {
    let site = Site::full().await;
    let server = site.start();
    let page = (server.public, ORIGIN);

    let config = get(server.public, CONFIG, None).await.body;
    let idp = |slug: &str, name: &str| {
        let start = format!("/auth/v1/realms/ecosystem/idp/{slug}/start");
        json!({ "slug": slug, "display_name": name, "protocol": "oidc", "start_url": start })
    };
    let offered = json!([idp("corp", "Corp ID"), idp("plain", "plain")]);
    assert_eq!(config["external_idps"], offered, "{config}");
    assert_eq!(config["signup_mode"], "open");
    // The broker is mounted: it knows its providers, and cannot reach one that is nowhere.
    let start = config["external_idps"][0]["start_url"].as_str().unwrap();
    let start = get(server.public, start, None).await;
    assert!(
        start.status >= 500 && start.body["error"].is_string(),
        "{}",
        start.body
    );
    let acs = "/auth/v1/realms/ecosystem/saml/nobody/acs";
    let acs = post(page, acs, None, &json!({})).await;
    acs.refused(404, "identity_provider_not_found");
    // Operators have no portal on the public listener.
    let admin = get(server.public, "/auth/v1/realms/admin/config", None).await;
    admin.refused(404, "realm_not_found");

    let asked = authorize(&site.client);
    let login = get(server.public, &asked, None).await.location();
    assert_eq!(target(&login), format!("{ORIGIN}/login"));
    let next = param(&login, "next").unwrap();
    let passkey = SoftPasskey::new();
    let email = json!({ "email": format!("{}@example.com", Uuid::new_v4().simple()) });
    ceremony(&server, "signup", email, |options| passkey.enrol(options)).await;
    let assert = |options: &Value| passkey.assertion(options);
    let who = ceremony(&server, "login/passkey", json!({}), assert).await;

    let consent = get(server.public, &next, Some(&who)).await.location();
    assert_eq!(target(&consent), format!("{ORIGIN}/consent"));
    let path = format!(
        "/auth/v1/consent/{}",
        param(&consent, "consent_id").unwrap()
    );
    let approve = json!({ "decision": "approve" });
    let decided = post(page, &path, Some(&who), &approve).await;
    assert_eq!(decided.status, 200, "{}", decided.body);
    let back: Url = decided.body["redirect_uri"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(target(&back), CALLBACK);

    // The token endpoint is still the provider's, and asks for no `Origin`.
    let form = [
        ("grant_type", "authorization_code"),
        ("client_id", &site.client),
        ("code", &param(&back, "code").unwrap()),
        ("redirect_uri", CALLBACK),
        ("code_verifier", VERIFIER),
    ];
    let form = Url::parse_with_params(ORIGIN, form).unwrap();
    let request = Request::post("/realms/ecosystem/oauth2/token")
        .header("host", "x")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form.query().unwrap().to_owned()));
    let tokens = http(server.public, request.unwrap()).await;
    assert_eq!(tokens.status, 200, "{}", tokens.body);
    let id_token = tokens.body["id_token"].as_str().unwrap();

    // `POST /oauth2/logout` is the provider's, `GET` the portal's; one path, two routers.
    let provider = post(page, "/realms/ecosystem/oauth2/logout", None, &json!({})).await;
    assert_eq!(provider.status, 401, "{}", provider.body);
    let posted = post(page, "/realms/ecosystem/oauth2/authorize", None, &json!({})).await;
    assert_eq!(posted.status, 405);
    let logout = oauth(
        "logout",
        &[
            ("id_token_hint", id_token),
            ("post_logout_redirect_uri", SIGNED_OUT),
        ],
    );
    let out = get(server.public, &logout, Some(&who)).await.location();
    assert_eq!(out.as_str(), SIGNED_OUT);
    let session = get(server.public, "/account/v1/session", Some(&who)).await;
    session.refused(401, "unauthenticated");
    get(server.public, "/nowhere", None)
        .await
        .refused(404, "not_found");

    // Metrics name the routes of every router by their templates.
    let metrics = Request::get("/metrics").header("host", "x");
    let io = TokioIo::new(TcpStream::connect(server.public).await.unwrap());
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(connection);
    let metrics = sender
        .send_request(metrics.body(Body::empty()).unwrap())
        .await;
    let metrics = to_bytes(Body::new(metrics.unwrap().into_body()), 1 << 20).await;
    let metrics = String::from_utf8(metrics.unwrap().to_vec()).unwrap();
    for route in [
        "/auth/v1/realms/{realm}/config",
        "/auth/v1/realms/{realm}/idp/{slug}/start",
    ] {
        assert!(metrics.contains(&format!("route=\"{route}\"")), "{metrics}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_on_the_private_listener_is_live_on_the_public_one() {
    let site = Site::full().await;
    let server = site.start();
    let private = (server.admin, ADMIN_ORIGIN);
    let before = kids(&server, ADMIN_JWKS).await;
    let others = kids(&server, "/realms/ecosystem/.well-known/jwks.json").await;
    assert_eq!(before.len(), 1);

    // An event of the admin API itself reaches the webhook, whose host does not exist.
    let leaving = site.operator(&server, "admin:keys:read").await;
    let gone = post(
        private,
        "/admin/v1/session/logout",
        Some(&leaving),
        &json!({}),
    )
    .await;
    assert_eq!(gone.status, 204);
    server.logs("an audit batch was not delivered");

    let reader = site.operator(&server, "admin:keys:read").await;
    let refused = post(private, ROTATE, Some(&reader), &json!({})).await;
    refused.refused(403, "forbidden");
    let permissions = "admin:keys:read,admin:keys:rotate,admin:policy_apply:execute";
    let operator = site.operator(&server, permissions).await;
    let rotated = post(private, ROTATE, Some(&operator), &json!({})).await;
    assert_eq!(rotated.status, 200, "{}", rotated.body);
    let new = rotated.body["new_active_kid"].as_str().unwrap();
    assert_eq!(rotated.body["previous_kid"], json!(before[0]));
    let published = kids(&server, ADMIN_JWKS).await;
    assert_eq!(published.len(), 2);
    assert!(published.contains(&before[0]) && published.iter().any(|kid| kid == new));
    server.logs("an audit batch was not delivered");

    let status = get(server.admin, "/admin/v1/keys/jwks-status", Some(&operator)).await;
    let keys = status.body["keys"].as_array().unwrap().iter();
    let listed: Vec<_> = keys.map(|key| (&key["kid"], &key["state"])).collect();
    let expected = [
        (json!(before[0]), json!("verify_only")),
        (json!(new), json!("active")),
    ];
    assert_eq!(listed, expected.each_ref().map(|(kid, state)| (kid, state)));
    // A token of the old key may still be in flight; the active one never goes.
    for (kid, refusal) in [
        (&*before[0], "grace_window_open"),
        (new, "cannot_retire_active_key"),
    ] {
        let path = format!("/admin/v1/keys/{kid}/retire");
        let retired = post(private, &path, Some(&operator), &json!({})).await;
        retired.refused(409, refusal);
    }
    // Another realm's keys are not the operators' to rotate.
    assert_eq!(
        kids(&server, "/realms/ecosystem/.well-known/jwks.json").await,
        others
    );

    // Applying is mounted, and nowhere but here.
    let apply = |id: &str| format!("/admin/v1/realms/admin/policy-requests/{id}/apply");
    let digest = json!({ "expected_diff_sha256": "0".repeat(64) });
    let malformed = post(private, &apply("x"), Some(&operator), &digest).await;
    malformed.refused(400, "invalid_request");
    let unknown = apply(&Uuid::now_v7().to_string());
    let unknown = post(private, &unknown, Some(&operator), &digest).await;
    unknown.refused(404, "not_found");
    for path in [ROTATE, &apply("x")] {
        let public = post((server.public, ORIGIN), path, Some(&operator), &digest).await;
        public.refused(404, "not_found");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn each_operation_is_mounted_by_its_own_switch() {
    let site = Site::full().await;
    let off =
        |names: &[&'static str]| -> Vec<_> { names.iter().map(|name| (*name, None)).collect() };
    let permissions = "admin:keys:read,admin:keys:rotate,admin:policy_apply:execute";
    let apply = format!(
        "/admin/v1/realms/admin/policy-requests/{}/apply",
        Uuid::now_v7()
    );
    let digest = json!({ "expected_diff_sha256": "0".repeat(64) });
    let webhook = [WEBHOOK_URL, WEBHOOK_SECRET];
    for (changes, rotation, applied) in [
        (off(&[APPLY]), (200, None), (404, Some("not_found"))),
        (
            off(&[ROTATION, webhook[0], webhook[1]]),
            (404, Some("not_found")),
            (404, Some("not_found")),
        ),
        // The webhook alone opens no route.
        (
            off(&[APPLY, ROTATION]),
            (404, Some("not_found")),
            (404, Some("not_found")),
        ),
    ] {
        let server = site
            .try_start(&changes)
            .unwrap_or_else(|said| panic!("{said:?}"));
        let operator = site.operator(&server, permissions).await;
        let private = (server.admin, ADMIN_ORIGIN);
        // Its status goes with it, and is not even a 401.
        for (by, on) in [(None, 401), (Some(&operator), 200)] {
            let answer = get(server.admin, "/admin/v1/keys/jwks-status", by).await;
            let expected = if rotation.0 == 404 { 404 } else { on };
            assert_eq!(answer.status, expected, "{}", answer.body);
        }
        for (path, body, (status, error)) in [
            (ROTATE, json!({}), rotation),
            (&*apply, digest.clone(), applied),
        ] {
            let answer = post(private, path, Some(&operator), &body).await;
            assert_eq!(
                (answer.status, answer.body["error"].as_str()),
                (status, error),
                "{path}"
            );
        }
    }
    // The portal without external providers.
    let server = site
        .try_start(&off(&[IDP]))
        .unwrap_or_else(|said| panic!("{said:?}"));
    let config = get(server.public, CONFIG, None).await.body;
    assert_eq!(config["external_idps"], json!([]));
    let start = get(
        server.public,
        "/auth/v1/realms/ecosystem/idp/corp/start",
        None,
    )
    .await;
    start.refused(404, "not_found");
}

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "one table of refusals")]
async fn a_server_that_is_configured_by_halves_does_not_start() {
    const WEAK: &str = "v11weak-v11weak-v11weak-";
    let site = Site::full().await;
    let realm_admin = site.env["RUSTSSO_REALM_ADMIN_DATABASE_URL"].clone();
    let unknown = json!({ "nobody": [SIGNED_OUT] }).to_string();
    let uris = |uri: &str| json!({ site.client.as_str(): [uri] }).to_string();
    let (plain, wildcard) = (
        uris("http://app.v11.invalid/x"),
        uris("https://*.v11.invalid/"),
    );
    let twice = r#"{"ecosystem": "closed", "ecosystem": "open"}"#;
    let cases: &[(&'static str, Option<&str>, &str)] = &[
        (PORTAL_ORIGIN, None, "RUSTSSO_PORTAL_ORIGIN is not set"),
        (
            CONSENT_KEY,
            None,
            "RUSTSSO_OIDC_CONSENT_HMAC_KEY is not set",
        ),
        (
            CONSENT_KEY,
            Some(WEAK),
            "RUSTSSO_OIDC_CONSENT_HMAC_KEY is invalid",
        ),
        (PORTAL, Some("yes"), "RUSTSSO_PORTAL_ENABLED is invalid"),
        (PORTAL, None, "RUSTSSO_PORTAL_ENABLED is not set"),
        (
            PORTAL_ORIGIN,
            Some("https://account.other.invalid"),
            "is not the origin of the portal",
        ),
        (
            ENV_PORTAL_SIGNUP_MODES,
            Some("open"),
            "RUSTSSO_PORTAL_SIGNUP_MODES is invalid",
        ),
        (
            ENV_PORTAL_SIGNUP_MODES,
            Some(r#"{"ecosystem": "all"}"#),
            "_SIGNUP_MODES is invalid",
        ),
        (
            ENV_PORTAL_SIGNUP_MODES,
            Some(twice),
            "_SIGNUP_MODES is invalid",
        ),
        (
            ENV_PORTAL_SIGNUP_MODES,
            Some(r#"{"admin": "open"}"#),
            "not an ecosystem realm",
        ),
        (
            ENV_PORTAL_HOME_REGION,
            None,
            "RUSTSSO_PORTAL_HOME_REGION is not set",
        ),
        (
            ENV_PORTAL_HOME_REGION,
            Some("XX"),
            "RUSTSSO_PORTAL_HOME_REGION is invalid",
        ),
        (
            ENV_PORTAL_DECLARED_COUNTRY,
            None,
            "RUSTSSO_PORTAL_DECLARED_COUNTRY is not set",
        ),
        (
            ENV_PORTAL_POST_LOGOUT_URIS,
            Some("[]"),
            "_POST_LOGOUT_URIS is invalid",
        ),
        (
            ENV_PORTAL_POST_LOGOUT_URIS,
            Some(&plain),
            "_POST_LOGOUT_URIS is invalid",
        ),
        (
            ENV_PORTAL_POST_LOGOUT_URIS,
            Some(&wildcard),
            "_POST_LOGOUT_URIS is invalid",
        ),
        (
            ENV_PORTAL_POST_LOGOUT_URIS,
            Some(&unknown),
            "does not declare",
        ),
        (IDP_KEY, None, "RUSTSSO_EXTERNAL_IDP_STATE_KEY is not set"),
        (
            IDP_FILE,
            None,
            "RUSTSSO_EXTERNAL_IDP_CONFIG_PATH is not set",
        ),
        (
            IDP_ORIGIN,
            Some("https://idp.v11.invalid"),
            "is not the origin of the portal",
        ),
        (
            ENV_APPLY_DATABASE_URL,
            None,
            "RUSTSSO_APPLY_DATABASE_URL is not set",
        ),
        // A role that may not write `realms` applies nothing.
        (
            ENV_APPLY_DATABASE_URL,
            Some(&realm_admin),
            "the apply role may not",
        ),
        (
            APPLY,
            Some("1"),
            "RUSTSSO_ADMIN_POLICY_APPLY_ENABLED is invalid",
        ),
        (
            ROTATION,
            Some("on"),
            "RUSTSSO_JWKS_ROTATION_ENABLED is invalid",
        ),
        (
            WEBHOOK_SECRET,
            None,
            "RUSTSSO_AUDIT_WEBHOOK_SECRET is not set",
        ),
        (WEBHOOK_SECRET, Some(WEAK), "shorter than 32 bytes"),
        (WEBHOOK_URL, None, "RUSTSSO_AUDIT_WEBHOOK_URL is not set"),
        (
            WEBHOOK_URL,
            Some("http://siem.v11.invalid/"),
            "RUSTSSO_AUDIT_WEBHOOK_URL is invalid",
        ),
    ];
    let refused = |changes: &[(&'static str, Option<&str>)], reason: &str| {
        let Err((code, said)) = site.try_start(changes) else {
            panic!("serve started with {changes:?}")
        };
        assert_eq!(code, 1, "{said}");
        assert!(said.contains("serve refused to start"), "{said}");
        assert!(said.contains(reason), "no `{reason}` in: {said}");
        assert!(
            !said.contains("postgres://") && !said.contains("v11weak"),
            "{said}"
        );
    };
    for (name, value, reason) in cases {
        refused(&[(name, *value)], reason);
    }
    // Operations need the admin API to be operated from.
    let no_admin = [
        "RUSTSSO_ADMIN_RP_ORIGIN",
        "RUSTSSO_ADMIN_COOKIE_SECRET",
        ADMIN_LISTEN,
    ];
    refused(
        &no_admin.map(|name| (name, None)),
        "RUSTSSO_ADMIN_LISTEN_ADDR is not set",
    );

    // An apply role that may do more than it needs, or that does not inherit what it needs.
    let apply = &site.env[ENV_APPLY_DATABASE_URL];
    let password = apply.split_once(':').unwrap().1;
    let password = password.split_once(':').unwrap().1;
    let password = password.split_once('@').unwrap().0;
    for (attributes, also, reason) in [
        ("", "DELETE ON realms", "may do more than"),
        ("", "DELETE ON audit_events", "may do more than"),
        ("NOINHERIT", "INSERT ON realms", "the apply role may not"),
    ] {
        let role = format!("v11_bad_{}", Uuid::new_v4().simple());
        let create = format!(
            "CREATE ROLE {role} LOGIN {attributes} PASSWORD '{password}' \
                 IN ROLE rustsso_realm_admin;
             GRANT INSERT, UPDATE ON realms TO {role};
             GRANT INSERT ON reconcile_snapshots TO {role};
             GRANT {also} TO {role}"
        );
        let create = sqlx::raw_sql(AssertSqlSafe(create));
        create.execute(&site.owner).await.unwrap();
        let url = apply.replace(APPLY_ROLE, &role);
        refused(&[(ENV_APPLY_DATABASE_URL, Some(&url))], reason);
        let drop = format!("DROP OWNED BY {role}; DROP ROLE {role}");
        let drop = sqlx::raw_sql(AssertSqlSafe(drop));
        drop.execute(&site.owner).await.unwrap();
    }

    // The keys of the portal are files like every other key.
    let secrets = site.dir.path().join("secrets");
    for file in [PII_KEK_FILE, EMAIL_HASH_KEY_FILE] {
        let key = fs::read(secrets.join(file)).unwrap();
        write_private(&secrets.join(file), "short");
        refused(&[], &format!("secret {file}"));
        fs::remove_file(secrets.join(file)).unwrap();
        refused(&[], &format!("secret {file}"));
        write_private(&secrets.join(file), key);
    }

    // SAML without a signature verifier, and a provider of a realm that insists on passkeys.
    let saml = json!({ "tenant_id": Uuid::nil(), "idp_entity_id": "https://idp.v11.invalid/saml",
        "sso_url": "https://idp.v11.invalid/sso", "sp_entity_id": "https://account.v11.invalid/saml",
        "key_pins": ["ab".repeat(32)] });
    site.providers(&json!([{ "realm": "ecosystem", "slug": "partner", "saml": saml }]));
    refused(&[], "SAML needs a signature verifier");
    let oidc =
        json!({ "issuer": "https://idp.v11.invalid", "client_id": "c", "client_secret": "s" });
    site.providers(&json!([{ "realm": "admin", "slug": "corp", "oidc": oidc }]));
    refused(&[], "optional_step_up");
}
