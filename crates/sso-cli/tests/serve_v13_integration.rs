//! `rustsso serve` with everything 1.2 and 1.3 add, as a deployment runs it: nothing of it is
//! there by default, all of it together is one server (or two on one database), and half of it
//! is none.
//!
//! Every server is the binary itself with exactly the environment a test gives it, on ports of
//! the system's choosing and on the PostgreSQL 16 named by `DATABASE_URL` as a role that owns
//! the schema and may create roles. Every realm is the test's own, and the realm of operators
//! is made by `rustsso bootstrap-admin`. The browser is a software passkey and a cookie.
#![cfg(unix)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufRead as _, BufReader};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use aws_lc_rs::encoding::{AsDer as _, PublicKeyX509Der};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _,
};
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sso_cli::serve::ssf::AuditLog;
use sso_crypto::hash::{pkce_s256_challenge, sha256};
use sso_crypto::{SigningAlgorithm, SigningKey};
use sso_storage::{DbRole, begin_realm_tx, provision_login_role, run_migrations};
use tempfile::TempDir;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::net::TcpStream;
use tokio::sync::OnceCell;
use url::Url;
use uuid::Uuid;

const RP_ID: &str = "v13.invalid";
/// The origin of the portal pages, and of the issuer.
const ORIGIN: &str = "https://account.v13.invalid";
const ADMIN_ORIGIN: &str = "https://admin.v13.invalid";
const DEVICE_PAGE: &str = "https://account.v13.invalid/device";
const CALLBACK: &str = "https://app.v13.invalid/cb";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const FORWARD_AUTH: &str = "/api/authz/forward-auth";
const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";

const PORTAL: &str = "RUSTSSO_PORTAL_ENABLED";
const PORTAL_ORIGIN: &str = "RUSTSSO_PORTAL_ORIGIN";
const IDP: &str = "RUSTSSO_EXTERNAL_IDP_ENABLED";
const ROTATION: &str = "RUSTSSO_JWKS_ROTATION_ENABLED";
const MCP: &str = "RUSTSSO_MCP_OAUTH_ENABLED";
const DEVICE_URI: &str = "RUSTSSO_DEVICE_VERIFICATION_URI";
const RESOURCES: &str = "RUSTSSO_PROTECTED_RESOURCES";
const GATEWAY: &str = "RUSTSSO_FORWARD_AUTH_ENABLED";
const GATEWAY_FILE: &str = "RUSTSSO_FORWARD_AUTH_CONFIG_PATH";
const LIMITS: &str = "RUSTSSO_RATE_LIMIT_ENABLED";
const LIMITS_CONFIG: &str = "RUSTSSO_RATE_LIMIT_CONFIG";
/// What a server without a rate limit logs.
const NO_LIMIT: &str = "no rate limit: set RUSTSSO_RATE_LIMIT_ENABLED=true";
const HA: &str = "RUSTSSO_HA_PG_STORE_ENABLED";
const KEYS_KEY: &str = "RUSTSSO_SIGNING_KEY_ENCRYPTION_KEY";
const SSF: &str = "RUSTSSO_SSF_ENABLED";
const SSF_FILE: &str = "RUSTSSO_SSF_CONFIG_PATH";
const SCIM: &str = "RUSTSSO_SCIM_ENABLED";
const SCIM_FILE: &str = "RUSTSSO_SCIM_CONFIG_PATH";

/// The password of every login role of this file, set once.
static LOGIN: OnceCell<String> = OnceCell::const_new();

fn random_key() -> String {
    URL_SAFE_NO_PAD.encode(sha256(Uuid::new_v4().as_bytes()))
}

fn write_private(path: &Path, content: impl AsRef<[u8]>) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// A deployment: its environment, its realms, and the directory with its files.
struct Site {
    env: BTreeMap<&'static str, String>,
    dir: TempDir,
    root: PathBuf,
    owner: PgPool,
    /// As `rustsso_app`.
    app: PgPool,
    /// The realm of the operators, in the configuration only.
    admin: String,
    /// The realm of everybody else.
    eco: String,
    /// A first-party client of `eco`, which may exchange its tokens for ones of `api`.
    client: String,
    /// The audience of another client: a resource indicator.
    api: String,
    /// The key the SAML provider signs with.
    saml_key: EcdsaKeyPair,
    /// Two tokens of the provisioning client: one reads and writes, one reads.
    scim: [String; 2],
}

impl Site {
    /// One that asks for the admin API, and for nothing else that is optional.
    async fn new() -> Self {
        let url = std::env::var("DATABASE_URL").expect("this needs a disposable PostgreSQL 16");
        let options: PgConnectOptions = url.parse().unwrap();
        let pool = PgPoolOptions::new().max_connections(2);
        let owner = pool.clone().connect_with(options.clone()).await.unwrap();
        let init = || async {
            run_migrations(&owner).await.unwrap();
            let password = format!("v13{}", Uuid::new_v4().simple());
            for role in [DbRole::App, DbRole::RealmAdmin] {
                provision_login_role(&owner, role, &password).await.unwrap();
            }
            password
        };
        let password = LOGIN.get_or_init(init).await;
        let database = |role: &str| {
            let (host, port) = (options.get_host(), options.get_port());
            let name = options.get_database().unwrap();
            format!("postgres://{role}:{password}@{host}:{port}/{name}")
        };
        let app = pool.connect_lazy(&database(DbRole::App.name())).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let of = Uuid::new_v4().simple().to_string();
        let (admin, eco) = (format!("v13-staff-{of}"), format!("v13-eco-{of}"));
        let (client, api) = (format!("v13-{of}"), format!("https://mcp.v13.invalid/{of}"));
        let (config, secrets) = (root.join("config"), root.join("secrets"));
        for sub in ["realms", "apps"] {
            fs::create_dir_all(config.join(sub)).unwrap();
        }
        let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config");
        for (file, realm) in [("admin", &admin), ("ecosystem", &eco)] {
            let text = fs::read_to_string(examples.join(format!("realms/{file}.yaml"))).unwrap();
            let text = text.replace(&format!("realm_id: {file}"), &format!("realm_id: {realm}"));
            fs::write(config.join(format!("realms/{realm}.yaml")), text).unwrap();
            let keys = secrets.join("realms").join(realm);
            fs::create_dir_all(&keys).unwrap();
            let signing = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
            write_private(&keys.join("signing.pk8"), signing.expose_pkcs8_der());
            write_private(&keys.join("mac.key"), random_key());
        }
        for file in ["re-enrollment.key", "subject-digest.key", "email-hash.key"] {
            write_private(&secrets.join(file), random_key());
        }
        write_private(&secrets.join("pii-kek.key"), sha256(of.as_bytes()));
        let text = fs::read_to_string(examples.join("apps/miniapp-global-tool.yaml")).unwrap();
        let text = text.replace("miniapp-global-tool", &client);
        let text = text.replace("realm: ecosystem", &format!("realm: {eco}"));
        fs::write(config.join(format!("apps/{client}.yaml")), text).unwrap();

        sqlx::query("INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec, allow_self_recovery) VALUES ($1, 'ecosystem', 'optional_step_up', 1800, true)")
            .bind(&eco).execute(&owner).await.unwrap();
        for (id, audience, exchange) in [
            (client.clone(), format!("api:{client}"), vec![api.clone()]),
            (format!("{client}-api"), api.clone(), vec![]),
        ] {
            sqlx::query("INSERT INTO clients (client_id, realm_id, tier, audience, redirect_uris, allowed_scopes, allowed_exchange_auds, region_policy_json, auth_methods, config_sha256) VALUES ($1, $2, 'first_party', $3, $4, '{openid,orders:read}', $5, $6, '{passkey}', repeat('0', 64))")
                .bind(id).bind(&eco).bind(audience).bind(vec![CALLBACK.to_owned()]).bind(exchange)
                .bind(json!({"supported_regions": ["KR"], "cross_region_access": "deny"}))
                .execute(&owner).await.unwrap();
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
            ("RUSTSSO_ADMIN_LISTEN_ADDR", "127.0.0.1:0".to_owned()),
            ("RUSTSSO_ADMIN_RP_ORIGIN", ADMIN_ORIGIN.to_owned()),
            ("RUSTSSO_ADMIN_COOKIE_SECRET", random_key()),
        ]);
        Self {
            env,
            dir,
            root,
            owner,
            app,
            admin,
            eco,
            client,
            api,
            saml_key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
            scim: [random_key(), random_key()],
        }
    }

    /// One that asks for everything.
    async fn full() -> Self {
        let mut site = Self::new().await;
        let der: PublicKeyX509Der<'_> = site.saml_key.public_key().as_der().unwrap();
        let der = STANDARD.encode(der.as_ref());
        let pem = format!("-----BEGIN PUBLIC KEY-----\n{der}\n-----END PUBLIC KEY-----\n");
        site.write(
            "idp.json",
            &json!([{ "realm": site.eco, "slug": "partner",
            "jit": { "home_region": "EU", "declared_country": "DE" },
            "saml": { "tenant_id": Uuid::new_v4(), "idp_entity_id": "https://idp.v13.invalid/saml",
                "sp_entity_id": "https://sp.v13.invalid", "sso_url": "https://idp.v13.invalid/sso",
                "public_keys": [pem] } }]),
        );
        site.write(
            "gateway.json",
            &json!({ "default_realm": site.eco,
            "allowed_redirect_hosts": ["account.v13.invalid"], "rules": [
                { "host": "account.v13.invalid", "path_prefix": "/open", "access": "bypass" },
                { "host": "account.v13.invalid", "path_prefix": "/wiki", "access": "one_factor" },
                { "host": "account.v13.invalid", "path_prefix": "/vault", "access": "two_factor" },
            ] }),
        );
        site.write(
            "ssf.json",
            &json!([{ "realm": site.eco, "stream_id": "crm",
            // It resolves nowhere: a delivery is attempted, fails and is logged.
            "endpoint_url": "https://crm.v13.invalid/events", "audience": "https://crm.v13.invalid",
            "events": ["session-revoked", "credential-change"], "bearer_token": random_key() }]),
        );
        let client = |token: &str, scopes: Value| {
            let digest = sha256(token.as_bytes())
                .map(|byte| format!("{byte:02x}"))
                .concat();
            let until = OffsetDateTime::now_utc() + time::Duration::hours(1);
            json!({ "realm": site.eco, "provider": "b2b_oidc:external:hr", "home_region": "KR",
                "declared_country": "KR", "token_sha256": digest, "scopes": scopes,
                "expires_at": until.format(&Rfc3339).unwrap() })
        };
        let [writer, reader] = &site.scim;
        site.write(
            "scim.json",
            &json!([
                client(writer, json!(["scim:read", "scim:write"])),
                client(reader, json!(["scim:read"])),
            ]),
        );

        let on = || "true".to_owned();
        let file = |name: &str| site.root.join(name).to_str().unwrap().to_owned();
        let introspect = json!({ "max_requests": 3, "window_secs": 3600 });
        let limits = json!({ "limits": { "oauth_introspect":
            { "per_ip": introspect, "per_account": introspect } } });
        let resources = json!({ site.eco.as_str():
            { "resource": site.api, "scopes": ["orders:read"] } });
        let settings = [
            (PORTAL, on()),
            (PORTAL_ORIGIN, ORIGIN.to_owned()),
            ("RUSTSSO_OIDC_CONSENT_HMAC_KEY", random_key()),
            (
                "RUSTSSO_PORTAL_SIGNUP_MODES",
                json!({ site.eco.as_str(): "invite_only" }).to_string(),
            ),
            ("RUSTSSO_PORTAL_HOME_REGION", "KR".to_owned()),
            ("RUSTSSO_PORTAL_DECLARED_COUNTRY", "KR".to_owned()),
            (IDP, on()),
            ("RUSTSSO_EXTERNAL_IDP_ORIGIN", ORIGIN.to_owned()),
            ("RUSTSSO_EXTERNAL_IDP_STATE_KEY", random_key()),
            ("RUSTSSO_EXTERNAL_IDP_CONFIG_PATH", file("idp.json")),
            (ROTATION, on()),
            (MCP, on()),
            (DEVICE_URI, DEVICE_PAGE.to_owned()),
            (RESOURCES, resources.to_string()),
            (GATEWAY, on()),
            (GATEWAY_FILE, file("gateway.json")),
            (LIMITS, on()),
            (LIMITS_CONFIG, limits.to_string()),
            (HA, on()),
            (KEYS_KEY, random_key()),
            (SSF, on()),
            (SSF_FILE, file("ssf.json")),
            (SCIM, on()),
            (SCIM_FILE, file("scim.json")),
        ];
        site.env.extend(settings);
        site
    }

    fn write(&self, name: &str, content: &Value) {
        write_private(&self.root.join(name), content.to_string());
    }

    /// Runs `rustsso` with `args` as whoever installs it does, on the database of its owner:
    /// what it printed.
    fn run(&self, args: &[&str]) -> Result<String, String> {
        let output = Command::new(env!("CARGO_BIN_EXE_rustsso"))
            .args(args)
            .env_clear()
            .env("DATABASE_URL", std::env::var("DATABASE_URL").unwrap())
            .current_dir(self.dir.path())
            .output()
            .unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        let (out, err) = (text(output.stdout), text(output.stderr));
        if output.status.success() {
            Ok(out)
        } else {
            Err(err)
        }
    }

    /// The bootstrap token of the first operator.
    fn bootstrap(&self) -> String {
        let args = ["bootstrap-admin", "--realm", &self.admin];
        let region = ["--home-region", "KR", "--country", "KR"];
        let printed = self.run(&[&args[..], &region].concat()).unwrap();
        printed.lines().last().unwrap().to_owned()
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
            said: String::new(),
        };
        loop {
            let line = match server.lines.recv_timeout(Duration::from_secs(60)) {
                Ok(line) => line,
                Err(RecvTimeoutError::Disconnected) => {
                    let code = server.child.wait().unwrap().code();
                    return Err((
                        code.expect("an exit code"),
                        std::mem::take(&mut server.said),
                    ));
                }
                Err(RecvTimeoutError::Timeout) => {
                    panic!("neither listened nor exited: {}", server.said)
                }
            };
            let mut fields = line.split_whitespace();
            let addr = fields.find_map(|field| field.strip_prefix("addr=")?.parse().ok());
            if line.contains("rustsso admin is serving") {
                server.admin = addr.unwrap();
            } else if line.contains("rustsso is serving") {
                server.public = addr.unwrap();
                return Ok(server);
            }
            server.said.push_str(&line);
        }
    }

    fn start(&self) -> Server {
        let started = self.try_start(&[]);
        started.unwrap_or_else(|(code, said)| panic!("serve exited with {code}: {said}"))
    }

    /// [`Self::start`], once there is a realm of operators to serve.
    fn start_after_bootstrap(&self) -> Server {
        self.bootstrap();
        self.start()
    }

    /// How often `event` is in the audit log of `realm`.
    async fn events(&self, realm: &str, event: &str) -> i64 {
        let mut tx = begin_realm_tx(&self.owner, realm).await.unwrap();
        let count = "SELECT count(*) FROM audit_events WHERE realm_id = $1 AND event_type = $2";
        let count = sqlx::query_scalar(count).bind(realm).bind(event);
        count.fetch_one(&mut *tx).await.unwrap()
    }

    /// Lets no `event` of the operators' realm into the audit log until
    /// [`Self::accept_events`].
    async fn refuse_event(&self, event: &str) {
        let name = self.trigger();
        let realm = &self.admin;
        let sql = format!(
            "CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS \
                 $$ BEGIN RAISE EXCEPTION 'the test refuses this event'; END $$; \
             CREATE TRIGGER {name} BEFORE INSERT ON audit_events FOR EACH ROW \
                 WHEN (NEW.realm_id = '{realm}' AND NEW.event_type = '{event}') \
                 EXECUTE FUNCTION {name}();"
        );
        let sql = sqlx::raw_sql(sqlx::AssertSqlSafe(sql));
        sql.execute(&self.owner).await.unwrap();
    }

    async fn accept_events(&self) {
        let name = self.trigger();
        let sql = format!("DROP TRIGGER {name} ON audit_events; DROP FUNCTION {name}();");
        let sql = sqlx::raw_sql(sqlx::AssertSqlSafe(sql));
        sql.execute(&self.owner).await.unwrap();
    }

    fn trigger(&self) -> String {
        format!("refuse_{}", self.admin.replace('-', "_"))
    }

    /// `kid` and state of the keys of the operators' realm in the database.
    async fn keys(&self) -> Vec<(String, String)> {
        let keys = "SELECT kid, state FROM realm_signing_keys WHERE realm_id = $1 ORDER BY kid";
        let keys = sqlx::query_as(keys).bind(&self.admin);
        keys.fetch_all(&self.owner).await.unwrap()
    }

    /// The first operator: enrolled with a bootstrap token, and signed in.
    async fn operator(&self, server: &Server) -> Session {
        let (page, passkey) = ((server.admin, ADMIN_ORIGIN), SoftPasskey::new(ADMIN_ORIGIN));
        let token = self.bootstrap();
        let start = json!({ "token": token });
        let started = post(page, "/admin/v1/bootstrap/start", None, &start).await;
        assert_eq!(started.status, 200, "{}", started.body);
        let credential = passkey.enrol(&started.body["options"]["publicKey"]);
        let finish = json!({ "token": token, "challenge_id": started.body["challenge_id"],
            "credential": credential, "label": "first key" });
        let finished = post(page, "/admin/v1/bootstrap/finish", None, &finish).await;
        assert_eq!(finished.status, 200, "{}", finished.body);
        assert_eq!(finished.body["label"], "first key");
        assert!(finished.headers.get("set-cookie").is_none());
        // Once is all: neither step takes the token again, nor is there another.
        for (step, body) in [("start", &start), ("finish", &finish)] {
            let again = post(page, &format!("/admin/v1/bootstrap/{step}"), None, body).await;
            again.refused(401, "invalid_bootstrap_token");
        }
        let args = ["bootstrap-admin", "--realm", &self.admin];
        let region = ["--home-region", "KR", "--country", "KR"];
        let more = self.run(&[&args[..], &region].concat()).unwrap_err();
        assert!(more.contains("already has an operator passkey"), "{more}");
        assert_eq!(self.events(&self.admin, "admin.bootstrap.redeem").await, 1);

        ceremony(page, "/admin/v1/session", json!({}), |options| {
            passkey.assertion(options)
        })
        .await
    }

    /// Somebody who signed up in `eco` with the invitation `code`, and is signed in.
    async fn user(&self, server: &Server, code: &str) -> Session {
        let (page, passkey) = ((server.public, ORIGIN), SoftPasskey::new(ORIGIN));
        let below = |path: &str| format!("/auth/v1/realms/{}/{path}", self.eco);
        let email = format!("{}@example.com", Uuid::new_v4().simple());
        let invited = json!({ "email": email, "invite_code": code });
        let enrol = |options: &Value| passkey.enrol(options);
        ceremony(page, &below("signup"), invited, enrol).await;
        let assert = |options: &Value| passkey.assertion(options);
        ceremony(page, &below("login/passkey"), json!({}), assert).await
    }

    /// `path?pairs` of the OAuth endpoints of `eco`.
    fn oauth(&self, endpoint: &str, pairs: &[(&str, &str)]) -> String {
        let base = format!("{ORIGIN}/realms/{}/oauth2/{endpoint}", self.eco);
        let url = Url::parse_with_params(&base, pairs).unwrap();
        format!("{}?{}", url.path(), url.query().unwrap())
    }

    /// The form `pairs` sent to an OAuth endpoint of `eco`, as no browser.
    async fn send(&self, to: &Server, endpoint: &str, pairs: &[(&str, &str)]) -> Answer {
        self.send_with(to, endpoint, pairs, None).await
    }

    async fn send_with(
        &self,
        server: &Server,
        endpoint: &str,
        pairs: &[(&str, &str)],
        proof: Option<&str>,
    ) -> Answer {
        let path = format!("/realms/{}/oauth2/{endpoint}", self.eco);
        let request = Request::post(path).header("host", "x");
        let request = request.header("content-type", "application/x-www-form-urlencoded");
        let request = proof
            .into_iter()
            .fold(request, |request, proof| request.header("dpop", proof));
        http(server.public, request.body(form(pairs)).unwrap()).await
    }

    /// The authorization request of the client, for a token of `api`.
    fn wanted(&self) -> Vec<(&'static str, String)> {
        vec![
            ("response_type", "code".to_owned()),
            ("client_id", self.client.clone()),
            ("redirect_uri", CALLBACK.to_owned()),
            ("scope", "openid orders:read".to_owned()),
            ("state", "s1".to_owned()),
            ("resource", self.api.clone()),
            ("code_challenge", pkce_s256_challenge(VERIFIER)),
            ("code_challenge_method", "S256".to_owned()),
        ]
    }

    /// One SCIM request with `token`.
    async fn scim(
        &self,
        server: &Server,
        (method, path): (Method, &str),
        token: &str,
        body: Option<Value>,
    ) -> Answer {
        let path = format!("/realms/{}/scim/v2/{path}", self.eco);
        let request = Request::builder().method(method).uri(path);
        let request = request.header("host", "x");
        let request = request.header("authorization", format!("Bearer {token}"));
        let request = request.header("content-type", "application/scim+json");
        let body = body.map_or(Body::empty(), |body| Body::from(body.to_string()));
        http(server.public, request.body(body).unwrap()).await
    }

    /// Leaves for the SAML provider: the state-binding cookie and the request id.
    async fn leave_saml(&self, server: &Server) -> (String, String) {
        let start = format!("/auth/v1/realms/{}/idp/partner/start", self.eco);
        let started = get(server.public, &start, None).await;
        let cookie = started.headers["set-cookie"].to_str().unwrap();
        let cookie = cookie.split(';').next().unwrap().to_owned();
        let location: Url = started.headers["location"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let query: HashMap<_, _> = location.query_pairs().into_owned().collect();
        // One stored DEFLATE block: five bytes, then the document.
        let request = STANDARD.decode(&query["SAMLRequest"]).unwrap().split_off(5);
        let request = String::from_utf8(request).unwrap();
        let id = request.split_once(" ID=\"").unwrap().1.split('"').next();
        (cookie, id.unwrap().to_owned())
    }

    /// The response to the request `id`, with an XML signature of `key` over the assertion.
    fn saml(&self, id: &str, key: &EcdsaKeyPair) -> String {
        let acs = format!("{ORIGIN}/auth/v1/realms/{}/saml/partner/acs", self.eco);
        let now = OffsetDateTime::now_utc();
        let at = |secs| (now + time::Duration::seconds(secs)).format(&Rfc3339);
        let (from, until) = (at(-60).unwrap(), at(300).unwrap());
        let dsig = "http://www.w3.org/2000/09/xmldsig#";
        let assertion = Uuid::new_v4().simple();
        let head = format!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_{assertion}" Version="2.0"><saml:Issuer>https://idp.v13.invalid/saml</saml:Issuer>"#
        );
        let tail = format!(
            r#"<saml:Subject><saml:NameID>employee-1</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{id}" NotOnOrAfter="{until}" Recipient="{acs}"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{from}" NotOnOrAfter="{until}"><saml:AudienceRestriction><saml:Audience>https://sp.v13.invalid</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion>"#
        );
        let digest = STANDARD.encode(sha256(format!("{head}{tail}").as_bytes()));
        let algorithm =
            |name: &str, uri: &str| format!(r#"<ds:{name} Algorithm="{uri}"></ds:{name}>"#);
        let c14n = "http://www.w3.org/2001/10/xml-exc-c14n#";
        // Written in canonical form, so that what is signed is what is sent.
        let info = [
            format!(r#"<ds:SignedInfo xmlns:ds="{dsig}">"#),
            algorithm("CanonicalizationMethod", c14n),
            algorithm(
                "SignatureMethod",
                "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
            ),
            format!(r##"<ds:Reference URI="#_{assertion}"><ds:Transforms>"##),
            algorithm("Transform", &format!("{dsig}enveloped-signature")),
            algorithm("Transform", c14n),
            "</ds:Transforms>".to_owned(),
            algorithm("DigestMethod", "http://www.w3.org/2001/04/xmlenc#sha256"),
            format!("<ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"),
        ]
        .concat();
        let value = key.sign(&SystemRandom::new(), info.as_bytes()).unwrap();
        let value = STANDARD.encode(value);
        format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r1" Version="2.0" Destination="{acs}" InResponseTo="{id}"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{head}<ds:Signature xmlns:ds="{dsig}">{info}<ds:SignatureValue>{value}</ds:SignatureValue></ds:Signature>{tail}</samlp:Response>"#
        )
    }

    async fn acs(&self, server: &Server, cookie: &str, xml: &str) -> Answer {
        let path = format!("/auth/v1/realms/{}/saml/partner/acs", self.eco);
        let request = Request::post(path)
            .header("host", "x")
            .header("cookie", cookie)
            .header("content-type", "application/x-www-form-urlencoded");
        let body = form(&[
            ("SAMLResponse", &STANDARD.encode(xml)),
            ("RelayState", "/account"),
        ]);
        http(server.public, request.body(body).unwrap()).await
    }
}

fn form(pairs: &[(&str, &str)]) -> Body {
    let form = Url::parse_with_params(ORIGIN, pairs).unwrap();
    Body::from(form.query().unwrap_or_default().to_owned())
}

/// A running `rustsso serve`, killed when dropped.
struct Server {
    child: Child,
    lines: Receiver<String>,
    public: SocketAddr,
    admin: SocketAddr,
    /// What it logged before it listened.
    said: String,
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

/// `method` on `path` of the private listener, as the console makes it, with no body.
async fn act(server: &Server, method: Method, path: &str, who: &Session, body: &str) -> Answer {
    let request = Request::builder().method(method).uri(path);
    let request = request.header("host", "x").header("origin", ADMIN_ORIGIN);
    let request = request.header("cookie", &who.cookie);
    let request = request.header("x-csrf-token", &who.csrf);
    let body = Body::from(body.to_owned());
    http(server.admin, request.body(body).unwrap()).await
}

/// What the gateway says to a browser that asks for `path` of the portal's host.
async fn knock(server: &Server, path: &str, who: Option<&Session>, accept: &str) -> Answer {
    let request = Request::get(FORWARD_AUTH)
        .header("host", "x")
        .header("cookie", who.map_or("", |who| &who.cookie))
        .header("accept", accept)
        .header("x-forwarded-method", "GET")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "account.v13.invalid")
        .header("x-forwarded-uri", path);
    http(server.public, request.body(Body::empty()).unwrap()).await
}

/// The `kid`s `realm` publishes, in no order.
async fn kids(server: &Server, realm: &str) -> Vec<String> {
    let path = format!("/realms/{realm}/.well-known/jwks.json");
    let answer = get(server.public, &path, None).await;
    assert_eq!(answer.status, 200);
    let keys = answer.body["keys"].as_array().unwrap().iter();
    keys.map(|key| key["kid"].as_str().unwrap().to_owned())
        .collect()
}

/// The claims of a JWT, which nobody verified.
fn claims(token: &Value) -> Value {
    let payload = token.as_str().unwrap().split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

/// A `DPoP` proof of `key` for a `POST` to `url`, and the thumbprint of the key.
fn prove(key: &EcdsaKeyPair, url: &str) -> (String, String) {
    let point = key.public_key().as_ref();
    let [x, y] = [&point[1..33], &point[33..]].map(|part| URL_SAFE_NO_PAD.encode(part));
    let part = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let jwk = json!({ "kty": "EC", "crv": "P-256", "x": x, "y": y });
    let head = part(json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": jwk }));
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let body = part(json!({ "jti": Uuid::new_v4(), "htm": "POST", "htu": url, "iat": now }));
    let signed = format!("{head}.{body}");
    let signature = key.sign(&SystemRandom::new(), signed.as_bytes()).unwrap();
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let thumbprint = URL_SAFE_NO_PAD.encode(sha256(canonical.as_bytes()));
    let signature = URL_SAFE_NO_PAD.encode(signature);
    (format!("{signed}.{signature}"), thumbprint)
}

/// A P-256 key that answers passkey ceremonies as a browser on `origin`.
struct SoftPasskey {
    origin: &'static str,
    key: EcdsaKeyPair,
    id: [u8; 32],
    user_handle: OnceLock<Value>,
}

fn authenticator_data(flags: u8) -> Vec<u8> {
    [sha256(RP_ID.as_bytes()).as_slice(), &[flags, 0, 0, 0, 0]].concat()
}

impl SoftPasskey {
    fn new(origin: &'static str) -> Self {
        Self {
            origin,
            key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap(),
            id: sha256(Uuid::new_v4().as_bytes()),
            user_handle: OnceLock::new(),
        }
    }

    fn client_data(&self, kind: &str, options: &Value) -> Vec<u8> {
        let challenge = &options["challenge"];
        let data = json!({ "type": kind, "challenge": challenge, "origin": self.origin });
        data.to_string().into_bytes()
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
            "clientDataJSON": URL_SAFE_NO_PAD.encode(self.client_data("webauthn.create", options)),
        }))
    }

    fn assertion(&self, options: &Value) -> Value {
        let client_data = self.client_data("webauthn.get", options);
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
    page: (SocketAddr, &str),
    path: &str,
    body: Value,
    answer: impl Fn(&Value) -> Value,
) -> Session {
    let started = post(page, &format!("{path}/start"), None, &body).await;
    assert_eq!(started.status, 200, "{}", started.body);
    let credential = answer(&started.body["options"]["publicKey"]);
    let body = json!({ "challenge_id": started.body["challenge_id"], "credential": credential });
    let finished = post(page, &format!("{path}/finish"), None, &body).await;
    assert_eq!(finished.status, 200, "{}", finished.body);
    let cookie = finished.headers["set-cookie"].to_str().unwrap();
    Session {
        cookie: cookie.split(';').next().unwrap().to_owned(),
        csrf: finished.body["csrf_token"].as_str().unwrap().to_owned(),
    }
}

/// Every route of 1.2 and 1.3 on the public listener.
fn additions(eco: &str) -> Vec<(Method, String)> {
    let below = |path: &str| format!("/realms/{eco}/{path}");
    let one = |kind| below(&format!("scim/v2/{kind}/{}", Uuid::nil()));
    [
        (Method::POST, below("oauth2/par")),
        (Method::POST, below("oauth2/device_authorization")),
        (Method::GET, format!("/auth/v1/realms/{eco}/device")),
        (Method::POST, format!("/auth/v1/realms/{eco}/device")),
        (Method::GET, below(".well-known/oauth-protected-resource")),
        (Method::GET, below(".well-known/ssf-configuration")),
        (Method::GET, FORWARD_AUTH.to_owned()),
        (Method::GET, below("scim/v2/Users")),
        (Method::POST, below("scim/v2/Users")),
        (Method::DELETE, one("Users")),
        (Method::GET, below("scim/v2/Groups")),
        (Method::PATCH, one("Groups")),
    ]
    .to_vec()
}

#[tokio::test(flavor = "multi_thread")]
async fn by_default_nothing_of_it_is_there() {
    let site = Site::new().await;
    site.bootstrap();
    let mut leftover: Vec<_> = [MCP, GATEWAY, LIMITS, HA, SSF, SCIM]
        .map(|name| (name, Some("false")))
        .to_vec();
    // The switches decide, not what lies around.
    leftover.extend([
        (DEVICE_URI, Some("nonsense")),
        (RESOURCES, Some("nonsense")),
        (GATEWAY_FILE, Some("nonsense")),
        (LIMITS_CONFIG, Some("nonsense")),
        (SSF_FILE, Some("nonsense")),
        (SCIM_FILE, Some("nonsense")),
    ]);
    for changes in [&[][..], &leftover] {
        let started = site.try_start(changes);
        let server = started.unwrap_or_else(|said| panic!("{said:?}"));
        // Without a limit it starts, and says so once.
        assert_eq!(server.said.matches(NO_LIMIT).count(), 1, "{}", server.said);
        for (method, path) in additions(&site.eco) {
            let request = Request::builder().method(method.clone()).uri(&path);
            let request = request.header("host", "x").body(Body::empty());
            let answer = http(server.public, request.unwrap()).await;
            assert_eq!(answer.status, 404, "{method} {path}: {}", answer.body);
        }
        // The console's are on the private listener only, and open to nobody unknown.
        for path in ["invites", "organizations"] {
            let path = format!("/admin/v1/realms/{}/{path}", site.eco);
            get(server.public, &path, None)
                .await
                .refused(404, "not_found");
            get(server.admin, &path, None)
                .await
                .refused(401, "unauthenticated");
        }
        let start = "/admin/v1/bootstrap/start";
        let token = json!({ "token": random_key() });
        let public = post((server.public, ORIGIN), start, None, &token).await;
        public.refused(404, "not_found");
        let private = post((server.admin, ADMIN_ORIGIN), start, None, &token).await;
        private.refused(401, "invalid_bootstrap_token");

        // What was there answers as before, and says nothing new about itself.
        let path = format!("/realms/{}/.well-known/openid-configuration", site.eco);
        let discovery = get(server.public, &path, None).await.body;
        assert_eq!(discovery["issuer"], format!("{ORIGIN}/realms/{}", site.eco));
        for name in [
            "pushed_authorization_request_endpoint",
            "device_authorization_endpoint",
            "dpop_signing_alg_values_supported",
        ] {
            assert!(discovery.get(name).is_none(), "{name}: {discovery}");
        }
        let wanted = site.wanted();
        let pairs: Vec<_> = wanted.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let asked = get(server.public, &site.oauth("authorize", &pairs), None).await;
        let back: Url = asked.headers["location"].to_str().unwrap().parse().unwrap();
        assert_eq!(param(&back, "error").as_deref(), Some("login_required"));
        let machine = [("grant_type", "client_credentials"), ("audience", "api:x")];
        let machine = site.send(&server, "token", &machine).await;
        machine.refused(401, "invalid_client");
        let grant = [("grant_type", DEVICE_GRANT), ("client_id", &site.client)];
        let device = site.send(&server, "token", &grant).await;
        device.refused(400, "unsupported_grant_type");
        for _ in 0..5 {
            let introspected = site.send(&server, "introspect", &[("token", "x")]).await;
            assert_eq!(introspected.status, 401, "{}", introspected.body);
        }
        assert_eq!(kids(&server, &site.eco).await.len(), 1);
        assert_eq!(get(server.public, "/readyz", None).await.status, 200);
    }
}

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "one sitting of an operator")]
async fn the_first_operator_enrols_and_manages_invitations_and_organizations() {
    let site = Site::full().await;
    // Asking again before anybody enrolled replaces the token.
    let replaced = json!({ "token": site.bootstrap() });
    let server = site.start();
    let page = (server.admin, ADMIN_ORIGIN);
    let start = "/admin/v1/bootstrap/start";
    let elsewhere = post((server.admin, ORIGIN), start, None, &replaced).await;
    assert_eq!(elsewhere.status, 403, "{}", elsewhere.body);
    let operator = site.operator(&server).await;
    let old = post(page, start, None, &replaced).await;
    old.refused(401, "invalid_bootstrap_token");

    let below = |path: &str| format!("/admin/v1/realms/{}/{path}", site.eco);
    let invites = below("invites");
    let wanted = json!({ "allowed_email": "Guest@Example.com", "max_uses": 2, "ttl_secs": 3600 });
    let nobody = post(page, &invites, None, &wanted).await;
    nobody.refused(401, "unauthenticated");
    let foreign = post((server.admin, ORIGIN), &invites, Some(&operator), &wanted).await;
    assert_eq!(foreign.status, 403, "{}", foreign.body);
    let forged = Session {
        cookie: operator.cookie.clone(),
        csrf: random_key(),
    };
    let forged = post(page, &invites, Some(&forged), &wanted).await;
    assert_eq!(forged.status, 403, "{}", forged.body);
    let extra = json!({ "max_uses": 1, "ttl_secs": 60, "role": "admin" });
    let extra = post(page, &invites, Some(&operator), &extra).await;
    extra.refused(400, "invalid_request");
    let staff = format!("/admin/v1/realms/{}/invites", site.admin);
    let staff = post(page, &staff, Some(&operator), &wanted).await;
    staff.refused(409, "realm_not_invitable");
    let unknown = "/admin/v1/realms/v13-nowhere/invites";
    let unknown = post(page, unknown, Some(&operator), &wanted).await;
    unknown.refused(403, "forbidden");

    let created = post(page, &invites, Some(&operator), &wanted).await;
    assert_eq!(created.status, 200, "{}", created.body);
    let mut invite = created.body.clone();
    let code = invite.as_object_mut().unwrap().remove("code").unwrap();
    assert_eq!(code.as_str().unwrap().len(), 43);
    let names = |body: &Value| -> Vec<String> {
        let mut names: Vec<_> = body.as_object().unwrap().keys().cloned().collect();
        names.sort();
        names
    };
    let columns = [
        "allowed_email",
        "created_at",
        "expires_at",
        "id",
        "max_uses",
        "revoked_at",
        "use_count",
    ];
    assert_eq!(names(&invite), columns);
    // The command line sees what the console made, and the other way round.
    let listed = site.run(&["invite", "list", "--realm", &site.eco]).unwrap();
    assert!(listed.contains(invite["id"].as_str().unwrap()), "{listed}");
    assert!(!listed.contains(code.as_str().unwrap()));
    let made = site
        .run(&["invite", "create", "--realm", &site.eco])
        .unwrap();
    let made: Value = serde_json::from_str(&made).unwrap();
    let first = get(server.admin, &format!("{invites}?limit=1"), Some(&operator)).await;
    assert_eq!(names(&first.body), ["items", "limit", "next_cursor"]);
    assert_eq!(first.body["items"][0]["id"], made["id"], "{}", first.body);
    let cursor = first.body["next_cursor"].as_str().unwrap();
    let next = format!("{invites}?limit=1&cursor={cursor}");
    let next = get(server.admin, &next, Some(&operator)).await;
    assert_eq!(
        next.body,
        json!({ "items": [invite], "limit": 1, "next_cursor": null })
    );

    let one = format!("{invites}/{}", invite["id"].as_str().unwrap());
    let body = act(&server, Method::DELETE, &one, &operator, "{}").await;
    body.refused(400, "invalid_request");
    let revoked = act(&server, Method::DELETE, &one, &operator, "").await;
    assert_eq!(revoked.status, 200, "{}", revoked.body);
    assert!(revoked.body["revoked_at"].is_string());
    let args = ["invite", "revoke", "--realm", &site.eco, "--id"];
    let id = made["id"].as_str().unwrap();
    site.run(&[&args[..], &[id]].concat()).unwrap();

    let organizations = below("organizations");
    let empty = get(server.admin, &organizations, Some(&operator)).await;
    assert_eq!(
        (&empty.body["items"], &empty.body["next_cursor"]),
        (&json!([]), &Value::Null)
    );
    let acme = json!({ "slug": "acme", "display_name": "Acme Ltd" });
    let created = post(page, &organizations, Some(&operator), &acme).await;
    assert_eq!(created.status, 200, "{}", created.body);
    let columns = ["created_at", "display_name", "id", "slug", "status"];
    assert_eq!(names(&created.body), columns);
    assert_eq!(created.body["status"], "active");
    let twice = post(page, &organizations, Some(&operator), &acme).await;
    twice.refused(409, "slug_taken");
    let listed = get(server.admin, &organizations, Some(&operator)).await;
    assert_eq!(listed.body["items"], json!([created.body]));

    // A verification that is not fresh reads, and changes nothing.
    sqlx::query("UPDATE admin_sessions SET uv_verified_at = now() - interval '16 minutes', auth_time = now() - interval '16 minutes' WHERE realm_id = $1")
        .bind(&site.admin).execute(&site.owner).await.unwrap();
    for (path, body) in [(&invites, &wanted), (&organizations, &acme)] {
        assert_eq!(get(server.admin, path, Some(&operator)).await.status, 200);
        let stale = post(page, path, Some(&operator), body).await;
        stale.refused(403, "step_up_required");
    }
    for (realm, event) in [
        (&site.admin, "admin.invite.created"),
        (&site.admin, "admin.invite.revoked"),
        (&site.admin, "admin.organization.created"),
        (&site.eco, "realm.organization.create"),
    ] {
        assert_eq!(site.events(realm, event).await, 1, "{event}");
    }
}

/// An invitation for one person, by the command line.
fn invitation(site: &Site) -> String {
    let made = site
        .run(&["invite", "create", "--realm", &site.eco])
        .unwrap();
    let made: Value = serde_json::from_str(&made).unwrap();
    made["code"].as_str().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "one authorization, end to end")]
async fn an_mcp_client_is_authorized_across_two_instances() {
    let site = Site::full().await;
    site.bootstrap();
    let (one, two) = (site.start(), site.start());
    let who = site.user(&one, &invitation(&site)).await;
    let page = (two.public, ORIGIN);
    let issuer = format!("{ORIGIN}/realms/{}", site.eco);

    let path = format!("/realms/{}/.well-known/oauth-protected-resource", site.eco);
    let resource = get(one.public, &path, None).await.body;
    assert_eq!(resource["resource"], site.api);
    assert_eq!(resource["authorization_servers"], json!([issuer]));
    let staff = format!(
        "/realms/{}/.well-known/oauth-protected-resource",
        site.admin
    );
    get(one.public, &staff, None)
        .await
        .refused(404, "not_found");
    let path = format!("/realms/{}/.well-known/openid-configuration", site.eco);
    let discovery = get(one.public, &path, None).await.body;
    let endpoint = |name: &str| format!("{issuer}/oauth2/{name}");
    let par = &discovery["pushed_authorization_request_endpoint"];
    assert_eq!(par, &endpoint("par"), "{discovery}");
    let device = &discovery["device_authorization_endpoint"];
    assert_eq!(device, &endpoint("device_authorization"));

    // Pushed to one instance with a proof of a key, authorized at the other, redeemed at the
    // first, and with that key only.
    let wanted = site.wanted();
    let pairs: Vec<_> = wanted.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let foreign: Vec<_> = pairs
        .iter()
        .map(|&(k, v)| {
            (
                k,
                if k == "resource" {
                    "https://other.invalid/"
                } else {
                    v
                },
            )
        })
        .collect();
    let refused = site.send(&one, "par", &foreign).await;
    refused.refused(400, "invalid_target");
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let (proof, _) = prove(&key, &endpoint("par"));
    let pushed = site.send_with(&one, "par", &pairs, Some(&proof)).await;
    assert_eq!(pushed.status, 201, "{}", pushed.body);
    let stored = "SELECT payload::text FROM ephemeral_state_entries \
                  WHERE realm_id = $1 AND payload::text LIKE '%dpop_jkt%'";
    let stored = sqlx::query_scalar::<_, String>(stored).bind(&site.eco);
    let stored = stored.fetch_all(&site.owner).await.unwrap();
    assert_eq!(stored.len(), 1);
    let request_uri = pushed.body["request_uri"].as_str().unwrap();
    let ask = [
        ("client_id", site.client.as_str()),
        ("request_uri", request_uri),
    ];
    let ask = site.oauth("authorize", &ask);
    let consent = get(two.public, &ask, Some(&who)).await.location();
    assert_eq!(target(&consent), format!("{ORIGIN}/consent"));
    let consent = param(&consent, "consent_id").unwrap();
    // The consent is asked for at one instance and given at the other.
    let approve = json!({ "decision": "approve" });
    let path = format!("/auth/v1/consent/{consent}");
    let decided = post((one.public, ORIGIN), &path, Some(&who), &approve).await;
    assert_eq!(decided.status, 200, "{}", decided.body);
    let back: Url = decided.body["redirect_uri"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        (target(&back), param(&back, "iss")),
        (CALLBACK, Some(issuer.clone()))
    );
    let code = param(&back, "code").unwrap();
    let redeem = [
        ("grant_type", "authorization_code"),
        ("client_id", &site.client),
        ("code", &code),
        ("redirect_uri", CALLBACK),
        ("code_verifier", VERIFIER),
        ("resource", &site.api),
    ];
    let (proof, thumbprint) = prove(&key, &endpoint("token"));
    assert!(stored[0].contains(&thumbprint), "{stored:?}");
    let tokens = site.send_with(&two, "token", &redeem, Some(&proof)).await;
    assert_eq!(tokens.status, 200, "{}", tokens.body);
    assert_eq!(tokens.body["token_type"], "DPoP");
    let access = claims(&tokens.body["access_token"]);
    assert_eq!(
        (&access["aud"], &access["cnf"]["jkt"]),
        (&json!(site.api), &json!(thumbprint))
    );
    // A proof counts once, wherever it is shown; so does the code, and the pushed request.
    let replayed = site.send_with(&one, "token", &redeem, Some(&proof)).await;
    replayed.refused(400, "invalid_dpop_proof");
    let (proof, _) = prove(&key, &endpoint("token"));
    let again = site.send_with(&one, "token", &redeem, Some(&proof)).await;
    again.refused(400, "invalid_grant");
    let spent = get(one.public, &ask, Some(&who)).await;
    assert_ne!(spent.status, 303, "a pushed request is spent with its code");

    // A device: opened at one instance, approved at the other, polled at the first.
    let ask = [
        ("client_id", site.client.as_str()),
        ("scope", "openid orders:read"),
    ];
    let opened = site.send(&one, "device_authorization", &ask).await;
    assert_eq!(opened.status, 200, "{}", opened.body);
    assert_eq!(opened.body["verification_uri"], DEVICE_PAGE);
    let poll = [
        ("grant_type", DEVICE_GRANT),
        ("client_id", &site.client),
        ("device_code", opened.body["device_code"].as_str().unwrap()),
    ];
    let waiting = site.send(&one, "token", &poll).await;
    waiting.refused(400, "authorization_pending");
    let path = format!("/auth/v1/realms/{}/device", site.eco);
    let user_code = opened.body["user_code"].as_str().unwrap();
    let stored = "SELECT concat_ws(' ', state_key, payload) FROM ephemeral_state_entries \
                  WHERE realm_id = $1 AND namespace = 'device_code'";
    let stored = sqlx::query_scalar::<_, String>(stored).bind(&site.eco);
    let stored = stored.fetch_all(&site.owner).await.unwrap();
    assert_eq!(stored.len(), 2, "{stored:?}");
    let plain = URL_SAFE_NO_PAD.encode(sha256(user_code.as_bytes()));
    for entry in stored {
        assert!(!entry.contains(user_code) && !entry.contains(&plain));
    }
    let shown = format!("{path}?user_code={user_code}");
    get(two.public, &shown, None)
        .await
        .refused(401, "unauthenticated");
    let shown = get(two.public, &shown, Some(&who)).await;
    assert_eq!(shown.body["client_id"], site.client, "{}", shown.body);
    assert_eq!(shown.body["user_code"], user_code, "{}", shown.body);
    let answer = json!({ "user_code": user_code, "approve": true });
    let stranger = post((two.public, ADMIN_ORIGIN), &path, Some(&who), &answer).await;
    assert_eq!(stranger.status, 403, "{}", stranger.body);
    let approved = post(page, &path, Some(&who), &answer).await;
    assert_eq!(approved.status, 204, "{}", approved.body);
    tokio::time::sleep(Duration::from_secs(5)).await; // the interval of the grant
    let tokens = site.send(&two, "token", &poll).await;
    assert_eq!(tokens.status, 200, "{}", tokens.body);
    let own = tokens.body["access_token"].as_str().unwrap();
    assert_eq!(claims(&json!(own))["aud"], format!("api:{}", site.client));

    // The token of the device, exchanged for one the other API takes.
    let exchange = |resource| {
        [
            ("grant_type", EXCHANGE),
            ("client_id", &*site.client),
            ("subject_token", own),
            ("subject_token_type", ACCESS_TOKEN),
            ("scope", "orders:read"),
            ("resource", resource),
        ]
    };
    let exchanged = site.send(&one, "token", &exchange(&site.api)).await;
    assert_eq!(exchanged.status, 200, "{}", exchanged.body);
    assert_eq!(claims(&exchanged.body["access_token"])["aud"], site.api);
    let foreign = site
        .send(&one, "token", &exchange("https://other.invalid/"))
        .await;
    foreign.refused(400, "invalid_target");
}

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "one life of the keys, over restarts")]
async fn two_instances_have_one_count_and_one_set_of_keys() {
    let site = Site::full().await;
    let (one, two) = (site.start_after_bootstrap(), site.start());
    let operator = site.operator(&one).await;

    // Three in an hour, from one address, wherever they are asked.
    for (server, status) in [
        (&one, 401),
        (&two, 401),
        (&one, 401),
        (&two, 429),
        (&one, 429),
    ] {
        let answer = site.send(server, "introspect", &[("token", "x")]).await;
        assert_eq!(answer.status, status, "{}", answer.body);
        assert_eq!(answer.headers.contains_key("retry-after"), status == 429);
    }
    // The table does not say who asked.
    let counted = "SELECT bucket_key FROM auth_rate_limit_buckets WHERE realm_id = ANY ($1)";
    let counted =
        sqlx::query_scalar::<_, String>(counted).bind([&site.admin, &site.eco].map(String::clone));
    let counted = counted.fetch_all(&site.owner).await.unwrap();
    assert_ne!(counted, Vec::<String>::new());
    for key in counted {
        let digest = key.split(':').nth(2).unwrap();
        assert!(digest.len() == 43 && !key.contains("127.0.0.1"), "{key}");
    }
    // What is not of the class goes on.
    let machine = [("grant_type", "client_credentials"), ("audience", "api:x")];
    let machine = site.send(&two, "token", &machine).await;
    machine.refused(401, "invalid_client");

    let before = kids(&one, &site.admin).await;
    assert_eq!((before.len(), &before), (1, &kids(&two, &site.admin).await));
    let page = (one.admin, ADMIN_ORIGIN);
    let rotate = "/admin/v1/keys/rotate";
    // A rotation that cannot be recorded does not happen, here or in the database.
    site.refuse_event("admin.keys.rotated").await;
    let failed = post(page, rotate, Some(&operator), &json!({})).await;
    assert!(failed.status >= 500, "{} {}", failed.status, failed.body);
    assert_eq!(
        site.keys().await,
        [(before[0].clone(), "active".to_owned())]
    );
    assert_eq!(kids(&one, &site.admin).await, before);
    site.accept_events().await;
    let rotated = post(page, rotate, Some(&operator), &json!({})).await;
    assert_eq!(rotated.status, 200, "{}", rotated.body);
    assert_eq!(site.events(&site.admin, "admin.keys.rotated").await, 1);
    let new = rotated.body["new_active_kid"].as_str().unwrap().to_owned();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !kids(&two, &site.admin).await.contains(&new) {
        assert!(
            Instant::now() < deadline,
            "the other instance did not follow"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // And they outlive both: all of them are published, listed and can be retired.
    drop((one, two));
    let old = &before[0];
    let server = site.start();
    let after = kids(&server, &site.admin).await;
    assert!(
        after.len() == 2 && after.contains(&new) && after.contains(old),
        "{after:?}"
    );
    let listed = async |server: &Server| {
        let answer = get(server.admin, "/admin/v1/keys/jwks-status", Some(&operator)).await;
        assert_eq!(answer.status, 200, "{}", answer.body);
        let keys = answer.body["keys"].as_array().unwrap().iter();
        let row = |key: &Value| {
            assert!(key["created_at"].is_string(), "{key}");
            assert_eq!(key["rotated_at"].is_null(), key["state"] == "active");
            ["kid", "state"].map(|name| key[name].as_str().unwrap().to_owned())
        };
        keys.map(row).collect::<Vec<_>>()
    };
    let state = |kid: &str, state: &str| [kid.to_owned(), state.to_owned()];
    let both = [state(old, "verify_only"), state(&new, "active")];
    assert_eq!(listed(&server).await, both);
    let page = (server.admin, ADMIN_ORIGIN);
    let retire = |kid: &str| format!("/admin/v1/keys/{kid}/retire");
    for (kid, error) in [
        (&**old, "grace_window_open"),
        (&new, "cannot_retire_active_key"),
    ] {
        let refused = post(page, &retire(kid), Some(&operator), &json!({})).await;
        refused.refused(409, error);
    }
    drop(server);

    let end_grace = "UPDATE realm_signing_keys SET rotated_at = now() - interval '2 hours', \
                     grace_until = now() - interval '1 hour' WHERE realm_id = $1 AND kid = $2";
    let end_grace = sqlx::query(end_grace).bind(&site.admin).bind(old);
    end_grace.execute(&site.owner).await.unwrap();
    let server = site.start();
    let page = (server.admin, ADMIN_ORIGIN);
    assert_eq!(kids(&server, &site.admin).await, std::slice::from_ref(&new));
    site.refuse_event("admin.keys.retired").await;
    let failed = post(page, &retire(old), Some(&operator), &json!({})).await;
    assert!(failed.status >= 500, "{} {}", failed.status, failed.body);
    assert_eq!(listed(&server).await, both);
    site.accept_events().await;
    let retired = post(page, &retire(old), Some(&operator), &json!({})).await;
    assert_eq!(retired.status, 200, "{}", retired.body);
    assert_eq!(retired.body["published_jwks_count"], 1);
    assert_eq!(site.events(&site.admin, "admin.keys.retired").await, 1);
    let again = post(page, &retire(old), Some(&operator), &json!({})).await;
    again.refused(409, "already_retired");
    let ended = [state(old, "retired"), state(&new, "active")];
    assert_eq!(listed(&server).await, ended);
}

/// Every security header of an answer that is no redirect, and that it is not stored.
#[track_caller]
fn hardened(answer: &Answer) {
    for (name, value) in [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        (
            "content-security-policy",
            "default-src 'none'; frame-ancestors 'none'",
        ),
        (
            "strict-transport-security",
            "max-age=31536000; includeSubDomains",
        ),
        ("cross-origin-resource-policy", "same-origin"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cache-control", "no-store"),
    ] {
        let values: Vec<_> = answer.headers.get_all(name).iter().collect();
        assert_eq!(values, [value], "{name} of a {}", answer.status);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn refusals_of_the_rate_limit_are_hardened_on_both_listeners() {
    let site = Site::full().await;
    site.bootstrap();
    let limit = |max| json!({ "max_requests": max, "window_secs": 3600 });
    let limit = |max| json!({ "per_ip": limit(max), "per_account": limit(max) });
    let limits = json!({ "limits": {
        "admin_auth": limit(1), "oauth_introspect": limit(2), "account_api": limit(1) } });
    let limits = limits.to_string();
    // Counted in the memory of the process, and then in the database.
    for ha in ["false", "true"] {
        let key = (ha == "true").then(|| site.env[KEYS_KEY].as_str());
        let changes = [
            (LIMITS_CONFIG, Some(&*limits)),
            (HA, Some(ha)),
            (KEYS_KEY, key),
        ];
        let started = site.try_start(&changes);
        let server = started.unwrap_or_else(|said| panic!("{said:?}"));
        assert!(!server.said.contains(NO_LIMIT), "{}", server.said);

        let limited = |answer: &Answer| {
            answer.refused(429, "rate_limited");
            hardened(answer);
            let retry = answer.headers["retry-after"].to_str().unwrap();
            assert_eq!(answer.body["retry_after_secs"].to_string(), retry);
            assert!((1..=3600).contains(&retry.parse::<u32>().unwrap()));
        };
        // Operators sign in under a limit of their own; the rest of the API goes on.
        let page = (server.admin, ADMIN_ORIGIN);
        let start = "/admin/v1/session/start";
        let first = post(page, start, None, &json!({})).await;
        assert_eq!(first.status, 200, "{}", first.body);
        hardened(&first);
        for path in [start, "/admin/v1/bootstrap/start"] {
            limited(&post(page, path, None, &json!({})).await);
        }
        let session = get(server.admin, "/admin/v1/session", None).await;
        session.refused(401, "unauthenticated");
        hardened(&session);

        // To end a token is counted with asking about it.
        for endpoint in ["revoke", "introspect"] {
            let answer = site.send(&server, endpoint, &[("token", "x")]).await;
            assert_ne!(answer.status, 429, "{}", answer.body);
        }
        limited(&site.send(&server, "revoke", &[("token", "x")]).await);
        // To look at the own account is not limited, to change it is.
        let page = (server.public, ORIGIN);
        let logout = "/account/v1/logout";
        assert_ne!(post(page, logout, None, &json!({})).await.status, 429);
        limited(&post(page, logout, None, &json!({})).await);
        let session = get(server.public, "/account/v1/session", None).await;
        assert_eq!(session.status, 401, "{}", session.body);
        if ha == "false" {
            continue;
        }

        // The store does not answer: nobody is let through, on either listener.
        let name = format!("down_{}", site.admin.replace('-', "_"));
        let sql = format!(
            "CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS \
                 $$ BEGIN RAISE EXCEPTION 'the test stops the counting'; END $$; \
             CREATE TRIGGER {name} BEFORE INSERT ON auth_rate_limit_buckets FOR EACH ROW \
                 WHEN (NEW.realm_id IN ('{}', '{}')) EXECUTE FUNCTION {name}();",
            site.admin, site.eco
        );
        let sql = sqlx::raw_sql(sqlx::AssertSqlSafe(sql));
        sql.execute(&site.owner).await.unwrap();
        for answer in [
            get(server.admin, "/admin/v1/session", None).await,
            site.send(&server, "revoke", &[("token", "x")]).await,
        ] {
            answer.refused(503, "temporarily_unavailable");
            hardened(&answer);
        }
        let sql =
            format!("DROP TRIGGER {name} ON auth_rate_limit_buckets; DROP FUNCTION {name}();");
        let sql = sqlx::raw_sql(sqlx::AssertSqlSafe(sql));
        sql.execute(&site.owner).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_route_that_is_off_uses_up_no_limit() {
    let site = Site::full().await;
    site.bootstrap();
    let one = json!({ "max_requests": 1, "window_secs": 3600 });
    let one = json!({ "per_ip": one, "per_account": one });
    let limits = json!({ "limits": { "oauth_token": one, "auth_mfa": one } }).to_string();
    let changes = [(MCP, None), (LIMITS_CONFIG, Some(&*limits))];
    let server = site
        .try_start(&changes)
        .unwrap_or_else(|said| panic!("{said:?}"));
    for _ in 0..3 {
        for endpoint in ["par", "device_authorization"] {
            let absent = site.send(&server, endpoint, &[("client_id", "x")]).await;
            assert_eq!(absent.status, 404, "{}", absent.body);
        }
        let page = format!("/auth/v1/realms/{}/device", site.eco);
        assert_eq!(get(server.public, &page, None).await.status, 404);
    }
    let machine = [("grant_type", "client_credentials"), ("audience", "api:x")];
    for status in [401, 429] {
        let answer = site.send(&server, "token", &machine).await;
        assert_eq!(answer.status, status, "{}", answer.body);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_changes_of_one_group_at_once_are_both_kept() {
    const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
    const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
    let site = Site::full().await;
    let server = site.start_after_bootstrap();
    let writer = &site.scim[0];
    let group = json!({ "schemas": [GROUP], "displayName": "Staff", "externalId": "g-1" });
    let made = site
        .scim(&server, (Method::POST, "Groups"), writer, Some(group))
        .await;
    assert_eq!(made.status, 201, "{}", made.body);
    let id = made.body["id"].as_str().unwrap();
    let team = format!("Groups/{id}");

    // Both are under way before either can write: the row is held until both wait for it.
    let mut holder = site.owner.begin().await.unwrap();
    let hold = "SELECT FROM scim_groups WHERE id = $1::uuid FOR UPDATE";
    let hold = sqlx::query(hold).bind(id).execute(&mut *holder);
    assert_eq!(hold.await.unwrap().rows_affected(), 1);
    let patch = |path: &str, value: &str| {
        let change = json!({ "schemas": [PATCH], "Operations": [
            { "op": "replace", "path": path, "value": value } ] });
        site.scim(&server, (Method::PATCH, &team), writer, Some(change))
    };
    let release = async {
        let waiting = "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' \
                       AND datname = current_database() AND query LIKE '%scim_groups%'";
        let deadline = Instant::now() + Duration::from_secs(20);
        while sqlx::query_scalar::<_, i64>(waiting)
            .fetch_one(&site.owner)
            .await
            .unwrap()
            < 2
        {
            assert!(Instant::now() < deadline, "the two did not wait");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        holder.rollback().await.unwrap();
    };
    let (named, numbered) = (patch("displayName", "Crew"), patch("externalId", "g-2"));
    let (named, numbered, ()) = tokio::join!(named, numbered, release);
    assert_eq!((named.status, numbered.status), (200, 200));
    let read = site.scim(&server, (Method::GET, &team), writer, None).await;
    let kept = (&read.body["displayName"], &read.body["externalId"]);
    assert_eq!(kept, (&json!("Crew"), &json!("g-2")), "{}", read.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_gateway_lets_through_who_the_rules_let_through() {
    const PAGE: &str = "text/html";
    let site = Site::full().await;
    let server = site.start_after_bootstrap();
    let who = site.user(&server, &invitation(&site)).await;
    assert_eq!(knock(&server, "/open/a", None, PAGE).await.status, 200);
    let allowed = knock(&server, "/wiki/a", Some(&who), PAGE).await;
    assert_eq!(allowed.status, 200, "{}", allowed.body);
    assert_eq!(allowed.headers["remote-realm"], site.eco.as_str());
    assert!(!allowed.headers.contains_key("remote-email"));
    let program = knock(&server, "/wiki/a", None, "application/json").await;
    program.refused(401, "unauthenticated");
    let browser = knock(&server, "/wiki/a", None, PAGE).await;
    assert_eq!(browser.status, 302);
    let login: Url = browser.headers["location"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(target(&login), format!("{ORIGIN}/login"));
    for path in ["/vault/a", "/elsewhere"] {
        knock(&server, path, Some(&who), PAGE)
            .await
            .refused(403, "forbidden");
    }
    // Signed out is out, on the next request.
    let page = (server.public, ORIGIN);
    let gone = post(page, "/account/v1/logout", Some(&who), &json!({})).await;
    assert!(gone.status < 300, "{} {}", gone.status, gone.body);
    let out = knock(&server, "/wiki/a", Some(&who), "application/json").await;
    out.refused(401, "unauthenticated");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_saml_provider_signs_users_in_without_an_external_verifier() {
    let site = Site::full().await;
    let server = site.start_after_bootstrap();
    let config = format!("/auth/v1/realms/{}/config", site.eco);
    let config = get(server.public, &config, None).await.body;
    assert_eq!(config["external_idps"][0]["protocol"], "saml", "{config}");

    let rejected = "saml_assertion_rejected";
    let (cookie, id) = site.leave_saml(&server).await;
    let genuine = site.saml(&id, &site.saml_key);
    let tampered = genuine.replace("employee-1", "employee-2");
    let answer = site.acs(&server, &cookie, &tampered).await;
    answer.refused(401, rejected);
    let (cookie, id) = site.leave_saml(&server).await;
    let other = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let answer = site.acs(&server, &cookie, &site.saml(&id, &other)).await;
    answer.refused(401, rejected);
    let (cookie, id) = site.leave_saml(&server).await;
    let genuine = site.saml(&id, &site.saml_key);
    let start = genuine.find("<ds:Signature ").unwrap();
    let end = genuine.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
    let unsigned = format!("{}{}", &genuine[..start], &genuine[end..]);
    let answer = site.acs(&server, &cookie, &unsigned).await;
    assert!([400, 401].contains(&answer.status), "{}", answer.body);

    // Started at one instance, answered at another, once.
    let other = site.start();
    let (cookie, id) = site.leave_saml(&server).await;
    let genuine = site.saml(&id, &site.saml_key);
    let signed_in = site.acs(&other, &cookie, &genuine).await;
    assert_eq!(signed_in.status, 303, "{}", signed_in.body);
    assert_eq!(signed_in.headers["location"], "/account");
    let answer = site.acs(&server, &cookie, &genuine).await;
    answer.refused(401, rejected);
}

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "one life of a user and a group")]
async fn users_and_groups_are_provisioned_and_their_end_is_signalled() {
    const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
    const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
    const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
    let site = Site::full().await;
    let server = site.start_after_bootstrap();
    let [writer, reader] = &site.scim;
    let mut log = AuditLog::new(site.app.clone());

    let path = format!("/realms/{}/.well-known/ssf-configuration", site.eco);
    let ssf = get(server.public, &path, None).await;
    assert_eq!(ssf.status, 200, "{}", ssf.body);
    let issuer = format!("{ORIGIN}/realms/{}", site.eco);
    assert_eq!(ssf.body["issuer"], issuer);
    assert_eq!(
        ssf.body["jwks_uri"],
        format!("{issuer}/.well-known/jwks.json")
    );
    let staff = format!("/realms/{}/.well-known/ssf-configuration", site.admin);
    get(server.public, &staff, None)
        .await
        .refused(404, "not_found");

    let user = json!({ "schemas": [USER], "externalId": "e-1", "userName": "me@example.com",
        "name": { "familyName": "Secret" }, "active": true });
    let users = (Method::POST, "Users");
    let random = random_key();
    let stranger = site
        .scim(&server, users.clone(), &random, Some(user.clone()))
        .await;
    assert_eq!(stranger.status, 401);
    assert!(stranger.headers.contains_key("www-authenticate"));
    let lacking = site
        .scim(&server, users.clone(), reader, Some(user.clone()))
        .await;
    assert_eq!(lacking.status, 403, "{}", lacking.body);
    let created = site
        .scim(&server, users.clone(), writer, Some(user.clone()))
        .await;
    assert_eq!(created.status, 201, "{}", created.body);
    assert_eq!(created.headers["content-type"], "application/scim+json");
    assert_eq!(
        created.body["userName"], "e-1",
        "no address is kept or answered"
    );
    assert!(!created.body.to_string().contains("Secret"));
    let twice = site.scim(&server, users, writer, Some(user)).await;
    assert_eq!(
        (twice.status, &twice.body["scimType"]),
        (409, &json!("uniqueness"))
    );
    let id = created.body["id"].as_str().unwrap();
    let one = format!("Users/{id}");
    let read = site.scim(&server, (Method::GET, &one), reader, None).await;
    assert_eq!(read.body, created.body);
    let filter = "Users?filter=externalId%20eq%20%22e-1%22&count=1";
    let found = site
        .scim(&server, (Method::GET, filter), reader, None)
        .await;
    assert_eq!(found.body["totalResults"], 1);
    assert_eq!(found.body["Resources"], json!([created.body]));

    let group = json!({ "schemas": [GROUP], "displayName": "Staff", "members": [{ "value": id }] });
    let made = site
        .scim(&server, (Method::POST, "Groups"), writer, Some(group))
        .await;
    assert_eq!(made.status, 201, "{}", made.body);
    assert_eq!(made.body["members"], json!([{ "value": id }]));
    let team = format!("Groups/{}", made.body["id"].as_str().unwrap());
    let change = json!({ "schemas": [PATCH], "Operations": [
        { "op": "replace", "path": "displayName", "value": "Crew" },
        { "op": "remove", "path": "members" } ] });
    let changed = site
        .scim(&server, (Method::PATCH, &team), writer, Some(change))
        .await;
    assert_eq!(changed.body["displayName"], "Crew", "{}", changed.body);
    let listed = site
        .scim(&server, (Method::GET, "Groups"), reader, None)
        .await;
    assert_eq!(listed.body["totalResults"], 1);
    let gone = site
        .scim(&server, (Method::DELETE, &team), writer, None)
        .await;
    assert_eq!(gone.status, 204);
    let gone = site.scim(&server, (Method::GET, &team), reader, None).await;
    assert_eq!(gone.status, 404);

    let deactivate = json!({ "schemas": [PATCH], "Operations": [
        { "op": "Replace", "path": "active", "value": "False" } ] });
    let off = site
        .scim(&server, (Method::PATCH, &one), writer, Some(deactivate))
        .await;
    assert_eq!(off.body["active"], false, "{}", off.body);
    let on = json!({ "schemas": [USER], "externalId": "e-1", "active": true });
    let on = site
        .scim(&server, (Method::PUT, &one), writer, Some(on))
        .await;
    assert_eq!(on.body["active"], true, "{}", on.body);
    let gone = site
        .scim(&server, (Method::DELETE, &one), writer, None)
        .await;
    assert_eq!(gone.status, 204);
    let kept = site.scim(&server, (Method::GET, &one), reader, None).await;
    assert_eq!(kept.body["active"], false, "{}", kept.body);
    for (event, times) in [
        ("scim.user_created", 1),
        ("scim.user_deprovisioned", 2),
        ("scim.user_reactivated", 1),
        ("scim.group_deleted", 1),
    ] {
        assert_eq!(site.events(&site.eco, event).await, times, "{event}");
    }

    // Each end is an event for the receivers, which the server tries to deliver.
    let told = log.read(&site.eco, &issuer).await.unwrap();
    assert_eq!(told.len(), 2, "{told:?}");
    server.logs("a security event was not delivered");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_is_configured_by_halves_does_not_start() {
    let site = Site::full().await;
    site.bootstrap();
    let cases: &[(&'static str, Option<&str>, &str)] = &[
        (MCP, Some("yes"), "RUSTSSO_MCP_OAUTH_ENABLED is invalid"),
        (
            DEVICE_URI,
            Some("https://elsewhere.v13.invalid/device"),
            "not on the origin of the portal",
        ),
        (
            RESOURCES,
            Some("[]"),
            "RUSTSSO_PROTECTED_RESOURCES is invalid",
        ),
        (
            RESOURCES,
            Some(r#"{"nowhere": {"resource": "https://a.invalid/"}}"#),
            "a realm the configuration does not declare",
        ),
        (
            GATEWAY,
            Some("1"),
            "RUSTSSO_FORWARD_AUTH_ENABLED is invalid",
        ),
        (
            GATEWAY_FILE,
            None,
            "RUSTSSO_FORWARD_AUTH_CONFIG_PATH is not set",
        ),
        (
            LIMITS_CONFIG,
            Some("{\"limit\": 1}"),
            "RUSTSSO_RATE_LIMIT_CONFIG is invalid",
        ),
        (
            LIMITS_CONFIG,
            Some(
                r#"{"limits": {"admin_auth": {
                "per_ip": {"max_requests": 65537, "window_secs": 60},
                "per_account": {"max_requests": 1, "window_secs": 60}}}}"#,
            ),
            "RUSTSSO_RATE_LIMIT_CONFIG is invalid",
        ),
        (
            KEYS_KEY,
            Some("short"),
            "RUSTSSO_SIGNING_KEY_ENCRYPTION_KEY is invalid",
        ),
        (HA, None, "RUSTSSO_HA_PG_STORE_ENABLED is not set"),
        (SSF_FILE, None, "RUSTSSO_SSF_CONFIG_PATH is not set"),
        (SCIM_FILE, None, "RUSTSSO_SCIM_CONFIG_PATH is not set"),
    ];
    let refused = |changes: &[(&'static str, Option<&str>)], reason: &str| {
        let Err((code, said)) = site.try_start(changes) else {
            panic!("serve started with {changes:?}")
        };
        assert_eq!(code, 1, "{said}");
        assert!(said.contains(reason), "no `{reason}` in: {said}");
        assert!(!said.contains("postgres://"), "{said}");
    };
    for (name, value, reason) in cases {
        refused(&[(name, *value)], reason);
    }
    // The gateway judges sessions of the portal, and devices are approved there.
    refused(
        &[(PORTAL, None), (IDP, None)],
        "RUSTSSO_PORTAL_ENABLED is not set",
    );
    // The files hold credentials or decide who comes in: nobody else may read or write them.
    for name in ["gateway.json", "ssf.json", "scim.json", "idp.json"] {
        let path = site.root.join(name);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        refused(&[], "_CONFIG_PATH is invalid");
        let content = fs::read(&path).unwrap();
        write_private(&path, "[]");
        refused(&[], "_CONFIG_PATH is invalid");
        write_private(&path, content);
    }
}
