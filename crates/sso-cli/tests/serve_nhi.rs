//! R3: `rustsso serve` as a deployment runs it, with machine identities and resource servers
//! opted in to, end to end over HTTP.
//!
//! Every server here is the binary itself, started with exactly the environment a test
//! gives it, on `127.0.0.1:0`: the port is the one the server says it was given. A restart
//! is a new process on the same PostgreSQL 16, named by `DATABASE_URL` as a role that owns
//! the schema and may create roles and databases.
#![cfg(unix)]

use std::fmt::Write as _;
use std::fs;
use std::future::Future;
use std::io::{BufRead as _, BufReader};
use std::net::SocketAddr;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use sso_cli::serve::{
    ENV_NHI_KEYS_DIR, ENV_RESOURCE_SERVERS_DIR, NHI_KEYS_FILE, RESOURCE_SERVERS_FILE,
};
use sso_crypto::hash::sha256;
use sso_crypto::{SigningAlgorithm, SigningKey};
use sso_oidc::PgJtiReplayStore;
use sso_storage::{DbRole, provision_login_role, run_migrations};
use tempfile::TempDir;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::OnceCell;
use url::form_urlencoded;
use uuid::Uuid;

const ECO: &str = "ecosystem";
/// The public origin: what a TLS-terminating proxy in front of the listener is reached at.
const BASE_URL: &str = "https://auth.r3.invalid";
const TOKEN_PATH: &str = "/realms/ecosystem/oauth2/token";
/// Starts every database password of this file, so that one in a log is recognised.
const PASSWORD_MARK: &str = "r3pw";

/// The passwords of the two login roles, set once.
static LOGINS: OnceCell<[String; 2]> = OnceCell::const_new();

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

/// `path` with no symbolic link in it, as `serve` wants its directories named.
fn real(path: &Path) -> String {
    path.canonicalize().unwrap().to_str().unwrap().to_owned()
}

fn write_private(path: &Path, content: impl AsRef<[u8]>) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// A directory holding `file` with `content`, readable by its owner only.
fn dir_with(file: &str, content: &str) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    write_private(&dir.path().join(file), content);
    dir
}

struct Db {
    owner: PgPool,
    options: PgConnectOptions,
    passwords: [String; 2],
    /// Audiences of two APIs of `ecosystem`, and the client of the first.
    orders: String,
    billing: String,
    orders_client: String,
}

struct Agent {
    id: Uuid,
    owner: Uuid,
    key: SigningKey,
}

impl Agent {
    /// A `private_key_jwt` assertion with a `jti` of its own.
    fn assertion(&self) -> String {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let claims = json!({
            "iss": self.id, "sub": self.id, "jti": Uuid::new_v4(), "iat": now, "exp": now + 60,
            "aud": format!("{BASE_URL}{TOKEN_PATH}"),
        });
        self.key.sign(&claims).unwrap()
    }

    fn entry(&self) -> Value {
        let jwk = self.key.verifying_key().to_jwk().unwrap();
        json!({"realm": ECO, "nhi_id": self.id, "keys": [jwk]})
    }
}

impl Db {
    async fn new() -> Self {
        let url = std::env::var("DATABASE_URL").expect("R3 needs a disposable PostgreSQL 16");
        let options: PgConnectOptions = url.parse().unwrap();
        let pool = PgPoolOptions::new().max_connections(4);
        let owner = pool.connect_with(options.clone()).await.unwrap();
        let passwords = LOGINS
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
                    let password = format!("{PASSWORD_MARK}{}", Uuid::new_v4().simple());
                    provision_login_role(&owner, role, &password).await.unwrap();
                    password
                };
                [login(DbRole::App).await, login(DbRole::RealmAdmin).await]
            })
            .await
            .clone();
        let run = Uuid::new_v4().simple().to_string();
        let db = Self {
            owner,
            options,
            passwords,
            orders: format!("api:orders-{run}"),
            billing: format!("api:billing-{run}"),
            orders_client: format!("r3-orders-{run}"),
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
            .bind(format!("r3-{name}-{run}"))
            .bind(audience)
            .bind(json!({"supported_regions": ["KR"], "cross_region_access": "deny"}))
            .execute(&db.owner)
            .await
            .unwrap();
        }
        db
    }

    /// The URLs of the request-handling role and of the realm admin role, for `database`.
    fn urls(&self, database: &str) -> [String; 2] {
        let (host, port) = (self.options.get_host(), self.options.get_port());
        let url = |role: DbRole, password: &str| {
            format!(
                "postgres://{}:{password}@{host}:{port}/{database}",
                role.name()
            )
        };
        [
            url(DbRole::App, &self.passwords[0]),
            url(DbRole::RealmAdmin, &self.passwords[1]),
        ]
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

    async fn revoke(&self, agent: &Agent) {
        sqlx::query("UPDATE nhi_principals SET revoked_at = now() WHERE nhi_id = $1")
            .bind(agent.id)
            .execute(&self.owner)
            .await
            .unwrap();
    }
}

/// What a deployment gives `serve`: its environment, and the directories that names.
struct Site {
    env: Vec<(&'static str, String)>,
    dirs: Vec<TempDir>,
}

impl Site {
    /// A deployment on `db` with keys of its own, which opts in to nothing.
    fn new(db: &Db) -> Self {
        let secrets = tempfile::tempdir().unwrap();
        let key = || {
            [Uuid::new_v4(), Uuid::new_v4()]
                .map(Uuid::into_bytes)
                .concat()
        };
        for realm in ["admin", ECO] {
            let keys = secrets.path().join("realms").join(realm);
            fs::create_dir_all(&keys).unwrap();
            let signing = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
            write_private(&keys.join("signing.pk8"), signing.expose_pkcs8_der());
            write_private(&keys.join("mac.key"), key());
        }
        write_private(&secrets.path().join("re-enrollment.key"), key());
        write_private(&secrets.path().join("subject-digest.key"), key());
        let [app, admin] = db.urls(db.options.get_database().unwrap());
        let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config");
        let env = vec![
            ("DATABASE_URL", app),
            ("RUSTSSO_REALM_ADMIN_DATABASE_URL", admin),
            ("RUSTSSO_CONFIG_DIR", real(&examples)),
            ("RUSTSSO_SECRETS_DIR", real(secrets.path())),
            ("RUSTSSO_BASE_URL", BASE_URL.to_owned()),
        ];
        Self {
            env,
            dirs: vec![secrets],
        }
    }

    fn set(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.env.retain(|(other, _)| *other != name);
        self.env.push((name, value.into()));
        self
    }

    /// With a directory of its own holding `file` with `content`, named by `name`.
    fn registry(mut self, name: &'static str, file: &str, content: &Value) -> Self {
        let dir = dir_with(file, &content.to_string());
        let path = real(dir.path());
        self.dirs.push(dir);
        self.set(name, path)
    }

    /// With the public keys of `agents` as its machine identities.
    fn nhi(self, agents: &[&Agent]) -> Self {
        let keys = agents.iter().map(|agent| agent.entry()).collect();
        self.registry(ENV_NHI_KEYS_DIR, NHI_KEYS_FILE, &Value::Array(keys))
    }

    /// With `registry` as its resource servers.
    fn resources(self, registry: &Value) -> Self {
        self.registry(ENV_RESOURCE_SERVERS_DIR, RESOURCE_SERVERS_FILE, registry)
    }

    /// Runs `rustsso serve` on a port of the system's choosing, with this environment and
    /// nothing else, until it either says where it listens or exits.
    ///
    /// # Errors
    ///
    /// Its exit code and everything it printed, if it exited without listening.
    fn try_start(&self) -> Result<Server, (Option<i32>, String)> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rustsso"))
            .args(["serve", "--listen", "127.0.0.1:0"])
            .env_clear()
            .envs(self.env.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = BufReader::new(child.stderr.take().unwrap());
        let (send, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in stderr.lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        let mut server = Server {
            child,
            addr: ([127, 0, 0, 1], 0).into(),
            lines,
            log: String::new(),
        };
        loop {
            match server.lines.recv_timeout(Duration::from_secs(60)) {
                Ok(line) => {
                    server.log.push_str(&line);
                    server.log.push('\n');
                    if line.contains("rustsso is serving") {
                        let addr = line.split_whitespace().find_map(|field| {
                            field.strip_prefix("addr=")?.parse::<SocketAddr>().ok()
                        });
                        server.addr = addr.expect("serve says where it listens");
                        assert_ne!(server.addr.port(), 0, "not a port to connect to: {line}");
                        return Ok(server);
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err((server.exit(), std::mem::take(&mut server.log)));
                }
                Err(RecvTimeoutError::Timeout) => {
                    panic!("serve neither listened nor exited: {}", server.log)
                }
            }
        }
    }

    fn start(&self) -> Server {
        self.try_start()
            .unwrap_or_else(|(code, said)| panic!("serve exited with {code:?}: {said}"))
    }

    /// `serve` must exit with 1 saying `reasons`, without ever listening or naming a secret.
    #[track_caller]
    fn assert_refused(&self, what: &str, reasons: &[&str]) {
        let Err((code, said)) = self.try_start() else {
            panic!("{what}: serve started")
        };
        assert_eq!(code, Some(1), "{what}: {said}");
        assert!(said.contains("serve refused to start"), "{what}: {said}");
        for reason in reasons {
            assert!(said.contains(reason), "{what}: no `{reason}` in: {said}");
        }
        assert_discreet(&said);
    }
}

/// Nothing `serve` prints names a database URL or password.
#[track_caller]
fn assert_discreet(said: &str) {
    assert!(
        !said.contains(PASSWORD_MARK) && !said.contains("postgres://"),
        "{said}"
    );
}

/// A running `rustsso serve`. Killed when dropped, if it was not stopped.
struct Server {
    child: Child,
    addr: SocketAddr,
    lines: Receiver<String>,
    log: String,
}

impl Server {
    /// The exit code of the process, which must end within half a minute.
    fn exit(&mut self) -> Option<i32> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            assert!(
                Instant::now() < deadline,
                "serve did not exit: {}",
                self.log
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// SIGTERM, a clean exit and a closed listener: everything the server logged.
    fn stop(mut self) -> String {
        let pid = self.child.id().to_string();
        let kill = Command::new("kill").args(["-TERM", &pid]).status();
        assert!(kill.unwrap().success());
        let code = self.exit();
        for line in &self.lines {
            self.log.push_str(&line);
            self.log.push('\n');
        }
        assert_eq!(code, Some(0), "{}", self.log);
        assert!(self.log.contains("rustsso stopped"), "{}", self.log);
        assert!(std::net::TcpStream::connect(self.addr).is_err());
        assert_discreet(&self.log);
        std::mem::take(&mut self.log)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// One HTTP/1.1 request over a connection of its own: the status and the JSON body, if any.
async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    form: &str,
) -> (u16, Value) {
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nhost: auth.r3.invalid\r\nconnection: close\r\n\
         content-type: application/x-www-form-urlencoded\r\ncontent-length: {}\r\n",
        form.len()
    );
    for (name, value) in headers {
        writeln!(request, "{name}: {value}\r").unwrap();
    }
    request = format!("{request}\r\n{form}");
    let exchange = async {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    };
    let response = tokio::time::timeout(Duration::from_secs(30), exchange).await;
    let response = response.expect("an answer within half a minute");
    let (head, body) = response.split_once("\r\n\r\n").expect("an HTTP response");
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

async fn get(addr: SocketAddr, path: &str) -> (u16, Value) {
    http(addr, "GET", path, &[], "").await
}

/// `client_credentials` with `assertion`, for `audience`.
async fn token(addr: SocketAddr, assertion: &str, audience: &str) -> (u16, Value) {
    let form = form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "client_credentials")
        .append_pair("audience", audience)
        .append_pair("scope", "orders:read")
        .append_pair("client_assertion", assertion)
        .append_pair(
            "client_assertion_type",
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        )
        .finish();
    http(addr, "POST", TOKEN_PATH, &[], &form).await
}

/// An access token of `agent` for `audience`.
async fn issue(addr: SocketAddr, agent: &Agent, audience: &str) -> String {
    let (status, body) = token(addr, &agent.assertion(), audience).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["token_type"], "Bearer", "{body}");
    assert!(body.get("refresh_token").is_none(), "{body}");
    body["access_token"].as_str().unwrap().to_owned()
}

async fn introspect(
    addr: SocketAddr,
    realm: &str,
    token: &str,
    headers: &[(&str, String)],
) -> (u16, Value) {
    let path = format!("/realms/{realm}/oauth2/introspect");
    http(addr, "POST", &path, headers, &format!("token={token}")).await
}

/// Every one of `tasks` at the same time: their answers, in order.
async fn together<T, F>(tasks: Vec<F>) -> Vec<T>
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
{
    let running: Vec<_> = tasks.into_iter().map(tokio::spawn).collect();
    let mut answers = Vec::with_capacity(running.len());
    for task in running {
        answers.push(task.await.unwrap());
    }
    answers
}

/// No token: 401, and nothing of one.
#[track_caller]
fn assert_no_token(answer: &(u16, Value), what: &str) {
    assert_eq!(answer.0, 401, "{what}: {}", answer.1);
    assert_eq!(answer.1["error"], "invalid_client", "{what}");
    assert!(answer.1.get("access_token").is_none(), "{what}");
}

/// Refused as nobody: 401, and not a word about the token.
#[track_caller]
fn assert_unauthenticated(answer: &(u16, Value), what: &str) {
    assert_eq!(answer.0, 401, "{what}: {}", answer.1);
    assert_eq!(answer.1["error"], "invalid_client", "{what}");
    assert!(answer.1.get("active").is_none(), "{what}: {}", answer.1);
}

/// Answered, and with nothing but `{"active": false}`.
#[track_caller]
fn assert_inactive(answer: &(u16, Value), what: &str) {
    assert_eq!(answer.0, 200, "{what}: {}", answer.1);
    assert_eq!(answer.1, json!({"active": false}), "{what}");
}

/// What a request can say about its sender without holding a credential.
fn self_asserted(audience: &str) -> Vec<(&'static str, String)> {
    vec![
        ("x-introspect-caller", format!("resource-server:{audience}")),
        ("x-audience", audience.to_owned()),
        ("x-realm", ECO.to_owned()),
        ("x-resource-server", audience.to_owned()),
        ("x-forwarded-user", audience.to_owned()),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_is_issued_introspected_and_dead_once_its_identity_is_revoked() {
    let db = Db::new().await;
    let (agent, orphan) = (db.agent().await, db.agent().await);
    let orders = secret();
    let site = Site::new(&db)
        .nhi(&[&agent, &orphan])
        .resources(&json!([entry(ECO, &db.orders, &orders)]));
    let server = site.start();
    let (addr, credential) = (server.addr, [bearer(&orders)]);
    assert!(
        server
            .log
            .contains("machine_identities=true resource_servers=true"),
        "{}",
        server.log
    );
    assert_eq!(
        get(addr, "/readyz").await,
        (200, json!({"status": "ready"}))
    );

    let access = issue(addr, &agent, &db.orders).await;
    let (status, answer) = introspect(addr, ECO, &access, &credential).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["active"], true, "{answer}");
    assert_eq!(answer["sub"], json!(agent.id));
    assert_eq!(answer["client_id"], json!(agent.id));
    assert_eq!(answer["scope"], "orders:read");
    assert_eq!(answer["aud"], json!(db.orders));
    // The realm of a token is the issuer it names.
    assert_eq!(answer["iss"], format!("{BASE_URL}/realms/{ECO}"));
    assert_eq!(answer["nhi_kind"], "ai_agent");
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let exp = answer["exp"].as_i64().unwrap();
    assert!((now + 1..=now + 300).contains(&exp), "{answer}");

    // RFC 7009 revocation ends refresh token families. A machine identity has none: its
    // access token is answered like any other token that is not one, and stays as it was.
    let form = format!("token={access}&client_id={}", db.orders_client);
    let revocation = format!("/realms/{ECO}/oauth2/revoke");
    assert_eq!(http(addr, "POST", &revocation, &[], &form).await.0, 200);
    let (_, answer) = introspect(addr, ECO, &access, &credential).await;
    assert_eq!(answer["active"], true, "{answer}");

    // What ends it is its identity being revoked, or the owner of that going inactive.
    db.revoke(&agent).await;
    assert_inactive(
        &introspect(addr, ECO, &access, &credential).await,
        "revoked",
    );
    assert_no_token(
        &token(addr, &agent.assertion(), &db.orders).await,
        "revoked",
    );
    let orphaned = issue(addr, &orphan, &db.orders).await;
    sqlx::query("UPDATE subjects SET status = 'suspended' WHERE sub = $1")
        .bind(orphan.owner)
        .execute(&db.owner)
        .await
        .unwrap();
    assert_inactive(
        &introspect(addr, ECO, &orphaned, &credential).await,
        "owner suspended",
    );

    // A new process with the same key files: both stay dead.
    let log = server.stop();
    assert!(!log.contains(&orders) && !log.contains(&access), "{log}");
    let restarted = site.start();
    for dead in [&access, &orphaned] {
        assert_inactive(
            &introspect(restarted.addr, ECO, dead, &credential).await,
            "after a restart",
        );
    }
    restarted.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_spent_assertion_is_refused_by_the_same_process_and_by_the_next() {
    let db = Db::new().await;
    let agent = db.agent().await;
    let orders = secret();
    let site = Site::new(&db)
        .nhi(&[&agent])
        .resources(&json!([entry(ECO, &db.orders, &orders)]));
    let assertion = agent.assertion();

    let first = site.start();
    let (status, issued) = token(first.addr, &assertion, &db.orders).await;
    assert_eq!(status, 200, "{issued}");
    let access = issued["access_token"].as_str().unwrap();
    assert_no_token(
        &token(first.addr, &assertion, &db.orders).await,
        "replay, same process",
    );
    // Not for another audience either: the `jti` is spent, whatever it is spent on.
    assert_no_token(
        &token(first.addr, &assertion, &db.billing).await,
        "replay, another audience",
    );
    let port = first.addr.port();
    first.stop();

    // Nothing the first process held in memory is left; the claim is a row in the database.
    let second = site.start();
    assert_ne!(second.addr.port(), 0);
    assert_no_token(
        &token(second.addr, &assertion, &db.orders).await,
        "replay after a restart",
    );
    assert_no_token(
        &token(second.addr, &assertion, &db.orders).await,
        "replayed twice after a restart",
    );
    // What was issued before the restart is still good, and so is a new assertion.
    let (_, answer) = introspect(second.addr, ECO, access, &[bearer(&orders)]).await;
    assert_eq!(answer["active"], true, "port {port}: {answer}");
    issue(second.addr, &agent, &db.orders).await;
    let replays: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
         WHERE realm_id = 'ecosystem' AND subject_sub = $1 AND event_type = 'nhi.assertion.replayed'",
    )
    .bind(agent.id)
    .fetch_one(&db.owner)
    .await
    .unwrap();
    assert_eq!(replays, 4);
    second.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_requests_spend_a_jti_once_and_never_fail() {
    const RACERS: usize = 12;
    let db = Db::new().await;
    let agent = db.agent().await;
    let orders = secret();
    let site = Site::new(&db)
        .nhi(&[&agent])
        .resources(&json!([entry(ECO, &db.orders, &orders)]));
    let server = site.start();
    let addr = server.addr;
    let request = |assertion: String| {
        let audience = db.orders.clone();
        async move { token(addr, &assertion, &audience).await }
    };

    // One assertion presented by many at once: one token, and a refusal for everyone else.
    let same = agent.assertion();
    let answers = together((0..RACERS).map(|_| request(same.clone())).collect()).await;
    let issued: Vec<_> = answers.iter().filter(|answer| answer.0 == 200).collect();
    assert_eq!(issued.len(), 1, "{answers:?}");
    for answer in answers.iter().filter(|answer| answer.0 != 200) {
        assert_no_token(answer, "lost the race");
    }
    assert_no_token(&request(same).await, "after the race");

    // As many assertions of their own: nobody is refused for another's `jti`.
    let answers = together((0..RACERS).map(|_| request(agent.assertion())).collect()).await;
    let tokens: Vec<String> = answers
        .iter()
        .map(|(status, body)| {
            assert_eq!(*status, 200, "{body}");
            body["access_token"].as_str().unwrap().to_owned()
        })
        .collect();

    // Introspection and revocation at once, while the identity is being revoked: every
    // answer is a whole one, active or not, and none is an error.
    let asked = |access: &String, index: usize| {
        let (access, orders, client) = (access.clone(), orders.clone(), db.orders_client.clone());
        async move {
            if index % 3 == 2 {
                let form = format!("token={access}&client_id={client}");
                let path = format!("/realms/{ECO}/oauth2/revoke");
                (false, http(addr, "POST", &path, &[], &form).await)
            } else {
                let answer = introspect(addr, ECO, &access, &[bearer(&orders)]).await;
                (true, answer)
            }
        }
    };
    let asking: Vec<_> = tokens.iter().zip(0..).map(|(t, i)| asked(t, i)).collect();
    let (answers, ()) = tokio::join!(together(asking), db.revoke(&agent));
    for (introspection, (status, body)) in answers {
        assert_eq!(status, 200, "{body}");
        assert!(!introspection || body["active"].is_boolean(), "{body}");
    }
    let asking: Vec<_> = tokens.iter().map(|t| asked(t, 0)).collect();
    for (_, answer) in together(asking).await {
        assert_inactive(&answer, "revoked");
    }
    assert_eq!(get(addr, "/readyz").await.0, 200);
    let log = server.stop();
    assert!(!log.contains("panicked"), "{log}");
}

/// The ways a registry directory can be unusable: what is wrong, the directory, the path
/// `serve` is given, and what it must say.
fn unusable(
    file: &'static str,
    good: &Value,
    elsewhere: &Value,
) -> Vec<(&'static str, TempDir, PathBuf, &'static str)> {
    type Spoil<'a> = &'a dyn Fn(&Path) -> Option<PathBuf>;
    let case = |what, content: &str, says, spoil: Spoil<'_>| {
        let dir = dir_with(file, content);
        let root = dir.path().canonicalize().unwrap();
        let path = spoil(&root).unwrap_or(root);
        (what, dir, path, says)
    };
    let mode = |mode: u32| {
        move |root: &Path| {
            fs::set_permissions(root.join(file), fs::Permissions::from_mode(mode)).unwrap();
            None
        }
    };
    let good = good.to_string();
    let unread = "the file cannot be read";
    let others = "group or others";
    let link = "symbolic link";
    vec![
        case("no such directory", &good, unread, &|root| {
            Some(root.join("absent"))
        }),
        case("no file in it", &good, unread, &|root| {
            fs::remove_file(root.join(file)).unwrap();
            None
        }),
        case("a file the group can read", &good, others, &mode(0o640)),
        case("a file everybody can read", &good, others, &mode(0o644)),
        case("an executable file", &good, others, &mode(0o700)),
        case("a directory in its place", &good, "regular file", &|root| {
            fs::remove_file(root.join(file)).unwrap();
            fs::create_dir(root.join(file)).unwrap();
            None
        }),
        case("a linked file", &good, link, &|root| {
            fs::rename(root.join(file), root.join("real.json")).unwrap();
            symlink(root.join("real.json"), root.join(file)).unwrap();
            None
        }),
        case("a linked directory", &good, link, &|root| {
            symlink(root, root.join("alias")).unwrap();
            Some(root.join("alias"))
        }),
        case("a path with `..`", &good, "`..`", &|root| {
            fs::create_dir(root.join("sub")).unwrap();
            Some(root.join("sub/.."))
        }),
        case("an empty file", "", "JSON", &|_| None),
        case("a cut-off file", &good[..good.len() / 2], "JSON", &|_| None),
        case("a file that is not a list", "{}", "JSON", &|_| None),
        case(
            "a realm that is not served",
            &elsewhere.to_string(),
            "not served",
            &|_| None,
        ),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn a_port_that_is_asked_for_and_cannot_be_opened_keeps_the_listener_shut() {
    let db = Db::new().await;
    let agent = db.agent().await;
    let orders = secret();
    let resources = json!([entry(ECO, &db.orders, &orders)]);
    let keys = json!([agent.entry()]);
    let mut foreign_key = agent.entry();
    foreign_key["realm"] = json!("elsewhere");
    let mut private_key = agent.entry();
    private_key["keys"][0]["d"] = json!("c2VjcmV0");

    // Each half broken while the other is in order: the good half does not start alone.
    let halves = [
        (
            ENV_NHI_KEYS_DIR,
            NHI_KEYS_FILE,
            unusable(NHI_KEYS_FILE, &keys, &json!([foreign_key])),
        ),
        (
            ENV_RESOURCE_SERVERS_DIR,
            RESOURCE_SERVERS_FILE,
            unusable(
                RESOURCE_SERVERS_FILE,
                &resources,
                &json!([entry("elsewhere", &db.orders, &orders)]),
            ),
        ),
    ];
    for (name, file, cases) in halves {
        for (what, _dir, path, says) in cases {
            let site = Site::new(&db).nhi(&[&agent]).resources(&resources);
            let site = site.set(name, path.to_str().unwrap());
            let Err((code, said)) = site.try_start() else {
                panic!("{file}, {what}: serve started")
            };
            assert_eq!(code, Some(1), "{file}, {what}: {said}");
            assert!(said.contains("serve refused to start"), "{what}: {said}");
            assert!(said.contains(says), "{file}, {what}: {said}");
            // It names the file, or the setting if it never got as far as the file.
            assert!(said.contains(file) || said.contains(name), "{what}: {said}");
            assert!(!said.contains("rustsso is serving"), "{what}: {said}");
            assert_discreet(&said);
        }
    }
    let site = Site::new(&db).resources(&resources).registry(
        ENV_NHI_KEYS_DIR,
        NHI_KEYS_FILE,
        &json!([private_key]),
    );
    site.assert_refused("a private key", &[NHI_KEYS_FILE, "public"]);
    let site = Site::new(&db).nhi(&[&agent]).resources(&json!([
        entry(ECO, &db.orders, &orders),
        entry(ECO, &db.billing, &orders)
    ]));
    site.assert_refused(
        "one secret for two servers",
        &[RESOURCE_SERVERS_FILE, "twice"],
    );
    // Both in order: the same deployment starts.
    Site::new(&db)
        .nhi(&[&agent])
        .resources(&resources)
        .start()
        .stop();

    // Keys without the replay store their assertions are claimed in: a database that was
    // migrated and nothing more serves everything but machine identities.
    let bare = format!("rustsso_r3_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let create = AssertSqlSafe(format!("CREATE DATABASE {bare}"));
    sqlx::query(create).execute(&db.owner).await.unwrap();
    let migrated = PgPoolOptions::new()
        .connect_with(db.options.clone().database(&bare))
        .await
        .unwrap();
    run_migrations(&migrated).await.unwrap();
    migrated.close().await;
    let [app, admin] = db.urls(&bare);
    let on_bare = |site: Site| {
        site.set("DATABASE_URL", app.clone())
            .set("RUSTSSO_REALM_ADMIN_DATABASE_URL", admin.clone())
    };
    on_bare(Site::new(&db).nhi(&[&agent]).resources(&resources))
        .assert_refused("no replay store", &["machine identities are enabled, but"]);
    on_bare(Site::new(&db).nhi(&[&agent])).assert_refused(
        "no replay store, keys only",
        &["machine identities are enabled, but"],
    );
    let server = on_bare(Site::new(&db).resources(&resources)).start();
    assert_eq!(get(server.addr, "/readyz").await.0, 200);
    assert_no_token(
        &token(server.addr, &agent.assertion(), &db.orders).await,
        "no replay store, no keys",
    );
    server.stop();
    let drop = AssertSqlSafe(format!("DROP DATABASE {bare} WITH (FORCE)"));
    sqlx::query(drop).execute(&db.owner).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_opens_neither_port_unless_it_is_asked_to() {
    let db = Db::new().await;
    let agent = db.agent().await;
    let orders = secret();
    let resources = json!([entry(ECO, &db.orders, &orders)]);
    let credential = [bearer(&orders)];

    // A token to ask about, from a deployment that issues them.
    let issuing = Site::new(&db).nhi(&[&agent]);
    let server = issuing.start();
    assert!(
        server
            .log
            .contains("machine_identities=true resource_servers=false"),
        "{}",
        server.log
    );
    let access = issue(server.addr, &agent, &db.orders).await;
    // Machine identities only: tokens are issued, and nobody may ask about them.
    for headers in [&[][..], &credential[..], &self_asserted(&db.orders)[..]] {
        assert_unauthenticated(
            &introspect(server.addr, ECO, &access, headers).await,
            "machine identities only",
        );
    }
    server.stop();

    // Nothing asked for, or asked for with an empty value: what `serve` always was.
    let unset = Site::new(&db);
    let empty = Site::new(&db)
        .set(ENV_NHI_KEYS_DIR, "")
        .set(ENV_RESOURCE_SERVERS_DIR, "");
    for (what, site) in [("unset", unset), ("empty", empty)] {
        let server = site.start();
        let addr = server.addr;
        assert!(
            server
                .log
                .contains("machine_identities=false resource_servers=false"),
            "{what}: {}",
            server.log
        );
        assert_eq!(get(addr, "/healthz").await, (200, json!({"status": "ok"})));
        assert_eq!(
            get(addr, "/readyz").await,
            (200, json!({"status": "ready"}))
        );
        for realm in ["admin", ECO] {
            let issuer = format!("{BASE_URL}/realms/{realm}");
            let path = format!("/realms/{realm}/.well-known/openid-configuration");
            let (status, discovery) = get(addr, &path).await;
            assert_eq!(status, 200, "{what}: {discovery}");
            assert_eq!(discovery["issuer"], json!(issuer), "{what}");
            let jwks = discovery["jwks_uri"].as_str().unwrap();
            let (status, keys) = get(addr, jwks.strip_prefix(BASE_URL).unwrap()).await;
            assert_eq!(status, 200, "{what}: {keys}");
            assert_eq!(keys["keys"].as_array().unwrap().len(), 1, "{what}: {keys}");
        }
        assert_eq!(get(addr, "/nowhere").await.0, 404, "{what}");
        assert_no_token(&token(addr, &agent.assertion(), &db.orders).await, what);
        let mut both = self_asserted(&db.orders);
        both.push(bearer(&orders));
        for headers in [
            &[][..],
            &credential[..],
            &self_asserted(&db.orders)[..],
            &both[..],
        ] {
            assert_unauthenticated(&introspect(addr, ECO, &access, headers).await, what);
        }
        assert_eq!(get(addr, "/metrics").await.0, 200, "{what}");
        server.stop();
    }

    // Resource servers only: they are answered, and no machine identity gets a token.
    let server = Site::new(&db).resources(&resources).start();
    assert!(
        server
            .log
            .contains("machine_identities=false resource_servers=true"),
        "{}",
        server.log
    );
    assert_no_token(
        &token(server.addr, &agent.assertion(), &db.orders).await,
        "resource servers only",
    );
    assert_unauthenticated(
        &introspect(server.addr, ECO, &access, &[]).await,
        "no credential",
    );
    // Signed with the keys of another deployment: authenticated, and told nothing.
    assert_inactive(
        &introspect(server.addr, ECO, &access, &credential).await,
        "a token this deployment did not sign",
    );
    server.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_resource_server_is_answered_in_its_realm_about_its_audience_only() {
    let db = Db::new().await;
    let agent = db.agent().await;
    let (orders, billing, admin) = (secret(), secret(), secret());
    let site = Site::new(&db).nhi(&[&agent]).resources(&json!([
        entry(ECO, &db.orders, &orders),
        entry(ECO, &db.billing, &billing),
        entry("admin", &db.orders, &admin),
    ]));
    let server = site.start();
    let addr = server.addr;
    let for_orders = issue(addr, &agent, &db.orders).await;
    let for_billing = issue(addr, &agent, &db.billing).await;

    for (access, secret, audience) in [
        (&for_orders, &orders, &db.orders),
        (&for_billing, &billing, &db.billing),
    ] {
        let (status, answer) = introspect(addr, ECO, access, &[bearer(secret)]).await;
        assert_eq!((status, &answer["active"]), (200, &json!(true)), "{answer}");
        assert_eq!(answer["aud"], json!(audience), "{answer}");
    }

    // Another audience of the same realm: nothing, not even that the token exists.
    assert_inactive(
        &introspect(addr, ECO, &for_billing, &[bearer(&orders)]).await,
        "orders asks about a billing token",
    );
    assert_inactive(
        &introspect(addr, ECO, &for_orders, &[bearer(&billing)]).await,
        "billing asks about an orders token",
    );

    // Another realm: a credential is good where it was registered, and a token where it
    // was issued. The `admin` server has the audience right and still learns nothing.
    for (what, realm, secret) in [
        ("an ecosystem server at admin", "admin", &orders),
        ("an admin server at ecosystem", ECO, &admin),
    ] {
        let (status, answer) = introspect(addr, realm, &for_orders, &[bearer(secret)]).await;
        assert_eq!(status, 403, "{what}: {answer}");
        assert!(answer.get("active").is_none(), "{what}: {answer}");
    }
    assert_inactive(
        &introspect(addr, "admin", &for_orders, &[bearer(&admin)]).await,
        "an admin server about an ecosystem token",
    );
    assert_unauthenticated(
        &introspect(addr, "admin", &for_orders, &[]).await,
        "nobody at admin",
    );

    // Nobody: no credential, a wrong one, or only a claim to be somebody.
    let mut spoofed = self_asserted(&db.billing);
    assert_unauthenticated(
        &introspect(addr, ECO, &for_billing, &spoofed).await,
        "self-declared caller",
    );
    let digest = hex(&sha256(orders.as_bytes()));
    for (what, headers) in [
        ("no header", vec![]),
        ("an unregistered secret", vec![bearer(&secret())]),
        ("a truncated secret", vec![bearer(&orders[..63])]),
        ("its digest", vec![bearer(&digest)]),
        ("no scheme", vec![("authorization", orders.clone())]),
        (
            "another scheme",
            vec![("authorization", format!("Basic {orders}"))],
        ),
        ("another header", vec![("x-api-key", orders.clone())]),
        ("two credentials", vec![bearer(&orders), bearer(&billing)]),
        // The token it asks about is not a credential.
        ("the token itself", vec![bearer(&for_orders)]),
    ] {
        assert_unauthenticated(&introspect(addr, ECO, &for_orders, &headers).await, what);
    }
    // A credential with a claim to be somebody else is the credential, and nothing more.
    spoofed.push(bearer(&orders));
    assert_inactive(
        &introspect(addr, ECO, &for_billing, &spoofed).await,
        "orders declares itself billing",
    );
    let path = format!("/realms/{ECO}/oauth2/introspect?audience={}", db.billing);
    let form = format!(
        "token={for_billing}&audience={0}&resource={0}&client_secret={billing}",
        db.billing
    );
    assert_inactive(
        &http(addr, "POST", &path, &[bearer(&orders)], &form).await,
        "orders asks for billing in the body",
    );
    assert_unauthenticated(
        &http(addr, "POST", &path, &[], &form).await,
        "a secret in the body",
    );
    let log = server.stop();
    for hidden in [&orders, &billing, &admin, &for_orders] {
        assert!(!log.contains(hidden.as_str()), "{log}");
    }
}
