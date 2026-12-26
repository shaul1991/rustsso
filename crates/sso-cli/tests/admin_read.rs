//! C1ab: the read-only routes of the private admin API. An operator reads the inventory of
//! its own realm and of no other, in bounded pages, and no answer carries a secret, a digest
//! of one, a key, or anything an audit event or a change request holds as free-form JSON.
//!
//! The router is the one `serve` builds, on the PostgreSQL 16 named by `DATABASE_URL` as a
//! role that owns the schema and may create roles.
#![cfg(unix)]

use std::fmt::Write as _;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sso_cli::serve::admin::{
    AdminPrincipal, ENV_ADMIN_COOKIE_SECRET, ENV_ADMIN_DEV_LOOPBACK, ENV_ADMIN_LISTEN_ADDR,
    ENV_ADMIN_RP_ORIGIN,
};
use sso_cli::serve::{
    AdminSettings, HostPorts, NHI_KEYS_FILE, NhiKeyRegistry, Pools, RESOURCE_SERVERS_FILE,
    ResourceServerRegistry, ServeError, ServeKeys, ServeSettings, VerifiedConfig,
    build_admin_router, build_services_with,
};
use sso_crypto::hash::sha256;
use sso_crypto::{SecretBytes, SigningAlgorithm, SigningKey};
use sso_oidc::PgJtiReplayStore;
use sso_storage::{DbRole, provision_login_role, run_migrations};
use sso_webauthn::{EnrollmentAuthority, ReEnrollmentKey, WebAuthnConfig, WebAuthnService};
use tempfile::TempDir;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use tokio::sync::OnceCell;
use tower::ServiceExt as _;
use uuid::Uuid;

const RP_ID: &str = "c1ab.invalid";
const PUBLIC_ORIGIN: &str = "https://auth.c1ab.invalid";
const ADMIN_ORIGIN: &str = "https://admin.c1ab.invalid";
const UV: u8 = 0x05;
/// The realm operators sign in to, and one they have no authority over.
const ADMIN: &str = "admin";
const ECO: &str = "ecosystem";
/// Written into every column and file that no answer may carry.
const LEAK: &str = "c1ab-leak";
/// The routes that name a realm, after `/admin/v1/realms/{realm}/`.
const IN_REALM: [&str; 5] = [
    "clients",
    "nhi",
    "resource-servers",
    "audit/triage",
    "policy-requests",
];

/// The passwords of the two login roles, set once.
static LOGINS: OnceCell<[String; 2]> = OnceCell::const_new();

fn secret() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").unwrap();
        hex
    })
}

fn write_private(path: PathBuf, content: &[u8]) {
    fs::write(&path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn resolve(env: &[(&'static str, &str)]) -> Result<Option<AdminSettings>, ServeError> {
    AdminSettings::resolve(|name| {
        let set = env.iter().find(|(other, _)| *other == name);
        set.map(|(_, value)| (*value).to_owned())
    })
}

/// A software authenticator: a P-256 key that answers ceremonies with user verification.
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

    /// The credential for request `options`, as a browser on the admin origin returns it.
    fn assertion(&self, options: &Value) -> Value {
        let client_data = Self::client_data("webauthn.get", options, ADMIN_ORIGIN);
        let auth_data = Self::authenticator_data(UV);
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

/// A signed-in operator: its subject, the `Cookie` header of its session, its CSRF token.
struct Operator {
    sub: Uuid,
    cookie: String,
    csrf: String,
}

/// The registries a deployment starts with: three credentials of two audiences and one
/// machine identity in `admin`, one credential and two identities in `ecosystem`.
fn registries() -> (TempDir, Vec<String>) {
    let dir = tempfile::tempdir().unwrap();
    let digests: Vec<String> = (0..4).map(|_| hex(&sha256(secret().as_bytes()))).collect();
    let server = |realm: &str, audience: &str, digest: &String| json!({ "realm": realm, "audience": audience, "secret_sha256": digest });
    let servers = json!([
        server(ADMIN, "api:reports", &digests[0]),
        server(ADMIN, "api:reports", &digests[1]),
        server(ADMIN, "api:billing", &digests[2]),
        server(ECO, "api:orders", &digests[3]),
    ]);
    let identity = |realm: &str| {
        let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let jwk = key.verifying_key().to_jwk().unwrap();
        json!({ "realm": realm, "nhi_id": Uuid::new_v4(), "keys": [jwk] })
    };
    let identities = json!([identity(ADMIN), identity(ECO), identity(ECO)]);
    let file = |name: &str, content: &Value| {
        write_private(dir.path().join(name), content.to_string().as_bytes());
    };
    file(RESOURCE_SERVERS_FILE, &servers);
    file(NHI_KEYS_FILE, &identities);
    (dir, digests)
}

/// The admin API as `serve` assembles it.
struct Console {
    owner: PgPool,
    admin: Router,
    /// The public sign-in service, which is where an operator enrols its passkey.
    passkeys: WebAuthnService,
    /// Every body the admin API answered.
    seen: Mutex<String>,
    _secrets: TempDir,
}

impl Console {
    /// With the registries of `registry_dir`, or with none.
    async fn new(registry_dir: Option<&Path>) -> Self {
        let url = std::env::var("DATABASE_URL").expect("C1ab needs a disposable PostgreSQL 16");
        let options: PgConnectOptions = url.parse().unwrap();
        let pool = || PgPoolOptions::new().max_connections(4);
        let owner = pool().connect_with(options.clone()).await.unwrap();
        let logins = LOGINS.get_or_init(|| async {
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
                let password = format!("c1abpw{}", Uuid::new_v4().simple());
                provision_login_role(&owner, role, &password).await.unwrap();
                password
            };
            [login(DbRole::App).await, login(DbRole::RealmAdmin).await]
        });
        let passwords = logins.await;
        let role = |role: DbRole, password: &str| {
            let options = options.clone().username(role.name()).password(password);
            pool().connect_lazy_with(options)
        };
        let pools = Pools {
            app: role(DbRole::App, &passwords[0]),
            realm_admin: role(DbRole::RealmAdmin, &passwords[1]),
        };
        let secrets = tempfile::tempdir().unwrap();
        for realm in [ADMIN, ECO] {
            let keys = secrets.path().join("realms").join(realm);
            fs::create_dir_all(&keys).unwrap();
            let signing = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
            write_private(keys.join("signing.pk8"), signing.expose_pkcs8_der());
            write_private(keys.join("mac.key"), secret().as_bytes());
        }
        for key in ["re-enrollment.key", "subject-digest.key"] {
            write_private(secrets.path().join(key), secret().as_bytes());
        }
        let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config");
        let settings = ServeSettings {
            config_dir: examples.canonicalize().unwrap(),
            secrets_dir: secrets.path().canonicalize().unwrap(),
            base_url: PUBLIC_ORIGIN.to_owned(),
            rp_id: RP_ID.to_owned(),
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            recovery_cooldown_hours: 24,
        };
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let config = VerifiedConfig::load(&settings.config_dir, now).unwrap();
        let realms = config.realms();
        let keys = ServeKeys::load(&settings.secrets_dir, &realms).unwrap();
        let cookie_secret = secret();
        let asked = [
            (ENV_ADMIN_LISTEN_ADDR, "127.0.0.1:0"),
            (ENV_ADMIN_RP_ORIGIN, ADMIN_ORIGIN),
            (ENV_ADMIN_COOKIE_SECRET, cookie_secret.as_str()),
        ];
        let mut ports = HostPorts::default().with_admin(resolve(&asked).unwrap().unwrap());
        if let Some(dir) = registry_dir {
            let dir = dir.canonicalize().unwrap();
            ports = ports
                .with_nhi_keys(NhiKeyRegistry::load(&dir, &realms).unwrap())
                .with_resource_servers(ResourceServerRegistry::load(&dir, &realms).unwrap());
        }
        let built = build_services_with(&settings, config, pools.clone(), keys, None, ports);
        let admin = built
            .await
            .unwrap()
            .admin
            .expect("the admin API was asked for");
        // What a later slice might log about its caller.
        let debug = |principal: AdminPrincipal| async move { format!("{principal:?}") };
        let probe = Router::new().route("/admin/v1/debug", get(debug));
        let key = ReEnrollmentKey::new(&SecretBytes::new(secret().into_bytes())).unwrap();
        let rp = WebAuthnConfig {
            rp_id: RP_ID.into(),
            rp_origin: PUBLIC_ORIGIN.into(),
            rp_name: "c1ab".into(),
        };
        Self {
            owner,
            admin: build_admin_router(admin, probe),
            passkeys: WebAuthnService::new(pools.app, &rp, key).unwrap(),
            seen: Mutex::new(String::new()),
            _secrets: secrets,
        }
    }

    /// A request to the admin listener: its status, and its body as JSON, or as the text it
    /// is. Whatever it answers may not be stored.
    async fn call(
        &self,
        method: Method,
        path: &str,
        cookie: Option<&str>,
        body: &Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(path);
        request = request.header("origin", ADMIN_ORIGIN);
        request = request.header("content-type", "application/json");
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        let request = request.body(Body::from(body.to_string())).unwrap();
        let response = self.admin.clone().oneshot(request).await.unwrap();
        assert_eq!(response.headers()["cache-control"], "no-store", "{path}");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        // The sign-in answers with random text, in which any short word may turn up.
        if !path.starts_with("/admin/v1/session") {
            self.seen.lock().unwrap().push_str(&text);
        }
        let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
        (status, body)
    }

    async fn get(&self, operator: Option<&Operator>, path: &str) -> (StatusCode, Value) {
        let cookie = operator.map(|operator| operator.cookie.as_str());
        self.call(Method::GET, path, cookie, &Value::Null).await
    }

    /// What `path` answers `operator`, which it must answer with 200.
    async fn read(&self, operator: &Operator, path: &str) -> Value {
        let (status, body) = self.get(Some(operator), path).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        body
    }

    async fn sql(&self, statement: &str, binds: &[&str]) {
        let mut query = sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()));
        for bind in binds {
            query = query.bind(*bind);
        }
        query.execute(&self.owner).await.unwrap();
    }

    /// An active subject of `realm`.
    async fn subject(&self, realm: &str) -> Uuid {
        let sub = Uuid::now_v7();
        let insert =
            "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country, locale)
             VALUES ($1::uuid, $2, 'active', 'KR', 'KR', 'ko-KR')";
        self.sql(insert, &[&sub.to_string(), realm]).await;
        sub
    }

    /// An operator of the admin realm, enrolled and signed in.
    async fn operator(&self) -> Operator {
        let sub = self.subject(ADMIN).await;
        let grant = "WITH unit AS (
                INSERT INTO tenants (tenant_id, realm_id, kind, home_region, status)
                VALUES ($1::uuid, 'admin', 'internal_unit', 'KR', 'active'))
             INSERT INTO tenant_memberships
                (membership_id, realm_id, tenant_id, sub, app_id, role_key, permissions,
                 granted_by_sub)
             VALUES ($1::uuid, 'admin', $1::uuid, $2::uuid, 'console', 'operator',
                     ARRAY['admin:inventory:read'], $2::uuid)";
        let tenant = Uuid::now_v7().to_string();
        self.sql(grant, &[&tenant, &sub.to_string()]).await;
        let authority = EnrollmentAuthority::Session { session_version: 1 };
        let passkeys = &self.passkeys;
        let started = passkeys.start_registration(ADMIN, sub, &authority, "op", "Op");
        let started = started.await.unwrap();
        let (passkey, credential) = SoftPasskey::enrol(&started.options["publicKey"]);
        let credential = serde_json::from_value(credential).unwrap();
        let id = started.challenge_id;
        let finished = passkeys.finish_registration(ADMIN, sub, &authority, id, &credential, "key");
        finished.await.unwrap();

        let start = "/admin/v1/session/start";
        let (_, started) = self.call(Method::POST, start, None, &json!({})).await;
        let credential = passkey.assertion(&started["options"]["publicKey"]);
        let body = json!({ "challenge_id": started["challenge_id"], "credential": credential });
        let request = Request::builder()
            .method(Method::POST)
            .uri("/admin/v1/session/finish")
            .header("origin", ADMIN_ORIGIN)
            .body(Body::from(body.to_string()));
        let response = self.admin.clone().oneshot(request.unwrap()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response.headers()["set-cookie"].to_str().unwrap();
        let cookie = cookie.split(';').next().unwrap().to_owned();
        let (status, summary) = self
            .call(
                Method::GET,
                "/admin/v1/session",
                Some(&cookie),
                &Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{summary}");
        let csrf = summary["csrf_token"].as_str().unwrap().to_owned();
        Operator { sub, cookie, csrf }
    }

    /// Nothing that was answered so far, besides the sign-in, says any of `secrets`, names
    /// a field a secret would be in, or repeats what was written into the unshown columns.
    fn assert_nothing_leaked(&self, secrets: &[String]) {
        let seen = self.seen.lock().unwrap();
        let fields = [
            "secret",
            "private",
            "password",
            "kty",
            "metadata",
            "target_summary",
        ];
        let forbidden = fields.iter().copied().chain([LEAK]);
        for word in forbidden.chain(secrets.iter().map(String::as_str)) {
            assert!(!seen.contains(word), "an answer says `{word}`");
        }
    }
}

/// Three ids in ascending order with nothing of this database between them, the id before
/// the first, and the one after the last.
fn run_of_ids() -> [Uuid; 5] {
    let base = Uuid::new_v4().as_u128() & !0xff;
    [0, 1, 2, 3, 9].map(|step| Uuid::from_u128(base | step))
}

fn ids_of<'a>(page: &'a Value, field: &str) -> Vec<&'a str> {
    let items = page["items"].as_array().unwrap().iter();
    items.map(|item| item[field].as_str().unwrap()).collect()
}

#[test]
fn the_loopback_switch_needs_a_loopback_listener() {
    let dev = |listen: &'static str| {
        resolve(&[
            (ENV_ADMIN_LISTEN_ADDR, listen),
            (ENV_ADMIN_RP_ORIGIN, "http://localhost:5173"),
            (ENV_ADMIN_COOKIE_SECRET, "8fK2mQ9xVb4Lr7TzW1nY6cHd3Jp5Gs0A"),
            (ENV_ADMIN_DEV_LOOPBACK, "true"),
        ])
    };
    for listen in ["127.0.0.1:8081", "[::1]:8081", "127.0.0.1:0"] {
        assert!(dev(listen).unwrap().is_some(), "{listen}");
    }
    for listen in ["0.0.0.0:8081", "[::]:8081", "192.0.2.10:8081"] {
        let err = dev(listen).unwrap_err();
        assert!(
            matches!(err, ServeError::InvalidSetting(ENV_ADMIN_LISTEN_ADDR, _)),
            "{listen}: {err}"
        );
    }
    // Without the switch the listener is the deployment's to place, behind TLS.
    let real = resolve(&[
        (ENV_ADMIN_LISTEN_ADDR, "0.0.0.0:8081"),
        (ENV_ADMIN_RP_ORIGIN, ADMIN_ORIGIN),
        (ENV_ADMIN_COOKIE_SECRET, "8fK2mQ9xVb4Lr7TzW1nY6cHd3Jp5Gs0A"),
    ]);
    assert!(real.unwrap().is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_reads_without_a_live_session_or_outside_its_realm() {
    let console = Console::new(None).await;
    let mut paths = vec!["/admin/v1/status".to_owned(), "/admin/v1/realms".to_owned()];
    paths.extend(IN_REALM.map(|route| format!("/admin/v1/realms/{ADMIN}/{route}")));
    let refused = |(status, body): (StatusCode, Value)| (status.as_u16(), body["error"].clone());

    // Not signed in: nothing is said, whatever is asked for and however it is spelt.
    let strangers = [
        "/admin/v1/realms/ecosystem/clients",
        "/admin/v1/realms/9a/nhi",
    ];
    for path in paths.iter().map(String::as_str).chain(strangers) {
        let answer = refused(console.get(None, path).await);
        assert_eq!(answer, (401, json!("unauthenticated")), "{path}");
        let forged = Operator {
            sub: Uuid::nil(),
            cookie: format!("__Host-rustsso_admin={}", "A".repeat(43)),
            csrf: String::new(),
        };
        let answer = refused(console.get(Some(&forged), path).await);
        assert_eq!(answer, (401, json!("unauthenticated")), "{path}, forged");
    }

    let operator = console.operator().await;
    for path in &paths {
        console.read(&operator, path).await;
    }
    // Another realm, served or not, is not the operator's: there is no scope across realms.
    for realm in [ECO, "nowhere"] {
        for route in IN_REALM {
            let path = format!("/admin/v1/realms/{realm}/{route}");
            let answer = refused(console.get(Some(&operator), &path).await);
            assert_eq!(answer, (403, json!("forbidden")), "{path}");
        }
    }
    // What is not a realm slug is not looked up, and reaches nothing by its spelling.
    for realm in [
        "9admin",
        "Admin",
        "ADMIN",
        "..",
        "%2e%2e",
        "%2e%2e%2fadmin",
        "admin%00",
        "a.b",
    ] {
        for route in IN_REALM {
            let path = format!("/admin/v1/realms/{realm}/{route}");
            let answer = refused(console.get(Some(&operator), &path).await);
            assert_eq!(answer, (400, json!("invalid_request")), "{path}");
        }
    }
    for path in [
        "/admin/v1/realms/../admin/clients",
        "/admin/v1/realms/admin/clients/..",
        "/admin/v1/realms//clients",
    ] {
        let (status, _) = console.get(Some(&operator), path).await;
        assert!(matches!(status.as_u16(), 400 | 404), "{path}: {status}");
    }

    // A caller is not logged with its CSRF token.
    let (_, debug) = console.get(Some(&operator), "/admin/v1/debug").await;
    let debug = debug.as_str().unwrap();
    assert!(debug.contains(&operator.sub.to_string()), "{debug}");
    assert!(debug.contains(r#"csrf_token: "[REDACTED]""#), "{debug}");
    assert!(!debug.contains(&operator.csrf), "{debug}");

    // The session is judged again on every read: signed out everywhere, it reads nothing.
    let bump = "UPDATE subjects SET session_version = session_version + 1 WHERE sub = $1::uuid";
    console.sql(bump, &[&operator.sub.to_string()]).await;
    for path in &paths {
        let answer = refused(console.get(Some(&operator), path).await);
        assert_eq!(answer, (401, json!("unauthenticated")), "{path}, bumped");
    }
}

/// Three clients of `admin` named `{tag}-a`, `-b`, `-c`, and between them one of `ecosystem`.
async fn seed_clients(console: &Console, tag: &str) {
    let insert = "INSERT INTO clients
            (client_id, realm_id, tier, audience, redirect_uris, allowed_scopes,
             pairwise_sector, region_policy_json, verification_rules, auth_methods,
             config_sha256)
         SELECT $1 || name, realm, 'first_party', 'api:' || $1 || name,
                (SELECT array_agg('https://app.invalid/cb/' || n) FROM generate_series(1, 40) n),
                ARRAY['openid'], 'c1ab-leak-sector', '{\"note\": \"c1ab-leak\"}',
                '{\"note\": \"c1ab-leak\"}', ARRAY['passkey'], repeat('c', 64)
         FROM (VALUES ('-a', 'admin'), ('-aa', 'ecosystem'), ('-b', 'admin'), ('-c', 'admin'))
              AS seeded (name, realm)";
    console.sql(insert, &[tag]).await;
}

/// Machine identities of `admin` with the first three of `ids` (active, revoked, expired),
/// and one of `ecosystem`.
async fn seed_identities(console: &Console, ids: &[Uuid; 5], owner: Uuid) {
    let stranger = console.subject(ECO).await;
    let insert = "INSERT INTO nhi_principals
            (nhi_id, realm_id, kind, name, owner_sub, allowed_scopes, allowed_audiences,
             trust_issuer, trust_subject_pat, created_at, expires_at, revoked_at)
         SELECT id::uuid, realm, 'workload_oidc', 'agent-' || id, owner::uuid, ARRAY['reports:read'],
                ARRAY['api:reports'], 'https://c1ab-leak.invalid', 'c1ab-leak-*',
                now() - interval '10 days', now() + lifetime::interval,
                CASE WHEN revoked THEN now() END
         FROM (VALUES ($1, 'admin', $5, '30 days', false), ($2, 'admin', $5, '30 days', true),
                      ($3, 'admin', $5, '-1 day', false), ($4, 'ecosystem', $6, '30 days', false))
              AS seeded (id, realm, owner, lifetime, revoked)";
    let [_, first, second, third, _] = ids.map(|id| id.to_string());
    let between = Uuid::from_u128(ids[1].as_u128() | 0x80).to_string();
    let binds = [
        &first,
        &second,
        &third,
        &between,
        &owner.to_string(),
        &stranger.to_string(),
    ];
    console.sql(insert, &binds.map(String::as_str)).await;
}

/// Change requests of `admin` with the first three of `ids` (pending, approved, lapsed),
/// and between them a request of another kind and a `policy_apply` of `ecosystem`.
async fn seed_requests(console: &Console, ids: &[Uuid; 5], requester: Uuid, approver: Uuid) {
    let insert = "INSERT INTO hitl_approval_requests
            (request_id, realm_id, action_kind, requested_by, target_summary, diff_sha256,
             status, approved_by_subs, created_at, expires_at)
         SELECT (left($1, 34) || step)::uuid, realm, kind, requested_by, summary::jsonb,
                repeat(digit, 64), status,
                CASE WHEN status = 'approved' THEN ARRAY[$3::uuid] ELSE '{}' END,
                now() - interval '2 days', now() + lifetime::interval
         FROM (VALUES
            ('01', 'admin', 'policy_apply', 'sub:' || $2, 'pending', '1 day', 'a',
             '{\"required_approvals\": 2, \"source_ref\": \"c1ab-leak\", \"changes\": [\"c1ab-leak\"]}'),
            ('02', 'admin', 'policy_apply', 'ai_agent:' || $3 || '/sub:' || $2, 'approved', '1 day', 'b',
             '{\"required_approvals\": 1}'),
            ('03', 'admin', 'policy_apply', 'somebody', 'pending', '-1 day', 'c', '{}'),
            ('04', 'admin', 'impersonate', 'sub:' || $2, 'pending', '1 day', 'd', '{}'),
            ('05', 'ecosystem', 'policy_apply', 'sub:' || $2, 'pending', '1 day', 'e', '{}'))
            AS seeded (step, realm, kind, requested_by, status, lifetime, digit, summary)";
    let binds = [
        ids[0].to_string(),
        requester.to_string(),
        approver.to_string(),
    ];
    console
        .sql(insert, &binds.each_ref().map(String::as_str))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_status_and_the_registries_are_those_of_the_operators_realm() {
    let (dir, digests) = registries();
    let console = Console::new(Some(dir.path())).await;
    let operator = console.operator().await;

    let status = console.read(&operator, "/admin/v1/status").await;
    assert!(status["uptime_sec"].is_u64(), "{status}");
    let mut expected = json!({
        "status": "ok", "database_ready": true, "uptime_sec": status["uptime_sec"],
        "version": env!("CARGO_PKG_VERSION"), "revision": null,
        "realm": ADMIN, "active_realm_count": 1,
        "nhi_registry": { "enabled": true, "count": 1 },
        "resource_servers": { "enabled": true, "count": 2 },
    });
    assert_eq!(status, expected);

    let realms = console.read(&operator, "/admin/v1/realms").await;
    assert_eq!(
        (&realms["limit"], &realms["next_cursor"]),
        (&json!(50), &Value::Null)
    );
    let [realm] = realms["items"].as_array().unwrap().as_slice() else {
        panic!("not the one realm of the operator: {realms}")
    };
    let created_at = realm["created_at"].as_str().unwrap();
    OffsetDateTime::parse(created_at, &Rfc3339).unwrap();
    let row = json!({
        "realm_id": ADMIN, "kind": "workforce_admin", "mfa_policy": "required_passkey",
        "session_idle_sec": 900, "allow_self_recovery": false, "impersonation_max_sec": 900,
        "created_at": created_at,
    });
    assert_eq!(realm, &row);
    let after = console
        .read(&operator, "/admin/v1/realms?cursor=admin&limit=1")
        .await;
    assert_eq!(
        after,
        json!({ "items": [], "limit": 1, "next_cursor": null })
    );

    // One entry per audience, of the three credentials of this realm; none of the other's.
    let servers = console.read(&operator, "/admin/v1/realms/admin/resource-servers");
    let listed = json!({ "enabled": true, "count": 2, "items": [
        { "resource_id": "api:billing", "allowed_audiences": ["api:billing"] },
        { "resource_id": "api:reports", "allowed_audiences": ["api:reports"] },
    ]});
    assert_eq!(servers.await, listed);
    console.assert_nothing_leaked(&digests);

    // A server that was started without the registries says so, and lists nothing.
    let bare = Console::new(None).await;
    let operator = bare.operator().await;
    let status = bare.read(&operator, "/admin/v1/status").await;
    expected["uptime_sec"] = status["uptime_sec"].clone();
    expected["nhi_registry"] = json!({ "enabled": false, "count": 0 });
    expected["resource_servers"] = json!({ "enabled": false, "count": 0 });
    assert_eq!(status, expected);
    let servers = bare.read(&operator, "/admin/v1/realms/admin/resource-servers");
    assert_eq!(
        servers.await,
        json!({ "enabled": false, "count": 0, "items": [] })
    );
}

/// `route` refuses every one of `queries` before anything is read.
async fn assert_invalid(console: &Console, operator: &Operator, route: &str, queries: &[&str]) {
    for query in queries {
        let path = format!("{route}?{query}");
        let (status, body) = console.get(Some(operator), &path).await;
        let refused = (status.as_u16(), &body["error"]);
        assert_eq!(refused, (400, &json!("invalid_request")), "{path}");
    }
}

const BASE: &str = "/admin/v1/realms/admin";

#[tokio::test(flavor = "multi_thread")]
async fn clients_are_paged_by_id_and_are_those_of_the_realm() {
    let console = Console::new(None).await;
    let operator = console.operator().await;
    let tag = format!("c1ab-{}", Uuid::new_v4().simple());
    seed_clients(&console, &tag).await;

    let path = format!("{BASE}/clients?limit=2&cursor={tag}");
    let clients = console.read(&operator, &path).await;
    let (first, second, third) = (format!("{tag}-a"), format!("{tag}-b"), format!("{tag}-c"));
    let listed = ids_of(&clients, "client_id");
    assert_eq!(listed, [&first, &second], "not the one of `ecosystem`");
    let paging = (&clients["limit"], &clients["next_cursor"]);
    assert_eq!(paging, (&json!(2), &json!(second)));
    let client = &clients["items"][0];
    let row = json!({
        "client_id": first, "tier": "first_party", "audience": format!("api:{first}"),
        "redirect_uris": client["redirect_uris"], "backchannel_logout_uri": null,
        "allowed_scopes": ["openid"], "auth_methods": ["passkey"], "access_ttl_sec": 300,
        "pairwise": true, "updated_at": client["updated_at"],
    });
    assert_eq!(client, &row);
    assert!(client["updated_at"].is_string());
    let shown = client["redirect_uris"].as_array().unwrap().len();
    assert_eq!(shown, 32, "of the 40 it has");
    let path = format!("{BASE}/clients?limit=1&cursor={second}");
    let rest = console.read(&operator, &path).await;
    assert_eq!(ids_of(&rest, "client_id"), [&third]);
    console.assert_nothing_leaked(&["c".repeat(64)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn machine_identities_are_the_rows_of_the_realm() {
    let console = Console::new(None).await;
    let operator = console.operator().await;
    let ids = run_of_ids();
    seed_identities(&console, &ids, operator.sub).await;
    let [before, first, second, third, _] = ids.map(|id| id.to_string());

    let path = format!("{BASE}/nhi?limit=2&cursor={before}");
    let listed = console.read(&operator, &path).await;
    assert_eq!(ids_of(&listed, "nhi_id"), [&first, &second], "{listed}");
    let paging = (&listed["source"], &listed["next_cursor"]);
    assert_eq!(paging, (&json!("database"), &json!(second)));
    assert_eq!(ids_of(&listed, "status"), ["active", "revoked"]);
    let identity = &listed["items"][1];
    let row = json!({
        "nhi_id": second, "name": format!("agent-{second}"), "kind": "workload_oidc",
        "status": "revoked", "owner_subject_id": operator.sub,
        "allowed_scopes": ["reports:read"], "allowed_audiences": ["api:reports"],
        "expires_at": identity["expires_at"], "last_used_at": null,
        "revoked_at": identity["revoked_at"], "created_at": identity["created_at"],
    });
    assert_eq!(identity, &row);
    assert!(identity["revoked_at"].is_string() && identity["expires_at"].is_string());
    let path = format!("{BASE}/nhi?limit=1&cursor={second}");
    let rest = console.read(&operator, &path).await;
    let last = (ids_of(&rest, "nhi_id"), ids_of(&rest, "status"));
    assert_eq!(last, (vec![third.as_str()], vec!["expired"]));
    console.assert_nothing_leaked(&[]);
}

#[tokio::test(flavor = "multi_thread")]
async fn policy_requests_are_listed_newest_first_without_what_they_change() {
    let console = Console::new(None).await;
    let operator = console.operator().await;
    let (ids, approver) = (run_of_ids(), Uuid::new_v4());
    seed_requests(&console, &ids, operator.sub, approver).await;
    let [_, first, second, third, after] = ids.map(|id| id.to_string());

    // The lapsed one, the approved one, then the pending one; neither the request of
    // another kind nor the one of `ecosystem` that lie between them.
    let path = format!("{BASE}/policy-requests?limit=2&cursor={after}");
    let listed = console.read(&operator, &path).await;
    assert_eq!(ids_of(&listed, "id"), [&third, &second], "{listed}");
    assert_eq!(listed["next_cursor"], json!(second));
    let lapsed = &listed["items"][0];
    let row = json!({
        "id": third, "status": "expired", "requester_subject_id": null,
        "diff_sha256": "c".repeat(64), "required_approvals": null, "approval_count": 0,
        "created_at": lapsed["created_at"], "expires_at": lapsed["expires_at"],
    });
    assert_eq!(lapsed, &row);
    let shown = |request: &Value| {
        let fields = [
            "status",
            "requester_subject_id",
            "required_approvals",
            "approval_count",
        ];
        json!(fields.map(|field| &request[field]))
    };
    let granted = shown(&listed["items"][1]);
    assert_eq!(granted, json!(["approved", operator.sub, 1, 1]));
    let path = format!("{BASE}/policy-requests?limit=1&cursor={second}");
    let rest = console.read(&operator, &path).await;
    assert_eq!(ids_of(&rest, "id"), [&first]);
    assert_eq!(
        shown(&rest["items"][0]),
        json!(["pending", operator.sub, 2, 0])
    );
    console.assert_nothing_leaked(&[approver.to_string()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_page_is_one_to_a_hundred_rows_and_nothing_else_is_asked() {
    let console = Console::new(None).await;
    let operator = console.operator().await;
    let long = format!("cursor={}", "a".repeat(129));
    let refused = [
        "limit=0",
        "limit=101",
        "limit=-1",
        "limit=many",
        "limit=1&limit=2",
        "offset=1",
        "kind=ecosystem",
        "cursor=",
        &long,
    ];
    for list in ["", "/admin/clients", "/admin/nhi", "/admin/policy-requests"] {
        let route = format!("/admin/v1/realms{list}");
        for limit in [1, 100] {
            let page = console
                .read(&operator, &format!("{route}?limit={limit}"))
                .await;
            assert!(page["items"].as_array().unwrap().len() <= limit, "{route}");
            assert_eq!(page["limit"], json!(limit), "{route}");
        }
        assert_invalid(&console, &operator, &route, &refused).await;
    }
    for list in ["nhi", "policy-requests"] {
        let not_an_id = ["cursor=first", "cursor=admin"];
        assert_invalid(&console, &operator, &format!("{BASE}/{list}"), &not_an_id).await;
    }
}

/// `count` audit events of `realm` about `subject`, all at `at`, each with metadata and a
/// country that the triage must not repeat.
async fn seed_events(
    console: &Console,
    realm: &str,
    subject: Uuid,
    at: OffsetDateTime,
    count: u32,
) {
    let insert = "INSERT INTO audit_events
            (occurred_at, realm_id, subject_sub, actor_sub, auth_method, event_type, outcome,
             ip_country, metadata)
         SELECT $1::timestamptz, $2, $3::uuid, 'c1ab-leak-actor', 'passkey',
                'token.refresh.reuse_detected', 'deny', 'KR', '{\"email\": \"c1ab-leak@pii.invalid\"}'
         FROM generate_series(1, $4::int)";
    let at = at.format(&Rfc3339).unwrap();
    let binds = [at.as_str(), realm, &subject.to_string(), &count.to_string()];
    console.sql(insert, &binds).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_audit_triage_is_pseudonymous_bounded_and_of_one_realm() {
    let console = Console::new(None).await;
    let operator = console.operator().await;
    let (victim, stranger) = (Uuid::new_v4(), Uuid::new_v4());
    // Two moments of the last week that no other event of this database is at.
    let now = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
    let jitter = i64::from(Uuid::new_v4().as_fields().0 % 80_000);
    let few = now - Duration::days(3) - Duration::seconds(jitter);
    let many = now - Duration::days(5) - Duration::seconds(jitter);
    seed_events(&console, ADMIN, victim, few, 6).await;
    seed_events(&console, ECO, stranger, few, 3).await;
    seed_events(&console, ADMIN, victim, many, 1001).await;
    let base = format!("{BASE}/audit/triage");
    let window = |since: OffsetDateTime, until: OffsetDateTime| {
        let text = |at: OffsetDateTime| at.format(&Rfc3339).unwrap();
        format!("since={}&until={}", text(since), text(until))
    };
    let second = Duration::seconds(1);

    let prefix = "limit=2&action_prefix=token.refresh.";
    let path = format!("{base}?{}&{prefix}", window(few, few + second));
    let triage = console.read(&operator, &path).await;
    let budget = json!({
        "max_window_days": 7, "max_scan_rows": 1000, "max_response_bytes": 65536,
        "statement_timeout_ms": 3000,
    });
    assert_eq!(triage["budget"], budget, "{triage}");
    // The six of this realm, not the three of the other at the same moment.
    let scanned = |triage: &Value| json!([triage["scanned_rows"], triage["truncated"]]);
    assert_eq!(scanned(&triage), json!([6, false]));
    let action = "token.refresh.reuse_detected";
    let counts = json!([{ "action": action, "outcome": "deny", "count": 6 }]);
    assert_eq!(
        (&triage["realm_id"], &triage["counts"]),
        (&json!(ADMIN), &counts)
    );
    let events = triage["events"].as_array().unwrap();
    assert_eq!(events.len(), 2, "limit");
    let name = |field: &str| events[0][field].as_str().unwrap();
    let (subject, actor) = (name("subject_pseudonym"), name("actor_pseudonym"));
    assert!(subject.starts_with("subject_") && actor.starts_with("actor_"));
    let event = json!({
        "event_id": events[0]["event_id"], "created_at": events[0]["created_at"],
        "action": action, "outcome": "deny", "auth_method": "passkey",
        "subject_pseudonym": subject, "actor_pseudonym": actor,
    });
    assert_eq!(events[0], event);
    let anomalies = json!([
        { "signal": "refresh_token_reuse", "on": action, "count": 6 },
        { "signal": "deny_burst", "on": subject, "count": 6 },
    ]);
    assert_eq!(triage["anomalies"], anomalies);

    // More than the scan reads: the newest thousand, flagged, in at most 64 KiB.
    let path = format!("{base}?{}&limit=200", window(many, many + second));
    let triage = console.read(&operator, &path).await;
    assert_eq!(scanned(&triage), json!([1000, true]));
    assert_eq!(triage["events"].as_array().unwrap().len(), 200);
    assert!(triage.to_string().len() <= 64 * 1024);
    // Without a window it is the last seven days, which hold all of it.
    let triage = console.read(&operator, &base).await;
    assert_eq!(triage["events"].as_array().unwrap().len(), 50, "default");
    let people = [victim.to_string(), stranger.to_string()];
    console.assert_nothing_leaked(&[people, ["ip_country".into(), "KR".into()]].concat());

    let (eight_days, backwards) = (window(now - Duration::days(8), now), window(now, few));
    let refused = [
        "limit=0",
        "limit=201",
        "since=yesterday",
        "subject=x",
        "action_prefix=nothing.known",
        &eight_days,
        &backwards,
    ];
    assert_invalid(&console, &operator, &base, &refused).await;
}
