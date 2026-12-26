//! C2: the two mutations of the private admin API, and what C1ab's reads refuse since.
//!
//! An operator revokes a machine identity of its realm and approves a `policy_apply` request
//! it did not file, each behind the admin origin, the CSRF token, a user verification of the
//! last fifteen minutes, its own realm and the permission of the route. All of that is
//! judged again in the transaction that makes the change, which is also the one that writes
//! its audit event. Nothing here executes a change.
//!
//! The routers are the ones `serve` builds, on the PostgreSQL 16 named by `DATABASE_URL` as
//! a role that owns the schema and may create roles.
#![cfg(unix)]

use std::fmt::Write as _;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sso_cli::serve::admin::{
    ENV_ADMIN_COOKIE_SECRET, ENV_ADMIN_LISTEN_ADDR, ENV_ADMIN_RP_ORIGIN, PERMISSION_NHI_REVOKE,
    STEP_UP_MAX_AGE,
};
use sso_cli::serve::{
    AdminSettings, HostPorts, NHI_KEYS_FILE, NhiKeyRegistry, Pools, RESOURCE_SERVERS_FILE,
    ResourceServerRegistry, ServeKeys, ServeSettings, VerifiedConfig, build_admin_router,
    build_app_router, build_services_with,
};
use sso_crypto::hash::sha256;
use sso_crypto::{SecretBytes, SigningAlgorithm, SigningKey};
use sso_mcp::PERMISSION_POLICY_APPLY_APPROVE;
use sso_oidc::PgJtiReplayStore;
use sso_storage::{DbRole, provision_login_role, run_migrations};
use sso_webauthn::{EnrollmentAuthority, ReEnrollmentKey, WebAuthnConfig, WebAuthnService};
use tempfile::TempDir;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::OnceCell;
use tower::ServiceExt as _;
use uuid::Uuid;

const RP_ID: &str = "c2.invalid";
const PUBLIC_ORIGIN: &str = "https://auth.c2.invalid";
const ADMIN_ORIGIN: &str = "https://admin.c2.invalid";
const UV: u8 = 0x05;
const ADMIN: &str = "admin";
const ECO: &str = "ecosystem";
const BASE: &str = "/admin/v1/realms/admin";
const TOKEN_PATH: &str = "/realms/admin/oauth2/token";
/// Everything a mutation asks an operator to hold.
const BOTH: [&str; 2] = [PERMISSION_NHI_REVOKE, PERMISSION_POLICY_APPLY_APPROVE];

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

/// The keys `serve` reads for both realms.
fn secrets() -> TempDir {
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
    secrets
}

fn write_private(path: PathBuf, content: &[u8]) {
    fs::write(&path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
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

/// The headers a request is sent with, besides its content type.
type Headers<'a> = &'a [(&'a str, &'a str)];

/// Both listeners as `serve` assembles them, with one machine identity of `admin` that has
/// a key, and one resource server that may ask about its tokens.
struct Console {
    owner: PgPool,
    admin: Router,
    public: Router,
    passkeys: WebAuthnService,
    agent: Uuid,
    agent_key: SigningKey,
    audience: String,
    api_secret: String,
    _dirs: [TempDir; 2],
}

impl Console {
    async fn new() -> Self {
        let url = std::env::var("DATABASE_URL").expect("C2 needs a disposable PostgreSQL 16");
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
                let password = format!("c2pw{}", Uuid::new_v4().simple());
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
        let secrets = secrets();
        let (agent, api_secret) = (Uuid::now_v7(), secret());
        let agent_key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let audience = format!("api:c2-{}", agent.simple());
        let registries = tempfile::tempdir().unwrap();
        let jwk = agent_key.verifying_key().to_jwk().unwrap();
        let identities = json!([{ "realm": ADMIN, "nhi_id": agent, "keys": [jwk] }]);
        let digest = hex(&sha256(api_secret.as_bytes()));
        let servers = json!([{ "realm": ADMIN, "audience": audience, "secret_sha256": digest }]);
        for (name, content) in [
            (NHI_KEYS_FILE, identities),
            (RESOURCE_SERVERS_FILE, servers),
        ] {
            write_private(registries.path().join(name), content.to_string().as_bytes());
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
        let asked = |name| match name {
            ENV_ADMIN_LISTEN_ADDR => Some("127.0.0.1:0".to_owned()),
            ENV_ADMIN_RP_ORIGIN => Some(ADMIN_ORIGIN.to_owned()),
            ENV_ADMIN_COOKIE_SECRET => Some(cookie_secret.clone()),
            _ => None,
        };
        let dir = registries.path().canonicalize().unwrap();
        let ports = HostPorts::default()
            .with_admin(AdminSettings::resolve(asked).unwrap().unwrap())
            .with_nhi_keys(NhiKeyRegistry::load(&dir, &realms).unwrap())
            .with_resource_servers(ResourceServerRegistry::load(&dir, &realms).unwrap());
        let built = build_services_with(&settings, config, pools.clone(), keys, None, ports);
        let mut services = built.await.unwrap();
        let admin = services.admin.take().expect("the admin API was asked for");
        let key = ReEnrollmentKey::new(&SecretBytes::new(secret().into_bytes())).unwrap();
        let rp = WebAuthnConfig {
            rp_id: RP_ID.into(),
            rp_origin: PUBLIC_ORIGIN.into(),
            rp_name: "c2".into(),
        };
        Self {
            owner,
            admin: build_admin_router(admin, Router::new()),
            public: build_app_router(services),
            passkeys: WebAuthnService::new(pools.app, &rp, key).unwrap(),
            agent,
            agent_key,
            audience,
            api_secret,
            _dirs: [secrets, registries],
        }
    }

    /// What `router` answers: the status, and the body as JSON, or as the text it is.
    async fn send(
        router: &Router,
        method: Method,
        path: &str,
        headers: Headers<'_>,
        body: String,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Body::from(body)).unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        let (status, stored) = (response.status(), response.headers().get("cache-control"));
        let admin = path.starts_with("/admin/");
        assert!(!admin || stored.unwrap() == "no-store", "{path}");
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        (
            status,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        )
    }

    /// `POST path` with exactly `headers` and a JSON `body`: the status and the error code.
    async fn raw(&self, path: &str, headers: Headers<'_>, body: &Value) -> (u16, Value) {
        let headers = [headers, &[("content-type", "application/json")]].concat();
        let answer = Self::send(&self.admin, Method::POST, path, &headers, body.to_string());
        let (status, body) = answer.await;
        (status.as_u16(), body["error"].clone())
    }

    /// `POST path` as a console signed in as `operator` sends it.
    async fn post(&self, operator: &Operator, path: &str, body: &Value) -> (StatusCode, Value) {
        let headers = [
            ("origin", ADMIN_ORIGIN),
            ("cookie", operator.cookie.as_str()),
            ("x-csrf-token", operator.csrf.as_str()),
            ("content-type", "application/json"),
        ];
        Self::send(&self.admin, Method::POST, path, &headers, body.to_string()).await
    }

    /// [`Self::post`], which must be refused with `status` and `code`.
    async fn deny(&self, operator: &Operator, path: &str, body: &Value, status: u16, code: &str) {
        let (answered, body) = self.post(operator, path, body).await;
        let refused = (answered.as_u16(), &body["error"]);
        assert_eq!(refused, (status, &json!(code)), "{path}");
    }

    async fn get(&self, operator: &Operator, path: &str) -> (StatusCode, Value) {
        let headers = [("cookie", operator.cookie.as_str())];
        Self::send(&self.admin, Method::GET, path, &headers, String::new()).await
    }

    async fn sql(&self, statement: &str, binds: &[&str]) {
        let mut query = sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()));
        for bind in binds {
            query = query.bind(*bind);
        }
        query.execute(&self.owner).await.unwrap();
    }

    /// The one value `query` gives for `id`, as text.
    async fn value(&self, query: &str, id: Uuid) -> Option<String> {
        let query = sqlx::query_scalar(sqlx::AssertSqlSafe(query.to_owned()));
        query
            .bind(id.to_string())
            .fetch_one(&self.owner)
            .await
            .unwrap()
    }

    /// How many audit events of `kind` name `id` as their `field`.
    async fn events(&self, kind: &str, field: &str, id: Uuid) -> String {
        let count = format!(
            "SELECT count(*)::text FROM audit_events \
             WHERE event_type = '{kind}' AND metadata ->> '{field}' = $1"
        );
        self.value(&count, id).await.unwrap()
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

    /// An operator of the admin realm holding `permissions`, enrolled and signed in.
    async fn operator(&self, permissions: &[&str]) -> Operator {
        let sub = self.subject(ADMIN).await;
        let grant = "WITH unit AS (
                INSERT INTO tenants (tenant_id, realm_id, kind, home_region, status)
                VALUES ($1::uuid, 'admin', 'internal_unit', 'KR', 'active'))
             INSERT INTO tenant_memberships
                (membership_id, realm_id, tenant_id, sub, app_id, role_key, permissions,
                 granted_by_sub)
             VALUES ($1::uuid, 'admin', $1::uuid, $2::uuid, 'console', 'operator',
                     string_to_array($3, ','), $2::uuid)";
        let (tenant, held) = (Uuid::now_v7().to_string(), permissions.join(","));
        self.sql(grant, &[&tenant, &sub.to_string(), &held]).await;
        let authority = EnrollmentAuthority::Session { session_version: 1 };
        let passkeys = &self.passkeys;
        let started = passkeys.start_registration(ADMIN, sub, &authority, "op", "Op");
        let started = started.await.unwrap();
        let (passkey, credential) = SoftPasskey::enrol(&started.options["publicKey"]);
        let credential = serde_json::from_value(credential).unwrap();
        let id = started.challenge_id;
        let finished = passkeys.finish_registration(ADMIN, sub, &authority, id, &credential, "key");
        finished.await.unwrap();

        let origin = [("origin", ADMIN_ORIGIN)];
        let start = "/admin/v1/session/start";
        let (_, started) =
            Self::send(&self.admin, Method::POST, start, &origin, String::new()).await;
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
        let mut operator = Operator {
            sub,
            cookie,
            csrf: String::new(),
        };
        let (status, summary) = self.get(&operator, "/admin/v1/session").await;
        assert_eq!(status, StatusCode::OK, "{summary}");
        summary["csrf_token"]
            .as_str()
            .unwrap()
            .clone_into(&mut operator.csrf);
        operator
    }

    /// Makes the last user verification of `operator` older than a mutation accepts.
    async fn age_verification(&self, operator: &Operator) {
        let age = "UPDATE admin_sessions SET uv_verified_at = now() - make_interval(secs => $2::float8 + 60)
                   WHERE sub = $1::uuid";
        let limit = STEP_UP_MAX_AGE.whole_seconds().to_string();
        self.sql(age, &[&operator.sub.to_string(), &limit]).await;
    }

    /// A machine identity `id` of `realm`, owned by a subject of its own.
    async fn identity(&self, id: Uuid, realm: &str) {
        let owner = self.subject(realm).await.to_string();
        let insert = "INSERT INTO nhi_principals
                (nhi_id, realm_id, kind, name, owner_sub, allowed_scopes, allowed_audiences,
                 expires_at)
             VALUES ($1::uuid, $2, 'ai_agent', 'agent-' || $1, $3::uuid, '{reports:read}',
                     ARRAY[$4], now() + interval '1 day')";
        let binds = [&id.to_string(), realm, &owner, &self.audience];
        self.sql(insert, &binds.map(|bind| bind as &str)).await;
    }

    async fn revoked_at(&self, id: Uuid) -> Option<String> {
        let read = "SELECT revoked_at::text FROM nhi_principals WHERE nhi_id = $1::uuid";
        self.value(read, id).await
    }

    /// A `policy_apply` request of `realm` filed by `requester` that needs `required`
    /// approvals and whose digest is 64 times `digit`: its id.
    async fn request(&self, realm: &str, requester: Uuid, required: &str, digit: &str) -> Uuid {
        let id = Uuid::now_v7();
        let insert = "INSERT INTO hitl_approval_requests
                (request_id, realm_id, action_kind, requested_by, target_summary, diff_sha256,
                 status, expires_at)
             VALUES ($1::uuid, $2, 'policy_apply', 'sub:' || $3,
                     jsonb_build_object('required_approvals', $4::int, 'requester_subs',
                                        jsonb_build_array($3)),
                     repeat($5, 64), 'pending', now() + interval '1 day')";
        let binds = [
            &id.to_string(),
            realm,
            &requester.to_string(),
            required,
            digit,
        ];
        self.sql(insert, &binds.map(|bind| bind as &str)).await;
        id
    }

    /// `status`, a slash, and how many approved the request `id`.
    async fn approvals(&self, id: Uuid) -> String {
        let read = "SELECT status || '/' || cardinality(approved_by_subs)
                    FROM hitl_approval_requests WHERE request_id = $1::uuid";
        self.value(read, id).await.unwrap()
    }

    /// A form posted to the public listener.
    async fn form(&self, path: &str, authorization: &str, form: &str) -> (StatusCode, Value) {
        let headers = [
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", authorization),
        ];
        Self::send(&self.public, Method::POST, path, &headers, form.to_owned()).await
    }

    /// Whether the resource server is told that `token` is active.
    async fn active(&self, token: &str) -> Value {
        let bearer = format!("Bearer {}", self.api_secret);
        let form = format!("token={token}");
        let asked = self.form("/realms/admin/oauth2/introspect", &bearer, &form);
        let (status, answer) = asked.await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        answer["active"].clone()
    }
}

/// No body.
const NONE: &Value = &Value::Null;
/// What a request is called, its headers, and the status and code it is refused with.
type Case<'a> = (&'a str, Headers<'a>, u16, &'a str);

fn revoke(realm: &str, id: impl std::fmt::Display) -> String {
    format!("/admin/v1/realms/{realm}/nhi/{id}/revoke")
}

fn approve(realm: &str, id: impl std::fmt::Display) -> String {
    format!("/admin/v1/realms/{realm}/policy-requests/{id}/approve")
}

fn expecting(digit: &str) -> Value {
    json!({ "expected_diff_sha256": digit.repeat(64) })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_identity_is_revoked_once_audited_once_and_its_tokens_are_dead() {
    let console = Console::new().await;
    let operator = console.operator(&BOTH).await;
    console.identity(console.agent, ADMIN).await;
    let api = "INSERT INTO clients
            (client_id, realm_id, tier, audience, redirect_uris, allowed_scopes,
             region_policy_json, auth_methods, config_sha256)
         VALUES (substr($1, 5), 'admin', 'first_party', $1, '{https://app.invalid/cb}',
                 '{openid,reports:read}',
                 '{\"supported_regions\": [\"KR\"], \"cross_region_access\": \"deny\"}',
                 '{passkey}', repeat('0', 64))";
    console.sql(api, &[&console.audience]).await;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let claims = json!({
        "iss": console.agent, "sub": console.agent, "jti": Uuid::new_v4(), "iat": now,
        "exp": now + 60, "aud": format!("{PUBLIC_ORIGIN}{TOKEN_PATH}"),
    });
    let form = format!(
        "grant_type=client_credentials&audience={}&scope=reports:read&client_assertion={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        console.audience,
        console.agent_key.sign(&claims).unwrap()
    );
    let (status, issued) = console.form(TOKEN_PATH, "", &form).await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let token = issued["access_token"].as_str().unwrap();
    assert_eq!(console.active(token).await, json!(true));

    let path = revoke(ADMIN, console.agent);
    let (status, answer) = console.post(&operator, &path, NONE).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(console.active(token).await, json!(false), "at once");
    let revoked_at = answer["revoked_at"].as_str().unwrap();
    OffsetDateTime::parse(revoked_at, &Rfc3339).unwrap();
    let mut expected = json!({
        "nhi_id": console.agent, "realm_id": ADMIN, "status": "revoked",
        "revoked_at": revoked_at, "already_revoked": false,
    });
    assert_eq!(answer, expected);
    let stored = console.revoked_at(console.agent).await;

    // Asked again, by anybody who may: the same answer, and nothing is written.
    let other = console.operator(&[PERMISSION_NHI_REVOKE]).await;
    expected["already_revoked"] = json!(true);
    for operator in [&operator, &other] {
        let (status, answer) = console.post(operator, &path, NONE).await;
        assert_eq!((status, answer), (StatusCode::OK, expected.clone()));
    }
    assert_eq!(console.revoked_at(console.agent).await, stored);
    let events = console.events("admin.nhi.revoked", "nhi_id", console.agent);
    assert_eq!(events.await, "1");
    let audited = "SELECT concat_ws(' ', subject_sub, actor_sub, outcome, auth_method)
                   FROM audit_events WHERE metadata ->> 'nhi_id' = $1";
    let by = format!("{0} sub:{0} allow passkey", operator.sub);
    assert_eq!(console.value(audited, console.agent).await, Some(by));
    let (_, listed) = console
        .get(&operator, &format!("{BASE}/nhi?limit=100"))
        .await;
    let mut shown = listed["items"].as_array().unwrap().iter();
    let shown = shown.find(|item| item["nhi_id"] == json!(console.agent));
    assert_eq!(shown.unwrap()["revoked_at"], json!(revoked_at));
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_changed_without_the_admin_origin_the_csrf_token_and_a_session() {
    let console = Console::new().await;
    let (operator, other) = (console.operator(&BOTH).await, console.operator(&BOTH).await);
    let identity = Uuid::now_v7();
    console.identity(identity, ADMIN).await;
    let request = console
        .request(ADMIN, console.subject(ADMIN).await, "1", "a")
        .await;

    let (cookie, csrf) = (("cookie", operator.cookie.as_str()), operator.csrf.as_str());
    let (origin, token) = (("origin", ADMIN_ORIGIN), |value| ("x-csrf-token", value));
    let cases: [Case; 8] = [
        ("no origin", &[cookie, token(csrf)], 403, "origin_mismatch"),
        (
            "another origin",
            &[("origin", PUBLIC_ORIGIN), cookie, token(csrf)],
            403,
            "origin_mismatch",
        ),
        (
            "two origins",
            &[origin, origin, cookie, token(csrf)],
            403,
            "origin_mismatch",
        ),
        ("no token", &[origin, cookie], 403, "csrf_mismatch"),
        (
            "a wrong token",
            &[origin, cookie, token("wrong")],
            403,
            "csrf_mismatch",
        ),
        (
            "another session's token",
            &[origin, cookie, token(&other.csrf)],
            403,
            "csrf_mismatch",
        ),
        (
            "two tokens",
            &[origin, cookie, token(csrf), token(csrf)],
            403,
            "csrf_mismatch",
        ),
        ("no session", &[origin, token(csrf)], 401, "unauthenticated"),
    ];
    let routes = [
        (revoke(ADMIN, identity), NONE),
        (approve(ADMIN, request), &expecting("a")),
    ];
    for (path, body) in &routes {
        for (what, headers, status, code) in cases {
            let answer = console.raw(path, headers, body).await;
            assert_eq!(answer, (status, json!(code)), "{what}: {path}");
        }
        let (status, _) = console.get(&operator, path).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{path}");
    }
    assert_eq!(console.revoked_at(identity).await, None);
    assert_eq!(console.approvals(request).await, "pending/0");
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_revoked_without_fresh_verification_the_permission_and_the_realm() {
    let console = Console::new().await;
    let operator = console.operator(&BOTH).await;
    let (mine, theirs) = (Uuid::now_v7(), Uuid::now_v7());
    console.identity(mine, ADMIN).await;
    console.identity(theirs, ECO).await;
    let path = revoke(ADMIN, mine);

    // Another realm is not the operator's, whatever lives there; nor is its identity here.
    for realm in [ECO, "nowhere"] {
        let path = revoke(realm, theirs);
        console.deny(&operator, &path, NONE, 403, "forbidden").await;
    }
    for id in [theirs, Uuid::now_v7()] {
        let path = revoke(ADMIN, id);
        console.deny(&operator, &path, NONE, 404, "not_found").await;
    }
    let spelt = [
        mine.simple().to_string(),
        mine.to_string().to_uppercase(),
        format!("{{{mine}}}"),
        format!("urn:uuid:{mine}"),
        format!("{mine}%00"),
    ];
    for id in spelt.iter().map(String::as_str).chain(["1", "mine", "%27"]) {
        let path = revoke(ADMIN, id);
        console
            .deny(&operator, &path, NONE, 400, "invalid_request")
            .await;
    }
    let misspelt = revoke("Admin", mine);
    console
        .deny(&operator, &misspelt, NONE, 400, "invalid_request")
        .await;

    // An operator, but not one who may revoke.
    for held in ["admin:inventory:read", PERMISSION_POLICY_APPLY_APPROVE] {
        let reader = console.operator(&[held]).await;
        console.deny(&reader, &path, NONE, 403, "forbidden").await;
    }
    // A user verification of sixteen minutes ago: it reads, and changes nothing.
    console.age_verification(&operator).await;
    let (status, _) = console.get(&operator, &format!("{BASE}/nhi")).await;
    assert_eq!(status, StatusCode::OK);
    console
        .deny(&operator, &path, NONE, 403, "step_up_required")
        .await;

    assert_eq!(console.revoked_at(mine).await, None);
    assert_eq!(console.revoked_at(theirs).await, None);
    assert_eq!(
        console.events("admin.nhi.revoked", "nhi_id", mine).await,
        "0"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_that_cannot_be_audited_is_not_made() {
    let console = Console::new().await;
    let operator = console.operator(&BOTH).await;
    let identity = Uuid::now_v7();
    console.identity(identity, ADMIN).await;
    let request = console
        .request(ADMIN, console.subject(ADMIN).await, "1", "a")
        .await;
    let (revoking, approving) = (revoke(ADMIN, identity), approve(ADMIN, request));

    // The audit log refuses the events of these two changes, and of nothing else.
    let name = format!("c2_refuse_{}", Uuid::new_v4().simple());
    let function = format!(
        "CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
            IF NEW.metadata ->> 'nhi_id' = '{identity}' OR NEW.metadata ->> 'request_id' = '{request}'
            THEN RAISE EXCEPTION 'the audit log is unavailable'; END IF;
            RETURN NEW; END $$"
    );
    let trigger = format!(
        "CREATE TRIGGER {name} BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION {name}()"
    );
    console.sql(&function, &[]).await;
    console.sql(&trigger, &[]).await;
    let revoked = console.post(&operator, &revoking, NONE).await;
    let approved = console.post(&operator, &approving, &expecting("a")).await;
    console
        .sql(&format!("DROP TRIGGER {name} ON audit_events"), &[])
        .await;
    console.sql(&format!("DROP FUNCTION {name}()"), &[]).await;

    let unavailable = json!({ "error": "temporarily_unavailable" });
    for (status, body) in [revoked, approved] {
        assert_eq!((status.as_u16(), body), (503, unavailable.clone()));
    }
    assert_eq!(console.revoked_at(identity).await, None, "rolled back");
    assert_eq!(console.approvals(request).await, "pending/0", "rolled back");

    // Once the log takes them, both are made, each with its event.
    let (status, answer) = console.post(&operator, &revoking, NONE).await;
    assert_eq!(
        (status.as_u16(), &answer["already_revoked"]),
        (200, &json!(false))
    );
    let (status, answer) = console.post(&operator, &approving, &expecting("a")).await;
    assert_eq!(
        (status.as_u16(), &answer["status"]),
        (200, &json!("approved"))
    );
    assert_eq!(
        console
            .events("admin.nhi.revoked", "nhi_id", identity)
            .await,
        "1"
    );
    let events = console.events("admin.policy_request.approved", "request_id", request);
    assert_eq!(events.await, "1");
}

#[tokio::test(flavor = "multi_thread")]
async fn authority_that_ends_while_a_mutation_waits_is_judged_inside_its_transaction() {
    let console = Console::new().await;
    let operator = console.operator(&BOTH).await;
    let identity = Uuid::now_v7();
    console.identity(identity, ADMIN).await;

    // The membership is being revoked: not committed yet, so the request is let in, and
    // its transaction waits for the row it has to judge.
    let mut revoking = console.owner.begin().await.unwrap();
    sqlx::query("UPDATE tenant_memberships SET revoked_at = now() WHERE sub = $1")
        .bind(operator.sub)
        .execute(&mut *revoking)
        .await
        .unwrap();
    let path = revoke(ADMIN, identity);
    let asked = console.deny(&operator, &path, NONE, 403, "forbidden");
    let committed = async {
        let waiting = "SELECT count(*) FROM pg_stat_activity
                       WHERE wait_event_type = 'Lock' AND query LIKE '%FOR SHARE OF m, t%'";
        let waiting = || sqlx::query_scalar::<_, i64>(waiting).fetch_one(&console.owner);
        while waiting().await.unwrap() == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        revoking.commit().await.unwrap();
    };
    tokio::join!(asked, committed);
    assert_eq!(console.revoked_at(identity).await, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn one_approval_approves_a_request_that_needs_one_and_executes_nothing() {
    let console = Console::new().await;
    let operator = console.operator(&BOTH).await;
    let request = console
        .request(ADMIN, console.subject(ADMIN).await, "1", "a")
        .await;
    let path = approve(ADMIN, request);

    let (status, answer) = console.post(&operator, &path, &expecting("a")).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let approved_at = answer["approved_at"].as_str().unwrap();
    OffsetDateTime::parse(approved_at, &Rfc3339).unwrap();
    let expected = json!({
        "id": request, "realm_id": ADMIN, "status": "approved", "diff_sha256": "a".repeat(64),
        "required_approvals": 1, "approval_count": 1, "approved_at": approved_at,
    });
    assert_eq!(answer, expected);
    // Approved is where it stays: the web API runs no change.
    assert_eq!(console.approvals(request).await, "approved/1");
    let approver = "SELECT approved_by_subs[1]::text FROM hitl_approval_requests
                    WHERE request_id = $1::uuid";
    let approver = console.value(approver, request).await;
    assert_eq!(approver, Some(operator.sub.to_string()));
    assert_eq!(
        console
            .events("hitl.change_executed", "request_id", request)
            .await,
        "0"
    );
    let audited = "SELECT concat_ws(' ', subject_sub, outcome, metadata ->> 'status',
                                    metadata ->> 'approval_count', occurred_at = $2::timestamptz)
                   FROM audit_events
                   WHERE event_type = 'admin.policy_request.approved' AND metadata ->> 'request_id' = $1";
    let audited = sqlx::query_scalar(audited)
        .bind(request.to_string())
        .bind(approved_at);
    let audited: String = audited.fetch_one(&console.owner).await.unwrap();
    assert_eq!(audited, format!("{} allow approved 1 t", operator.sub));

    // It is no longer pending, for a second approver either.
    let second = console.operator(&BOTH).await;
    console
        .deny(&second, &path, &expecting("a"), 409, "request_not_pending")
        .await;
    let (_, listed) = console
        .get(&operator, &format!("{BASE}/policy-requests?limit=100"))
        .await;
    let mut shown = listed["items"].as_array().unwrap().iter();
    let shown = shown.find(|item| item["id"] == json!(request)).unwrap();
    assert_eq!(
        (&shown["status"], &shown["approval_count"]),
        (&json!("approved"), &json!(1))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_needs_two_stays_pending_until_a_second_approver() {
    let console = Console::new().await;
    let (first, second) = (console.operator(&BOTH).await, console.operator(&BOTH).await);
    let requester = console.operator(&BOTH).await;
    let request = console.request(ADMIN, requester.sub, "2", "b").await;
    let (path, body) = (approve(ADMIN, request), expecting("b"));

    let (status, answer) = console.post(&first, &path, &body).await;
    let mut expected = json!({
        "id": request, "realm_id": ADMIN, "status": "pending", "diff_sha256": "b".repeat(64),
        "required_approvals": 2, "approval_count": 1, "approved_at": null,
    });
    assert_eq!((status, answer), (StatusCode::OK, expected.clone()));
    assert_eq!(console.approvals(request).await, "pending/1");

    // Neither the same approver again nor the requester makes it two.
    console
        .deny(&first, &path, &body, 409, "already_approved_by_caller")
        .await;
    console
        .deny(&requester, &path, &body, 403, "self_approval_forbidden")
        .await;
    assert_eq!(console.approvals(request).await, "pending/1");

    let (status, answer) = console.post(&second, &path, &body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(answer["approved_at"].is_string(), "{answer}");
    expected["status"] = json!("approved");
    expected["approval_count"] = json!(2);
    expected["approved_at"] = answer["approved_at"].clone();
    assert_eq!(answer, expected);
    assert_eq!(console.approvals(request).await, "approved/2");
    let events = console.events("admin.policy_request.approved", "request_id", request);
    assert_eq!(events.await, "2");
    assert_eq!(
        console
            .events("hitl.change_executed", "request_id", request)
            .await,
        "0"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_approved_for_a_stale_digest_by_its_requester_or_without_authority() {
    let console = Console::new().await;
    let operator = console.operator(&BOTH).await;
    let request = console
        .request(ADMIN, console.subject(ADMIN).await, "1", "a")
        .await;
    let (path, body) = (approve(ADMIN, request), expecting("a"));

    // The digest the approver was shown is not the one that is stored.
    console
        .deny(&operator, &path, &expecting("b"), 409, "diff_mismatch")
        .await;
    let digest = "a".repeat(64);
    let bodies = [
        Value::Null,
        json!({}),
        json!({ "expected_diff_sha256": digest, "execute": true }),
        json!({ "expected_diff_sha256": "A".repeat(64) }),
        json!({ "expected_diff_sha256": "a".repeat(63) }),
        json!({ "expected_diff_sha256": 1 }),
        json!([digest]),
    ];
    for body in bodies {
        console
            .deny(&operator, &path, &body, 400, "invalid_request")
            .await;
    }
    let large = json!({ "expected_diff_sha256": digest, "padding": "a".repeat(256 * 1024) });
    let (status, _) = console.post(&operator, &path, &large).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    let own = console.request(ADMIN, operator.sub, "1", "a").await;
    let own_path = approve(ADMIN, own);
    console
        .deny(&operator, &own_path, &body, 403, "self_approval_forbidden")
        .await;
    let misspelt = approve(ADMIN, request.simple());
    console
        .deny(&operator, &misspelt, &body, 400, "invalid_request")
        .await;
    let revoker = console.operator(&[PERMISSION_NHI_REVOKE]).await;
    console.deny(&revoker, &path, &body, 403, "forbidden").await;
    console.age_verification(&operator).await;
    console
        .deny(&operator, &path, &body, 403, "step_up_required")
        .await;
    for id in [request, own] {
        assert_eq!(console.approvals(id).await, "pending/0");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_approved_that_is_lapsed_closed_unreadable_or_out_of_reach() {
    let console = Console::new().await;
    let operator = console.operator(&BOTH).await;
    let requester = console.subject(ADMIN).await;
    let body = expecting("a");

    // Requests that are not open, or that say too little to be approved here.
    let changed = [
        (
            "created_at = now() - interval '2 days', expires_at = now() - interval '1 day'",
            "request_expired",
        ),
        ("status = 'rejected'", "request_not_pending"),
        ("status = 'expired'", "request_not_pending"),
        (
            "status = 'executed', approved_by_subs = ARRAY[gen_random_uuid()]",
            "request_not_pending",
        ),
        (
            "target_summary = target_summary - 'required_approvals'",
            "request_not_approvable",
        ),
        (
            "target_summary = '{\"required_approvals\": 0}'",
            "request_not_approvable",
        ),
        (
            "requested_by = 'somebody', target_summary = '{\"required_approvals\": 1}'",
            "request_not_approvable",
        ),
    ];
    let mut untouched = Vec::new();
    for (change, code) in changed {
        let id = console.request(ADMIN, requester, "1", "a").await;
        let update = "UPDATE hitl_approval_requests SET {} WHERE request_id = $1::uuid";
        console
            .sql(&update.replace("{}", change), &[&id.to_string()])
            .await;
        console
            .deny(&operator, &approve(ADMIN, id), &body, 409, code)
            .await;
        untouched.push(id);
    }

    // Not a request of this realm, not a configuration change, not a request at all.
    let foreign = console.request(ECO, requester, "1", "a").await;
    let other_kind = console.request(ADMIN, requester, "1", "a").await;
    let kind = "UPDATE hitl_approval_requests SET action_kind = 'impersonate'
                WHERE request_id = $1::uuid";
    console.sql(kind, &[&other_kind.to_string()]).await;
    for id in [foreign, other_kind, Uuid::now_v7()] {
        console
            .deny(&operator, &approve(ADMIN, id), &body, 404, "not_found")
            .await;
    }
    console
        .deny(&operator, &approve(ECO, foreign), &body, 403, "forbidden")
        .await;

    for id in untouched.into_iter().chain([foreign, other_kind]) {
        let approvals = console.approvals(id).await;
        assert!(
            approvals.ends_with("/0") || approvals == "executed/1",
            "{id}: {approvals}"
        );
        let events = console.events("admin.policy_request.approved", "request_id", id);
        assert_eq!(events.await, "0", "{id}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn reads_refuse_a_nul_and_parameters_they_do_not_take_and_cut_a_page_that_is_too_large() {
    let console = Console::new().await;
    let operator = console.operator(&["admin:inventory:read"]).await;
    let mut refused = vec![
        "/admin/v1/realms?cursor=%00".to_owned(),
        "/admin/v1/realms?cursor=admin%00".to_owned(),
        "/admin/v1/status?verbose=1".to_owned(),
        "/admin/v1/status?limit=1".to_owned(),
        format!("{BASE}/resource-servers?limit=1"),
        format!("{BASE}/resource-servers?cursor=a"),
        format!("{BASE}/audit/triage?action_prefix=token.%00"),
    ];
    for list in ["clients", "nhi", "policy-requests"] {
        refused.push(format!("{BASE}/{list}?cursor=%00"));
        refused.push(format!("{BASE}/{list}?cursor=a%00b&limit=1"));
    }
    for path in &refused {
        let (status, body) = console.get(&operator, path).await;
        let answer = (status.as_u16(), &body["error"]);
        assert_eq!(answer, (400, &json!("invalid_request")), "{path}");
    }
    for path in ["/admin/v1/status", "/admin/v1/status?"] {
        let (status, body) = console.get(&operator, path).await;
        assert_eq!(
            (status, &body["status"]),
            (StatusCode::OK, &json!("ok")),
            "{path}"
        );
        assert_eq!(body["active_realm_count"], json!(1));
    }
    let path = format!("{BASE}/resource-servers");
    let (status, body) = console.get(&operator, &path).await;
    assert_eq!((status, &body["count"]), (StatusCode::OK, &json!(1)));

    // Twelve clients of some 96 KiB each: no page holds more than four of them.
    let tag = format!("c2-{}", Uuid::new_v4().simple());
    let insert = "INSERT INTO clients
            (client_id, realm_id, tier, audience, redirect_uris, allowed_scopes, auth_methods,
             config_sha256)
         SELECT $1 || '-' || lpad(n::text, 2, '0'), 'admin', 'first_party', 'api:' || $1 || n,
                (SELECT array_agg('https://app.invalid/' || repeat('p', 3000) || u)
                 FROM generate_series(1, 32) u),
                ARRAY['openid'], ARRAY['passkey'], repeat('c', 64)
         FROM generate_series(1, 12) n";
    console.sql(insert, &[&tag]).await;
    let (mut cursor, mut listed) = (tag.clone(), Vec::new());
    for pages in 1..=3 {
        let path = format!("{BASE}/clients?limit=100&cursor={cursor}");
        let (status, page) = console.get(&operator, &path).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(page.to_string().len() < 512 * 1024, "page {pages}");
        let items = page["items"].as_array().unwrap();
        let ids = items
            .iter()
            .map(|item| item["client_id"].as_str().unwrap().to_owned());
        let before = listed.len();
        listed.extend(ids.filter(|id| id.starts_with(&tag)));
        assert_eq!(
            (listed.len() - before, &page["limit"]),
            (4, &json!(100)),
            "page {pages}"
        );
        if pages < 3 {
            assert_eq!(items.len(), 4, "page {pages}");
            page["next_cursor"]
                .as_str()
                .unwrap()
                .clone_into(&mut cursor);
        }
    }
    let expected: Vec<String> = (1..=12).map(|n| format!("{tag}-{n:02}")).collect();
    assert_eq!(listed, expected, "each once, in order");
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_approved_by_a_machine_identity_or_for_a_digest_said_twice() {
    let console = Console::new().await;
    let (operator, machine) = (console.operator(&BOTH).await, console.operator(&BOTH).await);
    let request = console
        .request(ADMIN, console.subject(ADMIN).await, "1", "a")
        .await;
    let (path, body) = (approve(ADMIN, request), expecting("a"));

    // SEC-24: a passkey and the permission do not make a registered machine identity a person.
    console.identity(machine.sub, ADMIN).await;
    console.deny(&machine, &path, &body, 403, "forbidden").await;

    // A body that names the digest twice is not read, whichever of the two is the stored one.
    let (right, wrong) = ("a".repeat(64), "b".repeat(64));
    let headers = [
        ("origin", ADMIN_ORIGIN),
        ("cookie", operator.cookie.as_str()),
        ("x-csrf-token", operator.csrf.as_str()),
        ("content-type", "application/json"),
    ];
    for (first, second) in [(&right, &right), (&wrong, &right), (&right, &wrong)] {
        let twice =
            format!(r#"{{"expected_diff_sha256": "{first}", "expected_diff_sha256": "{second}"}}"#);
        let answer = Console::send(&console.admin, Method::POST, &path, &headers, twice);
        let (status, body) = answer.await;
        assert_eq!(
            (status.as_u16(), &body["error"]),
            (400, &json!("invalid_request"))
        );
    }
    assert_eq!(console.approvals(request).await, "pending/0");
    let events = console.events("admin.policy_request.approved", "request_id", request);
    assert_eq!(events.await, "0");
    // The same request, from a person, once.
    let (status, answer) = console.post(&operator, &path, &body).await;
    assert_eq!(
        (status.as_u16(), &answer["status"]),
        (200, &json!("approved"))
    );
}
