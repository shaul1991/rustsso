//! M2: `/admin/v1/me/*`, what an operator manages about its own sign-in.
//!
//! An operator lists its own passkeys, recovery codes and TOTP state, enrols and removes
//! passkeys (never the last), and turns TOTP on, proves it and turns it off. Every change
//! is behind the admin origin and the CSRF token, and all but `totp/verify` behind a user
//! verification of the last fifteen minutes. Nothing here acts on another subject or realm.
//!
//! The router is the one `serve` builds, on the PostgreSQL 16 named by `DATABASE_URL` as a
//! role that owns the schema and may create roles.
#![cfg(unix)]

use std::fmt::Write as _;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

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
    ENV_ADMIN_COOKIE_SECRET, ENV_ADMIN_LISTEN_ADDR, ENV_ADMIN_RP_ORIGIN, ENV_TOTP_ENCRYPTION_KEY,
    STEP_UP_MAX_AGE,
};
use sso_cli::serve::{
    AdminSettings, HostPorts, Pools, ServeError, ServeKeys, ServeSettings, VerifiedConfig,
    build_admin_router, build_services_with,
};
use sso_crypto::hash::sha256;
use sso_crypto::{SecretBytes, SigningAlgorithm, SigningKey};
use sso_oidc::PgJtiReplayStore;
use sso_storage::{DbRole, provision_login_role, run_migrations};
use sso_webauthn::{
    EnrollmentAuthority, ReEnrollmentKey, WebAuthnConfig, WebAuthnService, totp_sha1,
};
use tempfile::TempDir;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::OnceCell;
use tower::ServiceExt as _;
use uuid::Uuid;

const RP_ID: &str = "m2.invalid";
const PUBLIC_ORIGIN: &str = "https://auth.m2.invalid";
const ADMIN_ORIGIN: &str = "https://admin.m2.invalid";
/// User present and verified.
const UV: u8 = 0x05;
/// Backup eligible and backed up: a synced passkey.
const SYNCED: u8 = 0x18;
const ADMIN: &str = "admin";
const ECO: &str = "ecosystem";
const ME: &str = "/admin/v1/me";
/// Every route that changes something, with a body it accepts, and whether it asks for a
/// fresh user verification.
const CHANGES: [(&str, &str, bool); 7] = [
    ("/passkeys/register/start", "{}", true),
    ("/passkeys/register/finish", "{}", true),
    ("/recovery-codes/regenerate", "{}", true),
    ("/totp/enroll/start", "{}", true),
    ("/totp/enroll/confirm", r#"{"code":"000000"}"#, true),
    ("/totp/verify", r#"{"code":"000000"}"#, false),
    ("/totp/disable", "{}", true),
];

/// The headers of a request.
type Headers<'a> = &'a [(&'a str, &'a str)];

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

/// The bytes RFC 4648 Base32 `text` spells, without padding.
fn base32_decode(text: &str) -> Vec<u8> {
    let (mut bits, mut held, mut bytes) = (0_u32, 0_u32, Vec::new());
    for symbol in text.bytes() {
        let value = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
            .iter()
            .position(|known| *known == symbol);
        bits = (bits << 5) | u32::try_from(value.unwrap()).unwrap();
        held += 5;
        if held >= 8 {
            held -= 8;
            bytes.push(u8::try_from((bits >> held) & 0xff).unwrap());
        }
    }
    bytes
}

/// The time step of now.
fn step() -> u64 {
    u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap() / 30
}

/// The code of `secret` at time step `step`, as an authenticator app shows it.
fn code_at(secret: &[u8], step: u64) -> String {
    format!("{:06}", totp_sha1(secret, step * 30, 6))
}

/// A code that is none of `secret` anywhere near time step `step`.
fn wrong_code(secret: &[u8], step: u64) -> String {
    let near: Vec<String> = (step - 3..=step + 3)
        .map(|step| code_at(secret, step))
        .collect();
    let mut codes = (0..10).map(|n| format!("{n:06}"));
    codes.find(|code| !near.contains(code)).unwrap()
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

    /// A new authenticator and its credential for creation `options`, as a browser on
    /// `origin` returns it: "none" attestation, with `flags` besides those of a credential.
    fn enrol(options: &Value, origin: &str, flags: u8) -> (Self, Value) {
        let passkey = Self {
            key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap(),
            credential_id: sha256(Uuid::new_v4().as_bytes()),
            user_handle: options["user"]["id"].clone(),
        };
        let public_key = passkey.key.public_key().as_ref(); // 0x04 || x || y
        let mut auth_data = Self::authenticator_data(UV | 0x40 | flags);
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
        let client_data = Self::client_data("webauthn.create", options, origin);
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

/// A signed-in operator: its subject, the passkey it signed in with, the `Cookie` header of
/// its session, its CSRF token.
struct Operator {
    sub: Uuid,
    passkey: String,
    cookie: String,
    csrf: String,
}

/// The admin listener as `serve` assembles it.
struct Console {
    owner: PgPool,
    admin: Router,
    passkeys: WebAuthnService,
    _secrets: TempDir,
}

impl Console {
    /// With a TOTP key of its own.
    async fn new() -> Self {
        Self::with_totp_key(Some(hex(&sha256(secret().as_bytes())))).await
    }

    async fn with_totp_key(totp_key: Option<String>) -> Self {
        let url = std::env::var("DATABASE_URL").expect("M2 needs a disposable PostgreSQL 16");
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
                let password = format!("m2pw{}", Uuid::new_v4().simple());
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
        let keys = ServeKeys::load(&settings.secrets_dir, &config.realms()).unwrap();
        let cookie_secret = secret();
        let asked = |name| match name {
            ENV_ADMIN_LISTEN_ADDR => Some("127.0.0.1:0".to_owned()),
            ENV_ADMIN_RP_ORIGIN => Some(ADMIN_ORIGIN.to_owned()),
            ENV_ADMIN_COOKIE_SECRET => Some(cookie_secret.clone()),
            ENV_TOTP_ENCRYPTION_KEY => totp_key.clone(),
            _ => None,
        };
        let ports =
            HostPorts::default().with_admin(AdminSettings::resolve(asked).unwrap().unwrap());
        let built = build_services_with(&settings, config, pools.clone(), keys, None, ports);
        let admin = built.await.unwrap().admin.take();
        let key = ReEnrollmentKey::new(&SecretBytes::new(secret().into_bytes())).unwrap();
        let rp = WebAuthnConfig {
            rp_id: RP_ID.into(),
            rp_origin: PUBLIC_ORIGIN.into(),
            rp_name: "m2".into(),
        };
        Self {
            owner,
            admin: build_admin_router(admin.expect("the admin API was asked for"), Router::new()),
            passkeys: WebAuthnService::new(pools.app, &rp, key).unwrap(),
            _secrets: secrets,
        }
    }

    /// What the admin router answers: the status, and the body as JSON, or as the text it is.
    async fn send(
        &self,
        method: Method,
        path: &str,
        headers: Headers<'_>,
        body: &str,
    ) -> (u16, Value) {
        let mut request = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Body::from(body.to_owned())).unwrap();
        let response = self.admin.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        assert_eq!(response.headers()["cache-control"], "no-store", "{path}");
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        (
            status,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        )
    }

    /// `method` on `/admin/v1/me{route}` as a console signed in as `operator` sends it.
    async fn call(
        &self,
        operator: &Operator,
        method: Method,
        route: &str,
        body: &str,
    ) -> (u16, Value) {
        let headers = [
            ("origin", ADMIN_ORIGIN),
            ("cookie", operator.cookie.as_str()),
            ("x-csrf-token", operator.csrf.as_str()),
            ("content-type", "application/json"),
        ];
        self.send(method, &format!("{ME}{route}"), &headers, body)
            .await
    }

    async fn post(&self, operator: &Operator, route: &str, body: &Value) -> (u16, Value) {
        self.call(operator, Method::POST, route, &body.to_string())
            .await
    }

    /// [`Self::post`], which must answer 200: the body.
    async fn done(&self, operator: &Operator, route: &str, body: &Value) -> Value {
        let (status, answer) = self.post(operator, route, body).await;
        assert_eq!(status, 200, "{route}: {answer}");
        answer
    }

    /// [`Self::post`], which must be refused with `status` and `code`.
    async fn deny(&self, operator: &Operator, route: &str, body: &Value, status: u16, code: &str) {
        let (answered, body) = self.post(operator, route, body).await;
        assert_eq!(
            (answered, &body["error"]),
            (status, &json!(code)),
            "{route}"
        );
    }

    async fn delete(&self, operator: &Operator, credential_id: &str) -> (u16, Value) {
        let route = format!("/passkeys/{credential_id}");
        let (status, body) = self.call(operator, Method::DELETE, &route, "").await;
        let said = if status == 200 {
            &body["deleted"]
        } else {
            &body["error"]
        };
        (status, said.clone())
    }

    async fn security(&self, operator: &Operator) -> Value {
        let headers = [("cookie", operator.cookie.as_str())];
        let path = format!("{ME}/security");
        let (status, body) = self.send(Method::GET, &path, &headers, "").await;
        assert_eq!(status, 200, "{body}");
        body
    }

    async fn sql(&self, statement: &str, binds: &[&str]) {
        let mut query = sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()));
        for bind in binds {
            query = query.bind(*bind);
        }
        query.execute(&self.owner).await.unwrap();
    }

    /// How many rows of `table` are about `sub`, which is its `column`, and match `rest`.
    async fn count(&self, table: &str, column: &str, sub: Uuid, rest: &str) -> i64 {
        let count = format!("SELECT count(*) FROM {table} WHERE {column} = $1::uuid AND {rest}");
        let query = sqlx::query_scalar(sqlx::AssertSqlSafe(count));
        query
            .bind(sub.to_string())
            .fetch_one(&self.owner)
            .await
            .unwrap()
    }

    /// How many audit events of `kind` say `sub` changed itself.
    async fn events(&self, kind: &str, sub: Uuid) -> i64 {
        let rest =
            format!("event_type = '{kind}' AND actor_sub = 'sub:{sub}' AND outcome = 'allow'");
        self.count("audit_events", "subject_sub", sub, &rest).await
    }

    async fn passkey_count(&self, sub: Uuid) -> i64 {
        self.count("webauthn_credentials", "sub", sub, "true").await
    }

    /// An active subject of `realm` with one passkey, enrolled on the public origin.
    async fn subject(&self, realm: &str) -> (Uuid, SoftPasskey) {
        let sub = Uuid::now_v7();
        let insert =
            "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country, locale)
             VALUES ($1::uuid, $2, 'active', 'KR', 'KR', 'ko-KR')";
        self.sql(insert, &[&sub.to_string(), realm]).await;
        let authority = EnrollmentAuthority::Session { session_version: 1 };
        let passkeys = &self.passkeys;
        let started = passkeys.start_registration(realm, sub, &authority, "op", "Op");
        let started = started.await.unwrap();
        let options = &started.options["publicKey"];
        let (passkey, credential) = SoftPasskey::enrol(options, PUBLIC_ORIGIN, 0);
        let credential = serde_json::from_value(credential).unwrap();
        let id = started.challenge_id;
        let finished = passkeys.finish_registration(realm, sub, &authority, id, &credential, "key");
        finished.await.unwrap();
        (sub, passkey)
    }

    /// An operator of the admin realm, enrolled and signed in.
    async fn operator(&self) -> Operator {
        let (sub, passkey) = self.subject(ADMIN).await;
        let grant = "WITH unit AS (
                INSERT INTO tenants (tenant_id, realm_id, kind, home_region, status)
                VALUES ($1::uuid, 'admin', 'internal_unit', 'KR', 'active'))
             INSERT INTO tenant_memberships
                (membership_id, realm_id, tenant_id, sub, app_id, role_key, permissions,
                 granted_by_sub)
             VALUES ($1::uuid, 'admin', $1::uuid, $2::uuid, 'console', 'operator',
                     '{admin:console:read}', $2::uuid)";
        let tenant = Uuid::now_v7().to_string();
        self.sql(grant, &[&tenant, &sub.to_string()]).await;

        let origin = [("origin", ADMIN_ORIGIN)];
        let start = "/admin/v1/session/start";
        let (_, started) = self.send(Method::POST, start, &origin, "").await;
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
        let headers = [("cookie", cookie.as_str())];
        let (status, summary) = self
            .send(Method::GET, "/admin/v1/session", &headers, "")
            .await;
        assert_eq!(status, 200, "{summary}");
        Operator {
            sub,
            passkey: passkey.id(),
            csrf: summary["csrf_token"].as_str().unwrap().to_owned(),
            cookie,
        }
    }

    /// Makes the last user verification of `operator` older than a change accepts.
    async fn age_verification(&self, operator: &Operator) {
        let age = "UPDATE admin_sessions
                   SET uv_verified_at = now() - make_interval(secs => $2::float8 + 60)
                   WHERE sub = $1::uuid";
        let limit = STEP_UP_MAX_AGE.whole_seconds().to_string();
        self.sql(age, &[&operator.sub.to_string(), &limit]).await;
    }

    /// Enrols another passkey for `operator` through the API, labelled `label`: its id.
    async fn register(&self, operator: &Operator, label: &str, flags: u8) -> String {
        let route = "/passkeys/register/start";
        let started = self.done(operator, route, &json!({ "label": label })).await;
        let options = &started["options"]["publicKey"];
        let (passkey, credential) = SoftPasskey::enrol(options, ADMIN_ORIGIN, flags);
        let body = json!({
            "challenge_id": started["challenge_id"], "label": label, "credential": credential,
        });
        let finished = self
            .done(operator, "/passkeys/register/finish", &body)
            .await;
        assert_eq!(finished["credential_id"], passkey.id());
        passkey.id()
    }

    /// Starts a TOTP enrolment of `operator`: the secret its app would hold.
    async fn enrol_totp(&self, operator: &Operator) -> Vec<u8> {
        let started = self.done(operator, "/totp/enroll/start", &json!({})).await;
        base32_decode(started["secret_base32"].as_str().unwrap())
    }
}

fn is_rfc3339(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|at| OffsetDateTime::parse(at, &Rfc3339).is_ok())
}

#[tokio::test]
async fn security_answers_for_the_caller_alone() {
    let c = Console::new().await;
    let (alice, bob) = (c.operator().await, c.operator().await);
    let (outsider, _) = c.subject(ECO).await;
    // Bob and a subject of another realm have what Alice has not.
    c.enrol_totp(&bob).await;
    let codes = "INSERT INTO recovery_codes (code_id, realm_id, sub, code_hash, used_at)
                 SELECT uuidv7, $2, $1::uuid, sha256(uuidv7::text::bytea), used
                 FROM (VALUES ($3::uuid, NULL), ($4::uuid, now())) AS codes (uuidv7, used)";
    let ids = || [Uuid::now_v7().to_string(), Uuid::now_v7().to_string()];
    for (sub, realm) in [(bob.sub, ADMIN), (outsider, ECO)] {
        let [unused, used] = ids();
        let binds = [&sub.to_string(), realm, &unused, &used];
        c.sql(codes, &binds.map(|bind| bind as &str)).await;
    }

    let mine = c.security(&alice).await;
    assert_eq!(mine["subject_id"], json!(alice.sub));
    assert_eq!(mine["realm_id"], ADMIN);
    let passkeys = mine["passkeys"].as_array().unwrap();
    assert_eq!(passkeys.len(), 1, "{mine}");
    let passkey = &passkeys[0];
    assert_eq!(passkey["credential_id"], alice.passkey);
    assert_eq!(passkey["label"], "key");
    assert!(is_rfc3339(&passkey["created_at"]) && is_rfc3339(&passkey["last_used_at"]));
    assert_eq!(passkey["backup_eligible"], false);
    assert_eq!(passkey["backup_state"], false);
    let none = json!({ "remaining_count": 0, "last_generated_at": null });
    assert_eq!(mine["recovery_codes"], none);
    let off = json!({
        "enrolled": false, "pending_enrollment": false, "enabled_at": null, "digits": 6,
        "period_seconds": 30, "last_used_at": null, "configured": true,
    });
    assert_eq!(mine["totp"], off);

    let his = c.security(&bob).await;
    assert_eq!(his["passkeys"][0]["credential_id"], bob.passkey);
    assert_eq!(his["recovery_codes"]["remaining_count"], 1);
    assert!(is_rfc3339(&his["recovery_codes"]["last_generated_at"]));
    assert_eq!(his["totp"]["pending_enrollment"], true);
    assert_eq!(his["totp"]["enrolled"], false);

    let path = format!("{ME}/security");
    let (status, body) = c.send(Method::GET, &path, &[], "").await;
    assert_eq!((status, &body["error"]), (401, &json!("unauthenticated")));
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "one scenario, start to finish")]
async fn a_passkey_is_enrolled_listed_and_removed_but_never_the_last() {
    let c = Console::new().await;
    let (op, other) = (c.operator().await, c.operator().await);
    let (outsider, foreign) = c.subject(ECO).await;

    // The challenge excludes what is enrolled, and asks for a discoverable credential.
    let start = "/passkeys/register/start";
    let started = c.done(&op, start, &json!({})).await;
    let options = &started["options"]["publicKey"];
    assert_eq!(options["excludeCredentials"][0]["id"], op.passkey);
    assert_eq!(options["excludeCredentials"].as_array().unwrap().len(), 1);
    assert_eq!(options["authenticatorSelection"]["residentKey"], "required");
    assert_eq!(
        options["authenticatorSelection"]["userVerification"],
        "required"
    );

    let finish = "/passkeys/register/finish";
    let (_, credential) = SoftPasskey::enrol(options, ADMIN_ORIGIN, 0);
    let id = &started["challenge_id"];
    // A label that is too long spends nothing; an answer for another origin spends the
    // challenge, which then enrols nothing.
    let long = json!({ "challenge_id": id, "credential": credential, "label": "x".repeat(65) });
    c.deny(&op, finish, &long, 400, "invalid_request").await;
    // Nothing is said twice, at any depth, and a credential says nothing it has no member
    // for. None of these is looked at any further: the challenge stays good for the last.
    let good = json!({ "challenge_id": id, "credential": credential }).to_string();
    let attestation = credential["response"]["attestationObject"]
        .as_str()
        .unwrap();
    let said = format!(r#""attestationObject":"{attestation}""#);
    let kind = r#""type":"public-key""#;
    for (member, with) in [
        (
            said.as_str(),
            format!(r#"{said},"attestationObject":"AAAA""#),
        ),
        (
            said.as_str(),
            format!(r#""attestationObject":"AAAA",{said}"#),
        ),
        (said.as_str(), format!(r#"{said},"userHandle":"AAAA""#)),
        (
            said.as_str(),
            format!(r#"{said},"transports":["usb"],"transports":["nfc"]"#),
        ),
        (kind, format!(r#"{kind},"type":"public-key""#)),
        (kind, format!(r#"{kind},"sub":"{}""#, other.sub)),
        (
            r#""extensions":{}"#,
            r#""extensions":{"appid":true,"appid":false}"#.to_owned(),
        ),
    ] {
        let body = good.replacen(member, &with, 1);
        assert_ne!(body, good, "{with}");
        let (status, said) = c.call(&op, Method::POST, finish, &body).await;
        assert_eq!(
            (status, &said["error"]),
            (400, &json!("invalid_request")),
            "{with}"
        );
    }
    let (_, elsewhere) = SoftPasskey::enrol(options, PUBLIC_ORIGIN, 0);
    let body = json!({ "challenge_id": id, "credential": elsewhere });
    c.deny(&op, finish, &body, 400, "registration_rejected")
        .await;
    let body = json!({ "challenge_id": id, "credential": credential });
    c.deny(&op, finish, &body, 400, "invalid_challenge").await;
    // A challenge is the operator's who asked for it.
    let started = c.done(&op, start, &json!({})).await;
    let (_, credential) = SoftPasskey::enrol(&started["options"]["publicKey"], ADMIN_ORIGIN, 0);
    let body = json!({ "challenge_id": started["challenge_id"], "credential": credential });
    c.deny(&other, finish, &body, 400, "invalid_challenge")
        .await;
    assert_eq!(c.passkey_count(op.sub).await, 1);
    assert_eq!(c.events("admin.me.passkey.registered", op.sub).await, 0);

    let second = c.register(&op, "  laptop ", SYNCED).await;
    assert_eq!(c.events("admin.me.passkey.registered", op.sub).await, 1);
    let named = format!(
        "event_type = 'admin.me.passkey.registered'
                         AND metadata = '{{\"credential_id\":\"{second}\",\"label\":\"laptop\"}}'"
    );
    let audited = c.count("audit_events", "subject_sub", op.sub, &named);
    assert_eq!(audited.await, 1);
    let listed = c.security(&op).await;
    let listed = listed["passkeys"].as_array().unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[1]["credential_id"], second);
    assert_eq!(listed[1]["label"], "laptop");
    assert_eq!(listed[1]["last_used_at"], Value::Null);
    assert_eq!(listed[1]["backup_eligible"], true);
    assert_eq!(listed[1]["backup_state"], true);
    assert_eq!(
        c.security(&other).await["passkeys"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Nobody else's passkey, in this realm or another, and nothing that is not an id.
    for id in [
        other.passkey.as_str(),
        &foreign.id(),
        "AAAAAAAAAAA",
        "AAAAAAAAA",
    ] {
        assert_eq!(c.delete(&op, id).await, (404, json!("not_found")), "{id}");
    }
    for id in ["short", "has.dot_", &"a".repeat(257)] {
        let refused = (400, json!("invalid_request"));
        assert_eq!(c.delete(&op, id).await, refused, "{id}");
    }
    assert_eq!(c.passkey_count(other.sub).await, 1);
    assert_eq!(c.passkey_count(outsider).await, 1);
    assert_eq!(c.events("admin.me.passkey.deleted", op.sub).await, 0);

    // A deletion has no body: one that has, whatever it says, deletes nothing.
    let route = format!("/passkeys/{second}");
    for body in [r#"{"a":1,"a":2}"#, "{}", "null", " "] {
        let (status, said) = c.call(&op, Method::DELETE, &route, body).await;
        assert_eq!(
            (status, &said["error"]),
            (400, &json!("invalid_request")),
            "{body}"
        );
    }
    assert_eq!(c.passkey_count(op.sub).await, 2);
    assert_eq!(c.events("admin.me.passkey.deleted", op.sub).await, 0);
    assert_eq!(c.delete(&op, &second).await, (200, json!(true)));
    assert_eq!(c.events("admin.me.passkey.deleted", op.sub).await, 1);
    assert_eq!(c.delete(&op, &second).await, (404, json!("not_found")));
    // The one that is left stays, whoever asks and however often.
    for _ in 0..2 {
        let refused = (409, json!("last_passkey_forbidden"));
        assert_eq!(c.delete(&op, &op.passkey).await, refused);
    }
    assert_eq!(c.passkey_count(op.sub).await, 1);
    assert_eq!(c.events("admin.me.passkey.deleted", op.sub).await, 1);
}

#[tokio::test]
async fn two_deletions_at_once_leave_a_passkey() {
    let c = Console::new().await;
    for _ in 0..4 {
        let op = c.operator().await;
        let second = c.register(&op, "", 0).await;
        let both = tokio::join!(c.delete(&op, &op.passkey), c.delete(&op, &second),);
        let mut answers = [both.0, both.1];
        answers.sort_by_key(|(status, _)| *status);
        let expected = [(200, json!(true)), (409, json!("last_passkey_forbidden"))];
        assert_eq!(answers, expected);
        assert_eq!(c.passkey_count(op.sub).await, 1);
        assert_eq!(c.events("admin.me.passkey.deleted", op.sub).await, 1);
    }
}

#[tokio::test]
async fn the_admin_realm_issues_no_recovery_codes() {
    let c = Console::new().await;
    let op = c.operator().await;
    let route = "/recovery-codes/regenerate";
    c.deny(&op, route, &json!({ "count": 20 }), 400, "invalid_request")
        .await;
    // SEC-12: nothing in a workforce_admin realm recovers an account by itself.
    let forbidden = "admin_self_recovery_forbidden";
    c.deny(&op, route, &json!({}), 403, forbidden).await;
    let (status, body) = c.call(&op, Method::POST, route, "").await;
    assert_eq!((status, &body["error"]), (403, &json!(forbidden)));
    assert_eq!(c.count("recovery_codes", "sub", op.sub, "true").await, 0);
    assert_eq!(
        c.events("admin.me.recovery_codes.regenerated", op.sub)
            .await,
        0
    );
    c.age_verification(&op).await;
    c.deny(&op, route, &json!({}), 403, "step_up_required")
        .await;
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "one scenario, start to finish")]
async fn totp_is_enrolled_confirmed_verified_once_and_disabled() {
    let c = Console::new().await;
    let (op, other) = (c.operator().await, c.operator().await);
    let (start, confirm) = ("/totp/enroll/start", "/totp/enroll/confirm");
    let (verify, disable) = ("/totp/verify", "/totp/disable");
    let code = |code: &str| json!({ "code": code });

    c.deny(&op, confirm, &code("000000"), 409, "totp_not_pending")
        .await;
    c.deny(&op, verify, &code("000000"), 409, "totp_not_enabled")
        .await;
    c.deny(&op, disable, &json!({}), 409, "totp_not_enabled")
        .await;

    let started = c.done(&op, start, &json!({})).await;
    let secret_base32 = started["secret_base32"].as_str().unwrap();
    let secret = base32_decode(secret_base32);
    assert_eq!(secret.len(), 20);
    let account = format!("admin/{}", op.sub);
    let uri = format!(
        "otpauth://totp/admin.m2.invalid:admin%2F{}?secret={secret_base32}\
         &issuer=admin.m2.invalid&algorithm=SHA1&digits=6&period=30",
        op.sub
    );
    let rest = json!({
        "otpauth_uri": uri, "secret_base32": secret_base32, "issuer": "admin.m2.invalid",
        "account_name": account, "digits": 6, "period_seconds": 30, "algorithm": "SHA1",
    });
    assert_eq!(started, rest);
    let pending = c.security(&op).await;
    assert_eq!(pending["totp"]["pending_enrollment"], true);
    assert_eq!(pending["totp"]["enrolled"], false);

    // Three codes of consecutive time steps are needed, all within the accepted skew.
    let seconds = OffsetDateTime::now_utc().unix_timestamp() % 30;
    if seconds >= 20 {
        tokio::time::sleep(Duration::from_secs(u64::try_from(31 - seconds).unwrap())).await;
    }
    let now = step();
    let wrong = wrong_code(&secret, now);
    c.deny(&op, confirm, &code(&wrong), 400, "invalid_totp_code")
        .await;
    for malformed in [
        json!("12345"),
        json!("1234567"),
        json!("12345a"),
        json!(123_456),
    ] {
        let body = json!({ "code": malformed });
        c.deny(&op, confirm, &body, 400, "invalid_request").await;
    }
    c.deny(&op, confirm, &json!({}), 400, "invalid_request")
        .await;
    // Another operator's code of the same secret proves nothing about that op.
    let first = code_at(&secret, now - 1);
    c.deny(&other, confirm, &code(&first), 409, "totp_not_pending")
        .await;

    let confirmed = c.done(&op, confirm, &code(&first)).await;
    assert_eq!(confirmed["enabled"], true);
    let enabled = c.security(&op).await["totp"].clone();
    assert_eq!(enabled["enrolled"], true);
    assert_eq!(enabled["pending_enrollment"], false);
    assert_eq!(enabled["enabled_at"], confirmed["enabled_at"]);
    assert!(is_rfc3339(&enabled["enabled_at"]) && is_rfc3339(&enabled["last_used_at"]));
    c.deny(&op, start, &json!({}), 409, "totp_already_enabled")
        .await;
    c.deny(&op, confirm, &code(&first), 409, "totp_not_pending")
        .await;

    // The code that confirmed is spent; the next one is good, once.
    c.deny(&op, verify, &code(&first), 401, "invalid_totp_code")
        .await;
    let second = code_at(&secret, now);
    let verified = c.done(&op, verify, &code(&second)).await;
    assert_eq!(verified["verified"], true);
    assert!(is_rfc3339(&verified["verified_at"]));
    c.deny(&op, verify, &code(&second), 401, "invalid_totp_code")
        .await;

    c.deny(&op, disable, &code(&wrong), 401, "invalid_totp_code")
        .await;
    c.deny(&op, disable, &code(&second), 401, "invalid_totp_code")
        .await;
    assert_eq!(c.security(&op).await["totp"]["enrolled"], true);
    let third = code_at(&secret, now + 1);
    let disabled = c.done(&op, disable, &code(&third)).await;
    assert_eq!(disabled["enabled"], false);
    assert!(is_rfc3339(&disabled["disabled_at"]));
    let off = c.security(&op).await["totp"].clone();
    assert_eq!(off["enrolled"], false);
    assert_eq!(off["pending_enrollment"], false);
    assert_eq!(off["enabled_at"], Value::Null);
    c.deny(&op, disable, &json!({}), 409, "totp_not_enabled")
        .await;
    c.deny(&op, verify, &code(&third), 409, "totp_not_enabled")
        .await;

    // Each change left its event, and none of them the secret or a code.
    for (kind, count) in [
        ("enroll_started", 1),
        ("enabled", 1),
        ("verified", 1),
        ("disabled", 1),
    ] {
        let kind = format!("admin.me.totp.{kind}");
        assert_eq!(c.events(&kind, op.sub).await, count, "{kind}");
    }
    let leaked = format!(
        "(metadata::text LIKE '%{secret_base32}%' OR metadata::text LIKE '%otpauth%'
          OR metadata::text LIKE '%{first}%' OR metadata::text LIKE '%{second}%')"
    );
    let all = c.count("audit_events", "subject_sub", op.sub, "true").await;
    assert!(all >= 12, "{all}");
    assert_eq!(
        c.count("audit_events", "subject_sub", op.sub, &leaked)
            .await,
        0
    );
    let cleared = "status = 'disabled' AND octet_length(secret_ciphertext) = 0";
    assert_eq!(
        c.count("totp_enrollments", "subject_id", op.sub, cleared)
            .await,
        1
    );
    assert_eq!(
        c.count("totp_enrollments", "subject_id", other.sub, "true")
            .await,
        0
    );

    // With a fresh user verification, an enrolment is turned off without a code.
    let secret = c.enrol_totp(&op).await;
    c.done(&op, disable, &json!({})).await;
    let secret_again = c.enrol_totp(&op).await;
    assert_ne!(secret, secret_again);
    let confirmed = code(&code_at(&secret_again, step()));
    c.done(&op, confirm, &confirmed).await;
    c.done(&op, disable, &json!({})).await;
    assert_eq!(c.events("admin.me.totp.disabled", op.sub).await, 3);
}

#[tokio::test]
async fn wrong_codes_lock_the_enrolment() {
    let c = Console::new().await;
    let op = c.operator().await;
    let secret = c.enrol_totp(&op).await;
    let now = step();
    let good = json!({ "code": code_at(&secret, now - 1) });
    c.done(&op, "/totp/enroll/confirm", &good).await;
    let wrong = json!({ "code": wrong_code(&secret, now) });
    for _ in 0..5 {
        c.deny(&op, "/totp/verify", &wrong, 401, "invalid_totp_code")
            .await;
    }
    let next = json!({ "code": code_at(&secret, now + 1) });
    for body in [&wrong, &next] {
        c.deny(&op, "/totp/verify", body, 429, "totp_locked_out")
            .await;
    }
    c.deny(&op, "/totp/disable", &next, 429, "totp_locked_out")
        .await;
    assert_eq!(c.events("admin.me.totp.verified", op.sub).await, 0);
    assert_eq!(c.security(&op).await["totp"]["enrolled"], true);
}

#[tokio::test]
async fn without_a_key_totp_is_not_configured() {
    let c = Console::with_totp_key(None).await;
    let op = c.operator().await;
    assert_eq!(c.security(&op).await["totp"]["configured"], false);
    for (route, body, _) in &CHANGES[3..] {
        let (status, answer) = c.call(&op, Method::POST, route, body).await;
        assert_eq!(
            (status, &answer["error"]),
            (503, &json!("totp_not_configured")),
            "{route}"
        );
    }
    assert_eq!(
        c.count("totp_enrollments", "subject_id", op.sub, "true")
            .await,
        0
    );

    // A key that is set and is not one keeps the server from starting, admin API or not.
    let key = hex(&sha256(b"a key"));
    let base64url = URL_SAFE_NO_PAD.encode(sha256(b"another key"));
    for good in [key.as_str(), &base64url] {
        let asked = |name| (name == ENV_TOTP_ENCRYPTION_KEY).then(|| good.to_owned());
        assert!(matches!(AdminSettings::resolve(asked), Ok(None)), "{good}");
    }
    let (zeros, short, long) = ("00".repeat(32), &key[..62], format!("{key}00"));
    for bad in [
        zeros.as_str(),
        short,
        &long,
        "not a key",
        &key.replace('a', "g"),
    ] {
        let asked = |name| (name == ENV_TOTP_ENCRYPTION_KEY).then(|| bad.to_owned());
        let refused = AdminSettings::resolve(asked);
        let expected = ServeError::InvalidSetting(ENV_TOTP_ENCRYPTION_KEY, "");
        let named = matches!(
            (&refused, &expected),
            (Err(ServeError::InvalidSetting(name, _)), ServeError::InvalidSetting(wanted, _))
                if name == wanted
        );
        assert!(named, "{bad}: {refused:?}");
    }
}

#[tokio::test]
async fn every_change_asks_for_the_origin_the_token_and_a_fresh_verification() {
    let c = Console::new().await;
    let (op, other) = (c.operator().await, c.operator().await);
    let delete = format!("/passkeys/{}", op.passkey);
    let mut changes: Vec<(Method, &str, &str, bool)> = vec![(Method::DELETE, &delete, "", true)];
    changes.extend(CHANGES.map(|(route, body, fresh)| (Method::POST, route, body, fresh)));

    let cookie = ("cookie", op.cookie.as_str());
    let (origin, csrf) = (("origin", ADMIN_ORIGIN), ("x-csrf-token", op.csrf.as_str()));
    let refusals: [(Headers<'_>, u16, &str); 7] = [
        (&[cookie, csrf], 403, "origin_mismatch"),
        (
            &[cookie, csrf, ("origin", PUBLIC_ORIGIN)],
            403,
            "origin_mismatch",
        ),
        (&[cookie, csrf, ("origin", "null")], 403, "origin_mismatch"),
        (&[origin, csrf], 401, "unauthenticated"),
        (&[origin, cookie], 403, "csrf_mismatch"),
        (
            &[origin, cookie, ("x-csrf-token", other.csrf.as_str())],
            403,
            "csrf_mismatch",
        ),
        (&[origin, cookie, csrf, csrf], 403, "csrf_mismatch"),
    ];
    for (method, route, body, _) in &changes {
        let path = format!("{ME}{route}");
        for (headers, status, code) in refusals {
            let (answered, said) = c.send(method.clone(), &path, headers, body).await;
            assert_eq!((answered, &said["error"]), (status, &json!(code)), "{path}");
        }
    }

    // A member said twice, an unknown one, and what is no object at all.
    let bodies = [
        r#"{"label":"a","label":"b"}"#,
        r#"{"code":"000000","code":"111111"}"#,
        r#"{"code":"000000","realm":"ecosystem"}"#,
        r#"{"subject_id":"00000000-0000-0000-0000-000000000000"}"#,
        "[]",
        "null",
        r#""{}""#,
        "{",
    ];
    for (_, route, _, _) in &changes[1..] {
        for body in bodies {
            let (status, said) = c.call(&op, Method::POST, route, body).await;
            assert_eq!(
                (status, &said["error"]),
                (400, &json!("invalid_request")),
                "{route} {body}"
            );
        }
    }

    c.age_verification(&op).await;
    for (method, route, body, fresh) in &changes {
        let (status, said) = c.call(&op, method.clone(), route, body).await;
        let expected = if *fresh {
            (403, "step_up_required")
        } else {
            (409, "totp_not_enabled")
        };
        assert_eq!(
            (status, &said["error"]),
            (expected.0, &json!(expected.1)),
            "{route}"
        );
    }
    // A session that was signed out is nobody's.
    let logout = "/admin/v1/session/logout";
    let headers = [origin, cookie, csrf];
    let signed_out = c.send(Method::POST, logout, &headers, "");
    assert_eq!(signed_out.await.0, 204);
    for (method, route, body, _) in &changes {
        let (status, said) = c.call(&op, method.clone(), route, body).await;
        assert_eq!(
            (status, &said["error"]),
            (401, &json!("unauthenticated")),
            "{route}"
        );
    }
    let nothing = "event_type LIKE 'admin.me.%'";
    assert_eq!(
        c.count("audit_events", "subject_sub", op.sub, nothing)
            .await,
        0
    );
    assert_eq!(c.passkey_count(op.sub).await, 1);
}
