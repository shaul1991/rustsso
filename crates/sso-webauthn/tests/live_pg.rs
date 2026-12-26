//! SEC-12 / SEC-13 and the passkey ceremonies against a live PostgreSQL 16, through the HTTP
//! router.
//!
//! `DATABASE_URL` must name a role that owns the schema and may create roles (a superuser in
//! CI). The services themselves connect as the non-superuser roles `rustsso_app` and, for
//! operator authority lookups, `rustsso_realm_admin`.
//!
//! Without `DATABASE_URL` at build time these tests are reported as ignored. In CI that is a
//! failure: see `live_tests_are_not_skipped_in_ci`.

use std::collections::BTreeSet;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgConnection, PgPool};
use sso_crypto::hash::sha256;
use sso_crypto::{CryptoError, MasterKek, PiiBinding, PiiCiphertext, PiiKeyRecord, SecretBytes};
use sso_domain::{Audience, AuthMethod, Principal, RealmId};
use sso_storage::{
    DbRole, RealmTx, begin_realm_tx, begin_tenant_tx, provision_login_role, run_migrations,
};
use sso_webauthn::{
    AppState, Caller, CooldownGuard, ErasureService, Error, PERMISSION_ADMIN_RECOVERY_APPROVE,
    PERMISSION_ADMIN_RECOVERY_EXECUTE, RECOVERY_CODE_COUNT, ReEnrollmentDelivery, ReEnrollmentKey,
    ReEnrollmentMessage, RecoveryReceipt, RecoveryService, WebAuthnConfig, WebAuthnService,
    admin_recovery_diff, router,
};
use time::OffsetDateTime;
use tokio::sync::OnceCell;
use tower::ServiceExt as _;
use uuid::Uuid;

// Realms of this test binary, so that it never changes the rows other crates' tests rely on.
const ADMIN: &str = "wa-admin";
const ECOSYSTEM: &str = "wa-ecosystem";
const NO_SELF_RECOVERY: &str = "wa-no-self-recovery";

const RP_ID: &str = "sso.example.com";
const ORIGIN: &str = "https://sso.example.com";
const TEST_KEY_SEED: &[u8] = b"live_pg re-enrolment key";

const INSUFFICIENT_PRIVILEGE: &str = "42501";
const LOCK_NOT_AVAILABLE: &str = "55P03";

const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const ATTESTED_CREDENTIAL_DATA: u8 = 0x40;
const UV: u8 = USER_PRESENT | USER_VERIFIED;

const APPROVE: &[&str] = &[PERMISSION_ADMIN_RECOVERY_APPROVE];
const EXECUTE: &[&str] = &[PERMISSION_ADMIN_RECOVERY_EXECUTE];

struct Passwords {
    app: String,
    realm_admin: String,
    legal_hold: String,
}

static BOOTSTRAP: OnceCell<Passwords> = OnceCell::const_new();

fn database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL must point at a PostgreSQL 16 database")
}

/// Migrates, seeds this binary's realms and enables login for the roles it uses, once.
async fn bootstrap() -> &'static Passwords {
    BOOTSTRAP
        .get_or_init(|| async {
            let admin = PgPoolOptions::new()
                .max_connections(2)
                .connect(&database_url())
                .await
                .expect("connect as the DATABASE_URL role");
            run_migrations(&admin).await.expect("apply migrations");
            sqlx::query(
                "INSERT INTO realms \
                     (realm_id, kind, mfa_policy, session_idle_sec, allow_self_recovery) \
                 VALUES \
                     ('wa-admin', 'workforce_admin', 'required_passkey', 900, FALSE), \
                     ('wa-ecosystem', 'ecosystem', 'optional_step_up', 3600, TRUE), \
                     ('wa-no-self-recovery', 'ecosystem', 'optional_step_up', 3600, FALSE) \
                 ON CONFLICT (realm_id) DO NOTHING",
            )
            .execute(&admin)
            .await
            .expect("seed realms");

            let password = || Uuid::new_v4().simple().to_string();
            let passwords = Passwords {
                app: password(),
                realm_admin: password(),
                legal_hold: password(),
            };
            for (role, password) in [
                (DbRole::App, &passwords.app),
                (DbRole::RealmAdmin, &passwords.realm_admin),
                (DbRole::LegalHold, &passwords.legal_hold),
            ] {
                provision_login_role(&admin, role, password).await.unwrap();
            }
            admin.close().await;
            passwords
        })
        .await
}

async fn role_pool(role: DbRole, max_connections: u32) -> PgPool {
    let passwords = bootstrap().await;
    let password = match role {
        DbRole::App => &passwords.app,
        DbRole::RealmAdmin => &passwords.realm_admin,
        DbRole::LegalHold => &passwords.legal_hold,
    };
    let options = PgConnectOptions::from_str(&database_url())
        .expect("parse DATABASE_URL")
        .username(role.name())
        .password(password);
    PgPoolOptions::new()
        .max_connections(max_connections)
        .connect_with(options)
        .await
        .unwrap_or_else(|err| panic!("connect as {}: {err}", role.name()))
}

struct Delivered {
    id: Uuid,
    realm: String,
    sub: Uuid,
    token: String,
    expires_at: OffsetDateTime,
}

#[derive(Default)]
struct TestDelivery {
    message: OnceLock<Delivered>,
    unavailable: AtomicBool,
}

impl ReEnrollmentDelivery for TestDelivery {
    fn enqueue<'a>(
        &'a self,
        _conn: &'a mut PgConnection,
        message: ReEnrollmentMessage<'a>,
    ) -> Pin<Box<dyn Future<Output = Option<Uuid>> + Send + 'a>> {
        Box::pin(async move {
            if self.unavailable.load(Ordering::Relaxed) {
                return None;
            }
            let id = Uuid::new_v4();
            let delivered = Delivered {
                id,
                realm: message.realm.to_owned(),
                sub: message.sub,
                token: message.token.to_owned(),
                expires_at: message.expires_at,
            };
            assert!(self.message.set(delivered).is_ok(), "duplicate delivery");
            Some(id)
        })
    }
}

/// The router and its services, connected as `rustsso_app` (and `rustsso_realm_admin` for
/// operator authority).
struct Harness {
    app: PgPool,
    cooldown: CooldownGuard,
    recovery: RecoveryService,
    delivery: Arc<TestDelivery>,
    router: Router,
}

async fn harness() -> Harness {
    harness_with(6).await
}

/// A harness whose services share pools of `max_connections` connections each.
async fn harness_with(max_connections: u32) -> Harness {
    let app = role_pool(DbRole::App, max_connections).await;
    let is_superuser: bool = sqlx::query_scalar(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&app)
    .await
    .unwrap();
    assert!(
        !is_superuser,
        "the services must not run as a role that bypasses RLS"
    );

    let config = WebAuthnConfig {
        rp_id: RP_ID.into(),
        rp_origin: ORIGIN.into(),
        rp_name: "rustsso test".into(),
    };
    let secret = SecretBytes::new(sha256(TEST_KEY_SEED).to_vec());
    let key = ReEnrollmentKey::new(&secret).unwrap();
    let realm_admin = role_pool(DbRole::RealmAdmin, max_connections).await;
    let delivery = Arc::new(TestDelivery::default());
    let recovery = RecoveryService::new(app.clone(), realm_admin, 24, key.clone())
        .unwrap()
        .with_delivery(delivery.clone());
    let state = AppState {
        webauthn: WebAuthnService::new(app.clone(), &config, key).unwrap(),
        recovery: recovery.clone(),
        erasure: ErasureService::new(app.clone()),
    };
    Harness {
        cooldown: CooldownGuard::new(app.clone()),
        app,
        recovery,
        delivery,
        router: router(state),
    }
}

/// The subject itself, signed in to `realm` by a session issued at `session_version`.
fn caller(realm: &str, sub: Uuid, session_version: i64) -> Caller {
    Caller {
        principal: Principal {
            sub,
            act: None,
            realm: RealmId::new(realm).unwrap(),
            tenant_id: None,
            aud: Audience::new("api:sso").unwrap(),
            scopes: BTreeSet::new(),
            auth_method: AuthMethod::Passkey,
            imp_ro: false,
        },
        session_version,
    }
}

/// Who a registration request says it is.
enum Enrolling<'a> {
    Session(Caller),
    /// A recovered subject and its re-enrolment token.
    Token(Uuid, &'a str),
}

impl Harness {
    /// The subject's current `session_version`: what a session issued now would carry.
    async fn session_version(&self, realm: &str, sub: Uuid) -> i64 {
        let mut tx = begin_realm_tx(&self.app, realm).await.unwrap();
        let version = sqlx::query_scalar("SELECT session_version FROM subjects WHERE sub = $1")
            .bind(sub)
            .fetch_optional(&mut *tx)
            .await
            .unwrap();
        version.unwrap_or(1)
    }

    /// Sends a request, signed in as `signed_in` (realm, subject) with a fresh session if
    /// one is given.
    async fn call(
        &self,
        method: Method,
        path: &str,
        signed_in: Option<(&str, Uuid)>,
        body: Value,
    ) -> (StatusCode, Value) {
        let caller = match signed_in {
            Some((realm, sub)) => Some(caller(realm, sub, self.session_version(realm, sub).await)),
            None => None,
        };
        self.call_as(method, path, caller, body).await
    }

    async fn call_as(
        &self,
        method: Method,
        path: &str,
        caller: Option<Caller>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json");
        if let Some(caller) = caller {
            request = request.extension(caller);
        }
        let request = request.body(Body::from(body.to_string())).unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or_else(|_| {
                panic!(
                    "{status}: body is not JSON: {}",
                    String::from_utf8_lossy(&bytes)
                )
            })
        };
        (status, body)
    }

    async fn post(
        &self,
        path: &str,
        signed_in: Option<(&str, Uuid)>,
        body: Value,
    ) -> (StatusCode, Value) {
        self.call(Method::POST, path, signed_in, body).await
    }

    async fn seed_subject(&self, realm: &str) -> Uuid {
        let sub = Uuid::now_v7();
        let mut tx = begin_realm_tx(&self.app, realm).await.unwrap();
        sqlx::query(
            "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country) \
             VALUES ($1, $2, 'active', 'KR', 'KR')",
        )
        .bind(sub)
        .bind(realm)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        sub
    }

    /// A new subject with a live membership carrying `permissions` in a new tenant of
    /// `realm`. Returns the subject and the tenant.
    async fn seed_operator(&self, realm: &str, permissions: &[&str]) -> (Uuid, Uuid) {
        let sub = self.seed_subject(realm).await;
        let tenant_id = Uuid::now_v7();
        let mut tx = begin_tenant_tx(&self.app, realm, tenant_id).await.unwrap();
        sqlx::query(
            "INSERT INTO tenants (tenant_id, realm_id, kind, home_region, status) \
             VALUES ($1, $2, 'internal_unit', 'KR', 'active')",
        )
        .bind(tenant_id)
        .bind(realm)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO tenant_memberships \
                 (membership_id, realm_id, tenant_id, sub, app_id, role_key, permissions, \
                  granted_by_sub) \
             VALUES ($1, $2, $3, $4, 'sso-admin', 'recovery-operator', $5, $4)",
        )
        .bind(Uuid::now_v7())
        .bind(realm)
        .bind(tenant_id)
        .bind(sub)
        .bind(permissions)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        (sub, tenant_id)
    }

    async fn operator(&self, realm: &str, permissions: &[&str]) -> Uuid {
        self.seed_operator(realm, permissions).await.0
    }

    /// Runs a scalar query in a realm transaction; `$1` is `sub`.
    async fn scalar<T>(&self, realm: &str, sql: &'static str, sub: Uuid) -> T
    where
        T: Send + Unpin + for<'r> sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres>,
    {
        let mut tx = begin_realm_tx(&self.app, realm).await.unwrap();
        sqlx::query_scalar(sql)
            .bind(sub)
            .fetch_one(&mut *tx)
            .await
            .unwrap()
    }

    async fn execute(&self, realm: &str, sql: &'static str, id: Uuid) -> u64 {
        let mut tx = begin_realm_tx(&self.app, realm).await.unwrap();
        let affected = sqlx::query(sql)
            .bind(id)
            .execute(&mut *tx)
            .await
            .unwrap()
            .rows_affected();
        tx.commit().await.unwrap();
        affected
    }

    async fn audit_count(&self, realm: &str, sub: Uuid, event_type: &str, outcome: &str) -> i64 {
        let mut tx = begin_realm_tx(&self.app, realm).await.unwrap();
        sqlx::query_scalar(
            "SELECT count(*) FROM audit_events \
             WHERE subject_sub = $1 AND event_type = $2 AND outcome = $3",
        )
        .bind(sub)
        .bind(event_type)
        .bind(outcome)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
    }

    /// `status, deleted, session_version, live families, families revoked for `reason`,
    /// passkeys, recovery codes` of a subject.
    async fn subject_state(&self, realm: &str, sub: Uuid, reason: &str) -> SubjectState {
        let mut tx = begin_realm_tx(&self.app, realm).await.unwrap();
        sqlx::query_as(
            "SELECT status, deleted_at IS NOT NULL, session_version, \
                (SELECT count(*) FROM refresh_token_families f \
                  WHERE f.sub = s.sub AND NOT f.revoked), \
                (SELECT count(*) FROM refresh_token_families f \
                  WHERE f.sub = s.sub AND f.revoked AND f.revoke_reason = $2), \
                (SELECT count(*) FROM webauthn_credentials c WHERE c.sub = s.sub), \
                (SELECT count(*) FROM recovery_codes r WHERE r.sub = s.sub) \
             FROM subjects s WHERE s.sub = $1",
        )
        .bind(sub)
        .bind(reason)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
    }

    async fn issue_codes(&self, realm: &str, sub: Uuid) -> Vec<String> {
        let path = format!("/realms/{realm}/recovery/codes");
        let (status, body) = self.post(&path, Some((realm, sub)), Value::Null).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let codes: Vec<String> = serde_json::from_value(body["recovery_codes"].clone()).unwrap();
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        codes
    }

    async fn recover_with_code(&self, realm: &str, sub: Uuid, code: &str) -> (StatusCode, Value) {
        self.post(
            &format!("/realms/{realm}/recovery/complete"),
            None,
            json!({ "sub": sub, "recovery_code": code }),
        )
        .await
    }

    async fn register_start(&self, realm: &str, sub: Uuid) -> (StatusCode, Value) {
        let session = caller(realm, sub, self.session_version(realm, sub).await);
        self.register_start_as(realm, &Enrolling::Session(session))
            .await
    }

    async fn register_start_as(&self, realm: &str, who: &Enrolling<'_>) -> (StatusCode, Value) {
        let mut body = json!({ "user_name": "claire", "display_name": "Claire" });
        let caller = match who {
            Enrolling::Session(caller) => Some(caller.clone()),
            Enrolling::Token(sub, token) => {
                body["sub"] = json!(sub);
                body["re_enrollment_token"] = json!(token);
                None
            }
        };
        let path = format!("/realms/{realm}/webauthn/register/start");
        self.call_as(Method::POST, &path, caller, body).await
    }

    /// Answers the started registration `started` with `passkey`.
    async fn register_finish_as(
        &self,
        realm: &str,
        who: &Enrolling<'_>,
        started: &Value,
        passkey: &SoftPasskey,
    ) -> (StatusCode, Value) {
        let mut body = json!({
            "challenge_id": started["challenge_id"],
            "credential": passkey.attestation(&started["options"]["publicKey"], UV),
        });
        let caller = match who {
            Enrolling::Session(caller) => Some(caller.clone()),
            Enrolling::Token(sub, token) => {
                body["sub"] = json!(sub);
                body["re_enrollment_token"] = json!(token);
                None
            }
        };
        let path = format!("/realms/{realm}/webauthn/register/finish");
        self.call_as(Method::POST, &path, caller, body).await
    }

    /// Registers `passkey` for `sub` and returns the HTTP result of the finish step.
    async fn register(
        &self,
        realm: &str,
        sub: Uuid,
        passkey: &SoftPasskey,
        flags: u8,
    ) -> (StatusCode, Value) {
        let (status, started) = self.register_start(realm, sub).await;
        assert_eq!(status, StatusCode::OK, "{started}");
        let options = &started["options"]["publicKey"];
        assert_eq!(
            options["authenticatorSelection"],
            json!({
                "residentKey": "required",
                "requireResidentKey": true,
                "userVerification": "required",
            })
        );
        self.post(
            &format!("/realms/{realm}/webauthn/register/finish"),
            Some((realm, sub)),
            json!({
                "challenge_id": started["challenge_id"],
                "credential": passkey.attestation(options, flags),
                "device_label": "test key",
            }),
        )
        .await
    }

    async fn registered(&self, realm: &str, sub: Uuid) -> SoftPasskey {
        let passkey = SoftPasskey::new();
        let (status, body) = self.register(realm, sub, &passkey, UV).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        passkey
    }

    /// Starts a sign-in, which always succeeds. `sub` is what a client that believes it must
    /// say who is signing in would send; the server does not read it.
    async fn login_start(&self, realm: &str, sub: Uuid) -> Value {
        let path = format!("/realms/{realm}/webauthn/login/start");
        let (status, started) = self.post(&path, None, json!({ "sub": sub })).await;
        assert_eq!(status, StatusCode::OK, "{started}");
        assert_eq!(
            started["options"]["publicKey"]["userVerification"],
            "required"
        );
        started
    }

    /// Answers a started sign-in with `passkey`.
    async fn login_finish(
        &self,
        realm: &str,
        started: &Value,
        passkey: &SoftPasskey,
        flags: u8,
        counter: u32,
    ) -> (StatusCode, Value) {
        let options = &started["options"]["publicKey"];
        self.post(
            &format!("/realms/{realm}/webauthn/login/finish"),
            None,
            json!({
                "challenge_id": started["challenge_id"],
                "credential": passkey.assertion(options, flags, counter),
            }),
        )
        .await
    }

    /// A whole sign-in with an authenticator that has no signature counter.
    async fn login(
        &self,
        realm: &str,
        sub: Uuid,
        passkey: &SoftPasskey,
        flags: u8,
    ) -> (StatusCode, Value) {
        let started = self.login_start(realm, sub).await;
        self.login_finish(realm, &started, passkey, flags, 0).await
    }

    async fn insert_approval(
        &self,
        realm: &str,
        target: Uuid,
        status: &str,
        approvers: &[Uuid],
    ) -> Uuid {
        let request_id = Uuid::now_v7();
        let mut tx = begin_realm_tx(&self.app, realm).await.unwrap();
        sqlx::query(
            "INSERT INTO hitl_approval_requests \
                 (request_id, realm_id, action_kind, requested_by, target_summary, diff_sha256, \
                  status, approved_by_subs, expires_at) \
             VALUES ($1, $2, 'admin_recovery', 'admin:helpdesk', '{}', $3, $4, $5, \
                     now() + INTERVAL '10 minutes')",
        )
        .bind(request_id)
        .bind(realm)
        .bind(admin_recovery_diff(realm, target).as_str())
        .bind(status)
        .bind(approvers)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        request_id
    }

    async fn approval_status(&self, realm: &str, request_id: Uuid) -> String {
        let sql = "SELECT status FROM hitl_approval_requests WHERE request_id = $1";
        self.scalar(realm, sql, request_id).await
    }

    async fn recover_with_approval(
        &self,
        realm: &str,
        operator: Uuid,
        target: Uuid,
        request_id: Uuid,
    ) -> (StatusCode, Value) {
        self.post(
            &format!("/realms/{realm}/recovery/complete"),
            Some((realm, operator)),
            json!({ "sub": target, "approval_request_id": request_id }),
        )
        .await
    }

    /// Asserts that the approved recovery of `target` is refused as not approved, and that
    /// the refusal leaves the request as it was.
    async fn assert_not_approved(
        &self,
        operator: Uuid,
        target: Uuid,
        request_id: Uuid,
        case: &str,
    ) {
        let before = self.approval_status(ADMIN, request_id).await;
        let (http, body) = self
            .recover_with_approval(ADMIN, operator, target, request_id)
            .await;
        assert_eq!(http, StatusCode::FORBIDDEN, "{case}: {body}");
        assert_eq!(body["error"], "admin_recovery_not_approved", "{case}");
        assert_eq!(
            self.approval_status(ADMIN, request_id).await,
            before,
            "{case}"
        );
    }
}

/// `status, deleted, session_version, live families, families revoked for the reason asked
/// about, passkeys, recovery codes`.
type SubjectState = (String, bool, i64, i64, i64, i64, i64);

/// A software authenticator: a discoverable ES256 credential that answers WebAuthn challenges
/// the way a browser would, with the flags and signature counter the test asks for.
struct SoftPasskey {
    key: EcdsaKeyPair,
    credential_id: [u8; 32],
    /// `user.id` of the first registration it answered, which it reports when signing in.
    user_handle: OnceLock<Value>,
}

impl SoftPasskey {
    fn new() -> Self {
        let mut credential_id = [0_u8; 32];
        credential_id[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        credential_id[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        Self {
            key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap(),
            credential_id,
            user_handle: OnceLock::new(),
        }
    }

    /// An authenticator that claims to hold a credential of `sub` without having enrolled.
    fn claiming(sub: Uuid) -> Self {
        let passkey = Self::new();
        let handle = json!(URL_SAFE_NO_PAD.encode(sub.as_bytes()));
        passkey.user_handle.set(handle).unwrap();
        passkey
    }

    /// An authenticator with another key that presents this one's credential id and user.
    fn forgery(&self) -> Self {
        Self {
            credential_id: self.credential_id,
            user_handle: self.user_handle.clone(),
            ..Self::new()
        }
    }

    fn id(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.credential_id)
    }

    fn client_data(kind: &str, options: &Value) -> Vec<u8> {
        json!({
            "type": kind,
            "challenge": options["challenge"],
            "origin": ORIGIN,
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes()
    }

    fn authenticator_data(flags: u8, counter: u32) -> Vec<u8> {
        let mut data = sha256(RP_ID.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&counter.to_be_bytes());
        data
    }

    /// The `RegisterPublicKeyCredential` for creation `options`, with "none" attestation.
    fn attestation(&self, options: &Value, flags: u8) -> Value {
        let _ = self.user_handle.set(options["user"]["id"].clone());
        let public_key = self.key.public_key().as_ref(); // 0x04 || x || y
        let mut cose_key = vec![0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        cose_key.extend_from_slice(&public_key[1..33]);
        cose_key.extend_from_slice(&[0x22, 0x58, 0x20]);
        cose_key.extend_from_slice(&public_key[33..65]);

        let mut auth_data = Self::authenticator_data(flags | ATTESTED_CREDENTIAL_DATA, 0);
        auth_data.extend_from_slice(&[0_u8; 16]); // AAGUID
        auth_data.extend_from_slice(&32_u16.to_be_bytes());
        auth_data.extend_from_slice(&self.credential_id);
        auth_data.extend_from_slice(&cose_key);

        // CBOR {"fmt": "none", "attStmt": {}, "authData": bytes}
        let mut attestation_object = vec![0xA3, 0x63];
        attestation_object.extend_from_slice(b"fmt");
        attestation_object.push(0x64);
        attestation_object.extend_from_slice(b"none");
        attestation_object.push(0x67);
        attestation_object.extend_from_slice(b"attStmt");
        attestation_object.push(0xA0);
        attestation_object.push(0x68);
        attestation_object.extend_from_slice(b"authData");
        attestation_object.extend_from_slice(&[0x58, u8::try_from(auth_data.len()).unwrap()]);
        attestation_object.extend_from_slice(&auth_data);

        json!({
            "id": self.id(),
            "rawId": self.id(),
            "type": "public-key",
            "response": {
                "attestationObject": URL_SAFE_NO_PAD.encode(attestation_object),
                "clientDataJSON":
                    URL_SAFE_NO_PAD.encode(Self::client_data("webauthn.create", options)),
                "transports": ["internal", "hybrid"],
            },
            "extensions": {},
        })
    }

    /// The `PublicKeyCredential` for request `options`.
    fn assertion(&self, options: &Value, flags: u8, counter: u32) -> Value {
        let client_data = Self::client_data("webauthn.get", options);
        let auth_data = Self::authenticator_data(flags, counter);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&sha256(&client_data));
        let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();

        json!({
            "id": self.id(),
            "rawId": self.id(),
            "type": "public-key",
            "response": {
                "authenticatorData": URL_SAFE_NO_PAD.encode(auth_data),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "signature": URL_SAFE_NO_PAD.encode(signature.as_ref()),
                "userHandle": self.user_handle.get(),
            },
            "extensions": {},
        })
    }
}

#[test]
fn live_tests_are_not_skipped_in_ci() {
    if std::env::var_os("CI").is_some() {
        assert!(
            cfg!(live_pg) && std::env::var_os("DATABASE_URL").is_some(),
            "CI must run the live PostgreSQL tests: DATABASE_URL was not set at build and run time"
        );
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn passkey_registers_and_signs_in_with_user_verification() {
    let h = harness().await;
    for realm in [ADMIN, ECOSYSTEM] {
        let sub = h.seed_subject(realm).await;
        let passkey = SoftPasskey::new();

        let (status, registered) = h.register(realm, sub, &passkey, UV).await;
        assert_eq!(status, StatusCode::CREATED, "{registered}");
        assert_eq!(registered["credential_id"], passkey.id());
        let (uv_verified, label): (bool, String) = {
            let mut tx = begin_realm_tx(&h.app, realm).await.unwrap();
            sqlx::query_as(
                "SELECT uv_verified, device_label FROM webauthn_credentials \
                 WHERE sub = $1 AND credential_id = $2",
            )
            .bind(sub)
            .bind(passkey.credential_id.as_slice())
            .fetch_one(&mut *tx)
            .await
            .unwrap()
        };
        assert!(uv_verified);
        assert_eq!(label, "test key");

        let before = OffsetDateTime::now_utc().unix_timestamp();
        let (status, outcome) = h.login(realm, sub, &passkey, UV).await;
        assert_eq!(status, StatusCode::OK, "{outcome}");
        assert_eq!(outcome["sub"], json!(sub));
        assert_eq!(outcome["amr"], json!(["hwk", "uv"]));
        assert_eq!(outcome["acr"], "phr");
        assert!(outcome["auth_time"].as_i64().unwrap() >= before);
        let used: bool = h
            .scalar(
                realm,
                "SELECT last_used_at IS NOT NULL FROM webauthn_credentials WHERE sub = $1",
                sub,
            )
            .await;
        assert!(used);
        assert_eq!(
            h.audit_count(realm, sub, "passkey.register", "allow").await,
            1
        );
        assert_eq!(
            h.audit_count(realm, sub, "passkey.authenticate", "allow")
                .await,
            1
        );

        // The same authenticator cannot be registered twice, for this or another subject.
        let (status, body) = h.register(realm, sub, &passkey, UV).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let other = h.seed_subject(realm).await;
        let (status, body) = h.register(realm, other, &passkey, UV).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_response_without_user_verification_is_rejected() {
    let h = harness().await;
    for realm in [ADMIN, ECOSYSTEM] {
        let sub = h.seed_subject(realm).await;

        // Registration with user presence only.
        let presence_only = SoftPasskey::new();
        let (status, body) = h.register(realm, sub, &presence_only, USER_PRESENT).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"], "user_verification_required");
        let stored: i64 = h
            .scalar(
                realm,
                "SELECT count(*) FROM webauthn_credentials WHERE sub = $1",
                sub,
            )
            .await;
        assert_eq!(stored, 0);

        // Sign-in with user presence only, on a credential registered with verification.
        let passkey = h.registered(realm, sub).await;
        let (status, body) = h.login(realm, sub, &passkey, USER_PRESENT).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"], "user_verification_required");
        assert_eq!(
            h.audit_count(realm, sub, "passkey.authenticate", "deny")
                .await,
            1
        );

        // Another key's signature does not pass either.
        let forged = passkey.forgery();
        let (status, body) = h.login(realm, sub, &forged, UV).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"], "authentication_failed");
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_challenge_is_single_use_and_bound_to_its_realm_and_subject() {
    let h = harness().await;
    let sub = h.seed_subject(ECOSYSTEM).await;
    let passkey = h.registered(ECOSYSTEM, sub).await;

    // A sign-in challenge is answered once: replaying the valid response fails.
    let started = h.login_start(ECOSYSTEM, sub).await;
    let (status, _) = h.login_finish(ECOSYSTEM, &started, &passkey, UV, 0).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = h.login_finish(ECOSYSTEM, &started, &passkey, UV, 0).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_challenge");

    // A failed attempt burns the challenge too.
    let started = h.login_start(ECOSYSTEM, sub).await;
    let (status, _) = h
        .login_finish(ECOSYSTEM, &started, &passkey, USER_PRESENT, 0)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = h.login_finish(ECOSYSTEM, &started, &passkey, UV, 0).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A challenge started in one realm cannot be finished in another.
    let started = h.login_start(ECOSYSTEM, sub).await;
    let (status, _) = h.login_finish(ADMIN, &started, &passkey, UV, 0).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A registration challenge cannot be finished by another subject.
    let intruder = h.seed_subject(ECOSYSTEM).await;
    let finish = format!("/realms/{ECOSYSTEM}/webauthn/register/finish");
    let (_, started) = h.register_start(ECOSYSTEM, sub).await;
    let answer = |started: &Value, label: &str| {
        json!({
            "challenge_id": started["challenge_id"],
            "credential": SoftPasskey::new().attestation(&started["options"]["publicKey"], UV),
            "device_label": label,
        })
    };
    let (status, body) = h
        .post(
            &finish,
            Some((ECOSYSTEM, intruder)),
            answer(&started, "mine now"),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_challenge");

    // A request refused for its label has spent its challenge: the corrected retry fails.
    let (_, started) = h.register_start(ECOSYSTEM, sub).await;
    let (status, body) = h
        .post(
            &finish,
            Some((ECOSYSTEM, sub)),
            answer(&started, &"x".repeat(65)),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_request");
    let (status, body) = h
        .post(
            &finish,
            Some((ECOSYSTEM, sub)),
            answer(&started, "second key"),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_challenge");
    let stored: i64 = h
        .scalar(
            ECOSYSTEM,
            "SELECT count(*) FROM webauthn_credentials WHERE sub = $1",
            sub,
        )
        .await;
    assert_eq!(stored, 1, "only the first passkey exists");
}

/// The structure of a JSON value: keys and types, and the length of every string, but no
/// content. Two responses an outsider cannot tell apart have the same shape.
fn shape(value: &Value) -> Value {
    match value {
        Value::Object(map) => map.iter().map(|(k, v)| (k.clone(), shape(v))).collect(),
        Value::Array(items) => items.iter().map(shape).collect(),
        Value::String(text) => json!(format!("string of {}", text.len())),
        Value::Number(_) => json!("number"),
        other => other.clone(),
    }
}

/// A started sign-in without the two values that are random in every answer.
fn without_nonces(mut started: Value) -> Value {
    started["challenge_id"] = Value::Null;
    started["options"]["publicKey"]["challenge"] = Value::Null;
    started
}

// Starting a sign-in must not tell whether an account exists, is active or has passkeys.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn starting_a_sign_in_does_not_reveal_accounts() {
    let h = harness().await;
    let none = h.seed_subject(ECOSYSTEM).await;
    let one = h.seed_subject(ECOSYSTEM).await;
    let passkey = h.registered(ECOSYSTEM, one).await;
    let two = h.seed_subject(ECOSYSTEM).await;
    let mut ids = vec![passkey.id()];
    for _ in 0..2 {
        ids.push(h.registered(ECOSYSTEM, two).await.id());
    }
    let suspended = h.seed_subject(ECOSYSTEM).await;
    let suspended_passkey = h.registered(ECOSYSTEM, suspended).await;
    ids.push(suspended_passkey.id());
    let suspend = "UPDATE subjects SET status = 'suspended' WHERE sub = $1";
    assert_eq!(h.execute(ECOSYSTEM, suspend, suspended).await, 1);
    let unknown = Uuid::now_v7();

    // Whoever the client names, the answer differs only in its two random values: no
    // credential is listed, so there is no count or id length to tell accounts apart by.
    let reference = h.login_start(ECOSYSTEM, none).await;
    assert_eq!(
        reference["options"]["publicKey"]["allowCredentials"],
        json!([])
    );
    for who in [none, one, two, suspended, unknown] {
        let started = h.login_start(ECOSYSTEM, who).await;
        assert_eq!(shape(&started), shape(&reference), "{who}");
        assert_ne!(started["challenge_id"], reference["challenge_id"]);
        let text = started.to_string();
        assert!(!ids.iter().any(|id| text.contains(id)), "{who}");
        assert_eq!(
            without_nonces(started),
            without_nonces(reference.clone()),
            "{who}"
        );
    }
    // The same goes for a request with no body at all.
    let path = format!("/realms/{ECOSYSTEM}/webauthn/login/start");
    let (status, bare) = h.post(&path, None, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(without_nonces(bare), without_nonces(reference));

    // Finishing fails the same way whatever is wrong: a forged signature for a real
    // credential, a credential nobody enrolled, a real one of a suspended subject, or a
    // response that names no user.
    let anonymous = SoftPasskey::new();
    let attempts = [
        passkey.forgery(),
        SoftPasskey::claiming(unknown),
        SoftPasskey::claiming(none),
        suspended_passkey,
        anonymous,
    ];
    for attempt in &attempts {
        let started = h.login_start(ECOSYSTEM, one).await;
        let (status, body) = h.login_finish(ECOSYSTEM, &started, attempt, UV, 0).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body, json!({ "error": "authentication_failed" }));
        // The challenge is spent like any other.
        let (status, _) = h.login_finish(ECOSYSTEM, &started, &passkey, UV, 0).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    // Only the attempt on a stored credential of an active subject is audited: probing
    // leaves nothing to fill the log with.
    for (sub, denied) in [(one, 1), (none, 0), (suspended, 0), (unknown, 0)] {
        let count = h.audit_count(ECOSYSTEM, sub, "passkey.authenticate", "deny");
        assert_eq!(count.await, denied, "{sub}");
    }
    let (status, _) = h.login(ECOSYSTEM, one, &passkey, UV).await;
    assert_eq!(status, StatusCode::OK);
}

async fn counter_denials(h: &Harness, sub: Uuid) -> i64 {
    h.scalar(
        ECOSYSTEM,
        "SELECT count(*) FROM audit_events WHERE subject_sub = $1 AND outcome = 'deny' \
           AND event_type = 'passkey.authenticate' \
           AND metadata->>'reason' = 'sign_counter_not_advanced'",
        sub,
    )
    .await
}

async fn hold_subject(h: &Harness, sub: Uuid) -> RealmTx {
    let mut holder = begin_realm_tx(&h.app, ECOSYSTEM).await.unwrap();
    sqlx::query("SELECT 1 FROM subjects WHERE sub = $1 FOR UPDATE")
        .bind(sub)
        .execute(&mut *holder)
        .await
        .unwrap();
    holder
}

// A second request for the same row may be queued behind the first waiter.
async fn wait_for_waiters(holder: &mut PgConnection, count: i64) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "WITH RECURSIVE blocked(pid) AS ( \
                     SELECT pg_backend_pid() UNION \
                     SELECT l.pid FROM pg_locks l JOIN blocked b ON b.pid = ANY(pg_blocking_pids(l.pid)) \
                     WHERE NOT l.granted \
                 ) SELECT count(*) - 1 FROM blocked",
            )
            .fetch_one(&mut *holder)
            .await
            .unwrap();
            if waiting >= count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the request must reach the locked row");
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_key_replaced_while_sign_in_waits_cannot_authenticate() {
    let h = harness().await;
    let sub = h.seed_subject(ECOSYSTEM).await;
    let old = h.registered(ECOSYSTEM, sub).await;
    let mut replacement = h.registered(ECOSYSTEM, sub).await;
    let started = h.login_start(ECOSYSTEM, sub).await;

    // The old key is visible to the unlocked read. Swap just the COSE key under the
    // same credential id and counter before the waiting SELECT FOR UPDATE returns.
    let mut holder = hold_subject(&h, sub).await;
    let replace = async {
        wait_for_waiters(&mut holder, 1).await;
        let changed = sqlx::query(
            "UPDATE webauthn_credentials AS old \
             SET passkey_json = jsonb_set(old.passkey_json, '{cred,cred}', new.passkey_json #> '{cred,cred}') \
             FROM webauthn_credentials AS new WHERE old.credential_id = $1 AND new.credential_id = $2",
        )
        .bind(old.credential_id.as_slice())
        .bind(replacement.credential_id.as_slice())
        .execute(&mut *holder)
        .await
        .unwrap();
        assert_eq!(changed.rows_affected(), 1);
        holder.commit().await.unwrap();
    };
    let ((status, body), ()) =
        tokio::join!(h.login_finish(ECOSYSTEM, &started, &old, UV, 0), replace);
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "authentication_failed");
    assert_eq!(
        h.audit_count(ECOSYSTEM, sub, "passkey.authenticate", "deny")
            .await,
        1
    );
    assert_eq!(
        h.audit_count(ECOSYSTEM, sub, "passkey.authenticate", "allow")
            .await,
        0
    );
    let used: bool = h
        .scalar(
            ECOSYSTEM,
            "SELECT bool_or(last_used_at IS NOT NULL) FROM webauthn_credentials WHERE sub = $1",
            sub,
        )
        .await;
    assert!(!used);
    replacement.credential_id = old.credential_id;
    assert_eq!(
        h.login(ECOSYSTEM, sub, &replacement, UV).await.0,
        StatusCode::OK
    );
}

// A signature counter that does not advance past the stored one is a replay or a clone.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_signature_counter_must_advance_past_the_stored_one() {
    let h = harness().await;
    let sub = h.seed_subject(ECOSYSTEM).await;
    let passkey = h.registered(ECOSYSTEM, sub).await;
    let login = async |counter: u32| {
        let started = h.login_start(ECOSYSTEM, sub).await;
        h.login_finish(ECOSYSTEM, &started, &passkey, UV, counter)
            .await
            .0
    };

    assert_eq!(login(5).await, StatusCode::OK);
    for stale in [5, 4, 1, 0] {
        assert_eq!(login(stale).await, StatusCode::UNAUTHORIZED, "{stale}");
    }
    assert_eq!(login(6).await, StatusCode::OK);
    assert_eq!(
        counter_denials(&h, sub).await,
        0,
        "one at a time, the library refuses against the passkey just read"
    );

    // Two answers with the same counter, both verified against the stored 6 before either
    // is recorded: they are held at the subject lock until both have got that far. Only the
    // comparison with the locked row can refuse the second.
    let first = h.login_start(ECOSYSTEM, sub).await;
    let second = h.login_start(ECOSYSTEM, sub).await;
    let mut holder = hold_subject(&h, sub).await;
    let release = async {
        wait_for_waiters(&mut holder, 2).await;
        holder.commit().await.unwrap();
    };
    let (a, b, ()) = tokio::join!(
        h.login_finish(ECOSYSTEM, &first, &passkey, UV, 7),
        h.login_finish(ECOSYSTEM, &second, &passkey, UV, 7),
        release,
    );
    let mut statuses = [a.0, b.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::UNAUTHORIZED]);
    assert_eq!(counter_denials(&h, sub).await, 1);
    for body in [a.1, b.1] {
        assert!(body["error"] == "authentication_failed" || body["sub"] == json!(sub));
    }

    assert_eq!(login(7).await, StatusCode::UNAUTHORIZED);
    assert_eq!(login(8).await, StatusCode::OK);
}

// SEC-12: a recovery code works once, and only its hash is stored.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_recovery_code_cannot_be_reused() {
    let h = harness().await;
    let sub = h.seed_subject(ECOSYSTEM).await;
    let bystander = h.seed_subject(ECOSYSTEM).await;
    let codes = h.issue_codes(ECOSYSTEM, sub).await;
    let bystander_codes = h.issue_codes(ECOSYSTEM, bystander).await;

    let hashes: Vec<Vec<u8>> = {
        let mut tx = begin_realm_tx(&h.app, ECOSYSTEM).await.unwrap();
        sqlx::query_scalar("SELECT code_hash FROM recovery_codes WHERE sub = $1")
            .bind(sub)
            .fetch_all(&mut *tx)
            .await
            .unwrap()
    };
    assert_eq!(hashes.len(), RECOVERY_CODE_COUNT);
    for code in &codes {
        let digest = sha256(code.replace('-', "").as_bytes()).to_vec();
        assert!(
            hashes.contains(&digest),
            "the SHA-256 of each code is stored"
        );
        assert!(!hashes.iter().any(|hash| hash == code.as_bytes()));
    }

    // A wrong code, and another subject's valid code.
    for wrong in ["00000-00000-00000-00000", bystander_codes[0].as_str()] {
        let (status, body) = h.recover_with_code(ECOSYSTEM, sub, wrong).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"], "invalid_recovery_code");
    }

    let (status, receipt) = h.recover_with_code(ECOSYSTEM, sub, &codes[0]).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["kind"], "account_recovery");

    // Second use: refused, however it is typed.
    for replay in [codes[0].clone(), codes[0].replace('-', "").to_uppercase()] {
        let (status, body) = h.recover_with_code(ECOSYSTEM, sub, &replay).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"], "invalid_recovery_code");
    }
    let cooldowns: i64 = h
        .scalar(
            ECOSYSTEM,
            "SELECT count(*) FROM recovery_cooldowns WHERE sub = $1",
            sub,
        )
        .await;
    assert_eq!(cooldowns, 1, "a refused attempt sets no cooldown");
    assert_eq!(
        h.audit_count(ECOSYSTEM, sub, "recovery.complete", "allow")
            .await,
        1
    );
    assert_eq!(
        h.audit_count(ECOSYSTEM, sub, "recovery.complete", "deny")
            .await,
        4
    );

    // Another unused code of the same subject still works, once.
    let (status, _) = h.recover_with_code(ECOSYSTEM, sub, &codes[1]).await;
    assert_eq!(status, StatusCode::OK);
    // An unknown subject and a suspended one are refused the same way.
    let (status, _) = h
        .recover_with_code(ECOSYSTEM, Uuid::now_v7(), &codes[2])
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let suspend = "UPDATE subjects SET status = 'suspended' WHERE sub = $1";
    assert_eq!(h.execute(ECOSYSTEM, suspend, bystander).await, 1);
    let (status, _) = h
        .recover_with_code(ECOSYSTEM, bystander, &bystander_codes[0])
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// Gives `owner` two live refresh-token families of a new client.
async fn seed_sessions(h: &Harness, realm: &str, owner: Uuid) {
    let client_id = format!("client-{}", Uuid::now_v7().simple());
    let mut tx = begin_realm_tx(&h.app, realm).await.unwrap();
    sqlx::query(
        "INSERT INTO clients \
             (client_id, realm_id, tier, audience, redirect_uris, allowed_scopes, auth_methods, \
              config_sha256) \
         VALUES ($1, $2, 'first_party', 'api:' || $1, ARRAY['https://app.example.com/callback'], \
                 ARRAY['openid'], ARRAY['passkey'], repeat('0', 64))",
    )
    .bind(&client_id)
    .bind(realm)
    .execute(&mut *tx)
    .await
    .unwrap();
    for _ in 0..2 {
        sqlx::query(
            "INSERT INTO refresh_token_families \
                 (family_id, realm_id, sub, client_id, current_token_hash, expires_at) \
             VALUES ($1, $2, $3, $4, $5, now() + INTERVAL '30 days')",
        )
        .bind(Uuid::now_v7())
        .bind(realm)
        .bind(owner)
        .bind(&client_id)
        .bind(sha256(Uuid::new_v4().as_bytes()).as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
}

/// The metadata of the subject's security-alert audit events.
async fn security_alerts(h: &Harness, realm: &str, sub: Uuid) -> Vec<Value> {
    let mut tx = begin_realm_tx(&h.app, realm).await.unwrap();
    sqlx::query_scalar(
        "SELECT metadata FROM audit_events \
         WHERE subject_sub = $1 AND event_type = 'recovery.security_alert_emitted' \
           AND outcome = 'allow' ORDER BY event_id",
    )
    .bind(sub)
    .fetch_all(&mut *tx)
    .await
    .unwrap()
}

// SEC-12: whoever held the account before the recovery is signed out and loses its passkeys.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_recovery_ends_sessions_and_removes_passkeys() {
    let h = harness().await;
    let codes_left = i64::try_from(RECOVERY_CODE_COUNT).unwrap();
    let mut accounts = Vec::new();
    for _ in 0..2 {
        let sub = h.seed_subject(ECOSYSTEM).await;
        seed_sessions(&h, ECOSYSTEM, sub).await;
        let passkey = h.registered(ECOSYSTEM, sub).await;
        h.registered(ECOSYSTEM, sub).await;
        accounts.push((sub, passkey, h.issue_codes(ECOSYSTEM, sub).await));
    }
    let (sub, passkey, codes) = &accounts[0];
    let (bystander, bystander_passkey, _) = &accounts[1];
    let reason = "account_recovery";
    let untouched: SubjectState = ("active".into(), false, 1, 2, 0, 2, codes_left);
    assert_eq!(h.subject_state(ECOSYSTEM, *sub, reason).await, untouched);

    // A refused attempt changes nothing.
    let (status, _) = h
        .recover_with_code(ECOSYSTEM, *sub, "00000-00000-00000-00000")
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(h.subject_state(ECOSYSTEM, *sub, reason).await, untouched);
    assert_eq!(
        security_alerts(&h, ECOSYSTEM, *sub).await,
        Vec::<Value>::new()
    );

    let (status, receipt) = h.recover_with_code(ECOSYSTEM, *sub, &codes[0]).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    let recovered: SubjectState = ("active".into(), false, 2, 0, 2, 0, codes_left);
    assert_eq!(h.subject_state(ECOSYSTEM, *sub, reason).await, recovered);
    assert_eq!(
        h.subject_state(ECOSYSTEM, *bystander, reason).await,
        untouched,
        "only the recovered subject is affected"
    );

    // The alert for the notifier: counts and times, no code and no personal data.
    let alerts = security_alerts(&h, ECOSYSTEM, *sub).await;
    assert_eq!(
        alerts,
        vec![json!({
            "kind": "account_recovery",
            "channels": ["device", "email"],
            "refresh_families_revoked": 2,
            "passkeys_removed": 2,
            "locked_until": receipt["locked_until"],
        })]
    );
    let text = alerts[0].to_string();
    assert!(!text.contains(&codes[0]) && !text.contains(&codes[0].replace('-', "")));

    // The old passkey no longer signs in; the bystander's still does.
    let (status, body) = h.login(ECOSYSTEM, *sub, passkey, UV).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let (status, _) = h.login(ECOSYSTEM, *bystander, bystander_passkey, UV).await;
    assert_eq!(status, StatusCode::OK);
}

/// A subject with a passkey that has just recovered its account with a recovery code.
/// Returns the subject, the passkey the recovery removed and the reported `locked_until`.
async fn recovered_subject(h: &Harness) -> (Uuid, SoftPasskey, i64) {
    let sub = h.seed_subject(ECOSYSTEM).await;
    let passkey = h.registered(ECOSYSTEM, sub).await;
    let codes = h.issue_codes(ECOSYSTEM, sub).await;
    // Nothing is locked before the recovery.
    h.cooldown
        .assert_not_in_cooldown(ECOSYSTEM, sub, "payout:execute")
        .await
        .unwrap();
    let (status, receipt) = h.recover_with_code(ECOSYSTEM, sub, &codes[0]).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    (sub, passkey, receipt["locked_until"].as_i64().unwrap())
}

fn credential_path(passkey: &SoftPasskey) -> String {
    format!("/realms/{ECOSYSTEM}/webauthn/credentials/{}", passkey.id())
}

fn assert_cooldown(status: StatusCode, body: &Value, what: &str) {
    assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
    assert_eq!(body["error"], "recovery_cooldown", "{what}");
}

// SEC-12: after a recovery, payout, passkey deletion and the like are refused with 403.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn the_recovery_cooldown_blocks_high_risk_actions() {
    let h = harness().await;
    let (sub, _, locked_until) = recovered_subject(&h).await;
    let signed_in = Some((ECOSYSTEM, sub));

    let (reason, hours): (String, f64) = {
        let mut tx = begin_realm_tx(&h.app, ECOSYSTEM).await.unwrap();
        sqlx::query_as(
            "SELECT reason, extract(epoch FROM locked_until - created_at)::float8 / 3600 \
             FROM recovery_cooldowns WHERE sub = $1",
        )
        .bind(sub)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
    };
    assert_eq!(reason, "account_recovery");
    assert!((24.0..=72.0).contains(&hours), "{hours}");
    let now = OffsetDateTime::now_utc().unix_timestamp();
    assert!((now + 23 * 3600..=now + 72 * 3600).contains(&locked_until));

    // Payout and key change, as the policy decision point would ask.
    for action in ["payout:execute", "key:rotate"] {
        let refused = h
            .cooldown
            .assert_not_in_cooldown(ECOSYSTEM, sub, action)
            .await;
        let Err(err @ Error::InCooldown { .. }) = refused else {
            panic!("{action} must be refused: {refused:?}");
        };
        assert_eq!(err.status_and_code().0, StatusCode::FORBIDDEN);
    }

    // The one re-enrolment the recovery calls for is allowed; a further passkey is not.
    let replacement = h.registered(ECOSYSTEM, sub).await;
    let (status, body) = h.register_start(ECOSYSTEM, sub).await;
    assert_cooldown(status, &body, "second passkey");
    assert_eq!(body["locked_until"], locked_until);
    // Passkey deletion, new recovery codes and account deletion.
    let path = credential_path(&replacement);
    let (status, body) = h.call(Method::DELETE, &path, signed_in, Value::Null).await;
    assert_cooldown(status, &body, "passkey deletion");
    for path in ["recovery/codes", "subjects/me/erase"] {
        let path = format!("/realms/{ECOSYSTEM}/{path}");
        let (status, body) = h.post(&path, signed_in, Value::Null).await;
        assert_cooldown(status, &body, &path);
    }

    let codes = i64::try_from(RECOVERY_CODE_COUNT).unwrap();
    assert_eq!(
        h.subject_state(ECOSYSTEM, sub, "account_recovery").await,
        ("active".into(), false, 2, 0, 0, 1, codes),
        "nothing was changed by the refused actions"
    );
    assert_eq!(
        h.audit_count(ECOSYSTEM, sub, "recovery.cooldown_block", "deny")
            .await,
        6
    );
    // The replacement signs in.
    let (status, _) = h.login(ECOSYSTEM, sub, &replacement, UV).await;
    assert_eq!(status, StatusCode::OK);
}

// A second passkey cannot slip in through a ceremony started before the first one finished.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn only_one_passkey_can_be_enrolled_during_the_cooldown() {
    let h = harness().await;
    let (sub, _, _) = recovered_subject(&h).await;
    let finish = format!("/realms/{ECOSYSTEM}/webauthn/register/finish");
    let mut answers = Vec::new();
    for _ in 0..3 {
        // All three start while the subject has no passkey, so starting is allowed.
        let (status, started) = h.register_start(ECOSYSTEM, sub).await;
        assert_eq!(status, StatusCode::OK, "{started}");
        answers.push(json!({
            "challenge_id": started["challenge_id"],
            "credential": SoftPasskey::new().attestation(&started["options"]["publicKey"], UV),
        }));
    }
    let signed_in = Some((ECOSYSTEM, sub));
    let (a, b, c) = tokio::join!(
        h.post(&finish, signed_in, answers[0].clone()),
        h.post(&finish, signed_in, answers[1].clone()),
        h.post(&finish, signed_in, answers[2].clone()),
    );
    let mut statuses = [a.0, b.0, c.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [
            StatusCode::CREATED,
            StatusCode::FORBIDDEN,
            StatusCode::FORBIDDEN
        ]
    );
    let stored: i64 = h
        .scalar(
            ECOSYSTEM,
            "SELECT count(*) FROM webauthn_credentials WHERE sub = $1",
            sub,
        )
        .await;
    assert_eq!(stored, 1);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn the_recovery_cooldown_is_scoped_and_ends() {
    let h = harness().await;
    let (sub, _, _) = recovered_subject(&h).await;
    let replacement = h.registered(ECOSYSTEM, sub).await;
    let bystander = h.seed_subject(ECOSYSTEM).await;
    let bystander_passkey = h.registered(ECOSYSTEM, bystander).await;
    let signed_in = Some((ECOSYSTEM, sub));

    // Nobody else is locked, and the guard does not vouch for a subject it cannot see.
    h.cooldown
        .assert_not_in_cooldown(ECOSYSTEM, bystander, "payout:execute")
        .await
        .unwrap();
    h.registered(ECOSYSTEM, bystander).await;
    for (realm, who) in [(ADMIN, sub), (ECOSYSTEM, Uuid::now_v7())] {
        let unknown = h
            .cooldown
            .assert_not_in_cooldown(realm, who, "payout:execute")
            .await;
        assert!(
            matches!(unknown, Err(Error::SubjectNotFound)),
            "{unknown:?}"
        );
    }

    // Once the cooldown has passed, what was refused goes through.
    let expired = h
        .execute(
            ECOSYSTEM,
            "UPDATE recovery_cooldowns \
             SET created_at = now() - INTERVAL '3 days', locked_until = now() - INTERVAL '1 second' \
             WHERE sub = $1",
            sub,
        )
        .await;
    assert_eq!(expired, 1);
    h.cooldown
        .assert_not_in_cooldown(ECOSYSTEM, sub, "payout:execute")
        .await
        .unwrap();
    h.registered(ECOSYSTEM, sub).await;
    let credential = credential_path(&replacement);
    let (status, body) = h
        .call(Method::DELETE, &credential, signed_in, Value::Null)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, _) = h
        .call(Method::DELETE, &credential, signed_in, Value::Null)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Somebody else's passkey is not theirs to delete.
    let path = credential_path(&bystander_passkey);
    let (status, _) = h.call(Method::DELETE, &path, signed_in, Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    h.issue_codes(ECOSYSTEM, sub).await;
}

// A cooldown check inside a transaction holds until that transaction ends: a recovery that
// arrives meanwhile waits, so the guarded change and the recovery never interleave.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_cooldown_check_in_a_transaction_holds_off_a_recovery() {
    let h = harness().await;
    let sub = h.seed_subject(ECOSYSTEM).await;
    let codes = h.issue_codes(ECOSYSTEM, sub).await;

    // The caller's transaction: check, then (not shown) pay out, then commit.
    let mut payout = begin_realm_tx(&h.app, ECOSYSTEM).await.unwrap();
    CooldownGuard::assert_not_in_cooldown_tx(&mut payout, sub, "payout:execute")
        .await
        .unwrap();

    let recovery = h.recovery.clone();
    let code = codes[0].clone();
    let recovering =
        tokio::spawn(async move { recovery.complete_self_recovery(ECOSYSTEM, sub, &code).await });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        !recovering.is_finished(),
        "the recovery waits for the subject lock"
    );
    let cooldowns: i64 =
        sqlx::query_scalar("SELECT count(*) FROM recovery_cooldowns WHERE sub = $1")
            .bind(sub)
            .fetch_one(&mut *payout)
            .await
            .unwrap();
    assert_eq!(cooldowns, 0);
    payout.commit().await.unwrap();

    recovering
        .await
        .unwrap()
        .expect("the recovery completes after the payout committed");
    // From here on the same check refuses. Inside a transaction it only refuses: the caller
    // ends its transaction and then has the refusal recorded.
    let mut later = begin_realm_tx(&h.app, ECOSYSTEM).await.unwrap();
    let refusal = CooldownGuard::assert_not_in_cooldown_tx(&mut later, sub, "payout:execute")
        .await
        .expect_err("the subject is in its cooldown");
    assert!(matches!(refusal, Error::InCooldown { .. }), "{refusal:?}");
    later.rollback().await.unwrap();
    let blocks = || h.audit_count(ECOSYSTEM, sub, "recovery.cooldown_block", "deny");
    assert_eq!(blocks().await, 0);
    h.cooldown
        .record_block(ECOSYSTEM, sub, &refusal)
        .await
        .unwrap();
    assert_eq!(blocks().await, 1);
    // Another kind of error is not a cooldown block.
    h.cooldown
        .record_block(ECOSYSTEM, sub, &Error::SubjectNotFound)
        .await
        .unwrap();
    assert_eq!(blocks().await, 1);
}

/// What `request` answers, which it must do within five seconds.
async fn promptly<T>(request: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), request)
        .await
        .expect("the request must not wait for a connection it holds itself")
}

// A refusal for the cooldown is audited after the refused transaction gave its connection
// back: with a pool of one connection there is no second one to wait for.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_cooldown_refusal_works_with_a_single_connection() {
    let h = harness_with(1).await;
    let (sub, _, locked_until) = recovered_subject(&h).await;
    let replacement = h.registered(ECOSYSTEM, sub).await;
    let signed_in = Some((ECOSYSTEM, sub));
    let blocks = || h.audit_count(ECOSYSTEM, sub, "recovery.cooldown_block", "deny");
    assert_eq!(blocks().await, 0);

    let (status, body) = promptly(h.register_start(ECOSYSTEM, sub)).await;
    assert_cooldown(status, &body, "second passkey");
    assert_eq!(body["locked_until"], locked_until);
    let path = credential_path(&replacement);
    let (status, body) = promptly(h.call(Method::DELETE, &path, signed_in, Value::Null)).await;
    assert_cooldown(status, &body, "passkey deletion");
    for path in ["recovery/codes", "subjects/me/erase"] {
        let path = format!("/realms/{ECOSYSTEM}/{path}");
        let (status, body) = promptly(h.post(&path, signed_in, Value::Null)).await;
        assert_cooldown(status, &body, &path);
    }
    let direct = promptly(
        h.cooldown
            .assert_not_in_cooldown(ECOSYSTEM, sub, "key:rotate"),
    )
    .await;
    assert!(
        matches!(direct, Err(Error::InCooldown { .. })),
        "{direct:?}"
    );
    assert_eq!(blocks().await, 5, "every refusal was recorded");

    // The pool is whole afterwards: what is allowed still goes through.
    let (status, _) = promptly(h.login(ECOSYSTEM, sub, &replacement, UV)).await;
    assert_eq!(status, StatusCode::OK);
}

/// The subject's `session_version` and number of passkeys.
async fn version_and_passkeys(h: &Harness, sub: Uuid) -> (i64, i64) {
    let state = h.subject_state(ECOSYSTEM, sub, "x").await;
    (state.2, state.5)
}

fn assert_token_refused(status: StatusCode, body: &Value, what: &str) {
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{what}: {body}");
    assert_eq!(body["error"], "invalid_re_enrollment_token", "{what}");
}

// A v1 token from the test issuer near the end of its ten-minute lifetime.
fn expiring_token(sub: Uuid, version: i64, expiry: i64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, &sha256(TEST_KEY_SEED));
    let mut token = [version.to_be_bytes(), expiry.to_be_bytes()].concat();
    let mut mac = hmac::Context::with_key(&key);
    mac.update(b"rustsso re-enrolment token v1\0");
    mac.update(ECOSYSTEM.as_bytes());
    mac.update(&[0]);
    mac.update(sub.as_bytes());
    mac.update(&token);
    token.extend_from_slice(mac.sign().as_ref());
    URL_SAFE_NO_PAD.encode(token)
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_re_enrolment_token_expiring_while_waiting_for_the_subject_cannot_write() {
    let h = harness().await;
    let sub = h.seed_subject(ECOSYSTEM).await;
    let codes = h.issue_codes(ECOSYSTEM, sub).await;
    assert_eq!(
        h.recover_with_code(ECOSYSTEM, sub, &codes[0]).await.0,
        StatusCode::OK
    );
    let (version, count) = version_and_passkeys(&h, sub).await;
    assert_eq!(count, 0);
    let now: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&h.app)
        .await
        .unwrap();
    let expiry = now.unix_timestamp() + 3;
    let token = expiring_token(sub, version, expiry);
    let who = Enrolling::Token(sub, &token);
    let (status, started) = h.register_start_as(ECOSYSTEM, &who).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let mut holder = hold_subject(&h, sub).await;
    let release = async {
        wait_for_waiters(&mut holder, 1).await;
        let expires_at = OffsetDateTime::from_unix_timestamp(expiry).unwrap();
        sqlx::query("SELECT pg_sleep_until($1)")
            .bind(expires_at)
            .execute(&mut *holder)
            .await
            .unwrap();
        holder.commit().await.unwrap();
    };
    let passkey = SoftPasskey::new();
    let ((status, body), ()) = tokio::join!(
        h.register_finish_as(ECOSYSTEM, &who, &started, &passkey),
        release
    );
    assert_token_refused(status, &body, "expired during the lock wait");
    assert_eq!(version_and_passkeys(&h, sub).await, (version, 0));
    assert_eq!(
        h.audit_count(ECOSYSTEM, sub, "passkey.register", "allow")
            .await,
        0
    );
}

// A recovery leaves the subject without passkey or session; its receipt carries the token
// that enrols exactly one new passkey.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_recovery_issues_a_one_time_re_enrolment_token() {
    let h = harness().await;
    let sub = h.seed_subject(ECOSYSTEM).await;
    h.registered(ECOSYSTEM, sub).await;
    let other = h.seed_subject(ECOSYSTEM).await;
    let codes = h.issue_codes(ECOSYSTEM, sub).await;
    let other_codes = h.issue_codes(ECOSYSTEM, other).await;

    let (status, receipt) = h.recover_with_code(ECOSYSTEM, sub, &codes[0]).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    let token = receipt["re_enrollment_token"].as_str().unwrap();
    let ttl = receipt["re_enrollment_expires_at"].as_i64().unwrap()
        - OffsetDateTime::now_utc().unix_timestamp();
    assert!((590..=600).contains(&ttl), "{ttl}");
    assert_eq!(version_and_passkeys(&h, sub).await, (2, 0));
    let (_, receipt) = h.recover_with_code(ECOSYSTEM, other, &other_codes[0]).await;
    let other_token = receipt["re_enrollment_token"].as_str().unwrap();

    // Not a token of this subject in this realm.
    let mut changed = token.to_owned();
    changed.replace_range(..1, if token.starts_with('A') { "B" } else { "A" });
    let wrong = [
        (ECOSYSTEM, Enrolling::Token(sub, &changed)),
        (ECOSYSTEM, Enrolling::Token(sub, other_token)),
        (ECOSYSTEM, Enrolling::Token(other, token)),
        (ADMIN, Enrolling::Token(sub, token)),
    ];
    for (realm, who) in &wrong {
        let (status, body) = h.register_start_as(realm, who).await;
        assert_token_refused(status, &body, "foreign token");
    }

    // Two ceremonies are started with the token; it is spent by the first that is finished.
    let who = Enrolling::Token(sub, token);
    let (status, first) = h.register_start_as(ECOSYSTEM, &who).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let (_, second) = h.register_start_as(ECOSYSTEM, &who).await;
    let passkey = SoftPasskey::new();
    let finished = h.register_finish_as(ECOSYSTEM, &who, &first, &passkey);
    assert_eq!(finished.await.0, StatusCode::CREATED);
    assert_eq!(version_and_passkeys(&h, sub).await, (3, 1));
    let again = SoftPasskey::new();
    let (status, body) = h.register_finish_as(ECOSYSTEM, &who, &second, &again).await;
    assert_token_refused(status, &body, "second finish");
    let (status, body) = h.register_start_as(ECOSYSTEM, &who).await;
    assert_token_refused(status, &body, "start after use");
    assert_eq!(version_and_passkeys(&h, sub).await, (3, 1));
    let by_token: i64 = h
        .scalar(
            ECOSYSTEM,
            "SELECT count(*) FROM audit_events WHERE subject_sub = $1 \
               AND event_type = 'passkey.register' AND auth_method = 're_enrollment_token'",
            sub,
        )
        .await;
    assert_eq!(by_token, 1);

    // The new passkey signs in, and the session that follows enrols no more in the cooldown.
    assert_eq!(
        h.login(ECOSYSTEM, sub, &passkey, UV).await.0,
        StatusCode::OK
    );
    let (status, body) = h.register_start(ECOSYSTEM, sub).await;
    assert_cooldown(status, &body, "second passkey");
}

// A re-enrolment token is bound to the session_version its recovery left the subject at.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_re_enrolment_token_is_void_once_the_subject_has_moved_on() {
    let h = harness().await;
    let sub = h.seed_subject(ECOSYSTEM).await;
    let codes = h.issue_codes(ECOSYSTEM, sub).await;
    let recover = async |code: &str| {
        let (status, receipt) = h.recover_with_code(ECOSYSTEM, sub, code).await;
        assert_eq!(status, StatusCode::OK, "{receipt}");
        receipt["re_enrollment_token"].as_str().unwrap().to_owned()
    };

    // A later recovery voids the token of an earlier one, at start and at finish.
    let earlier = recover(&codes[0]).await;
    let who = Enrolling::Token(sub, &earlier);
    let (status, started) = h.register_start_as(ECOSYSTEM, &who).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let later = recover(&codes[1]).await;
    let passkey = SoftPasskey::new();
    let (status, body) = h
        .register_finish_as(ECOSYSTEM, &who, &started, &passkey)
        .await;
    assert_token_refused(status, &body, "finish after another recovery");
    let (status, body) = h.register_start_as(ECOSYSTEM, &who).await;
    assert_token_refused(status, &body, "start after another recovery");
    assert_eq!(version_and_passkeys(&h, sub).await, (3, 0));

    // Of two answers to ceremonies started with the current token, at the same time, one
    // enrols a passkey.
    let who = Enrolling::Token(sub, &later);
    let (_, first) = h.register_start_as(ECOSYSTEM, &who).await;
    let (_, second) = h.register_start_as(ECOSYSTEM, &who).await;
    let (one, two) = (SoftPasskey::new(), SoftPasskey::new());
    let (a, b) = tokio::join!(
        h.register_finish_as(ECOSYSTEM, &who, &first, &one),
        h.register_finish_as(ECOSYSTEM, &who, &second, &two),
    );
    let mut statuses = [a.0, b.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::CREATED, StatusCode::UNAUTHORIZED]);
    assert_eq!(version_and_passkeys(&h, sub).await, (4, 1));

    // A token does not add a passkey to a subject that has one, even at its version.
    let erased = h.seed_subject(ECOSYSTEM).await;
    let erased_codes = h.issue_codes(ECOSYSTEM, erased).await;
    let (_, receipt) = h
        .recover_with_code(ECOSYSTEM, erased, &erased_codes[0])
        .await;
    let token = receipt["re_enrollment_token"].as_str().unwrap();
    h.registered(ECOSYSTEM, erased).await;
    let who = Enrolling::Token(erased, token);
    let (status, body) = h.register_start_as(ECOSYSTEM, &who).await;
    assert_token_refused(status, &body, "subject has a passkey");
    // Nor does it outlive the account.
    let erase = format!("/realms/{ECOSYSTEM}/subjects/me/erase");
    let expire = "UPDATE recovery_cooldowns \
                  SET created_at = now() - INTERVAL '3 days', locked_until = now() - INTERVAL '1 second' \
                  WHERE sub = $1";
    assert_eq!(h.execute(ECOSYSTEM, expire, erased).await, 1);
    let (status, _) = h.post(&erase, Some((ECOSYSTEM, erased)), Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = h.register_start_as(ECOSYSTEM, &who).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// A session enrols a passkey only while the subject is at the version it was issued for,
// judged again when the passkey is stored.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn registration_needs_a_session_of_the_current_session_version() {
    let h = harness().await;
    let sub = h.seed_subject(ECOSYSTEM).await;
    let codes = h.issue_codes(ECOSYSTEM, sub).await;
    let session = |version| Enrolling::Session(caller(ECOSYSTEM, sub, version));
    let assert_superseded = |(status, body): (StatusCode, Value), what: &str| {
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{what}: {body}");
        assert_eq!(body["error"], "session_superseded", "{what}");
    };

    for stale in [0, 2] {
        let refused = h.register_start_as(ECOSYSTEM, &session(stale)).await;
        assert_superseded(refused, "start");
    }

    // Started by a session that is current, finished after the subject signed out everywhere.
    let (status, started) = h.register_start_as(ECOSYSTEM, &session(1)).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let sign_out = "UPDATE subjects SET session_version = session_version + 1 WHERE sub = $1";
    assert_eq!(h.execute(ECOSYSTEM, sign_out, sub).await, 1);
    let passkey = SoftPasskey::new();
    let stale = session(1);
    let finish = h.register_finish_as(ECOSYSTEM, &stale, &started, &passkey);
    assert_superseded(finish.await, "finish after sign-out");

    // The same when a recovery came in between.
    let (_, started) = h.register_start_as(ECOSYSTEM, &session(2)).await;
    let (status, _) = h.recover_with_code(ECOSYSTEM, sub, &codes[0]).await;
    assert_eq!(status, StatusCode::OK);
    let stale = session(2);
    let finish = h.register_finish_as(ECOSYSTEM, &stale, &started, &passkey);
    assert_superseded(finish.await, "finish after a recovery");
    assert_eq!(version_and_passkeys(&h, sub).await, (3, 0));

    // A session of the current version enrols.
    let (_, started) = h.register_start_as(ECOSYSTEM, &session(3)).await;
    let current = session(3);
    let finish = h.register_finish_as(ECOSYSTEM, &current, &started, &passkey);
    assert_eq!(finish.await.0, StatusCode::CREATED);
    assert_eq!(
        version_and_passkeys(&h, sub).await,
        (3, 1),
        "a session is not spent"
    );
}

// SEC-12: the admin realm has no self-service recovery at all.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn admin_self_recovery_is_forbidden() {
    let h = harness().await;
    let admin = h.seed_subject(ADMIN).await;

    let start = format!("/realms/{ADMIN}/recovery/start");
    let (status, body) = h.post(&start, None, json!({ "sub": admin })).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "admin_self_recovery_forbidden");

    // No codes can be issued, and none is accepted even if a row exists.
    let issue = format!("/realms/{ADMIN}/recovery/codes");
    let (status, body) = h.post(&issue, Some((ADMIN, admin)), Value::Null).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "admin_self_recovery_forbidden");
    {
        let mut tx = begin_realm_tx(&h.app, ADMIN).await.unwrap();
        sqlx::query(
            "INSERT INTO recovery_codes (code_id, realm_id, sub, code_hash) VALUES ($1, $2, $3, $4)",
        )
        .bind(Uuid::now_v7())
        .bind(ADMIN)
        .bind(admin)
        .bind(sha256(b"aaaaabbbbbcccccddddd").as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let (status, body) = h
        .recover_with_code(ADMIN, admin, "aaaaa-bbbbb-ccccc-ddddd")
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "admin_self_recovery_forbidden");
    let (unused, cooldowns): (i64, i64) = {
        let mut tx = begin_realm_tx(&h.app, ADMIN).await.unwrap();
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM recovery_codes WHERE sub = $1 AND used_at IS NULL), \
                    (SELECT count(*) FROM recovery_cooldowns WHERE sub = $1)",
        )
        .bind(admin)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
    };
    assert_eq!((unused, cooldowns), (1, 0), "the code was not consumed");

    // An ecosystem realm that turned self-recovery off refuses as well.
    let user = h.seed_subject(NO_SELF_RECOVERY).await;
    for (path, signed_in, body) in [
        ("recovery/start", None, json!({ "sub": user })),
        (
            "recovery/codes",
            Some((NO_SELF_RECOVERY, user)),
            Value::Null,
        ),
        (
            "recovery/complete",
            None,
            json!({ "sub": user, "recovery_code": "aaaaa-bbbbb-ccccc-ddddd" }),
        ),
    ] {
        let path = format!("/realms/{NO_SELF_RECOVERY}/{path}");
        let (status, body) = h.post(&path, signed_in, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
        assert_eq!(body["error"], "self_recovery_disabled");
    }
    // Where it is allowed, the start step says how, for any id.
    let start = format!("/realms/{ECOSYSTEM}/recovery/start");
    let (status, body) = h.post(&start, None, json!({ "sub": Uuid::now_v7() })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["methods"], json!(["recovery_code"]));
}

/// The target of an admin recovery and the operators around it.
struct AdminCast {
    target: Uuid,
    alice: Uuid,
    bob: Uuid,
    operator: Uuid,
}

async fn admin_cast(h: &Harness) -> AdminCast {
    AdminCast {
        target: h.seed_subject(ADMIN).await,
        alice: h.operator(ADMIN, APPROVE).await,
        bob: h.operator(ADMIN, APPROVE).await,
        operator: h.operator(ADMIN, EXECUTE).await,
    }
}

// SEC-12: admin recovery needs two distinct approvers, neither of them the subject.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn admin_recovery_without_dual_approval_is_refused() {
    let h = harness().await;
    let AdminCast {
        target,
        alice,
        bob,
        operator,
    } = admin_cast(&h).await;

    let refused: [(&str, &str, Vec<Uuid>); 6] = [
        ("one approver", "approved", vec![alice]),
        ("the same approver twice", "approved", vec![alice, alice]),
        ("self-approval", "approved", vec![alice, target]),
        ("self-approval only", "approved", vec![target]),
        ("not approved yet", "pending", vec![alice, bob]),
        ("rejected", "rejected", vec![alice, bob]),
    ];
    for (case, status, approvers) in &refused {
        let request_id = h.insert_approval(ADMIN, target, status, approvers).await;
        h.assert_not_approved(operator, target, request_id, case)
            .await;
    }

    // An approval for another subject, and one that expired before the attempt.
    let for_alice = h
        .insert_approval(ADMIN, alice, "approved", &[bob, operator])
        .await;
    h.assert_not_approved(operator, target, for_alice, "another target")
        .await;
    let expired = h
        .insert_approval(ADMIN, target, "approved", &[alice, bob])
        .await;
    let expire = "UPDATE hitl_approval_requests \
                  SET created_at = now() - INTERVAL '1 hour', expires_at = now() - INTERVAL '1 second' \
                  WHERE request_id = $1";
    assert_eq!(h.execute(ADMIN, expire, expired).await, 1);
    h.assert_not_approved(operator, target, expired, "expired")
        .await;
    // An unknown request, and an approval that belongs to another realm.
    let elsewhere = h.seed_subject(ECOSYSTEM).await;
    let foreign = h
        .insert_approval(ECOSYSTEM, elsewhere, "approved", &[alice, bob])
        .await;
    for request_id in [Uuid::now_v7(), foreign] {
        let (http, body) = h
            .recover_with_approval(ADMIN, operator, target, request_id)
            .await;
        assert_eq!(http, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"], "admin_recovery_not_approved");
    }

    let cooldowns: i64 = h
        .scalar(
            ADMIN,
            "SELECT count(*) FROM recovery_cooldowns WHERE sub = $1",
            target,
        )
        .await;
    assert_eq!(cooldowns, 0, "no refused attempt recovered the account");
    assert_eq!(
        h.audit_count(ADMIN, target, "recovery.complete", "deny")
            .await,
        10
    );
    assert_eq!(
        h.audit_count(ADMIN, target, "recovery.complete", "allow")
            .await,
        0
    );
    assert_eq!(
        security_alerts(&h, ADMIN, target).await,
        Vec::<Value>::new()
    );
    assert!(h.delivery.message.get().is_none());
}

// SEC-12: an approver counts only as an active subject of the realm with the permission.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn admin_recovery_approvers_must_be_active_authorised_operators() {
    let h = harness().await;
    let AdminCast {
        target,
        alice,
        bob,
        operator,
    } = admin_cast(&h).await;

    let suspended = h.operator(ADMIN, APPROVE).await;
    let suspend = "UPDATE subjects SET status = 'suspended' WHERE sub = $1";
    assert_eq!(h.execute(ADMIN, suspend, suspended).await, 1);
    let erased = h.operator(ADMIN, APPROVE).await;
    let erase = format!("/realms/{ADMIN}/subjects/me/erase");
    assert_eq!(
        h.post(&erase, Some((ADMIN, erased)), Value::Null).await.0,
        StatusCode::OK
    );
    let (revoked, tenant_id) = h.seed_operator(ADMIN, APPROVE).await;
    {
        let mut tx = begin_tenant_tx(&h.app, ADMIN, tenant_id).await.unwrap();
        let done = sqlx::query("UPDATE tenant_memberships SET revoked_at = now() WHERE sub = $1")
            .bind(revoked)
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_eq!(done.rows_affected(), 1);
        tx.commit().await.unwrap();
    }
    let (in_suspended_tenant, tenant_id) = h.seed_operator(ADMIN, APPROVE).await;
    {
        let mut tx = begin_tenant_tx(&h.app, ADMIN, tenant_id).await.unwrap();
        sqlx::query("UPDATE tenants SET status = 'suspended' WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    let unqualified = [
        ("suspended", suspended),
        ("erased", erased),
        ("membership revoked", revoked),
        ("tenant suspended", in_suspended_tenant),
        ("no membership", h.seed_subject(ADMIN).await),
        ("another permission", h.operator(ADMIN, EXECUTE).await),
        (
            "unrelated permission",
            h.operator(ADMIN, &["commerce:orders:read"]).await,
        ),
        (
            "operator of another realm",
            h.operator(ECOSYSTEM, APPROVE).await,
        ),
        ("not a subject", Uuid::now_v7()),
    ];
    for (case, approver) in unqualified {
        let request_id = h
            .insert_approval(ADMIN, target, "approved", &[alice, approver])
            .await;
        h.assert_not_approved(operator, target, request_id, case)
            .await;
    }
    let cooldowns: i64 = h
        .scalar(
            ADMIN,
            "SELECT count(*) FROM recovery_cooldowns WHERE sub = $1",
            target,
        )
        .await;
    assert_eq!(cooldowns, 0);

    // With a second qualified approver the unqualified one is ignored, not recorded. A
    // wildcard grant qualifies.
    let wildcard = h.operator(ADMIN, &["admin:recovery:*"]).await;
    let approvers = [suspended, alice, erased, wildcard];
    let request_id = h
        .insert_approval(ADMIN, target, "approved", &approvers)
        .await;
    let (http, body) = h
        .recover_with_approval(ADMIN, operator, target, request_id)
        .await;
    assert_eq!(http, StatusCode::OK, "{body}");
    let mut recorded: Vec<Uuid> = h
        .scalar(
            ADMIN,
            "SELECT approver_subs FROM recovery_cooldowns WHERE sub = $1",
            target,
        )
        .await;
    recorded.sort();
    let mut expected = vec![alice, wildcard];
    expected.sort();
    assert_eq!(recorded, expected);
    let _ = bob;
}

// SEC-12: only an active operator of the realm holding the permission executes a recovery.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn admin_recovery_executor_must_be_an_authorised_operator() {
    let h = harness().await;
    let AdminCast {
        target,
        alice,
        bob,
        operator,
    } = admin_cast(&h).await;
    let request_id = h
        .insert_approval(ADMIN, target, "approved", &[alice, bob])
        .await;

    let suspended = h.operator(ADMIN, EXECUTE).await;
    let suspend = "UPDATE subjects SET status = 'suspended' WHERE sub = $1";
    assert_eq!(h.execute(ADMIN, suspend, suspended).await, 1);
    let unauthorised = [
        ("an ordinary user", h.seed_subject(ADMIN).await),
        ("an approver", alice),
        (
            "unrelated permission",
            h.operator(ADMIN, &["commerce:orders:read"]).await,
        ),
        ("suspended operator", suspended),
        (
            "operator of another realm",
            h.operator(ECOSYSTEM, EXECUTE).await,
        ),
    ];
    for (case, executor) in unauthorised {
        let (http, body) = h
            .recover_with_approval(ADMIN, executor, target, request_id)
            .await;
        assert_eq!(http, StatusCode::FORBIDDEN, "{case}: {body}");
        assert_eq!(body["error"], "forbidden", "{case}");
        // The same holds for a direct caller of the service.
        let direct = h
            .recovery
            .complete_admin_recovery(ADMIN, target, request_id, executor)
            .await;
        assert!(
            matches!(direct, Err(Error::Forbidden)),
            "{case}: {direct:?}"
        );
    }
    // A caller signed in to another realm never reaches the service.
    let path = format!("/realms/{ADMIN}/recovery/complete");
    let body = json!({ "sub": target, "approval_request_id": request_id });
    let (http, _) = h.post(&path, Some((ECOSYSTEM, operator)), body).await;
    assert_eq!(http, StatusCode::FORBIDDEN);

    assert_eq!(h.approval_status(ADMIN, request_id).await, "approved");
    assert_eq!(
        h.audit_count(ADMIN, target, "recovery.complete", "deny")
            .await,
        10
    );
    let cooldowns: i64 = h
        .scalar(
            ADMIN,
            "SELECT count(*) FROM recovery_cooldowns WHERE sub = $1",
            target,
        )
        .await;
    assert_eq!(cooldowns, 0);
    // The approval itself was good: an authorised operator executes it.
    let (http, body) = h
        .recover_with_approval(ADMIN, operator, target, request_id)
        .await;
    assert_eq!(http, StatusCode::OK, "{body}");
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn admin_recovery_rolls_back_when_delivery_is_unavailable() {
    let h = harness().await;
    let AdminCast {
        target,
        alice,
        bob,
        operator,
    } = admin_cast(&h).await;
    let request_id = h
        .insert_approval(ADMIN, target, "approved", &[alice, bob])
        .await;
    h.registered(ADMIN, target).await;
    let reason = "dual_control_admin_recovery";
    let before = h.subject_state(ADMIN, target, reason).await;

    let unconfigured = RecoveryService::new(
        h.app.clone(),
        role_pool(DbRole::RealmAdmin, 1).await,
        24,
        ReEnrollmentKey::new(&SecretBytes::new(sha256(TEST_KEY_SEED).to_vec())).unwrap(),
    )
    .unwrap();
    let result = unconfigured
        .complete_admin_recovery(ADMIN, target, request_id, operator)
        .await;
    assert!(matches!(
        result,
        Err(Error::ReEnrollmentDeliveryUnavailable)
    ));

    h.delivery.unavailable.store(true, Ordering::Relaxed);
    let (http, body) = h
        .recover_with_approval(ADMIN, operator, target, request_id)
        .await;
    assert_eq!(http, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({"error": "re_enrollment_delivery_unavailable"}));
    assert_eq!(h.approval_status(ADMIN, request_id).await, "approved");
    assert_eq!(h.subject_state(ADMIN, target, reason).await, before);
    assert_eq!(
        security_alerts(&h, ADMIN, target).await,
        Vec::<Value>::new()
    );
    assert!(h.delivery.message.get().is_none());

    h.delivery.unavailable.store(false, Ordering::Relaxed);
    let receipt = h
        .recovery
        .complete_admin_recovery(ADMIN, target, request_id, operator)
        .await
        .unwrap();
    let message = h.delivery.message.get().unwrap();
    assert_eq!(
        receipt,
        RecoveryReceipt::Admin {
            delivery_id: message.id,
            re_enrollment_expires_at: message.expires_at,
        }
    );
    assert!(format!("{receipt:?}").contains("[REDACTED]"));
    assert!(!format!("{receipt:#?}").contains(&message.token));
    let metadata: String = h
        .scalar(
            ADMIN,
            "SELECT jsonb_agg(metadata)::text FROM audit_events WHERE subject_sub = $1",
            target,
        )
        .await;
    assert!(!metadata.contains(&message.token));
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn admin_recovery_with_two_distinct_approvers_passes_once() {
    let h = harness().await;
    let AdminCast {
        target,
        alice,
        bob,
        operator,
    } = admin_cast(&h).await;
    seed_sessions(&h, ADMIN, target).await;
    let old_passkey = h.registered(ADMIN, target).await;
    let request_id = h
        .insert_approval(ADMIN, target, "approved", &[alice, bob])
        .await;

    // The target cannot execute its own recovery, and nobody can anonymously.
    let (http, body) = h
        .recover_with_approval(ADMIN, target, target, request_id)
        .await;
    assert_eq!(http, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "admin_self_recovery_forbidden");
    let path = format!("/realms/{ADMIN}/recovery/complete");
    let body = json!({ "sub": target, "approval_request_id": request_id });
    assert_eq!(h.post(&path, None, body).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(h.approval_status(ADMIN, request_id).await, "approved");

    // An operator executes it.
    let (http, receipt) = h
        .recover_with_approval(ADMIN, operator, target, request_id)
        .await;
    assert_eq!(http, StatusCode::OK);
    let message = h.delivery.message.get().unwrap();
    assert_eq!((message.realm.as_str(), message.sub), (ADMIN, target));
    let expected_receipt = json!({
        "delivery_id": message.id,
        "re_enrollment_expires_at": message.expires_at.unix_timestamp(),
    });
    assert!(receipt == expected_receipt, "unexpected operator receipt");
    let (reason, mut recorded, hours): (String, Vec<Uuid>, f64) = {
        let mut tx = begin_realm_tx(&h.app, ADMIN).await.unwrap();
        sqlx::query_as(
            "SELECT reason, approver_subs, \
                    extract(epoch FROM locked_until - created_at)::float8 / 3600 \
             FROM recovery_cooldowns WHERE sub = $1",
        )
        .bind(target)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
    };
    recorded.sort();
    let mut expected = vec![alice, bob];
    expected.sort();
    assert_eq!(
        (reason.as_str(), recorded),
        ("dual_control_admin_recovery", expected)
    );
    assert!((24.0..=72.0).contains(&hours), "{hours}");
    assert_eq!(
        h.audit_count(ADMIN, target, "recovery.complete", "allow")
            .await,
        1
    );

    // Sessions and passkeys of the recovered admin are gone, and the alert is queued.
    assert_eq!(
        h.subject_state(ADMIN, target, "dual_control_admin_recovery")
            .await,
        ("active".into(), false, 2, 0, 2, 0, 0)
    );
    let alerts = security_alerts(&h, ADMIN, target).await;
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0]["kind"], "dual_control_admin_recovery");
    assert_eq!(alerts[0]["refresh_families_revoked"], 2);
    assert_eq!(alerts[0]["passkeys_removed"], 1);
    assert_eq!(
        h.login(ADMIN, target, &old_passkey, UV).await.0,
        StatusCode::UNAUTHORIZED
    );
    // The recovered admin is locked like anyone else, and enrols one new passkey.
    let locked = h
        .cooldown
        .assert_not_in_cooldown(ADMIN, target, "key:rotate")
        .await;
    assert!(matches!(locked, Err(Error::InCooldown { .. })));
    let who = Enrolling::Token(target, &message.token);
    let (status, started) = h.register_start_as(ADMIN, &who).await;
    assert_eq!(status, StatusCode::OK);
    let key = SoftPasskey::new();
    let (status, _) = h.register_finish_as(ADMIN, &who, &started, &key).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(h.login(ADMIN, target, &key, UV).await.0, StatusCode::OK);

    // The approval is spent, over HTTP and for a direct caller of the service.
    assert_eq!(h.approval_status(ADMIN, request_id).await, "executed");
    h.assert_not_approved(operator, target, request_id, "spent")
        .await;
    let direct = h
        .recovery
        .complete_admin_recovery(ADMIN, target, request_id, operator)
        .await;
    assert!(matches!(
        direct,
        Err(Error::AdminRecoveryNotApproved { .. })
    ));
}

// The approval is judged after its row lock is granted, as of that moment: an approval that
// expires or is withdrawn while the recovery waits for the lock is refused.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn admin_recovery_approval_is_judged_after_the_lock_is_granted() {
    let h = harness().await;
    let AdminCast {
        target,
        alice,
        bob,
        operator,
    } = admin_cast(&h).await;
    let changes = [
        // Still in the future when the recovery's transaction began, past once it gets the lock.
        (
            "UPDATE hitl_approval_requests \
             SET expires_at = clock_timestamp() + INTERVAL '500 milliseconds' WHERE request_id = $1",
            "approval has expired",
        ),
        (
            "UPDATE hitl_approval_requests SET status = 'rejected' WHERE request_id = $1",
            "request is not in the approved state",
        ),
    ];
    for (change, expected) in changes {
        let request_id = h
            .insert_approval(ADMIN, target, "approved", &[alice, bob])
            .await;
        let mut holder = begin_realm_tx(&h.app, ADMIN).await.unwrap();
        sqlx::query("SELECT 1 FROM hitl_approval_requests WHERE request_id = $1 FOR UPDATE")
            .bind(request_id)
            .execute(&mut *holder)
            .await
            .unwrap();

        let recovery = h.recovery.clone();
        let recovering = tokio::spawn(async move {
            recovery
                .complete_admin_recovery(ADMIN, target, request_id, operator)
                .await
        });
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            !recovering.is_finished(),
            "the recovery waits for the approval row"
        );
        sqlx::query(change)
            .bind(request_id)
            .execute(&mut *holder)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        holder.commit().await.unwrap();

        let refused = recovering.await.unwrap();
        let Err(Error::AdminRecoveryNotApproved { reason }) = refused else {
            panic!("must be refused ({expected}): {refused:?}");
        };
        assert_eq!(reason, expected);
    }
    let cooldowns: i64 = h
        .scalar(
            ADMIN,
            "SELECT count(*) FROM recovery_cooldowns WHERE sub = $1",
            target,
        )
        .await;
    assert_eq!(cooldowns, 0);
}

/// Runs `statement` (`$1` is `id`) in a transaction of `tenant_id`, or of the realm alone,
/// that gives up after 300 ms of waiting for a lock. Returns the SQLSTATE of its failure.
async fn try_briefly(
    h: &Harness,
    tenant_id: Option<Uuid>,
    statement: &'static str,
    id: Uuid,
) -> Option<String> {
    let mut tx = match tenant_id {
        Some(tenant_id) => begin_tenant_tx(&h.app, ADMIN, tenant_id).await.unwrap(),
        None => begin_realm_tx(&h.app, ADMIN).await.unwrap(),
    };
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *tx)
        .await
        .unwrap();
    let outcome = sqlx::query(statement).bind(id).execute(&mut *tx).await;
    let err = outcome.err()?;
    let code = err
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code);
    Some(code.expect("a database error").into_owned())
}

const REVOKE: &str = "UPDATE tenant_memberships SET revoked_at = now() WHERE sub = $1";

// The authority of the executor and the approvers is read in the transaction that executes
// the recovery and is pinned by it: a revocation either commits first and is seen, or waits.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn admin_recovery_and_a_concurrent_revocation_do_not_interleave() {
    let h = harness().await;
    let target = h.seed_subject(ADMIN).await;
    let alice = h.operator(ADMIN, APPROVE).await;
    let (bob, bob_tenant) = h.seed_operator(ADMIN, APPROVE).await;
    let (executor, executor_tenant) = h.seed_operator(ADMIN, EXECUTE).await;
    let request_id = h
        .insert_approval(ADMIN, target, "approved", &[alice, bob])
        .await;

    // A revocation in flight when the recovery arrives: the recovery waits for its outcome.
    for (revoked, tenant_id) in [(executor, executor_tenant), (bob, bob_tenant)] {
        let mut revoking = begin_tenant_tx(&h.app, ADMIN, tenant_id).await.unwrap();
        let done = sqlx::query(REVOKE).bind(revoked).execute(&mut *revoking);
        assert_eq!(done.await.unwrap().rows_affected(), 1);
        let recovery = h.recovery.clone();
        let by = if revoked == executor {
            executor
        } else {
            h.operator(ADMIN, EXECUTE).await
        };
        let recovering = tokio::spawn(async move {
            recovery
                .complete_admin_recovery(ADMIN, target, request_id, by)
                .await
        });
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            !recovering.is_finished(),
            "the recovery waits for the revocation"
        );
        revoking.commit().await.unwrap();
        let refused = recovering.await.unwrap();
        if revoked == executor {
            assert!(matches!(refused, Err(Error::Forbidden)), "{refused:?}");
        } else {
            let unqualified = matches!(refused, Err(Error::AdminRecoveryNotApproved { .. }));
            assert!(unqualified, "{refused:?}");
        }
    }
    assert_eq!(h.approval_status(ADMIN, request_id).await, "approved");

    // A recovery in flight when revocations arrive: held here at the approval row, the last
    // lock it takes, it already pins its operators.
    let (carol, carol_tenant) = h.seed_operator(ADMIN, APPROVE).await;
    let (executor, executor_tenant) = h.seed_operator(ADMIN, EXECUTE).await;
    let request_id = h
        .insert_approval(ADMIN, target, "approved", &[alice, carol])
        .await;
    let mut holder = begin_realm_tx(&h.app, ADMIN).await.unwrap();
    sqlx::query("SELECT 1 FROM hitl_approval_requests WHERE request_id = $1 FOR UPDATE")
        .bind(request_id)
        .execute(&mut *holder)
        .await
        .unwrap();
    let recovery = h.recovery.clone();
    let recovering = tokio::spawn(async move {
        recovery
            .complete_admin_recovery(ADMIN, target, request_id, executor)
            .await
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!recovering.is_finished());
    let suspend = "UPDATE subjects SET status = 'suspended' WHERE sub = $1";
    let suspend_tenant = "UPDATE tenants SET status = 'suspended' WHERE tenant_id = $1";
    let blocked = [
        (Some(carol_tenant), REVOKE, carol),
        (Some(executor_tenant), REVOKE, executor),
        (Some(executor_tenant), suspend_tenant, executor_tenant),
        (None, suspend, carol),
        (None, suspend, executor),
    ];
    for (tenant_id, statement, id) in blocked {
        let outcome = try_briefly(&h, tenant_id, statement, id).await;
        assert_eq!(outcome.as_deref(), Some(LOCK_NOT_AVAILABLE), "{statement}");
    }
    holder.commit().await.unwrap();
    recovering
        .await
        .unwrap()
        .expect("the recovery ran with the authority it was judged on");
    assert_eq!(h.approval_status(ADMIN, request_id).await, "executed");
    // Once it has committed, the revocation goes through.
    assert_eq!(
        try_briefly(&h, Some(carol_tenant), REVOKE, carol).await,
        None
    );
}

/// Gives `owner` an encrypted PII record under `kek`.
async fn seed_pii(h: &Harness, kek: &MasterKek, owner: Uuid) {
    let binding = PiiBinding::new(ECOSYSTEM, owner).unwrap();
    let key = PiiKeyRecord::generate(kek, &binding).unwrap();
    let sealed = key
        .encrypt(
            kek,
            &binding,
            br#"{"name":"Claire","phone":"+82-10-0000-0000"}"#,
        )
        .unwrap();
    let mut tx = begin_realm_tx(&h.app, ECOSYSTEM).await.unwrap();
    sqlx::query("INSERT INTO pii_encryption_keys (sub, realm_id, wrapped_dek) VALUES ($1, $2, $3)")
        .bind(owner)
        .bind(ECOSYSTEM)
        .bind(key.wrapped_dek())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO pii_vault (sub, realm_id, encrypted_payload, nonce) VALUES ($1, $2, $3, $4)",
    )
    .bind(owner)
    .bind(ECOSYSTEM)
    .bind(&sealed.encrypted_payload)
    .bind(sealed.nonce.as_slice())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

/// Reads the subject's key and ciphertext rows back and decrypts them.
async fn decrypt_pii(h: &Harness, kek: &MasterKek, sub: Uuid) -> Result<Vec<u8>, CryptoError> {
    let mut tx = begin_realm_tx(&h.app, ECOSYSTEM).await.unwrap();
    let (wrapped_dek, shredded_at, encrypted_payload, nonce): (
        Vec<u8>,
        Option<OffsetDateTime>,
        Vec<u8>,
        Vec<u8>,
    ) = sqlx::query_as(
        "SELECT k.wrapped_dek, k.shredded_at, v.encrypted_payload, v.nonce \
         FROM pii_encryption_keys k JOIN pii_vault v ON v.sub = k.sub WHERE k.sub = $1",
    )
    .bind(sub)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let ciphertext = PiiCiphertext {
        nonce: nonce.try_into().unwrap(),
        encrypted_payload,
    };
    let binding = PiiBinding::new(ECOSYSTEM, sub).unwrap();
    PiiKeyRecord::from_stored(wrapped_dek, shredded_at)
        .decrypt(kek, &binding, &ciphertext)
        .map(|plaintext| plaintext.to_vec())
}

// SEC-13: erasure destroys the PII key, ends every session and removes every credential.
/// A machine identity owned by `owner`, valid for a day.
async fn seed_agent(h: &Harness, owner: Uuid) -> Uuid {
    let agent = Uuid::now_v7();
    let mut tx = begin_realm_tx(&h.app, ECOSYSTEM).await.unwrap();
    sqlx::query(
        "INSERT INTO nhi_principals (nhi_id, realm_id, kind, name, owner_sub, \
             allowed_scopes, allowed_audiences, expires_at) \
         VALUES ($1, $2, 'ai_agent', $3, $4, '{orders:read}', '{api:orders}', \
                 now() + interval '1 day')",
    )
    .bind(agent)
    .bind(ECOSYSTEM)
    .bind(format!("agent-{}", agent.simple()))
    .bind(owner)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    agent
}

async fn agent_revoked(h: &Harness, agent: Uuid) -> bool {
    let mut tx = begin_realm_tx(&h.app, ECOSYSTEM).await.unwrap();
    sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM nhi_principals WHERE nhi_id = $1")
        .bind(agent)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn erasure_shreds_pii_and_revokes_every_refresh_family() {
    let h = harness().await;
    let kek = MasterKek::generate().unwrap();
    let mut accounts = Vec::new();
    for _ in 0..2 {
        let sub = h.seed_subject(ECOSYSTEM).await;
        seed_pii(&h, &kek, sub).await;
        seed_sessions(&h, ECOSYSTEM, sub).await;
        let passkey = h.registered(ECOSYSTEM, sub).await;
        h.issue_codes(ECOSYSTEM, sub).await;
        accounts.push((sub, passkey));
    }
    let (sub, passkey) = &accounts[0];
    let (bystander, bystander_passkey) = &accounts[1];
    let reason = "subject_erased";
    let codes = i64::try_from(RECOVERY_CODE_COUNT).unwrap();
    let untouched: SubjectState = ("active".into(), false, 1, 2, 0, 1, codes);
    assert_eq!(h.subject_state(ECOSYSTEM, *sub, reason).await, untouched);
    assert!(
        decrypt_pii(&h, &kek, *sub).await.is_ok(),
        "readable before erasure"
    );

    // SEC-19: a machine identity of each account.
    let agents = [
        seed_agent(&h, accounts[0].0).await,
        seed_agent(&h, accounts[1].0).await,
    ];

    let erase = format!("/realms/{ECOSYSTEM}/subjects/me/erase");
    let (status, _) = h.post(&erase, None, Value::Null).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, receipt) = h.post(&erase, Some((ECOSYSTEM, *sub)), Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(
        receipt,
        json!({
            "pii_key_shredded": true,
            "refresh_families_revoked": 2,
            "passkeys_removed": 1,
            "recovery_codes_removed": RECOVERY_CODE_COUNT,
        })
    );

    // The PII ciphertext is still stored and can never be read again.
    assert_eq!(
        decrypt_pii(&h, &kek, *sub).await.unwrap_err(),
        CryptoError::KeyShredded
    );
    let key_state: (i32, bool) = {
        let mut tx = begin_realm_tx(&h.app, ECOSYSTEM).await.unwrap();
        sqlx::query_as(
            "SELECT octet_length(wrapped_dek), shredded_at IS NOT NULL \
             FROM pii_encryption_keys WHERE sub = $1",
        )
        .bind(sub)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
    };
    assert_eq!(key_state, (0, true), "no key material may remain");

    let erased: SubjectState = ("deleted".into(), true, 2, 0, 2, 0, 0);
    assert_eq!(h.subject_state(ECOSYSTEM, *sub, reason).await, erased);
    assert_eq!(
        h.subject_state(ECOSYSTEM, *bystander, reason).await,
        untouched,
        "only the requested subject is erased"
    );
    assert!(decrypt_pii(&h, &kek, *bystander).await.is_ok());
    assert_eq!(
        h.audit_count(ECOSYSTEM, *sub, "subject.erase", "allow")
            .await,
        1
    );
    // The erased owner's machine identity is revoked with it; the bystander's is not.
    assert!(agent_revoked(&h, agents[0]).await);
    assert!(!agent_revoked(&h, agents[1]).await);

    // The erased subject cannot sign in or start over; the bystander can.
    let (status, _) = h.login(ECOSYSTEM, *sub, passkey, UV).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = h.register_start(ECOSYSTEM, *sub).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = h.login(ECOSYSTEM, *bystander, bystander_passkey, UV).await;
    assert_eq!(status, StatusCode::OK);

    // Erasing again changes nothing; a caller of another realm cannot erase the bystander.
    let (status, again) = h.post(&erase, Some((ECOSYSTEM, *sub)), Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["pii_key_shredded"], false);
    assert_eq!(h.subject_state(ECOSYSTEM, *sub, reason).await, erased);
    let other_realm = format!("/realms/{ADMIN}/subjects/me/erase");
    let (status, _) = h
        .post(&other_realm, Some((ADMIN, *bystander)), Value::Null)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = h.post(&erase, Some((ADMIN, *bystander)), Value::Null).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        h.subject_state(ECOSYSTEM, *bystander, reason).await,
        untouched
    );
}

// SEC-13: nothing can be added to an account during or after its erasure.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn erasure_leaves_no_credentials_behind_whatever_runs_alongside() {
    let h = harness().await;
    let erased: SubjectState = ("deleted".into(), true, 2, 0, 0, 0, 0);
    let pending_registration = async |sub: Uuid| {
        let (status, started) = h.register_start(ECOSYSTEM, sub).await;
        assert_eq!(status, StatusCode::OK, "{started}");
        json!({
            "challenge_id": started["challenge_id"],
            "credential": SoftPasskey::new().attestation(&started["options"]["publicKey"], UV),
        })
    };
    let erase = format!("/realms/{ECOSYSTEM}/subjects/me/erase");
    let finish = format!("/realms/{ECOSYSTEM}/webauthn/register/finish");
    let codes = format!("/realms/{ECOSYSTEM}/recovery/codes");

    // Right after: ceremonies started before the erasure cannot be finished.
    let sub = h.seed_subject(ECOSYSTEM).await;
    let passkey = h.registered(ECOSYSTEM, sub).await;
    let signed_in = Some((ECOSYSTEM, sub));
    let registration = pending_registration(sub).await;
    let sign_in = h.login_start(ECOSYSTEM, sub).await;
    assert_eq!(
        h.post(&erase, signed_in, Value::Null).await.0,
        StatusCode::OK
    );
    let (status, body) = h.post(&finish, signed_in, registration).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, _) = h.login_finish(ECOSYSTEM, &sign_in, &passkey, UV, 0).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = h.post(&codes, signed_in, Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let path = credential_path(&passkey);
    let (status, _) = h.call(Method::DELETE, &path, signed_in, Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let guard = h
        .cooldown
        .assert_not_in_cooldown(ECOSYSTEM, sub, "payout:execute")
        .await;
    assert!(matches!(guard, Err(Error::SubjectNotFound)), "{guard:?}");
    assert_eq!(h.subject_state(ECOSYSTEM, sub, "x").await, erased);

    // At the same time: whichever order the database picks, nothing is left.
    for round in 0..8 {
        let sub = h.seed_subject(ECOSYSTEM).await;
        let signed_in = Some((ECOSYSTEM, sub));
        let registration = pending_registration(sub).await;
        let (erasure, _, _) = tokio::join!(
            h.post(&erase, signed_in, Value::Null),
            h.post(&finish, signed_in, registration),
            h.post(&codes, signed_in, Value::Null),
        );
        assert_eq!(erasure.0, StatusCode::OK, "round {round}: {}", erasure.1);
        assert_eq!(
            h.subject_state(ECOSYSTEM, sub, "x").await,
            erased,
            "round {round}"
        );
    }
}

// SEC-13: the statutory-retention record survives erasure, out of the application's reach.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn erasure_leaves_the_legal_hold_vault_alone() {
    let h = harness().await;
    let legal_hold = role_pool(DbRole::LegalHold, 2).await;
    let sub = h.seed_subject(ECOSYSTEM).await;
    let hold_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO legal_hold_vault \
             (hold_id, sub, jurisdiction, legal_basis, encrypted_record, retain_until) \
         VALUES ($1, $2, 'KR', 'ecommerce_5y', $3, now() + INTERVAL '5 years')",
    )
    .bind(hold_id)
    .bind(sub)
    .bind(vec![0x5A_u8; 48])
    .execute(&legal_hold)
    .await
    .unwrap();

    let erase = format!("/realms/{ECOSYSTEM}/subjects/me/erase");
    let (status, receipt) = h.post(&erase, Some((ECOSYSTEM, sub)), Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    // This subject had no PII key; the erasure still goes through.
    assert_eq!(receipt["pii_key_shredded"], false);
    assert_eq!(h.subject_state(ECOSYSTEM, sub, "x").await.0, "deleted");

    let held: Vec<u8> = sqlx::query_scalar(
        "SELECT encrypted_record FROM legal_hold_vault WHERE hold_id = $1 AND sub = $2",
    )
    .bind(hold_id)
    .bind(sub)
    .fetch_one(&legal_hold)
    .await
    .unwrap();
    assert_eq!(held, vec![0x5A_u8; 48], "the record is kept as it was");

    // The role the services run as cannot read, change or remove it.
    for statement in [
        "SELECT count(*) FROM legal_hold_vault WHERE sub = $1",
        "UPDATE legal_hold_vault SET retain_until = now() WHERE sub = $1",
        "DELETE FROM legal_hold_vault WHERE sub = $1",
    ] {
        let mut tx = begin_realm_tx(&h.app, ECOSYSTEM).await.unwrap();
        let err = sqlx::query(statement)
            .bind(sub)
            .execute(&mut *tx)
            .await
            .expect_err("rustsso_app has no privilege on legal_hold_vault");
        let code = err
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .unwrap();
        assert_eq!(code, INSUFFICIENT_PRIVILEGE, "{statement}");
    }
}
