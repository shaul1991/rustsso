//! V1-E: the end-user portal API, on the PostgreSQL 16 named by `DATABASE_URL` as a role
//! that owns the schema and may create roles. Every account is created through the routes
//! themselves, with a software authenticator; every realm is the test's own.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgConnection, PgPool};
use sso_cli::portal::{
    COOKIE_NAME, ConsentDecision, ConsentFuture, ConsentRequest, ConsentStore, ExternalIdp,
    IdpProtocol, PortalConfig, PortalState, RealmPortal, SignupMode, build_portal_router,
};
use sso_crypto::hash::sha256;
use sso_crypto::{MasterKek, SecretBytes};
use sso_storage::{DbRole, begin_realm_tx, provision_login_role, run_migrations};
use sso_webauthn::{ReEnrollmentKey, RecoveryService, TotpKeyring, TotpService, totp_sha1};
use time::{Duration, OffsetDateTime};
use tokio::sync::OnceCell;
use tower::ServiceExt as _;
use uuid::Uuid;

const RP_ID: &str = "v1e.invalid";
const ORIGIN: &str = "https://account.v1e.invalid";
const UV: u8 = 0x05;
const GET: Method = Method::GET;
const POST: Method = Method::POST;
const DELETE: Method = Method::DELETE;

/// The passwords of the two login roles, set once.
static LOGINS: OnceCell<[String; 2]> = OnceCell::const_new();

/// A software authenticator: a P-256 key that answers ceremonies as a browser on [`ORIGIN`].
struct SoftPasskey {
    key: EcdsaKeyPair,
    credential_id: [u8; 32],
    user_handle: Value,
}

impl SoftPasskey {
    fn id(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.credential_id)
    }

    fn client_data(kind: &str, options: &Value) -> Vec<u8> {
        let challenge = &options["challenge"];
        json!({ "type": kind, "challenge": challenge, "origin": ORIGIN })
            .to_string()
            .into_bytes()
    }

    fn authenticator_data(flags: u8) -> Vec<u8> {
        [sha256(RP_ID.as_bytes()).as_slice(), &[flags, 0, 0, 0, 0]].concat()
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
        let client_data = Self::client_data("webauthn.create", options);
        let credential = json!({
            "id": passkey.id(), "rawId": passkey.id(), "type": "public-key", "extensions": {},
            "response": {
                "attestationObject": URL_SAFE_NO_PAD.encode(attestation),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
            },
        });
        (passkey, credential)
    }

    /// The credential for request `options`, with user verification.
    fn assertion(&self, options: &Value) -> Value {
        let client_data = Self::client_data("webauthn.get", options);
        let auth_data = Self::authenticator_data(UV);
        let signed = [auth_data.as_slice(), &sha256(&client_data)].concat();
        let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        json!({
            "id": self.id(), "rawId": self.id(), "type": "public-key", "extensions": {},
            "response": {
                "authenticatorData": URL_SAFE_NO_PAD.encode(auth_data),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "signature": URL_SAFE_NO_PAD.encode(signature.as_ref()),
                "userHandle": self.user_handle,
            },
        })
    }
}

/// Consent requests in memory, each addressed to one subject.
#[derive(Default)]
struct Consents(Mutex<HashMap<String, (Uuid, ConsentRequest)>>);

impl ConsentStore for Consents {
    fn pending<'a>(
        &'a self,
        _: &'a mut PgConnection,
        sub: Uuid,
        id: &'a str,
    ) -> ConsentFuture<'a, Option<ConsentRequest>> {
        let found = self
            .0
            .lock()
            .unwrap()
            .get(id)
            .filter(|(to, _)| *to == sub)
            .cloned();
        Box::pin(async move { Ok(found.map(|(_, request)| request)) })
    }

    fn decide<'a>(
        &'a self,
        _: &'a mut PgConnection,
        _: Uuid,
        id: &'a str,
        decision: &'a ConsentDecision,
    ) -> ConsentFuture<'a, Option<String>> {
        let decided = self.0.lock().unwrap().remove(id);
        Box::pin(async move { Ok(decided.map(|_| format!("https://rp.invalid/cb?{decision:?}"))) })
    }
}

/// A signed-in browser: the `Cookie` header of its session, and its CSRF token.
struct Session {
    cookie: String,
    csrf: String,
}

type Answer = (StatusCode, HeaderMap, Value);

/// The status and the `error` code of an answer.
fn refusal(answer: &Answer) -> (u16, &str) {
    (answer.0.as_u16(), answer.2["error"].as_str().unwrap_or(""))
}

/// The session an answer opened. Its cookie is as the browser must keep it.
fn session(answer: &Answer) -> Session {
    assert_eq!(answer.0, StatusCode::OK, "{}", answer.2);
    let cookie = answer.1["set-cookie"].to_str().unwrap();
    assert!(
        cookie.ends_with("; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200; Secure")
            || answer.2["mfa_required"] == true,
        "{cookie}"
    );
    let cookie = cookie.split(';').next().unwrap().to_owned();
    assert!(cookie.starts_with(COOKIE_NAME));
    Session {
        cookie,
        csrf: answer.2["csrf_token"].as_str().unwrap().to_owned(),
    }
}

/// The portal router over realms of this test's own: `closed`, `invite`, `open` and `other`.
struct Portal {
    owner: PgPool,
    app: PgPool,
    router: Router,
    id: String,
    /// Seconds the TOTP service's clock is ahead of the system's.
    ahead: Arc<AtomicI64>,
    consents: Arc<Consents>,
}

impl Portal {
    async fn new(totp: bool) -> Self {
        let url = std::env::var("DATABASE_URL").expect("V1-E needs a disposable PostgreSQL 16");
        let options: PgConnectOptions = url.parse().unwrap();
        let owner = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(options.clone())
            .await
            .unwrap();
        let init = || async {
            run_migrations(&owner).await.unwrap();
            let mut passwords = [DbRole::App, DbRole::RealmAdmin]
                .map(|_| format!("v1e{}", Uuid::new_v4().simple()));
            for (role, password) in [DbRole::App, DbRole::RealmAdmin]
                .into_iter()
                .zip(&mut passwords)
            {
                provision_login_role(&owner, role, password).await.unwrap();
            }
            passwords
        };
        let logins = LOGINS.get_or_init(init).await;
        let [app, admin] = [(DbRole::App, 0), (DbRole::RealmAdmin, 1)].map(|(role, at)| {
            let login = options.clone().username(role.name()).password(&logins[at]);
            PgPoolOptions::new()
                .max_connections(8)
                .connect_lazy_with(login)
        });
        let id = format!("p{}", &Uuid::new_v4().simple().to_string()[..12]);
        let mut realms = BTreeMap::new();
        for (name, signup_mode) in [
            ("closed", SignupMode::Closed),
            ("invite", SignupMode::InviteOnly),
            ("open", SignupMode::Open),
            ("other", SignupMode::Open),
        ] {
            let realm = format!("{id}-{name}");
            sqlx::query("INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec, allow_self_recovery) VALUES ($1, 'ecosystem', 'optional_step_up', 1800, true)")
                .bind(&realm).execute(&owner).await.unwrap();
            let (home_region, declared_country) = ("KR".to_owned(), "KR".to_owned());
            let idp =
                |slug: &str, display_name: &str, protocol, start_url: Option<&str>| ExternalIdp {
                    slug: slug.to_owned(),
                    display_name: display_name.to_owned(),
                    protocol,
                    start_url: start_url.map(str::to_owned),
                };
            let external_idps = vec![
                idp(
                    "google",
                    "Google",
                    IdpProtocol::Oidc,
                    Some("/federation/google"),
                ),
                idp("b2b_saml:acme", "Acme", IdpProtocol::Saml, None),
            ];
            realms.insert(
                realm,
                RealmPortal {
                    display_name: format!("Portal {name}"),
                    signup_mode,
                    external_idps,
                    home_region,
                    declared_country,
                },
            );
        }
        let key = ReEnrollmentKey::new(&SecretBytes::new(vec![7; 32])).unwrap();
        let (ahead, consents) = (Arc::new(AtomicI64::new(0)), Arc::new(Consents::default()));
        let clock = ahead.clone();
        let keyring = TotpKeyring::new("k1", &sha256(b"v1e totp key")).unwrap();
        let service = TotpService::new(app.clone(), keyring).with_clock(move || {
            OffsetDateTime::now_utc() + Duration::seconds(clock.load(Ordering::SeqCst))
        });
        let config = PortalConfig {
            portal_origin: ORIGIN.to_owned(),
            rp_id: RP_ID.to_owned(),
            loopback_dev: false,
            realms,
            pii_kek: MasterKek::generate().unwrap(),
            email_hash_key: SecretBytes::new(vec![9; 32]),
            recovery: RecoveryService::new(app.clone(), admin, 24, key.clone()).unwrap(),
            re_enrollment_key: key,
            totp: totp.then_some(service),
            consent: Some(consents.clone()),
        };
        let router = build_portal_router(PortalState::new(config, app.clone()).unwrap());
        Self {
            owner,
            app,
            router,
            id,
            ahead,
            consents,
        }
    }

    fn realm(&self, name: &str) -> String {
        format!("{}-{name}", self.id)
    }

    /// A request with exactly `headers`. Whatever it answers may not be stored.
    async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: String,
    ) -> Answer {
        let mut request = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = self
            .router
            .clone()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        assert_eq!(headers["cache-control"], "no-store", "{path}");
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (
            status,
            headers,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// A request as the portal page makes it: from its origin, with the session if there is one.
    async fn call(&self, method: Method, path: &str, who: Option<&Session>, body: Value) -> Answer {
        let mut headers = vec![("origin", ORIGIN)];
        if let Some(session) = who {
            headers.extend([
                ("cookie", session.cookie.as_str()),
                ("x-csrf-token", session.csrf.as_str()),
            ]);
        }
        // No parameters is no body, not the JSON `null`.
        let body = if body.is_null() {
            String::new()
        } else {
            body.to_string()
        };
        self.send(method, path, &headers, body).await
    }

    /// `start` and `finish` of a sign-up in `realm`, with a new authenticator.
    async fn signup(
        &self,
        realm: &str,
        email: &str,
        invite: Option<&str>,
    ) -> (Answer, Option<SoftPasskey>) {
        let base = format!("/auth/v1/realms/{}/signup", self.realm(realm));
        let body = json!({ "email": email, "display_name": "Kim", "invite_code": invite });
        let started = self.call(POST, &format!("{base}/start"), None, body).await;
        if started.0 != StatusCode::OK {
            return (started, None);
        }
        assert_eq!(
            started.2["options"]["publicKey"]["authenticatorSelection"]["residentKey"],
            "required"
        );
        let (passkey, credential) = SoftPasskey::enrol(&started.2["options"]["publicKey"]);
        let body = json!({ "challenge_id": started.2["challenge_id"], "credential": credential, "label": "phone" });
        (
            self.call(POST, &format!("{base}/finish"), None, body).await,
            Some(passkey),
        )
    }

    /// A new account in `realm`, signed in.
    async fn account(&self, realm: &str) -> (Session, SoftPasskey) {
        let email = format!("{}@example.com", Uuid::new_v4().simple());
        let (answer, passkey) = self.signup(realm, &email, None).await;
        assert_eq!(
            (
                answer.2["email"].as_str(),
                answer.2["mfa_required"].as_bool()
            ),
            (Some(email.as_str()), Some(false))
        );
        (session(&answer), passkey.unwrap())
    }

    /// A whole passkey sign-in to `realm`.
    async fn login(&self, realm: &str, passkey: &SoftPasskey) -> Answer {
        let base = format!("/auth/v1/realms/{}/login/passkey", self.realm(realm));
        let started = self
            .call(POST, &format!("{base}/start"), None, json!({}))
            .await;
        let credential = passkey.assertion(&started.2["options"]["publicKey"]);
        let body = json!({ "challenge_id": started.2["challenge_id"], "credential": credential });
        self.call(POST, &format!("{base}/finish"), None, body).await
    }

    /// The refusal of a sign-out sent with exactly `headers`.
    async fn logout(&self, headers: &[(&str, &str)]) -> String {
        refusal(
            &self
                .send(POST, "/account/v1/logout", headers, String::new())
                .await,
        )
        .1
        .to_owned()
    }

    async fn get(&self, path: &str, who: &Session) -> Answer {
        self.call(GET, path, Some(who), Value::Null).await
    }

    async fn post(&self, path: &str, who: &Session, body: Value) -> Answer {
        self.call(POST, path, Some(who), body).await
    }

    /// An invitation to the `invite` realm; returns its code.
    async fn invite(&self, uses: i32, valid_for_secs: f64, email: Option<&str>) -> String {
        let code = Uuid::new_v4().simple().to_string();
        sqlx::query("INSERT INTO realm_signup_invites (realm_id, code_hash, allowed_email, max_uses, expires_at) VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))")
            .bind(self.realm("invite")).bind(sha256(code.as_bytes()).as_slice()).bind(email).bind(uses).bind(valid_for_secs)
            .execute(&self.owner).await.unwrap();
        code
    }

    async fn count(&self, sql: &'static str, realm: &str) -> i64 {
        sqlx::query_scalar(sql)
            .bind(self.realm(realm))
            .fetch_one(&self.owner)
            .await
            .unwrap()
    }

    /// The TOTP code of `secret` (Base32) now, by the service's clock.
    fn totp(&self, secret: &str) -> String {
        let bits = secret.bytes().map(|c| {
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
                .iter()
                .position(|a| *a == c)
                .unwrap()
        });
        let bits = bits.fold(String::new(), |all, five| format!("{all}{five:05b}"));
        let key: Vec<u8> = (0..bits.len() / 8)
            .map(|i| u8::from_str_radix(&bits[i * 8..i * 8 + 8], 2).unwrap())
            .collect();
        let now = OffsetDateTime::now_utc().unix_timestamp() + self.ahead.load(Ordering::SeqCst);
        format!("{:06}", totp_sha1(&key, u64::try_from(now).unwrap(), 6))
    }
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "one scenario, start to finish")]
async fn signup_is_closed_by_default_invited_or_open_and_an_invitation_is_spent_once() {
    let portal = Portal::new(true).await;
    let (config_path, mail) = (
        format!("/auth/v1/realms/{}/config", portal.realm("invite")),
        || format!("{}@example.com", Uuid::new_v4().simple()),
    );
    let config = portal.send(GET, &config_path, &[], String::new()).await.2;
    assert_eq!(
        (
            config["signup_mode"].as_str(),
            config["passkey_enabled"].as_bool(),
            config["totp_configured"].as_bool()
        ),
        (Some("invite_only"), Some(true), Some(true))
    );
    // Every provider entry has every field, `null` where there is nothing to say.
    assert_eq!(
        config["external_idps"],
        json!([
            { "slug": "google", "display_name": "Google", "protocol": "oidc", "start_url": "/federation/google" },
            { "slug": "b2b_saml:acme", "display_name": "Acme", "protocol": "saml", "start_url": null },
        ])
    );
    assert_eq!(
        refusal(
            &portal
                .send(GET, "/auth/v1/realms/nowhere/config", &[], String::new())
                .await
        ),
        (404, "realm_not_found")
    );
    assert_eq!(
        refusal(&portal.signup("closed", &mail(), None).await.0),
        (403, "signup_disabled")
    );

    // Open: the account exists once the passkey verified, signed in, and its address is taken.
    let email = mail();
    let (created, passkey) = portal.signup("open", &email, None).await;
    let me = session(&created);
    let whoami = portal.get("/account/v1/session", &me).await;
    assert_eq!(
        (
            whoami.0,
            &whoami.2["email"],
            &whoami.2["display_name"],
            &whoami.2["csrf_token"]
        ),
        (
            StatusCode::OK,
            &json!(email),
            &json!("Kim"),
            &json!(me.csrf)
        )
    );
    assert_eq!(whoami.2["realm_slug"], portal.realm("open"));
    assert_eq!(
        refusal(&portal.signup("open", &email.to_uppercase(), None).await.0),
        (409, "email_already_registered")
    );
    assert_eq!(
        portal.login("open", passkey.as_ref().unwrap()).await.2["mfa_required"],
        false
    );
    // Only digests are stored, and no audit event carries the token.
    let token = me.cookie.split_once('=').unwrap().1;
    let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM user_portal_sessions WHERE realm_id = $1 ORDER BY created_at LIMIT 1")
        .bind(portal.realm("open")).fetch_one(&portal.owner).await.unwrap();
    assert_eq!(stored, sha256(token.as_bytes()));
    let leaked: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE realm_id = $1 AND metadata::text LIKE '%' || $2 || '%'")
        .bind(portal.realm("open")).bind(token.split_once('.').unwrap().1).fetch_one(&portal.owner).await.unwrap();
    assert_eq!((leaked, portal.count("SELECT count(*) FROM audit_events WHERE realm_id = $1 AND event_type = 'portal.signup'", "open").await), (0, 1));

    // Invite only: no code, a wrong one, an expired one, one for somebody else: all refused.
    let (expired, bound) = (
        portal.invite(1, -1.0, None).await,
        portal.invite(1, 600.0, Some("kim@example.com")).await,
    );
    for code in [
        None,
        Some("nope"),
        Some(expired.as_str()),
        Some(bound.as_str()),
    ] {
        assert_eq!(
            refusal(&portal.signup("invite", &mail(), code).await.0),
            (403, "invalid_invite_code"),
            "{code:?}"
        );
    }
    assert_eq!(
        portal
            .signup("invite", "Kim@Example.com", Some(&bound))
            .await
            .0
            .0,
        StatusCode::OK
    );
    // Two sign-ups that both started with the last use: one account, one refusal.
    let code = portal.invite(1, 600.0, None).await;
    let base = format!("/auth/v1/realms/{}/signup", portal.realm("invite"));
    let mut finishes = Vec::new();
    for _ in 0..2 {
        let body = json!({ "email": mail(), "invite_code": code });
        let started = portal
            .call(POST, &format!("{base}/start"), None, body)
            .await
            .2;
        let credential = SoftPasskey::enrol(&started["options"]["publicKey"]).1;
        finishes.push(json!({ "challenge_id": started["challenge_id"], "credential": credential }));
    }
    let finish = format!("{base}/finish");
    let (first, second) = tokio::join!(
        portal.call(POST, &finish, None, finishes[0].clone()),
        portal.call(POST, &finish, None, finishes[1].clone())
    );
    let mut statuses = [first.0.as_u16(), second.0.as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 403], "{} {}", first.2, second.2);
    assert_eq!(
        refusal(&portal.signup("invite", &mail(), Some(&code)).await.0),
        (403, "invalid_invite_code")
    );
    assert_eq!(
        portal
            .count(
                "SELECT count(*) FROM subjects WHERE realm_id = $1",
                "invite"
            )
            .await,
        2
    );
    assert_eq!(
        portal
            .count(
                "SELECT sum(use_count) FROM realm_signup_invites WHERE realm_id = $1",
                "invite"
            )
            .await,
        2
    );
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "one scenario, start to finish")]
async fn totp_makes_the_next_sign_in_pending_until_the_second_factor_rotates_the_session() {
    let portal = Portal::new(true).await;
    let (me, passkey) = portal.account("open").await;
    let codes = portal
        .post("/account/v1/recovery-codes/regenerate", &me, Value::Null)
        .await
        .2;
    assert_eq!(
        (
            codes["count"].as_i64(),
            codes["codes"].as_array().map(Vec::len)
        ),
        (Some(10), Some(10))
    );
    let started = portal
        .post("/account/v1/totp/enroll/start", &me, Value::Null)
        .await
        .2;
    let secret = started["secret_base32"].as_str().unwrap();
    assert!(
        started["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/Portal%20open:")
    );
    assert_eq!(
        refusal(
            &portal
                .post(
                    "/account/v1/totp/enroll/confirm",
                    &me,
                    json!({ "code": "000000", "code ": "1" })
                )
                .await
        ),
        (400, "invalid_request")
    );
    let confirmed = portal
        .post(
            "/account/v1/totp/enroll/confirm",
            &me,
            json!({ "code": portal.totp(secret) }),
        )
        .await;
    assert_eq!(
        (confirmed.0, &confirmed.2["enrolled"]),
        (StatusCode::OK, &json!(true))
    );
    let security = portal.get("/account/v1/security", &me).await.2;
    assert_eq!(
        (
            &security["totp"]["enrolled"],
            &security["totp"]["configured"],
            &security["recovery_codes"]["remaining_count"]
        ),
        (&json!(true), &json!(true), &json!(10))
    );
    assert!(
        security["recovery_codes"]["last_generated_at"].is_string(),
        "{security}"
    );

    // The next sign-in owes the second factor: nothing of the account is open to it.
    let answer = portal.login("open", &passkey).await;
    assert_eq!(
        (&answer.2["mfa_required"], &answer.2["available_mfa"]),
        (&json!(true), &json!(["totp", "recovery_code"]))
    );
    assert!(
        answer.1["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Max-Age=600;")
    );
    let pending = session(&answer);
    for path in ["/account/v1/security", "/account/v1/session"] {
        assert_eq!(
            refusal(&portal.get(path, &pending).await),
            (403, "mfa_required"),
            "{path}"
        );
    }
    // The page that asks for the second factor, loaded anew, has only the cookie: the
    // refusal of the session route, and of no other, gives it the CSRF token back.
    let cookie = [("cookie", pending.cookie.as_str())];
    let owed = portal
        .send(GET, "/account/v1/session", &cookie, String::new())
        .await;
    assert_eq!(
        (owed.0, owed.2),
        (
            StatusCode::FORBIDDEN,
            json!({ "error": "mfa_required", "csrf_token": pending.csrf, "available_mfa": ["totp", "recovery_code"] })
        )
    );
    let owed = portal
        .send(GET, "/account/v1/security", &cookie, String::new())
        .await;
    assert_eq!(
        (owed.0, owed.2),
        (StatusCode::FORBIDDEN, json!({ "error": "mfa_required" }))
    );
    assert_eq!(
        refusal(
            &portal
                .post("/account/v1/sessions/revoke-others", &pending, Value::Null)
                .await
        ),
        (403, "mfa_required")
    );
    assert_eq!(
        refusal(
            &portal
                .post(
                    "/auth/v1/mfa/verify",
                    &pending,
                    json!({ "method": "totp", "code": "000000" })
                )
                .await
        ),
        (401, "invalid_totp_code")
    );
    // The code that confirmed the enrolment is spent; the next step's is not.
    let spent = json!({ "method": "totp", "code": portal.totp(secret) });
    assert_eq!(
        refusal(
            &portal
                .post("/auth/v1/mfa/verify", &pending, spent.clone())
                .await
        ),
        (401, "invalid_totp_code")
    );
    portal.ahead.fetch_add(30, Ordering::SeqCst);
    let fresh = json!({ "method": "totp", "code": portal.totp(secret) });
    let verified = portal
        .post("/auth/v1/mfa/verify", &pending, fresh.clone())
        .await;
    assert_eq!(
        (
            &verified.2["authenticated"],
            &verified.2["remaining_recovery_codes"]
        ),
        (&json!(true), &json!(10))
    );
    let active = session(&verified);
    assert_ne!(active.cookie, pending.cookie);
    // The token from before the second factor is dead; the new one is signed in.
    assert_eq!(
        refusal(&portal.get("/account/v1/security", &pending).await),
        (401, "unauthenticated")
    );
    assert_eq!(
        refusal(
            &portal
                .post("/auth/v1/mfa/verify", &pending, fresh.clone())
                .await
        ),
        (401, "unauthenticated")
    );
    assert_eq!(
        portal.get("/account/v1/security", &active).await.0,
        StatusCode::OK
    );
    assert_eq!(
        portal.get("/account/v1/session", &active).await.2["mfa_verified"],
        true
    );

    // A replayed code is refused; a recovery code works once, and is then gone.
    let pending = session(&portal.login("open", &passkey).await);
    assert_eq!(
        refusal(&portal.post("/auth/v1/mfa/verify", &pending, fresh).await),
        (401, "invalid_totp_code")
    );
    let recovery = json!({ "method": "recovery_code", "code": codes["codes"][0].as_str().unwrap().to_uppercase() });
    let recovered = portal
        .post("/auth/v1/mfa/verify", &pending, recovery.clone())
        .await;
    assert_eq!(
        (recovered.0, &recovered.2["remaining_recovery_codes"]),
        (StatusCode::OK, &json!(9))
    );
    let pending = session(&portal.login("open", &passkey).await);
    assert_eq!(
        refusal(&portal.post("/auth/v1/mfa/verify", &pending, recovery).await),
        (401, "invalid_recovery_code")
    );
    assert_eq!(
        refusal(
            &portal
                .post(
                    "/auth/v1/mfa/verify",
                    &pending,
                    json!({ "method": "sms", "code": "1" })
                )
                .await
        ),
        (400, "invalid_request")
    );
    // Too many wrong codes lock the enrolment, whatever comes next.
    for attempt in 0..6 {
        let wrong = portal
            .post(
                "/auth/v1/mfa/verify",
                &pending,
                json!({ "method": "totp", "code": "000000" }),
            )
            .await;
        let expected = if attempt < 4 {
            (401, "invalid_totp_code")
        } else {
            (429, "totp_locked_out")
        };
        assert!(
            refusal(&wrong) == expected || attempt == 4,
            "{attempt}: {}",
            wrong.2
        );
    }
    assert_eq!(
        portal
            .post(
                "/account/v1/totp/disable",
                &session(&recovered),
                Value::Null
            )
            .await
            .2["enrolled"],
        false
    );
    assert_eq!(
        portal.login("open", &passkey).await.2["mfa_required"],
        false
    );

    // Without an encryption key there is no TOTP to enrol.
    let keyless = Portal::new(false).await;
    let (me, _) = keyless.account("open").await;
    assert_eq!(
        refusal(
            &keyless
                .post("/account/v1/totp/enroll/start", &me, Value::Null)
                .await
        ),
        (503, "totp_not_configured")
    );
    assert_eq!(
        keyless.get("/account/v1/security", &me).await.2["totp"]["configured"],
        false
    );
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "one scenario, start to finish")]
async fn passkeys_and_sessions_are_the_subjects_own_to_add_and_revoke() {
    let portal = Portal::new(true).await;
    let (me, first) = portal.account("open").await;
    let started = portal
        .post("/account/v1/passkeys/register/start", &me, Value::Null)
        .await
        .2;
    let (second, credential) = SoftPasskey::enrol(&started["options"]["publicKey"]);
    let body = json!({ "challenge_id": started["challenge_id"], "credential": credential, "label": "laptop" });
    let added = portal
        .post("/account/v1/passkeys/register/finish", &me, body)
        .await;
    assert_eq!(
        (added.0, &added.2["credential_id"], &added.2["label"]),
        (StatusCode::OK, &json!(second.id()), &json!("laptop"))
    );
    let listed = portal.get("/account/v1/security", &me).await.2;
    let ids: Vec<&str> = listed["passkeys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["credential_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        (ids, &listed["passkeys"][0]["label"]),
        (
            vec![first.id().as_str(), second.id().as_str()],
            &json!("phone")
        )
    );
    // Either may go, and the other signs in; the last one may not.
    let passkey = |id: String| format!("/account/v1/passkeys/{id}");
    assert_eq!(
        portal
            .call(DELETE, &passkey(second.id()), Some(&me), Value::Null)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        refusal(
            &portal
                .call(DELETE, &passkey(second.id()), Some(&me), Value::Null)
                .await
        ),
        (404, "not_found")
    );
    assert_eq!(
        refusal(
            &portal
                .call(DELETE, &passkey(first.id()), Some(&me), Value::Null)
                .await
        ),
        (409, "last_passkey_forbidden")
    );
    assert_eq!(
        refusal(&portal.login("open", &second).await),
        (401, "authentication_failed")
    );

    // Three sessions: revoke one by id, then all others, then sign out.
    let (phone, laptop) = (
        session(&portal.login("open", &first).await),
        session(&portal.login("open", &first).await),
    );
    let listed = portal.get("/account/v1/security", &laptop).await.2;
    let sessions = listed["sessions"].as_array().unwrap();
    assert_eq!(
        (
            sessions.len(),
            sessions.iter().filter(|s| s["current"] == true).count()
        ),
        (3, 1)
    );
    let own = sessions.iter().find(|s| s["current"] == true).unwrap()["session_id"]
        .as_str()
        .unwrap();
    let oldest = sessions[0]["session_id"].as_str().unwrap();
    assert_eq!(
        portal
            .call(
                DELETE,
                &format!("/account/v1/sessions/{oldest}"),
                Some(&laptop),
                Value::Null
            )
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        refusal(&portal.get("/account/v1/session", &me).await),
        (401, "unauthenticated")
    );
    assert_eq!(
        refusal(
            &portal
                .call(
                    DELETE,
                    &format!("/account/v1/sessions/{oldest}"),
                    Some(&laptop),
                    Value::Null
                )
                .await
        ),
        (404, "not_found")
    );
    assert_eq!(
        portal
            .post("/account/v1/sessions/revoke-others", &laptop, Value::Null)
            .await
            .2["revoked_count"],
        1
    );
    assert_eq!(
        refusal(&portal.get("/account/v1/session", &phone).await),
        (401, "unauthenticated")
    );
    let remaining = portal.get("/account/v1/security", &laptop).await.2;
    assert_eq!(
        remaining["sessions"],
        json!([{ "session_id": own, "current": true, "user_agent_summary": null, "created_at": remaining["sessions"][0]["created_at"], "last_seen_at": remaining["sessions"][0]["last_seen_at"], "expires_at": remaining["sessions"][0]["expires_at"] }])
    );
    let out = portal
        .post("/account/v1/logout", &laptop, Value::Null)
        .await;
    assert_eq!(out.0, StatusCode::NO_CONTENT);
    assert!(
        out.1["set-cookie"]
            .to_str()
            .unwrap()
            .starts_with("rustsso_user=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
    );
    assert_eq!(
        refusal(&portal.get("/account/v1/session", &laptop).await),
        (401, "unauthenticated")
    );
    assert_eq!(portal.count("SELECT count(*) FROM user_portal_sessions WHERE realm_id = $1 AND state <> 'revoked'", "open").await, 0);
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "one scenario, start to finish")]
async fn one_subject_or_realm_never_reaches_another_and_a_request_must_be_the_pages_own() {
    let portal = Portal::new(true).await;
    let ((kim, kim_key), (lee, _), (far, _)) = (
        portal.account("open").await,
        portal.account("open").await,
        portal.account("other").await,
    );
    let of =
        |view: &Value, list: &str, field: &str| view[list][0][field].as_str().unwrap().to_owned();
    let kims = portal.get("/account/v1/security", &kim).await.2;
    // Another subject's session and passkey are not there to remove, in the realm or outside.
    for stranger in [&lee, &far] {
        for path in [
            format!(
                "/account/v1/sessions/{}",
                of(&kims, "sessions", "session_id")
            ),
            format!(
                "/account/v1/passkeys/{}",
                of(&kims, "passkeys", "credential_id")
            ),
        ] {
            assert_eq!(
                refusal(
                    &portal
                        .call(DELETE, &path, Some(stranger), Value::Null)
                        .await
                ),
                (404, "not_found"),
                "{path}"
            );
        }
        assert_eq!(
            portal
                .post("/account/v1/sessions/revoke-others", stranger, Value::Null)
                .await
                .2["revoked_count"],
            0
        );
    }
    assert_eq!(
        portal.get("/account/v1/session", &kim).await.0,
        StatusCode::OK
    );
    // A token is its realm's: presented as the other realm's, it opens nothing there, and
    // a passkey of one realm does not sign in to the other.
    let moved = kim
        .cookie
        .replace(&portal.realm("open"), &portal.realm("other"));
    let moved = Session {
        cookie: moved,
        csrf: kim.csrf.clone(),
    };
    assert_eq!(
        refusal(&portal.get("/account/v1/session", &moved).await),
        (401, "unauthenticated")
    );
    assert_eq!(
        refusal(&portal.login("other", &kim_key).await),
        (401, "authentication_failed")
    );
    // Forced row-level security: the request-handling role sees the other realm's rows from
    // inside that realm only.
    let mut tx = begin_realm_tx(&portal.app, &portal.realm("other"))
        .await
        .unwrap();
    let seen: (i64, i64) = sqlx::query_as("SELECT count(*), count(*) FILTER (WHERE realm_id <> app_realm_id()) FROM user_portal_sessions")
        .fetch_one(&mut *tx).await.unwrap();
    assert_eq!(seen, (1, 0));
    drop(tx);

    // A linked account can be unlinked by its subject only, and not as the last way in.
    let sub = Uuid::parse_str(kims["subject_id"].as_str().unwrap()).unwrap();
    sqlx::query("INSERT INTO identities (identity_id, realm_id, sub, provider, provider_sub) VALUES ($1, $2, $3, 'google', $1::text), ($4, $2, $3, 'kakao', $4::text)")
        .bind(Uuid::now_v7()).bind(portal.realm("open")).bind(sub).bind(Uuid::now_v7()).execute(&portal.owner).await.unwrap();
    let linked = portal.get("/account/v1/security", &kim).await.2;
    let account = |at: usize| {
        format!(
            "/account/v1/external-accounts/{}",
            linked["external_accounts"][at]["id"].as_str().unwrap()
        )
    };
    assert_eq!(
        (
            &linked["external_accounts"][0]["provider"],
            linked["external_accounts"].as_array().unwrap().len()
        ),
        (&json!("google"), 2)
    );
    assert_eq!(
        refusal(
            &portal
                .call(DELETE, &account(0), Some(&lee), Value::Null)
                .await
        ),
        (404, "not_found")
    );
    assert_eq!(
        portal
            .call(DELETE, &account(0), Some(&kim), Value::Null)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    sqlx::query("DELETE FROM webauthn_credentials WHERE sub = $1")
        .bind(sub)
        .execute(&portal.owner)
        .await
        .unwrap();
    assert_eq!(
        refusal(
            &portal
                .call(DELETE, &account(1), Some(&kim), Value::Null)
                .await
        ),
        (409, "last_auth_method_forbidden")
    );

    // Origin and CSRF: a mutation needs the portal origin, once, and the session's own token.
    let (cookie, csrf) = (
        ("cookie", kim.cookie.as_str()),
        ("x-csrf-token", kim.csrf.as_str()),
    );
    assert_eq!(portal.logout(&[cookie, csrf]).await, "origin_mismatch");
    assert_eq!(
        portal
            .logout(&[("origin", "https://evil.invalid"), cookie, csrf])
            .await,
        "origin_mismatch"
    );
    assert_eq!(
        portal
            .logout(&[("origin", ORIGIN), ("origin", ORIGIN), cookie, csrf])
            .await,
        "origin_mismatch"
    );
    assert_eq!(
        portal.logout(&[("origin", ORIGIN), cookie]).await,
        "csrf_mismatch"
    );
    assert_eq!(
        portal
            .logout(&[
                ("origin", ORIGIN),
                cookie,
                ("x-csrf-token", lee.csrf.as_str())
            ])
            .await,
        "csrf_mismatch"
    );
    assert_eq!(
        portal.logout(&[("origin", ORIGIN), csrf]).await,
        "unauthenticated"
    );
    assert_eq!(
        portal
            .logout(&[("origin", ORIGIN), cookie, cookie, csrf])
            .await,
        "unauthenticated"
    );
    assert_eq!(
        portal.get("/account/v1/session", &kim).await.0,
        StatusCode::OK
    );
    // Strict JSON: a key twice (at any depth), an unknown field, or trailing data is refused.
    let start = format!("/auth/v1/realms/{}/signup/start", portal.realm("open"));
    for body in [
        r#"{"email":"a@example.com","email":"b@example.com"}"#,
        r#"{"email":"a@example.com","admin":true}"#,
        r#"{"email":"a@example.com"} {}"#,
        r#"{"email":"not an address"}"#,
        // The root is an object: serde alone would read the fields of an array in order.
        r#"["a@b.invalid",null,null]"#,
        r#""a@b.invalid""#,
        "null",
        "[]",
    ] {
        assert_eq!(
            refusal(
                &portal
                    .send(POST, &start, &[("origin", ORIGIN)], body.to_owned())
                    .await
            ),
            (400, "invalid_request"),
            "{body}"
        );
    }
    let nested = r#"{"challenge_id":"00000000-0000-0000-0000-000000000000","credential":{"id":"a","id":"b"}}"#;
    assert_eq!(
        refusal(
            &portal
                .send(
                    POST,
                    &start.replace("start", "finish"),
                    &[("origin", ORIGIN)],
                    nested.to_owned()
                )
                .await
        ),
        (400, "invalid_request")
    );
    assert_eq!(
        refusal(
            &portal
                .send(GET, "/account/v1/unknown", &[], String::new())
                .await
        ),
        (404, "not_found")
    );
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "one scenario, start to finish")]
async fn a_consent_is_decided_once_by_the_subject_it_is_addressed_to() {
    let portal = Portal::new(true).await;
    let ((kim, _), (lee, _)) = (portal.account("open").await, portal.account("open").await);
    let sub = Uuid::parse_str(
        portal.get("/account/v1/session", &kim).await.2["subject_id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let request = ConsentRequest {
        client_id: "shop".into(),
        client_name: "Shop".into(),
        requested_scopes: vec!["openid".into(), "email".into()],
    };
    for id in ["c-1", "c-2"] {
        portal
            .consents
            .0
            .lock()
            .unwrap()
            .insert(id.to_owned(), (sub, request.clone()));
    }
    let shown = portal.get("/auth/v1/consent/c-1", &kim).await;
    assert_eq!(
        shown.2,
        json!({ "consent_id": "c-1", "client_id": "shop", "client_name": "Shop", "requested_scopes": ["openid", "email"], "csrf_token": kim.csrf })
    );
    // An id that is not 1 to 128 characters of [A-Za-z0-9_-] is not looked up.
    for id in ["c.1", "c%201", &"c".repeat(129)] {
        let path = format!("/auth/v1/consent/{id}");
        assert_eq!(
            refusal(&portal.get(&path, &kim).await),
            (400, "invalid_request"),
            "{id}"
        );
        let decided = portal
            .post(&path, &kim, json!({ "decision": "deny" }))
            .await;
        assert_eq!(refusal(&decided), (400, "invalid_request"), "{id}");
    }
    assert_eq!(
        refusal(
            &portal
                .get(&format!("/auth/v1/consent/{}", "c".repeat(128)), &kim)
                .await
        ),
        (404, "not_found")
    );
    assert_eq!(
        refusal(&portal.get("/auth/v1/consent/c-1", &lee).await),
        (404, "not_found")
    );
    assert_eq!(
        refusal(
            &portal
                .post(
                    "/auth/v1/consent/c-1",
                    &lee,
                    json!({ "decision": "approve" })
                )
                .await
        ),
        (404, "not_found")
    );
    for body in [
        json!({ "decision": "approve", "granted_scopes": ["admin"] }),
        json!({ "decision": "approve", "granted_scopes": [] }),
        json!({ "decision": "maybe" }),
        json!({ "decision": "deny", "granted_scopes": ["openid"] }),
    ] {
        assert_eq!(
            refusal(
                &portal
                    .post("/auth/v1/consent/c-1", &kim, body.clone())
                    .await
            ),
            (400, "invalid_request"),
            "{body}"
        );
    }
    let approved = portal
        .post(
            "/auth/v1/consent/c-1",
            &kim,
            json!({ "decision": "approve", "granted_scopes": ["openid"] }),
        )
        .await;
    assert_eq!(
        approved.2,
        json!({ "decision": "approve", "granted_scopes": ["openid"], "redirect_uri": "https://rp.invalid/cb?Approve([\"openid\"])" })
    );
    assert_eq!(
        refusal(
            &portal
                .post(
                    "/auth/v1/consent/c-1",
                    &kim,
                    json!({ "decision": "approve" })
                )
                .await
        ),
        (404, "not_found")
    );
    let denied = portal
        .post("/auth/v1/consent/c-2", &kim, json!({ "decision": "deny" }))
        .await;
    assert_eq!(
        (denied.0, &denied.2["redirect_uri"]),
        (StatusCode::OK, &json!("https://rp.invalid/cb?Deny"))
    );
    assert_eq!(portal.count("SELECT count(*) FROM audit_events WHERE realm_id = $1 AND event_type = 'portal.consent.decide'", "open").await, 2);
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "one scenario, start to finish")]
async fn a_body_an_id_or_a_method_out_of_shape_is_refused_and_only_live_sessions_are_listed() {
    let portal = Portal::new(true).await;
    let (me, passkey) = portal.account("open").await;
    let sub = portal.get("/account/v1/session", &me).await.2["subject_id"].clone();
    let sub = Uuid::parse_str(sub.as_str().unwrap()).unwrap();
    let linked = Uuid::now_v7();
    sqlx::query("INSERT INTO identities (identity_id, realm_id, sub, provider, provider_sub) VALUES ($1, $2, $3, 'google', $1::text)")
        .bind(linked).bind(portal.realm("open")).bind(sub).execute(&portal.owner).await.unwrap();
    let second = session(&portal.login("open", &passkey).await);
    let view = portal.get("/account/v1/security", &me).await.2;
    let signed = [
        ("origin", ORIGIN),
        ("cookie", me.cookie.as_str()),
        ("x-csrf-token", me.csrf.as_str()),
    ];

    // A DELETE takes no body, whatever is in it: refused before anything is removed, and
    // before the session is looked up, so that no session counts as seen because of it.
    // Nor does it matter whose the request is: one without a session is refused the same.
    let seen = || async {
        let sql = "SELECT array_agg(last_seen_at::text ORDER BY id) FROM user_portal_sessions WHERE realm_id = $1";
        let seen: Vec<String> = sqlx::query_scalar(sql)
            .bind(portal.realm("open"))
            .fetch_one(&portal.owner)
            .await
            .unwrap();
        seen
    };
    let before = seen().await;
    let deletions = [
        format!(
            "/account/v1/sessions/{}",
            view["sessions"][1]["session_id"].as_str().unwrap()
        ),
        format!("/account/v1/passkeys/{}", passkey.id()),
        format!("/account/v1/external-accounts/{linked}"),
    ];
    for path in &deletions {
        for body in ["{}", "null", " ", r#"{"confirm":true}"#] {
            let answer = portal.send(DELETE, path, &signed, body.to_owned()).await;
            assert_eq!(refusal(&answer), (400, "invalid_request"), "{path} {body}");
        }
        let anonymous = portal
            .send(DELETE, path, &[("origin", ORIGIN)], "{}".to_owned())
            .await;
        assert_eq!(refusal(&anonymous), (400, "invalid_request"), "{path}");
    }
    assert_eq!((before.len(), seen().await), (2, before));
    // A POST without parameters takes no body or `{}`: no other JSON, no key at all (so
    // none twice), nothing after it.
    let bare = [
        "/account/v1/passkeys/register/start",
        "/account/v1/recovery-codes/regenerate",
        "/account/v1/sessions/revoke-others",
        "/account/v1/totp/enroll/start",
        "/account/v1/totp/disable",
        "/account/v1/logout",
    ];
    for path in bare {
        for body in [
            r#"{"a":1,"a":1}"#,
            r#"{"a":1}"#,
            "[]",
            "null",
            "0",
            "{} {}",
            " ",
        ] {
            let answer = portal.send(POST, path, &signed, body.to_owned()).await;
            assert_eq!(refusal(&answer), (400, "invalid_request"), "{path} {body}");
        }
    }
    // None of it did anything: both sessions, the passkey and the linked account are there,
    // no recovery code was issued and no TOTP enrolment started.
    assert_eq!(
        portal.get("/account/v1/session", &second).await.0,
        StatusCode::OK
    );
    let after = portal.get("/account/v1/security", &me).await.2;
    assert_eq!(
        (
            after["sessions"].as_array().map(Vec::len),
            &after["passkeys"],
            &after["external_accounts"]
        ),
        (Some(2), &view["passkeys"], &view["external_accounts"])
    );
    assert_eq!(
        (
            &after["recovery_codes"]["remaining_count"],
            &after["totp"]["pending_enrollment"]
        ),
        (&json!(0), &json!(false))
    );
    for path in &bare[..4] {
        let answer = portal.send(POST, path, &signed, "{}".to_owned()).await;
        assert_eq!(answer.0, StatusCode::OK, "{path} {}", answer.2);
    }
    assert_eq!(
        refusal(&portal.get("/account/v1/session", &second).await),
        (401, "unauthenticated")
    );

    // A passkey id that is not 1 to 256 characters of [A-Za-z0-9_-] is not looked up.
    for id in ["a.b", "a%20b", "a+b=", &"a".repeat(257)] {
        let path = format!("/account/v1/passkeys/{id}");
        let answer = portal.call(DELETE, &path, Some(&me), Value::Null).await;
        assert_eq!(refusal(&answer), (400, "invalid_request"), "{id}");
    }
    let unknown = format!("/account/v1/passkeys/{}", "a".repeat(256));
    assert_eq!(
        refusal(&portal.call(DELETE, &unknown, Some(&me), Value::Null).await),
        (404, "not_found")
    );

    // What the router refuses on its own is JSON as well, and may not be stored either.
    let start = format!("/auth/v1/realms/{}/signup/start", portal.realm("open"));
    let large = format!(r#"{{"email":"{}@example.com"}}"#, "a".repeat(64 * 1024));
    let answer = portal
        .send(POST, &start, &[("origin", ORIGIN)], large.clone())
        .await;
    assert_eq!(
        (answer.0.as_u16(), &answer.2),
        (413, &json!({ "error": "payload_too_large" }))
    );
    let answer = portal
        .send(POST, "/account/v1/logout", &signed, large)
        .await;
    assert_eq!(
        (answer.0.as_u16(), &answer.2),
        (413, &json!({ "error": "payload_too_large" }))
    );
    let answer = portal.send(GET, &start, &[], String::new()).await;
    assert_eq!(
        (answer.0.as_u16(), &answer.2),
        (405, &json!({ "error": "method_not_allowed" }))
    );
    assert_eq!(
        (
            answer.1["allow"].to_str().unwrap(),
            answer.1["content-type"].to_str().unwrap()
        ),
        ("POST", "application/json")
    );
    let answer = portal
        .send(Method::PUT, "/account/v1/session", &signed, String::new())
        .await;
    assert_eq!(
        (answer.0.as_u16(), &answer.2),
        (405, &json!({ "error": "method_not_allowed" }))
    );

    // The list of sessions is of those a request would be let in with: not one that was
    // idle for longer than the realm allows (1800 s), nor one from before the subject's
    // `session_version` moved on.
    let (idle, outdated) = (
        session(&portal.login("open", &passkey).await),
        session(&portal.login("open", &passkey).await),
    );
    let listed = portal.get("/account/v1/security", &me).await.2;
    let ids: Vec<Uuid> = listed["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| Uuid::parse_str(s["session_id"].as_str().unwrap()).unwrap())
        .collect();
    assert_eq!(
        (ids.len(), &listed["sessions"][0]["current"]),
        (3, &json!(true))
    );
    for (id, change) in [
        (
            ids[1],
            "last_seen_at = clock_timestamp() - interval '1801 seconds'",
        ),
        (ids[2], "session_version = session_version + 1"),
    ] {
        let sql = format!("UPDATE user_portal_sessions SET {change} WHERE id = $1");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .execute(&portal.owner)
            .await
            .unwrap();
    }
    let listed = portal.get("/account/v1/security", &me).await.2;
    let left: Vec<&str> = listed["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["session_id"].as_str().unwrap())
        .collect();
    assert_eq!(left, [ids[0].to_string()]);
    for gone in [&idle, &outdated] {
        assert_eq!(
            refusal(&portal.get("/account/v1/session", gone).await),
            (401, "unauthenticated")
        );
    }
    let out = portal
        .send(POST, "/account/v1/logout", &signed, "{}".to_owned())
        .await;
    assert_eq!(out.0, StatusCode::NO_CONTENT);
}
