//! The portal with the interactive OIDC flow, over HTTP on loopback and on the PostgreSQL 16
//! named by `DATABASE_URL` as a role that owns the schema and may create roles. The browser
//! is a software passkey and a cookie; every realm, account and client is the test's own.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration as StdDuration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::post;
use axum::{Router, extract::State};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sso_cli::portal::{PortalConfig, RealmPortal, SignupMode};
use sso_cli::serve::ServeError;
use sso_cli::serve::portal_oidc::{
    ENV_CONSENT_HMAC_KEY, ENV_PORTAL_DEV_LOOPBACK, ENV_PORTAL_ENABLED, ENV_PORTAL_ORIGIN,
    HttpsLogoutTransport, PortalOidcConfig, PortalOidcParts, PortalOidcRuntime,
    build_portal_oidc_router,
};
use sso_crypto::hash::{pkce_s256_challenge, sha256};
use sso_crypto::{JwksKeyRing, MasterKek, SecretBytes, SigningAlgorithm, SigningKey};
use sso_domain::RealmId;
use sso_oidc::{BackchannelLogoutDispatcher, OidcConfig, OidcState, RealmKeys};
use sso_storage::{DbRole, provision_login_role, run_migrations};
use sso_webauthn::{ReEnrollmentKey, RecoveryService};
use time::{Duration, OffsetDateTime};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::OnceCell;
use url::Url;
use uuid::Uuid;

const RP_ID: &str = "w1.invalid";
const ORIGIN: &str = "https://account.w1.invalid";
const CALLBACK: &str = "https://app.w1.invalid/cb";
const SIGNED_OUT: &str = "https://app.w1.invalid/signed-out";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const TOTP_KEY: &str = "RUSTSSO_TOTP_ENCRYPTION_KEY";

/// The passwords of the two login roles, set once.
static LOGINS: OnceCell<[String; 2]> = OnceCell::const_new();

fn random_key() -> String {
    URL_SAFE_NO_PAD.encode(sha256(Uuid::new_v4().as_bytes()))
}

fn resolve(vars: &[(&str, &str)]) -> Result<Option<PortalOidcConfig>, ServeError> {
    let var = |name: &str| vars.iter().find(|(key, _)| *key == name);
    PortalOidcConfig::resolve(|name| var(name).map(|(_, value)| (*value).to_owned()))
}

#[test]
fn the_portal_is_off_by_default_and_fails_closed() {
    let key = random_key();
    let hex = "00112233445566778899aabbccddeeff0123456789ABCDEFfedcba9876543210";
    let (on, origin) = ((ENV_PORTAL_ENABLED, "true"), (ENV_PORTAL_ORIGIN, ORIGIN));
    let consent = (ENV_CONSENT_HMAC_KEY, key.as_str());

    // Off: nothing else is needed, or looked at.
    assert!(resolve(&[]).unwrap().is_none());
    let off = [(ENV_PORTAL_ENABLED, "false"), (ENV_CONSENT_HMAC_KEY, "x")];
    assert!(resolve(&off).unwrap().is_none() && resolve(&[origin, consent]).unwrap().is_none());

    let config = resolve(&[on, origin, consent]).unwrap().unwrap();
    assert!(config.enabled && config.signup_modes.is_empty());
    assert!(!format!("{config:?}").contains("key"), "{config:?}");
    let config = resolve(&[on, origin, consent, (TOTP_KEY, hex)]);
    let config = config.unwrap().unwrap();
    assert_eq!(config.totp_encryption_key.unwrap()[..3], [0x00, 0x11, 0x22]);
    let dev = (ENV_PORTAL_DEV_LOOPBACK, "true");
    let local = (ENV_PORTAL_ORIGIN, "http://localhost:3000");
    assert!(resolve(&[on, local, dev, consent]).unwrap().is_some());

    let missing =
        |vars: &[_], name| assert_eq!(resolve(vars).unwrap_err(), ServeError::MissingSetting(name));
    missing(&[on, consent], ENV_PORTAL_ORIGIN);
    missing(&[on, origin], ENV_CONSENT_HMAC_KEY);

    let invalid = |vars: &[(&str, &str)], name| match resolve(vars) {
        Err(ServeError::InvalidSetting(refused, _)) => assert_eq!(refused, name),
        other => panic!("{name}: {other:?}"),
    };
    let remote = (ENV_PORTAL_ORIGIN, "http://account.w1.invalid");
    invalid(&[on, remote, dev, consent], ENV_PORTAL_ORIGIN);
    invalid(&[on, origin, dev, consent], ENV_PORTAL_ORIGIN);
    let (zeros, long) = ("0".repeat(64), format!("{key}A"));
    // Each in place of the good value: the first of a name counts.
    for bad in [
        (ENV_PORTAL_ENABLED, "yes"),
        remote,
        local,
        (ENV_PORTAL_ORIGIN, "https://account.w1.invalid/"),
        (ENV_PORTAL_ORIGIN, "https://Account.w1.invalid"),
        (ENV_PORTAL_ORIGIN, "account.w1.invalid"),
        (ENV_CONSENT_HMAC_KEY, "too-short"),
        (ENV_CONSENT_HMAC_KEY, &zeros),
        (ENV_CONSENT_HMAC_KEY, &long),
        (ENV_CONSENT_HMAC_KEY, hex),
        (TOTP_KEY, &hex[1..]),
        (TOTP_KEY, "+"),
    ] {
        invalid(&[bad, on, origin, consent, (TOTP_KEY, hex)], bad.0);
    }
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

/// A signed-in browser: its `Cookie` header, and the CSRF token of the session.
#[derive(Clone)]
struct Session {
    cookie: String,
    csrf: String,
    sub: Uuid,
}

struct Answer {
    status: u16,
    headers: HeaderMap,
    body: Value,
}

impl Answer {
    /// Where a redirect goes.
    fn location(&self) -> Url {
        assert_eq!(self.status, 303, "{}", self.body);
        self.headers["location"].to_str().unwrap().parse().unwrap()
    }

    /// Where a decision sends the browser.
    fn back(&self) -> Url {
        assert_eq!(self.status, 200, "{}", self.body);
        self.body["redirect_uri"].as_str().unwrap().parse().unwrap()
    }

    fn refused(&self, status: u16, error: &str) {
        assert_eq!((self.status, &self.body["error"]), (status, &json!(error)));
        assert!(!self.headers.contains_key("location"));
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

async fn listen(router: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await });
    addr
}

/// One request over a connection of its own.
async fn http(addr: SocketAddr, request: Request<Body>) -> Answer {
    let io = TokioIo::new(TcpStream::connect(addr).await.unwrap());
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(connection);
    let response = sender.send_request(request).await.unwrap();
    let (status, headers) = (response.status().as_u16(), response.headers().clone());
    assert_eq!(headers["cache-control"], "no-store");
    let body = to_bytes(Body::new(response.into_body()), 1 << 20).await;
    let body = serde_json::from_slice(&body.unwrap()).unwrap_or(Value::Null);
    Answer {
        status,
        headers,
        body,
    }
}

/// The name of the second realm of the host with `realm`.
fn other(realm: &str) -> String {
    format!("{realm}-other")
}

/// Registers `client` in `realm` with [`CALLBACK`].
async fn register(owner: &PgPool, realm: &str, client: &str, logout_uri: Option<&str>) {
    sqlx::query("INSERT INTO clients (client_id, realm_id, tier, audience, redirect_uris, backchannel_logout_uri, allowed_scopes, region_policy_json, auth_methods, config_sha256) VALUES ($1, $2, 'first_party', 'api:' || $1, $3, $4, '{openid,orders:read}', $5, '{passkey}', repeat('0', 64))")
        .bind(client).bind(realm).bind(vec![CALLBACK.to_owned()]).bind(logout_uri)
        .bind(json!({"supported_regions": ["KR"], "cross_region_access": "deny"}))
        .execute(owner).await.unwrap();
}

/// The portal on one listener, the provider with the token endpoint on another, over the same
/// [`OidcState`]; one realm with open sign-up, and a client in it; and another realm.
#[derive(Clone)]
struct Host {
    owner: PgPool,
    oidc: OidcState,
    portal: SocketAddr,
    provider: SocketAddr,
    realm: String,
    client: String,
}

impl Host {
    async fn new(dispatcher: BackchannelLogoutDispatcher, logout_uri: Option<&str>) -> Self {
        let url = std::env::var("DATABASE_URL").expect("a disposable PostgreSQL 16");
        let options: PgConnectOptions = url.parse().unwrap();
        let pool = || PgPoolOptions::new().max_connections(4);
        let owner = pool().connect_with(options.clone()).await.unwrap();
        let init = || async {
            run_migrations(&owner).await.unwrap();
            let logins = [(); 2].map(|()| format!("w1{}", Uuid::new_v4().simple()));
            for (role, password) in [DbRole::App, DbRole::RealmAdmin].into_iter().zip(&logins) {
                provision_login_role(&owner, role, password).await.unwrap();
            }
            logins
        };
        let logins = LOGINS.get_or_init(init).await;
        let [app, admin] = [(DbRole::App, 0), (DbRole::RealmAdmin, 1)].map(|(role, at)| {
            let login = options.clone().username(role.name()).password(&logins[at]);
            pool().connect_lazy_with(login)
        });

        let realm = format!("w1-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let other = other(&realm);
        sqlx::query("INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec) SELECT unnest($1::text[]), 'ecosystem', 'optional_step_up', 1800")
            .bind(vec![realm.clone(), other.clone()]).execute(&owner).await.unwrap();
        let client = format!("app-{realm}");
        register(&owner, &realm, &client, logout_uri).await;

        let keys = |realm: &str| {
            let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
            let (kid, der) = (key.kid().to_owned(), key.expose_pkcs8_der());
            let copy = SigningKey::from_pkcs8_der(&kid, SigningAlgorithm::EdDsa, der);
            let mut ring = JwksKeyRing::new();
            ring.stage(key).unwrap();
            let (now, retire) = (OffsetDateTime::now_utc(), Duration::seconds(900));
            ring.activate(&kid, now, retire).unwrap();
            let keys = RealmKeys {
                signing: ring,
                mac_key: SecretBytes::from_slice(random_key().as_bytes()),
                logout_signing: copy.ok(),
            };
            (RealmId::new(realm).unwrap(), keys)
        };
        let realms = [keys(&realm), keys(&other)];
        let oidc = OidcState::new(&OidcConfig::new(ORIGIN), app.clone(), realms).unwrap();

        let key = ReEnrollmentKey::new(&SecretBytes::new(vec![7; 32])).unwrap();
        let portal = || RealmPortal {
            display_name: "W1".to_owned(),
            signup_mode: SignupMode::Closed,
            external_idps: Vec::new(),
            home_region: "KR".to_owned(),
            declared_country: "KR".to_owned(),
        };
        let portal = PortalConfig {
            portal_origin: String::new(),
            rp_id: RP_ID.to_owned(),
            loopback_dev: false,
            realms: BTreeMap::from([(realm.clone(), portal()), (other, portal())]),
            pii_kek: MasterKek::generate().unwrap(),
            email_hash_key: SecretBytes::new(vec![9; 32]),
            recovery: RecoveryService::new(app.clone(), admin, 24, key.clone()).unwrap(),
            re_enrollment_key: key,
            totp: None,
            consent: None,
        };
        let config = resolve(&[
            (ENV_PORTAL_ENABLED, "true"),
            (ENV_PORTAL_ORIGIN, ORIGIN),
            (ENV_CONSENT_HMAC_KEY, &random_key()),
        ]);
        let mut config = config.unwrap().unwrap();
        config.signup_modes.insert(realm.clone(), SignupMode::Open);
        let registered = ((realm.clone(), client.clone()), vec![SIGNED_OUT.to_owned()]);
        let parts = PortalOidcParts {
            shared: None,
            portal,
            oidc: oidc.clone(),
            pool: app,
            post_logout_redirect_uris: BTreeMap::from([registered]),
            dispatcher,
        };
        let runtime = PortalOidcRuntime::new(&config, parts).unwrap();
        Self {
            portal: listen(build_portal_oidc_router(runtime)).await,
            provider: listen(sso_oidc::router(oidc.clone())).await,
            owner,
            oidc,
            realm,
            client,
        }
    }

    /// A top-level navigation of the browser to `path` of the portal origin.
    async fn navigate(&self, path: &str, who: Option<&Session>) -> Answer {
        let cookie = who.map_or("", |who| &who.cookie);
        let request = Request::get(path).header("host", "x");
        let request = request.header("cookie", cookie);
        http(self.portal, request.body(Body::empty()).unwrap()).await
    }

    /// Where the authorization request at `path` sends the browser.
    async fn sent(&self, path: &str, who: Option<&Session>) -> Url {
        self.navigate(path, who).await.location()
    }

    /// A `POST` as the page on `origin` makes it.
    async fn send(&self, origin: &str, path: &str, who: Option<&Session>, body: &Value) -> Answer {
        let (cookie, csrf) = who.map_or(("", ""), |who| (&who.cookie, &who.csrf));
        let request = Request::post(path).header("host", "x");
        let request = request.header("origin", origin).header("cookie", cookie);
        let request = request.header("x-csrf-token", csrf);
        let body = Body::from(body.to_string());
        http(self.portal, request.body(body).unwrap()).await
    }

    /// `start` and `finish` of a ceremony at `path` of the realm; `answer` is the passkey.
    async fn ceremony(&self, path: &str, body: Value, answer: impl Fn(&Value) -> Value) -> Answer {
        let path = |step| format!("/auth/v1/realms/{}/{path}/{step}", self.realm);
        let started = self.send(ORIGIN, &path("start"), None, &body).await.body;
        let credential = answer(&started["options"]["publicKey"]);
        let body = json!({ "challenge_id": started["challenge_id"], "credential": credential });
        let finished = self.send(ORIGIN, &path("finish"), None, &body).await;
        assert_eq!(finished.status, 200, "{}", finished.body);
        finished
    }

    async fn signup(&self) -> SoftPasskey {
        let email = json!({ "email": format!("{}@example.com", Uuid::new_v4().simple()) });
        let passkey = SoftPasskey::new();
        let enrol = |options: &Value| passkey.enrol(options);
        self.ceremony("signup", email, enrol).await;
        passkey
    }

    async fn login(&self, passkey: &SoftPasskey) -> Session {
        let assert = |options: &Value| passkey.assertion(options);
        let answer = self.ceremony("login/passkey", json!({}), assert).await;
        let cookie = answer.headers["set-cookie"].to_str().unwrap();
        assert!(cookie.starts_with("rustsso_user=") && cookie.ends_with("; Secure"));
        Session {
            cookie: cookie.split(';').next().unwrap().to_owned(),
            csrf: answer.body["csrf_token"].as_str().unwrap().to_owned(),
            sub: answer.body["subject_id"].as_str().unwrap().parse().unwrap(),
        }
    }

    /// The path of an authorization request, with `overrides`; an empty value is no value.
    fn request(&self, overrides: &[(&str, &str)]) -> String {
        let challenge = pkce_s256_challenge(VERIFIER);
        let mut pairs = BTreeMap::from([
            ("response_type", "code"),
            ("client_id", self.client.as_str()),
            ("redirect_uri", CALLBACK),
            ("scope", "openid orders:read"),
            ("state", "s t&a=te"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ]);
        pairs.extend(overrides.iter().copied());
        self.path("authorize", &pairs.into_iter().collect::<Vec<_>>())
    }

    fn path(&self, endpoint: &str, pairs: &[(&str, &str)]) -> String {
        let base = format!("{ORIGIN}/realms/{}/oauth2/{endpoint}", self.realm);
        let url = Url::parse_with_params(&base, pairs).unwrap();
        format!("{}?{}", url.path(), url.query().unwrap())
    }

    /// The consent id of the consent page `request` leads to.
    async fn consent(&self, request: &str, who: &Session) -> String {
        let page = self.sent(request, Some(who)).await;
        assert_eq!(target(&page), format!("{ORIGIN}/consent"));
        param(&page, "consent_id").unwrap()
    }

    async fn shown(&self, id: &str, who: Option<&Session>) -> Answer {
        self.navigate(&format!("/auth/v1/consent/{id}"), who).await
    }

    async fn decide(&self, id: &str, who: &Session, body: &Value) -> Answer {
        let path = format!("/auth/v1/consent/{id}");
        self.send(ORIGIN, &path, Some(who), body).await
    }

    /// Has the decision (consent id, browser, body) refused.
    async fn rejects(&self, by: (&str, &Session, &Value), status: u16, error: &str) {
        let answer = self.decide(by.0, by.1, by.2).await;
        answer.refused(status, error);
    }

    /// `end_session` with these parameters; an empty one is no value.
    async fn logout(&self, who: &Session, hint: &str, back: &str) -> Answer {
        let pairs = [
            ("id_token_hint", hint),
            ("post_logout_redirect_uri", back),
            ("state", "z"),
        ];
        self.navigate(&self.path("logout", &pairs), Some(who)).await
    }

    /// Redeems the code a decision or a redirect ended in.
    async fn exchange(&self, back: &Url, verifier: &str) -> Answer {
        assert_eq!(target(back), CALLBACK);
        assert_eq!(param(back, "state").as_deref(), Some("s t&a=te"));
        let code = param(back, "code").expect("a code");
        let form = [
            ("grant_type", "authorization_code"),
            ("client_id", &self.client),
            ("code", &code),
            ("redirect_uri", CALLBACK),
            ("code_verifier", verifier),
        ];
        let form = Url::parse_with_params(ORIGIN, form).unwrap();
        let request = Request::post(format!("/realms/{}/oauth2/token", self.realm))
            .header("host", "x")
            .header("content-type", "application/x-www-form-urlencoded");
        let body = Body::from(form.query().unwrap().to_owned());
        http(self.provider, request.body(body).unwrap()).await
    }

    /// Signs `who` in at the client: approves, and returns the ID token.
    async fn id_token(&self, who: &Session) -> String {
        let asked = self.request(&[("prompt", "consent")]);
        let id = self.consent(&asked, who).await;
        let approve = json!({ "decision": "approve" });
        let back = self.decide(&id, who, &approve).await.back();
        let tokens = self.exchange(&back, VERIFIER).await;
        assert_eq!(tokens.status, 200, "{}", tokens.body);
        tokens.body["id_token"].as_str().unwrap().to_owned()
    }

    /// The metadata of the events `event` about `sub`.
    async fn events(&self, event: &str, sub: Uuid) -> Vec<Value> {
        sqlx::query_scalar("SELECT metadata FROM audit_events WHERE event_type = $1 AND subject_sub = $2 ORDER BY event_id")
            .bind(event).bind(sub).fetch_all(&self.owner).await.unwrap()
    }

    /// The first event `event` about `sub`, which is recorded after the answer.
    async fn eventually(&self, event: &str, sub: Uuid) -> Value {
        for _ in 0..100 {
            if let Some(found) = self.events(event, sub).await.pop() {
                return found;
            }
            tokio::time::sleep(StdDuration::from_millis(50)).await;
        }
        panic!("no {event}");
    }
}

/// How the server delivers Logout Tokens in production.
fn production() -> BackchannelLogoutDispatcher {
    BackchannelLogoutDispatcher::new(Arc::new(HttpsLogoutTransport::new().unwrap()))
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn login_consent_code_exchange_and_logout_over_http() {
    let h = Host::new(production(), Some("https://10.0.0.5/bcl")).await;
    let passkey = h.signup().await;
    let asked = h.request(&[]);

    // Nobody is signed in: the login page, which leads back to this very request.
    let page = h.sent(&asked, None).await;
    assert_eq!(target(&page), format!("{ORIGIN}/login"));
    assert_eq!(param(&page, "realm").as_deref(), Some(h.realm.as_str()));
    let next = param(&page, "next").unwrap();
    assert!(next.starts_with(&format!("/realms/{}/oauth2/authorize?", h.realm)));

    let who = h.login(&passkey).await;
    let id = h.consent(&next, &who).await;
    let shown = h.shown(&id, Some(&who)).await.body;
    assert_eq!(shown["client_id"], h.client);
    assert_eq!(shown["requested_scopes"], json!(["openid", "orders:read"]));
    assert_eq!(shown["csrf_token"], who.csrf);

    // The decision needs the CSRF token and the origin; neither refusal spends the request.
    let mut forged = who.clone();
    forged.csrf = "x".to_owned();
    let approve = json!({ "decision": "approve" });
    h.rejects((&id, &forged, &approve), 403, "csrf_mismatch")
        .await;
    let (evil, path) = ("https://evil.example", format!("/auth/v1/consent/{id}"));
    let foreign = h.send(evil, &path, Some(&who), &approve).await;
    foreign.refused(403, "origin_mismatch");

    // Once.
    let back = h.decide(&id, &who, &approve).await.back();
    h.rejects((&id, &who, &approve), 404, "not_found").await;

    let tokens = h.exchange(&back, VERIFIER).await;
    assert_eq!(tokens.status, 200, "{}", tokens.body);
    let id_token = tokens.body["id_token"].as_str().unwrap();
    let now = OffsetDateTime::now_utc();
    let claims = h.oidc.verify_id_token(&h.realm, &h.client, id_token, now);
    let claims = claims.unwrap();
    assert_eq!(
        (claims.sub, claims.amr.join(" ").as_str()),
        (who.sub, "pop user")
    );
    assert!(!who.cookie.contains(&claims.sid.unwrap()));
    let again = h.exchange(&back, VERIFIER).await;
    again.refused(400, "invalid_grant");

    // The consent is on record: single sign-on without a page, and PKCE still counts.
    let back = h.sent(&asked, Some(&who)).await;
    let wrong = "another-verifier-another-verifier-another-0123";
    h.exchange(&back, wrong).await.refused(400, "invalid_grant");

    // The session ends although its relying party cannot be told: no internal address is.
    let answer = h.logout(&who, id_token, "").await;
    assert_eq!(answer.location().path(), "/login");
    let session = h.navigate("/account/v1/session", Some(&who)).await;
    session.refused(401, "unauthenticated");
    let failed = h.eventually("logout.backchannel.failed", who.sub).await;
    assert_eq!(failed["result"], "Refused(ForbiddenAddress)");
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn denied_stolen_and_narrowed_consents() {
    let h = Host::new(production(), None).await;
    let (passkey, asked) = (h.signup().await, h.request(&[]));
    let who = h.login(&passkey).await;
    let mallory = h.login(&h.signup().await).await;
    let elsewhere = h.login(&passkey).await;
    let approve = json!({ "decision": "approve" });

    // Another subject, and another browser of the same one, find nothing and spend nothing.
    let id = h.consent(&asked, &who).await;
    for thief in [&mallory, &elsewhere] {
        h.shown(&id, Some(thief)).await.refused(404, "not_found");
        h.rejects((&id, thief, &approve), 404, "not_found").await;
    }
    h.shown(&id, None).await.refused(401, "unauthenticated");

    let deny = json!({ "decision": "deny" });
    let back = h.decide(&id, &who, &deny).await.back();
    assert_eq!(target(&back), CALLBACK);
    assert_eq!(param(&back, "error").as_deref(), Some("access_denied"));
    assert_eq!(param(&back, "state").as_deref(), Some("s t&a=te"));
    assert_eq!(param(&back, "code"), None);
    for sub in [who.sub, mallory.sub] {
        for never in ["oauth.authorize", "oauth.consent"] {
            assert!(h.events(never, sub).await.is_empty(), "{never}");
        }
    }

    // Fewer scopes than asked for are all the client gets.
    let id = h.consent(&asked, &who).await;
    let more = json!({ "decision": "approve", "granted_scopes": ["openid", "admin"] });
    h.rejects((&id, &who, &more), 400, "invalid_request").await;
    let fewer = json!({ "decision": "approve", "granted_scopes": ["openid"] });
    let back = h.decide(&id, &who, &fewer).await.back();
    let tokens = h.exchange(&back, VERIFIER).await.body;
    assert_eq!(tokens["scope"], "openid", "{tokens}");

    // The rest is still asked for; and a decision of a session that ended meanwhile is none.
    let id = h.consent(&asked, &who).await;
    let (path, nothing) = ("/account/v1/logout", json!({}));
    assert_eq!(h.send(ORIGIN, path, Some(&who), &nothing).await.status, 204);
    h.rejects((&id, &who, &approve), 401, "unauthenticated")
        .await;
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn nothing_is_redirected_to_an_unregistered_address_and_no_login_loops() {
    let h = Host::new(production(), None).await;
    let passkey = h.signup().await;
    let who = h.login(&passkey).await;
    for forged in [
        ("redirect_uri", "https://evil.example/cb"),
        ("redirect_uri", "https://app.w1.invalid/cb/../x"),
        ("client_id", "nobody"),
        ("state", &"x".repeat(5000)),
    ] {
        for session in [None, Some(&who)] {
            let answer = h.navigate(&h.request(&[forged]), session).await;
            answer.refused(400, "invalid_request");
        }
    }
    let foreign = h.request(&[]).replace(&h.realm, "elsewhere");
    h.navigate(&foreign, None).await.refused(404, "not_found");
    // Two session cookies are none.
    let mut doubled = who.clone();
    doubled.cookie = format!("{0}; {0}", who.cookie);
    let page = h.sent(&h.request(&[]), Some(&doubled)).await;
    assert_eq!(page.path(), "/login");
    let silent = h.sent(&h.request(&[("prompt", "none")]), None).await;
    assert_eq!(target(&silent), CALLBACK);
    assert_eq!(param(&silent, "error").as_deref(), Some("login_required"));

    // `prompt=login` wants a new login, once; then the flow goes on.
    let page = h.sent(&h.request(&[("prompt", "login")]), Some(&who)).await;
    let page = h.sent(&param(&page, "next").unwrap(), Some(&who)).await;
    assert_eq!(page.path(), "/login", "the old session is not a new login");
    let who = h.login(&passkey).await;
    h.consent(&param(&page, "next").unwrap(), &who).await;

    // A class no login here reaches is reported after one login, not asked for forever.
    let gold = h.request(&[("acr_values", "gold")]);
    let page = h.sent(&gold, Some(&who)).await;
    assert_eq!(page.path(), "/login");
    let who = h.login(&passkey).await;
    let back = h.sent(&param(&page, "next").unwrap(), Some(&who)).await;
    assert_eq!(target(&back), CALLBACK);
    let error = param(&back, "error").unwrap();
    assert_eq!(error, "unmet_authentication_requirements");
}

type Received = Arc<Mutex<Vec<String>>>;

/// A relying party on loopback, and the bodies it was sent.
async fn relying_party() -> (String, Received) {
    let received = Received::default();
    let receive = |State(seen): State<Received>, body: String| async move {
        seen.lock().unwrap().push(body);
        StatusCode::NO_CONTENT
    };
    let router = Router::new().route("/bcl", post(receive));
    let addr = listen(router.with_state(received.clone())).await;
    (format!("http://{addr}/bcl"), received)
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn logout_ends_the_session_and_tells_the_relying_party() {
    let (uri, received) = relying_party().await;
    let loopback = BackchannelLogoutDispatcher::loopback_test_mode();
    let h = Host::new(loopback, Some(&uri)).await;
    let passkey = h.signup().await;
    let (who, other) = (h.login(&passkey).await, h.login(&passkey).await);
    let (hint, others) = (h.id_token(&who).await, h.id_token(&other).await);
    let signed_in = async |who: &Session| h.navigate("/account/v1/session", Some(who)).await.status;

    // An address that is not registered exactly, or no proof of who asks: nothing happens.
    for (hint, back) in [
        (hint.as_str(), "https://evil.example/"),
        (&hint, "https://app.w1.invalid/signed-out/"),
        ("", SIGNED_OUT),
        ("a.b.c", SIGNED_OUT),
    ] {
        let answer = h.logout(&who, hint, back).await;
        answer.refused(400, "invalid_request");
    }
    // Without the session's own ID token the user is asked.
    for hint in ["", &others] {
        let answer = h.logout(&who, hint, "").await;
        assert_eq!(answer.location().path(), "/account/security");
        assert!(!answer.headers.contains_key("set-cookie"));
    }
    assert_eq!(signed_in(&who).await, 200);

    let answer = h.logout(&who, &hint, SIGNED_OUT).await;
    assert_eq!(answer.location().as_str(), format!("{SIGNED_OUT}?state=z"));
    let removed = "rustsso_user=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Secure";
    assert_eq!(answer.headers["set-cookie"], removed);
    assert_eq!((signed_in(&who).await, signed_in(&other).await), (401, 200));
    assert_eq!(h.sent(&h.request(&[]), Some(&who)).await.path(), "/login");

    let delivered = h.eventually("logout.backchannel.delivered", who.sub).await;
    assert_eq!(delivered["client_id"], h.client);
    let sent = received.lock().unwrap().clone();
    assert_eq!(sent.len(), 1, "{sent:?}");
    let token = sent[0].strip_prefix("logout_token=").unwrap();
    let now = OffsetDateTime::now_utc();
    let told = h.oidc.verify_logout_token(&h.realm, &h.client, token, now);
    let ended = h.oidc.verify_id_token(&h.realm, &h.client, &hint, now);
    let (told, ended) = (told.unwrap(), ended.unwrap());
    assert_eq!((told.sub, told.sid), (who.sub, ended.sid));

    // Again: there is nothing left to end, and nobody is told twice.
    let answer = h.logout(&who, &hint, SIGNED_OUT).await;
    assert_eq!(answer.location().as_str(), format!("{SIGNED_OUT}?state=z"));
    assert!(!answer.headers.contains_key("set-cookie"));
    assert_eq!(h.events("portal.end_session", who.sub).await.len(), 1);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_logout_that_proves_nothing_leaves_the_cookie_alone() {
    let h = Host::new(production(), None).await;
    let who = h.login(&h.signup().await).await;
    let hint = h.id_token(&who).await;
    let elsewhere = Host {
        realm: other(&h.realm),
        ..h.clone()
    };

    // Another realm of the same origin, without a hint: nothing there to end.
    let bare = format!("/realms/{}/oauth2/logout", elsewhere.realm);
    let answer = h.navigate(&bare, Some(&who)).await;
    assert_eq!(answer.location().path(), "/login");
    assert!(!answer.headers.contains_key("set-cookie"));
    // With a hint, which is not one of that realm.
    let answer = elsewhere.logout(&who, &hint, "").await;
    answer.refused(400, "invalid_request");
    assert!(!answer.headers.contains_key("set-cookie"));
    // Its own realm without a hint, with and without a session.
    let bare = format!("/realms/{}/oauth2/logout", h.realm);
    for (session, page) in [(Some(&who), "/account/security"), (None, "/login")] {
        let answer = h.navigate(&bare, session).await;
        assert_eq!(answer.location().path(), page);
        assert!(!answer.headers.contains_key("set-cookie"));
    }
    let session = h.navigate("/account/v1/session", Some(&who)).await;
    assert_eq!(session.status, 200);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn only_the_relying_parties_of_the_ended_session_are_told() {
    let ((first, told), (second, untold)) = (relying_party().await, relying_party().await);
    let loopback = BackchannelLogoutDispatcher::loopback_test_mode();
    let h = Host::new(loopback, Some(&first)).await;
    let rp2 = Host {
        client: format!("rp2-{}", h.realm),
        ..h.clone()
    };
    register(&h.owner, &h.realm, &rp2.client, Some(&second)).await;
    // One person, two browsers, each at a client of its own.
    let passkey = h.signup().await;
    let (a, b) = (h.login(&passkey).await, h.login(&passkey).await);
    assert_eq!(a.sub, b.sub);
    let (hint_a, hint_b) = (h.id_token(&a).await, rp2.id_token(&b).await);

    let count = |seen: &Received| seen.lock().unwrap().len();
    assert_eq!(h.logout(&a, &hint_a, "").await.status, 303);
    let delivered = h.eventually("logout.backchannel.delivered", a.sub).await;
    assert_eq!(delivered["client_id"], h.client);
    let ended = h.events("portal.end_session", a.sub).await;
    assert_eq!(ended[0]["backchannel_clients"], json!([h.client]));
    assert_eq!((count(&told), count(&untold)), (1, 0));

    // The other session was not touched, and ends for its own client.
    assert_eq!(rp2.logout(&b, &hint_b, "").await.status, 303);
    for _ in 0..100 {
        if count(&untold) > 0 {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(50)).await;
    }
    assert_eq!((count(&told), count(&untold)), (1, 1));
}
