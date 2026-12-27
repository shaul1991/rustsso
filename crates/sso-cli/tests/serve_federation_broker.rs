//! Sign-in through external identity providers, on the PostgreSQL 16 named by `DATABASE_URL`
//! as a role that owns the schema and may create roles, against a mock OIDC provider on this
//! machine and a SAML provider that signs with a key of the test. Every realm is the test's own.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _,
    UnparsedPublicKey,
};
use axum::body::{Body, to_bytes};
use axum::extract::{Form, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sso_cli::portal::{PortalConfig, PortalState, RealmPortal, SignupMode, build_portal_router};
use sso_cli::serve::ServeError;
use sso_cli::serve::federation_broker::{
    ENV_CONFIG_PATH, ENV_ENABLED, ENV_LOOPBACK_DEV, ENV_ORIGIN, ENV_STATE_KEY,
    FederationBrokerConfig, FederationBrokerRuntime, HttpsBrokerHttp,
    build_federation_broker_router, load_providers,
};
use sso_cli::serve::portal_oidc::{
    HttpsLogoutTransport, PortalOidcConfig, PortalOidcParts, PortalOidcRuntime,
    build_portal_oidc_router,
};
use sso_crypto::hash::{pkce_s256_challenge, sha256, verify_pkce_s256};
use sso_crypto::{JwksKeyRing, MasterKek, SecretBytes, SigningAlgorithm, SigningKey};
use sso_domain::RealmId;
use sso_federation::{
    BrokerHttp as _, BrokerHttpRequest, Error, KeyPin, OutboundPolicy, SamlSignatureInvalid,
    SignedAssertion, XmlSignatureVerifier,
};
use sso_oidc::{BackchannelLogoutDispatcher, OidcConfig, OidcState, RealmKeys};
use sso_storage::{DbRole, provision_login_role, run_migrations};
use sso_webauthn::{ReEnrollmentKey, RecoveryService};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use tokio::net::TcpListener;
use tokio::sync::OnceCell;
use tower::ServiceExt as _;
use url::Url;
use uuid::Uuid;

const ORIGIN: &str = "https://account.broker.invalid";
const KEY: &str = "8f1d3a5b7c9e0f2142638495a6b7c8d9eafb0c1d2e3f405162738495a6b7c8d9";

/// The password of the application role, set once.
static LOGIN: OnceCell<String> = OnceCell::const_new();

/// The mock OIDC provider: its discovery document, which is its JWKS as well, and what the
/// next ID token says.
#[derive(Default)]
struct Idp {
    discovery: Value,
    claims: Value,
    challenge: String,
    redirect: bool,
    token_requests: usize,
}

type Shared = Arc<(Mutex<Idp>, SigningKey)>;

async fn token(State(idp): State<Shared>, Form(form): Form<HashMap<String, String>>) -> Response {
    let mut state = idp.0.lock().unwrap();
    state.token_requests += 1;
    if state.redirect {
        return Redirect::temporary("/jwks").into_response();
    }
    let granted = form["code"] == "good-code"
        && form["client_secret"] == "secret"
        && verify_pkce_s256(&form["code_verifier"], &state.challenge);
    if !granted {
        return StatusCode::BAD_REQUEST.into_response();
    }
    Json(json!({ "id_token": idp.1.sign(&state.claims).unwrap() })).into_response()
}

async fn mock_idp() -> (String, Shared) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let key = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
    let at = |path: &str| format!("{issuer}/{path}");
    let state = Idp {
        discovery: json!({ "issuer": issuer, "authorization_endpoint": at("authorize"),
            "token_endpoint": at("token"), "jwks_uri": at("jwks"),
            "keys": [key.verifying_key().to_jwk().unwrap()] }),
        ..Idp::default()
    };
    let idp: Shared = Arc::new((Mutex::new(state), key));
    let discovery =
        |State(idp): State<Shared>| async move { Json(idp.0.lock().unwrap().discovery.clone()) };
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(discovery))
        .route("/large", get(|| async { "x".repeat(256 * 1024 + 1) }))
        .route("/token", post(token))
        .with_state(idp.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (issuer, idp)
}

/// ECDSA P-256 over the byte ranges the validator hands it: exact for the canonical documents
/// of these tests.
struct Verifier(Vec<u8>);

impl XmlSignatureVerifier for Verifier {
    fn verify(&self, signed: &SignedAssertion<'_>) -> Result<KeyPin, SamlSignatureInvalid> {
        let (document, cut) = (signed.document.as_bytes(), &signed.signature);
        let covered = [
            &document[signed.assertion.start..cut.start],
            &document[cut.end..signed.assertion.end],
        ];
        let digest = STANDARD.encode(sha256(&covered.concat()));
        let value = STANDARD.decode(signed.signature_value).unwrap();
        let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &self.0);
        let verified = key.verify(&document[signed.signed_info.clone()], &value);
        if verified.is_err() || digest != signed.digest_value {
            return Err(SamlSignatureInvalid);
        }
        KeyPin::of_saml_ec_key(&self.0).map_err(|_| SamlSignatureInvalid)
    }
}

/// A directory, by a path without a symbolic link, that is removed with the value.
fn private_dir() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = fs::canonicalize(&dir).unwrap();
    (dir, path)
}
fn write(path: &Path, content: &Value, mode: u32) {
    fs::write(path, content.to_string()).unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// An answer: status, headers, and the `error` of its body.
type Answer = (u16, HeaderMap, String);

/// The `name=value` of every cookie an answer sets, and where it sends the browser.
fn cookies(answer: &Answer) -> Vec<&str> {
    let set = answer.1.get_all("set-cookie").iter();
    let pair = |cookie: &str| cookie.find(';').unwrap();
    let set = set.map(|cookie| cookie.to_str().unwrap());
    set.map(|cookie| &cookie[..pair(cookie)]).collect()
}
fn location(answer: &Answer) -> &str {
    answer.1["location"].to_str().unwrap()
}
/// Requires a refusal with this status and code, which opens no session.
#[track_caller]
fn refused(answer: &Answer, status: u16, code: &str) {
    assert_eq!((answer.0, answer.2.as_str()), (status, code));
    assert_eq!(cookies(answer).len(), 0, "a refusal opens no session");
}
fn who(email: &str) -> Value {
    json!({ "email": email })
}

/// The broker over a realm of this test's own with the providers `corp` (accounts are created),
/// `lax` (also without a verified address), `known` (no account is created) and `partner` (SAML).
struct Broker {
    owner: PgPool,
    app: PgPool,
    router: Router,
    realm: String,
    idp: Shared,
    saml_key: EcdsaKeyPair,
}

impl Broker {
    async fn new() -> Self {
        let url = std::env::var("DATABASE_URL").expect("a disposable PostgreSQL 16");
        let options: PgConnectOptions = url.parse().unwrap();
        let pool = PgPoolOptions::new().max_connections(4);
        let owner = pool.clone().connect_lazy_with(options.clone());
        let init = || async {
            run_migrations(&owner).await.unwrap();
            let password = format!("w2{}", Uuid::new_v4().simple());
            let login = provision_login_role(&owner, DbRole::App, &password);
            login.await.unwrap();
            password
        };
        let password = LOGIN.get_or_init(init).await;
        let app = options.username(DbRole::App.name()).password(password);
        let app = pool.connect_lazy_with(app);
        let realm = format!("w{}", &Uuid::new_v4().simple().to_string()[..12]);
        sqlx::query("INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec) VALUES ($1, 'ecosystem', 'optional_step_up', 1800)")
            .bind(&realm).execute(&owner).await.unwrap();

        let (issuer, idp) = mock_idp().await;
        let saml_key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let point = saml_key.public_key().as_ref().to_vec();
        let oidc = json!({ "issuer": issuer, "client_id": "broker", "client_secret": "secret" });
        let mut lax = oidc.clone();
        lax["require_verified_email"] = json!(false);
        let jit = json!({ "home_region": "EU", "declared_country": "DE" });
        let (_dir, path) = private_dir();
        let file = path.join("idp.json");
        let saml = json!({ "tenant_id": Uuid::new_v4(), "idp_entity_id": "https://idp.example/saml",
            "sp_entity_id": "https://sp.example", "sso_url": "https://idp.example/sso?x=1",
            "key_pins": [KeyPin::of_saml_ec_key(&point).unwrap().to_hex()] });
        let providers = json!([
            { "realm": realm, "slug": "corp", "jit": jit, "oidc": oidc },
            { "realm": realm, "slug": "lax", "jit": jit, "oidc": lax },
            { "realm": realm, "slug": "known", "oidc": oidc },
            { "realm": realm, "slug": "partner", "jit": jit, "saml": saml },
        ]);
        write(&file, &providers, 0o600);
        let config = || FederationBrokerConfig {
            enabled: true,
            callback_base_origin: Some(ORIGIN.to_owned()),
            state_hmac_key: Some(sha256(b"state key")),
            loopback_dev: false,
            providers: load_providers(&file, OutboundPolicy::LoopbackTestMode).unwrap(),
        };
        let runtime = |verifier: Option<Arc<dyn XmlSignatureVerifier>>, http| {
            let hash_key = SecretBytes::new(vec![9; 32]);
            FederationBrokerRuntime::new(config(), app.clone(), &hash_key, verifier, http)
        };
        // The transport of a deployment does not take these providers, nor SAML unverified.
        let test_http = HttpsBrokerHttp::loopback_for_tests(StdDuration::from_secs(5)).unwrap();
        let verifier = Arc::new(Verifier(point));
        assert!(runtime(Some(verifier.clone()), HttpsBrokerHttp::new().unwrap()).is_err());
        assert!(runtime(None, test_http.clone()).is_err());
        let router = build_federation_broker_router(runtime(Some(verifier), test_http).unwrap());
        Self {
            owner,
            app,
            router,
            realm,
            idp,
            saml_key,
        }
    }

    /// A client whose users sign in with `methods`, and which `sub` has agreed to.
    async fn agreed_client(&self, sub: Uuid, client: &str, methods: &str) {
        sqlx::query("INSERT INTO clients (client_id, realm_id, tier, audience, redirect_uris, allowed_scopes, region_policy_json, auth_methods, config_sha256) VALUES ($1, $2, 'first_party', 'api:' || $1, $3, '{openid}', $4, $5::text[], repeat('0', 64))")
            .bind(client).bind(&self.realm).bind(vec![CALLBACK.to_owned()])
            .bind(json!({"supported_regions": ["EU"], "cross_region_access": "deny"})).bind(methods)
            .execute(&self.owner).await.unwrap();
        sqlx::query("INSERT INTO consent_records (consent_id, realm_id, sub, client_id, country_code, consent_kind, version, scopes, granted_at) VALUES ($1, $2, $3, $4, 'DE', 'third_party_oauth', 'oauth-scopes-v1', '{openid}', now() - interval '1 minute')")
            .bind(Uuid::now_v7()).bind(&self.realm).bind(sub).bind(client)
            .execute(&self.owner).await.unwrap();
    }

    /// The path of an authorization request of `client`.
    fn authorize(&self, client: &str, prompt: &str) -> String {
        let base = format!("{ORIGIN}/realms/{}/oauth2/authorize", self.realm);
        let challenge = pkce_s256_challenge(PKCE);
        let pairs = [
            ("response_type", "code"),
            ("client_id", client),
            ("redirect_uri", CALLBACK),
            ("scope", "openid"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("prompt", prompt),
        ];
        let pairs = pairs.into_iter().filter(|(_, value)| !value.is_empty());
        let url = Url::parse_with_params(&base, pairs).unwrap();
        format!("{}?{}", url.path(), url.query().unwrap())
    }

    /// What the token endpoint answers `client` for `code`.
    async fn redeem(&self, router: &Router, client: &str, code: &str) -> (u16, Value) {
        let form = [
            ("grant_type", "authorization_code"),
            ("client_id", client),
            ("code", code),
            ("redirect_uri", CALLBACK),
            ("code_verifier", PKCE),
        ];
        let form = Url::parse_with_params(ORIGIN, form).unwrap();
        let request = Request::post(format!("/realms/{}/oauth2/token", self.realm))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(form.query().unwrap().to_owned()));
        let answer = router.clone().oneshot(request.unwrap()).await.unwrap();
        let status = answer.status().as_u16();
        let body = to_bytes(answer.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    /// The portal of the realm, on [`ORIGIN`].
    fn portal_config(&self) -> PortalConfig {
        let key = ReEnrollmentKey::new(&SecretBytes::new(vec![7; 32])).unwrap();
        let app = &self.app;
        let portal = RealmPortal {
            display_name: "Portal".to_owned(),
            signup_mode: SignupMode::Closed,
            external_idps: Vec::new(),
            home_region: "EU".to_owned(),
            declared_country: "DE".to_owned(),
        };
        PortalConfig {
            portal_origin: ORIGIN.to_owned(),
            rp_id: "account.broker.invalid".to_owned(),
            loopback_dev: false,
            realms: [(self.realm.clone(), portal)].into(),
            pii_kek: MasterKek::generate().unwrap(),
            email_hash_key: SecretBytes::new(vec![9; 32]),
            recovery: RecoveryService::new(app.clone(), app.clone(), 24, key.clone()).unwrap(),
            re_enrollment_key: key,
            totp: None,
            consent: None,
        }
    }

    async fn send(router: &Router, request: axum::http::request::Builder, body: String) -> Answer {
        let request = request.body(Body::from(body)).unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        let (status, headers) = (response.status().as_u16(), response.headers().clone());
        assert_eq!(headers["cache-control"], "no-store");
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap_or_default();
        let error = body["error"].as_str().unwrap_or_default();
        (status, headers, error.to_owned())
    }

    async fn get(&self, path: &str, cookie: &str) -> Answer {
        let uri = format!("/auth/v1/realms/{}/{path}", self.realm);
        let request = Request::get(uri).header("cookie", cookie);
        Self::send(&self.router, request, String::new()).await
    }

    /// Leaves for the provider `slug`, which will vouch for `claims`: the state-binding cookie
    /// and the path the browser returns to.
    async fn leave(&self, slug: &str, claims: Value) -> (String, String) {
        let start = format!("idp/{slug}/start?next=/consent%3Fid%3D7");
        let started = self.get(&start, "").await;
        assert_eq!(started.0, 302, "{}", started.2);
        let cookie = started.1["set-cookie"].to_str().unwrap();
        let bound = "; Path=/; HttpOnly; Max-Age=600; SameSite=Lax; Secure";
        assert!(cookie.ends_with(bound), "{cookie}");
        let url = Url::parse(location(&started)).unwrap();
        let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
        let path = format!("idp/{slug}/callback");
        let callback = format!("{ORIGIN}/auth/v1/realms/{}/{path}", self.realm);
        assert_eq!(query["redirect_uri"], callback);
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let mut idp = self.idp.0.lock().unwrap();
        idp.challenge.clone_from(&query["code_challenge"]);
        idp.claims = json!({ "iss": idp.discovery["issuer"], "aud": "broker", "sub": "u-1",
            "nonce": query["nonce"], "exp": now + 300, "iat": now, "email_verified": true });
        for (claim, value) in claims.as_object().unwrap() {
            idp.claims[claim] = value.clone();
        }
        let back = format!("{path}?code=good-code&scope=openid&state=");
        (cookies(&started)[0].to_owned(), back + &query["state"])
    }

    async fn sign_in(&self, slug: &str, claims: Value) -> Answer {
        let (cookie, back) = self.leave(slug, claims).await;
        self.get(&back, &cookie).await
    }

    async fn count(&self, sql: &'static str) -> i64 {
        let count = sqlx::query_scalar(sql).bind(&self.realm);
        count.fetch_one(&self.owner).await.unwrap()
    }

    /// The state of the session an answer opened, and its subject.
    async fn session(&self, answer: &Answer) -> (String, Uuid) {
        let token = cookies(answer)[0].strip_prefix("rustsso_user=").unwrap();
        sqlx::query_as("SELECT state, subject_id FROM user_portal_sessions WHERE token_hash = $1 AND realm_id = $2")
            .bind(sha256(token.as_bytes()).as_slice()).bind(&self.realm).fetch_one(&self.owner).await.unwrap()
    }

    /// Leaves for the SAML provider: the state-binding cookie and the request id.
    async fn leave_saml(&self) -> (String, String) {
        let started = self.get("idp/partner/start", "").await;
        let cookie = started.1["set-cookie"].to_str().unwrap();
        assert!(cookie.ends_with("SameSite=None; Secure"), "{cookie}");
        let url = Url::parse(location(&started)).unwrap();
        let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
        // One stored DEFLATE block: five bytes, then the document.
        let request = STANDARD.decode(&query["SAMLRequest"]).unwrap().split_off(5);
        let request = String::from_utf8(request).unwrap();
        let id = request.split_once(" ID=\"").unwrap().1.split('"').next();
        (cookies(&started)[0].to_owned(), id.unwrap().to_owned())
    }

    /// The signed response to the request `id`.
    fn saml(&self, id: &str) -> String {
        let acs = format!("{ORIGIN}/auth/v1/realms/{}/saml/partner/acs", self.realm);
        let now = OffsetDateTime::now_utc();
        let at = |secs| (now + Duration::seconds(secs)).format(&Rfc3339).unwrap();
        let (from, until, dsig) = (at(-60), at(300), "http://www.w3.org/2000/09/xmldsig#");
        let head = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1" Version="2.0"><saml:Issuer>https://idp.example/saml</saml:Issuer>"#;
        let tail = format!(
            r#"<saml:Subject><saml:NameID>employee-1</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="{acs}" InResponseTo="{id}" NotOnOrAfter="{until}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{from}" NotOnOrAfter="{until}"><saml:AudienceRestriction><saml:Audience>https://sp.example</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion>"#
        );
        let digest = STANDARD.encode(sha256(format!("{head}{tail}").as_bytes()));
        let info = format!(
            r##"<ds:SignedInfo xmlns:ds="{dsig}"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="{dsig}enveloped-signature"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##
        );
        let value = self.saml_key.sign(&SystemRandom::new(), info.as_bytes());
        let value = STANDARD.encode(value.unwrap());
        format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r1" Version="2.0" Destination="{acs}" InResponseTo="{id}"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{head}<ds:Signature xmlns:ds="{dsig}">{info}<ds:SignatureValue>{value}</ds:SignatureValue></ds:Signature>{tail}</samlp:Response>"#
        )
    }

    async fn acs(&self, cookie: &str, xml: &str, relay: &str) -> Answer {
        let uri = format!("/auth/v1/realms/{}/saml/partner/acs", self.realm);
        let mut form = Url::parse("form:?").unwrap();
        form.query_pairs_mut()
            .append_pair("SAMLResponse", &STANDARD.encode(xml))
            .append_pair("RelayState", relay);
        let request = Request::post(uri)
            .header("cookie", cookie)
            .header("content-type", "application/x-www-form-urlencoded");
        Self::send(&self.router, request, form.query().unwrap().to_owned()).await
    }
}

#[test]
fn the_configuration_is_off_by_default_and_complete_or_refused() {
    let (_dir, dir) = private_dir();
    let file = dir.join("idp.json");
    let oidc = json!({ "issuer": "https://idp.example", "client_id": "c", "client_secret": "s" });
    let provider = json!({ "realm": "eco", "slug": "corp", "oidc": oidc });
    write(&file, &json!([provider]), 0o600);
    // The complete configuration with one variable changed.
    let load = |name: &'static str, value: &str| {
        let path = file.to_str().unwrap();
        let mut vars = HashMap::from([(ENV_ENABLED, "true"), (ENV_ORIGIN, ORIGIN)]);
        vars.extend([(ENV_STATE_KEY, KEY), (ENV_CONFIG_PATH, path)]);
        vars.extend([(name, value)]);
        FederationBrokerConfig::from_vars(|name| vars.get(name).map(OsString::from))
    };
    assert!(!FederationBrokerConfig::from_vars(|_| None).unwrap().enabled);
    assert!(!load(ENV_ENABLED, "false").unwrap().enabled);
    assert_eq!(load(ENV_ENABLED, "true").unwrap().providers.len(), 1);
    // Loopback dev mode is for an `http://` origin only.
    assert!(load(ENV_LOOPBACK_DEV, "true").is_err());
    let base64 = "jx06W3yeDyFCY4SVprfI2er7DB0uP0BRYnOElaa3yNk";
    assert!(load(ENV_STATE_KEY, base64).is_ok());
    for name in [ENV_ORIGIN, ENV_STATE_KEY, ENV_CONFIG_PATH] {
        let missing = Some(ServeError::MissingSetting(name));
        assert_eq!(load(name, "").err(), missing);
    }
    let (zeros, padded) = ("0".repeat(64), format!("{base64}="));
    let bad = [
        (ENV_ENABLED, "yes"),
        (ENV_ORIGIN, "http://127.0.0.1:3000"),
        (ENV_ORIGIN, "https://account.broker.invalid/"),
        (ENV_STATE_KEY, &KEY[1..]),
        (ENV_STATE_KEY, &padded),
        (ENV_STATE_KEY, &zeros),
        (ENV_CONFIG_PATH, "relative.json"),
    ];
    for (name, value) in bad {
        let refused = load(name, value).err();
        assert!(matches!(refused, Some(ServeError::InvalidSetting(at, _)) if at == name));
    }

    // The file: owner only, no link anywhere, and only providers that may be contacted.
    let usable = |path: &Path| load(ENV_CONFIG_PATH, path.to_str().unwrap()).is_ok();
    for mode in [0o644, 0o640, 0o604, 0o700, 0o500, 0o610, 0o400] {
        fs::set_permissions(&file, Permissions::from_mode(mode)).unwrap();
        assert_eq!(usable(&file), mode == 0o400, "{mode:o}");
    }
    symlink(&file, dir.join("linked.json")).unwrap();
    symlink(&dir, dir.join("alias")).unwrap();
    assert!(!usable(&dir.join("linked.json")) && !usable(&dir.join("alias/idp.json")));
    let edited = |pointer: &str, value: &str| {
        let mut provider = provider.clone();
        *provider.pointer_mut(pointer).unwrap() = json!(value);
        json!([provider])
    };
    for content in [
        edited("/oidc/issuer", "https://10.0.0.7"),
        edited("/oidc/issuer", "https://169.254.169.254"),
        edited("/oidc/issuer", "http://idp.example"),
        edited("/oidc/client_secret", ""),
        edited("/slug", "a/b"),
        json!([{ "realm": "eco", "slug": "corp" }]),
        json!([provider, provider]),
        json!([]),
    ] {
        let bad = dir.join("bad.json");
        write(&bad, &content, 0o600);
        assert!(!usable(&bad), "{content}");
    }
}

#[tokio::test]
async fn an_oidc_sign_in_opens_a_portal_session_of_the_linked_subject() {
    let broker = Broker::new().await;
    let first = broker.sign_in("corp", who("Kim@corp.example")).await;
    assert_eq!((first.0, location(&first)), (302, "/consent?id=7"));
    assert_eq!(cookies(&first)[1], "__Host-rustsso_idp_state=");
    let kept = first.1["set-cookie"].to_str().unwrap();
    assert!(kept.ends_with("; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200; Secure"));
    let (state, sub) = broker.session(&first).await;
    assert_eq!(state, "active");
    // The same identity is the same subject, also when its address changed.
    let again = broker.sign_in("corp", who("kim@new.example")).await;
    assert_eq!(broker.session(&again).await, (state, sub));
    let linked = "SELECT count(*) FROM identities WHERE realm_id = $1 AND provider = 'b2b_oidc:external:corp' AND provider_sub = 'u-1' AND email_verified";
    assert_eq!(broker.count(linked).await, 1);
    let audited = "SELECT count(*) FROM audit_events WHERE realm_id = $1 AND event_type = 'federation.login' AND outcome = 'allow' AND subject_sub IS NOT NULL";
    assert_eq!(broker.count(audited).await, 2);

    // The portal takes the cookie for what it is.
    let config = broker.portal_config();
    let portal = build_portal_router(PortalState::new(config, broker.app.clone()).unwrap());
    let session = || Request::get("/account/v1/session").header("cookie", cookies(&first)[0]);
    assert_eq!(Broker::send(&portal, session(), String::new()).await.0, 200);

    // With TOTP the session waits for the second factor.
    sqlx::query("INSERT INTO totp_enrollments (id, realm_id, subject_id, status, secret_ciphertext, secret_nonce, key_id, issuer, account_label, last_used_step, confirmed_at) VALUES ($1, $2, $1, 'active', $3, $4, 'k', 'i', 'a', 1, now())")
        .bind(sub).bind(&broker.realm).bind(vec![0_u8; 36]).bind(vec![0_u8; 12])
        .execute(&broker.owner).await.unwrap();
    let owed = broker.sign_in("corp", who("kim@corp.example")).await;
    assert_eq!(location(&owed), "/mfa?next=%2Fconsent%3Fid%3D7");
    assert_eq!(broker.session(&owed).await, ("mfa_pending".to_owned(), sub));
}

const CALLBACK: &str = "https://app.broker.invalid/cb";
const PKCE: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

/// The portal with the interactive flow and the provider, over the realm of `broker`.
fn provider(broker: &Broker) -> (OidcState, Router) {
    let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
    let kid = key.kid().to_owned();
    let mut signing = JwksKeyRing::new();
    signing.stage(key).unwrap();
    let (now, ttl) = (OffsetDateTime::now_utc(), Duration::minutes(15));
    signing.activate(&kid, now, ttl).unwrap();
    let keys = RealmKeys {
        signing,
        mac_key: SecretBytes::from_slice(&sha256(kid.as_bytes())),
        logout_signing: None,
    };
    let realms = [(RealmId::new(broker.realm.as_str()).unwrap(), keys)];
    let oidc = OidcState::new(&OidcConfig::new(ORIGIN), broker.app.clone(), realms).unwrap();
    let config = PortalOidcConfig {
        enabled: true,
        portal_origin: Some(ORIGIN.to_owned()),
        consent_hmac_key: Some(sha256(b"consent key")),
        ..PortalOidcConfig::default()
    };
    let transport = HttpsLogoutTransport::new().unwrap();
    let parts = PortalOidcParts {
        shared: None,
        portal: broker.portal_config(),
        oidc: oidc.clone(),
        pool: broker.app.clone(),
        post_logout_redirect_uris: std::collections::BTreeMap::new(),
        dispatcher: BackchannelLogoutDispatcher::new(Arc::new(transport)),
    };
    let runtime = PortalOidcRuntime::new(&config, parts).unwrap();
    let router = sso_oidc::router_without_authorize(oidc.clone());
    (oidc, router.merge(build_portal_oidc_router(runtime)))
}

#[tokio::test]
async fn a_federated_session_is_no_passkey_for_any_client() {
    let broker = Broker::new().await;
    let (oidc, router) = provider(&broker);
    let before = OffsetDateTime::now_utc() - Duration::seconds(2);
    let signed_in = broker.sign_in("corp", who("fed@corp.example")).await;
    let (_, sub) = broker.session(&signed_in).await;
    let cookie = cookies(&signed_in)[0].to_owned();
    // The user has agreed to both clients: how it signed in is all that is left to judge.
    let (strict, open) = (format!("s-{}", broker.realm), format!("o-{}", broker.realm));
    for (client, methods) in [(&strict, "{passkey}"), (&open, "{passkey,google}")] {
        broker.agreed_client(sub, client, methods).await;
    }
    let send = async |path: &str| -> Url {
        let request = Request::get(path).header("cookie", &cookie);
        let answer = Broker::send(&router, request, String::new()).await;
        assert_eq!(answer.0, 303, "{}", answer.2);
        location(&answer).parse().unwrap()
    };
    let param = |url: &Url, name: &str| {
        let pair = url.query_pairs().find(|(key, _)| key == name);
        pair.map(|(_, value)| value.into_owned())
    };
    let ask = |client: &str, prompt: &str| broker.authorize(client, prompt);

    for amr in [&["fed"][..], &["fed", "mfa"]] {
        // A client of passkeys only: another login, or an error, and never a code.
        let page = send(&ask(&strict, "")).await;
        assert_eq!(page.path(), "/login");
        let unmet = Some("unmet_authentication_requirements".to_owned());
        // Coming back with the same kind of login ends the flow instead of repeating it.
        for path in [ask(&strict, "none"), param(&page, "next").unwrap()] {
            let back = send(&path).await;
            assert!(back.as_str().starts_with(CALLBACK), "{back}");
            assert_eq!(
                (param(&back, "error"), param(&back, "code")),
                (unmet.clone(), None)
            );
        }

        // One that takes an external provider learns what kind of login it was, and when.
        let back = send(&ask(&open, "")).await;
        let code = param(&back, "code").unwrap_or_else(|| panic!("no code: {back}"));
        let (status, tokens) = broker.redeem(&router, &open, &code).await;
        assert_eq!(status, 200, "{tokens}");
        let id_token = tokens["id_token"].as_str().unwrap();
        let now = OffsetDateTime::now_utc();
        let claims = oidc.verify_id_token(&broker.realm, &open, id_token, now);
        let claims = claims.unwrap();
        assert_eq!(
            (claims.sub, claims.amr),
            (sub, amr.iter().map(|&m| m.to_owned()).collect())
        );
        let signed_in = before.unix_timestamp()..=now.unix_timestamp();
        assert!(
            signed_in.contains(&claims.auth_time),
            "{}",
            claims.auth_time
        );

        // The second factor changes nothing about it.
        sqlx::query("UPDATE user_portal_sessions SET mfa_verified_at = now() WHERE realm_id = $1")
            .bind(&broker.realm)
            .execute(&broker.owner)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn a_code_is_worth_nothing_once_its_client_stops_taking_external_sign_ins() {
    const TIGHTEN: &str = "UPDATE clients SET auth_methods = '{passkey}' WHERE client_id = $1";
    const LOOSEN: &str =
        "UPDATE clients SET auth_methods = '{passkey,google}' WHERE client_id = $1";
    let broker = Broker::new().await;
    let (_, router) = provider(&broker);
    let signed_in = broker.sign_in("corp", who("fed@corp.example")).await;
    let (_, sub) = broker.session(&signed_in).await;
    let cookie = cookies(&signed_in)[0].to_owned();
    let client = format!("t-{}", broker.realm);
    broker.agreed_client(sub, &client, "{passkey,google}").await;
    let set = async |statement: &'static str| {
        let set = sqlx::query(statement).bind(&client);
        set.execute(&broker.owner).await.unwrap();
    };
    let code = async || {
        let request = Request::get(broker.authorize(&client, "")).header("cookie", &cookie);
        let answer = Broker::send(&router, request, String::new()).await;
        let back: Url = location(&answer).parse().unwrap();
        let code = back.query_pairs().find(|(key, _)| key == "code");
        code.unwrap_or_else(|| panic!("no code: {back}"))
            .1
            .into_owned()
    };
    let families = "SELECT count(*) FROM refresh_token_families WHERE realm_id = $1";
    let issued = "SELECT count(*) FROM audit_events \
                  WHERE realm_id = $1 AND event_type = 'token.issue'";
    let refused = async |(status, body): (u16, Value)| {
        assert_eq!((status, &body["error"]), (400, &json!("invalid_grant")));
        for token in ["access_token", "refresh_token", "id_token"] {
            assert!(body.get(token).is_none(), "{token}");
        }
        assert_eq!(broker.count(families).await, 0);
        assert_eq!(broker.count(issued).await, 0);
    };

    for mfa in [false, true] {
        if mfa {
            sqlx::query(
                "UPDATE user_portal_sessions SET mfa_verified_at = now() WHERE realm_id = $1",
            )
            .bind(&broker.realm)
            .execute(&broker.owner)
            .await
            .unwrap();
        }
        let late = code().await;
        set(TIGHTEN).await;
        refused(broker.redeem(&router, &client, &late).await).await;
        // Refused is spent: loosening the client again does not bring the code back.
        set(LOOSEN).await;
        refused(broker.redeem(&router, &client, &late).await).await;

        // A change that is under way when the code comes in is waited for, and counts.
        let racing = code().await;
        let mut change = broker.owner.begin().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *change)
            .await
            .unwrap();
        let tighten = sqlx::query(TIGHTEN).bind(&client);
        tighten.execute(&mut *change).await.unwrap();
        let commit = async {
            let waits = "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                         WHERE $1 = ANY (pg_blocking_pids(pid)))";
            for _ in 0..500 {
                let waits = sqlx::query_scalar(waits).bind(pid);
                if waits.fetch_one(&broker.owner).await.unwrap() {
                    change.commit().await.unwrap();
                    return;
                }
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
            panic!("the redemption never waited for the change of its client");
        };
        let (answer, ()) = tokio::join!(broker.redeem(&router, &client, &racing), commit);
        refused(answer).await;
        set(LOOSEN).await;
    }

    // Nothing else was in the way: an unchanged client gets its tokens.
    let (status, tokens) = broker.redeem(&router, &client, &code().await).await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(broker.count(families).await, 1);
}

#[tokio::test]
async fn an_answer_counts_once_and_only_in_the_browser_that_asked() {
    let broker = Broker::new().await;
    let kim = who("kim@corp.example");
    let (other, _) = broker.leave("corp", kim.clone()).await;
    let (elsewhere, _) = broker.leave("lax", kim.clone()).await;
    let (cookie, back) = broker.leave("corp", kim).await;
    let tampered = cookie.replace("state=", "state=x");
    let twice = format!("{cookie}; {cookie}");
    for cookie in ["", &other, &elsewhere, &tampered, &twice] {
        refused(&broker.get(&back, cookie).await, 400, "invalid_state");
    }
    // None of them reached the provider or spent the sign-in.
    assert_eq!(broker.idp.0.lock().unwrap().token_requests, 0);
    assert_eq!(broker.get(&back, &cookie).await.0, 302);
    refused(&broker.get(&back, &cookie).await, 400, "invalid_state");
    let sessions = "SELECT count(*) FROM user_portal_sessions WHERE realm_id = $1";
    assert_eq!(broker.count(sessions).await, 1);

    let wrong = json!({ "nonce": "x", "aud": "x", "exp": 1 });
    for (claim, value) in wrong.as_object().unwrap() {
        let answer = broker.sign_in("corp", json!({ claim: value })).await;
        refused(&answer, 401, "id_token_rejected");
    }
    let (cookie, back) = broker.leave("corp", json!({})).await;
    let denied = back.replace("code=good-code", "error=access_denied");
    let answer = broker.get(&denied, &cookie).await;
    refused(&answer, 401, "external_sign_in_refused");
    refused(&broker.get(&back, &cookie).await, 400, "invalid_state");
    assert_eq!(broker.get("idp/unknown/start", "").await.0, 404);
    let elsewhere = "https://evil.example //evil.example /%5Cevil.example /%09/evil.example";
    for next in elsewhere.split(' ') {
        let answer = broker.get(&format!("idp/corp/start?next={next}"), "").await;
        refused(&answer, 400, "invalid_request");
    }
}

#[tokio::test]
async fn an_address_the_realm_knows_is_never_linked() {
    let broker = Broker::new().await;
    let owner = who("owner@corp.example");
    assert_eq!(broker.sign_in("corp", owner.clone()).await.0, 302);
    let attacker = json!({ "sub": "x", "email": "owner@corp.example", "email_verified": false });
    let answer = broker.sign_in("corp", attacker.clone()).await;
    refused(&answer, 403, "email_not_verified");
    // Neither where the provider may leave it open, nor with a verified address.
    for claims in [attacker, owner.clone()] {
        let answer = broker.sign_in("lax", claims).await;
        refused(&answer, 409, "account_merge_refused");
    }
    // An unverified address does not reserve itself for whoever claimed it.
    let squat = json!({ "sub": "s", "email": "free@corp.example", "email_verified": false });
    assert_eq!(broker.sign_in("lax", squat).await.0, 302);
    let free = json!({ "sub": "f", "email": "free@corp.example" });
    assert_eq!(broker.sign_in("corp", free).await.0, 302);
    let stranger = broker.sign_in("known", who("new@corp.example")).await;
    refused(&stranger, 403, "account_not_provisioned");
    let identities = "SELECT count(*) FROM identities WHERE realm_id = $1";
    assert_eq!(broker.count(identities).await, 3);
    let denied = "SELECT count(*) FROM audit_events WHERE realm_id = $1 AND outcome = 'deny'";
    assert_eq!(broker.count(denied).await, 4);

    let strict = "UPDATE realms SET mfa_policy = 'required_passkey' WHERE realm_id = $1";
    let strict = sqlx::query(strict).bind(&broker.realm);
    strict.execute(&broker.owner).await.unwrap();
    let answer = broker.sign_in("corp", owner).await;
    refused(&answer, 403, "passkey_required");
}

#[tokio::test]
async fn a_saml_response_counts_once_and_ends_on_this_origin() {
    let broker = Broker::new().await;
    let (cookie, id) = broker.leave_saml().await;
    let xml = broker.saml(&id);
    for relay in ["https://evil.example/", "//evil.example", "/\\evil.example"] {
        let answer = broker.acs(&cookie, &xml, relay).await;
        refused(&answer, 400, "invalid_request");
    }
    refused(&broker.acs("", &xml, "").await, 400, "invalid_state");
    let signed_in = broker.acs(&cookie, &xml, "/account").await;
    assert_eq!((signed_in.0, location(&signed_in)), (303, "/account"));
    assert_eq!(broker.session(&signed_in).await.0, "active");

    // Not again: neither as the answer it was, nor as the answer to a new request, nor its
    // assertion id signed anew for that request. And not with another name in it.
    let rejected = "saml_assertion_rejected";
    refused(&broker.acs(&cookie, &xml, "").await, 401, rejected);
    let (cookie, _) = broker.leave_saml().await;
    refused(&broker.acs(&cookie, &xml, "").await, 401, rejected);
    let (cookie, id) = broker.leave_saml().await;
    let again = broker.saml(&id);
    refused(&broker.acs(&cookie, &again, "").await, 401, rejected);
    let (cookie, id) = broker.leave_saml().await;
    let forged = broker.saml(&id).replace("employee-1", "employee-2");
    refused(&broker.acs(&cookie, &forged, "").await, 401, rejected);

    let (cookie, id) = broker.leave_saml().await;
    let dtd = r#"<!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/passwd">]>"#.to_owned();
    let answer = broker.acs(&cookie, &(dtd + &broker.saml(&id)), "").await;
    refused(&answer, 400, "invalid_saml_response");
    let large = broker.acs(&cookie, &"x".repeat(256 * 1024), "").await;
    refused(&large, 413, "payload_too_large");
}

#[tokio::test]
async fn the_transport_reaches_public_https_hosts_only_and_follows_nothing() {
    let get = |url: &str| BrokerHttpRequest {
        url: url.to_owned(),
        form: None,
    };
    let production = HttpsBrokerHttp::new().unwrap();
    let internal = "https://127.0.0.1/ https://10.0.0.7/token https://192.168.0.1/jwks \
        https://169.254.169.254/latest https://[::1]/ https://[::ffff:10.0.0.7]/ \
        https://localhost/ http://idp.example/ https://user@idp.example/";
    for url in internal.split_whitespace() {
        let sent = production.send(get(url)).await;
        assert!(matches!(sent, Err(Error::OutboundUrlRefused(_))), "{url}");
    }
    let test = HttpsBrokerHttp::loopback_for_tests(StdDuration::from_millis(300)).unwrap();
    assert!(test.send(get("https://10.0.0.7/")).await.is_err());
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", silent.local_addr().unwrap());
    let error = test.send(get(&url)).await.unwrap_err().to_string();
    assert!(error.ends_with("timed out"), "{error}");
    let (issuer, _) = mock_idp().await;
    assert!(test.send(get(&format!("{issuer}/large"))).await.is_err());
    // Plain bytes where TLS is expected.
    let url = format!("{issuer}/jwks").replace("http:", "https:");
    let error = test.send(get(&url)).await.unwrap_err().to_string();
    assert!(error.ends_with("no TLS connection"), "{error}");

    // What the provider publishes is checked too, and its token endpoint may not redirect.
    let broker = Broker::new().await;
    for endpoint in ["token_endpoint", "jwks_uri"] {
        let published = broker.idp.0.lock().unwrap().discovery.clone();
        broker.idp.0.lock().unwrap().discovery[endpoint] = json!("https://10.0.0.7/");
        assert_eq!(broker.get("idp/corp/start", "").await.0, 500, "{endpoint}");
        broker.idp.0.lock().unwrap().discovery = published;
    }
    broker.idp.0.lock().unwrap().redirect = true;
    let answer = broker.sign_in("corp", who("a@corp.example")).await;
    refused(&answer, 502, "identity_provider_unavailable");
    assert_eq!(broker.idp.0.lock().unwrap().token_requests, 1);
}
