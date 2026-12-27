//! What a first-party relying party may rely on, as it sees it: a public client with PKCE
//! `S256`, `scope=openid` and no secret, against the router of `rustsso serve` over HTTP and
//! the PostgreSQL 16 of `DATABASE_URL`, whose role owns the schema and may create roles.
//!
//! The relying party knows the issuer and nothing else: every token is verified with
//! `jsonwebtoken` and the keys discovery leads to, not with this workspace's own verifier. The
//! router is assembled as `serve` does it from files, with one part exchanged: Logout Tokens go
//! out over a transport that calls loopback, which the one of the server rightly refuses.
//! Every realm, account, key and client is synthetic and the test's own.
#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::post;
use axum::{Form, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hyper_util::rt::TokioIo;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sso_cli::portal::{PortalConfig, RealmPortal, SignupMode};
use sso_cli::serve::portal_oidc::{PortalOidcConfig, PortalOidcParts, PortalOidcRuntime};
use sso_cli::serve::{
    HostPorts, NHI_KEYS_FILE, NhiKeyRegistry, Pools, RESOURCE_SERVERS_FILE, ResourceServerRegistry,
    ServeKeys, ServeSettings, VerifiedConfig, build_app_router, build_services_with,
};
use sso_crypto::hash::{pkce_s256_challenge, sha256};
use sso_crypto::{MasterKek, SecretBytes, SigningAlgorithm, SigningKey};
use sso_oidc::{BackchannelLogoutDispatcher, PgJtiReplayStore};
use sso_storage::{DbRole, provision_login_role, run_migrations};
use sso_webauthn::{ReEnrollmentKey, RecoveryService};
use time::OffsetDateTime;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OnceCell, mpsc};
use tokio::time::{Instant, sleep_until, timeout};
use url::Url;
use uuid::Uuid;

const RP_ID: &str = "auth.example.test";
/// The origin of the issuer and of the portal pages.
const ORIGIN: &str = "https://auth.example.test";
const CALLBACK: &str = "https://rp.example.test/auth/oidc/callback";
const SIGNED_OUT: &str = "https://rp.example.test/signed-out";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const STATE: &str = "s t&a=te";
const NONCE: &str = "n-0S6_WzA2Mj";
const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// The password of both login roles, set once.
static LOGIN: OnceCell<String> = OnceCell::const_new();

fn random_key() -> String {
    URL_SAFE_NO_PAD.encode(sha256(Uuid::new_v4().as_bytes()))
}

fn write_private(path: &Path, content: impl AsRef<[u8]>) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

/// A deployment with a realm of its own, and in it the relying party `console-rp-*`, an API and
/// a machine identity that may call it; as browsers and relying parties reach it.
struct Server {
    addr: SocketAddr,
    owner: PgPool,
    realm: String,
    client: String,
    /// The client id and audience of the API, and the credential it introspects with.
    api: String,
    api_secret: String,
    agent: Uuid,
    agent_key: SigningKey,
}

impl Server {
    /// `logout_uri` is where the relying party is told of a logout.
    async fn start(logout_uri: Option<&str>) -> Self {
        let url = std::env::var("DATABASE_URL").expect("this needs a disposable PostgreSQL 16");
        let options: PgConnectOptions = url.parse().unwrap();
        let pool = PgPoolOptions::new().max_connections(4);
        let owner = pool.clone().connect_with(options.clone()).await.unwrap();
        let init = || async {
            run_migrations(&owner).await.unwrap();
            PgJtiReplayStore::install(&owner).await.unwrap();
            let password = format!("rp{}", Uuid::new_v4().simple());
            for role in [DbRole::App, DbRole::RealmAdmin] {
                provision_login_role(&owner, role, &password).await.unwrap();
            }
            password
        };
        let password = LOGIN.get_or_init(init).await;
        let [app, realm_admin] = [DbRole::App, DbRole::RealmAdmin].map(|role| {
            let login = options.clone().username(role.name()).password(password);
            pool.clone().connect_lazy_with(login)
        });
        let run = Uuid::new_v4().simple().to_string();
        let mut server = Self {
            addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            owner,
            realm: format!("people-{run}"),
            client: format!("console-rp-{run}"),
            api: format!("status-api-{run}"),
            api_secret: random_key(),
            agent: Uuid::now_v7(),
            agent_key: SigningKey::generate(SigningAlgorithm::EdDsa).unwrap(),
        };
        server.register(logout_uri).await;
        // Everything in it is read once, before the server listens.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        server.write_files(&root);
        let router = server.router(&root, Pools { app, realm_admin }).await;
        server.addr = listen(router).await;
        server
    }

    /// The realm, both clients and the machine identity, in the database.
    async fn register(&self, logout_uri: Option<&str>) {
        sqlx::query("INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec, allow_self_recovery) VALUES ($1, 'ecosystem', 'optional_step_up', 1800, true)")
            .bind(&self.realm).execute(&self.owner).await.unwrap();
        let own = format!("api:{}", self.client);
        for (client, audience, scope, logout_uri) in [
            (&self.client, &own, "openid", logout_uri),
            (&self.api, &self.api, "status:read", None),
        ] {
            sqlx::query("INSERT INTO clients (client_id, realm_id, tier, audience, redirect_uris, backchannel_logout_uri, allowed_scopes, region_policy_json, auth_methods, config_sha256) VALUES ($1, $2, 'first_party', $3, $4, $5, ARRAY[$6], '{\"supported_regions\": [\"KR\"], \"cross_region_access\": \"deny\"}', '{passkey}', repeat('0', 64))")
                .bind(client).bind(&self.realm).bind(audience).bind(vec![CALLBACK.to_owned()])
                .bind(logout_uri).bind(scope).execute(&self.owner).await.unwrap();
        }
        let agent = "WITH owner AS (INSERT INTO subjects (sub, realm_id, status, home_region, declared_country)
                VALUES (gen_random_uuid(), $2, 'active', 'KR', 'KR') RETURNING sub)
            INSERT INTO nhi_principals (nhi_id, realm_id, kind, name, owner_sub, allowed_scopes, allowed_audiences, expires_at)
            SELECT $1, $2, 'ai_agent', 'status-reader', sub, '{status:read}', ARRAY[$3], now() + interval '1 day' FROM owner";
        let agent = sqlx::query(agent)
            .bind(self.agent)
            .bind(&self.realm)
            .bind(&self.api);
        agent.execute(&self.owner).await.unwrap();
    }

    /// The configuration, the keys and the registries, as an operator lays them out.
    fn write_files(&self, root: &Path) {
        let (realm, client) = (&self.realm, &self.client);
        let keys = root.join("realms").join(realm);
        for dir in ["config/realms", "config/apps", keys.to_str().unwrap()] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        // JSON is YAML.
        let of_realm = json!({
            "schema_version": 1, "realm_id": realm, "kind": "ecosystem", "session_idle_sec": 1800,
            "mfa_policy": "optional_step_up", "prevent_email_merge": true,
            "allow_self_recovery": true, "impersonation_max_sec": 900,
        });
        let of_client = json!({
            "schema_version": 1, "app_id": client, "realm": realm, "tier": "first_party",
            "auth_methods": ["passkey"], "region_policy": { "supported_regions": ["KR"],
                "allowed_countries": ["KR"], "cross_region_access": "deny" },
            "oidc": { "pkce_required": true, "pkce_method": "S256", "redirect_uris": [CALLBACK],
                "audience": format!("api:{client}"), "allowed_scopes": ["openid"],
                "access_token_ttl_sec": 300, "refresh_token_rotation": true },
        });
        let jwk = self.agent_key.verifying_key().to_jwk().unwrap();
        let digest = sha256(self.api_secret.as_bytes()).map(|byte| format!("{byte:02x}"));
        let (agents, servers) = (
            json!([{ "realm": realm, "nhi_id": self.agent, "keys": [jwk] }]),
            json!([{ "realm": realm, "audience": self.api, "secret_sha256": digest.concat() }]),
        );
        for (file, content) in [
            (&*format!("config/realms/{realm}.yaml"), of_realm),
            (&format!("config/apps/{client}.yaml"), of_client),
            (NHI_KEYS_FILE, agents),
            (RESOURCE_SERVERS_FILE, servers),
        ] {
            write_private(&root.join(file), content.to_string());
        }
        let signing = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        write_private(&keys.join("signing.pk8"), signing.expose_pkcs8_der());
        let mac = keys.join("mac.key");
        for file in [
            mac,
            root.join("re-enrollment.key"),
            root.join("subject-digest.key"),
        ] {
            write_private(&file, random_key());
        }
    }

    /// The router of `rustsso serve` for the files in `root`.
    async fn router(&self, root: &Path, pools: Pools) -> Router {
        let (config, secrets) = (Some(root.join("config")), Some(root.to_owned()));
        let settings = ServeSettings::resolve(config, secrets, Some(ORIGIN.to_owned()), None);
        let settings = settings.unwrap();
        let config = VerifiedConfig::load(&settings.config_dir, now()).unwrap();
        let realms = config.realms();
        let keys = ServeKeys::load(root, &realms).unwrap();
        let opened = HostPorts::default()
            .with_nhi_keys(NhiKeyRegistry::load(root, &realms).unwrap())
            .with_resource_servers(ResourceServerRegistry::load(root, &realms).unwrap());
        let (app, admin) = (pools.app.clone(), pools.realm_admin.clone());
        let built = build_services_with(&settings, config, pools, keys, None, opened).await;
        let mut parts = built.unwrap();

        // The portal as `serve` builds it from its environment, but for the dispatcher.
        let config = PortalOidcConfig {
            enabled: true,
            portal_origin: Some(ORIGIN.to_owned()),
            consent_hmac_key: Some(sha256(random_key().as_bytes())),
            signup_modes: BTreeMap::from([(self.realm.clone(), SignupMode::Open)]),
            ..PortalOidcConfig::default()
        };
        let secret = || SecretBytes::from_slice(random_key().as_bytes());
        let key = ReEnrollmentKey::new(&secret()).unwrap();
        let people = RealmPortal {
            display_name: self.realm.clone(),
            signup_mode: SignupMode::Open,
            external_idps: Vec::new(),
            home_region: "KR".to_owned(),
            declared_country: "KR".to_owned(),
        };
        let registered = (self.realm.clone(), self.client.clone());
        let portal = PortalOidcParts {
            portal: PortalConfig {
                portal_origin: ORIGIN.to_owned(),
                rp_id: RP_ID.to_owned(),
                loopback_dev: false,
                realms: BTreeMap::from([(self.realm.clone(), people)]),
                pii_kek: MasterKek::generate().unwrap(),
                email_hash_key: secret(),
                recovery: RecoveryService::new(app.clone(), admin, 24, key.clone()).unwrap(),
                re_enrollment_key: key,
                totp: None,
                consent: None,
            },
            oidc: parts.oidc.clone(),
            pool: app,
            post_logout_redirect_uris: BTreeMap::from([(registered, vec![SIGNED_OUT.to_owned()])]),
            dispatcher: BackchannelLogoutDispatcher::loopback_test_mode(),
            shared: None,
        };
        parts.portal = Some(PortalOidcRuntime::new(&config, portal).unwrap());
        build_app_router(parts)
    }

    /// How many rows of this realm `table` has; `filter` is more of the `WHERE` clause.
    async fn count(&self, table: &str, filter: &str) -> i64 {
        let sql = format!("SELECT count(*) FROM {table} WHERE realm_id = $1 {filter}");
        let count = sqlx::query_scalar(sqlx::AssertSqlSafe(sql)).bind(&self.realm);
        count.fetch_one(&self.owner).await.unwrap()
    }
}

async fn listen(router: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await });
    addr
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
    fn credential(&self, kind: &str, options: &Value, mut response: Value) -> Value {
        response["clientDataJSON"] = json!(URL_SAFE_NO_PAD.encode(client_data(kind, options)));
        let id = URL_SAFE_NO_PAD.encode(self.id);
        json!({ "id": id, "rawId": id, "type": "public-key", "extensions": {},
                "response": response })
    }

    fn enrol(&self, options: &Value) -> Value {
        self.user_handle.set(options["user"]["id"].clone()).unwrap();
        let (x, y) = self.key.public_key().as_ref()[1..].split_at(32); // after 0x04
        let es256 = b"\xA5\x01\x02\x03\x26\x20\x01\x21\x58\x20";
        let cose = [es256, x, b"\x22\x58\x20", y].concat();
        let (flags, aaguid) = (authenticator_data(0x45), [0_u8; 16]);
        let auth_data = [&flags[..], &aaguid, &[0, 32], &self.id, &cose].concat();
        // CBOR {"fmt": "none", "attStmt": {}, "authData": bytes}; the data is 164 bytes.
        let head = b"\xA3\x63fmt\x64none\x67attStmt\xA0\x68authData\x58\xA4".as_slice();
        let attestation = URL_SAFE_NO_PAD.encode([head, &auth_data].concat());
        let response = json!({ "attestationObject": attestation });
        self.credential("webauthn.create", options, response)
    }

    fn assertion(&self, options: &Value) -> Value {
        let auth_data = authenticator_data(0x05);
        let client_data = sha256(&client_data("webauthn.get", options));
        let signed = [auth_data.as_slice(), &client_data].concat();
        let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        let response = json!({
            "authenticatorData": URL_SAFE_NO_PAD.encode(auth_data),
            "signature": URL_SAFE_NO_PAD.encode(signature.as_ref()),
            "userHandle": self.user_handle.get(),
        });
        self.credential("webauthn.get", options, response)
    }
}

/// A signed-in browser: its `Cookie` header, the CSRF token of the session, and who it is.
struct Session {
    cookie: String,
    csrf: String,
    sub: String,
}

struct Answer {
    status: u16,
    headers: HeaderMap,
    body: Value,
}

impl Answer {
    #[track_caller]
    fn location(&self) -> Url {
        assert_eq!(self.status, 303, "{}", self.body);
        self.headers["location"].to_str().unwrap().parse().unwrap()
    }

    #[track_caller]
    fn ok(self) -> Value {
        assert_eq!(self.status, 200, "{}", self.body);
        self.body
    }

    #[track_caller]
    fn refused(&self, status: u16, error: &str) {
        assert_eq!((self.status, &self.body["error"]), (status, &json!(error)));
        assert!(self.body.get("access_token").is_none() && !self.headers.contains_key("location"));
    }
}

fn param(url: &Url, name: &str) -> Option<String> {
    let pair = url.query_pairs().find(|(key, _)| key == name);
    pair.map(|(_, value)| value.into_owned())
}

fn target(url: &Url) -> &str {
    url.as_str().split('?').next().unwrap()
}

fn text<'a>(body: &'a Value, member: &str) -> &'a str {
    body[member].as_str().expect(member)
}

impl Server {
    /// One request over a connection of its own.
    async fn send(&self, request: Request<Body>) -> Answer {
        let io = TokioIo::new(TcpStream::connect(self.addr).await.unwrap());
        let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await.unwrap();
        tokio::spawn(connection);
        let response = sender.send_request(request).await.unwrap();
        let (head, body) = response.into_parts();
        let body = to_bytes(Body::new(body), 1 << 20).await.unwrap();
        Answer {
            status: head.status.as_u16(),
            headers: head.headers,
            body: serde_json::from_slice(&body).unwrap_or(Value::Null),
        }
    }

    /// A navigation of the browser to `url` of the origin.
    async fn get(&self, url: &str, who: Option<&Session>) -> Answer {
        let path = url.strip_prefix(ORIGIN).unwrap_or(url);
        let cookie = who.map_or("", |who| &who.cookie);
        let request = Request::get(path)
            .header("host", RP_ID)
            .header("cookie", cookie);
        self.send(request.body(Body::empty()).unwrap()).await
    }

    /// A `POST` as a page of the portal makes it.
    async fn page(&self, path: &str, who: Option<&Session>, body: &Value) -> Answer {
        let (cookie, csrf) = who.map_or(("", ""), |who| (&who.cookie, &who.csrf));
        let request = Request::post(path).header("host", RP_ID);
        let request = request.header("origin", ORIGIN).header("cookie", cookie);
        let request = request.header("x-csrf-token", csrf);
        let request = request.body(Body::from(body.to_string()));
        self.send(request.unwrap()).await
    }

    /// A form from a back channel: no cookie, no `Origin`, and `bearer` if it is not empty.
    async fn form(&self, endpoint: &str, bearer: &str, pairs: &[(&str, &str)]) -> Answer {
        let url = self.url(endpoint, pairs);
        let (path, form) = url[ORIGIN.len()..].split_once('?').unwrap();
        let mut request = Request::post(path)
            .header("host", RP_ID)
            .header("content-type", "application/x-www-form-urlencoded");
        if !bearer.is_empty() {
            request = request.header("authorization", format!("Bearer {bearer}"));
        }
        let body = Body::from(form.to_owned());
        self.send(request.body(body).unwrap()).await
    }

    fn issuer(&self) -> String {
        format!("{ORIGIN}/realms/{}", self.realm)
    }

    fn url(&self, endpoint: &str, pairs: &[(&str, &str)]) -> String {
        let endpoint = format!("{}/oauth2/{endpoint}", self.issuer());
        Url::parse_with_params(&endpoint, pairs).unwrap().into()
    }

    async fn discovery(&self) -> Value {
        let url = format!("{}/.well-known/openid-configuration", self.issuer());
        self.get(&url, None).await.ok()
    }

    /// The claims of `token` as a relying party verifies it: the header names `typ` and a
    /// published key, that key signed it, and `iss`, `aud` and `exp` hold.
    async fn verified(&self, token: &str, typ: &str) -> Value {
        let discovered = self.discovery().await;
        let keys = self.get(text(&discovered, "jwks_uri"), None).await.ok();
        let keys: JwkSet = serde_json::from_value(keys).unwrap();
        let header = jsonwebtoken::decode_header(token).unwrap();
        assert_eq!(header.typ.as_deref(), Some(typ));
        assert!([Algorithm::EdDSA, Algorithm::ES256].contains(&header.alg));
        let key = keys.find(&header.kid.unwrap()).expect("a published key");
        let mut checks = Validation::new(header.alg);
        checks.set_issuer(&[self.issuer()]);
        checks.set_audience(&[&self.client]);
        checks.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        let key = DecodingKey::from_jwk(key).unwrap();
        let token = jsonwebtoken::decode::<Value>(token, &key, &checks).unwrap();
        // One audience, not a list with others in it.
        assert_eq!(token.claims["aud"], json!(self.client));
        token.claims
    }

    /// `start` and `finish` of a ceremony of the login pages; `answer` is the passkey.
    async fn ceremony(&self, path: &str, body: Value, answer: impl Fn(&Value) -> Value) -> Answer {
        let path = |step| format!("/auth/v1/realms/{}/{path}/{step}", self.realm);
        let started = self.page(&path("start"), None, &body).await.ok();
        let credential = answer(&started["options"]["publicKey"]);
        let body = json!({ "challenge_id": started["challenge_id"], "credential": credential });
        let finished = self.page(&path("finish"), None, &body).await;
        assert_eq!(finished.status, 200, "{}", finished.body);
        finished
    }

    async fn signup(&self) -> SoftPasskey {
        let email = json!({ "email": format!("{}@example.com", Uuid::new_v4().simple()) });
        let passkey = SoftPasskey {
            key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap(),
            id: sha256(Uuid::new_v4().as_bytes()),
            user_handle: OnceLock::new(),
        };
        let enrol = |options: &Value| passkey.enrol(options);
        self.ceremony("signup", email, enrol).await;
        passkey
    }

    async fn login(&self, passkey: &SoftPasskey) -> Session {
        let assert = |options: &Value| passkey.assertion(options);
        let answer = self.ceremony("login/passkey", json!({}), assert).await;
        let cookie = answer.headers["set-cookie"].to_str().unwrap();
        Session {
            cookie: cookie.split(';').next().unwrap().to_owned(),
            csrf: text(&answer.body, "csrf_token").to_owned(),
            sub: text(&answer.body, "subject_id").to_owned(),
        }
    }

    /// The authorization request of the relying party, with `overrides`; `""` leaves one out.
    fn authorize(&self, overrides: &[(&str, &str)]) -> String {
        let challenge = pkce_s256_challenge(VERIFIER);
        let mut pairs = BTreeMap::from([
            ("response_type", "code"),
            ("client_id", self.client.as_str()),
            ("redirect_uri", CALLBACK),
            ("scope", "openid"),
            ("state", STATE),
            ("nonce", NONCE),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ]);
        pairs.extend(overrides.iter().copied());
        pairs.retain(|_, value| !value.is_empty());
        self.url("authorize", &pairs.into_iter().collect::<Vec<_>>())
    }

    /// Decides on the consent page that `request` leads to: where the browser goes then.
    async fn decide(&self, request: &str, who: &Session, decision: &str) -> Url {
        let page = self.get(request, Some(who)).await.location();
        assert_eq!(target(&page), format!("{ORIGIN}/consent"));
        let path = format!("/auth/v1/consent/{}", param(&page, "consent_id").unwrap());
        let shown = self.get(&path, Some(who)).await.ok();
        assert_eq!(shown["client_id"], json!(self.client));
        assert_eq!(shown["requested_scopes"], json!(["openid"]));
        let decision = json!({ "decision": decision });
        let decided = self.page(&path, Some(who), &decision).await.ok();
        let back = text(&decided, "redirect_uri").parse().unwrap();
        self.came_back(&back);
        back
    }

    /// What every answer to the callback has, good or bad.
    #[track_caller]
    fn came_back(&self, back: &Url) {
        assert_eq!(target(back), CALLBACK);
        assert_eq!(param(back, "state").as_deref(), Some(STATE));
        assert_eq!(param(back, "iss"), Some(self.issuer()));
    }

    /// The client is told of `error`, and gets no code.
    #[track_caller]
    fn told(&self, back: &Url, error: &str) {
        self.came_back(back);
        assert_eq!(param(back, "error").as_deref(), Some(error));
        assert_eq!(param(back, "code"), None);
    }

    /// A token request of the public client: its id, and nothing that proves it.
    async fn token(&self, grant: &str, pairs: &[(&str, &str)]) -> Answer {
        let client = [("grant_type", grant), ("client_id", &self.client)];
        self.form("token", "", &[&client[..], pairs].concat()).await
    }

    async fn exchange(&self, code: &str, verifier: &str) -> Answer {
        let callback = ("redirect_uri", CALLBACK);
        let proof = [("code", code), callback, ("code_verifier", verifier)];
        self.token("authorization_code", &proof).await
    }

    async fn refresh(&self, token: &str) -> Answer {
        let pairs = [("refresh_token", token)];
        self.token("refresh_token", &pairs).await
    }

    /// Revokes `token` as `client`: always the same answer.
    async fn revoke(&self, token: &str, client: &str) {
        let pairs = [("token", token), ("client_id", client)];
        assert_eq!(self.form("revoke", "", &pairs).await.status, 200);
    }

    /// Signs `who` in at the relying party, consent included: its tokens.
    async fn tokens(&self, who: &Session) -> Value {
        let request = self.authorize(&[("prompt", "consent")]);
        let back = self.decide(&request, who, "approve").await;
        self.exchange(&param(&back, "code").unwrap(), VERIFIER)
            .await
            .ok()
    }

    async fn portal_session(&self, who: &Session) -> u16 {
        self.get("/account/v1/session", Some(who)).await.status
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn discovery_and_jwks_tell_a_relying_party_all_it_needs() {
    let server = Server::start(None).await;
    let (issuer, found) = (server.issuer(), server.discovery().await);
    let expected = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth2/authorize"),
        "token_endpoint": format!("{issuer}/oauth2/token"),
        "revocation_endpoint": format!("{issuer}/oauth2/revoke"),
        "introspection_endpoint": format!("{issuer}/oauth2/introspect"),
        "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
        "response_types_supported": ["code"],
        "code_challenge_methods_supported": ["S256"],
        "subject_types_supported": ["public"],
        "scopes_supported": ["openid"],
        "id_token_signing_alg_values_supported": ["EdDSA", "ES256"],
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "authorization_response_iss_parameter_supported": true,
        "backchannel_logout_supported": true,
    });
    for (member, value) in expected.as_object().unwrap() {
        assert_eq!(&found[member], value, "{member}");
    }

    let keys = server.get(text(&found, "jwks_uri"), None).await.ok();
    let keys = keys["keys"].as_array().unwrap();
    assert_ne!(keys.len(), 0);
    let kids: BTreeSet<_> = keys.iter().map(|key| text(key, "kid")).collect();
    assert_eq!(kids.len(), keys.len(), "every key has a `kid` of its own");
    for key in keys {
        assert!(["EdDSA", "ES256"].contains(&text(key, "alg")), "{key}");
        assert!(key.get("d").is_none(), "a private key is published");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_public_client_signs_a_user_in_and_a_code_works_once() {
    let server = Server::start(None).await;
    let passkey = server.signup().await;
    // Nobody is signed in: the login page, which leads back to this very request.
    let login = server.get(&server.authorize(&[]), None).await.location();
    assert_eq!(target(&login), format!("{ORIGIN}/login"));
    let before = now();
    let who = server.login(&passkey).await;
    let next = param(&login, "next").unwrap();
    let back = server.decide(&next, &who, "approve").await;
    let code = param(&back, "code").unwrap();
    let tokens = server.exchange(&code, VERIFIER).await.ok();
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(tokens["scope"], "openid");
    let claims = server.verified(text(&tokens, "id_token"), "JWT").await;
    assert_eq!(claims["token_use"], "id");
    assert_eq!(claims["nonce"], NONCE);
    assert_eq!(claims["sub"], json!(who.sub));
    assert!(Uuid::parse_str(text(&claims, "sub")).is_ok());
    assert!(!who.cookie.contains(text(&claims, "sid")));
    let (auth_time, iat) = (claims["auth_time"].as_i64(), claims["iat"].as_i64());
    assert!((before..=iat.unwrap()).contains(&auth_time.unwrap()));
    for never in ["email", "email_verified", "groups", "name"] {
        assert!(claims.get(never).is_none(), "{never}");
    }

    // Again: refused, and what the first redemption issued ends with it.
    let again = server.exchange(&code, VERIFIER).await;
    again.refused(400, "invalid_grant");
    let refreshed = server.refresh(text(&tokens, "refresh_token")).await;
    refreshed.refused(400, "invalid_grant");

    // The consent is on record, so the next code needs no page; it still needs its verifier,
    // and a wrong one spends it.
    let back = server.get(&server.authorize(&[]), Some(&who)).await;
    let code = param(&back.location(), "code").unwrap();
    for verifier in ["another-verifier-another-verifier-another-0123", VERIFIER] {
        let refused = server.exchange(&code, verifier).await;
        refused.refused(400, "invalid_grant");
    }

    // Without `S256`, or for more than `openid`, there is no code.
    for (overrides, error) in [
        (&[("code_challenge_method", "plain")][..], "invalid_request"),
        (&[("code_challenge", "")], "invalid_request"),
        (&[("scope", "openid email")], "invalid_scope"),
    ] {
        let asked = server.get(&server.authorize(overrides), Some(&who)).await;
        server.told(&asked.location(), error);
    }
    // An address that is not the registered one is not redirected to at all.
    let near = server.authorize(&[("redirect_uri", &format!("{CALLBACK}/"))]);
    let asked = server.get(&near, Some(&who)).await;
    asked.refused(400, "invalid_request");
}

/// It waits for the real clock: the lifetime is the server's, and nothing here can move it.
#[tokio::test(flavor = "multi_thread")]
async fn an_unused_code_lives_for_sixty_seconds() {
    let server = Server::start(None).await;
    let who = server.login(&server.signup().await).await;
    let first = server.decide(&server.authorize(&[]), &who, "approve").await;
    let asked = Instant::now();
    let second = server.get(&server.authorize(&[]), Some(&who)).await;
    let (answered, second) = (Instant::now(), second.location());
    let code = |back: &Url| param(back, "code").unwrap();
    sleep_until(asked + Duration::from_secs(50)).await;
    server.exchange(&code(&first), VERIFIER).await.ok();
    sleep_until(answered + Duration::from_secs(61)).await;
    let late = server.exchange(&code(&second), VERIFIER).await;
    late.refused(400, "invalid_grant");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_denied_consent_leaves_no_code_and_no_token() {
    let server = Server::start(None).await;
    let who = server.login(&server.signup().await).await;
    let back = server.decide(&server.authorize(&[]), &who, "deny").await;
    server.told(&back, "access_denied");

    // `oauth.authorize` is recorded with every code, and a family with every token.
    let codes = "AND event_type = 'oauth.authorize'";
    let left = async || {
        let codes = server.count("audit_events", codes).await;
        let families = server.count("refresh_token_families", "").await;
        [codes, families, server.count("consent_records", "").await]
    };
    assert_eq!(left().await, [0; 3]);
    // Nor is the denial remembered as a consent: without a page there is still no code.
    let silent = server.authorize(&[("prompt", "none")]);
    let silent = server.get(&silent, Some(&who)).await;
    server.told(&silent.location(), "consent_required");
    assert_eq!(left().await, [0; 3]);
    // The same three do count a consent that is given.
    server.tokens(&who).await;
    assert_eq!(left().await, [1; 3]);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unused_refresh_family_is_revoked_with_the_client_id_alone() {
    let server = Server::start(None).await;
    let who = server.login(&server.signup().await).await;
    let (tokens, kept) = (server.tokens(&who).await, server.tokens(&who).await);
    let unused = text(&tokens, "refresh_token");
    let families = "refresh_token_families";
    let live = async || server.count(families, "AND NOT revoked").await;
    assert_eq!(live().await, 2);

    // Without the client id nothing is revoked, and another client's changes nothing.
    let bare = server.form("revoke", "", &[("token", unused)]).await;
    bare.refused(400, "invalid_request");
    server.revoke(unused, &server.api).await;
    assert_eq!(live().await, 2);

    // Twice is as good as once (RFC 7009 §2.2).
    for _ in 0..2 {
        server.revoke(unused, &server.client).await;
        let refreshed = server.refresh(unused).await;
        refreshed.refused(400, "invalid_grant");
        assert_eq!(live().await, 1);
    }
    // The other sign-in of the same user, and the browser, are not touched.
    server.refresh(text(&kept, "refresh_token")).await.ok();
    assert_eq!(server.portal_session(&who).await, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_logout_at_the_relying_party_is_told_with_a_signed_logout_token() {
    let (told, mut received) = mpsc::unbounded_channel();
    let receive = move |Form(form): Form<BTreeMap<String, String>>| async move {
        told.send(form).unwrap();
        StatusCode::NO_CONTENT
    };
    let path = "/auth/oidc/backchannel-logout";
    let rp = listen(Router::new().route(path, post(receive))).await;
    let server = Server::start(Some(&format!("http://{rp}{path}"))).await;
    let passkey = server.signup().await;
    let (who, elsewhere) = (server.login(&passkey).await, server.login(&passkey).await);
    let (tokens, others) = (server.tokens(&who).await, server.tokens(&elsewhere).await);
    let id_token = text(&tokens, "id_token");

    // Signing out on the portal ends that browser session and nothing else: the relying
    // party keeps its refresh token, and (see the end of this test) is not told.
    let (path, nothing) = ("/account/v1/logout", json!({}));
    let out = server.page(path, Some(&elsewhere), &nothing).await;
    assert_eq!(out.status, 204);
    assert_eq!(server.portal_session(&elsewhere).await, 401);
    server.refresh(text(&others, "refresh_token")).await.ok();

    // It wants no refresh token, so it revokes the family at once. It is told all the same.
    let unused = text(&tokens, "refresh_token");
    server.revoke(unused, &server.client).await;
    // Without the ID token of this session the user is asked, and stays signed in.
    let unproven = server.url("logout", &[("client_id", &server.client)]);
    let page = server.get(&unproven, Some(&who)).await.location();
    assert_eq!(target(&page), format!("{ORIGIN}/account/security"));
    assert_eq!(server.portal_session(&who).await, 200);

    let hint = ("id_token_hint", id_token);
    let back = ("post_logout_redirect_uri", SIGNED_OUT);
    let request = server.url("logout", &[hint, back, ("state", STATE)]);
    let answer = server.get(&request, Some(&who)).await;
    let back = answer.location();
    assert_eq!(target(&back), SIGNED_OUT);
    assert_eq!(param(&back, "state").as_deref(), Some(STATE));
    let cookie = answer.headers["set-cookie"].to_str().unwrap();
    assert!(cookie.contains("Max-Age=0"), "{cookie}");
    assert_eq!(server.portal_session(&who).await, 401);

    let form = timeout(Duration::from_secs(30), received.recv()).await;
    let form = form.expect("the relying party is told").unwrap();
    assert_eq!(form.keys().collect::<Vec<_>>(), ["logout_token"]);
    let ended = server.verified(&form["logout_token"], "logout+jwt").await;
    let signed_in = server.verified(id_token, "JWT").await;
    assert_eq!(ended["events"], json!({ LOGOUT_EVENT: {} }));
    assert_eq!(ended["sub"], json!(who.sub));
    assert_eq!(ended["sid"], signed_in["sid"]);
    assert!(Uuid::parse_str(text(&ended, "jti")).is_ok());
    let lifetime = ended["exp"].as_i64().unwrap() - ended["iat"].as_i64().unwrap();
    assert!((1..=120).contains(&lifetime));
    assert!(ended.get("nonce").is_none() && ended.get("token_use").is_none());
    // One session ended through the relying party, and it was told once.
    assert!(received.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_machine_token_is_inactive_as_soon_as_its_identity_is_revoked() {
    let server = Server::start(None).await;
    let (agent, endpoint) = (server.agent, format!("{}/oauth2/token", server.issuer()));
    let assertion = || {
        let claims = json!({
            "iss": agent, "sub": agent, "aud": endpoint, "jti": Uuid::new_v4(),
            "iat": now(), "exp": now() + 60,
        });
        server.agent_key.sign(&claims).unwrap()
    };
    let authenticate = async |assertion: &str| {
        let kind = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
        let form = [
            ("grant_type", "client_credentials"),
            ("audience", &server.api),
            ("scope", "status:read"),
            ("client_assertion_type", kind),
            ("client_assertion", assertion),
        ];
        server.form("token", "", &form).await
    };
    let spent = assertion();
    let tokens = authenticate(&spent).await.ok();
    assert!(tokens.get("refresh_token").is_none() && tokens.get("id_token").is_none());
    let replayed = authenticate(&spent).await;
    replayed.refused(401, "invalid_client");

    let access = [("token", text(&tokens, "access_token"))];
    let secret = &server.api_secret;
    let introspect = async || server.form("introspect", secret, &access).await.ok();
    let answer = introspect().await;
    assert_eq!(answer["active"], true, "{answer}");
    assert_eq!(answer["sub"], json!(agent));
    assert_eq!(answer["iss"], json!(server.issuer()));
    assert_eq!(answer["aud"], json!(server.api));
    assert_eq!(answer["scope"], "status:read");
    let expires = answer["exp"].as_i64().unwrap();
    // Nobody is told anything without a credential.
    let nobody = server.form("introspect", "", &access).await;
    nobody.refused(401, "invalid_client");

    let revoke = "UPDATE nhi_principals SET revoked_at = now() WHERE nhi_id = $1";
    let revoke = sqlx::query(revoke).bind(agent).execute(&server.owner);
    assert_eq!(revoke.await.unwrap().rows_affected(), 1);
    // The very next answer, well before the token expires, and not a word more.
    assert_eq!(introspect().await, json!({ "active": false }));
    assert!(now() < expires);
    let refused = authenticate(&assertion()).await;
    refused.refused(401, "invalid_client");
}
