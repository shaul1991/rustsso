use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::Extension;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sso_cli::serve::{
    Pools, ServeKeys, ServeSettings, VerifiedConfig, build_app_router, build_services,
};
use sso_crypto::{JwksKeyRing, SecretBytes, SigningAlgorithm, SigningKey, VerifyingKey};
use sso_domain::{ClientId, CountryCode, Permission, RealmId};
use sso_oidc::{
    AuthenticatedSession, ImpersonationCaller, IntrospectCaller, IntrospectCallerKind,
    LogoutDelivery, LogoutDispatch, LogoutDispatcher, NhiKeyResolver, OidcConfig, OidcState,
    PgJtiReplayStore, RealmKeys,
};
use sso_storage::{DbRole, provision_login_role, run_migrations};
use time::{Duration, OffsetDateTime};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OnceCell, Semaphore, SemaphorePermit};
use tokio::task::JoinHandle;
use url::{Url, form_urlencoded};
use uuid::Uuid;

pub const ECO: &str = "ecosystem";
pub const CALLBACK: &str = "https://app.example.org/callback";
pub const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
pub const STATE: &str = "flow+1&2=";
pub const NONCE: &str = "nonce:one+two";

pub fn examples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/config")
        .canonicalize()
        .unwrap()
}

pub fn field<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing {key}"))
}

pub fn realm(name: &str) -> RealmId {
    RealmId::new(name).unwrap()
}

pub fn secret() -> SecretBytes {
    SecretBytes::new([Uuid::new_v4().into_bytes(), Uuid::new_v4().into_bytes()].concat())
}

// Keep the aggregate connection budget below PostgreSQL's default even on large CI runners.
static SLOTS: Semaphore = Semaphore::const_new(5);
static LOGINS: OnceCell<[PgConnectOptions; 2]> = OnceCell::const_new();

pub struct Db {
    pub owner: PgPool,
    pub app: PgPool,
    pub admin: PgPool,
    pub options: PgConnectOptions,
    _slot: SemaphorePermit<'static>,
}

impl Db {
    pub async fn new() -> Self {
        let slot = SLOTS.acquire().await.unwrap();
        let url =
            std::env::var("DATABASE_URL").expect("release tests require a disposable PG16 cluster");
        let owner = PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap();
        let [app, admin] = LOGINS
            .get_or_init(|| async {
                let version: String = sqlx::query_scalar("SHOW server_version_num")
                    .fetch_one(&owner)
                    .await
                    .unwrap();
                assert_eq!(version.parse::<u32>().unwrap() / 10_000, 16);
                run_migrations(&owner).await.unwrap();
                PgJtiReplayStore::install(&owner).await.unwrap();
                sqlx::query(
                    "INSERT INTO realms
                    (realm_id, kind, mfa_policy, session_idle_sec, allow_self_recovery)
                 VALUES ('admin', 'workforce_admin', 'required_passkey', 900, false),
                        ('ecosystem', 'ecosystem', 'optional_step_up', 1800, true)
                 ON CONFLICT (realm_id) DO UPDATE
                 SET allow_self_recovery = excluded.allow_self_recovery",
                )
                .execute(&owner)
                .await
                .unwrap();
                let login = async |role: DbRole| {
                    let password = Uuid::new_v4().simple().to_string();
                    provision_login_role(&owner, role, &password).await.unwrap();
                    url.parse::<PgConnectOptions>()
                        .unwrap()
                        .username(role.name())
                        .password(&password)
                };
                [login(DbRole::App).await, login(DbRole::RealmAdmin).await]
            })
            .await;
        Self {
            owner,
            app: PgPoolOptions::new()
                .max_connections(8)
                .connect_with(app.clone())
                .await
                .unwrap(),
            admin: PgPoolOptions::new()
                .max_connections(2)
                .connect_with(admin.clone())
                .await
                .unwrap(),
            options: app.clone(),
            _slot: slot,
        }
    }

    pub async fn subject(&self, name: &str, region: &str) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO subjects (sub,realm_id,status,home_region,declared_country,locale)
            VALUES ($1,$2,'active',$3,$3,'ko-KR')",
        )
        .bind(id)
        .bind(name)
        .bind(region)
        .execute(&self.owner)
        .await
        .unwrap();
        id
    }

    pub async fn client(&self, tier: &str, targets: &[String]) -> String {
        let id = format!("app-{}", Uuid::new_v4().simple());
        let policy = json!({"supported_regions": ["KR"], "cross_region_access": "deny"});
        sqlx::query(
            "INSERT INTO clients
                (client_id, realm_id, tier, audience, redirect_uris, allowed_scopes,
                 pairwise_sector, allowed_exchange_auds, region_policy_json, auth_methods,
                 access_ttl_sec, config_sha256)
             VALUES ($1, 'ecosystem', $2, $3, $4, '{openid,orders:read,orders:write,payout:execute}',
                     CASE WHEN $2 = 'third_party_untrusted' THEN $1 END,
                     $5, $6, '{passkey}', 300, repeat('0',64))",
        )
        .bind(&id)
        .bind(tier)
        .bind(format!("api:{id}"))
        .bind(vec![CALLBACK.to_owned()])
        .bind(targets)
        .bind(policy)
        .execute(&self.owner)
        .await
        .unwrap();
        id
    }
}

#[derive(Debug, Default)]
pub struct Mailbox(pub Mutex<Vec<LogoutDelivery>>);

impl LogoutDispatcher for Mailbox {
    fn dispatch<'a>(&'a self, delivery: &'a LogoutDelivery) -> LogoutDispatch<'a> {
        self.0.lock().unwrap().push(delivery.clone());
        Box::pin(std::future::ready(Ok(())))
    }
}

#[derive(Debug)]
pub struct Machine {
    pub id: Uuid,
    pub key: SigningKey,
}
impl NhiKeyResolver for Machine {
    fn keys(&self, name: &str, id: Uuid) -> Vec<VerifyingKey> {
        if name == ECO && id == self.id {
            vec![self.key.verifying_key().clone()]
        } else {
            vec![]
        }
    }
}

struct Material {
    key: SigningKey,
    mac: SecretBytes,
}

impl Material {
    fn new() -> Self {
        Self {
            key: SigningKey::generate(SigningAlgorithm::EdDsa).unwrap(),
            mac: secret(),
        }
    }
    fn keys(&self) -> RealmKeys {
        let copy = || {
            SigningKey::from_pkcs8_der(
                self.key.kid(),
                self.key.algorithm(),
                self.key.expose_pkcs8_der(),
            )
            .unwrap()
        };
        let mut signing = JwksKeyRing::new();
        signing.stage(copy()).unwrap();
        signing
            .activate(
                self.key.kid(),
                OffsetDateTime::now_utc(),
                Duration::minutes(15),
            )
            .unwrap();
        RealmKeys {
            signing,
            mac_key: SecretBytes::from_slice(self.mac.expose()),
            logout_signing: Some(copy()),
        }
    }
}

pub struct Host {
    pub db: Db,
    pub client: String,
    pub aud: String,
    pub target: String,
    pub sub: Uuid,
    pub operator: Uuid,
    pub machine: Arc<Machine>,
    pub outbox: Arc<Mailbox>,
    pub origin: String,
    keys: [Material; 2],
}

impl Host {
    pub async fn start() -> (Self, Server) {
        Self::in_region("KR").await
    }

    pub async fn in_region(region: &str) -> (Self, Server) {
        let db = Db::new().await;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let target = format!("api:{}", db.client("first_party", &[]).await);
        let client = db
            .client("first_party", std::slice::from_ref(&target))
            .await;
        let host = Self {
            sub: db.subject(ECO, region).await,
            operator: db.subject("admin", "KR").await,
            aud: format!("api:{client}"),
            client,
            target,
            db,
            origin: format!("http://localhost:{}", listener.local_addr().unwrap().port()),
            keys: [Material::new(), Material::new()],
            machine: Arc::new(Machine {
                id: Uuid::now_v7(),
                key: SigningKey::generate(SigningAlgorithm::EdDsa).unwrap(),
            }),
            outbox: Arc::default(),
        };
        let server = host.serve(listener, false).await;
        (host, server)
    }

    pub fn issuer(&self) -> String {
        format!("{}/realms/ecosystem", self.origin)
    }

    pub fn public(&self, name: &str) -> VerifyingKey {
        self.keys[usize::from(name == "admin")]
            .key
            .verifying_key()
            .clone()
    }

    pub async fn replica(&self) -> Server {
        self.serve(TcpListener::bind(("127.0.0.1", 0)).await.unwrap(), false)
            .await
    }

    // Only the logout and machine tests need ports the standalone CLI leaves unconfigured.
    pub async fn with_host_services(&self) -> Server {
        self.serve(TcpListener::bind(("127.0.0.1", 0)).await.unwrap(), true)
            .await
    }

    async fn serve(&self, listener: TcpListener, attach_services: bool) -> Server {
        let addr = listener.local_addr().unwrap();
        let settings = ServeSettings {
            config_dir: examples(),
            secrets_dir: PathBuf::new(),
            base_url: self.origin.clone(),
            rp_id: "localhost".into(),
            listen_addr: addr,
            recovery_cooldown_hours: 24,
        };
        let config = VerifiedConfig::load(
            &settings.config_dir,
            OffsetDateTime::now_utc().unix_timestamp(),
        )
        .unwrap();
        let realms = || {
            [ECO, "admin"]
                .into_iter()
                .zip(&self.keys)
                .map(|(r, k)| (realm(r), k.keys()))
                .collect::<Vec<_>>()
        };
        let keys = ServeKeys {
            realms: realms(),
            re_enrollment: secret(),
            subject_digest: secret(),
        };
        let pools = Pools {
            app: self.db.app.clone(),
            realm_admin: self.db.admin.clone(),
        };
        let mut parts = build_services(&settings, config, pools, keys, None)
            .await
            .unwrap();
        if attach_services {
            let config = OidcConfig {
                nhi_keys: Some(self.machine.clone()),
                jti_replay_store: Some(Arc::new(
                    PgJtiReplayStore::open(self.db.admin.clone()).await.unwrap(),
                )),
                logout_dispatcher: Some(self.outbox.clone()),
                ..OidcConfig::new(&self.origin)
            };
            parts.oidc = OidcState::new(&config, self.db.app.clone(), realms()).unwrap();
        }
        let state = parts.oidc.clone();
        let now = OffsetDateTime::now_utc() - Duration::seconds(2);
        let session = AuthenticatedSession {
            realm: realm(ECO),
            sub: self.sub,
            session_version: 1,
            auth_time: now,
            acr: Some("urn:rustsso:acr:passkey".into()),
            ip_country: Some(CountryCode::new("DE").unwrap()),
        };
        let caller = IntrospectCaller {
            realm: realm(ECO),
            kind: IntrospectCallerKind::Client {
                client_id: ClientId::new(self.client.as_str()).unwrap(),
            },
        };
        let operator = ImpersonationCaller {
            realm: realm("admin"),
            sub: self.operator,
            session_version: 1,
            auth_time: now,
            amr: vec!["hwk".into(), "uv".into()],
            act: None,
            imp_ro: false,
            permissions: [Permission::new("impersonation:start").unwrap()].into(),
        };
        let router = build_app_router(parts)
            .layer(Extension(session))
            .layer(Extension(caller))
            .layer(Extension(operator));
        let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Server {
            state,
            client: self.client.clone(),
            addr,
            task,
        }
    }
}

pub struct Server {
    pub state: OidcState,
    client: String,
    addr: SocketAddr,
    task: JoinHandle<()>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
}

impl Answer {
    pub fn ok(self) -> Value {
        assert_eq!(self.status, StatusCode::OK, "{:?}", self.body.get("error"));
        self.body
    }

    pub fn denied(&self, status: u16, error: &str) {
        assert_eq!(self.status, status);
        assert_eq!(self.body["error"], error);
        assert!(self.body.get("access_token").is_none());
    }

    pub fn redirect(&self) -> Value {
        assert_eq!(self.status, 303);
        let url = Url::parse(self.headers["location"].to_str().unwrap()).unwrap();
        assert_eq!(&url[..url::Position::AfterPath], CALLBACK);
        assert!(url.fragment().is_none());
        let mut params = json!({});
        for (k, v) in url.query_pairs() {
            assert!(params.get(k.as_ref()).is_none());
            params[k.as_ref()] = json!(v);
        }
        assert_eq!(params["state"], STATE);
        params
    }
}

impl Server {
    async fn request(&self, request: Request<Body>) -> Answer {
        let exchange = async {
            let stream = TcpStream::connect(self.addr).await.unwrap();
            let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await.unwrap();
            let driver = tokio::spawn(conn);
            let (parts, body) = sender.send_request(request).await.unwrap().into_parts();
            let bytes = to_bytes(Body::new(body), 1 << 20).await.unwrap();
            drop(sender);
            driver.await.unwrap().unwrap();
            let body = if bytes.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&bytes).unwrap()
            };
            Answer {
                status: parts.status,
                headers: parts.headers,
                body,
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), exchange)
            .await
            .unwrap()
    }

    pub async fn get(&self, path: &str) -> Answer {
        self.request(
            Request::get(path)
                .header("host", self.addr.to_string())
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }

    pub async fn post(&self, path: &str, params: &[(&str, &str)]) -> Answer {
        let form = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params)
            .finish();
        self.request(
            Request::post(path)
                .header("host", self.addr.to_string())
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
        .await
    }

    pub async fn authorize(&self, uri: &str, method: Option<&str>) -> Answer {
        let mut params = vec![
            ("client_id", self.client.as_str()),
            ("response_type", "code"),
            ("scope", "openid orders:read"),
            ("state", STATE),
            ("nonce", NONCE),
            ("redirect_uri", uri),
        ];
        if let Some(m) = method {
            params.extend([
                (
                    "code_challenge",
                    if m == "plain" { VERIFIER } else { CHALLENGE },
                ),
                ("code_challenge_method", m),
            ]);
        }
        let query = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params)
            .finish();
        self.get(&format!("/realms/ecosystem/oauth2/authorize?{query}"))
            .await
    }

    pub async fn code(&self) -> String {
        let params = self.authorize(CALLBACK, Some("S256")).await.redirect();
        assert_eq!(params["iss"], self.state.issuer(ECO));
        assert!(params.get("error").is_none());
        field(&params, "code").to_owned()
    }

    pub async fn token(&self, params: &[(&str, &str)]) -> Answer {
        self.post("/realms/ecosystem/oauth2/token", params).await
    }

    pub async fn redeem(&self, code: &str, verifier: &str) -> Answer {
        self.token(&[
            ("grant_type", "authorization_code"),
            ("client_id", &self.client),
            ("code", code),
            ("redirect_uri", CALLBACK),
            ("code_verifier", verifier),
        ])
        .await
    }

    pub async fn login(&self) -> Value {
        self.redeem(&self.code().await, VERIFIER).await.ok()
    }

    pub async fn refresh(&self, token: &str) -> Answer {
        self.token(&[
            ("grant_type", "refresh_token"),
            ("client_id", &self.client),
            ("refresh_token", token),
        ])
        .await
    }

    pub async fn introspect(&self, token: &str) -> Value {
        self.post("/realms/ecosystem/oauth2/introspect", &[("token", token)])
            .await
            .ok()
    }

    pub async fn exchange(
        &self,
        token: &str,
        aud: &str,
        scope: &str,
        actor: Option<&str>,
    ) -> Answer {
        let ty = "urn:ietf:params:oauth:token-type:access_token";
        let mut form = vec![
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("client_id", self.client.as_str()),
            ("subject_token", token),
            ("subject_token_type", ty),
            ("audience", aud),
            ("scope", scope),
        ];
        if let Some(actor) = actor {
            form.extend([("actor_token", actor), ("actor_token_type", ty)]);
        }
        self.token(&form).await
    }
}
