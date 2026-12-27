//! `SEC-10`, `SEC-11`, `SEC-14`, `SEC-15`, `SEC-19` end to end against a live PostgreSQL 16,
//! through the HTTP router: RFC 8693 token exchange, single logout with Back-Channel Logout,
//! read-only admin impersonation, and `client_credentials` for machine identities.
//!
//! `DATABASE_URL` must name a role that owns the schema and may create roles (a superuser in
//! CI); it seeds and inspects rows. The provider itself connects as the non-superuser role
//! `rustsso_app`, so every request is subject to row-level security.
//!
//! Without `DATABASE_URL` at build time these tests are reported as ignored. In CI that is a
//! failure: see `live_tests_are_not_skipped_in_ci`.

use std::collections::{BTreeSet, HashMap};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sso_crypto::hash::{pkce_s256_challenge, sha256};
use sso_crypto::{
    CryptoError, JwksKeyRing, SecretBytes, SigningAlgorithm, SigningKey, VerifyingKey,
};
use sso_domain::{Audience, Permission, RealmId, Scope};
use sso_oidc::{
    AccessClaims, ActClaim, ActKind, AuthenticatedSession, AuthorizeStep, BACKCHANNEL_LOGOUT_EVENT,
    BrowserSsoSession, ConsentDecision, DelegationLimits, ErrorCode, ForcedLogout, GrantKind,
    ImpersonationCaller, ImpersonationIntent, InMemoryRequestStore, IncidentRef, IntrospectCaller,
    IntrospectCallerKind, InvalidConfig, LogoutDelivery, LogoutDispatch, LogoutDispatchError,
    LogoutDispatcher, NhiKeyResolver, NhiKindClaim, OidcConfig, OidcState, PgJtiReplayStore,
    RealmKeys, TokenUse, router,
};
use sso_storage::{DbRole, begin_realm_tx, provision_login_role, run_migrations};
use time::{Duration, OffsetDateTime};
use tokio::sync::OnceCell;
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "admin";
const ECOSYSTEM: &str = "ecosystem";
const BASE_URL: &str = "https://auth.example.com";
const REDIRECT_URI: &str = "https://app.example.com/auth/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Login passwords of `rustsso_app` and `rustsso_realm_admin`, generated per test run.
static BOOTSTRAP: OnceCell<[String; 2]> = OnceCell::const_new();

fn database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL must point at a PostgreSQL 16 database")
}

async fn admin_pool() -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url())
        .await
        .expect("connect as the DATABASE_URL role")
}

/// Migrates, installs the `jti` replay table, seeds the two realms and enables login for
/// `rustsso_app` and `rustsso_realm_admin`, once per test binary.
async fn bootstrap() -> &'static [String; 2] {
    BOOTSTRAP
        .get_or_init(|| async {
            let admin = admin_pool().await;
            run_migrations(&admin).await.expect("apply migrations");
            sqlx::query(
                "INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec) VALUES \
                     ('admin', 'workforce_admin', 'required_passkey', 900), \
                     ('ecosystem', 'ecosystem', 'optional_step_up', 3600) \
                 ON CONFLICT (realm_id) DO NOTHING",
            )
            .execute(&admin)
            .await
            .expect("seed realms");
            PgJtiReplayStore::install(&admin)
                .await
                .expect("install the jti replay table");
            let passwords = [DbRole::App, DbRole::RealmAdmin].map(|role| {
                let password = Uuid::now_v7().simple().to_string();
                (role, password)
            });
            for (role, password) in &passwords {
                provision_login_role(&admin, *role, password).await.unwrap();
            }
            admin.close().await;
            passwords.map(|(_, password)| password)
        })
        .await
}

/// The public keys of the machine identities the tests create.
#[derive(Debug, Default)]
struct MachineKeys(Mutex<HashMap<(String, Uuid), VerifyingKey>>);

impl NhiKeyResolver for MachineKeys {
    fn keys(&self, realm: &str, nhi_id: Uuid) -> Vec<VerifyingKey> {
        let keys = self.0.lock().unwrap();
        keys.get(&(realm.to_owned(), nhi_id))
            .cloned()
            .into_iter()
            .collect()
    }
}

/// A relying-party transport that records every attempt and fails the first `failures`
/// attempts for a client (`u32::MAX`: always).
#[derive(Debug, Default)]
struct Outbox {
    attempts: Mutex<Vec<LogoutDelivery>>,
    failures: Mutex<HashMap<String, u32>>,
}

impl LogoutDispatcher for Outbox {
    fn dispatch<'a>(&'a self, delivery: &'a LogoutDelivery) -> LogoutDispatch<'a> {
        Box::pin(async move {
            self.attempts.lock().unwrap().push(delivery.clone());
            let failing = self.failures.lock().unwrap();
            match failing.get(&delivery.client_id) {
                Some(failures) if delivery.attempt <= *failures => Err(LogoutDispatchError),
                _ => Ok(()),
            }
        })
    }
}

impl Outbox {
    fn attempts_for(&self, client_id: &str) -> Vec<LogoutDelivery> {
        let attempts = self.attempts.lock().unwrap();
        attempts
            .iter()
            .filter(|delivery| delivery.client_id == client_id)
            .cloned()
            .collect()
    }
}

/// The secrets of one realm, as a host would keep them in its secret store.
struct Secrets {
    kid: String,
    signing_pkcs8: Vec<u8>,
    mac_key: Vec<u8>,
}

impl Secrets {
    fn generate() -> Self {
        let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        Self {
            kid: key.kid().to_owned(),
            signing_pkcs8: key.expose_pkcs8_der().to_vec(),
            mac_key: [Uuid::now_v7().into_bytes(), Uuid::now_v7().into_bytes()].concat(),
        }
    }

    fn keys(&self) -> RealmKeys {
        let key =
            SigningKey::from_pkcs8_der(&self.kid, SigningAlgorithm::EdDsa, &self.signing_pkcs8)
                .unwrap();
        let mut ring = JwksKeyRing::new();
        ring.stage(key).unwrap();
        ring.activate(&self.kid, OffsetDateTime::now_utc(), Duration::seconds(900))
            .unwrap();
        // The same private key once more: Logout Tokens are signed outside the ring.
        let logout_signing =
            SigningKey::from_pkcs8_der(&self.kid, SigningAlgorithm::EdDsa, &self.signing_pkcs8)
                .unwrap();
        RealmKeys {
            signing: ring,
            mac_key: SecretBytes::from_slice(&self.mac_key),
            logout_signing: Some(logout_signing),
        }
    }
}

/// A registered client and the API it stands for.
struct App {
    id: String,
    audience: String,
}

/// A machine identity and its private key.
struct Machine {
    id: Uuid,
    key: SigningKey,
}

/// One provider instance serving both realms as `rustsso_app`, plus a superuser pool.
struct Harness {
    state: OidcState,
    app: Router,
    admin: PgPool,
    pool: PgPool,
    /// Connected as `rustsso_realm_admin`, for the `jti` replay store only.
    replays: PgPool,
    machine_keys: Arc<MachineKeys>,
    outbox: Arc<Outbox>,
    secrets: Arc<[Secrets; 2]>,
}

impl Harness {
    async fn new() -> Self {
        let [app_password, realm_admin_password] = bootstrap().await;
        let connect = |role: DbRole, password: &str, connections| {
            let options = PgConnectOptions::from_str(&database_url())
                .unwrap()
                .username(role.name())
                .password(password);
            PgPoolOptions::new()
                .max_connections(connections)
                .connect_with(options)
        };
        let pool = connect(DbRole::App, app_password, 8).await.unwrap();
        let replays = connect(DbRole::RealmAdmin, realm_admin_password, 4)
            .await
            .unwrap();
        let unrestricted: bool = sqlx::query_scalar(
            "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            !unrestricted,
            "the provider must not bypass row-level security"
        );
        let secrets = Arc::new([Secrets::generate(), Secrets::generate()]);
        let pools = (pool, replays, admin_pool().await);
        let machine_keys = Arc::new(MachineKeys::default());
        let outbox = Some(Arc::new(Outbox::default()));
        Self::start(pools, machine_keys, outbox, secrets).await
    }

    /// An instance on `(rustsso_app, rustsso_realm_admin, superuser)` pools. It opens its
    /// own replay store: what instances share of it is the database.
    async fn start(
        (pool, replays, admin): (PgPool, PgPool, PgPool),
        machine_keys: Arc<MachineKeys>,
        outbox: Option<Arc<Outbox>>,
        secrets: Arc<[Secrets; 2]>,
    ) -> Self {
        let store = PgJtiReplayStore::open(replays.clone()).await.unwrap();
        let config = OidcConfig {
            nhi_keys: Some(machine_keys.clone()),
            jti_replay_store: Some(Arc::new(store)),
            logout_dispatcher: outbox
                .clone()
                .map(|outbox| outbox as Arc<dyn LogoutDispatcher>),
            logout_retry_backoff: std::time::Duration::from_millis(5),
            delegation: DelegationLimits {
                max_delegated_ttl: Duration::seconds(240),
                ..DelegationLimits::default()
            },
            device_verification_uri: Some(format!("{BASE_URL}/device")),
            ..OidcConfig::new(BASE_URL)
        };
        let realms = [ADMIN, ECOSYSTEM]
            .into_iter()
            .zip(secrets.iter())
            .map(|(realm, secrets)| (RealmId::new(realm).unwrap(), secrets.keys()));
        let state = OidcState::new(&config, pool.clone(), realms).unwrap();
        Self {
            app: router(state.clone()),
            state,
            admin,
            pool,
            replays,
            machine_keys,
            outbox: outbox.unwrap_or_default(),
            secrets,
        }
    }

    /// Another instance of the deployment (or this one after a restart): the same database,
    /// secrets and machine keys, and nothing of what this process has in memory.
    /// `with_outbox` chooses whether it has a Back-Channel Logout transport.
    async fn restarted(&self, with_outbox: bool) -> Self {
        let pools = (self.pool.clone(), self.replays.clone(), self.admin.clone());
        let outbox = with_outbox.then(|| Arc::new(Outbox::default()));
        Self::start(
            pools,
            self.machine_keys.clone(),
            outbox,
            self.secrets.clone(),
        )
        .await
    }

    /// Registers a first-party client that serves `KR`.
    async fn client(&self, realm: &str, scopes: &[&str], exchange_auds: &[&str]) -> App {
        self.client_in(realm, scopes, exchange_auds, "KR").await
    }

    async fn client_in(
        &self,
        realm: &str,
        scopes: &[&str],
        exchange_auds: &[&str],
        region: &str,
    ) -> App {
        let id = format!("c-{}", Uuid::now_v7().simple());
        let app = App {
            audience: format!("api:{id}"),
            id,
        };
        let owned = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        sqlx::query(
            "INSERT INTO clients (client_id, realm_id, tier, audience, redirect_uris, \
                 allowed_scopes, allowed_exchange_auds, region_policy_json, auth_methods, \
                 access_ttl_sec, config_sha256) \
             VALUES ($1, $2, 'first_party', $3, $4, $5, $6, $7, '{passkey}', 300, \
                     repeat('0', 64))",
        )
        .bind(&app.id)
        .bind(realm)
        .bind(&app.audience)
        .bind(vec![REDIRECT_URI.to_owned()])
        .bind(owned(scopes))
        .bind(owned(exchange_auds))
        .bind(json!({"supported_regions": [region], "cross_region_access": "deny"}))
        .execute(&self.admin)
        .await
        .unwrap();
        app
    }

    async fn set_backchannel_uri(&self, app: &App) -> String {
        let uri = format!("https://{}.example.com/backchannel-logout", app.id);
        sqlx::query("UPDATE clients SET backchannel_logout_uri = $2 WHERE client_id = $1")
            .bind(&app.id)
            .bind(&uri)
            .execute(&self.admin)
            .await
            .unwrap();
        uri
    }

    async fn subject(&self, realm: &str) -> Uuid {
        let sub = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country, locale) \
             VALUES ($1, $2, 'active', 'KR', 'KR', 'ko-KR')",
        )
        .bind(sub)
        .bind(realm)
        .execute(&self.admin)
        .await
        .unwrap();
        sub
    }

    async fn suspend(&self, sub: Uuid) {
        sqlx::query("UPDATE subjects SET status = 'suspended' WHERE sub = $1")
            .bind(sub)
            .execute(&self.admin)
            .await
            .unwrap();
    }

    /// Registers a machine identity owned by `owner`, valid for a day.
    async fn machine(
        &self,
        realm: &str,
        kind: &str,
        owner: Uuid,
        scopes: &[&str],
        audiences: &[&str],
    ) -> Machine {
        let machine = Machine {
            id: Uuid::now_v7(),
            key: SigningKey::generate(SigningAlgorithm::EdDsa).unwrap(),
        };
        let texts = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        sqlx::query(
            "INSERT INTO nhi_principals (nhi_id, realm_id, kind, name, owner_sub, \
                 allowed_scopes, allowed_audiences, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, now() + interval '1 day')",
        )
        .bind(machine.id)
        .bind(realm)
        .bind(kind)
        .bind(format!("m-{}", machine.id.simple()))
        .bind(owner)
        .bind(texts(scopes))
        .bind(texts(audiences))
        .execute(&self.admin)
        .await
        .unwrap();
        self.machine_keys.0.lock().unwrap().insert(
            (realm.to_owned(), machine.id),
            machine.key.verifying_key().clone(),
        );
        machine
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, Option<String>, Value) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let location = response
            .headers()
            .get(header::LOCATION)
            .map(|value| value.to_str().unwrap().to_owned());
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (
            status,
            location,
            serde_json::from_slice(&body).unwrap_or(Value::Null),
        )
    }

    async fn token(&self, realm: &str, form: &[(&str, &str)]) -> (StatusCode, Value) {
        let (status, _, body) = self
            .send(post(&format!("/realms/{realm}/oauth2/token"), form))
            .await;
        (status, body)
    }

    /// `GET /authorize` as `session`: the status and the `code` of the redirect, if any.
    async fn authorize(
        &self,
        realm: &str,
        app: &App,
        session: AuthenticatedSession,
        scope: &str,
    ) -> (StatusCode, Option<String>) {
        let challenge = pkce_s256_challenge(VERIFIER);
        let query = urlencode(&[
            ("response_type", "code"),
            ("client_id", &app.id),
            ("redirect_uri", REDIRECT_URI),
            ("scope", scope),
            ("state", "st-1"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        let mut request = Request::get(format!("/realms/{realm}/oauth2/authorize?{query}"))
            .body(Body::empty())
            .unwrap();
        request.extensions_mut().insert(session);
        let (status, location, _) = self.send(request).await;
        let code = location.and_then(|location| {
            let (_, query) = location.split_once('?')?;
            query
                .split('&')
                .find_map(|pair| pair.strip_prefix("code="))
                .map(str::to_owned)
        });
        (status, code)
    }

    /// The full code flow for `sub` on its first session version; the token response.
    async fn sign_in(&self, realm: &str, app: &App, sub: Uuid, scope: &str) -> Value {
        let (status, code) = self
            .authorize(realm, app, session(realm, sub, 1), scope)
            .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let form = [
            ("grant_type", "authorization_code"),
            ("client_id", app.id.as_str()),
            ("code", &code.expect("an authorization code")),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", VERIFIER),
        ];
        let (status, tokens) = self.token(realm, &form).await;
        assert_eq!(status, StatusCode::OK, "{tokens}");
        tokens
    }

    /// A fresh client assertion of `machine` for `realm`'s token endpoint.
    fn assertion(machine: &Machine, realm: &str) -> String {
        Self::assertion_for(machine, realm, 60, &Uuid::now_v7().to_string())
    }

    /// [`Self::assertion`] with its `jti`, expiring `lifetime` seconds from now.
    fn assertion_for(machine: &Machine, realm: &str, lifetime: i64, jti: &str) -> String {
        let now = OffsetDateTime::now_utc();
        machine
            .key
            .sign(&json!({
                "iss": machine.id,
                "sub": machine.id,
                "aud": format!("{BASE_URL}/realms/{realm}/oauth2/token"),
                "iat": now.unix_timestamp(),
                "exp": (now + Duration::seconds(lifetime)).unix_timestamp(),
                "jti": jti,
            }))
            .unwrap()
    }

    async fn client_credentials(
        &self,
        realm: &str,
        assertion: &str,
        audience: &str,
        scope: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut form = vec![
            ("grant_type", "client_credentials"),
            ("client_assertion_type", JWT_BEARER),
            ("client_assertion", assertion),
            ("audience", audience),
        ];
        form.extend(scope.map(|scope| ("scope", scope)));
        self.token(realm, &form).await
    }

    /// A machine token for `audience` with everything the identity is allowed.
    async fn machine_token(&self, realm: &str, machine: &Machine, audience: &str) -> String {
        let assertion = Self::assertion(machine, realm);
        let (status, tokens) = self
            .client_credentials(realm, &assertion, audience, None)
            .await;
        assert_eq!(status, StatusCode::OK, "{tokens}");
        text(&tokens, "access_token").to_owned()
    }

    /// RFC 8693 exchange of `subject_token` by `client` for `audience`.
    async fn exchange(
        &self,
        realm: &str,
        client: &App,
        subject_token: &str,
        actor_token: Option<&str>,
        audience: &str,
        scope: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut form = vec![
            ("grant_type", EXCHANGE),
            ("client_id", client.id.as_str()),
            ("subject_token", subject_token),
            ("subject_token_type", ACCESS_TOKEN),
            ("audience", audience),
        ];
        if let Some(actor_token) = actor_token {
            form.push(("actor_token", actor_token));
            form.push(("actor_token_type", ACCESS_TOKEN));
        }
        form.extend(scope.map(|scope| ("scope", scope)));
        self.token(realm, &form).await
    }

    /// What a resource server with `audience` sees: the claims iff the token is live.
    async fn online(
        &self,
        realm: &str,
        audience: &str,
        token: &str,
    ) -> Result<AccessClaims, ErrorCode> {
        self.state
            .verify_access_token_online(realm, audience, token, OffsetDateTime::now_utc())
            .await
            .map_err(|error| error.code)
    }

    /// `POST /introspect` as the resource server of `audience`.
    async fn introspect(&self, realm: &str, audience: &str, token: &str) -> Value {
        let mut request = post(
            &format!("/realms/{realm}/oauth2/introspect"),
            &[("token", token)],
        );
        request.extensions_mut().insert(IntrospectCaller {
            realm: RealmId::new(realm).unwrap(),
            kind: IntrospectCallerKind::ResourceServer {
                audience: Audience::new(audience).unwrap(),
            },
        });
        let (status, _, body) = self.send(request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn logout(
        &self,
        realm: &str,
        session: Option<AuthenticatedSession>,
        forced: Option<ForcedLogout>,
    ) -> (StatusCode, Value) {
        let mut request = post(&format!("/realms/{realm}/oauth2/logout"), &[]);
        if let Some(session) = session {
            request.extensions_mut().insert(session);
        }
        if let Some(forced) = forced {
            request.extensions_mut().insert(forced);
        }
        let (status, _, body) = self.send(request).await;
        (status, body)
    }

    /// `POST /impersonation/{action}` in `realm` as `operator`.
    async fn impersonation(
        &self,
        realm: &str,
        action: &str,
        operator: Option<ImpersonationCaller>,
        form: &[(&str, &str)],
    ) -> (StatusCode, Value) {
        let mut request = post(&format!("/realms/{realm}/impersonation/{action}"), form);
        if let Some(operator) = operator {
            request.extensions_mut().insert(operator);
        }
        let (status, _, body) = self.send(request).await;
        (status, body)
    }

    async fn session_version(&self, sub: Uuid) -> i64 {
        sqlx::query_scalar("SELECT session_version FROM subjects WHERE sub = $1")
            .bind(sub)
            .fetch_one(&self.admin)
            .await
            .unwrap()
    }

    /// `(realm, outcome, actor_sub, metadata)` of the audit events of one type about `sub`.
    async fn audit(
        &self,
        sub: Uuid,
        event_type: &str,
    ) -> Vec<(String, String, Option<String>, Value)> {
        sqlx::query_as(
            "SELECT realm_id, outcome, actor_sub, metadata FROM audit_events \
             WHERE subject_sub = $1 AND event_type = $2 ORDER BY event_id",
        )
        .bind(sub)
        .bind(event_type)
        .fetch_all(&self.admin)
        .await
        .unwrap()
    }

    /// [`Self::audit`], once at least `count` such events exist (delivery runs off the
    /// request).
    async fn audit_eventually(
        &self,
        sub: Uuid,
        event_type: &str,
        count: usize,
    ) -> Vec<(String, String, Option<String>, Value)> {
        for _ in 0..400 {
            let events = self.audit(sub, event_type).await;
            if events.len() >= count {
                return events;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        panic!("fewer than {count} `{event_type}` events about {sub}");
    }

    /// How many audit rows contain `secret` anywhere.
    async fn audit_rows_containing(&self, secret: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM audit_events \
             WHERE position($1 in metadata::text) > 0 OR position($1 in coalesce(actor_sub, '')) > 0",
        )
        .bind(secret)
        .fetch_one(&self.admin)
        .await
        .unwrap()
    }
}

fn session(realm: &str, sub: Uuid, session_version: i64) -> AuthenticatedSession {
    AuthenticatedSession {
        realm: RealmId::new(realm).unwrap(),
        sub,
        session_version,
        auth_time: OffsetDateTime::now_utc() - Duration::seconds(5),
        acr: Some("urn:rustsso:acr:passkey".to_owned()),
        ip_country: None,
    }
}

/// An operator of the admin realm who authenticated just now, in person, with a passkey,
/// and holds `permissions`.
fn operator(sub: Uuid, permissions: &[&str]) -> ImpersonationCaller {
    ImpersonationCaller {
        realm: RealmId::new(ADMIN).unwrap(),
        sub,
        session_version: 1,
        auth_time: OffsetDateTime::now_utc() - Duration::seconds(5),
        amr: vec!["hwk".to_owned(), "uv".to_owned()],
        act: None,
        imp_ro: false,
        permissions: permissions
            .iter()
            .map(|permission| Permission::new(*permission).unwrap())
            .collect::<BTreeSet<_>>(),
    }
}

fn post(path: &str, form: &[(&str, &str)]) -> Request<Body> {
    Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(urlencode(form)))
        .unwrap()
}

fn urlencode(params: &[(&str, &str)]) -> String {
    let encode = |value: &str| {
        value
            .bytes()
            .map(|byte| match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    char::from(byte).to_string()
                }
                _ => format!("%{byte:02X}"),
            })
            .collect::<String>()
    };
    params
        .iter()
        .map(|(name, value)| format!("{name}={}", encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field]
        .as_str()
        .unwrap_or_else(|| panic!("no `{field}` in {value}"))
}

/// The JOSE header of a JWT.
fn header(token: &str) -> Value {
    let header = token.split('.').next().expect("a JWT");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap()
}

/// The claims of a JWT, unverified.
fn claims(token: &str) -> Value {
    let payload = token.split('.').nth(1).expect("a JWT");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

fn assert_refused(answer: &(StatusCode, Value), status: StatusCode, error: &str) {
    assert_eq!(answer.0, status, "{}", answer.1);
    assert_eq!(answer.1["error"], error, "{}", answer.1);
    assert!(answer.1.get("access_token").is_none(), "{}", answer.1);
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

// ---------------------------------------------------------------------------------------
// RFC 8693 token exchange
// ---------------------------------------------------------------------------------------

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_14_exchange_issues_a_narrower_token_for_an_allowed_audience() {
    let h = Harness::new().await;
    let scopes = ["openid", "orders:read", "orders:write"];
    let settlement = h.client(ECOSYSTEM, &scopes, &[]).await;
    let superapp = h.client(ECOSYSTEM, &scopes, &[&settlement.audience]).await;
    let sub = h.subject(ECOSYSTEM).await;
    let tokens = h
        .sign_in(ECOSYSTEM, &superapp, sub, "openid orders:read orders:write")
        .await;
    let subject_token = text(&tokens, "access_token");

    let (status, exchanged) = h
        .exchange(
            ECOSYSTEM,
            &superapp,
            subject_token,
            None,
            &settlement.audience,
            Some("orders:read"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{exchanged}");
    assert_eq!(exchanged["issued_token_type"], ACCESS_TOKEN);
    assert_eq!(exchanged["token_type"], "Bearer");
    assert_eq!(exchanged["scope"], "orders:read");
    // No refresh token and no ID token come out of an exchange.
    assert!(exchanged.get("refresh_token").is_none(), "{exchanged}");
    assert!(exchanged.get("id_token").is_none(), "{exchanged}");

    let token = text(&exchanged, "access_token");
    let issued = h
        .online(ECOSYSTEM, &settlement.audience, token)
        .await
        .unwrap();
    let original = h
        .online(ECOSYSTEM, &superapp.audience, subject_token)
        .await
        .unwrap();
    assert_eq!(issued.sub, sub);
    assert_eq!(issued.aud, settlement.audience);
    assert_eq!(issued.client_id, superapp.id);
    assert_eq!(issued.scope, "orders:read");
    assert_eq!(issued.gty, GrantKind::TokenExchange);
    assert_eq!(issued.token_use, TokenUse::Access);
    assert_eq!((issued.sv, issued.fid), (original.sv, original.fid));
    assert!(issued.act.is_none() && !issued.imp_ro);
    // Never outlives the token it was exchanged from.
    assert!(issued.exp <= original.exp);
    assert_eq!(exchanged["expires_in"], issued.exp - issued.iat);
    // It is for the target only (`SEC-08`).
    assert_eq!(
        h.online(ECOSYSTEM, &superapp.audience, token).await.err(),
        Some(ErrorCode::InvalidToken)
    );
    let seen = h.introspect(ECOSYSTEM, &settlement.audience, token).await;
    assert_eq!(seen["active"], true);
    assert_eq!(seen["scope"], "orders:read");

    let events = h.audit(sub, "exchange.issued").await;
    assert_eq!(events.len(), 1);
    let (realm, outcome, actor, metadata) = &events[0];
    assert_eq!((realm.as_str(), outcome.as_str()), (ECOSYSTEM, "allow"));
    assert_eq!(*actor, None);
    assert_eq!(metadata["audience"], settlement.audience);
    assert_eq!(metadata["scopes"], json!(["orders:read"]));
    for secret in [subject_token, token] {
        assert_eq!(h.audit_rows_containing(secret).await, 0);
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_14_exchange_refuses_wider_scope_and_targets_off_the_list() {
    let h = Harness::new().await;
    let scopes = ["openid", "orders:read", "orders:write"];
    let settlement = h.client(ECOSYSTEM, &scopes, &[]).await;
    let shipping = h.client(ECOSYSTEM, &scopes, &[]).await;
    // Even listed, a client of the other realm is not a target.
    let admin_console = h.client(ADMIN, &scopes, &[]).await;
    let superapp = h
        .client(
            ECOSYSTEM,
            &scopes,
            &[&settlement.audience, &admin_console.audience, "api:*"],
        )
        .await;
    let sub = h.subject(ECOSYSTEM).await;
    let tokens = h
        .sign_in(ECOSYSTEM, &superapp, sub, "openid orders:read")
        .await;
    let subject_token = text(&tokens, "access_token");

    // More than the subject token holds: refused, never trimmed to what would be allowed.
    for scope in [
        "orders:write",
        "orders:read orders:write",
        "orders:read admin:all",
    ] {
        let answer = h
            .exchange(
                ECOSYSTEM,
                &superapp,
                subject_token,
                None,
                &settlement.audience,
                Some(scope),
            )
            .await;
        assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_scope");
    }
    for audience in [
        shipping.audience.as_str(),
        admin_console.audience.as_str(),
        "api:nobody",
        "api:*",
    ] {
        let answer = h
            .exchange(ECOSYSTEM, &superapp, subject_token, None, audience, None)
            .await;
        assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_target");
    }
    assert_eq!(h.audit(sub, "exchange.issued").await.len(), 0);
    let denied = h.audit(sub, "exchange.denied").await;
    let reasons: BTreeSet<&str> = denied
        .iter()
        .map(|(_, outcome, _, metadata)| {
            assert_eq!(outcome, "deny");
            metadata["reason"].as_str().unwrap()
        })
        .collect();
    assert_eq!(
        reasons,
        BTreeSet::from(["scope_exceeded", "audience_not_allowed"])
    );
    // What was allowed still is.
    let answer = h
        .exchange(
            ECOSYSTEM,
            &superapp,
            subject_token,
            None,
            &settlement.audience,
            Some("orders:read"),
        )
        .await;
    assert_eq!(answer.0, StatusCode::OK, "{}", answer.1);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_14_exchange_accepts_only_this_realms_token_for_this_client() {
    let h = Harness::new().await;
    let scopes = ["openid", "orders:read"];
    let settlement = h.client(ECOSYSTEM, &scopes, &[]).await;
    let superapp = h.client(ECOSYSTEM, &scopes, &[&settlement.audience]).await;
    let other = h.client(ECOSYSTEM, &scopes, &[&settlement.audience]).await;
    let admin_target = h.client(ADMIN, &scopes, &[]).await;
    let admin_app = h.client(ADMIN, &scopes, &[&admin_target.audience]).await;
    let (user, employee) = (h.subject(ECOSYSTEM).await, h.subject(ADMIN).await);
    let tokens = h
        .sign_in(ECOSYSTEM, &superapp, user, "openid orders:read")
        .await;
    let admin_tokens = h
        .sign_in(ADMIN, &admin_app, employee, "openid orders:read")
        .await;

    let refused = |answer: (StatusCode, Value)| {
        assert_eq!(answer.0, StatusCode::BAD_REQUEST, "{}", answer.1);
        assert!(answer.1.get("access_token").is_none(), "{}", answer.1);
    };
    let target = settlement.audience.as_str();
    // A token of the other realm, at either realm's endpoint and with either client.
    let admin_token = text(&admin_tokens, "access_token");
    refused(
        h.exchange(ECOSYSTEM, &superapp, admin_token, None, target, None)
            .await,
    );
    let user_token = text(&tokens, "access_token");
    let admin_aud = admin_target.audience.as_str();
    refused(
        h.exchange(ADMIN, &admin_app, user_token, None, admin_aud, None)
            .await,
    );
    refused(
        h.exchange(ADMIN, &admin_app, admin_token, None, target, None)
            .await,
    );
    // A token issued for another client's API.
    refused(
        h.exchange(ECOSYSTEM, &other, user_token, None, target, None)
            .await,
    );
    // An ID token, a refresh token, garbage.
    for not_an_access_token in [
        text(&tokens, "id_token"),
        text(&tokens, "refresh_token"),
        "garbage",
    ] {
        refused(
            h.exchange(
                ECOSYSTEM,
                &superapp,
                not_an_access_token,
                None,
                target,
                None,
            )
            .await,
        );
    }
    // Unknown clients are not clients; other token types are not offered.
    let stranger = App {
        id: "c-unknown".to_owned(),
        audience: superapp.audience.clone(),
    };
    let answer = h
        .exchange(ECOSYSTEM, &stranger, user_token, None, target, None)
        .await;
    assert_refused(&answer, StatusCode::UNAUTHORIZED, "invalid_client");
    let base = [
        ("grant_type", EXCHANGE),
        ("client_id", superapp.id.as_str()),
        ("subject_token", user_token),
        ("audience", target),
    ];
    let id_token_type = "urn:ietf:params:oauth:token-type:id_token";
    for extra in [
        &[("subject_token_type", id_token_type)][..],
        &[][..],
        &[
            ("subject_token_type", ACCESS_TOKEN),
            ("requested_token_type", id_token_type),
        ],
        &[
            ("subject_token_type", ACCESS_TOKEN),
            ("actor_token", user_token),
        ],
        &[
            ("subject_token_type", ACCESS_TOKEN),
            ("actor_token_type", ACCESS_TOKEN),
        ],
    ] {
        let form = [&base[..], extra].concat();
        let answer = h.token(ECOSYSTEM, &form).await;
        assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(h.audit(user, "exchange.issued").await.len(), 0);
    assert_eq!(h.audit(employee, "exchange.issued").await.len(), 0);
}

/// Three APIs in a row, each allowed to exchange for the next, and an agent per hop.
struct Chain {
    h: Harness,
    apps: Vec<App>,
    agents: Vec<Machine>,
    sub: Uuid,
    /// The user's own token, issued to `apps[0]`.
    user_token: String,
}

impl Chain {
    async fn new(scopes: &[&str]) -> Self {
        let h = Harness::new().await;
        let mut apps: Vec<App> = Vec::new();
        // Built back to front, so that each client can list the next one's audience.
        for _ in 0..5 {
            let next: Vec<&str> = apps
                .last()
                .map(|app| app.audience.as_str())
                .into_iter()
                .collect();
            let app = h.client(ECOSYSTEM, scopes, &next).await;
            apps.push(app);
        }
        apps.reverse();
        let (sub, owner) = (h.subject(ECOSYSTEM).await, h.subject(ECOSYSTEM).await);
        let audiences: Vec<&str> = apps.iter().map(|app| app.audience.as_str()).collect();
        let mut agents = Vec::new();
        for _ in 0..4 {
            agents.push(
                h.machine(ECOSYSTEM, "ai_agent", owner, scopes, &audiences)
                    .await,
            );
        }
        let tokens = h.sign_in(ECOSYSTEM, &apps[0], sub, &scopes.join(" ")).await;
        let user_token = text(&tokens, "access_token").to_owned();
        Self {
            h,
            apps,
            agents,
            sub,
            user_token,
        }
    }

    /// `apps[hop]` exchanges `subject_token` for `apps[hop + 1]`, with `agent` acting.
    async fn hop(
        &self,
        hop: usize,
        subject_token: &str,
        agent: Option<usize>,
        scope: Option<&str>,
    ) -> (StatusCode, Value) {
        let target = &self.apps[hop + 1].audience;
        let actor_token = match agent {
            Some(agent) => Some(
                self.h
                    .machine_token(ECOSYSTEM, &self.agents[agent], target)
                    .await,
            ),
            None => None,
        };
        self.h
            .exchange(
                ECOSYSTEM,
                &self.apps[hop],
                subject_token,
                actor_token.as_deref(),
                target,
                scope,
            )
            .await
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_19_act_chain_records_each_actor_and_stops_at_three() {
    let chain = Chain::new(&["orders:read"]).await;
    let mut token = chain.user_token.clone();
    for hop in 0..3 {
        let (status, exchanged) = chain.hop(hop, &token, Some(hop), None).await;
        assert_eq!(status, StatusCode::OK, "hop {hop}: {exchanged}");
        token = text(&exchanged, "access_token").to_owned();
        let issued = chain
            .h
            .online(ECOSYSTEM, &chain.apps[hop + 1].audience, &token)
            .await
            .unwrap();
        // Current actor outermost, every earlier one kept beneath it.
        let actors: Vec<Uuid> = issued
            .act
            .as_ref()
            .unwrap()
            .actors(8)
            .unwrap()
            .iter()
            .map(|actor| {
                assert_eq!(
                    (actor.kind, actor.realm.as_str()),
                    (ActKind::AiAgent, ECOSYSTEM)
                );
                actor.sub
            })
            .collect();
        let expected: Vec<Uuid> = (0..=hop).rev().map(|n| chain.agents[n].id).collect();
        assert_eq!(actors, expected);
        assert_eq!(issued.sub, chain.sub);
        let seen = chain
            .h
            .introspect(ECOSYSTEM, &chain.apps[hop + 1].audience, &token)
            .await;
        assert_eq!(seen["act"]["sub"], json!(chain.agents[hop].id));
    }
    // A fourth actor would make the chain four deep.
    let answer = chain.hop(3, &token, Some(3), None).await;
    assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_request");

    let events = chain.h.audit(chain.sub, "exchange.issued").await;
    let actors: Vec<Option<String>> = events.iter().map(|event| event.2.clone()).collect();
    let expected: Vec<Option<String>> = chain.agents[..3]
        .iter()
        .map(|agent| Some(agent.id.to_string()))
        .collect();
    assert_eq!(actors, expected);
    assert_eq!(events[2].3["act"].as_array().unwrap().len(), 3);
    let denied = chain.h.audit(chain.sub, "exchange.denied").await;
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].3["reason"], "act_depth_exceeded");
    assert_eq!(denied[0].2, Some(chain.agents[3].id.to_string()));
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_19_act_chain_refuses_cycles_and_anonymous_delegates() {
    let chain = Chain::new(&["orders:read"]).await;
    let (status, first) = chain.hop(0, &chain.user_token, Some(0), None).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let delegated = text(&first, "access_token");

    // The agent that is already acting cannot be put in front of itself.
    let answer = chain.hop(1, delegated, Some(0), None).await;
    assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    // Whoever exchanges a delegated token has to say who it is.
    let answer = chain.hop(1, delegated, None, None).await;
    assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    let (status, second) = chain.hop(1, delegated, Some(1), None).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    // Nor can an earlier actor come back further down the chain.
    let answer = chain
        .hop(2, text(&second, "access_token"), Some(0), None)
        .await;
    assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_request");

    let reasons: Vec<String> = chain
        .h
        .audit(chain.sub, "exchange.denied")
        .await
        .iter()
        .map(|event| event.3["reason"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        reasons,
        [
            "act_chain_invalid",
            "actor_token_required",
            "act_chain_invalid"
        ]
    );

    // An actor token must be a machine token of this realm for the target API: a user's
    // token, a machine token for another API, or one of the other realm is not.
    let target = &chain.apps[1].audience;
    let elsewhere = chain
        .h
        .machine_token(ECOSYSTEM, &chain.agents[0], &chain.apps[2].audience)
        .await;
    for actor_token in [
        chain.user_token.as_str(),
        delegated,
        elsewhere.as_str(),
        "garbage",
    ] {
        let answer = chain
            .h
            .exchange(
                ECOSYSTEM,
                &chain.apps[0],
                &chain.user_token,
                Some(actor_token),
                target,
                None,
            )
            .await;
        assert_eq!(answer.0, StatusCode::BAD_REQUEST, "{}", answer.1);
        assert!(answer.1.get("access_token").is_none());
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_10_delegated_tokens_never_carry_sensitive_scopes() {
    let scopes = [
        "orders:read",
        "payout:execute",
        "admin:users",
        "role:grant",
        "delete:account",
        "passkey:register",
    ];
    let chain = Chain::new(&scopes).await;
    for sensitive in &scopes[1..] {
        for scope in [(*sensitive).to_owned(), format!("orders:read {sensitive}")] {
            let answer = chain.hop(0, &chain.user_token, Some(0), Some(&scope)).await;
            assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_scope");
        }
    }
    // Asking for nothing in particular gives a delegate what is left: the harmless part.
    let (status, exchanged) = chain.hop(0, &chain.user_token, Some(0), None).await;
    assert_eq!(status, StatusCode::OK, "{exchanged}");
    assert_eq!(exchanged["scope"], "orders:read");
    let delegated = text(&exchanged, "access_token");
    // And a later hop cannot bring them back.
    let answer = chain
        .hop(1, delegated, Some(1), Some("payout:execute"))
        .await;
    assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_scope");

    let denied = chain.h.audit(chain.sub, "exchange.denied").await;
    assert_eq!(denied.len(), 11);
    for (_, outcome, actor, metadata) in &denied[..10] {
        assert_eq!(outcome, "deny");
        assert_eq!(*actor, Some(chain.agents[0].id.to_string()));
        assert_eq!(metadata["reason"], "sensitive_scope_under_delegation");
    }
    // An agent's own scope caps what it can be delegated.
    let owner = chain.h.subject(ECOSYSTEM).await;
    let target = &chain.apps[1].audience;
    let narrow = chain
        .h
        .machine(ECOSYSTEM, "m2m_client", owner, &["ledger:read"], &[target])
        .await;
    let actor_token = chain.h.machine_token(ECOSYSTEM, &narrow, target).await;
    let answer = chain
        .h
        .exchange(
            ECOSYSTEM,
            &chain.apps[0],
            &chain.user_token,
            Some(&actor_token),
            target,
            Some("orders:read"),
        )
        .await;
    assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_scope");
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_15_exchanged_tokens_end_with_the_session_and_the_actor() {
    let chain = Chain::new(&["orders:read"]).await;
    let h = &chain.h;
    let target = chain.apps[1].audience.as_str();
    let (_, plain) = chain.hop(0, &chain.user_token, None, None).await;
    let (_, delegated) = chain.hop(0, &chain.user_token, Some(0), None).await;
    let (plain, delegated) = (
        text(&plain, "access_token"),
        text(&delegated, "access_token"),
    );
    assert!(h.online(ECOSYSTEM, target, plain).await.is_ok());
    assert!(h.online(ECOSYSTEM, target, delegated).await.is_ok());

    // Revoking the agent ends what it was delegated, and nothing else.
    sqlx::query("UPDATE nhi_principals SET revoked_at = now() WHERE nhi_id = $1")
        .bind(chain.agents[0].id)
        .execute(&h.admin)
        .await
        .unwrap();
    assert_eq!(
        h.online(ECOSYSTEM, target, delegated).await.err(),
        Some(ErrorCode::InvalidToken)
    );
    assert_eq!(
        h.introspect(ECOSYSTEM, target, delegated).await,
        json!({"active": false})
    );
    assert!(h.online(ECOSYSTEM, target, plain).await.is_ok());

    // Logout ends the session, every token exchanged from it, and further exchanges.
    let (status, _) = h
        .logout(ECOSYSTEM, Some(session(ECOSYSTEM, chain.sub, 1)), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        h.online(ECOSYSTEM, target, plain).await.err(),
        Some(ErrorCode::InvalidToken)
    );
    assert_eq!(
        h.introspect(ECOSYSTEM, target, plain).await,
        json!({"active": false})
    );
    let answer = chain.hop(0, &chain.user_token, None, None).await;
    assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    let answer = chain.hop(1, plain, None, None).await;
    assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(h.audit(chain.sub, "exchange.issued").await.len(), 2);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn exchange_follows_subject_status_revocation_and_region_policy() {
    let h = Harness::new().await;
    let scopes = ["orders:read"];
    let settlement = h.client(ECOSYSTEM, &scopes, &[]).await;
    let us_only = h.client_in(ECOSYSTEM, &scopes, &[], "US").await;
    let superapp = h
        .client(
            ECOSYSTEM,
            &scopes,
            &[&settlement.audience, &us_only.audience],
        )
        .await;
    let (revoker, suspended) = (h.subject(ECOSYSTEM).await, h.subject(ECOSYSTEM).await);

    // A `KR` subject does not get into a `US`-only app by way of an exchange.
    let tokens = h
        .sign_in(ECOSYSTEM, &superapp, revoker, "orders:read")
        .await;
    let token = text(&tokens, "access_token");
    let answer = h
        .exchange(ECOSYSTEM, &superapp, token, None, &us_only.audience, None)
        .await;
    assert_refused(&answer, StatusCode::BAD_REQUEST, "access_denied");
    assert_eq!(
        h.audit(revoker, "exchange.denied").await[0].3["reason"],
        "region_policy"
    );

    // Revoking the session's refresh token family ends its exchanged tokens too.
    let (_, exchanged) = h
        .exchange(
            ECOSYSTEM,
            &superapp,
            token,
            None,
            &settlement.audience,
            None,
        )
        .await;
    let exchanged = text(&exchanged, "access_token");
    assert!(
        h.online(ECOSYSTEM, &settlement.audience, exchanged)
            .await
            .is_ok()
    );
    let revoke = post(
        &format!("/realms/{ECOSYSTEM}/oauth2/revoke"),
        &[
            ("token", text(&tokens, "refresh_token")),
            ("client_id", &superapp.id),
        ],
    );
    assert_eq!(h.send(revoke).await.0, StatusCode::OK);
    assert_eq!(
        h.online(ECOSYSTEM, &settlement.audience, exchanged)
            .await
            .err(),
        Some(ErrorCode::InvalidToken)
    );
    let answer = h
        .exchange(
            ECOSYSTEM,
            &superapp,
            token,
            None,
            &settlement.audience,
            None,
        )
        .await;
    assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_request");

    // A suspended subject's token is not exchangeable.
    let tokens = h
        .sign_in(ECOSYSTEM, &superapp, suspended, "orders:read")
        .await;
    h.suspend(suspended).await;
    let answer = h
        .exchange(
            ECOSYSTEM,
            &superapp,
            text(&tokens, "access_token"),
            None,
            &settlement.audience,
            None,
        )
        .await;
    assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(h.audit(suspended, "exchange.issued").await.len(), 0);
}

// ---------------------------------------------------------------------------------------
// Single logout and Back-Channel Logout
// ---------------------------------------------------------------------------------------

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_11_logout_ends_every_session_and_token_at_once() {
    let h = Harness::new().await;
    let scopes = ["openid", "orders:read"];
    let (shop, forum) = (
        h.client(ECOSYSTEM, &scopes, &[]).await,
        h.client(ECOSYSTEM, &scopes, &[]).await,
    );
    let (sub, bystander) = (h.subject(ECOSYSTEM).await, h.subject(ECOSYSTEM).await);
    let shop_tokens = h.sign_in(ECOSYSTEM, &shop, sub, "openid orders:read").await;
    let forum_tokens = h.sign_in(ECOSYSTEM, &forum, sub, "openid").await;
    let other_tokens = h.sign_in(ECOSYSTEM, &shop, bystander, "openid").await;
    let before = [(&shop, &shop_tokens), (&forum, &forum_tokens)];
    for (app, tokens) in before {
        assert!(
            h.online(ECOSYSTEM, &app.audience, text(tokens, "access_token"))
                .await
                .is_ok()
        );
    }

    let (status, answer) = h
        .logout(ECOSYSTEM, Some(session(ECOSYSTEM, sub, 1)), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["sessions_revoked"], 2);

    // One transaction: the version moved on by exactly one, every family is revoked.
    assert_eq!(h.session_version(sub).await, 2);
    let families: Vec<(bool, Option<String>)> =
        sqlx::query_as("SELECT revoked, revoke_reason FROM refresh_token_families WHERE sub = $1")
            .bind(sub)
            .fetch_all(&h.admin)
            .await
            .unwrap();
    assert_eq!(families, vec![(true, Some("logout".to_owned())); 2]);

    for (app, tokens) in before {
        let access_token = text(tokens, "access_token");
        // The access token still verifies offline; online and introspection refuse it.
        let now = OffsetDateTime::now_utc();
        assert!(
            h.state
                .verify_access_token(ECOSYSTEM, &app.audience, access_token, now)
                .is_ok()
        );
        assert_eq!(
            h.online(ECOSYSTEM, &app.audience, access_token).await.err(),
            Some(ErrorCode::InvalidToken)
        );
        assert_eq!(
            h.introspect(ECOSYSTEM, &app.audience, access_token).await,
            json!({"active": false})
        );
        let refresh = [
            ("grant_type", "refresh_token"),
            ("client_id", app.id.as_str()),
            ("refresh_token", text(tokens, "refresh_token")),
        ];
        assert_refused(
            &h.token(ECOSYSTEM, &refresh).await,
            StatusCode::BAD_REQUEST,
            "invalid_grant",
        );
        // The old browser session cannot start a new sign-in either.
        let (status, code) = h
            .authorize(ECOSYSTEM, app, session(ECOSYSTEM, sub, 1), "openid")
            .await;
        assert_eq!((status, code), (StatusCode::SEE_OTHER, None));
    }
    // A session that has ended cannot end the ones that come after it.
    let (status, _) = h
        .logout(ECOSYSTEM, Some(session(ECOSYSTEM, sub, 1)), None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(h.session_version(sub).await, 2);
    // Nobody else was signed out.
    assert_eq!(h.session_version(bystander).await, 1);
    let other = text(&other_tokens, "access_token");
    assert!(h.online(ECOSYSTEM, &shop.audience, other).await.is_ok());

    let events = h.audit(sub, "session.logout").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1, "allow");
    assert_eq!(events[0].3["session_version"], 2);
    assert_eq!(events[0].3["families_revoked"], 2);
    assert_eq!(events[0].3["forced"], false);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_11_logout_tokens_follow_the_back_channel_specification() {
    let h = Harness::new().await;
    let scopes = ["openid", "orders:read"];
    let (shop, forum, silent) = (
        h.client(ECOSYSTEM, &scopes, &[]).await,
        h.client(ECOSYSTEM, &scopes, &[]).await,
        h.client(ECOSYSTEM, &scopes, &[]).await,
    );
    let shop_uri = h.set_backchannel_uri(&shop).await;
    h.set_backchannel_uri(&forum).await;
    // Registered for back-channel logout, but this subject never signed in there.
    let unused = h.client(ECOSYSTEM, &scopes, &[]).await;
    h.set_backchannel_uri(&unused).await;
    let sub = h.subject(ECOSYSTEM).await;
    for app in [&shop, &forum, &silent] {
        h.sign_in(ECOSYSTEM, app, sub, "openid").await;
    }

    let before = OffsetDateTime::now_utc().unix_timestamp();
    let (status, answer) = h
        .logout(ECOSYSTEM, Some(session(ECOSYSTEM, sub, 1)), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["backchannel_logout_queued"], 2);
    let delivered = h
        .audit_eventually(sub, "logout.backchannel.delivered", 2)
        .await;
    let notified: BTreeSet<&str> = delivered
        .iter()
        .map(|event| event.3["client_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        notified,
        BTreeSet::from([shop.id.as_str(), forum.id.as_str()])
    );
    assert!(h.outbox.attempts_for(&silent.id).is_empty());
    assert!(h.outbox.attempts_for(&unused.id).is_empty());

    let attempts = h.outbox.attempts_for(&shop.id);
    assert_eq!(attempts.len(), 1);
    let delivery = &attempts[0];
    assert_eq!(
        (delivery.uri.as_str(), delivery.attempt),
        (shop_uri.as_str(), 1)
    );
    let logout_token = delivery.logout_token.expose();
    // Signed by the realm, for this relying party, and typed as a Logout Token.
    let issuer = format!("{BASE_URL}/realms/{ECOSYSTEM}");
    let header = header(logout_token);
    assert_eq!(
        (&header["typ"], &header["alg"]),
        (&json!("logout+jwt"), &json!("EdDSA"))
    );
    let now = OffsetDateTime::now_utc();
    let checked = h
        .state
        .verify_logout_token(ECOSYSTEM, &shop.id, logout_token, now)
        .unwrap();
    assert_eq!((checked.sub, checked.jti), (sub, delivery.jti));
    // For this relying party only.
    assert!(
        h.state
            .verify_logout_token(ECOSYSTEM, &forum.id, logout_token, now)
            .is_err()
    );
    let verified = claims(logout_token);
    let mut names: Vec<&str> = verified
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    names.sort_unstable();
    // Exactly these claims: in particular no `nonce`.
    assert_eq!(names, ["aud", "events", "exp", "iat", "iss", "jti", "sub"]);
    assert_eq!(verified["iss"], issuer);
    assert_eq!(verified["aud"], shop.id);
    assert_eq!(verified["sub"], json!(sub));
    assert_eq!(verified["jti"], json!(delivery.jti));
    assert_eq!(verified["events"], json!({BACKCHANNEL_LOGOUT_EVENT: {}}));
    assert!(checked.iat >= before && checked.exp > checked.iat);
    assert!(checked.exp - checked.iat <= 120);
    // It is neither an access token nor printable by accident.
    let now = OffsetDateTime::now_utc();
    let typ = Err(CryptoError::InvalidClaim("typ"));
    let as_access = h
        .state
        .verify_access_token(ECOSYSTEM, &shop.id, logout_token, now);
    assert_eq!(as_access.map(|_| ()), typ);
    let as_id = h
        .state
        .verify_id_token(ECOSYSTEM, &shop.id, logout_token, now);
    assert_eq!(as_id.map(|_| ()), typ);
    assert_eq!(
        h.online(ECOSYSTEM, &shop.id, logout_token).await.err(),
        Some(ErrorCode::InvalidToken)
    );
    assert!(!format!("{delivery:?}").contains(logout_token));
    assert!(format!("{delivery:?}").contains("[REDACTED]"));
    assert_eq!(h.audit_rows_containing(logout_token).await, 0);
    // Each relying party gets its own token.
    let other = &h.outbox.attempts_for(&forum.id)[0];
    assert_ne!(other.jti, delivery.jti);
    assert_eq!(claims(other.logout_token.expose())["aud"], forum.id);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_11_logout_delivery_is_retried_and_its_failure_reported() {
    let h = Harness::new().await;
    let scopes = ["openid"];
    let (flaky, dead) = (
        h.client(ECOSYSTEM, &scopes, &[]).await,
        h.client(ECOSYSTEM, &scopes, &[]).await,
    );
    h.set_backchannel_uri(&flaky).await;
    h.set_backchannel_uri(&dead).await;
    h.outbox
        .failures
        .lock()
        .unwrap()
        .extend([(flaky.id.clone(), 2), (dead.id.clone(), u32::MAX)]);
    let sub = h.subject(ECOSYSTEM).await;
    let tokens = h.sign_in(ECOSYSTEM, &dead, sub, "openid").await;
    h.sign_in(ECOSYSTEM, &flaky, sub, "openid").await;

    let (status, _) = h
        .logout(ECOSYSTEM, Some(session(ECOSYSTEM, sub, 1)), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    // Whatever the relying party does, its tokens are refused here from the commit on.
    assert_eq!(
        h.online(ECOSYSTEM, &dead.audience, text(&tokens, "access_token"))
            .await
            .err(),
        Some(ErrorCode::InvalidToken)
    );

    let delivered = h
        .audit_eventually(sub, "logout.backchannel.delivered", 1)
        .await;
    assert_eq!(delivered[0].3["client_id"], flaky.id);
    assert_eq!(delivered[0].3["attempts"], 3);
    let failed = h
        .audit_eventually(sub, "logout.backchannel.failed", 1)
        .await;
    assert_eq!(failed[0].1, "error");
    assert_eq!(failed[0].3["client_id"], dead.id);
    assert_eq!(failed[0].3["attempts"], 4);

    // Every attempt carries the same token, so the relying party can tell a retry.
    let attempts = h.outbox.attempts_for(&flaky.id);
    assert_eq!(
        attempts
            .iter()
            .map(|delivery| delivery.attempt)
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );
    assert!(
        attempts
            .iter()
            .all(|delivery| delivery.logout_token == attempts[0].logout_token)
    );
    assert_eq!(h.outbox.attempts_for(&dead.id).len(), 4);
}

/// A relying party that asked to be told and cannot be: the sessions end all the same, and
/// the logout is answered with an error instead of a 200 that hides the gap.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_11_logout_that_cannot_notify_a_relying_party_says_so() {
    let h = Harness::new().await;
    let (shop, quiet) = (
        h.client(ECOSYSTEM, &["openid"], &[]).await,
        h.client(ECOSYSTEM, &["openid"], &[]).await,
    );
    h.set_backchannel_uri(&shop).await;

    // A transport and a realm without its logout signing key: such a provider is not built.
    let mut keyless = h.secrets[1].keys();
    keyless.logout_signing = None;
    let config = OidcConfig {
        logout_dispatcher: Some(h.outbox.clone()),
        ..OidcConfig::new(BASE_URL)
    };
    let realms = [(RealmId::new(ECOSYSTEM).unwrap(), keyless)];
    assert_eq!(
        OidcState::new(&config, h.pool.clone(), realms).err(),
        Some(InvalidConfig::LogoutSigningKeyMissing {
            realm: ECOSYSTEM.to_owned()
        })
    );

    // `(status, error, reason on record)` of a logout of a subject signed in at `shop`,
    // after which nothing of that session is accepted any more.
    let unnotified = async |instance: &Harness| {
        let sub = instance.subject(ECOSYSTEM).await;
        let tokens = instance.sign_in(ECOSYSTEM, &shop, sub, "openid").await;
        let (status, answer) = instance
            .logout(ECOSYSTEM, Some(session(ECOSYSTEM, sub, 1)), None)
            .await;
        assert_eq!(families(instance, sub).await, (1, 0));
        let access_token = text(&tokens, "access_token");
        assert_eq!(
            instance
                .online(ECOSYSTEM, &shop.audience, access_token)
                .await
                .err(),
            Some(ErrorCode::InvalidToken)
        );
        assert_eq!(instance.audit(sub, "session.logout").await.len(), 1);
        let gaps = instance
            .audit(sub, "logout.backchannel.not_dispatched")
            .await;
        assert_eq!(gaps.len(), 1);
        assert_eq!(
            (gaps[0].1.as_str(), &gaps[0].3["client_id"]),
            ("error", &json!(shop.id))
        );
        assert!(instance.outbox.attempts_for(&shop.id).is_empty());
        (status, answer["error"].clone(), gaps[0].3["reason"].clone())
    };
    let failed = |reason: &str| {
        let status = StatusCode::INTERNAL_SERVER_ERROR;
        (status, json!("server_error"), json!(reason))
    };

    // No transport at all.
    let bare = h.restarted(false).await;
    assert_eq!(unnotified(&bare).await, failed("no_logout_dispatcher"));

    // The ring moved on to a key whose copy was never handed over: the key at hand is no
    // longer the one the realm signs with, so nothing is signed with it.
    let rotated = h.restarted(true).await;
    let next = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
    let kid = next.kid().to_owned();
    {
        let mut ring = rotated.state.key_ring(ECOSYSTEM).unwrap().write().unwrap();
        ring.stage(next).unwrap();
        ring.activate(&kid, OffsetDateTime::now_utc(), Duration::seconds(900))
            .unwrap();
    }
    assert_eq!(unnotified(&rotated).await, failed("no_logout_signing_key"));

    // A logout that leaves nobody uninformed is still a 200, on the same instances.
    for instance in [&bare, &rotated] {
        let sub = instance.subject(ECOSYSTEM).await;
        instance.sign_in(ECOSYSTEM, &quiet, sub, "openid").await;
        let (status, answer) = instance
            .logout(ECOSYSTEM, Some(session(ECOSYSTEM, sub, 1)), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["backchannel_logout_queued"], 0);
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_11_forced_logout_needs_the_hosts_authority() {
    let h = Harness::new().await;
    let app = h.client(ECOSYSTEM, &["openid"], &[]).await;
    let (sub, operator_sub) = (h.subject(ECOSYSTEM).await, h.subject(ADMIN).await);
    let tokens = h.sign_in(ECOSYSTEM, &app, sub, "openid").await;
    let forced = |realm: &str, reason: &str| ForcedLogout {
        realm: RealmId::new(realm).unwrap(),
        sub,
        operator_sub,
        reason: reason.to_owned(),
    };

    // Nobody, somebody of another realm, an order without a reason, or two authorities.
    let (status, _) = h.logout(ECOSYSTEM, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = h
        .logout(ECOSYSTEM, Some(session(ADMIN, sub, 1)), None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = h
        .logout(ECOSYSTEM, None, Some(forced(ADMIN, "fraud")))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for reason in ["", "   ", "line\nbreak"] {
        let (status, _) = h
            .logout(ECOSYSTEM, None, Some(forced(ECOSYSTEM, reason)))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{reason:?}");
    }
    let both = h
        .logout(
            ECOSYSTEM,
            Some(session(ECOSYSTEM, sub, 1)),
            Some(forced(ECOSYSTEM, "fraud")),
        )
        .await;
    assert_eq!(both.0, StatusCode::BAD_REQUEST);
    let (status, _) = h
        .logout("nowhere", Some(session(ECOSYSTEM, sub, 1)), None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A subject id of another realm names nobody here.
    let foreign = ForcedLogout {
        sub: operator_sub,
        ..forced(ECOSYSTEM, "fraud")
    };
    let (status, _) = h.logout(ECOSYSTEM, None, Some(foreign)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(h.session_version(sub).await, 1);
    assert_eq!(h.session_version(operator_sub).await, 1);
    assert!(
        h.online(ECOSYSTEM, &app.audience, text(&tokens, "access_token"))
            .await
            .is_ok()
    );

    let (status, answer) = h
        .logout(
            ECOSYSTEM,
            None,
            Some(forced(ECOSYSTEM, " HELP-9: account takeover ")),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(h.session_version(sub).await, 2);
    assert_eq!(
        h.online(ECOSYSTEM, &app.audience, text(&tokens, "access_token"))
            .await
            .err(),
        Some(ErrorCode::InvalidToken)
    );
    let events = h.audit(sub, "session.logout").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].2, Some(operator_sub.to_string()));
    assert_eq!(events[0].3["forced"], true);
    assert_eq!(events[0].3["reason"], "HELP-9: account takeover");
    // A forced logout works on a subject that is already suspended, too.
    h.suspend(sub).await;
    let (status, _) = h
        .logout(ECOSYSTEM, None, Some(forced(ECOSYSTEM, "again")))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.session_version(sub).await, 3);
}

// ---------------------------------------------------------------------------------------
// Admin impersonation
// ---------------------------------------------------------------------------------------

/// An operator with the start permission, a colleague who approves, an ecosystem subject,
/// and a client of its realm.
struct Desk {
    h: Harness,
    operator_sub: Uuid,
    approver: Uuid,
    target: Uuid,
    app: App,
}

/// A row of `hitl_approval_requests` in the admin realm.
struct Approval {
    realm: &'static str,
    kind: &'static str,
    status: &'static str,
    requested_by: String,
    approvers: Vec<Uuid>,
    expired: bool,
}

impl Desk {
    async fn new() -> Self {
        let h = Harness::new().await;
        let scopes = [
            "openid",
            "orders:read",
            "orders:write",
            "profile:view",
            "payout:read",
        ];
        Self {
            app: h.client(ECOSYSTEM, &scopes, &[]).await,
            operator_sub: h.subject(ADMIN).await,
            approver: h.subject(ADMIN).await,
            target: h.subject(ECOSYSTEM).await,
            h,
        }
    }

    fn operator(&self) -> ImpersonationCaller {
        operator(self.operator_sub, &["impersonation:start"])
    }

    /// The form of a valid start request, minus its approval, with `overrides` replacing
    /// or (empty) removing fields.
    fn form(&self, overrides: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut form: Vec<(String, String)> = [
            ("target_realm", ECOSYSTEM.to_owned()),
            ("target_sub", self.target.to_string()),
            ("client_id", self.app.id.clone()),
            ("ticket", "HELP-4821".to_owned()),
            ("reason", "customer cannot see their order".to_owned()),
            ("ttl", "600".to_owned()),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect();
        for (name, value) in overrides {
            form.retain(|(existing, _)| existing != name);
            if !value.is_empty() {
                form.push(((*name).to_owned(), (*value).to_owned()));
            }
        }
        form
    }

    /// The digest an approval of `form`, started by `operator_sub`, must carry. A form too
    /// malformed to describe a request gets a digest nothing matches.
    fn diff(form: &[(String, String)], operator_sub: Uuid) -> String {
        let get = |name: &str| {
            let field = form.iter().find(|(field, _)| field == name);
            field.map(|(_, value)| value.as_str())
        };
        let incident = get("ticket").and_then(IncidentRef::parse);
        let target_sub = get("target_sub").and_then(|sub| Uuid::parse_str(sub).ok());
        let (Some(incident), Some(target_sub)) = (incident, target_sub) else {
            return "0".repeat(64);
        };
        let scope: Option<BTreeSet<Scope>> = get("scope").map(|scope| {
            let scopes = scope.split(' ').filter_map(|scope| Scope::new(scope).ok());
            scopes.collect()
        });
        ImpersonationIntent {
            operator_realm: ADMIN,
            operator_sub,
            target_realm: get("target_realm").unwrap_or_default(),
            target_sub,
            client_id: get("client_id").unwrap_or_default(),
            incident: &incident,
            ttl_secs: get("ttl").map_or(900, |ttl| ttl.parse().unwrap_or(0)),
            scope: scope.as_ref(),
        }
        .diff_sha256()
    }

    /// What a colleague's approval of a request looks like once granted.
    fn approved(&self) -> Approval {
        Approval {
            realm: ADMIN,
            kind: "impersonate",
            status: "approved",
            requested_by: self.operator_sub.to_string(),
            approvers: vec![self.approver],
            expired: false,
        }
    }

    /// Files `approval` for the request with digest `diff`; its `request_id`.
    async fn file(&self, diff: &str, approval: Approval) -> Uuid {
        let request_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO hitl_approval_requests (request_id, realm_id, action_kind, \
                 requested_by, target_summary, diff_sha256, status, approved_by_subs, \
                 created_at, expires_at) \
             SELECT $1, $2, $3, $4, '{}'::jsonb, $5, $6, $7, t.at, t.at + interval '10 minutes' \
             FROM (SELECT now() - CASE WHEN $8 THEN interval '1 hour' ELSE interval '0' END \
                          AS at) t",
        )
        .bind(request_id)
        .bind(approval.realm)
        .bind(approval.kind)
        .bind(approval.requested_by)
        .bind(diff)
        .bind(approval.status)
        .bind(approval.approvers)
        .bind(approval.expired)
        .execute(&self.h.admin)
        .await
        .unwrap();
        request_id
    }

    async fn approval_status(&self, request_id: Uuid) -> String {
        sqlx::query_scalar("SELECT status FROM hitl_approval_requests WHERE request_id = $1")
            .bind(request_id)
            .fetch_one(&self.h.admin)
            .await
            .unwrap()
    }

    /// Starts as `operator`. Unless `overrides` says something about `approval_id`, a
    /// matching approval by the colleague is filed first.
    async fn start_as(
        &self,
        realm: &str,
        operator: Option<ImpersonationCaller>,
        overrides: &[(&str, &str)],
    ) -> (StatusCode, Value) {
        let mut form = self.form(overrides);
        if !overrides.iter().any(|(name, _)| *name == "approval_id") {
            let starter = operator.as_ref().map_or(self.operator_sub, |by| by.sub);
            let diff = Self::diff(&form, starter);
            let request_id = self.file(&diff, self.approved()).await;
            form.push(("approval_id".to_owned(), request_id.to_string()));
        }
        let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        self.h.impersonation(realm, "start", operator, &form).await
    }

    async fn start(&self, overrides: &[(&str, &str)]) -> (StatusCode, Value) {
        self.start_as(ADMIN, Some(self.operator()), overrides).await
    }

    /// Starts the default request on the approval `request_id`.
    async fn start_on(&self, request_id: Uuid) -> (StatusCode, Value) {
        self.start(&[("approval_id", &request_id.to_string())])
            .await
    }

    /// The reasons of the operator's refused starts, oldest first.
    async fn denials(&self) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT metadata->>'reason' FROM audit_events \
             WHERE event_type = 'impersonation.denied' AND actor_sub = $1 ORDER BY event_id",
        )
        .bind(self.operator_sub.to_string())
        .fetch_all(&self.h.admin)
        .await
        .unwrap()
    }

    async fn stop(&self, operator: ImpersonationCaller, imp_id: &str) -> (StatusCode, Value) {
        self.h
            .impersonation(ADMIN, "stop", Some(operator), &[("imp_id", imp_id)])
            .await
    }

    async fn sessions(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM impersonation_sessions WHERE actor_sub = $1")
            .bind(self.operator_sub)
            .fetch_one(&self.h.admin)
            .await
            .unwrap()
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_14_impersonation_token_is_read_only_short_and_names_the_operator() {
    let desk = Desk::new().await;
    let h = &desk.h;
    let (status, answer) = desk.start(&[]).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["imp_ro"], true);
    assert_eq!(answer["token_type"], "Bearer");
    // Never a refresh token (or an ID token).
    assert!(answer.get("refresh_token").is_none() && answer.get("id_token").is_none());
    let token = text(&answer, "access_token");
    let imp_id = Uuid::parse_str(text(&answer, "imp_id")).unwrap();

    // Issued by the subject's realm, as the subject, for the client's API.
    let issued = h
        .online(ECOSYSTEM, &desk.app.audience, token)
        .await
        .unwrap();
    assert_eq!(issued.iss, format!("{BASE_URL}/realms/{ECOSYSTEM}"));
    assert_eq!(
        (issued.sub, issued.aud.as_str()),
        (desk.target, desk.app.audience.as_str())
    );
    assert_eq!(issued.gty, GrantKind::Impersonation);
    assert_eq!(issued.token_use, TokenUse::Access);
    assert!(issued.imp_ro);
    assert_eq!((issued.imp_id, issued.fid), (Some(imp_id), None));
    let act = issued.act.as_ref().unwrap();
    assert_eq!(
        (act.sub, act.kind),
        (desk.operator_sub, ActKind::AdminImpersonation)
    );
    assert_eq!((act.realm.as_str(), &act.act), (ADMIN, &None));
    // The requested ten minutes, and in no case more than fifteen.
    assert!(issued.exp - issued.iat <= 600 && issued.exp - issued.iat > 590);
    assert_eq!(answer["expires_in"], issued.exp - issued.iat);
    // Only what is known to be read-only: no write, no `openid`, nothing sensitive.
    assert_eq!(issued.scope, "orders:read profile:view");
    assert_eq!(answer["scope"], "orders:read profile:view");

    let seen = h.introspect(ECOSYSTEM, &desk.app.audience, token).await;
    assert_eq!(
        (&seen["active"], &seen["imp_ro"]),
        (&json!(true), &json!(true))
    );
    assert_eq!(seen["act"]["sub"], json!(desk.operator_sub));
    assert_eq!(seen["act"]["kind"], "admin_impersonation");
    assert_eq!(seen["act"]["realm"], ADMIN);

    let row: (String, Uuid, String, Uuid, String, bool, bool, bool) = sqlx::query_as(
        "SELECT realm_id, actor_sub, target_realm_id, target_sub, ticket_reason, read_only, \
                expires_at <= created_at + interval '10 minutes', revoked_at IS NULL \
         FROM impersonation_sessions WHERE imp_id = $1",
    )
    .bind(imp_id)
    .fetch_one(&h.admin)
    .await
    .unwrap();
    let reason = "HELP-4821: customer cannot see their order".to_owned();
    assert_eq!(
        row,
        (
            ADMIN.to_owned(),
            desk.operator_sub,
            ECOSYSTEM.to_owned(),
            desk.target,
            reason,
            true,
            true,
            true
        )
    );
    // Audited in both realms, naming the operator.
    let events = h.audit(desk.target, "impersonation.started").await;
    let realms: BTreeSet<&str> = events.iter().map(|event| event.0.as_str()).collect();
    assert_eq!(realms, BTreeSet::from([ADMIN, ECOSYSTEM]));
    for (_, outcome, actor, metadata) in &events {
        assert_eq!(outcome, "allow");
        assert_eq!(*actor, Some(desk.operator_sub.to_string()));
        assert_eq!(metadata["imp_id"], json!(imp_id));
        assert_eq!(metadata["read_only"], true);
    }
    assert_eq!(h.audit_rows_containing(token).await, 0);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_14_impersonation_ends_on_stop_and_cannot_be_renewed() {
    let desk = Desk::new().await;
    let h = &desk.h;
    let audience = desk.app.audience.as_str();
    let (_, answer) = desk.start(&[]).await;
    let (token, imp_id) = (text(&answer, "access_token"), text(&answer, "imp_id"));
    assert!(h.online(ECOSYSTEM, audience, token).await.is_ok());

    // It cannot be turned into anything longer-lived or wider.
    let refresh = [
        ("grant_type", "refresh_token"),
        ("client_id", desk.app.id.as_str()),
        ("refresh_token", token),
    ];
    assert_refused(
        &h.token(ECOSYSTEM, &refresh).await,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
    );
    let exchange_target = h.client(ECOSYSTEM, &["orders:read"], &[]).await;
    sqlx::query("UPDATE clients SET allowed_exchange_auds = $2 WHERE client_id = $1")
        .bind(&desk.app.id)
        .bind(vec![exchange_target.audience.clone()])
        .execute(&h.admin)
        .await
        .unwrap();
    let answer = h
        .exchange(
            ECOSYSTEM,
            &desk.app,
            token,
            None,
            &exchange_target.audience,
            None,
        )
        .await;
    assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_request");

    // Another operator cannot end it (unless it may revoke); unknown ids are unknown.
    let colleague = operator(h.subject(ADMIN).await, &["impersonation:start"]);
    let (status, _) = desk.stop(colleague, imp_id).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = desk
        .stop(desk.operator(), &Uuid::now_v7().to_string())
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(h.online(ECOSYSTEM, audience, token).await.is_ok());

    let (status, answer) = desk.stop(desk.operator(), imp_id).await;
    assert_eq!((status, &answer["ended"]), (StatusCode::OK, &json!(true)));
    // At once: the token has minutes left on its `exp`, and is refused all the same.
    let now = OffsetDateTime::now_utc();
    assert!(
        h.state
            .verify_access_token(ECOSYSTEM, audience, token, now)
            .is_ok()
    );
    assert_eq!(
        h.online(ECOSYSTEM, audience, token).await.err(),
        Some(ErrorCode::InvalidToken)
    );
    assert_eq!(
        h.introspect(ECOSYSTEM, audience, token).await,
        json!({"active": false})
    );
    let ended: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM impersonation_sessions WHERE imp_id = $1::uuid",
    )
    .bind(imp_id)
    .fetch_one(&h.admin)
    .await
    .unwrap();
    assert!(ended);
    // Stopping again changes nothing and is recorded once per realm.
    let (status, _) = desk.stop(desk.operator(), imp_id).await;
    assert_eq!(status, StatusCode::OK);
    let events = h.audit(desk.target, "impersonation.ended").await;
    let realms: Vec<&str> = events.iter().map(|event| event.0.as_str()).collect();
    assert_eq!(realms, [ADMIN, ECOSYSTEM]);
    assert!(
        events
            .iter()
            .all(|event| event.2 == Some(desk.operator_sub.to_string()))
    );

    // An operator who may revoke can end a colleague's session.
    let (_, answer) = desk.start(&[]).await;
    let supervisor = operator(h.subject(ADMIN).await, &["impersonation:revoke"]);
    let (status, _) = desk.stop(supervisor, text(&answer, "imp_id")).await;
    assert_eq!(status, StatusCode::OK);
    let token = text(&answer, "access_token");
    assert_eq!(
        h.online(ECOSYSTEM, audience, token).await.err(),
        Some(ErrorCode::InvalidToken)
    );
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_11_impersonation_refuses_long_sessions_and_missing_reasons() {
    let desk = Desk::new().await;
    // More than fifteen minutes is refused, not shortened; so is nonsense.
    for ttl in ["901", "3600", "0", "-1", "abc", "9999999999999999999"] {
        let answer = desk.start(&[("ttl", ttl)]).await;
        assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for (field, value) in [
        ("reason", ""),
        ("reason", "   "),
        ("ticket", ""),
        ("ticket", " \t "),
        ("reason", "line\nbreak"),
        ("target_sub", "not-a-uuid"),
        ("target_sub", ""),
        ("target_realm", "nowhere"),
        ("client_id", ""),
        // The ticket is a reference, not a sentence.
        ("ticket", "help-4821"),
        ("ticket", "HELP-4821: the customer asked"),
        ("ticket", "4821"),
        ("approval_id", ""),
        ("approval_id", "not-a-uuid"),
    ] {
        let answer = desk.start(&[(field, value)]).await;
        assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    // Write and sensitive scopes cannot be asked for, read-only ones can.
    for scope in [
        "orders:write",
        "orders:read orders:write",
        "openid",
        "payout:read",
    ] {
        let answer = desk.start(&[("scope", scope)]).await;
        assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_scope");
    }
    assert_refused(
        &desk.start(&[("client_id", "c-unknown")]).await,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
    );
    assert_eq!(desk.sessions().await, 0);
    let started = desk.h.audit(desk.target, "impersonation.started").await;
    assert_eq!(started.len(), 0);

    // The limits themselves are fine: one second, and exactly fifteen minutes.
    let (status, shortest) = desk.start(&[("ttl", "1"), ("scope", "orders:read")]).await;
    assert_eq!(status, StatusCode::OK, "{shortest}");
    assert_eq!(shortest["scope"], "orders:read");
    let (status, longest) = desk.start(&[("ttl", "900")]).await;
    assert_eq!(status, StatusCode::OK, "{longest}");
    let issued = claims(text(&longest, "access_token"));
    let lifetime = issued["exp"].as_i64().unwrap() - issued["iat"].as_i64().unwrap();
    assert!((890..=900).contains(&lifetime), "{lifetime}");
    // The default is the maximum, never more.
    let (_, default) = desk.start(&[("ttl", "")]).await;
    assert!(default["expires_in"].as_i64().unwrap() <= 900);

    // `SEC-11`: past its end the session's token is refused, whatever its `exp` says.
    let audience = desk.app.audience.as_str();
    let token = text(&longest, "access_token");
    assert!(desk.h.online(ECOSYSTEM, audience, token).await.is_ok());
    sqlx::query(
        "UPDATE impersonation_sessions SET created_at = clock_timestamp() - interval '16 minutes', \
             expires_at = clock_timestamp() - interval '1 minute' WHERE imp_id = $1::uuid",
    )
    .bind(text(&longest, "imp_id"))
    .execute(&desk.h.admin)
    .await
    .unwrap();
    assert_eq!(
        desk.h.online(ECOSYSTEM, audience, token).await.err(),
        Some(ErrorCode::InvalidToken)
    );
    assert_eq!(
        desk.h.introspect(ECOSYSTEM, audience, token).await,
        json!({"active": false})
    );
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_14_impersonation_needs_a_privileged_admin_operator_and_another_person() {
    let desk = Desk::new().await;
    let h = &desk.h;
    let forbidden = |answer: (StatusCode, Value)| {
        assert_refused(&answer, StatusCode::FORBIDDEN, "access_denied");
    };
    // No operator at all.
    let answer = desk.start_as(ADMIN, None, &[]).await;
    assert_refused(&answer, StatusCode::UNAUTHORIZED, "invalid_client");
    // Not holding the permission, or holding it for something else.
    for permissions in [
        &[][..],
        &["impersonation:revoke"],
        &["support:tickets:read"],
    ] {
        let unprivileged = operator(desk.operator_sub, permissions);
        forbidden(desk.start_as(ADMIN, Some(unprivileged), &[]).await);
    }
    // Authenticated too long ago, or in the future.
    for age in [Duration::minutes(6), Duration::minutes(-1)] {
        let stale = ImpersonationCaller {
            auth_time: OffsetDateTime::now_utc() - age,
            ..desk.operator()
        };
        forbidden(desk.start_as(ADMIN, Some(stale), &[]).await);
    }
    // Itself, another operator, or anybody of the admin realm.
    let colleague = h.subject(ADMIN).await.to_string();
    let own = desk.operator_sub.to_string();
    for target in [own.as_str(), colleague.as_str()] {
        forbidden(
            desk.start(&[("target_realm", ADMIN), ("target_sub", target)])
                .await,
        );
        forbidden(desk.start(&[("target_sub", target)]).await);
    }
    // An ecosystem subject cannot be an operator, wherever it asks.
    let pretender = ImpersonationCaller {
        realm: RealmId::new(ECOSYSTEM).unwrap(),
        ..operator(h.subject(ECOSYSTEM).await, &["impersonation:start", "*"])
    };
    forbidden(desk.start_as(ECOSYSTEM, Some(pretender.clone()), &[]).await);
    forbidden(desk.start_as(ADMIN, Some(pretender), &[]).await);
    forbidden(desk.start_as(ECOSYSTEM, Some(desk.operator()), &[]).await);
    // An operator whose own session has ended, or who is not a subject of the realm.
    let signed_out = ImpersonationCaller {
        session_version: 2,
        ..desk.operator()
    };
    let answer = desk.start_as(ADMIN, Some(signed_out), &[]).await;
    assert_refused(&answer, StatusCode::UNAUTHORIZED, "invalid_token");
    let nobody = operator(Uuid::now_v7(), &["impersonation:start"]);
    let answer = desk.start_as(ADMIN, Some(nobody), &[]).await;
    assert_refused(&answer, StatusCode::UNAUTHORIZED, "invalid_token");
    // A subject that does not exist or is not active.
    let ghost = Uuid::now_v7().to_string();
    forbidden(desk.start(&[("target_sub", &ghost)]).await);
    let suspended = h.subject(ECOSYSTEM).await;
    h.suspend(suspended).await;
    forbidden(desk.start(&[("target_sub", &suspended.to_string())]).await);

    assert_eq!(desk.sessions().await, 0);
    let denied: Vec<(String, String)> = sqlx::query_as(
        "SELECT realm_id, metadata->>'reason' FROM audit_events \
         WHERE event_type = 'impersonation.denied' AND actor_sub = $1 ORDER BY event_id",
    )
    .bind(desk.operator_sub.to_string())
    .fetch_all(&h.admin)
    .await
    .unwrap();
    assert!(denied.iter().all(|(realm, _)| realm == ADMIN));
    let reasons: BTreeSet<&str> = denied.iter().map(|(_, reason)| reason.as_str()).collect();
    let expected = [
        "permission_missing",
        "step_up_required",
        "self",
        "target_not_ecosystem",
        "target_not_active",
    ];
    assert_eq!(reasons, BTreeSet::from(expected));
    // After all that, the legitimate request still works.
    assert_eq!(desk.start(&[]).await.0, StatusCode::OK);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_15_impersonation_ends_when_either_side_signs_out() {
    let desk = Desk::new().await;
    let h = &desk.h;
    let audience = desk.app.audience.as_str();
    let (_, first) = desk.start(&[]).await;
    let first = text(&first, "access_token");

    // The impersonated subject signs out everywhere: the operator's view ends with it.
    let (status, _) = h
        .logout(ECOSYSTEM, Some(session(ECOSYSTEM, desk.target, 1)), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        h.online(ECOSYSTEM, audience, first).await.err(),
        Some(ErrorCode::InvalidToken)
    );

    // The operator signs out: every session it runs ends, in the same transaction.
    let (_, second) = desk.start(&[]).await;
    let second = text(&second, "access_token");
    assert!(h.online(ECOSYSTEM, audience, second).await.is_ok());
    let (status, _) = h
        .logout(ADMIN, Some(session(ADMIN, desk.operator_sub, 1)), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        h.online(ECOSYSTEM, audience, second).await.err(),
        Some(ErrorCode::InvalidToken)
    );
    let events = h.audit(desk.operator_sub, "session.logout").await;
    assert_eq!(events[0].3["impersonations_ended"], 2);
    // And its old session can start no more of them.
    let answer = desk.start(&[]).await;
    assert_refused(&answer, StatusCode::UNAUTHORIZED, "invalid_token");
}

// ---------------------------------------------------------------------------------------
// Machine identities (`client_credentials` + `private_key_jwt`)
// ---------------------------------------------------------------------------------------

/// A provider, an API, and an owner for machine identities.
struct Fleet {
    h: Harness,
    api: App,
    owner: Uuid,
}

impl Fleet {
    async fn new() -> Self {
        let h = Harness::new().await;
        Self {
            api: h
                .client(ECOSYSTEM, &["orders:read", "orders:write"], &[])
                .await,
            owner: h.subject(ECOSYSTEM).await,
            h,
        }
    }

    async fn machine(&self, kind: &str) -> Machine {
        let scopes = ["orders:read", "orders:write"];
        self.h
            .machine(ECOSYSTEM, kind, self.owner, &scopes, &[&self.api.audience])
            .await
    }

    async fn request(&self, machine: &Machine, scope: Option<&str>) -> (StatusCode, Value) {
        let assertion = Harness::assertion(machine, ECOSYSTEM);
        self.h
            .client_credentials(ECOSYSTEM, &assertion, &self.api.audience, scope)
            .await
    }

    fn unauthorized(answer: &(StatusCode, Value)) {
        assert_refused(answer, StatusCode::UNAUTHORIZED, "invalid_client");
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_15_machine_identity_gets_a_short_access_token_and_nothing_else() {
    let fleet = Fleet::new().await;
    let h = &fleet.h;
    for (kind, expected) in [
        ("ai_agent", NhiKindClaim::AiAgent),
        ("m2m_client", NhiKindClaim::M2mClient),
    ] {
        let machine = fleet.machine(kind).await;
        let assertion = Harness::assertion(&machine, ECOSYSTEM);
        let (status, answer) = h
            .client_credentials(
                ECOSYSTEM,
                &assertion,
                &fleet.api.audience,
                Some("orders:read"),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(
            (&answer["token_type"], &answer["scope"]),
            (&json!("Bearer"), &json!("orders:read"))
        );
        assert!(answer.get("refresh_token").is_none() && answer.get("id_token").is_none());
        let token = text(&answer, "access_token");
        assert_eq!(claims(token)["token_use"], "access");
        assert_eq!(claims(token)["nhi_kind"], kind);

        let issued = h
            .online(ECOSYSTEM, &fleet.api.audience, token)
            .await
            .unwrap();
        assert_eq!(issued.sub, machine.id);
        assert_eq!(issued.client_id, machine.id.to_string());
        assert_eq!(issued.aud, fleet.api.audience);
        assert_eq!(issued.scope, "orders:read");
        assert_eq!(issued.token_use, TokenUse::Access);
        assert_eq!(issued.gty, GrantKind::ClientCredentials);
        assert_eq!(issued.nhi_kind, Some(expected));
        assert_eq!((issued.sv, issued.fid, &issued.act), (None, None, &None));
        assert!(issued.exp - issued.iat <= 300);
        let seen = h.introspect(ECOSYSTEM, &fleet.api.audience, token).await;
        assert_eq!(
            (&seen["active"], &seen["nhi_kind"]),
            (&json!(true), &json!(kind))
        );

        let events = h.audit(machine.id, "nhi.token.issued").await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].1, "allow");
        assert_eq!(events[0].3["owner_sub"], json!(fleet.owner));
        assert_eq!(events[0].3["nhi_kind"], kind);
        for secret in [assertion.as_str(), token] {
            assert_eq!(h.audit_rows_containing(secret).await, 0);
        }
    }
    // Without `scope`, everything the identity is allowed, and never more.
    let machine = fleet.machine("ai_agent").await;
    let (status, answer) = fleet.request(&machine, None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["scope"], "orders:read orders:write");
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_19_expired_revoked_or_orphaned_machine_identity_gets_401() {
    let fleet = Fleet::new().await;
    let h = &fleet.h;
    let update = async |sql: &str, id: Uuid| {
        sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .bind(id)
            .execute(&h.admin)
            .await
            .unwrap();
    };
    let cases = [
        (
            "expired",
            "UPDATE nhi_principals SET created_at = now() - interval '2 days', \
                 expires_at = clock_timestamp() WHERE nhi_id = $1",
        ),
        (
            "revoked",
            "UPDATE nhi_principals SET revoked_at = now() WHERE nhi_id = $1",
        ),
    ];
    for (reason, sql) in cases {
        let machine = fleet.machine("ai_agent").await;
        let (status, issued) = fleet.request(&machine, None).await;
        assert_eq!(status, StatusCode::OK, "{issued}");
        let token = text(&issued, "access_token");
        assert!(
            h.online(ECOSYSTEM, &fleet.api.audience, token)
                .await
                .is_ok()
        );

        update(sql, machine.id).await;
        // No new token, on every attempt.
        for _ in 0..3 {
            Fleet::unauthorized(&fleet.request(&machine, None).await);
        }
        // And the token it already holds stops working at once.
        assert_eq!(
            h.online(ECOSYSTEM, &fleet.api.audience, token).await.err(),
            Some(ErrorCode::InvalidToken)
        );
        assert_eq!(
            h.introspect(ECOSYSTEM, &fleet.api.audience, token).await,
            json!({"active": false})
        );
        let denied = h.audit(machine.id, "nhi.token.denied").await;
        assert_eq!(denied.len(), 3);
        assert!(
            denied
                .iter()
                .all(|event| event.1 == "deny" && event.3["reason"] == reason)
        );
        assert_eq!(h.audit(machine.id, "nhi.token.issued").await.len(), 1);
    }

    // The owner leaves: every identity they own is orphaned.
    let leaver = h.subject(ECOSYSTEM).await;
    let scopes = ["orders:read"];
    let orphan = h
        .machine(
            ECOSYSTEM,
            "m2m_client",
            leaver,
            &scopes,
            &[&fleet.api.audience],
        )
        .await;
    let token = h
        .machine_token(ECOSYSTEM, &orphan, &fleet.api.audience)
        .await;
    h.suspend(leaver).await;
    Fleet::unauthorized(&fleet.request(&orphan, None).await);
    assert_eq!(
        h.online(ECOSYSTEM, &fleet.api.audience, token.as_str())
            .await
            .err(),
        Some(ErrorCode::InvalidToken)
    );
    assert_eq!(
        h.audit(orphan.id, "nhi.token.denied").await[0].3["reason"],
        "owner_inactive"
    );
    // Others are unaffected.
    let healthy = fleet.machine("ai_agent").await;
    assert_eq!(fleet.request(&healthy, None).await.0, StatusCode::OK);
}

async fn revoked(h: &Harness, nhi_id: Uuid) -> bool {
    sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM nhi_principals WHERE nhi_id = $1")
        .bind(nhi_id)
        .fetch_one(&h.admin)
        .await
        .unwrap()
}

async fn reactivate(h: &Harness, sub: Uuid) {
    sqlx::query("UPDATE subjects SET status = 'active' WHERE sub = $1")
        .bind(sub)
        .execute(&h.admin)
        .await
        .unwrap();
}

/// An identity seen without an active owner is revoked for good, wherever it is seen first.
/// The owner coming back restores neither the token it held nor its right to a new one.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_19_an_orphaned_machine_identity_stays_revoked_when_its_owner_returns() {
    let fleet = Fleet::new().await;
    let h = &fleet.h;
    let audience = fleet.api.audience.as_str();
    for seen_by in ["token request", "online check", "introspection"] {
        let owner = h.subject(ECOSYSTEM).await;
        let scopes = ["orders:read"];
        let orphan = h
            .machine(ECOSYSTEM, "ai_agent", owner, &scopes, &[audience])
            .await;
        let sibling = h
            .machine(ECOSYSTEM, "m2m_client", owner, &scopes, &[audience])
            .await;
        let token = h.machine_token(ECOSYSTEM, &orphan, audience).await;
        assert!(h.online(ECOSYSTEM, audience, &token).await.is_ok());

        h.suspend(owner).await;
        assert!(!revoked(h, orphan.id).await, "{seen_by}");
        match seen_by {
            "token request" => Fleet::unauthorized(&fleet.request(&orphan, None).await),
            "online check" => assert_eq!(
                h.online(ECOSYSTEM, audience, &token).await.err(),
                Some(ErrorCode::InvalidToken)
            ),
            _ => assert_eq!(
                h.introspect(ECOSYSTEM, audience, &token).await,
                json!({"active": false})
            ),
        }
        assert!(revoked(h, orphan.id).await, "{seen_by}");
        let events = h.audit(orphan.id, "nhi.orphan.revoked").await;
        assert_eq!(events.len(), 1, "{seen_by}");
        assert_eq!(events[0].1, "deny");
        assert_eq!(events[0].3["owner_sub"], json!(owner));
        // Only what was seen: the owner's other identity was not presented by anybody.
        assert!(!revoked(h, sibling.id).await);

        // The owner is active again. Nothing of the orphan is.
        reactivate(h, owner).await;
        for _ in 0..2 {
            assert_eq!(
                h.online(ECOSYSTEM, audience, &token).await.err(),
                Some(ErrorCode::InvalidToken),
                "{seen_by}"
            );
            assert_eq!(
                h.introspect(ECOSYSTEM, audience, &token).await,
                json!({"active": false})
            );
            Fleet::unauthorized(&fleet.request(&orphan, None).await);
        }
        let denied = h.audit(orphan.id, "nhi.token.denied").await;
        assert_eq!(denied.last().unwrap().3["reason"], "revoked");
        assert_eq!(h.audit(orphan.id, "nhi.token.issued").await.len(), 1);
        assert_eq!(h.audit(orphan.id, "nhi.orphan.revoked").await.len(), 1);

        // The identity nobody saw orphaned works again with its owner, and so does a new
        // registration: revocation is per identity, not a mark on the owner.
        assert_eq!(fleet.request(&sibling, None).await.0, StatusCode::OK);
        let renewed = h
            .machine(ECOSYSTEM, "ai_agent", owner, &scopes, &[audience])
            .await;
        assert_eq!(fleet.request(&renewed, None).await.0, StatusCode::OK);
    }

    // An identity that merely expired or belongs to an active owner is not an orphan.
    let healthy = fleet.machine("ai_agent").await;
    let token = h.machine_token(ECOSYSTEM, &healthy, audience).await;
    sqlx::query(
        "UPDATE nhi_principals SET created_at = now() - interval '2 days', \
             expires_at = clock_timestamp() WHERE nhi_id = $1",
    )
    .bind(healthy.id)
    .execute(&h.admin)
    .await
    .unwrap();
    assert!(h.online(ECOSYSTEM, audience, &token).await.is_err());
    Fleet::unauthorized(&fleet.request(&healthy, None).await);
    assert!(!revoked(h, healthy.id).await);
    assert_eq!(h.audit(healthy.id, "nhi.orphan.revoked").await.len(), 0);
}

/// The same for an agent acting in a delegation: its orphaning ends what it was delegated
/// and what it could be delegated, for good.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_19_an_orphaned_agent_stays_out_of_delegations_when_its_owner_returns() {
    let chain = Chain::new(&["orders:read"]).await;
    let h = &chain.h;
    let target = chain.apps[1].audience.as_str();
    let owner: Uuid = sqlx::query_scalar("SELECT owner_sub FROM nhi_principals WHERE nhi_id = $1")
        .bind(chain.agents[0].id)
        .fetch_one(&h.admin)
        .await
        .unwrap();
    let (status, delegated) = chain.hop(0, &chain.user_token, Some(0), None).await;
    assert_eq!(status, StatusCode::OK, "{delegated}");
    let delegated = text(&delegated, "access_token");
    let actor_token = h.machine_token(ECOSYSTEM, &chain.agents[1], target).await;
    assert!(h.online(ECOSYSTEM, target, delegated).await.is_ok());

    h.suspend(owner).await;
    // Seen in the `act` of a delegated token, and as the actor of a new exchange.
    assert_eq!(
        h.online(ECOSYSTEM, target, delegated).await.err(),
        Some(ErrorCode::InvalidToken)
    );
    let answer = h
        .exchange(
            ECOSYSTEM,
            &chain.apps[0],
            &chain.user_token,
            Some(&actor_token),
            target,
            None,
        )
        .await;
    assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    for agent in &chain.agents[..2] {
        assert!(revoked(h, agent.id).await);
        assert_eq!(h.audit(agent.id, "nhi.orphan.revoked").await.len(), 1);
    }
    // The agents nobody presented are untouched.
    assert!(!revoked(h, chain.agents[2].id).await);

    reactivate(h, owner).await;
    assert_eq!(
        h.online(ECOSYSTEM, target, delegated).await.err(),
        Some(ErrorCode::InvalidToken)
    );
    assert_eq!(
        h.introspect(ECOSYSTEM, target, delegated).await,
        json!({"active": false})
    );
    let answer = h
        .exchange(
            ECOSYSTEM,
            &chain.apps[0],
            &chain.user_token,
            Some(&actor_token),
            target,
            None,
        )
        .await;
    assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    // The user's own session and an agent that was never orphaned in anyone's sight go on.
    let (status, _) = chain.hop(0, &chain.user_token, None, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = chain.hop(0, &chain.user_token, Some(2), None).await;
    assert_eq!(status, StatusCode::OK);
}

/// The transaction that wrote each row, as the database numbers it.
async fn written_by(h: &Harness, sql: &str, id: Uuid) -> Vec<String> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .bind(id)
        .fetch_all(&h.admin)
        .await
        .unwrap()
}

/// Refusing an orphan at the token endpoint and revoking it are one transaction: there is no
/// moment, and so no cancelled request, that leaves the refusal recorded and the identity
/// usable.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_19_an_orphan_is_refused_and_revoked_in_one_transaction() {
    let fleet = Fleet::new().await;
    let h = &fleet.h;
    let owner = h.subject(ECOSYSTEM).await;
    let audience = fleet.api.audience.as_str();
    let orphan = h
        .machine(ECOSYSTEM, "ai_agent", owner, &["orders:read"], &[audience])
        .await;
    h.suspend(owner).await;
    Fleet::unauthorized(&fleet.request(&orphan, None).await);

    let event = "SELECT xmin::text FROM audit_events WHERE subject_sub = $1 AND event_type = ";
    let denied = written_by(h, &format!("{event}'nhi.token.denied'"), orphan.id).await;
    let revoked_event = written_by(h, &format!("{event}'nhi.orphan.revoked'"), orphan.id).await;
    let row = "SELECT xmin::text FROM nhi_principals WHERE nhi_id = $1 AND revoked_at IS NOT NULL";
    let revocation = written_by(h, row, orphan.id).await;
    assert_eq!(denied.len(), 1);
    assert_eq!(revoked_event, denied, "the audit of the revocation");
    assert_eq!(revocation, denied, "the revocation itself");
    assert_eq!(
        h.audit(orphan.id, "nhi.token.denied").await[0].3["reason"],
        "owner_inactive"
    );

    // Asking again revokes nothing twice, and each refusal is still one transaction of its own.
    Fleet::unauthorized(&fleet.request(&orphan, None).await);
    assert_eq!(h.audit(orphan.id, "nhi.token.denied").await.len(), 2);
    assert_eq!(h.audit(orphan.id, "nhi.orphan.revoked").await.len(), 1);
    assert_eq!(written_by(h, row, orphan.id).await, denied);
}

/// Runs `refused`, which presents the orphan of the suspended `owner`, while another
/// transaction holds the orphan's row. The owner is active again before that row is let go,
/// that is, after the request saw it inactive and before it could write the revocation.
/// Seen once is enough: the identity is revoked, audited, and stays so.
async fn owner_returns_before_the_revocation<T>(
    h: &Harness,
    owner: Uuid,
    orphan: Uuid,
    refused: impl Future<Output = T>,
) -> T {
    let pause = |millis| tokio::time::sleep(std::time::Duration::from_millis(millis));
    h.suspend(owner).await;
    let mut holder = h.admin.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM nhi_principals WHERE nhi_id = $1 FOR UPDATE")
        .bind(orphan)
        .execute(&mut *holder)
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let release = async {
        pause(600).await;
        reactivate(h, owner).await;
        pause(200).await;
        assert!(!revoked(h, orphan).await);
        holder.commit().await.unwrap();
    };
    let (answer, ()) = tokio::join!(refused, release);
    // It had seen the orphan and was waiting to write: it did not answer before the row
    // was released, by which time the owner was back.
    assert!(started.elapsed() >= std::time::Duration::from_millis(800));
    assert!(revoked(h, orphan).await);
    let events = h.audit(orphan, "nhi.orphan.revoked").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].3["owner_sub"], json!(owner));
    answer
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_19_an_owner_returning_mid_check_does_not_save_the_orphan() {
    let chain = Chain::new(&["orders:read"]).await;
    let h = &chain.h;
    let (front, api, next) = (&chain.apps[0], &chain.apps[1], &chain.apps[2]);
    let target = api.audience.as_str();
    let audiences = [target, next.audience.as_str()];
    let agent = async || {
        let owner = h.subject(ECOSYSTEM).await;
        let agent = h
            .machine(ECOSYSTEM, "ai_agent", owner, &["orders:read"], &audiences)
            .await;
        let token = h.machine_token(ECOSYSTEM, &agent, target).await;
        (owner, agent, token)
    };
    let dead = |answer: Result<AccessClaims, ErrorCode>| {
        assert_eq!(answer.err(), Some(ErrorCode::InvalidToken));
    };

    // The online check of the identity's own token.
    let (owner, orphan, token) = agent().await;
    let check = h.online(ECOSYSTEM, target, &token);
    dead(owner_returns_before_the_revocation(h, owner, orphan.id, check).await);
    dead(h.online(ECOSYSTEM, target, &token).await);

    // Introspection.
    let (owner, orphan, token) = agent().await;
    let check = h.introspect(ECOSYSTEM, target, &token);
    let answer = owner_returns_before_the_revocation(h, owner, orphan.id, check).await;
    assert_eq!(answer, json!({"active": false}));
    assert_eq!(
        h.introspect(ECOSYSTEM, target, &token).await,
        json!({"active": false})
    );
    dead(h.online(ECOSYSTEM, target, &token).await);

    // The actor of a token exchange.
    let (owner, orphan, token) = agent().await;
    let user = chain.user_token.as_str();
    let hop = h.exchange(ECOSYSTEM, front, user, Some(&token), target, None);
    let answer = owner_returns_before_the_revocation(h, owner, orphan.id, hop).await;
    assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    let again = h
        .exchange(ECOSYSTEM, front, user, Some(&token), target, None)
        .await;
    assert_refused(&again, StatusCode::BAD_REQUEST, "invalid_request");
    dead(h.online(ECOSYSTEM, target, &token).await);

    // The subject token of a token exchange, in whose `act` the orphan is.
    let (owner, orphan, token) = agent().await;
    let (status, delegated) = h
        .exchange(ECOSYSTEM, front, user, Some(&token), target, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{delegated}");
    let delegated = text(&delegated, "access_token");
    let hop = h.exchange(ECOSYSTEM, api, delegated, None, &next.audience, None);
    let answer = owner_returns_before_the_revocation(h, owner, orphan.id, hop).await;
    assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    let again = h
        .exchange(ECOSYSTEM, api, delegated, None, &next.audience, None)
        .await;
    assert_refused(&again, StatusCode::BAD_REQUEST, "invalid_request");
    dead(h.online(ECOSYSTEM, target, delegated).await);

    // And the token endpoint, for a new token.
    let (owner, orphan, token) = agent().await;
    let assertion = Harness::assertion(&orphan, ECOSYSTEM);
    let request = h.client_credentials(ECOSYSTEM, &assertion, target, None);
    let answer = owner_returns_before_the_revocation(h, owner, orphan.id, request).await;
    Fleet::unauthorized(&answer);
    let assertion = Harness::assertion(&orphan, ECOSYSTEM);
    let again = h
        .client_credentials(ECOSYSTEM, &assertion, target, None)
        .await;
    Fleet::unauthorized(&again);
    dead(h.online(ECOSYSTEM, target, &token).await);

    // The user and an agent whose owner never left are where they were.
    let (status, _) = chain.hop(0, user, Some(0), None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_15_client_assertion_is_accepted_exactly_once() {
    let fleet = Fleet::new().await;
    let h = &fleet.h;
    let machine = fleet.machine("ai_agent").await;
    let audience = fleet.api.audience.as_str();

    let assertion = Harness::assertion(&machine, ECOSYSTEM);
    let (status, _) = h
        .client_credentials(ECOSYSTEM, &assertion, audience, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    // The same `jti` a second and a third time: 401, and each replay is on record.
    for _ in 0..2 {
        let answer = h
            .client_credentials(ECOSYSTEM, &assertion, audience, None)
            .await;
        Fleet::unauthorized(&answer);
    }
    assert_eq!(h.audit(machine.id, "nhi.assertion.replayed").await.len(), 2);
    assert_eq!(h.audit(machine.id, "nhi.token.issued").await.len(), 1);

    // An assertion spent on a refused request is spent too.
    let wasted = Harness::assertion(&machine, ECOSYSTEM);
    let answer = h
        .client_credentials(ECOSYSTEM, &wasted, audience, Some("admin:all"))
        .await;
    assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_scope");
    Fleet::unauthorized(
        &h.client_credentials(ECOSYSTEM, &wasted, audience, None)
            .await,
    );

    // Twenty instances, each with its own replay store on the one database, are handed the
    // same fresh assertion at the same moment: the primary key lets one of them issue.
    let racing = Harness::assertion(&machine, ECOSYSTEM);
    let mut instances = Vec::new();
    for _ in 0..20 {
        instances.push(h.restarted(false).await);
    }
    let barrier = Arc::new(tokio::sync::Barrier::new(instances.len()));
    let mut requests = tokio::task::JoinSet::new();
    for instance in instances {
        let (racing, audience, barrier) = (racing.clone(), audience.to_owned(), barrier.clone());
        requests.spawn(async move {
            barrier.wait().await;
            let answer = instance
                .client_credentials(ECOSYSTEM, &racing, &audience, None)
                .await;
            answer.0
        });
    }
    let statuses = requests.join_all().await;
    let issued = statuses
        .iter()
        .filter(|status| **status == StatusCode::OK)
        .count();
    assert_eq!(issued, 1, "{statuses:?}");
    assert!(
        statuses
            .iter()
            .all(|status| [StatusCode::OK, StatusCode::UNAUTHORIZED].contains(status))
    );
    assert_eq!(h.audit(machine.id, "nhi.token.issued").await.len(), 2);
}

/// A `jti` is spent for the whole deployment: on every instance, and after a restart. The
/// record of it is a table the request-handling role cannot reach.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_15_a_spent_jti_stays_spent_on_other_instances_and_after_a_restart() {
    let fleet = Fleet::new().await;
    let first = &fleet.h;
    let machine = fleet.machine("m2m_client").await;
    let audience = fleet.api.audience.as_str();
    // Two separate providers with separate replay stores; the database is what they share.
    let second = first.restarted(false).await;

    let jti = Uuid::now_v7().to_string();
    let assertion = Harness::assertion_for(&machine, ECOSYSTEM, 60, &jti);
    let (status, answer) = first
        .client_credentials(ECOSYSTEM, &assertion, audience, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    Fleet::unauthorized(
        &second
            .client_credentials(ECOSYSTEM, &assertion, audience, None)
            .await,
    );
    // The process that accepted it is gone; its successor still refuses it.
    let successor = first.restarted(false).await;
    Fleet::unauthorized(
        &successor
            .client_credentials(ECOSYSTEM, &assertion, audience, None)
            .await,
    );
    // A claim that ran out long ago is cleared away by the claims that come after it.
    let stale = sha256(Uuid::now_v7().as_bytes());
    sqlx::query(
        "INSERT INTO rustsso_oidc.nhi_jti_claims (realm_id, assertion_sha256, expires_at) \
         VALUES ($1, $2, now() - interval '1 hour')",
    )
    .bind(ECOSYSTEM)
    .bind(stale.as_slice())
    .execute(&first.admin)
    .await
    .unwrap();

    // The other way round: spent on the second instance, refused by the first.
    let other = Harness::assertion(&machine, ECOSYSTEM);
    let (status, _) = second
        .client_credentials(ECOSYSTEM, &other, audience, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    Fleet::unauthorized(
        &first
            .client_credentials(ECOSYSTEM, &other, audience, None)
            .await,
    );
    assert_eq!(first.audit(machine.id, "nhi.token.issued").await.len(), 2);
    assert_eq!(
        first
            .audit(machine.id, "nhi.assertion.replayed")
            .await
            .len(),
        3
    );

    // What is kept is a digest of the identity and the `jti`, in the dedicated table.
    let digest = {
        let client = machine.id.to_string();
        let mut input = (client.len() as u64).to_be_bytes().to_vec();
        input.extend_from_slice(client.as_bytes());
        input.extend_from_slice(jti.as_bytes());
        sha256(&input)
    };
    let kept: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rustsso_oidc.nhi_jti_claims \
         WHERE realm_id = $1 AND assertion_sha256 = $2 AND expires_at > now()",
    )
    .bind(ECOSYSTEM)
    .bind(digest.as_slice())
    .fetch_one(&first.admin)
    .await
    .unwrap();
    assert_eq!(kept, 1);
    let stale_left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rustsso_oidc.nhi_jti_claims WHERE assertion_sha256 = $1",
    )
    .bind(stale.as_slice())
    .fetch_one(&first.admin)
    .await
    .unwrap();
    assert_eq!(stale_left, 0);

    // `rustsso_app` can neither read, forge nor remove a claim, and is not taken as the
    // store's role.
    for statement in [
        "SELECT count(*) FROM rustsso_oidc.nhi_jti_claims",
        "INSERT INTO rustsso_oidc.nhi_jti_claims (realm_id, assertion_sha256, expires_at) \
         VALUES ('ecosystem', sha256('x'), now() + interval '1 minute')",
        "DELETE FROM rustsso_oidc.nhi_jti_claims",
        "TRUNCATE rustsso_oidc.nhi_jti_claims",
    ] {
        let mut tx = begin_realm_tx(&first.pool, ECOSYSTEM).await.unwrap();
        let refused = sqlx::query(statement).execute(&mut *tx).await.unwrap_err();
        let code = refused
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code);
        assert_eq!(code.as_deref(), Some("42501"), "{statement}");
    }
    assert_eq!(
        PgJtiReplayStore::open(first.pool.clone()).await.err(),
        Some(InvalidConfig::JtiReplayTableUnusable)
    );
}

/// The audit log records; it does not decide. Anybody who can write audit rows of the realm
/// (the application role can) must not be able to spend a machine identity's `jti` for it.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_15_audit_rows_do_not_decide_what_a_replay_is() {
    let fleet = Fleet::new().await;
    let h = &fleet.h;
    let machine = fleet.machine("m2m_client").await;
    let audience = fleet.api.audience.as_str();
    let jti = Uuid::now_v7().to_string();
    // The fingerprint the provider itself writes for this identity and `jti`.
    let fingerprint = {
        let mut input = machine.id.as_bytes().to_vec();
        input.extend_from_slice(jti.as_bytes());
        URL_SAFE_NO_PAD.encode(sha256(&input))
    };

    // As `rustsso_app`, in the identity's realm: rows that look exactly like the ones a
    // first presentation, a refusal and a replay of this very assertion would leave.
    let mut tx = begin_realm_tx(&h.pool, ECOSYSTEM).await.unwrap();
    for (event_type, outcome, key) in [
        ("nhi.token.issued", "allow", "assertion"),
        ("nhi.token.denied", "deny", "assertion"),
        ("nhi.assertion.replayed", "deny", "assertion"),
        ("nhi.assertion.replayed", "deny", "replayed_assertion"),
        ("nhi.token.issued", "allow", "jti"),
    ] {
        let value = if key == "jti" { &jti } else { &fingerprint };
        sqlx::query(
            "INSERT INTO audit_events (realm_id, subject_sub, auth_method, event_type, \
                 outcome, metadata) \
             VALUES (app_realm_id(), $1, 'private_key_jwt', $2, $3, jsonb_build_object($4, $5))",
        )
        .bind(machine.id)
        .bind(event_type)
        .bind(outcome)
        .bind(key)
        .bind(value)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    assert_eq!(h.audit_rows_containing(&fingerprint).await, 4);

    // The identity's real assertion with that `jti` is still its first presentation.
    let assertion = Harness::assertion_for(&machine, ECOSYSTEM, 60, &jti);
    let (status, answer) = h
        .client_credentials(ECOSYSTEM, &assertion, audience, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let token = text(&answer, "access_token");
    assert!(h.online(ECOSYSTEM, audience, token).await.is_ok());
    // And its second is a replay, because the replay store says so: here, and on an
    // instance that has seen neither the assertion nor those rows being written.
    Fleet::unauthorized(
        &h.client_credentials(ECOSYSTEM, &assertion, audience, None)
            .await,
    );
    let elsewhere = h.restarted(false).await;
    Fleet::unauthorized(
        &elsewhere
            .client_credentials(ECOSYSTEM, &assertion, audience, None)
            .await,
    );
    // Another signed assertion that reuses the `jti` is the same claim.
    let again = Harness::assertion_for(&machine, ECOSYSTEM, 120, &jti);
    Fleet::unauthorized(
        &h.client_credentials(ECOSYSTEM, &again, audience, None)
            .await,
    );
    // Another identity may use the same `jti`: the claim is per client.
    let other = fleet.machine("ai_agent").await;
    let theirs = Harness::assertion_for(&other, ECOSYSTEM, 60, &jti);
    let (status, _) = h
        .client_credentials(ECOSYSTEM, &theirs, audience, None)
        .await;
    assert_eq!(status, StatusCode::OK);
}

/// What a request finds once it gets the lock decides, not what was true when it queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_19_identity_or_assertion_that_runs_out_while_waiting_for_the_lock_gets_401() {
    let fleet = Fleet::new().await;
    let h = &fleet.h;
    let audience = fleet.api.audience.as_str();
    let pause = |millis| tokio::time::sleep(std::time::Duration::from_millis(millis));

    // Another transaction holds the identity's row while it changes it.
    let cases = [
        (
            "expired",
            "UPDATE nhi_principals SET expires_at = clock_timestamp() + interval '250 milliseconds' \
             WHERE nhi_id = $1",
        ),
        (
            "revoked",
            "UPDATE nhi_principals SET revoked_at = clock_timestamp() WHERE nhi_id = $1",
        ),
    ];
    for (reason, change) in cases {
        let machine = fleet.machine("ai_agent").await;
        let mut holder = h.admin.begin().await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(change.to_owned()))
            .bind(machine.id)
            .execute(&mut *holder)
            .await
            .unwrap();
        let started = std::time::Instant::now();
        let request = fleet.request(&machine, None);
        let release = async {
            pause(800).await;
            holder.commit().await.unwrap();
        };
        let (answer, ()) = tokio::join!(request, release);
        // It did wait for the row, and what it then saw was the row as committed.
        assert!(started.elapsed() >= std::time::Duration::from_millis(700));
        Fleet::unauthorized(&answer);
        let denied = h.audit(machine.id, "nhi.token.denied").await;
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].3["reason"], reason);
        assert_eq!(h.audit(machine.id, "nhi.token.issued").await.len(), 0);
    }

    // The assertion itself runs out while the request waits: valid when it was presented
    // and verified, expired on the database clock once the lock is granted.
    let machine = fleet.machine("ai_agent").await;
    let mut holder = h.admin.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM nhi_principals WHERE nhi_id = $1 FOR UPDATE")
        .bind(machine.id)
        .execute(&mut *holder)
        .await
        .unwrap();
    let short = Harness::assertion_for(&machine, ECOSYSTEM, 2, &Uuid::now_v7().to_string());
    let request = h.client_credentials(ECOSYSTEM, &short, audience, None);
    let release = async {
        pause(3_000).await;
        holder.commit().await.unwrap();
    };
    let (answer, ()) = tokio::join!(request, release);
    Fleet::unauthorized(&answer);
    let denied = h.audit(machine.id, "nhi.token.denied").await;
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].3["reason"], "assertion_expired");
    assert_eq!(h.audit(machine.id, "nhi.token.issued").await.len(), 0);

    // Waiting as such costs nothing: a wait the assertion and the identity outlive.
    let mut holder = h.admin.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM nhi_principals WHERE nhi_id = $1 FOR UPDATE")
        .bind(machine.id)
        .execute(&mut *holder)
        .await
        .unwrap();
    let request = fleet.request(&machine, None);
    let release = async {
        pause(300).await;
        holder.commit().await.unwrap();
    };
    let (answer, ()) = tokio::join!(request, release);
    assert_eq!(answer.0, StatusCode::OK, "{}", answer.1);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_15_machine_identity_cannot_widen_scope_audience_or_realm() {
    let fleet = Fleet::new().await;
    let h = &fleet.h;
    let other_api = h.client(ECOSYSTEM, &["orders:read"], &[]).await;
    let admin_api = h.client(ADMIN, &["orders:read"], &[]).await;
    // Allowed `orders:read` on its own API and, by a configuration mistake, on an API of
    // the other realm.
    let machine = h
        .machine(
            ECOSYSTEM,
            "ai_agent",
            fleet.owner,
            &["orders:read"],
            &[&fleet.api.audience, &admin_api.audience],
        )
        .await;
    let request = async |audience: &str, scope: Option<&str>| {
        let assertion = Harness::assertion(&machine, ECOSYSTEM);
        h.client_credentials(ECOSYSTEM, &assertion, audience, scope)
            .await
    };
    for scope in [
        "orders:write",
        "orders:read orders:write",
        "admin:all",
        "orders:read  x",
    ] {
        let answer = request(&fleet.api.audience, Some(scope)).await;
        assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_scope");
    }
    for audience in [
        other_api.audience.as_str(),
        admin_api.audience.as_str(),
        "api:nobody",
    ] {
        let answer = request(audience, Some("orders:read")).await;
        assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_target");
    }
    // An identity is one of its realm: the other realm does not know it, with or without
    // its key on file there.
    let admin_assertion = Harness::assertion(&machine, ADMIN);
    let foreign = h
        .client_credentials(ADMIN, &admin_assertion, &admin_api.audience, None)
        .await;
    Fleet::unauthorized(&foreign);
    let key = machine.key.verifying_key().clone();
    h.machine_keys
        .0
        .lock()
        .unwrap()
        .insert((ADMIN.to_owned(), machine.id), key);
    let admin_assertion = Harness::assertion(&machine, ADMIN);
    let foreign = h
        .client_credentials(ADMIN, &admin_assertion, &admin_api.audience, None)
        .await;
    Fleet::unauthorized(&foreign);
    // An assertion made out to the other realm's endpoint is not for this one.
    let misdirected = Harness::assertion(&machine, ADMIN);
    let answer = h
        .client_credentials(ECOSYSTEM, &misdirected, &fleet.api.audience, None)
        .await;
    Fleet::unauthorized(&answer);
    // A machine token is for its audience only, and opens no other grant.
    let token = h
        .machine_token(ECOSYSTEM, &machine, &fleet.api.audience)
        .await;
    assert_eq!(
        h.online(ECOSYSTEM, &other_api.audience, &token).await.err(),
        Some(ErrorCode::InvalidToken)
    );
    assert_eq!(h.audit(machine.id, "nhi.token.issued").await.len(), 1);
    assert_eq!(h.audit(machine.id, "nhi.token.denied").await.len(), 7);
}

// ---------------------------------------------------------------------------------------
// Audit findings: who may start an impersonation, and on whose approval
// ---------------------------------------------------------------------------------------

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_14_impersonation_needs_the_operator_in_person_with_mfa() {
    let desk = Desk::new().await;
    let agent = ActClaim {
        sub: Uuid::now_v7(),
        kind: ActKind::AiAgent,
        realm: ADMIN.to_owned(),
        act: None,
    };
    let with_amr = |amr: &[&str]| ImpersonationCaller {
        amr: amr.iter().map(|method| (*method).to_owned()).collect(),
        ..desk.operator()
    };
    let refused = [
        // Somebody acting for the operator, or an operator who is itself impersonating.
        (
            ImpersonationCaller {
                act: Some(agent),
                ..desk.operator()
            },
            "delegated_caller",
        ),
        (
            ImpersonationCaller {
                imp_ro: true,
                ..desk.operator()
            },
            "delegated_caller",
        ),
        // One factor, or no record of any.
        (with_amr(&[]), "mfa_required"),
        (with_amr(&["pwd"]), "mfa_required"),
        (with_amr(&["hwk"]), "mfa_required"),
        (with_amr(&["uv"]), "mfa_required"),
        (with_amr(&["pwd", "otp"]), "mfa_required"),
        // Two factors, some time ago.
        (
            ImpersonationCaller {
                auth_time: OffsetDateTime::now_utc() - Duration::minutes(6),
                ..with_amr(&["mfa"])
            },
            "step_up_required",
        ),
    ];
    let mut expected = Vec::new();
    for (caller, reason) in refused {
        // Each with a valid approval of exactly this request, which stays unspent.
        let request_id = desk
            .file(
                &Desk::diff(&desk.form(&[]), desk.operator_sub),
                desk.approved(),
            )
            .await;
        let approval_id = request_id.to_string();
        let answer = desk
            .start_as(ADMIN, Some(caller), &[("approval_id", &approval_id)])
            .await;
        assert_refused(&answer, StatusCode::FORBIDDEN, "access_denied");
        assert_eq!(
            desk.approval_status(request_id).await,
            "approved",
            "{reason}"
        );
        expected.push(reason);
    }
    assert_eq!(desk.denials().await, expected);
    assert_eq!(desk.sessions().await, 0);
    // A session that no longer is the operator's current one is not a session at all.
    let stale = ImpersonationCaller {
        session_version: 0,
        ..desk.operator()
    };
    let answer = desk.start_as(ADMIN, Some(stale), &[]).await;
    assert_refused(&answer, StatusCode::UNAUTHORIZED, "invalid_token");

    // In person, with either kind of evidence.
    for amr in [&["mfa"][..], &["hwk", "uv"], &["pwd", "otp", "mfa"]] {
        let answer = desk.start_as(ADMIN, Some(with_amr(amr)), &[]).await;
        assert_eq!(answer.0, StatusCode::OK, "{amr:?}: {}", answer.1);
    }
    assert_eq!(desk.sessions().await, 3);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
#[expect(
    clippy::too_many_lines,
    reason = "one table of approvals that do not count"
)]
async fn sec_14_impersonation_refuses_approvals_that_are_not_for_this_request() {
    let desk = Desk::new().await;
    let h = &desk.h;
    let diff = Desk::diff(&desk.form(&[]), desk.operator_sub);
    let colleague = h.subject(ADMIN).await;
    let suspended = h.subject(ADMIN).await;
    h.suspend(suspended).await;
    let customer = h.subject(ECOSYSTEM).await;
    let other_client = h.client(ECOSYSTEM, &["orders:read"], &[]).await;
    let for_form =
        |overrides: &[(&str, &str)], operator_sub| Desk::diff(&desk.form(overrides), operator_sub);

    let unapproved: Vec<(&str, String, Approval)> = vec![
        // Not approved (yet), turned down, or past its time.
        (
            "approval_not_approved",
            diff.clone(),
            Approval {
                status: "pending",
                approvers: vec![],
                ..desk.approved()
            },
        ),
        (
            "approval_not_approved",
            diff.clone(),
            Approval {
                status: "rejected",
                ..desk.approved()
            },
        ),
        (
            "approval_not_approved",
            diff.clone(),
            Approval {
                status: "expired",
                ..desk.approved()
            },
        ),
        (
            "approval_expired",
            diff.clone(),
            Approval {
                expired: true,
                ..desk.approved()
            },
        ),
        // An approval of something else.
        (
            "approval_wrong_action",
            diff.clone(),
            Approval {
                kind: "bulk_revoke",
                ..desk.approved()
            },
        ),
        (
            "approval_missing",
            diff.clone(),
            Approval {
                realm: ECOSYSTEM,
                ..desk.approved()
            },
        ),
        // An approval of another impersonation: another subject, client, incident,
        // lifetime, scope, or another operator's request.
        (
            "approval_mismatch",
            for_form(&[("target_sub", &customer.to_string())], desk.operator_sub),
            desk.approved(),
        ),
        (
            "approval_mismatch",
            for_form(&[("client_id", &other_client.id)], desk.operator_sub),
            desk.approved(),
        ),
        (
            "approval_mismatch",
            for_form(&[("ticket", "HELP-4822")], desk.operator_sub),
            desk.approved(),
        ),
        (
            "approval_mismatch",
            for_form(&[("ttl", "900")], desk.operator_sub),
            desk.approved(),
        ),
        (
            "approval_mismatch",
            for_form(&[("scope", "orders:read")], desk.operator_sub),
            desk.approved(),
        ),
        (
            "approval_mismatch",
            for_form(&[], colleague),
            desk.approved(),
        ),
        // Approved by nobody who counts: the operator itself, whoever filed the request,
        // the subject, a suspended operator, somebody of another realm, nobody known.
        (
            "approval_without_independent_approver",
            diff.clone(),
            Approval {
                approvers: vec![desk.operator_sub],
                ..desk.approved()
            },
        ),
        (
            "approval_without_independent_approver",
            diff.clone(),
            Approval {
                requested_by: desk.approver.to_string(),
                ..desk.approved()
            },
        ),
        (
            "approval_without_independent_approver",
            diff.clone(),
            Approval {
                approvers: vec![desk.target, suspended, customer, Uuid::now_v7()],
                ..desk.approved()
            },
        ),
    ];
    let mut expected = vec!["approval_missing"];
    let answer = desk.start_on(Uuid::now_v7()).await;
    assert_refused(&answer, StatusCode::FORBIDDEN, "access_denied");
    for (reason, diff, approval) in unapproved {
        let status = approval.status;
        let request_id = desk.file(&diff, approval).await;
        let answer = desk.start_on(request_id).await;
        assert_refused(&answer, StatusCode::FORBIDDEN, "access_denied");
        // Looking at it changed nothing.
        assert_eq!(desk.approval_status(request_id).await, status, "{reason}");
        expected.push(reason);
    }
    assert_eq!(desk.denials().await, expected);
    assert_eq!(desk.sessions().await, 0);
    assert_eq!(h.audit(desk.target, "impersonation.started").await.len(), 0);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_14_impersonation_spends_the_approval_of_exactly_this_request_once() {
    let desk = Desk::new().await;
    let h = &desk.h;
    let diff = Desk::diff(&desk.form(&[]), desk.operator_sub);

    // The approval of this request, by a colleague: one session.
    let request_id = desk.file(&diff, desk.approved()).await;
    let (status, answer) = desk.start_on(request_id).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(desk.approval_status(request_id).await, "executed");
    assert_eq!(desk.sessions().await, 1);
    let started = h.audit(desk.target, "impersonation.started").await;
    assert_eq!(started.len(), 2);
    for (_, _, _, metadata) in &started {
        assert_eq!(metadata["incident"], "HELP-4821");
        assert_eq!(metadata["approval_id"], json!(request_id));
        assert_eq!(metadata["approved_by"], json!([desk.approver]));
        assert!(metadata.get("ticket_reason").is_none());
    }
    // The free-text reason is in the session row and nowhere in the audit log.
    assert_eq!(h.audit_rows_containing("customer cannot see").await, 0);
    let stored: String = sqlx::query_scalar(
        "SELECT ticket_reason FROM impersonation_sessions WHERE imp_id = $1::uuid",
    )
    .bind(text(&answer, "imp_id"))
    .fetch_one(&h.admin)
    .await
    .unwrap();
    assert_eq!(stored, "HELP-4821: customer cannot see their order");

    // Spent: the same approval starts nothing again.
    for _ in 0..2 {
        let answer = desk.start_on(request_id).await;
        assert_refused(&answer, StatusCode::FORBIDDEN, "access_denied");
    }
    assert_eq!(desk.sessions().await, 1);
    let denials = desk.denials().await;
    assert_eq!(denials[denials.len() - 2..], ["approval_already_used"; 2]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_14_one_approval_starts_one_impersonation_however_many_ask_at_once() {
    let desk = Arc::new(Desk::new().await);
    let diff = Desk::diff(&desk.form(&[]), desk.operator_sub);
    let request_id = desk.file(&diff, desk.approved()).await;
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut requests = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let (desk, barrier) = (desk.clone(), barrier.clone());
        requests.spawn(async move {
            barrier.wait().await;
            desk.start_on(request_id).await.0
        });
    }
    let statuses = requests.join_all().await;
    let started = statuses
        .iter()
        .filter(|status| **status == StatusCode::OK)
        .count();
    assert_eq!(started, 1, "{statuses:?}");
    assert!(
        statuses
            .iter()
            .all(|status| [StatusCode::OK, StatusCode::FORBIDDEN].contains(status))
    );
    assert_eq!(desk.sessions().await, 1);
    assert_eq!(desk.approval_status(request_id).await, "executed");
}

// ---------------------------------------------------------------------------------------
// Audit findings: code exchange against a concurrent logout
// ---------------------------------------------------------------------------------------

/// `(families, of which not revoked)` of `sub`.
async fn families(h: &Harness, sub: Uuid) -> (i64, i64) {
    sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE NOT revoked) FROM refresh_token_families \
         WHERE sub = $1",
    )
    .bind(sub)
    .fetch_one(&h.admin)
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_11_code_exchange_and_logout_never_leave_a_live_family() {
    let h = Arc::new(Harness::new().await);
    let app = h.client(ECOSYSTEM, &["openid"], &[]).await;
    h.set_backchannel_uri(&app).await;
    let code_for = async |sub: Uuid| {
        let (status, code) = h
            .authorize(ECOSYSTEM, &app, session(ECOSYSTEM, sub, 1), "openid")
            .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        code.expect("an authorization code")
    };
    let redeem = async |code: String| {
        let form = [
            ("grant_type", "authorization_code"),
            ("client_id", app.id.as_str()),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", VERIFIER),
        ];
        h.token(ECOSYSTEM, &form).await
    };

    // The exchange takes the subject's row lock: while a logout holds it, it waits, and
    // what it then reads is what the logout committed.
    let sub = h.subject(ECOSYSTEM).await;
    let code = code_for(sub).await;
    let mut logout = h.admin.begin().await.unwrap();
    sqlx::query("UPDATE subjects SET session_version = session_version + 1 WHERE sub = $1")
        .bind(sub)
        .execute(&mut *logout)
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let release = async {
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        logout.commit().await.unwrap();
    };
    let (answer, ()) = tokio::join!(redeem(code), release);
    assert!(started.elapsed() >= std::time::Duration::from_millis(600));
    assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_grant");
    assert_eq!(families(&h, sub).await, (0, 0));

    // Both at once, many times, in either starting order. Whichever commits first, the
    // other one sees it: a family that exists is revoked and its relying party is told.
    let (mut exchanged, mut refused) = (0, 0);
    for round in 0..40u64 {
        let sub = h.subject(ECOSYSTEM).await;
        let code = code_for(sub).await;
        let head_start = std::time::Duration::from_micros(round % 5 * 400);
        let exchange = async {
            if round % 2 == 0 {
                tokio::time::sleep(head_start).await;
            }
            redeem(code).await
        };
        let logout = async {
            if round % 2 == 1 {
                tokio::time::sleep(head_start).await;
            }
            h.logout(ECOSYSTEM, Some(session(ECOSYSTEM, sub, 1)), None)
                .await
        };
        let (token, (logout_status, logout_answer)) = tokio::join!(exchange, logout);
        assert_eq!(logout_status, StatusCode::OK, "{logout_answer}");
        assert_eq!(h.session_version(sub).await, 2);
        match token.0 {
            StatusCode::OK => {
                exchanged += 1;
                assert_eq!(families(&h, sub).await, (1, 0), "round {round}");
                assert_eq!(logout_answer["sessions_revoked"], 1, "round {round}");
                assert_eq!(logout_answer["backchannel_logout_queued"], 1);
                // The tokens the exchange handed out are dead already.
                let access_token = text(&token.1, "access_token");
                assert_eq!(
                    h.online(ECOSYSTEM, &app.audience, access_token).await.err(),
                    Some(ErrorCode::InvalidToken)
                );
                let refresh = [
                    ("grant_type", "refresh_token"),
                    ("client_id", app.id.as_str()),
                    ("refresh_token", text(&token.1, "refresh_token")),
                ];
                let answer = h.token(ECOSYSTEM, &refresh).await;
                assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_grant");
            }
            StatusCode::BAD_REQUEST => {
                refused += 1;
                assert_eq!(token.1["error"], "invalid_grant");
                assert_eq!(families(&h, sub).await, (0, 0), "round {round}");
                assert_eq!(logout_answer["sessions_revoked"], 0);
                assert_eq!(logout_answer["backchannel_logout_queued"], 0);
            }
            other => panic!("round {round}: {other} {}", token.1),
        }
    }
    assert_eq!(exchanged + refused, 40);
}

/// A user, a first-party client, and an API named by URI that the client may target.
struct Native {
    h: Harness,
    app: App,
    api: String,
    sub: Uuid,
}

impl Native {
    async fn new() -> Self {
        let h = Harness::new().await;
        let api = h.client(ECOSYSTEM, &["orders:read"], &[]).await;
        let uri = format!("https://{}.example.com/mcp", api.id);
        let rename = sqlx::query("UPDATE clients SET audience = $2 WHERE client_id = $1");
        let rename = rename.bind(&api.id).bind(&uri);
        rename.execute(&h.admin).await.unwrap();
        let scopes = ["openid", "orders:read", "orders:write"];
        let app = h.client(ECOSYSTEM, &scopes, &[&uri]).await;
        let sub = h.subject(ECOSYSTEM).await;
        Self {
            h,
            app,
            api: uri,
            sub,
        }
    }

    async fn set_client(&self, column: &str, values: &[&str]) {
        let query = format!("UPDATE clients SET {column} = $2 WHERE client_id = $1");
        let values: Vec<String> = values.iter().map(|value| (*value).to_owned()).collect();
        let query = sqlx::query(sqlx::AssertSqlSafe(query)).bind(&self.app.id);
        let query = query.bind(values);
        query.execute(&self.h.admin).await.unwrap();
    }

    fn request(challenge: &str) -> Vec<(&str, &str)> {
        vec![
            ("response_type", "code"),
            ("redirect_uri", REDIRECT_URI),
            ("scope", "openid orders:read orders:write"),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
        ]
    }

    /// `GET /authorize`: the parameters of the redirect, empty if there was none.
    async fn authorize(&self, pairs: &[(&str, &str)]) -> HashMap<String, String> {
        let pairs = [&[("client_id", self.app.id.as_str())], pairs].concat();
        let uri = format!("/realms/{ECOSYSTEM}/oauth2/authorize?{}", urlencode(&pairs));
        let mut request = Request::get(uri).body(Body::empty()).unwrap();
        (request.extensions_mut()).insert(session(ECOSYSTEM, self.sub, 1));
        let (_, location, _) = self.h.send(request).await;
        let query = location.and_then(|to| Some(to.split_once('?')?.1.to_owned()));
        let query = query.unwrap_or_default();
        let pairs = query.split('&').filter_map(|pair| pair.split_once('='));
        pairs.map(|(k, v)| (k.to_owned(), v.to_owned())).collect()
    }

    /// A code for the standard request with `extra`.
    async fn code(&self, extra: &[(&str, &str)]) -> String {
        let challenge = pkce_s256_challenge(VERIFIER);
        let request = [&Self::request(&challenge)[..], extra].concat();
        self.authorize(&request).await.remove("code").unwrap()
    }

    async fn post(
        &self,
        endpoint: &str,
        form: &[(&str, &str)],
        proof: Option<&str>,
    ) -> (StatusCode, Value) {
        let form = [&[("client_id", self.app.id.as_str())], form].concat();
        let mut request = post(&format!("/realms/{ECOSYSTEM}/oauth2/{endpoint}"), &form);
        if let Some(proof) = proof {
            (request.headers_mut()).insert("dpop", proof.parse().unwrap());
        }
        let (status, _, body) = self.h.send(request).await;
        (status, body)
    }

    async fn redeem(
        &self,
        code: &str,
        extra: &[(&str, &str)],
        proof: Option<&str>,
    ) -> (StatusCode, Value) {
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", VERIFIER),
        ];
        self.post("token", &[&form, extra].concat(), proof).await
    }

    async fn refresh(
        &self,
        tokens: &Value,
        extra: &[(&str, &str)],
        proof: Option<&str>,
    ) -> (StatusCode, Value) {
        let token = text(tokens, "refresh_token");
        let form = [("grant_type", "refresh_token"), ("refresh_token", token)];
        self.post("token", &[&form, extra].concat(), proof).await
    }
}

fn granted((status, body): (StatusCode, Value)) -> Value {
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

/// A fresh `DPoP` proof of `key` for a `POST` to `uri`.
fn proof(key: &SigningKey, uri: &str) -> String {
    let part = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let jwk = key.verifying_key().to_jwk().unwrap();
    let input = [
        part(json!({"typ": "dpop+jwt", "alg": "EdDSA", "jwk": jwk})),
        part(json!({"jti": Uuid::now_v7(), "htm": "POST", "htu": uri,
                    "iat": OffsetDateTime::now_utc().unix_timestamp()})),
    ]
    .join(".");
    let pair = aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(key.expose_pkcs8_der()).unwrap();
    let signature = URL_SAFE_NO_PAD.encode(pair.sign(input.as_bytes()));
    format!("{input}.{signature}")
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_resource_becomes_the_audience_and_stays_bound_to_the_grant() {
    let n = Native::new().await;
    let resource = [("resource", n.api.as_str())];
    let other = [("resource", "https://other.example.com/mcp")];
    let bad = StatusCode::BAD_REQUEST;

    let challenge = pkce_s256_challenge(VERIFIER);
    let refused = [&Native::request(&challenge)[..], &other].concat();
    let refused = n.authorize(&refused).await;
    assert_eq!(refused["error"], "invalid_target");
    let issuer = urlencode(&[("iss", &format!("{BASE_URL}/realms/{ECOSYSTEM}"))]);
    assert_eq!(format!("iss={}", refused["iss"]), issuer);

    let mismatched = n.redeem(&n.code(&resource).await, &other, None).await;
    assert_refused(&mismatched, bad, "invalid_target");
    // A grant for the client's own API is not one for another it could have asked for.
    let widened = n.redeem(&n.code(&[]).await, &resource, None).await;
    assert_refused(&widened, bad, "invalid_target");

    let first = granted(n.redeem(&n.code(&resource).await, &resource, None).await);
    let second = granted(n.refresh(&first, &[], None).await);
    for tokens in [&first, &second] {
        let token = text(tokens, "access_token");
        assert_eq!(claims(token)["aud"], n.api);
        // What the API does not know is left out.
        assert_eq!(claims(token)["scope"], "orders:read");
        assert!(n.h.online(ECOSYSTEM, &n.api, token).await.is_ok());
        assert!(n.h.online(ECOSYSTEM, &n.app.audience, token).await.is_err());
    }
    let mismatched = n.refresh(&second, &other, None).await;
    assert_refused(&mismatched, bad, "invalid_target");

    // An agent acts for the user at the API, named by `resource`, for four minutes.
    let agent = (n.h)
        .machine(ECOSYSTEM, "ai_agent", n.sub, &["orders:read"], &[&n.api])
        .await;
    let actor = n.h.machine_token(ECOSYSTEM, &agent, &n.api).await;
    let own = granted(n.redeem(&n.code(&[]).await, &[], None).await);
    let mut form = vec![
        ("grant_type", EXCHANGE),
        ("subject_token", text(&own, "access_token")),
        ("subject_token_type", ACCESS_TOKEN),
        ("scope", "orders:read"),
        ("resource", &n.api),
    ];
    let plain = granted(n.post("token", &form, None).await);
    assert!(plain["expires_in"].as_i64().unwrap() > 240, "{plain}");
    form.extend([
        ("actor_token", actor.as_str()),
        ("actor_token_type", ACCESS_TOKEN),
    ]);
    let delegated = granted(n.post("token", &form, None).await);
    assert_eq!(delegated["expires_in"], 240);
    let delegated = claims(text(&delegated, "access_token"));
    assert_eq!(delegated["aud"], n.api);
    assert_eq!(delegated["sub"], json!(n.sub));
    assert_eq!(delegated["act"]["sub"], json!(agent.id));
    form.push(("audience", &n.app.audience));
    let two = n.post("token", &form, None).await;
    assert_refused(&two, bad, "invalid_target");

    n.set_client("allowed_exchange_auds", &[]).await;
    let delisted = n.refresh(&second, &[], None).await;
    assert_refused(&delisted, bad, "invalid_target");
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_dpop_bound_grant_is_worth_nothing_without_its_key() {
    let n = Native::new().await;
    let endpoint = format!("{BASE_URL}/realms/{ECOSYSTEM}/oauth2/token");
    let [key, thief] = [(); 2].map(|()| SigningKey::generate(SigningAlgorithm::EdDsa).unwrap());
    let prove = |key| proof(key, &endpoint);
    let (bad, code) = (StatusCode::BAD_REQUEST, "invalid_dpop_proof");

    let once = prove(&key);
    let first = granted(n.redeem(&n.code(&[]).await, &[], Some(&once)).await);
    assert_refused(&n.refresh(&first, &[], Some(&once)).await, bad, code);
    assert_refused(&n.refresh(&first, &[], None).await, bad, code);
    let stolen = n.refresh(&first, &[], Some(&prove(&thief))).await;
    assert_refused(&stolen, bad, code);
    // None of that spent the refresh token of the rightful owner.
    let second = granted(n.refresh(&first, &[], Some(&prove(&key))).await);
    for tokens in [&first, &second] {
        assert_eq!(tokens["token_type"], "DPoP");
        let bound = claims(text(tokens, "access_token"));
        assert_eq!(bound["cnf"]["jkt"], key.kid());
    }

    let token = text(&second, "access_token");
    let answer = n.h.introspect(ECOSYSTEM, &n.app.audience, token).await;
    assert_eq!(answer["token_type"], "DPoP");
    assert_eq!(answer["cnf"]["jkt"], key.kid());
    let form = [
        ("grant_type", EXCHANGE),
        ("subject_token", token),
        ("subject_token_type", ACCESS_TOKEN),
        ("scope", "orders:read"),
        ("resource", &n.api),
    ];
    assert_refused(&n.post("token", &form, None).await, bad, code);
    let exchanged = granted(n.post("token", &form, Some(&prove(&key))).await);
    let bound = claims(text(&exchanged, "access_token"));
    assert_eq!(bound["cnf"]["jkt"], key.kid());
}

fn browser_session(sub: Uuid, amr: &str) -> BrowserSsoSession {
    let now = OffsetDateTime::now_utc();
    BrowserSsoSession {
        session_id: Uuid::now_v7().to_string(),
        realm_id: RealmId::new(ECOSYSTEM).unwrap(),
        subject_id: sub,
        session_version: 1,
        amr: vec![amr.to_owned()],
        acr: None,
        auth_time: now - Duration::seconds(5),
        expires_at: now + Duration::hours(1),
        active_rp_clients: BTreeSet::new(),
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_pushed_request_is_used_once_by_the_client_that_pushed_it() {
    let n = Native::new().await;
    let challenge = pkce_s256_challenge(VERIFIER);
    let request = Native::request(&challenge);
    let push = async || {
        let (status, pushed) = n.post("par", &request, None).await;
        assert_eq!(status, StatusCode::CREATED, "{pushed}");
        assert_eq!(pushed["expires_in"], 90);
        text(&pushed, "request_uri").to_owned()
    };
    // `response_type` is missing: refused before anything is kept.
    let (bad, refused) = n.post("par", &request[1..], None).await;
    assert_eq!(bad, StatusCode::BAD_REQUEST);
    assert_eq!(refused["error"], "unsupported_response_type");

    let uri = push().await;
    assert!(uri.starts_with("urn:ietf:params:oauth:request_uri:"));
    let foreign = Native::new().await;
    let stolen = foreign.authorize(&[("request_uri", &uri)]).await;
    assert!(stolen.is_empty(), "{stolen:?}");
    let code = n.authorize(&[("request_uri", &uri)]).await["code"].clone();
    granted(n.redeem(&code, &[], None).await);
    assert!(n.authorize(&[("request_uri", &uri)]).await.is_empty());

    // In a browser the login and consent pages read it, and only the code spends it.
    let (uri, now, state) = (push().await, OffsetDateTime::now_utc(), &n.h.state);
    let mut session = browser_session(n.sub, "passkey");
    let query = |scope: &str| {
        let pairs = [
            ("client_id", n.app.id.as_str()),
            ("request_uri", &uri),
            ("scope", scope),
        ];
        pairs.map(|(k, v)| (k.to_owned(), v.to_owned())).to_vec()
    };
    let wider = state.authorize_step(ECOSYSTEM, query("openid email"), None, None, now);
    assert_eq!(wider.await.unwrap_err().code, ErrorCode::InvalidRequest);
    let step = state.authorize_step(ECOSYSTEM, query("openid"), None, None, now);
    assert!(matches!(step.await, Ok(AuthorizeStep::RequireLogin(_))));
    let step = state.authorize_step(ECOSYSTEM, query("openid"), Some(&mut session), None, now);
    let Ok(AuthorizeStep::RequireConsent(prompt)) = step.await else {
        panic!("expected a consent prompt");
    };
    assert_eq!(prompt.scopes, ["openid"]);
    let binding = prompt.binding;
    for spent in [false, true] {
        let approve = ConsentDecision::Approve {
            binding: binding.clone(),
        };
        let step = state.decide_consent(ECOSYSTEM, query("openid"), &mut session, approve, now);
        assert_eq!(step.await.is_err(), spent);
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_device_is_let_in_once_and_only_while_the_sign_in_is_good_enough() {
    let n = Native::new().await;
    let (state, now) = (&n.h.state, OffsetDateTime::now_utc());
    let scope = [("scope", "openid")];
    let open = async || granted(n.post("device_authorization", &scope, None).await);
    let poll = async |device: &Value| {
        let grant = "urn:ietf:params:oauth:grant-type:device_code";
        let form = [
            ("grant_type", grant),
            ("device_code", text(device, "device_code")),
        ];
        n.post("token", &form, None).await
    };
    let bad = StatusCode::BAD_REQUEST;
    let mut session = browser_session(n.sub, "fed");
    let device = open().await;
    assert_eq!(device["verification_uri"], format!("{BASE_URL}/device"));
    assert_refused(&poll(&device).await, bad, "authorization_pending");
    assert_refused(&poll(&device).await, bad, "slow_down");

    // The client takes passkeys only: a federated sign-in cannot approve for it.
    let user_code = text(&device, "user_code").to_lowercase();
    let mut approve = async || {
        let decided = state.decide_device(ECOSYSTEM, &user_code, &mut session, true, now);
        decided.await.map_err(|error| error.code)
    };
    let refused = Err(ErrorCode::UnmetAuthenticationRequirements);
    assert_eq!(approve().await, refused);
    n.set_client("auth_methods", &["passkey", "google"]).await;
    assert_eq!(approve().await, Ok(()));
    assert!(session.active_rp_clients.contains(&n.app.id));
    let tokens = granted(poll(&device).await);
    assert_refused(&poll(&device).await, bad, "invalid_grant");

    // The refresh token remembers the federated sign-in through every rotation.
    let tokens = granted(n.refresh(&tokens, &[], None).await);
    n.set_client("auth_methods", &["passkey"]).await;
    assert_refused(&n.refresh(&tokens, &[], None).await, bad, "invalid_grant");
    n.set_client("auth_methods", &["passkey", "google"]).await;
    granted(n.refresh(&tokens, &[], None).await);

    let device = open().await;
    let user_code = text(&device, "user_code");
    let denied = state
        .decide_device(ECOSYSTEM, user_code, &mut session, false, now)
        .await;
    assert_eq!(denied, Ok(()));
    assert_refused(&poll(&device).await, bad, "access_denied");
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_code_asked_for_with_a_key_is_redeemed_with_that_key_only() {
    let n = Native::new().await;
    let issuer = format!("{BASE_URL}/realms/{ECOSYSTEM}/oauth2");
    let [key, thief] = [(); 2].map(|()| SigningKey::generate(SigningAlgorithm::EdDsa).unwrap());
    let at_par = |key| proof(key, &format!("{issuer}/par"));
    let at_token = |key| proof(key, &format!("{issuer}/token"));
    let (bad, refused) = (StatusCode::BAD_REQUEST, "invalid_dpop_proof");
    let challenge = pkce_s256_challenge(VERIFIER);
    let request = Native::request(&challenge);
    let named = [&request[..], &[("dpop_jkt", key.kid())]].concat();
    let malformed = [&request[..], &[("dpop_jkt", "not-a-thumbprint")]].concat();

    // A proof of another key than the one named, one made for another endpoint, and no
    // thumbprint at all.
    let two_keys = n.post("par", &named, Some(&at_par(&thief))).await;
    assert_refused(&two_keys, bad, refused);
    let elsewhere = n.post("par", &request, Some(&at_token(&key))).await;
    assert_refused(&elsewhere, bad, refused);
    let malformed_push = n.post("par", &malformed, None).await;
    assert_refused(&malformed_push, bad, "invalid_request");
    assert_eq!(n.authorize(&malformed).await["error"], "invalid_request");

    // Bound by the proof, by the parameter, and by both.
    for (form, proven) in [(&request, true), (&named, false), (&named, true)] {
        let push = async || {
            let proof = proven.then(|| at_par(&key));
            let (status, pushed) = n.post("par", form, proof.as_deref()).await;
            assert_eq!(status, StatusCode::CREATED, "{pushed}");
            let uri = text(&pushed, "request_uri").to_owned();
            n.authorize(&[("request_uri", &uri)]).await["code"].clone()
        };
        let plain = n.redeem(&push().await, &[], None).await;
        assert_refused(&plain, bad, refused);
        let stolen = n.redeem(&push().await, &[], Some(&at_token(&thief))).await;
        assert_refused(&stolen, bad, refused);
        let own = n.redeem(&push().await, &[], Some(&at_token(&key))).await;
        let tokens = granted(own);
        assert_eq!(tokens["token_type"], "DPoP");
        let access = claims(text(&tokens, "access_token"));
        assert_eq!(access["cnf"]["jkt"], key.kid());
    }
    // Without a pushed request too.
    let code = n.code(&[("dpop_jkt", key.kid())]).await;
    assert_refused(&n.redeem(&code, &[], None).await, bad, refused);
}

/// Opens a device request for `scope`, has the user of `session` approve it, and polls once
/// after `between`.
async fn device_tokens(
    n: &Native,
    scope: &str,
    session: &mut BrowserSsoSession,
    between: impl AsyncFnOnce(),
) -> (StatusCode, Value) {
    let device = granted(
        n.post("device_authorization", &[("scope", scope)], None)
            .await,
    );
    let (user_code, now) = (text(&device, "user_code"), OffsetDateTime::now_utc());
    let approved = (n.h.state).decide_device(ECOSYSTEM, user_code, session, true, now);
    approved.await.unwrap();
    between().await;
    let form = [
        ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ("device_code", text(&device, "device_code")),
    ];
    n.post("token", &form, None).await
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_client_that_no_longer_takes_passwords_ends_their_refresh_tokens() {
    let n = Native::new().await;
    let bad = StatusCode::BAD_REQUEST;
    n.set_client("auth_methods", &["password", "passkey"]).await;
    let mut session = browser_session(n.sub, "pwd");
    let tokens = granted(device_tokens(&n, "openid", &mut session, async || {}).await);
    let tokens = granted(n.refresh(&tokens, &[], None).await);
    n.set_client("auth_methods", &["passkey"]).await;
    assert_refused(&n.refresh(&tokens, &[], None).await, bad, "invalid_grant");
    // Nor does such a session sign in any more, or an approval of before count.
    n.set_client("auth_methods", &["password", "passkey"]).await;
    let tighten = async || n.set_client("auth_methods", &["passkey"]).await;
    let late = device_tokens(&n, "openid", &mut session, tighten).await;
    assert_refused(&late, bad, "invalid_grant");
    // A passkey still does, and the refusals did not spend the refresh token.
    let mut session = browser_session(n.sub, "hwk");
    granted(device_tokens(&n, "openid", &mut session, async || {}).await);
    n.set_client("auth_methods", &["password", "passkey"]).await;
    granted(n.refresh(&tokens, &[], None).await);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_scope_the_client_lost_after_the_approval_is_not_issued() {
    let n = Native::new().await;
    let mut session = browser_session(n.sub, "hwk");
    let (scope, bad) = ("openid orders:read", StatusCode::BAD_REQUEST);
    let shrink = async || n.set_client("allowed_scopes", &["openid"]).await;
    let late = device_tokens(&n, scope, &mut session, shrink).await;
    assert_refused(&late, bad, "invalid_scope");
    assert_eq!(families(&n.h, n.sub).await, (0, 0));
    let kept = device_tokens(&n, "openid", &mut session, async || {}).await;
    assert_eq!(granted(kept)["scope"], "openid");

    // The client's row is what decides, and is held: a change under way is waited for.
    let back = ["openid", "orders:read", "orders:write"];
    n.set_client("allowed_scopes", &back).await;
    let mut change = n.h.admin.begin().await.unwrap();
    let query = "UPDATE clients SET allowed_scopes = '{openid}' WHERE client_id = $1";
    let query = sqlx::query(query).bind(&n.app.id);
    query.execute(&mut *change).await.unwrap();
    let commit = async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        change.commit().await.unwrap();
    };
    let polled = device_tokens(&n, scope, &mut session, async || {});
    let (late, ()) = tokio::join!(polled, commit);
    assert_refused(&late, bad, "invalid_scope");
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_device_code_that_was_not_stored_is_not_handed_out() {
    let mut n = Native::new().await;
    let provider = |config: &OidcConfig| {
        let realm = RealmId::new(ECOSYSTEM).unwrap();
        let realms = [(realm, n.h.secrets[1].keys())];
        router(OidcState::new(config, n.h.pool.clone(), realms).unwrap())
    };
    let full = provider(&OidcConfig {
        device_verification_uri: Some(format!("{BASE_URL}/device")),
        device_store: Some(Arc::new(InMemoryRequestStore::new(1))),
        ..OidcConfig::new(BASE_URL)
    });
    let without_page = provider(&OidcConfig::new(BASE_URL));
    n.h.app = full;
    let open = async |n: &Native| {
        n.post("device_authorization", &[("scope", "openid")], None)
            .await
    };
    granted(open(&n).await);
    let refused = open(&n).await;
    let unavailable = StatusCode::SERVICE_UNAVAILABLE;
    assert_refused(&refused, unavailable, "temporarily_unavailable");
    assert!(refused.1.get("device_code").is_none());
    // Nowhere to send the user: there is no such endpoint.
    n.h.app = without_page;
    assert_eq!(open(&n).await.0, StatusCode::NOT_FOUND);
}
