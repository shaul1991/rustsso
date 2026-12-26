//! `SEC-01`, `SEC-02`, `SEC-05`, `SEC-06`, `SEC-07`, `SEC-08` end to end against a live
//! PostgreSQL 16, through the HTTP router.
//!
//! `DATABASE_URL` must name a role that owns the schema and may create roles (a superuser in
//! CI); it seeds and inspects rows. The provider itself connects as the non-superuser role
//! `rustsso_app`, so every request is subject to row-level security.
//!
//! Without `DATABASE_URL` at build time these tests are reported as ignored. In CI that is a
//! failure: see `live_tests_are_not_skipped_in_ci`.

use std::str::FromStr;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sso_crypto::hash::{pkce_s256_challenge, sha256};
use sso_crypto::{CryptoError, JwksKeyRing, SecretBytes, SigningAlgorithm, SigningKey};
use sso_domain::{Audience, ClientId, CountryCode, IdentityProvider, RealmId};
use sso_oidc::{
    AccessClaims, AuthenticatedSession, CodeLimits, ErrorCode, IdClaims, IntrospectCaller,
    IntrospectCallerKind, LoginResolution, OidcConfig, OidcState, RealmKeys, TokenUse,
    resolve_login, router,
};
use sso_storage::{DbRole, begin_realm_tx, provision_login_role, run_migrations};
use time::{Duration, OffsetDateTime};
use tokio::sync::{Barrier, OnceCell};
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "admin";
const ECOSYSTEM: &str = "ecosystem";
const BASE_URL: &str = "https://auth.example.com";
const REDIRECT_URI: &str = "https://app.example.com/auth/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const ACCESS_TTL_SECS: i64 = 300;

/// Login password of `rustsso_app`, generated per test run.
static BOOTSTRAP: OnceCell<String> = OnceCell::const_new();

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

/// Migrates, seeds the two realms and enables login for `rustsso_app`, once per test binary.
async fn bootstrap() -> &'static str {
    BOOTSTRAP
        .get_or_init(|| async {
            let admin = admin_pool().await;
            let version: String = sqlx::query_scalar("SHOW server_version_num")
                .fetch_one(&admin)
                .await
                .unwrap();
            assert!(
                version.starts_with("16") && version.len() == 6,
                "not PostgreSQL 16: {version}"
            );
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
            let password = Uuid::now_v7().simple().to_string();
            provision_login_role(&admin, DbRole::App, &password)
                .await
                .unwrap();
            admin.close().await;
            password
        })
        .await
}

/// The secrets of one realm, as a host would keep them in its secret store.
struct Secrets {
    kid: String,
    signing_pkcs8: Vec<u8>,
    mac_key: Vec<u8>,
}

impl Secrets {
    /// Fresh keys, different for every realm and every harness.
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
        RealmKeys {
            signing: ring,
            mac_key: SecretBytes::from_slice(&self.mac_key),
            logout_signing: None,
        }
    }
}

/// One provider instance serving both realms as `rustsso_app`, plus a superuser pool.
struct Harness {
    state: OidcState,
    app: Router,
    admin: PgPool,
    pool: PgPool,
    code_limits: CodeLimits,
    secrets: Arc<[Secrets; 2]>,
}

impl Harness {
    async fn new() -> Self {
        Self::with_limits(CodeLimits::default()).await
    }

    async fn with_limits(code_limits: CodeLimits) -> Self {
        let password = bootstrap().await;
        let options = PgConnectOptions::from_str(&database_url())
            .unwrap()
            .username(DbRole::App.name())
            .password(password);
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(options)
            .await
            .unwrap();
        let (current_user, unrestricted): (String, bool) = sqlx::query_as(
            "SELECT rolname::text, rolsuper OR rolbypassrls FROM pg_roles \
             WHERE rolname = current_user",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            (current_user.as_str(), unrestricted),
            ("rustsso_app", false)
        );

        let secrets = Arc::new([Secrets::generate(), Secrets::generate()]);
        Self::start(pool, admin_pool().await, code_limits, secrets)
    }

    fn start(
        pool: PgPool,
        admin: PgPool,
        code_limits: CodeLimits,
        secrets: Arc<[Secrets; 2]>,
    ) -> Self {
        let config = OidcConfig {
            base_url: BASE_URL.to_owned(),
            refresh_ttl: Duration::days(30),
            code_limits,
            ..OidcConfig::new(String::new())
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
            code_limits,
            secrets,
        }
    }

    /// The provider after a process restart: the same database and the same secrets, and
    /// nothing of what the old process had in memory.
    fn restarted(&self) -> Self {
        Self::start(
            self.pool.clone(),
            self.admin.clone(),
            self.code_limits,
            self.secrets.clone(),
        )
    }

    /// Registers a first-party client that serves `KR` only and returns it.
    async fn client(&self, realm: &str) -> Client {
        self.client_with(
            realm,
            json!({"supported_regions": ["KR"], "cross_region_access": "deny"}),
        )
        .await
    }

    async fn client_with(&self, realm: &str, region_policy: Value) -> Client {
        let id = format!("c-{}", Uuid::now_v7().simple());
        let client = Client {
            audience: format!("api:{id}"),
            id,
        };
        sqlx::query(
            "INSERT INTO clients (client_id, realm_id, tier, audience, redirect_uris, \
                 allowed_scopes, region_policy_json, auth_methods, access_ttl_sec, config_sha256) \
             VALUES ($1, $2, 'first_party', $3, $4, $5, $6, '{passkey}', $7, repeat('0', 64))",
        )
        .bind(&client.id)
        .bind(realm)
        .bind(&client.audience)
        .bind(vec![REDIRECT_URI.to_owned()])
        .bind(vec![
            "openid".to_owned(),
            "orders:read".to_owned(),
            "orders:write".to_owned(),
        ])
        .bind(region_policy)
        .bind(i32::try_from(ACCESS_TTL_SECS).unwrap())
        .execute(&self.admin)
        .await
        .unwrap();
        client
    }

    async fn subject(&self, realm: &str, home_region: &str) -> Uuid {
        let sub = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country, locale) \
             VALUES ($1, $2, 'active', $3, 'KR', 'ko-KR')",
        )
        .bind(sub)
        .bind(realm)
        .bind(home_region)
        .execute(&self.admin)
        .await
        .unwrap();
        sub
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

    /// `GET /authorize` as `session`. Returns the status and the redirect's query parameters
    /// (empty when the response is not a redirect).
    async fn authorize(
        &self,
        realm: &str,
        session: Option<AuthenticatedSession>,
        params: &[(&str, &str)],
    ) -> (StatusCode, Vec<(String, String)>) {
        let uri = format!("/realms/{realm}/oauth2/authorize?{}", urlencode(params));
        let mut request = Request::get(uri).body(Body::empty()).unwrap();
        if let Some(session) = session {
            request.extensions_mut().insert(session);
        }
        let (status, location, _) = self.send(request).await;
        let query = location.map(|location| {
            let (target, query) = location.split_once('?').unwrap();
            assert_eq!(target, REDIRECT_URI);
            query
                .split('&')
                .map(|pair| pair.split_once('=').unwrap())
                .map(|(name, value)| (name.to_owned(), urldecode(value)))
                .collect()
        });
        (status, query.unwrap_or_default())
    }

    async fn post(
        &self,
        realm: &str,
        endpoint: &str,
        form: &[(&str, &str)],
    ) -> (StatusCode, Value) {
        let request = Request::post(format!("/realms/{realm}/oauth2/{endpoint}"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(urlencode(form)))
            .unwrap();
        let (status, _, body) = self.send(request).await;
        (status, body)
    }

    /// Runs `/authorize` for `sub` and returns the code.
    async fn code(&self, realm: &str, client: &Client, sub: Uuid, scope: &str) -> String {
        let (status, query) = self
            .authorize(
                realm,
                Some(session(realm, sub)),
                &authorize_params(client, scope),
            )
            .await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{query:?}");
        assert_eq!(
            param(&query, "iss"),
            Some(format!("{BASE_URL}/realms/{realm}").as_str())
        );
        assert_eq!(param(&query, "state"), Some("st-1"));
        param(&query, "code")
            .expect("an authorization code")
            .to_owned()
    }

    async fn exchange(&self, realm: &str, client: &Client, code: &str) -> (StatusCode, Value) {
        let form = [
            ("grant_type", "authorization_code"),
            ("client_id", client.id.as_str()),
            ("code", code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", VERIFIER),
        ];
        self.post(realm, "token", &form).await
    }

    /// Full code flow; returns the token response.
    async fn sign_in(&self, realm: &str, client: &Client, sub: Uuid, scope: &str) -> Value {
        let code = self.code(realm, client, sub, scope).await;
        let (status, tokens) = self.exchange(realm, client, &code).await;
        assert_eq!(status, StatusCode::OK, "{tokens}");
        tokens
    }

    async fn refresh(&self, realm: &str, client: &Client, token: &str) -> (StatusCode, Value) {
        let form = [
            ("grant_type", "refresh_token"),
            ("client_id", client.id.as_str()),
            ("refresh_token", token),
        ];
        self.post(realm, "token", &form).await
    }

    /// `POST /introspect` as `client`, authenticated by the host for `realm`.
    async fn introspect(&self, realm: &str, client: &Client, token: &str) -> Value {
        let caller = client_caller(realm, &client.id);
        let (status, body) = self.introspect_as(realm, Some(caller), token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    /// `POST /introspect` with whatever caller the host established, if any.
    async fn introspect_as(
        &self,
        realm: &str,
        caller: Option<IntrospectCaller>,
        token: &str,
    ) -> (StatusCode, Value) {
        let mut request = Request::post(format!("/realms/{realm}/oauth2/introspect"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(urlencode(&[("token", token)])))
            .unwrap();
        if let Some(caller) = caller {
            request.extensions_mut().insert(caller);
        }
        let (status, _, body) = self.send(request).await;
        (status, body)
    }

    /// What a resource server with `client`'s audience sees: `Ok` iff the token is live.
    async fn online(
        &self,
        realm: &str,
        client: &Client,
        access_token: &str,
    ) -> Result<(), ErrorCode> {
        self.state
            .verify_access_token_online(
                realm,
                &client.audience,
                access_token,
                OffsetDateTime::now_utc(),
            )
            .await
            .map(drop)
            .map_err(|error| error.code)
    }

    async fn bump_session_version(&self, sub: Uuid) {
        sqlx::query("UPDATE subjects SET session_version = session_version + 1 WHERE sub = $1")
            .bind(sub)
            .execute(&self.admin)
            .await
            .unwrap();
    }

    /// `(revoked, revoke_reason)` of every refresh token family of `sub`.
    async fn families(&self, sub: Uuid) -> Vec<(bool, Option<String>)> {
        sqlx::query_as(
            "SELECT revoked, revoke_reason FROM refresh_token_families WHERE sub = $1 \
             ORDER BY created_at",
        )
        .bind(sub)
        .fetch_all(&self.admin)
        .await
        .unwrap()
    }

    async fn audit_count(&self, sub: Uuid, event_type: &str, outcome: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM audit_events \
             WHERE subject_sub = $1 AND event_type = $2 AND outcome = $3",
        )
        .bind(sub)
        .bind(event_type)
        .bind(outcome)
        .fetch_one(&self.admin)
        .await
        .unwrap()
    }
}

struct Client {
    id: String,
    audience: String,
}

fn session(realm: &str, sub: Uuid) -> AuthenticatedSession {
    session_at(realm, sub, 1)
}

/// A session established while the subject was on `session_version`.
fn session_at(realm: &str, sub: Uuid, session_version: i64) -> AuthenticatedSession {
    AuthenticatedSession {
        realm: RealmId::new(realm).unwrap(),
        sub,
        session_version,
        auth_time: OffsetDateTime::now_utc() - Duration::seconds(5),
        acr: Some("urn:rustsso:acr:passkey".to_owned()),
        ip_country: None,
    }
}

fn client_caller(realm: &str, client_id: &str) -> IntrospectCaller {
    IntrospectCaller {
        realm: RealmId::new(realm).unwrap(),
        kind: IntrospectCallerKind::Client {
            client_id: ClientId::new(client_id).unwrap(),
        },
    }
}

fn resource_server(realm: &str, audience: &str) -> IntrospectCaller {
    IntrospectCaller {
        realm: RealmId::new(realm).unwrap(),
        kind: IntrospectCallerKind::ResourceServer {
            audience: Audience::new(audience).unwrap(),
        },
    }
}

fn authorize_params<'a>(client: &'a Client, scope: &'a str) -> Vec<(&'a str, &'a str)> {
    static CHALLENGE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    vec![
        ("response_type", "code"),
        ("client_id", client.id.as_str()),
        ("redirect_uri", REDIRECT_URI),
        ("scope", scope),
        ("state", "st-1"),
        ("nonce", "n-1"),
        (
            "code_challenge",
            CHALLENGE.get_or_init(|| pkce_s256_challenge(VERIFIER)),
        ),
        ("code_challenge_method", "S256"),
    ]
}

/// `params` with `name` replaced (`Some`) or removed (`None`).
fn with<'a>(
    mut params: Vec<(&'a str, &'a str)>,
    name: &'a str,
    value: Option<&'a str>,
) -> Vec<(&'a str, &'a str)> {
    params.retain(|(existing, _)| *existing != name);
    params.extend(value.map(|value| (name, value)));
    params
}

fn param<'a>(query: &'a [(String, String)], name: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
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

fn urldecode(value: &str) -> String {
    let mut bytes = Vec::with_capacity(value.len());
    let mut rest = value.as_bytes();
    while let [first, tail @ ..] = rest {
        if *first == b'%' {
            let hex = std::str::from_utf8(&tail[..2]).unwrap();
            bytes.push(u8::from_str_radix(hex, 16).unwrap());
            rest = &tail[2..];
        } else {
            bytes.push(*first);
            rest = tail;
        }
    }
    String::from_utf8(bytes).unwrap()
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field]
        .as_str()
        .unwrap_or_else(|| panic!("no `{field}` in {value}"))
}

fn assert_invalid_grant(answer: &(StatusCode, Value)) {
    assert_eq!(answer.0, StatusCode::BAD_REQUEST, "{}", answer.1);
    assert_eq!(answer.1["error"], "invalid_grant", "{}", answer.1);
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
async fn code_flow_issues_tokens_bound_to_realm_client_and_subject() {
    let h = Harness::new().await;
    let client = h.client(ECOSYSTEM).await;
    let sub = h.subject(ECOSYSTEM, "KR").await;

    let params = with(
        authorize_params(&client, "openid orders:read"),
        "ui_locales",
        Some("ja-JP"),
    );
    let (status, query) = h
        .authorize(ECOSYSTEM, Some(session(ECOSYSTEM, sub)), &params)
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (status, tokens) = h
        .exchange(ECOSYSTEM, &client, param(&query, "code").unwrap())
        .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(tokens["expires_in"], ACCESS_TTL_SECS);
    assert_eq!(tokens["scope"], "openid orders:read");

    // Taken after issuance: a token is not valid before its own `nbf`.
    let now = OffsetDateTime::now_utc();
    let issuer = format!("{BASE_URL}/realms/{ECOSYSTEM}");
    let access: AccessClaims = h
        .state
        .verify_access_token(
            ECOSYSTEM,
            &client.audience,
            text(&tokens, "access_token"),
            now,
        )
        .unwrap();
    assert_eq!((access.iss.as_str(), access.sub), (issuer.as_str(), sub));
    assert_eq!(
        (access.aud.as_str(), access.client_id.as_str()),
        (client.audience.as_str(), client.id.as_str())
    );
    assert_eq!(access.exp - access.iat, ACCESS_TTL_SECS);
    assert!(access.exp - access.iat <= 900);
    assert_eq!(access.token_use, TokenUse::Access);

    let policy = sso_crypto::VerificationPolicy::new(&issuer, &client.id).unwrap();
    let id: IdClaims = h
        .state
        .key_ring(ECOSYSTEM)
        .unwrap()
        .read()
        .unwrap()
        .verify(text(&tokens, "id_token"), &policy, now)
        .unwrap();
    assert_eq!(
        (id.sub, id.nonce.as_deref(), id.locale.as_str()),
        (sub, Some("n-1"), "ja-JP")
    );
    assert_eq!(id.acr.as_deref(), Some("urn:rustsso:acr:passkey"));
    assert_eq!(id.token_use, TokenUse::Id);

    // Only the SHA-256 of the refresh token is stored.
    let refresh_token = text(&tokens, "refresh_token");
    let stored: Vec<u8> =
        sqlx::query_scalar("SELECT current_token_hash FROM refresh_token_families WHERE sub = $1")
            .bind(sub)
            .fetch_one(&h.admin)
            .await
            .unwrap();
    assert_eq!(stored, sha256(refresh_token.as_bytes()));

    let introspected = h
        .introspect(ECOSYSTEM, &client, text(&tokens, "access_token"))
        .await;
    assert_eq!(introspected["active"], true);
    assert_eq!(introspected["sub"], sub.to_string());
    assert_eq!(introspected["aud"], client.audience);

    assert_eq!(h.audit_count(sub, "oauth.authorize", "allow").await, 1);
    assert_eq!(h.audit_count(sub, "token.issue", "allow").await, 1);
}

/// `SEC-05` over HTTP: no redirect and no code for anything but the registered URI.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_05_open_redirect_attempts_get_400() {
    let h = Harness::new().await;
    let client = h.client(ECOSYSTEM).await;
    let sub = h.subject(ECOSYSTEM, "KR").await;
    let attacks = [
        "https://evil.com/auth/callback",
        "https://app.example.com.evil.com/auth/callback",
        "https://evil.app.example.com/auth/callback",
        "https://app.example.com@evil.com/auth/callback",
        "https://app.example.com/auth/callback/../../evil",
        "https://app.example.com/auth/callback%2F..%2Fevil",
        "https://app.example.com/auth/callback#frag",
        "https://app.example.com/auth/callback?next=https://evil.com",
        "https://app.example.com/auth/callback/",
        "http://app.example.com/auth/callback",
        "*",
    ];
    for attack in attacks {
        let params = with(
            authorize_params(&client, "openid"),
            "redirect_uri",
            Some(attack),
        );
        let request = Request::get(format!(
            "/realms/{ECOSYSTEM}/oauth2/authorize?{}",
            urlencode(&params)
        ));
        let mut request = request.body(Body::empty()).unwrap();
        request.extensions_mut().insert(session(ECOSYSTEM, sub));
        let (status, location, body) = h.send(request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{attack}");
        assert_eq!(location, None, "{attack}");
        assert_eq!(body["error"], "invalid_request", "{attack}");
    }
    assert_eq!(h.audit_count(sub, "oauth.authorize", "allow").await, 0);

    // The registered URI still works, and the token endpoint insists on the same string.
    let code = h.code(ECOSYSTEM, &client, sub, "openid").await;
    let form = [
        ("grant_type", "authorization_code"),
        ("client_id", client.id.as_str()),
        ("code", code.as_str()),
        ("redirect_uri", "https://app.example.com/auth/callback/"),
        ("code_verifier", VERIFIER),
    ];
    assert_invalid_grant(&h.post(ECOSYSTEM, "token", &form).await);
}

/// `SEC-06`: PKCE downgrade and bypass attempts, and a wrong verifier.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_06_pkce_is_mandatory_and_s256_only() {
    let h = Harness::new().await;
    let client = h.client(ECOSYSTEM).await;
    let sub = h.subject(ECOSYSTEM, "KR").await;

    let base = || authorize_params(&client, "openid");
    let downgrades = [
        with(base(), "code_challenge_method", Some("plain")),
        with(
            with(base(), "code_challenge_method", Some("plain")),
            "code_challenge",
            Some(VERIFIER),
        ),
        with(base(), "code_challenge_method", None),
        with(base(), "code_challenge", None),
        with(
            with(base(), "code_challenge", None),
            "code_challenge_method",
            None,
        ),
        with(base(), "code_challenge", Some("")),
    ];
    for params in downgrades {
        let (status, query) = h
            .authorize(ECOSYSTEM, Some(session(ECOSYSTEM, sub)), &params)
            .await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{params:?}");
        assert_eq!(
            param(&query, "error"),
            Some("invalid_request"),
            "{params:?}"
        );
        assert_eq!(param(&query, "code"), None, "{params:?}");
    }

    // A wrong verifier fails and burns the code: the right one no longer works afterwards.
    let code = h.code(ECOSYSTEM, &client, sub, "openid").await;
    let wrong = "A".repeat(43);
    for verifier in [
        wrong.as_str(),
        "short",
        pkce_s256_challenge(VERIFIER).as_str(),
    ] {
        let code = if verifier == wrong {
            code.clone()
        } else {
            h.code(ECOSYSTEM, &client, sub, "openid").await
        };
        let form = [
            ("grant_type", "authorization_code"),
            ("client_id", client.id.as_str()),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", verifier),
        ];
        assert_invalid_grant(&h.post(ECOSYSTEM, "token", &form).await);
    }
    assert_invalid_grant(&h.exchange(ECOSYSTEM, &client, &code).await);
    assert_eq!(h.families(sub).await.len(), 0);

    // Missing verifier.
    let code = h.code(ECOSYSTEM, &client, sub, "openid").await;
    let form = [
        ("grant_type", "authorization_code"),
        ("client_id", client.id.as_str()),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT_URI),
    ];
    let (status, body) = h.post(ECOSYSTEM, "token", &form).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_request"))
    );
}

/// `SEC-06`: a code presented again by its client revokes everything issued for it, the
/// access token included. Nobody else can trigger that.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_06_code_replay_revokes_the_issued_family_and_its_access_token() {
    let h = Harness::new().await;
    let (client, other_client) = (h.client(ECOSYSTEM).await, h.client(ECOSYSTEM).await);
    let admin_client = h.client(ADMIN).await;
    let sub = h.subject(ECOSYSTEM, "KR").await;
    let bystander = h.sign_in(ECOSYSTEM, &client, sub, "openid").await;

    // Another client cannot spend the code, and trying does not burn it.
    let code = h.code(ECOSYSTEM, &client, sub, "openid").await;
    assert_invalid_grant(&h.exchange(ECOSYSTEM, &other_client, &code).await);
    let (status, tokens) = h.exchange(ECOSYSTEM, &client, &code).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let (access_token, refresh_token) = (
        text(&tokens, "access_token"),
        text(&tokens, "refresh_token"),
    );
    assert_eq!(
        h.introspect(ECOSYSTEM, &client, refresh_token).await["active"],
        true
    );
    assert_eq!(h.online(ECOSYSTEM, &client, access_token).await, Ok(()));

    // Replays by another client or in another realm are refused and revoke nothing.
    assert_invalid_grant(&h.exchange(ECOSYSTEM, &other_client, &code).await);
    assert_invalid_grant(&h.exchange(ADMIN, &admin_client, &code).await);
    assert_eq!(h.families(sub).await, [(false, None), (false, None)]);
    assert_eq!(h.audit_count(sub, "token.code_replay", "deny").await, 0);
    assert_eq!(
        h.introspect(ECOSYSTEM, &client, access_token).await["active"],
        true
    );

    // A replay by the owning client does.
    for _ in 0..2 {
        assert_invalid_grant(&h.exchange(ECOSYSTEM, &client, &code).await);
    }
    assert_eq!(
        h.families(sub).await,
        [
            (false, None),
            (true, Some("authorization_code_replay".to_owned()))
        ]
    );
    assert_eq!(h.audit_count(sub, "token.code_replay", "deny").await, 1);
    assert_invalid_grant(&h.refresh(ECOSYSTEM, &client, refresh_token).await);
    for token in [access_token, refresh_token] {
        assert_eq!(
            h.introspect(ECOSYSTEM, &client, token).await["active"],
            false
        );
    }
    let rs = resource_server(ECOSYSTEM, &client.audience);
    let (_, body) = h.introspect_as(ECOSYSTEM, Some(rs), access_token).await;
    assert_eq!(body["active"], false);
    // The signature is still good, so only the online check refuses the access token.
    assert!(
        h.state
            .verify_access_token(
                ECOSYSTEM,
                &client.audience,
                access_token,
                OffsetDateTime::now_utc()
            )
            .is_ok()
    );
    assert_eq!(
        h.online(ECOSYSTEM, &client, access_token).await,
        Err(ErrorCode::InvalidToken)
    );

    // The subject's other session is untouched.
    assert_eq!(
        h.online(ECOSYSTEM, &client, text(&bystander, "access_token"))
            .await,
        Ok(())
    );
    let (status, _) = h
        .refresh(ECOSYSTEM, &client, text(&bystander, "refresh_token"))
        .await;
    assert_eq!(status, StatusCode::OK);
}

/// `SEC-06`: concurrent exchanges of one code. Exactly one gets tokens; the others are
/// replays, so those tokens are revoked again. Never zero winners, never two.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_06_twenty_parallel_exchanges_of_one_code_issue_exactly_once() {
    const PARALLEL: usize = 20;
    let h = Arc::new(Harness::new().await);
    let client = Arc::new(h.client(ECOSYSTEM).await);
    let sub = h.subject(ECOSYSTEM, "KR").await;
    let code = h.code(ECOSYSTEM, &client, sub, "openid").await;

    let barrier = Arc::new(Barrier::new(PARALLEL));
    let attempts: Vec<_> = (0..PARALLEL)
        .map(|_| {
            let (h, client, barrier) = (h.clone(), client.clone(), barrier.clone());
            let code = code.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                h.exchange(ECOSYSTEM, &client, &code).await
            })
        })
        .collect();
    let mut winners = Vec::new();
    let mut losers = 0;
    for attempt in attempts {
        let (status, body) = attempt.await.unwrap();
        if status == StatusCode::OK {
            winners.push(body);
        } else {
            assert_invalid_grant(&(status, body));
            losers += 1;
        }
    }
    assert_eq!((winners.len(), losers), (1, PARALLEL - 1));
    assert_eq!(h.audit_count(sub, "token.issue", "allow").await, 1);

    // Every loser waited for the winner's commit; the first of them found the family and
    // revoked it, which is the one replay event recorded against the subject.
    assert_eq!(
        h.families(sub).await,
        [(true, Some("authorization_code_replay".to_owned()))]
    );
    assert_eq!(h.audit_count(sub, "token.code_replay", "deny").await, 1);
    let (access_token, refresh_token) = (
        text(&winners[0], "access_token"),
        text(&winners[0], "refresh_token"),
    );
    assert_invalid_grant(&h.refresh(ECOSYSTEM, &client, refresh_token).await);
    assert_eq!(
        h.introspect(ECOSYSTEM, &client, access_token).await["active"],
        false
    );
    assert_eq!(
        h.online(ECOSYSTEM, &client, access_token).await,
        Err(ErrorCode::InvalidToken)
    );
}

async fn blocked_request(admin: &PgPool, blocker: i32, lock_type: &str) -> i32 {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let waiting = sqlx::query_scalar(
                "SELECT pid FROM pg_locks WHERE NOT granted AND locktype = $1 \
                 AND $2 = ANY(pg_blocking_pids(pid))",
            )
            .bind(lock_type)
            .bind(blocker)
            .fetch_optional(admin)
            .await
            .unwrap();
            if let Some(pid) = waiting {
                return pid;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no request waited on {lock_type} behind {blocker}"))
}

/// Hold the first INSERT at its client FK check, with the family still invisible.
/// Release it only once the other instance is queued on the first transaction's lock.
async fn race_code_exchanges(
    first: &Harness,
    second: &Harness,
    client: &Client,
    code: &str,
) -> (StatusCode, Value) {
    let mut gate = first.admin.begin().await.unwrap();
    let gate_pid =
        sqlx::query_scalar("SELECT pg_backend_pid() FROM clients WHERE client_id = $1 FOR UPDATE")
            .bind(&client.id)
            .fetch_one(&mut *gate)
            .await
            .unwrap();

    let first_request = first.exchange(ECOSYSTEM, client, code);
    tokio::pin!(first_request);
    let first_pid = tokio::select! {
        pid = blocked_request(&first.admin, gate_pid, "transactionid") => pid,
        _ = &mut first_request => panic!("first exchange finished before inserting a family"),
    };
    let second_request = second.exchange(ECOSYSTEM, client, code);
    tokio::pin!(second_request);
    tokio::select! {
        _ = blocked_request(&first.admin, first_pid, "advisory") => {},
        _ = &mut second_request => panic!("second exchange missed the uncommitted family"),
    }
    gate.rollback().await.unwrap();
    let (first_answer, second_answer) = tokio::join!(first_request, second_request);
    assert_invalid_grant(&second_answer);
    first_answer
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_06_cross_instance_replay_waits_for_issue_commit() {
    let issuer = Harness::new().await;
    let other = issuer.restarted();
    let client = issuer.client(ECOSYSTEM).await;
    let sub = issuer.subject(ECOSYSTEM, "KR").await;
    let code = issuer.code(ECOSYSTEM, &client, sub, "openid").await;

    let (status, tokens) = race_code_exchanges(&issuer, &other, &client, &code).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        issuer.families(sub).await,
        [(true, Some("authorization_code_replay".to_owned()))]
    );
    assert_eq!(issuer.audit_count(sub, "token.issue", "allow").await, 1);
    assert_eq!(
        issuer.audit_count(sub, "token.code_replay", "deny").await,
        1
    );
    assert_eq!(
        other
            .online(ECOSYSTEM, &client, text(&tokens, "access_token"))
            .await,
        Err(ErrorCode::InvalidToken)
    );
    assert_invalid_grant(
        &issuer
            .refresh(ECOSYSTEM, &client, text(&tokens, "refresh_token"))
            .await,
    );
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_06_cross_instance_replay_before_issue_prevents_redemption() {
    let issuer = Harness::new().await;
    let other = issuer.restarted();
    let client = issuer.client(ECOSYSTEM).await;
    let sub = issuer.subject(ECOSYSTEM, "KR").await;
    let code = issuer.code(ECOSYSTEM, &client, sub, "openid").await;

    assert_invalid_grant(&race_code_exchanges(&other, &issuer, &client, &code).await);
    assert_invalid_grant(&other.exchange(ECOSYSTEM, &client, &code).await);
    assert_eq!(issuer.audit_count(sub, "token.issue", "allow").await, 0);
    assert_eq!(
        issuer.families(sub).await,
        [(
            true,
            Some("authorization_code_replay_before_issue".to_owned())
        )]
    );

    // There was no relying-party session. Even a registered logout URI needs no delivery.
    sqlx::query("UPDATE clients SET backchannel_logout_uri = $2 WHERE client_id = $1")
        .bind(&client.id)
        .bind("https://app.example.com/logout")
        .execute(&issuer.admin)
        .await
        .unwrap();
    let mut logout = Request::post(format!("/realms/{ECOSYSTEM}/oauth2/logout"))
        .body(Body::empty())
        .unwrap();
    logout.extensions_mut().insert(session(ECOSYSTEM, sub));
    let (status, _, answer) = issuer.send(logout).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["sessions_revoked"], 0);
    assert_eq!(answer["backchannel_logout_queued"], 0);
}

/// Blocker 1: everything a sign-in produced is tied to the subject's `session_version`.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn session_version_bump_ends_sessions_codes_and_tokens() {
    let h = Harness::new().await;
    let client = h.client(ECOSYSTEM).await;
    let sub = h.subject(ECOSYSTEM, "KR").await;
    let tokens = h.sign_in(ECOSYSTEM, &client, sub, "openid").await;
    let (access_token, refresh_token) = (
        text(&tokens, "access_token"),
        text(&tokens, "refresh_token"),
    );
    let pending_code = h.code(ECOSYSTEM, &client, sub, "openid").await;
    let rs = || Some(resource_server(ECOSYSTEM, &client.audience));
    for token in [access_token, refresh_token] {
        assert_eq!(
            h.introspect(ECOSYSTEM, &client, token).await["active"],
            true
        );
    }
    assert_eq!(
        h.introspect_as(ECOSYSTEM, rs(), access_token).await.1["active"],
        true
    );
    assert_eq!(h.online(ECOSYSTEM, &client, access_token).await, Ok(()));
    // A session claiming a version the subject has not reached is no session either.
    let params = authorize_params(&client, "openid");
    let login_required = async |session: AuthenticatedSession| {
        let (status, query) = h.authorize(ECOSYSTEM, Some(session), &params).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(
            (param(&query, "error"), param(&query, "code")),
            (Some("login_required"), None)
        );
    };
    login_required(session_at(ECOSYSTEM, sub, 2)).await;

    h.bump_session_version(sub).await;

    // The old browser session, the pending code and the refresh token are all dead.
    login_required(session_at(ECOSYSTEM, sub, 1)).await;
    assert_invalid_grant(&h.exchange(ECOSYSTEM, &client, &pending_code).await);
    for _ in 0..2 {
        assert_invalid_grant(&h.refresh(ECOSYSTEM, &client, refresh_token).await);
    }
    assert_eq!(h.families(sub).await, [(false, None)]);
    assert_eq!(h.audit_count(sub, "token.issue", "allow").await, 1);
    assert_eq!(h.audit_count(sub, "token.refresh", "allow").await, 0);
    // So are both tokens, for the client and for the resource server.
    for token in [access_token, refresh_token] {
        assert_eq!(
            h.introspect(ECOSYSTEM, &client, token).await["active"],
            false
        );
    }
    assert_eq!(
        h.introspect_as(ECOSYSTEM, rs(), access_token).await.1["active"],
        false
    );
    assert_eq!(
        h.online(ECOSYSTEM, &client, access_token).await,
        Err(ErrorCode::InvalidToken)
    );

    // Signing in again on the new version works, and carries that version.
    let (status, query) = h
        .authorize(ECOSYSTEM, Some(session_at(ECOSYSTEM, sub, 2)), &params)
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{query:?}");
    let (status, fresh) = h
        .exchange(ECOSYSTEM, &client, param(&query, "code").unwrap())
        .await;
    assert_eq!(status, StatusCode::OK, "{fresh}");
    let claims = h
        .state
        .verify_access_token_online(
            ECOSYSTEM,
            &client.audience,
            text(&fresh, "access_token"),
            OffsetDateTime::now_utc(),
        )
        .await
        .unwrap();
    assert_eq!(claims.sv, Some(2));
    let (status, rotated) = h
        .refresh(ECOSYSTEM, &client, text(&fresh, "refresh_token"))
        .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");

    // A second bump ends that one too, including a refresh token nobody has used yet.
    h.bump_session_version(sub).await;
    assert_invalid_grant(
        &h.refresh(ECOSYSTEM, &client, text(&rotated, "refresh_token"))
            .await,
    );
    assert_eq!(
        h.introspect(ECOSYSTEM, &client, text(&rotated, "access_token"))
            .await["active"],
        false
    );
}

/// Blocker 2: only a token this server issued can get a family revoked. Knowing a family
/// id is not enough.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_07_forged_refresh_tokens_cannot_revoke_a_family() {
    let h = Harness::new().await;
    let client = h.client(ECOSYSTEM).await;
    let sub = h.subject(ECOSYSTEM, "KR").await;
    let tokens = h
        .sign_in(ECOSYSTEM, &client, sub, "openid orders:read")
        .await;
    let genuine = text(&tokens, "refresh_token");

    // `family_id (16) || sub (16) || session_version (8) || nonce (32)`, scope, tag.
    let parts: Vec<&str> = genuine.split('.').collect();
    let [head, scope, tag] = parts[..] else {
        panic!("three parts expected: {genuine}");
    };
    let head = URL_SAFE_NO_PAD.decode(head).unwrap();
    assert_eq!(head.len(), 72);
    let random = |len: usize| -> Vec<u8> {
        (0..len.div_ceil(16))
            .flat_map(|_| sha256(Uuid::now_v7().as_bytes()))
            .take(len)
            .collect()
    };
    let encode = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
    let with_head = |range: std::ops::Range<usize>, bytes: &[u8]| {
        let mut forged = head.clone();
        forged[range].copy_from_slice(bytes);
        encode(&forged)
    };

    let forgeries = [
        // The real family id (and subject) followed by made-up bytes.
        format!("{}.{scope}.{tag}", with_head(40..72, &random(32))),
        format!(
            "{}.{scope}.{}",
            with_head(40..72, &random(32)),
            encode(&random(32))
        ),
        format!(
            "{}.{scope}.{}",
            with_head(16..72, &random(56)),
            encode(&random(32))
        ),
        // The real token with one field changed: tag, scope, session version, subject.
        format!("{}.{scope}.{}", encode(&head), encode(&random(32))),
        format!("{}.{}.{tag}", encode(&head), encode(b"openid orders:write")),
        format!("{}.{scope}.{tag}", with_head(32..40, &2_i64.to_be_bytes())),
        format!("{}.{scope}.{tag}", with_head(16..32, &random(16))),
        // Truncated, padded and plain garbage.
        format!("{}.{scope}", encode(&head)),
        format!("{genuine}.{tag}"),
        encode(&head[..16]),
        Uuid::from_slice(&head[..16]).unwrap().to_string(),
        "garbage".to_owned(),
    ];
    for forged in &forgeries {
        assert_ne!(forged, genuine);
        assert_invalid_grant(&h.refresh(ECOSYSTEM, &client, forged).await);
        let form = [("client_id", client.id.as_str()), ("token", forged)];
        assert_eq!(h.post(ECOSYSTEM, "revoke", &form).await.0, StatusCode::OK);
        assert_eq!(
            h.introspect(ECOSYSTEM, &client, forged).await["active"],
            false,
            "{forged}"
        );
        assert_eq!(h.families(sub).await, [(false, None)], "{forged}");
    }
    assert_eq!(
        h.audit_count(sub, "token.refresh.reuse_detected", "deny")
            .await,
        0
    );
    assert_eq!(h.audit_count(sub, "token.revoke", "allow").await, 0);

    // The family is alive: the genuine token still rotates.
    assert_eq!(
        h.introspect(ECOSYSTEM, &client, genuine).await["active"],
        true
    );
    let (status, second) = h.refresh(ECOSYSTEM, &client, genuine).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    let (status, third) = h
        .refresh(ECOSYSTEM, &client, text(&second, "refresh_token"))
        .await;
    assert_eq!(status, StatusCode::OK, "{third}");

    // The same token, now two generations old, is proof of issuance and of reuse.
    assert_invalid_grant(&h.refresh(ECOSYSTEM, &client, genuine).await);
    assert_eq!(
        h.families(sub).await,
        [(true, Some("refresh_token_reuse".to_owned()))]
    );
    assert_eq!(
        h.audit_count(sub, "token.refresh.reuse_detected", "deny")
            .await,
        1
    );
    assert_eq!(
        h.online(ECOSYSTEM, &client, text(&third, "access_token"))
            .await,
        Err(ErrorCode::InvalidToken)
    );
}

/// Blocker 3: introspection answers authenticated owners only.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn introspection_requires_an_authenticated_owner() {
    let h = Harness::new().await;
    let (client, other_client) = (h.client(ECOSYSTEM).await, h.client(ECOSYSTEM).await);
    let sub = h.subject(ECOSYSTEM, "KR").await;
    let tokens = h
        .sign_in(ECOSYSTEM, &client, sub, "openid orders:read")
        .await;
    let (access_token, refresh_token) = (
        text(&tokens, "access_token"),
        text(&tokens, "refresh_token"),
    );

    for token in [access_token, refresh_token, "garbage"] {
        // Nobody authenticated: 401, whatever the form claims.
        let (status, body) = h.introspect_as(ECOSYSTEM, None, token).await;
        assert_eq!(
            (status, &body["error"]),
            (StatusCode::UNAUTHORIZED, &json!("invalid_client"))
        );
        let form = [("client_id", client.id.as_str()), ("token", token)];
        let (status, body) = h.post(ECOSYSTEM, "introspect", &form).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body.get("active"), None);
        // Authenticated for another realm: 403, even as the token's own client or audience.
        for caller in [
            client_caller(ADMIN, &client.id),
            resource_server(ADMIN, &client.audience),
        ] {
            let (status, body) = h.introspect_as(ECOSYSTEM, Some(caller), token).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(body.get("active"), None);
        }
    }

    // The issuing client sees both of its tokens.
    let seen = h.introspect(ECOSYSTEM, &client, access_token).await;
    assert_eq!(
        (&seen["active"], &seen["client_id"], &seen["aud"]),
        (&json!(true), &json!(client.id), &json!(client.audience))
    );
    assert_eq!(seen["sub"], json!(sub));
    let seen = h.introspect(ECOSYSTEM, &client, refresh_token).await;
    assert_eq!(
        (&seen["active"], &seen["token_type"], &seen["scope"]),
        (
            &json!(true),
            &json!("refresh_token"),
            &json!("openid orders:read")
        )
    );

    // The resource server of the token's audience sees the access token, never a refresh
    // token.
    let rs = || Some(resource_server(ECOSYSTEM, &client.audience));
    let (status, seen) = h.introspect_as(ECOSYSTEM, rs(), access_token).await;
    assert_eq!((status, &seen["active"]), (StatusCode::OK, &json!(true)));
    assert_eq!(seen["scope"], "openid orders:read");
    let (status, seen) = h.introspect_as(ECOSYSTEM, rs(), refresh_token).await;
    assert_eq!((status, seen), (StatusCode::OK, json!({"active": false})));

    // Everyone else gets the same bare answer for a token that is perfectly valid.
    let strangers = [
        client_caller(ECOSYSTEM, &other_client.id),
        client_caller(ECOSYSTEM, "c-not-registered"),
        resource_server(ECOSYSTEM, &other_client.audience),
        resource_server(ECOSYSTEM, &client.id),
    ];
    for stranger in strangers {
        for token in [access_token, refresh_token] {
            let (status, seen) = h
                .introspect_as(ECOSYSTEM, Some(stranger.clone()), token)
                .await;
            assert_eq!(
                (status, seen),
                (StatusCode::OK, json!({"active": false})),
                "{stranger:?}"
            );
        }
    }
    // And none of that touched the session.
    assert_eq!(h.families(sub).await, [(false, None)]);
    assert_eq!(h.online(ECOSYSTEM, &client, access_token).await, Ok(()));
}

/// Audit round 2, blocker 1: replay detection survives the loss of everything the process
/// had in memory. The family row is the record that a code was redeemed.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_06_code_replay_after_a_restart_still_revokes_the_family() {
    let before = Harness::new().await;
    let (client, other_client) = (
        before.client(ECOSYSTEM).await,
        before.client(ECOSYSTEM).await,
    );
    let admin_client = before.client(ADMIN).await;
    let sub = before.subject(ECOSYSTEM, "KR").await;
    let bystander = before.sign_in(ECOSYSTEM, &client, sub, "openid").await;
    let code = before.code(ECOSYSTEM, &client, sub, "openid").await;
    let (status, tokens) = before.exchange(ECOSYSTEM, &client, &code).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let (access_token, refresh_token) = (
        text(&tokens, "access_token"),
        text(&tokens, "refresh_token"),
    );
    let never_redeemed = before.code(ECOSYSTEM, &client, sub, "openid").await;

    // Restart. The new process knows neither code, and still serves the old tokens.
    let h = before.restarted();
    assert_eq!(h.online(ECOSYSTEM, &client, access_token).await, Ok(()));
    assert_eq!(
        h.introspect(ECOSYSTEM, &client, access_token).await["active"],
        true
    );

    // Not proof of issuance, so not a replay: codes made up around the real family id,
    // the real code at another client or realm, and the real code respelled.
    let (head, tag) = code.split_once('.').unwrap();
    let mut other_nonce = URL_SAFE_NO_PAD.decode(head).unwrap();
    assert_eq!(other_nonce.len(), 64);
    other_nonce[63] ^= 1;
    let forgeries = [
        format!("{}.{tag}", URL_SAFE_NO_PAD.encode(&other_nonce)),
        format!("{head}.{}", URL_SAFE_NO_PAD.encode(sha256(tag.as_bytes()))),
        format!("{head}.{tag}="),
        format!("{code} "),
        head.to_owned(),
        URL_SAFE_NO_PAD.encode(&other_nonce[..16]),
        "garbage".to_owned(),
    ];
    for forged in &forgeries {
        assert_invalid_grant(&h.exchange(ECOSYSTEM, &client, forged).await);
    }
    assert_invalid_grant(&h.exchange(ECOSYSTEM, &other_client, &code).await);
    assert_invalid_grant(&h.exchange(ADMIN, &admin_client, &code).await);
    assert_eq!(h.families(sub).await, [(false, None), (false, None)]);
    // The new process cannot tell a lost grant from one pending on another instance.
    assert_invalid_grant(&h.exchange(ECOSYSTEM, &client, &never_redeemed).await);
    let tombstone = (
        true,
        Some("authorization_code_replay_before_issue".to_owned()),
    );
    assert_eq!(
        h.families(sub).await,
        [(false, None), (false, None), tombstone.clone()]
    );
    assert_eq!(h.audit_count(sub, "token.code_replay", "deny").await, 0);
    assert_eq!(h.online(ECOSYSTEM, &client, access_token).await, Ok(()));

    // The redeemed code, presented again by its client: a replay, on the database's word.
    assert_invalid_grant(&h.exchange(ECOSYSTEM, &client, &code).await);
    assert_eq!(
        h.families(sub).await,
        [
            (false, None),
            (true, Some("authorization_code_replay".to_owned())),
            tombstone,
        ]
    );
    assert_eq!(h.audit_count(sub, "token.code_replay", "deny").await, 1);
    let rs = || Some(resource_server(ECOSYSTEM, &client.audience));
    // Everything issued for the code is dead, on the new process and on the old one.
    for instance in [&h, &before] {
        for token in [access_token, refresh_token] {
            assert_eq!(
                instance.introspect(ECOSYSTEM, &client, token).await["active"],
                false
            );
        }
        let (_, seen) = instance.introspect_as(ECOSYSTEM, rs(), access_token).await;
        assert_eq!(seen, json!({"active": false}));
        assert_eq!(
            instance.online(ECOSYSTEM, &client, access_token).await,
            Err(ErrorCode::InvalidToken)
        );
        assert_invalid_grant(&instance.refresh(ECOSYSTEM, &client, refresh_token).await);
    }

    // Again, and after one more restart: refused, and nothing more happens.
    assert_invalid_grant(&h.exchange(ECOSYSTEM, &client, &code).await);
    assert_invalid_grant(&h.restarted().exchange(ECOSYSTEM, &client, &code).await);
    assert_eq!(h.audit_count(sub, "token.code_replay", "deny").await, 1);
    // The subject's other session is untouched.
    assert_eq!(
        h.online(ECOSYSTEM, &client, text(&bystander, "access_token"))
            .await,
        Ok(())
    );
    let (status, _) = h
        .refresh(ECOSYSTEM, &client, text(&bystander, "refresh_token"))
        .await;
    assert_eq!(status, StatusCode::OK);
}

/// Audit round 2, blocker 1: a full store refuses new codes; it does not forget redeemed
/// ones to make room, and a replay of any of them still revokes its family.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn full_code_store_refuses_new_codes_and_keeps_detecting_replays() {
    let limits = CodeLimits {
        max_tombstones: 2,
        ..CodeLimits::default()
    };
    let h = Harness::with_limits(limits).await;
    let client = h.client(ECOSYSTEM).await;
    let params = authorize_params(&client, "openid");

    let mut redeemed = Vec::new();
    for _ in 0..2 {
        let sub = h.subject(ECOSYSTEM, "KR").await;
        let code = h.code(ECOSYSTEM, &client, sub, "openid").await;
        let (status, tokens) = h.exchange(ECOSYSTEM, &client, &code).await;
        assert_eq!(status, StatusCode::OK, "{tokens}");
        redeemed.push((sub, code, tokens));
    }
    for _ in 0..3 {
        let sub = h.subject(ECOSYSTEM, "KR").await;
        let (status, query) = h
            .authorize(ECOSYSTEM, Some(session(ECOSYSTEM, sub)), &params)
            .await;
        assert_eq!((status, query.len()), (StatusCode::SERVICE_UNAVAILABLE, 0));
    }
    // Oldest first: the one an evicting store would have dropped.
    for (sub, code, tokens) in &redeemed {
        assert_eq!(h.families(*sub).await, [(false, None)]);
        assert_invalid_grant(&h.exchange(ECOSYSTEM, &client, code).await);
        assert_eq!(
            h.families(*sub).await,
            [(true, Some("authorization_code_replay".to_owned()))]
        );
        assert_eq!(
            h.online(ECOSYSTEM, &client, text(tokens, "access_token"))
                .await,
            Err(ErrorCode::InvalidToken)
        );
    }
}

/// Audit round 2, blocker 2: a real refresh token spelled differently (same family, same
/// fields) is refused at the tag, and never gets a healthy family revoked as "reused".
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_07_respelled_refresh_tokens_cannot_revoke_a_family() {
    let h = Harness::new().await;
    let client = h.client(ECOSYSTEM).await;
    let sub = h.subject(ECOSYSTEM, "KR").await;
    let tokens = h
        .sign_in(ECOSYSTEM, &client, sub, "openid orders:read")
        .await;
    let genuine = text(&tokens, "refresh_token");
    let parts: Vec<&str> = genuine.split('.').collect();
    let [head, scope, tag] = parts[..] else {
        panic!("three parts expected: {genuine}");
    };
    let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).unwrap();
    assert_eq!(decode(scope), b"openid orders:read");
    let respell_scope = |scope: &str| format!("{head}.{}.{tag}", URL_SAFE_NO_PAD.encode(scope));
    // The last character of the tag carries two unused bits; set one of them.
    let stray_bits = {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let last = *tag.as_bytes().last().unwrap();
        let index = ALPHABET.iter().position(|&c| c == last).unwrap();
        format!(
            "{head}.{scope}.{}{}",
            &tag[..tag.len() - 1],
            ALPHABET[index + 1] as char
        )
    };

    let respelled = [
        // The same scope set in another order, repeated, or spaced differently.
        respell_scope("orders:read openid"),
        respell_scope("openid orders:read openid"),
        respell_scope("openid  orders:read"),
        respell_scope("openid orders:read "),
        respell_scope(" openid orders:read"),
        // The same bytes in another base64 spelling.
        stray_bits,
        format!("{head}.{scope}.{tag}="),
        format!("{head}.{scope}=.{tag}"),
        format!("{head}.{scope}.{}", STANDARD.encode(decode(tag))),
        // Whitespace and case around the whole string.
        format!("{genuine} "),
        format!(" {genuine}"),
        format!("{genuine}\n"),
        format!("{genuine}."),
        genuine.to_uppercase(),
    ];
    for token in &respelled {
        assert_ne!(token, genuine);
        assert_invalid_grant(&h.refresh(ECOSYSTEM, &client, token).await);
        let form = [("client_id", client.id.as_str()), ("token", token)];
        assert_eq!(h.post(ECOSYSTEM, "revoke", &form).await.0, StatusCode::OK);
        assert_eq!(
            h.introspect(ECOSYSTEM, &client, token).await["active"],
            false,
            "{token:?}"
        );
        assert_eq!(h.families(sub).await, [(false, None)], "{token:?}");
    }
    assert_eq!(
        h.audit_count(sub, "token.refresh.reuse_detected", "deny")
            .await,
        0
    );
    assert_eq!(h.audit_count(sub, "token.revoke", "allow").await, 0);

    // The session is intact: the token as issued still rotates, and so does its successor.
    let (status, second) = h.refresh(ECOSYSTEM, &client, genuine).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["scope"], "openid orders:read");
    let (status, _) = h
        .refresh(ECOSYSTEM, &client, text(&second, "refresh_token"))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.families(sub).await, [(false, None)]);
}

/// Audit round 2, blocker 3: a client sees an access token only if it was issued to that
/// client. Holding the token's audience (shared, or taken over) is not enough.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn introspection_by_a_client_needs_the_token_to_be_its_own() {
    let h = Harness::new().await;
    let (previous_owner, new_owner) = (h.client(ECOSYSTEM).await, h.client(ECOSYSTEM).await);
    let sub = h.subject(ECOSYSTEM, "KR").await;
    let tokens = h.sign_in(ECOSYSTEM, &previous_owner, sub, "openid").await;
    let access_token = text(&tokens, "access_token");
    let audience = previous_owner.audience.clone();
    assert_eq!(
        h.introspect(ECOSYSTEM, &previous_owner, access_token).await["active"],
        true
    );

    // The audience moves to another client of the same realm while the token is alive.
    for (client_id, to) in [
        (
            &previous_owner.id,
            format!("api:moved-{}", previous_owner.id),
        ),
        (&new_owner.id, audience.clone()),
    ] {
        sqlx::query("UPDATE clients SET audience = $2 WHERE client_id = $1")
            .bind(client_id)
            .bind(to)
            .execute(&h.admin)
            .await
            .unwrap();
    }
    let new_owner = Client {
        id: new_owner.id,
        audience: audience.clone(),
    };

    // The token is still valid for that audience, and its resource server still sees it...
    let claims = h
        .state
        .verify_access_token_online(
            ECOSYSTEM,
            &audience,
            access_token,
            OffsetDateTime::now_utc(),
        )
        .await
        .unwrap();
    assert_eq!(
        (claims.aud.as_str(), claims.client_id.as_str()),
        (audience.as_str(), previous_owner.id.as_str())
    );
    let rs = Some(resource_server(ECOSYSTEM, &audience));
    let (_, seen) = h.introspect_as(ECOSYSTEM, rs, access_token).await;
    assert_eq!(
        (&seen["active"], &seen["client_id"]),
        (&json!(true), &json!(previous_owner.id))
    );
    // ...but the client that now holds the audience was never issued it.
    let (status, seen) = h
        .introspect_as(
            ECOSYSTEM,
            Some(client_caller(ECOSYSTEM, &new_owner.id)),
            access_token,
        )
        .await;
    assert_eq!((status, seen), (StatusCode::OK, json!({"active": false})));

    // Its own tokens for the same audience it does see, and the previous owner does not.
    let own = h.sign_in(ECOSYSTEM, &new_owner, sub, "openid").await;
    let seen = h
        .introspect(ECOSYSTEM, &new_owner, text(&own, "access_token"))
        .await;
    assert_eq!(
        (&seen["active"], &seen["client_id"], &seen["aud"]),
        (&json!(true), &json!(new_owner.id), &json!(audience))
    );
    for token in [access_token, text(&own, "access_token")] {
        let caller = Some(client_caller(ECOSYSTEM, &previous_owner.id));
        let (status, seen) = h.introspect_as(ECOSYSTEM, caller, token).await;
        assert_eq!((status, seen), (StatusCode::OK, json!({"active": false})));
    }
}

/// Blocker 5: code stores are bounded per realm and per subject, and fail closed.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn code_issuance_is_limited_per_subject_and_per_realm() {
    let limits = CodeLimits {
        max_pending: 4,
        max_active_per_subject: 2,
        ..CodeLimits::default()
    };
    let h = Harness::with_limits(limits).await;
    let (client, admin_client) = (h.client(ECOSYSTEM).await, h.client(ADMIN).await);
    let params = authorize_params(&client, "openid");
    let attempt = async |sub: Uuid| {
        let request = Request::get(format!(
            "/realms/{ECOSYSTEM}/oauth2/authorize?{}",
            urlencode(&params)
        ));
        let mut request = request.body(Body::empty()).unwrap();
        request.extensions_mut().insert(session(ECOSYSTEM, sub));
        h.send(request).await
    };

    // One subject: two redeemable codes, then 429 with no redirect and no code.
    let greedy = h.subject(ECOSYSTEM, "KR").await;
    let first = h.code(ECOSYSTEM, &client, greedy, "openid").await;
    h.code(ECOSYSTEM, &client, greedy, "openid").await;
    for _ in 0..3 {
        let (status, location, body) = attempt(greedy).await;
        assert_eq!(
            (status, location, &body["error"]),
            (StatusCode::TOO_MANY_REQUESTS, None, &json!("slow_down"))
        );
    }
    // Redeeming one makes room for one more.
    let (status, _) = h.exchange(ECOSYSTEM, &client, &first).await;
    assert_eq!(status, StatusCode::OK);
    h.code(ECOSYSTEM, &client, greedy, "openid").await;
    assert_eq!(attempt(greedy).await.0, StatusCode::TOO_MANY_REQUESTS);

    // The realm: four codes within the code lifetime, then 503 for everybody in it.
    h.code(
        ECOSYSTEM,
        &client,
        h.subject(ECOSYSTEM, "KR").await,
        "openid",
    )
    .await;
    for _ in 0..2 {
        let (status, location, body) = attempt(h.subject(ECOSYSTEM, "KR").await).await;
        assert_eq!(
            (status, location, &body["error"]),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                &json!("temporarily_unavailable")
            )
        );
    }
    // The other realm has its own store and is not affected.
    let admin = h.subject(ADMIN, "KR").await;
    let tokens = h.sign_in(ADMIN, &admin_client, admin, "openid").await;
    assert_eq!(
        h.introspect(ADMIN, &admin_client, text(&tokens, "access_token"))
            .await["active"],
        true
    );
}

/// `SEC-07`: 20 simultaneous presentations of one refresh token rotate it exactly once, and
/// the 19 losers are reuse, which revokes the family.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_07_twenty_parallel_refreshes_rotate_exactly_once() {
    const PARALLEL: usize = 20;
    let h = Arc::new(Harness::new().await);
    let client = Arc::new(h.client(ECOSYSTEM).await);
    let sub = h.subject(ECOSYSTEM, "KR").await;
    let tokens = h
        .sign_in(ECOSYSTEM, &client, sub, "openid orders:read")
        .await;
    let refresh_token = text(&tokens, "refresh_token").to_owned();

    let barrier = Arc::new(Barrier::new(PARALLEL));
    let attempts: Vec<_> = (0..PARALLEL)
        .map(|_| {
            let (h, client, barrier) = (h.clone(), client.clone(), barrier.clone());
            let refresh_token = refresh_token.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                h.refresh(ECOSYSTEM, &client, &refresh_token).await
            })
        })
        .collect();
    let mut winners = Vec::new();
    let mut losers = 0;
    for attempt in attempts {
        let (status, body) = attempt.await.unwrap();
        if status == StatusCode::OK {
            winners.push(body);
        } else {
            assert_invalid_grant(&(status, body));
            losers += 1;
        }
    }
    assert_eq!((winners.len(), losers), (1, PARALLEL - 1));
    assert_eq!(h.audit_count(sub, "token.refresh", "allow").await, 1);
    assert_ne!(text(&winners[0], "refresh_token"), refresh_token);

    // Reuse was detected, so the whole family is gone, the winner's new token included.
    assert_eq!(
        h.families(sub).await,
        [(true, Some("refresh_token_reuse".to_owned()))]
    );
    assert_eq!(
        h.audit_count(sub, "token.refresh.reuse_detected", "deny")
            .await,
        1
    );
    assert_invalid_grant(
        &h.refresh(ECOSYSTEM, &client, text(&winners[0], "refresh_token"))
            .await,
    );
    assert_invalid_grant(&h.refresh(ECOSYSTEM, &client, &refresh_token).await);
}

/// `SEC-07`: a rotated-away token, one or several generations old, revokes its family and
/// only its family.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_07_reuse_of_a_rotated_token_revokes_the_whole_family() {
    let h = Harness::new().await;
    let client = h.client(ECOSYSTEM).await;
    let sub = h.subject(ECOSYSTEM, "KR").await;
    let other_session = h.sign_in(ECOSYSTEM, &client, sub, "openid").await;

    for generations_back in [1, 2, 5] {
        let sub = h.subject(ECOSYSTEM, "KR").await;
        let first = h
            .sign_in(ECOSYSTEM, &client, sub, "openid orders:read")
            .await;
        let mut chain = vec![text(&first, "refresh_token").to_owned()];
        for _ in 0..generations_back {
            let (status, next) = h.refresh(ECOSYSTEM, &client, chain.last().unwrap()).await;
            assert_eq!(status, StatusCode::OK, "{next}");
            assert_eq!(next["scope"], "openid orders:read");
            chain.push(text(&next, "refresh_token").to_owned());
        }
        assert_eq!(h.families(sub).await, [(false, None)]);

        assert_invalid_grant(&h.refresh(ECOSYSTEM, &client, &chain[0]).await);
        assert_eq!(
            h.families(sub).await,
            [(true, Some("refresh_token_reuse".to_owned()))],
            "{generations_back} generation(s) back"
        );
        assert_eq!(
            h.audit_count(sub, "token.refresh.reuse_detected", "deny")
                .await,
            1
        );
        for token in &chain {
            assert_invalid_grant(&h.refresh(ECOSYSTEM, &client, token).await);
            assert_eq!(
                h.introspect(ECOSYSTEM, &client, token).await["active"],
                false
            );
        }
    }

    let (status, _) = h
        .refresh(ECOSYSTEM, &client, text(&other_session, "refresh_token"))
        .await;
    assert_eq!(status, StatusCode::OK);
}

/// A refresh may narrow the access token's scope but never widen it; a refused request does
/// not consume the token.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn refresh_scope_can_only_narrow() {
    let h = Harness::new().await;
    let client = h.client(ECOSYSTEM).await;
    let sub = h.subject(ECOSYSTEM, "KR").await;
    let tokens = h
        .sign_in(ECOSYSTEM, &client, sub, "openid orders:read")
        .await;
    let refresh_token = text(&tokens, "refresh_token");
    let refresh_with = |scope: &'static str| {
        let form = [
            ("grant_type", "refresh_token"),
            ("client_id", client.id.as_str()),
            ("refresh_token", refresh_token),
            ("scope", scope),
        ];
        let h = &h;
        async move { h.post(ECOSYSTEM, "token", &form).await }
    };

    for scope in [
        "openid orders:write",
        "orders:write",
        "openid orders:read admin",
    ] {
        let (status, body) = refresh_with(scope).await;
        assert_eq!(
            (status, &body["error"]),
            (StatusCode::BAD_REQUEST, &json!("invalid_scope"))
        );
    }
    assert_eq!(h.families(sub).await, [(false, None)]);

    let (status, narrowed) = refresh_with("orders:read").await;
    assert_eq!(status, StatusCode::OK, "{narrowed}");
    assert_eq!(narrowed["scope"], "orders:read");
    let claims = h
        .state
        .verify_access_token(
            ECOSYSTEM,
            &client.audience,
            text(&narrowed, "access_token"),
            OffsetDateTime::now_utc(),
        )
        .unwrap();
    assert_eq!(claims.scope, "orders:read");
    // The successor still carries the original grant.
    let (_, next) = h
        .refresh(ECOSYSTEM, &client, text(&narrowed, "refresh_token"))
        .await;
    assert_eq!(next["scope"], "openid orders:read");
}

/// `SEC-01`: nothing issued by one realm is usable at the other realm's endpoints.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_01_realms_are_isolated() {
    let h = Harness::new().await;
    let eco_client = h.client(ECOSYSTEM).await;
    let admin_client = h.client(ADMIN).await;
    let sub = h.subject(ECOSYSTEM, "KR").await;

    // An ecosystem client does not exist in the admin realm, and an admin-realm session
    // does not authorize anything in the ecosystem realm.
    let params = authorize_params(&eco_client, "openid");
    let (status, query) = h.authorize(ADMIN, Some(session(ADMIN, sub)), &params).await;
    assert_eq!((status, query.len()), (StatusCode::BAD_REQUEST, 0));
    let (status, query) = h
        .authorize(ECOSYSTEM, Some(session(ADMIN, sub)), &params)
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        (param(&query, "error"), param(&query, "code")),
        (Some("login_required"), None)
    );
    // Nor does an ecosystem subject exist for an admin-realm client.
    let params = authorize_params(&admin_client, "openid");
    let (_, query) = h.authorize(ADMIN, Some(session(ADMIN, sub)), &params).await;
    assert_eq!(
        (param(&query, "error"), param(&query, "code")),
        (Some("access_denied"), None)
    );

    // A code issued by the ecosystem realm is unknown to the admin realm, under either
    // client id, and stays redeemable where it belongs.
    let code = h.code(ECOSYSTEM, &eco_client, sub, "openid").await;
    assert_invalid_grant(&h.exchange(ADMIN, &eco_client, &code).await);
    assert_invalid_grant(&h.exchange(ADMIN, &admin_client, &code).await);
    let (status, tokens) = h.exchange(ECOSYSTEM, &eco_client, &code).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let (access_token, refresh_token) = (
        text(&tokens, "access_token"),
        text(&tokens, "refresh_token"),
    );

    // Access token: wrong realm fails verification and introspection.
    let now = OffsetDateTime::now_utc();
    assert!(
        h.state
            .verify_access_token(ECOSYSTEM, &eco_client.audience, access_token, now)
            .is_ok()
    );
    for audience in [&eco_client.audience, &admin_client.audience] {
        assert_eq!(
            h.state
                .verify_access_token(ADMIN, audience, access_token, now),
            Err(CryptoError::UnknownKid)
        );
    }
    assert_eq!(
        h.introspect(ADMIN, &admin_client, access_token).await["active"],
        false
    );
    // A caller authenticated for the ecosystem realm is refused by the admin realm.
    let eco_caller = client_caller(ECOSYSTEM, &eco_client.id);
    let (status, _) = h.introspect_as(ADMIN, Some(eco_caller), access_token).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Refresh token: the admin realm cannot rotate, inspect, revoke or even damage it.
    assert_invalid_grant(&h.refresh(ADMIN, &admin_client, refresh_token).await);
    assert_invalid_grant(&h.refresh(ADMIN, &eco_client, refresh_token).await);
    assert_eq!(
        h.introspect(ADMIN, &admin_client, refresh_token).await["active"],
        false
    );
    let form = [
        ("client_id", admin_client.id.as_str()),
        ("token", refresh_token),
    ];
    assert_eq!(h.post(ADMIN, "revoke", &form).await.0, StatusCode::OK);
    assert_eq!(h.families(sub).await, [(false, None)]);
    let (status, _) = h.refresh(ECOSYSTEM, &eco_client, refresh_token).await;
    assert_eq!(status, StatusCode::OK);

    // The database agrees: as rustsso_app, the admin realm sees none of the ecosystem rows.
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(
            PgConnectOptions::from_str(&database_url())
                .unwrap()
                .username(DbRole::App.name())
                .password(bootstrap().await),
        )
        .await
        .unwrap();
    for (realm, expected) in [(ADMIN, 0_i64), (ECOSYSTEM, 1)] {
        let mut tx = begin_realm_tx(&pool, realm).await.unwrap();
        let families: i64 =
            sqlx::query_scalar("SELECT count(*) FROM refresh_token_families WHERE sub = $1")
                .bind(sub)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        let clients: i64 = sqlx::query_scalar("SELECT count(*) FROM clients WHERE client_id = $1")
            .bind(&eco_client.id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!((families, clients), (expected, expected), "{realm}");
    }
}

/// `SEC-08`: a token for app A is nothing to app B of the same realm, while a key rotation
/// is in progress.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_08_audiences_are_isolated_across_key_rotation() {
    let h = Harness::new().await;
    let (app_a, app_b) = (h.client(ECOSYSTEM).await, h.client(ECOSYSTEM).await);
    let sub = h.subject(ECOSYSTEM, "KR").await;
    let before = h.sign_in(ECOSYSTEM, &app_a, sub, "openid").await;

    // Rotate: stage and activate a new key while the first tokens are still alive.
    let next = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
    let next_kid = next.kid().to_owned();
    {
        let mut ring = h.state.key_ring(ECOSYSTEM).unwrap().write().unwrap();
        ring.stage(next).unwrap();
        ring.activate(&next_kid, OffsetDateTime::now_utc(), Duration::seconds(900))
            .unwrap();
    }
    let after = h.sign_in(ECOSYSTEM, &app_a, sub, "openid").await;
    let request = Request::get(format!("/realms/{ECOSYSTEM}/.well-known/jwks.json"));
    let (_, _, jwks) = h.send(request.body(Body::empty()).unwrap()).await;
    assert_eq!(jwks["keys"].as_array().map(Vec::len), Some(2));

    let now = OffsetDateTime::now_utc();
    for tokens in [&before, &after] {
        let access_token = text(tokens, "access_token");
        assert!(
            h.state
                .verify_access_token(ECOSYSTEM, &app_a.audience, access_token, now)
                .is_ok()
        );
        assert_eq!(
            h.introspect(ECOSYSTEM, &app_a, access_token).await["active"],
            true
        );

        assert_eq!(
            h.state
                .verify_access_token(ECOSYSTEM, &app_b.audience, access_token, now),
            Err(CryptoError::InvalidAudience)
        );
        assert_eq!(
            h.introspect(ECOSYSTEM, &app_b, access_token).await["active"],
            false
        );
        // The ID token (aud = client id) is not an access token for anyone.
        assert_eq!(
            h.introspect(ECOSYSTEM, &app_a, text(tokens, "id_token"))
                .await["active"],
            false
        );

        // App B cannot use, inspect or revoke app A's refresh token, and trying does not
        // cost app A its session.
        let refresh_token = text(tokens, "refresh_token");
        assert_invalid_grant(&h.refresh(ECOSYSTEM, &app_b, refresh_token).await);
        assert_eq!(
            h.introspect(ECOSYSTEM, &app_b, refresh_token).await["active"],
            false
        );
        let form = [("client_id", app_b.id.as_str()), ("token", refresh_token)];
        assert_eq!(h.post(ECOSYSTEM, "revoke", &form).await.0, StatusCode::OK);
        assert_eq!(
            h.introspect(ECOSYSTEM, &app_a, refresh_token).await["active"],
            true
        );
    }
    assert_eq!(h.families(sub).await, [(false, None), (false, None)]);
    let header = text(&after, "access_token")
        .split('.')
        .next()
        .unwrap()
        .to_owned();
    assert_ne!(
        header,
        text(&before, "access_token").split('.').next().unwrap()
    );
}

/// Revocation, session-version bumps, suspension and expiry all end a session.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn revocation_and_subject_state_end_sessions() {
    let h = Harness::new().await;
    let client = h.client(ECOSYSTEM).await;

    // RFC 7009 revocation by the owning client.
    let sub = h.subject(ECOSYSTEM, "KR").await;
    let tokens = h.sign_in(ECOSYSTEM, &client, sub, "openid").await;
    let refresh_token = text(&tokens, "refresh_token");
    let form = [("client_id", client.id.as_str()), ("token", refresh_token)];
    assert_eq!(h.post(ECOSYSTEM, "revoke", &form).await.0, StatusCode::OK);
    assert_eq!(
        h.families(sub).await,
        [(true, Some("client_revoked".to_owned()))]
    );
    assert_invalid_grant(&h.refresh(ECOSYSTEM, &client, refresh_token).await);
    assert_eq!(h.audit_count(sub, "token.revoke", "allow").await, 1);
    // Revoking garbage, or twice, is still a 200.
    assert_eq!(h.post(ECOSYSTEM, "revoke", &form).await.0, StatusCode::OK);
    let form = [("client_id", client.id.as_str()), ("token", "garbage")];
    assert_eq!(h.post(ECOSYSTEM, "revoke", &form).await.0, StatusCode::OK);

    // A session-version bump invalidates outstanding access tokens on introspection.
    let sub = h.subject(ECOSYSTEM, "KR").await;
    let tokens = h.sign_in(ECOSYSTEM, &client, sub, "openid").await;
    let access_token = text(&tokens, "access_token");
    assert_eq!(
        h.introspect(ECOSYSTEM, &client, access_token).await["active"],
        true
    );
    h.bump_session_version(sub).await;
    assert_eq!(
        h.introspect(ECOSYSTEM, &client, access_token).await["active"],
        false
    );

    // A suspended subject gets no new tokens, by refresh or by code.
    sqlx::query("UPDATE subjects SET status = 'suspended' WHERE sub = $1")
        .bind(sub)
        .execute(&h.admin)
        .await
        .unwrap();
    let refresh_token = text(&tokens, "refresh_token");
    assert_invalid_grant(&h.refresh(ECOSYSTEM, &client, refresh_token).await);
    assert_eq!(
        h.introspect(ECOSYSTEM, &client, refresh_token).await["active"],
        false
    );
    let params = authorize_params(&client, "openid");
    let (_, query) = h
        .authorize(ECOSYSTEM, Some(session(ECOSYSTEM, sub)), &params)
        .await;
    assert_eq!(
        (param(&query, "error"), param(&query, "code")),
        (Some("access_denied"), None)
    );

    // An expired family cannot be refreshed.
    let sub = h.subject(ECOSYSTEM, "KR").await;
    let tokens = h.sign_in(ECOSYSTEM, &client, sub, "openid").await;
    sqlx::query(
        "UPDATE refresh_token_families \
         SET created_at = now() - INTERVAL '2 days', expires_at = now() - INTERVAL '1 day' \
         WHERE sub = $1",
    )
    .bind(sub)
    .execute(&h.admin)
    .await
    .unwrap();
    assert_invalid_grant(
        &h.refresh(ECOSYSTEM, &client, text(&tokens, "refresh_token"))
            .await,
    );
    assert_eq!(h.families(sub).await, [(false, None)]);
}

/// The region policy is decided by the subject's home region; the request IP country never
/// blocks or admits anyone (`SEC-22` groundwork).
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn region_policy_follows_home_region_not_ip_country() {
    let h = Harness::new().await;
    let kr_only = h.client(ECOSYSTEM).await;
    let with_consent = h
        .client_with(
            ECOSYSTEM,
            json!({"supported_regions": ["KR"], "cross_region_access": "require_transfer_consent"}),
        )
        .await;
    let (kr_user, us_user) = (
        h.subject(ECOSYSTEM, "KR").await,
        h.subject(ECOSYSTEM, "US").await,
    );
    let from = |sub, country: &str| {
        let mut session = session(ECOSYSTEM, sub);
        session.ip_country = Some(CountryCode::new(country).unwrap());
        Some(session)
    };

    // KR user travelling in DE: allowed.
    let params = authorize_params(&kr_only, "openid");
    let (_, query) = h.authorize(ECOSYSTEM, from(kr_user, "DE"), &params).await;
    assert!(param(&query, "code").is_some(), "{query:?}");

    // US user on a KR IP: refused by a KR-only app.
    let (_, query) = h.authorize(ECOSYSTEM, from(us_user, "KR"), &params).await;
    assert_eq!(
        (param(&query, "error"), param(&query, "code")),
        (Some("access_denied"), None)
    );
    assert_eq!(h.audit_count(us_user, "oauth.authorize", "deny").await, 1);
    let ip_country: Option<String> = sqlx::query_scalar(
        "SELECT ip_country FROM audit_events WHERE subject_sub = $1 AND outcome = 'deny'",
    )
    .bind(us_user)
    .fetch_one(&h.admin)
    .await
    .unwrap();
    assert_eq!(ip_country.as_deref(), Some("KR"));

    // With `require_transfer_consent`, the US user gets in only after consenting.
    let params = authorize_params(&with_consent, "openid");
    let (_, query) = h.authorize(ECOSYSTEM, from(us_user, "US"), &params).await;
    assert_eq!(
        (param(&query, "error"), param(&query, "code")),
        (Some("consent_required"), None)
    );
    sqlx::query(
        "INSERT INTO consent_records \
             (consent_id, realm_id, sub, client_id, country_code, consent_kind, version, granted_at) \
         VALUES ($1, $2, $3, $4, 'US', 'cross_border_transfer', 'v1', now() - INTERVAL '1 minute')",
    )
    .bind(Uuid::now_v7())
    .bind(ECOSYSTEM)
    .bind(us_user)
    .bind(&with_consent.id)
    .execute(&h.admin)
    .await
    .unwrap();
    let (_, query) = h.authorize(ECOSYSTEM, from(us_user, "US"), &params).await;
    assert!(param(&query, "code").is_some(), "{query:?}");
    // Consent given to one app does not carry over to another.
    let (_, query) = h
        .authorize(
            ECOSYSTEM,
            from(us_user, "US"),
            &authorize_params(&kr_only, "openid"),
        )
        .await;
    assert_eq!(param(&query, "error"), Some("access_denied"));
}

/// `SEC-02`: a login from another provider with the same e-mail address is never attached
/// to the existing account.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sec_02_same_email_from_another_provider_is_not_merged() {
    let h = Harness::new().await;
    let victim = h.subject(ECOSYSTEM, "KR").await;
    let email_hash = sha256(Uuid::now_v7().as_bytes());
    let google_sub = format!("google-{}", Uuid::now_v7().simple());
    sqlx::query(
        "INSERT INTO identities \
             (identity_id, realm_id, sub, provider, provider_sub, email_hash, email_verified) \
         VALUES ($1, $2, $3, 'google', $4, $5, TRUE)",
    )
    .bind(Uuid::now_v7())
    .bind(ECOSYSTEM)
    .bind(victim)
    .bind(&google_sub)
    .bind(email_hash.as_slice())
    .execute(&h.admin)
    .await
    .unwrap();
    let merges_refused = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_events \
             WHERE event_type = 'identity.merge_refused' AND outcome = 'deny' \
               AND metadata ->> 'provider' = 'kakao' AND occurred_at >= now() - INTERVAL '1 hour'",
        )
        .fetch_one(&h.admin)
        .await
        .unwrap()
    };
    let refused_before = merges_refused().await;

    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(
            PgConnectOptions::from_str(&database_url())
                .unwrap()
                .username(DbRole::App.name())
                .password(bootstrap().await),
        )
        .await
        .unwrap();
    let hash = Some(email_hash.as_slice());

    let mut tx = begin_realm_tx(&pool, ECOSYSTEM).await.unwrap();
    // The attacker signs in with Kakao (or a B2B IdP) claiming the victim's address.
    let attacker = format!("kakao-{}", Uuid::now_v7().simple());
    for provider in [
        IdentityProvider::Kakao,
        IdentityProvider::B2bOidc("partner".to_owned()),
    ] {
        let resolution = resolve_login(&mut tx, &provider, &attacker, hash)
            .await
            .unwrap();
        assert_eq!(resolution, LoginResolution::MergeRefused, "{provider:?}");
    }
    // The victim's own login still resolves to the victim, and unrelated logins are new.
    assert_eq!(
        resolve_login(&mut tx, &IdentityProvider::Google, &google_sub, hash)
            .await
            .unwrap(),
        LoginResolution::Known { sub: victim }
    );
    let unrelated = sha256(Uuid::now_v7().as_bytes());
    for other_hash in [None, Some(unrelated.as_slice())] {
        assert_eq!(
            resolve_login(&mut tx, &IdentityProvider::Kakao, &attacker, other_hash)
                .await
                .unwrap(),
            LoginResolution::New
        );
    }
    tx.commit().await.unwrap();

    // Nothing was linked to the victim, and the refusal is on record.
    let identities: i64 = sqlx::query_scalar("SELECT count(*) FROM identities WHERE sub = $1")
        .bind(victim)
        .fetch_one(&h.admin)
        .await
        .unwrap();
    assert_eq!(identities, 1);
    assert!(merges_refused().await > refused_before);

    // Realms do not share accounts: the same address in the admin realm is simply new.
    let mut tx = begin_realm_tx(&pool, ADMIN).await.unwrap();
    assert_eq!(
        resolve_login(&mut tx, &IdentityProvider::Google, &google_sub, hash)
            .await
            .unwrap(),
        LoginResolution::New
    );
}
