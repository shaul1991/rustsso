//! The interactive `/oauth2/authorize` flow (login, consent, code, PKCE exchange) and the
//! back-channel logout of a browser session, end to end against a live PostgreSQL 16 as the
//! non-superuser role `rustsso_app`. Relying parties are HTTP servers on loopback.
//! `DATABASE_URL` as in `live_pg_oidc.rs`; without it these tests are ignored, and CI fails.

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
use sso_crypto::hash::pkce_s256_challenge;
use sso_crypto::{JwksKeyRing, SecretBytes, SigningAlgorithm, SigningKey};
use sso_domain::RealmId;
use sso_oidc::{
    AuthorizeStep, BACKCHANNEL_LOGOUT_EVENT, BackchannelLogoutDispatcher, BrowserSsoSession,
    ConsentDecision, ConsentPrompt, ErrorCode, ErrorCode as E, LogoutDeliveryStatus,
    LogoutUriRefusal, OidcConfig, OidcState, RealmKeys, router,
};
use sso_storage::{DbRole, provision_login_role, run_migrations};
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::OnceCell;
use tower::ServiceExt;
use uuid::Uuid;

const REALM: &str = "ecosystem";
const BASE_URL: &str = "https://auth.example.com";
const REDIRECT_URI: &str = "https://app.example.com/auth/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const WIDER_SCOPE: &str = "openid orders:read orders:write";
const HOSTILE_STATE: &str = "\"><script>alert(1)</script>";
/// What may appear of it, and of the issuer, in a redirect.
const ENCODED_STATE: &str = "%22%3E%3Cscript%3Ealert%281%29%3C%2Fscript%3E";
const ENCODED_ISSUER: &str = "https%3A%2F%2Fauth.example.com%2Frealms%2Fecosystem";

/// Login password of `rustsso_app`, generated per test run.
static BOOTSTRAP: OnceCell<String> = OnceCell::const_new();

fn database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL must point at a PostgreSQL 16 database")
}

struct Harness {
    state: OidcState,
    app: Router,
    admin: PgPool,
}

impl Harness {
    async fn new() -> Self {
        let admin = PgPoolOptions::new()
            .max_connections(2)
            .connect(&database_url())
            .await
            .unwrap();
        let password = BOOTSTRAP
            .get_or_init(|| async {
                run_migrations(&admin).await.expect("apply migrations");
                sqlx::query(
                    "INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec) VALUES \
                     ('ecosystem', 'ecosystem', 'optional_step_up', 3600) \
                     ON CONFLICT (realm_id) DO NOTHING",
                )
                .execute(&admin)
                .await
                .unwrap();
                let password = Uuid::now_v7().simple().to_string();
                provision_login_role(&admin, DbRole::App, &password)
                    .await
                    .unwrap();
                password
            })
            .await;
        let options = PgConnectOptions::from_str(&database_url())
            .unwrap()
            .username(DbRole::App.name())
            .password(password);
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await
            .unwrap();

        let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let kid = key.kid().to_owned();
        let logout_signing =
            SigningKey::from_pkcs8_der(&kid, SigningAlgorithm::EdDsa, key.expose_pkcs8_der());
        let mut signing = JwksKeyRing::new();
        signing.stage(key).unwrap();
        signing
            .activate(&kid, OffsetDateTime::now_utc(), Duration::seconds(900))
            .unwrap();
        let keys = RealmKeys {
            signing,
            mac_key: SecretBytes::from_slice(Uuid::now_v7().simple().to_string().as_bytes()),
            logout_signing: Some(logout_signing.unwrap()),
        };
        let realms = [(RealmId::new(REALM).unwrap(), keys)];
        let state = OidcState::new(&OidcConfig::new(BASE_URL), pool, realms).unwrap();
        Self {
            app: router(state.clone()),
            state,
            admin,
        }
    }

    /// Registers a first-party client, optionally with a `backchannel_logout_uri`.
    async fn client(&self, backchannel_logout_uri: Option<&str>) -> String {
        let id = format!("c-{}", Uuid::now_v7().simple());
        sqlx::query(
            "INSERT INTO clients (client_id, realm_id, tier, audience, redirect_uris, \
                 backchannel_logout_uri, allowed_scopes, region_policy_json, auth_methods, \
                 config_sha256) \
             VALUES ($1, $2, 'first_party', 'api:' || $1, $3, $4, \
                 '{openid,orders:read,orders:write}', $5, '{password,passkey}', repeat('0', 64))",
        )
        .bind(&id)
        .bind(REALM)
        .bind(vec![REDIRECT_URI.to_owned()])
        .bind(backchannel_logout_uri)
        .bind(json!({"supported_regions": ["KR"], "cross_region_access": "deny"}))
        .execute(&self.admin)
        .await
        .unwrap();
        id
    }

    /// A new active subject and a browser session it signed in to with password + TOTP.
    async fn signed_in(&self) -> BrowserSsoSession {
        let sub = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country, locale) \
             VALUES ($1, $2, 'active', 'KR', 'KR', 'ko-KR')",
        )
        .bind(sub)
        .bind(REALM)
        .execute(&self.admin)
        .await
        .unwrap();
        let now = OffsetDateTime::now_utc();
        BrowserSsoSession {
            session_id: format!("sid-{}", Uuid::now_v7().simple()),
            realm_id: RealmId::new(REALM).unwrap(),
            subject_id: sub,
            session_version: 1,
            amr: vec!["pwd".to_owned(), "otp".to_owned(), "mfa".to_owned()],
            acr: Some("urn:rustsso:acr:mfa".to_owned()),
            auth_time: now - Duration::seconds(5),
            expires_at: now + Duration::hours(1),
            active_rp_clients: [].into(),
        }
    }

    async fn step(
        &self,
        request: &[(String, String)],
        session: Option<&mut BrowserSsoSession>,
    ) -> Result<AuthorizeStep, ErrorCode> {
        let now = OffsetDateTime::now_utc();
        self.resume(request, session, None, now).await
    }

    async fn resume(
        &self,
        request: &[(String, String)],
        session: Option<&mut BrowserSsoSession>,
        binding: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<AuthorizeStep, ErrorCode> {
        let (state, request) = (&self.state, request.to_vec());
        let step = state.authorize_step(REALM, request, session, binding, now);
        step.await.map_err(|error| error.code)
    }

    async fn decide(
        &self,
        request: &[(String, String)],
        session: &mut BrowserSsoSession,
        decision: ConsentDecision,
        now: OffsetDateTime,
    ) -> Result<AuthorizeStep, ErrorCode> {
        let (state, request) = (&self.state, request.to_vec());
        let step = state.decide_consent(REALM, request, session, decision, now);
        step.await.map_err(|error| error.code)
    }

    /// The consent page of `request`, which must be what the engine asks for.
    async fn consent_prompt(
        &self,
        request: &[(String, String)],
        session: &mut BrowserSsoSession,
    ) -> ConsentPrompt {
        match self.step(request, Some(session)).await {
            Ok(AuthorizeStep::RequireConsent(prompt)) => prompt,
            other => panic!("expected a consent prompt, got {other:?}"),
        }
    }

    /// `POST /token` with the PKCE verifier.
    async fn exchange(&self, client_id: &str, code: &str) -> (StatusCode, Value) {
        let form = format!(
            "grant_type=authorization_code&client_id={client_id}&code={code}\
             &redirect_uri={}&code_verifier={VERIFIER}",
            REDIRECT_URI.replace(':', "%3A").replace('/', "%2F")
        );
        let request = Request::post(format!("/realms/{REALM}/oauth2/token"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn count(&self, query: &'static str, sub: Uuid) -> i64 {
        let count = sqlx::query_scalar(query).bind(sub).fetch_one(&self.admin);
        count.await.unwrap()
    }
}

/// A valid authorization request of `client_id` with `overrides` applied. An empty value
/// is a parameter the provider treats as absent.
fn request(client_id: &str, overrides: &[(&str, &str)]) -> Vec<(String, String)> {
    let challenge = pkce_s256_challenge(VERIFIER);
    let mut pairs = vec![
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", REDIRECT_URI),
        ("scope", "orders:read openid"),
        ("state", HOSTILE_STATE),
        ("nonce", "n-1"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    for (name, value) in overrides {
        pairs.retain(|(existing, _)| existing != name);
        pairs.push((*name, *value));
    }
    let owned = |(name, value): (&str, &str)| (name.to_owned(), value.to_owned());
    pairs.into_iter().map(owned).collect()
}

/// The still percent-encoded query parameter `name` of a redirect to the registered URI.
fn redirected<'a>(location: &'a str, name: &str) -> Option<&'a str> {
    let (target, query) = location.split_once('?').unwrap();
    assert_eq!(target, REDIRECT_URI, "redirected somewhere else");
    let mut pairs = query.split('&').filter_map(|pair| pair.split_once('='));
    pairs.find(|(key, _)| *key == name).map(|(_, value)| value)
}

/// The error an [`AuthorizeStep::ErrorRedirect`] reports to the registered redirect URI.
fn error_redirect(step: Result<AuthorizeStep, ErrorCode>) -> ErrorCode {
    match step {
        Ok(AuthorizeStep::ErrorRedirect { location, error }) => {
            let location = location.as_str();
            assert_eq!(redirected(location, "error"), Some(error.as_str()));
            assert_eq!(redirected(location, "state"), Some(ENCODED_STATE));
            error
        }
        other => panic!("expected an error redirect, got {other:?}"),
    }
}

fn code_of(step: Result<AuthorizeStep, ErrorCode>) -> String {
    match step {
        Ok(AuthorizeStep::Redirect(location)) => {
            let location = location.as_str();
            assert_eq!(redirected(location, "iss"), Some(ENCODED_ISSUER));
            assert_eq!(redirected(location, "state"), Some(ENCODED_STATE));
            let code = redirected(location, "code");
            code.expect("an authorization code").to_owned()
        }
        other => panic!("expected the code redirect, got {other:?}"),
    }
}

/// A relying party on loopback that answers every request with `status_line` (`None`: it
/// accepts and never answers). Returns its logout URI and the requests it received.
async fn relying_party(status_line: Option<&'static str>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!(
        "http://{}/backchannel-logout",
        listener.local_addr().unwrap()
    );
    let received = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&received);
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some(status_line) = status_line else {
                held.push(stream);
                continue;
            };
            let mut text = String::new();
            let mut chunk = [0_u8; 4096];
            // The whole request: the head, then as many body bytes as it announces.
            while !text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                let length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("Content-Length: "));
                length.and_then(|length| length.parse().ok()) == Some(body.len())
            }) {
                let read = stream.read(&mut chunk).await.unwrap();
                assert_ne!(read, 0, "the request ended early: {text}");
                text.push_str(std::str::from_utf8(&chunk[..read]).unwrap());
            }
            seen.lock().unwrap().push(text);
            let answer = format!(
                "HTTP/1.1 {status_line}\r\nLocation: http://127.0.0.1:1/elsewhere\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    (uri, received)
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
async fn login_then_consent_then_code_then_pkce_exchange() {
    let h = Harness::new().await;
    let client = h.client(None).await;
    let asked = request(&client, &[]);

    // Nobody is signed in: the host shows its login and runs the same request again.
    let Ok(AuthorizeStep::RequireLogin(login)) = h.step(&asked, None).await else {
        panic!("expected a login prompt");
    };
    assert!(!login.reauthenticate);

    // Signed in, never consented: the prompt names the request, and nothing the client sent.
    let mut session = h.signed_in().await;
    let prompt = h.consent_prompt(&asked, &mut session).await;
    assert_eq!(prompt.client_id, client);
    assert_eq!(prompt.redirect_uri, REDIRECT_URI);
    assert_eq!(prompt.scopes, ["openid", "orders:read"]);
    assert!(!format!("{prompt:?}").contains("script"), "{prompt:?}");
    assert!(session.active_rp_clients.is_empty());

    // The approval is recorded and answered with a code, bound to this request.
    let now = OffsetDateTime::now_utc();
    let approve = ConsentDecision::Approve {
        binding: prompt.binding,
    };
    let code = code_of(h.decide(&asked, &mut session, approve, now).await);
    assert!(session.active_rp_clients.contains(&client));

    let (status, tokens) = h.exchange(&client, &code).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let id_token = tokens["id_token"].as_str().unwrap();
    let id = h.state.verify_id_token(REALM, &client, id_token, now);
    let id = id.unwrap();
    assert_eq!(id.sub, session.subject_id);
    assert_eq!(id.nonce.as_deref(), Some("n-1"));
    assert_eq!(id.acr, session.acr);
    assert_eq!(id.amr, ["pwd", "otp", "mfa"]);
    assert_eq!(id.sid.as_deref(), Some(session.session_id.as_str()));
    assert_eq!(id.auth_time, session.auth_time.unix_timestamp());
    // Single use.
    let (status, replay) = h.exchange(&client, &code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(replay["error"], "invalid_grant");

    // The consent is on record: the same and a narrower request need no page, a wider one,
    // `prompt=consent` and `prompt=login` do.
    code_of(h.step(&asked, Some(&mut session)).await);
    let narrower = request(&client, &[("scope", "openid")]);
    code_of(h.step(&narrower, Some(&mut session)).await);
    let wider = request(&client, &[("scope", WIDER_SCOPE)]);
    h.consent_prompt(&wider, &mut session).await;
    let again = request(&client, &[("prompt", "consent")]);
    h.consent_prompt(&again, &mut session).await;
    // `prompt=login` and `max_age=0` want a login in this flow, whatever the session's age.
    for fresh in [("prompt", "login"), ("max_age", "0")] {
        let (t0, ms) = (OffsetDateTime::now_utc(), Duration::milliseconds(1));
        let other = request(&client, &[fresh, ("nonce", "n-2")]);
        let fresh = request(&client, &[fresh]);
        session.auth_time = t0;
        let step = h.resume(&fresh, Some(&mut session), None, t0).await;
        let Ok(AuthorizeStep::RequireLogin(login)) = step else {
            panic!("expected a login prompt, got {step:?}");
        };
        let binding = Some(login.binding.as_str());
        // Not for a session from before the prompt, another request, or ten minutes later.
        let late = t0 + Duration::minutes(10);
        let refused = [
            (&fresh, t0 - ms, t0 + ms),
            (&other, t0 + ms, t0 + ms),
            (&fresh, t0 + ms, late),
        ];
        for (asked, auth_time, now) in refused {
            session.auth_time = auth_time;
            let step = h.resume(asked, Some(&mut session), binding, now).await;
            assert!(matches!(step, Ok(AuthorizeStep::RequireLogin(_))));
        }
        // Once: the same binding on the same request, replayed, gets no second code.
        let later = t0 + ms + ms;
        code_of(h.resume(&fresh, Some(&mut session), binding, later).await);
        let step = h.resume(&fresh, Some(&mut session), binding, later).await;
        assert!(matches!(step, Ok(AuthorizeStep::RequireLogin(_))));
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn prompt_none_reports_login_required_and_consent_required_without_ui() {
    let h = Harness::new().await;
    let client = h.client(None).await;
    let silent = request(&client, &[("prompt", "none")]);
    let step = h.step(&silent, None).await;
    assert_eq!(error_redirect(step), E::LoginRequired);

    let mut session = h.signed_in().await;
    let step = h.step(&silent, Some(&mut session)).await;
    assert_eq!(error_redirect(step), E::ConsentRequired);
    let both = request(&client, &[("prompt", "none login")]);
    let step = h.step(&both, Some(&mut session)).await;
    assert_eq!(error_redirect(step), E::InvalidRequest);

    // Once the user has agreed, the silent request succeeds ...
    let asked = request(&client, &[]);
    let binding = h.consent_prompt(&asked, &mut session).await.binding;
    let now = OffsetDateTime::now_utc();
    let approve = ConsentDecision::Approve { binding };
    code_of(h.decide(&asked, &mut session, approve, now).await);
    code_of(h.step(&silent, Some(&mut session)).await);

    // ... until the session ends: expired, of an older session version, or too old.
    let aged = request(&client, &[("prompt", "none"), ("max_age", "1")]);
    let step = h.step(&aged, Some(&mut session)).await;
    assert_eq!(error_redirect(step), E::LoginRequired);
    let mut expired = session.clone();
    expired.expires_at = now - Duration::seconds(1);
    let step = h.step(&silent, Some(&mut expired)).await;
    assert_eq!(error_redirect(step), E::LoginRequired);
    sqlx::query("UPDATE subjects SET session_version = session_version + 1 WHERE sub = $1")
        .bind(session.subject_id)
        .execute(&h.admin)
        .await
        .unwrap();
    let step = h.step(&silent, Some(&mut session)).await;
    assert_eq!(error_redirect(step), E::LoginRequired);
    let step = h.step(&asked, Some(&mut session)).await;
    assert!(matches!(step, Ok(AuthorizeStep::RequireLogin(_))));
    // A session of another realm is no session here.
    session.realm_id = RealmId::new("admin").unwrap();
    let step = h.step(&silent, Some(&mut session)).await;
    assert_eq!(error_redirect(step), E::LoginRequired);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn open_redirect_weak_pkce_scope_escalation_and_foreign_consent_are_refused() {
    let h = Harness::new().await;
    let client = h.client(None).await;
    let mut session = h.signed_in().await;
    let sub = session.subject_id;
    let now = OffsetDateTime::now_utc();

    // An address the client did not register is answered directly: never a redirect.
    for redirect_uri in [
        "https://evil.example/auth/callback",
        "https://app.example.com/auth/callback/../x",
        "https://app.example.com.evil.example/auth/callback",
        "https://app.example.com/auth/callback?next=https://evil.example",
    ] {
        let forged = request(&client, &[("redirect_uri", redirect_uri)]);
        let step = h.step(&forged, Some(&mut session)).await;
        assert_eq!(step, Err(E::InvalidRequest), "{redirect_uri}");
        assert_eq!(h.step(&forged, None).await, Err(E::InvalidRequest));
        let deny = h.decide(&forged, &mut session, ConsentDecision::Deny, now);
        assert_eq!(deny.await, Err(E::InvalidRequest));
    }
    let unknown = request("no-such-client", &[]);
    assert_eq!(h.step(&unknown, None).await, Err(E::InvalidRequest));

    // PKCE `S256` is mandatory, scopes stay inside the registration, only `code` is issued.
    let cases: [(&[(&str, &str)], ErrorCode); 5] = [
        (&[("code_challenge", "")], E::InvalidRequest),
        (&[("code_challenge_method", "")], E::InvalidRequest),
        (&[("code_challenge_method", "plain")], E::InvalidRequest),
        (&[("scope", "openid admin:everything")], E::InvalidScope),
        (&[("response_type", "token")], E::UnsupportedResponseType),
    ];
    for (overrides, expected) in cases {
        let weak = request(&client, overrides);
        let step = h.step(&weak, Some(&mut session)).await;
        assert_eq!(error_redirect(step), expected, "{overrides:?}");
    }

    // An approval is worth nothing for any request but the one it was shown for.
    let asked = request(&client, &[]);
    let binding = h.consent_prompt(&asked, &mut session).await.binding;
    let approve = || ConsentDecision::Approve {
        binding: binding.clone(),
    };
    let other_challenge = pkce_s256_challenge("another-verifier-another-verifier-another-0123");
    let other_client = h.client(None).await;
    let mismatches = [
        request(&client, &[("scope", WIDER_SCOPE)]),
        request(&client, &[("code_challenge", &other_challenge)]),
        request(&client, &[("nonce", "n-2")]),
        request(&client, &[("state", "another-state")]),
        request(&client, &[("state", "")]),
        request(&client, &[("max_age", "0")]),
        request(&client, &[("prompt", "login")]),
        request(&other_client, &[]),
    ];
    for mismatch in &mismatches {
        let step = h.decide(mismatch, &mut session, approve(), now).await;
        assert_eq!(step, Err(E::InvalidRequest), "{mismatch:?}");
    }
    let mut other_session = BrowserSsoSession {
        session_id: "sid-of-another-browser".to_owned(),
        ..session.clone()
    };
    let step = h.decide(&asked, &mut other_session, approve(), now).await;
    assert_eq!(step, Err(E::InvalidRequest));
    let late = now + Duration::minutes(11);
    let step = h.decide(&asked, &mut session, approve(), late).await;
    assert_eq!(step, Err(E::InvalidRequest));
    let forged = ConsentDecision::Approve {
        binding: format!("{}.AAAA", late.unix_timestamp()),
    };
    let step = h.decide(&asked, &mut session, forged, now).await;
    assert_eq!(step, Err(E::InvalidRequest));

    // None of that recorded a consent or signed the session in anywhere.
    let consents = "SELECT count(*) FROM consent_records WHERE sub = $1";
    assert_eq!(h.count(consents, sub).await, 0);
    assert!(session.active_rp_clients.is_empty() && other_session.active_rp_clients.is_empty());
    let deny = ConsentDecision::Deny;
    let step = h.decide(&asked, &mut session, deny, now).await;
    assert_eq!(error_redirect(step), E::AccessDenied);
    assert_eq!(h.count(consents, sub).await, 0);

    // The real approval works once it is the real request.
    code_of(h.decide(&asked, &mut session, approve(), now).await);
    assert_eq!(h.count(consents, sub).await, 1);
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn logout_tokens_reach_every_relying_party_and_no_internal_address() {
    use LogoutDeliveryStatus::{Delivered, Refused, Rejected, TimedOut};
    let h = Harness::new().await;
    let (uri_a, received_a) = relying_party(Some("204 No Content")).await;
    let (uri_b, received_b) = relying_party(Some("200 OK")).await;
    let (uri_redirecting, _) = relying_party(Some("302 Found")).await;
    let (uri_silent, _) = relying_party(None).await;
    let internal = "https://10.0.0.5/backchannel-logout";
    let uris = [&uri_a, &uri_b, &uri_redirecting, &uri_silent, internal];
    let mut session = h.signed_in().await;
    let mut clients = Vec::new();
    for uri in uris {
        clients.push(h.client(Some(uri)).await);
    }
    // A relying party without a `backchannel_logout_uri` gets no token.
    session.active_rp_clients = clients.iter().cloned().collect();
    session.active_rp_clients.insert(h.client(None).await);

    let now = OffsetDateTime::now_utc();
    let deliveries = h.state.session_logout_tokens(REALM, &session, now);
    let mut deliveries = deliveries.await.unwrap();
    deliveries.sort_by_key(|delivery| clients.iter().position(|id| *id == delivery.client_id));
    assert_eq!(deliveries.len(), 5);

    for delivery in &deliveries {
        let token = delivery.logout_token.expose();
        let part = |index| token.split('.').nth(index).unwrap();
        let part = |index| URL_SAFE_NO_PAD.decode(part(index)).unwrap();
        let header: Value = serde_json::from_slice(&part(0)).unwrap();
        assert_eq!(header["typ"], "logout+jwt");
        let claims: Value = serde_json::from_slice(&part(1)).unwrap();
        // Exactly these claims: no `nonce`, nothing else.
        let expected = json!({
            "iss": format!("{BASE_URL}/realms/{REALM}"), "sub": session.subject_id,
            "sid": session.session_id, "aud": delivery.client_id, "jti": delivery.jti,
            "iat": now.unix_timestamp(), "exp": now.unix_timestamp() + 120,
            "events": {BACKCHANNEL_LOGOUT_EVENT: {}},
        });
        assert_eq!(claims, expected);
        // The signature holds under the realm's published key, for this client only.
        let verify = |aud: &str| h.state.verify_logout_token(REALM, aud, token, now);
        assert_eq!(verify(&delivery.client_id).unwrap().jti, delivery.jti);
        assert!(verify("another-client").is_err());
    }

    // One relying party never answers; the others are not held up by it.
    let dispatcher = BackchannelLogoutDispatcher::loopback_test_mode()
        .with_timeout(std::time::Duration::from_secs(1));
    let started = std::time::Instant::now();
    let outcomes = dispatcher.deliver_all(deliveries.clone()).await;
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
    let statuses: Vec<_> = outcomes.iter().map(|outcome| outcome.status).collect();
    let refused = Refused(LogoutUriRefusal::ForbiddenAddress);
    assert_eq!(
        statuses,
        [Delivered, Delivered, Rejected(302), TimedOut, refused]
    );
    let ids = outcomes.iter().map(|outcome| &outcome.client_id);
    assert!(ids.eq(&clients));

    for (received, delivery) in [(&received_a, &deliveries[0]), (&received_b, &deliveries[1])] {
        let received = received.lock().unwrap();
        let [request] = received.as_slice() else {
            panic!("expected exactly one request, got {received:?}");
        };
        assert!(request.starts_with("POST /backchannel-logout HTTP/1.1\r\n"));
        assert!(request.contains("\r\nContent-Type: application/x-www-form-urlencoded\r\n"));
        let body = format!("\r\n\r\nlogout_token={}", delivery.logout_token.expose());
        assert!(request.ends_with(&body), "{request}");
    }
}
