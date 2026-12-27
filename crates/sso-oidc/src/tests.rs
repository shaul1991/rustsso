//! Router-level tests that need no database: discovery, JWKS, realm and audience isolation
//! of issued tokens, key rotation, and request errors that are decided before any query.

use std::collections::BTreeSet;
use std::sync::{Arc, PoisonError};

use aws_lc_rs::signature::Ed25519KeyPair;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sso_crypto::{
    CryptoError, JwksKeyRing, KeyState, SecretBytes, SigningAlgorithm, SigningKey, VerifyingKey,
};
use sso_domain::{Audience, ClientId, RealmId};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use uuid::Uuid;

use crate::code::{CodeGrant, Consumed, IssueError};
use crate::tokens::{AccessClaims, GrantKind, IdClaims, TokenUse};
use crate::{
    BACKCHANNEL_LOGOUT_EVENT, CodeLimits, InMemoryJtiReplayStore, IntrospectCaller,
    IntrospectCallerKind, InvalidConfig, JtiReplayStore, LogoutDelivery, LogoutDispatch,
    LogoutDispatchError, LogoutDispatcher, LogoutTokenClaims, NhiKeyResolver, OidcConfig,
    OidcState, RealmKeys, router,
};

const BASE_URL: &str = "https://auth.example.com";
const TTL: Duration = Duration::seconds(300);

fn keys(algorithm: SigningAlgorithm, mac_key: u8, now: OffsetDateTime) -> RealmKeys {
    let key = SigningKey::generate(algorithm).unwrap();
    let kid = key.kid().to_owned();
    // The same private key once more: Logout Tokens are signed outside the ring.
    let logout_signing =
        SigningKey::from_pkcs8_der(&kid, algorithm, key.expose_pkcs8_der()).unwrap();
    let mut signing = JwksKeyRing::new();
    signing.stage(key).unwrap();
    signing.activate(&kid, now, TTL).unwrap();
    RealmKeys {
        signing,
        mac_key: SecretBytes::from_slice(&[mac_key; 32]),
        logout_signing: Some(logout_signing),
    }
}

/// Two realms with separate keys. The pool is never connected.
pub(crate) fn state(now: OffsetDateTime) -> OidcState {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:1/unused")
        .unwrap();
    let config = OidcConfig {
        base_url: format!("{BASE_URL}/"),
        refresh_ttl: Duration::days(30),
        code_limits: CodeLimits::default(),
        ..OidcConfig::new(String::new())
    };
    OidcState::new(
        &config,
        pool,
        [
            (
                RealmId::new("admin").unwrap(),
                keys(SigningAlgorithm::Es256, 1, now),
            ),
            (
                RealmId::new("ecosystem").unwrap(),
                keys(SigningAlgorithm::EdDsa, 2, now),
            ),
        ],
    )
    .unwrap()
}

fn id_token(state: &OidcState, realm: &str, client_id: &str, now: OffsetDateTime) -> String {
    let claims = IdClaims {
        iss: state.issuer(realm),
        sub: Uuid::now_v7(),
        aud: client_id.to_owned(),
        exp: (now + TTL).unix_timestamp(),
        iat: now.unix_timestamp(),
        auth_time: now.unix_timestamp(),
        nonce: Some("n-1".to_owned()),
        acr: None,
        amr: Vec::new(),
        sid: None,
        locale: "ko-KR".to_owned(),
        token_use: TokenUse::Id,
    };
    state.sign(realm, &claims).unwrap()
}

fn access_token(state: &OidcState, realm: &str, audience: &str, now: OffsetDateTime) -> String {
    let claims = AccessClaims {
        iss: state.issuer(realm),
        sub: Uuid::now_v7(),
        aud: audience.to_owned(),
        exp: (now + TTL).unix_timestamp(),
        iat: now.unix_timestamp(),
        nbf: now.unix_timestamp(),
        jti: Uuid::now_v7(),
        client_id: "app-a".to_owned(),
        scope: "openid".to_owned(),
        sv: Some(1),
        fid: Some(Uuid::now_v7()),
        token_use: TokenUse::Access,
        gty: GrantKind::Session,
        act: None,
        imp_ro: false,
        imp_id: None,
        nhi_kind: None,
        cnf: None,
    };
    state.sign(realm, &claims).unwrap()
}

async fn call(state: &OidcState, request: Request<Body>) -> (StatusCode, Value) {
    let response = router(state.clone()).oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn get(path: &str) -> Request<Body> {
    Request::get(path).body(Body::empty()).unwrap()
}

fn post_form(path: &str, body: &'static str) -> Request<Body> {
    Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap()
}

#[tokio::test]
async fn each_realm_publishes_its_own_issuer_and_keys() {
    let state = state(OffsetDateTime::now_utc());
    let mut kids = Vec::new();
    for realm in ["admin", "ecosystem"] {
        let issuer = format!("{BASE_URL}/realms/{realm}");
        let (status, doc) = call(
            &state,
            get(&format!("/realms/{realm}/.well-known/openid-configuration")),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(doc["issuer"], issuer);
        assert_eq!(doc["jwks_uri"], format!("{issuer}/.well-known/jwks.json"));
        assert_eq!(doc["code_challenge_methods_supported"], json!(["S256"]));
        assert_eq!(
            doc["id_token_signing_alg_values_supported"],
            json!(["EdDSA", "ES256"])
        );

        let (status, jwks) = call(
            &state,
            get(&format!("/realms/{realm}/.well-known/jwks.json")),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let keys = jwks["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 1);
        assert!(
            keys[0].get("d").is_none(),
            "private key material in the JWKS"
        );
        kids.push(keys[0]["kid"].as_str().unwrap().to_owned());
    }
    assert_ne!(kids[0], kids[1]);
}

#[tokio::test]
async fn unknown_realm_is_not_found_on_every_endpoint() {
    let state = state(OffsetDateTime::now_utc());
    let requests = [
        get("/realms/other/.well-known/openid-configuration"),
        get("/realms/other/.well-known/jwks.json"),
        get("/realms/other/oauth2/authorize?client_id=app"),
        post_form("/realms/other/oauth2/token", "grant_type=refresh_token"),
        post_form("/realms/other/oauth2/introspect", "token=x"),
        post_form("/realms/other/oauth2/revoke", "token=x&client_id=app"),
    ];
    for request in requests {
        let path = request.uri().path().to_owned();
        let (status, body) = call(&state, request).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(body["error"], "not_found", "{path}");
    }
}

/// `SEC-01`: a token of one realm is worthless in the other, whatever audience is asked for.
#[tokio::test]
async fn sec_01_token_of_another_realm_is_rejected() {
    let now = OffsetDateTime::now_utc();
    let state = state(now);
    let token = access_token(&state, "ecosystem", "api:app-a", now);

    assert!(
        state
            .verify_access_token("ecosystem", "api:app-a", &token, now)
            .is_ok()
    );
    assert_eq!(
        state.verify_access_token("admin", "api:app-a", &token, now),
        Err(CryptoError::UnknownKid)
    );
    assert_eq!(
        state.verify_access_token("other", "api:app-a", &token, now),
        Err(CryptoError::InvalidIssuer)
    );

    // Even a realm that trusted the same key would refuse the foreign issuer: here the
    // ecosystem ring signs a token that names the admin issuer.
    let mut claims: AccessClaims = state
        .verify_access_token("ecosystem", "api:app-a", &token, now)
        .unwrap();
    claims.iss = state.issuer("admin");
    let forged = state.sign("ecosystem", &claims).unwrap();
    assert_eq!(
        state.verify_access_token("ecosystem", "api:app-a", &forged, now),
        Err(CryptoError::InvalidIssuer)
    );
}

/// `SEC-08`: a token for app A is rejected by app B.
#[tokio::test]
async fn sec_08_token_for_another_audience_is_rejected() {
    let now = OffsetDateTime::now_utc();
    let state = state(now);
    let token = access_token(&state, "ecosystem", "api:app-a", now);
    assert!(
        state
            .verify_access_token("ecosystem", "api:app-a", &token, now)
            .is_ok()
    );
    for audience in ["api:app-b", "api:app-a2", "api:app", "app-a", "API:APP-A"] {
        assert_eq!(
            state.verify_access_token("ecosystem", audience, &token, now),
            Err(CryptoError::InvalidAudience),
            "{audience}"
        );
    }
}

/// An ID token is not an access token, even when its `aud` happens to equal an API audience.
#[tokio::test]
async fn id_token_is_not_accepted_as_an_access_token() {
    let now = OffsetDateTime::now_utc();
    let state = state(now);
    let id_token = state
        .sign(
            "ecosystem",
            &IdClaims {
                iss: state.issuer("ecosystem"),
                sub: Uuid::now_v7(),
                aud: "app-a".to_owned(),
                exp: (now + TTL).unix_timestamp(),
                iat: now.unix_timestamp(),
                auth_time: now.unix_timestamp(),
                nonce: None,
                acr: None,
                amr: Vec::new(),
                sid: None,
                locale: "ko-KR".to_owned(),
                token_use: TokenUse::Id,
            },
        )
        .unwrap();
    assert!(matches!(
        state.verify_access_token("ecosystem", "app-a", &id_token, now),
        Err(CryptoError::InvalidClaim(_))
    ));
}

/// `SEC-08`: through `staged -> active -> retiring -> retired`, no token that is still
/// within its lifetime ever fails, and the published JWKS always covers every such token.
#[tokio::test]
async fn sec_08_key_rotation_never_fails_a_live_token() {
    let start = OffsetDateTime::now_utc();
    let state = state(start);
    let ring = state.key_ring("ecosystem").unwrap();
    let published = |state: &OidcState| {
        let jwks = state.ring("ecosystem").unwrap().jwks().unwrap();
        jwks.keys
            .iter()
            .map(|key| key.common.key_id.clone().unwrap())
            .collect::<Vec<_>>()
    };
    let verify = |token: &str, now| state.verify_access_token("ecosystem", "api:app-a", token, now);
    let old_kid = published(&state).remove(0);
    let before = access_token(&state, "ecosystem", "api:app-a", start);

    // Stage: the next key is published before it signs anything.
    let next = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
    let next_kid = next.kid().to_owned();
    ring.write()
        .unwrap_or_else(PoisonError::into_inner)
        .stage(next)
        .unwrap();
    assert_eq!(published(&state), [old_kid.clone(), next_kid.clone()]);
    let while_staged = access_token(&state, "ecosystem", "api:app-a", start);
    assert!(verify(&before, start).is_ok() && verify(&while_staged, start).is_ok());

    // Activate: new tokens use the new key, the old key keeps verifying.
    let switch = start + Duration::seconds(60);
    ring.write()
        .unwrap_or_else(PoisonError::into_inner)
        .activate(&next_kid, switch, TTL)
        .unwrap();
    assert_eq!(published(&state), [old_kid.clone(), next_kid.clone()]);
    let after = access_token(&state, "ecosystem", "api:app-a", switch);
    for token in [&before, &while_staged, &after] {
        assert!(verify(token, switch).is_ok());
    }

    // Retiring: every second until the last old-key token has expired still verifies it.
    let last_old_expiry = start + TTL;
    let mut failures = 0;
    let mut at = switch;
    while at < last_old_expiry {
        failures += usize::from(verify(&before, at).is_err() || verify(&while_staged, at).is_err());
        at += Duration::seconds(1);
    }
    assert_eq!(failures, 0);
    assert_eq!(
        ring.write()
            .unwrap_or_else(PoisonError::into_inner)
            .retire(&old_kid, last_old_expiry),
        Err(CryptoError::RetireTooEarly)
    );

    // Retired: only possible once no token of the old key can still be valid.
    let retire_after = state
        .ring("ecosystem")
        .unwrap()
        .status(&old_kid)
        .unwrap()
        .retire_after;
    let retire_at = retire_after.unwrap();
    assert!(retire_at >= last_old_expiry);
    ring.write()
        .unwrap_or_else(PoisonError::into_inner)
        .retire(&old_kid, retire_at)
        .unwrap();
    assert_eq!(
        state
            .ring("ecosystem")
            .unwrap()
            .status(&old_kid)
            .unwrap()
            .state,
        KeyState::Retired
    );
    assert_eq!(published(&state), [next_kid]);
    assert_eq!(verify(&before, retire_at), Err(CryptoError::UnknownKid));
    let late = access_token(&state, "ecosystem", "api:app-a", retire_at);
    assert!(verify(&late, retire_at).is_ok());
}

#[tokio::test]
async fn token_endpoint_refuses_malformed_requests_before_any_lookup() {
    let state = state(OffsetDateTime::now_utc());
    let path = "/realms/ecosystem/oauth2/token";
    let cases = [
        (
            "grant_type=password&username=a&password=b",
            "unsupported_grant_type",
        ),
        ("grant_type=implicit", "unsupported_grant_type"),
        (
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer",
            "unsupported_grant_type",
        ),
        ("client_id=app", "invalid_request"),
        (
            "grant_type=authorization_code&client_id=app",
            "invalid_request",
        ),
        // SEC-06: no code_verifier.
        (
            "grant_type=authorization_code&client_id=app&code=c&redirect_uri=https%3A%2F%2Fa%2Fcb",
            "invalid_request",
        ),
        (
            "grant_type=refresh_token&grant_type=authorization_code",
            "invalid_request",
        ),
        ("grant_type=refresh_token&client_id=app", "invalid_request"),
        (
            "grant_type=refresh_token&client_id=app&refresh_token=not-a-token",
            "invalid_grant",
        ),
    ];
    for (body, error) in cases {
        let (status, answer) = call(&state, post_form(path, body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(answer["error"], error, "{body}");
    }

    let json_body = Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"grant_type":"refresh_token"}"#))
        .unwrap();
    let (status, answer) = call(&state, json_body).await;
    assert_eq!(
        (status, &answer["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_request"))
    );

    let (status, _) = call(&state, get(path)).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn authorize_without_a_client_id_is_a_direct_400() {
    let state = state(OffsetDateTime::now_utc());
    for query in ["", "?response_type=code", "?client_id=a&client_id=b"] {
        let request = get(&format!("/realms/ecosystem/oauth2/authorize{query}"));
        let response = router(state.clone()).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
        assert!(
            response.headers().get(header::LOCATION).is_none(),
            "{query}"
        );
    }
}

/// Blocker 2: a MAC key that is too short to authenticate anything is refused at start-up.
#[tokio::test]
async fn short_mac_key_is_refused() {
    let now = OffsetDateTime::now_utc();
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:1/unused")
        .unwrap();
    let config = OidcConfig {
        base_url: BASE_URL.to_owned(),
        refresh_ttl: Duration::days(30),
        code_limits: CodeLimits::default(),
        ..OidcConfig::new(String::new())
    };
    let mut weak = keys(SigningAlgorithm::EdDsa, 1, now);
    weak.mac_key = SecretBytes::from_slice(&[1; 31]);
    let realms = [(RealmId::new("ecosystem").unwrap(), weak)];
    let refused = InvalidConfig::MacKeyTooShort {
        realm: "ecosystem".to_owned(),
    };
    assert_eq!(OidcState::new(&config, pool, realms).err(), Some(refused));
}

#[derive(Debug)]
struct Unreachable;

impl LogoutDispatcher for Unreachable {
    fn dispatch<'a>(&'a self, _: &'a LogoutDelivery) -> LogoutDispatch<'a> {
        Box::pin(std::future::ready(Err(LogoutDispatchError)))
    }
}

impl NhiKeyResolver for Unreachable {
    fn keys(&self, _: &str, _: Uuid) -> Vec<VerifyingKey> {
        Vec::new()
    }
}

/// What `OidcState::new` answers for `ecosystem` keys built by `keys`, with or without a
/// Back-Channel Logout transport. `admin` is always in order.
fn start_up(
    with_dispatcher: bool,
    keys_of: impl FnOnce(&mut RealmKeys),
) -> Result<OidcState, InvalidConfig> {
    let now = OffsetDateTime::now_utc();
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:1/unused")
        .unwrap();
    let mut config = OidcConfig::new(BASE_URL);
    if with_dispatcher {
        config.logout_dispatcher = Some(Arc::new(Unreachable));
    }
    let mut ecosystem = keys(SigningAlgorithm::EdDsa, 2, now);
    keys_of(&mut ecosystem);
    let realms = [
        (
            RealmId::new("admin").unwrap(),
            keys(SigningAlgorithm::Es256, 1, now),
        ),
        (RealmId::new("ecosystem").unwrap(), ecosystem),
    ];
    OidcState::new(&config, pool, realms)
}

/// Another private key under the `kid` of `key`.
fn impostor(key: &SigningKey) -> SigningKey {
    let other = SigningKey::generate(key.algorithm()).unwrap();
    SigningKey::from_pkcs8_der(key.kid(), key.algorithm(), other.expose_pkcs8_der()).unwrap()
}

/// With a Back-Channel Logout transport, a provider is only built if every realm can sign
/// Logout Tokens with its ring's active key.
#[tokio::test]
async fn a_logout_transport_without_matching_signing_keys_is_refused_at_start_up() {
    let missing = InvalidConfig::LogoutSigningKeyMissing {
        realm: "ecosystem".to_owned(),
    };
    let mismatch = InvalidConfig::LogoutSigningKeyMismatch {
        realm: "ecosystem".to_owned(),
    };
    let outcome = |with_dispatcher, keys_of: fn(&mut RealmKeys)| {
        start_up(with_dispatcher, keys_of).map(|_| ())
    };

    assert_eq!(outcome(true, |_| {}), Ok(()));
    assert_eq!(
        outcome(true, |keys| keys.logout_signing = None),
        Err(missing)
    );
    // A key the ring does not know.
    let stranger: fn(&mut RealmKeys) = |keys| {
        keys.logout_signing = Some(SigningKey::generate(SigningAlgorithm::EdDsa).unwrap());
    };
    assert_eq!(outcome(true, stranger), Err(mismatch.clone()));
    // The right `kid` on another key: the JWKS has a different public key under it.
    let same_kid: fn(&mut RealmKeys) = |keys| {
        keys.logout_signing = keys.logout_signing.as_ref().map(impostor);
    };
    assert_eq!(outcome(true, same_kid), Err(mismatch.clone()));
    // A key the ring publishes but does not sign with.
    let staged: fn(&mut RealmKeys) = |keys| {
        let next = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let copy =
            SigningKey::from_pkcs8_der(next.kid(), next.algorithm(), next.expose_pkcs8_der());
        keys.signing.stage(next).unwrap();
        keys.logout_signing = Some(copy.unwrap());
    };
    assert_eq!(outcome(true, staged), Err(mismatch.clone()));

    // Without a transport no key is needed, but a wrong one is still not taken.
    assert_eq!(outcome(false, |keys| keys.logout_signing = None), Ok(()));
    assert_eq!(outcome(false, stranger), Err(mismatch.clone()));
    assert_eq!(outcome(false, same_kid), Err(mismatch));
}

/// Machine identities are only served with an explicit place to claim their `jti`s.
#[tokio::test]
async fn machine_identity_keys_without_a_jti_replay_store_are_refused_at_start_up() {
    let now = OffsetDateTime::now_utc();
    let build = |store: Option<Arc<dyn JtiReplayStore>>| {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .unwrap();
        let config = OidcConfig {
            nhi_keys: Some(Arc::new(Unreachable)),
            jti_replay_store: store,
            ..OidcConfig::new(BASE_URL)
        };
        let realms = [(
            RealmId::new("ecosystem").unwrap(),
            keys(SigningAlgorithm::EdDsa, 2, now),
        )];
        OidcState::new(&config, pool, realms).map(|_| ())
    };
    assert_eq!(build(None), Err(InvalidConfig::JtiReplayStoreMissing));
    let explicit = InMemoryJtiReplayStore::explicit_single_process_only(["ecosystem"], 8);
    assert_eq!(build(Some(Arc::new(explicit))), Ok(()));
    assert!(OidcConfig::new(BASE_URL).jti_replay_store.is_none());
}

/// Blocker 3: without a caller authenticated by the host, `/introspect` answers 401 and
/// nothing in the body can change that; a caller of another realm gets 403.
#[tokio::test]
async fn introspection_fails_closed_without_an_authenticated_caller() {
    let now = OffsetDateTime::now_utc();
    let state = state(now);
    let token = access_token(&state, "ecosystem", "api:app-a", now);
    let introspect = |body: String| {
        Request::post("/realms/ecosystem/oauth2/introspect")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap()
    };
    let bodies = [
        format!("token={token}"),
        format!("token={token}&client_id=app-a"),
        format!("token={token}&client_id=app-a&audience=api%3Aapp-a"),
        String::new(),
    ];
    for body in bodies {
        let (status, answer) = call(&state, introspect(body.clone())).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body:.40}");
        assert_eq!(answer["error"], "invalid_client");
        assert!(answer.get("active").is_none());
    }

    let callers = [
        IntrospectCallerKind::ResourceServer {
            audience: Audience::new("api:app-a").unwrap(),
        },
        IntrospectCallerKind::Client {
            client_id: ClientId::new("app-a").unwrap(),
        },
    ];
    for kind in callers {
        let mut request = introspect(format!("token={token}"));
        request.extensions_mut().insert(IntrospectCaller {
            realm: RealmId::new("admin").unwrap(),
            kind,
        });
        let (status, answer) = call(&state, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(answer.get("active").is_none());
    }
}

/// Blocker 5: each realm has its own code store and lock. A full ecosystem store leaves
/// the admin realm's untouched, and neither knows the other's codes.
#[tokio::test]
async fn code_stores_are_separate_per_realm() {
    let now = OffsetDateTime::now_utc();
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:1/unused")
        .unwrap();
    let config = OidcConfig {
        base_url: BASE_URL.to_owned(),
        refresh_ttl: Duration::days(30),
        code_limits: CodeLimits {
            max_pending: 2,
            ..CodeLimits::default()
        },
        ..OidcConfig::new(String::new())
    };
    let realms = [
        (
            RealmId::new("admin").unwrap(),
            keys(SigningAlgorithm::Es256, 1, now),
        ),
        (
            RealmId::new("ecosystem").unwrap(),
            keys(SigningAlgorithm::EdDsa, 2, now),
        ),
    ];
    let state = OidcState::new(&config, pool, realms).unwrap();
    let grant = || CodeGrant {
        client_id: "app".to_owned(),
        redirect_uri: "https://app.example.com/cb".to_owned(),
        code_challenge: "c".repeat(43),
        sub: Uuid::now_v7(),
        session_version: 1,
        family_id: Uuid::now_v7(),
        scope: BTreeSet::new(),
        nonce: None,
        auth_time: now,
        acr: None,
        amr: Vec::new(),
        sid: None,
        locale: "ko-KR".to_owned(),
        resource: None,
        dpop_jkt: None,
    };
    let admin = &state.realm("admin").unwrap().codes;
    let ecosystem = &state.realm("ecosystem").unwrap().codes;

    let (ecosystem_code, admin_code) = ("code-e", "code-a");
    ecosystem.issue(ecosystem_code, grant(), now).unwrap();
    ecosystem.issue("code-e2", grant(), now).unwrap();
    assert_eq!(
        ecosystem.issue("code-e3", grant(), now),
        Err(IssueError::Capacity)
    );

    admin.issue(admin_code, grant(), now).unwrap();
    assert!(matches!(
        admin.consume("app", ecosystem_code, now),
        Consumed::Unknown
    ));
    assert!(matches!(
        ecosystem.consume("app", admin_code, now),
        Consumed::Unknown
    ));
    assert!(matches!(
        admin.consume("app", admin_code, now),
        Consumed::Fresh { .. }
    ));
    assert!(matches!(
        ecosystem.consume("app", ecosystem_code, now),
        Consumed::Fresh { .. }
    ));
}

fn logout_claims(state: &OidcState, realm: &str, now: OffsetDateTime) -> LogoutTokenClaims {
    LogoutTokenClaims {
        iss: state.issuer(realm),
        sub: Uuid::now_v7(),
        aud: "app-a".to_owned(),
        iat: now.unix_timestamp(),
        exp: (now + Duration::seconds(120)).unix_timestamp(),
        jti: Uuid::now_v7(),
        sid: None,
        events: json!({BACKCHANNEL_LOGOUT_EVENT: {}}),
    }
}

fn header_of(token: &str) -> Value {
    let header = token.split('.').next().unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap()
}

/// `token` with its header replaced. The signature no longer matches, which is the point:
/// `typ` is refused before anything else is looked at.
fn with_header(token: &str, header: &Value) -> String {
    let (_, rest) = token.split_once('.').unwrap();
    format!("{}.{rest}", URL_SAFE_NO_PAD.encode(header.to_string()))
}

#[tokio::test]
async fn logout_token_header_says_logout_jwt_with_either_algorithm() {
    let now = OffsetDateTime::now_utc();
    let state = state(now);
    for (realm, alg) in [("admin", "ES256"), ("ecosystem", "EdDSA")] {
        let claims = logout_claims(&state, realm, now);
        let token = state.sign_logout_token(realm, &claims, now).unwrap();
        let header = header_of(&token);
        assert_eq!(header["typ"], "logout+jwt");
        assert_eq!(header["alg"], alg);
        let kid = state.ring(realm).unwrap().active_kid().unwrap().to_owned();
        assert_eq!(header["kid"], kid);
        // Verifiable with the keys the realm publishes, and only as what it is.
        assert_eq!(
            state.verify_logout_token(realm, "app-a", &token, now),
            Ok(claims)
        );
        let other = if realm == "admin" {
            "ecosystem"
        } else {
            "admin"
        };
        assert!(
            state
                .verify_logout_token(other, "app-a", &token, now)
                .is_err()
        );
        assert_eq!(
            state.verify_logout_token(realm, "app-b", &token, now),
            Err(CryptoError::InvalidAudience)
        );
        let expired = now + Duration::seconds(121);
        assert_eq!(
            state.verify_logout_token(realm, "app-a", &token, expired),
            Err(CryptoError::TokenExpired)
        );
    }
}

/// A Logout Token is signed by the realm for a client id, like an ID token, and a client id
/// can equal an API's audience. `typ` is what keeps it out of both verifiers.
#[tokio::test]
async fn logout_token_is_never_accepted_as_an_access_or_id_token() {
    let now = OffsetDateTime::now_utc();
    let state = state(now);
    let token = state
        .sign_logout_token("ecosystem", &logout_claims(&state, "ecosystem", now), now)
        .unwrap();
    let typ = Err(CryptoError::InvalidClaim("typ"));
    assert_eq!(
        state
            .verify_access_token("ecosystem", "app-a", &token, now)
            .map(|_| ()),
        typ
    );
    assert_eq!(
        state
            .verify_id_token("ecosystem", "app-a", &token, now)
            .map(|_| ()),
        typ
    );
    // Whatever the claims say: a logout token dressed up with the claims of the others.
    let access = access_token(&state, "ecosystem", "app-a", now);
    let id = id_token(&state, "ecosystem", "app-a", now);
    for spelling in [
        "logout+jwt",
        "LOGOUT+JWT",
        "application/logout+jwt",
        "at+jwt",
        "",
    ] {
        for token in [&access, &id] {
            let mut header = header_of(token);
            header["typ"] = json!(spelling);
            let relabelled = with_header(token, &header);
            let as_access = state.verify_access_token("ecosystem", "app-a", &relabelled, now);
            assert_eq!(as_access.map(|_| ()), typ, "{spelling:?}");
            let as_id = state.verify_id_token("ecosystem", "app-a", &relabelled, now);
            assert_eq!(as_id.map(|_| ()), typ, "{spelling:?}");
        }
    }
    // No `typ` at all is not a JWT of ours either.
    let mut header = header_of(&access);
    header.as_object_mut().unwrap().remove("typ");
    let untyped = with_header(&access, &header);
    assert_eq!(
        state
            .verify_access_token("ecosystem", "app-a", &untyped, now)
            .map(|_| ()),
        typ
    );
    // The genuine ones still pass, each in its own verifier only.
    assert!(
        state
            .verify_access_token("ecosystem", "app-a", &access, now)
            .is_ok()
    );
    assert!(
        state
            .verify_id_token("ecosystem", "app-a", &id, now)
            .is_ok()
    );
    assert_eq!(
        state
            .verify_id_token("ecosystem", "app-a", &access, now)
            .map(|_| ()),
        Err(CryptoError::InvalidClaim("claims"))
    );
}

#[tokio::test]
async fn logout_token_verification_demands_typ_events_and_no_nonce() {
    let now = OffsetDateTime::now_utc();
    let state = state(now);
    let typ = Err(CryptoError::InvalidClaim("typ"));
    // Access and ID tokens are not Logout Tokens.
    for token in [
        access_token(&state, "ecosystem", "app-a", now),
        id_token(&state, "ecosystem", "app-a", now),
    ] {
        let verified = state.verify_logout_token("ecosystem", "app-a", &token, now);
        assert_eq!(verified.map(|_| ()), typ);
    }
    // The right claims under the ring's own `typ: JWT` header are not one either.
    let claims = logout_claims(&state, "ecosystem", now);
    let plain = state.sign("ecosystem", &claims).unwrap();
    let verified = state.verify_logout_token("ecosystem", "app-a", &plain, now);
    assert_eq!(verified.map(|_| ()), typ);
    // Relabelling it breaks the signature.
    let mut header = header_of(&plain);
    header["typ"] = json!("logout+jwt");
    let relabelled = with_header(&plain, &header);
    assert_eq!(
        state.verify_logout_token("ecosystem", "app-a", &relabelled, now),
        Err(CryptoError::InvalidSignature)
    );

    // Properly signed and typed, but not a logout event, or carrying a `nonce`.
    let key = state
        .realm("ecosystem")
        .unwrap()
        .logout_signing_key()
        .unwrap();
    let sign = |claims: Value| -> String {
        let header = json!({"alg": "EdDSA", "kid": key.kid(), "typ": "logout+jwt"});
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let pair = Ed25519KeyPair::from_pkcs8(key.expose_pkcs8_der()).unwrap();
        format!(
            "{input}.{}",
            URL_SAFE_NO_PAD.encode(pair.sign(input.as_bytes()))
        )
    };
    let good = serde_json::to_value(&claims).unwrap();
    assert_eq!(
        state.verify_logout_token("ecosystem", "app-a", &sign(good.clone()), now),
        Ok(claims)
    );
    let altered = |field: &str, value: Option<Value>| {
        let mut claims = good.clone();
        match value {
            Some(value) => claims[field] = value,
            None => drop(claims.as_object_mut().unwrap().remove(field)),
        }
        state.verify_logout_token("ecosystem", "app-a", &sign(claims), now)
    };
    let invalid = |claim| Err(CryptoError::InvalidClaim(claim));
    assert_eq!(altered("nonce", Some(json!("n-1"))), invalid("nonce"));
    assert_eq!(altered("nonce", Some(Value::Null)), invalid("nonce"));
    assert_eq!(altered("events", None), invalid("claims"));
    assert_eq!(altered("events", Some(json!({}))), invalid("events"));
    let other_event = json!({"http://schemas.openid.net/event/other": {}});
    assert_eq!(altered("events", Some(other_event)), invalid("events"));
    let not_an_object = json!({BACKCHANNEL_LOGOUT_EVENT: true});
    assert_eq!(altered("events", Some(not_an_object)), invalid("events"));
    assert_eq!(altered("jti", None), invalid("claims"));
    assert_eq!(altered("sub", None), invalid("claims"));
    assert_eq!(altered("iat", None), invalid("claims"));
}

/// A Logout Token is signed with the copy of the ring's active key and with nothing else,
/// through a key rotation and when the copy is missing.
#[tokio::test]
async fn logout_tokens_are_signed_with_the_rings_active_key_or_not_at_all() {
    let now = OffsetDateTime::now_utc();
    let state = state(now);
    let claims = logout_claims(&state, "ecosystem", now);
    let signed_with = |state: &OidcState| {
        let token = state.sign_logout_token("ecosystem", &claims, now)?;
        Some(header_of(&token)["kid"].as_str().unwrap().to_owned())
    };
    let ring = state.key_ring("ecosystem").unwrap();
    let first = ring.read().unwrap().active_kid().unwrap().to_owned();
    assert_eq!(signed_with(&state), Some(first.clone()));

    // Keys that are not the ring's are not taken, and change nothing.
    let mismatch = Err(InvalidConfig::LogoutSigningKeyMismatch {
        realm: "ecosystem".to_owned(),
    });
    let stranger = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
    assert_eq!(
        state.stage_logout_signing_key("ecosystem", stranger),
        mismatch
    );
    let active = state
        .realm("ecosystem")
        .unwrap()
        .logout_signing_key()
        .unwrap();
    assert_eq!(
        state.stage_logout_signing_key("ecosystem", impostor(&active)),
        mismatch
    );
    let unknown = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
    assert_eq!(
        state.stage_logout_signing_key("nowhere", unknown),
        Err(InvalidConfig::UnknownRealm)
    );
    assert_eq!(signed_with(&state), Some(first.clone()));

    // Rotation: stage, hand over the copy, activate. Signing never stops.
    let rotate = |hand_over: bool| {
        let next = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let kid = next.kid().to_owned();
        let copy =
            SigningKey::from_pkcs8_der(&kid, next.algorithm(), next.expose_pkcs8_der()).unwrap();
        ring.write().unwrap().stage(next).unwrap();
        if hand_over {
            assert_eq!(state.stage_logout_signing_key("ecosystem", copy), Ok(()));
        }
        let before = signed_with(&state);
        ring.write().unwrap().activate(&kid, now, TTL).unwrap();
        (before, kid)
    };
    let (before, second) = rotate(true);
    assert_eq!(before, Some(first));
    assert_eq!(signed_with(&state), Some(second.clone()));
    // The key that stopped signing is not accepted back.
    assert_eq!(
        state.stage_logout_signing_key("ecosystem", active),
        mismatch
    );

    // A rotation the copy was left out of: no token, rather than one signed with a key
    // the ring has stopped signing with.
    let (before, _third) = rotate(false);
    assert_eq!(before, Some(second));
    assert_eq!(signed_with(&state), None);
    // The other realm is unaffected.
    let admin = logout_claims(&state, "admin", now);
    assert!(state.sign_logout_token("admin", &admin, now).is_some());
}
