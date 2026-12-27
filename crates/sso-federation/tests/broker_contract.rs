//! Contract tests of enterprise identity-provider brokering.
//!
//! The OIDC flow runs against a mock identity provider on a loopback socket (discovery,
//! JWKS and a token endpoint that verifies the client secret and the PKCE verifier), over a
//! transport that never follows redirects. The SAML bridge is driven with responses signed
//! by a real ECDSA P-256 key and a signature port that compares bytes instead of
//! canonicalising them, which is exact for these documents: they are written in canonical form.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    RSA_PKCS1_SHA256, RsaPublicKeyComponents, UnparsedPublicKey,
};
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sso_crypto::hash::{sha256, verify_pkce_s256};
use sso_crypto::{SecretBytes, SigningAlgorithm, SigningKey};
use sso_federation::{
    AssertionReplayStore, BROKER_STATE_TTL, BrokerAuthStart, BrokerCallback, BrokerHttp,
    BrokerHttpRequest, BrokerHttpResponse, BrokeredIdentity, ClaimMappingRule, Error,
    ExternalOidcProvider, InMemorySingleUseStore, KeyPin, OidcProviderKind, OutboundPolicy,
    PendingBrokerAuth, PendingSamlRequest, SAML_REQUEST_TTL, SamlAssertionClaims,
    SamlProviderConfig, SamlSignatureInvalid, SignedAssertion, UpstreamAlg, XmlSignatureVerifier,
    begin_saml_request, check_outbound_url, complete_broker_auth, is_forbidden_ip,
    start_broker_auth, validate_saml_assertion,
};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

const CLIENT_ID: &str = "rustsso-broker";
const CLIENT_SECRET: &str = "upstream-s3cr3t-value";
const CALLBACK: &str = "https://sso.example.com/realms/acme/broker/corp/callback";
const TEST: OutboundPolicy = OutboundPolicy::LoopbackTestMode;

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

/// Asserts that `result` is `Ok` (`expected == "Ok"`), or a refusal whose `Debug` form
/// starts with `expected`: `SamlReplay`, `IdTokenRejected(InvalidIssuer)`.
#[track_caller]
fn expect<T>(result: Result<T, Error>, expected: &str) {
    let outcome = result.map_or_else(|refusal| format!("{refusal:?}"), |_| "Ok".into());
    assert!(outcome.starts_with(expected), "{outcome} != {expected}");
}

fn mapping(groups_claim: &str) -> ClaimMappingRule {
    let roles = [("eng", "engineer"), ("ops", "operator")];
    ClaimMappingRule {
        groups_claim: Some(groups_claim.into()),
        group_map: roles
            .map(|(group, role)| (group.into(), role.into()))
            .into(),
        link_by_verified_email: false,
    }
}

#[derive(Default)]
struct IdpState {
    issuer: String,
    jwks: Value,
    id_token: String,
    challenge: String,
    redirect_to: Option<String>,
    token_requests: usize,
}

type Shared = Arc<Mutex<IdpState>>;

async fn discovery(State(idp): State<Shared>) -> Json<Value> {
    let issuer = idp.lock().unwrap().issuer.clone();
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
    }))
}

async fn jwks(State(idp): State<Shared>) -> Json<Value> {
    Json(idp.lock().unwrap().jwks.clone())
}

/// Grants only the expected code, client secret, redirect URI and PKCE verifier.
async fn token(State(idp): State<Shared>, Form(form): Form<HashMap<String, String>>) -> Response {
    let mut idp = idp.lock().unwrap();
    idp.token_requests += 1;
    if let Some(location) = idp.redirect_to.clone() {
        let location = [(header::LOCATION, location)];
        return (StatusCode::TEMPORARY_REDIRECT, location).into_response();
    }
    let field = |name: &str| form.get(name).map(String::as_str).unwrap_or_default();
    let granted = field("grant_type") == "authorization_code"
        && field("code") == "good-code"
        && field("client_id") == CLIENT_ID
        && field("client_secret") == CLIENT_SECRET
        && field("redirect_uri") == CALLBACK
        && verify_pkce_s256(field("code_verifier"), &idp.challenge);
    if !granted {
        return StatusCode::BAD_REQUEST.into_response();
    }
    Json(json!({ "id_token": idp.id_token, "access_token": "unused" })).into_response()
}

/// Plain HTTP/1.1 to the loopback mock. It returns a `3xx` as it is.
#[derive(Default)]
struct LoopbackHttp {
    requests: AtomicUsize,
}

fn failed<E>(_: E) -> Error {
    Error::UpstreamFailed("transport")
}

impl BrokerHttp for LoopbackHttp {
    async fn send(&self, request: BrokerHttpRequest) -> Result<BrokerHttpResponse, Error> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        let rest = request.url.strip_prefix("http://").ok_or(());
        let (authority, path) = rest.map_err(failed)?.split_once('/').unwrap();
        let (method, body) = match &request.form {
            Some(form) => ("POST", form.expose()),
            None => ("GET", &[][..]),
        };
        let head = format!(
            "{method} /{path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut stream = TcpStream::connect(authority).await.map_err(failed)?;
        stream.write_all(head.as_bytes()).await.map_err(failed)?;
        stream.write_all(body).await.map_err(failed)?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.map_err(failed)?;
        let end = raw.windows(4).position(|window| window == b"\r\n\r\n");
        let status = raw
            .get(9..12)
            .and_then(|code| std::str::from_utf8(code).ok());
        let (Some(end), Some(Ok(status))) = (end, status.map(str::parse)) else {
            return Err(failed(()));
        };
        let body = raw[end + 4..].to_vec();
        Ok(BrokerHttpResponse { status, body })
    }
}

type Brokered = Result<BrokeredIdentity, Error>;

struct Flow {
    idp: Shared,
    key: SigningKey,
    provider: ExternalOidcProvider,
    store: InMemorySingleUseStore<PendingBrokerAuth>,
    http: LoopbackHttp,
}

fn provider(kind: OidcProviderKind, issuer: &str) -> ExternalOidcProvider {
    let secret = SecretBytes::from_slice(CLIENT_SECRET.as_bytes());
    ExternalOidcProvider::new(kind, "corp", "acme", issuer, CLIENT_ID, secret)
}

impl Flow {
    /// Starts the mock provider and registers it through discovery.
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let key = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
        let mut state = IdpState::default();
        state.issuer.clone_from(&issuer);
        state.jwks = json!({ "keys": [key.verifying_key().to_jwk().unwrap()] });
        let idp = Arc::new(Mutex::new(state));
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/token", post(token))
            .with_state(idp.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let http = LoopbackHttp::default();
        let discovered = provider(OidcProviderKind::Okta, &issuer).discover(&http, TEST);
        let mut provider = discovered.await.unwrap();
        provider.claim_mapping = mapping("groups");
        let (store, idp) = (InMemorySingleUseStore::new(64), idp);
        Self {
            idp,
            key,
            provider,
            store,
            http,
        }
    }

    fn sent(&self) -> usize {
        self.http.requests.load(Ordering::SeqCst)
    }

    async fn start(&self) -> BrokerAuthStart {
        let start = start_broker_auth(&self.provider, TEST, &self.store, CALLBACK, now());
        let start = start.await.unwrap();
        self.idp
            .lock()
            .unwrap()
            .challenge
            .clone_from(&start.code_challenge);
        start
    }

    fn claims(&self, nonce: &str) -> Value {
        let now = now().unix_timestamp();
        json!({
            "iss": self.provider.issuer, "aud": CLIENT_ID, "sub": "00u-kim", "nonce": nonce,
            "exp": now + 300, "iat": now - 5, "email": "Kim@Corp.Example",
            "email_verified": true, "groups": ["eng", "ops", "unmapped"],
        })
    }

    async fn complete(&self, policy: OutboundPolicy, state: &str, uri: &str, at: i64) -> Brokered {
        let (code, at) = ("good-code", now() + Duration::seconds(at));
        let back = BrokerCallback {
            state,
            code,
            callback_uri: uri,
        };
        complete_broker_auth(&self.provider, policy, &self.store, &self.http, back, at).await
    }

    /// The provider answers the code exchange of `start` with `id_token`.
    async fn finish(&self, start: &BrokerAuthStart, id_token: String) -> Brokered {
        self.idp.lock().unwrap().id_token = id_token;
        self.complete(TEST, &start.state, CALLBACK, 0).await
    }

    /// A whole sign-in whose ID token carries the default claims after `edit`.
    async fn sign_in(&self, edit: impl FnOnce(&mut Value)) -> Brokered {
        let start = self.start().await;
        let mut claims = self.claims(&start.nonce);
        edit(&mut claims);
        self.finish(&start, self.key.sign(&claims).unwrap()).await
    }

    /// A sign-in whose ID token has `claim` set to `value`.
    async fn with(&self, claim: &str, value: Value) -> Brokered {
        self.sign_in(|claims| claims[claim] = value).await
    }
}

/// A token with an arbitrary header and signature.
fn forge(header: &Value, claims: &Value, signature: &[u8]) -> String {
    let part = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let signature = URL_SAFE_NO_PAD.encode(signature);
    format!("{}.{}.{signature}", part(header), part(claims))
}

#[tokio::test]
async fn oidc_sign_in_maps_the_verified_identity() {
    let mut flow = Flow::new().await;
    let start = flow.start().await;
    let url = &start.authorization_url;
    assert!(url.starts_with(&format!("{}/authorize?", flow.provider.issuer)));
    let challenge = &start.code_challenge;
    for parameter in [
        "response_type=code&client_id=rustsso-broker&redirect_uri=https%3A%2F%2Fsso.example.com%2F",
        "&scope=openid%20email%20profile&state=",
        &format!("&state={}&nonce={}&", start.state, start.nonce),
        &format!("&code_challenge={challenge}&code_challenge_method=S256"),
    ] {
        assert!(url.contains(parameter), "{parameter} in {url}");
    }
    assert_eq!(start.state.len(), 43);
    assert_eq!(start.expires_at, now() + BROKER_STATE_TTL);

    let token = flow.key.sign(&flow.claims(&start.nonce)).unwrap();
    let identity = flow.finish(&start, token).await.unwrap();
    assert_eq!(identity.realm_id, "acme");
    assert_eq!(identity.provider_id, "corp");
    assert_eq!(identity.provider_sub, "00u-kim");
    assert_eq!(identity.email.as_deref(), Some("kim@corp.example"));
    // Unmapped groups grant nothing, and linking by e-mail is off until opted in to.
    let roles = ["engineer", "operator"].map(String::from);
    assert_eq!(identity.roles, roles.into());
    assert!(identity.email_verified && !identity.link_by_verified_email);

    flow.provider.claim_mapping.link_by_verified_email = true;
    assert!(flow.sign_in(|_| {}).await.unwrap().link_by_verified_email);
    let several = |claims: &mut Value| {
        claims["aud"] = json!([CLIENT_ID, "another-client"]);
        claims["azp"] = json!(CLIENT_ID);
    };
    // An audience next to ours is refused even with our `azp`, until it is registered.
    let invalid = "IdTokenRejected(InvalidAudience)";
    expect(flow.sign_in(several).await, invalid);
    flow.provider.trusted_audiences = ["another-client".to_owned()].into();
    expect(flow.sign_in(several).await, "Ok");
    let unnamed = |claims: &mut Value| claims["aud"] = json!([CLIENT_ID, "another-client"]);
    let no_azp = r#"IdTokenRejected(InvalidClaim("azp"))"#;
    expect(flow.sign_in(unnamed).await, no_azp);
}

#[tokio::test]
async fn state_is_single_use_expiring_and_bound_to_its_callback() {
    let flow = Flow::new().await;
    let start = flow.start().await;
    let token = flow.key.sign(&flow.claims(&start.nonce)).unwrap();
    expect(flow.finish(&start, token.clone()).await, "Ok");
    expect(flow.finish(&start, token).await, "BrokerStateRejected");

    // An expired state, a state never issued, a state presented at another callback, and
    // that same state again at the right one: the mismatched attempt spent it.
    let (late, other) = (flow.start().await, flow.start().await);
    let ttl = BROKER_STATE_TTL.whole_seconds();
    for (state, callback_uri, at) in [
        (&*late.state, CALLBACK, ttl),
        ("never-issued", CALLBACK, 0),
        (&*other.state, "https://evil.example/callback", 0),
        (&*other.state, CALLBACK, 0),
    ] {
        let result = flow.complete(TEST, state, callback_uri, at).await;
        expect(result, "BrokerStateRejected");
    }
    assert_eq!(flow.idp.lock().unwrap().token_requests, 1);
}

#[tokio::test]
async fn id_token_claims_are_checked_strictly() {
    let flow = Flow::new().await;
    let now = now().unix_timestamp();
    for (claim, value, expected) in [
        ("nonce", json!("another-nonce"), r#"InvalidClaim("nonce")"#),
        ("iss", json!("https://evil.example"), "InvalidIssuer"),
        ("aud", json!("another-client"), "InvalidAudience"),
        ("aud", json!([CLIENT_ID, "other"]), "InvalidAudience"),
        ("azp", json!("another-client"), r#"InvalidClaim("azp")"#),
        ("exp", json!(now - 61), "TokenExpired"),
        ("iat", json!(now + 600), r#"InvalidClaim("iat")"#),
        ("iat", json!(now - 3600), r#"InvalidClaim("iat")"#),
        ("nbf", json!(now + 600), "TokenNotYetValid"),
        ("sub", json!(""), r#"InvalidClaim("sub")"#),
    ] {
        let expected = format!("IdTokenRejected({expected})");
        expect(flow.with(claim, value).await, &expected);
    }
    for claim in ["nonce", "iss", "aud", "exp", "iat", "sub"] {
        let remove = |claims: &mut Value| drop(claims.as_object_mut().unwrap().remove(claim));
        let expected = format!(r#"IdTokenRejected(InvalidClaim("{claim}"))"#);
        expect(flow.sign_in(remove).await, &expected);
    }
}

#[tokio::test]
async fn unsigned_symmetric_and_foreign_tokens_are_refused() {
    let mut flow = Flow::new().await;
    let not_allowed = "IdTokenRejected(AlgorithmNotAllowed)";
    for alg in ["none", "None", "HS256", "HS512", "PS256"] {
        assert!(alg.parse::<UpstreamAlg>().is_err(), "{alg}");
        // Unsigned, and "signed" with a secret both sides know.
        for signature in [&[][..], &sha256(CLIENT_SECRET.as_bytes())] {
            let start = flow.start().await;
            let header = json!({ "alg": alg, "kid": flow.key.kid(), "typ": "JWT" });
            let token = forge(&header, &flow.claims(&start.nonce), signature);
            expect(flow.finish(&start, token).await, not_allowed);
        }
    }

    // Signed by a key the provider does not publish.
    let stranger = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
    let start = flow.start().await;
    let token = stranger.sign(&flow.claims(&start.nonce)).unwrap();
    let unknown = flow.finish(&start, token).await;
    expect(unknown, "IdTokenRejected(UnknownKid)");

    // A genuine signature over other claims.
    let start = flow.start().await;
    let mut claims = flow.claims(&start.nonce);
    let genuine = flow.key.sign(&claims).unwrap();
    claims["sub"] = json!("00u-admin");
    let parts: Vec<&str> = genuine.split('.').collect();
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let token = format!("{}.{payload}.{}", parts[0], parts[2]);
    let tampered = flow.finish(&start, token).await;
    expect(tampered, "IdTokenRejected(InvalidSignature)");

    // A provider registered for EdDSA only does not take the ES256 token.
    flow.provider.allowed_algs = [UpstreamAlg::EdDsa].into();
    expect(flow.sign_in(|_| {}).await, not_allowed);
}

#[tokio::test]
async fn rs256_tokens_verify_against_the_published_rsa_key() {
    let flow = Flow::new().await;
    let pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    let public = RsaPublicKeyComponents::<Vec<u8>>::from(pair.public_key());
    let b64 = |bytes: Vec<u8>| URL_SAFE_NO_PAD.encode(bytes);
    let jwk = json!({ "kty": "RSA", "kid": "rsa-1", "alg": "RS256", "use": "sig" });
    let mut jwks = json!({ "keys": [jwk] });
    jwks["keys"][0]["n"] = json!(b64(public.n));
    jwks["keys"][0]["e"] = json!(b64(public.e));
    flow.idp.lock().unwrap().jwks = jwks;
    let header = json!({ "alg": "RS256", "kid": "rsa-1" });
    let sign = |claims: &Value| {
        let unsigned = forge(&header, claims, b"");
        let input = unsigned.trim_end_matches('.').as_bytes();
        let mut signature = vec![0; pair.public_modulus_len()];
        let random = SystemRandom::new();
        let signed = pair.sign(&RSA_PKCS1_SHA256, &random, input, &mut signature);
        signed.map(|()| signature).unwrap()
    };

    let start = flow.start().await;
    let mut claims = flow.claims(&start.nonce);
    let token = forge(&header, &claims, &sign(&claims));
    let identity = flow.finish(&start, token).await.unwrap();
    assert_eq!(identity.provider_sub, "00u-kim");

    let start = flow.start().await;
    claims["nonce"] = json!(start.nonce);
    let signature = sign(&claims);
    claims["sub"] = json!("00u-admin");
    let token = forge(&header, &claims, &signature);
    let tampered = flow.finish(&start, token).await;
    expect(tampered, "IdTokenRejected(InvalidSignature)");
}

#[tokio::test]
async fn unverified_or_foreign_email_never_signs_in_or_links() {
    let mut flow = Flow::new().await;
    flow.provider.claim_mapping.link_by_verified_email = true;
    for value in [json!(false), json!("true"), json!(1), Value::Null] {
        expect(flow.with("email_verified", value).await, "EmailNotVerified");
    }
    expect(flow.with("email", Value::Null).await, "EmailNotVerified");

    flow.provider.allowed_email_domains = ["Corp.Example".to_owned()].into();
    expect(flow.sign_in(|_| {}).await, "Ok");
    let foreign = "kim@evil.example kim@notcorp.example corp.example@evil.example";
    for email in foreign.split(' ') {
        let result = flow.with("email", json!(email)).await;
        expect(result, "EmailDomainNotAllowed");
    }
    let spoofed = json!("kim@corp.example@evil.example");
    let result = flow.with("email", spoofed).await;
    expect(result, r#"InvalidInput("email")"#);

    // Turning the requirement off does not lift it from a domain-restricted provider, and
    // without the restriction the unverified address is admitted but can never link.
    flow.provider.require_verified_email = false;
    let unverified = json!(false);
    let refused = flow.with("email_verified", unverified.clone()).await;
    expect(refused, "EmailNotVerified");
    flow.provider.allowed_email_domains.clear();
    let identity = flow.with("email_verified", unverified).await.unwrap();
    assert_eq!(identity.email.as_deref(), Some("kim@corp.example"));
    assert!(!identity.email_verified && !identity.link_by_verified_email);
}

#[test]
fn ssrf_guard_admits_public_https_destinations_only() {
    let refused = |url: &str, policy| check_outbound_url(url, policy).is_err();
    let production = OutboundPolicy::default();
    let never = "http://accounts.example.com/token https://10.0.0.8/token https://172.16.0.1/ \
        https://192.168.1.1:8443/jwks https://169.254.169.254/latest/meta-data/ \
        https://100.64.0.1/ https://0.0.0.0/ https://[::]/ https://[::ffff:10.0.0.8]/ \
        https://[64:ff9b::a00:8]/ https://[fd00:ec2::254]/ https://[fe80::1]/ \
        https://2130706433/ https://0x7f.0.0.1/ https://127.1/ https://localhost/ \
        https://idp.internal/ https://user:pw@idp.example.com/ https://idp.example.com/#frag \
        https://idp.example.com\\@10.0.0.8/ https://idp.example.com:0/ ftp://idp.example.com/ \
        file:///etc/passwd https://";
    for url in never.split(' ').chain(["", "https://idp.example.com /"]) {
        assert!(refused(url, production) && refused(url, TEST), "{url}");
    }
    for url in [
        "http://127.0.0.1:8080/token",
        "https://127.0.0.1/",
        "http://[::1]:9/",
    ] {
        assert!(refused(url, production) && !refused(url, TEST), "{url}");
    }
    let public = "https://accounts.google.com/o/oauth2/v2/auth https://8.8.8.8/ \
        https://login.microsoftonline.com/common/v2.0?x=1 https://[2606:4700::1111]:8443/jwks";
    for url in public.split(' ') {
        assert!(!refused(url, production) && !refused(url, TEST), "{url}");
    }
    let forbidden = |ip: &str| is_forbidden_ip(ip.parse::<IpAddr>().unwrap());
    let internal = "10.1.2.3 169.254.169.254 127.0.0.1 ::1 fc00::1 ::ffff:192.168.0.1";
    assert!(internal.split(' ').all(forbidden) && !forbidden("93.184.216.34"));
    let special = "192.88.99.1 168.63.129.16 3fff::1 2002:808:808::1 2001::1 fec0::1 100::1 \
        4000::1 ::8.8.8.8 64:ff9b:1::808:808";
    for ip in special.split_whitespace() {
        assert!(forbidden(ip), "{ip}");
        let host = if ip.contains(':') {
            format!("[{ip}]")
        } else {
            ip.to_owned()
        };
        assert!(refused(&format!("https://{host}/jwks"), production), "{ip}");
    }
    // NAT64 is how a host with IPv6 only reaches IPv4: it is as good as the address in it.
    assert!(!forbidden("64:ff9b::808:808") && !forbidden("::ffff:8.8.8.8"));
    for ip in [
        "64:ff9b::a00:8",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b::7f00:1",
        "64:ff9b::a83f:8110",
    ] {
        assert!(forbidden(ip), "{ip}");
    }
}

#[tokio::test]
async fn refused_destinations_and_redirects_are_never_requested() {
    // Nothing is requested from a provider whose URLs the guard refuses: not under the
    // production policy (the mock is loopback HTTP), and not for a private address.
    let refused = "OutboundUrlRefused(";
    let mut flow = Flow::new().await;
    let (start, sent) = (flow.start().await, flow.sent());
    let production = OutboundPolicy::default();
    let result = flow.complete(production, &start.state, CALLBACK, 0).await;
    expect(result, refused);
    let private = provider(OidcProviderKind::GenericOidc, "http://10.0.0.8");
    expect(private.discover(&flow.http, TEST).await, refused);
    "https://169.254.169.254/jwks".clone_into(&mut flow.provider.jwks_uri);
    let again = start_broker_auth(&flow.provider, TEST, &flow.store, CALLBACK, now());
    expect(again.await, refused);
    expect(flow.finish(&start, String::new()).await, refused);
    assert_eq!(flow.sent(), sent);

    // A redirect of the token request, which carries the secrets, is refused and not followed.
    let flow = Flow::new().await;
    let elsewhere = format!("{}/jwks", flow.provider.issuer);
    flow.idp.lock().unwrap().redirect_to = Some(elsewhere);
    let sent = flow.sent();
    let redirected = flow.sign_in(|_| {}).await;
    expect(redirected, r#"UpstreamFailed("redirects are refused")"#);
    assert_eq!(flow.sent(), sent + 1);
}

#[tokio::test]
async fn secrets_are_redacted_in_debug_output() {
    let flow = Flow::new().await;
    let start = flow.start().await;
    let provider = format!("{:?}", flow.provider);
    assert!(provider.contains("client_secret: [REDACTED]"), "{provider}");
    assert!(!provider.contains(CLIENT_SECRET));
    // The pending sign-in prints neither the state (its digest is the key) nor the verifier.
    let store = format!("{:?}", flow.store);
    assert!(store.contains("code_verifier: [REDACTED]"), "{store}");
    assert!(!store.contains(&start.state));
}

const IDP_ENTITY: &str = "https://idp.partner.example/saml";
const SP_ENTITY: &str = "https://sso.example.com/realms/acme";
const ACS: &str = "https://sso.example.com/realms/acme/saml/partner/acs";
const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

/// The signature port: ECDSA P-256 / SHA-256 with the one pinned key, over the byte ranges
/// the validator hands it.
struct P256Verifier {
    public_key: Vec<u8>,
}

impl XmlSignatureVerifier for P256Verifier {
    fn verify(&self, signed: &SignedAssertion<'_>) -> Result<KeyPin, SamlSignatureInvalid> {
        let document = signed.document.as_bytes();
        // The enveloped-signature transform: the assertion without its signature.
        let mut covered = document[signed.assertion.start..signed.signature.start].to_vec();
        covered.extend_from_slice(&document[signed.signature.end..signed.assertion.end]);
        let value = STANDARD.decode(signed.signature_value);
        let value = value.map_err(|_| SamlSignatureInvalid)?;
        let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &self.public_key);
        let signed_info = &document[signed.signed_info.clone()];
        let genuine = signed.signature_method == ECDSA_SHA256
            && signed.digest_method == SHA256
            && STANDARD.encode(sha256(&covered)) == signed.digest_value
            && key.verify(signed_info, &value).is_ok();
        let pin = KeyPin::of_saml_ec_key(&self.public_key);
        pin.ok().filter(|_| genuine).ok_or(SamlSignatureInvalid)
    }
}

/// `assertion` with an enveloped signature of `key` after its `Issuer`.
fn sign_assertion(key: &EcdsaKeyPair, assertion: &str, id: &str) -> String {
    let digest = STANDARD.encode(sha256(assertion.as_bytes()));
    let signed_info = format!(
        r##"<ds:SignedInfo xmlns:ds="{DSIG}"><ds:CanonicalizationMethod Algorithm="{C14N}"/><ds:SignatureMethod Algorithm="{ECDSA_SHA256}"/><ds:Reference URI="#{id}"><ds:Transforms><ds:Transform Algorithm="{DSIG}enveloped-signature"/><ds:Transform Algorithm="{C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="{SHA256}"/><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##
    );
    let value = key.sign(&SystemRandom::new(), signed_info.as_bytes());
    let value = STANDARD.encode(value.unwrap());
    let (head, tail) = assertion.split_once("</saml:Issuer>").unwrap();
    format!(
        r#"{head}</saml:Issuer><ds:Signature xmlns:ds="{DSIG}">{signed_info}<ds:SignatureValue>{value}</ds:SignatureValue></ds:Signature>{tail}"#
    )
}

/// What a test gets wrong in a SAML response: `(part, value)`. The parts are `prolog`,
/// `issuer`, `audience`, `recipient`, `in_response_to`, `assertion_id`, `name_id`,
/// `valid_for` (seconds), and the flags `unsigned`, `second_assertion` and `tampered`.
type Edits<'a> = &'a [(&'a str, &'a str)];

/// The response to `request_id`, its assertion signed by `key`.
fn saml_response(key: &EcdsaKeyPair, request_id: &str, edits: Edits<'_>) -> String {
    let find = |part: &str| edits.iter().find(|(name, _)| *name == part);
    let edit = |part: &str, default| find(part).map_or(default, |(_, value)| *value);
    let fresh_id = format!("_a{}", Uuid::new_v4().simple());
    let id = edit("assertion_id", &fresh_id);
    let request = edit("in_response_to", request_id);
    let issuer = edit("issuer", IDP_ENTITY);
    let audience = edit("audience", SP_ENTITY);
    let recipient = edit("recipient", ACS);
    let name_id = edit("name_id", "employee-4711");
    let valid_for = edit("valid_for", "300").parse().unwrap();
    let stamp = |seconds| {
        (now() + Duration::seconds(seconds))
            .format(&Rfc3339)
            .unwrap()
    };
    let (from, until) = (stamp(-120), stamp(valid_for));
    let assertion = format!(
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0"><saml:Issuer>{issuer}</saml:Issuer><saml:Subject><saml:NameID>{name_id}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="{recipient}" InResponseTo="{request}" NotOnOrAfter="{until}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{from}" NotOnOrAfter="{until}"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>Kim@Partner.Example</saml:AttributeValue></saml:Attribute><saml:Attribute Name="memberOf"><saml:AttributeValue>eng</saml:AttributeValue><saml:AttributeValue>guests</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>"#
    );
    let mut body = sign_assertion(key, &assertion, id);
    if find("unsigned").is_some() {
        body.clone_from(&assertion);
    }
    if find("second_assertion").is_some() {
        body += &sign_assertion(key, &assertion.replace(id, "_second"), "_second");
    }
    if find("tampered").is_some() {
        body = body.replace(">employee-4711<", ">administrator<");
    }
    let prolog = edit("prolog", "");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>{prolog}<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r{id}" Version="2.0" Destination="{ACS}" InResponseTo="{request}"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{body}</samlp:Response>"#
    )
}

type Asserted = Result<SamlAssertionClaims, Error>;

struct Saml {
    key: EcdsaKeyPair,
    config: SamlProviderConfig,
    verifier: Arc<P256Verifier>,
    replay: Arc<AssertionReplayStore>,
    requests: InMemorySingleUseStore<PendingSamlRequest>,
}

impl Saml {
    fn new() -> Self {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let public_key = key.public_key().as_ref().to_vec();
        let config = SamlProviderConfig {
            provider_id: "partner".into(),
            realm_id: "acme".into(),
            tenant_id: Uuid::new_v4(),
            idp_entity_id: IDP_ENTITY.into(),
            sp_entity_id: SP_ENTITY.into(),
            acs_url: ACS.into(),
            clock_skew_secs: 60,
            key_pins: [KeyPin::of_saml_ec_key(&public_key).unwrap()].into(),
            idp_verifies_email: false,
            allowed_email_domains: [].into(),
            claim_mapping: mapping("memberOf"),
        };
        let verifier = Arc::new(P256Verifier { public_key });
        let replay = Arc::new(AssertionReplayStore::new(64));
        let requests = InMemorySingleUseStore::new(64);
        Self {
            key,
            config,
            verifier,
            replay,
            requests,
        }
    }

    async fn begin(&self) -> String {
        let request_id = begin_saml_request(&self.config, &self.requests, now()).await;
        request_id.unwrap()
    }

    /// Presents the default response to the request `id`, after `edits`, `at` seconds from now.
    async fn answer(&self, id: &str, edits: Edits<'_>, at: i64) -> Asserted {
        let xml = saml_response(&self.key, id, edits);
        let (config, requests, at) = (&self.config, &self.requests, now() + Duration::seconds(at));
        let (verifier, replay) = (self.verifier.clone(), self.replay.clone());
        validate_saml_assertion(config, verifier, replay, requests, &xml, id, at).await
    }

    /// A fresh request, answered by the default response after `edits`.
    async fn submit(&self, edits: Edits<'_>) -> Asserted {
        self.answer(&self.begin().await, edits, 0).await
    }
}

#[tokio::test]
async fn saml_assertion_maps_to_a_brokered_identity() {
    let mut saml = Saml::new();
    let claims = saml.submit(&[]).await.unwrap();
    assert_eq!(claims.name_id, "employee-4711");
    assert_eq!(claims.attributes["memberOf"], ["eng", "guests"]);
    let identity = claims.identity;
    assert_eq!(identity.realm_id, "acme");
    assert_eq!(identity.provider_id, "partner");
    assert_eq!(identity.provider_sub, "employee-4711");
    assert_eq!(identity.email.as_deref(), Some("kim@partner.example"));
    assert_eq!(identity.roles, ["engineer".to_owned()].into());
    // SAML has no `email_verified`: unverified, and never linkable, unless the operator
    // vouches for the provider.
    saml.config.claim_mapping.link_by_verified_email = true;
    let identity = saml.submit(&[]).await.unwrap().identity;
    assert!(!identity.email_verified && !identity.link_by_verified_email);
    saml.config.allowed_email_domains = ["partner.example".to_owned()].into();
    expect(saml.submit(&[]).await, "EmailNotVerified");
    saml.config.idp_verifies_email = true;
    let identity = saml.submit(&[]).await.unwrap().identity;
    assert!(identity.email_verified && identity.link_by_verified_email);
    saml.config.allowed_email_domains = ["elsewhere.example".to_owned()].into();
    expect(saml.submit(&[]).await, "EmailDomainNotAllowed");

    let metadata = saml.config.sp_metadata_xml().unwrap();
    let acs = format!(r#"HTTP-POST" Location="{ACS}""#);
    let entity = format!(r#"entityID="{SP_ENTITY}""#);
    for expected in [&*entity, &*acs, r#"WantAssertionsSigned="true""#] {
        assert!(metadata.contains(expected), "{expected} in {metadata}");
    }
    saml.config.acs_url = "http://sso.example.com/acs".into();
    assert!(saml.config.sp_metadata_xml().is_err());
    expect(saml.submit(&[]).await, "InvalidConfig(");
}

#[tokio::test]
async fn saml_responses_that_break_the_contract_are_refused() {
    let saml = Saml::new();
    let xxe = r#"<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>"#;
    for (part, value, expected) in [
        ("prolog", xxe, "SamlXxeRejected"),
        ("prolog", "<!doctype r>", "SamlXxeRejected"),
        ("name_id", "&xxe;", "SamlMalformed("),
        ("name_id", "admin<!---->@evil.example", "SamlMalformed("),
        ("name_id", "", "SamlMalformed("),
        ("second_assertion", "", "SamlMalformed("),
        ("unsigned", "", "SamlSignatureUnverified"),
        ("tampered", "", "SamlSignatureUnverified"),
        // Up to 60 seconds past `NotOnOrAfter` is within the configured clock skew.
        ("valid_for", "-30", "Ok"),
    ] {
        expect(saml.submit(&[(part, value)]).await, expected);
    }
    for (part, value, reason) in [
        ("valid_for", "-61", "NotOnOrAfter"),
        (
            "audience",
            "https://another-sp.example",
            "AudienceRestriction",
        ),
        (
            "recipient",
            "https://evil.example/acs",
            "SubjectConfirmation",
        ),
        ("in_response_to", "_another-request", "InResponseTo"),
        ("issuer", "https://evil.example/saml", "Issuer"),
    ] {
        let expected = format!(r#"SamlAssertionRejected("{reason}")"#);
        expect(saml.submit(&[(part, value)]).await, &expected);
    }

    // A genuine signature by a key that is not pinned for this provider.
    let mut other = Saml::new();
    other.config.key_pins.clone_from(&saml.config.key_pins);
    expect(other.submit(&[]).await, "SamlSignatureUnverified");
}

#[tokio::test]
async fn saml_assertion_ids_and_request_ids_are_single_use() {
    let saml = Saml::new();
    let replayed = [("assertion_id", "_replayed")];
    expect(saml.submit(&replayed).await, "Ok");
    expect(saml.submit(&replayed).await, "SamlReplay");

    // A request id is answered once, within its lifetime, and only if it was issued here
    // (no IdP-initiated response) and for this provider.
    let unsolicited = r#"SamlAssertionRejected("InResponseTo")"#;
    let request_id = saml.begin().await;
    assert!(request_id.len() >= 44 && request_id.starts_with('_'));
    expect(saml.answer(&request_id, &[], 0).await, "Ok");
    expect(saml.answer(&request_id, &[], 0).await, unsolicited);
    expect(saml.answer("_never-issued", &[], 0).await, unsolicited);
    let ttl = SAML_REQUEST_TTL.whole_seconds();
    let late = saml.answer(&saml.begin().await, &[], ttl).await;
    expect(late, unsolicited);

    let request_id = saml.begin().await;
    let mut other = Saml::new();
    other.config.provider_id = "another-provider".into();
    other.requests = saml.requests;
    expect(other.answer(&request_id, &[], 0).await, unsolicited);
}
