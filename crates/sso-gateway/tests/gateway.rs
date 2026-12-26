//! `SEC-16` (inbound normalisation) and `SEC-20` (`act` guard), driven through the real Axum
//! middleware against an in-memory upstream. The outbound broker is in `tests/outbound.rs`.

use std::collections::BTreeSet;
use std::fmt::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::extract::Extension;
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::routing::any;
use axum::{Router, middleware};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sso_crypto::hash::TokenHash;
use sso_crypto::{SigningAlgorithm, SigningKey};
use sso_domain::{
    Actor, ActorChain, ActorKind, Audience, AuditEvent, AuditOutcome, AuthMethod, Client, ClientId,
    ClientTier, CrossRegionAccess, LegacyApiKey, Permission, Principal, RealmId, RegionPolicy,
    Scope, TenantId,
};
use sso_gateway::{
    ActDenied, ActGuard, AuditSink, AuditSinkError, AuthError, AuthNormalizer, BoxFuture, Clock,
    DigestedRequest, GuardedRequest, HitlApproval, HitlApprovalContext, HitlApprovalVerifier,
    JwksCache, LegacyKeyStore, LegacyKeyStoreError, PresentedApproval, RequestBoundary,
    RouteAction, StoredLegacyKey, authenticate, is_sensitive_for_delegates, protect,
    request_sha256,
};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use uuid::Uuid;

const NOW: OffsetDateTime = datetime!(2026-12-01 09:00 UTC);
const ISSUER: &str = "https://sso.example/realms/ecosystem";
const AUDIENCE: &str = "api:app-a";
const LEGACY_HEADER: &str = "x-legacy-api-key";
const HITL_HEADER: &str = "x-hitl-approval";

const LIVE_KEY: &str = "lk_live_4f9a1c77d2e04b6a";
const SUNSET_KEY: &str = "lk_sunset_0a1b2c3d4e5f6071";
const REVOKED_KEY: &str = "lk_revoked_91827364556473ab";
const OTHER_CLIENT_KEY: &str = "lk_other_5566778899aabbcc";
const UNMAPPED_KEY: &str = "lk_unmapped_0f0e0d0c0b0a0908";
const OTHER_REALM_KEY: &str = "lk_realm_aa11bb22cc33dd44";
const OTHER_TENANT_KEY: &str = "lk_tenant_ee55ff6600778899";
const REALM_LEVEL_KEY: &str = "lk_realmwide_1029384756aabbcc";
const HITL_TOKEN: &str = "hitl_approved_7c6b5a4938271605";
const HITL_JSON_TOKEN: &str = "hitl_approved_json_0f1e2d3c4b5a6978";

const SUB: Uuid = Uuid::from_u128(0x5ab);
const TENANT: Uuid = Uuid::from_u128(0x7e4a);
const OTHER_TENANT: Uuid = Uuid::from_u128(0x07e2);
const ACTOR: Uuid = Uuid::from_u128(0xac7);
const HITL_REQUEST: Uuid = Uuid::from_u128(0x417);

const PAYOUT: &str = "/act/payout:execute/po-42";
const PAYOUT_BODY: &str = r#"{"amount":100}"#;

fn fixed_clock() -> Clock {
    Arc::new(|| NOW)
}

fn realm(name: &str) -> RealmId {
    RealmId::new(name).unwrap()
}

fn boundary(realm_id: &str, tenant: Option<Uuid>) -> RequestBoundary {
    RequestBoundary {
        realm_id: realm(realm_id),
        tenant_id: tenant.map(TenantId),
    }
}

#[derive(Default)]
struct MemoryAudit {
    events: Mutex<Vec<AuditEvent>>,
    down: bool,
}

impl MemoryAudit {
    fn events(&self) -> Vec<AuditEvent> {
        self.events.lock().unwrap().clone()
    }

    fn last(&self) -> AuditEvent {
        self.events().pop().expect("an audit event")
    }
}

impl AuditSink for MemoryAudit {
    fn record(&self, event: AuditEvent) -> BoxFuture<'_, Result<(), AuditSinkError>> {
        let result = if self.down {
            Err(AuditSinkError)
        } else {
            self.events.lock().unwrap().push(event);
            Ok(())
        };
        Box::pin(async move { result })
    }
}

/// A store that does not scope its lookup at all: whatever isolation the tests see is the
/// gateway's own.
#[derive(Default)]
struct MemoryKeys {
    keys: Vec<StoredLegacyKey>,
    asked_for: Mutex<Vec<RequestBoundary>>,
}

impl LegacyKeyStore for MemoryKeys {
    fn find_by_hash<'a>(
        &'a self,
        boundary: &'a RequestBoundary,
        key_hash: &'a TokenHash,
    ) -> BoxFuture<'a, Result<Option<StoredLegacyKey>, LegacyKeyStoreError>> {
        self.asked_for.lock().unwrap().push(boundary.clone());
        let found = self
            .keys
            .iter()
            .find(|key| key.key_hash == *key_hash)
            .cloned();
        Box::pin(async move { Ok(found) })
    }
}

/// One approved request, as `hitl_approval_requests` would hold it.
struct ApprovedRequest {
    token: &'static str,
    realm_id: RealmId,
    tenant_id: Option<TenantId>,
    sub: Uuid,
    actor_chain: ActorChain,
    action: Permission,
    resource_id: &'static str,
    request_sha256: [u8; 32],
    consumed: bool,
}

struct Approvals(Mutex<Vec<ApprovedRequest>>);

impl HitlApprovalVerifier for Approvals {
    fn consume<'a>(
        &'a self,
        token: &'a str,
        context: &'a HitlApprovalContext<'a>,
    ) -> BoxFuture<'a, Option<HitlApproval>> {
        let mut approvals = self.0.lock().unwrap();
        let spent = approvals
            .iter_mut()
            .find(|approved| {
                !approved.consumed
                    && approved.token == token
                    && approved.realm_id == *context.realm_id
                    && approved.tenant_id == context.tenant_id
                    && approved.sub == context.sub
                    && approved.actor_chain == *context.actor_chain
                    && approved.action == *context.action
                    && approved.resource_id == context.resource_id
                    && approved.request_sha256 == *context.request_sha256
            })
            .map(|approved| {
                approved.consumed = true;
                HitlApproval {
                    request_id: HITL_REQUEST,
                }
            });
        Box::pin(async move { spent })
    }
}

fn agent_chain() -> ActorChain {
    ActorChain::new(vec![Actor {
        sub: ACTOR,
        kind: ActorKind::AiAgent,
    }])
    .unwrap()
}

/// The agent's payout of `po-42` with exactly `PAYOUT_BODY` was approved, once per token.
fn payout_digest(content_type: Option<&str>) -> [u8; 32] {
    request_sha256(&DigestedRequest {
        method: &Method::POST,
        path: PAYOUT,
        query: None,
        content_type,
        body: PAYOUT_BODY.as_bytes(),
    })
}

fn approved_payout(token: &'static str, content_type: Option<&str>) -> ApprovedRequest {
    ApprovedRequest {
        token,
        realm_id: realm("ecosystem"),
        tenant_id: Some(TenantId(TENANT)),
        sub: SUB,
        actor_chain: agent_chain(),
        action: Permission::new("payout:execute").unwrap(),
        resource_id: "po-42",
        request_sha256: payout_digest(content_type),
        consumed: false,
    }
}

fn approvals() -> Approvals {
    Approvals(Mutex::new(vec![
        approved_payout(HITL_TOKEN, None),
        // The same payout, approved as a JSON request.
        approved_payout(HITL_JSON_TOKEN, Some("application/json")),
    ]))
}

fn scopes(values: &[&str]) -> BTreeSet<Scope> {
    values.iter().map(|s| Scope::new(*s).unwrap()).collect()
}

fn client(legacy_sunset_at: Option<OffsetDateTime>) -> Client {
    Client {
        client_id: ClientId::new("app-a").unwrap(),
        realm_id: realm("ecosystem"),
        tier: ClientTier::FirstParty,
        audience: Audience::new(AUDIENCE).unwrap(),
        redirect_uris: vec![],
        allowed_scopes: scopes(&["orders:read", "orders:write"]),
        region_policy: RegionPolicy {
            supported_regions: BTreeSet::new(),
            allowed_countries: BTreeSet::new(),
            cross_region_access: CrossRegionAccess::Deny,
        },
        allowed_exchange_auds: BTreeSet::new(),
        pairwise_sector: None,
        authoritative_actions: BTreeSet::new(),
        legacy_sunset_at,
    }
}

fn legacy_key(n: u128, plaintext: &str) -> StoredLegacyKey {
    StoredLegacyKey {
        realm_id: realm("ecosystem"),
        key: LegacyApiKey {
            key_id: Uuid::from_u128(n),
            client_id: ClientId::new("app-a").unwrap(),
            tenant_id: Some(TenantId(TENANT)),
            mapped_sub: Some(SUB),
            mapped_nhi_id: None,
            // `admin:all` is outside the client's ceiling and must not survive.
            scopes: scopes(&["orders:read", "orders:write", "admin:all"]),
            sunset_at: NOW + Duration::days(30),
            revoked_at: None,
        },
        key_hash: TokenHash::of(plaintext.as_bytes()),
    }
}

fn legacy_keys() -> MemoryKeys {
    let mut sunset = legacy_key(2, SUNSET_KEY);
    // `sunset_at <= now` is already too late.
    sunset.key.sunset_at = NOW;
    let mut revoked = legacy_key(3, REVOKED_KEY);
    revoked.key.revoked_at = Some(NOW - Duration::days(1));
    let mut other_client = legacy_key(4, OTHER_CLIENT_KEY);
    other_client.key.client_id = ClientId::new("app-b").unwrap();
    let mut unmapped = legacy_key(5, UNMAPPED_KEY);
    unmapped.key.mapped_nhi_id = Some(Uuid::from_u128(9));
    let mut other_realm = legacy_key(6, OTHER_REALM_KEY);
    other_realm.realm_id = realm("admin");
    let mut other_tenant = legacy_key(7, OTHER_TENANT_KEY);
    other_tenant.key.tenant_id = Some(TenantId(OTHER_TENANT));
    let mut realm_level = legacy_key(8, REALM_LEVEL_KEY);
    realm_level.key.tenant_id = None;
    MemoryKeys {
        keys: vec![
            legacy_key(1, LIVE_KEY),
            sunset,
            revoked,
            other_client,
            unmapped,
            other_realm,
            other_tenant,
            realm_level,
        ],
        asked_for: Mutex::default(),
    }
}

/// The route table: `/act/<action>[/<resource>]`. Every other path is undeclared.
fn resolve_action(_method: &Method, path: &str) -> Option<RouteAction> {
    let rest = path.strip_prefix("/act/")?;
    let (action, resource_id) = rest.split_once('/').unwrap_or((rest, ""));
    Some(RouteAction {
        action: Permission::new(action).ok()?,
        resource_id: resource_id.to_owned(),
    })
}

type RequestHeaders<'a> = &'a [(&'a str, &'a str)];

struct Gateway {
    router: Router,
    normalizer: Arc<AuthNormalizer>,
    keys: Arc<MemoryKeys>,
    audit: Arc<MemoryAudit>,
    upstream_hits: Arc<AtomicUsize>,
    signing: SigningKey,
    /// Everything a caller or an operator could read: responses and audit events.
    transcript: Mutex<String>,
}

impl Gateway {
    fn new(client: Client) -> Self {
        Self::build(
            client,
            Arc::new(MemoryAudit::default()),
            Some(boundary("ecosystem", Some(TENANT))),
        )
    }

    fn build(client: Client, audit: Arc<MemoryAudit>, served_for: Option<RequestBoundary>) -> Self {
        let signing = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let jwks = Arc::new(JwksCache::new(
            SigningAlgorithm::EdDsa,
            vec![signing.verifying_key().clone()],
        ));
        let keys = Arc::new(legacy_keys());
        let normalizer = Arc::new(
            AuthNormalizer::new(client, ISSUER, jwks, keys.clone(), audit.clone())
                .unwrap()
                .with_impersonator_realm(realm("admin"))
                .with_clock(fixed_clock()),
        );
        let guard = Arc::new(
            ActGuard::new(Arc::new(resolve_action), audit.clone())
                .with_hitl_verifier(Arc::new(approvals()))
                .with_clock(fixed_clock()),
        );
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let mut router = protect(
            Router::new().route("/{*path}", any(upstream(upstream_hits.clone()))),
            normalizer.clone(),
            guard,
        );
        // The trusted routing layer in front of the gateway.
        if let Some(served_for) = served_for {
            router = router.layer(Extension(served_for));
        }
        Self {
            router,
            normalizer,
            keys,
            audit,
            upstream_hits,
            signing,
            transcript: Mutex::default(),
        }
    }

    fn jwt(&self, extra: &Value) -> String {
        let mut claims = json!({
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": SUB,
            "exp": (NOW + Duration::minutes(5)).unix_timestamp(),
            "nbf": (NOW - Duration::minutes(1)).unix_timestamp(),
            "tenant_id": TENANT,
            "scope": "orders:read orders:write",
        });
        for (name, value) in extra.as_object().unwrap() {
            claims[name] = value.clone();
        }
        self.signing.sign(&claims).unwrap()
    }

    /// An AI agent acting for the subject.
    fn agent_jwt(&self) -> String {
        self.jwt(&json!({ "act": act(ACTOR, "ai_agent", "ecosystem") }))
    }

    /// An admin impersonating the subject, read-only as the issuer always issues it.
    fn impersonation_jwt(&self) -> String {
        self.jwt(&json!({ "act": act(ACTOR, "admin_impersonation", "admin"), "imp_ro": true }))
    }

    async fn send_body(
        &self,
        method: Method,
        target: &str,
        headers: RequestHeaders<'_>,
        body: &str,
    ) -> (StatusCode, String) {
        let response = self
            .router
            .clone()
            .oneshot(request(method, target, headers, body))
            .await
            .unwrap();
        let (parts, body) = response.into_parts();
        let body = String::from_utf8(to_bytes(body, 64 * 1024).await.unwrap().to_vec()).unwrap();
        writeln!(
            self.transcript.lock().unwrap(),
            "{:?} {:?} {body}",
            parts.status,
            parts.headers
        )
        .unwrap();
        (parts.status, body)
    }

    async fn send(
        &self,
        method: Method,
        target: &str,
        headers: RequestHeaders<'_>,
    ) -> (StatusCode, String) {
        self.send_body(method, target, headers, "").await
    }

    async fn get(&self, headers: RequestHeaders<'_>) -> (StatusCode, String) {
        self.send(Method::GET, "/act/orders:read", headers).await
    }

    fn hits(&self) -> usize {
        self.upstream_hits.load(Ordering::SeqCst)
    }

    /// Responses plus the `Debug` form of every audit event written so far.
    fn observable(&self) -> String {
        format!(
            "{}{:?}",
            self.transcript.lock().unwrap(),
            self.audit.events()
        )
    }
}

/// The protected API: reports how the caller was normalised, whether any credential header
/// got through, and the body it received.
fn upstream(
    hits: Arc<AtomicUsize>,
) -> impl Fn(Extension<Principal>, HeaderMap, String) -> std::future::Ready<String> + Clone {
    move |Extension(principal), headers, body| {
        hits.fetch_add(1, Ordering::SeqCst);
        let leaked = [AUTHORIZATION.as_str(), LEGACY_HEADER, HITL_HEADER]
            .iter()
            .any(|name| headers.contains_key(*name));
        std::future::ready(format!(
            "{:?} credential_headers={leaked} body={body}",
            principal.auth_method
        ))
    }
}

fn request(method: Method, target: &str, headers: RequestHeaders<'_>, body: &str) -> Request<Body> {
    let mut request = Request::builder().method(method).uri(target);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(Body::from(body.to_owned())).unwrap()
}

fn act(sub: Uuid, kind: &str, realm: &str) -> Value {
    json!({ "sub": sub, "kind": kind, "realm": realm })
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

fn headers(pairs: RequestHeaders<'_>) -> HeaderMap {
    pairs
        .iter()
        .map(|(name, value)| {
            (
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            )
        })
        .collect()
}

fn assert_no_plaintext(observable: &str, secrets: &[&str]) {
    for secret in secrets {
        assert_ne!(*secret, "");
        assert!(
            !observable.contains(secret),
            "a credential leaked into: {observable}"
        );
    }
}

/// Every token is refused with 401 for exactly the stated reason, before the upstream.
async fn assert_tokens_refused(gateway: &Gateway, tokens: &[(String, String)]) {
    for (token, reason) in tokens {
        let (status, body) = gateway.get(&[("authorization", &bearer(token))]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{reason}");
        assert_eq!(body, "unauthorized");
        let event = gateway.audit.last();
        assert_eq!(event.outcome, AuditOutcome::Deny);
        assert_eq!(event.auth_method, AuthMethod::OidcJwt);
        assert_eq!(&event.metadata["reason"], reason);
    }
    assert_eq!(gateway.hits(), 0);
    let secrets: Vec<&str> = tokens.iter().map(|(token, _)| token.as_str()).collect();
    assert_no_plaintext(&gateway.observable(), &secrets);
}

// --- SEC-16: inbound normalisation -------------------------------------------------------

#[tokio::test]
async fn jwt_and_legacy_key_normalise_to_the_same_principal() {
    let gateway = Gateway::new(client(Some(NOW + Duration::days(30))));
    let token = gateway.jwt(&json!({}));
    let served_for = boundary("ecosystem", Some(TENANT));

    let from_jwt = gateway
        .normalizer
        .authenticate(
            &headers(&[("authorization", &bearer(&token))]),
            Some(&served_for),
        )
        .await
        .unwrap();
    let from_key = gateway
        .normalizer
        .authenticate(&headers(&[(LEGACY_HEADER, LIVE_KEY)]), Some(&served_for))
        .await
        .unwrap();

    assert_eq!(
        from_jwt,
        Principal {
            sub: SUB,
            act: None,
            realm: realm("ecosystem"),
            tenant_id: Some(TenantId(TENANT)),
            aud: Audience::new(AUDIENCE).unwrap(),
            scopes: scopes(&["orders:read", "orders:write"]),
            auth_method: AuthMethod::OidcJwt,
            imp_ro: false,
        }
    );
    assert_eq!(from_key.auth_method, AuthMethod::LegacyApiKey);
    assert_eq!(
        Principal {
            auth_method: AuthMethod::OidcJwt,
            ..from_key
        },
        from_jwt
    );

    let events = gateway.audit.events();
    assert_eq!(events.len(), 2);
    for (event, method) in events
        .iter()
        .zip([AuthMethod::OidcJwt, AuthMethod::LegacyApiKey])
    {
        assert_eq!(event.event_type, "gateway.authenticate");
        assert_eq!(event.outcome, AuditOutcome::Allow);
        assert_eq!(event.auth_method, method);
        assert_eq!(event.subject_sub, Some(SUB));
        assert_eq!(event.tenant_id, Some(TenantId(TENANT)));
    }
    assert_eq!(
        events[1].metadata["legacy_key_id"],
        Uuid::from_u128(1).to_string()
    );
    assert_no_plaintext(&gateway.observable(), &[LIVE_KEY, &token]);
}

// Blocker 7: every credential header is gone before the upstream, on the composed path.
#[tokio::test]
async fn upstream_gets_the_principal_and_no_credential_headers() {
    let gateway = Gateway::new(client(Some(NOW + Duration::days(30))));
    let token = bearer(&gateway.jwt(&json!({})));

    let (status, body) = gateway
        .get(&[("authorization", &token), (HITL_HEADER, HITL_TOKEN)])
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "OidcJwt credential_headers=false body=");

    let (status, body) = gateway
        .get(&[(LEGACY_HEADER, LIVE_KEY), (HITL_HEADER, HITL_TOKEN)])
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "LegacyApiKey credential_headers=false body=");
    assert_eq!(gateway.hits(), 2);
}

// Blocker 7: the same holds when `authenticate` runs with no guard behind it.
#[tokio::test]
async fn authenticate_alone_strips_every_credential_header() {
    let gateway = Gateway::new(client(Some(NOW + Duration::days(30))));
    let hits = Arc::new(AtomicUsize::new(0));
    let router = Router::new()
        .route("/{*path}", any(upstream(hits.clone())))
        .layer(middleware::from_fn_with_state(
            gateway.normalizer.clone(),
            authenticate,
        ))
        .layer(Extension(boundary("ecosystem", Some(TENANT))));
    let call = async |request_headers: RequestHeaders<'_>| {
        let response = router
            .clone()
            .oneshot(request(
                Method::POST,
                "/anything",
                request_headers,
                "payload",
            ))
            .await
            .unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    };

    assert_eq!(call(&[]).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let token = bearer(&gateway.jwt(&json!({})));
    for credential in [("authorization", token.as_str()), (LEGACY_HEADER, LIVE_KEY)] {
        // Well-formed, empty and repeated approval headers alike never reach the upstream.
        for approvals in [
            vec![(HITL_HEADER, HITL_TOKEN)],
            vec![(HITL_HEADER, "")],
            vec![(HITL_HEADER, HITL_TOKEN), (HITL_HEADER, "second")],
        ] {
            let mut request_headers = vec![credential];
            request_headers.extend(approvals);
            let (status, body) = call(&request_headers).await;
            assert_eq!(status, StatusCode::OK);
            assert!(
                body.ends_with("credential_headers=false body=payload"),
                "{body}"
            );
        }
    }
    assert_eq!(hits.load(Ordering::SeqCst), 6);
}

#[tokio::test]
async fn unusable_legacy_keys_are_refused_with_401() {
    let gateway = Gateway::new(client(Some(NOW + Duration::days(30))));
    let cases = [
        (SUNSET_KEY, "legacy API key is past its sunset date"),
        (REVOKED_KEY, "legacy API key was revoked"),
        (OTHER_CLIENT_KEY, "legacy API key belongs to another client"),
        (
            UNMAPPED_KEY,
            "legacy API key is not mapped to exactly one principal",
        ),
        ("lk_never_issued", "legacy API key is unknown"),
    ];
    for (key, reason) in cases {
        let (status, body) = gateway.get(&[(LEGACY_HEADER, key)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{reason}");
        assert_eq!(body, "unauthorized");

        let event = gateway.audit.last();
        assert_eq!(event.outcome, AuditOutcome::Deny);
        assert_eq!(event.auth_method, AuthMethod::LegacyApiKey);
        assert_eq!(event.subject_sub, None);
        assert_eq!(event.metadata["reason"], reason);
    }
    assert_eq!(gateway.hits(), 0);
    assert_eq!(gateway.audit.events().len(), cases.len());
    assert_no_plaintext(
        &gateway.observable(),
        &[SUNSET_KEY, REVOKED_KEY, OTHER_CLIENT_KEY, UNMAPPED_KEY],
    );
}

// Blocker 1: a legacy key is only good inside the realm and tenant the server routed to.
#[tokio::test]
async fn legacy_keys_are_bound_to_the_trusted_realm_and_tenant() {
    let gateway = Gateway::new(client(Some(NOW + Duration::days(30))));
    let here = boundary("ecosystem", Some(TENANT));
    let realm_level = boundary("ecosystem", None);
    let mismatch = AuthError::BoundaryMismatch;
    let refused = [
        (LIVE_KEY, None, AuthError::BoundaryMissing),
        // The request was routed for another realm than this client's.
        (
            LIVE_KEY,
            Some(boundary("admin", Some(TENANT))),
            mismatch.clone(),
        ),
        (
            LIVE_KEY,
            Some(boundary("ecosystem", Some(OTHER_TENANT))),
            mismatch.clone(),
        ),
        // A tenant's key on a realm-level route, and the reverse.
        (LIVE_KEY, Some(realm_level.clone()), mismatch.clone()),
        (REALM_LEVEL_KEY, Some(here.clone()), mismatch.clone()),
        // Rows the store should never have returned for this boundary.
        (OTHER_REALM_KEY, Some(here.clone()), mismatch.clone()),
        (OTHER_TENANT_KEY, Some(here.clone()), mismatch),
    ];
    for (key, served_for, expected) in refused {
        let result = gateway
            .normalizer
            .authenticate(&headers(&[(LEGACY_HEADER, key)]), served_for.as_ref())
            .await;
        assert_eq!(result, Err(expected.clone()), "{key} {served_for:?}");
        assert_eq!(expected.status(), StatusCode::UNAUTHORIZED);
        let event = gateway.audit.last();
        assert_eq!(event.outcome, AuditOutcome::Deny);
        assert_eq!(event.subject_sub, None);
    }

    // The store is asked for exactly the boundary of the request, and only when there is one
    // in this client's realm.
    let asked_for = gateway.keys.asked_for.lock().unwrap().clone();
    assert_eq!(asked_for.len(), 5);
    assert!(asked_for.iter().all(|b| b.realm_id == realm("ecosystem")));

    for (key, served_for, tenant) in [
        (LIVE_KEY, &here, Some(TenantId(TENANT))),
        (REALM_LEVEL_KEY, &realm_level, None),
    ] {
        let principal = gateway
            .normalizer
            .authenticate(&headers(&[(LEGACY_HEADER, key)]), Some(served_for))
            .await
            .unwrap();
        assert_eq!(principal.realm, served_for.realm_id);
        assert_eq!(principal.tenant_id, tenant);
    }
    assert_no_plaintext(
        &gateway.observable(),
        &[LIVE_KEY, REALM_LEVEL_KEY, OTHER_REALM_KEY, OTHER_TENANT_KEY],
    );
}

// Blocker 1: through the middleware, a router nobody put a boundary on takes no legacy key.
#[tokio::test]
async fn without_a_routing_boundary_no_legacy_key_is_accepted() {
    let gateway = Gateway::build(
        client(Some(NOW + Duration::days(30))),
        Arc::new(MemoryAudit::default()),
        None,
    );
    let (status, _) = gateway.get(&[(LEGACY_HEADER, LIVE_KEY)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        gateway.audit.last().metadata["reason"],
        AuthError::BoundaryMissing.to_string()
    );
    assert_eq!(gateway.hits(), 0);
    assert!(gateway.keys.asked_for.lock().unwrap().is_empty());

    // A wrong realm on the route refuses JWTs as well.
    let wrong_realm = Gateway::build(
        client(None),
        Arc::new(MemoryAudit::default()),
        Some(boundary("admin", None)),
    );
    let token = bearer(&wrong_realm.jwt(&json!({})));
    let (status, _) = wrong_realm.get(&[("authorization", &token)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong_realm.hits(), 0);
}

#[tokio::test]
async fn legacy_keys_need_the_client_to_allow_them() {
    // `allow_inbound_api_key: false`, and a client whose own window has closed.
    for sunset in [None, Some(NOW)] {
        let gateway = Gateway::new(client(sunset));
        let (status, _) = gateway.get(&[(LEGACY_HEADER, LIVE_KEY)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(gateway.hits(), 0);
        assert_eq!(
            gateway.audit.last().metadata["reason"],
            "this client does not accept legacy API keys"
        );

        // JWTs are unaffected.
        let token = gateway.jwt(&json!({}));
        let (status, _) = gateway.get(&[("authorization", &bearer(&token))]).await;
        assert_eq!(status, StatusCode::OK);
        assert_no_plaintext(&gateway.observable(), &[LIVE_KEY, &token]);
    }
}

#[tokio::test]
async fn ambiguous_missing_or_malformed_credentials_fail_closed() {
    let gateway = Gateway::new(client(Some(NOW + Duration::days(30))));
    let token = gateway.jwt(&json!({}));
    let bearer = bearer(&token);
    let basic = format!("Basic {token}");
    let padded = format!("Bearer  {token}");
    let long_key = "k".repeat(513);

    let cases: [(RequestHeaders, StatusCode, &str); 8] = [
        // Two valid credentials at once are still refused.
        (
            &[("authorization", &bearer), (LEGACY_HEADER, LIVE_KEY)],
            StatusCode::BAD_REQUEST,
            "both",
        ),
        (
            &[("authorization", &bearer), ("authorization", &bearer)],
            StatusCode::BAD_REQUEST,
            "bearer",
        ),
        (
            &[(LEGACY_HEADER, LIVE_KEY), (LEGACY_HEADER, LIVE_KEY)],
            StatusCode::BAD_REQUEST,
            "legacy_key",
        ),
        (&[], StatusCode::UNAUTHORIZED, "none"),
        (
            &[("authorization", &basic)],
            StatusCode::UNAUTHORIZED,
            "bearer",
        ),
        (
            &[("authorization", &padded)],
            StatusCode::UNAUTHORIZED,
            "bearer",
        ),
        (
            &[("authorization", &token)],
            StatusCode::UNAUTHORIZED,
            "bearer",
        ),
        (
            &[(LEGACY_HEADER, &long_key)],
            StatusCode::UNAUTHORIZED,
            "legacy_key",
        ),
    ];
    for (request_headers, expected, presented) in cases {
        let (status, _) = gateway.get(request_headers).await;
        assert_eq!(status, expected, "{presented}");
        let event = gateway.audit.last();
        assert_eq!(event.outcome, AuditOutcome::Deny);
        assert_eq!(event.metadata["presented"], presented);
    }
    assert_eq!(gateway.hits(), 0);
    assert_eq!(gateway.audit.events().len(), cases.len());
    assert_no_plaintext(&gateway.observable(), &[LIVE_KEY, &token]);
}

#[tokio::test]
async fn jwts_failing_the_strict_policy_are_refused_with_401() {
    let gateway = Gateway::new(client(None));
    let unsigned = |header: Value| {
        let part = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let claims = json!({
            "iss": ISSUER, "aud": AUDIENCE, "sub": SUB,
            "exp": (NOW + Duration::minutes(5)).unix_timestamp(),
        });
        format!("{}.{}.c2ln", part(&header), part(&claims))
    };
    let stranger = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
    let es256 = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
    let foreign = |key: &SigningKey| {
        key.sign(&json!({
            "iss": ISSUER, "aud": AUDIENCE, "sub": SUB,
            "exp": (NOW + Duration::minutes(5)).unix_timestamp(),
        }))
        .unwrap()
    };
    let rejected = |why: &str| format!("token was rejected: {why}");
    let bad_claim = |name: &str| format!("token claim is not acceptable: {name}");
    let bad_shape = rejected("invalid or missing claim: claims");
    let unknown_kid = rejected("token kid is not a known verification key");

    let tokens = [
        (
            gateway.jwt(&json!({ "exp": NOW.unix_timestamp() })),
            rejected("token has expired"),
        ),
        (
            gateway.jwt(&json!({ "nbf": (NOW + Duration::seconds(1)).unix_timestamp() })),
            rejected("token is not valid yet"),
        ),
        (
            gateway.jwt(&json!({ "iss": "https://evil.example" })),
            rejected("token issuer mismatch"),
        ),
        (
            gateway.jwt(&json!({ "aud": "api:app-b" })),
            rejected("token audience mismatch"),
        ),
        (
            gateway.jwt(&json!({ "realm": "admin" })),
            bad_claim("realm"),
        ),
        (
            gateway.jwt(&json!({ "tenant_id": OTHER_TENANT })),
            AuthError::BoundaryMismatch.to_string(),
        ),
        (
            gateway.jwt(&json!({ "sub": "not-a-uuid" })),
            bad_shape.clone(),
        ),
        (
            gateway.jwt(&json!({ "scope": "orders:read \"quoted\"" })),
            bad_claim("scope"),
        ),
        (gateway.jwt(&json!({ "imp_ro": "false" })), bad_shape),
        (
            unsigned(json!({ "alg": "none", "kid": gateway.signing.kid() })),
            rejected("token algorithm is not allowed"),
        ),
        (
            unsigned(json!({ "alg": "HS256", "kid": gateway.signing.kid() })),
            rejected("token algorithm is not allowed"),
        ),
        (foreign(&stranger), unknown_kid.clone()),
        // A key of an allowed algorithm the cache is not pinned to.
        (foreign(&es256), unknown_kid),
    ];
    assert_tokens_refused(&gateway, &tokens).await;
}

// Blocker 2: actor realm, self/cyclic actors, and `imp_ro` under impersonation.
#[tokio::test]
async fn delegation_claims_that_do_not_add_up_are_refused_with_401() {
    let gateway = Gateway::new(client(None));
    let bad_act = "token claim is not acceptable: act".to_owned();
    let bad_imp_ro = "token claim is not acceptable: imp_ro".to_owned();
    let bad_shape = "token was rejected: invalid or missing claim: claims".to_owned();
    let nested = |outer: Value, inner: Value| {
        let mut outer = outer;
        outer["act"] = inner;
        outer
    };
    let too_deep = (0..9).fold(Value::Null, |inner, n| {
        nested(act(Uuid::from_u128(n), "service", "ecosystem"), inner)
    });
    let admin = || act(Uuid::from_u128(0xad), "admin_impersonation", "admin");
    let agent = || act(ACTOR, "ai_agent", "ecosystem");
    let with_act = |act: Value| gateway.jwt(&json!({ "act": act }));

    let tokens = [
        // An actor must say which realm it is from, and it must be the right one.
        (
            with_act(json!({ "sub": ACTOR, "kind": "ai_agent" })),
            bad_shape.clone(),
        ),
        (
            with_act(json!({ "sub": ACTOR, "realm": "ecosystem" })),
            bad_shape.clone(),
        ),
        (with_act(act(ACTOR, "root", "ecosystem")), bad_shape),
        (with_act(act(ACTOR, "ai_agent", "admin")), bad_act.clone()),
        (with_act(act(ACTOR, "service", "partners")), bad_act.clone()),
        (
            gateway.jwt(&json!({
                "act": act(ACTOR, "admin_impersonation", "ecosystem"), "imp_ro": true,
            })),
            bad_act.clone(),
        ),
        (
            with_act(nested(agent(), act(Uuid::from_u128(2), "service", "admin"))),
            bad_act.clone(),
        ),
        // The subject acting for itself, directly or further down the chain.
        (with_act(act(SUB, "ai_agent", "ecosystem")), bad_act.clone()),
        (
            with_act(nested(agent(), act(SUB, "service", "ecosystem"))),
            bad_act.clone(),
        ),
        // The same actor twice is a delegation cycle.
        (
            with_act(nested(agent(), act(ACTOR, "service", "ecosystem"))),
            bad_act.clone(),
        ),
        (with_act(too_deep), bad_act),
        // An impersonating admin anywhere in the chain demands `imp_ro: true`.
        (with_act(admin()), bad_imp_ro.clone()),
        (
            gateway.jwt(&json!({ "act": admin(), "imp_ro": false })),
            bad_imp_ro.clone(),
        ),
        (
            gateway.jwt(&json!({ "act": nested(agent(), admin()), "imp_ro": false })),
            bad_imp_ro,
        ),
    ];
    assert_tokens_refused(&gateway, &tokens).await;

    // The well-formed counterparts are accepted.
    for token in [
        with_act(agent()),
        with_act(nested(
            agent(),
            act(Uuid::from_u128(2), "service", "ecosystem"),
        )),
        gateway.jwt(&json!({ "act": admin(), "imp_ro": true })),
        gateway.jwt(&json!({ "act": nested(agent(), admin()), "imp_ro": true })),
    ] {
        let (status, _) = gateway.get(&[("authorization", &bearer(&token))]).await;
        assert_eq!(status, StatusCode::OK);
    }
}

// Blocker 2: with no impersonator realm configured, no impersonation token is trusted.
#[tokio::test]
async fn impersonation_needs_a_configured_admin_realm() {
    let gateway = Gateway::new(client(None));
    let unconfigured = AuthNormalizer::new(
        client(None),
        ISSUER,
        Arc::new(JwksCache::new(
            SigningAlgorithm::EdDsa,
            vec![gateway.signing.verifying_key().clone()],
        )),
        Arc::new(MemoryKeys::default()),
        gateway.audit.clone(),
    )
    .unwrap()
    .with_clock(fixed_clock());
    let authenticate = async |token: String| {
        unconfigured
            .authenticate(&headers(&[("authorization", &bearer(&token))]), None)
            .await
    };
    assert_eq!(
        authenticate(gateway.impersonation_jwt()).await,
        Err(AuthError::InvalidClaim("act"))
    );
    assert!(authenticate(gateway.agent_jwt()).await.is_ok());
}

#[tokio::test]
async fn jwks_cache_is_pinned_to_one_algorithm_and_follows_rotation() {
    let old = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
    let new = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
    let es256 = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
    let policy = sso_crypto::VerificationPolicy::new(ISSUER, AUDIENCE).unwrap();
    let token = |key: &SigningKey| {
        key.sign(&json!({
            "iss": ISSUER, "aud": AUDIENCE,
            "exp": (NOW + Duration::minutes(5)).unix_timestamp(),
        }))
        .unwrap()
    };
    let accepts = |cache: &JwksCache, key: &SigningKey| {
        cache.verify::<Value>(&token(key), &policy, NOW).is_ok()
    };

    let cache = JwksCache::new(
        SigningAlgorithm::EdDsa,
        vec![
            old.verifying_key().clone(),
            // Trusted, but not the pinned algorithm.
            es256.verifying_key().clone(),
        ],
    );
    assert!(accepts(&cache, &old));
    assert!(!accepts(&cache, &es256));
    assert!(!accepts(&cache, &new));

    cache.replace(vec![new.verifying_key().clone()]);
    assert!(accepts(&cache, &new));
    assert!(!accepts(&cache, &old));
}

#[tokio::test]
async fn an_accepted_request_that_cannot_be_audited_is_refused() {
    let audit = Arc::new(MemoryAudit {
        down: true,
        ..MemoryAudit::default()
    });
    let gateway = Gateway::build(
        client(Some(NOW + Duration::days(30))),
        audit,
        Some(boundary("ecosystem", Some(TENANT))),
    );
    let token = gateway.jwt(&json!({}));
    for request_headers in [
        [("authorization", bearer(&token))],
        [(LEGACY_HEADER, LIVE_KEY.to_owned())],
    ] {
        let [(name, value)] = &request_headers;
        let (status, body) = gateway.get(&[(name, value)]).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, "temporarily_unavailable");
    }
    assert_eq!(gateway.hits(), 0);
}

#[test]
fn auth_errors_carry_no_credential_material() {
    let errors = [
        AuthError::MissingCredentials,
        AuthError::AmbiguousCredentials,
        AuthError::MalformedCredentials,
        AuthError::InvalidToken(sso_crypto::CryptoError::InvalidSignature),
        AuthError::InvalidClaim("act"),
        AuthError::BoundaryMissing,
        AuthError::BoundaryMismatch,
        AuthError::LegacyKeysNotAccepted,
        AuthError::UnknownLegacyKey,
        AuthError::LegacyKeyClientMismatch,
        AuthError::LegacyKeyRevoked,
        AuthError::LegacyKeySunset,
        AuthError::LegacyKeyUnmapped,
        AuthError::Unavailable,
    ];
    for error in errors {
        let status = error.status();
        match error {
            AuthError::AmbiguousCredentials => assert_eq!(status, StatusCode::BAD_REQUEST),
            AuthError::Unavailable => assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE),
            _ => assert_eq!(status, StatusCode::UNAUTHORIZED),
        }
        // Every variant is static text: nothing a request sent can be echoed back.
        assert!(!sso_domain::contains_secret(&format!("{error} {error:?}")));
    }
}

// --- SEC-20: act guard -------------------------------------------------------------------

/// The four actions of the verification matrix, then Blocker 3: enrolling or changing how the
/// user authenticates, with and without an app prefix.
const SENSITIVE_ACTIONS: [&str; 22] = [
    "payout:execute",
    "commerce:role:grant",
    "passkey:delete",
    "account:delete",
    "passkey:register",
    "passkey:enroll",
    "passkey:add",
    "passkey:replace",
    "passkey:rotate",
    "passkey:recover",
    "passkey:rename",
    "passkey",
    "app:passkey:register",
    "commerce:passkeys:replace",
    "webauthn:register",
    "webauthn:credential:list",
    "app:webauthn:assert",
    "mfa:enroll",
    "mfa:status:read",
    "commerce:mfa:reset",
    "app:recovery:start",
    "app:credentials:rotate",
];

const HARMLESS_ACTIONS: [&str; 6] = [
    "orders:read",
    "orders:write",
    "passkey:list",
    "app:passkey:read",
    "commerce:credentials:get",
    "commerce:mfa-banner:dismiss",
];

// Blocker 3.
#[test]
fn passkey_and_mfa_changes_are_sensitive_for_delegates() {
    for action in SENSITIVE_ACTIONS {
        assert!(
            is_sensitive_for_delegates(&Permission::new(action).unwrap()),
            "{action}"
        );
    }
    for action in HARMLESS_ACTIONS {
        assert!(
            !is_sensitive_for_delegates(&Permission::new(action).unwrap()),
            "{action}"
        );
    }
}

#[tokio::test]
async fn delegated_callers_are_stopped_before_sensitive_actions() {
    let gateway = Gateway::new(client(None));
    let callers = [
        ("ai_agent", bearer(&gateway.agent_jwt())),
        ("admin_impersonation", bearer(&gateway.impersonation_jwt())),
    ];
    for (kind, token) in &callers {
        for action in SENSITIVE_ACTIONS {
            let before = gateway.audit.events().len();
            let (status, body) = gateway
                .send(
                    Method::POST,
                    &format!("/act/{action}/target-1"),
                    &[("authorization", token)],
                )
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{kind} {action}");
            assert_eq!(body, "forbidden");

            // One event for the authentication, one for the block.
            let events = gateway.audit.events();
            assert_eq!(events.len(), before + 2);
            let event = &events[before + 1];
            assert_eq!(event.event_type, "gateway.act_guard");
            assert_eq!(event.outcome, AuditOutcome::Deny);
            assert_eq!(event.subject_sub, Some(SUB));
            assert_eq!(event.actor_sub, Some(ACTOR));
            assert_eq!(event.auth_method, AuthMethod::OidcJwt);
            assert_eq!(event.metadata["action"], action.replace(':', "."));
            assert_eq!(event.metadata["resource_id"], "target-1");
            assert_eq!(event.metadata["actor_kind"], *kind);
        }
    }
    assert_eq!(gateway.hits(), 0);

    // The same callers may still do the ordinary declared work their scope names.
    let scope = json!(HARMLESS_ACTIONS.join(" "));
    let agent = &bearer(
        &gateway.jwt(&json!({ "act": act(ACTOR, "ai_agent", "ecosystem"), "scope": scope })),
    );
    let admin = &bearer(&gateway.jwt(&json!({
        "act": act(ACTOR, "admin_impersonation", "admin"), "imp_ro": true, "scope": scope,
    })));
    for action in HARMLESS_ACTIONS {
        let path = format!("/act/{action}");
        for (method, token) in [
            (Method::GET, agent),
            (Method::POST, agent),
            (Method::GET, admin),
        ] {
            let (status, _) = gateway
                .send(method, &path, &[("authorization", token)])
                .await;
            assert_eq!(status, StatusCode::OK, "{action}");
        }
    }
    assert_eq!(gateway.hits(), HARMLESS_ACTIONS.len() * 3);
}

// A delegate stays inside the scope it was delegated, with no PDP behind the gateway: a token
// for `orders:read` does not read accounts.
#[tokio::test]
async fn delegated_callers_are_refused_outside_their_scope() {
    let gateway = Gateway::new(client(None));
    let scoped = |claims: Value| {
        let mut claims = claims;
        claims["scope"] = json!("orders:read");
        bearer(&gateway.jwt(&claims))
    };
    let callers = [
        (
            "ai_agent",
            scoped(json!({ "act": act(ACTOR, "ai_agent", "ecosystem") })),
        ),
        (
            "service",
            scoped(json!({ "act": act(ACTOR, "service", "ecosystem") })),
        ),
        (
            "admin_impersonation",
            scoped(json!({ "act": act(ACTOR, "admin_impersonation", "admin"), "imp_ro": true })),
        ),
    ];
    for (kind, token) in &callers {
        // Other resources, another verb on the same resource, a longer and a shorter name.
        for action in [
            "accounts:read",
            "orders:write",
            "orders:list",
            "orders:read:all",
            "orders",
            "app:orders:read",
        ] {
            let before = gateway.audit.events().len();
            let (status, body) = gateway
                .send(
                    Method::GET,
                    &format!("/act/{action}/target-1"),
                    &[("authorization", token)],
                )
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{kind} {action}");
            assert_eq!(body, "forbidden");
            let events = gateway.audit.events();
            assert_eq!(events.len(), before + 2);
            let event = &events[before + 1];
            assert_eq!(event.event_type, "gateway.act_guard");
            assert_eq!(event.outcome, AuditOutcome::Deny);
            assert_eq!(event.subject_sub, Some(SUB));
            assert_eq!(event.actor_sub, Some(ACTOR));
            assert_eq!(event.metadata["action"], action.replace(':', "."));
            assert_eq!(event.metadata["actor_kind"], *kind);
            assert_eq!(
                event.metadata["reason"],
                ActDenied::OutsideDelegatedScope.to_string()
            );
        }
        assert_eq!(gateway.hits(), 0);

        // The action the scope names goes through.
        let (status, _) = gateway
            .send(Method::GET, "/act/orders:read", &[("authorization", token)])
            .await;
        assert_eq!(status, StatusCode::OK, "{kind}");
        gateway.upstream_hits.store(0, Ordering::SeqCst);
    }

    // A delegate with no scope at all reaches nothing, and the subject acting for themselves
    // is not held to the route table.
    let unscoped =
        bearer(&gateway.jwt(&json!({ "act": act(ACTOR, "ai_agent", "ecosystem"), "scope": "" })));
    let (status, _) = gateway
        .send(
            Method::GET,
            "/act/orders:read",
            &[("authorization", &unscoped)],
        )
        .await;
    assert_ne!(status, StatusCode::OK);
    let own = scoped(json!({}));
    let (status, _) = gateway
        .send(
            Method::GET,
            "/act/accounts:read",
            &[("authorization", &own)],
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(gateway.hits(), 1);
}

#[tokio::test]
async fn the_subject_acting_for_themselves_is_not_stopped() {
    let gateway = Gateway::new(client(None));
    let token = bearer(&gateway.jwt(&json!({})));
    for action in SENSITIVE_ACTIONS {
        let (status, _) = gateway
            .send(
                Method::POST,
                &format!("/act/{action}"),
                &[("authorization", &token)],
            )
            .await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, _) = gateway
        .send(Method::DELETE, "/undeclared", &[("authorization", &token)])
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        gateway
            .audit
            .events()
            .iter()
            .all(|event| event.event_type == "gateway.authenticate")
    );
}

#[tokio::test]
async fn read_only_impersonation_cannot_write_at_all() {
    let gateway = Gateway::new(client(None));
    let token = bearer(&gateway.impersonation_jwt());
    let refused = [
        (Method::POST, "/act/orders:write"),
        (Method::PUT, "/act/orders:write"),
        (Method::DELETE, "/act/passkey:delete"),
        // A sensitive action stays refused behind a safe method.
        (Method::GET, "/act/payout:execute"),
        (Method::GET, "/act/passkey:register"),
    ];
    for (method, path) in refused {
        // A HITL approval never lifts `imp_ro`.
        let (status, _) = gateway
            .send(
                method,
                path,
                &[("authorization", &token), (HITL_HEADER, HITL_TOKEN)],
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        let event = gateway.audit.last();
        assert_eq!(event.event_type, "gateway.act_guard");
        assert_eq!(
            event.metadata["reason"],
            ActDenied::ReadOnlyImpersonation.to_string()
        );
    }
    assert_eq!(gateway.hits(), 0);

    let (status, _) = gateway
        .send(
            Method::GET,
            "/act/orders:read",
            &[("authorization", &token)],
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_no_plaintext(&gateway.observable(), &[HITL_TOKEN]);
}

// Blocker 4: a delegated caller only reaches routes that declare what they do.
#[tokio::test]
async fn delegated_callers_are_refused_on_undeclared_routes() {
    let gateway = Gateway::new(client(None));
    for token in [
        bearer(&gateway.agent_jwt()),
        bearer(&gateway.impersonation_jwt()),
    ] {
        for method in [
            Method::GET,
            Method::HEAD,
            Method::OPTIONS,
            Method::POST,
            Method::DELETE,
        ] {
            // Unknown paths, and a path whose action does not parse.
            for path in ["/undeclared", "/orders/1", "/act/Not-An-Action"] {
                let (status, _) = gateway
                    .send(method.clone(), path, &[("authorization", &token)])
                    .await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
                let event = gateway.audit.last();
                assert_eq!(event.event_type, "gateway.act_guard");
                assert_eq!(event.outcome, AuditOutcome::Deny);
                assert_eq!(
                    event.metadata["reason"],
                    ActDenied::UndeclaredRoute.to_string()
                );
            }
        }
        assert_eq!(gateway.hits(), 0);

        // Only the explicitly declared read is let through.
        let (status, _) = gateway
            .send(
                Method::GET,
                "/act/orders:read",
                &[("authorization", &token)],
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        gateway.upstream_hits.store(0, Ordering::SeqCst);
    }
}

// Blocker 5: one approval, one exact request, one use.
#[tokio::test]
async fn a_hitl_approval_passes_exactly_the_approved_request_once() {
    let gateway = Gateway::new(client(None));
    let agent = bearer(&gateway.agent_jwt());
    let approved = [("authorization", agent.as_str()), (HITL_HEADER, HITL_TOKEN)];

    // Anything that differs from what was approved is refused and does not spend the token.
    let foreign_issuer = bearer(&Gateway::new(client(None)).agent_jwt());
    let other_agent = bearer(&gateway.jwt(&json!({
        "act": act(Uuid::from_u128(0xbad), "ai_agent", "ecosystem"),
    })));
    let other_subject = bearer(&gateway.jwt(&json!({
        "sub": Uuid::from_u128(0xdd_ba11), "act": act(ACTOR, "ai_agent", "ecosystem"),
    })));
    let longer_chain = bearer(&gateway.jwt(&json!({ "act": {
        "sub": ACTOR, "kind": "ai_agent", "realm": "ecosystem",
        "act": act(Uuid::from_u128(2), "service", "ecosystem"),
    }})));
    let mismatches: [(&str, &str, RequestHeaders); 9] = [
        ("/act/payout:execute/po-43", PAYOUT_BODY, &approved),
        ("/act/account:delete/po-42", PAYOUT_BODY, &approved),
        (PAYOUT, r#"{"amount":100000}"#, &approved),
        (PAYOUT, "", &approved),
        (
            "/act/payout:execute/po-42?dest=attacker",
            PAYOUT_BODY,
            &approved,
        ),
        (
            PAYOUT,
            PAYOUT_BODY,
            &[("authorization", &other_agent), (HITL_HEADER, HITL_TOKEN)],
        ),
        (
            PAYOUT,
            PAYOUT_BODY,
            &[("authorization", &other_subject), (HITL_HEADER, HITL_TOKEN)],
        ),
        (
            PAYOUT,
            PAYOUT_BODY,
            &[("authorization", &longer_chain), (HITL_HEADER, HITL_TOKEN)],
        ),
        (
            PAYOUT,
            PAYOUT_BODY,
            &[("authorization", &agent), (HITL_HEADER, "hitl_forged")],
        ),
    ];
    for (target, body, request_headers) in mismatches {
        let (status, _) = gateway
            .send_body(Method::POST, target, request_headers, body)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{target} {body}");
        assert_eq!(gateway.audit.last().outcome, AuditOutcome::Deny);
    }
    // A token from another key set does not even authenticate.
    let (status, _) = gateway
        .send_body(
            Method::POST,
            PAYOUT,
            &[
                ("authorization", &foreign_issuer),
                (HITL_HEADER, HITL_TOKEN),
            ],
            PAYOUT_BODY,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A different method is a different request.
    let (status, _) = gateway
        .send_body(Method::PUT, PAYOUT, &approved, PAYOUT_BODY)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(gateway.hits(), 0);

    // The approved request goes through, body intact, approval header gone.
    let (status, body) = gateway
        .send_body(Method::POST, PAYOUT, &approved, PAYOUT_BODY)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        format!("OidcJwt credential_headers=false body={PAYOUT_BODY}")
    );
    let event = gateway.audit.last();
    assert_eq!(event.event_type, "gateway.act_guard");
    assert_eq!(event.outcome, AuditOutcome::Allow);
    assert_eq!(event.actor_sub, Some(ACTOR));
    assert_eq!(event.metadata["resource_id"], "po-42");
    assert_eq!(event.metadata["hitl_request_id"], HITL_REQUEST.to_string());

    // Replaying the identical request with the spent token is refused.
    for _ in 0..2 {
        let (status, _) = gateway
            .send_body(Method::POST, PAYOUT, &approved, PAYOUT_BODY)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(gateway.audit.last().outcome, AuditOutcome::Deny);
    }
    assert_eq!(gateway.hits(), 1);
    assert_no_plaintext(&gateway.observable(), &[HITL_TOKEN, "hitl_forged"]);
}

// Blocker 5: an empty, blank or repeated approval header is refused outright.
#[tokio::test]
async fn malformed_approval_headers_are_refused_for_every_caller() {
    let gateway = Gateway::new(client(None));
    let agent = bearer(&gateway.agent_jwt());
    let direct = bearer(&gateway.jwt(&json!({})));
    let oversized = "t".repeat(4097);
    let malformed: [&[(&str, &str)]; 6] = [
        &[(HITL_HEADER, "")],
        &[(HITL_HEADER, "   ")],
        &[(HITL_HEADER, "two words")],
        &[(HITL_HEADER, &oversized)],
        &[(HITL_HEADER, HITL_TOKEN), (HITL_HEADER, HITL_TOKEN)],
        &[(HITL_HEADER, HITL_TOKEN), (HITL_HEADER, "")],
    ];
    for caller in [&agent, &direct] {
        for approvals in malformed {
            let mut request_headers = vec![("authorization", caller.as_str())];
            request_headers.extend_from_slice(approvals);
            // Even on the request the token was approved for, and on a harmless read.
            for (method, target, body) in [
                (Method::POST, PAYOUT, PAYOUT_BODY),
                (Method::GET, "/act/orders:read", ""),
            ] {
                let (status, response) = gateway
                    .send_body(method, target, &request_headers, body)
                    .await;
                assert_eq!(status, StatusCode::BAD_REQUEST);
                assert_eq!(response, "invalid_request");
                let event = gateway.audit.last();
                assert_eq!(event.event_type, "gateway.act_guard");
                assert_eq!(event.outcome, AuditOutcome::Deny);
                assert_eq!(
                    event.metadata["reason"],
                    ActDenied::MalformedApproval.to_string()
                );
            }
        }
    }
    assert_eq!(gateway.hits(), 0);

    // None of that spent the approval.
    let (status, _) = gateway
        .send_body(
            Method::POST,
            PAYOUT,
            &[("authorization", &agent), (HITL_HEADER, HITL_TOKEN)],
            PAYOUT_BODY,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_no_plaintext(&gateway.observable(), &[HITL_TOKEN]);
}

// Blocker 5: a body too large to digest cannot be covered by an approval.
#[tokio::test]
async fn an_approval_cannot_cover_a_body_the_guard_cannot_digest() {
    let gateway = Gateway::new(client(None));
    let agent = bearer(&gateway.agent_jwt());
    let huge = "x".repeat(1024 * 1024 + 1);
    let (status, _) = gateway
        .send_body(
            Method::POST,
            PAYOUT,
            &[("authorization", &agent), (HITL_HEADER, HITL_TOKEN)],
            &huge,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(gateway.hits(), 0);
}

fn agent_principal() -> Principal {
    Principal {
        sub: SUB,
        act: Some(agent_chain()),
        realm: realm("ecosystem"),
        tenant_id: Some(TenantId(TENANT)),
        aud: Audience::new(AUDIENCE).unwrap(),
        scopes: BTreeSet::new(),
        auth_method: AuthMethod::OidcJwt,
        imp_ro: false,
    }
}

#[tokio::test]
async fn only_an_ai_agent_may_redeem_an_approval() {
    let audit = Arc::new(MemoryAudit::default());
    let digest = payout_digest(None);
    let payout = GuardedRequest {
        method: &Method::POST,
        path: PAYOUT,
        approval: PresentedApproval::Token {
            token: HITL_TOKEN,
            request_sha256: &digest,
        },
    };
    let admin = Actor {
        sub: Uuid::from_u128(0xad),
        kind: ActorKind::AdminImpersonation,
    };
    let service = Actor {
        sub: ACTOR,
        kind: ActorKind::Service,
    };
    let with_chain = |actors: Vec<Actor>, imp_ro: bool| Principal {
        act: Some(ActorChain::new(actors).unwrap()),
        imp_ro,
        ..agent_principal()
    };

    // No verifier configured: nothing lifts the block.
    let bare = ActGuard::new(Arc::new(resolve_action), audit.clone()).with_clock(fixed_clock());
    assert_eq!(
        bare.authorize(&agent_principal(), &payout).await,
        Err(ActDenied::ActorPresent)
    );
    assert_eq!(audit.last().outcome, AuditOutcome::Deny);

    // A verifier that would accept anything is still never asked for these callers.
    let agent = agent_chain().current();
    for (principal, expected) in [
        (with_chain(vec![service], false), ActDenied::ActorPresent),
        (
            with_chain(vec![agent, admin], false),
            ActDenied::ActorPresent,
        ),
        (
            with_chain(vec![agent], true),
            ActDenied::ReadOnlyImpersonation,
        ),
        (
            with_chain(vec![admin], true),
            ActDenied::ReadOnlyImpersonation,
        ),
    ] {
        let verifier = Arc::new(Approvals(Mutex::new(vec![ApprovedRequest {
            token: HITL_TOKEN,
            realm_id: principal.realm.clone(),
            tenant_id: principal.tenant_id,
            sub: principal.sub,
            actor_chain: principal.act.clone().unwrap(),
            action: Permission::new("payout:execute").unwrap(),
            resource_id: "po-42",
            request_sha256: digest,
            consumed: false,
        }])));
        let guard = ActGuard::new(Arc::new(resolve_action), audit.clone())
            .with_hitl_verifier(verifier.clone())
            .with_clock(fixed_clock());
        assert_eq!(guard.authorize(&principal, &payout).await, Err(expected));
        assert!(!verifier.0.lock().unwrap()[0].consumed);
    }
}

#[tokio::test]
async fn the_guard_refuses_to_run_unauthenticated() {
    let audit = Arc::new(MemoryAudit::default());
    let guard = Arc::new(ActGuard::new(Arc::new(resolve_action), audit));
    let router = Router::new()
        .route("/{*path}", any(|| async { "reached" }))
        .layer(middleware::from_fn_with_state(
            guard,
            sso_gateway::guard_act,
        ));
    let response = router
        .oneshot(request(
            Method::GET,
            "/act/orders:read",
            &[(HITL_HEADER, HITL_TOKEN)],
            "",
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// Blocker 1 (re-audit): nothing that holds an approval token prints it.
#[test]
fn approval_tokens_never_reach_debug_output() {
    let digest = payout_digest(None);
    let approval = PresentedApproval::Token {
        token: HITL_TOKEN,
        request_sha256: &digest,
    };
    let request = GuardedRequest {
        method: &Method::POST,
        path: PAYOUT,
        approval,
    };
    let principal = agent_principal();
    let action = Permission::new("payout:execute").unwrap();
    let context = HitlApprovalContext {
        realm_id: &principal.realm,
        tenant_id: principal.tenant_id,
        sub: principal.sub,
        actor_chain: principal.act.as_ref().unwrap(),
        action: &action,
        resource_id: "po-42",
        request_sha256: &digest,
        now: NOW,
    };
    let spent = HitlApproval {
        request_id: HITL_REQUEST,
    };
    let printed = format!(
        "{approval:?} {approval:#?} {request:?} {request:#?} {context:?} {context:#?} {spent:?}"
    );
    assert_no_plaintext(&printed, &[HITL_TOKEN]);
    assert!(printed.contains("Token([REDACTED])"), "{printed}");
    assert!(printed.contains("po-42") && printed.contains(&HITL_REQUEST.to_string()));
    for other in [
        PresentedApproval::Absent,
        PresentedApproval::Malformed,
        PresentedApproval::Unbindable,
    ] {
        assert!(!format!("{other:?}").contains("REDACTED"));
    }
}

// Blocker 2 (re-audit): every field of the digest is bound, and none can run into the next.
#[test]
fn request_digest_separates_and_normalises_its_fields() {
    let digest = |path, query, content_type, body: &str| {
        request_sha256(&DigestedRequest {
            method: &Method::POST,
            path,
            query,
            content_type,
            body: body.as_bytes(),
        })
    };
    let json = Some("application/json");
    let base = digest("/a", Some("b=1"), json, "c");

    let different = [
        digest("/a?b=1", None, json, "c"),
        digest("/a", Some("b=1c"), json, ""),
        digest("/a", None, json, "b=1c"),
        digest("/ab=1", None, json, "c"),
        digest("/a", Some("b=2"), json, "c"),
        digest("/a", Some("b=1&x=1"), json, "c"),
        digest("/a", Some("b=1"), None, "c"),
        digest("/a", Some("b=1"), Some(""), "c"),
        digest("/a", Some("b=1"), Some("text/plain"), "c"),
        digest(
            "/a",
            Some("b=1"),
            Some("application/x-www-form-urlencoded"),
            "c",
        ),
        digest(
            "/a",
            Some("b=1"),
            Some("application/json; charset=utf-16"),
            "c",
        ),
        digest("/a", Some("b=1"), json, "C"),
        request_sha256(&DigestedRequest {
            method: &Method::PUT,
            path: "/a",
            query: Some("b=1"),
            content_type: json,
            body: b"c",
        }),
    ];
    for (n, other) in different.iter().enumerate() {
        assert_ne!(*other, base, "case {n}");
    }
    assert_ne!(
        digest("/a", None, None, "c"),
        digest("/a", None, Some(""), "c")
    );

    // Spelling of the media type and optional whitespace do not matter; parameters do.
    for same in [
        "Application/JSON",
        " application/json ",
        "application/json\t",
    ] {
        assert_eq!(digest("/a", Some("b=1"), Some(same), "c"), base, "{same:?}");
    }
    assert_eq!(
        digest("/a", None, Some("Multipart/Form-Data ; boundary=AbC"), "c"),
        digest("/a", None, Some("multipart/form-data;boundary=AbC"), "c")
    );
    assert_ne!(
        digest("/a", None, Some("multipart/form-data;boundary=AbC"), "c"),
        digest("/a", None, Some("multipart/form-data;boundary=abc"), "c")
    );
    // An absent query and an empty one are the same request.
    assert_eq!(
        digest("/a", None, json, "c"),
        digest("/a", Some(""), json, "c")
    );
}

#[test]
fn request_digest_preserves_semicolons_and_whitespace_in_quoted_parameters() {
    let digest = |value| payout_digest(Some(value));
    for (approved, changed) in [
        (r#"text/plain;note="a; b""#, r#"text/plain;note="a;b""#),
        (r#"text/plain;note="a ;b""#, r#"text/plain;note="a;b""#),
        (
            r#"text/plain;note="a\"; b";x=1"#,
            r#"text/plain;note="a\";b";x=1"#,
        ),
        ("text/plain;note=\"a;\tb\"", "text/plain;note=\"a; b\""),
    ] {
        assert_ne!(digest(approved), digest(changed));
    }
}

// Blocker 2 (re-audit): headers that change what the approved bytes mean.
#[tokio::test]
async fn an_approval_is_bound_to_how_the_body_is_interpreted() {
    let gateway = Gateway::new(client(None));
    let agent = bearer(&gateway.agent_jwt());
    let base = [
        ("authorization", agent.as_str()),
        (HITL_HEADER, HITL_JSON_TOKEN),
    ];
    let post = async |extra: RequestHeaders<'_>| {
        let request_headers = [&base[..], extra].concat();
        let (status, _) = gateway
            .send_body(Method::POST, PAYOUT, &request_headers, PAYOUT_BODY)
            .await;
        (status, gateway.audit.last())
    };

    // A different or missing Content-Type is a different request: no match, 403.
    for content_type in [
        &[][..],
        &[("content-type", "application/x-www-form-urlencoded")],
        &[("content-type", "text/plain")],
        &[("content-type", "application/json; charset=utf-16")],
    ] {
        let (status, event) = post(content_type).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{content_type:?}");
        assert_eq!(event.outcome, AuditOutcome::Deny);
    }

    // Anything that re-encodes the body or swaps the method is refused outright.
    let json = ("content-type", "application/json");
    for injected in [
        [json, ("content-encoding", "gzip")],
        [json, ("content-encoding", "identity")],
        [json, ("transfer-encoding", "chunked")],
        [json, ("x-http-method-override", "DELETE")],
        [json, ("x-http-method", "PUT")],
        [json, ("x-method-override", "PATCH")],
        [json, ("content-type", "application/json")],
        [json, ("content-type", "application/x-www-form-urlencoded")],
    ] {
        let (status, event) = post(&injected).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{injected:?}");
        assert_eq!(event.event_type, "gateway.act_guard");
        assert_eq!(
            event.metadata["reason"],
            ActDenied::UnbindableRequest.to_string()
        );
    }
    assert_eq!(gateway.hits(), 0);

    // None of that spent the approval; the request as approved passes, however the media
    // type is spelled.
    let (status, event) = post(&[("content-type", "Application/JSON")]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(event.outcome, AuditOutcome::Allow);
    assert_eq!(gateway.hits(), 1);
    assert_no_plaintext(&gateway.observable(), &[HITL_JSON_TOKEN]);
}

// Blocker 2 (re-audit): the guard decides on the method sent, so nobody it guards may ask the
// upstream to use another.
#[tokio::test]
async fn method_overrides_are_refused_for_delegated_callers() {
    let gateway = Gateway::new(client(None));
    let direct = bearer(&gateway.jwt(&json!({})));
    for token in [
        bearer(&gateway.agent_jwt()),
        bearer(&gateway.impersonation_jwt()),
    ] {
        for header in [
            "x-http-method-override",
            "x-http-method",
            "x-method-override",
        ] {
            let (status, _) = gateway
                .send(
                    Method::GET,
                    "/act/orders:read",
                    &[("authorization", &token), (header, "DELETE")],
                )
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{header}");
        }
    }
    assert_eq!(gateway.hits(), 0);

    // A caller acting for themselves is not this guard's concern, unless an approval is sent.
    let override_header = ("x-http-method-override", "DELETE");
    let (status, _) = gateway
        .send(
            Method::GET,
            "/act/orders:read",
            &[("authorization", &direct), override_header],
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = gateway
        .send(
            Method::GET,
            "/act/orders:read",
            &[
                ("authorization", &direct),
                override_header,
                (HITL_HEADER, HITL_TOKEN),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
