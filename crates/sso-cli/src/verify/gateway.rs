//! `REQ-07`: one principal for JWTs and legacy API keys, the sunset, and the outbound broker.
//! Also the gateway in front of an API, as `REQ-04` and `REQ-09` use it to show that a
//! delegated caller is stopped before a sensitive action.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, Response, StatusCode};
use axum::routing::any;
use axum::{Extension, Router};
use sso_crypto::SigningAlgorithm;
use sso_crypto::hash::TokenHash;
use sso_domain::{
    Audience, AuditEvent, AuthMethod, Client, ClientId, ClientTier, CrossRegionAccess,
    LegacyApiKey, Permission, Principal, RealmId, RegionPolicy, Scope, TenantId,
};
use sso_gateway::{
    ActGuard, AuditSink, AuditSinkError, AuthNormalizer, BoxFuture, JwksCache, LegacyKeyStore,
    LegacyKeyStoreError, OutboundAuthScheme, OutboundBroker, OutboundClientPolicy, OutboundError,
    OutboundKeyRef, OutboundOrigin, OutboundProviderPolicy, OutboundRequest, OutboundSecretStore,
    OutboundTransport, OutboundTransportError, RequestBoundary, RouteAction, SecretStoreError,
    StoredLegacyKey, protect,
};
use sso_storage::{begin_realm_tx, begin_tenant_tx};
use time::OffsetDateTime;
use tower::ServiceExt as _;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::doubles::{Double, Witness};
use super::fixture::{ADMIN, App, BASE_URL, ECOSYSTEM, Fixture, text};
use super::{Failed, Probe, Step};

/// Collects what the gateway reports, as the `audit_events` table would.
pub(super) struct MemoryAudit(Mutex<Vec<AuditEvent>>, Witness);

impl MemoryAudit {
    fn new(fx: &Fixture) -> Self {
        Self(Mutex::default(), fx.doubles.witness(Double::AuditSink))
    }

    fn printed(&self) -> String {
        let events = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        format!("{events:?}")
    }
}

impl AuditSink for MemoryAudit {
    fn record(&self, event: AuditEvent) -> BoxFuture<'_, Result<(), AuditSinkError>> {
        self.1.used();
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(event);
        Box::pin(async { Ok(()) })
    }
}

/// `legacy_api_keys`, read as the request-handling role inside the boundary's transaction,
/// so row-level security already hides every other realm's and tenant's keys.
struct PgLegacyKeys(sqlx::PgPool, Witness);

type LegacyRow = (
    Uuid,
    String,
    String,
    Option<Uuid>,
    Option<Uuid>,
    Option<Uuid>,
    Vec<u8>,
    Vec<String>,
    OffsetDateTime,
    Option<OffsetDateTime>,
);

impl PgLegacyKeys {
    async fn find(
        &self,
        boundary: &RequestBoundary,
        key_hash: &TokenHash,
    ) -> Option<Option<StoredLegacyKey>> {
        let realm = boundary.realm_id.as_str();
        let mut tx = match boundary.tenant_id {
            Some(TenantId(tenant)) => begin_tenant_tx(&self.0, realm, tenant).await,
            None => begin_realm_tx(&self.0, realm).await,
        }
        .ok()?;
        let row: Option<LegacyRow> = sqlx::query_as(
            "SELECT key_id, realm_id, client_id, tenant_id, mapped_sub, mapped_nhi_id, \
                    key_hash, scopes, sunset_at, revoked_at \
             FROM legacy_api_keys WHERE key_hash = $1",
        )
        .bind(key_hash.as_bytes().as_slice())
        .fetch_optional(&mut *tx)
        .await
        .ok()?;
        let Some((key_id, realm_id, client_id, tenant, sub, nhi, hash, scopes, sunset, revoked)) =
            row
        else {
            return Some(None);
        };
        Some(Some(StoredLegacyKey {
            realm_id: RealmId::new(realm_id).ok()?,
            key: LegacyApiKey {
                key_id,
                client_id: ClientId::new(client_id).ok()?,
                tenant_id: tenant.map(TenantId),
                mapped_sub: sub,
                mapped_nhi_id: nhi,
                scopes: scopes
                    .iter()
                    .map(|scope| Scope::new(scope.as_str()))
                    .collect::<Result<_, _>>()
                    .ok()?,
                sunset_at: sunset,
                revoked_at: revoked,
            },
            key_hash: TokenHash::from_stored(&hash).ok()?,
        }))
    }
}

impl LegacyKeyStore for PgLegacyKeys {
    fn find_by_hash<'a>(
        &'a self,
        boundary: &'a RequestBoundary,
        key_hash: &'a TokenHash,
    ) -> BoxFuture<'a, Result<Option<StoredLegacyKey>, LegacyKeyStoreError>> {
        self.1.used();
        Box::pin(async move {
            self.find(boundary, key_hash)
                .await
                .ok_or(LegacyKeyStoreError)
        })
    }
}

/// The route table of the protected API: `/act/<action>`.
fn resolve_action(_method: &Method, path: &str) -> Option<RouteAction> {
    let action = path.strip_prefix("/act/")?;
    Some(RouteAction {
        action: Permission::new(action).ok()?,
        resource_id: String::new(),
    })
}

fn scopes(values: &[&str]) -> Result<BTreeSet<Scope>, Failed> {
    values
        .iter()
        .map(|scope| Scope::new(*scope))
        .collect::<Result<_, _>>()
        .step("a scope is valid")
}

/// The domain record of a client registered with [`Fixture::client`].
pub(super) fn domain_client(
    app: &App,
    allowed_scopes: &[&str],
    legacy_sunset_at: Option<OffsetDateTime>,
) -> Result<Client, Failed> {
    const CHECK: &str = "a client record is valid";
    Ok(Client {
        client_id: ClientId::new(app.id.as_str()).step(CHECK)?,
        realm_id: RealmId::new(ECOSYSTEM).step(CHECK)?,
        tier: ClientTier::FirstParty,
        audience: Audience::new(app.audience.as_str()).step(CHECK)?,
        redirect_uris: vec![],
        allowed_scopes: scopes(allowed_scopes)?,
        region_policy: RegionPolicy {
            supported_regions: BTreeSet::new(),
            allowed_countries: BTreeSet::new(),
            cross_region_access: CrossRegionAccess::Deny,
        },
        allowed_exchange_auds: BTreeSet::new(),
        pairwise_sector: None,
        authoritative_actions: BTreeSet::new(),
        legacy_sunset_at,
    })
}

/// The gateway in front of one client's API, verifying tokens with the realm's published
/// keys.
pub(super) struct Gate {
    router: Router,
    audit: Arc<MemoryAudit>,
    upstream_hits: Arc<AtomicUsize>,
    /// The principal the upstream saw last.
    seen: Arc<Mutex<Option<Principal>>>,
}

impl Gate {
    pub(super) fn new(fx: &Fixture, client: Client, tenant: Option<Uuid>) -> Result<Self, Failed> {
        const CHECK: &str = "the gateway is configured";
        let audit = Arc::new(MemoryAudit::new(fx));
        let jwks = Arc::new(JwksCache::new(
            SigningAlgorithm::EdDsa,
            fx.published_keys(ECOSYSTEM),
        ));
        let issuer = format!("{BASE_URL}/realms/{ECOSYSTEM}");
        let keys = Arc::new(PgLegacyKeys(
            fx.app.clone(),
            fx.doubles.witness(Double::LegacyKeyStore),
        ));
        let normalizer = AuthNormalizer::new(client, &issuer, jwks, keys, audit.clone())
            .step(CHECK)?
            .with_impersonator_realm(RealmId::new(ADMIN).step(CHECK)?);
        let resolver = fx.doubles.stand_in(Double::ActionResolver, resolve_action);
        let guard = ActGuard::new(Arc::new(resolver), audit.clone());
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(None));
        let (hits, last) = (upstream_hits.clone(), seen.clone());
        let upstream = move |Extension(principal): Extension<Principal>, headers: HeaderMap| {
            hits.fetch_add(1, Ordering::SeqCst);
            *last.lock().unwrap_or_else(PoisonError::into_inner) = Some(principal);
            // Tells the caller whether a credential header reached the API.
            let leaked = ["authorization", "x-legacy-api-key", "x-hitl-approval"]
                .iter()
                .any(|name| headers.contains_key(*name));
            std::future::ready(if leaked { "leaked" } else { "clean" })
        };
        let upstream = fx.doubles.stand_in(Double::Upstream, upstream);
        let router = protect(
            Router::new().route("/{*path}", any(upstream)),
            Arc::new(normalizer),
            Arc::new(guard),
        );
        // The trusted routing layer in front of the gateway.
        let router = fx.doubles.behind_host(
            Double::RequestBoundary,
            router,
            RequestBoundary {
                realm_id: RealmId::new(ECOSYSTEM).step(CHECK)?,
                tenant_id: tenant.map(TenantId),
            },
        );
        Ok(Self {
            router,
            audit,
            upstream_hits,
            seen,
        })
    }

    /// Sends a request with one credential header: the status and the body.
    pub(super) async fn call(
        &self,
        method: Method,
        path: &str,
        credential: (&str, &str),
    ) -> Result<(StatusCode, String), Failed> {
        const CHECK: &str = "the gateway answers";
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(credential.0, credential.1)
            .body(Body::empty())
            .step(CHECK)?;
        let response = self.router.clone().oneshot(request).await.step(CHECK)?;
        let status = response.status();
        let body = to_bytes(response.into_body(), 64 * 1024)
            .await
            .step(CHECK)?;
        Ok((status, String::from_utf8_lossy(&body).into_owned()))
    }

    /// As [`Self::call`] with `Authorization: Bearer <token>`.
    pub(super) async fn bearer(
        &self,
        method: Method,
        path: &str,
        token: &str,
    ) -> Result<(StatusCode, String), Failed> {
        self.call(method, path, ("authorization", &format!("Bearer {token}")))
            .await
    }

    pub(super) fn hits(&self) -> usize {
        self.upstream_hits.load(Ordering::SeqCst)
    }

    fn last_principal(&self) -> Option<Principal> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Whether any audit event the gateway wrote contains `secret`.
    pub(super) fn audit_mentions(&self, secret: &str) -> bool {
        self.audit.printed().contains(secret)
    }
}

/// The secret manager: one provider key under one reference.
struct OneSecret {
    recorded: Witness,
    reference: OutboundKeyRef,
    key: &'static str,
    fetched: AtomicUsize,
}

impl OutboundSecretStore for OneSecret {
    fn fetch<'a>(
        &'a self,
        key_ref: &'a OutboundKeyRef,
    ) -> BoxFuture<'a, Result<Zeroizing<String>, SecretStoreError>> {
        self.recorded.used();
        self.fetched.fetch_add(1, Ordering::SeqCst);
        let found = if *key_ref == self.reference {
            Ok(Zeroizing::new(self.key.to_owned()))
        } else {
            Err(SecretStoreError::NotFound)
        };
        Box::pin(async move { found })
    }
}

/// The provider: remembers what it was sent, and answers with `reply`.
struct Provider {
    recorded: Witness,
    received: Mutex<Vec<(String, Option<String>)>>,
    reply: &'static str,
}

impl OutboundTransport for Provider {
    fn send(
        &self,
        request: Request<Vec<u8>>,
    ) -> BoxFuture<'_, Result<Response<Vec<u8>>, OutboundTransportError>> {
        self.recorded.used();
        let key = request
            .headers()
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        self.received
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((request.uri().to_string(), key));
        let response = Response::builder()
            .status(StatusCode::OK)
            .body(self.reply.as_bytes().to_vec())
            .map_err(|_| OutboundTransportError);
        Box::pin(async move { response })
    }
}

fn outbound(provider: &str, path: &str) -> OutboundRequest {
    OutboundRequest {
        provider: provider.to_owned(),
        method: Method::GET,
        path_and_query: path.to_owned(),
        headers: HeaderMap::new(),
        body: Vec::new(),
    }
}

async fn insert_key(
    fx: &Fixture,
    app: &App,
    sub: Uuid,
    plaintext: &str,
    sunset: &str,
) -> Result<(), Failed> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO legacy_api_keys \
             (key_id, realm_id, client_id, mapped_sub, key_hash, scopes, sunset_at) \
         VALUES ($1, $2, $3, $4, $5, '{{orders:read,admin:all}}', {sunset})"
    )))
    .bind(Uuid::now_v7())
    .bind(ECOSYSTEM)
    .bind(&app.id)
    .bind(sub)
    .bind(TokenHash::of(plaintext.as_bytes()).as_bytes().as_slice())
    .execute(&fx.owner)
    .await
    .step("a legacy API key is registered")?;
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "one requirement, checked step by step"
)]
pub(super) async fn req_07(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    const LEGACY: &str = "x-legacy-api-key";
    const CHECK: &str = "the outbound broker is configured";
    const PROVIDER_KEY: &str = "pk-live-9f2c1d7ab46e";
    let app = fx
        .client(ECOSYSTEM, &["openid", "orders:read"], &[])
        .await?;
    let sub = fx.subject(ECOSYSTEM).await?;
    let now = OffsetDateTime::now_utc();
    let live_key = format!("lk-live-{}", Uuid::new_v4().simple());
    let sunset_key = format!("lk-sunset-{}", Uuid::new_v4().simple());
    let revoked_key = format!("lk-revoked-{}", Uuid::new_v4().simple());
    insert_key(fx, &app, sub, &live_key, "now() + interval '30 days'").await?;
    insert_key(fx, &app, sub, &sunset_key, "now() - interval '1 second'").await?;
    insert_key(fx, &app, sub, &revoked_key, "now() + interval '30 days'").await?;
    sqlx::query("UPDATE legacy_api_keys SET revoked_at = now() WHERE key_hash = $1")
        .bind(TokenHash::of(revoked_key.as_bytes()).as_bytes().as_slice())
        .execute(&fx.owner)
        .await
        .step("a legacy API key is revoked")?;

    let client = domain_client(
        &app,
        &["openid", "orders:read"],
        Some(now + time::Duration::days(30)),
    )?;
    let gate = Gate::new(fx, client.clone(), None)?;

    // The two credentials of one user come out as the same principal.
    let tokens = fx
        .sign_in(ECOSYSTEM, &app, sub, "openid orders:read")
        .await?;
    let jwt = text(&tokens, "access_token")?;
    let (status, body) = gate.bearer(Method::GET, "/act/orders:read", jwt).await?;
    let by_jwt = gate.last_principal().step("the upstream saw a principal")?;
    probe.ensure(
        status == StatusCode::OK && by_jwt.auth_method == AuthMethod::OidcJwt,
        "an OIDC access token is accepted and normalised to a principal",
    )?;
    probe.ensure(
        body == "clean",
        "no credential header reaches the protected API",
    )?;
    let (status, _) = gate
        .call(Method::GET, "/act/orders:read", (LEGACY, &live_key))
        .await?;
    let by_key = gate.last_principal().step("the upstream saw a principal")?;
    probe.ensure(
        status == StatusCode::OK && by_key.auth_method == AuthMethod::LegacyApiKey,
        "a legacy API key is accepted and normalised to a principal",
    )?;
    probe.ensure(
        (by_key.sub, &by_key.realm, &by_key.aud) == (by_jwt.sub, &by_jwt.realm, &by_jwt.aud)
            && by_key.sub == sub
            && by_key.act.is_none()
            && !by_key.imp_ro,
        "the JWT and the legacy API key of one user are the same principal",
    )?;
    probe.ensure(
        by_key.scopes == scopes(&["orders:read"])?,
        "a legacy API key never carries a scope its client may not be granted",
    )?;

    // Sunset, revoked and unknown keys: 401, and the API is not reached.
    let before = gate.hits();
    let mut all_unauthorized = true;
    for key in [sunset_key.as_str(), revoked_key.as_str(), "lk-never-issued"] {
        let (status, _) = gate
            .call(Method::GET, "/act/orders:read", (LEGACY, key))
            .await?;
        all_unauthorized &= status == StatusCode::UNAUTHORIZED;
    }
    probe.ensure(
        all_unauthorized && gate.hits() == before,
        "a legacy API key past its sunset_at, revoked or unknown gets 401",
    )?;
    // The client's own window closing ends every key at once.
    let closed = Gate::new(
        fx,
        Client {
            legacy_sunset_at: Some(now - time::Duration::seconds(1)),
            ..client.clone()
        },
        None,
    )?;
    let (status, _) = closed
        .call(Method::GET, "/act/orders:read", (LEGACY, &live_key))
        .await?;
    probe.ensure(
        status == StatusCode::UNAUTHORIZED && closed.hits() == 0,
        "after the client's legacy sunset no legacy API key is accepted",
    )?;
    probe.ensure(
        ![&live_key, &sunset_key, &revoked_key]
            .iter()
            .any(|key| gate.audit_mentions(key) || closed.audit_mentions(key))
            && !gate.audit_mentions(jwt),
        "no API key or token appears in the audit events",
    )?;

    // Outbound: the app names a provider, the broker attaches the key.
    let reference = OutboundKeyRef::new("secret://cell-kr/provider-shipping-api").step(CHECK)?;
    let policy = |host: &str| -> Result<OutboundProviderPolicy, Failed> {
        Ok(OutboundProviderPolicy {
            secret_ref: reference.clone(),
            origin: OutboundOrigin::new(host).step(CHECK)?,
            auth: OutboundAuthScheme::Bearer,
        })
    };
    let other_ref = OutboundKeyRef::new("secret://cell-kr/provider-payments-api").step(CHECK)?;
    let providers = BTreeMap::from([
        (
            "shipping".to_owned(),
            policy("https://api.shipping.example")?,
        ),
        (
            "payments".to_owned(),
            OutboundProviderPolicy {
                secret_ref: other_ref,
                ..policy("https://api.payments.example")?
            },
        ),
    ]);
    let clients = BTreeMap::from([(
        (by_jwt.realm.clone(), by_jwt.aud.clone()),
        OutboundClientPolicy {
            client_id: client.client_id.clone(),
            allowed_outbound_refs: BTreeSet::from([reference.clone()]),
        },
    )]);
    let broker = |reply: &'static str| {
        let secrets = Arc::new(OneSecret {
            recorded: fx.doubles.witness(Double::OutboundSecretStore),
            reference: reference.clone(),
            key: PROVIDER_KEY,
            fetched: AtomicUsize::new(0),
        });
        let provider = Arc::new(Provider {
            recorded: fx.doubles.witness(Double::OutboundTransport),
            received: Mutex::default(),
            reply,
        });
        let audit = Arc::new(MemoryAudit::new(fx));
        let broker = OutboundBroker::new(
            providers.clone(),
            clients.clone(),
            secrets.clone(),
            provider.clone(),
            audit.clone(),
        );
        (broker, secrets, provider, audit)
    };

    let (ok_broker, secrets, provider, audit) = broker(r#"{"shipments":[]}"#);
    let answer = ok_broker
        .send(&by_jwt, outbound("shipping", "/v1/shipments?limit=10"))
        .await;
    let received = provider
        .received
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    probe.ensure(
        answer
            .as_ref()
            .is_ok_and(|response| response.status == StatusCode::OK)
            && received.len() == 1
            && received[0].0 == "https://api.shipping.example/v1/shipments?limit=10"
            && received[0].1.as_deref() == Some(&format!("Bearer {PROVIDER_KEY}")[..]),
        "the broker sends to the allow-listed provider with the key attached inside",
    )?;
    probe.ensure(
        !format!("{answer:?}").contains(PROVIDER_KEY) && !audit.printed().contains(PROVIDER_KEY),
        "the outbound key reaches neither the calling app nor the audit events",
    )?;

    // Off the allow-list: another provider's key, an unknown provider, another host.
    let fetched_before = secrets.fetched.load(Ordering::SeqCst);
    let mut refused = matches!(
        ok_broker
            .send(&by_jwt, outbound("payments", "/v1/charges"))
            .await,
        Err(OutboundError::RefNotAllowed)
    );
    refused &= matches!(
        ok_broker.send(&by_jwt, outbound("unregistered", "/")).await,
        Err(OutboundError::ProviderNotRegistered)
    );
    for target in [
        "//evil.example/steal",
        "https://evil.example/steal",
        "/../admin",
    ] {
        refused &= matches!(
            ok_broker.send(&by_jwt, outbound("shipping", target)).await,
            Err(OutboundError::InvalidRequest)
        );
    }
    // Not what the gateway made of a credential: written out here.
    let stranger = fx.doubles.stand_in(
        Double::Principal,
        Principal {
            aud: Audience::new("api:not-registered").step(CHECK)?,
            ..by_jwt.clone()
        },
    );
    refused &= matches!(
        ok_broker
            .send(&stranger, outbound("shipping", "/v1/shipments"))
            .await,
        Err(OutboundError::ClientNotRegistered)
    );
    probe.ensure(
        refused
            && secrets.fetched.load(Ordering::SeqCst) == fetched_before
            && provider
                .received
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len()
                == 1,
        "anything off the server-side allow-list is refused before a key is fetched",
    )?;

    // A provider that echoes the key back does not get it through to the app.
    let (echo_broker, ..) = broker(r#"{"debug":"auth was Bearer pk-live-9f2c1d7ab46e"}"#);
    let echoed = echo_broker
        .send(&by_jwt, outbound("shipping", "/v1/shipments"))
        .await;
    probe.ensure(
        matches!(echoed, Err(OutboundError::ResponseExposedSecret)),
        "a provider response that repeats the outbound key is withheld",
    )
}
