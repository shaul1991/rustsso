use crate::host::{Answer, ECO, Host, Server, field, realm};
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request};
use axum::routing::any;
use axum::{Extension, Router};
use serde_json::json;
use sso_crypto::{KeyState, SigningAlgorithm, SigningKey};
use sso_domain::{
    Audience, AuditEvent, AuditOutcome, Client, ClientId, ClientTier, CrossRegionAccess,
    Permission, Principal, RegionPolicy, Scope,
};
use sso_gateway::{
    ActGuard, AuditSink, AuditSinkError, AuthNormalizer, BoxFuture, JwksCache, RequestBoundary,
    RouteAction, protect,
};
use sso_oidc::{ErrorCode, ImpersonationIntent, IncidentRef};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt as _;
use uuid::Uuid;

#[derive(Default)]
pub struct Audit(pub Mutex<Vec<AuditEvent>>);
impl AuditSink for Audit {
    fn record(&self, event: AuditEvent) -> BoxFuture<'_, Result<(), AuditSinkError>> {
        self.0.lock().unwrap().push(event);
        Box::pin(std::future::ready(Ok(())))
    }
}

pub struct Api {
    pub audit: Arc<Audit>,
    router: Router,
}

impl Api {
    pub fn new(h: &Host, name: &str, aud: &str) -> Self {
        let audit = Arc::new(Audit::default());
        let client = Client {
            client_id: ClientId::new(aud.strip_prefix("api:").unwrap()).unwrap(),
            realm_id: realm(name),
            tier: ClientTier::FirstParty,
            audience: Audience::new(aud).unwrap(),
            redirect_uris: vec![],
            allowed_scopes: [Scope::new("orders:read").unwrap()].into(),
            region_policy: RegionPolicy {
                supported_regions: BTreeSet::new(),
                allowed_countries: BTreeSet::new(),
                cross_region_access: CrossRegionAccess::Deny,
            },
            allowed_exchange_auds: BTreeSet::new(),
            pairwise_sector: None,
            authoritative_actions: BTreeSet::new(),
            legacy_sunset_at: Some(OffsetDateTime::now_utc() + Duration::days(7)),
        };
        let issuer = format!("{}/realms/{name}", h.origin);
        let jwks = Arc::new(JwksCache::new(
            SigningAlgorithm::EdDsa,
            vec![h.public(name)],
        ));
        let auth = AuthNormalizer::new(
            client,
            &issuer,
            jwks,
            Arc::new(super::legacy::Keys(h.db.app.clone())),
            audit.clone(),
        )
        .unwrap()
        .with_impersonator_realm(realm("admin"));
        let resolve = |_: &Method, path: &str| {
            Some(RouteAction {
                action: Permission::new(path.strip_prefix('/')?).ok()?,
                resource_id: "order/1".into(),
            })
        };
        let guard = ActGuard::new(Arc::new(resolve), audit.clone());
        let upstream = Router::new().route(
            "/{*path}",
            any(|Extension(_): Extension<Principal>| async { "accepted" }),
        );
        let router =
            protect(upstream, Arc::new(auth), Arc::new(guard)).layer(Extension(RequestBoundary {
                realm_id: realm(name),
                tenant_id: None,
            }));
        Self { audit, router }
    }

    pub async fn call(&self, action: &str, header: &str, value: &str) -> (u16, String) {
        let req = Request::builder()
            .method(if action.ends_with(":read") {
                "GET"
            } else {
                "POST"
            })
            .uri(format!("/{action}"))
            .header(header, value)
            .body(Body::empty())
            .unwrap();
        let response = self.router.clone().oneshot(req).await.unwrap();
        let (parts, body) = response.into_parts();
        let bytes = to_bytes(body, 1 << 16).await.unwrap();
        (
            parts.status.as_u16(),
            format!("{:?} {}", parts.headers, String::from_utf8_lossy(&bytes)),
        )
    }

    async fn bearer(&self, action: &str, token: &str) -> u16 {
        self.call(action, "authorization", &format!("Bearer {token}"))
            .await
            .0
    }
}

#[tokio::test]
async fn sec_01_ecosystem_cannot_enter_admin() {
    let (h, s) = Host::start().await;
    let tokens = s.login().await;
    let eco = Api::new(&h, ECO, &h.aud);
    let admin = Api::new(&h, "admin", &h.aud);
    let access = field(&tokens, "access_token");
    assert_eq!(eco.bearer("orders:read", access).await, 200);
    for value in [
        access,
        field(&tokens, "id_token"),
        field(&tokens, "refresh_token"),
    ] {
        assert_eq!(admin.bearer("orders:read", value).await, 401);
    }
}

#[tokio::test]
async fn sec_08_audience_and_rotation() {
    let (h, s) = Host::start().await;
    let before = s.login().await;
    let token = field(&before, "access_token");
    let b = Api::new(&h, ECO, &h.target);
    assert_eq!(b.bearer("orders:read", token).await, 401);
    let for_b = s.exchange(token, &h.target, "orders:read", None).await.ok();
    assert_eq!(
        b.bearer("orders:read", field(&for_b, "access_token")).await,
        200
    );
    let old = h.public(ECO);
    let ring = s.state.key_ring(ECO).unwrap();
    let next = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
    let kid = next.kid().to_owned();
    ring.write().unwrap().stage(next).unwrap();
    let status = |id: &str| ring.read().unwrap().status(id).unwrap();
    assert_eq!(status(&kid).state, KeyState::Staged);
    assert_eq!(s.introspect(token).await["active"], true);
    let published = async || {
        s.get("/realms/ecosystem/.well-known/jwks.json").await.ok()["keys"]
            .as_array()
            .unwrap()
            .clone()
    };
    assert_eq!(published().await.len(), 2);
    let now = OffsetDateTime::now_utc();
    ring.write()
        .unwrap()
        .activate(&kid, now, Duration::minutes(15))
        .unwrap();
    assert_eq!(status(&kid).state, KeyState::Active);
    let prior = status(old.kid());
    assert_eq!(prior.state, KeyState::Retiring);
    assert!(ring.write().unwrap().retire(old.kid(), now).is_err());
    let after = s.login().await;
    let fresh = field(&after, "access_token");
    for value in [token, fresh] {
        assert_eq!(s.introspect(value).await["active"], true);
        assert_eq!(
            s.state
                .verify_access_token(ECO, &h.aud, value, OffsetDateTime::now_utc())
                .unwrap()
                .sub,
            h.sub
        );
    }
    ring.write()
        .unwrap()
        .retire(old.kid(), prior.retire_after.unwrap())
        .unwrap();
    assert_eq!(status(old.kid()).state, KeyState::Retired);
    let keys = published().await;
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["kid"], kid);
    assert_eq!(s.introspect(token).await["active"], false);
    assert_eq!(s.introspect(fresh).await["active"], true);
    let newest = s.login().await;
    assert_eq!(
        s.introspect(field(&newest, "access_token")).await["active"],
        true
    );
}

async fn impersonate(h: &Host, s: &Server, reason: &str, ttl: i64) -> Answer {
    let incident = IncidentRef::parse("HELP-71").unwrap();
    let diff = ImpersonationIntent {
        operator_realm: "admin",
        operator_sub: h.operator,
        target_realm: ECO,
        target_sub: h.sub,
        client_id: &h.client,
        incident: &incident,
        ttl_secs: ttl,
        scope: None,
    }
    .diff_sha256();
    let approval = Uuid::now_v7();
    let colleague = h.db.subject("admin", "KR").await;
    sqlx::query(
        "INSERT INTO hitl_approval_requests
            (request_id, realm_id, action_kind, requested_by, target_summary, diff_sha256,
             status, approved_by_subs, created_at, expires_at)
         VALUES ($1, 'admin', 'impersonate', $2, '{}', $3, 'approved', $4,
                 now(), now() + interval '10 minutes')",
    )
    .bind(approval)
    .bind(h.operator.to_string())
    .bind(diff)
    .bind(vec![colleague])
    .execute(&h.db.owner)
    .await
    .unwrap();
    s.post(
        "/realms/admin/impersonation/start",
        &[
            ("client_id", &h.client),
            ("target_realm", ECO),
            ("target_sub", &h.sub.to_string()),
            ("ticket", "HELP-71"),
            ("reason", reason),
            ("ttl", &ttl.to_string()),
            ("approval_id", &approval.to_string()),
        ],
    )
    .await
}

#[tokio::test]
async fn sec_10_impersonation_denials_are_audited() {
    let (h, s) = Host::start().await;
    let grant = impersonate(&h, &s, "order inquiry", 900).await.ok();
    let api = Api::new(&h, ECO, &h.aud);
    let token = field(&grant, "access_token");
    assert_eq!(api.bearer("orders:read", token).await, 200);
    for action in [
        "payment:execute",
        "payout:execute",
        "passkey:replace",
        "role:grant",
    ] {
        assert_eq!(api.bearer(action, token).await, 403);
        let events = api.audit.0.lock().unwrap();
        let event = events.last().unwrap();
        assert_eq!(event.subject_sub, Some(h.sub));
        assert_eq!(event.actor_sub, Some(h.operator));
        assert_eq!(event.outcome, AuditOutcome::Deny);
        assert_eq!(event.metadata["action"], action.replace(':', "."));
    }
}

#[tokio::test]
async fn sec_11_timeboxed_nonrenewable_impersonation() {
    let (h, s) = Host::start().await;
    for (reason, ttl) in [("", 900), ("order inquiry", 901)] {
        impersonate(&h, &s, reason, ttl)
            .await
            .denied(400, "invalid_request");
    }
    let issued = impersonate(&h, &s, "order inquiry", 900).await.ok();
    assert!(issued.get("refresh_token").is_none());
    let token = field(&issued, "access_token");
    let now = OffsetDateTime::now_utc();
    let claims = s
        .state
        .verify_access_token_online(ECO, &h.aud, token, now)
        .await
        .unwrap();
    assert!(claims.imp_ro && claims.act.is_some() && claims.exp - claims.iat <= 900);
    let later = now + Duration::seconds(901);
    assert_eq!(
        s.state
            .verify_access_token_online(ECO, &h.aud, token, later)
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidToken
    );
    s.refresh(token).await.denied(400, "invalid_grant");
}

async fn register(h: &Host) {
    sqlx::query(
        "INSERT INTO nhi_principals
            (nhi_id, realm_id, kind, name, owner_sub, allowed_scopes,
             allowed_audiences, expires_at)
        VALUES ($1,'ecosystem','ai_agent',$2,$3,'{orders:read}',$4,now()+interval '1 day')",
    )
    .bind(h.machine.id)
    .bind(format!("agent-{}", h.machine.id))
    .bind(h.sub)
    .bind(vec![h.target.clone()])
    .execute(&h.db.owner)
    .await
    .unwrap();
}

async fn issue(h: &Host, s: &Server) -> Answer {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let jwt = h
        .machine
        .key
        .sign(
            &json!({"iss":h.machine.id,"sub":h.machine.id,"jti":Uuid::new_v4(),
        "iat":now,"exp":now+60,"aud":format!("{}/oauth2/token",h.issuer())}),
        )
        .unwrap();
    s.token(&[
        ("grant_type", "client_credentials"),
        ("audience", &h.target),
        ("client_assertion", &jwt),
        (
            "client_assertion_type",
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        ),
    ])
    .await
}

#[tokio::test]
async fn sec_19_expired_and_orphaned_identities() {
    for orphan in [false, true] {
        let (h, _primary) = Host::start().await;
        let s = h.with_host_services().await;
        register(&h).await;
        let issued = issue(&h, &s).await.ok();
        let token = field(&issued, "access_token");
        let online = || {
            s.state
                .verify_access_token_online(ECO, &h.target, token, OffsetDateTime::now_utc())
        };
        assert_eq!(online().await.unwrap().sub, h.machine.id);
        if orphan {
            sqlx::query("UPDATE subjects SET status='suspended' WHERE sub=$1")
                .bind(h.sub)
                .execute(&h.db.owner)
                .await
                .unwrap();
        } else {
            sqlx::query(
                "UPDATE nhi_principals SET created_at = now() - interval '2 days',
                     expires_at = now() - interval '1 day' WHERE nhi_id = $1",
            )
            .bind(h.machine.id)
            .execute(&h.db.owner)
            .await
            .unwrap();
        }
        issue(&h, &s).await.denied(401, "invalid_client");
        assert_eq!(online().await.unwrap_err().code, ErrorCode::InvalidToken);
        if orphan {
            let revoked: bool = sqlx::query_scalar(
                "SELECT revoked_at IS NOT NULL FROM nhi_principals WHERE nhi_id=$1",
            )
            .bind(h.machine.id)
            .fetch_one(&h.db.owner)
            .await
            .unwrap();
            sqlx::query("UPDATE subjects SET status='active' WHERE sub=$1")
                .bind(h.sub)
                .execute(&h.db.owner)
                .await
                .unwrap();
            let old_live = online().await.is_ok();
            let new_status = issue(&h, &s).await.status;
            assert!(
                revoked && !old_live && new_status == 401,
                "orphan revocation={revoked}, prior token live after owner reactivation={old_live}, new issue={new_status}"
            );
        }
    }
}

#[tokio::test]
async fn sec_20_agent_requires_scope_and_human_approval() {
    let (h, _primary) = Host::start().await;
    let s = h.with_host_services().await;
    register(&h).await;
    let machine = issue(&h, &s).await.ok();
    let user = s.login().await;
    let delegated = s
        .exchange(
            field(&user, "access_token"),
            &h.target,
            "orders:read",
            Some(field(&machine, "access_token")),
        )
        .await
        .ok();
    let token = field(&delegated, "access_token");
    let claims = s
        .state
        .verify_access_token_online(ECO, &h.target, token, OffsetDateTime::now_utc())
        .await
        .unwrap();
    assert_eq!(claims.act.unwrap().sub, h.machine.id);
    assert_eq!(claims.scope, "orders:read");
    let api = Api::new(&h, ECO, &h.target);
    assert_eq!(api.bearer("orders:read", token).await, 200);
    // Verify the same scope at a tenant PDP, independently of the gateway guard.
    super::storage::agent_scope(&h.db, h.sub, h.machine.id, &claims.scope).await;
    for action in [
        "orders:delete",
        "payment:execute",
        "payout:execute",
        "accounts:read",
    ] {
        assert_eq!(api.bearer(action, token).await, 403, "{action}");
    }
}
