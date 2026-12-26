use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::Request;
use serde_json::{Value, json};
use sso_crypto::{CryptoError, MasterKek, PiiBinding, PiiCiphertext, PiiKeyRecord};
use sso_domain::{Actor, ActorChain, ActorKind, Audience, AuthMethod, Principal, Scope, TenantId};
use sso_pdp::{
    CacheConfig, DecisionCache, DelegatedAdminService, InvalidationListener,
    PERMISSION_DELEGATION_GRANT, PERMISSION_DELEGATION_REVOKE, PdpCaller, PdpService, StepUp,
    SubjectDigestKey,
};
use sso_webauthn::{
    Caller, ErasureService, ReEnrollmentKey, RecoveryService, WebAuthnConfig, WebAuthnService,
};
use time::OffsetDateTime;
use tower::ServiceExt as _;
use uuid::Uuid;

use crate::host::{Db, ECO, realm, secret};

pub fn principal(sub: Uuid) -> Principal {
    Principal {
        sub,
        act: None,
        realm: realm(ECO),
        tenant_id: None,
        aud: Audience::new("api:commerce").unwrap(),
        scopes: [Scope::new("orders:read").unwrap()].into(),
        auth_method: AuthMethod::OidcJwt,
        imp_ro: false,
    }
}

async fn tenant(db: &Db) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO tenants(tenant_id,realm_id,kind,home_region,status)
        VALUES ($1,'ecosystem','seller_org','KR','active')",
    )
    .bind(id)
    .execute(&db.owner)
    .await
    .unwrap();
    id
}

#[tokio::test]
async fn sec_03_forced_rls_no_context_or_cross_context() {
    let db = Db::new().await;
    let id = tenant(&db).await;
    let selected = id.to_string();
    let other = tenant(&db).await.to_string();
    let subject = db.subject(ECO, "KR").await;
    let forced: bool = sqlx::query_scalar(
        "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='tenants'::regclass",
    )
    .fetch_one(&db.owner)
    .await
    .unwrap();
    assert!(forced);
    for (r, t, expected) in [
        ("", "", 0),
        ("admin", &selected, 0),
        (ECO, "", 0),
        ("", &selected, 0),
        (ECO, &other, 0),
        (ECO, &selected, 1),
    ] {
        let mut tx = db.app.begin().await.unwrap();
        if !r.is_empty() {
            sqlx::query("SELECT set_config('app.realm_id',$1,true)")
                .bind(r)
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        if !t.is_empty() {
            sqlx::query("SELECT set_config('app.tenant_id',$1,true)")
                .bind(t)
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM tenants WHERE tenant_id=$1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(rows, expected);
        let subjects: i64 = sqlx::query_scalar("SELECT count(*) FROM subjects WHERE sub = $1")
            .bind(subject)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(subjects, i64::from(r == ECO));
        tx.commit().await.unwrap();
    }
}

pub async fn request<T: Clone + Send + Sync + 'static>(
    router: &Router,
    caller: T,
    method: &str,
    path: &str,
    body: &Value,
) -> (u16, Value) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .extension(caller)
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = router.clone().oneshot(req).await.unwrap();
    let status = response.status().as_u16();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (
        status,
        if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        },
    )
}

const ACCESS: [&str; 4] = [
    PERMISSION_DELEGATION_GRANT,
    PERMISSION_DELEGATION_REVOKE,
    "orders:read",
    "payout:execute",
];

struct Seller {
    router: Router,
    manager: PdpCaller,
    staff: PdpCaller,
    id: Uuid,
    listener: InvalidationListener,
}

impl Seller {
    async fn new(db: &Db) -> Self {
        let id = tenant(db).await;
        let key = SubjectDigestKey::new(secret().expose()).unwrap();
        let cache = Arc::new(DecisionCache::new(CacheConfig::default(), key.clone()));
        let listener = InvalidationListener::spawn(db.options.clone(), cache.clone());
        let router = sso_pdp::router(sso_pdp::AppState {
            pdp: PdpService::new(db.app.clone()).with_cache(cache),
            delegations: DelegatedAdminService::new(db.app.clone(), key),
        });
        let make = async |role: &str, permissions: &[&str]| {
            let sub = db.subject(ECO, "KR").await;
            sqlx::query(
                "INSERT INTO tenant_memberships
            (membership_id, realm_id, tenant_id, sub, app_id, role_key,
             permissions, granted_by_sub)
                VALUES ($1,'ecosystem',$2,$3,'commerce',$4,$5,$3)",
            )
            .bind(Uuid::now_v7())
            .bind(id)
            .bind(sub)
            .bind(role)
            .bind(permissions)
            .execute(&db.owner)
            .await
            .unwrap();
            let mut principal = principal(sub);
            principal.tenant_id = Some(TenantId(id));
            principal.scopes = ACCESS
                .into_iter()
                .chain(["admin", "finance:write"])
                .map(|p| Scope::new(p).unwrap())
                .collect();
            PdpCaller {
                principal,
                session_version: 1,
                step_up: Some(StepUp {
                    amr: ["hwk".into(), "uv".into()].into(),
                    auth_time: OffsetDateTime::now_utc(),
                }),
            }
        };
        Self {
            router,
            manager: make("owner", &ACCESS).await,
            staff: make("member", &[]).await,
            id,
            listener,
        }
    }

    async fn change(&self, id: Uuid, action: &str, permissions: &[&str]) -> (u16, Value) {
        let path = format!("/realms/ecosystem/tenants/{id}/delegations/{action}");
        let mut body =
            json!({"grantee_sub":self.staff.principal.sub,"app_id":"commerce","role_key":"staff"});
        if action == "grant" {
            body["permissions"] = json!(permissions);
        } else {
            body["end_sessions"] = json!(false);
        }
        request(&self.router, self.manager.clone(), "POST", &path, &body).await
    }

    async fn evaluate(&self, caller: &PdpCaller, action: &str) -> (u16, Value) {
        request(
            &self.router,
            caller.clone(),
            "POST",
            "/realms/ecosystem/pdp/evaluate",
            &json!({"tenant_id":self.id,"app_id":"commerce","action":action,"resource":"order/1"}),
        )
        .await
    }
}

#[tokio::test]
async fn sec_12_recovery_cooldown_and_admin_self_recovery() {
    let db = Db::new().await;
    let mut shop = Seller::new(&db).await;
    let sub = shop.manager.principal.sub;
    assert_eq!(shop.evaluate(&shop.manager, "payout:execute").await.0, 200);
    let key = ReEnrollmentKey::new(&secret()).unwrap();
    let recovery = RecoveryService::new(db.app.clone(), db.admin.clone(), 24, key.clone()).unwrap();
    let codes = recovery.issue_recovery_codes(ECO, sub).await.unwrap();
    recovery
        .complete_self_recovery(ECO, sub, &codes[0])
        .await
        .unwrap();
    shop.manager.session_version =
        sqlx::query_scalar("SELECT session_version FROM subjects WHERE sub=$1")
            .bind(sub)
            .fetch_one(&db.owner)
            .await
            .unwrap();
    let (status, result) = shop.evaluate(&shop.manager, "payout:execute").await;
    assert_eq!(status, 403);
    assert_eq!(result["reason"], "recovery_cooldown");
    let config = WebAuthnConfig {
        rp_id: "localhost".into(),
        rp_origin: "http://localhost:8080".into(),
        rp_name: "local".into(),
    };
    let router = sso_webauthn::router(sso_webauthn::AppState {
        webauthn: WebAuthnService::new(db.app.clone(), &config, key).unwrap(),
        recovery,
        erasure: ErasureService::new(db.app.clone()),
    });
    let caller = Caller {
        principal: principal(sub),
        session_version: shop.manager.session_version,
    };
    let (status, result) = request(
        &router,
        caller,
        "DELETE",
        "/realms/ecosystem/webauthn/credentials/AQID",
        &Value::Null,
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(result["error"], "recovery_cooldown");
    let admin = db.subject("admin", "KR").await;
    let (status, result) = request(
        &router,
        (),
        "POST",
        "/realms/admin/recovery/start",
        &json!({"sub":admin}),
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(result["error"], "admin_self_recovery_forbidden");
}

#[tokio::test]
async fn sec_13_erasure_destroys_wrapped_key() {
    let db = Db::new().await;
    let sub = db.subject(ECO, "KR").await;
    let kek = MasterKek::generate().unwrap();
    let binding = PiiBinding::new(ECO, sub).unwrap();
    let key = PiiKeyRecord::generate(&kek, &binding).unwrap();
    let sealed = key.encrypt(&kek, &binding, b"synthetic").unwrap();
    sqlx::query(
        "INSERT INTO pii_encryption_keys (sub,realm_id,wrapped_dek) VALUES ($1,'ecosystem',$2)",
    )
    .bind(sub)
    .bind(key.wrapped_dek())
    .execute(&db.owner)
    .await
    .unwrap();
    drop(key);
    sqlx::query(
        "INSERT INTO pii_vault (sub, realm_id, encrypted_payload, nonce)
         VALUES ($1,'ecosystem',$2,$3)",
    )
    .bind(sub)
    .bind(sealed.encrypted_payload)
    .bind(sealed.nonce.as_slice())
    .execute(&db.owner)
    .await
    .unwrap();
    let decrypt = async || {
        type Row = (Vec<u8>, Option<OffsetDateTime>, Vec<u8>, Vec<u8>);
        let (wrapped, shredded, encrypted_payload, nonce): Row = sqlx::query_as(
            "SELECT wrapped_dek, shredded_at, encrypted_payload, nonce
             FROM pii_encryption_keys JOIN pii_vault USING(sub) WHERE sub=$1",
        )
        .bind(sub)
        .fetch_one(&db.owner)
        .await
        .unwrap();
        PiiKeyRecord::from_stored(wrapped, shredded).decrypt(
            &kek,
            &binding,
            &PiiCiphertext {
                encrypted_payload,
                nonce: nonce.try_into().unwrap(),
            },
        )
    };
    assert_eq!(decrypt().await.unwrap().as_slice(), b"synthetic");
    ErasureService::new(db.app.clone())
        .erase_self(ECO, sub)
        .await
        .unwrap();
    for _ in 0..2 {
        assert!(matches!(decrypt().await, Err(CryptoError::KeyShredded)));
    }
    let err = sqlx::query("SELECT * FROM legal_hold_vault LIMIT 1")
        .execute(&db.app)
        .await
        .unwrap_err();
    assert_eq!(
        err.as_database_error().unwrap().code().as_deref(),
        Some("42501")
    );
}

#[tokio::test]
async fn sec_17_tenant_and_permission_ceiling() {
    let db = Db::new().await;
    let shop = Seller::new(&db).await;
    assert_eq!(
        shop.change(tenant(&db).await, "grant", &["orders:read"])
            .await
            .0,
        403
    );
    let (status, result) = shop.change(shop.id, "grant", &["admin"]).await;
    assert_eq!(status, 403);
    assert_eq!(result["error"], "internal_admin_delegation");
    let (status, result) = shop.change(shop.id, "grant", &["finance:write"]).await;
    assert_eq!(status, 403);
    assert_eq!(result["error"], "exceeds_permission_ceiling");
    assert_eq!(shop.change(shop.id, "grant", &["orders:read"]).await.0, 200);
}

#[tokio::test]
async fn sec_18_revocation_authoritative_and_cached_actions() {
    let db = Db::new().await;
    let shop = Seller::new(&db).await;
    let allowed = ["orders:read", "payout:execute"];
    assert_eq!(shop.change(shop.id, "grant", &allowed).await.0, 200);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if shop.listener.connections() > 0
                && shop.evaluate(&shop.staff, allowed[0]).await.1["cached"] == true
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let (status, result) = shop.evaluate(&shop.staff, allowed[1]).await;
    assert_eq!(status, 200);
    assert_eq!(result["cached"], false);
    assert_eq!(shop.change(shop.id, "revoke", &[]).await.0, 200);
    tokio::time::timeout(Duration::from_secs(1), async {
        for action in ["payout:execute", "orders:read"] {
            loop {
                let (status, body) = shop.evaluate(&shop.staff, action).await;
                if status == 403 {
                    assert_eq!(body["reason"], "missing_permission");
                    break;
                }
                assert_eq!((action, status), ("orders:read", 200));
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    })
    .await
    .unwrap();
}

pub async fn agent_scope(db: &Db, sub: Uuid, actor: Uuid, scope: &str) {
    let id = tenant(db).await;
    sqlx::query(
        "INSERT INTO tenant_memberships
        (membership_id, realm_id, tenant_id, sub, app_id, role_key, permissions, granted_by_sub)
        VALUES ($1,'ecosystem',$2,$3,'commerce','staff','{orders:read,accounts:read}',$3)",
    )
    .bind(Uuid::now_v7())
    .bind(id)
    .bind(sub)
    .execute(&db.owner)
    .await
    .unwrap();
    let mut principal = principal(sub);
    principal.act = Some(
        ActorChain::new(vec![Actor {
            sub: actor,
            kind: ActorKind::AiAgent,
        }])
        .unwrap(),
    );
    principal.tenant_id = Some(TenantId(id));
    principal.scopes = scope
        .split_whitespace()
        .map(|s| Scope::new(s).unwrap())
        .collect();
    let caller = PdpCaller {
        principal,
        session_version: 1,
        step_up: None,
    };
    let pdp = PdpService::new(db.app.clone());
    let check = async |action: &str| {
        pdp.evaluate(
            &caller,
            sso_pdp::EvaluationRequest {
                realm: ECO,
                tenant_id: id,
                app_id: "commerce",
                action,
                resource: None,
            },
        )
        .await
        .unwrap()
    };
    assert!(matches!(
        check("orders:read").await,
        sso_pdp::Decision::Allow { .. }
    ));
    assert_eq!(
        check("accounts:read").await,
        sso_pdp::Decision::Deny(sso_pdp::DenyReason::MissingScope)
    );
}
