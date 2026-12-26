use std::sync::Arc;

use serde_json::{Value, json};
use sso_crypto::{CryptoError, VerificationPolicy};
use sso_domain::IdentityProvider;
use sso_oidc::{ErrorCode, LoginResolution, resolve_login};
use sso_storage::begin_realm_tx;
use time::OffsetDateTime;
use tokio::sync::Barrier;
use uuid::Uuid;

use crate::conformance::{invalid_headers, logout};
use crate::host::{CALLBACK, Db, ECO, Host, Server, VERIFIER, field};

#[tokio::test]
async fn sec_02_no_email_linking() {
    let db = Db::new().await;
    for verified in [false, true] {
        let sub = db.subject(ECO, "KR").await;
        let hash = sso_crypto::hash::sha256(sub.as_bytes());
        let login = sub.to_string();
        sqlx::query(
            "INSERT INTO identities
                (identity_id, realm_id, sub, provider, provider_sub, email_hash, email_verified)
            VALUES ($1,'ecosystem',$2,'google',$3,$4,$5)",
        )
        .bind(Uuid::now_v7())
        .bind(sub)
        .bind(&login)
        .bind(hash.as_slice())
        .bind(verified)
        .execute(&db.owner)
        .await
        .unwrap();
        let mut tx = begin_realm_tx(&db.app, ECO).await.unwrap();
        for provider in [
            IdentityProvider::Google,
            IdentityProvider::Kakao,
            IdentityProvider::B2bOidc("partner".into()),
        ] {
            let attempt =
                resolve_login(&mut tx, &provider, &Uuid::new_v4().to_string(), Some(&hash))
                    .await
                    .unwrap();
            assert_eq!(attempt, LoginResolution::MergeRefused);
        }
        assert_eq!(
            resolve_login(&mut tx, &IdentityProvider::Google, &login, Some(&hash))
                .await
                .unwrap(),
            LoginResolution::Known { sub }
        );
        tx.commit().await.unwrap();
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM identities WHERE email_hash=$1")
                .bind(hash.as_slice())
                .fetch_one(&db.owner)
                .await
                .unwrap(),
            1
        );
    }
}

#[tokio::test]
async fn sec_04_jwt_policy() {
    let (h, s) = Host::start().await;
    let now = OffsetDateTime::now_utc();
    let policy = VerificationPolicy::new(h.issuer(), &h.aud).unwrap();
    let lock = s.state.key_ring(ECO).unwrap();
    let ring = lock.read().unwrap();
    let t = now.unix_timestamp();
    let issue = |nbf, exp| {
        ring.sign(
            &json!({"iss":h.issuer(),"aud":h.aud,"sub":h.sub,"iat":t-300,"nbf":nbf,"exp":exp}),
        )
        .unwrap()
    };
    let verify = |token: &str| ring.verify::<Value>(token, &policy, now);
    let good = issue(t - 1, t + 100);
    assert!(verify(&good).is_ok());
    assert_eq!(
        verify(&issue(t - 100, t - 1)),
        Err(CryptoError::TokenExpired)
    );
    assert_eq!(
        verify(&issue(t + 100, t + 200)),
        Err(CryptoError::TokenNotYetValid)
    );
    for (bad, expected) in invalid_headers(&good) {
        assert_eq!(verify(&bad), Err(expected));
    }
}

#[tokio::test]
async fn sec_05_exact_redirect_only() {
    let (_h, s) = Host::start().await;
    for uri in [
        "https://evil.com/callback",
        "https://app.example.org/x/../callback",
        "https://app.example.org.evil.com/callback",
    ] {
        let answer = s.authorize(uri, Some("S256")).await;
        answer.denied(400, "invalid_request");
        assert!(!answer.headers.contains_key("location"));
    }
    assert_ne!(s.code().await, "");
}

async fn dead(s: &Server, tokens: &Value) {
    for key in ["access_token", "refresh_token"] {
        assert_eq!(
            s.introspect(field(tokens, key)).await,
            json!({"active":false})
        );
    }
    s.refresh(field(tokens, "refresh_token"))
        .await
        .denied(400, "invalid_grant");
}

#[tokio::test]
async fn sec_06_pkce_and_one_use_across_instances() {
    let (h, s) = Host::start().await;
    let other = h.replica().await;
    for method in [None, Some("plain")] {
        let params = s.authorize(CALLBACK, method).await.redirect();
        assert_eq!(params["error"], "invalid_request");
        assert!(params.get("code").is_none());
    }
    let code = s.code().await;
    s.redeem(&code, &"z".repeat(43))
        .await
        .denied(400, "invalid_grant");
    s.redeem(&code, VERIFIER).await.denied(400, "invalid_grant");
    let code = s.code().await;
    let issued = s.redeem(&code, VERIFIER).await.ok();
    assert_eq!(
        s.introspect(field(&issued, "access_token")).await["active"],
        true
    );
    for node in [&s, &other] {
        node.redeem(&code, VERIFIER)
            .await
            .denied(400, "invalid_grant");
    }
    dead(&other, &issued).await;
    for (peer, same_instance) in [(&s, true), (&other, false)] {
        let code = s.code().await;
        let (one, two) = tokio::join!(s.redeem(&code, VERIFIER), peer.redeem(&code, VERIFIER));
        let mut winners = 0;
        for answer in [one, two] {
            if answer.status == 200 {
                winners += 1;
                dead(&other, &answer.body).await;
            } else {
                answer.denied(400, "invalid_grant");
            }
        }
        // A replica that gets there before the issuing node tombstones the code (zero grants).
        if same_instance {
            assert_eq!(winners, 1);
        } else {
            assert!(winners <= 1);
        }
        s.redeem(&code, VERIFIER).await.denied(400, "invalid_grant");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sec_07_refresh_twenty_contenders() {
    let (h, s) = Host::start().await;
    let tokens = s.login().await;
    let s = Arc::new(s);
    let fence = Arc::new(Barrier::new(20));
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let (node, start, rt) = (
            s.clone(),
            fence.clone(),
            field(&tokens, "refresh_token").to_owned(),
        );
        tasks.spawn(async move {
            start.wait().await;
            node.refresh(&rt).await
        });
    }
    let mut wins = Vec::new();
    while let Some(result) = tasks.join_next().await {
        let answer = result.unwrap();
        if answer.status == 200 {
            wins.push(answer.body);
        } else {
            answer.denied(400, "invalid_grant");
        }
    }
    assert_eq!(wins.len(), 1);
    let rotated = wins[0]["refresh_token"] != tokens["refresh_token"];
    assert!(rotated);
    dead(&s, &tokens).await;
    dead(&s, &wins[0]).await;
    let reasons: Vec<String> = sqlx::query_scalar(
        "SELECT revoke_reason FROM refresh_token_families WHERE sub=$1 AND revoked",
    )
    .bind(h.sub)
    .fetch_all(&h.db.owner)
    .await
    .unwrap();
    assert_eq!(reasons, ["refresh_token_reuse"]);
}

#[tokio::test]
async fn sec_14_exchange_only_narrows() {
    let (h, s) = Host::start().await;
    let tokens = s.login().await;
    let token = field(&tokens, "access_token");
    s.exchange(token, "api:unknown", "orders:read", None)
        .await
        .denied(400, "invalid_target");
    s.exchange(token, &h.target, "orders:read orders:write", None)
        .await
        .denied(400, "invalid_scope");
    assert_eq!(
        s.exchange(token, &h.target, "orders:read", None).await.ok()["scope"],
        "orders:read"
    );
}

#[tokio::test]
async fn sec_15_logout_invalidates_child_and_session() {
    let (h, _primary) = Host::start().await;
    let s = h.with_host_services().await;
    let tokens = s.login().await;
    let child = s
        .exchange(
            field(&tokens, "access_token"),
            &h.target,
            "orders:read",
            None,
        )
        .await
        .ok();
    let online = || {
        s.state.verify_access_token_online(
            ECO,
            &h.target,
            field(&child, "access_token"),
            OffsetDateTime::now_utc(),
        )
    };
    assert_eq!(online().await.unwrap().sub, h.sub);
    logout(&h, &s).await;
    assert_eq!(online().await.unwrap_err().code, ErrorCode::InvalidToken);
    dead(&s, &tokens).await;
    let denied = s.authorize(CALLBACK, Some("S256")).await.redirect();
    assert_eq!(denied["error"], "login_required");
    assert!(denied.get("code").is_none());
}

#[tokio::test]
async fn sec_22_home_region_not_ip_country() {
    let (h, s) = Host::in_region("KR").await;
    let good = s.login().await;
    assert_eq!(
        s.introspect(field(&good, "access_token")).await["sub"],
        h.sub.to_string()
    );
    let (_us, foreign) = Host::in_region("US").await;
    let denied = foreign.authorize(CALLBACK, Some("S256")).await.redirect();
    assert_eq!(denied["error"], "access_denied");
    assert!(denied.get("code").is_none());
}
