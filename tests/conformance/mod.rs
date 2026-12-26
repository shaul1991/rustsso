use aws_lc_rs::digest::{SHA512, digest};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use serde_json::{Value, json};
use sso_crypto::CryptoError;
use sso_oidc::BACKCHANNEL_LOGOUT_EVENT;
use time::OffsetDateTime;

use crate::host::{CALLBACK, ECO, Host, NONCE, Server, VERIFIER, field};

async fn verified(server: &Server, host: &Host, token: &str, typ: &str) -> Value {
    let header = decode_header(token).unwrap();
    assert_eq!(header.typ.as_deref(), Some(typ));
    assert_eq!(header.alg, Algorithm::EdDSA);
    let keys = server
        .get("/realms/ecosystem/.well-known/jwks.json")
        .await
        .ok();
    assert_eq!(keys["keys"].as_array().unwrap().len(), 1);
    let public = &keys["keys"][0];
    assert_eq!(public["kty"], "OKP");
    assert_eq!(public["crv"], "Ed25519");
    assert_eq!(public["alg"], "EdDSA");
    assert_eq!(public["kid"], host.public(ECO).kid());
    assert!(public.get("d").is_none() && public.get("k").is_none());
    let set: JwkSet = serde_json::from_value(keys).unwrap();
    let jwk = set.find(&header.kid.unwrap()).unwrap();
    let mut policy = Validation::new(Algorithm::EdDSA);
    policy.set_issuer(&[host.issuer()]);
    policy.set_audience(&[&host.client]);
    policy.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
    policy.leeway = 0;
    let key = DecodingKey::from_jwk(jwk).unwrap();
    let claims = decode::<Value>(token, &key, &policy).unwrap().claims;
    let (payload, signature) = token.rsplit_once('.').unwrap();
    let mut bytes = URL_SAFE_NO_PAD.decode(signature).unwrap();
    bytes[0] ^= 1;
    let changed = format!("{payload}.{}", URL_SAFE_NO_PAD.encode(bytes));
    assert!(decode::<Value>(&changed, &key, &policy).is_err());
    assert_eq!(claims["sub"], host.sub.to_string());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    assert!(claims["iat"].as_i64().unwrap() <= now && claims["exp"].as_i64().unwrap() > now);
    claims
}

#[tokio::test]
async fn discovery_and_authorization_code_id_token() {
    let (h, s) = Host::start().await;
    let doc = s
        .get("/realms/ecosystem/.well-known/openid-configuration")
        .await
        .ok();
    assert_ne!(h.public(ECO).kid(), h.public("admin").kid());
    assert_eq!(doc["issuer"], h.issuer());
    for (key, path) in [
        ("authorization_endpoint", "oauth2/authorize"),
        ("token_endpoint", "oauth2/token"),
        ("introspection_endpoint", "oauth2/introspect"),
        ("revocation_endpoint", "oauth2/revoke"),
        ("jwks_uri", ".well-known/jwks.json"),
    ] {
        assert_eq!(doc[key], format!("{}/{path}", h.issuer()));
    }
    assert_eq!(doc["response_types_supported"], json!(["code"]));
    assert_eq!(doc["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(
        doc["id_token_signing_alg_values_supported"],
        json!(["EdDSA", "ES256"])
    );
    assert_eq!(doc["backchannel_logout_supported"], true);
    assert_eq!(doc["response_modes_supported"], json!(["query"]));
    for grant in ["authorization_code", "refresh_token"] {
        assert!(
            doc["grant_types_supported"]
                .as_array()
                .unwrap()
                .contains(&json!(grant))
        );
    }
    let code = s.code().await;
    let response = s.redeem(&code, VERIFIER).await;
    assert_eq!(response.headers["cache-control"], "no-store");
    assert_eq!(response.headers["pragma"], "no-cache");
    let tokens = response.ok();
    assert_eq!(tokens["token_type"], "Bearer");
    let id = field(&tokens, "id_token");
    let claims = verified(&s, &h, id, "JWT").await;
    assert_eq!(claims["nonce"], NONCE);
    assert!(claims["auth_time"].as_i64().unwrap() <= claims["iat"].as_i64().unwrap());
    // Core §3.1.3.6: at_hash is optional at the token endpoint. No hybrid front-channel ID token.
    for (name, input) in [
        ("at_hash", field(&tokens, "access_token")),
        ("c_hash", code.as_str()),
    ] {
        if let Some(value) = claims.get(name) {
            assert_eq!(
                value,
                &URL_SAFE_NO_PAD.encode(&digest(&SHA512, input.as_bytes()).as_ref()[..32])
            );
        }
    }
    for (bad, _) in invalid_headers(id) {
        assert!(
            s.state
                .verify_id_token(ECO, &h.client, &bad, OffsetDateTime::now_utc())
                .is_err()
        );
    }
}

pub fn invalid_headers(token: &str) -> Vec<(String, CryptoError)> {
    let (head, tail) = token.split_once('.').unwrap();
    let original: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(head).unwrap()).unwrap();
    let mut cases = Vec::new();
    for (key, value, expected) in [
        ("alg", "none", CryptoError::AlgorithmNotAllowed),
        ("alg", "RS256", CryptoError::AlgorithmNotAllowed),
        ("alg", "HS256", CryptoError::AlgorithmNotAllowed),
        ("alg", "ES256", CryptoError::AlgorithmMismatch),
        ("kid", "missing-key", CryptoError::UnknownKid),
    ] {
        let mut header = original.clone();
        header[key] = json!(value);
        let head = URL_SAFE_NO_PAD.encode(header.to_string());
        let invalid = if value == "none" {
            format!("{head}.{}.", tail.split_once('.').unwrap().0)
        } else {
            format!("{head}.{tail}")
        };
        cases.push((invalid, expected));
    }
    cases
}

#[tokio::test]
async fn redirect_and_s256_binding() {
    let (_h, s) = Host::start().await;
    let rejected = s.authorize(&format!("{CALLBACK}/"), Some("S256")).await;
    rejected.denied(400, "invalid_request");
    assert!(!rejected.headers.contains_key("location"));
    for method in [None, Some("plain")] {
        let params = s.authorize(CALLBACK, method).await.redirect();
        assert_eq!(params["error"], "invalid_request");
        assert!(params.get("code").is_none());
    }
    let response = s.redeem(&s.code().await, &"x".repeat(43)).await;
    response.denied(400, "invalid_grant");
}

#[tokio::test]
async fn rfc7662_introspection_rfc7009_revocation_and_rotation() {
    let (h, s) = Host::start().await;
    let tokens = s.login().await;
    let access = field(&tokens, "access_token");
    let active = s.introspect(access).await;
    assert_eq!(active["active"], true);
    assert_eq!(active["client_id"], h.client);
    assert_eq!(active["sub"], h.sub.to_string());
    assert_eq!(s.introspect("unknown").await, json!({"active":false}));
    let first = field(&tokens, "refresh_token");
    let rotated = s.refresh(first).await.ok();
    let second = field(&rotated, "refresh_token");
    let changed = first != second;
    assert!(changed);
    assert_eq!(s.introspect(second).await["active"], true);
    s.refresh(first).await.denied(400, "invalid_grant");
    for token in [first, second, access, field(&rotated, "access_token")] {
        assert_eq!(s.introspect(token).await, json!({"active":false}));
    }
    let fresh = s.login().await;
    let rt = field(&fresh, "refresh_token");
    for token in [rt, rt, "unknown"] {
        let answer = s
            .post(
                "/realms/ecosystem/oauth2/revoke",
                &[
                    ("client_id", &h.client),
                    ("token", token),
                    ("token_type_hint", "refresh_token"),
                ],
            )
            .await;
        assert_eq!(answer.status, 200);
    }
    for token in [rt, field(&fresh, "access_token")] {
        assert_eq!(s.introspect(token).await, json!({"active":false}));
    }
}

pub async fn logout(h: &Host, s: &Server) {
    const URI: &str = "https://app.example.org/backchannel";
    sqlx::query("UPDATE clients SET backchannel_logout_uri=$1 WHERE client_id=$2")
        .bind(URI)
        .bind(&h.client)
        .execute(&h.db.owner)
        .await
        .unwrap();
    let response = s.post("/realms/ecosystem/oauth2/logout", &[]).await.ok();
    assert_eq!(response["backchannel_logout_queued"], 1);
    let delivery = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Some(d) = h.outbox.0.lock().unwrap().first().cloned() {
                break d;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(delivery.uri, URI);
    assert_eq!(delivery.client_id, h.client);
    let token = delivery.logout_token.expose();
    let claims = verified(s, h, token, "logout+jwt").await;
    assert_eq!(claims["jti"], delivery.jti.to_string());
    assert_eq!(claims["events"][BACKCHANNEL_LOGOUT_EVENT], json!({}));
    assert!(claims.get("nonce").is_none());
    assert!(
        s.state
            .verify_logout_token(ECO, "other", token, OffsetDateTime::now_utc())
            .is_err()
    );
}

#[tokio::test]
async fn backchannel_signed_logout_token() {
    let (h, _primary) = Host::start().await;
    let s = h.with_host_services().await;
    let tokens = s.login().await;
    logout(&h, &s).await;
    assert_eq!(
        s.introspect(field(&tokens, "access_token")).await,
        json!({"active":false})
    );
}
