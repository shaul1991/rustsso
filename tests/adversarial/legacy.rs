use super::gateway::{Api, Audit};
use super::storage::principal;
use crate::host::{ECO, Host, field};
use axum::http::{HeaderMap, Method, Request, Response};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sso_crypto::hash::TokenHash;
use sso_domain::{ClientId, LegacyApiKey, Scope};
use sso_gateway::{
    BoxFuture, LegacyKeyStore, LegacyKeyStoreError, OutboundAuthScheme, OutboundBroker,
    OutboundClientPolicy, OutboundError, OutboundKeyRef, OutboundOrigin, OutboundProviderPolicy,
    OutboundRequest, OutboundSecretStore, OutboundTransport, OutboundTransportError,
    RequestBoundary, SecretStoreError, StoredLegacyKey,
};
use std::fmt::Write as _;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

fn forms(key: &str) -> Vec<String> {
    let mut percent = String::new();
    let mut hex = String::new();
    let mut escaped = String::new();
    for byte in key.bytes() {
        write!(percent, "%{byte:02X}").unwrap();
        write!(hex, "{byte:02x}").unwrap();
        write!(escaped, "\\u{byte:04x}").unwrap();
    }
    vec![key.to_owned(), escaped, percent, STANDARD.encode(key), hex]
}

pub struct Keys(pub sqlx::PgPool);

impl LegacyKeyStore for Keys {
    fn find_by_hash<'a>(
        &'a self,
        boundary: &'a RequestBoundary,
        hash: &'a TokenHash,
    ) -> BoxFuture<'a, Result<Option<StoredLegacyKey>, LegacyKeyStoreError>> {
        Box::pin(async move {
            type Row = (
                Uuid,
                String,
                Uuid,
                Vec<String>,
                OffsetDateTime,
                Option<OffsetDateTime>,
            );
            let mut tx = sso_storage::begin_realm_tx(&self.0, boundary.realm_id.as_str())
                .await
                .unwrap();

            let row: Option<Row> = sqlx::query_as(
                "SELECT key_id, client_id, mapped_sub, scopes, sunset_at, revoked_at
                 FROM legacy_api_keys WHERE key_hash = $1 AND tenant_id IS NULL",
            )
            .bind(hash.as_bytes().as_slice())
            .fetch_optional(&mut *tx)
            .await
            .unwrap();
            Ok(row.map(
                |(key_id, client, sub, scopes, sunset_at, revoked_at)| StoredLegacyKey {
                    realm_id: boundary.realm_id.clone(),
                    key_hash: *hash,
                    key: LegacyApiKey {
                        key_id,
                        client_id: ClientId::new(client).unwrap(),
                        tenant_id: None,
                        mapped_sub: Some(sub),
                        mapped_nhi_id: None,
                        scopes: scopes
                            .into_iter()
                            .map(|value| Scope::new(value).unwrap())
                            .collect(),
                        sunset_at,
                        revoked_at,
                    },
                },
            ))
        })
    }
}

struct Echo(String);
impl OutboundSecretStore for Echo {
    fn fetch<'a>(
        &'a self,
        _: &'a OutboundKeyRef,
    ) -> BoxFuture<'a, Result<Zeroizing<String>, SecretStoreError>> {
        Box::pin(std::future::ready(Ok(Zeroizing::new(self.0.clone()))))
    }
}
impl OutboundTransport for Echo {
    fn send(
        &self,
        request: Request<Vec<u8>>,
    ) -> BoxFuture<'_, Result<Response<Vec<u8>>, OutboundTransportError>> {
        assert!(request.headers()["authorization"].is_sensitive());
        let path = request.uri().path().trim_start_matches('/');
        let value = &forms(&self.0)[path[1..].parse::<usize>().unwrap()];
        let response = if path.starts_with('h') {
            Response::builder()
                .header("x-request-id", value)
                .body(Vec::new())
                .unwrap()
        } else {
            Response::new(format!(r#"{{"echo":"{value}"}}"#).into_bytes())
        };
        Box::pin(std::future::ready(Ok(response)))
    }
}

async fn check_echo(h: &Host, key: &str, audit: Arc<Audit>) {
    let user = principal(h.sub);
    let reference = OutboundKeyRef::new("secret://local/orders").unwrap();
    let provider = OutboundProviderPolicy {
        secret_ref: reference.clone(),
        origin: OutboundOrigin::new("https://provider.example.org").unwrap(),
        auth: OutboundAuthScheme::Bearer,
    };
    let client = OutboundClientPolicy {
        client_id: ClientId::new(h.client.as_str()).unwrap(),
        allowed_outbound_refs: [reference].into(),
    };
    let echo = Arc::new(Echo(key.to_owned()));
    let broker = OutboundBroker::new(
        [("orders".to_owned(), provider)].into(),
        [((user.realm.clone(), user.aud.clone()), client)].into(),
        echo.clone(),
        echo,
        audit,
    );
    for i in 0..forms(key).len() {
        for location in ['h', 'b'] {
            let req = OutboundRequest {
                provider: "orders".into(),
                method: Method::GET,
                path_and_query: format!("/{location}{i}"),
                headers: HeaderMap::new(),
                body: vec![],
            };
            assert!(
                matches!(
                    broker.send(&user, req).await,
                    Err(OutboundError::ResponseExposedSecret)
                ),
                "{location}{i}"
            );
        }
    }
}

#[tokio::test]
async fn sec_16_legacy_sunset_revocation_and_encoded_reflections() {
    let (h, s) = Host::start().await;
    let now = OffsetDateTime::now_utc();
    let keys = [0, 1, 2].map(|_| Uuid::new_v4().simple().to_string());
    for (n, key) in keys.iter().enumerate() {
        let sunset = if n == 1 {
            now - Duration::days(1)
        } else {
            now + Duration::days(1)
        };
        sqlx::query(
            "INSERT INTO legacy_api_keys
               (key_id, realm_id, client_id, mapped_sub, key_hash, scopes, sunset_at, revoked_at)
             VALUES ($1,'ecosystem',$2,$3,$4,'{orders:read}',$5,$6)",
        )
        .bind(Uuid::now_v7())
        .bind(&h.client)
        .bind(h.sub)
        .bind(TokenHash::of(key.as_bytes()).as_bytes().as_slice())
        .bind(sunset)
        .bind((n == 2).then_some(now))
        .execute(&h.db.owner)
        .await
        .unwrap();
    }
    let api = Api::new(&h, ECO, &h.aud);
    let mut observable = String::new();
    for (key, expected) in keys.iter().zip([200, 401, 401]) {
        let (status, answer) = api.call("orders:read", "x-legacy-api-key", key).await;
        assert_eq!(status, expected);
        observable.push_str(&answer);
    }
    let tokens = s.login().await;
    let bearer = field(&tokens, "access_token");
    let (status, answer) = api
        .call("orders:read", "authorization", &format!("Bearer {bearer}"))
        .await;
    assert_eq!(status, 200);
    observable.push_str(&answer);
    check_echo(&h, &keys[0], api.audit.clone()).await;
    write!(observable, "{:?}", api.audit.0.lock().unwrap()).unwrap();
    let events: Vec<String> =
        sqlx::query_scalar("SELECT row_to_json(e)::text FROM audit_events e WHERE subject_sub=$1")
            .bind(h.sub)
            .fetch_all(&h.db.owner)
            .await
            .unwrap();
    assert!(events.iter().any(|row| row.contains("token.issue")));
    observable.push_str(&events.join("\n"));
    for key in keys.iter().map(String::as_str).chain([
        bearer,
        field(&tokens, "refresh_token"),
        field(&tokens, "id_token"),
    ]) {
        for pattern in forms(key) {
            assert!(!observable.contains(&pattern));
        }
    }
}
