//! `REQ-07`: the outbound broker owns the provider key from fetch to send.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use sso_domain::{
    Audience, AuditEvent, AuditOutcome, AuthMethod, ClientId, Principal, RealmId, TenantId,
};
use sso_gateway::{
    AuditSink, AuditSinkError, BoxFuture, OutboundAuthScheme, OutboundBroker, OutboundClientPolicy,
    OutboundError, OutboundKeyRef, OutboundOrigin, OutboundProviderPolicy, OutboundRequest,
    OutboundSecretStore, OutboundTransport, OutboundTransportError, SecretStoreError,
};
use uuid::Uuid;
use zeroize::Zeroizing;

// Punctuation that needs percent-encoding and that Base64 turns into `+` or `/`.
const PROVIDER_KEY: &str = "sk_provider~shipping?3b9d7e1f>>";
const SHIPPING_REF: &str = "secret://cell-kr/provider-shipping-api";
const ESCAPED_RESPONSE: &[u8] = br#"{"path":"\/v1\/\u00e9%20\"ok\"","note":"\\u002B"}"#;

/// An audit log that stops accepting events once it holds `capacity` of them.
struct MemoryAudit {
    events: Mutex<Vec<AuditEvent>>,
    capacity: usize,
}

impl MemoryAudit {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            events: Mutex::default(),
            capacity,
        }
    }

    fn events(&self) -> Vec<AuditEvent> {
        self.events.lock().unwrap().clone()
    }

    fn last(&self) -> AuditEvent {
        self.events().pop().expect("an audit event")
    }

    fn types(&self) -> Vec<String> {
        self.events()
            .iter()
            .map(|event| event.event_type.clone())
            .collect()
    }
}

impl AuditSink for MemoryAudit {
    fn record(&self, event: AuditEvent) -> BoxFuture<'_, Result<(), AuditSinkError>> {
        let mut events = self.events.lock().unwrap();
        let result = if events.len() < self.capacity {
            events.push(event);
            Ok(())
        } else {
            Err(AuditSinkError)
        };
        Box::pin(async move { result })
    }
}

struct MemorySecrets {
    fetches: AtomicUsize,
    shipping_key: &'static str,
}

impl OutboundSecretStore for MemorySecrets {
    fn fetch<'a>(
        &'a self,
        key_ref: &'a OutboundKeyRef,
    ) -> BoxFuture<'a, Result<Zeroizing<String>, SecretStoreError>> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let result = match key_ref.as_str() {
            SHIPPING_REF => Ok(Zeroizing::new(self.shipping_key.to_owned())),
            "secret://cell-kr/provider-multiline" => {
                Ok(Zeroizing::new(format!("{PROVIDER_KEY}\r\nx-evil: 1")))
            }
            "secret://cell-kr/provider-empty" => Ok(Zeroizing::new(String::new())),
            "secret://cell-kr/provider-down" => Err(SecretStoreError::Unavailable),
            _ => Err(SecretStoreError::NotFound),
        };
        Box::pin(async move { result })
    }
}

fn percent_encoded(text: &str, upper: bool) -> String {
    text.bytes().fold(String::new(), |mut out, byte| {
        if upper {
            write!(out, "%{byte:02X}").unwrap();
        } else {
            write!(out, "%{byte:02x}").unwrap();
        }
        out
    })
}

/// Every way the test provider knows to repeat the key it was sent.
fn reflections(key: &str) -> Vec<(&'static str, String)> {
    let bearer = format!("Bearer {key}");
    let json = serde_json::to_string(key).unwrap();
    let unicode = |text: &str| {
        let mut out = String::new();
        for (i, byte) in text.bytes().enumerate() {
            if i % 2 == 0 {
                write!(out, r"\u{byte:04x}").unwrap();
            } else {
                write!(out, r"\u{byte:04X}").unwrap();
            }
        }
        out
    };
    let hex = |upper: bool| {
        key.bytes().fold(String::new(), |mut out, byte| {
            if upper {
                write!(out, "{byte:02X}").unwrap();
            } else {
                write!(out, "{byte:02x}").unwrap();
            }
            out
        })
    };
    vec![
        ("raw", key.to_owned()),
        ("upper", key.to_ascii_uppercase()),
        ("mixed-case", key.replace("provider", "PrOvIdEr")),
        ("json-serde", json[1..json.len() - 1].to_owned()),
        ("json-php", key.replace('/', r"\/")),
        (
            "json-dotnet",
            key.replace('+', r"\u002B").replace('/', r"\u002F"),
        ),
        ("json-unicode", unicode(key)),
        ("json-hex", unicode(&hex(true))),
        ("json-base64", unicode(&STANDARD.encode(&bearer))),
        ("percent-json", percent_encoded(&unicode(key), true)),
        (
            "json-percent",
            unicode(&percent_encoded(&URL_SAFE_NO_PAD.encode(key), false)),
        ),
        ("base64", STANDARD.encode(key)),
        ("base64-nopad", STANDARD_NO_PAD.encode(key)),
        ("base64url", URL_SAFE.encode(key)),
        ("base64url-nopad", URL_SAFE_NO_PAD.encode(key)),
        // The whole credential, and the key at each byte alignment inside a longer value.
        ("base64-bearer", STANDARD.encode(&bearer)),
        ("base64url-bearer", URL_SAFE_NO_PAD.encode(&bearer)),
        (
            "base64-shift1",
            STANDARD.encode(format!("k{key}; trailing")),
        ),
        (
            "base64-shift2",
            STANDARD.encode(format!("ke{key}; trailing!")),
        ),
        ("base64url-shift2", URL_SAFE.encode(format!("ke{key}!"))),
        (
            "percent",
            key.replace('~', "%7E")
                .replace('?', "%3F")
                .replace('>', "%3e"),
        ),
        ("percent-all", percent_encoded(key, false)),
        ("percent-all-upper", percent_encoded(key, true)),
        (
            "percent-upper-key",
            percent_encoded(&key.to_ascii_uppercase(), true),
        ),
        ("hex", hex(false)),
        ("hex-upper", hex(true)),
        ("percent-hex", percent_encoded(&hex(true), false)),
        (
            "percent-base64",
            percent_encoded(&STANDARD.encode(key), true),
        ),
        (
            "percent-base64-bearer",
            percent_encoded(&STANDARD_NO_PAD.encode(&bearer), false),
        ),
        (
            "percent-base64url-shift2",
            percent_encoded(&URL_SAFE_NO_PAD.encode(format!("ke{key}!")), true),
        ),
    ]
}

/// The provider. It records what the broker sent and answers by path.
#[derive(Default)]
struct MemoryTransport {
    sent: Mutex<Vec<Request<Vec<u8>>>>,
}

impl MemoryTransport {
    fn sent(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
}

fn respond(request: &Request<Vec<u8>>) -> Result<Response<Vec<u8>>, OutboundTransportError> {
    let mut response = Response::new(br#"{"shipment":"sh-1"}"#.to_vec());
    *response.status_mut() = StatusCode::CREATED;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let mut set = |name: &'static str, value: &str| {
        headers.append(name, HeaderValue::from_str(value).unwrap());
    };
    let path = request.uri().path();
    match path.split('/').collect::<Vec<_>>().as_slice() {
        ["", "unreachable"] => return Err(OutboundTransportError),
        ["", "escaped"] => *response.body_mut() = ESCAPED_RESPONSE.to_vec(),
        ["", "gzip"] => set("content-encoding", "gzip"),
        ["", "identity"] => set("content-encoding", "identity"),
        ["", "chunked"] => set("transfer-encoding", "chunked"),
        ["", "headers"] => {
            for (name, value) in [
                ("set-cookie", "session=provider-session"),
                ("set-cookie", "tracking=1"),
                ("location", "https://evil.example/next"),
                ("www-authenticate", "Bearer realm=provider"),
                ("authorization", "Bearer provider-internal"),
                ("proxy-authenticate", "Basic"),
                ("x-internal-debug", "stack trace"),
                ("server", "provider/1.0"),
                ("cache-control", "no-store"),
                ("etag", "\"v1\""),
                ("retry-after", "30"),
                ("x-request-id", "req-1"),
                ("content-language", "ko"),
                ("last-modified", "Tue, 01 Dec 2026 09:00:00 GMT"),
            ] {
                set(name, value);
            }
        }
        // A careless provider that repeats the credential it was sent, somehow encoded.
        [
            "",
            place @ ("echo-body" | "echo-header" | "echo-internal"),
            form,
        ] => {
            let key = match request.headers().get(AUTHORIZATION) {
                Some(value) => value.to_str().unwrap().strip_prefix("Bearer ").unwrap(),
                None => request.headers()["x-api-key"].to_str().unwrap(),
            };
            let (_, echoed) = reflections(key)
                .into_iter()
                .find(|(name, _)| name == form)
                .expect("a known reflection");
            if *place == "echo-body" {
                *response.body_mut() = format!(r#"{{"debug":"auth={echoed};"}}"#).into_bytes();
            } else if *place == "echo-internal" {
                set("x-internal-debug", &echoed);
            } else {
                set("x-request-id", "req-1");
                set("x-request-id", &format!("req-{echoed}-1"));
            }
        }
        _ => {}
    }
    Ok(response)
}

impl OutboundTransport for MemoryTransport {
    fn send(
        &self,
        request: Request<Vec<u8>>,
    ) -> BoxFuture<'_, Result<Response<Vec<u8>>, OutboundTransportError>> {
        let result = respond(&request);
        self.sent.lock().unwrap().push(request);
        Box::pin(async move { result })
    }
}

fn key_ref(value: &str) -> OutboundKeyRef {
    OutboundKeyRef::new(value).unwrap()
}

fn provider(secret: &str, auth: OutboundAuthScheme) -> OutboundProviderPolicy {
    OutboundProviderPolicy {
        secret_ref: key_ref(secret),
        origin: OutboundOrigin::new("https://api.shipping.example").unwrap(),
        auth,
    }
}

fn principal(realm: &str, audience: &str) -> Principal {
    Principal {
        sub: Uuid::from_u128(0x5ab),
        act: None,
        realm: RealmId::new(realm).unwrap(),
        tenant_id: Some(TenantId(Uuid::from_u128(0x7e4a))),
        aud: Audience::new(audience).unwrap(),
        scopes: BTreeSet::new(),
        auth_method: AuthMethod::LegacyApiKey,
        imp_ro: false,
    }
}

struct Fixture {
    broker: OutboundBroker,
    secrets: Arc<MemorySecrets>,
    transport: Arc<MemoryTransport>,
    audit: Arc<MemoryAudit>,
    /// `app-a` in the `ecosystem` realm, as the gateway authenticated it.
    principal: Principal,
}

fn fixture_with(audit: MemoryAudit, shipping_key: &'static str) -> Fixture {
    let api_key = OutboundAuthScheme::Header(HeaderName::from_static("x-api-key"));
    let bearer = || OutboundAuthScheme::Bearer;
    // The server's tables. Apps can only pick a provider name; who they are comes from the
    // principal the gateway verified.
    let providers = BTreeMap::from(
        [
            ("shipping", provider(SHIPPING_REF, bearer())),
            ("shipping-v1", provider(SHIPPING_REF, api_key)),
            (
                "payments",
                provider("secret://cell-kr/provider-payments-api", bearer()),
            ),
            (
                "multiline",
                provider("secret://cell-kr/provider-multiline", bearer()),
            ),
            (
                "empty",
                provider("secret://cell-kr/provider-empty", bearer()),
            ),
            ("down", provider("secret://cell-kr/provider-down", bearer())),
            (
                "missing",
                provider("secret://cell-kr/provider-missing", bearer()),
            ),
        ]
        .map(|(name, policy)| (name.to_owned(), policy)),
    );
    let client = |realm: &str, audience: &str, client_id: &str, refs: &[&str]| {
        (
            (
                RealmId::new(realm).unwrap(),
                Audience::new(audience).unwrap(),
            ),
            OutboundClientPolicy {
                client_id: ClientId::new(client_id).unwrap(),
                allowed_outbound_refs: refs.iter().copied().map(key_ref).collect(),
            },
        )
    };
    let clients = BTreeMap::from([
        // Everything but `provider-payments-api`.
        client(
            "ecosystem",
            "api:app-a",
            "app-a",
            &[
                SHIPPING_REF,
                "secret://cell-kr/provider-multiline",
                "secret://cell-kr/provider-empty",
                "secret://cell-kr/provider-down",
                "secret://cell-kr/provider-missing",
            ],
        ),
        client(
            "ecosystem",
            "api:app-b",
            "app-b",
            &["secret://cell-kr/provider-payments-api"],
        ),
        client("ecosystem", "api:app-c", "app-c", &[]),
    ]);
    let secrets = Arc::new(MemorySecrets {
        fetches: AtomicUsize::new(0),
        shipping_key,
    });
    let transport = Arc::new(MemoryTransport::default());
    let audit = Arc::new(audit);
    let broker = OutboundBroker::new(
        providers,
        clients,
        secrets.clone(),
        transport.clone(),
        audit.clone(),
    );
    Fixture {
        broker,
        secrets,
        transport,
        audit,
        principal: principal("ecosystem", "api:app-a"),
    }
}

fn fixture() -> Fixture {
    fixture_with(MemoryAudit::with_capacity(usize::MAX), PROVIDER_KEY)
}

fn call(provider: &str, path_and_query: &str) -> OutboundRequest {
    OutboundRequest {
        provider: provider.to_owned(),
        method: Method::POST,
        path_and_query: path_and_query.to_owned(),
        headers: HeaderMap::from_iter([(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )]),
        body: br#"{"order":"o-1"}"#.to_vec(),
    }
}

impl Fixture {
    async fn send(&self, request: OutboundRequest) -> Result<String, OutboundError> {
        self.broker
            .send(&self.principal, request)
            .await
            .map(|response| format!("{response:?}"))
    }

    fn fetches(&self) -> usize {
        self.secrets.fetches.load(Ordering::SeqCst)
    }
}

fn assert_no_plaintext(observable: &str) {
    assert!(
        !observable.contains(PROVIDER_KEY),
        "the provider key leaked into: {observable}"
    );
}

#[tokio::test]
async fn broker_sends_with_the_key_and_returns_only_the_response() {
    let fixture = fixture();
    let response = fixture
        .broker
        .send(
            &fixture.principal,
            call("shipping", "/v1/shipments?dry_run=false"),
        )
        .await
        .unwrap();
    assert_eq!(response.status, StatusCode::CREATED);
    assert_eq!(response.body, br#"{"shipment":"sh-1"}"#);
    let api_key_response = fixture.send(call("shipping-v1", "/v1/shipments")).await;

    // The provider got the key, in the header the policy names, at the policy's origin.
    let sent = fixture.transport.sent.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert_eq!(
        sent[0].uri(),
        "https://api.shipping.example/v1/shipments?dry_run=false"
    );
    assert_eq!(sent[0].method(), Method::POST);
    assert_eq!(sent[0].body(), br#"{"order":"o-1"}"#);
    assert_eq!(sent[0].headers()[CONTENT_TYPE], "application/json");
    assert_eq!(
        sent[0].headers()[AUTHORIZATION],
        format!("Bearer {PROVIDER_KEY}")
    );
    assert_eq!(sent[1].headers()["x-api-key"], PROVIDER_KEY);
    assert!(!sent[1].headers().contains_key(AUTHORIZATION));

    // Nothing the caller or an operator can read holds the key, not even the transport's
    // view of the request it sent.
    assert_no_plaintext(&format!(
        "{response:?} {api_key_response:?} {:?} {sent:?}",
        fixture.audit.events()
    ));
}

// Blocker 6 (re-audit): the intent is on record before anything leaves, the outcome after.
#[tokio::test]
async fn broker_audits_the_attempt_before_sending_and_the_outcome_after() {
    let fixture = fixture();
    fixture
        .send(call(
            "shipping-v1",
            "/v1/shipments/in-path?api_token=in-query",
        ))
        .await
        .unwrap();
    fixture
        .send(call("shipping", "/unreachable"))
        .await
        .unwrap_err();
    fixture
        .send(call("payments", "/v1/charges"))
        .await
        .unwrap_err();

    assert_eq!(
        fixture.audit.types(),
        [
            "outbound.dispatch_attempt",
            "outbound.dispatch_succeeded",
            "outbound.dispatch_attempt",
            "outbound.dispatch_failed",
            "outbound.dispatch_refused",
        ]
    );
    let events = fixture.audit.events();
    let outcomes: Vec<AuditOutcome> = events.iter().map(|event| event.outcome).collect();
    assert_eq!(
        outcomes,
        [
            AuditOutcome::Allow,
            AuditOutcome::Allow,
            AuditOutcome::Allow,
            AuditOutcome::Error,
            AuditOutcome::Deny,
        ]
    );
    for event in &events[..2] {
        assert_eq!(event.auth_method, AuthMethod::LegacyApiKey);
        assert_eq!(event.subject_sub, Some(fixture.principal.sub));
        assert_eq!(event.tenant_id, fixture.principal.tenant_id);
        assert_eq!(event.metadata["client_id"], "app-a");
        assert_eq!(event.metadata["provider"], "shipping-v1");
        assert_eq!(
            event.metadata["outbound_ref"],
            "cell-kr/provider-shipping-api"
        );
        assert_eq!(event.metadata["method"], "POST");
    }
    assert_eq!(events[2].metadata["provider"], "shipping");
    assert_eq!(events[3].metadata["provider"], "shipping");
    assert_eq!(events[4].metadata["provider"], "payments");
    assert!(
        events
            .iter()
            .all(|event| !event.metadata.contains_key("path"))
    );
    assert!(!events[0].metadata.contains_key("status"));
    assert_eq!(events[1].metadata["status"], "201");
    assert_eq!(
        events[3].metadata["reason"],
        OutboundError::TransportFailed.to_string()
    );
    let observable = format!("{events:?}");
    assert_no_plaintext(&observable);
    for value in [
        "/v1/shipments",
        "in-path",
        "in-query",
        "/unreachable",
        "/v1/charges",
    ] {
        assert!(!observable.contains(value));
    }
}

#[tokio::test]
async fn extension_methods_are_forwarded_but_not_copied_into_audit_events() {
    let fixture = fixture();
    let mut request = call("shipping", "/v1");
    request.method = Method::from_bytes(b"PRIVATE-OPERATION").unwrap();
    fixture.send(request).await.unwrap();
    assert_eq!(
        fixture.transport.sent.lock().unwrap()[0].method(),
        "PRIVATE-OPERATION"
    );
    let events = fixture.audit.events();
    assert_eq!(events.len(), 2);
    for event in events {
        assert_eq!(event.metadata["method"], "OTHER");
    }
}

// Blocker 6 (re-audit): no audit record of the attempt, no dispatch.
#[tokio::test]
async fn broker_sends_nothing_it_could_not_audit_first() {
    let fixture = fixture_with(MemoryAudit::with_capacity(0), PROVIDER_KEY);
    for provider in ["shipping", "shipping-v1"] {
        let error = fixture
            .send(call(provider, "/v1/shipments"))
            .await
            .unwrap_err();
        assert_eq!(error, OutboundError::AuditUnavailable);
        assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
    assert_eq!(fixture.transport.sent(), 0);
    assert_eq!(fixture.fetches(), 0);

    // A refusal stays a refusal when the audit log is down.
    assert_eq!(
        fixture.send(call("payments", "/v1/charges")).await,
        Err(OutboundError::RefNotAllowed)
    );
    assert_eq!(fixture.transport.sent(), 0);
}

// Blocker 6 (re-audit): a response whose outcome could not be recorded is withheld.
#[tokio::test]
async fn broker_withholds_a_response_whose_outcome_it_cannot_audit() {
    let fixture = fixture_with(MemoryAudit::with_capacity(1), PROVIDER_KEY);
    assert_eq!(
        fixture.send(call("shipping", "/v1/shipments")).await,
        Err(OutboundError::AuditUnavailable)
    );
    assert_eq!(fixture.audit.types(), ["outbound.dispatch_attempt"]);
    assert_eq!(fixture.transport.sent(), 1);
}

// Blocker 3 (re-audit): the allow-list is the broker's, looked up by the verified principal.
#[tokio::test]
async fn broker_decides_from_its_own_tables_who_may_use_which_secret() {
    let fixture = fixture();
    let app_a = &fixture.principal;
    let refused = [
        // Not in the provider table, including attempts to name a secret or a host directly.
        (
            app_a.clone(),
            "billing",
            OutboundError::ProviderNotRegistered,
        ),
        (
            app_a.clone(),
            SHIPPING_REF,
            OutboundError::ProviderNotRegistered,
        ),
        (
            app_a.clone(),
            "https://evil.example",
            OutboundError::ProviderNotRegistered,
        ),
        (app_a.clone(), "", OutboundError::ProviderNotRegistered),
        // Registered clients, but their server-side list does not hold the provider's secret.
        (app_a.clone(), "payments", OutboundError::RefNotAllowed),
        (
            principal("ecosystem", "api:app-b"),
            "shipping",
            OutboundError::RefNotAllowed,
        ),
        (
            principal("ecosystem", "api:app-c"),
            "shipping",
            OutboundError::RefNotAllowed,
        ),
        // Principals the broker has no client for: unknown audience, or the right audience
        // in another realm.
        (
            principal("ecosystem", "api:app-z"),
            "shipping",
            OutboundError::ClientNotRegistered,
        ),
        (
            principal("admin", "api:app-a"),
            "shipping",
            OutboundError::ClientNotRegistered,
        ),
        (
            principal("admin", "api:app-a"),
            "billing",
            OutboundError::ClientNotRegistered,
        ),
    ];
    let mut observable = String::new();
    for (caller, name, expected) in &refused {
        let error = fixture
            .broker
            .send(caller, call(name, "/v1/shipments"))
            .await
            .unwrap_err();
        assert_eq!(error, *expected, "{} {name}", caller.aud);
        assert_eq!(error.status(), StatusCode::FORBIDDEN);
        let event = fixture.audit.last();
        assert_eq!(event.event_type, "outbound.dispatch_refused");
        assert_eq!(event.outcome, AuditOutcome::Deny);
        // Names the caller made up are not copied into the log.
        assert_eq!(
            event.metadata.contains_key("client_id"),
            *expected != OutboundError::ClientNotRegistered
        );
        if *expected == OutboundError::ProviderNotRegistered {
            assert!(!event.metadata.contains_key("provider"));
        }
        write!(observable, "{error} {error:?}").unwrap();
    }
    // Neither the secret store nor the provider is touched.
    assert_eq!(fixture.fetches(), 0);
    assert_eq!(fixture.transport.sent(), 0);
    assert_eq!(fixture.audit.events().len(), refused.len());

    // The one client whose list holds the payments secret may use it.
    let app_b = principal("ecosystem", "api:app-b");
    let result = fixture.broker.send(&app_b, call("payments", "/v1")).await;
    assert_eq!(result.unwrap_err(), OutboundError::SecretUnavailable);
    assert_eq!(fixture.audit.last().metadata["client_id"], "app-b");
    assert_no_plaintext(&format!("{observable} {:?}", fixture.audit.events()));
}

#[tokio::test]
async fn broker_refuses_targets_that_leave_the_provider() {
    let fixture = fixture();
    let too_long = format!("/{}", "a".repeat(2048));
    let targets = [
        "",
        "v1/shipments",
        "//evil.example/v1",
        "https://evil.example/v1",
        "@evil.example/v1",
        ".evil.example/v1",
        ":8443/v1",
        "/v1/../../admin",
        "/v1/./secrets",
        "/v1/%2e%2e/admin",
        "/v1/%2E%2E%2Fadmin",
        "/v1/a%5cb",
        "/v1\\admin",
        "/v1/shipments#fragment",
        "/v1/ship ments",
        "/v1/shipments\r\nx-evil: 1",
        "/v1/shipments\u{0}",
        "/v1/배송",
        too_long.as_str(),
    ];
    for target in targets {
        let error = fixture.send(call("shipping", target)).await.unwrap_err();
        assert_eq!(error, OutboundError::InvalidRequest, "{target:?}");
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
        let event = fixture.audit.last();
        assert_eq!(event.event_type, "outbound.dispatch_refused");
        assert!(!event.metadata.contains_key("path"));
    }
    assert_eq!(fixture.fetches(), 0);
    assert_eq!(fixture.transport.sent(), 0);
}

// Blocker 4 (re-audit): credentials, target, framing and hop-by-hop headers are not the
// caller's to set.
#[tokio::test]
async fn broker_refuses_every_forbidden_request_header() {
    let fixture = fixture();
    let forbidden = [
        "Host",
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Keep-Alive",
        "Proxy-Authenticate",
        "Proxy-Authorization",
        "Proxy-Connection",
        "Proxy-Anything-Else",
        "TE",
        "Trailer",
        "Upgrade",
        "Authorization",
        "Cookie",
    ];
    for header in forbidden {
        // Whatever the letter case, and for both header schemes.
        for spelling in [
            header.to_owned(),
            header.to_ascii_lowercase(),
            header.to_ascii_uppercase(),
        ] {
            for provider in ["shipping", "shipping-v1"] {
                let mut request = call(provider, "/v1/shipments");
                request.headers.insert(
                    HeaderName::from_bytes(spelling.as_bytes()).unwrap(),
                    HeaderValue::from_static("attacker-value"),
                );
                let error = fixture.send(request).await.unwrap_err();
                assert_eq!(error, OutboundError::InvalidRequest, "{spelling}");
                assert_eq!(error.status(), StatusCode::BAD_REQUEST);
                assert_eq!(fixture.audit.last().outcome, AuditOutcome::Deny);
            }
        }
    }
    // The provider's own key header, in any case; on the Bearer provider it is just a header.
    for spelling in ["x-api-key", "X-Api-Key", "X-API-KEY"] {
        let request = |provider| {
            let mut request = call(provider, "/v1/shipments");
            request.headers.insert(
                HeaderName::from_bytes(spelling.as_bytes()).unwrap(),
                HeaderValue::from_static("attacker-value"),
            );
            request
        };
        assert_eq!(
            fixture.send(request("shipping-v1")).await,
            Err(OutboundError::InvalidRequest),
            "{spelling}"
        );
        assert_eq!(fixture.fetches(), 0);
        assert_eq!(fixture.transport.sent(), 0);
        assert!(fixture.send(request("shipping")).await.is_ok());
        fixture.secrets.fetches.store(0, Ordering::SeqCst);
        fixture.transport.sent.lock().unwrap().clear();
    }
}

// Blocker 5 (re-audit): only a fixed set of response headers reaches the app.
#[tokio::test]
async fn broker_returns_only_allow_listed_response_headers() {
    let fixture = fixture();
    let response = fixture
        .broker
        .send(&fixture.principal, call("shipping", "/headers"))
        .await
        .unwrap();
    let mut names: Vec<&str> = response.headers.keys().map(HeaderName::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "cache-control",
            "content-language",
            "content-type",
            "etag",
            "last-modified",
            "retry-after",
            "x-request-id",
        ]
    );
    assert_eq!(response.headers["x-request-id"], "req-1");
    assert_eq!(response.headers["retry-after"], "30");
    for stripped in [
        "set-cookie",
        "location",
        "www-authenticate",
        "authorization",
        "proxy-authenticate",
        "x-internal-debug",
        "server",
    ] {
        assert!(!response.headers.contains_key(stripped), "{stripped}");
    }
}

// Blocker 5 (re-audit): a body the broker cannot read as sent is not passed on.
#[tokio::test]
async fn broker_withholds_encoded_responses() {
    let fixture = fixture();
    for path in ["/gzip", "/identity", "/chunked"] {
        let error = fixture.send(call("shipping", path)).await.unwrap_err();
        assert_eq!(error, OutboundError::ResponseNotInspectable, "{path}");
        assert_eq!(error.status(), StatusCode::BAD_GATEWAY);
        let event = fixture.audit.last();
        assert_eq!(event.event_type, "outbound.dispatch_failed");
        assert_eq!(event.outcome, AuditOutcome::Error);
    }
}

// Blocker 5 (re-audit): the key coming back in any common encoding is caught.
#[tokio::test]
async fn broker_withholds_a_response_that_repeats_the_key_in_any_encoding() {
    // Cover all three length remainders at the minimum, as well as a longer key.
    let boundary = ">>>???~~~abc012345";
    for key in [&boundary[..16], &boundary[..17], boundary, PROVIDER_KEY] {
        check_reflections(key).await;
    }
}

#[tokio::test]
async fn broker_withholds_json_escaped_provider_keys() {
    for (key, form) in [
        (r#"p"ss\word-0123456789"#, "json-serde"),
        ("sample/encoded/credential-012345", "json-php"),
        ("Zm9v+YmFy/0123456789", "json-dotnet"),
        ("zzZZaaBBccDD1122", "json-unicode"),
    ] {
        let fixture = fixture_with(MemoryAudit::with_capacity(usize::MAX), key);
        for place in ["echo-body", "echo-header"] {
            let result = fixture
                .send(call("shipping", &format!("/{place}/{form}")))
                .await;
            assert_eq!(
                result,
                Err(OutboundError::ResponseExposedSecret),
                "{place} {form}"
            );
        }
    }
}

#[tokio::test]
async fn broker_preserves_escaped_responses_without_the_key() {
    let fixture = fixture();
    let response = fixture
        .broker
        .send(&fixture.principal, call("shipping", "/escaped"))
        .await
        .unwrap();
    assert_eq!(response.body, ESCAPED_RESPONSE);
}

async fn check_reflections(key: &'static str) {
    let fixture = fixture_with(MemoryAudit::with_capacity(usize::MAX), key);
    let mut observable = String::new();
    for (form, _) in reflections(key) {
        for place in ["echo-body", "echo-header", "echo-internal"] {
            for provider in ["shipping", "shipping-v1"] {
                let result = fixture
                    .send(call(provider, &format!("/{place}/{form}")))
                    .await;
                assert_eq!(
                    result,
                    Err(OutboundError::ResponseExposedSecret),
                    "{provider} {place} {form}, key length {}",
                    key.len()
                );
                assert_eq!(fixture.audit.last().event_type, "outbound.dispatch_failed");
                write!(observable, "{result:?}").unwrap();
            }
        }
    }
    assert_eq!(
        OutboundError::ResponseExposedSecret.status(),
        StatusCode::BAD_GATEWAY
    );
    assert!(!format!("{observable} {:?}", fixture.audit.events()).contains(key));

    // An ordinary response is not mistaken for one.
    assert!(
        fixture
            .send(call("shipping", "/v1/shipments"))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn broker_rejects_short_or_non_graphic_keys_before_dispatch() {
    for key in [
        "x",
        "xy",
        "xyz",
        "123456789abcdef",
        "123456789abcdef ",
        "123456789abcdef\t",
        "123456789abcdefé",
    ] {
        let fixture = fixture_with(MemoryAudit::with_capacity(usize::MAX), key);
        for provider in ["shipping", "shipping-v1"] {
            assert_eq!(
                fixture.send(call(provider, "/v1")).await,
                Err(OutboundError::UnusableSecret)
            );
        }
        assert_eq!(fixture.transport.sent(), 0);
    }
}

#[tokio::test]
async fn broker_failures_do_not_reveal_the_key() {
    let fixture = fixture();
    let cases = [
        ("down", "/v1", OutboundError::SecretUnavailable, 0),
        ("missing", "/v1", OutboundError::SecretUnavailable, 0),
        // A key that would smuggle a second header is refused, not sent.
        ("multiline", "/v1", OutboundError::UnusableSecret, 0),
        ("empty", "/v1", OutboundError::UnusableSecret, 0),
        (
            "shipping",
            "/unreachable",
            OutboundError::TransportFailed,
            1,
        ),
    ];
    let mut observable = String::new();
    for (provider, path, expected, sent) in cases {
        let error = fixture.send(call(provider, path)).await.unwrap_err();
        assert_eq!(error, expected, "{provider}");
        assert!(error.status().is_server_error());
        let event = fixture.audit.last();
        assert_eq!(event.event_type, "outbound.dispatch_failed");
        assert_eq!(event.outcome, AuditOutcome::Error);
        assert_eq!(fixture.transport.sent(), sent, "{provider}");
        write!(observable, "{error} {error:?}").unwrap();
    }
    assert_no_plaintext(&format!("{observable} {:?}", fixture.audit.events()));
}

#[test]
fn outbound_origins_are_https_hosts_and_nothing_else() {
    for valid in [
        "https://api.shipping.example",
        "https://api.shipping.example:8443",
    ] {
        let origin = OutboundOrigin::new(valid).unwrap();
        assert_eq!(format!("https://{}", origin.authority()), valid);
    }
    for invalid in [
        "",
        "api.shipping.example",
        "http://api.shipping.example",
        "https://",
        "https://api.shipping.example/",
        "https://api.shipping.example/v1",
        "https://api.shipping.example?x=1",
        "https://user:pw@api.shipping.example",
        "https://api.shipping.example@evil.example",
        "https://api.shipping.example:",
        "https://api.shipping.example:https",
        "https://API.shipping.example",
        "https://api..example",
        "https://-api.example",
        "https://api.shipping.example evil.example",
        "https://[::1]",
    ] {
        assert!(OutboundOrigin::new(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn outbound_key_refs_are_names_not_secrets() {
    for valid in [SHIPPING_REF, "secret://cell-kr/payments/v2.key_1"] {
        assert_eq!(key_ref(valid).as_str(), valid);
    }
    for invalid in [
        "",
        "secret://",
        "cell-kr/provider-shipping-api",
        "https://cell-kr/provider-shipping-api",
        "secret://cell-kr//provider",
        "secret://cell-kr/../cell-eu/provider",
        "secret://cell-kr/provider?version=1",
        "secret://cell-kr/Provider",
        "secret://cell-kr/provider api",
        "plaintext-provider-key",
    ] {
        assert!(OutboundKeyRef::new(invalid).is_err(), "{invalid}");
    }
    assert!(OutboundKeyRef::new(format!("secret://{}", "a".repeat(250))).is_err());
}
