use sso_crypto::{SigningAlgorithm, VerificationPolicy};

use super::*;
use crate::webhook::tests::{header, receiver};
use crate::{LoopbackHttpTransport, WebhookRequest};

const ISSUER: &str = "https://sso.example.com/realms/main";
const AUDIENCE: &str = "https://receiver.example.com/caep";
const SUB: &str = "0190a5e2-7c1b-7cc3-9d5e-2f6a8b1c4d3e";
const TOKEN: &str = "rcv-b34r3r-T0K3N";
const CAEP: &str = "https://schemas.openid.net/secevent/caep/event-type/";
const T: i64 = 1_800_000_000;
const HOUR: Duration = Duration::from_secs(3600);
const REVOKED: SsfEvent = SsfEvent::SessionRevoked {};

fn at(unix: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(unix).unwrap()
}

fn realm(id: &str) -> RealmId {
    RealmId::new(id).unwrap()
}

/// A signer and the public key a receiver knows it by.
fn signer(algorithm: SigningAlgorithm) -> (SetSigner, Vec<VerifyingKey>) {
    let key = SigningKey::generate(algorithm).unwrap();
    let public = vec![key.verifying_key().clone()];
    (SetSigner::new(realm("main"), ISSUER, key).unwrap(), public)
}

type Stream = Result<SsfStreamConfig, SsfError>;

/// A stream that carries `events`, given by the last segment of their URIs.
fn stream_of(realm_id: &str, id: &str, url: &str, events: &str) -> Stream {
    let all = [
        EventType::SessionRevoked,
        EventType::CredentialChange,
        EventType::AssuranceLevelChange,
        EventType::TokenClaimsChange,
        EventType::Verification,
    ];
    let named = |kind: &EventType| events.split(' ').any(|name| kind.uri().ends_with(name));
    let endpoint = SsfPushEndpoint::new(url, PushAuth::None)?;
    let events = all.into_iter().filter(named);
    SsfStreamConfig::new(realm(realm_id), id, endpoint, AUDIENCE, events)
}

const ALL: &str = "session-revoked credential-change assurance-level-change token-claims-change";
const URL: &str = "https://93.184.216.34:8443/events";

fn stream() -> SsfStreamConfig {
    stream_of("main", "stream-1", URL, ALL).unwrap()
}

fn user(sub: &str) -> Subject {
    let (iss, sub) = (ISSUER.to_owned(), sub.to_owned());
    Subject::IssSub { iss, sub }
}

fn event(name: &str, payload: &Value) -> SsfEvent {
    serde_json::from_value(json!({ format!("{CAEP}{name}"): payload })).unwrap()
}

fn peek(token: &str) -> (Value, Value) {
    let part = |i: usize| jws::decode(token.split('.').nth(i).unwrap()).unwrap();
    let json = |i| serde_json::from_slice(&part(i)).unwrap();
    (json(0), json(1))
}

fn verify(token: &str, keys: &[VerifyingKey]) -> Result<ReceivedSet, SsfError> {
    verify_set(
        token,
        keys,
        (ISSUER, AUDIENCE),
        &JtiReplayCache::new(HOUR, 8),
        at(T),
    )
}

fn sign(subject: Subject, event: SsfEvent) -> Result<SignedSet, SsfError> {
    sign_for(&stream(), subject, event)
}

fn sign_for(
    stream: &SsfStreamConfig,
    subject: Subject,
    event: SsfEvent,
) -> Result<SignedSet, SsfError> {
    let (signer, _) = signer(SigningAlgorithm::EdDsa);
    SetBuilder::new(subject, event).sign(&signer, stream, at(T))
}

#[test]
fn a_set_has_the_rfc_8417_shape_and_round_trips_for_every_caep_event() {
    let payloads = [
        json!({}),
        json!({"credential_type": "fido2-roaming", "change_type": "revoke",
               "fido2_aaguid": "00000000-0000-0000-0000-000000000007"}),
        json!({"namespace": "NIST-AAL", "current_level": "nist-aal1",
               "previous_level": "nist-aal2", "change_direction": "decrease"}),
        json!({"claims": {"roles": ["billing:read"], "auth_time": 5}}),
    ];
    for algorithm in [SigningAlgorithm::EdDsa, SigningAlgorithm::Es256] {
        let (signer, keys) = signer(algorithm);
        for (name, mut payload) in ALL.split(' ').zip(payloads.clone()) {
            let (txn, event) = (Uuid::now_v7(), event(name, &payload));
            assert_eq!(event.event_type().uri(), format!("{CAEP}{name}"));
            let builder = SetBuilder {
                txn: Some(txn),
                occurred_at: Some(at(T - 10)),
                initiated_by: Some(InitiatingEntity::Policy),
                ..SetBuilder::new(user(SUB), event.clone())
            };
            let set = builder.sign(&signer, &stream(), at(T)).unwrap();
            payload["event_timestamp"] = json!(T - 10);
            payload["initiating_entity"] = json!("policy");
            let (header, claims) = peek(set.token());
            let (alg, kid) = (algorithm.as_str(), keys[0].kid());
            let typed = json!({"typ": "secevent+jwt", "alg": alg, "kid": kid});
            assert_eq!(header, typed);
            // The whole claim set: no `exp`, `nbf` or `sub`.
            let expected = json!({
                "iss": ISSUER, "aud": AUDIENCE, "iat": T, "jti": set.jti(), "txn": txn,
                "sub_id": {"format": "iss_sub", "iss": ISSUER, "sub": SUB},
                "events": { format!("{CAEP}{name}"): payload },
            });
            assert_eq!(claims, expected);

            let received = ReceivedSet {
                jti: set.jti().to_string(),
                issued_at: at(T),
                txn: Some(txn.to_string()),
                subject: user(SUB),
                event,
                occurred_at: Some(at(T - 10)),
                initiated_by: Some(InitiatingEntity::Policy),
            };
            assert_eq!(verify(set.token(), &keys).unwrap(), received);
            // The token verifier of this workspace does not take a SET for an access token.
            let policy = VerificationPolicy::new(ISSUER, AUDIENCE).unwrap();
            let as_token = keys[0].verify::<Value>(set.token(), &policy, at(T));
            assert_eq!(as_token.unwrap_err(), CryptoError::InvalidClaim("exp"));
        }
    }
}

#[test]
fn a_verification_event_is_about_the_stream_and_echoes_the_state() {
    let (signer, keys) = signer(SigningAlgorithm::EdDsa);
    let sign = |state| SetBuilder::verification(state).sign(&signer, &stream(), at(T));
    let uri = "https://schemas.openid.net/secevent/ssf/event-type/verification";
    for (state, payload) in [(None, json!({})), (Some("Vg=="), json!({"state": "Vg=="}))] {
        let state = state.map(str::to_owned);
        let set = sign(state.clone()).unwrap();
        let claims = peek(set.token()).1;
        assert_eq!(claims["events"], json!({ uri: payload }));
        let about = json!({"format": "opaque", "id": "stream-1"});
        assert_eq!(claims["sub_id"], about);
        let received = verify(set.token(), &keys).unwrap();
        assert_eq!(received.event, SsfEvent::Verification { state });
    }
    assert!(sign(Some("s".repeat(1025))).is_err());
}

#[test]
fn subjects_use_the_registered_formats() {
    let sid = json!({"format": "opaque", "id": "sid_01"});
    let owner = json!({"format": "iss_sub", "iss": ISSUER, "sub": SUB});
    let id = "sid_01".to_owned();
    let bare = json!({"format": "complex", "session": sid});
    let full = json!({"format": "complex", "session": sid, "user": owner});
    for (subject, expected) in [
        (user(SUB), &owner),
        (Subject::Opaque { id }, &sid),
        (Subject::session("sid_01", None), &bare),
        (Subject::session("sid_01", Some(user(SUB))), &full),
    ] {
        let set = sign(subject.clone(), REVOKED).unwrap();
        assert_eq!(&peek(set.token()).1["sub_id"], expected);
        let debug = format!("{subject:?}");
        assert!(!debug.contains("sid_01") && !debug.contains(SUB), "{debug}");
    }
    let nested = Subject::session("sid_01", Some(Subject::session("sid_02", None)));
    let refused = sign(nested, REVOKED);
    assert_eq!(refused, Err(SsfError::NotShareable("the subject")));
}

#[test]
fn personal_data_and_secrets_do_not_get_into_a_set() {
    let level = |namespace: &str, level: &str| {
        let payload = json!({"namespace": namespace, "current_level": level});
        event("assurance-level-change", &payload)
    };
    let claim =
        |name: &str, value: &Value| event("token-claims-change", &json!({"claims": {name: value}}));
    for value in "jane.smith@example.com|Jane Smith|+12065550123|206-555-0123|12065550123|\
        203.0.113.9|2001:db8::1|eyJhbGciOiJFZERTQSJ9.e30.c2ln||홍길동|a\nb"
        .split('|')
    {
        for refused in [
            sign(Subject::Opaque { id: value.into() }, REVOKED),
            sign(user(value), REVOKED),
            sign(Subject::session("sid_01", Some(user(value))), REVOKED),
            sign(user(SUB), level(value, "nist-aal1")),
            sign(user(SUB), level("NIST-AAL", value)),
            sign(user(SUB), claim("groups", &json!([value]))),
        ] {
            assert!(matches!(refused, Err(SsfError::NotShareable(_))), "{value}");
        }
    }
    // Profile claims and values that are no labels, then what this product issues.
    for (name, value, shared) in [
        ("email", json!("x"), false),
        ("roles", json!({"email": "x"}), false),
        ("auth_time", json!("yesterday"), false),
        ("auth_time", json!(T), true),
        ("scope", json!("openid orders:read"), true),
        ("acr", json!("urn:example:acr:2"), true),
    ] {
        let set = sign(user(SUB), claim(name, &value));
        assert_eq!(set.is_ok(), shared, "{name} {value}");
    }
    let pairwise = "w5b8sPbJ3kq1-_uXv0eVYQm1m4bL2b0m5r7Yc9xTt1A";
    assert!(sign(user(pairwise), REVOKED).is_ok());

    let unknown = json!({"credential_type": "retina", "change_type": "create"});
    let none = event("token-claims-change", &json!({"claims": {}}));
    for event in [event("credential-change", &unknown), none] {
        assert!(sign(user(SUB), event).is_err());
    }
}

/// Claims of a SET another issuer could send.
fn foreign_claims() -> Value {
    json!({
        "iss": ISSUER, "aud": ["other", AUDIENCE], "iat": T, "jti": "set-1", "unknown": true,
        "sub_id": {"format": "iss_sub", "iss": ISSUER, "sub": "jane.smith@example.com"},
        "events": { format!("{CAEP}credential-change"): {
            "credential_type": "retina", "change_type": "create",
            "friendly_name": "Jane's key", "reason_admin": {"en": "enrolled"},
        }},
    })
}

/// `claim | value | error`; `~` stands for the CAEP base URI.
const BAD_CLAIMS: &str = r#"
exp | 1900000000 | Crypto(InvalidClaim("exp"))
exp | null | Crypto(InvalidClaim("exp"))
sub | "x" | Crypto(InvalidClaim("sub"))
iss | "https://evil.example" | Crypto(InvalidIssuer)
aud | "other" | Crypto(InvalidAudience)
aud | [] | Crypto(InvalidAudience)
iat | "now" | Crypto(InvalidClaim("claims"))
iat | 1800000061 | OutsideWindow
iat | 1799996399 | OutsideWindow
jti | "" | Crypto(InvalidClaim("jti"))
sub_id | null | UnsupportedSubject
sub_id | {"format": "email", "email": "jane@example.com"} | UnsupportedSubject
sub_id | {"format": "opaque", "id": ""} | UnsupportedSubject
sub_id | {"format": "complex", "user": {"format": "opaque", "id": "x"}} | UnsupportedSubject
events | [] | Crypto(InvalidClaim("claims"))
events | {} | UnsupportedEvent
events | {"https://example.com/x": {}} | UnsupportedEvent
events | {"~session-revoked": {}, "~token-claims-change": {"claims": {"a": 1}}} | UnsupportedEvent
events | {"~session-revoked": []} | Crypto(InvalidClaim("claims"))
events | {"~session-revoked": {"event_timestamp": "x"}} | Crypto(InvalidClaim("event context"))
events | {"~session-revoked": {"initiating_entity": "x"}} | Crypto(InvalidClaim("event context"))
events | {"~credential-change": {"credential_type": "pin"}} | UnsupportedEvent
events | {"~token-claims-change": {"claims": {}}} | UnsupportedEvent
events | {"~token-claims-change": {}} | UnsupportedEvent"#;

#[test]
fn verify_set_checks_every_claim() {
    let (signer, keys) = signer(SigningAlgorithm::Es256);
    let check = |name: &str, value: Value| {
        let mut claims = foreign_claims();
        claims[name] = value;
        verify(&jws::sign(&signer.key, &claims).unwrap(), &keys)
    };
    // Unknown members and an unknown credential type are tolerated, and not printed.
    let received = check("unknown", json!(1)).unwrap();
    let unknown = json!({"credential_type": "retina", "change_type": "create"});
    assert_eq!(received.event, event("credential-change", &unknown));
    assert!(!format!("{received:?}").contains("jane"));
    for edge in [T + 60, T - 3600] {
        assert!(check("iat", json!(edge)).is_ok(), "{edge}");
    }
    for line in BAD_CLAIMS.trim().lines() {
        let fields: Vec<&str> = line.split(" | ").collect();
        let value = serde_json::from_str(&fields[1].replace('~', CAEP)).unwrap();
        let refused = check(fields[0], value).unwrap_err();
        assert_eq!(format!("{refused:?}"), fields[2], "{line}");
    }
}

/// Header members to replace, and the error; `~` stands for the other algorithm.
const BAD_HEADERS: &str = r#"{"typ": "JWT"} | WrongType
{"typ": null} | WrongType
{"alg": "none"} | Crypto(AlgorithmNotAllowed)
{"alg": "HS256"} | Crypto(AlgorithmNotAllowed)
{"alg": "~"} | Crypto(AlgorithmMismatch)
{"kid": null} | Crypto(MissingKid)
{"kid": "x"} | Crypto(UnknownKid)
{"crit": ["x"]} | Crypto(UnsupportedCriticalHeader)
{"typ": "application/SECEVENT+jwt"} | Crypto(InvalidSignature)"#;

#[test]
fn verify_set_checks_type_algorithm_key_and_signature() {
    for (algorithm, other) in [
        (SigningAlgorithm::EdDsa, "ES256"),
        (SigningAlgorithm::Es256, "EdDSA"),
    ] {
        let (signer, keys) = signer(algorithm);
        let set = SetBuilder::new(user(SUB), REVOKED);
        let set = set.sign(&signer, &stream(), at(T)).unwrap();
        let parts: Vec<&str> = set.token().split('.').collect();
        let (good, payload, signature) = (parts[0], parts[1], parts[2]);
        let refusal = |token: &str| format!("{:?}", verify(token, &keys).unwrap_err());
        for line in BAD_HEADERS.lines() {
            let (members, error) = line.split_once(" | ").unwrap();
            let mut header = peek(set.token()).0;
            let members: Value = serde_json::from_str(&members.replace('~', other)).unwrap();
            for (name, value) in members.as_object().unwrap() {
                header[name] = value.clone();
            }
            let header = jws::encode(header.to_string().as_bytes());
            let reheaded = format!("{header}.{payload}.{signature}");
            assert_eq!(refusal(&reheaded), error, "{line}");
        }
        let jwt = signer.key.sign(&foreign_claims()).unwrap();
        assert_eq!(refusal(&jwt), "WrongType");
        let forged = jws::encode(foreign_claims().to_string().as_bytes());
        for rest in [format!("{forged}.{signature}"), format!("{payload}.")] {
            let token = format!("{good}.{rest}");
            assert_eq!(refusal(&token), "Crypto(InvalidSignature)");
        }
        for malformed in ["", "a.b", "a.b.c", "a.b.c.d"] {
            assert_eq!(refusal(malformed), "Crypto(MalformedToken)");
        }
        assert_eq!(refusal(&"a".repeat(MAX_SET_BYTES + 1)), "TooLarge");
    }
}

#[test]
fn a_set_is_accepted_once_and_the_cache_is_bounded() {
    let (signer, keys) = signer(SigningAlgorithm::EdDsa);
    let replay = JtiReplayCache::new(HOUR, 2);
    let receive = |jti: &str, iat: i64, now: i64, valid: bool| {
        let mut claims = foreign_claims();
        (claims["jti"], claims["iat"]) = (json!(jti), json!(iat));
        if !valid {
            claims["events"] = json!({});
        }
        let token = jws::sign(&signer.key, &claims).unwrap();
        verify_set(&token, &keys, (ISSUER, AUDIENCE), &replay, at(now)).map(|set| set.jti)
    };
    let last = T + 3600;
    // A SET that fails a check does not use up its `jti`.
    let invalid = receive("set-1", T, T, false);
    assert_eq!(invalid, Err(SsfError::UnsupportedEvent));
    assert_eq!(receive("set-1", T, T, true).unwrap(), "set-1");
    // At once, at the last second of the window, and signed again with a new `iat`.
    for (iat, now) in [(T, T), (T, last), (last, last)] {
        let again = receive("set-1", iat, now, true);
        assert_eq!(again, Err(SsfError::Replayed));
    }
    let late = receive("set-1", T, last + 1, true);
    assert_eq!(late, Err(SsfError::OutsideWindow));
    // Full: refused, not forgotten. Room appears once an entry leaves the window.
    assert!(receive("set-2", T + 10, T + 10, true).is_ok());
    let full = receive("set-3", T + 10, T + 10, true);
    assert_eq!(full, Err(SsfError::ReplayCacheFull));
    assert!(receive("set-3", last + 1, last + 1, true).is_ok());
    let again = receive("set-2", T + 10, last + 1, true);
    assert_eq!(again, Err(SsfError::Replayed));
}

#[test]
fn metadata_is_the_ssf_configuration_document() {
    let urls = ["jwks.json", "ssf/stream", "ssf/verify"].map(|p| format!("{ISSUER}/{p}"));
    let [jwks, config, verify] = urls.each_ref().map(String::as_str);
    let build = |issuer: &str| SsfTransmitterMetadata::new(issuer, jwks, config, verify);
    let expected = json!({
        "spec_version": "1_0", "issuer": ISSUER, "jwks_uri": jwks,
        "delivery_methods_supported": ["urn:ietf:rfc:8935"],
        "configuration_endpoint": config, "verification_endpoint": verify,
    });
    let well_known = "/.well-known/ssf-configuration";
    let metadata = build(ISSUER).unwrap();
    assert_eq!(serde_json::to_value(&metadata).unwrap(), expected);
    let path = metadata.well_known_path();
    assert_eq!(path, format!("{well_known}/realms/main"));
    for root in ["https://sso.example.com", "https://sso.example.com/"] {
        assert_eq!(build(root).unwrap().well_known_path(), well_known);
    }
    for bad in "http://a.example|https://|https:///x|https://a@b.example|https://a.example?x|\
        https://a.example#x|"
        .split('|')
    {
        assert!(build(bad).is_err(), "{bad}");
        assert!(SsfTransmitterMetadata::new(ISSUER, bad, config, verify).is_err());
        assert!(SsfTransmitterMetadata::new(ISSUER, jwks, bad, verify).is_err());
        assert!(SsfTransmitterMetadata::new(ISSUER, jwks, config, bad).is_err());
    }
}

#[test]
fn the_manager_keeps_the_streams_of_one_realm() {
    let make = |realm_id: &str, id: &str, events: &str| stream_of(realm_id, id, URL, events);
    let mut manager = SsfStreamManager::new(realm("main"));
    let both = "session-revoked credential-change";
    for (realm_id, id, events, expected) in [
        ("main", "a", "session-revoked", Ok(())),
        ("main", "b", both, Ok(())),
        ("main", "a", both, Err(SsfError::DuplicateStream)),
        ("other", "c", both, Err(SsfError::StreamMismatch)),
    ] {
        let stream = make(realm_id, id, events).unwrap();
        assert_eq!(manager.add(stream), expected);
    }

    let ids = |manager: &SsfStreamManager, kind| {
        let ids = manager.subscribers(kind).map(SsfStreamConfig::stream_id);
        ids.collect::<String>()
    };
    assert_eq!(ids(&manager, EventType::SessionRevoked), "ab");
    assert_eq!(ids(&manager, EventType::CredentialChange), "b");
    assert_eq!(ids(&manager, EventType::Verification), "ab");
    manager.set_status("a", StreamStatus::Paused).unwrap();
    manager.set_status("b", StreamStatus::Disabled).unwrap();
    assert_eq!(manager.get("a").unwrap().status(), StreamStatus::Paused);
    assert_eq!(ids(&manager, EventType::SessionRevoked), "a");
    let unknown = manager.set_status("z", StreamStatus::Enabled);
    assert_eq!(unknown, Err(SsfError::UnknownStream));
    assert!(manager.remove("a").is_some() && manager.get("a").is_none());

    // The verification event alone is no subscription, and a stream id is opaque.
    assert!(make("main", "d", "verification").is_err());
    assert!(make("main", "ops@example.com", both).is_err());
    // A signer of another realm, and an event nobody asked for.
    let (signer, _) = signer(SigningAlgorithm::EdDsa);
    let builder = SetBuilder::new(user(SUB), REVOKED);
    let sign = |stream: Stream| builder.sign(&signer, &stream.unwrap(), at(T));
    let foreign = sign(make("other", "c", both));
    assert_eq!(foreign, Err(SsfError::StreamMismatch));
    let unasked = sign(make("main", "a", "credential-change"));
    assert_eq!(unasked, Err(SsfError::NotSubscribed));
}

fn bearer(token: &str) -> PushAuth {
    PushAuth::Bearer(SecretBytes::from_slice(token.as_bytes()))
}

/// Pushes to a loopback receiver that answers `statuses` and is gone afterwards.
async fn push(
    statuses: &'static [u16],
    set: &SignedSet,
    auth: PushAuth,
) -> (SsfDeliveryReceipt, Vec<(String, Vec<u8>)>) {
    let (url, received) = receiver(statuses).await;
    let mut stream = stream();
    // The stream the SET was signed for, with an endpoint of the test.
    stream.generation = set.generation;
    stream.endpoint = SsfPushEndpoint::loopback_test(&url, auth).unwrap();
    let dispatcher = WebhookDispatcher::new(LoopbackHttpTransport);
    let dispatcher = dispatcher.with_retry(3, Duration::from_millis(1));
    let transmitter = SsfPushTransmitter::new(dispatcher);
    let receipt = transmitter.push(&stream, set, at(T)).await.unwrap();
    (receipt, received.await.unwrap())
}

#[tokio::test]
async fn a_push_is_an_rfc_8935_request_and_202_is_acceptance() {
    let set = sign(user(SUB), REVOKED).unwrap();
    let (receipt, requests) = push(&[202], &set, bearer(TOKEN)).await;
    let expected = json!({
        "stream_id": "stream-1", "jti": set.jti(), "outcome": "accepted", "status": 202,
        "attempts": 1, "set_sha256": hex(&sha256(set.token().as_bytes())),
    });
    assert_eq!(serde_json::to_value(&receipt).unwrap(), expected);
    let (head, body) = &requests[0];
    assert_eq!(header(head, "Content-Type"), "application/secevent+jwt");
    assert_eq!(header(head, "Accept"), "application/json");
    assert_eq!(header(head, "Authorization"), format!("Bearer {TOKEN}"));
    assert_eq!(body, set.token().as_bytes());
    // The same SET again: the same receipt.
    assert_eq!(push(&[202], &set, PushAuth::None).await.0, receipt);

    let secret = || SecretBytes::from_slice(b"hmac-0123456789abcdef0123456789abcdef");
    let (_, requests) = push(&[202], &set, PushAuth::HmacSignature(secret())).await;
    let (head, body) = &requests[0];
    let expected = signature(&secret(), T, body);
    assert_eq!(header(head, "X-RustSSO-Signature"), expected);
    assert!(!head.contains("Authorization"));
}

#[tokio::test]
async fn only_429_5xx_and_silence_are_retried() {
    use DeliveryOutcome::{Accepted, Exhausted, Rejected};
    let set = sign(user(SUB), REVOKED).unwrap();
    // `200` and `204` are not the acknowledgement RFC 8935 asks for.
    let refusals: [&[u16]; 7] = [&[400], &[401], &[404], &[302], &[307], &[200], &[204]];
    let others: [(&[u16], _); 4] = [
        (&[503, 429, 202], Accepted),
        (&[503, 503, 503], Exhausted),
        (&[500, 503, 429], Exhausted),
        (&[], Exhausted),
    ];
    for (statuses, outcome) in refusals
        .map(|one| (one, Rejected))
        .into_iter()
        .chain(others)
    {
        let (receipt, requests) = push(statuses, &set, bearer(TOKEN)).await;
        let attempts = if outcome == Rejected { 1 } else { 3 };
        let end = (receipt.outcome, receipt.status, receipt.attempts);
        assert_eq!(
            end,
            (outcome, statuses.last().copied(), attempts),
            "{statuses:?}"
        );
        assert_eq!(requests.len(), statuses.len());
        assert!(requests.iter().all(|request| request == &requests[0]));
    }
}

/// Answers 202 and records the pinned address, the scheme and the host.
#[derive(Default)]
struct Recording(Mutex<Vec<String>>);

impl WebhookTransport for &Recording {
    async fn post(&self, request: &WebhookRequest<'_>) -> Result<u16, String> {
        let seen = format!("{} {} {}", request.addr, request.https, request.host);
        self.0.lock().unwrap().push(seen);
        Ok(std::future::ready(202).await)
    }
}

#[tokio::test]
async fn a_push_goes_nowhere_but_to_the_enabled_stream_it_was_signed_for() {
    let mut target = stream();
    let set = sign_for(&target, user(SUB), REVOKED).unwrap();
    let posted = Recording::default();
    let transmitter = SsfPushTransmitter::new(WebhookDispatcher::new(&posted));
    for url in "http://receiver.example.com/|https://user:pw@receiver.example.com/|\
        https://127.0.0.1/|https://10.0.0.5/|https://169.254.169.254/latest/meta-data/|\
        https://[::1]/|https://[fd00:ec2::254]/|https://localhost/|https://a.example/\r\nX: 1"
        .split('|')
    {
        let refused = match stream_of("main", "stream-1", url, ALL) {
            Ok(mut stream) => {
                stream.generation = set.generation;
                transmitter.push(&stream, &set, at(T)).await.unwrap_err()
            }
            Err(refused) => refused,
        };
        assert!(matches!(refused, SsfError::Endpoint(_)), "{url}");
    }
    for status in [StreamStatus::Paused, StreamStatus::Disabled] {
        target.status = status;
        let refused = transmitter.push(&target, &set, at(T)).await;
        assert_eq!(refused, Err(SsfError::StreamNotEnabled(status)));
    }
    for (realm_id, id) in [("other", "stream-1"), ("main", "stream-2")] {
        let other = stream_of(realm_id, id, URL, ALL).unwrap();
        let refused = transmitter.push(&other, &set, at(T)).await;
        assert_eq!(refused, Err(SsfError::StreamMismatch));
    }
    let mut other = stream_of("main", "stream-1", URL, "credential-change").unwrap();
    other.generation = set.generation;
    let refused = transmitter.push(&other, &set, at(T)).await;
    assert_eq!(refused, Err(SsfError::NotSubscribed));
    assert!(posted.0.lock().unwrap().is_empty());

    target.status = StreamStatus::Enabled;
    let receipt = transmitter.push(&target, &set, at(T)).await.unwrap();
    assert_eq!(receipt.outcome, DeliveryOutcome::Accepted);
    let seen = posted.0.lock().unwrap().clone();
    assert_eq!(seen, ["93.184.216.34:8443 true 93.184.216.34"]);
}

#[tokio::test]
async fn a_set_that_waited_for_one_stream_does_not_go_to_the_next_of_that_id() {
    let posted = Recording::default();
    let transmitter = SsfPushTransmitter::new(WebhookDispatcher::new(&posted));
    let mut manager = SsfStreamManager::new(realm("main"));
    manager.add(stream()).unwrap();
    let queued = sign_for(manager.get("stream-1").unwrap(), user(SUB), REVOKED).unwrap();

    // Another receiver under the same realm and id, and then one that is the same in every
    // word: what was queued before it was set up is not for it either.
    let elsewhere = "https://93.184.216.35/events";
    let endpoint = SsfPushEndpoint::new(elsewhere, PushAuth::None).unwrap();
    let kinds = [EventType::SessionRevoked];
    let other = "https://other.example.com";
    let other = SsfStreamConfig::new(realm("main"), "stream-1", endpoint, other, kinds).unwrap();
    let mut last = 0;
    for next in [other, stream()] {
        assert!(next.generation > last);
        last = next.generation;
        manager.remove("stream-1").unwrap();
        manager.add(next).unwrap();
        let current = manager.get("stream-1").unwrap();
        let refused = transmitter.push(current, &queued, at(T)).await;
        assert_eq!(refused, Err(SsfError::StreamMismatch));
    }
    // Nor to another audience, whatever its number is.
    let mut current = stream();
    current.generation = queued.generation;
    current.audience = "https://other.example.com".to_owned();
    let refused = transmitter.push(&current, &queued, at(T)).await;
    assert_eq!(refused, Err(SsfError::StreamMismatch));
    assert!(posted.0.lock().unwrap().is_empty());

    let current = manager.get("stream-1").unwrap();
    let fresh = sign_for(current, user(SUB), REVOKED).unwrap();
    let receipt = transmitter.push(current, &fresh, at(T)).await.unwrap();
    assert_eq!(receipt.outcome, DeliveryOutcome::Accepted);
}

#[test]
fn secrets_are_checked_and_never_printed() {
    let url = "https://receiver.example.com/hooks/P4TH?key=s3cret";
    for token in ["", "a b", "a\r\nX-Injected: 1", "tök"] {
        let refused = SsfPushEndpoint::new(url, bearer(token)).unwrap_err();
        assert!(matches!(refused, SsfError::InvalidConfig(_)));
    }
    let short = PushAuth::HmacSignature(SecretBytes::new(vec![1; 31]));
    let refused = SsfPushEndpoint::new(url, short).unwrap_err();
    assert_eq!(refused, SsfError::Endpoint(WebhookError::WeakSecret));

    let mut stream = stream();
    stream.endpoint = SsfPushEndpoint::new(url, bearer(TOKEN)).unwrap();
    let debug = format!("{:?} {stream:?} {stream:#?}", bearer(TOKEN));
    assert!(debug.contains("https://receiver.example.com:443") && debug.contains("Bearer"));
    let bytes = format!("{:?}", TOKEN.as_bytes());
    for hidden in [TOKEN, &bytes, "P4TH", "s3cret"] {
        assert!(!debug.contains(hidden), "{debug}");
    }
}

#[test]
fn base64url_matches_rfc_4648_and_is_canonical() {
    let encoded = ["", "Zg", "Zm8", "Zm9v", "Zm9vYg", "Zm9vYmE", "Zm9vYmFy"];
    for (length, text) in encoded.into_iter().enumerate() {
        assert_eq!(jws::encode(&b"foobar"[..length]), text);
        assert_eq!(jws::decode(text).unwrap(), &b"foobar"[..length]);
    }
    let all: Vec<u8> = (0..=255).collect();
    assert_eq!(jws::decode(&jws::encode(&all)).unwrap(), all);
    // Padding, the standard alphabet, a lone character and stray trailing bits.
    for bad in ["Zg==", "+/8", "A", "Zm9vA", "Zh", "Zm9", "Z g"] {
        assert_eq!(jws::decode(bad), None, "{bad}");
    }
}
