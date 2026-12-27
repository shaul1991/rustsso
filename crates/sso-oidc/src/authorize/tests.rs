use std::collections::BTreeSet;

use axum::http::{StatusCode, header};
use sso_domain::{Audience, ClientId, ClientTier, CrossRegionAccess, RealmId, RegionPolicy, Scope};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::{AuthorizeRequest, Rejection, redirect_to, usable_session, validate};
use crate::client::RegisteredClient;
use crate::error::ErrorCode;
use crate::params::Params;
use crate::state::AuthenticatedSession;

const REDIRECT_URI: &str = "https://app.example.com/auth/callback";
/// 256 bytes, one more than a code may carry.
const LONG_NONCE: &str = concat!(
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
);
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

fn client(tier: ClientTier) -> RegisteredClient {
    RegisteredClient {
        client_id: ClientId::new("miniapp-commerce").unwrap(),
        tier,
        audience: Audience::new("api:miniapp-commerce").unwrap(),
        redirect_uris: vec![REDIRECT_URI.to_owned()],
        allowed_scopes: ["openid", "commerce:orders:read"]
            .into_iter()
            .map(|scope| Scope::new(scope).unwrap())
            .collect(),
        region_policy: RegionPolicy {
            supported_regions: BTreeSet::new(),
            allowed_countries: BTreeSet::new(),
            cross_region_access: CrossRegionAccess::Deny,
        },
        access_ttl_secs: 300,
        allowed_exchange_auds: BTreeSet::new(),
        auth_methods: vec!["passkey".to_owned()],
    }
}

/// Parameter overrides for [`request`]; a `None` value removes the parameter.
type Overrides<'a> = &'a [(&'a str, Option<&'a str>)];

/// A valid request with `overrides` applied.
fn request(overrides: Overrides<'_>) -> Result<AuthorizeRequest, Rejection> {
    request_for(&client(ClientTier::FirstParty), overrides)
}

fn request_for(
    client: &RegisteredClient,
    overrides: Overrides<'_>,
) -> Result<AuthorizeRequest, Rejection> {
    let mut pairs: Vec<(String, String)> = [
        ("response_type", "code"),
        ("client_id", "miniapp-commerce"),
        ("redirect_uri", REDIRECT_URI),
        ("scope", "openid commerce:orders:read"),
        ("state", "xyz"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]
    .into_iter()
    .filter(|(name, _)| !overrides.iter().any(|(overridden, _)| overridden == name))
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect();
    for (name, value) in overrides {
        if let Some(value) = value {
            pairs.push(((*name).to_owned(), (*value).to_owned()));
        }
    }
    validate(client, &Params::from_pairs(pairs).unwrap(), false)
}

fn redirected_error(result: Result<AuthorizeRequest, Rejection>) -> ErrorCode {
    match result {
        Err(Rejection::Redirect {
            redirect_uri,
            state,
            error,
        }) => {
            assert_eq!(redirect_uri, REDIRECT_URI);
            assert_eq!(state.as_deref(), Some("xyz"));
            error
        }
        other => panic!("expected an error redirect, got {other:?}"),
    }
}

#[test]
fn well_formed_request_is_accepted() {
    let request = request(&[
        ("nonce", Some("n-0S6")),
        ("max_age", Some("300")),
        (
            "acr_values",
            Some("urn:rustsso:acr:passkey urn:rustsso:acr:mfa"),
        ),
        ("ui_locales", Some("!! ja-JP ko")),
        ("prompt", Some("login")),
    ])
    .unwrap();
    assert_eq!(request.redirect_uri, REDIRECT_URI);
    assert_eq!(request.code_challenge, CHALLENGE);
    assert_eq!(request.scope.len(), 2);
    assert_eq!(request.nonce.as_deref(), Some("n-0S6"));
    assert_eq!(request.max_age, Some(Duration::seconds(300)));
    assert_eq!(request.acr_values.len(), 2);
    assert_eq!(request.locale.as_deref(), Some("ja-JP"));
    assert!(request.force_login);
}

/// `SEC-05`: anything but the registered string is a plain 400, never a redirect.
#[test]
fn sec_05_unregistered_redirect_uri_is_a_direct_400() {
    let attacks = [
        "https://evil.com/auth/callback",
        "https://app.example.com.evil.com/auth/callback",
        "https://evil.app.example.com/auth/callback",
        "https://app.example.com@evil.com/auth/callback",
        "https://evil.com@app.example.com/auth/callback",
        "https://app.example.com/auth/callback/../../evil",
        "https://app.example.com/auth/../auth/callback",
        "https://app.example.com/auth/callback/..",
        "https://app.example.com/auth/callback%2f..%2fevil",
        "https://app.example.com/auth/%2e%2e/callback",
        "https://app.example.com//auth/callback",
        "https://app.example.com/auth/callback#fragment",
        "https://app.example.com/auth/callback#",
        "https://app.example.com/auth/callback?next=https://evil.com",
        "https://app.example.com/auth/callback/",
        "https://app.example.com/auth/Callback",
        "https://APP.example.com/auth/callback",
        "https://app.example.com:443/auth/callback",
        "https://app.example.com/auth/callback\\@evil.com",
        "https://app.example.com/auth/callback evil",
        "https://app.example.com/auth/*",
        "http://app.example.com/auth/callback",
        "//evil.com/auth/callback",
        "/auth/callback",
        "javascript:alert(1)",
        "https://app.example.com/auth/callbac",
    ];
    let missing = [("redirect_uri", None)];
    let results = attacks
        .iter()
        .map(|uri| (*uri, request(&[("redirect_uri", Some(uri))])))
        .chain([("<missing>", request(&missing))]);
    for (uri, result) in results {
        match result {
            Err(Rejection::Direct(error)) => {
                assert_eq!(error.code, ErrorCode::InvalidRequest, "{uri}");
                let response = axum::response::IntoResponse::into_response(error);
                assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
                assert!(response.headers().get(header::LOCATION).is_none(), "{uri}");
            }
            other => panic!("{uri} must be refused without a redirect, got {other:?}"),
        }
    }
}

/// `SEC-05`: an open redirect cannot be smuggled in through a sloppy registration either.
#[test]
fn sec_05_wildcard_registration_is_never_honoured() {
    let mut sloppy = client(ClientTier::FirstParty);
    sloppy.redirect_uris = vec!["https://app.example.com/*".to_owned(), "*".to_owned()];
    for uri in [
        "https://app.example.com/*",
        "*",
        "https://app.example.com/anything",
    ] {
        let result = request_for(&sloppy, &[("redirect_uri", Some(uri))]);
        assert!(matches!(result, Err(Rejection::Direct(_))), "{uri}");
    }
}

/// `SEC-06`: only `S256` with a well-formed challenge gets past the endpoint.
#[test]
fn sec_06_pkce_must_be_s256_with_a_challenge() {
    let long = "a".repeat(44);
    let short = "a".repeat(42);
    let bad_alphabet = format!("{}+", "a".repeat(42));
    let attempts: [Overrides<'_>; 10] = [
        &[("code_challenge", None), ("code_challenge_method", None)],
        &[("code_challenge", None)],
        &[("code_challenge_method", None)],
        &[("code_challenge_method", Some("plain"))],
        &[("code_challenge_method", Some("s256"))],
        &[("code_challenge_method", Some("S256 plain"))],
        &[("code_challenge", Some(""))],
        &[("code_challenge", Some(&short))],
        &[("code_challenge", Some(&long))],
        &[("code_challenge", Some(&bad_alphabet))],
    ];
    for overrides in attempts {
        assert_eq!(
            redirected_error(request(overrides)),
            ErrorCode::InvalidRequest,
            "{overrides:?}"
        );
    }
}

#[test]
fn other_request_errors_go_back_to_the_registered_uri() {
    let cases: [(Overrides<'_>, ErrorCode); 10] = [
        (
            &[("response_type", Some("token"))],
            ErrorCode::UnsupportedResponseType,
        ),
        (
            &[("response_type", Some("code id_token"))],
            ErrorCode::UnsupportedResponseType,
        ),
        (
            &[("response_type", None)],
            ErrorCode::UnsupportedResponseType,
        ),
        (&[("scope", None)], ErrorCode::InvalidScope),
        (
            &[("scope", Some("openid admin:all"))],
            ErrorCode::InvalidScope,
        ),
        (
            &[("scope", Some("openid  commerce:orders:read"))],
            ErrorCode::InvalidScope,
        ),
        (&[("max_age", Some("-1"))], ErrorCode::InvalidRequest),
        (&[("max_age", Some("soon"))], ErrorCode::InvalidRequest),
        (
            &[("max_age", Some("99999999999"))],
            ErrorCode::InvalidRequest,
        ),
        (&[("nonce", Some(LONG_NONCE))], ErrorCode::InvalidRequest),
    ];
    for (overrides, expected) in cases {
        assert_eq!(
            redirected_error(request(overrides)),
            expected,
            "{overrides:?}"
        );
    }
}

#[test]
fn untrusted_third_party_client_gets_no_code() {
    let result = request_for(&client(ClientTier::ThirdPartyUntrusted), &[]);
    assert_eq!(redirected_error(result), ErrorCode::UnauthorizedClient);
}

fn session(realm: &str, age: Duration, acr: Option<&str>) -> AuthenticatedSession {
    AuthenticatedSession {
        realm: RealmId::new(realm).unwrap(),
        sub: Uuid::now_v7(),
        session_version: 1,
        auth_time: now() - age,
        acr: acr.map(str::to_owned),
        ip_country: None,
    }
}

fn now() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + Duration::days(20_000)
}

#[test]
fn session_must_exist_in_this_realm_and_meet_the_request() {
    let plain = request(&[]).unwrap();
    let recent = Duration::seconds(30);
    let check = |session, request: &AuthorizeRequest| {
        usable_session(session, "ecosystem", request, now()).map(|session| session.realm)
    };

    assert!(check(Some(session("ecosystem", recent, None)), &plain).is_ok());
    assert_eq!(check(None, &plain), Err(ErrorCode::LoginRequired));
    // SEC-01: an admin-realm session does not sign anyone in to the ecosystem realm.
    assert_eq!(
        check(Some(session("admin", recent, None)), &plain),
        Err(ErrorCode::LoginRequired)
    );
    assert_eq!(
        check(
            Some(session("ecosystem", Duration::seconds(-5), None)),
            &plain
        ),
        Err(ErrorCode::LoginRequired)
    );

    let fresh_only = request(&[("max_age", Some("60"))]).unwrap();
    assert!(check(Some(session("ecosystem", recent, None)), &fresh_only).is_ok());
    assert_eq!(
        check(
            Some(session("ecosystem", Duration::seconds(61), None)),
            &fresh_only
        ),
        Err(ErrorCode::LoginRequired)
    );

    let forced = request(&[("prompt", Some("login"))]).unwrap();
    assert_eq!(
        check(Some(session("ecosystem", recent, None)), &forced),
        Err(ErrorCode::LoginRequired)
    );

    let step_up = request(&[("acr_values", Some("urn:rustsso:acr:passkey"))]).unwrap();
    assert!(
        check(
            Some(session(
                "ecosystem",
                recent,
                Some("urn:rustsso:acr:passkey")
            )),
            &step_up
        )
        .is_ok()
    );
    for acr in [None, Some("urn:rustsso:acr:password")] {
        assert_eq!(
            check(Some(session("ecosystem", recent, acr)), &step_up),
            Err(ErrorCode::UnmetAuthenticationRequirements)
        );
    }
}

#[test]
fn redirect_percent_encodes_values_and_extends_an_existing_query() {
    let location = |response: axum::response::Response| {
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        response.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(
        location(redirect_to(
            REDIRECT_URI,
            &[("code", "a-b_c"), ("state", "x&y=z#f 한")]
        )),
        format!("{REDIRECT_URI}?code=a-b_c&state=x%26y%3Dz%23f%20%ED%95%9C")
    );
    assert_eq!(
        location(redirect_to(
            "https://app.example.com/cb?tenant=1",
            &[("error", "access_denied")]
        )),
        "https://app.example.com/cb?tenant=1&error=access_denied"
    );
}

#[test]
fn a_password_session_needs_a_client_that_takes_passwords() {
    let amr = |methods: &[&str]| methods.iter().map(|&m| m.to_owned()).collect::<Vec<_>>();
    let mut client = client(ClientTier::FirstParty);
    for (methods, password) in [
        (vec!["passkey", "password"], true),
        (vec!["passkey"], false),
        (vec!["passkey", "google"], false),
        (vec![], false),
    ] {
        client.auth_methods = amr(&methods);
        // A second factor does not make a passkey of it either.
        for session in [amr(&["pwd"]), amr(&["pwd", "otp", "mfa"])] {
            assert_eq!(client.accepts(&session), password, "{methods:?}");
        }
        assert!(client.accepts(&amr(&["hwk", "user"])), "{methods:?}");
    }
}

#[test]
fn a_federated_session_needs_a_client_that_takes_external_sign_ins() {
    let amr = |methods: &[&str]| methods.iter().map(|&m| m.to_owned()).collect::<Vec<_>>();
    let mut client = client(ClientTier::FirstParty);
    for (methods, federated) in [
        (vec!["passkey"], false),
        (vec!["passkey", "password", "sms_otp"], false),
        (vec![], false),
        (vec!["passkey", "google"], true),
        (vec!["b2b_oidc:corp"], true),
    ] {
        client.auth_methods = amr(&methods);
        assert!(client.accepts(&amr(&["pop", "user"])), "{methods:?}");
        // A second factor does not make a passkey of it.
        for session in [amr(&["fed"]), amr(&["fed", "mfa"])] {
            assert_eq!(client.accepts(&session), federated, "{methods:?}");
        }
    }
}
