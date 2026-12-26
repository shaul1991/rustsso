use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sso_crypto::{CryptoError, SigningAlgorithm, SigningKey};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{FederatedIdp, IdpProtocol, allowed_email, verify_id_token};
use crate::Error;
use crate::trust::KeyPin;

const ISSUER: &str = "https://login.partner.example";
const CLIENT_ID: &str = "rustsso-acme";
const NONCE: &str = "n-0S6_WzA2Mj";

const REALM: &str = "ecosystem";

/// A row of `REALM` with `config`, pinned to some key unless `config` says which.
fn from_row(
    fed_id: String,
    tenant_id: Uuid,
    protocol: &str,
    issuer_url: String,
    config: &Value,
) -> Result<FederatedIdp, Error> {
    let mut config = config.clone();
    if config.is_object() && config.get("key_pins").is_none() {
        config["key_pins"] = json!(["ab".repeat(32)]);
    }
    FederatedIdp::from_row(REALM, fed_id, tenant_id, protocol, issuer_url, &config)
}

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn idp() -> FederatedIdp {
    from_row(
        "acme".into(),
        Uuid::new_v4(),
        "oidc",
        ISSUER.into(),
        &json!({
            "client_id": CLIENT_ID,
            "allowed_domains": ["partner.example", "Partner.Example.ORG"],
            "jit_country": "KR",
        }),
    )
    .unwrap()
}

fn claims() -> Value {
    let now = now().unix_timestamp();
    json!({
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": "00u1a2b3c4",
        "email": "Kim@Partner.Example",
        "email_verified": true,
        "nonce": NONCE,
        "iat": now,
        "nbf": now,
        "exp": now + 300,
    })
}

fn with(change: impl FnOnce(&mut Value)) -> Value {
    let mut claims = claims();
    change(&mut claims);
    claims
}

fn without(claim: &str) -> Value {
    with(|claims| {
        claims.as_object_mut().unwrap().remove(claim);
    })
}

fn key() -> SigningKey {
    SigningKey::generate(SigningAlgorithm::Es256).unwrap()
}

fn rejection(key: &SigningKey, claims: &Value) -> CryptoError {
    let token = key.sign(claims).unwrap();
    match verify_id_token(&idp(), &[key.verifying_key().clone()], &token, NONCE, now()) {
        Err(Error::IdTokenRejected(reason)) => reason,
        other => panic!("expected a rejected token, got {:?}", other.map(|_| ())),
    }
}

#[test]
fn a_valid_id_token_yields_the_provider_subject_and_normalised_email() {
    for algorithm in [SigningAlgorithm::Es256, SigningAlgorithm::EdDsa] {
        let key = SigningKey::generate(algorithm).unwrap();
        let other = SigningKey::generate(algorithm).unwrap();
        let token = key.sign(&claims()).unwrap();
        // The right key is found among several by its kid.
        let keys = [other.verifying_key().clone(), key.verifying_key().clone()];
        let asserted = verify_id_token(&idp(), &keys, &token, NONCE, now()).unwrap();
        assert_eq!(asserted.provider_sub, "00u1a2b3c4");
        assert_eq!(asserted.email, "kim@partner.example");
        assert!(asserted.email_verified);
    }
}

// SEC-22: iss, aud, exp, nbf and nonce are all mandatory.
#[test]
fn every_required_claim_is_enforced() {
    let key = key();
    let now = now().unix_timestamp();
    let cases = [
        (without("iss"), CryptoError::InvalidClaim("iss")),
        (
            with(|c| c["iss"] = json!("https://login.attacker.example")),
            CryptoError::InvalidIssuer,
        ),
        (without("aud"), CryptoError::InvalidClaim("aud")),
        (
            with(|c| c["aud"] = json!("another-client")),
            CryptoError::InvalidAudience,
        ),
        (without("exp"), CryptoError::InvalidClaim("exp")),
        (with(|c| c["exp"] = json!(now)), CryptoError::TokenExpired),
        (without("nbf"), CryptoError::InvalidClaim("nbf")),
        (
            with(|c| c["nbf"] = json!(now + 1)),
            CryptoError::TokenNotYetValid,
        ),
        (without("nonce"), CryptoError::InvalidClaim("nonce")),
        (
            with(|c| c["nonce"] = json!("another-login")),
            CryptoError::InvalidClaim("nonce"),
        ),
        (
            with(|c| c["nonce"] = json!("")),
            CryptoError::InvalidClaim("nonce"),
        ),
        (
            with(|c| c["azp"] = json!("another-client")),
            CryptoError::InvalidClaim("azp"),
        ),
        (without("sub"), CryptoError::InvalidClaim("sub")),
        (
            with(|c| c["sub"] = json!("")),
            CryptoError::InvalidClaim("sub"),
        ),
        (without("email"), CryptoError::InvalidClaim("email")),
    ];
    for (claims, expected) in cases {
        assert_eq!(rejection(&key, &claims), expected, "{claims}");
    }
}

#[test]
fn tokens_of_unknown_keys_and_unlisted_algorithms_are_refused() {
    let (key, stranger) = (key(), key());
    let token = stranger.sign(&claims()).unwrap();
    let verify = |token: &str| match verify_id_token(
        &idp(),
        &[key.verifying_key().clone()],
        token,
        NONCE,
        now(),
    ) {
        Err(Error::IdTokenRejected(reason)) => reason,
        other => panic!("expected a rejected token, got {:?}", other.map(|_| ())),
    };
    assert_eq!(verify(&token), CryptoError::UnknownKid);
    assert_eq!(
        match verify_id_token(&idp(), &[], &token, NONCE, now()) {
            Err(Error::IdTokenRejected(reason)) => reason,
            _ => panic!("a token was accepted without any key"),
        },
        CryptoError::UnknownKid
    );

    let payload = URL_SAFE_NO_PAD.encode(claims().to_string());
    for alg in ["none", "HS256", "RS256", "PS256", "es256"] {
        let header = json!({ "alg": alg, "kid": key.kid(), "typ": "JWT" });
        let forged = format!("{}.{payload}.", URL_SAFE_NO_PAD.encode(header.to_string()));
        assert_eq!(verify(&forged), CryptoError::AlgorithmNotAllowed, "{alg}");
    }

    // A valid signature over a tampered payload.
    let signed = key.sign(&claims()).unwrap();
    let mut parts: Vec<&str> = signed.split('.').collect();
    let tampered = URL_SAFE_NO_PAD.encode(with(|c| c["sub"] = json!("victim")).to_string());
    parts[1] = &tampered;
    assert_eq!(verify(&parts.join(".")), CryptoError::InvalidSignature);
}

#[test]
fn a_login_needs_its_own_nonce() {
    let key = key();
    let token = key.sign(&claims()).unwrap();
    assert!(matches!(
        verify_id_token(&idp(), &[key.verifying_key().clone()], &token, "", now()),
        Err(Error::InvalidInput("nonce"))
    ));
}

// SEC-22: only the tenant's own e-mail domains.
#[test]
fn only_whitelisted_email_domains_are_accepted() {
    let idp = idp();
    for ok in [
        "kim@partner.example",
        "KIM@PARTNER.EXAMPLE",
        "lee@partner.example.org",
    ] {
        assert_eq!(allowed_email(&idp, ok).unwrap(), ok.to_ascii_lowercase());
    }
    for refused in [
        "kim@outsider.example",
        "kim@evil-partner.example",
        "kim@partner.example.evil.example",
        "kim@sub.partner.example",
        "kim@partner.example.",
        "kim@partner.example@evil.example",
        "kim@evil.example@partner.example",
        "@partner.example",
        "partner.example",
        "kim@",
        "",
        "kim@pärtner.example",
    ] {
        assert!(
            matches!(
                allowed_email(&idp, refused),
                Err(Error::EmailDomainNotAllowed)
            ),
            "{refused}"
        );
    }

    let key = key();
    let token = key
        .sign(&with(|c| c["email"] = json!("kim@outsider.example")))
        .unwrap();
    assert!(matches!(
        verify_id_token(&idp, &[key.verifying_key().clone()], &token, NONCE, now()),
        Err(Error::EmailDomainNotAllowed)
    ));
}

#[test]
fn an_absent_whitelist_allows_nobody() {
    let idp = from_row(
        "acme".into(),
        Uuid::new_v4(),
        "oidc",
        ISSUER.into(),
        &json!({ "client_id": CLIENT_ID, "jit_country": "KR" }),
    )
    .unwrap();
    assert!(idp.allowed_domains.is_empty());
    assert!(matches!(
        allowed_email(&idp, "kim@partner.example"),
        Err(Error::EmailDomainNotAllowed)
    ));
}

#[test]
fn stored_configuration_is_parsed_strictly() {
    let row = |protocol: &str, config: Value| {
        from_row(
            "acme".into(),
            Uuid::new_v4(),
            protocol,
            ISSUER.into(),
            &config,
        )
    };
    let saml = row(
        "saml2",
        json!({
            "jit_country": "DE",
            "allowed_domains": ["partner.example"],
            "sp_entity_id": "https://sso.example.com/realms/ecosystem",
            "acs_url": "https://sso.example.com/acs",
        }),
    )
    .unwrap();
    assert_eq!(saml.protocol, IdpProtocol::Saml2);
    assert_eq!(saml.provider(), "b2b_saml:acme");
    let sp = saml.saml.unwrap();
    // SAML is off unless `enable_saml` is literally `true`.
    assert!(!sp.enable_saml);
    assert_eq!(saml.trust.issuer, ISSUER);
    for enabled in [json!("true"), json!(1), Value::Null] {
        let config = json!({
            "jit_country": "DE", "enable_saml": enabled,
            "sp_entity_id": "sp", "acs_url": "https://sso.example.com/acs",
        });
        assert!(!row("saml2", config).unwrap().saml.unwrap().enable_saml);
    }
    assert_eq!(idp().provider(), "b2b_oidc:acme");

    for (protocol, config) in [
        ("oidc", json!({ "jit_country": "KR" })),
        ("oidc", json!({ "client_id": "", "jit_country": "KR" })),
        ("oidc", json!({ "client_id": "c" })),
        ("oidc", json!({ "client_id": "c", "jit_country": "Korea" })),
        (
            "oidc",
            json!({ "client_id": "c", "jit_country": "KR", "allowed_domains": "partner.example" }),
        ),
        (
            "oidc",
            json!({ "client_id": "c", "jit_country": "KR", "allowed_domains": ["*.example"] }),
        ),
        (
            "oidc",
            json!({ "client_id": "c", "jit_country": "KR", "allowed_domains": [""] }),
        ),
        (
            "saml2",
            json!({ "jit_country": "KR", "acs_url": "https://x" }),
        ),
        (
            "saml2",
            json!({
                "jit_country": "KR", "sp_entity_id": "sp", "acs_url": "https://x",
                "clock_skew_secs": -1,
            }),
        ),
        ("ldap", json!({ "client_id": "c", "jit_country": "KR" })),
    ] {
        assert!(
            matches!(row(protocol, config.clone()), Err(Error::InvalidConfig(_))),
            "{protocol} {config}"
        );
    }
    assert!(matches!(
        from_row(
            "a:b".into(),
            Uuid::new_v4(),
            "oidc",
            ISSUER.into(),
            &json!({ "client_id": "c", "jit_country": "KR" })
        ),
        Err(Error::InvalidConfig("fed_id"))
    ));
}

fn idp_trusting(audiences: &[&str]) -> FederatedIdp {
    from_row(
        "acme".into(),
        Uuid::new_v4(),
        "oidc",
        ISSUER.into(),
        &json!({
            "client_id": CLIENT_ID,
            "allowed_domains": ["partner.example"],
            "jit_country": "KR",
            "trusted_additional_audiences": audiences,
        }),
    )
    .unwrap()
}

// SEC-22: a token issued for somebody else as well can be replayed by that somebody.
#[test]
fn an_id_token_with_an_untrusted_additional_audience_is_refused() {
    let key = key();
    let verify = |idp: &FederatedIdp, claims: &Value| {
        let token = key.sign(claims).unwrap();
        match verify_id_token(idp, &[key.verifying_key().clone()], &token, NONCE, now()) {
            Ok(_) => Ok(()),
            Err(Error::IdTokenRejected(reason)) => Err(reason),
            Err(other) => panic!("{other:?}"),
        }
    };
    let aud = |aud: Value, azp: Option<&str>| {
        with(|c| {
            c["aud"] = aud;
            if let Some(azp) = azp {
                c["azp"] = json!(azp);
            }
        })
    };
    let refused = Err(CryptoError::InvalidClaim("aud"));

    // By default the client id is the only audience there may be.
    assert!(idp().trusted_additional_audiences.is_empty());
    assert_eq!(verify(&idp(), &aud(json!(CLIENT_ID), None)), Ok(()));
    assert_eq!(verify(&idp(), &aud(json!([CLIENT_ID]), None)), Ok(()));
    for azp in [None, Some(CLIENT_ID)] {
        for audiences in [
            json!([CLIENT_ID, "another-client"]),
            json!(["another-client", CLIENT_ID]),
            json!([CLIENT_ID, "partner-api", "another-client"]),
            json!([CLIENT_ID, CLIENT_ID]),
            json!([CLIENT_ID, 7]),
        ] {
            assert_eq!(
                verify(&idp(), &aud(audiences.clone(), azp)),
                refused,
                "{audiences} azp={azp:?}"
            );
        }
    }

    // An explicit allow-list admits exactly its members, and only with `azp`.
    let trusting = idp_trusting(&["partner-api"]);
    let both = json!([CLIENT_ID, "partner-api"]);
    assert_eq!(
        verify(&trusting, &aud(both.clone(), Some(CLIENT_ID))),
        Ok(())
    );
    assert_eq!(verify(&trusting, &aud(both.clone(), None)), refused);
    assert_eq!(
        verify(&trusting, &aud(both, Some("partner-api"))),
        Err(CryptoError::InvalidClaim("azp"))
    );
    assert_eq!(
        verify(
            &trusting,
            &aud(
                json!([CLIENT_ID, "partner-api", "another-client"]),
                Some(CLIENT_ID)
            )
        ),
        refused
    );
    assert_eq!(verify(&trusting, &aud(json!(CLIENT_ID), None)), Ok(()));

    for malformed in [json!("partner-api"), json!([""]), json!([7]), json!({})] {
        let row = from_row(
            "acme".into(),
            Uuid::new_v4(),
            "oidc",
            ISSUER.into(),
            &json!({
                "client_id": CLIENT_ID, "jit_country": "KR",
                "trusted_additional_audiences": malformed,
            }),
        );
        assert!(
            matches!(
                row,
                Err(Error::InvalidConfig("trusted_additional_audiences"))
            ),
            "{malformed}"
        );
    }
}

/// An OIDC provider of `tenant_id` with the shared issuer, pinned to `keys`.
fn idp_pinned_to(tenant_id: Uuid, fed_id: &str, keys: &[&SigningKey]) -> FederatedIdp {
    let pins: Vec<String> = keys
        .iter()
        .map(|key| KeyPin::of_oidc_key(key.verifying_key()).unwrap().to_hex())
        .collect();
    from_row(
        fed_id.into(),
        tenant_id,
        "oidc",
        ISSUER.into(),
        &json!({
            "client_id": CLIENT_ID,
            "allowed_domains": ["partner.example"],
            "jit_country": "KR",
            "key_pins": pins,
        }),
    )
    .unwrap()
}

// SEC-22: an issuer string names nobody. The keys a token may be signed with are the ones
// pinned in the row the login named, whatever the key source offers and whatever other
// provider publishes the same issuer.
#[test]
fn a_token_signed_with_the_key_of_another_provider_of_the_same_issuer_is_refused() {
    let (key_a, key_b) = (key(), key());
    // Tenant B's key again, published under the `kid` of tenant A's key.
    let disguised = SigningKey::from_pkcs8_der(
        key_a.kid(),
        SigningAlgorithm::Es256,
        key_b.expose_pkcs8_der(),
    )
    .unwrap();
    let (tenant_a, tenant_b) = (Uuid::new_v4(), Uuid::new_v4());
    let idp_a = idp_pinned_to(tenant_a, "acme", &[&key_a]);
    let idp_b = idp_pinned_to(tenant_b, "acme", &[&key_b]);
    let idp_a2 = idp_pinned_to(tenant_a, "acme-2", &[&key_b]);
    assert_eq!(idp_a.trust.issuer, idp_b.trust.issuer);
    assert_eq!(
        (idp_a.trust.realm_id.as_str(), idp_a.trust.tenant_id),
        (REALM, tenant_a)
    );
    assert_eq!(idp_a2.trust.fed_id, "acme-2");

    // The worst key source there is: every key it has, for whoever asks.
    let offered = || {
        vec![
            key_b.verifying_key().clone(),
            disguised.verifying_key().clone(),
            key_a.verifying_key().clone(),
        ]
    };
    let login = |idp: &FederatedIdp, signer: &SigningKey| {
        let token = signer.sign(&claims()).unwrap();
        let keys = idp.trust.trusted(offered());
        match verify_id_token(idp, &keys, &token, NONCE, now()) {
            Ok(_) => Ok(()),
            Err(Error::IdTokenRejected(reason)) => Err(reason),
            Err(other) => panic!("{other:?}"),
        }
    };

    assert_eq!(login(&idp_a, &key_a), Ok(()));
    assert_eq!(login(&idp_b, &key_b), Ok(()));
    assert_eq!(login(&idp_a2, &key_b), Ok(()));
    // Across tenants, and across two providers of one tenant.
    assert_eq!(login(&idp_a, &key_b), Err(CryptoError::UnknownKid));
    // Borrowing the `kid` does not borrow the pin: the pinned key answers, and refuses.
    assert_eq!(
        login(&idp_a, &disguised),
        Err(CryptoError::InvalidSignature)
    );
    // The other way round the pinned key is known under tenant A's `kid` as well, and it
    // did not sign tenant A's token.
    assert_eq!(login(&idp_b, &key_a), Err(CryptoError::InvalidSignature));
    assert_eq!(login(&idp_a2, &key_a), Err(CryptoError::InvalidSignature));

    // What survives the filter is exactly the pinned key material.
    let trusted = idp_a.trust.trusted(offered());
    assert_eq!(trusted, [key_a.verifying_key().clone()]);
    assert_eq!(idp_a.trust.trusted(vec![key_b.verifying_key().clone()]), []);
    // Rotation: a row may pin several keys.
    let rotating = idp_pinned_to(tenant_a, "acme", &[&key_a, &key_b]);
    assert_eq!(login(&rotating, &key_a), Ok(()));
    assert_eq!(login(&rotating, &key_b), Ok(()));
}

#[test]
fn a_pin_is_the_fingerprint_of_the_key_material_and_a_row_must_have_one() {
    for algorithm in [SigningAlgorithm::Es256, SigningAlgorithm::EdDsa] {
        let (one, other) = (
            SigningKey::generate(algorithm).unwrap(),
            SigningKey::generate(algorithm).unwrap(),
        );
        let renamed =
            SigningKey::from_pkcs8_der("another-kid", algorithm, one.expose_pkcs8_der()).unwrap();
        let pin = KeyPin::of_oidc_key(one.verifying_key()).unwrap();
        assert_eq!(pin, KeyPin::of_oidc_key(renamed.verifying_key()).unwrap());
        assert_ne!(pin, KeyPin::of_oidc_key(other.verifying_key()).unwrap());
        assert_eq!(KeyPin::from_hex(&pin.to_hex()), Some(pin));
        assert_eq!(pin.to_hex().len(), 64);
    }

    let row = |config: Value| {
        FederatedIdp::from_row(
            REALM,
            "acme".into(),
            Uuid::new_v4(),
            "oidc",
            ISSUER.into(),
            &config,
        )
    };
    let with_pins =
        |pins: Value| json!({ "client_id": CLIENT_ID, "jit_country": "KR", "key_pins": pins });
    assert!(row(with_pins(json!(["ab".repeat(32)]))).is_ok());
    for pins in [
        json!([]),
        json!(null),
        json!("ab".repeat(32)),
        json!(["AB".repeat(32)]),
        json!(["ab".repeat(31)]),
        json!(["ab".repeat(32), "not-a-pin"]),
        json!([7]),
    ] {
        assert!(
            matches!(
                row(with_pins(pins.clone())),
                Err(Error::InvalidConfig("key_pins"))
            ),
            "{pins}"
        );
    }
    // No pin at all: the row trusts no key, it is not open to every key.
    assert!(matches!(
        row(json!({ "client_id": CLIENT_ID, "jit_country": "KR" })),
        Err(Error::InvalidConfig("key_pins"))
    ));
}
