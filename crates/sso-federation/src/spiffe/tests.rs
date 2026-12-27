use std::sync::Mutex;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256,
};
use serde_json::json;

use super::*;
use crate::broker::external::{BrokerHttpRequest, BrokerHttpResponse};

const AUDIENCE: &str = "https://sso.example.com/realms/ecosystem/oauth2/token";
const WORKLOAD: &str = "spiffe://prod.example.org/ns/billing/sa/api";
const BUNDLE_URL: &str = "https://spire.example.org/bundle";

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

enum Signer {
    Rs256(RsaKeyPair),
    Es256(EcdsaKeyPair),
    EdDsa(Ed25519KeyPair),
}

impl Signer {
    fn es256() -> Self {
        Self::Es256(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap())
    }

    fn alg(&self) -> &'static str {
        match self {
            Self::Rs256(_) => "RS256",
            Self::Es256(_) => "ES256",
            Self::EdDsa(_) => "EdDSA",
        }
    }

    /// The public key as a SPIFFE bundle publishes it.
    fn jwk(&self, kid: &str) -> Value {
        let mut jwk = match self {
            Self::Rs256(key) => {
                let public = RsaPublicKeyComponents::<Vec<u8>>::from(key.public_key());
                json!({ "kty": "RSA", "n": b64(public.n), "e": b64(public.e) })
            }
            Self::Es256(key) => {
                let (x, y) = key.public_key().as_ref()[1..].split_at(32);
                json!({ "kty": "EC", "crv": "P-256", "x": b64(x), "y": b64(y) })
            }
            Self::EdDsa(key) => {
                json!({ "kty": "OKP", "crv": "Ed25519", "x": b64(key.public_key()) })
            }
        };
        (jwk["kid"], jwk["use"]) = (kid.into(), "jwt-svid".into());
        jwk
    }

    /// A genuine signature of whatever `header` and `claims` say.
    fn token(&self, header: &Value, claims: &Value) -> String {
        let signed = format!("{}.{}", b64(header.to_string()), b64(claims.to_string()));
        let (rng, message) = (SystemRandom::new(), signed.as_bytes());
        let signature = match self {
            Self::Rs256(key) => {
                let mut signature = vec![0; key.public_modulus_len()];
                let result = key.sign(&RSA_PKCS1_SHA256, &rng, message, &mut signature);
                result.map(|()| b64(signature)).unwrap()
            }
            Self::Es256(key) => b64(key.sign(&rng, message).unwrap()),
            Self::EdDsa(key) => b64(key.sign(message)),
        };
        format!("{signed}.{signature}")
    }

    /// The default SVID after `edit` of its header and claims.
    fn svid(&self, edit: impl FnOnce(&mut Value, &mut Value)) -> String {
        let mut header = json!({ "alg": self.alg(), "kid": "k1", "typ": "JWT" });
        let issued_at = now().unix_timestamp();
        let mut claims = json!({
            "sub": WORKLOAD, "aud": [AUDIENCE], "iat": issued_at, "exp": issued_at + 300,
        });
        edit(&mut header, &mut claims);
        self.token(&header, &claims)
    }
}

fn domain(name: &str) -> TrustDomain {
    name.parse().unwrap()
}

fn bundle(keys: &[Value], patterns: &[&str]) -> Result<SpiffeTrustBundle, Error> {
    let patterns = patterns.iter().map(|p| p.parse().unwrap()).collect();
    let document = json!({ "keys": keys, "spiffe_sequence": 7 });
    SpiffeTrustBundle::new(&document, patterns, Some(BUNDLE_URL.into()))
}

/// Trusts `signer` as `prod.example.org`, for the workloads under `/ns/billing`.
fn authenticator(signer: &Signer) -> SpiffeAuthenticator {
    let bundle = bundle(&[signer.jwk("k1")], &["/ns/billing/*"]).unwrap();
    let domains = [(domain("prod.example.org"), bundle)].into();
    SpiffeAuthenticator::new("ecosystem", [AUDIENCE.to_owned()].into(), domains).unwrap()
}

fn present(auth: &SpiffeAuthenticator, svid: &str) -> Result<WorkloadIdentity, Error> {
    auth.authenticate(JWT_SPIFFE_ASSERTION_TYPE, svid, now())
}

#[track_caller]
fn rejected(result: Result<WorkloadIdentity, Error>, expected: &CryptoError) {
    match result {
        Err(Error::SvidRejected(err)) => assert_eq!(err, *expected),
        other => panic!("expected {expected:?}, got {other:?}"),
    }
}

#[test]
fn spiffe_ids_are_parsed_strictly() {
    let longest = format!("spiffe://example.org/{}", "a".repeat(2048 - 21));
    let valid = "spiffe://a/b spiffe://10.0.0.1/w spiffe://a_b-c.d/W.x_y-Z/...";
    for id in valid.split(' ').chain([WORKLOAD, &longest]) {
        assert_eq!(id.parse::<SpiffeId>().unwrap().to_string(), id);
    }
    let long_domain = format!("spiffe://{}/w", "a".repeat(256));
    let too_long = format!("{longest}a");
    let paths = "|/|/w/|//w|/a//b|/../w|/a/..|/./w|/w?x=1|/w#f|/%61|/a b|/é|/*|/w\n|:443/w";
    for path in paths.split('|') {
        let id = format!("spiffe://example.org{path}");
        assert!(id.parse::<SpiffeId>().is_err(), "{id}");
    }
    let others = "|spiffe://|spiffe:///w|spiffe://Example.org/w|spiffe://user@example.org/w\
        |SPIFFE://example.org/w|https://example.org/w| spiffe://example.org/w";
    for id in others.split('|').chain([&*too_long, &long_domain]) {
        assert!(id.parse::<SpiffeId>().is_err(), "{id}");
    }
}

#[test]
fn patterns_match_whole_segments_only() {
    let matches = |pattern: &str, path: &str| {
        let pattern: SpiffeIdPattern = pattern.parse().unwrap();
        pattern.matches(path)
    };
    assert!(matches("/ns/prod/*", "/ns/prod/sa") && matches("/ns/prod/*", "/ns/prod/sa/api"));
    assert!(!matches("/ns/prod/*", "/ns/production/sa") && !matches("/ns/prod/*", "/ns/prod"));
    assert!(matches("/ns/prod", "/ns/prod") && !matches("/ns/prod", "/ns/prod/sa"));
    assert!(matches("/*", "/anything/at/all"));
    for pattern in "|*|/|ns/*|/ns*|/*/sa|/ns/**|/ns/*/*|/../*|//*".split('|') {
        assert!(pattern.parse::<SpiffeIdPattern>().is_err(), "{pattern}");
    }
}

#[test]
fn each_algorithm_authenticates_the_workload_of_its_key() {
    let signers = [
        Signer::Rs256(RsaKeyPair::generate(KeySize::Rsa2048).unwrap()),
        Signer::es256(),
        Signer::EdDsa(Ed25519KeyPair::generate().unwrap()),
    ];
    for (signer, other) in signers.iter().zip(signers.iter().cycle().skip(1)) {
        let auth = authenticator(signer);
        let identity = present(&auth, &signer.svid(|_, _| {})).unwrap();
        assert_eq!(identity.spiffe_id.to_string(), WORKLOAD);
        assert_eq!(identity.realm_id, "ecosystem");
        assert_eq!(identity.expires_at, now() + Duration::minutes(5));

        // Another key under the same `kid`, with its own `alg` and with the expected one.
        let mismatched = present(&auth, &other.svid(|_, _| {}));
        rejected(mismatched, &CryptoError::AlgorithmMismatch);
        let forged = other.svid(|header, _| header["alg"] = signer.alg().into());
        rejected(present(&auth, &forged), &CryptoError::InvalidSignature);

        let svid = signer.svid(|_, _| {});
        let [header, claims, signature] = svid.split('.').collect::<Vec<_>>()[..] else {
            panic!()
        };
        let elevated = signer.svid(|_, claims| claims["sub"] = format!("{WORKLOAD}/admin").into());
        let elevated = elevated.split('.').nth(1).unwrap();
        for forged in [
            format!("{header}.{elevated}.{signature}"),
            format!("{header}.{claims}."),
        ] {
            rejected(present(&auth, &forged), &CryptoError::InvalidSignature);
        }
        for malformed in [
            String::new(),
            format!("{header}.{claims}"),
            format!("{svid}.x"),
            format!("{header}.{claims}.!"),
            format!("{header}.{}.{signature}", b64("[]")),
            "a".repeat(MAX_TOKEN_LEN + 1),
        ] {
            rejected(present(&auth, &malformed), &CryptoError::MalformedToken);
        }
    }
}

#[test]
fn headers_and_assertion_types_are_checked() {
    use CryptoError as E;
    let signer = Signer::es256();
    let auth = authenticator(&signer);
    for alg in ["none", "None", "HS256", "ES384", "PS256", "RS512", ""] {
        let svid = signer.svid(|header, _| header["alg"] = alg.into());
        rejected(present(&auth, &svid), &E::AlgorithmNotAllowed);
    }
    for (member, value, expected) in [
        ("alg", Value::Null, E::AlgorithmNotAllowed),
        ("alg", "RS256".into(), E::AlgorithmMismatch),
        ("kid", Value::Null, E::MissingKid),
        ("kid", "k2".into(), E::UnknownKid),
        ("crit", json!(["exp"]), E::UnsupportedCriticalHeader),
        ("typ", "at+jwt".into(), E::MalformedToken),
    ] {
        let svid = signer.svid(|header, _| header[member] = value);
        rejected(present(&auth, &svid), &expected);
    }
    let jose = signer.svid(|header, _| header["typ"] = "JOSE".into());
    assert!(present(&auth, &jose).is_ok());
    let jwt_bearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    for other in [jwt_bearer, ""] {
        let result = auth.authenticate(other, &signer.svid(|_, _| {}), now());
        assert!(matches!(result, Err(Error::InvalidInput(_))));
    }
}

#[test]
fn claims_are_checked() {
    use CryptoError as E;
    let signer = Signer::es256();
    let auth = authenticator(&signer);
    let t = now().unix_timestamp();
    let other_aud = "https://other.example/token";
    let other_domain = "spiffe://dev.example.org/ns/billing/x";
    let future = t + SVID_CLOCK_SKEW_SECS + 1;
    let sub = E::InvalidClaim("sub");
    for (claim, value, expected) in [
        ("sub", Value::Null, sub.clone()),
        ("sub", "employee-4711".into(), sub.clone()),
        ("sub", format!("{WORKLOAD}/../admin").into(), sub.clone()),
        ("sub", "spiffe://prod.example.org/ns/hr/sa/api".into(), sub),
        // Signed by a key this realm trusts, but not for that trust domain.
        ("sub", other_domain.into(), E::InvalidIssuer),
        ("aud", Value::Null, E::InvalidAudience),
        ("aud", json!([AUDIENCE, 1]), E::InvalidAudience),
        ("aud", json!([]), E::InvalidAudience),
        ("aud", other_aud.into(), E::InvalidAudience),
        ("aud", format!("{AUDIENCE}/").into(), E::InvalidAudience),
        ("aud", json!([AUDIENCE, other_aud]), E::InvalidAudience),
        ("exp", Value::Null, E::InvalidClaim("exp")),
        ("exp", "1800000300".into(), E::InvalidClaim("exp")),
        ("exp", (t + 301).into(), E::InvalidClaim("exp")),
        ("exp", t.into(), E::InvalidClaim("exp")),
        ("exp", (t - SVID_CLOCK_SKEW_SECS).into(), E::TokenExpired),
        ("iat", Value::Null, E::InvalidClaim("iat")),
        ("iat", future.into(), E::TokenNotYetValid),
        ("iat", (t - 1).into(), E::InvalidClaim("exp")),
        ("nbf", future.into(), E::TokenNotYetValid),
        ("nbf", "soon".into(), E::InvalidClaim("nbf")),
    ] {
        let case = format!("{claim}: {value}");
        let svid = signer.svid(|_, claims| claims[claim] = value);
        match present(&auth, &svid) {
            Err(Error::SvidRejected(err)) => assert_eq!(err, expected, "{case}"),
            other => panic!("{case}: {other:?}"),
        }
    }
    let single = signer.svid(|_, claims| claims["aud"] = AUDIENCE.into());
    assert!(present(&auth, &single).is_ok());

    // Within the skew after `exp`, and a longer lifetime where the operator allows one.
    let svid = signer.svid(|_, _| {});
    let at = |seconds| {
        let at = now() + Duration::seconds(seconds);
        auth.authenticate(JWT_SPIFFE_ASSERTION_TYPE, &svid, at)
    };
    assert!(at(300 + SVID_CLOCK_SKEW_SECS - 1).is_ok());
    rejected(at(300 + SVID_CLOCK_SKEW_SECS), &E::TokenExpired);
    let longer = signer.svid(|_, claims| claims["exp"] = (t + 600).into());
    let auth = auth.with_max_svid_ttl(MAX_SVID_TTL).unwrap();
    assert!(present(&auth, &longer).is_ok());
    for ttl in [Duration::ZERO, MAX_SVID_TTL + Duration::SECOND] {
        assert!(authenticator(&signer).with_max_svid_ttl(ttl).is_err());
    }
}

#[test]
fn a_trust_domain_cannot_vouch_for_another() {
    let (prod, dev) = (Signer::es256(), Signer::es256());
    let trust = |name, signer: &Signer| {
        let bundle = bundle(&[signer.jwk("k1")], &["/*"]);
        (domain(name), bundle.unwrap())
    };
    let domains = [
        trust("prod.example.org", &prod),
        trust("dev.example.org", &dev),
    ];
    let auth = SpiffeAuthenticator::new("r", [AUDIENCE.to_owned()].into(), domains.into());
    let auth = auth.unwrap();
    let as_dev = |_: &mut Value, claims: &mut Value| {
        claims["sub"] = "spiffe://dev.example.org/w".into();
    };
    assert!(present(&auth, &prod.svid(|_, _| {})).is_ok());
    assert!(present(&auth, &dev.svid(as_dev)).is_ok());
    let expected = CryptoError::InvalidSignature;
    rejected(present(&auth, &dev.svid(|_, _| {})), &expected);
    rejected(present(&auth, &prod.svid(as_dev)), &expected);
}

#[test]
fn single_use_svids_are_accepted_once() {
    let signer = Signer::es256();
    let repeatable = authenticator(&signer);
    let svid = signer.svid(|_, claims| claims["jti"] = "one".into());
    assert!(present(&repeatable, &svid).is_ok() && present(&repeatable, &svid).is_ok());

    let auth = authenticator(&signer).with_single_use(Arc::new(AssertionReplayStore::new(2)));
    // A token that fails another check does not use its `jti` up.
    let misdirected = signer.svid(|_, claims| {
        (claims["jti"], claims["aud"]) = ("one".into(), "elsewhere".into());
    });
    rejected(present(&auth, &misdirected), &CryptoError::InvalidAudience);
    assert!(present(&auth, &svid).is_ok());
    assert!(matches!(present(&auth, &svid), Err(Error::SvidReplay)));
    let missing = CryptoError::InvalidClaim("jti");
    rejected(present(&auth, &signer.svid(|_, _| {})), &missing);
    let empty = signer.svid(|_, claims| claims["jti"] = "".into());
    rejected(present(&auth, &empty), &missing);
    let with_jti = |jti: &str| signer.svid(|_, claims| claims["jti"] = jti.into());
    assert!(present(&auth, &with_jti("two")).is_ok());
    let full = present(&auth, &with_jti("three"));
    assert!(matches!(full, Err(Error::ReplayStoreSaturated)));
}

#[test]
fn bundles_and_configurations_are_checked() {
    let signer = Signer::es256();
    let good = signer.jwk("k1");
    let edited = |member: &str, value: Value| {
        let mut jwk = good.clone();
        jwk[member] = value;
        jwk
    };
    let short = json!({
        "kty": "RSA", "kid": "s", "use": "jwt-svid", "e": "AQAB", "n": b64([0xff; 128]),
    });
    let symmetric = json!({ "kty": "oct", "kid": "s", "use": "jwt-svid", "k": "c2VjcmV0" });
    for (case, bad) in [
        ("symmetric", symmetric),
        ("1024-bit RSA", short),
        ("private", edited("d", "AAAA".into())),
        ("off the curve", edited("x", b64([1; 32]).into())),
        ("no kid", edited("kid", Value::Null)),
        ("empty kid", edited("kid", "".into())),
        ("repeated kid", good.clone()),
    ] {
        let result = bundle(&[good.clone(), bad], &["/*"]);
        assert!(matches!(result, Err(Error::InvalidConfig(_))), "{case}");
    }
    // Skipped, so nothing is left to trust: another use, none, or an unsupported algorithm.
    for skipped in [
        edited("use", "x509-svid".into()),
        edited("use", "sig".into()),
        edited("use", Value::Null),
        edited("alg", "ES384".into()),
        edited("crv", "P-384".into()),
    ] {
        assert!(bundle(&[good.clone(), skipped.clone()], &["/*"]).is_ok());
        assert!(bundle(&[skipped], &["/*"]).is_err());
    }
    let one = [good.clone()];
    assert!(bundle(&one, &[]).is_err());
    assert!(bundle(&vec![good.clone(); MAX_BUNDLE_KEYS + 1], &["/*"]).is_err());

    let trust = || [(domain("a"), bundle(&one, &["/*"]).unwrap())];
    let new = |realm: &str, audiences: &[&str], domains| {
        let audiences = audiences.iter().map(ToString::to_string).collect();
        SpiffeAuthenticator::new(realm, audiences, domains)
    };
    assert!(new("", &[AUDIENCE], trust().into()).is_err());
    assert!(new("r", &[], trust().into()).is_err());
    assert!(new("r", &[AUDIENCE, " "], trust().into()).is_err());
    assert!(new("r", &[AUDIENCE], BTreeMap::new()).is_err());
}

/// Answers every request with one status and body, and records the URLs.
struct Endpoint(u16, Value, Mutex<Vec<String>>);

impl BrokerHttp for Endpoint {
    fn send(
        &self,
        request: BrokerHttpRequest,
    ) -> impl Future<Output = Result<BrokerHttpResponse, Error>> + Send {
        assert!(request.form.is_none());
        self.2.lock().unwrap().push(request.url);
        let (status, body) = (self.0, self.1.to_string().into_bytes());
        std::future::ready(Ok(BrokerHttpResponse { status, body }))
    }
}

#[tokio::test]
async fn a_bundle_refresh_rotates_keys_and_never_goes_back() {
    let (old, new) = (Signer::es256(), Signer::es256());
    let auth = authenticator(&old);
    let prod = domain("prod.example.org");
    let refresh = async |status, body: Value| {
        let endpoint = Endpoint(status, body, Mutex::default());
        let policy = OutboundPolicy::default();
        let result = auth.refresh_bundle(&prod, &endpoint, policy).await;
        assert_eq!(*endpoint.2.lock().unwrap(), [BUNDLE_URL]);
        result
    };
    let accepts = |signer: &Signer| present(&auth, &signer.svid(|_, _| {})).is_ok();
    let keys = json!([new.jwk("k1")]);

    let repeated = json!({ "keys": [keys[0], keys[0]], "spiffe_sequence": 8 });
    // Whatever is wrong with the answer, the current keys stay.
    for (status, body) in [
        (302, json!({ "keys": keys, "spiffe_sequence": 8 })),
        (500, json!({})),
        (200, json!({})),
        (200, json!({ "keys": "none" })),
        (200, json!({ "keys": keys, "spiffe_sequence": 6 })),
        (200, json!({ "keys": keys })),
        (200, json!({ "keys": keys, "spiffe_sequence": "8" })),
        (200, repeated),
    ] {
        let case = format!("{status} {body}");
        let result = refresh(status, body).await;
        assert!(matches!(result, Err(Error::UpstreamFailed(_))), "{case}");
        assert!(accepts(&old) && !accepts(&new), "{case}");
    }

    let rotated = json!({ "keys": keys, "spiffe_sequence": 8 });
    assert_eq!(refresh(200, rotated).await.unwrap(), 1);
    assert!(accepts(&new) && !accepts(&old));
    // The workloads that may authenticate are configuration, not the trust domain's to change.
    let other = new.svid(|_, claims| claims["sub"] = "spiffe://prod.example.org/ns/hr/x".into());
    rejected(present(&auth, &other), &CryptoError::InvalidClaim("sub"));

    // The trust domain revoked everything.
    let revoked = json!({ "keys": [], "spiffe_sequence": 9 });
    assert_eq!(refresh(200, revoked).await.unwrap(), 0);
    assert!(!accepts(&new));
}

#[tokio::test]
async fn a_bundle_is_never_requested_from_a_refused_address() {
    let signer = Signer::es256();
    let document = json!({ "keys": [signer.jwk("k1")] });
    let endpoint = Endpoint(200, document.clone(), Mutex::default());
    let prod = domain("prod.example.org");
    let refresh = async |url: Option<&str>, trust_domain: &TrustDomain| {
        let patterns = ["/*".parse().unwrap()].into();
        let bundle = SpiffeTrustBundle::new(&document, patterns, url.map(str::to_owned));
        let domains = [(prod.clone(), bundle.unwrap())].into();
        let auth = SpiffeAuthenticator::new("r", [AUDIENCE.to_owned()].into(), domains).unwrap();
        let policy = OutboundPolicy::default();
        auth.refresh_bundle(trust_domain, &endpoint, policy).await
    };
    let refused = "http://spire.example.org/bundle https://169.254.169.254/latest/meta-data \
        https://127.0.0.1/bundle https://[::1]/bundle https://10.0.0.8/bundle \
        https://localhost/bundle https://spire.internal/bundle \
        https://user@spire.example.org/bundle file:///etc/passwd";
    for url in refused.split(' ') {
        let result = refresh(Some(url), &prod).await;
        assert!(matches!(result, Err(Error::OutboundUrlRefused(_))), "{url}");
    }
    let unknown = refresh(Some(BUNDLE_URL), &domain("other.example.org")).await;
    assert!(matches!(unknown, Err(Error::InvalidConfig(_))));
    let fixed = refresh(None, &prod).await;
    assert!(matches!(fixed, Err(Error::InvalidConfig(_))));
    assert!(endpoint.2.lock().unwrap().is_empty());
}
