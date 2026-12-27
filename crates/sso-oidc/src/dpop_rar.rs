//! `DPoP` sender-constrained tokens (RFC 9449) and `authorization_details` (RFC 9396).
//!
//! [`DpopProof::verify`] checks a proof against one HTTP request; the provider then claims
//! its `jti`, so that it counts once, and binds what it issues to the key's thumbprint
//! (`cnf.jkt`). Nothing here checks who presents a bound token to a resource server: it has
//! to verify a proof with the token's `ath` itself, compare the keys and claim the `jti`.
//!
//! [`AuthorizationDetails`] turns the JSON a client sends into typed values a policy engine
//! can be asked about. It grants nothing: no endpoint of this crate issues them.

use std::fmt;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, ED25519, UnparsedPublicKey};
use axum::http::HeaderMap;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::de::value::MapAccessDeserializer;
use serde::de::{DeserializeOwned, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sso_crypto::hash::{constant_time_eq, sha256};
use sso_crypto::{SigningAlgorithm, VerifyingKey};
use time::{Duration, OffsetDateTime};

use crate::error::{ErrorCode, OAuthError};
use crate::mcp_oauth::parse_resource;
use crate::replay::{IAT_LEEWAY_SECS, ReplayOrFull};
use crate::state::OidcState;

const MAX_PROOF_LEN: usize = 4096;
const MAX_PROOF_JTI_LEN: usize = 256;
/// How old a proof may be.
const MAX_PROOF_AGE_SECS: i64 = 60;

/// The `cnf` claim (RFC 7800, RFC 9449 §6.1): the key a token is bound to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confirmation {
    /// base64url SHA-256 JWK thumbprint (RFC 7638).
    pub jkt: String,
}

/// A verified proof. Whether its `jti` was used before is not known yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpopProof {
    /// Thumbprint of the key that signed it.
    pub jkt: String,
    pub jti: String,
    pub iat: OffsetDateTime,
}

fn invalid_proof(description: &'static str) -> OAuthError {
    OAuthError::new(ErrorCode::InvalidDpopProof, description)
}

pub(crate) fn unproven_key() -> OAuthError {
    invalid_proof("the request does not prove possession of the bound key")
}

/// base64url SHA-256, 43 characters: a JWK thumbprint, or a PKCE `S256` challenge.
pub(crate) fn is_sha256_base64url(value: &str) -> bool {
    value.len() == 43
        && (value.bytes()).all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Scheme and host in lower case, the default port made explicit, an empty path as `/`,
/// query and fragment dropped (RFC 9449 §4.3).
fn normalized_htu(uri: &str) -> Option<(String, String)> {
    let uri = uri.split(['?', '#']).next()?;
    let (scheme, rest) = uri.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => ":443",
        "http" => ":80",
        _ => return None,
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let mut origin = format!("{scheme}://{}", authority.to_ascii_lowercase());
    if let Some(bare) = origin.strip_suffix(default_port) {
        origin.truncate(bare.len());
    }
    let path = if path.is_empty() { "/" } else { path };
    Some((origin, path.to_owned()))
}

impl DpopProof {
    /// Checks `proof` against one request: `typ`, an asymmetric public `jwk` and the
    /// signature under it (`EdDSA` or `ES256`), `htm` = `method`, `htu` = `uri` without
    /// query and fragment, an `iat` within the last minute, a `jti`, and, for a request that
    /// presents an access token, `ath`.
    ///
    /// # Errors
    /// `invalid_dpop_proof` for the first check that fails.
    pub fn verify(
        proof: &str,
        method: &str,
        uri: &str,
        access_token: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<Self, OAuthError> {
        #[derive(Deserialize)]
        struct Header {
            typ: String,
            alg: String,
            jwk: Value,
            crit: Option<IgnoredAny>,
        }
        #[derive(Deserialize)]
        struct Claims {
            jti: String,
            htm: String,
            htu: String,
            iat: i64,
            ath: Option<String>,
        }
        fn decode<T: DeserializeOwned>(part: &str) -> Option<T> {
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()
        }

        let malformed = || invalid_proof("the DPoP proof is malformed");
        if proof.len() > MAX_PROOF_LEN {
            return Err(malformed());
        }
        let (signed, signature) = proof.rsplit_once('.').ok_or_else(malformed)?;
        let (header, payload) = signed.split_once('.').ok_or_else(malformed)?;
        let header: Header = decode(header).ok_or_else(malformed)?;
        if !header.typ.eq_ignore_ascii_case("dpop+jwt") || header.crit.is_some() {
            return Err(invalid_proof("the DPoP proof has the wrong type"));
        }
        let jkt = verify_signature(&header.alg, header.jwk, signed, signature)?;

        let claims: Claims = decode(payload).ok_or_else(malformed)?;
        if claims.jti.is_empty() || claims.jti.len() > MAX_PROOF_JTI_LEN {
            return Err(malformed());
        }
        let here = normalized_htu(uri);
        if claims.htm != method || here.is_none() || normalized_htu(&claims.htu) != here {
            return Err(invalid_proof("the DPoP proof is for another request"));
        }
        let age = now.unix_timestamp().saturating_sub(claims.iat);
        if !(-IAT_LEEWAY_SECS..=MAX_PROOF_AGE_SECS).contains(&age) {
            return Err(invalid_proof("the DPoP proof is not fresh"));
        }
        if let Some(token) = access_token {
            let expected = URL_SAFE_NO_PAD.encode(sha256(token.as_bytes()));
            let ath = claims.ath.unwrap_or_default();
            if !constant_time_eq(expected.as_bytes(), ath.as_bytes()) {
                return Err(invalid_proof("the DPoP proof is for another access token"));
            }
        }
        Ok(Self {
            jkt,
            jti: claims.jti,
            iat: OffsetDateTime::from_unix_timestamp(claims.iat).map_err(|_| malformed())?,
        })
    }
}

/// Verifies `signature` over `signed` with the key `jwk` and returns its thumbprint.
fn verify_signature(
    alg: &str,
    mut jwk: Value,
    signed: &str,
    signature: &str,
) -> Result<String, OAuthError> {
    let refused = || invalid_proof("the DPoP proof key is not an accepted public key");
    // Without a `kid` of its own the key is named by its thumbprint. Private and symmetric
    // members are refused by the parser.
    jwk.as_object_mut().ok_or_else(refused)?.remove("kid");
    let key = VerifyingKey::from_public_jwk(&jwk).map_err(|_| refused())?;
    if key.algorithm().as_str() != alg {
        return Err(refused());
    }
    let coordinate = |name: &str| {
        let text = jwk.get(name).and_then(Value::as_str).unwrap_or_default();
        URL_SAFE_NO_PAD.decode(text).map_err(|_| refused())
    };
    let signature = URL_SAFE_NO_PAD.decode(signature).unwrap_or_default();
    let verified = match key.algorithm() {
        SigningAlgorithm::EdDsa => {
            UnparsedPublicKey::new(&ED25519, coordinate("x")?).verify(signed.as_bytes(), &signature)
        }
        SigningAlgorithm::Es256 => {
            let point = [vec![4], coordinate("x")?, coordinate("y")?].concat();
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .verify(signed.as_bytes(), &signature)
        }
    };
    verified.map_err(|_| invalid_proof("the DPoP proof signature does not verify"))?;
    Ok(key.kid().to_owned())
}

impl OidcState {
    /// Verifies the proof in the `DPoP` header of a `POST` to `uri`, if there is one, and
    /// spends it. Returns the thumbprint of its key.
    pub(crate) async fn proven_key(
        &self,
        realm: &str,
        headers: &HeaderMap,
        uri: &str,
        now: OffsetDateTime,
    ) -> Result<Option<String>, OAuthError> {
        if !self.inner().extensions {
            return Ok(None);
        }
        let mut proofs = headers.get_all("dpop").iter();
        let Some(proof) = proofs.next() else {
            return Ok(None);
        };
        let proof = (proof.to_str().ok()).filter(|_| proofs.next().is_none());
        let proof = proof.ok_or(invalid_proof("exactly one DPoP proof is expected"))?;
        let proof = DpopProof::verify(proof, "POST", uri, None, now)?;
        // Remembered for longer than the proof is fresh, on any clock within the leeway.
        let until = proof.iat + Duration::seconds(MAX_PROOF_AGE_SECS + 2 * IAT_LEEWAY_SECS);
        let (sender, store) = (format!("dpop:{}", proof.jkt), &self.inner().dpop_replays);
        let claim = store.claim_jti_once(realm, &sender, &proof.jti, until);
        claim.await.map_err(|refused| match refused {
            ReplayOrFull::Replayed => invalid_proof("the DPoP proof was used before"),
            ReplayOrFull::Full => {
                let code = ErrorCode::TemporarilyUnavailable;
                OAuthError::new(code, "too many DPoP proofs are outstanding")
            }
        })?;
        Ok(Some(proof.jkt))
    }
}

const MAX_DETAILS_BYTES: usize = 16 * 1024;
const MAX_DETAILS: usize = 16;
const MAX_VALUES: usize = 32;
const MAX_VALUE_LEN: usize = 255;

/// One object of `authorization_details`, with the common members of RFC 9396 §2.2. Any
/// other member, a repeated one, one of another JSON type, `null` included, and an array in
/// place of the object are refused; nothing in it nests, so its depth is fixed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthorizationDetail {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locations: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actions: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datatypes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
}

/// The members of an [`AuthorizationDetail`]. What `derive` makes of them would also take
/// their values by position, from an array.
#[derive(Deserialize)]
#[serde(remote = "AuthorizationDetail", deny_unknown_fields)]
struct Members {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default, deserialize_with = "not_null")]
    locations: Option<Vec<String>>,
    #[serde(default, deserialize_with = "not_null")]
    actions: Option<Vec<String>>,
    #[serde(default, deserialize_with = "not_null")]
    datatypes: Option<Vec<String>>,
    #[serde(default, deserialize_with = "not_null")]
    identifier: Option<String>,
}

/// A member that is there has a value: `null` is not one.
fn not_null<'de, D, T>(member: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(member).map(Some)
}

impl<'de> Deserialize<'de> for AuthorizationDetail {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Object;
        impl<'de> Visitor<'de> for Object {
            type Value = AuthorizationDetail;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an authorization detail object")
            }

            fn visit_map<A: MapAccess<'de>>(self, members: A) -> Result<Self::Value, A::Error> {
                Members::deserialize(MapAccessDeserializer::new(members))
            }
        }
        deserializer.deserialize_map(Object)
    }
}

impl AuthorizationDetail {
    fn is_valid(&self, supported_types: &[&str]) -> bool {
        let text = |value: &String| {
            (1..=MAX_VALUE_LEN).contains(&value.len()) && !value.chars().any(char::is_control)
        };
        // An empty list could be read as "none" or as "any": it is refused.
        let list = |values: &Option<Vec<String>>| {
            (values.as_ref()).is_none_or(|values| {
                (1..=MAX_VALUES).contains(&values.len()) && values.iter().all(text)
            })
        };
        let resource = |uri: &String| parse_resource(uri, false).is_ok();
        supported_types.contains(&self.kind.as_str())
            && list(&self.locations)
            && (self.locations.iter().flatten()).all(resource)
            && list(&self.actions)
            && list(&self.datatypes)
            && self.identifier.as_ref().is_none_or(text)
    }
}

/// A validated `authorization_details` parameter. Serializes to the array a policy is
/// given as input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct AuthorizationDetails(Vec<AuthorizationDetail>);

impl AuthorizationDetails {
    /// Parses and validates the parameter. Every object must be of one of
    /// `supported_types`: what this server does not understand it must not grant
    /// (RFC 9396 §5).
    ///
    /// # Errors
    /// `invalid_authorization_details`.
    pub fn parse(raw: &str, supported_types: &[&str]) -> Result<Self, OAuthError> {
        (raw.len() <= MAX_DETAILS_BYTES)
            .then(|| serde_json::from_str::<Vec<AuthorizationDetail>>(raw).ok())
            .flatten()
            .filter(|details| (1..=MAX_DETAILS).contains(&details.len()))
            .filter(|details| details.iter().all(|one| one.is_valid(supported_types)))
            .map(Self)
            .ok_or(OAuthError::new(
                ErrorCode::InvalidAuthorizationDetails,
                "authorization_details is malformed or of an unsupported type",
            ))
    }

    #[must_use]
    pub fn as_slice(&self) -> &[AuthorizationDetail] {
        &self.0
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair};
    use axum::http::HeaderMap;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::{Value, json};
    use sso_crypto::hash::sha256;
    use sso_crypto::{SigningAlgorithm, SigningKey};
    use time::{Duration, OffsetDateTime};

    use super::{AuthorizationDetails, DpopProof, normalized_htu};
    use crate::error::{ErrorCode, OAuthError};

    const URI: &str = "https://auth.example.com/realms/ecosystem/oauth2/token";
    const NOW: i64 = 1_800_000_000;

    fn at(offset: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(NOW + offset).unwrap()
    }

    fn jwk(key: &SigningKey) -> Value {
        let mut jwk = serde_json::to_value(key.verifying_key().to_jwk().unwrap()).unwrap();
        jwk.as_object_mut().unwrap().remove("kid");
        jwk
    }

    fn signed(key: &SigningKey, header: &Value, claims: &Value) -> String {
        let part = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let input = format!("{}.{}", part(header), part(claims));
        let pkcs8 = key.expose_pkcs8_der();
        let signature = match key.algorithm() {
            SigningAlgorithm::EdDsa => {
                let pair = Ed25519KeyPair::from_pkcs8(pkcs8).unwrap();
                pair.sign(input.as_bytes()).as_ref().to_vec()
            }
            SigningAlgorithm::Es256 => {
                let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8);
                let signature = pair.unwrap().sign(&SystemRandom::new(), input.as_bytes());
                signature.unwrap().as_ref().to_vec()
            }
        };
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    fn header(key: &SigningKey) -> Value {
        json!({"typ": "dpop+jwt", "alg": key.algorithm().as_str(), "jwk": jwk(key)})
    }

    fn claims() -> Value {
        json!({"jti": "j-1", "htm": "POST", "htu": URI, "iat": NOW})
    }

    fn with(mut value: Value, name: &str, member: Value) -> Value {
        value[name] = member;
        value
    }

    fn verify(proof: &str) -> Result<DpopProof, OAuthError> {
        DpopProof::verify(proof, "POST", URI, None, at(0))
    }

    #[test]
    fn a_proof_of_either_algorithm_yields_the_thumbprint_of_its_key() {
        for algorithm in [SigningAlgorithm::EdDsa, SigningAlgorithm::Es256] {
            let key = SigningKey::generate(algorithm).unwrap();
            let proof = verify(&signed(&key, &header(&key), &claims())).unwrap();
            // A generated key is named by its RFC 7638 thumbprint.
            assert_eq!(proof.jkt, key.kid());
            assert_eq!(proof.jti, "j-1");
            // A `kid` the sender chose has no say in it.
            let named = with(jwk(&key), "kid", json!("someone-else"));
            let proof = signed(&key, &with(header(&key), "jwk", named), &claims());
            assert_eq!(verify(&proof).unwrap().jkt, key.kid());
        }
    }

    /// The proof of RFC 9449 §4.1 and the thumbprint of its key (§6.1).
    #[test]
    fn the_example_of_the_rfc_verifies() {
        let proof = "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6Ik\
            VDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCR\
            nMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JE\
            QSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiItQndDM0VTYzZhY2MybFRjIiwiaHRtIj\
            oiUE9TVCIsImh0dSI6Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tL3Rva2VuIiwia\
            WF0IjoxNTYyMjYyNjE2fQ.2-GxA6T8lP4vfrg8v-FdWP0A0zdrj8igiMLvqRMUvwnQg\
            4PtFLbdLXiOSsX0x7NVY-FNyJK70nfbV37xRZT3Lg";
        let now = OffsetDateTime::from_unix_timestamp(1_562_262_616).unwrap();
        let uri = "https://server.example.com/token";
        let jkt = DpopProof::verify(proof, "POST", uri, None, now)
            .unwrap()
            .jkt;
        assert_eq!(jkt, "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I");
    }

    #[test]
    fn a_proof_with_the_wrong_type_key_or_signature_is_refused() {
        let key = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
        let other = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
        let private = with(jwk(&key), "d", json!("AAAA"));
        let symmetric = json!({"kty": "oct", "k": "c2VjcmV0"});
        let rsa = json!({"kty": "RSA", "n": "AQAB", "e": "AQAB"});
        for (name, member) in [
            ("typ", json!("JWT")),
            ("alg", json!("EdDSA")),
            ("alg", json!("none")),
            ("crit", json!(["exp"])),
            ("jwk", private),
            ("jwk", symmetric),
            ("jwk", rsa),
            ("jwk", jwk(&other)),
            ("jwk", Value::Null),
        ] {
            let header = with(header(&key), name, member);
            let refused = verify(&signed(&key, &header, &claims())).unwrap_err();
            assert_eq!(refused.code, ErrorCode::InvalidDpopProof, "{header}");
        }
        let good = signed(&key, &header(&key), &claims());
        let (body, _) = good.rsplit_once('.').unwrap();
        for garbage in ["", "a.b.c", body, &"a".repeat(5000)] {
            assert!(verify(garbage).is_err());
        }
    }

    #[test]
    fn a_proof_counts_for_one_method_one_url_and_one_minute() {
        let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let outcome = |name, member| {
            let claims = with(claims(), name, member);
            verify(&signed(&key, &header(&key), &claims)).is_ok()
        };
        let shouted = URI.replace("https://auth.example.com", "HTTPS://Auth.Example.com:443");
        assert!(outcome("htu", json!(shouted)));
        assert!(outcome("htu", json!(format!("{URI}?x=1#y"))));
        let edits =
            "https>http ecosystem>admin .com>.com:8443 https://>https://x@ /token>/token/ https:>";
        for (part, other) in edits.split(' ').filter_map(|edit| edit.split_once('>')) {
            assert!(!outcome("htu", json!(URI.replace(part, other))), "{other}");
        }
        assert!(!outcome("htm", json!("GET")) && !outcome("htm", json!("post")));
        assert!(!outcome("jti", json!("")) && !outcome("jti", json!("j".repeat(257))));
        for (iat, fresh) in [(-61, false), (-60, true), (5, true), (6, false)] {
            assert_eq!(outcome("iat", json!(NOW + iat)), fresh, "{iat}");
        }
        assert!(!outcome("iat", json!(i64::MIN)) && !outcome("iat", json!(i64::MAX)));
        let bare = normalized_htu("https://api.example.com");
        assert_eq!(bare, normalized_htu("https://api.example.com/?q"));
    }

    #[test]
    fn a_proof_for_an_access_token_names_its_hash() {
        let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let ath = URL_SAFE_NO_PAD.encode(sha256(b"token-a"));
        let bound = signed(&key, &header(&key), &with(claims(), "ath", json!(ath)));
        let unbound = signed(&key, &header(&key), &claims());
        let check =
            |proof: &str, token| DpopProof::verify(proof, "POST", URI, Some(token), at(0)).is_ok();
        assert!(check(&bound, "token-a"));
        assert!(!check(&bound, "token-b"));
        assert!(!check(&unbound, "token-a"));
    }

    #[tokio::test]
    async fn a_proof_is_spent_by_its_first_use_in_a_realm() {
        let now = OffsetDateTime::now_utc();
        let state = crate::tests::state(now);
        let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let fresh = with(claims(), "iat", json!(now.unix_timestamp()));
        let proof = signed(&key, &header(&key), &fresh);
        let mut headers = HeaderMap::new();
        let none = state.proven_key("ecosystem", &headers, URI, now).await;
        assert_eq!(none, Ok(None));
        headers.insert("dpop", proof.parse().unwrap());
        let first = state.proven_key("ecosystem", &headers, URI, now).await;
        assert_eq!(first.unwrap().as_deref(), Some(key.kid()));
        let later = now + Duration::seconds(30);
        let again = state.proven_key("ecosystem", &headers, URI, later).await;
        assert_eq!(again.unwrap_err().code, ErrorCode::InvalidDpopProof);

        let next = with(fresh, "jti", json!("j-2"));
        headers.append("dpop", signed(&key, &header(&key), &next).parse().unwrap());
        let two = state.proven_key("ecosystem", &headers, URI, now).await;
        assert_eq!(two.unwrap_err().code, ErrorCode::InvalidDpopProof);
    }

    fn details(raw: &str) -> Result<AuthorizationDetails, ErrorCode> {
        AuthorizationDetails::parse(raw, &["payment_initiation", "mcp_tool"])
            .map_err(|error| error.code)
    }

    #[test]
    fn authorization_details_are_typed_and_serialize_for_the_policy() {
        let raw = json!([
            {"type": "mcp_tool", "locations": ["https://mcp.example.com/mcp"],
             "actions": ["call"], "datatypes": ["orders"], "identifier": "orders.search"},
            {"type": "payment_initiation"},
        ]);
        let parsed = details(&raw.to_string()).unwrap();
        assert_eq!(parsed.as_slice()[0].kind, "mcp_tool");
        assert_eq!(parsed.as_slice()[1].actions, None);
        assert_eq!(serde_json::to_value(&parsed).unwrap(), raw);
    }

    #[test]
    fn malformed_authorization_details_are_refused() {
        let one = |member: &str| format!(r#"[{{"type":"mcp_tool",{member}}}]"#);
        let many = |n: usize| vec![r#"{"type":"mcp_tool"}"#; n].join(",");
        assert!(details(&format!("[{}]", many(16))).is_ok());
        assert!(details(&one(r#""actions":["read"]"#)).is_ok());
        let whole = r#"|null|[]|{"type":"mcp_tool"}|[{"actions":["read"]}]|[{"type":"other"}]|
            [["mcp_tool"]]|[["mcp_tool",null,["read"],null,null]]|[{"type":"mcp_tool"},["mcp_tool"]]"#;
        // Among them a repeated member, spelled plainly or escaped.
        let members = r#""type":"payment_initiation"|"actions":["read"],"actions":["write"]|
            "actions":["read"],"\u0061ctions":["write"]|"amount":"5000"|"actions":[]|"actions":"read"|
            "actions":[["read"]]|"actions":[""]|"actions":null|"locations":null|
            "datatypes":null|"identifier":null|"actions":[null]|"datatypes":["a\u0000b"]|"identifier":{"a":{"b":1}}|
            "locations":["http://mcp.example.com/"]|"locations":["not a uri"]"#;
        let limits = [
            format!("[{}]", many(17)),
            one(&format!(r#""identifier":"{}""#, "i".repeat(256))),
            one(&format!(r#""actions":[{}]"#, vec![r#""a""#; 33].join(","))),
            format!("{}[]", " ".repeat(16 * 1024)),
        ];
        let whole = whole.split('|').map(str::to_owned);
        let members = members.split('|').map(|member| one(member.trim()));
        for bad in whole.chain(members).chain(limits) {
            let refused = Err(ErrorCode::InvalidAuthorizationDetails);
            assert_eq!(details(&bad), refused, "{bad:.80}");
        }
    }
}
