//! `EdDSA` (Ed25519) and `ES256` (P-256) JWT signing, and the strict verifier.
//!
//! The verifier never lets the token choose how it is checked (`SEC-04`):
//!
//! 1. the header `alg` must be the literal `EdDSA` or `ES256` — `none`, `HS*`, `RS*`, `PS*`
//!    and everything else stop there, before any key is looked at;
//! 2. the header must carry a `kid` naming a key the caller currently trusts;
//! 3. that key's own algorithm must equal the header `alg`;
//! 4. only then is the signature checked, with that key and that one algorithm;
//! 5. `iss`, `aud`, `exp` and `nbf` are checked against a caller-supplied clock.

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, ED25519, EcdsaKeyPair,
    Ed25519KeyPair, KeyPair, ParsedPublicKey,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::{Jwk, PublicKeyUse, ThumbprintHash};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use time::{Duration, OffsetDateTime};

use crate::error::CryptoError;
use crate::secret::SecretBytes;

/// The only signature algorithms this crate signs or accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigningAlgorithm {
    /// `EdDSA` over Ed25519.
    EdDsa,
    /// ECDSA over P-256 with SHA-256.
    Es256,
}

impl SigningAlgorithm {
    /// The JOSE `alg` name, as stored in `jwks_keys.alg`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
            Self::Es256 => "ES256",
        }
    }

    /// The whitelist. Matching is exact and case-sensitive.
    fn from_header(alg: &str) -> Option<Self> {
        match alg {
            "EdDSA" => Some(Self::EdDsa),
            "ES256" => Some(Self::Es256),
            _ => None,
        }
    }

    const fn jwt(self) -> Algorithm {
        match self {
            Self::EdDsa => Algorithm::EdDSA,
            Self::Es256 => Algorithm::ES256,
        }
    }
}

/// A public key, its algorithm, and the `kid` tokens use to name it.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyingKey {
    kid: String,
    algorithm: SigningAlgorithm,
    /// Ed25519: the 32-byte key. P-256: the 65-byte uncompressed point.
    public: Vec<u8>,
}

/// Whether an Ed25519 public key is one no signer can hold: its `y` is not below the field
/// prime, or the point has order 1, 2, 4 or 8, so that it "verifies" signatures nobody made.
fn ed25519_is_degenerate(point: [u8; 32]) -> bool {
    // The `y` of the two points of order 8 (either sign of `x`).
    const ORDER_8: [[u8; 32]; 2] = [
        [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x05,
        ],
        [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0x7a,
        ],
    ];
    let mut y = point;
    // The top bit is the sign of `x`.
    y[31] &= 0x7f;
    // `y` in 2^255 - 20 ..: `p - 1` (order 2) and everything that is not reduced.
    let at_the_prime = y[0] >= 0xec && y[31] == 0x7f && y[1..31].iter().all(|b| *b == 0xff);
    // 0 (order 4) and 1 (the neutral element).
    let zero_or_one = y[0] <= 1 && y[1..].iter().all(|b| *b == 0);
    at_the_prime || zero_or_one || ORDER_8.contains(&y)
}

impl VerifyingKey {
    /// The key a public JWK describes (RFC 7517), for keys that were made elsewhere.
    ///
    /// Exactly two shapes are accepted: `{"kty":"OKP","crv":"Ed25519","x"}` (RFC 8037) and
    /// `{"kty":"EC","crv":"P-256","x","y"}` (RFC 7518), each coordinate 32 bytes in unpadded
    /// base64url. `alg`, if present, must be the curve's own (`EdDSA`, `ES256`) and `use`
    /// must be `sig`. The key is named by `kid`; without one, by its RFC 7638 thumbprint,
    /// like a generated key.
    ///
    /// # Errors
    /// [`CryptoError::InvalidKey`] for anything else, in particular a JWK with a private
    /// member (`d` and the RSA and symmetric ones), another curve or key type, a coordinate
    /// of another length, a P-256 point that is not on the curve (the all-zero one
    /// included; the point at infinity has no such encoding), and an Ed25519 key that is
    /// not reduced or has small order. An Ed25519 `x` that decodes to no point at all is not
    /// detected here; no signature verifies under it.
    pub fn from_public_jwk(jwk: &Value) -> Result<Self, CryptoError> {
        const PRIVATE: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];
        let members = jwk.as_object().ok_or(CryptoError::InvalidKey)?;
        if PRIVATE.iter().any(|name| members.contains_key(*name)) {
            return Err(CryptoError::InvalidKey);
        }
        let text = |name: &str| match members.get(name) {
            None => Ok(None),
            Some(value) => value.as_str().map(Some).ok_or(CryptoError::InvalidKey),
        };
        let coordinate = |name: &str| {
            let decoded = URL_SAFE_NO_PAD.decode(text(name)?.ok_or(CryptoError::InvalidKey)?);
            decoded
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or(CryptoError::InvalidKey)
        };
        let (algorithm, public) = match (text("kty")?, text("crv")?) {
            (Some("OKP"), Some("Ed25519")) if !members.contains_key("y") => {
                let x = coordinate("x")?;
                if ed25519_is_degenerate(x) {
                    return Err(CryptoError::InvalidKey);
                }
                (SigningAlgorithm::EdDsa, x.to_vec())
            }
            (Some("EC"), Some("P-256")) => {
                // SEC 1 uncompressed point.
                let point = [&[0x04][..], &coordinate("x")?, &coordinate("y")?].concat();
                (SigningAlgorithm::Es256, point)
            }
            _ => return Err(CryptoError::InvalidKey),
        };
        // Parsed once by the library that will verify with it: P-256 points off the curve
        // stop here.
        match algorithm {
            SigningAlgorithm::EdDsa => ParsedPublicKey::new(&ED25519, &public),
            SigningAlgorithm::Es256 => ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &public),
        }
        .map_err(|_| CryptoError::InvalidKey)?;
        if text("alg")?.is_some_and(|alg| alg != algorithm.as_str())
            || text("use")?.is_some_and(|usage| usage != "sig")
        {
            return Err(CryptoError::InvalidKey);
        }
        let kid = match text("kid")? {
            Some("") => return Err(CryptoError::InvalidKey),
            Some(kid) => kid.to_owned(),
            None => public_jwk(algorithm, &public)?
                .thumbprint(ThumbprintHash::SHA256)
                .map_err(|_| CryptoError::InvalidKey)?,
        };
        Ok(Self {
            kid,
            algorithm,
            public,
        })
    }

    /// The key id.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The one algorithm this key verifies.
    #[must_use]
    pub const fn algorithm(&self) -> SigningAlgorithm {
        self.algorithm
    }

    /// The RFC 7517 public JWK (`kty`, `crv`, `x`, `y` for P-256, `kid`, `alg`, `use: sig`).
    ///
    /// # Errors
    /// [`CryptoError::InvalidKey`] if the stored public key bytes are not a valid key.
    pub fn to_jwk(&self) -> Result<Jwk, CryptoError> {
        let mut jwk = public_jwk(self.algorithm, &self.public)?;
        jwk.common.key_id = Some(self.kid.clone());
        jwk.common.public_key_use = Some(PublicKeyUse::Signature);
        Ok(jwk)
    }

    /// Verifies `token` against this key only. See [`VerificationPolicy`] for the checks.
    ///
    /// # Errors
    /// The specific [`CryptoError`] for the first check that fails.
    pub fn verify<T: DeserializeOwned>(
        &self,
        token: &str,
        policy: &VerificationPolicy,
        now: OffsetDateTime,
    ) -> Result<T, CryptoError> {
        verify_with(token, policy, now, |kid| (kid == self.kid).then_some(self))
    }

    fn decoding_key(&self) -> DecodingKey {
        match self.algorithm {
            SigningAlgorithm::EdDsa => DecodingKey::from_ed_der(&self.public),
            SigningAlgorithm::Es256 => DecodingKey::from_ec_der(&self.public),
        }
    }
}

impl std::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// A private signing key. The PKCS#8 bytes are zeroed on drop and hidden from `Debug`.
#[derive(Debug)]
pub struct SigningKey {
    verifying: VerifyingKey,
    pkcs8: SecretBytes,
}

impl SigningKey {
    /// Generates a new key pair. The `kid` is the key's RFC 7638 SHA-256 thumbprint.
    ///
    /// # Errors
    /// [`CryptoError::OperationFailed`] if key generation fails.
    pub fn generate(algorithm: SigningAlgorithm) -> Result<Self, CryptoError> {
        let failed = |_| CryptoError::OperationFailed;
        let (public, pkcs8) = match algorithm {
            SigningAlgorithm::EdDsa => {
                let pair = Ed25519KeyPair::generate().map_err(failed)?;
                let document = pair.to_pkcs8v1().map_err(failed)?;
                (
                    pair.public_key().as_ref().to_vec(),
                    SecretBytes::from_slice(document.as_ref()),
                )
            }
            SigningAlgorithm::Es256 => {
                let pair =
                    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).map_err(failed)?;
                let document = pair.to_pkcs8v1().map_err(failed)?;
                (
                    pair.public_key().as_ref().to_vec(),
                    SecretBytes::from_slice(document.as_ref()),
                )
            }
        };
        let kid = public_jwk(algorithm, &public)?
            .thumbprint(ThumbprintHash::SHA256)
            .map_err(|_| CryptoError::OperationFailed)?;
        Ok(Self {
            verifying: VerifyingKey {
                kid,
                algorithm,
                public,
            },
            pkcs8,
        })
    }

    /// Loads a stored key from its PKCS#8 DER encoding.
    ///
    /// # Errors
    /// [`CryptoError::InvalidKey`] if `kid` is empty or `pkcs8_der` is not a private key for
    /// `algorithm`.
    pub fn from_pkcs8_der(
        kid: impl Into<String>,
        algorithm: SigningAlgorithm,
        pkcs8_der: &[u8],
    ) -> Result<Self, CryptoError> {
        let kid = kid.into();
        if kid.is_empty() {
            return Err(CryptoError::InvalidKey);
        }
        let invalid = |_| CryptoError::InvalidKey;
        let public = match algorithm {
            SigningAlgorithm::EdDsa => Ed25519KeyPair::from_pkcs8(pkcs8_der)
                .map_err(invalid)?
                .public_key()
                .as_ref()
                .to_vec(),
            SigningAlgorithm::Es256 => {
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_der)
                    .map_err(invalid)?
                    .public_key()
                    .as_ref()
                    .to_vec()
            }
        };
        Ok(Self {
            verifying: VerifyingKey {
                kid,
                algorithm,
                public,
            },
            pkcs8: SecretBytes::from_slice(pkcs8_der),
        })
    }

    /// The key id.
    #[must_use]
    pub fn kid(&self) -> &str {
        self.verifying.kid()
    }

    /// The algorithm this key signs with.
    #[must_use]
    pub const fn algorithm(&self) -> SigningAlgorithm {
        self.verifying.algorithm()
    }

    /// The public half.
    #[must_use]
    pub const fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying
    }

    /// The PKCS#8 private key, for handing to a secret store. Never log it.
    #[must_use]
    pub fn expose_pkcs8_der(&self) -> &[u8] {
        self.pkcs8.expose()
    }

    /// Signs `claims` as a compact JWT whose header names this key's `alg` and `kid`.
    ///
    /// # Errors
    /// [`CryptoError::OperationFailed`] if serialization or signing fails.
    pub fn sign<T: Serialize>(&self, claims: &T) -> Result<String, CryptoError> {
        sign_with(&self.verifying, &self.pkcs8, claims)
    }

    pub(crate) fn into_parts(self) -> (VerifyingKey, SecretBytes) {
        (self.verifying, self.pkcs8)
    }
}

pub(crate) fn sign_with<T: Serialize>(
    key: &VerifyingKey,
    pkcs8: &SecretBytes,
    claims: &T,
) -> Result<String, CryptoError> {
    let mut header = Header::new(key.algorithm.jwt());
    header.kid = Some(key.kid.clone());
    // `EncodingKey` holds its own copy of the private key and zeroes it on drop.
    let encoding = match key.algorithm {
        SigningAlgorithm::EdDsa => EncodingKey::from_ed_der(pkcs8.expose()),
        SigningAlgorithm::Es256 => EncodingKey::from_ec_der(pkcs8.expose()),
    };
    jsonwebtoken::encode(&header, claims, &encoding).map_err(|_| CryptoError::OperationFailed)
}

fn public_jwk(algorithm: SigningAlgorithm, public: &[u8]) -> Result<Jwk, CryptoError> {
    let key = match algorithm {
        SigningAlgorithm::EdDsa => DecodingKey::from_ed_der(public),
        SigningAlgorithm::Es256 => DecodingKey::from_ec_der(public),
    };
    Jwk::from_decoding_key(&key, Some(algorithm.jwt())).map_err(|_| CryptoError::InvalidKey)
}

/// What a token must satisfy besides carrying a valid signature.
///
/// - `iss` must be a string equal to `issuer`.
/// - `aud` must be `audience`, or a non-empty array of non-empty strings that contains it.
///   An empty `aud` (`""`, `[]`, or an array with an empty entry) is always rejected.
/// - `exp` is required and must be an integer; the token is rejected once
///   `now - leeway >= exp`.
/// - `nbf` is optional; when present the token is rejected while `now + leeway < nbf`.
///
/// The leeway is zero unless [`Self::with_leeway_secs`] opts in to some clock skew.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationPolicy {
    issuer: String,
    audience: String,
    leeway_secs: u32,
}

impl VerificationPolicy {
    /// The most clock skew a policy may allow, in seconds.
    pub const MAX_LEEWAY_SECS: u32 = 60;

    /// A policy for one exact issuer and one exact audience, with no clock-skew leeway.
    ///
    /// # Errors
    /// [`CryptoError::InvalidPolicy`] if `issuer` or `audience` is empty or only whitespace.
    pub fn new(
        issuer: impl Into<String>,
        audience: impl Into<String>,
    ) -> Result<Self, CryptoError> {
        let (issuer, audience) = (issuer.into(), audience.into());
        if issuer.trim().is_empty() || audience.trim().is_empty() {
            return Err(CryptoError::InvalidPolicy);
        }
        Ok(Self {
            issuer,
            audience,
            leeway_secs: 0,
        })
    }

    /// Allows `secs` seconds of clock skew on `exp` and `nbf`.
    ///
    /// # Errors
    /// [`CryptoError::InvalidPolicy`] if `secs` exceeds [`Self::MAX_LEEWAY_SECS`].
    pub fn with_leeway_secs(mut self, secs: u32) -> Result<Self, CryptoError> {
        if secs > Self::MAX_LEEWAY_SECS {
            return Err(CryptoError::InvalidPolicy);
        }
        self.leeway_secs = secs;
        Ok(self)
    }

    /// The allowed clock skew.
    #[must_use]
    pub fn leeway(&self) -> Duration {
        Duration::seconds(i64::from(self.leeway_secs))
    }
}

/// Only the header fields the verifier acts on. Unknown fields (`jwk`, `jku`, `x5u`, ...) are
/// ignored: keys come from the caller's `lookup`, never from the token.
#[derive(serde::Deserialize)]
struct TokenHeader {
    alg: String,
    kid: Option<String>,
    crit: Option<Value>,
}

/// The strict verifier. `lookup` maps a `kid` to a currently trusted key.
pub(crate) fn verify_with<'k, T: DeserializeOwned>(
    token: &str,
    policy: &VerificationPolicy,
    now: OffsetDateTime,
    lookup: impl FnOnce(&str) -> Option<&'k VerifyingKey>,
) -> Result<T, CryptoError> {
    let mut parts = token.split('.');
    let (Some(header), Some(_payload), Some(_signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(CryptoError::MalformedToken);
    };
    let header = URL_SAFE_NO_PAD
        .decode(header)
        .map_err(|_| CryptoError::MalformedToken)?;
    let header: TokenHeader =
        serde_json::from_slice(&header).map_err(|_| CryptoError::MalformedToken)?;

    let algorithm =
        SigningAlgorithm::from_header(&header.alg).ok_or(CryptoError::AlgorithmNotAllowed)?;
    if header.crit.is_some() {
        return Err(CryptoError::UnsupportedCriticalHeader);
    }
    let kid = header.kid.ok_or(CryptoError::MissingKid)?;
    let key = lookup(&kid).ok_or(CryptoError::UnknownKid)?;
    if key.algorithm != algorithm {
        return Err(CryptoError::AlgorithmMismatch);
    }

    // Signature only: every claim check below is ours, so it can run on the caller's clock.
    let mut signature_only = Validation::new(algorithm.jwt());
    signature_only.required_spec_claims.clear();
    signature_only.validate_exp = false;
    signature_only.validate_nbf = false;
    signature_only.validate_aud = false;
    let claims = jsonwebtoken::decode::<Value>(token, &key.decoding_key(), &signature_only)
        .map_err(|error| match error.kind() {
            ErrorKind::Base64(_) | ErrorKind::Json(_) | ErrorKind::Utf8(_) => {
                CryptoError::MalformedToken
            }
            _ => CryptoError::InvalidSignature,
        })?
        .claims;

    check_claims(&claims, policy, now)?;
    serde_json::from_value(claims).map_err(|_| CryptoError::InvalidClaim("claims"))
}

fn check_claims(
    claims: &Value,
    policy: &VerificationPolicy,
    now: OffsetDateTime,
) -> Result<(), CryptoError> {
    let claims = claims.as_object().ok_or(CryptoError::MalformedToken)?;

    match claims.get("iss").map(Value::as_str) {
        Some(Some(issuer)) if issuer == policy.issuer => {}
        Some(Some(_)) => return Err(CryptoError::InvalidIssuer),
        _ => return Err(CryptoError::InvalidClaim("iss")),
    }

    // An empty audience names nobody, so it is rejected whatever the policy says.
    let audience_matches = match claims.get("aud") {
        Some(Value::String(audience)) => !audience.is_empty() && *audience == policy.audience,
        Some(Value::Array(audiences)) => {
            let audiences: Vec<&str> = audiences
                .iter()
                .map(Value::as_str)
                .collect::<Option<_>>()
                .ok_or(CryptoError::InvalidClaim("aud"))?;
            !audiences.iter().any(|audience| audience.is_empty())
                && audiences.contains(&policy.audience.as_str())
        }
        _ => return Err(CryptoError::InvalidClaim("aud")),
    };
    if !audience_matches {
        return Err(CryptoError::InvalidAudience);
    }

    let now = now.unix_timestamp();
    let leeway = i64::from(policy.leeway_secs);

    let expires_at = claims
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or(CryptoError::InvalidClaim("exp"))?;
    if now.saturating_sub(leeway) >= expires_at {
        return Err(CryptoError::TokenExpired);
    }

    if let Some(not_before) = claims.get("nbf") {
        let not_before = not_before
            .as_i64()
            .ok_or(CryptoError::InvalidClaim("nbf"))?;
        if now.saturating_add(leeway) < not_before {
            return Err(CryptoError::TokenNotYetValid);
        }
    }

    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use serde_json::json;

    use super::*;

    pub(crate) const ISSUER: &str = "https://sso.example.test/realms/main";
    pub(crate) const AUDIENCE: &str = "api:app-a";
    const BOTH: [SigningAlgorithm; 2] = [SigningAlgorithm::EdDsa, SigningAlgorithm::Es256];

    pub(crate) fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    pub(crate) fn policy() -> VerificationPolicy {
        VerificationPolicy::new(ISSUER, AUDIENCE).unwrap()
    }

    /// Claims valid at [`now`] for [`policy`], expiring in five minutes.
    pub(crate) fn claims() -> Value {
        json!({
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": "0190a5e2-7c1b-7cc3-9d5e-2f6a8b1c4d3e",
            "exp": now().unix_timestamp() + 300,
        })
    }

    fn with(mut base: Value, name: &str, value: Value) -> Value {
        base[name] = value;
        base
    }

    fn without(mut base: Value, name: &str) -> Value {
        base.as_object_mut().unwrap().remove(name);
        base
    }

    fn b64(bytes: impl AsRef<[u8]>) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    /// Splits a compact token into its three base64url parts.
    fn parts(token: &str) -> [&str; 3] {
        let parts: Vec<&str> = token.split('.').collect();
        parts.try_into().unwrap()
    }

    /// Re-heads a token: same payload and signature, a different header.
    fn with_header(token: &str, header: &Value) -> String {
        let [_, payload, signature] = parts(token);
        format!("{}.{payload}.{signature}", b64(header.to_string()))
    }

    fn verify(key: &SigningKey, token: &str) -> Result<Value, CryptoError> {
        key.verifying_key().verify(token, &policy(), now())
    }

    #[test]
    fn signs_and_verifies_with_both_algorithms() {
        for algorithm in BOTH {
            let key = SigningKey::generate(algorithm).unwrap();
            let token = key.sign(&claims()).unwrap();

            let header: Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts(&token)[0]).unwrap()).unwrap();
            assert_eq!(header["alg"], algorithm.as_str());
            assert_eq!(header["kid"], key.kid());

            assert_eq!(verify(&key, &token).unwrap(), claims());
        }
    }

    #[test]
    fn a_stored_key_signs_tokens_the_original_key_verifies() {
        for algorithm in BOTH {
            let original = SigningKey::generate(algorithm).unwrap();
            let restored =
                SigningKey::from_pkcs8_der(original.kid(), algorithm, original.expose_pkcs8_der())
                    .unwrap();
            assert_eq!(restored.verifying_key(), original.verifying_key());
            assert!(verify(&original, &restored.sign(&claims()).unwrap()).is_ok());
        }
    }

    #[test]
    fn rejects_key_bytes_of_the_other_algorithm_and_empty_kids() {
        let ed = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let ec = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
        for (algorithm, der) in [
            (SigningAlgorithm::Es256, ed.expose_pkcs8_der()),
            (SigningAlgorithm::EdDsa, ec.expose_pkcs8_der()),
            (SigningAlgorithm::EdDsa, &b"not a key"[..]),
        ] {
            assert_eq!(
                SigningKey::from_pkcs8_der("kid", algorithm, der).unwrap_err(),
                CryptoError::InvalidKey
            );
        }
        assert_eq!(
            SigningKey::from_pkcs8_der("", SigningAlgorithm::EdDsa, ed.expose_pkcs8_der())
                .unwrap_err(),
            CryptoError::InvalidKey
        );
    }

    #[test]
    fn rejects_alg_none() {
        for algorithm in BOTH {
            let key = SigningKey::generate(algorithm).unwrap();
            let [_, payload, signature] = parts(&key.sign(&claims()).unwrap()).map(String::from);
            for none in ["none", "None", "NONE", "nOnE", ""] {
                let header = b64(json!({"alg": none, "typ": "JWT", "kid": key.kid()}).to_string());
                // Unsigned, and also carrying the real signature of the original token.
                for forged in [
                    format!("{header}.{payload}."),
                    format!("{header}.{payload}.{signature}"),
                ] {
                    assert_eq!(
                        verify(&key, &forged).unwrap_err(),
                        CryptoError::AlgorithmNotAllowed
                    );
                }
            }
        }
    }

    #[test]
    fn rejects_hmac_tokens_keyed_with_the_public_key() {
        for algorithm in BOTH {
            let key = SigningKey::generate(algorithm).unwrap();
            let jwk = serde_json::to_string(&key.verifying_key().to_jwk().unwrap()).unwrap();
            // The classic confusion attack: the public key, in every form an attacker can
            // fetch, used as the HMAC secret.
            for secret in [key.verifying_key().public.as_slice(), jwk.as_bytes()] {
                for hmac in [Algorithm::HS256, Algorithm::HS384, Algorithm::HS512] {
                    let mut header = Header::new(hmac);
                    header.kid = Some(key.kid().to_owned());
                    let forged = jsonwebtoken::encode(
                        &header,
                        &claims(),
                        &EncodingKey::from_secret(secret).unwrap(),
                    )
                    .unwrap();
                    assert_eq!(
                        verify(&key, &forged).unwrap_err(),
                        CryptoError::AlgorithmNotAllowed
                    );
                }
            }
        }
    }

    #[test]
    fn rejects_every_algorithm_outside_the_whitelist() {
        for algorithm in BOTH {
            let key = SigningKey::generate(algorithm).unwrap();
            let token = key.sign(&claims()).unwrap();
            for alg in [
                "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES384", "ES512", "ES256K",
                "HS256", "eddsa", "EDDSA", "es256", "Ed25519", "EdDSA ", " ES256",
            ] {
                let forged = with_header(&token, &json!({"alg": alg, "kid": key.kid()}));
                assert_eq!(
                    verify(&key, &forged).unwrap_err(),
                    CryptoError::AlgorithmNotAllowed,
                    "{alg}"
                );
            }
        }
    }

    #[test]
    fn rejects_a_whitelisted_algorithm_that_is_not_the_keys_own() {
        let ed = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let ec = SigningKey::generate(SigningAlgorithm::Es256).unwrap();

        let ed_as_es256 = with_header(
            &ed.sign(&claims()).unwrap(),
            &json!({"alg": "ES256", "kid": ed.kid()}),
        );
        assert_eq!(
            verify(&ed, &ed_as_es256).unwrap_err(),
            CryptoError::AlgorithmMismatch
        );

        let ec_as_eddsa = with_header(
            &ec.sign(&claims()).unwrap(),
            &json!({"alg": "EdDSA", "kid": ec.kid()}),
        );
        assert_eq!(
            verify(&ec, &ec_as_eddsa).unwrap_err(),
            CryptoError::AlgorithmMismatch
        );
    }

    #[test]
    fn rejects_missing_and_tampered_kid() {
        for algorithm in BOTH {
            let key = SigningKey::generate(algorithm).unwrap();
            let other = SigningKey::generate(algorithm).unwrap();
            let token = key.sign(&claims()).unwrap();
            let alg = algorithm.as_str();

            let no_kid = with_header(&token, &json!({"alg": alg}));
            assert_eq!(verify(&key, &no_kid).unwrap_err(), CryptoError::MissingKid);

            for kid in [
                json!(format!("{}x", key.kid())),
                json!(""),
                json!(other.kid()),
            ] {
                let forged = with_header(&token, &json!({"alg": alg, "kid": kid}));
                assert_eq!(verify(&key, &forged).unwrap_err(), CryptoError::UnknownKid);
            }

            // A kid that is not a string is a malformed header, not a lookup.
            let numeric = with_header(&token, &json!({"alg": alg, "kid": 1}));
            assert_eq!(
                verify(&key, &numeric).unwrap_err(),
                CryptoError::MalformedToken
            );

            // Another key's token presented under this key's kid.
            let relabelled = with_header(
                &other.sign(&claims()).unwrap(),
                &json!({"alg": alg, "typ": "JWT", "kid": key.kid()}),
            );
            assert_eq!(
                verify(&key, &relabelled).unwrap_err(),
                CryptoError::InvalidSignature
            );
        }
    }

    #[test]
    fn rejects_modified_payloads_and_signatures() {
        for algorithm in BOTH {
            let key = SigningKey::generate(algorithm).unwrap();
            let token = key.sign(&claims()).unwrap();
            let [header, payload, signature] = parts(&token);

            let elevated = b64(with(claims(), "sub", json!("admin")).to_string());
            assert_eq!(
                verify(&key, &format!("{header}.{elevated}.{signature}")).unwrap_err(),
                CryptoError::InvalidSignature
            );

            let mut raw = URL_SAFE_NO_PAD.decode(signature).unwrap();
            raw[0] ^= 0x01;
            for bad in [b64(&raw), b64(&raw[1..]), String::new(), b64([0u8; 64])] {
                assert_eq!(
                    verify(&key, &format!("{header}.{payload}.{bad}")).unwrap_err(),
                    CryptoError::InvalidSignature
                );
            }
        }
    }

    #[test]
    fn rejects_critical_headers_and_malformed_tokens() {
        let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let token = key.sign(&claims()).unwrap();

        let critical = with_header(
            &token,
            &json!({"alg": "EdDSA", "kid": key.kid(), "crit": ["exp"]}),
        );
        assert_eq!(
            verify(&key, &critical).unwrap_err(),
            CryptoError::UnsupportedCriticalHeader
        );

        let duplicate_alg = {
            let [_, payload, signature] = parts(&token);
            let header = format!(r#"{{"alg":"none","alg":"EdDSA","kid":"{}"}}"#, key.kid());
            format!("{}.{payload}.{signature}", b64(header))
        };
        let [header, payload, _] = parts(&token);
        for malformed in [
            String::new(),
            "a.b".to_owned(),
            format!("{token}.extra"),
            format!("{header}.{payload}"),
            format!("!!!.{payload}.sig"),
            format!("{}.{payload}.sig", b64("not json")),
            format!(
                "{}.{payload}.sig",
                b64(json!({"kid": key.kid()}).to_string())
            ),
            format!(
                "{}.{payload}.sig",
                b64(json!({"alg": 1, "kid": key.kid()}).to_string())
            ),
            format!("{header}=.{payload}.sig"),
            duplicate_alg,
        ] {
            assert_eq!(
                verify(&key, &malformed).unwrap_err(),
                CryptoError::MalformedToken,
                "{malformed}"
            );
        }

        // A correctly signed payload that is not a JSON object.
        let array = key.sign(&json!(["not", "claims"])).unwrap();
        assert_eq!(
            verify(&key, &array).unwrap_err(),
            CryptoError::MalformedToken
        );
    }

    #[test]
    fn exp_is_strict_by_default() {
        let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let at = now().unix_timestamp();
        let sign = |exp: Value| key.sign(&with(claims(), "exp", exp)).unwrap();

        assert!(verify(&key, &sign(json!(at + 1))).is_ok());
        // SEC-04: a token is expired from the very second of its `exp`.
        for expired in [at, at - 1, at - 30, at - 3600, 0, -1] {
            assert_eq!(
                verify(&key, &sign(json!(expired))).unwrap_err(),
                CryptoError::TokenExpired,
                "{expired}"
            );
        }

        // `exp` is mandatory and must be an integer.
        let missing = key.sign(&without(claims(), "exp")).unwrap();
        assert_eq!(
            verify(&key, &missing).unwrap_err(),
            CryptoError::InvalidClaim("exp")
        );
        for bad in [
            json!("9999999999"),
            json!(null),
            json!(1.9e9),
            json!(u64::MAX),
            json!([]),
        ] {
            assert_eq!(
                verify(&key, &sign(bad)).unwrap_err(),
                CryptoError::InvalidClaim("exp")
            );
        }
    }

    #[test]
    fn nbf_is_strict_by_default() {
        let key = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
        let at = now().unix_timestamp();
        let sign = |nbf: Value| key.sign(&with(claims(), "nbf", nbf)).unwrap();

        assert!(verify(&key, &sign(json!(at - 60))).is_ok());
        assert!(verify(&key, &sign(json!(at))).is_ok());
        // SEC-04: any `nbf` in the future is rejected, even by one second.
        for future in [at + 1, at + 30, at + 86_400] {
            assert_eq!(
                verify(&key, &sign(json!(future))).unwrap_err(),
                CryptoError::TokenNotYetValid,
                "{future}"
            );
        }
        for bad in [json!("0"), json!(null), json!(1.5), json!({})] {
            assert_eq!(
                verify(&key, &sign(bad)).unwrap_err(),
                CryptoError::InvalidClaim("nbf")
            );
        }
    }

    #[test]
    fn leeway_is_an_explicit_opt_in_capped_at_sixty_seconds() {
        assert_eq!(policy().leeway(), Duration::ZERO);
        assert_eq!(policy().with_leeway_secs(0).unwrap(), policy());
        assert_eq!(
            policy().with_leeway_secs(60).unwrap().leeway(),
            Duration::seconds(60)
        );
        for too_wide in [61, 300, u32::MAX] {
            assert_eq!(
                policy().with_leeway_secs(too_wide).unwrap_err(),
                CryptoError::InvalidPolicy
            );
        }

        let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let at = now().unix_timestamp();
        let lenient = policy().with_leeway_secs(30).unwrap();
        let check = |name: &str, value: i64| {
            let token = key.sign(&with(claims(), name, json!(value))).unwrap();
            key.verifying_key().verify::<Value>(&token, &lenient, now())
        };

        // Inside the 30 s window, and the second it closes.
        assert!(check("exp", at).is_ok());
        assert!(check("exp", at - 29).is_ok());
        assert_eq!(
            check("exp", at - 30).unwrap_err(),
            CryptoError::TokenExpired
        );
        assert!(check("nbf", at + 30).is_ok());
        assert_eq!(
            check("nbf", at + 31).unwrap_err(),
            CryptoError::TokenNotYetValid
        );
    }

    #[test]
    fn a_policy_needs_a_real_issuer_and_audience() {
        for blank in ["", " ", "\t\n", "\u{a0}\u{3000}"] {
            assert_eq!(
                VerificationPolicy::new(blank, AUDIENCE).unwrap_err(),
                CryptoError::InvalidPolicy,
                "issuer {blank:?}"
            );
            assert_eq!(
                VerificationPolicy::new(ISSUER, blank).unwrap_err(),
                CryptoError::InvalidPolicy,
                "audience {blank:?}"
            );
        }
        assert!(VerificationPolicy::new(ISSUER, AUDIENCE).is_ok());
    }

    #[test]
    fn an_empty_audience_claim_is_rejected_unconditionally() {
        let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        for empty in [
            json!(""),
            json!([]),
            json!([""]),
            json!([AUDIENCE, ""]),
            json!(["", AUDIENCE]),
        ] {
            let token = key.sign(&with(claims(), "aud", empty.clone())).unwrap();
            assert_eq!(
                verify(&key, &token).unwrap_err(),
                CryptoError::InvalidAudience,
                "{empty}"
            );
        }
    }

    #[test]
    fn requires_the_exact_issuer() {
        let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let sign = |claims: Value| key.sign(&claims).unwrap();

        for other in [
            "https://sso.example.test/realms/other",
            "https://sso.example.test/realms/main/",
            "https://sso.example.test/realms/mai",
            "HTTPS://SSO.EXAMPLE.TEST/REALMS/MAIN",
            "",
        ] {
            assert_eq!(
                verify(&key, &sign(with(claims(), "iss", json!(other)))).unwrap_err(),
                CryptoError::InvalidIssuer,
                "{other}"
            );
        }
        assert_eq!(
            verify(&key, &sign(without(claims(), "iss"))).unwrap_err(),
            CryptoError::InvalidClaim("iss")
        );
        // An array is not a valid `iss`, even when it contains the right issuer.
        assert_eq!(
            verify(&key, &sign(with(claims(), "iss", json!([ISSUER])))).unwrap_err(),
            CryptoError::InvalidClaim("iss")
        );
    }

    #[test]
    fn requires_the_exact_audience() {
        let key = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
        let sign = |aud: Value| key.sign(&with(claims(), "aud", aud)).unwrap();

        assert!(verify(&key, &sign(json!([AUDIENCE]))).is_ok());
        assert!(verify(&key, &sign(json!(["api:app-b", AUDIENCE]))).is_ok());

        // SEC-08: a token minted for app B is useless at app A.
        for other in [
            json!("api:app-b"),
            json!("api:app-a2"),
            json!("api:app-"),
            json!("API:APP-A"),
            json!(""),
            json!(["api:app-b", "api:app-c"]),
            json!([]),
        ] {
            assert_eq!(
                verify(&key, &sign(other.clone())).unwrap_err(),
                CryptoError::InvalidAudience,
                "{other}"
            );
        }
        for bad in [
            json!(null),
            json!(7),
            json!([AUDIENCE, 7]),
            json!({"a": AUDIENCE}),
        ] {
            assert_eq!(
                verify(&key, &sign(bad)).unwrap_err(),
                CryptoError::InvalidClaim("aud")
            );
        }
        let missing = key.sign(&without(claims(), "aud")).unwrap();
        assert_eq!(
            verify(&key, &missing).unwrap_err(),
            CryptoError::InvalidClaim("aud")
        );
    }

    #[test]
    fn reports_claims_that_do_not_fit_the_callers_type() {
        let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let token = key.sign(&claims()).unwrap();
        assert_eq!(
            key.verifying_key()
                .verify::<Vec<String>>(&token, &policy(), now())
                .unwrap_err(),
            CryptoError::InvalidClaim("claims")
        );
    }

    #[test]
    fn public_jwk_has_the_rfc_7517_members_and_no_private_ones() {
        let ed = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let jwk = serde_json::to_value(ed.verifying_key().to_jwk().unwrap()).unwrap();
        assert_eq!(
            jwk,
            json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": b64(&ed.verifying_key().public),
                "kid": ed.kid(),
                "alg": "EdDSA",
                "use": "sig",
            })
        );

        let ec = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
        let public = &ec.verifying_key().public;
        assert_eq!((public.len(), public[0]), (65, 0x04));
        let jwk = serde_json::to_value(ec.verifying_key().to_jwk().unwrap()).unwrap();
        assert_eq!(
            jwk,
            json!({
                "kty": "EC",
                "crv": "P-256",
                "x": b64(&public[1..33]),
                "y": b64(&public[33..]),
                "kid": ec.kid(),
                "alg": "ES256",
                "use": "sig",
            })
        );
    }

    #[test]
    fn a_public_jwk_gives_back_the_key_it_was_made_from() {
        for algorithm in BOTH {
            let key = SigningKey::generate(algorithm).unwrap();
            let mut jwk = serde_json::to_value(key.verifying_key().to_jwk().unwrap()).unwrap();
            let loaded = VerifyingKey::from_public_jwk(&jwk).unwrap();
            assert_eq!(&loaded, key.verifying_key());
            let token = key.sign(&claims()).unwrap();
            assert!(loaded.verify::<Value>(&token, &policy(), now()).is_ok());

            // Without `kid`, `alg` and `use` it is the same key under its thumbprint.
            for optional in ["kid", "alg", "use"] {
                jwk.as_object_mut().unwrap().remove(optional);
            }
            assert_eq!(&VerifyingKey::from_public_jwk(&jwk).unwrap(), &loaded);
            let renamed = with(jwk, "kid", json!("agent-key-1"));
            let renamed = VerifyingKey::from_public_jwk(&renamed).unwrap();
            assert_eq!(renamed.kid(), "agent-key-1");
            assert_eq!(
                renamed.verify::<Value>(&token, &policy(), now()),
                Err(CryptoError::UnknownKid)
            );
        }
    }

    #[test]
    fn a_jwk_that_is_not_one_public_key_of_ours_is_refused() {
        let jwk = |algorithm| {
            let key = SigningKey::generate(algorithm).unwrap();
            serde_json::to_value(key.verifying_key().to_jwk().unwrap()).unwrap()
        };
        let (ed, ec) = (jwk(SigningAlgorithm::EdDsa), jwk(SigningAlgorithm::Es256));
        let x = |bytes: &[u8]| json!(b64(bytes));
        let mut off_curve = URL_SAFE_NO_PAD.decode(ec["y"].as_str().unwrap()).unwrap();
        off_curve[31] ^= 1;
        let mut order_2 = [0xff; 32];
        (order_2[0], order_2[31]) = (0xec, 0x7f);
        let mut refused = vec![
            json!("a string"),
            json!([ed.clone()]),
            // A private key is not a public key with something extra.
            with(ed.clone(), "d", x(&[7; 32])),
            with(ec.clone(), "d", x(&[7; 32])),
            with(ec.clone(), "k", json!("c2VjcmV0")),
            // Other curves, other key types, the members of one on the other.
            with(ed.clone(), "crv", json!("X25519")),
            with(ed.clone(), "crv", json!("Ed448")),
            with(ed.clone(), "kty", json!("EC")),
            with(ed.clone(), "y", ec["y"].clone()),
            with(ec.clone(), "crv", json!("P-384")),
            with(ec.clone(), "crv", json!("secp256k1")),
            with(ec.clone(), "kty", json!("OKP")),
            json!({"kty": "RSA", "n": "AQAB", "e": "AQAB"}),
            json!({"kty": "oct"}),
            // Coordinates of another length or encoding.
            with(ed.clone(), "x", x(&[1; 31])),
            with(ed.clone(), "x", x(&[1; 33])),
            with(
                ed.clone(),
                "x",
                json!(format!("{}=", ed["x"].as_str().unwrap())),
            ),
            with(ed.clone(), "x", json!(7)),
            with(ec.clone(), "x", x(&[1; 31])),
            with(ec.clone(), "y", x(&[1; 33])),
            without(ec.clone(), "y"),
            without(ed.clone(), "x"),
            // Points that are not on P-256; the nearest thing to infinity is all zero.
            with(ec.clone(), "y", x(&off_curve)),
            with(with(ec.clone(), "x", x(&[0; 32])), "y", x(&[0; 32])),
            // Ed25519 keys of small order, and one that is not reduced.
            with(ed.clone(), "x", x(&[0; 32])),
            with(ed.clone(), "x", x(&order_2)),
            with(ed.clone(), "x", x(&[0xff; 32])),
            with(
                ed.clone(),
                "x",
                json!("JuiVj8KyJ7BFw_SJ8u-Y8NXfrAXTxjM5sTgCiG1T_AU"),
            ),
            with(
                ed.clone(),
                "x",
                json!("xxdqcD1N2E-6PAt2DRBnDyogU_osOczGTsf9d5KsA3o"),
            ),
            // What it says about itself must be true.
            with(ed.clone(), "alg", json!("ES256")),
            with(ec.clone(), "alg", json!("EdDSA")),
            with(ec.clone(), "alg", json!("none")),
            with(ed.clone(), "use", json!("enc")),
            with(ed.clone(), "kid", json!("")),
            with(ec.clone(), "kid", json!(7)),
        ];
        for sign in [0x00, 0x80] {
            let mut neutral = [0; 32];
            (neutral[0], neutral[31]) = (1, sign);
            refused.push(with(ed.clone(), "x", x(&neutral)));
        }
        for jwk in refused {
            assert_eq!(
                VerifyingKey::from_public_jwk(&jwk),
                Err(CryptoError::InvalidKey),
                "{jwk}"
            );
        }
    }

    #[test]
    fn generated_kids_are_distinct_thumbprints() {
        let a = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let b = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        assert_ne!(a.kid(), b.kid());
        // SHA-256 thumbprint, base64url without padding.
        assert_eq!(URL_SAFE_NO_PAD.decode(a.kid()).unwrap().len(), 32);
    }

    #[test]
    fn debug_output_masks_the_private_key() {
        for algorithm in BOTH {
            let key = SigningKey::generate(algorithm).unwrap();
            let secret = key.expose_pkcs8_der();
            for rendered in [format!("{key:?}"), format!("{key:#?}")] {
                assert!(rendered.contains("pkcs8: [REDACTED]"), "{rendered}");
                assert!(rendered.contains(key.kid()));
                assert!(!rendered.contains(&b64(secret)));
                // No run of the key bytes in the `[1, 2, 3]` rendering of a byte slice either.
                for window in secret.windows(4) {
                    let listed = format!("{window:?}");
                    assert!(!rendered.contains(&listed[1..listed.len() - 1]));
                }
            }
        }
    }
}
