//! Which keys an identity provider is trusted with: decided by its registered row, and by
//! nothing a caller or a key source says.

use std::collections::BTreeSet;
use std::fmt;

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ECDSA_P521_SHA512_FIXED, ParsedPublicKey,
    RsaPublicKeyComponents, RsaSubjectPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use sso_crypto::VerifyingKey;
use sso_crypto::hash::{constant_time_eq, sha256};
use uuid::Uuid;

use crate::Error;

/// The RFC 7638 SHA-256 JWK thumbprint for both OIDC and SAML. Register each digest in
/// `federated_idps.config_json.key_pins` as 64 lower-case hex digits ([`Self::to_hex`]).
///
/// For SAML, use [`Self::of_saml_ec_key`] or [`Self::of_saml_rsa_key`] on the signing
/// public key. Replace old DER SPKI digests with thumbprints computed from the trusted keys
/// before switching verifiers. Both formats occupy 64 hex digits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyPin([u8; 32]);

impl KeyPin {
    /// Pins an uncompressed SEC1 point (P-256, P-384 or P-521).
    ///
    /// # Errors
    /// [`Error::InvalidConfig`] for a malformed point or an unsupported encoding.
    pub fn of_saml_ec_key(point: &[u8]) -> Result<Self, Error> {
        let [4, coordinates @ ..] = point else {
            return Err(Error::InvalidConfig("SAML EC key"));
        };
        let (curve, algorithm) = match coordinates.len() {
            64 => ("P-256", &ECDSA_P256_SHA256_FIXED),
            96 => ("P-384", &ECDSA_P384_SHA384_FIXED),
            132 => ("P-521", &ECDSA_P521_SHA512_FIXED),
            _ => return Err(Error::InvalidConfig("SAML EC key")),
        };
        ParsedPublicKey::new(algorithm, point).map_err(|_| Error::InvalidConfig("SAML EC key"))?;
        let (x, y) = coordinates.split_at(coordinates.len() / 2);
        Ok(Self::ec(
            curve,
            &URL_SAFE_NO_PAD.encode(x),
            &URL_SAFE_NO_PAD.encode(y),
        ))
    }

    /// Pins the public modulus and exponent of a parsed SAML RSA signing key.
    #[must_use]
    pub fn of_saml_rsa_key(key: &RsaSubjectPublicKey) -> Self {
        let components = RsaPublicKeyComponents::from(key);
        let e = URL_SAFE_NO_PAD.encode(components.e);
        let n = URL_SAFE_NO_PAD.encode(components.n);
        let canonical = format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#);
        Self(sha256(canonical.as_bytes()))
    }

    // RFC 7638 section 3.2: required members in lexicographic order, no whitespace.
    fn ec(crv: &str, x: &str, y: &str) -> Self {
        let canonical = format!(r#"{{"crv":"{crv}","kty":"EC","x":"{x}","y":"{y}"}}"#);
        Self(sha256(canonical.as_bytes()))
    }

    /// The pin of an OIDC signing key: its RFC 7638 thumbprint, which depends on the key
    /// material alone and not on the `kid` the key is published under.
    ///
    /// # Errors
    /// [`Error::InvalidConfig`] if the key cannot be expressed as a JWK.
    pub fn of_oidc_key(key: &VerifyingKey) -> Result<Self, Error> {
        let invalid = Error::InvalidConfig("OIDC key");
        let jwk = key
            .to_jwk()
            .ok()
            .and_then(|jwk| serde_json::to_value(jwk).ok())
            .ok_or(invalid)?;
        let member = |name: &str| jwk.get(name).and_then(Value::as_str);
        let (Some(crv), Some(kty), Some(x)) = (member("crv"), member("kty"), member("x")) else {
            return Err(Error::InvalidConfig("OIDC key"));
        };
        match (kty, member("y")) {
            ("EC", Some(y)) => Ok(Self::ec(crv, x, y)),
            ("OKP", None) => {
                let canonical = format!(r#"{{"crv":"{crv}","kty":"OKP","x":"{x}"}}"#);
                Ok(Self(sha256(canonical.as_bytes())))
            }
            _ => Err(Error::InvalidConfig("OIDC key")),
        }
    }

    /// Parses 64 lower-case hex digits.
    #[must_use]
    pub fn from_hex(hex: &str) -> Option<Self> {
        let (pairs, []) = hex.as_bytes().as_chunks::<2>() else {
            return None;
        };
        if pairs.len() != 32 {
            return None;
        }
        let nibble = |digit: u8| match digit {
            b'0'..=b'9' => Some(digit - b'0'),
            b'a'..=b'f' => Some(digit - b'a' + 10),
            _ => None,
        };
        let mut out = [0u8; 32];
        for (byte, [high, low]) in out.iter_mut().zip(pairs) {
            *byte = (nibble(*high)? << 4) | nibble(*low)?;
        }
        Some(Self(out))
    }

    /// The registered form: 64 lower-case hex digits.
    #[must_use]
    pub fn to_hex(&self) -> String {
        use fmt::Write as _;
        self.0.iter().fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
    }
}

impl fmt::Debug for KeyPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyPin({})", self.to_hex())
    }
}

/// The identity of one registered identity provider and the keys pinned for it: everything
/// a signature is checked against.
///
/// Built only by [`crate::FederationBroker`], from the `federated_idps` row it read for the
/// realm, tenant and `fed_id` of the login. Two providers that publish the same issuer
/// string are two different contexts with their own pins, so a key of one never verifies
/// for the other.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IdpTrustContext {
    /// `federated_idps.realm_id`.
    pub realm_id: String,
    /// `federated_idps.tenant_id`.
    pub tenant_id: Uuid,
    /// `federated_idps.fed_id`.
    pub fed_id: String,
    /// `federated_idps.issuer_url`: the OIDC issuer or the SAML entity id.
    pub issuer: String,
    /// `config_json.key_pins`: the only keys this provider's signatures may be made with.
    /// Never empty.
    pub key_pins: BTreeSet<KeyPin>,
}

impl IdpTrustContext {
    /// Reads `config_json.key_pins`.
    ///
    /// # Errors
    /// [`Error::InvalidConfig`] unless it is a non-empty array of 64-digit lower-case hex
    /// strings. A provider without a pinned key trusts no key, not every key.
    pub(crate) fn from_row(
        realm_id: &str,
        tenant_id: Uuid,
        fed_id: &str,
        issuer: &str,
        config: &Value,
    ) -> Result<Self, Error> {
        let invalid = Error::InvalidConfig("key_pins");
        let key_pins: BTreeSet<KeyPin> = config
            .get("key_pins")
            .and_then(Value::as_array)
            .ok_or(invalid)?
            .iter()
            .map(|pin| pin.as_str().and_then(KeyPin::from_hex))
            .collect::<Option<_>>()
            .ok_or(Error::InvalidConfig("key_pins"))?;
        if key_pins.is_empty() {
            return Err(Error::InvalidConfig("key_pins"));
        }
        Ok(Self {
            realm_id: realm_id.to_owned(),
            tenant_id,
            fed_id: fed_id.to_owned(),
            issuer: issuer.to_owned(),
            key_pins,
        })
    }

    /// Whether `pin` is one of this provider's pinned keys. Every pin is compared, in
    /// constant time each.
    #[must_use]
    pub fn pins(&self, pin: &KeyPin) -> bool {
        self.key_pins.iter().fold(false, |found, pinned| {
            found | constant_time_eq(&pinned.0, &pin.0)
        })
    }

    /// Of `candidates`, the keys pinned for this provider.
    pub(crate) fn trusted(&self, candidates: Vec<VerifyingKey>) -> Vec<VerifyingKey> {
        candidates
            .into_iter()
            .filter(|key| KeyPin::of_oidc_key(key).is_ok_and(|pin| self.pins(&pin)))
            .collect()
    }
}

/// Where the broker gets the current OIDC signing keys of an identity provider (its JWKS).
///
/// The source is asked about one registered provider, named by its whole context and not by
/// its issuer alone, and its answer is not trusted as given: the broker keeps only the keys
/// whose [`KeyPin`] is among `idp.key_pins`.
pub trait FederatedKeyResolver: Send + Sync {
    /// The candidate signing keys of the provider `idp`.
    fn oidc_keys(&self, idp: &IdpTrustContext) -> Vec<VerifyingKey>;
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use sso_crypto::{SigningAlgorithm, SigningKey};

    use super::*;

    #[test]
    fn saml_and_oidc_register_the_same_rfc_7638_thumbprint() {
        let signing = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, signing.expose_pkcs8_der())
                .unwrap();
        let pin = KeyPin::of_saml_ec_key(pair.public_key().as_ref()).unwrap();
        assert_eq!(pin, KeyPin::of_oidc_key(signing.verifying_key()).unwrap());
        // Generated key IDs use jsonwebtoken's independent RFC 7638 implementation.
        assert_eq!(URL_SAFE_NO_PAD.encode(pin.0), signing.kid());
        let spki: PublicKeyX509Der<'_> = pair.public_key().as_der().unwrap();
        assert_ne!(pin.0, sha256(spki.as_ref()));
        assert!(KeyPin::of_saml_ec_key(spki.as_ref()).is_err());
    }

    #[test]
    fn saml_requires_a_valid_uncompressed_point() {
        let mut point = [0; 65];
        point[0] = 4;
        assert!(KeyPin::of_saml_ec_key(&point).is_err());
        assert!(KeyPin::of_saml_ec_key(&point[..64]).is_err());
    }

    #[test]
    fn saml_rsa_matches_the_rfc_7638_section_3_1_example() {
        let modulus = concat!(
            "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aP",
            "FFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl9",
            "3lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdA",
            "ZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3",
            "XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
        );
        let components = RsaPublicKeyComponents {
            n: URL_SAFE_NO_PAD.decode(modulus).unwrap(),
            e: URL_SAFE_NO_PAD.decode("AQAB").unwrap(),
        };
        let der: PublicKeyX509Der<'_> = components.as_der().unwrap();
        let key = RsaSubjectPublicKey::from_der(der.as_ref()).unwrap();
        assert_eq!(
            URL_SAFE_NO_PAD.encode(KeyPin::of_saml_rsa_key(&key).0),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
    }
}
