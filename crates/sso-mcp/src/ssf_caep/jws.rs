//! The compact JWS of a security event token. `sso-crypto` signs with `typ: JWT` and requires
//! `exp`; a SET has another `typ` and no `exp`. The keys and the rules are still those of
//! `sso-crypto`: `EdDSA` and `ES256` only, a trusted `kid`, and the algorithm of that key.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, ED25519, EcdsaKeyPair,
    Ed25519KeyPair, UnparsedPublicKey,
};
use serde_json::{Map, Value, json};
use sso_crypto::{CryptoError, SigningAlgorithm, SigningKey, VerifyingKey};

use super::SsfError;

const TYP: &str = "secevent+jwt";
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Signs `claims` as `typ: secevent+jwt` with the `alg` and `kid` of `key`.
pub(super) fn sign(key: &SigningKey, claims: &Value) -> Result<String, CryptoError> {
    let header = json!({"typ": TYP, "alg": key.algorithm().as_str(), "kid": key.kid()});
    let mut token = format!(
        "{}.{}",
        encode(header.to_string().as_bytes()),
        encode(claims.to_string().as_bytes())
    );
    let (message, pkcs8) = (token.as_bytes(), key.expose_pkcs8_der());
    let signature = match key.algorithm() {
        SigningAlgorithm::EdDsa => {
            let pair = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| CryptoError::InvalidKey)?;
            encode(pair.sign(message).as_ref())
        }
        SigningAlgorithm::Es256 => {
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8)
                .map_err(|_| CryptoError::InvalidKey)?;
            let signature = pair.sign(&SystemRandom::new(), message);
            let signature = signature.map_err(|_| CryptoError::OperationFailed)?;
            encode(signature.as_ref())
        }
    };
    token.push('.');
    token.push_str(&signature);
    Ok(token)
}

/// The claims of `token`, if one of `keys` signed it as a SET.
pub(super) fn verify(token: &str, keys: &[VerifyingKey]) -> Result<Map<String, Value>, SsfError> {
    const MALFORMED: CryptoError = CryptoError::MalformedToken;
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(MALFORMED.into());
    };
    let message = &token[..header.len() + 1 + payload.len()];
    let header = decode(header).ok_or(MALFORMED)?;
    let header: Map<String, Value> = serde_json::from_slice(&header).map_err(|_| MALFORMED)?;
    // The rest is ignored; `jwk`, `jku` and the like never choose the key.
    let member = |name: &str| header.get(name).and_then(Value::as_str);
    // RFC 7515 §4.1.9: a media type, so case does not matter and `application/` is implied.
    let typ = member("typ").unwrap_or_default().to_ascii_lowercase();
    if typ.strip_prefix("application/").unwrap_or(&typ) != TYP {
        return Err(SsfError::WrongType);
    }
    let alg = member("alg").unwrap_or_default();
    if !matches!(alg, "EdDSA" | "ES256") {
        return Err(CryptoError::AlgorithmNotAllowed.into());
    }
    if header.contains_key("crit") {
        return Err(CryptoError::UnsupportedCriticalHeader.into());
    }
    let kid = member("kid").ok_or(CryptoError::MissingKid)?;
    let key = keys.iter().find(|key| key.kid() == kid);
    let key = key.ok_or(CryptoError::UnknownKid)?;
    if key.algorithm().as_str() != alg {
        return Err(CryptoError::AlgorithmMismatch.into());
    }
    let signature = decode(signature).ok_or(MALFORMED)?;
    let verified = public_key(key)?.verify(message.as_bytes(), &signature);
    verified.map_err(|_| CryptoError::InvalidSignature)?;
    let payload = decode(payload).ok_or(MALFORMED)?;
    Ok(serde_json::from_slice(&payload).map_err(|_| MALFORMED)?)
}

/// The public key, from the JWK `sso-crypto` publishes for it.
fn public_key(key: &VerifyingKey) -> Result<UnparsedPublicKey<Vec<u8>>, CryptoError> {
    let jwk = serde_json::to_value(key.to_jwk()?).map_err(|_| CryptoError::InvalidKey)?;
    let coordinate = |name: &str| {
        let text = jwk.get(name).and_then(Value::as_str);
        text.and_then(decode).ok_or(CryptoError::InvalidKey)
    };
    let x = coordinate("x")?;
    Ok(match key.algorithm() {
        SigningAlgorithm::EdDsa => UnparsedPublicKey::new(&ED25519, x),
        SigningAlgorithm::Es256 => {
            // SEC 1 uncompressed point.
            let point = [vec![0x04], x, coordinate("y")?].concat();
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        }
    })
}

/// Unpadded base64url.
pub(super) fn encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let at = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let group = at(0) << 16 | at(1) << 8 | at(2);
        for i in 0..=chunk.len() {
            let sextet = group >> (18 - 6 * i) & 0x3f;
            text.push(char::from(ALPHABET[sextet as usize]));
        }
    }
    text
}

/// Reads exactly what [`encode`] writes: no padding, no stray trailing bits.
pub(super) fn decode(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(text.len() / 4 * 3 + 2);
    let (mut buffer, mut bits) = (0_u32, 0_u32);
    for byte in text.bytes() {
        let sextet = ALPHABET.iter().position(|known| *known == byte)?;
        buffer = buffer << 6 | u32::try_from(sextet).ok()?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from(buffer >> bits & 0xff).ok()?);
            buffer &= (1 << bits) - 1;
        }
    }
    (bits < 6 && buffer == 0).then_some(bytes)
}
