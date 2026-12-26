//! Password hashing, token hashing, and constant-time comparison.
//!
//! - Passwords: Argon2id, stored as a PHC string (`identities.password_hash`).
//! - Refresh tokens, legacy API keys, recovery codes: SHA-256, compared in constant time.
//!   These are high-entropy random values, so a fast hash is the right tool; never use
//!   [`TokenHash`] for anything a person chose.
//! - PKCE `S256`: `BASE64URL(SHA-256(code_verifier))`, RFC 7636.

use std::fmt;

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{Error as PasswordHashError, PasswordHasher, PasswordVerifier};
use argon2::{ARGON2ID_IDENT, Algorithm, Argon2, Params, Version};
use aws_lc_rs::{constant_time, digest, rand};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::error::CryptoError;

/// Argon2id memory cost in KiB (19 MiB), the OWASP baseline together with the two below.
pub const ARGON2_MEMORY_KIB: u32 = 19 * 1024;
/// Argon2id iteration count.
pub const ARGON2_ITERATIONS: u32 = 2;
/// Argon2id degree of parallelism.
pub const ARGON2_PARALLELISM: u32 = 1;

const SALT_LEN: usize = 16;

fn argon2id() -> Result<Argon2<'static>, CryptoError> {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        None,
    )
    .map_err(|_| CryptoError::OperationFailed)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Hashes `password` with Argon2id and a fresh 16-byte salt, returning the PHC string.
///
/// Argon2's working memory is zeroed after use; zeroing `password` is the caller's job.
///
/// # Errors
/// [`CryptoError::OperationFailed`] if the random generator or Argon2 fails.
pub fn hash_password(password: &[u8]) -> Result<String, CryptoError> {
    let mut salt = [0u8; SALT_LEN];
    rand::fill(&mut salt).map_err(|_| CryptoError::OperationFailed)?;
    let hash = argon2id()?
        .hash_password_with_salt(password, &salt)
        .map_err(|_| CryptoError::OperationFailed)?;
    Ok(hash.to_string())
}

/// Checks `password` against a stored Argon2id PHC string, using the parameters recorded in
/// it. Returns `Ok(false)` for a wrong password.
///
/// # Errors
/// [`CryptoError::InvalidPasswordHash`] if `phc` is not a well-formed Argon2id hash. Argon2i,
/// Argon2d and other schemes are rejected rather than verified.
pub fn verify_password(password: &[u8], phc: &str) -> Result<bool, CryptoError> {
    let hash = PasswordHash::new(phc).map_err(|_| CryptoError::InvalidPasswordHash)?;
    if hash.algorithm != ARGON2ID_IDENT {
        return Err(CryptoError::InvalidPasswordHash);
    }
    match argon2id()?.verify_password(password, &hash) {
        Ok(()) => Ok(true),
        Err(PasswordHashError::PasswordInvalid) => Ok(false),
        Err(_) => Err(CryptoError::InvalidPasswordHash),
    }
}

/// SHA-256 of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, data).as_ref());
    out
}

/// Whether `a` and `b` are equal, in time that depends only on their lengths.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    constant_time::verify_slices_are_equal(a, b).is_ok()
}

/// The stored SHA-256 form of a bearer secret (refresh token, legacy API key, recovery code).
///
/// Equality is constant-time, and `Debug` does not print the digest.
#[derive(Clone, Copy)]
pub struct TokenHash([u8; 32]);

impl TokenHash {
    /// Hashes a presented token.
    #[must_use]
    pub fn of(token: &[u8]) -> Self {
        Self(sha256(token))
    }

    /// Wraps a digest read back from storage.
    ///
    /// # Errors
    /// [`CryptoError::InvalidKey`] if `stored` is not 32 bytes.
    pub fn from_stored(stored: &[u8]) -> Result<Self, CryptoError> {
        stored
            .try_into()
            .map(Self)
            .map_err(|_| CryptoError::InvalidKey)
    }

    /// The digest, for writing to storage.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Whether `token` is the value this hash was made from, compared in constant time.
    #[must_use]
    pub fn matches(&self, token: &[u8]) -> bool {
        *self == Self::of(token)
    }
}

impl PartialEq for TokenHash {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl Eq for TokenHash {}

impl fmt::Debug for TokenHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenHash([REDACTED])")
    }
}

/// The PKCE `S256` code challenge for `code_verifier`.
#[must_use]
pub fn pkce_s256_challenge(code_verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(sha256(code_verifier.as_bytes()))
}

/// Whether `code_verifier` answers the stored `S256` `code_challenge`.
///
/// The verifier must have the RFC 7636 shape (43–128 characters from `A-Z a-z 0-9 - . _ ~`);
/// anything else is rejected without hashing. The comparison is constant-time.
#[must_use]
pub fn verify_pkce_s256(code_verifier: &str, code_challenge: &str) -> bool {
    let well_formed = (43..=128).contains(&code_verifier.len())
        && code_verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b));
    well_formed
        && constant_time_eq(
            pkce_s256_challenge(code_verifier).as_bytes(),
            code_challenge.as_bytes(),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_is_salted_argon2id_with_the_documented_parameters() {
        let first = hash_password(b"correct horse battery staple").unwrap();
        let second = hash_password(b"correct horse battery staple").unwrap();
        assert!(
            first.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "{first}"
        );
        assert_ne!(first, second, "each hash gets its own salt");

        assert!(verify_password(b"correct horse battery staple", &first).unwrap());
        assert!(verify_password(b"correct horse battery staple", &second).unwrap());
        assert!(!verify_password(b"correct horse battery stapl", &first).unwrap());
        assert!(!verify_password(b"", &first).unwrap());
    }

    #[test]
    fn rejects_stored_hashes_that_are_not_argon2id() {
        // RFC 9106 style Argon2i / Argon2d strings, and plain junk.
        for stored in [
            "$argon2i$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm8",
            "$argon2d$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm8",
            "$2b$12$abcdefghijklmnopqrstuuKbV3rjh0pOHNEyrRkcJBjgVDb1wvUYi",
            "plaintext-password",
            "",
        ] {
            assert_eq!(
                verify_password(b"anything", stored).unwrap_err(),
                CryptoError::InvalidPasswordHash,
                "{stored}"
            );
        }
    }

    #[test]
    fn sha256_matches_the_nist_vector() {
        let expected: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(sha256(b"abc"), expected);
    }

    #[test]
    fn constant_time_eq_compares_content_and_length() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"same bytes", b"same bytes"));
        assert!(!constant_time_eq(b"same bytes", b"same bytez"));
        assert!(!constant_time_eq(b"same bytes", b"same byte"));
        assert!(!constant_time_eq(b"", b"\0"));
    }

    #[test]
    fn token_hash_round_trips_through_storage() {
        let refresh_token = b"rt_3q2-8Zl5v0M0R2sYp1c7Jw";
        let stored = TokenHash::of(refresh_token).as_bytes().to_vec();
        assert_eq!(stored, sha256(refresh_token));

        let loaded = TokenHash::from_stored(&stored).unwrap();
        assert!(loaded.matches(refresh_token));
        assert!(!loaded.matches(b"rt_3q2-8Zl5v0M0R2sYp1c7JW"));
        assert!(!loaded.matches(b""));
        assert_eq!(loaded, TokenHash::of(refresh_token));
        assert_ne!(loaded, TokenHash::of(b"another token"));

        for wrong_length in [&stored[..31], &[0u8; 33][..], &[][..]] {
            assert_eq!(
                TokenHash::from_stored(wrong_length).unwrap_err(),
                CryptoError::InvalidKey
            );
        }
    }

    #[test]
    fn token_hash_debug_does_not_print_the_digest() {
        let hash = TokenHash::of(b"recovery-code-1234");
        let rendered = format!("{hash:?}");
        assert_eq!(rendered, "TokenHash([REDACTED])");
        assert!(!rendered.contains(&format!("{}", hash.as_bytes()[0])));
    }

    #[test]
    fn pkce_s256_matches_the_rfc_7636_example() {
        // RFC 7636, Appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(pkce_s256_challenge(verifier), challenge);
        assert!(verify_pkce_s256(verifier, challenge));

        assert!(!verify_pkce_s256(
            verifier,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN"
        ));
        assert!(!verify_pkce_s256(verifier, ""));
        // `plain` must never pass as S256.
        assert!(!verify_pkce_s256(verifier, verifier));
        assert!(!verify_pkce_s256(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl",
            challenge
        ));
    }

    #[test]
    fn pkce_rejects_verifiers_outside_the_rfc_7636_shape() {
        let challenge_of = pkce_s256_challenge;
        let short = "a".repeat(42);
        let long = "a".repeat(129);
        let bad_characters = format!("{}+/", "a".repeat(41));
        for verifier in [short.as_str(), long.as_str(), bad_characters.as_str(), ""] {
            assert!(
                !verify_pkce_s256(verifier, &challenge_of(verifier)),
                "{verifier}"
            );
        }
        for verifier in [
            "a".repeat(43),
            "a".repeat(128),
            format!("{}-._~", "Z9".repeat(20)),
        ] {
            assert!(
                verify_pkce_s256(&verifier, &challenge_of(&verifier)),
                "{verifier}"
            );
        }
    }
}
