//! The crate's error type. No variant carries key material or plaintext.

use crate::jwks::KeyState;

/// Every failure this crate reports.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// The token is not three base64url parts with a JSON header and JSON object payload.
    #[error("malformed token")]
    MalformedToken,
    /// The header `alg` is anything other than `EdDSA` or `ES256`.
    #[error("token algorithm is not allowed")]
    AlgorithmNotAllowed,
    /// The header has no `kid`.
    #[error("token header has no kid")]
    MissingKid,
    /// The header `kid` names no key that currently verifies.
    #[error("token kid is not a known verification key")]
    UnknownKid,
    /// The header `alg` differs from the algorithm of the key the `kid` names.
    #[error("token algorithm does not match its key")]
    AlgorithmMismatch,
    /// The header carries a `crit` extension; none are supported.
    #[error("token has an unsupported critical header")]
    UnsupportedCriticalHeader,
    /// The signature does not verify under the key the `kid` names.
    #[error("invalid token signature")]
    InvalidSignature,
    /// A claim is missing, has the wrong JSON type, or does not fit the caller's claim type.
    #[error("invalid or missing claim: {0}")]
    InvalidClaim(&'static str),
    /// `iss` is not exactly the expected issuer.
    #[error("token issuer mismatch")]
    InvalidIssuer,
    /// `aud` does not name the expected audience.
    #[error("token audience mismatch")]
    InvalidAudience,
    /// `exp` has passed, clock skew included.
    #[error("token has expired")]
    TokenExpired,
    /// `nbf` is still in the future, clock skew included.
    #[error("token is not valid yet")]
    TokenNotYetValid,

    /// A verification policy was built with a blank issuer or audience, or too much leeway.
    #[error("invalid verification policy")]
    InvalidPolicy,

    /// Key bytes were rejected (wrong length, wrong encoding, wrong algorithm, empty `kid`).
    #[error("invalid key")]
    InvalidKey,
    /// The key ring already knows this `kid`, in any state including `retired`.
    #[error("kid is already in use")]
    DuplicateKid,
    /// The requested rotation step is not allowed from the key's current state.
    #[error("key cannot move from {from:?} to {to:?}")]
    InvalidTransition {
        /// State the key is in.
        from: KeyState,
        /// State that was requested.
        to: KeyState,
    },
    /// The key ring has no `active` key to sign with.
    #[error("no active signing key")]
    NoActiveKey,
    /// A key is already staged as the next signing key; promote it before staging another.
    #[error("a next signing key is already staged")]
    NextKeyAlreadyStaged,
    /// No key is staged, so there is nothing to promote.
    #[error("no next signing key is staged")]
    NoNextKey,
    /// A `retiring` key was asked to retire before its `retire_after`.
    #[error("key is still inside its retiring window")]
    RetireTooEarly,

    /// A stored password hash is not a valid Argon2id PHC string.
    #[error("invalid password hash")]
    InvalidPasswordHash,

    /// A PII binding was built with a blank realm id.
    #[error("invalid PII binding")]
    InvalidBinding,
    /// The user's data key was shredded; its ciphertext can no longer be read.
    #[error("data encryption key has been shredded")]
    KeyShredded,
    /// Authenticated decryption failed (wrong key, wrong context, or modified data).
    #[error("decryption failed")]
    DecryptionFailed,

    /// The underlying crypto library failed (random generation, signing, sealing).
    #[error("cryptographic operation failed")]
    OperationFailed,
}
