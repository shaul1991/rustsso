//! Signing keys, JWKS rotation, password hashing, PII encryption keys.
//!
//! - [`jwt`]: `EdDSA` / `ES256` signing keys and the strict token verifier (`SEC-04`).
//! - [`jwks`]: the `kid` rotation state machine and `jwks.json` output (`SEC-08`).
//! - [`rotation`]: the stage / promote / retire steps of a realm's key rotation.
//! - [`hash`]: Argon2id password hashing, SHA-256 token hashes, constant-time comparison.
//! - [`pii`]: per-user data keys wrapped by a master key, and crypto-shredding (`SEC-13`).
//!
//! All primitives come from `aws-lc-rs`; dates and times use the `time` crate.

pub mod error;
pub mod hash;
pub mod jwks;
pub mod jwt;
pub mod pii;
pub mod rotation;
pub mod secret;

pub use error::CryptoError;
pub use jwks::{JwksKeyRing, KeyState, KeyStatus};
pub use jwt::{SigningAlgorithm, SigningKey, VerificationPolicy, VerifyingKey};
pub use pii::{MasterKek, PiiBinding, PiiCiphertext, PiiKeyRecord};
pub use rotation::KeyRotationManager;
pub use secret::SecretBytes;
