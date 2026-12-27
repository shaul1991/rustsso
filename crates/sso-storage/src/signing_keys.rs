//! Token signing keys, encrypted at rest and shared by every replica.
//!
//! A key signs until a rotation replaces it, verifies through a grace window, then retires.

#![expect(
    clippy::missing_errors_doc,
    reason = "a database error is documented once, on the store"
)]

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use serde_json::Value;
use sqlx::PgPool;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::error::{Result, StorageError, Write};
use crate::{RealmTx, begin_realm_tx};

const AAD_DOMAIN: &[u8] = b"rustsso/realm-signing-key/v1";

/// An AES-256 key that encrypts signing keys, and the version rows name it by.
pub struct KeyEncryptionKey {
    version: i16,
    key: Zeroizing<[u8; 32]>,
}

impl KeyEncryptionKey {
    /// Copies `key` into a buffer that is zeroed on drop. `version` starts at 1 and must
    /// never be reused for another key.
    #[must_use]
    pub fn new(version: i16, key: &[u8; 32]) -> Self {
        Self {
            version,
            key: Zeroizing::new(*key),
        }
    }

    /// Encrypts for `(realm_id, kid)`; returns the nonce and `ciphertext || tag`.
    fn seal(&self, realm_id: &str, kid: &str, pkcs8: &[u8]) -> Result<([u8; NONCE_LEN], Vec<u8>)> {
        let failed = |_| StorageError::SigningKeyCrypto;
        let cipher = RandomizedNonceKey::new(&AES_256_GCM, &*self.key).map_err(failed)?;
        // Sized up front so appending the tag never reallocates and strands a plaintext copy.
        let mut in_out = Zeroizing::new(Vec::with_capacity(pkcs8.len() + AES_256_GCM.tag_len()));
        in_out.extend_from_slice(pkcs8);
        let nonce = cipher
            .seal_in_place_append_tag(Aad::from(aad(realm_id, kid, self.version)), &mut *in_out)
            .map_err(failed)?;
        Ok((*nonce.as_ref(), std::mem::take(&mut *in_out)))
    }

    fn open(
        &self,
        realm_id: &str,
        kid: &str,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let failed = |_| StorageError::SigningKeyCrypto;
        let cipher = RandomizedNonceKey::new(&AES_256_GCM, &*self.key).map_err(failed)?;
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(failed)?;
        let mut in_out = Zeroizing::new(ciphertext.to_vec());
        let len = cipher
            .open_in_place(
                nonce,
                Aad::from(aad(realm_id, kid, self.version)),
                &mut in_out,
            )
            .map_err(failed)?
            .len();
        in_out.truncate(len);
        Ok(in_out)
    }
}

impl fmt::Debug for KeyEncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyEncryptionKey")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// Associated data. The realm is length-prefixed and the version has a fixed length, so two
/// different `(realm_id, kid, version)` never encode to the same bytes.
fn aad(realm_id: &str, kid: &str, version: i16) -> Vec<u8> {
    [
        AAD_DOMAIN,
        &(realm_id.len() as u64).to_be_bytes(),
        realm_id.as_bytes(),
        &version.to_be_bytes(),
        kid.as_bytes(),
    ]
    .concat()
}

/// Signature algorithm of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, sqlx::Type)]
#[sqlx(type_name = "text")]
pub enum SigningAlgorithm {
    #[sqlx(rename = "EdDSA")]
    EdDsa,
    #[sqlx(rename = "ES256")]
    Es256,
}

/// Where a key is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum SigningKeyState {
    /// Signs and verifies.
    Active,
    /// Verifies tokens it signed before the rotation.
    VerifyOnly,
    /// Neither signs nor verifies.
    Retired,
}

/// A key to start signing with.
#[derive(Clone, Copy)]
pub struct NewSigningKey<'a> {
    /// Key id, never used before in the realm.
    pub kid: &'a str,
    pub algorithm: SigningAlgorithm,
    /// The public key as a JWK whose `kid` is [`Self::kid`]. It has to belong to
    /// [`Self::pkcs8`]; this is not checked here.
    pub public_jwk: &'a Value,
    /// The private key as a PKCS#8 document.
    pub pkcs8: &'a [u8],
}

/// The key a realm signs with, decrypted.
pub struct ActiveSigningKey {
    pub kid: String,
    pub algorithm: SigningAlgorithm,
    /// The private key as a PKCS#8 document, zeroed on drop.
    pub pkcs8: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for ActiveSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveSigningKey")
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// A key verifiers have to accept.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct PublishedKey {
    pub kid: String,
    pub algorithm: SigningAlgorithm,
    /// [`SigningKeyState::Active`] or [`SigningKeyState::VerifyOnly`].
    pub state: SigningKeyState,
    /// The public key, as a member of the `keys` of a JWK set.
    pub public_jwk: Value,
    /// When a key that no longer signs may be retired.
    pub grace_until: Option<OffsetDateTime>,
}

/// The life of a key, whatever its state.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SigningKeyRecord {
    pub kid: String,
    pub algorithm: SigningAlgorithm,
    pub state: SigningKeyState,
    pub created_at: OffsetDateTime,
    /// When it stopped signing.
    pub rotated_at: Option<OffsetDateTime>,
}

/// `kid`, `algorithm`, `nonce`, `encrypted_pkcs8`, `key_version`.
type EncryptedKeyRow = (String, SigningAlgorithm, Vec<u8>, Vec<u8>, i16);

/// `realm_signing_keys`: at most one key per realm signs, whatever the replicas do.
///
/// Every method can also fail with [`StorageError::Database`].
#[derive(Debug, Clone)]
pub struct PgSigningKeyStore {
    pool: PgPool,
    /// The first one encrypts; all of them decrypt.
    keks: Arc<[KeyEncryptionKey]>,
}

impl PgSigningKeyStore {
    /// New keys are encrypted with `current`; rows that name the version of a `previous` one
    /// still decrypt. `pool` must be connected as `rustsso_app`.
    #[must_use]
    pub fn new(pool: PgPool, current: KeyEncryptionKey, previous: Vec<KeyEncryptionKey>) -> Self {
        Self {
            pool,
            keks: std::iter::once(current).chain(previous).collect(),
        }
    }

    /// Loads and decrypts the key the realm signs with. `None` before the first rotation.
    ///
    /// # Errors
    ///
    /// [`StorageError::SigningKeyCrypto`] if the row does not decrypt for this realm and kid.
    pub async fn active_key(&self, realm_id: &str) -> Result<Option<ActiveSigningKey>> {
        let mut tx = begin_realm_tx(&self.pool, realm_id).await?;
        let row: Option<EncryptedKeyRow> = sqlx::query_as(
            "SELECT kid, algorithm, nonce, encrypted_pkcs8, key_version FROM realm_signing_keys \
             WHERE realm_id = app_realm_id() AND state = 'active'",
        )
        .fetch_optional(&mut *tx)
        .await?;
        let Some((kid, algorithm, nonce, ciphertext, version)) = row else {
            return Ok(None);
        };
        let kek = self.keks.iter().find(|kek| kek.version == version);
        let pkcs8 =
            kek.ok_or(StorageError::SigningKeyCrypto)?
                .open(realm_id, &kid, &nonce, &ciphertext)?;
        Ok(Some(ActiveSigningKey {
            kid,
            algorithm,
            pkcs8,
        }))
    }

    /// The keys to publish, ordered by `kid`: the active one and those whose grace window has
    /// not ended.
    pub async fn list_published_jwks(&self, realm_id: &str) -> Result<Vec<PublishedKey>> {
        let mut tx = begin_realm_tx(&self.pool, realm_id).await?;
        Ok(sqlx::query_as(
            "SELECT kid, algorithm, state, public_jwk, grace_until FROM realm_signing_keys \
             WHERE realm_id = app_realm_id() \
               AND (state = 'active' OR (state = 'verify_only' AND grace_until > now())) \
             ORDER BY kid",
        )
        .fetch_all(&mut *tx)
        .await?)
    }

    /// Every key the realm has had, retired ones included, oldest first.
    pub async fn list_keys(&self, realm_id: &str) -> Result<Vec<SigningKeyRecord>> {
        let mut tx = begin_realm_tx(&self.pool, realm_id).await?;
        Ok(sqlx::query_as(
            "SELECT kid, algorithm, state, created_at, rotated_at FROM realm_signing_keys \
             WHERE realm_id = app_realm_id() ORDER BY created_at, rotated_at NULLS LAST, kid",
        )
        .fetch_all(&mut *tx)
        .await?)
    }

    /// Makes `key` the signing key, in one transaction: the key `replaces` names stops
    /// signing, loses its private material and stays published for `grace`, which has to
    /// cover the longest lifetime of a token plus the clock leeway. `replaces` is `None` for
    /// the first key of a realm.
    ///
    /// Replicas that rotate at the same time name the same key in `replaces`, and exactly one
    /// of them succeeds; the others reload with [`Self::active_key`].
    ///
    /// # Errors
    ///
    /// [`StorageError::Conflict`] if `replaces` is not the active key, or the `kid` was used
    /// before; [`StorageError::InvalidInput`] if the JWK is not a public key of that `kid`.
    /// Nothing changes then.
    pub async fn rotate_active_key(
        &self,
        realm_id: &str,
        key: NewSigningKey<'_>,
        replaces: Option<&str>,
        grace: Duration,
    ) -> Result<()> {
        let mut tx = begin_realm_tx(&self.pool, realm_id).await?;
        self.rotate_active_key_in(&mut tx, realm_id, key, replaces, grace)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// [`Self::rotate_active_key`] in the transaction `tx` of `realm_id`, with what else the
    /// caller does in it: all of it happens at its commit, or none.
    ///
    /// # Errors
    ///
    /// As [`Self::rotate_active_key`]. `tx` must not be committed then.
    pub async fn rotate_active_key_in(
        &self,
        tx: &mut RealmTx,
        realm_id: &str,
        key: NewSigningKey<'_>,
        replaces: Option<&str>,
        grace: Duration,
    ) -> Result<()> {
        // Checked before anything is sent: a private JWK must not reach the database at all.
        if key.public_jwk.get("d").is_some() || key.public_jwk["kid"] != key.kid {
            return Err(StorageError::InvalidInput("public_jwk"));
        }
        if key.pkcs8.is_empty() {
            return Err(StorageError::InvalidInput("pkcs8"));
        }
        let kek = &self.keks[0];
        let (nonce, ciphertext) = kek.seal(realm_id, key.kid, key.pkcs8)?;

        if let Some(replaced) = replaces {
            sqlx::query(
                "UPDATE realm_signing_keys \
                 SET state = 'verify_only', rotated_at = now(), \
                     grace_until = now() + make_interval(secs => $2), \
                     encrypted_pkcs8 = ''::bytea, nonce = ''::bytea \
                 WHERE realm_id = app_realm_id() AND kid = $1 AND state = 'active'",
            )
            .bind(replaced)
            .bind(grace.as_secs_f64())
            .run_one(tx, StorageError::Conflict)
            .await?;
        }
        // A second active key, like a second use of the kid, violates a unique index.
        sqlx::query(
            "INSERT INTO realm_signing_keys \
                 (realm_id, kid, algorithm, public_jwk, encrypted_pkcs8, nonce, \
                  key_version, state) \
             VALUES (app_realm_id(), $1, $2, $3, $4, $5, $6, 'active')",
        )
        .bind(key.kid)
        .bind(key.algorithm)
        .bind(key.public_jwk)
        .bind(ciphertext)
        .bind(nonce.as_slice())
        .bind(kek.version)
        .run(tx)
        .await?;
        Ok(())
    }

    /// Ends a key whose grace window is over. Retiring a retired key is a no-op.
    ///
    /// # Errors
    ///
    /// [`StorageError::SigningKeyActive`] for the key that signs,
    /// [`StorageError::SigningKeyInGrace`] while tokens it signed may still be accepted, and
    /// [`StorageError::NotFound`] for an unknown `kid`.
    pub async fn retire_key(&self, realm_id: &str, kid: &str) -> Result<()> {
        let mut tx = begin_realm_tx(&self.pool, realm_id).await?;
        self.retire_key_in(&mut tx, kid).await?;
        tx.commit().await?;
        Ok(())
    }

    /// [`Self::retire_key`] in the transaction `tx`, with what else the caller does in it.
    /// Returns whether the key was not retired before.
    ///
    /// # Errors
    ///
    /// As [`Self::retire_key`].
    pub async fn retire_key_in(&self, tx: &mut RealmTx, kid: &str) -> Result<bool> {
        let (state, in_grace): (SigningKeyState, bool) = sqlx::query_as(
            "SELECT state, COALESCE(grace_until > now(), FALSE) FROM realm_signing_keys \
             WHERE realm_id = app_realm_id() AND kid = $1 FOR UPDATE",
        )
        .bind(kid)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(StorageError::NotFound)?;
        match state {
            SigningKeyState::Active => return Err(StorageError::SigningKeyActive),
            SigningKeyState::VerifyOnly if in_grace => return Err(StorageError::SigningKeyInGrace),
            SigningKeyState::Retired => return Ok(false),
            SigningKeyState::VerifyOnly => {}
        }
        sqlx::query(
            "UPDATE realm_signing_keys SET state = 'retired', retired_at = now() \
             WHERE realm_id = app_realm_id() AND kid = $1",
        )
        .bind(kid)
        .run(tx)
        .await?;
        Ok(true)
    }

    /// The keys whose grace window is over and that are not retired yet, oldest first.
    pub async fn due_keys_in(&self, tx: &mut RealmTx) -> Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT kid FROM realm_signing_keys \
             WHERE realm_id = app_realm_id() AND state = 'verify_only' AND grace_until <= now() \
             ORDER BY rotated_at, kid",
        )
        .fetch_all(&mut **tx)
        .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::{KeyEncryptionKey, aad};

    #[test]
    fn ciphertext_is_bound_to_realm_kid_and_version() {
        let kek = KeyEncryptionKey::new(1, &[7; 32]);
        let (nonce, sealed) = kek.seal("eco", "k1", b"pkcs8 document").unwrap();
        assert_eq!(sealed.len(), b"pkcs8 document".len() + 16);
        assert_eq!(
            **kek.open("eco", "k1", &nonce, &sealed).unwrap(),
            *b"pkcs8 document"
        );

        assert!(kek.open("admin", "k1", &nonce, &sealed).is_err());
        assert!(kek.open("eco", "k2", &nonce, &sealed).is_err());
        assert!(kek.open("eco", "k1", &nonce[1..], &sealed).is_err());
        let other_version = KeyEncryptionKey::new(2, &[7; 32]);
        assert!(other_version.open("eco", "k1", &nonce, &sealed).is_err());
        let other_key = KeyEncryptionKey::new(1, &[8; 32]);
        assert!(other_key.open("eco", "k1", &nonce, &sealed).is_err());
        let mut altered = sealed;
        altered[0] ^= 1;
        assert!(kek.open("eco", "k1", &nonce, &altered).is_err());

        // A nonce is never reused, and moving a character between realm and kid shows.
        assert_ne!(kek.seal("eco", "k1", b"pkcs8 document").unwrap().0, nonce);
        assert_ne!(aad("ab", "c", 1), aad("a", "bc", 1));
    }

    #[test]
    fn debug_never_prints_the_key() {
        let rendered = format!("{:?}", KeyEncryptionKey::new(3, &[7; 32]));
        assert_eq!(rendered, "KeyEncryptionKey { version: 3, .. }");
    }
}
