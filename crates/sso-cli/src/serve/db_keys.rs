//! The signing keys of the realms in `realm_signing_keys`, encrypted, so that a rotation
//! survives a restart and reaches every instance.
//!
//! On, `realms/<realm>/signing.pk8` is only what a realm without a key in the database
//! starts from: the first instance imports it, and from then on the database says what signs.
//! Every instance asks it every [`FOLLOW_EVERY`]. **For that long** after a rotation another
//! instance does not know the new `kid` yet: it refuses a token signed with it, and serves a
//! `jwks.json` without it.

use std::sync::PoisonError;
use std::time::Duration as StdDuration;

use sqlx::PgPool;
use sso_crypto::{CryptoError, JwksKeyRing, SigningAlgorithm, SigningKey, VerifyingKey};
use sso_domain::RealmId;
use sso_oidc::{OidcState, RealmKeys};
use sso_storage::{
    KeyEncryptionKey, NewSigningKey, PgSigningKeyStore, PublishedKey, RealmTx,
    SigningAlgorithm as StoredAlgorithm, SigningKeyRecord, SigningKeyState, StorageError,
    begin_realm_tx,
};
use time::OffsetDateTime;

use super::ops_runtime::RotatingKeys;
use super::{MAX_ACCESS_TTL, ServeError};

/// The key `realm_signing_keys` is encrypted with: 32 random bytes in base64url or hex, the
/// same on every instance. Without it signing keys come from the secrets directory only.
/// Needs [`super::shared_state::ENV_HA_PG_STORE_ENABLED`].
pub const ENV_SIGNING_KEY_ENCRYPTION_KEY: &str = "RUSTSSO_SIGNING_KEY_ENCRYPTION_KEY";

/// How often an instance looks for keys another one activated.
pub const FOLLOW_EVERY: StdDuration = StdDuration::from_secs(3);
/// How long a replaced key stays published: the longest token, the leeway of a verifier, and
/// the time in which another instance may still sign with it.
const GRACE: StdDuration =
    StdDuration::from_secs(MAX_ACCESS_TTL.whole_seconds().unsigned_abs() + 120);

/// Makes `key` what `provider` signs with in `realm`, Logout Tokens included. The key before
/// it stays published until it is retired.
pub(super) fn activate(
    provider: &OidcState,
    realm: &str,
    key: &SigningKey,
    now: OffsetDateTime,
) -> Result<(), CryptoError> {
    let copy = || SigningKey::from_pkcs8_der(key.kid(), key.algorithm(), key.expose_pkcs8_der());
    let (signs, signs_logout) = (copy()?, copy()?);
    let ring = provider.key_ring(realm).ok_or(CryptoError::UnknownKid)?;
    let write = || ring.write().unwrap_or_else(PoisonError::into_inner);
    write().stage(signs)?;
    let staged = provider.stage_logout_signing_key(realm, signs_logout);
    staged.map_err(|_| CryptoError::OperationFailed)?;
    write().activate(key.kid(), now, MAX_ACCESS_TTL)
}

/// `realm_signing_keys` for the realms this server serves. Cheap to clone.
#[derive(Clone)]
pub struct DbKeys {
    pool: PgPool,
    key: [u8; 32],
}

/// No key.
impl std::fmt::Debug for DbKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbKeys").finish_non_exhaustive()
    }
}

fn unusable(realm: &str, error: &dyn std::fmt::Display) -> ServeError {
    tracing::error!(realm, %error, "the signing keys in the database cannot be used");
    let reason = "the signing keys in the database cannot be read with it";
    ServeError::InvalidSetting(ENV_SIGNING_KEY_ENCRYPTION_KEY, reason)
}

/// The public key of a row that signs no longer, and the end of its grace window.
fn retiring(key: &PublishedKey) -> Result<(VerifyingKey, OffsetDateTime), StorageError> {
    let public = VerifyingKey::from_public_jwk(&key.public_jwk).ok();
    let found = public.zip(key.grace_until);
    found.ok_or(StorageError::SigningKeyCrypto)
}

impl DbKeys {
    /// `pool` must be connected as `rustsso_app`; `key` encrypts and decrypts the rows.
    #[must_use]
    pub fn new(pool: PgPool, key: [u8; 32]) -> Self {
        Self { pool, key }
    }

    fn store(&self) -> PgSigningKeyStore {
        let key = KeyEncryptionKey::new(1, &self.key);
        PgSigningKeyStore::new(self.pool.clone(), key, Vec::new())
    }

    /// Makes `key` the active key of `realm` in place of `replaces`.
    ///
    /// # Errors
    /// [`StorageError::Conflict`] if `replaces` is not what signs any more: another instance
    /// was first.
    async fn rotate(
        &self,
        realm: &str,
        key: &SigningKey,
        replaces: Option<&str>,
    ) -> Result<(), StorageError> {
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        self.rotate_in(&mut tx, realm, key, replaces).await?;
        tx.commit().await?;
        Ok(())
    }

    /// A transaction of `realm` to change its keys in, and to record that in.
    pub(super) async fn begin(&self, realm: &str) -> Result<RealmTx, StorageError> {
        begin_realm_tx(&self.pool, realm).await
    }

    /// [`Self::rotate`] in `tx`, which must not be committed after an error.
    pub(super) async fn rotate_in(
        &self,
        tx: &mut RealmTx,
        realm: &str,
        key: &SigningKey,
        replaces: Option<&str>,
    ) -> Result<(), StorageError> {
        let jwk = key.verifying_key().to_jwk().ok();
        let jwk = jwk.and_then(|jwk| serde_json::to_value(jwk).ok());
        let jwk = jwk.ok_or(StorageError::SigningKeyCrypto)?;
        let new = NewSigningKey {
            kid: key.kid(),
            algorithm: StoredAlgorithm::EdDsa,
            public_jwk: &jwk,
            pkcs8: key.expose_pkcs8_der(),
        };
        let store = self.store();
        store
            .rotate_active_key_in(tx, realm, new, replaces, GRACE)
            .await
    }

    /// Ends `kid`, whose grace window must be over, and every other key whose window is over
    /// as well, in `tx`. Returns them all: none if `kid` was retired before.
    pub(super) async fn retire_in(
        &self,
        tx: &mut RealmTx,
        kid: &str,
    ) -> Result<Vec<String>, StorageError> {
        let store = self.store();
        if !store.retire_key_in(tx, kid).await? {
            return Ok(Vec::new());
        }
        let mut retired = vec![kid.to_owned()];
        for due in store.due_keys_in(tx).await? {
            store.retire_key_in(tx, &due).await?;
            retired.push(due);
        }
        Ok(retired)
    }

    /// Every key `realm` has had, oldest first.
    pub(super) async fn list(&self, realm: &str) -> Result<Vec<SigningKeyRecord>, StorageError> {
        self.store().list_keys(realm).await
    }

    async fn active(&self, realm: &str) -> Result<Option<SigningKey>, StorageError> {
        let Some(active) = self.store().active_key(realm).await? else {
            return Ok(None);
        };
        let algorithm = match active.algorithm {
            StoredAlgorithm::EdDsa => SigningAlgorithm::EdDsa,
            StoredAlgorithm::Es256 => SigningAlgorithm::Es256,
        };
        let key = SigningKey::from_pkcs8_der(active.kid, algorithm, &active.pkcs8);
        key.map(Some).map_err(|_| StorageError::SigningKeyCrypto)
    }

    /// What signs in `realm`; `own` if nothing did yet, which is then stored.
    async fn active_or(&self, realm: &str, own: &SigningKey) -> Result<SigningKey, StorageError> {
        if let Some(active) = self.active(realm).await? {
            return Ok(active);
        }
        match self.rotate(realm, own, None).await {
            // Another instance imported its key at the same time.
            Ok(()) | Err(StorageError::Conflict) => {}
            Err(error) => return Err(error),
        }
        self.active(realm).await?.ok_or(StorageError::NotFound)
    }

    /// Replaces the key ring of every realm by what the database publishes for it.
    ///
    /// # Errors
    /// [`ServeError::InvalidSetting`] if the database does not answer or a key does not
    /// decrypt.
    pub async fn adopt(&self, realms: &mut [(RealmId, RealmKeys)]) -> Result<(), ServeError> {
        for (realm, keys) in realms {
            let realm = realm.as_str();
            let own = keys.logout_signing.as_ref();
            let own = own.ok_or(ServeError::Component("the signing key"))?;
            let active = self.active_or(realm, own).await;
            let active = active.map_err(|err| unusable(realm, &err))?;
            let failed = |err: CryptoError| unusable(realm, &err);
            let der = active.expose_pkcs8_der();
            let copy = SigningKey::from_pkcs8_der(active.kid(), active.algorithm(), der);
            keys.logout_signing = Some(copy.map_err(failed)?);
            let (mut ring, kid) = (JwksKeyRing::new(), active.kid().to_owned());
            let now = OffsetDateTime::now_utc();
            let activated = ring.stage(active);
            let activated = activated.and_then(|()| ring.activate(&kid, now, MAX_ACCESS_TTL));
            activated.map_err(failed)?;
            let others = self.verify_only(realm).await;
            for (key, until) in others.map_err(|err| unusable(realm, &err))? {
                ring.admit_retiring(key, until).map_err(failed)?;
            }
            keys.signing = ring;
        }
        Ok(())
    }

    /// The published keys of `realm` that sign no longer, and until when they count.
    async fn verify_only(
        &self,
        realm: &str,
    ) -> Result<Vec<(VerifyingKey, OffsetDateTime)>, StorageError> {
        let published = self.store().list_published_jwks(realm).await?;
        let others = published
            .iter()
            .filter(|key| key.state == SigningKeyState::VerifyOnly);
        others.map(retiring).collect()
    }

    /// Brings the keys `provider` has for `realm` to what the database says.
    async fn follow_once(
        &self,
        provider: &OidcState,
        rotating: Option<&RotatingKeys>,
        realm: &str,
    ) -> Result<(), StorageError> {
        let failed = |_: CryptoError| StorageError::SigningKeyCrypto;
        // Not while an operator rotates here: the database is ahead of this process then.
        let _turn = match rotating {
            Some(keys) => Some(keys.turn().await),
            None => None,
        };
        let published = self.store().list_published_jwks(realm).await?;
        let Some(ring) = provider.key_ring(realm) else {
            return Ok(());
        };
        let known = |kid: &str| {
            let ring = ring.read().unwrap_or_else(PoisonError::into_inner);
            (ring.active_kid() == Some(kid), ring.status(kid).is_some())
        };
        let now = OffsetDateTime::now_utc();
        for key in &published {
            let (signs, held) = known(&key.kid);
            if key.state == SigningKeyState::Active && !signs {
                let Some(active) = self.active(realm).await? else {
                    continue;
                };
                if known(active.kid()).1 {
                    continue;
                }
                let kid = active.kid().to_owned();
                match rotating {
                    Some(keys) => keys.promote(active, now).map_err(failed)?,
                    None => activate(provider, realm, &active, now).map_err(failed)?,
                }
                tracing::info!(realm, kid, "a signing key of another instance is active");
            } else if key.state == SigningKeyState::VerifyOnly && !held {
                let (key, until) = retiring(key)?;
                if let Some(keys) = rotating {
                    keys.admit_retiring(key.clone(), until).map_err(failed)?;
                }
                let mut ring = ring.write().unwrap_or_else(PoisonError::into_inner);
                ring.admit_retiring(key, until).map_err(failed)?;
            }
        }
        if let Some(keys) = rotating {
            keys.retire_due(now).map_err(failed)?;
        }
        // What the database publishes no longer goes, as soon as the ring lets it.
        let mut ring = ring.write().unwrap_or_else(PoisonError::into_inner);
        let served = ring.jwks().map_err(failed)?;
        for kid in served.keys.into_iter().filter_map(|jwk| jwk.common.key_id) {
            if !published.iter().any(|key| key.kid == kid) {
                let _ = ring.retire(&kid, now);
            }
        }
        Ok(())
    }

    /// Follows the database for as long as it is polled. `rotating` are the keys an operator
    /// of this instance may rotate, which are of one of `realms`.
    pub async fn follow(
        self,
        provider: OidcState,
        rotating: Option<RotatingKeys>,
        realms: Vec<String>,
    ) {
        loop {
            tokio::time::sleep(FOLLOW_EVERY).await;
            for realm in &realms {
                let rotating = rotating.as_ref();
                let own = rotating.filter(|keys| keys.with(|keys| keys.realm() == realm));
                if let Err(error) = self.follow_once(&provider, own, realm).await {
                    tracing::error!(realm, %error, "the signing keys were not followed");
                }
            }
        }
    }
}
