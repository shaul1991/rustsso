//! Zero-downtime rotation of one realm's signing key (`SEC-08`), as three operator steps on
//! top of the [`JwksKeyRing`] state machine.
//!
//! | step                                         | effect                                         |
//! |----------------------------------------------|------------------------------------------------|
//! | [`KeyRotationManager::stage_next_key`]       | new key is `Next`: published, not signing      |
//! | [`KeyRotationManager::promote_next_key`]     | `Next` signs; old `Active` becomes `Retiring`  |
//! | [`KeyRotationManager::retire_expired_keys`]  | `Retiring` keys past `retire_after` are removed|
//!
//! `Next` is the ring's `Staged` state. A key is published before it signs, so verifiers have
//! cached it when its first token appears, and it stays published while a token it signed may
//! still be accepted. Private key material lives only inside the ring, which neither
//! serialises nor prints it.

use serde::Serialize;
use serde::de::DeserializeOwned;
use time::{Duration, OffsetDateTime};

use crate::error::CryptoError;
use crate::jwks::{JwksKeyRing, KeyState, KeyStatus};
use crate::jwt::{SigningKey, VerificationPolicy, VerifyingKey};

/// The signing key lifecycle of one realm.
#[derive(Debug)]
pub struct KeyRotationManager {
    realm: String,
    max_token_ttl: Duration,
    ring: JwksKeyRing,
    /// Every `kid` this realm has held, in staging order.
    kids: Vec<String>,
}

impl KeyRotationManager {
    /// A realm without keys. `max_token_ttl` is the longest lifetime of any token the realm
    /// issues; a demoted key stays published for that long plus the verification leeway cap.
    #[must_use]
    pub fn new(realm: impl Into<String>, max_token_ttl: Duration) -> Self {
        Self {
            realm: realm.into(),
            max_token_ttl,
            ring: JwksKeyRing::new(),
            kids: Vec::new(),
        }
    }

    /// The realm these keys sign for.
    #[must_use]
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// Publishes `key` as the `Next` key. It appears in the JWKS and verifies, but does not
    /// sign until [`Self::promote_next_key`].
    ///
    /// # Errors
    ///
    /// [`CryptoError::NextKeyAlreadyStaged`] while another key waits to be promoted;
    /// [`CryptoError::DuplicateKid`] for a `kid` the realm has ever held.
    pub fn stage_next_key(&mut self, key: SigningKey) -> Result<(), CryptoError> {
        if self.next_kid().is_some() {
            return Err(CryptoError::NextKeyAlreadyStaged);
        }
        let kid = key.kid().to_owned();
        self.ring.stage(key)?;
        self.kids.push(kid);
        Ok(())
    }

    /// Adds a key that signed for the realm before this manager existed, as `Retiring` until
    /// `retire_after`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::DuplicateKid`] for a `kid` the realm has ever held.
    pub fn admit_retiring(
        &mut self,
        key: VerifyingKey,
        retire_after: OffsetDateTime,
    ) -> Result<(), CryptoError> {
        let kid = key.kid().to_owned();
        self.ring.admit_retiring(key, retire_after)?;
        self.kids.push(kid);
        Ok(())
    }

    /// Makes the `Next` key the signing key and returns its `kid`. In the same step the
    /// previous `Active` key becomes `Retiring`: it stops signing, its private key is
    /// destroyed, and it keeps verifying until `now + max_token_ttl + leeway cap`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::NoNextKey`] if nothing was staged; the active key is left as it is.
    pub fn promote_next_key(&mut self, now: OffsetDateTime) -> Result<String, CryptoError> {
        let next = self.next_kid().ok_or(CryptoError::NoNextKey)?.to_owned();
        self.ring.activate(&next, now, self.max_token_ttl)?;
        Ok(next)
    }

    /// Removes every `Retiring` key whose `retire_after` is at or before `now` and returns
    /// their `kid`s. `Active` and `Next` keys are never touched, and a `Retiring` key inside
    /// its window stays, so no token that may still be in flight loses its key.
    ///
    /// # Errors
    ///
    /// [`CryptoError::NoActiveKey`] if the realm has no signing key; nothing is removed then.
    pub fn retire_expired_keys(&mut self, now: OffsetDateTime) -> Result<Vec<String>, CryptoError> {
        if self.ring.active_kid().is_none() {
            return Err(CryptoError::NoActiveKey);
        }
        let mut retired = Vec::new();
        for kid in &self.kids {
            let due = self.ring.status(kid).is_some_and(|status| {
                status.state == KeyState::Retiring
                    && status.retire_after.is_some_and(|at| at <= now)
            });
            if due {
                self.ring.retire(kid, now)?;
                retired.push(kid.clone());
            }
        }
        Ok(retired)
    }

    /// Signs with the `Active` key.
    ///
    /// # Errors
    ///
    /// [`CryptoError::NoActiveKey`] before the first promotion.
    pub fn sign<T: Serialize>(&self, claims: &T) -> Result<String, CryptoError> {
        self.ring.sign(claims)
    }

    /// Verifies `token` under any published key (`Active`, `Next` or `Retiring`).
    ///
    /// # Errors
    ///
    /// As [`JwksKeyRing::verify`].
    pub fn verify<T: DeserializeOwned>(
        &self,
        token: &str,
        policy: &VerificationPolicy,
        now: OffsetDateTime,
    ) -> Result<T, CryptoError> {
        self.ring.verify(token, policy, now)
    }

    /// The realm's `jwks.json`: the public keys of the `Active`, `Next` and `Retiring` keys,
    /// ordered by `kid`, so the same set of keys always yields the same bytes.
    ///
    /// # Errors
    ///
    /// [`CryptoError::OperationFailed`] if a key cannot be encoded.
    pub fn jwks_json(&self) -> Result<String, CryptoError> {
        let mut jwks = self.ring.jwks()?;
        jwks.keys
            .sort_by(|a, b| a.common.key_id.cmp(&b.common.key_id));
        serde_json::to_string(&jwks).map_err(|_| CryptoError::OperationFailed)
    }

    /// The lifecycle record of `kid`, if the realm ever held it.
    #[must_use]
    pub fn status(&self, kid: &str) -> Option<KeyStatus> {
        self.ring.status(kid)
    }

    /// The `kid` that signs.
    #[must_use]
    pub fn active_kid(&self) -> Option<&str> {
        self.ring.active_kid()
    }

    /// The `kid` staged for the next promotion.
    #[must_use]
    pub fn next_kid(&self) -> Option<&str> {
        self.kids
            .iter()
            .find(|kid| self.state(kid) == Some(KeyState::Staged))
            .map(String::as_str)
    }

    fn state(&self, kid: &str) -> Option<KeyState> {
        self.ring.status(kid).map(|status| status.state)
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use serde_json::Value;

    use super::*;
    use crate::jwt::SigningAlgorithm;
    use crate::jwt::tests::{claims, now, policy};

    const TTL: Duration = Duration::minutes(15);

    fn manager() -> KeyRotationManager {
        KeyRotationManager::new("ecosystem", TTL)
    }

    /// Stages a fresh key and returns its `kid` and its PKCS#8 private key.
    fn stage(manager: &mut KeyRotationManager, algorithm: SigningAlgorithm) -> (String, Vec<u8>) {
        let key = SigningKey::generate(algorithm).unwrap();
        let out = (key.kid().to_owned(), key.expose_pkcs8_der().to_vec());
        manager.stage_next_key(key).unwrap();
        out
    }

    fn published(manager: &KeyRotationManager) -> Vec<String> {
        let jwks: Value = serde_json::from_str(&manager.jwks_json().unwrap()).unwrap();
        let keys = jwks["keys"].as_array().unwrap();
        keys.iter()
            .map(|key| key["kid"].as_str().unwrap().to_owned())
            .collect()
    }

    fn sorted(mut kids: Vec<String>) -> Vec<String> {
        kids.sort();
        kids
    }

    fn kid_of(token: &str) -> String {
        jsonwebtoken::decode_header(token).unwrap().kid.unwrap()
    }

    /// The tokens of these tests do not expire; only the rotation clock moves.
    fn verifies(manager: &KeyRotationManager, token: &str) -> bool {
        manager.verify::<Value>(token, &policy(), now()).is_ok()
    }

    #[test]
    fn a_key_of_before_a_restart_verifies_until_its_window_ends() {
        let mut before = manager();
        let (old, _) = stage(&mut before, SigningAlgorithm::EdDsa);
        before.promote_next_key(now()).unwrap();
        let token = before.sign(&claims()).unwrap();
        let jwks: Value = serde_json::from_str(&before.jwks_json().unwrap()).unwrap();
        let public = || VerifyingKey::from_public_jwk(&jwks["keys"][0]).unwrap();

        let mut m = manager();
        let until = now() + Duration::minutes(5);
        m.admit_retiring(public(), until).unwrap();
        assert_eq!(
            m.admit_retiring(public(), until),
            Err(CryptoError::DuplicateKid)
        );
        let (new, _) = stage(&mut m, SigningAlgorithm::EdDsa);
        m.promote_next_key(now()).unwrap();
        assert!(verifies(&m, &token));
        assert_eq!(published(&m), sorted(vec![old.clone(), new.clone()]));
        let early = m.retire_expired_keys(until - Duration::seconds(1));
        assert_eq!(early.unwrap(), Vec::<String>::new());
        assert_eq!(m.retire_expired_keys(until).unwrap(), [old]);
        assert_eq!(published(&m), [new]);
    }

    #[test]
    fn stage_promote_retire_never_drops_a_key_a_token_still_needs() {
        let mut m = manager();
        let (old, _) = stage(&mut m, SigningAlgorithm::EdDsa);
        assert_eq!(m.sign(&claims()).unwrap_err(), CryptoError::NoActiveKey);
        assert_eq!(m.promote_next_key(now()).unwrap(), old);
        let old_token = m.sign(&claims()).unwrap();

        // Stage: both keys are published, the old one still signs.
        let (new, _) = stage(&mut m, SigningAlgorithm::Es256);
        assert_eq!(published(&m), sorted(vec![old.clone(), new.clone()]));
        assert_eq!((m.active_kid(), m.next_kid()), (Some(&*old), Some(&*new)));
        assert_eq!(kid_of(&m.sign(&claims()).unwrap()), old);

        // Promote: the new key signs, the old token still verifies.
        let promoted_at = now() + Duration::minutes(1);
        assert_eq!(m.promote_next_key(promoted_at).unwrap(), new);
        let new_token = m.sign(&claims()).unwrap();
        assert_eq!(kid_of(&new_token), new);
        assert_eq!(m.status(&old).unwrap().state, KeyState::Retiring);
        assert!(verifies(&m, &old_token));
        assert_eq!(published(&m), sorted(vec![old.clone(), new.clone()]));

        // Inside the window nothing is removed.
        let retire_after = m.status(&old).unwrap().retire_after.unwrap();
        let leeway = Duration::seconds(i64::from(VerificationPolicy::MAX_LEEWAY_SECS));
        assert_eq!(retire_after, promoted_at + TTL + leeway);
        let early = retire_after - Duration::seconds(1);
        assert_eq!(m.retire_expired_keys(early).unwrap(), Vec::<String>::new());
        assert!(verifies(&m, &old_token));

        // At `retire_after` the old key goes; the active key stays and keeps signing.
        assert_eq!(m.retire_expired_keys(retire_after).unwrap(), [&*old]);
        assert_eq!(m.status(&old).unwrap().state, KeyState::Retired);
        assert_eq!(published(&m), [&*new]);
        assert!(!verifies(&m, &old_token));
        assert!(verifies(&m, &new_token));
    }

    #[test]
    fn the_last_active_key_is_never_retired() {
        let mut m = manager();
        let far = now() + Duration::days(3650);
        // Without a signing key nothing may be removed at all.
        stage(&mut m, SigningAlgorithm::EdDsa);
        assert_eq!(
            m.retire_expired_keys(far).unwrap_err(),
            CryptoError::NoActiveKey
        );
        let active = m.promote_next_key(now()).unwrap();

        // However late it is, the only signing key stays.
        assert_eq!(m.retire_expired_keys(far).unwrap(), Vec::<String>::new());
        assert_eq!(m.active_kid(), Some(&*active));
        assert_eq!(kid_of(&m.sign(&claims()).unwrap()), active);
        // Promoting needs a staged key, so the active key cannot be demoted into nothing.
        assert_eq!(m.promote_next_key(far).unwrap_err(), CryptoError::NoNextKey);
        assert_eq!(m.active_kid(), Some(&*active));
    }

    #[test]
    fn only_one_key_waits_for_promotion_and_a_kid_is_never_reused() {
        let mut m = manager();
        let first = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let again =
            SigningKey::from_pkcs8_der(first.kid(), first.algorithm(), first.expose_pkcs8_der())
                .unwrap();
        m.stage_next_key(first).unwrap();
        let other = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        assert_eq!(
            m.stage_next_key(other).unwrap_err(),
            CryptoError::NextKeyAlreadyStaged
        );
        m.promote_next_key(now()).unwrap();
        assert_eq!(
            m.stage_next_key(again).unwrap_err(),
            CryptoError::DuplicateKid
        );
        assert_eq!(m.next_kid(), None);
    }

    #[test]
    fn private_keys_never_reach_the_jwks_or_debug_output() {
        let mut m = manager();
        let mut secrets = Vec::new();
        for algorithm in [SigningAlgorithm::EdDsa, SigningAlgorithm::Es256] {
            secrets.push(stage(&mut m, algorithm).1);
            m.promote_next_key(now()).unwrap();
        }
        secrets.push(stage(&mut m, SigningAlgorithm::EdDsa).1);

        let jwks = m.jwks_json().unwrap();
        assert_eq!(jwks, m.jwks_json().unwrap());
        let parsed: Value = serde_json::from_str(&jwks).unwrap();
        let keys = parsed["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 3);
        for key in keys {
            // Public members only; the private scalar of an OKP or EC JWK would be `d`.
            for member in key.as_object().unwrap().keys() {
                assert!(
                    ["kty", "crv", "x", "y", "kid", "alg", "use"].contains(&member.as_str()),
                    "{member}"
                );
            }
        }
        assert_eq!(published(&m), sorted(published(&m)));

        let debug = format!("{m:?} {m:#?}");
        assert!(debug.contains("[REDACTED]"));
        for pkcs8 in &secrets {
            let encodings = [
                STANDARD.encode(pkcs8),
                URL_SAFE_NO_PAD.encode(pkcs8),
                format!("{pkcs8:?}"),
            ];
            for text in [&jwks, &debug] {
                for encoded in &encodings {
                    assert!(!text.contains(encoded.as_str()));
                }
            }
        }
    }
}
