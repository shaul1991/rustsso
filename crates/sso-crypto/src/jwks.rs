//! The JWKS key ring and its `kid` rotation state machine (`SEC-08`).
//!
//! ```text
//! Staged ──activate──▶ Active ──(next key activated)──▶ Retiring ──retire──▶ Retired
//! ```
//!
//! | state      | in `jwks.json` | signs | verifies |
//! |------------|----------------|-------|----------|
//! | `Staged`   | yes            | no    | yes      |
//! | `Active`   | yes            | yes   | yes      |
//! | `Retiring` | yes            | no    | yes      |
//! | `Retired`  | no             | no    | no       |
//!
//! A new key is published while `Staged`, so every verifier has fetched it before the first
//! token signed with it exists. The previous key keeps verifying while `Retiring`, so tokens
//! issued before the switch stay valid until they expire. Nothing a verifier still needs is
//! ever removed, which is what keeps rotation free of verification failures.
//!
//! A `Staged` key verifies because relying parties that read `jwks.json` already accept it:
//! in a multi-instance deployment one instance may activate the key before another has seen
//! the change, and that second instance must not reject the first one's tokens.

use jsonwebtoken::jwk::JwkSet;
use serde::Serialize;
use serde::de::DeserializeOwned;
use time::{Duration, OffsetDateTime};

use crate::error::CryptoError;
use crate::jwt::{self, SigningAlgorithm, SigningKey, VerificationPolicy, VerifyingKey};
use crate::secret::SecretBytes;

/// Where a key is in its rotation lifecycle. Mirrors `jwks_keys.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyState {
    /// Published in the JWKS ahead of use; not signing yet.
    Staged,
    /// The one key that signs new tokens.
    Active,
    /// No longer signing; still published so already-issued tokens verify.
    Retiring,
    /// Removed from the JWKS; its private key has been destroyed.
    Retired,
}

impl KeyState {
    /// The value stored in `jwks_keys.state`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Active => "active",
            Self::Retiring => "retiring",
            Self::Retired => "retired",
        }
    }

    const fn verifies(self) -> bool {
        matches!(self, Self::Staged | Self::Active | Self::Retiring)
    }
}

/// A key's lifecycle record. Mirrors the non-secret columns of `jwks_keys`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyStatus {
    /// The key's algorithm.
    pub algorithm: SigningAlgorithm,
    /// Current state.
    pub state: KeyState,
    /// When the key became `Active`.
    pub activated_at: Option<OffsetDateTime>,
    /// Earliest moment a `Retiring` key may be retired.
    pub retire_after: Option<OffsetDateTime>,
}

#[derive(Debug)]
struct Entry {
    key: VerifyingKey,
    /// Present only while the key is `Staged` or `Active`.
    private: Option<SecretBytes>,
    state: KeyState,
    activated_at: Option<OffsetDateTime>,
    retire_after: Option<OffsetDateTime>,
}

/// The signing and verification keys of one realm.
///
/// At most one key is `Active` at any time. A `kid` is never reused, not even after its key
/// has been retired.
#[derive(Debug, Default)]
pub struct JwksKeyRing {
    entries: Vec<Entry>,
}

impl JwksKeyRing {
    /// An empty ring.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `key` as `Staged`: it appears in the JWKS but does not sign yet.
    ///
    /// # Errors
    /// [`CryptoError::DuplicateKid`] if the ring has ever held this `kid`.
    pub fn stage(&mut self, key: SigningKey) -> Result<(), CryptoError> {
        if self.entry(key.kid()).is_some() {
            return Err(CryptoError::DuplicateKid);
        }
        let (key, private) = key.into_parts();
        self.entries.push(Entry {
            key,
            private: Some(private),
            state: KeyState::Staged,
            activated_at: None,
            retire_after: None,
        });
        Ok(())
    }

    /// Adds `key` as `Retiring` until `retire_after`: a key that signed before this ring
    /// existed (another process, or this one before a restart) and whose tokens still count.
    ///
    /// # Errors
    /// [`CryptoError::DuplicateKid`] if the ring has ever held this `kid`.
    pub fn admit_retiring(
        &mut self,
        key: VerifyingKey,
        retire_after: OffsetDateTime,
    ) -> Result<(), CryptoError> {
        if self.entry(key.kid()).is_some() {
            return Err(CryptoError::DuplicateKid);
        }
        self.entries.push(Entry {
            key,
            private: None,
            state: KeyState::Retiring,
            activated_at: None,
            retire_after: Some(retire_after),
        });
        Ok(())
    }

    /// Makes the `Staged` key `kid` the signing key.
    ///
    /// The previously `Active` key, if any, becomes `Retiring` in the same step: its private
    /// key is destroyed and it may be retired once
    /// `now + max_token_ttl + VerificationPolicy::MAX_LEEWAY_SECS` has passed.
    ///
    /// `max_token_ttl` is the longest lifetime of any token that key signed. The leeway term
    /// is the largest clock skew any [`VerificationPolicy`] can allow, so a token a verifier
    /// still accepts under its configured leeway is never cut off by retirement, whatever
    /// that leeway is. A negative `max_token_ttl` is treated as zero.
    ///
    /// # Errors
    /// [`CryptoError::UnknownKid`] if the ring does not hold `kid`;
    /// [`CryptoError::InvalidTransition`] if that key is not `Staged`.
    pub fn activate(
        &mut self,
        kid: &str,
        now: OffsetDateTime,
        max_token_ttl: Duration,
    ) -> Result<(), CryptoError> {
        let from = self.entry(kid).ok_or(CryptoError::UnknownKid)?.state;
        if from != KeyState::Staged {
            return Err(CryptoError::InvalidTransition {
                from,
                to: KeyState::Active,
            });
        }
        for entry in &mut self.entries {
            if entry.state == KeyState::Active {
                entry.state = KeyState::Retiring;
                entry.private = None;
                let held = max_token_ttl
                    .max(Duration::ZERO)
                    .saturating_add(Duration::seconds(i64::from(
                        VerificationPolicy::MAX_LEEWAY_SECS,
                    )));
                entry.retire_after = Some(now.saturating_add(held));
            } else if entry.key.kid() == kid {
                entry.state = KeyState::Active;
                entry.activated_at = Some(now);
            }
        }
        Ok(())
    }

    /// Retires the `Retiring` key `kid`: it leaves the JWKS and stops verifying.
    ///
    /// # Errors
    /// [`CryptoError::UnknownKid`] if the ring does not hold `kid`;
    /// [`CryptoError::InvalidTransition`] if that key is not `Retiring`;
    /// [`CryptoError::RetireTooEarly`] if `now` is before the key's `retire_after`.
    pub fn retire(&mut self, kid: &str, now: OffsetDateTime) -> Result<(), CryptoError> {
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.key.kid() == kid)
            .ok_or(CryptoError::UnknownKid)?;
        if entry.state != KeyState::Retiring {
            return Err(CryptoError::InvalidTransition {
                from: entry.state,
                to: KeyState::Retired,
            });
        }
        if entry
            .retire_after
            .is_none_or(|retire_after| now < retire_after)
        {
            return Err(CryptoError::RetireTooEarly);
        }
        entry.state = KeyState::Retired;
        Ok(())
    }

    /// Signs `claims` with the `Active` key.
    ///
    /// # Errors
    /// [`CryptoError::NoActiveKey`] if no key is `Active`;
    /// [`CryptoError::OperationFailed`] if signing fails.
    pub fn sign<T: Serialize>(&self, claims: &T) -> Result<String, CryptoError> {
        let (key, private) = self
            .entries
            .iter()
            .filter(|entry| entry.state == KeyState::Active)
            .find_map(|entry| Some((&entry.key, entry.private.as_ref()?)))
            .ok_or(CryptoError::NoActiveKey)?;
        jwt::sign_with(key, private, claims)
    }

    /// Verifies `token` with the strict verifier against the keys this ring publishes.
    ///
    /// # Errors
    /// The specific [`CryptoError`] for the first check that fails; a token whose `kid` names
    /// a `Retired` or unknown key fails with [`CryptoError::UnknownKid`].
    pub fn verify<T: DeserializeOwned>(
        &self,
        token: &str,
        policy: &VerificationPolicy,
        now: OffsetDateTime,
    ) -> Result<T, CryptoError> {
        jwt::verify_with(token, policy, now, |kid| {
            self.entry(kid)
                .filter(|entry| entry.state.verifies())
                .map(|entry| &entry.key)
        })
    }

    /// The public keys of every `Staged`, `Active` and `Retiring` key.
    ///
    /// # Errors
    /// [`CryptoError::InvalidKey`] if a stored public key cannot be encoded.
    pub fn jwks(&self) -> Result<JwkSet, CryptoError> {
        let keys = self
            .entries
            .iter()
            .filter(|entry| entry.state.verifies())
            .map(|entry| entry.key.to_jwk())
            .collect::<Result<_, _>>()?;
        Ok(JwkSet { keys })
    }

    /// [`Self::jwks`] as the `jwks.json` document (RFC 7517).
    ///
    /// # Errors
    /// [`CryptoError::InvalidKey`] if a stored public key cannot be encoded.
    pub fn jwks_json(&self) -> Result<String, CryptoError> {
        serde_json::to_string(&self.jwks()?).map_err(|_| CryptoError::OperationFailed)
    }

    /// The lifecycle record of `kid`, if the ring has ever held it.
    #[must_use]
    pub fn status(&self, kid: &str) -> Option<KeyStatus> {
        self.entry(kid).map(|entry| KeyStatus {
            algorithm: entry.key.algorithm(),
            state: entry.state,
            activated_at: entry.activated_at,
            retire_after: entry.retire_after,
        })
    }

    /// The `kid` new tokens are signed with.
    #[must_use]
    pub fn active_kid(&self) -> Option<&str> {
        self.entries
            .iter()
            .find(|entry| entry.state == KeyState::Active)
            .map(|entry| entry.key.kid())
    }

    fn entry(&self, kid: &str) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.key.kid() == kid)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::jwt::tests::{claims, now, policy};

    /// The longest token lifetime the test issuer uses.
    const WINDOW: Duration = Duration::minutes(15);

    /// How long a retiring key stays published: the token lifetime plus the leeway cap.
    fn held() -> Duration {
        WINDOW + Duration::seconds(i64::from(VerificationPolicy::MAX_LEEWAY_SECS))
    }

    fn staged(ring: &mut JwksKeyRing, algorithm: SigningAlgorithm) -> String {
        let key = SigningKey::generate(algorithm).unwrap();
        let kid = key.kid().to_owned();
        ring.stage(key).unwrap();
        kid
    }

    fn state(ring: &JwksKeyRing, kid: &str) -> KeyState {
        ring.status(kid).unwrap().state
    }

    fn published(ring: &JwksKeyRing) -> Vec<String> {
        let jwks: Value = serde_json::from_str(&ring.jwks_json().unwrap()).unwrap();
        jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|key| key["kid"].as_str().unwrap().to_owned())
            .collect()
    }

    fn verify(ring: &JwksKeyRing, token: &str) -> Result<Value, CryptoError> {
        ring.verify(token, &policy(), now())
    }

    fn kid_of(token: &str) -> String {
        jsonwebtoken::decode_header(token).unwrap().kid.unwrap()
    }

    #[test]
    fn a_staged_key_is_published_but_does_not_sign() {
        let mut ring = JwksKeyRing::new();
        assert_eq!(ring.sign(&claims()).unwrap_err(), CryptoError::NoActiveKey);
        assert_eq!(ring.jwks_json().unwrap(), r#"{"keys":[]}"#);

        let kid = staged(&mut ring, SigningAlgorithm::EdDsa);
        assert_eq!(state(&ring, &kid), KeyState::Staged);
        assert_eq!(published(&ring), [kid]);
        assert_eq!(ring.active_kid(), None);
        assert_eq!(ring.sign(&claims()).unwrap_err(), CryptoError::NoActiveKey);
    }

    /// SEC-08: every token that is still inside its lifetime verifies at every step of
    /// `staged → active → retiring → retired`, for each pairing of old and new algorithm.
    #[test]
    fn rotation_never_fails_a_token_that_is_still_published() {
        use SigningAlgorithm::{EdDsa, Es256};
        for (old_algorithm, new_algorithm) in [
            (EdDsa, EdDsa),
            (Es256, Es256),
            (EdDsa, Es256),
            (Es256, EdDsa),
        ] {
            let mut ring = JwksKeyRing::new();
            let mut issued = Vec::new();
            let mut failures = 0;
            let mut check = |ring: &JwksKeyRing, issued: &[String]| {
                failures += issued
                    .iter()
                    .filter(|token| verify(ring, token).is_err())
                    .count();
            };

            // Old key in service.
            let old = staged(&mut ring, old_algorithm);
            ring.activate(&old, now(), WINDOW).unwrap();
            issued.push(ring.sign(&claims()).unwrap());
            check(&ring, &issued);

            // Phase 1 — the new key is staged: published, old key still signs.
            let new = staged(&mut ring, new_algorithm);
            assert_eq!(
                (state(&ring, &old), state(&ring, &new)),
                (KeyState::Active, KeyState::Staged)
            );
            assert_eq!(published(&ring), [old.clone(), new.clone()]);
            issued.push(ring.sign(&claims()).unwrap());
            assert_eq!(kid_of(issued.last().unwrap()), old);
            check(&ring, &issued);

            // Phase 2 — the new key is active, the old one is retiring.
            ring.activate(&new, now(), WINDOW).unwrap();
            assert_eq!(
                (state(&ring, &old), state(&ring, &new)),
                (KeyState::Retiring, KeyState::Active)
            );
            assert_eq!(published(&ring), [old.clone(), new.clone()]);
            assert_eq!(ring.active_kid(), Some(new.as_str()));
            issued.push(ring.sign(&claims()).unwrap());
            assert_eq!(kid_of(issued.last().unwrap()), new);
            check(&ring, &issued);

            assert_eq!(issued.len(), 3);
            assert_eq!(failures, 0, "{old_algorithm:?} → {new_algorithm:?}");

            // Phase 3 — the old key is retired once its window has passed.
            ring.retire(&old, now() + held()).unwrap();
            assert_eq!(state(&ring, &old), KeyState::Retired);
            assert_eq!(published(&ring), std::slice::from_ref(&new));
            for old_token in &issued[..2] {
                assert_eq!(
                    verify(&ring, old_token).unwrap_err(),
                    CryptoError::UnknownKid
                );
            }
            assert_eq!(verify(&ring, &issued[2]).unwrap(), claims());
            assert_eq!(kid_of(&ring.sign(&claims()).unwrap()), new);
        }
    }

    #[test]
    fn records_activation_and_retirement_times() {
        let mut ring = JwksKeyRing::new();
        let old = staged(&mut ring, SigningAlgorithm::EdDsa);
        assert_eq!(
            ring.status(&old).unwrap(),
            KeyStatus {
                algorithm: SigningAlgorithm::EdDsa,
                state: KeyState::Staged,
                activated_at: None,
                retire_after: None,
            }
        );

        ring.activate(&old, now(), WINDOW).unwrap();
        let new = staged(&mut ring, SigningAlgorithm::Es256);
        let switched_at = now() + Duration::days(30);
        ring.activate(&new, switched_at, WINDOW).unwrap();

        let old_status = ring.status(&old).unwrap();
        assert_eq!(old_status.activated_at, Some(now()));
        assert_eq!(old_status.retire_after, Some(switched_at + held()));
        let new_status = ring.status(&new).unwrap();
        assert_eq!(new_status.activated_at, Some(switched_at));
        assert_eq!(new_status.retire_after, None);
        assert_eq!(ring.status("never-seen"), None);
    }

    #[test]
    fn a_retiring_key_cannot_be_retired_before_its_window_closes() {
        let mut ring = JwksKeyRing::new();
        let old = staged(&mut ring, SigningAlgorithm::EdDsa);
        ring.activate(&old, now(), WINDOW).unwrap();
        let token = ring.sign(&claims()).unwrap();
        let new = staged(&mut ring, SigningAlgorithm::EdDsa);
        ring.activate(&new, now(), WINDOW).unwrap();

        for too_early in [now(), now() + WINDOW, now() + held() - Duration::SECOND] {
            assert_eq!(
                ring.retire(&old, too_early).unwrap_err(),
                CryptoError::RetireTooEarly
            );
            assert_eq!(state(&ring, &old), KeyState::Retiring);
            assert!(verify(&ring, &token).is_ok());
        }
        ring.retire(&old, now() + held()).unwrap();
        assert_eq!(verify(&ring, &token).unwrap_err(), CryptoError::UnknownKid);
    }

    /// A token the verifier still accepts under the widest allowed leeway outlives its `exp`
    /// by that leeway; the key that signed it must stay published at least as long.
    #[test]
    fn retirement_waits_out_the_verification_leeway() {
        let lenient = policy()
            .with_leeway_secs(VerificationPolicy::MAX_LEEWAY_SECS)
            .unwrap();
        let mut ring = JwksKeyRing::new();
        let old = staged(&mut ring, SigningAlgorithm::EdDsa);
        ring.activate(&old, now(), WINDOW).unwrap();

        // The last token the old key signs: issued at the switch, with the full lifetime.
        let switched_at = now() + Duration::days(1);
        let mut last = claims();
        last["exp"] = json!((switched_at + WINDOW).unix_timestamp());
        let token = ring.sign(&last).unwrap();
        let new = staged(&mut ring, SigningAlgorithm::EdDsa);
        ring.activate(&new, switched_at, WINDOW).unwrap();

        // Past `exp` but inside the leeway: still accepted, so the key cannot be retired.
        for seconds_past_exp in [0, 1, 59] {
            let at = switched_at + WINDOW + Duration::seconds(seconds_past_exp);
            assert_eq!(ring.verify::<Value>(&token, &lenient, at).unwrap(), last);
            assert_eq!(
                ring.retire(&old, at).unwrap_err(),
                CryptoError::RetireTooEarly
            );
        }

        // The first moment retirement is allowed, the verifier already rejects the token on
        // its own: retiring the key takes nothing valid away.
        let at = switched_at + held();
        assert_eq!(
            ring.verify::<Value>(&token, &lenient, at).unwrap_err(),
            CryptoError::TokenExpired
        );
        ring.retire(&old, at).unwrap();
    }

    #[test]
    fn only_the_documented_transitions_are_allowed() {
        let transition = |from, to| CryptoError::InvalidTransition { from, to };
        let mut ring = JwksKeyRing::new();
        let first = staged(&mut ring, SigningAlgorithm::EdDsa);
        let later = now() + Duration::days(1);

        assert_eq!(
            ring.activate("missing", now(), WINDOW).unwrap_err(),
            CryptoError::UnknownKid
        );
        assert_eq!(
            ring.retire("missing", now()).unwrap_err(),
            CryptoError::UnknownKid
        );

        // Staged: cannot skip to Retired.
        assert_eq!(
            ring.retire(&first, later).unwrap_err(),
            transition(KeyState::Staged, KeyState::Retired)
        );

        // Active: cannot be activated again, cannot skip Retiring.
        ring.activate(&first, now(), WINDOW).unwrap();
        assert_eq!(
            ring.activate(&first, now(), WINDOW).unwrap_err(),
            transition(KeyState::Active, KeyState::Active)
        );
        assert_eq!(
            ring.retire(&first, later).unwrap_err(),
            transition(KeyState::Active, KeyState::Retired)
        );

        // Retiring: cannot go back to Active.
        let second = staged(&mut ring, SigningAlgorithm::Es256);
        ring.activate(&second, now(), WINDOW).unwrap();
        assert_eq!(
            ring.activate(&first, now(), WINDOW).unwrap_err(),
            transition(KeyState::Retiring, KeyState::Active)
        );

        // Retired: terminal.
        ring.retire(&first, later).unwrap();
        assert_eq!(
            ring.activate(&first, later, WINDOW).unwrap_err(),
            transition(KeyState::Retired, KeyState::Active)
        );
        assert_eq!(
            ring.retire(&first, later).unwrap_err(),
            transition(KeyState::Retired, KeyState::Retired)
        );

        // A failed transition changes nothing.
        assert_eq!(state(&ring, &second), KeyState::Active);
        assert_eq!(ring.active_kid(), Some(second.as_str()));
    }

    #[test]
    fn a_kid_is_never_reused() {
        let mut ring = JwksKeyRing::new();
        let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let again = |kid: &str| {
            let other = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
            SigningKey::from_pkcs8_der(kid, SigningAlgorithm::EdDsa, other.expose_pkcs8_der())
                .unwrap()
        };
        let kid = key.kid().to_owned();
        ring.stage(key).unwrap();
        assert_eq!(
            ring.stage(again(&kid)).unwrap_err(),
            CryptoError::DuplicateKid
        );

        ring.activate(&kid, now(), WINDOW).unwrap();
        let next = staged(&mut ring, SigningAlgorithm::EdDsa);
        ring.activate(&next, now(), WINDOW).unwrap();
        ring.retire(&kid, now() + held()).unwrap();

        // Re-staging a retired kid would let a new key answer for old, revoked tokens.
        assert_eq!(
            ring.stage(again(&kid)).unwrap_err(),
            CryptoError::DuplicateKid
        );
        assert_eq!(published(&ring), [next]);
    }

    #[test]
    fn exactly_one_key_signs_across_many_rotations() {
        let mut ring = JwksKeyRing::new();
        let mut kids = Vec::new();
        for round in 0..5 {
            let algorithm = if round % 2 == 0 {
                SigningAlgorithm::EdDsa
            } else {
                SigningAlgorithm::Es256
            };
            let kid = staged(&mut ring, algorithm);
            ring.activate(&kid, now(), WINDOW).unwrap();
            kids.push(kid);

            let active: Vec<_> = kids
                .iter()
                .filter(|kid| state(&ring, kid) == KeyState::Active)
                .collect();
            assert_eq!(active, [kids.last().unwrap()]);
            assert_eq!(
                kid_of(&ring.sign(&claims()).unwrap()),
                *kids.last().unwrap()
            );
        }
        // Every earlier key is retiring and still published.
        assert_eq!(published(&ring), kids);
    }

    #[test]
    fn a_staged_key_already_verifies_like_any_published_key() {
        let mut ring = JwksKeyRing::new();
        let key = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
        let token = key.sign(&claims()).unwrap();
        ring.stage(key).unwrap();
        assert_eq!(verify(&ring, &token).unwrap(), claims());
    }

    #[test]
    fn ring_verification_is_the_strict_verifier() {
        let mut ring = JwksKeyRing::new();
        let kid = staged(&mut ring, SigningAlgorithm::EdDsa);
        ring.activate(&kid, now(), WINDOW).unwrap();
        let token = ring.sign(&claims()).unwrap();

        let wrong_audience =
            VerificationPolicy::new(crate::jwt::tests::ISSUER, "api:app-b").unwrap();
        assert_eq!(
            ring.verify::<Value>(&token, &wrong_audience, now())
                .unwrap_err(),
            CryptoError::InvalidAudience
        );
        assert_eq!(
            ring.verify::<Value>(&token, &policy(), now() + Duration::hours(1))
                .unwrap_err(),
            CryptoError::TokenExpired
        );

        // A key the ring has never seen, even with a valid signature of its own.
        let outsider = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        assert_eq!(
            verify(&ring, &outsider.sign(&claims()).unwrap()).unwrap_err(),
            CryptoError::UnknownKid
        );
    }

    #[test]
    fn jwks_json_holds_public_members_only() {
        let mut ring = JwksKeyRing::new();
        let ed = staged(&mut ring, SigningAlgorithm::EdDsa);
        ring.activate(&ed, now(), WINDOW).unwrap();
        let ec = staged(&mut ring, SigningAlgorithm::Es256);

        let jwks: Value = serde_json::from_str(&ring.jwks_json().unwrap()).unwrap();
        let keys = jwks["keys"].as_array().unwrap();
        assert_eq!(jwks.as_object().unwrap().len(), 1);
        assert_eq!(keys.len(), 2);

        let members =
            |key: &Value| -> Vec<String> { key.as_object().unwrap().keys().cloned().collect() };
        assert_eq!(members(&keys[0]), ["alg", "crv", "kid", "kty", "use", "x"]);
        assert_eq!(
            members(&keys[1]),
            ["alg", "crv", "kid", "kty", "use", "x", "y"]
        );
        assert_eq!(keys[0]["kid"], json!(ed));
        assert_eq!(keys[1]["kid"], json!(ec));

        // The published document is enough for a third party to verify our tokens.
        let token = ring.sign(&claims()).unwrap();
        let set: JwkSet = serde_json::from_value(jwks).unwrap();
        let jwk = set.find(&kid_of(&token)).unwrap();
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::EdDSA);
        validation.validate_exp = false;
        validation.validate_aud = false;
        let decoded = jsonwebtoken::decode::<Value>(
            &token,
            &jsonwebtoken::DecodingKey::from_jwk(jwk).unwrap(),
            &validation,
        );
        assert_eq!(decoded.unwrap().claims, claims());
    }

    #[test]
    fn debug_output_masks_private_keys() {
        let mut ring = JwksKeyRing::new();
        let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let secret = key.expose_pkcs8_der().to_vec();
        let kid = key.kid().to_owned();
        ring.stage(key).unwrap();

        let rendered = format!("{ring:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains(&kid));
        // The Ed25519 seed is the last 32 bytes of the PKCS#8 v1 document.
        let seed = format!("{:?}", &secret[secret.len() - 32..]);
        assert!(!rendered.contains(&seed[1..seed.len() - 1]));

        // Once the key is retiring there is no private key left to print at all.
        ring.activate(&kid, now(), WINDOW).unwrap();
        let next = staged(&mut ring, SigningAlgorithm::EdDsa);
        ring.activate(&next, now(), WINDOW).unwrap();
        assert!(format!("{ring:?}").contains("private: None"));
    }
}
