//! One-time re-enrolment tokens: how a subject that has just been recovered, and so has no
//! passkey and no session, proves that it may enrol its next passkey.
//!
//! A token is an HMAC over `(realm, sub, session_version, expiry)`, where `session_version`
//! is the value the recovery raised the subject to. It is not stored. `WebAuthnService`
//! accepts it only while the subject is still at that version and, in the transaction that
//! stores the passkey, raises the version again: the same statement that accepts the token
//! spends it, on every instance at once, and anything else that ends the subject's sessions
//! (another recovery, an erasure) voids it too.

use std::fmt;
use std::sync::Arc;

use aws_lc_rs::hmac;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sso_crypto::SecretBytes;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::Error;

/// How long after a recovery its re-enrolment token is accepted.
pub const RE_ENROLLMENT_TOKEN_TTL: Duration = Duration::minutes(10);

const MIN_KEY_BYTES: usize = 32;
const MAC_BYTES: usize = 32;
const TOKEN_BYTES: usize = 8 + 8 + MAC_BYTES;
const DOMAIN: &[u8] = b"rustsso re-enrolment token v1\0";

/// The secret re-enrolment tokens are signed with. `RecoveryService` issues them and
/// `WebAuthnService` accepts them, so both must be built from the same key, on every
/// instance.
#[derive(Clone)]
pub struct ReEnrollmentKey(Arc<hmac::Key>);

impl fmt::Debug for ReEnrollmentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReEnrollmentKey([REDACTED])")
    }
}

impl ReEnrollmentKey {
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] if `secret` is shorter than 32 bytes.
    pub fn new(secret: &SecretBytes) -> Result<Self, Error> {
        let secret = secret.expose();
        if secret.len() < MIN_KEY_BYTES {
            return Err(Error::InvalidConfig(format!(
                "the re-enrolment key must be at least {MIN_KEY_BYTES} bytes"
            )));
        }
        Ok(Self(Arc::new(hmac::Key::new(hmac::HMAC_SHA256, secret))))
    }

    fn mac(&self, realm: &str, sub: Uuid, session_version: i64, expires_at: i64) -> hmac::Tag {
        let mut context = hmac::Context::with_key(&self.0);
        context.update(DOMAIN);
        context.update(realm.as_bytes());
        context.update(&[0]);
        context.update(sub.as_bytes());
        context.update(&session_version.to_be_bytes());
        context.update(&expires_at.to_be_bytes());
        context.sign()
    }

    /// A token for `sub` of `realm` at `session_version`, and when it expires.
    pub(crate) fn issue(
        &self,
        realm: &str,
        sub: Uuid,
        session_version: i64,
        now: OffsetDateTime,
    ) -> (String, OffsetDateTime) {
        let expires_at = now + RE_ENROLLMENT_TOKEN_TTL;
        let expiry = expires_at.unix_timestamp();
        let mut token = Vec::with_capacity(TOKEN_BYTES);
        token.extend_from_slice(&session_version.to_be_bytes());
        token.extend_from_slice(&expiry.to_be_bytes());
        token.extend_from_slice(self.mac(realm, sub, session_version, expiry).as_ref());
        (URL_SAFE_NO_PAD.encode(token), expires_at)
    }

    /// The `session_version` that `token` is bound to, if it was issued for `sub` of `realm`
    /// with this key and has not expired. Whether the subject is still at that version is
    /// for the caller to check.
    pub(crate) fn verify(
        &self,
        realm: &str,
        sub: Uuid,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<i64, Error> {
        let invalid = Error::InvalidReEnrollmentToken;
        let Ok(token) = URL_SAFE_NO_PAD.decode(token) else {
            return Err(invalid);
        };
        let Some((version, rest)) = token.split_first_chunk::<8>() else {
            return Err(invalid);
        };
        let Some((expiry, mac)) = rest.split_first_chunk::<8>() else {
            return Err(invalid);
        };
        let session_version = i64::from_be_bytes(*version);
        let expires_at = i64::from_be_bytes(*expiry);
        let expected = self.mac(realm, sub, session_version, expires_at);
        // Constant-time comparison; the expiry is only trusted once the MAC holds.
        if aws_lc_rs::constant_time::verify_slices_are_equal(expected.as_ref(), mac).is_err()
            || now.unix_timestamp() >= expires_at
        {
            return Err(invalid);
        }
        Ok(session_version)
    }
}

#[cfg(test)]
mod tests {
    use sso_crypto::SecretBytes;
    use time::{Duration, OffsetDateTime};
    use uuid::Uuid;

    use super::{RE_ENROLLMENT_TOKEN_TTL, ReEnrollmentKey};
    use crate::Error;

    const NOW: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;
    const SUB: Uuid = Uuid::from_u128(1);

    fn key(byte: u8) -> ReEnrollmentKey {
        ReEnrollmentKey::new(&SecretBytes::new(vec![byte; 32])).unwrap()
    }

    #[test]
    fn a_short_key_is_refused() {
        let short = ReEnrollmentKey::new(&SecretBytes::new(vec![1; 31]));
        assert!(matches!(short, Err(Error::InvalidConfig(_))));
    }

    #[test]
    fn a_token_carries_its_session_version_for_ten_minutes() {
        assert_eq!(RE_ENROLLMENT_TOKEN_TTL, Duration::minutes(10));
        let key = key(1);
        let (token, expires_at) = key.issue("ecosystem", SUB, 7, NOW);
        assert_eq!(expires_at, NOW + Duration::minutes(10));
        assert_eq!(key.verify("ecosystem", SUB, &token, NOW).unwrap(), 7);
        let last_second = expires_at - Duration::seconds(1);
        assert_eq!(
            key.verify("ecosystem", SUB, &token, last_second).unwrap(),
            7
        );
        for late in [expires_at, expires_at + Duration::days(1)] {
            let expired = key.verify("ecosystem", SUB, &token, late);
            assert!(matches!(expired, Err(Error::InvalidReEnrollmentToken)));
        }
    }

    #[test]
    fn a_token_is_bound_to_its_realm_subject_and_key() {
        let (token, _) = key(1).issue("ecosystem", SUB, 7, NOW);
        let refused = [
            key(1).verify("admin", SUB, &token, NOW),
            key(1).verify("ecosystem", Uuid::from_u128(2), &token, NOW),
            key(2).verify("ecosystem", SUB, &token, NOW),
        ];
        for result in refused {
            assert!(matches!(result, Err(Error::InvalidReEnrollmentToken)));
        }
    }

    #[test]
    fn a_changed_or_malformed_token_is_refused() {
        let key = key(1);
        let (token, _) = key.issue("ecosystem", SUB, 7, NOW);
        // Every single-character change, which covers the version, the expiry and the MAC.
        for index in 0..token.len() {
            let mut changed = token.clone().into_bytes();
            changed[index] = if changed[index] == b'A' { b'B' } else { b'A' };
            let changed = String::from_utf8(changed).unwrap();
            let result = key.verify("ecosystem", SUB, &changed, NOW);
            assert!(
                matches!(result, Err(Error::InvalidReEnrollmentToken)),
                "{index}"
            );
        }
        for malformed in [
            "",
            "AA",
            "not base64url!",
            &token[..token.len() - 2],
            &format!("{token}AA"),
        ] {
            let result = key.verify("ecosystem", SUB, malformed, NOW);
            assert!(
                matches!(result, Err(Error::InvalidReEnrollmentToken)),
                "{malformed}"
            );
        }
    }
}
