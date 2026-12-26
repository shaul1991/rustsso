//! Pairwise subject identifiers for untrusted third-party clients (`SEC-21`).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sso_crypto::SecretBytes;
use sso_domain::RealmId;
use uuid::Uuid;

use crate::Error;
use crate::keyed::KeyedHasher;

/// Derives the `sub` a third-party client sees for a subject.
///
/// `sub = base64url(HMAC-SHA256(pairwise_salt,
///     len(sector) || sector || len(realm) || realm || len(internal_sub) || internal_sub))`
///
/// Two clients with different sector identifiers get unrelated values for the same subject,
/// one client always gets the same value, and without the realm's salt the value can be
/// neither reversed to the internal subject id nor recomputed from it.
#[derive(Debug)]
pub struct PairwiseSubGenerator {
    realm: RealmId,
    salt: KeyedHasher,
}

impl PairwiseSubGenerator {
    /// A generator for `realm`. `pairwise_salt` is that realm's server-side secret; rotating
    /// it changes every pairwise identifier of the realm.
    ///
    /// # Errors
    /// [`Error::InvalidConfig`] if the salt is shorter than 32 bytes.
    pub fn new(realm: RealmId, pairwise_salt: &SecretBytes) -> Result<Self, Error> {
        Ok(Self {
            realm,
            salt: KeyedHasher::new(pairwise_salt)?,
        })
    }

    /// The pairwise `sub` of `internal_sub` for the client sector `sector_identifier`
    /// (`clients.pairwise_sector`): 43 base64url characters.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] if `sector_identifier` is empty.
    pub fn pairwise_sub(
        &self,
        sector_identifier: &str,
        internal_sub: Uuid,
    ) -> Result<String, Error> {
        if sector_identifier.is_empty() {
            return Err(Error::InvalidInput("sector_identifier"));
        }
        let digest = self.salt.digest(&[
            sector_identifier.as_bytes(),
            self.realm.as_str().as_bytes(),
            internal_sub.as_bytes(),
        ]);
        Ok(URL_SAFE_NO_PAD.encode(digest))
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::hmac;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use sso_crypto::SecretBytes;
    use sso_domain::RealmId;
    use uuid::Uuid;

    use super::PairwiseSubGenerator;
    use crate::Error;

    const SALT: [u8; 32] = [0x5a; 32];

    fn generator(realm: &str, salt: &[u8]) -> PairwiseSubGenerator {
        PairwiseSubGenerator::new(RealmId::new(realm).unwrap(), &SecretBytes::from_slice(salt))
            .unwrap()
    }

    // SEC-21: two third-party apps cannot correlate one user.
    #[test]
    fn two_sectors_get_different_stable_subs_that_hide_the_internal_id() {
        let generator = generator("ecosystem", &SALT);
        let sub = Uuid::new_v4();
        let app_a = generator.pairwise_sub("app-a.example", sub).unwrap();
        let app_b = generator.pairwise_sub("app-b.example", sub).unwrap();

        assert_ne!(app_a, app_b);
        assert_eq!(app_a, generator.pairwise_sub("app-a.example", sub).unwrap());
        assert_eq!(app_a.len(), 43);
        for pairwise in [&app_a, &app_b] {
            assert!(!pairwise.contains(&sub.to_string()));
            assert!(!pairwise.contains(&sub.simple().to_string()));
            let raw = URL_SAFE_NO_PAD.decode(pairwise).unwrap();
            assert!(!raw.windows(16).any(|window| window == sub.as_bytes()));
        }
        assert_ne!(
            app_a,
            generator
                .pairwise_sub("app-a.example", Uuid::new_v4())
                .unwrap()
        );
    }

    #[test]
    fn the_value_depends_on_the_realm_and_on_the_salt() {
        let sub = Uuid::new_v4();
        let base = generator("ecosystem", &SALT)
            .pairwise_sub("s", sub)
            .unwrap();
        let other_realm = generator("admin", &SALT).pairwise_sub("s", sub).unwrap();
        let other_salt = generator("ecosystem", &[0x5b; 32])
            .pairwise_sub("s", sub)
            .unwrap();
        assert_ne!(base, other_realm);
        assert_ne!(base, other_salt);
    }

    #[test]
    fn matches_the_documented_formula() {
        let sub = Uuid::from_u128(0x0190_a5e2_7c1b_7cc3_9d5e_2f6a_8b1c_4d3e);
        let mut input = Vec::new();
        for field in [&b"app-a.example"[..], b"ecosystem", sub.as_bytes()] {
            input.extend_from_slice(&(field.len() as u64).to_be_bytes());
            input.extend_from_slice(field);
        }
        let expected = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &SALT), &input);
        assert_eq!(
            generator("ecosystem", &SALT)
                .pairwise_sub("app-a.example", sub)
                .unwrap(),
            URL_SAFE_NO_PAD.encode(expected.as_ref())
        );
    }

    #[test]
    fn field_boundaries_cannot_be_shifted_between_sector_and_realm() {
        let sub = Uuid::new_v4();
        let a = generator("eco", &SALT)
            .pairwise_sub("app-system", sub)
            .unwrap();
        let b = generator("system-eco", &SALT)
            .pairwise_sub("app", sub)
            .unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn short_salts_and_empty_sectors_are_rejected_and_the_salt_is_never_printed() {
        let realm = || RealmId::new("ecosystem").unwrap();
        assert!(matches!(
            PairwiseSubGenerator::new(realm(), &SecretBytes::new(vec![1; 31])),
            Err(Error::InvalidConfig(_))
        ));
        let generator = generator("ecosystem", b"ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ");
        assert!(matches!(
            generator.pairwise_sub("", Uuid::new_v4()),
            Err(Error::InvalidInput("sector_identifier"))
        ));
        let rendered = format!("{generator:?}");
        assert!(rendered.contains("[REDACTED]"), "{rendered}");
        assert!(
            !rendered.contains("ZZZZ") && !rendered.contains("90, 90"),
            "{rendered}"
        );
    }
}
