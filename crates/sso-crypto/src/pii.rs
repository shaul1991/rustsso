//! Per-user PII encryption keys and crypto-shredding (`SEC-13`).
//!
//! Each user has one random 256-bit data encryption key (DEK). The DEK encrypts that user's
//! PII (`pii_vault.encrypted_payload` + `nonce`) and is itself stored only wrapped by the
//! master key (`pii_encryption_keys.wrapped_dek`). Both layers are AES-256-GCM with a fresh
//! random 96-bit nonce per encryption.
//!
//! # Binding
//!
//! Every operation takes a [`PiiBinding`] — the realm and `sub` that own the data. Its
//! canonical encoding is authenticated as AEAD associated data on both layers, so a wrapped
//! key or a ciphertext copied onto another subject's or another realm's row does not open.
//! Callers cannot supply associated data of their own.
//!
//! # Shredding
//!
//! [`PiiKeyRecord::shred`] zeroes the wrapped DEK and turns the record into a tombstone;
//! from then on every decryption through it fails with [`CryptoError::KeyShredded`].
//!
//! This crate destroys the copy it holds and nothing else. A historical copy of the
//! `wrapped_dek` column — in a backup, the WAL, or a replica — together with the master key
//! still opens the ciphertext. Deleting or expiring those copies is enforced by the storage
//! and operations layer, not here.

use std::fmt;

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use aws_lc_rs::rand;
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::error::CryptoError;
use crate::secret::SecretBytes;

/// AES-256 key length in bytes.
pub const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
/// `nonce || ciphertext || tag` of a wrapped DEK.
const WRAPPED_DEK_LEN: usize = NONCE_LEN + KEY_LEN + TAG_LEN;

/// Who a piece of PII belongs to: one subject in one realm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PiiBinding {
    realm_id: String,
    sub: Uuid,
}

/// Which encryption layer a piece of associated data is for.
#[derive(Clone, Copy)]
enum Layer {
    DekWrap = 1,
    Payload = 2,
}

impl PiiBinding {
    const DOMAIN: &[u8] = b"rustsso/pii/v1";

    /// Binds to `sub` in `realm_id`.
    ///
    /// # Errors
    /// [`CryptoError::InvalidBinding`] if `realm_id` is empty or only whitespace.
    pub fn new(realm_id: impl Into<String>, sub: Uuid) -> Result<Self, CryptoError> {
        let realm_id = realm_id.into();
        if realm_id.trim().is_empty() {
            return Err(CryptoError::InvalidBinding);
        }
        Ok(Self { realm_id, sub })
    }

    /// The realm.
    #[must_use]
    pub fn realm_id(&self) -> &str {
        &self.realm_id
    }

    /// The subject.
    #[must_use]
    pub const fn sub(&self) -> Uuid {
        self.sub
    }

    /// `domain || layer || len(realm_id) as u64 BE || realm_id || sub (16 bytes)`.
    ///
    /// Every field is fixed-width or length-prefixed, so two different bindings, or the same
    /// binding on different layers, never encode to the same bytes.
    fn aad(&self, layer: Layer) -> Vec<u8> {
        let realm = self.realm_id.as_bytes();
        let realm_len = u64::try_from(realm.len()).unwrap_or(u64::MAX);
        let mut aad = Vec::with_capacity(Self::DOMAIN.len() + 1 + 8 + realm.len() + 16);
        aad.extend_from_slice(Self::DOMAIN);
        aad.push(layer as u8);
        aad.extend_from_slice(&realm_len.to_be_bytes());
        aad.extend_from_slice(realm);
        aad.extend_from_slice(self.sub.as_bytes());
        aad
    }
}

/// Seals `plaintext` under `key`, returning the nonce and `ciphertext || tag`.
fn seal(
    key: &[u8],
    context: &[u8],
    plaintext: &[u8],
) -> Result<([u8; NONCE_LEN], Vec<u8>), CryptoError> {
    let failed = |_| CryptoError::OperationFailed;
    let key = RandomizedNonceKey::new(&AES_256_GCM, key).map_err(failed)?;
    // Sized up front so appending the tag never reallocates and strands a plaintext copy.
    let mut in_out = Vec::with_capacity(plaintext.len() + TAG_LEN);
    in_out.extend_from_slice(plaintext);
    let sealed = key.seal_in_place_append_tag(Aad::from(context), &mut in_out);
    if sealed.is_err() {
        in_out.zeroize();
    }
    let nonce = sealed.map_err(failed)?;
    Ok((*nonce.as_ref(), in_out))
}

/// Opens `ciphertext || tag`; any failure is [`CryptoError::DecryptionFailed`].
fn open(
    key: &[u8],
    context: &[u8],
    nonce: [u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let failed = |_| CryptoError::DecryptionFailed;
    let key = RandomizedNonceKey::new(&AES_256_GCM, key).map_err(failed)?;
    let mut in_out = Zeroizing::new(ciphertext.to_vec());
    let plaintext_len = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(context),
            &mut in_out,
        )
        .map_err(failed)?
        .len();
    in_out.truncate(plaintext_len);
    Ok(in_out)
}

/// The master key-encryption key (KEK). It only ever wraps and unwraps DEKs.
///
/// In production the bytes come from the KMS / secret manager; they are zeroed on drop and
/// hidden from `Debug`.
#[derive(Debug)]
pub struct MasterKek(SecretBytes);

impl MasterKek {
    /// Wraps 32 bytes of key material.
    ///
    /// # Errors
    /// [`CryptoError::InvalidKey`] if `key` is not exactly 32 bytes.
    pub fn from_bytes(key: &[u8]) -> Result<Self, CryptoError> {
        if key.len() != KEY_LEN {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Self(SecretBytes::from_slice(key)))
    }

    /// Generates a random master key, for development and tests.
    ///
    /// # Errors
    /// [`CryptoError::OperationFailed`] if the random generator fails.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self(random_key()?))
    }
}

fn random_key() -> Result<SecretBytes, CryptoError> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    rand::fill(key.as_mut_slice()).map_err(|_| CryptoError::OperationFailed)?;
    Ok(SecretBytes::from_slice(key.as_slice()))
}

/// Encrypted PII as stored in `pii_vault` (`nonce`, `encrypted_payload`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PiiCiphertext {
    /// The 96-bit AES-GCM nonce.
    pub nonce: [u8; NONCE_LEN],
    /// Ciphertext followed by the 16-byte authentication tag.
    pub encrypted_payload: Vec<u8>,
}

/// A DEK wrapped under the master key: `nonce || wrapped key || tag`.
///
/// The buffer is zeroed on drop and hidden from `Debug`.
struct WrappedDek(Zeroizing<Vec<u8>>);

enum DekState {
    Wrapped(WrappedDek),
    /// Tombstone: the key is gone and this state is never left.
    Shredded {
        at: OffsetDateTime,
    },
}

/// One user's DEK record, as stored in `pii_encryption_keys`.
///
/// The record is either wrapped or shredded. The unwrapped DEK exists only inside
/// [`Self::encrypt`] and [`Self::decrypt`] and is zeroed before they return.
///
/// Deliberately not `Clone`: a copy made before [`Self::shred`] would still hold the key.
pub struct PiiKeyRecord(DekState);

impl PiiKeyRecord {
    /// Generates a new random DEK for `binding` and wraps it under `kek`.
    ///
    /// # Errors
    /// [`CryptoError::OperationFailed`] if the random generator or the cipher fails.
    pub fn generate(kek: &MasterKek, binding: &PiiBinding) -> Result<Self, CryptoError> {
        let dek = random_key()?;
        let (nonce, sealed) = seal(kek.0.expose(), &binding.aad(Layer::DekWrap), dek.expose())?;
        let mut wrapped = Zeroizing::new(Vec::with_capacity(WRAPPED_DEK_LEN));
        wrapped.extend_from_slice(&nonce);
        wrapped.extend_from_slice(&sealed);
        Ok(Self(DekState::Wrapped(WrappedDek(wrapped))))
    }

    /// Rebuilds a record from its `wrapped_dek` and `shredded_at` columns.
    ///
    /// A row with `shredded_at` set is a tombstone whatever its `wrapped_dek` column holds:
    /// those bytes are zeroed here and never used.
    #[must_use]
    pub fn from_stored(wrapped_dek: Vec<u8>, shredded_at: Option<OffsetDateTime>) -> Self {
        let wrapped = WrappedDek(Zeroizing::new(wrapped_dek));
        Self(match shredded_at {
            Some(at) => DekState::Shredded { at },
            None => DekState::Wrapped(wrapped),
        })
    }

    /// The bytes for the `wrapped_dek` column. Empty once shredded.
    #[must_use]
    pub fn wrapped_dek(&self) -> &[u8] {
        match &self.0 {
            DekState::Wrapped(wrapped) => &wrapped.0,
            DekState::Shredded { .. } => &[],
        }
    }

    /// When the key was shredded, for the `shredded_at` column.
    #[must_use]
    pub const fn shredded_at(&self) -> Option<OffsetDateTime> {
        match self.0 {
            DekState::Wrapped(_) => None,
            DekState::Shredded { at } => Some(at),
        }
    }

    /// Encrypts `plaintext` for the subject `binding` names.
    ///
    /// # Errors
    /// [`CryptoError::KeyShredded`] after [`Self::shred`];
    /// [`CryptoError::DecryptionFailed`] if the DEK does not unwrap under `kek` for `binding`;
    /// [`CryptoError::OperationFailed`] if the cipher fails.
    pub fn encrypt(
        &self,
        kek: &MasterKek,
        binding: &PiiBinding,
        plaintext: &[u8],
    ) -> Result<PiiCiphertext, CryptoError> {
        let dek = self.unwrap_dek(kek, binding)?;
        let (nonce, encrypted_payload) = seal(&dek, &binding.aad(Layer::Payload), plaintext)?;
        Ok(PiiCiphertext {
            nonce,
            encrypted_payload,
        })
    }

    /// Decrypts PII of the subject `binding` names. The plaintext is zeroed when the
    /// returned value is dropped.
    ///
    /// # Errors
    /// [`CryptoError::KeyShredded`] after [`Self::shred`], always;
    /// [`CryptoError::DecryptionFailed`] if the key, the binding, or the ciphertext is wrong.
    pub fn decrypt(
        &self,
        kek: &MasterKek,
        binding: &PiiBinding,
        ciphertext: &PiiCiphertext,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let dek = self.unwrap_dek(kek, binding)?;
        let aad = binding.aad(Layer::Payload);
        open(&dek, &aad, ciphertext.nonce, &ciphertext.encrypted_payload)
    }

    /// Zeroes the wrapped DEK and turns this record into a shredded tombstone. Every later
    /// [`Self::encrypt`] and [`Self::decrypt`] fails with [`CryptoError::KeyShredded`].
    ///
    /// Persist the record afterwards so the stored `wrapped_dek` is overwritten too; older
    /// copies of that column are the storage layer's to destroy (see the module docs).
    /// Shredding again keeps the first `shredded_at`.
    pub fn shred(&mut self, now: OffsetDateTime) {
        if let DekState::Wrapped(wrapped) = &mut self.0 {
            wrapped.0.zeroize();
            self.0 = DekState::Shredded { at: now };
        }
    }

    fn unwrap_dek(
        &self,
        kek: &MasterKek,
        binding: &PiiBinding,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let DekState::Wrapped(wrapped) = &self.0 else {
            return Err(CryptoError::KeyShredded);
        };
        let (nonce, sealed) = wrapped
            .0
            .split_first_chunk::<NONCE_LEN>()
            .filter(|_| wrapped.0.len() == WRAPPED_DEK_LEN)
            .ok_or(CryptoError::DecryptionFailed)?;
        open(kek.0.expose(), &binding.aad(Layer::DekWrap), *nonce, sealed)
    }
}

impl fmt::Debug for PiiKeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            DekState::Wrapped(_) => f.write_str("PiiKeyRecord::Wrapped([REDACTED])"),
            DekState::Shredded { at } => write!(f, "PiiKeyRecord::Shredded {{ at: {at} }}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PII: &[u8] =
        br#"{"name":"Hong Gildong","email":"gildong@example.test","phone":"+82-10-0000-0000"}"#;
    const SUB: Uuid = Uuid::from_u128(0x0190_a5e2_7c1b_7cc3_9d5e_2f6a_8b1c_4d3e);
    const OTHER_SUB: Uuid = Uuid::from_u128(0x0190_a5e2_7c1b_7cc3_9d5e_2f6a_8b1c_4d3f);

    fn binding() -> PiiBinding {
        PiiBinding::new("main", SUB).unwrap()
    }

    fn at() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    const FAILED: CryptoError = CryptoError::DecryptionFailed;
    const SHREDDED: CryptoError = CryptoError::KeyShredded;

    #[test]
    fn encrypts_and_decrypts_through_the_wrapped_dek() {
        let kek = MasterKek::generate().unwrap();
        let record = PiiKeyRecord::generate(&kek, &binding()).unwrap();
        assert_eq!(record.wrapped_dek().len(), 12 + 32 + 16);
        assert_eq!(record.shredded_at(), None);

        let ciphertext = record.encrypt(&kek, &binding(), PII).unwrap();
        assert_eq!(ciphertext.encrypted_payload.len(), PII.len() + 16);
        assert!(!contains(
            &ciphertext.encrypted_payload,
            b"gildong@example.test"
        ));
        assert_eq!(
            record
                .decrypt(&kek, &binding(), &ciphertext)
                .unwrap()
                .as_slice(),
            PII
        );

        // The record survives a trip through its two database columns.
        let reloaded =
            PiiKeyRecord::from_stored(record.wrapped_dek().to_vec(), record.shredded_at());
        assert_eq!(reloaded.wrapped_dek(), record.wrapped_dek());
        assert_eq!(
            reloaded
                .decrypt(&kek, &binding(), &ciphertext)
                .unwrap()
                .as_slice(),
            PII
        );

        let empty = record.encrypt(&kek, &binding(), b"").unwrap();
        assert_eq!(
            record.decrypt(&kek, &binding(), &empty).unwrap().as_slice(),
            b""
        );
    }

    #[test]
    fn every_encryption_uses_a_fresh_nonce_and_every_user_a_fresh_dek() {
        let kek = MasterKek::generate().unwrap();
        let record = PiiKeyRecord::generate(&kek, &binding()).unwrap();

        let first = record.encrypt(&kek, &binding(), PII).unwrap();
        let second = record.encrypt(&kek, &binding(), PII).unwrap();
        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.encrypted_payload, second.encrypted_payload);

        let other = PiiKeyRecord::generate(&kek, &binding()).unwrap();
        assert_ne!(other.wrapped_dek(), record.wrapped_dek());
        assert_eq!(other.decrypt(&kek, &binding(), &first).unwrap_err(), FAILED);
    }

    #[test]
    fn a_binding_needs_a_realm() {
        for blank in ["", " ", "\t\n", "\u{3000}"] {
            assert_eq!(
                PiiBinding::new(blank, SUB).unwrap_err(),
                CryptoError::InvalidBinding,
                "{blank:?}"
            );
        }
        let binding = binding();
        assert_eq!((binding.realm_id(), binding.sub()), ("main", SUB));
    }

    #[test]
    fn the_associated_data_is_canonical_and_unambiguous() {
        let mut expected = b"rustsso/pii/v1".to_vec();
        expected.push(1);
        expected.extend_from_slice(&4u64.to_be_bytes());
        expected.extend_from_slice(b"main");
        expected.extend_from_slice(SUB.as_bytes());
        assert_eq!(binding().aad(Layer::DekWrap), expected);

        // Bindings that a naive concatenation could confuse, on both layers: all distinct.
        let bindings = [
            PiiBinding::new("main", SUB).unwrap(),
            PiiBinding::new("main", OTHER_SUB).unwrap(),
            PiiBinding::new("mai", SUB).unwrap(),
            PiiBinding::new("main ", SUB).unwrap(),
            PiiBinding::new("Main", SUB).unwrap(),
            PiiBinding::new("main\0", SUB).unwrap(),
            PiiBinding::new(
                format!("main{}", String::from_utf8_lossy(&SUB.as_bytes()[..1])),
                SUB,
            )
            .unwrap(),
        ];
        let mut encodings: Vec<Vec<u8>> = bindings
            .iter()
            .flat_map(|binding| [binding.aad(Layer::DekWrap), binding.aad(Layer::Payload)])
            .collect();
        let total = encodings.len();
        encodings.sort();
        encodings.dedup();
        assert_eq!((total, encodings.len()), (14, 14));
    }

    /// A row moved to another subject or another realm does not open, at either layer.
    #[test]
    fn ciphertext_and_keys_cannot_be_swapped_across_subjects_or_realms() {
        let kek = MasterKek::generate().unwrap();
        let record = PiiKeyRecord::generate(&kek, &binding()).unwrap();
        let ciphertext = record.encrypt(&kek, &binding(), PII).unwrap();

        let other_subject = PiiBinding::new("main", OTHER_SUB).unwrap();
        let other_realm = PiiBinding::new("tenant-b", SUB).unwrap();
        for stranger in [&other_subject, &other_realm] {
            // The victim's wrapped DEK presented under another identity.
            assert_eq!(
                record.decrypt(&kek, stranger, &ciphertext).unwrap_err(),
                FAILED
            );
            assert_eq!(record.encrypt(&kek, stranger, PII).unwrap_err(), FAILED);

            // The victim's ciphertext row copied under the stranger's own, valid key.
            let own = PiiKeyRecord::generate(&kek, stranger).unwrap();
            assert_eq!(
                own.decrypt(&kek, stranger, &ciphertext).unwrap_err(),
                FAILED
            );
        }

        // Even with the right DEK in hand, the payload is bound to its owner and its layer.
        let dek = record.unwrap_dek(&kek, &binding()).unwrap();
        let open_as =
            |aad: Vec<u8>| open(&dek, &aad, ciphertext.nonce, &ciphertext.encrypted_payload);
        assert_eq!(
            open_as(binding().aad(Layer::Payload)).unwrap().as_slice(),
            PII
        );
        for wrong in [
            other_subject.aad(Layer::Payload),
            other_realm.aad(Layer::Payload),
            binding().aad(Layer::DekWrap),
            Vec::new(),
        ] {
            assert_eq!(open_as(wrong).unwrap_err(), FAILED);
        }
    }

    #[test]
    fn rejects_the_wrong_kek_and_modified_data() {
        let kek = MasterKek::generate().unwrap();
        let record = PiiKeyRecord::generate(&kek, &binding()).unwrap();
        let ciphertext = record.encrypt(&kek, &binding(), PII).unwrap();

        let other_kek = MasterKek::generate().unwrap();
        assert_eq!(
            record
                .decrypt(&other_kek, &binding(), &ciphertext)
                .unwrap_err(),
            FAILED
        );
        assert_eq!(
            record.encrypt(&other_kek, &binding(), PII).unwrap_err(),
            FAILED
        );

        let mut flipped = ciphertext.clone();
        flipped.encrypted_payload[0] ^= 0x01;
        assert_eq!(
            record.decrypt(&kek, &binding(), &flipped).unwrap_err(),
            FAILED
        );

        let mut wrong_nonce = ciphertext.clone();
        wrong_nonce.nonce[0] ^= 0x01;
        assert_eq!(
            record.decrypt(&kek, &binding(), &wrong_nonce).unwrap_err(),
            FAILED
        );

        let mut truncated = ciphertext.clone();
        truncated.encrypted_payload.truncate(8);
        assert_eq!(
            record.decrypt(&kek, &binding(), &truncated).unwrap_err(),
            FAILED
        );

        let mut wrapped = record.wrapped_dek().to_vec();
        wrapped[20] ^= 0x01;
        let tampered = PiiKeyRecord::from_stored(wrapped, None);
        assert_eq!(
            tampered.decrypt(&kek, &binding(), &ciphertext).unwrap_err(),
            FAILED
        );

        for malformed in [Vec::new(), vec![0u8; 59], vec![0u8; 61]] {
            let record = PiiKeyRecord::from_stored(malformed, None);
            assert_eq!(
                record.decrypt(&kek, &binding(), &ciphertext).unwrap_err(),
                FAILED
            );
        }
    }

    #[test]
    fn master_key_must_be_256_bits() {
        for length in [0, 16, 31, 33, 64] {
            assert_eq!(
                MasterKek::from_bytes(&vec![7u8; length]).unwrap_err(),
                CryptoError::InvalidKey
            );
        }
        let kek = MasterKek::from_bytes(&[7u8; 32]).unwrap();
        let record = PiiKeyRecord::generate(&kek, &binding()).unwrap();
        let ciphertext = record.encrypt(&kek, &binding(), PII).unwrap();

        // The same key bytes loaded again (a restart) still open everything.
        let reloaded_kek = MasterKek::from_bytes(&[7u8; 32]).unwrap();
        assert_eq!(
            record
                .decrypt(&reloaded_kek, &binding(), &ciphertext)
                .unwrap()
                .as_slice(),
            PII
        );
    }

    /// SEC-13: once the DEK is shredded the same ciphertext never decrypts again, with the
    /// master key still present and every byte this crate kept in the attacker's hands.
    #[test]
    fn shredding_makes_the_same_ciphertext_permanently_undecryptable() {
        let kek = MasterKek::generate().unwrap();
        let mut record = PiiKeyRecord::generate(&kek, &binding()).unwrap();
        let ciphertext = record.encrypt(&kek, &binding(), PII).unwrap();
        assert_eq!(
            record
                .decrypt(&kek, &binding(), &ciphertext)
                .unwrap()
                .as_slice(),
            PII
        );

        record.shred(at());

        assert_eq!(record.shredded_at(), Some(at()));
        assert_eq!(record.wrapped_dek(), b"");
        // Deterministic: the same answer every time, for every operation and every input.
        for _ in 0..3 {
            assert_eq!(
                record.decrypt(&kek, &binding(), &ciphertext).unwrap_err(),
                SHREDDED
            );
            assert_eq!(record.encrypt(&kek, &binding(), PII).unwrap_err(), SHREDDED);
        }
        let garbage = PiiCiphertext {
            nonce: [0; NONCE_LEN],
            encrypted_payload: Vec::new(),
        };
        assert_eq!(
            record.decrypt(&kek, &binding(), &garbage).unwrap_err(),
            SHREDDED
        );
        let stranger = PiiBinding::new("tenant-b", OTHER_SUB).unwrap();
        assert_eq!(
            record.decrypt(&kek, &stranger, &ciphertext).unwrap_err(),
            SHREDDED
        );
        let other_kek = MasterKek::generate().unwrap();
        assert_eq!(
            record
                .decrypt(&other_kek, &binding(), &ciphertext)
                .unwrap_err(),
            SHREDDED
        );

        // Still a tombstone after a round trip through storage.
        let reloaded =
            PiiKeyRecord::from_stored(record.wrapped_dek().to_vec(), record.shredded_at());
        assert_eq!(
            reloaded.decrypt(&kek, &binding(), &ciphertext).unwrap_err(),
            SHREDDED
        );

        // What this crate still holds — the master key and the ciphertext — is not enough.
        // The master key is not the data key:
        let aad = binding().aad(Layer::Payload);
        assert_eq!(
            open(
                kek.0.expose(),
                &aad,
                ciphertext.nonce,
                &ciphertext.encrypted_payload
            )
            .unwrap_err(),
            FAILED
        );
        // The stored row with its shredded flag cleared has no key bytes left to unwrap:
        let unflagged = PiiKeyRecord::from_stored(record.wrapped_dek().to_vec(), None);
        assert_eq!(
            unflagged
                .decrypt(&kek, &binding(), &ciphertext)
                .unwrap_err(),
            FAILED
        );
        // A newly issued key for the same subject is a different key:
        let reissued = PiiKeyRecord::generate(&kek, &binding()).unwrap();
        assert_eq!(
            reissued.decrypt(&kek, &binding(), &ciphertext).unwrap_err(),
            FAILED
        );
    }

    #[test]
    fn a_row_marked_shredded_is_a_tombstone_even_if_its_key_bytes_were_left_behind() {
        let kek = MasterKek::generate().unwrap();
        let record = PiiKeyRecord::generate(&kek, &binding()).unwrap();
        let ciphertext = record.encrypt(&kek, &binding(), PII).unwrap();

        let stale = PiiKeyRecord::from_stored(record.wrapped_dek().to_vec(), Some(at()));
        assert_eq!(stale.wrapped_dek(), b"");
        assert_eq!(stale.shredded_at(), Some(at()));
        assert_eq!(
            stale.decrypt(&kek, &binding(), &ciphertext).unwrap_err(),
            SHREDDED
        );
    }

    #[test]
    fn a_tombstone_is_never_left() {
        let kek = MasterKek::generate().unwrap();
        let mut record = PiiKeyRecord::generate(&kek, &binding()).unwrap();
        record.shred(at());
        record.shred(at() + time::Duration::days(1));
        assert_eq!(record.shredded_at(), Some(at()));
        assert_eq!(record.wrapped_dek(), b"");
    }

    #[test]
    fn debug_output_shows_no_key_material() {
        let kek = MasterKek::from_bytes(&[0xA5u8; 32]).unwrap();
        let rendered = format!("{kek:?}");
        assert_eq!(rendered, "MasterKek([REDACTED])");

        let mut record = PiiKeyRecord::generate(&kek, &binding()).unwrap();
        assert_eq!(format!("{record:?}"), "PiiKeyRecord::Wrapped([REDACTED])");
        record.shred(at());
        assert!(format!("{record:?}").starts_with("PiiKeyRecord::Shredded { at: 2027-"));
    }
}
