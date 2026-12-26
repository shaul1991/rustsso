//! Keyed hashing of identifiers, and the per-realm locks of the in-process stores.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use aws_lc_rs::hmac;
use sso_crypto::SecretBytes;

use crate::Error;

/// Shortest key [`KeyedHasher`] accepts, in bytes.
pub const MIN_KEY_LEN: usize = 32;

/// HMAC-SHA256 under a server-side secret, over length-prefixed fields.
///
/// Used wherever an identifier must be stable and comparable but not recoverable: pairwise
/// subject identifiers, e-mail lookup hashes, and the phone-number and IP keys of the SMS rate
/// limiter. The key is zeroed on drop and `Debug` prints `[REDACTED]`.
pub struct KeyedHasher {
    key: SecretBytes,
}

impl KeyedHasher {
    /// Copies `key` into a buffer that is zeroed on drop.
    ///
    /// # Errors
    /// [`Error::InvalidConfig`] if `key` is shorter than [`MIN_KEY_LEN`] bytes.
    pub fn new(key: &SecretBytes) -> Result<Self, Error> {
        if key.expose().len() < MIN_KEY_LEN {
            return Err(Error::InvalidConfig(
                "a hashing key must be at least 32 bytes",
            ));
        }
        Ok(Self {
            key: SecretBytes::from_slice(key.expose()),
        })
    }

    /// `HMAC-SHA256(key, len(f1) || f1 || len(f2) || f2 || ...)`, each length a big-endian
    /// `u64`, so that no two field lists produce the same input.
    pub(crate) fn digest(&self, fields: &[&[u8]]) -> [u8; 32] {
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.key.expose());
        let mut context = hmac::Context::with_key(&key);
        for field in fields {
            context.update(&(field.len() as u64).to_be_bytes());
            context.update(field);
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(context.sign().as_ref());
        out
    }
}

impl fmt::Debug for KeyedHasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyedHasher([REDACTED])")
    }
}

/// The clock of the in-process stores. Monotonic, so a wall-clock change never reopens a
/// replay window or resets a rate limit.
pub trait MonotonicClock: Send + Sync + 'static {
    /// The current instant.
    fn now(&self) -> Instant;
}

/// [`Instant::now`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl MonotonicClock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Most realms one in-process store keeps state for.
const MAX_REALMS: usize = 1024;

/// One independently locked `T` per realm: work in one realm never waits for, and never
/// evicts, the state of another.
pub(crate) struct RealmShards<T> {
    shards: RwLock<HashMap<String, Arc<Mutex<T>>>>,
}

impl<T> RealmShards<T> {
    pub(crate) fn new() -> Self {
        Self {
            shards: RwLock::new(HashMap::new()),
        }
    }

    /// Runs `work` on the realm's state under its lock, creating the state with `init` on
    /// first use. `None` if the store cannot take another realm or a lock was poisoned by a
    /// panic; callers treat that as saturation and refuse.
    pub(crate) fn with<R>(
        &self,
        realm: &str,
        init: impl FnOnce() -> T,
        work: impl FnOnce(&mut T) -> R,
    ) -> Option<R> {
        let existing = self.shards.read().ok()?.get(realm).cloned();
        let shard = if let Some(shard) = existing {
            shard
        } else {
            let mut shards = self.shards.write().ok()?;
            if !shards.contains_key(realm) && shards.len() >= MAX_REALMS {
                return None;
            }
            Arc::clone(
                shards
                    .entry(realm.to_owned())
                    .or_insert_with(|| Arc::new(Mutex::new(init()))),
            )
        };
        let mut state = shard.lock().ok()?;
        Some(work(&mut state))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use sso_crypto::SecretBytes;

    use super::{KeyedHasher, MAX_REALMS, MonotonicClock, RealmShards};
    use crate::Error;

    /// A clock the test moves by hand.
    pub(crate) struct ManualClock {
        start: Instant,
        offset: Mutex<Duration>,
    }

    impl ManualClock {
        pub(crate) fn new() -> Self {
            Self {
                start: Instant::now(),
                offset: Mutex::new(Duration::ZERO),
            }
        }

        pub(crate) fn advance(&self, by: Duration) {
            *self.offset.lock().unwrap() += by;
        }
    }

    impl MonotonicClock for std::sync::Arc<ManualClock> {
        fn now(&self) -> Instant {
            self.start + *self.offset.lock().unwrap()
        }
    }

    pub(crate) fn hasher(seed: u8) -> KeyedHasher {
        KeyedHasher::new(&SecretBytes::new(vec![seed; 32])).unwrap()
    }

    #[test]
    fn short_keys_are_rejected() {
        for len in [0, 16, 31] {
            let key = SecretBytes::new(vec![7; len]);
            assert!(matches!(
                KeyedHasher::new(&key),
                Err(Error::InvalidConfig(_))
            ));
        }
        assert!(KeyedHasher::new(&SecretBytes::new(vec![7; 32])).is_ok());
    }

    #[test]
    fn fields_are_length_prefixed() {
        let h = hasher(1);
        assert_eq!(h.digest(&[b"ab", b"c"]), h.digest(&[b"ab", b"c"]));
        assert_ne!(h.digest(&[b"ab", b"c"]), h.digest(&[b"a", b"bc"]));
        assert_ne!(h.digest(&[b"abc"]), h.digest(&[b"abc", b""]));
        assert_ne!(h.digest(&[b"abc"]), hasher(2).digest(&[b"abc"]));
    }

    #[test]
    fn debug_never_prints_the_key() {
        let rendered = format!("{:?}", hasher(0x41));
        assert_eq!(rendered, "KeyedHasher([REDACTED])");
    }

    #[test]
    fn realms_have_separate_state_and_the_realm_count_is_bounded() {
        let shards = RealmShards::<u32>::new();
        assert_eq!(
            shards.with(
                "a",
                || 0,
                |n| {
                    *n += 1;
                    *n
                }
            ),
            Some(1)
        );
        assert_eq!(
            shards.with(
                "a",
                || 0,
                |n| {
                    *n += 1;
                    *n
                }
            ),
            Some(2)
        );
        assert_eq!(
            shards.with(
                "b",
                || 0,
                |n| {
                    *n += 1;
                    *n
                }
            ),
            Some(1)
        );
        for i in 0..MAX_REALMS {
            shards.with(&format!("r{i}"), || 0, |_| ());
        }
        assert_eq!(shards.with("one-too-many", || 0, |_| ()), None);
        assert_eq!(shards.with("a", || 0, |n| *n), Some(2));
    }
}
