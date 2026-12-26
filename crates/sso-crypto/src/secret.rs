//! Owned secret bytes that are wiped on drop and never printed.

use std::fmt;

use zeroize::Zeroizing;

/// Secret bytes (private keys, master keys, data keys).
///
/// The buffer is zeroed when the value is dropped, and `Debug` prints `[REDACTED]`.
/// It is deliberately not `Clone`, `PartialEq`, or `Serialize`.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Takes ownership of `bytes`; the buffer is zeroed on drop.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Copies `bytes` into a buffer that is zeroed on drop.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self::new(bytes.to_vec())
    }

    /// The secret itself. Keep the borrow short and never log it.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(test)]
mod tests {
    use super::SecretBytes;

    #[test]
    fn debug_never_prints_the_bytes() {
        let secret = SecretBytes::from_slice(b"hunter2-hunter2");
        for rendered in [format!("{secret:?}"), format!("{secret:#?}")] {
            assert_eq!(rendered, "[REDACTED]");
        }
        assert_eq!(secret.expose(), b"hunter2-hunter2");
    }
}
