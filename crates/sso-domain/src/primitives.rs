//! Validated value types shared by the whole model.

use std::fmt;

use thiserror::Error;
use uuid::Uuid;

/// A value failed validation. The offending input is never echoed back.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValueError {
    #[error("{kind} is empty")]
    Empty { kind: &'static str },
    #[error("{kind} is longer than {max} bytes")]
    TooLong { kind: &'static str, max: usize },
    #[error("{kind} is malformed")]
    Malformed { kind: &'static str },
}

fn validate(
    kind: &'static str,
    value: &str,
    max: usize,
    valid: fn(&str) -> bool,
) -> Result<(), ValueError> {
    if value.is_empty() {
        Err(ValueError::Empty { kind })
    } else if value.len() > max {
        Err(ValueError::TooLong { kind, max })
    } else if valid(value) {
        Ok(())
    } else {
        Err(ValueError::Malformed { kind })
    }
}

macro_rules! string_value {
    ($(#[$meta:meta])* $name:ident, max = $max:expr, valid = $valid:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Validates and wraps `value`.
            ///
            /// # Errors
            /// Returns [`ValueError`] when `value` is empty, too long or malformed.
            pub fn new(value: impl Into<String>) -> Result<Self, ValueError> {
                let value = value.into();
                validate(stringify!($name), &value, $max, $valid)?;
                Ok(Self(value))
            }

            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl std::str::FromStr for $name {
            type Err = ValueError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }
    };
}

fn is_slug(v: &str) -> bool {
    !v.is_empty()
        && v.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

fn is_upper_alpha(v: &str) -> bool {
    v.bytes().all(|b| b.is_ascii_uppercase())
}

fn is_audience(v: &str) -> bool {
    v.bytes()
        .all(|b| matches!(b, 0x21..=0x7e) && !matches!(b, b'*' | b'"' | b'\\'))
}

/// RFC 6749 §3.3 `scope-token`.
fn is_scope(v: &str) -> bool {
    v.bytes()
        .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
}

fn is_permission(v: &str) -> bool {
    let mut segments = v.split(':').peekable();
    while let Some(segment) = segments.next() {
        let ok = if segment == "*" {
            segments.peek().is_none()
        } else {
            is_slug(segment)
        };
        if !ok {
            return false;
        }
    }
    true
}

string_value!(
    /// Realm identifier such as `admin` or `ecosystem`.
    RealmId, max = 64, valid = is_slug
);
string_value!(
    /// OAuth client / app identifier.
    ClientId, max = 64, valid = is_slug
);
string_value!(
    /// Token audience (`aud`). Wildcards are not representable.
    Audience, max = 255, valid = is_audience
);
string_value!(
    /// A single OAuth scope token. Scopes are compared as exact strings, never as patterns.
    Scope, max = 255, valid = is_scope
);
string_value!(
    /// Data-residency region (cell) a subject belongs to, e.g. `KR`, `EU`.
    ///
    /// Deliberately a different type from [`CountryCode`]: where an account lives and where a
    /// request comes from must never be interchangeable.
    RegionCode, max = 8, valid = |v| v.len() >= 2 && is_upper_alpha(v)
);
string_value!(
    /// ISO 3166-1 alpha-2 country code.
    CountryCode, max = 2, valid = |v| v.len() == 2 && is_upper_alpha(v)
);
string_value!(
    /// Colon-separated permission or action, e.g. `commerce:orders:read`.
    ///
    /// A trailing `*` segment is a wildcard for one or more further segments.
    Permission, max = 128, valid = is_permission
);

impl Permission {
    /// `true` when every action matched by `other` is also matched by `self`.
    #[must_use]
    pub fn covers(&self, other: &Permission) -> bool {
        let (mut mine, mut theirs) = (self.0.split(':'), other.0.split(':'));
        loop {
            match (mine.next(), theirs.next()) {
                (Some("*"), Some(_)) | (None, None) => return true,
                (Some(a), Some(b)) if a == b => {}
                _ => return false,
            }
        }
    }

    /// First segment, i.e. the namespace the permission lives in.
    #[must_use]
    pub fn namespace(&self) -> &str {
        self.0.split(':').next().unwrap_or_default()
    }

    pub(crate) fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split(':')
    }
}

/// Tenant identifier; a distinct type so it cannot be confused with a subject id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TenantId(pub Uuid);

/// Lower-case hex SHA-256 digest. Hashing itself happens outside this crate.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha256Hex(String);

impl Sha256Hex {
    /// # Errors
    /// Returns [`ValueError::Malformed`] unless `value` is exactly 64 hex digits.
    pub fn new(value: &str) -> Result<Self, ValueError> {
        if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(Self(value.to_ascii_lowercase()))
        } else {
            Err(ValueError::Malformed { kind: "Sha256Hex" })
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn perm(s: &str) -> Permission {
        Permission::new(s).unwrap()
    }

    #[test]
    fn rejects_malformed_values() {
        assert_eq!(RealmId::new(""), Err(ValueError::Empty { kind: "RealmId" }));
        assert!(RealmId::new("Admin").is_err());
        assert!(RealmId::new("a".repeat(65)).is_err());
        assert!(Audience::new("api:*").is_err());
        assert!(Audience::new("api app").is_err());
        assert!(Scope::new("a b").is_err());
        assert!(CountryCode::new("kr").is_err());
        assert!(CountryCode::new("KOR").is_err());
        assert!(RegionCode::new("K").is_err());
        assert!(Sha256Hex::new("abc").is_err());
    }

    #[test]
    fn permission_wildcard_only_as_last_segment() {
        assert!(Permission::new("commerce:*").is_ok());
        assert!(Permission::new("*").is_ok());
        assert!(Permission::new("*:read").is_err());
        assert!(Permission::new("commerce::read").is_err());
        assert!(Permission::new("commerce:").is_err());
        assert!(Permission::new("Commerce:read").is_err());
    }

    #[test]
    fn permission_covers() {
        assert!(perm("commerce:*").covers(&perm("commerce:orders:read")));
        assert!(perm("commerce:*").covers(&perm("commerce:*")));
        assert!(perm("*").covers(&perm("admin:*")));
        assert!(perm("a:b").covers(&perm("a:b")));
        assert!(!perm("commerce:orders:read").covers(&perm("commerce:*")));
        assert!(!perm("commerce:*").covers(&perm("commerce")));
        assert!(!perm("commerce:*").covers(&perm("settlement:read")));
        assert!(!perm("a:b").covers(&perm("a:b:c")));
    }

    #[test]
    fn sha256_hex_is_normalised_to_lower_case() {
        let upper = Sha256Hex::new(&"AB".repeat(32)).unwrap();
        assert_eq!(upper, Sha256Hex::new(&"ab".repeat(32)).unwrap());
    }
}
