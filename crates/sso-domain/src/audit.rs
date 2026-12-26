//! Audit events and secret masking (`REQ-07`, `REQ-12`).
//!
//! Masking is a net, not a classifier: it recognises secrets by their container (a sensitive key
//! name, an `Authorization`/`Cookie` header, a `Bearer` prefix, a JWT or PEM shape). An opaque token
//! pasted into free text with none of those markers is not detectable, so callers must still put
//! credentials only under descriptive keys, or better, not log them at all.

use std::collections::BTreeMap;
use std::ops::Deref;

use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{AuthMethod, CountryCode, RealmId, TenantId};

/// Replacement text for anything masked.
pub const REDACTED: &str = "[REDACTED]";

const SENSITIVE_KEY_PARTS: [&str; 16] = [
    "bearer",
    "jwt",
    "token",
    "cookie",
    "password",
    "passwd",
    "secret",
    "authorization",
    "apikey",
    "credential",
    "privatekey",
    "codeverifier",
    "recoverycode",
    "authcode",
    "assertion",
    "sessionid",
];

/// `true` when a field or header name denotes credential material.
///
/// Case, `-`, `_` and other punctuation are ignored, so `Set-Cookie`, `refresh_token` and
/// `user.passwordHash` all match. A bare `code` (the OAuth authorization code) matches too.
#[must_use]
pub fn is_sensitive_key(key: &str) -> bool {
    let normalised: String = key
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    normalised == "code"
        || SENSITIVE_KEY_PARTS
            .iter()
            .any(|part| normalised.contains(part))
}

/// Replaces credential material in free text with [`REDACTED`].
///
/// After `<sensitive key>:` or `<sensitive key>=`, and from a PEM `-----BEGIN` marker, everything
/// up to the end of the input is dropped; the word following `Bearer` is dropped; any JWT-shaped
/// word (`eyJ…` with two or more dots) is dropped. The function is idempotent.
///
/// Line breaks are ordinary whitespace here. A value may continue on the next line (a folded
/// header, a PEM body, a quoted multi-line string) and nothing marks where it ends, so a newline
/// never ends a redaction and never separates a key from its value.
#[must_use]
pub fn mask_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    mask_into(input, &mut out);
    out
}

/// `true` when [`mask_secrets`] would change `input`.
#[must_use]
pub fn contains_secret(input: &str) -> bool {
    mask_secrets(input) != input
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

fn skip_while(bytes: &[u8], from: usize, pred: fn(u8) -> bool) -> usize {
    from + bytes[from..].iter().take_while(|b| pred(**b)).count()
}

/// Index of the `:` or `=` that follows a key ending at `end`, allowing `key": ` and `key = `,
/// with the separator possibly on a later line.
fn separator_after(bytes: &[u8], end: usize) -> Option<usize> {
    let after_quote = end + usize::from(matches!(bytes.get(end), Some(b'"' | b'\'')));
    let at = skip_while(bytes, after_quote, |b| b.is_ascii_whitespace());
    matches!(bytes.get(at), Some(b':' | b'=')).then_some(at)
}

// Slices are only ever cut next to ASCII bytes, which are always UTF-8 boundaries.
fn mask_into(line: &str, out: &mut String) {
    let bytes = line.as_bytes();
    let mut copied = 0;
    let mut i = 0;
    while i < bytes.len() {
        if !is_word_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        i = skip_while(bytes, i, is_word_byte);
        let word = &line[start..i];

        if word.starts_with("eyJ") && word.matches('.').count() >= 2 {
            out.push_str(&line[copied..start]);
            out.push_str(REDACTED);
            copied = i;
        } else if word.starts_with("-----BEGIN") {
            out.push_str(&line[copied..start]);
            out.push_str(REDACTED);
            return;
        } else if is_sensitive_key(word)
            && let Some(separator) = separator_after(bytes, i)
        {
            out.push_str(&line[copied..=separator]);
            out.push_str(REDACTED);
            return;
        } else if word.eq_ignore_ascii_case("bearer") {
            let token = skip_while(bytes, i, |b| b.is_ascii_whitespace());
            let end = skip_while(bytes, token, |b| !b.is_ascii_whitespace());
            if token > i && end > token {
                out.push_str(&line[copied..token]);
                out.push_str(REDACTED);
                copied = end;
                i = end;
            }
        }
    }
    out.push_str(&line[copied..]);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditOutcome {
    Allow,
    Deny,
    Error,
}

/// Raw audit fields; turn into an [`AuditEvent`] with [`AuditEvent::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub occurred_at: OffsetDateTime,
    pub realm_id: RealmId,
    pub tenant_id: Option<TenantId>,
    pub subject_sub: Option<Uuid>,
    /// Current actor when the call was made on someone's behalf.
    pub actor_sub: Option<Uuid>,
    pub auth_method: AuthMethod,
    pub event_type: String,
    pub outcome: AuditOutcome,
    /// Request origin; recorded next to, never instead of, the subject's home region.
    pub ip_country: Option<CountryCode>,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuditError {
    #[error("event type is empty")]
    EmptyEventType,
    #[error("event type looks like it carries credential material")]
    SecretInEventType,
    #[error("a metadata key looks like it carries credential material")]
    SecretInMetadataKey,
}

/// An audit record that is safe to persist. Read fields through `Deref`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent(AuditRecord);

impl AuditEvent {
    /// Sanitises `record`: values under sensitive keys become [`REDACTED`] and every other value
    /// goes through [`mask_secrets`].
    ///
    /// # Errors
    /// Returns [`AuditError`] when the event type or a metadata key itself carries a secret;
    /// those are identifiers, so masking them would silently corrupt the record.
    pub fn new(mut record: AuditRecord) -> Result<Self, AuditError> {
        if record.event_type.is_empty() {
            return Err(AuditError::EmptyEventType);
        }
        if contains_secret(&record.event_type) {
            return Err(AuditError::SecretInEventType);
        }
        for (key, value) in &mut record.metadata {
            if contains_secret(key) {
                return Err(AuditError::SecretInMetadataKey);
            }
            *value = if is_sensitive_key(key) {
                REDACTED.to_owned()
            } else {
                mask_secrets(value)
            };
        }
        Ok(Self(record))
    }
}

impl Deref for AuditEvent {
    type Target = AuditRecord;

    fn deref(&self) -> &AuditRecord {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JWT: &str = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl";

    fn record(metadata: &[(&str, &str)]) -> AuditRecord {
        AuditRecord {
            occurred_at: OffsetDateTime::UNIX_EPOCH,
            realm_id: RealmId::new("ecosystem").unwrap(),
            tenant_id: None,
            subject_sub: Some(Uuid::from_u128(1)),
            actor_sub: None,
            auth_method: AuthMethod::LegacyApiKey,
            event_type: "token.exchange".into(),
            outcome: AuditOutcome::Deny,
            ip_country: None,
            metadata: metadata
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        }
    }

    #[test]
    fn sensitive_key_names() {
        for key in [
            "password",
            "Set-Cookie",
            "refresh_token",
            "Authorization",
            "X-Legacy-Api-Key",
            "client_secret",
            "code",
            "code_verifier",
            "user.passwordHash",
            "bearer",
            "Bearer",
            "BEARER",
            "upstream_bearer",
            "id_jwt",
        ] {
            assert!(is_sensitive_key(key), "{key}");
        }
        for key in [
            "country_code",
            "status_code",
            "client_id",
            "reason",
            "ip_country",
        ] {
            assert!(!is_sensitive_key(key), "{key}");
        }
    }

    #[test]
    fn masks_known_secret_shapes() {
        let cases = [
            ("Authorization: Bearer abc.def", "Authorization:[REDACTED]"),
            ("Cookie: sid=abc; theme=dark", "Cookie:[REDACTED]"),
            (
                "login failed password=hunter2 for user",
                "login failed password=[REDACTED]",
            ),
            (
                r#"{"refresh_token":"r3fr3sh","n":1}"#,
                r#"{"refresh_token":[REDACTED]"#,
            ),
            (
                "got Bearer abc123 from client",
                "got Bearer [REDACTED] from client",
            ),
            (
                "https://rp.example/cb?code=SplxlOBe&state=xyz",
                "https://rp.example/cb?code=[REDACTED]",
            ),
            ("X-Legacy-Api-Key = k-123", "X-Legacy-Api-Key =[REDACTED]"),
        ];
        for (input, expected) in cases {
            assert_eq!(mask_secrets(input), expected, "{input}");
        }
        assert_eq!(
            mask_secrets(&format!("jwt {JWT} seen")),
            "jwt [REDACTED] seen"
        );
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        for text in [
            "login denied: unknown client",
            "country_code=KR status_code=403",
            "사용자 요청 거부: 지역 정책",
            "bearer",
            "",
        ] {
            assert_eq!(mask_secrets(text), text);
            assert!(!contains_secret(text));
        }
    }

    #[test]
    fn newlines_do_not_end_or_dodge_redaction() {
        let cases = [
            ("password=line1\nline2", "password=[REDACTED]"),
            ("password=\nhunter2", "password=[REDACTED]"),
            ("password\n=\nhunter2", "password\n=[REDACTED]"),
            (
                "client_secret: |\n  s3cr3t\n  more",
                "client_secret:[REDACTED]",
            ),
            (
                "Authorization:\r\n Bearer abc123",
                "Authorization:[REDACTED]",
            ),
            ("Cookie: a=1;\n b=2", "Cookie:[REDACTED]"),
            ("got Bearer\nabc123 ok", "got Bearer\n[REDACTED] ok"),
            (
                "got Bearer \r\n\tabc123\nnext",
                "got Bearer \r\n\t[REDACTED]\nnext",
            ),
            (
                "key was -----BEGIN PRIVATE KEY-----\nMIIEvQ\n-----END PRIVATE KEY-----",
                "key was [REDACTED]",
            ),
            ("reason=ok\ncountry_code=KR", "reason=ok\ncountry_code=KR"),
        ];
        for (input, expected) in cases {
            assert_eq!(mask_secrets(input), expected, "{input:?}");
        }
    }

    #[test]
    fn audit_event_masks_bearer_keys_and_multiline_values() {
        let event = AuditEvent::new(record(&[
            ("Bearer", "abc123"),
            ("upstream_BEARER", "abc123"),
            ("detail", "retry with password=line1\nline2"),
            ("note", "header was Bearer\nabc123"),
        ]))
        .unwrap();
        assert_eq!(event.metadata["Bearer"], REDACTED);
        assert_eq!(event.metadata["upstream_BEARER"], REDACTED);
        assert_eq!(event.metadata["detail"], "retry with password=[REDACTED]");
        assert_eq!(event.metadata["note"], "header was Bearer\n[REDACTED]");
    }

    // SEC-16: no plaintext key or token reaches the audit log.
    #[test]
    fn audit_event_sanitises_metadata() {
        let event = AuditEvent::new(record(&[
            ("x_legacy_api_key", "k-live-123"),
            ("detail", "upstream said Authorization: Bearer abc"),
            ("jwt_seen", JWT),
            ("reason", "sunset passed"),
        ]))
        .unwrap();
        assert_eq!(event.metadata["x_legacy_api_key"], REDACTED);
        assert_eq!(
            event.metadata["detail"],
            "upstream said Authorization:[REDACTED]"
        );
        assert_eq!(event.metadata["jwt_seen"], REDACTED);
        assert_eq!(event.metadata["reason"], "sunset passed");
        assert_eq!(event.outcome, AuditOutcome::Deny);
    }

    #[test]
    fn audit_event_rejects_secrets_in_identifiers() {
        let in_type = AuditRecord {
            event_type: format!("login {JWT}"),
            ..record(&[])
        };
        assert_eq!(AuditEvent::new(in_type), Err(AuditError::SecretInEventType));
        let empty = AuditRecord {
            event_type: String::new(),
            ..record(&[])
        };
        assert_eq!(AuditEvent::new(empty), Err(AuditError::EmptyEventType));
        assert_eq!(
            AuditEvent::new(record(&[("password=hunter2", "x")])),
            Err(AuditError::SecretInMetadataKey)
        );
    }
}
