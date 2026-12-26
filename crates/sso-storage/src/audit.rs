//! Append-only audit log writer.

use serde_json::Value;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::StorageError;

/// Object keys that name secret material. Audit metadata is rejected if it contains one of
/// them at any depth (compared case-insensitively).
const SECRET_KEYS: [&str; 16] = [
    "access_token",
    "authorization",
    "client_secret",
    "code",
    "code_verifier",
    "cookie",
    "id_token",
    "passwd",
    "password",
    "private_key",
    "refresh_token",
    "secret",
    "session_id",
    "set-cookie",
    "token",
    "wrapped_dek",
];

/// Decision recorded with an audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    /// The action was allowed.
    Allow,
    /// The action was denied.
    Deny,
    /// The action failed.
    Error,
}

impl AuditOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Error => "error",
        }
    }
}

/// An audit event to append. The realm is taken from the transaction context, and so is the
/// tenant unless one is named.
#[derive(Debug, Clone)]
pub struct NewAuditEvent<'a> {
    /// Tenant the action was performed in. `None` means the tenant of the transaction, if it
    /// has one. Naming another tenant than the transaction's is rejected by the database.
    pub tenant_id: Option<Uuid>,
    /// Subject the action was performed on, if any.
    pub subject_sub: Option<Uuid>,
    /// Acting party when it differs from the subject (impersonation, AI agent).
    pub actor_sub: Option<&'a str>,
    /// How the caller was authenticated, e.g. `oidc_jwt`, `passkey`, `break_glass`.
    pub auth_method: &'a str,
    /// Event name, e.g. `token.refresh`.
    pub event_type: &'a str,
    /// Decision.
    pub outcome: AuditOutcome,
    /// ISO 3166-1 alpha-2 country of the client IP address.
    pub ip_country: Option<&'a str>,
    /// Additional context as a JSON object. Must not carry tokens, cookies or passwords.
    pub metadata: Value,
}

/// Identity of an appended audit event, assigned by the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditReceipt {
    /// Monotonic event id.
    pub event_id: i64,
    /// Database time of the insert (UTC).
    pub occurred_at: OffsetDateTime,
}

/// Appends an audit event to the realm of the current transaction.
///
/// `conn` must be a transaction opened with one of the `begin_*_tx` functions, so that the
/// event commits or rolls back together with the change it describes.
///
/// # Errors
///
/// Returns [`StorageError::AuditMetadataNotObject`] or
/// [`StorageError::SensitiveAuditMetadata`] without touching the database if the metadata is
/// unacceptable, and [`StorageError::Database`] if the insert is rejected, which includes
/// calling this outside of a realm transaction.
pub async fn append_audit_event(
    conn: &mut PgConnection,
    event: &NewAuditEvent<'_>,
) -> Result<AuditReceipt, StorageError> {
    check_metadata(&event.metadata)?;
    let (event_id, occurred_at) = sqlx::query_as::<_, (i64, OffsetDateTime)>(
        "INSERT INTO audit_events \
             (realm_id, tenant_id, subject_sub, actor_sub, auth_method, event_type, outcome, \
              ip_country, metadata) \
         VALUES (app_realm_id(), COALESCE($1, app_tenant_id()), $2, $3, $4, $5, $6, $7, $8) \
         RETURNING event_id, occurred_at",
    )
    .bind(event.tenant_id)
    .bind(event.subject_sub)
    .bind(event.actor_sub)
    .bind(event.auth_method)
    .bind(event.event_type)
    .bind(event.outcome.as_str())
    .bind(event.ip_country)
    .bind(&event.metadata)
    .fetch_one(conn)
    .await?;
    Ok(AuditReceipt {
        event_id,
        occurred_at,
    })
}

fn check_metadata(metadata: &Value) -> Result<(), StorageError> {
    if !metadata.is_object() {
        return Err(StorageError::AuditMetadataNotObject);
    }
    match find_secret_key(metadata) {
        Some(key) => Err(StorageError::SensitiveAuditMetadata {
            key: key.to_owned(),
        }),
        None => Ok(()),
    }
}

fn find_secret_key(value: &Value) -> Option<&str> {
    match value {
        Value::Object(map) => map.iter().find_map(|(key, nested)| {
            if SECRET_KEYS
                .iter()
                .any(|secret| key.eq_ignore_ascii_case(secret))
            {
                Some(key.as_str())
            } else {
                find_secret_key(nested)
            }
        }),
        Value::Array(items) => items.iter().find_map(find_secret_key),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{AuditOutcome, check_metadata};
    use crate::StorageError;

    #[test]
    fn metadata_must_be_an_object() {
        assert!(check_metadata(&json!({})).is_ok());
        for not_object in [json!(null), json!("x"), json!([{"a": 1}])] {
            assert!(matches!(
                check_metadata(&not_object),
                Err(StorageError::AuditMetadataNotObject)
            ));
        }
    }

    #[test]
    fn metadata_with_secret_keys_is_rejected_at_any_depth() {
        let rejected = [
            json!({"password": "x"}),
            json!({"Refresh_Token": "x"}),
            json!({"request": {"headers": [{"Authorization": "Bearer x"}]}}),
            json!({"oauth": {"code": "x"}}),
        ];
        for metadata in rejected {
            assert!(
                matches!(
                    check_metadata(&metadata),
                    Err(StorageError::SensitiveAuditMetadata { .. })
                ),
                "{metadata}"
            );
        }
    }

    #[test]
    fn ordinary_metadata_is_accepted() {
        let metadata = json!({
            "client_id": "miniapp-commerce",
            "error_code": "invalid_grant",
            "token_family": "0190d7c2",
            "scopes": ["openid"],
        });
        assert!(check_metadata(&metadata).is_ok());
    }

    #[test]
    fn outcome_matches_the_check_constraint() {
        let outcomes = [AuditOutcome::Allow, AuditOutcome::Deny, AuditOutcome::Error];
        assert_eq!(
            outcomes.map(AuditOutcome::as_str),
            ["allow", "deny", "error"]
        );
    }
}
