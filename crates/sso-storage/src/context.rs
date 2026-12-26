//! Transaction-scoped row-level security context.

use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::StorageError;

/// A transaction whose row-level security context has been set.
pub type RealmTx = Transaction<'static, Postgres>;

// `set_config(name, value, is_local => true)` is `SET LOCAL name = value` with a bind
// parameter: the value ends with the transaction, so nothing leaks into the pooled connection.
// All three settings are written every time, which also overrides anything a connection may
// have had set at session level.
const SET_LOCAL_CONTEXT: &str = "SELECT set_config('app.realm_id', $1, true), \
     set_config('app.tenant_id', $2, true), \
     set_config('app.tenant_scope', $3, true), \
     pg_has_role(current_user, 'rustsso_realm_admin', 'MEMBER')";

/// Begins a transaction that sees only rows of `realm_id` that belong to no tenant.
///
/// `tenants`, `tenant_memberships` and `federated_idps` stay empty in this context, and
/// `audit_events` / `legacy_api_keys` expose only their realm-level rows (`tenant_id IS NULL`).
/// Use [`begin_tenant_tx`] or [`begin_realm_all_tenants_tx`] for tenant data.
///
/// # Errors
///
/// Returns [`StorageError::InvalidRealmId`] before touching the database if `realm_id` is not
/// a realm slug, or [`StorageError::Database`] if the transaction cannot be started.
pub async fn begin_realm_tx(pool: &PgPool, realm_id: &str) -> Result<RealmTx, StorageError> {
    begin_scoped(pool, realm_id, None, false).await
}

/// Begins a transaction that sees only rows of `realm_id` and, in the tenant-scoped tables
/// (`tenants`, `tenant_memberships`, `federated_idps`, `audit_events`, `legacy_api_keys`),
/// only rows of `tenant_id`.
///
/// # Errors
///
/// Same as [`begin_realm_tx`].
pub async fn begin_tenant_tx(
    pool: &PgPool,
    realm_id: &str,
    tenant_id: Uuid,
) -> Result<RealmTx, StorageError> {
    begin_scoped(pool, realm_id, Some(tenant_id), false).await
}

/// Begins a realm transaction in which the tenant-scoped tables expose every tenant of
/// `realm_id`.
///
/// `pool` must be connected as `rustsso_realm_admin` (`DbRole::RealmAdmin`). The row-level
/// security policies grant this scope by role membership, so the request-handling role
/// `rustsso_app` cannot obtain it, whatever it sets. Meant for flows that are cross-tenant by
/// nature, such as resolving all memberships of a subject at sign-in.
///
/// # Errors
///
/// Returns [`StorageError::RealmAdminRoleRequired`] if the connection's role is not a member
/// of `rustsso_realm_admin`; otherwise same as [`begin_realm_tx`].
pub async fn begin_realm_all_tenants_tx(
    pool: &PgPool,
    realm_id: &str,
) -> Result<RealmTx, StorageError> {
    begin_scoped(pool, realm_id, None, true).await
}

async fn begin_scoped(
    pool: &PgPool,
    realm_id: &str,
    tenant_id: Option<Uuid>,
    all_tenants: bool,
) -> Result<RealmTx, StorageError> {
    validate_realm_id(realm_id)?;
    let mut tx = pool.begin().await?;
    let (.., is_realm_admin): (String, String, String, bool) = sqlx::query_as(SET_LOCAL_CONTEXT)
        .bind(realm_id)
        .bind(tenant_id.map(|id| id.to_string()).unwrap_or_default())
        .bind(if all_tenants { "all" } else { "" })
        .fetch_one(&mut *tx)
        .await?;
    if all_tenants && !is_realm_admin {
        return Err(StorageError::RealmAdminRoleRequired);
    }
    Ok(tx)
}

/// Mirrors the `realms.realm_id` check constraint.
fn validate_realm_id(realm_id: &str) -> Result<(), StorageError> {
    let mut chars = realm_id.chars();
    let starts_with_letter = chars.next().is_some_and(|c| c.is_ascii_lowercase());
    let rest_is_slug =
        chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if starts_with_letter && rest_is_slug && realm_id.len() <= 63 {
        Ok(())
    } else {
        Err(StorageError::InvalidRealmId)
    }
}

#[cfg(test)]
mod tests {
    use super::{SET_LOCAL_CONTEXT, validate_realm_id};

    #[test]
    fn realm_id_must_be_a_slug() {
        for ok in ["admin", "ecosystem", "a", "cell-kr_1"] {
            assert!(validate_realm_id(ok).is_ok(), "{ok}");
        }
        let too_long = "a".repeat(64);
        for bad in [
            "",
            " ",
            "Admin",
            "1admin",
            "admin'; --",
            "admin ",
            "-x",
            too_long.as_str(),
        ] {
            assert!(validate_realm_id(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn context_is_always_transaction_local() {
        // Three settings, each with is_local = true, and no session-level SET.
        assert_eq!(SET_LOCAL_CONTEXT.matches("set_config(").count(), 3);
        assert_eq!(SET_LOCAL_CONTEXT.matches(", true)").count(), 3);
        assert!(!SET_LOCAL_CONTEXT.contains("false"));
    }
}
