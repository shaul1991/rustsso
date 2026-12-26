//! Database roles created by the migrations, and the bootstrap step that lets them log in.

use sqlx::{AssertSqlSafe, PgPool};

use crate::StorageError;

/// The database roles defined by `migrations/0002_forced_rls_and_audit_worm.sql`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbRole {
    /// Request handling: one realm and at most one tenant per transaction. Has no privilege
    /// on `legal_hold_vault` and can never obtain the all-tenant scope.
    App,
    /// Realm-wide flows that span tenants. The only role for which
    /// `begin_realm_all_tenants_tx` takes effect. Has no privilege on `legal_hold_vault`.
    RealmAdmin,
    /// Statutory-retention jobs. Can access `legal_hold_vault` and nothing else.
    LegalHold,
}

impl DbRole {
    /// The PostgreSQL role name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::App => "rustsso_app",
            Self::RealmAdmin => "rustsso_realm_admin",
            Self::LegalHold => "rustsso_legal_hold",
        }
    }
}

/// Lets `role` log in with `password` (deployment bootstrap and test setup).
///
/// The migrations create the roles without `LOGIN`. `admin_pool` must be connected as a role
/// allowed to alter them. The password is sent inside an `ALTER ROLE` statement, so run this
/// over TLS and with statement logging off, or have the operator set the password instead.
///
/// # Errors
///
/// Returns [`StorageError::Database`] if the role does not exist or cannot be altered.
pub async fn provision_login_role(
    admin_pool: &PgPool,
    role: DbRole,
    password: &str,
) -> Result<(), StorageError> {
    // ALTER ROLE takes no bind parameters, so the server quotes both values with format().
    let statement: String =
        sqlx::query_scalar("SELECT format('ALTER ROLE %I LOGIN PASSWORD %L', $1::text, $2::text)")
            .bind(role.name())
            .bind(password)
            .fetch_one(admin_pool)
            .await?;
    sqlx::query(AssertSqlSafe(statement))
        .execute(admin_pool)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::DbRole;

    #[test]
    fn role_names_match_the_migration() {
        let migration = include_str!("../../../migrations/0002_forced_rls_and_audit_worm.sql");
        for role in [DbRole::App, DbRole::RealmAdmin, DbRole::LegalHold] {
            assert!(
                migration.contains(&format!("'{}'", role.name())),
                "{}",
                role.name()
            );
        }
    }
}
