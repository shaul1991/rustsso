//! PostgreSQL 16 persistence with forced row-level security and audit log.
//!
//! Every query against a realm-scoped table must run inside a transaction opened by
//! [`begin_realm_tx`], [`begin_tenant_tx`] or [`begin_realm_all_tenants_tx`]. Outside of one,
//! the row-level security policies in `migrations/0002_forced_rls_and_audit_worm.sql` return
//! zero rows and reject every write.
//!
//! The server must connect as the non-superuser role [`DbRole::App`], plus a separate pool as
//! [`DbRole::RealmAdmin`] for the flows that span tenants. Superusers and `BYPASSRLS` roles
//! are not restricted by row-level security.

mod audit;
mod context;
mod error;
mod pii;
mod roles;

use sqlx::PgPool;
use sqlx::migrate::Migrator;

pub use audit::{AuditOutcome, AuditReceipt, NewAuditEvent, append_audit_event};
pub use context::{RealmTx, begin_realm_all_tenants_tx, begin_realm_tx, begin_tenant_tx};
pub use error::StorageError;
pub use pii::{ShredOutcome, shred_pii_key};
pub use roles::{DbRole, provision_login_role};

/// The workspace SQL migrations (`migrations/*.sql`), embedded at compile time.
pub static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

/// Applies every pending migration.
///
/// The pool must be connected as the schema owner. That role creates the `rustsso_app`,
/// `rustsso_realm_admin` and `rustsso_legal_hold` roles if they do not exist yet, so it needs `CREATEROLE` unless an
/// operator created them beforehand.
///
/// # Errors
///
/// Returns [`StorageError::Migrate`] if a migration fails or an applied one was modified.
pub async fn run_migrations(pool: &PgPool) -> Result<(), StorageError> {
    MIGRATOR.run(pool).await?;
    Ok(())
}

/// Handle to the connection pool of one database role.
#[derive(Debug, Clone)]
pub struct Storage {
    pool: PgPool,
}

impl Storage {
    /// Connects with the default pool settings.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Database`] if the URL is invalid or the server is unreachable.
    pub async fn connect(database_url: &str) -> Result<Self, StorageError> {
        Ok(Self {
            pool: PgPool::connect(database_url).await?,
        })
    }

    /// Wraps a pool that was configured by the caller.
    #[must_use]
    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The underlying pool, as taken by the functions of this crate.
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}
