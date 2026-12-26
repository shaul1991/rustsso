/// Errors returned by this crate.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    /// The realm id is not a lowercase slug (`[a-z][a-z0-9_-]{0,62}`).
    #[error("invalid realm id")]
    InvalidRealmId,

    /// The all-tenant scope was requested on a connection whose role is not a member of
    /// `rustsso_realm_admin`.
    #[error("the all-tenant scope requires a connection as rustsso_realm_admin")]
    RealmAdminRoleRequired,

    /// Audit metadata contains a key that names secret material (token, password, ...).
    #[error("audit metadata must not carry secret material (key `{key}`)")]
    SensitiveAuditMetadata {
        /// The offending object key.
        key: String,
    },

    /// Audit metadata is not a JSON object.
    #[error("audit metadata must be a JSON object")]
    AuditMetadataNotObject,

    /// The database rejected the statement or the connection failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),

    /// A migration failed.
    #[error(transparent)]
    Migrate(#[from] sqlx::migrate::MigrateError),
}
