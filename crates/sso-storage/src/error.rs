use sqlx::postgres::{PgArguments, PgConnection, Postgres};
use sqlx::query::Query;

/// Results of the repositories.
pub(crate) type Result<T> = std::result::Result<T, StorageError>;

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

    /// A value is outside what the schema accepts. Names no value.
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),

    /// The row, or a row it has to refer to, does not exist in the realm of the transaction.
    #[error("not found")]
    NotFound,

    /// The unique name or key is taken, or the row is no longer in the expected state.
    #[error("conflict with the current state")]
    Conflict,

    /// The key signs for its realm. It can be retired only after a rotation replaced it.
    #[error("the active signing key cannot be retired")]
    SigningKeyActive,

    /// Tokens signed with the key may still be accepted.
    #[error("the signing key is within its grace window")]
    SigningKeyInGrace,

    /// A signing key could not be encrypted, or a stored one does not decrypt: unknown key
    /// version, wrong key, or a row that was altered or moved. Deliberately says no more.
    #[error("signing key encryption or decryption failed")]
    SigningKeyCrypto,

    /// The database rejected the statement or the connection failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),

    /// A migration failed.
    #[error(transparent)]
    Migrate(#[from] sqlx::migrate::MigrateError),
}

pub(crate) trait Write {
    /// Runs one write and returns how many rows it changed.
    async fn run(self, conn: &mut PgConnection) -> Result<u64>;

    /// Runs one write that has to change exactly one row, or else is `otherwise`.
    async fn run_one(self, conn: &mut PgConnection, otherwise: StorageError) -> Result<()>;
}

impl Write for Query<'_, Postgres, PgArguments> {
    async fn run(self, conn: &mut PgConnection) -> Result<u64> {
        let done = self.execute(conn).await.map_err(StorageError::from_write)?;
        Ok(done.rows_affected())
    }

    async fn run_one(self, conn: &mut PgConnection, otherwise: StorageError) -> Result<()> {
        (self.run(conn).await? == 1).then_some(()).ok_or(otherwise)
    }
}

impl StorageError {
    /// Names the constraint class a write ran into; anything else stays a database error.
    pub(crate) fn from_write(err: sqlx::Error) -> Self {
        use sqlx::error::{DatabaseError, ErrorKind};
        match err.as_database_error().map(DatabaseError::kind) {
            Some(ErrorKind::UniqueViolation) => Self::Conflict,
            Some(ErrorKind::ForeignKeyViolation) => Self::NotFound,
            Some(ErrorKind::CheckViolation) => {
                Self::InvalidInput("a value violates a check constraint")
            }
            _ => Self::Database(err),
        }
    }
}
