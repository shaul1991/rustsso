//! The database URL as a secret: it carries the password, so it is wiped on drop, prints as
//! `[REDACTED]`, and no error of this module repeats any part of it.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use zeroize::Zeroizing;

/// A PostgreSQL connection URL.
#[derive(Clone)]
pub struct DatabaseUrl(Zeroizing<String>);

/// Why no connection came out of a [`DatabaseUrl`]. Fixed texts: the driver's own messages
/// can name the host, the user or the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DatabaseUrlError {
    /// The environment variable is not set, or is empty.
    #[error("{0} is not set")]
    Missing(&'static str),
    /// The value is not a PostgreSQL URL.
    #[error("the database URL is not a valid PostgreSQL URL")]
    Invalid,
    /// The server did not accept the connection in time.
    #[error("cannot connect to the database")]
    Unreachable,
}

impl DatabaseUrl {
    /// Takes a URL the caller already holds.
    #[must_use]
    pub fn new(url: String) -> Self {
        Self(Zeroizing::new(url))
    }

    /// Reads the URL from the environment variable `name`.
    ///
    /// # Errors
    ///
    /// [`DatabaseUrlError::Missing`] if it is unset, empty or not Unicode.
    pub fn from_env(name: &'static str) -> Result<Self, DatabaseUrlError> {
        match std::env::var(name) {
            Ok(url) if !url.trim().is_empty() => Ok(Self::new(url)),
            _ => Err(DatabaseUrlError::Missing(name)),
        }
    }

    /// The connection options the URL describes.
    ///
    /// # Errors
    ///
    /// [`DatabaseUrlError::Invalid`].
    pub fn options(&self) -> Result<PgConnectOptions, DatabaseUrlError> {
        // sqlx does not look at the scheme; a URL for another kind of server is a mistake.
        if !(self.0.starts_with("postgres://") || self.0.starts_with("postgresql://")) {
            return Err(DatabaseUrlError::Invalid);
        }
        PgConnectOptions::from_str(&self.0).map_err(|_| DatabaseUrlError::Invalid)
    }

    /// Opens a pool of at most `max_connections`, waiting at most five seconds for one.
    ///
    /// # Errors
    ///
    /// [`DatabaseUrlError::Invalid`] or [`DatabaseUrlError::Unreachable`].
    pub async fn connect(&self, max_connections: u32) -> Result<PgPool, DatabaseUrlError> {
        connect(self.options()?, max_connections).await
    }
}

/// Opens a pool on `options`, waiting at most five seconds for a connection.
///
/// # Errors
///
/// [`DatabaseUrlError::Unreachable`].
pub async fn connect(
    options: PgConnectOptions,
    max_connections: u32,
) -> Result<PgPool, DatabaseUrlError> {
    PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(options)
        .await
        .map_err(|_| DatabaseUrlError::Unreachable)
}

impl fmt::Debug for DatabaseUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DatabaseUrl([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "postgres://operator:s3cr3t-pw@db.internal:5432/rustsso";

    #[test]
    fn the_url_is_never_printed() {
        let url = DatabaseUrl::new(URL.to_owned());
        let printed = format!("{url:?} {:?}", Some(&url));
        for part in ["s3cr3t-pw", "operator", "db.internal"] {
            assert!(!printed.contains(part), "{printed}");
        }
        assert!(url.options().is_ok());
    }

    #[test]
    fn errors_do_not_repeat_the_value() {
        let bad = DatabaseUrl::new("mysql://operator:s3cr3t-pw@db.internal/x".to_owned());
        let err = bad.options().unwrap_err();
        assert_eq!(err, DatabaseUrlError::Invalid);
        assert!(!format!("{err} {err:?}").contains("s3cr3t-pw"));
        assert_eq!(
            DatabaseUrl::from_env("RUSTSSO_TEST_UNSET_DATABASE_URL").unwrap_err(),
            DatabaseUrlError::Missing("RUSTSSO_TEST_UNSET_DATABASE_URL")
        );
    }
}
