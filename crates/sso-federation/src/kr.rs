//! Korean identity verification (CI / DI) for the `KR` profile (`SEC-23`).

use std::future::Future;

use serde_json::json;
use sqlx::PgPool;
use sso_crypto::SecretBytes;
use sso_crypto::hash::sha256;
use sso_storage::{AuditOutcome, RealmTx, begin_realm_tx};
use uuid::Uuid;

use crate::Error;
use crate::store::{Audit, audit, lock_active_subject};

/// The identity-verification provider did not confirm the person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KrVerificationRejected;

/// The connecting information (CI) and duplication information (DI) of a verified person.
/// Both are wiped on drop and `Debug` prints `[REDACTED]`.
pub struct KrIdentity {
    ci: SecretBytes,
    di: SecretBytes,
}

impl KrIdentity {
    /// Wraps the values returned by the verification provider.
    ///
    /// # Errors
    /// [`KrVerificationRejected`] if either value is empty.
    pub fn new(ci: SecretBytes, di: SecretBytes) -> Result<Self, KrVerificationRejected> {
        if ci.expose().is_empty() || di.expose().is_empty() {
            return Err(KrVerificationRejected);
        }
        Ok(Self { ci, di })
    }
}

impl std::fmt::Debug for KrIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KrIdentity([REDACTED])")
    }
}

/// The identity-verification provider (본인확인기관) port.
pub trait KrIdentityVerifier: Send + Sync {
    /// Exchanges `proof`, the opaque result the user's verification flow returned to the
    /// client, for the verified person's CI and DI.
    ///
    /// # Errors
    /// [`KrVerificationRejected`] if the provider does not confirm the proof.
    fn verify(
        &self,
        proof: &SecretBytes,
    ) -> impl Future<Output = Result<KrIdentity, KrVerificationRejected>> + Send;
}

/// Binds a verified Korean identity to a subject.
///
/// Only `SHA-256(CI)` and `SHA-256(DI)` are stored (`verification_claims.claim_hash`). The
/// values themselves exist in memory for the duration of one call and appear in no log, audit
/// event, error or response.
#[derive(Debug, Clone)]
pub struct KrIdentityService<V> {
    pool: PgPool,
    verifier: V,
}

impl<V: KrIdentityVerifier> KrIdentityService<V> {
    /// `pool` must be connected as the application role.
    #[must_use]
    pub fn new(pool: PgPool, verifier: V) -> Self {
        Self { pool, verifier }
    }

    /// Verifies `proof` with the provider and records the `kr_ci` and `kr_di` claims of
    /// `sub`, under the subject's row lock. Verifying the same person again is a no-op.
    ///
    /// The provider is called before the transaction starts, so no database connection is
    /// held while waiting for it.
    ///
    /// # Errors
    /// [`Error::KrVerificationFailed`] if the provider rejects the proof;
    /// [`Error::KrIdentityAlreadyBound`] if the person is bound to another account of the
    /// realm, which is not identified; [`Error::SubjectNotFound`] unless the subject is
    /// active.
    pub async fn verify_and_bind(
        &self,
        realm: &str,
        sub: Uuid,
        proof: &SecretBytes,
    ) -> Result<(), Error> {
        // The identity is dropped, and so wiped, as soon as its digests are taken.
        let claims = self.verifier.verify(proof).await.map(|identity| {
            [
                ("kr_ci", sha256(identity.ci.expose())),
                ("kr_di", sha256(identity.di.expose())),
            ]
        });

        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        lock_active_subject(&mut tx, sub).await?;
        let bound = match &claims {
            Ok(claims) => bind(&mut tx, sub, claims).await?,
            Err(KrVerificationRejected) => Err(Error::KrVerificationFailed),
        };
        audit(
            &mut tx,
            Audit {
                tenant_id: None,
                sub: Some(sub),
                auth_method: "session",
                event_type: "kr.identity_verification",
                outcome: if bound.is_ok() {
                    AuditOutcome::Allow
                } else {
                    AuditOutcome::Deny
                },
                ip_country: None,
                metadata: match &bound {
                    Ok(()) => json!({}),
                    Err(refusal) => json!({ "error_code": refusal.status_and_code().1 }),
                },
            },
        )
        .await?;
        tx.commit().await?;
        bound
    }
}

/// Inserts the claims unless the person is bound to another subject. A refusal writes
/// nothing.
async fn bind(
    tx: &mut RealmTx,
    sub: Uuid,
    claims: &[(&str, [u8; 32]); 2],
) -> Result<Result<(), Error>, Error> {
    for (claim_type, claim_hash) in claims {
        // Two accounts verifying one person at the same moment must not both pass the check
        // below before either has inserted.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1 || encode($2, 'hex'), 0))")
            .bind(format!("rustsso:kr:{claim_type}:"))
            .bind(&claim_hash[..])
            .execute(&mut **tx)
            .await?;
    }
    let mut missing = Vec::new();
    for (claim_type, claim_hash) in claims {
        let owner: Option<Uuid> = sqlx::query_scalar(
            "SELECT sub FROM verification_claims \
             WHERE realm_id = app_realm_id() AND claim_type = $1 AND claim_hash = $2",
        )
        .bind(claim_type)
        .bind(&claim_hash[..])
        .fetch_optional(&mut **tx)
        .await?;
        match owner {
            Some(owner) if owner == sub => {}
            Some(_) => return Ok(Err(Error::KrIdentityAlreadyBound)),
            None => missing.push((claim_type, claim_hash)),
        }
    }
    for (claim_type, claim_hash) in missing {
        sqlx::query(
            "INSERT INTO verification_claims \
                 (claim_id, realm_id, sub, claim_type, claim_hash, country_code, verified_at) \
             VALUES ($1, app_realm_id(), $2, $3, $4, 'KR', clock_timestamp())",
        )
        .bind(Uuid::new_v4())
        .bind(sub)
        .bind(claim_type)
        .bind(&claim_hash[..])
        .execute(&mut **tx)
        .await?;
    }
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use sso_crypto::SecretBytes;

    use super::{KrIdentity, KrVerificationRejected};

    #[test]
    fn ci_and_di_are_never_printed_and_must_not_be_empty() {
        let secret = |value: &[u8]| SecretBytes::from_slice(value);
        let identity = KrIdentity::new(secret(b"CI-VALUE-88-CHARS"), secret(b"DI-VALUE")).unwrap();
        let rendered = format!("{identity:?} {identity:#?}");
        assert!(!rendered.contains("CI-VALUE") && !rendered.contains("DI-VALUE"));
        assert!(rendered.contains("[REDACTED]"));

        assert_eq!(
            KrIdentity::new(secret(b""), secret(b"di")).unwrap_err(),
            KrVerificationRejected
        );
        assert_eq!(
            KrIdentity::new(secret(b"ci"), secret(b"")).unwrap_err(),
            KrVerificationRejected
        );
    }
}
