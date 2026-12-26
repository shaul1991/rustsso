//! Consent of a subject to an untrusted third-party client (`SEC-21`).

use std::collections::BTreeSet;

use serde_json::json;
use sqlx::{PgConnection, PgPool};
use sso_domain::{CountryCode, Principal, Scope};
use sso_storage::{AuditOutcome, begin_realm_tx};
use uuid::Uuid;

use crate::Error;
use crate::store::{Audit, audit, lock_active_subject, lock_subject, revoke_refresh_families};

/// What a consent revocation did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsentRevocation {
    /// Consent records revoked by this call.
    pub consents_revoked: u64,
    /// Refresh-token families of the client revoked by this call.
    pub refresh_families_revoked: u64,
}

/// Grants, checks and revokes `third_party_oauth` consent (`consent_records`).
///
/// A `third_party_untrusted` client only ever gets the scopes the subject has an active
/// consent for (`revoked_at IS NULL`). First-party clients need none.
#[derive(Debug, Clone)]
pub struct ConsentService {
    pool: PgPool,
}

impl ConsentService {
    /// `pool` must be connected as the application role.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Passes if `client_id` is first-party, or `sub` has an active consent covering every
    /// one of `requested` for it, and keeps that true until the transaction ends.
    ///
    /// `conn` must be a realm transaction of `sso-storage`. The check takes the subject's row
    /// lock, which [`Self::revoke`] takes too: issue the tokens in the same transaction, and a
    /// revocation either committed before this call and is seen here, or waits for the commit
    /// and then revokes what was issued.
    ///
    /// Uses no connection but `conn` and writes nothing.
    ///
    /// # Errors
    /// [`Error::ConsentRequired`] (HTTP 403) listing the scopes without consent; report it
    /// with [`Self::record_refusal`] once the transaction is over. [`Error::SubjectNotFound`]
    /// unless the subject is active, [`Error::ClientNotFound`] if the realm has no such
    /// client.
    pub async fn require_consent_tx(
        conn: &mut PgConnection,
        sub: Uuid,
        client_id: &str,
        requested: &BTreeSet<Scope>,
    ) -> Result<(), Error> {
        lock_active_subject(conn, sub).await?;
        let tier: Option<String> = sqlx::query_scalar(
            "SELECT tier FROM clients WHERE realm_id = app_realm_id() AND client_id = $1",
        )
        .bind(client_id)
        .fetch_optional(&mut *conn)
        .await?;
        match tier.as_deref() {
            None => return Err(Error::ClientNotFound),
            Some("first_party") => return Ok(()),
            // Anything that is not known to be first-party needs consent.
            Some(_) => {}
        }
        let consented: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT scope FROM consent_records, unnest(scopes) AS scope \
             WHERE realm_id = app_realm_id() AND sub = $1 AND client_id = $2 \
               AND consent_kind = 'third_party_oauth' AND revoked_at IS NULL",
        )
        .bind(sub)
        .bind(client_id)
        .fetch_all(conn)
        .await?;
        let missing: Vec<String> = requested
            .iter()
            .map(Scope::as_str)
            .filter(|scope| !consented.iter().any(|granted| granted == scope))
            .map(str::to_owned)
            .collect();
        if missing.is_empty() {
            Ok(())
        } else {
            Err(Error::ConsentRequired { missing })
        }
    }

    /// Writes the `consent.required` audit event for a refusal of `sub` and `client_id` in
    /// `realm`. Does nothing for an error other than [`Error::ConsentRequired`].
    ///
    /// Call it after the refused transaction has been rolled back and its connection
    /// released: this takes a connection from the pool.
    ///
    /// # Errors
    /// A storage error if the event could not be written.
    pub async fn record_refusal(
        &self,
        realm: &str,
        sub: Uuid,
        client_id: &str,
        refusal: &Error,
    ) -> Result<(), Error> {
        let Error::ConsentRequired { missing } = refusal else {
            return Ok(());
        };
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        audit(
            &mut tx,
            Audit {
                tenant_id: None,
                sub: Some(sub),
                auth_method: "session",
                event_type: "consent.required",
                outcome: AuditOutcome::Deny,
                ip_country: None,
                metadata: json!({ "client_id": client_id, "missing_scopes": missing }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The check in a transaction of its own, and the audit event if it refuses.
    ///
    /// This is a point-in-time answer: a revocation may commit right after it. Wherever the
    /// tokens are issued in a database transaction, use [`Self::require_consent_tx`] there.
    ///
    /// # Errors
    /// Same as [`Self::require_consent_tx`].
    pub async fn require_consent(
        &self,
        realm: &str,
        sub: Uuid,
        client_id: &str,
        requested: &BTreeSet<Scope>,
    ) -> Result<(), Error> {
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        let checked = Self::require_consent_tx(&mut tx, sub, client_id, requested).await;
        // Read-only: ending the transaction releases the connection before the audit write.
        tx.rollback().await?;
        if let Err(refusal) = checked {
            self.record_refusal(realm, sub, client_id, &refusal).await?;
            return Err(refusal);
        }
        Ok(())
    }

    /// Records that the subject of `principal` consented to `client_id` using `scopes`,
    /// under version `version` of the consent text shown in `country`.
    ///
    /// `principal` is the verified caller and `session_version` the `session_version` its
    /// session was issued under (the `sv` claim of its token). The realm and the subject are
    /// taken from the principal: nobody consents for anyone else. See [`Self::revoke`] for
    /// the checks made on the caller.
    ///
    /// # Errors
    /// [`Error::DelegatedCallerForbidden`] (403) for a delegated or impersonating caller,
    /// [`Error::SubjectNotFound`] unless the subject is active, [`Error::SessionSuperseded`]
    /// (401) if the session is not the subject's current one, [`Error::ClientNotFound`],
    /// [`Error::ScopeNotAllowed`] if a scope is outside the client's registered
    /// `allowed_scopes`, [`Error::InvalidInput`] for an empty scope set or version.
    pub async fn grant(
        &self,
        principal: &Principal,
        session_version: i64,
        client_id: &str,
        scopes: &BTreeSet<Scope>,
        country: &CountryCode,
        version: &str,
    ) -> Result<Uuid, Error> {
        acts_for_itself(principal)?;
        let sub = principal.sub;
        if scopes.is_empty() {
            return Err(Error::InvalidInput("scopes"));
        }
        if version.is_empty() {
            return Err(Error::InvalidInput("version"));
        }
        let scopes: Vec<&str> = scopes.iter().map(Scope::as_str).collect();

        let mut tx = begin_realm_tx(&self.pool, principal.realm.as_str()).await?;
        lock_current_session(&mut tx, sub, session_version).await?;
        let registered: Option<bool> = sqlx::query_scalar(
            "SELECT allowed_scopes @> $2 FROM clients \
             WHERE realm_id = app_realm_id() AND client_id = $1",
        )
        .bind(client_id)
        .bind(&scopes)
        .fetch_optional(&mut *tx)
        .await?;
        match registered {
            None => return Err(Error::ClientNotFound),
            Some(false) => return Err(Error::ScopeNotAllowed),
            Some(true) => {}
        }
        let consent_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO consent_records \
                 (consent_id, realm_id, sub, client_id, country_code, consent_kind, version, \
                  scopes, granted_at) \
             VALUES ($1, app_realm_id(), $2, $3, $4, 'third_party_oauth', $5, $6, \
                     clock_timestamp())",
        )
        .bind(consent_id)
        .bind(sub)
        .bind(client_id)
        .bind(country.as_str())
        .bind(version)
        .bind(&scopes)
        .execute(&mut *tx)
        .await?;
        audit(
            &mut tx,
            Audit {
                tenant_id: None,
                sub: Some(sub),
                auth_method: "session",
                event_type: "consent.granted",
                outcome: AuditOutcome::Allow,
                ip_country: None,
                metadata: json!({ "client_id": client_id, "scopes": scopes, "version": version }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(consent_id)
    }

    /// Withdraws every consent of the subject of `principal` for `client_id` and, in the
    /// same transaction and under the subject's row lock, revokes every refresh-token family
    /// that client holds for the subject. Revoking when nothing is active is a no-op.
    ///
    /// The caller must be the subject itself, on a live session:
    /// - a principal with an actor chain (`act`) or in read-only impersonation (`imp_ro`) is
    ///   refused before the database is touched;
    /// - under the subject's row lock, the subject must be `active` and its
    ///   `session_version` must equal `session_version`. A suspended or deleted subject, and
    ///   a session that was ended since, change nothing.
    ///
    /// # Errors
    /// [`Error::DelegatedCallerForbidden`] (403), [`Error::SubjectNotFound`] unless the
    /// subject is active, [`Error::SessionSuperseded`] (401).
    pub async fn revoke(
        &self,
        principal: &Principal,
        session_version: i64,
        client_id: &str,
    ) -> Result<ConsentRevocation, Error> {
        acts_for_itself(principal)?;
        let sub = principal.sub;
        let mut tx = begin_realm_tx(&self.pool, principal.realm.as_str()).await?;
        lock_current_session(&mut tx, sub, session_version).await?;
        let consents_revoked = sqlx::query(
            "UPDATE consent_records SET revoked_at = clock_timestamp() \
             WHERE realm_id = app_realm_id() AND sub = $1 AND client_id = $2 \
               AND consent_kind = 'third_party_oauth' AND revoked_at IS NULL",
        )
        .bind(sub)
        .bind(client_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let refresh_families_revoked =
            revoke_refresh_families(&mut tx, sub, Some(client_id), "consent_revoked").await?;
        let revocation = ConsentRevocation {
            consents_revoked,
            refresh_families_revoked,
        };
        if consents_revoked > 0 || refresh_families_revoked > 0 {
            audit(
                &mut tx,
                Audit {
                    tenant_id: None,
                    sub: Some(sub),
                    auth_method: "session",
                    event_type: "consent.revoked",
                    outcome: AuditOutcome::Allow,
                    ip_country: None,
                    metadata: json!({
                        "client_id": client_id,
                        "consents_revoked": consents_revoked,
                        "refresh_families_revoked": refresh_families_revoked,
                    }),
                },
            )
            .await?;
        }
        tx.commit().await?;
        Ok(revocation)
    }
}

/// Refuses a caller that acts for someone else.
fn acts_for_itself(principal: &Principal) -> Result<(), Error> {
    if principal.act.is_some() || principal.imp_ro {
        return Err(Error::DelegatedCallerForbidden);
    }
    Ok(())
}

/// Locks the subject's row and requires the subject to be active on `session_version`.
async fn lock_current_session(
    conn: &mut PgConnection,
    sub: Uuid,
    session_version: i64,
) -> Result<(), Error> {
    match lock_subject(conn, sub).await? {
        Some((status, current)) if status == "active" => {
            if current == session_version {
                Ok(())
            } else {
                Err(Error::SessionSuperseded)
            }
        }
        _ => Err(Error::SubjectNotFound),
    }
}
