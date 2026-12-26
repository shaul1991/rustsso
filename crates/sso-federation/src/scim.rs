//! SCIM 2.0 deprovisioning of a tenant's users (`SEC-22`).

use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use sso_crypto::SecretBytes;
use sso_crypto::hash::{constant_time_eq, sha256};
use sso_storage::{AuditOutcome, StorageError, begin_realm_all_tenants_tx};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::Error;
use crate::store::{Audit, audit, lock_subject, revoke_owned_nhis, revoke_refresh_families};

/// The value to store as `federated_idps.config_json.scim_token_sha256` for a SCIM bearer
/// token: its SHA-256 in lower-case hex. The token itself is never stored.
///
/// SCIM tokens must be high-entropy random values (32 bytes or more), which is what makes a
/// fast hash appropriate.
#[must_use]
pub fn scim_token_sha256_hex(token: &SecretBytes) -> String {
    use std::fmt::Write as _;
    sha256(token.expose())
        .iter()
        .fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// What made the identity provider remove the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeprovisionTrigger {
    /// `PATCH` setting `active` to `false`.
    Deactivate,
    /// `DELETE`.
    Delete,
}

impl DeprovisionTrigger {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Deactivate => "patch_active_false",
            Self::Delete => "delete",
        }
    }
}

/// What a deprovisioning did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DeprovisionReceipt {
    /// Memberships of the tenant revoked by this call.
    pub memberships_revoked: u64,
    /// Refresh-token families of the subject revoked by this call.
    pub refresh_families_revoked: u64,
    /// Whether this call suspended the subject: it had no live membership in any other
    /// tenant.
    pub subject_suspended: bool,
    /// Whether this call ended the subject's sessions (`session_version` was bumped). `false`
    /// when the user had already been deprovisioned.
    pub sessions_ended: bool,
}

/// SCIM 2.0 user lifecycle for partner tenants.
///
/// Each tenant authenticates with its own bearer token, stored only as a SHA-256 digest in
/// its `federated_idps` row and compared in constant time. A token is looked up among the
/// rows of the tenant named in the request path and nowhere else, so a token of tenant A
/// presented for tenant B is refused with 403 whatever user it names.
///
/// `federated_idps.config_json` members read here:
/// - `scim_token_sha256`: see [`scim_token_sha256_hex`];
/// - `scim_token_expires_at`: an RFC 3339 instant, **required**. A token without an expiry,
///   or with one that does not parse, is not valid;
/// - `scim_token_revoked_at`: absent or `null` while the token is live. Any other value
///   revokes it.
#[derive(Debug, Clone)]
pub struct ScimService {
    realm_admin: PgPool,
}

impl ScimService {
    /// `realm_admin` must be connected as `rustsso_realm_admin`: whether the tenant was the
    /// subject's last one is a question about every tenant of the realm, which the
    /// application role cannot see.
    #[must_use]
    pub fn new(realm_admin: PgPool) -> Self {
        Self { realm_admin }
    }

    /// Removes `user` from `tenant_id` on behalf of the tenant's identity provider.
    ///
    /// Everything happens in **one** transaction, and nothing is decided before it starts:
    ///
    /// 1. the tenant's SCIM-enabled identity-provider rows are locked `FOR SHARE` and the
    ///    token is checked against them: digest, not revoked, and not expired by
    ///    `clock_timestamp()` read under that lock. Revoking or rotating a token is an
    ///    `UPDATE` of such a row, so it either committed before this check (and the token is
    ///    refused) or waits until this transaction is over;
    /// 2. the subject's row is locked (`SELECT ... FOR UPDATE`);
    /// 3. every live membership of the subject in the tenant gets
    ///    `revoked_at = clock_timestamp()`. A user who signed in through the tenant's
    ///    identity provider but holds no membership row gets a revoked one, so that the
    ///    removal outlives this call and [`crate::FederationBroker`] refuses the next sign-in;
    /// 4. `session_version` is incremented, which ends every session and invalidates every
    ///    cached permission of the subject;
    /// 5. every refresh-token family of the subject is revoked;
    /// 6. if the subject has no live membership in any other tenant, it is suspended, and
    ///    every machine identity it owns is revoked for good (`SEC-19`): a later
    ///    reactivation of the subject does not bring them back;
    /// 7. `scim.user_deprovisioned` is appended to the audit log.
    ///
    /// Either all of it commits or none of it does. Repeating the call is a no-op.
    ///
    /// # Errors
    /// [`Error::ScimForbidden`] (403) unless `token` is a live SCIM token of `tenant_id` in
    /// `realm` **and** `user` is a user of that tenant. A user of another tenant and a user
    /// that does not exist get the same answer, so the endpoint tells nobody which subject
    /// ids exist outside the caller's tenant.
    pub async fn deprovision(
        &self,
        realm: &str,
        tenant_id: Uuid,
        token: &SecretBytes,
        user: Uuid,
        trigger: DeprovisionTrigger,
    ) -> Result<DeprovisionReceipt, Error> {
        let presented = sha256(token.expose());

        let mut tx = begin_realm_all_tenants_tx(&self.realm_admin, realm)
            .await
            .map_err(forbid_unknown_realm)?;
        let fed_id = match authorize(&mut tx, tenant_id, &presented).await {
            Ok(fed_id) => fed_id,
            Err(refusal) => {
                if matches!(refusal, Error::ScimForbidden) {
                    tracing::warn!(realm, %tenant_id, "SCIM token is not valid for the tenant");
                }
                return Err(refusal);
            }
        };
        let Some((status, _)) = lock_subject(&mut tx, user).await? else {
            return Err(Error::ScimForbidden);
        };
        // This transaction sees every tenant of the realm, so each statement names the
        // tenant it means.
        let (live_here, ever_here, live_elsewhere, federated_here): (i64, i64, i64, bool) =
            sqlx::query_as(
                "SELECT \
                     count(*) FILTER (WHERE tenant_id = $1 AND revoked_at IS NULL), \
                     count(*) FILTER (WHERE tenant_id = $1), \
                     count(*) FILTER (WHERE tenant_id <> $1 AND revoked_at IS NULL), \
                     EXISTS (SELECT 1 FROM identities i JOIN federated_idps f \
                                 ON f.realm_id = i.realm_id \
                                AND i.provider IN ('b2b_oidc:' || f.fed_id, 'b2b_saml:' || f.fed_id) \
                             WHERE i.realm_id = app_realm_id() AND i.sub = $2 \
                               AND f.tenant_id = $1) \
                 FROM tenant_memberships WHERE realm_id = app_realm_id() AND sub = $2",
            )
            .bind(tenant_id)
            .bind(user)
            .fetch_one(&mut *tx)
            .await?;
        if ever_here == 0 && !federated_here {
            return Err(Error::ScimForbidden);
        }
        let suspend = live_elsewhere == 0 && status == "active";
        if ever_here > 0 && live_here == 0 && !suspend {
            // Deprovisioned before: nothing left to end.
            return Ok(DeprovisionReceipt {
                memberships_revoked: 0,
                refresh_families_revoked: 0,
                subject_suspended: false,
                sessions_ended: false,
            });
        }

        let memberships_revoked = revoke_memberships(&mut tx, tenant_id, user, ever_here).await?;
        sqlx::query(
            "UPDATE subjects \
             SET session_version = session_version + 1, \
                 status = CASE WHEN $2 THEN 'suspended' ELSE status END \
             WHERE realm_id = app_realm_id() AND sub = $1",
        )
        .bind(user)
        .bind(suspend)
        .execute(&mut *tx)
        .await?;
        let refresh_families_revoked =
            revoke_refresh_families(&mut tx, user, None, "scim_deprovisioned").await?;

        let receipt = DeprovisionReceipt {
            memberships_revoked,
            refresh_families_revoked,
            subject_suspended: suspend,
            sessions_ended: true,
        };
        // A suspended owner leaves its machine identities orphaned: they end with it.
        let nhi_revoked = if suspend {
            revoke_owned_nhis(&mut tx, user).await?
        } else {
            0
        };
        let mut metadata = json!(receipt);
        metadata["nhi_revoked"] = json!(nhi_revoked);
        metadata["fed_id"] = json!(fed_id);
        metadata["trigger"] = json!(trigger.as_str());
        audit(
            &mut tx,
            Audit {
                tenant_id: Some(tenant_id),
                sub: Some(user),
                auth_method: "scim_bearer",
                event_type: "scim.user_deprovisioned",
                outcome: AuditOutcome::Allow,
                ip_country: None,
                metadata,
            },
        )
        .await?;
        tx.commit().await?;
        Ok(receipt)
    }
}

/// Revokes the live memberships of `user` in `tenant_id` and returns how many. A user who
/// never had a membership row there (`ever_here == 0`) gets a revoked one: without it the
/// removal would leave no trace once the subject's other tenants keep it active.
async fn revoke_memberships(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    user: Uuid,
    ever_here: i64,
) -> Result<u64, Error> {
    let revoked = sqlx::query(
        "UPDATE tenant_memberships SET revoked_at = clock_timestamp() \
         WHERE realm_id = app_realm_id() AND tenant_id = $1 AND sub = $2 \
           AND revoked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(user)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if ever_here == 0 {
        sqlx::query(
            "INSERT INTO tenant_memberships \
                 (membership_id, realm_id, tenant_id, sub, app_id, role_key, permissions, \
                  granted_by_sub, created_at, revoked_at) \
             SELECT $1, app_realm_id(), $2, $3, 'sso-federation', 'scim-deprovisioned', \
                    '{}', $3, at, at \
             FROM (SELECT clock_timestamp() AS at) AS stamp",
        )
        .bind(Uuid::new_v4())
        .bind(tenant_id)
        .bind(user)
        .execute(conn)
        .await?;
    }
    Ok(revoked)
}

/// A realm that does not exist has no tenant the token could belong to.
fn forbid_unknown_realm(err: StorageError) -> Error {
    match err {
        StorageError::InvalidRealmId => Error::ScimForbidden,
        other => Error::Storage(other),
    }
}

/// Returns the `fed_id` of the SCIM-enabled identity provider of `tenant_id` whose live
/// token has the digest `presented`. Every candidate is compared, in constant time each.
///
/// The candidate rows stay locked `FOR SHARE` until the transaction ends: a concurrent
/// revocation or rotation of a token cannot commit between this check and the changes made
/// on its authority.
async fn authorize(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    presented: &[u8; 32],
) -> Result<String, Error> {
    let candidates: Vec<(String, Value)> = sqlx::query_as(
        "SELECT fed_id, config_json FROM federated_idps \
         WHERE realm_id = app_realm_id() AND tenant_id = $1 AND scim_enabled \
         ORDER BY fed_id FOR SHARE",
    )
    .bind(tenant_id)
    .fetch_all(&mut *conn)
    .await?;
    // Read after the locks were granted: they may have been waited for.
    let now: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(conn)
        .await?;
    let mut matched = None;
    for (fed_id, config) in candidates {
        let stored = config
            .get("scim_token_sha256")
            .and_then(Value::as_str)
            .and_then(decode_sha256_hex);
        let digest_matches = stored.is_some_and(|stored| constant_time_eq(&stored, presented));
        if digest_matches && token_is_live(&config, now) {
            matched.get_or_insert(fed_id);
        }
    }
    matched.ok_or(Error::ScimForbidden)
}

/// Whether the token described by `config` is neither revoked nor expired at `now`. A token
/// without a readable expiry is not live.
fn token_is_live(config: &Value, now: OffsetDateTime) -> bool {
    let revoked = !matches!(
        config.get("scim_token_revoked_at"),
        None | Some(Value::Null)
    );
    let expires_at = config
        .get("scim_token_expires_at")
        .and_then(Value::as_str)
        .and_then(|at| OffsetDateTime::parse(at, &Rfc3339).ok());
    !revoked && expires_at.is_some_and(|expires_at| expires_at > now)
}

/// 64 lower-case hex digits to 32 bytes. Anything else is not a digest and matches nothing.
fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    let (pairs, []) = hex.as_bytes().as_chunks::<2>() else {
        return None;
    };
    if pairs.len() != 32 {
        return None;
    }
    let nibble = |digit: u8| match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (byte, [high, low]) in out.iter_mut().zip(pairs) {
        *byte = (nibble(*high)? << 4) | nibble(*low)?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use sso_crypto::SecretBytes;
    use sso_crypto::hash::sha256;

    use serde_json::json;
    use time::OffsetDateTime;

    use super::{decode_sha256_hex, scim_token_sha256_hex, token_is_live};

    #[test]
    fn the_stored_form_of_a_token_is_its_sha256_in_hex() {
        let token = SecretBytes::from_slice(b"scim-token-0123456789abcdef0123456789abcdef");
        let stored = scim_token_sha256_hex(&token);
        assert_eq!(stored.len(), 64);
        assert!(!stored.contains("scim-token"));
        assert_eq!(decode_sha256_hex(&stored), Some(sha256(token.expose())));
    }

    #[test]
    fn anything_but_64_lower_case_hex_digits_matches_nothing() {
        let valid = "ab".repeat(32);
        assert!(decode_sha256_hex(&valid).is_some());
        for bad in [
            String::new(),
            "ab".repeat(31),
            "ab".repeat(33),
            "AB".repeat(32),
            format!("{}zz", "ab".repeat(31)),
        ] {
            assert_eq!(decode_sha256_hex(&bad), None, "{bad}");
        }
    }

    #[test]
    fn a_token_is_live_only_with_a_future_expiry_and_no_revocation() {
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let live = json!({ "scim_token_expires_at": "2027-01-15T08:00:01Z" });
        assert!(token_is_live(&live, now));
        let explicit_null = json!({
            "scim_token_expires_at": "2027-01-15T08:00:01Z",
            "scim_token_revoked_at": null,
        });
        assert!(token_is_live(&explicit_null, now));

        for dead in [
            json!({}),
            json!({ "scim_token_expires_at": null }),
            json!({ "scim_token_expires_at": "2027-01-15T08:00:00Z" }),
            json!({ "scim_token_expires_at": "2027-01-15T07:59:59Z" }),
            json!({ "scim_token_expires_at": "never" }),
            json!({ "scim_token_expires_at": 1_900_000_000 }),
            json!({
                "scim_token_expires_at": "2027-01-15T08:00:01Z",
                "scim_token_revoked_at": "2027-01-01T00:00:00Z",
            }),
            // Whatever is written there, a revocation mark revokes.
            json!({
                "scim_token_expires_at": "2027-01-15T08:00:01Z",
                "scim_token_revoked_at": "2099-01-01T00:00:00Z",
            }),
            json!({ "scim_token_expires_at": "2027-01-15T08:00:01Z", "scim_token_revoked_at": false }),
        ] {
            assert!(!token_is_live(&dead, now), "{dead}");
        }
    }
}
