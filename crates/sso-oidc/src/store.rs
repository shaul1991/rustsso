//! Database access shared by the endpoints. Every function expects a connection inside a
//! realm transaction (`sso_storage::begin_realm_tx`); the realm is never passed as a value.

use std::collections::BTreeSet;

use serde_json::{Value, json};
use sqlx::PgConnection;
use sso_crypto::hash::TokenHash;
use sso_domain::{RegionCode, Scope};
use sso_storage::{AuditOutcome, NewAuditEvent, append_audit_event};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::code::CODE_TTL;
use crate::error::OAuthError;
use crate::tokens::{AccessClaims, AuthorizationCode, NhiKindClaim, RefreshToken, TokenBinding};

pub(crate) struct ActiveSubject {
    pub home_region: RegionCode,
    pub locale: String,
    pub session_version: i64,
}

/// The subject, if it exists in this realm and is `active`.
pub(crate) async fn load_active_subject(
    conn: &mut PgConnection,
    sub: Uuid,
) -> Result<Option<ActiveSubject>, OAuthError> {
    let row: Option<(String, String, i64)> = sqlx::query_as(
        "SELECT home_region, locale, session_version FROM subjects \
         WHERE sub = $1 AND status = 'active'",
    )
    .bind(sub)
    .fetch_optional(conn)
    .await?;
    row.map(|(home_region, locale, session_version)| {
        Ok(ActiveSubject {
            home_region: RegionCode::new(home_region).map_err(|_| OAuthError::server_error())?,
            locale,
            session_version,
        })
    })
    .transpose()
}

/// What to record about one decision. Metadata must not contain codes or tokens.
pub(crate) struct Audit<'a> {
    pub event_type: &'a str,
    pub outcome: AuditOutcome,
    pub sub: Option<Uuid>,
    pub auth_method: &'a str,
    pub ip_country: Option<&'a str>,
    pub metadata: Value,
}

pub(crate) async fn audit(conn: &mut PgConnection, event: Audit<'_>) -> Result<(), OAuthError> {
    append_audit_event(
        conn,
        &NewAuditEvent {
            tenant_id: None,
            subject_sub: event.sub,
            actor_sub: None,
            auth_method: event.auth_method,
            event_type: event.event_type,
            outcome: event.outcome,
            ip_country: event.ip_country,
            metadata: event.metadata,
        },
    )
    .await?;
    Ok(())
}

/// Serialize issuance and replay even before there is a family row to lock. Keep this
/// statement separate so the next statement sees the previous holder's commit.
pub(crate) async fn lock_code_family(
    conn: &mut PgConnection,
    family_id: Uuid,
) -> Result<(), OAuthError> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(\
             'rustsso.code:' || app_realm_id() || ':' || $1::uuid::text, 0))",
    )
    .bind(family_id)
    .execute(conn)
    .await?;
    Ok(())
}

pub(crate) struct NewFamily<'a> {
    pub family_id: Uuid,
    pub sub: Uuid,
    pub client_id: &'a str,
    pub token_hash: &'a TokenHash,
    pub now: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

pub(crate) async fn insert_family(
    conn: &mut PgConnection,
    family: &NewFamily<'_>,
) -> Result<(), OAuthError> {
    let inserted = sqlx::query(
        "INSERT INTO refresh_token_families \
             (family_id, realm_id, sub, client_id, current_token_hash, expires_at, \
              created_at, updated_at) \
         VALUES ($1, app_realm_id(), $2, $3, $4, $5, $6, $6) \
         ON CONFLICT (family_id) DO NOTHING",
    )
    .bind(family.family_id)
    .bind(family.sub)
    .bind(family.client_id)
    .bind(family.token_hash.as_bytes().as_slice())
    .bind(family.expires_at)
    .bind(family.now)
    .execute(conn)
    .await?
    .rows_affected();
    if inserted == 0 {
        // A replay reached the database first. Never replace its tombstone.
        return Err(OAuthError::invalid_grant());
    }
    Ok(())
}

/// Rotates the family in one conditional `UPDATE`: it succeeds only for the current token of
/// a live family of `client_id`. Concurrent presentations of the same token queue on the row
/// lock and re-check the condition, so exactly one of them matches (`SEC-07`).
///
/// Returns whether the family was rotated.
pub(crate) async fn rotate_family(
    conn: &mut PgConnection,
    presented: &RefreshToken,
    client_id: &str,
    next: &TokenHash,
    now: OffsetDateTime,
) -> Result<bool, OAuthError> {
    let rotated = sqlx::query(
        "UPDATE refresh_token_families \
         SET prev_token_hash = current_token_hash, current_token_hash = $5, updated_at = $6 \
         WHERE family_id = $1 AND sub = $2 AND client_id = $3 AND current_token_hash = $4 \
           AND NOT revoked AND expires_at > $6",
    )
    .bind(presented.family_id)
    .bind(presented.sub)
    .bind(client_id)
    .bind(presented.hash.as_bytes().as_slice())
    .bind(next.as_bytes().as_slice())
    .bind(now)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(rotated == 1)
}

/// A family as seen under `FOR UPDATE`.
pub(crate) struct LockedFamily {
    pub sub: Uuid,
    pub client_id: String,
    pub current: TokenHash,
    pub revoked: bool,
}

pub(crate) async fn lock_family(
    conn: &mut PgConnection,
    family_id: Uuid,
) -> Result<Option<LockedFamily>, OAuthError> {
    let row: Option<(Uuid, String, Vec<u8>, bool)> = sqlx::query_as(
        "SELECT sub, client_id, current_token_hash, revoked \
         FROM refresh_token_families WHERE family_id = $1 FOR UPDATE",
    )
    .bind(family_id)
    .fetch_optional(conn)
    .await?;
    row.map(|(sub, client_id, current, revoked)| {
        Ok(LockedFamily {
            sub,
            client_id,
            current: TokenHash::from_stored(&current)?,
            revoked,
        })
    })
    .transpose()
}

/// Revokes the whole family. Returns the subject if this call revoked it.
pub(crate) async fn revoke_family(
    conn: &mut PgConnection,
    family_id: Uuid,
    reason: &str,
    now: OffsetDateTime,
) -> Result<Option<Uuid>, OAuthError> {
    Ok(sqlx::query_scalar(
        "UPDATE refresh_token_families \
         SET revoked = TRUE, revoke_reason = $2, updated_at = $3 \
         WHERE family_id = $1 AND NOT revoked \
         RETURNING sub",
    )
    .bind(family_id)
    .bind(reason)
    .bind(now)
    .fetch_optional(conn)
    .await?)
}

/// `SEC-06`: returns whether this replay revoked a previously issued family.
pub(crate) async fn revoke_family_of_replayed_code(
    conn: &mut PgConnection,
    code: AuthorizationCode,
    client_id: &str,
    now: OffsetDateTime,
) -> Result<bool, OAuthError> {
    let revoked: Option<Uuid> = sqlx::query_scalar(
        "UPDATE refresh_token_families \
         SET revoked = TRUE, revoke_reason = 'authorization_code_replay', updated_at = $4 \
         WHERE family_id = $1 AND sub = $2 AND client_id = $3 AND NOT revoked \
         RETURNING family_id",
    )
    .bind(code.family_id)
    .bind(code.sub)
    .bind(client_id)
    .bind(now)
    .fetch_optional(conn)
    .await?;
    Ok(revoked.is_some())
}

/// No tokens were issued for this row, so it cannot identify a logout recipient.
pub(crate) const CODE_TOMBSTONE_REASON: &str = "authorization_code_replay_before_issue";

/// A different instance may still hold the grant. Reserve its ID as revoked for at
/// least the code lifetime. The required unique digest stands in for a token never minted.
pub(crate) async fn record_code_tombstone(
    conn: &mut PgConnection,
    code: AuthorizationCode,
    client_id: &str,
    now: OffsetDateTime,
) -> Result<(), OAuthError> {
    sqlx::query(
        "INSERT INTO refresh_token_families \
             (family_id, realm_id, sub, client_id, current_token_hash, revoked, \
              revoke_reason, created_at, updated_at, expires_at) \
         SELECT $1, app_realm_id(), sub, $3, sha256(uuid_send($1)), TRUE, $4, $5, $5, $6 \
         FROM subjects WHERE sub = $2 \
         ON CONFLICT (family_id) DO NOTHING",
    )
    .bind(code.family_id)
    .bind(code.sub)
    .bind(client_id)
    .bind(CODE_TOMBSTONE_REASON)
    .bind(now)
    .bind(now + CODE_TTL)
    .execute(conn)
    .await?;
    Ok(())
}

/// The family `presented` is the current token of, if it is live and belongs to `client_id`.
/// Returns the family's expiry.
pub(crate) async fn live_family(
    conn: &mut PgConnection,
    presented: &RefreshToken,
    client_id: &str,
    now: OffsetDateTime,
) -> Result<Option<OffsetDateTime>, OAuthError> {
    Ok(sqlx::query_scalar(
        "SELECT expires_at FROM refresh_token_families \
         WHERE family_id = $1 AND sub = $2 AND client_id = $3 AND current_token_hash = $4 \
           AND NOT revoked AND expires_at > $5",
    )
    .bind(presented.family_id)
    .bind(presented.sub)
    .bind(client_id)
    .bind(presented.hash.as_bytes().as_slice())
    .bind(now)
    .fetch_optional(conn)
    .await?)
}

/// Revokes the family on behalf of its client, which proves possession with the current or
/// the previous token. Returns the subject if this call revoked it.
pub(crate) async fn revoke_family_by_token(
    conn: &mut PgConnection,
    presented: &RefreshToken,
    client_id: &str,
    now: OffsetDateTime,
) -> Result<Option<Uuid>, OAuthError> {
    Ok(sqlx::query_scalar(
        "UPDATE refresh_token_families \
         SET revoked = TRUE, revoke_reason = 'client_revoked', updated_at = $5 \
         WHERE family_id = $1 AND sub = $2 AND client_id = $3 AND NOT revoked \
           AND (current_token_hash = $4 OR prev_token_hash = $4) \
         RETURNING sub",
    )
    .bind(presented.family_id)
    .bind(presented.sub)
    .bind(client_id)
    .bind(presented.hash.as_bytes().as_slice())
    .bind(now)
    .fetch_optional(conn)
    .await?)
}

/// Whether the subject agreed to a cross-border transfer for `client_id` and has not
/// withdrawn it.
pub(crate) async fn has_transfer_consent(
    conn: &mut PgConnection,
    sub: Uuid,
    client_id: &str,
    now: OffsetDateTime,
) -> Result<bool, OAuthError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM consent_records \
         WHERE sub = $1 AND client_id = $2 AND consent_kind = 'cross_border_transfer' \
           AND granted_at <= $3 AND (revoked_at IS NULL OR revoked_at > $3))",
    )
    .bind(sub)
    .bind(client_id)
    .bind(now)
    .fetch_one(conn)
    .await?)
}

/// Whether what an access token depends on still holds (see [`TokenBinding`]). This is what
/// makes logout, revocation, the end of an impersonation session and the revocation or
/// expiry of a machine identity take effect on access tokens at once.
///
/// A family's expiry is compared with `now`; the expiry of impersonation sessions and
/// machine identities with the database clock.
///
/// `SEC-19`: the statement that finds a machine identity of the token without an active
/// owner also names it, and it is revoked in this transaction with nothing asked again
/// ([`revoke_observed_orphans`]). What the owner becomes after that statement changes
/// nothing. **A caller that gets `false` commits the transaction before it refuses**, so that
/// no refusal is ever answered without the revocation it rests on.
pub(crate) async fn access_token_is_live(
    conn: &mut PgConnection,
    claims: &AccessClaims,
    now: OffsetDateTime,
) -> Result<bool, OAuthError> {
    let Some(binding) = claims.binding() else {
        return Ok(false);
    };
    let (live, orphans): (bool, Vec<Uuid>) = match binding {
        TokenBinding::Session {
            family_id,
            session_version,
            client_id,
        } => {
            sqlx::query_as(
                "SELECT EXISTS (SELECT 1 FROM refresh_token_families f \
                 JOIN subjects s ON s.sub = f.sub \
                 WHERE f.family_id = $1 AND f.sub = $2 AND f.client_id = $3 \
                   AND NOT f.revoked AND f.expires_at > $4 \
                   AND s.status = 'active' AND s.session_version = $5), '{}'::uuid[]",
            )
            .bind(family_id)
            .bind(claims.sub)
            .bind(client_id)
            .bind(now)
            .bind(session_version)
            .fetch_one(&mut *conn)
            .await?
        }
        TokenBinding::Exchange {
            family_id,
            session_version,
            actors,
        } => {
            sqlx::query_as(
                "SELECT EXISTS (SELECT 1 FROM refresh_token_families f \
                 JOIN subjects s ON s.sub = f.sub \
                 WHERE f.family_id = $1 AND f.sub = $2 \
                   AND NOT f.revoked AND f.expires_at > $3 \
                   AND s.status = 'active' AND s.session_version = $4) \
                 AND (SELECT count(*) FROM nhi_principals n \
                      JOIN subjects o ON o.sub = n.owner_sub \
                      WHERE n.nhi_id = ANY($5::uuid[]) AND n.revoked_at IS NULL \
                        AND n.expires_at > clock_timestamp() AND o.status = 'active') \
                     = cardinality($5::uuid[]), \
                 ARRAY(SELECT n.nhi_id FROM nhi_principals n \
                       WHERE n.nhi_id = ANY($5::uuid[]) AND n.revoked_at IS NULL \
                         AND NOT EXISTS (SELECT 1 FROM subjects o \
                                         WHERE o.sub = n.owner_sub AND o.status = 'active'))",
            )
            .bind(family_id)
            .bind(claims.sub)
            .bind(now)
            .bind(session_version)
            .bind(actors)
            .fetch_one(&mut *conn)
            .await?
        }
        TokenBinding::Impersonation {
            imp_id,
            session_version,
            operator,
        } => {
            sqlx::query_as(
                "SELECT EXISTS (SELECT 1 FROM impersonation_sessions i \
                 JOIN subjects s ON s.sub = i.target_sub \
                 WHERE i.imp_id = $1 AND i.target_sub = $2 AND i.actor_sub = $3 \
                   AND i.target_realm_id = app_realm_id() AND i.read_only \
                   AND i.revoked_at IS NULL AND i.expires_at > clock_timestamp() \
                   AND s.status = 'active' AND s.session_version = $4), '{}'::uuid[]",
            )
            .bind(imp_id)
            .bind(claims.sub)
            .bind(operator)
            .bind(session_version)
            .fetch_one(&mut *conn)
            .await?
        }
        TokenBinding::Nhi => {
            sqlx::query_as(
                "SELECT EXISTS (SELECT 1 FROM nhi_principals n \
                 JOIN subjects o ON o.sub = n.owner_sub \
                 WHERE n.nhi_id = $1 AND n.kind = $2 AND $3 = ANY(n.allowed_audiences) \
                   AND n.revoked_at IS NULL AND n.expires_at > clock_timestamp() \
                   AND o.status = 'active'), \
                 ARRAY(SELECT n.nhi_id FROM nhi_principals n \
                       WHERE n.nhi_id = $1 AND n.revoked_at IS NULL \
                         AND NOT EXISTS (SELECT 1 FROM subjects o \
                                         WHERE o.sub = n.owner_sub AND o.status = 'active'))",
            )
            .bind(claims.sub)
            .bind(claims.nhi_kind.map(NhiKindClaim::as_str))
            .bind(&claims.aud)
            .fetch_one(&mut *conn)
            .await?
        }
    };
    revoke_observed_orphans(conn, orphans).await?;
    Ok(live)
}

/// [`audit`], naming the party that acted for (or on) the subject.
pub(crate) async fn audit_acted(
    conn: &mut PgConnection,
    event: Audit<'_>,
    actor: Uuid,
) -> Result<(), OAuthError> {
    append_audit_event(
        conn,
        &NewAuditEvent {
            tenant_id: None,
            subject_sub: event.sub,
            actor_sub: Some(&actor.to_string()),
            auth_method: event.auth_method,
            event_type: event.event_type,
            outcome: event.outcome,
            ip_country: event.ip_country,
            metadata: event.metadata,
        },
    )
    .await?;
    Ok(())
}

/// [`load_active_subject`] under `FOR SHARE`: until the transaction ends, the subject's
/// status and session version cannot change (a logout waits, or was here first).
pub(crate) async fn share_active_subject(
    conn: &mut PgConnection,
    sub: Uuid,
) -> Result<Option<ActiveSubject>, OAuthError> {
    let row: Option<(String, String, i64)> = sqlx::query_as(
        "SELECT home_region, locale, session_version FROM subjects \
         WHERE sub = $1 AND status = 'active' FOR SHARE",
    )
    .bind(sub)
    .fetch_optional(conn)
    .await?;
    row.map(|(home_region, locale, session_version)| {
        Ok(ActiveSubject {
            home_region: RegionCode::new(home_region).map_err(|_| OAuthError::server_error())?,
            locale,
            session_version,
        })
    })
    .transpose()
}

/// Whether family `family_id` of `sub` is neither revoked nor expired, under `FOR SHARE`.
pub(crate) async fn share_live_family(
    conn: &mut PgConnection,
    family_id: Uuid,
    sub: Uuid,
    now: OffsetDateTime,
) -> Result<bool, OAuthError> {
    let live: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM refresh_token_families \
         WHERE family_id = $1 AND sub = $2 AND NOT revoked AND expires_at > $3 FOR SHARE",
    )
    .bind(family_id)
    .bind(sub)
    .bind(now)
    .fetch_optional(conn)
    .await?;
    Ok(live.is_some())
}

/// A machine identity as seen under a row lock.
pub(crate) struct SharedNhi {
    pub kind: NhiKindClaim,
    pub owner_sub: Uuid,
    pub allowed_scopes: BTreeSet<Scope>,
    pub allowed_audiences: Vec<String>,
    /// The owner exists in this realm and is `active` (locked `FOR SHARE` as well).
    pub owner_active: bool,
    /// Read after both locks were granted.
    pub clock: NhiClock,
}

/// Whether a machine identity is revoked or expired, on one reading of the database clock.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NhiClock {
    pub revoked: bool,
    /// `expires_at <= now`.
    pub expired: bool,
    /// `clock_timestamp()` of that statement.
    pub now: OffsetDateTime,
}

/// Reads [`NhiClock`] for `nhi_id` in a statement of its own, so that the clock is read when
/// this is called and not when an earlier statement started waiting for a lock.
pub(crate) async fn nhi_clock(
    conn: &mut PgConnection,
    nhi_id: Uuid,
) -> Result<Option<NhiClock>, OAuthError> {
    let row: Option<(bool, bool, OffsetDateTime)> = sqlx::query_as(
        "SELECT n.revoked_at IS NOT NULL, n.expires_at <= t.now, t.now \
         FROM nhi_principals n, (SELECT clock_timestamp() AS now) t WHERE n.nhi_id = $1",
    )
    .bind(nhi_id)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|(revoked, expired, now)| NhiClock {
        revoked,
        expired,
        now,
    }))
}

/// Locks the owner of `nhi_id` and then the identity itself `FOR SHARE`, and reads whether
/// the identity is usable. Until the transaction ends it cannot be revoked and its owner
/// cannot be suspended.
///
/// The owner comes first: that is the order in which whatever ends a subject takes its locks
/// (the subject, then the identities it owns), so the two never wait for each other.
///
/// `SEC-19`: an identity whose owner is not active is an orphan. It is locked `FOR UPDATE`
/// instead and revoked in this transaction ([`revoke_observed_orphans`]), whatever its owner
/// becomes afterwards. **A caller that refuses it commits the transaction first.**
///
/// The locks may have been waited for. Revocation and expiry are therefore read by a
/// statement that starts after both were granted ([`nhi_clock`]): an identity that expired
/// or was revoked while this transaction was queued is seen as such.
pub(crate) async fn lock_nhi(
    conn: &mut PgConnection,
    nhi_id: Uuid,
) -> Result<Option<SharedNhi>, OAuthError> {
    type Row = (String, Uuid, Vec<String>, Vec<String>);
    let owner: Option<Uuid> =
        sqlx::query_scalar("SELECT owner_sub FROM nhi_principals WHERE nhi_id = $1")
            .bind(nhi_id)
            .fetch_optional(&mut *conn)
            .await?;
    let Some(owner) = owner else {
        return Ok(None);
    };
    let owner_active: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM subjects WHERE sub = $1 AND status = 'active' FOR SHARE")
            .bind(owner)
            .fetch_optional(&mut *conn)
            .await?;
    let owner_active = owner_active.is_some();
    // The orphan is about to be written: taking the stronger lock now means two requests
    // that see it at once queue here, and neither upgrades a lock the other shares.
    let row: Option<Row> = sqlx::query_as(if owner_active {
        "SELECT kind, owner_sub, allowed_scopes, allowed_audiences \
         FROM nhi_principals WHERE nhi_id = $1 FOR SHARE"
    } else {
        "SELECT kind, owner_sub, allowed_scopes, allowed_audiences \
         FROM nhi_principals WHERE nhi_id = $1 FOR UPDATE"
    })
    .bind(nhi_id)
    .fetch_optional(&mut *conn)
    .await?;
    // An identity that changed hands in between has an owner nobody locked.
    let Some((kind, owner_sub, scopes, allowed_audiences)) =
        row.filter(|(_, locked_owner, ..)| *locked_owner == owner)
    else {
        return Ok(None);
    };
    if !owner_active {
        revoke_observed_orphans(conn, vec![nhi_id]).await?;
    }
    let Some(clock) = nhi_clock(conn, nhi_id).await? else {
        return Ok(None);
    };
    Ok(Some(SharedNhi {
        kind: NhiKindClaim::from_stored(&kind).ok_or(OAuthError::server_error())?,
        owner_sub,
        allowed_scopes: scopes
            .into_iter()
            .map(Scope::new)
            .collect::<Result<_, _>>()
            .map_err(|_| OAuthError::server_error())?,
        allowed_audiences,
        owner_active,
        clock,
    }))
}

impl SharedNhi {
    pub(crate) const fn usable(&self) -> bool {
        !self.clock.revoked && !self.clock.expired && self.owner_active
    }
}

/// `SEC-19`: revokes the machine identities a statement of this transaction has just seen
/// without an active owner, and audits each as `nhi.orphan.revoked`. Nothing is asked again:
/// whether the owner is active by now does not matter, having been seen orphaned is enough.
/// The refusal, the revocation and its audit event are one commit of the caller's.
///
/// `revoked_at` is never cleared: an identity that was orphaned once stays unusable when its
/// owner comes back, and so does every token it was issued or acts in. Using it again takes a
/// new registration.
pub(crate) async fn revoke_observed_orphans(
    conn: &mut PgConnection,
    mut nhi_ids: Vec<Uuid>,
) -> Result<(), OAuthError> {
    // One at a time and in one order, so that two transactions never hold a row each and
    // wait for the other's.
    nhi_ids.sort_unstable();
    nhi_ids.dedup();
    for nhi_id in nhi_ids {
        let owner_sub: Option<Uuid> = sqlx::query_scalar(
            "UPDATE nhi_principals SET revoked_at = clock_timestamp() \
             WHERE nhi_id = $1 AND revoked_at IS NULL RETURNING owner_sub",
        )
        .bind(nhi_id)
        .fetch_optional(&mut *conn)
        .await?;
        // Somebody else revoked it while this statement waited for the row.
        let Some(owner_sub) = owner_sub else {
            continue;
        };
        let event = Audit {
            event_type: "nhi.orphan.revoked",
            outcome: AuditOutcome::Deny,
            sub: Some(nhi_id),
            auth_method: "owner_lifecycle",
            ip_country: None,
            metadata: json!({"reason": "owner_inactive", "owner_sub": owner_sub}),
        };
        audit(&mut *conn, event).await?;
    }
    Ok(())
}
