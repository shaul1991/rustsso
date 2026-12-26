//! Account recovery (`SEC-12`): single-use recovery codes, the cooldown that follows a
//! recovery, and dual-control recovery for the admin realm.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::pin::Pin;
use std::sync::Arc;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use sso_crypto::hash::{TokenHash, sha256};
use sso_domain::{
    HitlActionKind, HitlApprovalRequest, HitlError, HitlStatus, Permission, Sha256Hex,
};
use sso_storage::{AuditOutcome, RealmTx, begin_realm_all_tenants_tx, begin_realm_tx};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::cooldown::CooldownGuard;
use crate::reenrollment::ReEnrollmentKey;
use crate::subject::{delete_passkeys, lock_subject, revoke_refresh_families};
use crate::{Error, audit};

/// Recovery codes handed out per issue.
pub const RECOVERY_CODE_COUNT: usize = 10;
/// Shortest cooldown after a recovery, in hours.
pub const MIN_COOLDOWN_HOURS: u8 = 24;
/// Longest cooldown after a recovery, in hours.
pub const MAX_COOLDOWN_HOURS: u8 = 72;

/// Permission an operator needs, in a live tenant membership of the realm, to approve an
/// admin recovery.
pub const PERMISSION_ADMIN_RECOVERY_APPROVE: &str = "admin:recovery:approve";
/// Permission an operator needs, in a live tenant membership of the realm, to execute an
/// approved admin recovery.
pub const PERMISSION_ADMIN_RECOVERY_EXECUTE: &str = "admin:recovery:execute";

/// Random bytes per recovery code (80 bits).
const CODE_BYTES: usize = 10;

/// Why a cooldown was set; the `recovery_cooldowns.reason` column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryKind {
    /// The subject presented one of its recovery codes.
    AccountRecovery,
    /// Two operators approved the recovery.
    DualControlAdminRecovery,
}

impl RecoveryKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::AccountRecovery => "account_recovery",
            Self::DualControlAdminRecovery => "dual_control_admin_recovery",
        }
    }

    /// The `auth_method` of its audit events.
    fn auth_method(self) -> &'static str {
        match self {
            Self::AccountRecovery => "recovery_code",
            Self::DualControlAdminRecovery => "hitl_approval",
        }
    }
}

/// Only the subject recovering with its own code receives a bearer token inline.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum RecoveryReceipt {
    /// The subject may enrol one passkey before the token expires.
    SelfService {
        sub: Uuid,
        kind: RecoveryKind,
        #[serde(with = "time::serde::timestamp")]
        locked_until: OffsetDateTime,
        re_enrollment_token: String,
        #[serde(with = "time::serde::timestamp")]
        re_enrollment_expires_at: OffsetDateTime,
    },
    /// An operator can track delivery but cannot use the receipt to enrol a passkey.
    Admin {
        delivery_id: Uuid,
        #[serde(with = "time::serde::timestamp")]
        re_enrollment_expires_at: OffsetDateTime,
    },
}

impl fmt::Debug for RecoveryReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryReceipt([REDACTED])")
    }
}

/// A one-use token for the recovered subject. Never expose this to the executor.
pub struct ReEnrollmentMessage<'a> {
    pub realm: &'a str,
    pub sub: Uuid,
    pub token: &'a str,
    pub expires_at: OffsetDateTime,
}

impl fmt::Debug for ReEnrollmentMessage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReEnrollmentMessage([REDACTED])")
    }
}

/// Out-of-band delivery to a channel already verified for the target `(realm, sub)`.
/// The host resolves the destination independently of the operator and the HTTP request.
pub trait ReEnrollmentDelivery: Send + Sync {
    /// Stage delivery in the recovery transaction using `conn`. Protect the token at rest
    /// and release it only after commit. Return an opaque, non-secret delivery id, or
    /// `None` to roll back if no verified channel exists or enqueueing failed.
    fn enqueue<'a>(
        &'a self,
        conn: &'a mut PgConnection,
        message: ReEnrollmentMessage<'a>,
    ) -> Pin<Box<dyn Future<Output = Option<Uuid>> + Send + 'a>>;
}

/// Recovery codes and recovery completion.
///
/// Completing a recovery, by either route, does all of this in one transaction under the
/// subject's row lock: revokes every refresh-token family, bumps `session_version` (which
/// ends every session), removes every passkey, sets the cooldown, and writes
/// `recovery.security_alert_emitted` to the audit log for the notifier that warns the
/// subject's devices and e-mail address. Admin recovery also queues the subject's token.
#[derive(Clone)]
pub struct RecoveryService {
    pool: PgPool,
    realm_admin_pool: PgPool,
    cooldown: CooldownGuard,
    cooldown_hours: u8,
    re_enrollment_key: ReEnrollmentKey,
    delivery: Option<Arc<dyn ReEnrollmentDelivery>>,
}

impl fmt::Debug for RecoveryService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryService")
            .field("cooldown_hours", &self.cooldown_hours)
            .field("delivery_configured", &self.delivery.is_some())
            .finish_non_exhaustive()
    }
}

impl RecoveryService {
    /// `pool` must be connected as the application role and `realm_admin_pool` as
    /// `rustsso_realm_admin`. An admin recovery runs wholly on the latter, because it reads
    /// operators' tenant memberships, which the application role cannot see across tenants,
    /// in the transaction that executes the recovery. `re_enrollment_key` must be the key the
    /// `WebAuthnService` accepts tokens with. Admin recovery requires [`Self::with_delivery`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] unless `cooldown_hours` is within 24-72.
    pub fn new(
        pool: PgPool,
        realm_admin_pool: PgPool,
        cooldown_hours: u8,
        re_enrollment_key: ReEnrollmentKey,
    ) -> Result<Self, Error> {
        if !(MIN_COOLDOWN_HOURS..=MAX_COOLDOWN_HOURS).contains(&cooldown_hours) {
            return Err(Error::InvalidConfig(format!(
                "recovery cooldown must be {MIN_COOLDOWN_HOURS}-{MAX_COOLDOWN_HOURS} hours"
            )));
        }
        Ok(Self {
            cooldown: CooldownGuard::new(pool.clone()),
            pool,
            realm_admin_pool,
            cooldown_hours,
            re_enrollment_key,
            delivery: None,
        })
    }

    /// Enables admin recovery with a trusted out-of-band delivery adapter.
    #[must_use]
    pub fn with_delivery(mut self, delivery: Arc<dyn ReEnrollmentDelivery>) -> Self {
        self.delivery = Some(delivery);
        self
    }

    /// Passes if `realm` lets a subject recover its own account.
    ///
    /// # Errors
    ///
    /// [`Error::AdminSelfRecoveryForbidden`] for a workforce admin realm,
    /// [`Error::SelfRecoveryDisabled`] if the realm turned self-recovery off,
    /// [`Error::RealmNotFound`] if there is no such realm.
    pub async fn assert_self_recovery_allowed(&self, realm: &str) -> Result<(), Error> {
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        self_recovery_allowed(&mut tx, realm).await
    }

    /// Replaces the subject's recovery codes with [`RECOVERY_CODE_COUNT`] new ones.
    ///
    /// The plaintext codes are returned here and nowhere else; only their SHA-256 is stored.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::assert_self_recovery_allowed`]; [`Error::SubjectNotFound`];
    /// [`Error::InCooldown`], since new codes would outlive the lock.
    pub async fn issue_recovery_codes(&self, realm: &str, sub: Uuid) -> Result<Vec<String>, Error> {
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        self_recovery_allowed(&mut tx, realm).await?;
        let allowed =
            CooldownGuard::assert_not_in_cooldown_tx(&mut tx, sub, "recovery_codes:issue");
        if let Err(err) = allowed.await {
            return Err(self.cooldown.refused(tx, realm, sub, err).await);
        }

        sqlx::query("DELETE FROM recovery_codes WHERE sub = $1")
            .bind(sub)
            .execute(&mut *tx)
            .await?;
        let rng = SystemRandom::new();
        let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
        for _ in 0..RECOVERY_CODE_COUNT {
            let code = generate_code(&rng)?;
            sqlx::query(
                "INSERT INTO recovery_codes (code_id, realm_id, sub, code_hash) \
                 VALUES ($1, app_realm_id(), $2, $3)",
            )
            .bind(Uuid::now_v7())
            .bind(sub)
            .bind(code_hash(&code).as_slice())
            .execute(&mut *tx)
            .await?;
            codes.push(code);
        }
        audit::record(
            &mut tx,
            sub,
            "session",
            "recovery.codes_issued",
            AuditOutcome::Allow,
            json!({ "count": RECOVERY_CODE_COUNT }),
        )
        .await?;
        tx.commit().await?;
        Ok(codes)
    }

    /// Completes a self-service recovery with one of the subject's recovery codes.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::assert_self_recovery_allowed`]; [`Error::InvalidRecoveryCode`] if
    /// the code is wrong, was used before, or the subject is unknown or not active.
    pub async fn complete_self_recovery(
        &self,
        realm: &str,
        sub: Uuid,
        recovery_code: &str,
    ) -> Result<RecoveryReceipt, Error> {
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        self_recovery_allowed(&mut tx, realm).await?;
        // An unknown subject has no audit trail to add to.
        let Some((status, _)) = lock_subject(&mut tx, sub).await? else {
            return Err(Error::InvalidRecoveryCode);
        };
        // One statement, so of two concurrent attempts with the same code only one succeeds.
        let consumed = status == "active"
            && sqlx::query(
                "UPDATE recovery_codes SET used_at = now() \
                 WHERE sub = $1 AND code_hash = $2 AND used_at IS NULL",
            )
            .bind(sub)
            .bind(code_hash(recovery_code).as_slice())
            .execute(&mut *tx)
            .await?
            .rows_affected()
                == 1;
        if !consumed {
            deny(tx, sub, "recovery_code", "invalid or used recovery code").await?;
            return Err(Error::InvalidRecoveryCode);
        }
        self.finish(tx, realm, sub, &[], None).await
    }

    /// Completes an operator-driven recovery of `target_sub`, executed by `executor_sub`.
    ///
    /// All of this must hold:
    ///
    /// - `executor_sub` is not the target, is an active subject of the realm and holds
    ///   [`PERMISSION_ADMIN_RECOVERY_EXECUTE`] in a live tenant membership;
    /// - `request_id` names a `hitl_approval_requests` row of this realm that is `approved`,
    ///   unexpired, of kind `admin_recovery` and bound to this target through
    ///   [`admin_recovery_diff`];
    /// - at least two distinct approvers other than the target are active subjects of the
    ///   realm holding [`PERMISSION_ADMIN_RECOVERY_APPROVE`] in a live tenant membership.
    ///   Approvers who are not are ignored.
    ///
    /// It is all read and acted on in one transaction, which locks, in this order: the
    /// subject rows of everybody involved (the target `FOR UPDATE`, the operators `FOR SHARE`,
    /// by ascending id), the operators' memberships and their tenants (`FOR SHARE`), and the
    /// approval row (`FOR UPDATE`). Until the recovery commits, no operator can be suspended
    /// and no membership revoked, so the authority it was judged on is the authority it ran
    /// with. The approval is then marked `executed` by a statement that itself requires it to
    /// be `approved` and unexpired at that instant, so it authorises one recovery.
    ///
    /// # Errors
    ///
    /// [`Error::AdminSelfRecoveryForbidden`] if the executor is the target;
    /// [`Error::SubjectNotFound`] if the target is unknown or not active;
    /// [`Error::Forbidden`] if the executor lacks the permission;
    /// [`Error::AdminRecoveryNotApproved`] if the approval does not hold;
    /// [`Error::ReEnrollmentDeliveryUnavailable`] if delivery cannot be queued.
    pub async fn complete_admin_recovery(
        &self,
        realm: &str,
        target_sub: Uuid,
        request_id: Uuid,
        executor_sub: Uuid,
    ) -> Result<RecoveryReceipt, Error> {
        if executor_sub == target_sub {
            return Err(Error::AdminSelfRecoveryForbidden);
        }
        let mut tx = begin_realm_all_tenants_tx(&self.realm_admin_pool, realm).await?;
        // Read without a lock, only to learn whose rows to lock; compared again below.
        let named: Option<Vec<Uuid>> = sqlx::query_scalar(
            "SELECT approved_by_subs FROM hitl_approval_requests WHERE request_id = $1",
        )
        .bind(request_id)
        .fetch_optional(&mut *tx)
        .await?;
        let mut involved: BTreeSet<Uuid> = named.into_iter().flatten().collect();
        involved.extend([target_sub, executor_sub]);
        // One order for everybody, so that two recoveries naming each other's subjects wait
        // for one another instead of deadlocking.
        for sub in &involved {
            if *sub == target_sub {
                let target = lock_subject(&mut tx, target_sub).await?;
                if target.is_none_or(|(status, _)| status != "active") {
                    return Err(Error::SubjectNotFound);
                }
            } else {
                sqlx::query(
                    "SELECT 1 FROM subjects WHERE realm_id = app_realm_id() AND sub = $1 FOR SHARE",
                )
                .bind(sub)
                .execute(&mut *tx)
                .await?;
            }
        }
        let operators: Vec<Uuid> = involved.iter().copied().collect();
        let authority = operator_permissions(&mut tx, &operators).await?;

        let approval: Option<ApprovalRow> = sqlx::query_as(
            "SELECT action_kind, requested_by, diff_sha256, status, approved_by_subs, expires_at \
             FROM hitl_approval_requests WHERE request_id = $1 FOR UPDATE",
        )
        .bind(request_id)
        .fetch_optional(&mut *tx)
        .await?;
        // Read after the locks were granted: the transaction's own now() is its start time.
        let now: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *tx)
            .await?;

        if !holds(&authority, executor_sub, PERMISSION_ADMIN_RECOVERY_EXECUTE) {
            let reason = "executor lacks the permission";
            deny(tx, target_sub, "hitl_approval", reason).await?;
            return Err(Error::Forbidden);
        }
        let qualified: BTreeSet<Uuid> = operators
            .into_iter()
            .filter(|sub| holds(&authority, *sub, PERMISSION_ADMIN_RECOVERY_APPROVE))
            .collect();
        let judged = match approval {
            None => Err("no such approval request"),
            // An approver added since the first read holds no lock here and cannot count.
            Some(row) if !row.4.iter().all(|sub| involved.contains(sub)) => {
                Err("approval changed while it was being executed")
            }
            Some(row) => {
                authorize_admin_recovery(row, now, request_id, realm, target_sub, &qualified)
            }
        };
        let approvers = match judged {
            Ok(approvers) => approvers,
            Err(reason) => {
                deny(tx, target_sub, "hitl_approval", reason).await?;
                return Err(Error::AdminRecoveryNotApproved { reason });
            }
        };

        // The transition carries its own conditions, judged at the instant it runs.
        let executed = sqlx::query(
            "UPDATE hitl_approval_requests SET status = 'executed' \
             WHERE request_id = $1 AND status = 'approved' AND expires_at > clock_timestamp()",
        )
        .bind(request_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if executed != 1 {
            let reason = "approval has expired";
            deny(tx, target_sub, "hitl_approval", reason).await?;
            return Err(Error::AdminRecoveryNotApproved { reason });
        }
        let executed = Some((request_id, executor_sub));
        self.finish(tx, realm, target_sub, &approvers, executed)
            .await
    }

    /// The part every completed recovery shares; see the type's documentation.
    async fn finish(
        &self,
        mut tx: RealmTx,
        realm: &str,
        sub: Uuid,
        approvers: &[Uuid],
        executed: Option<(Uuid, Uuid)>,
    ) -> Result<RecoveryReceipt, Error> {
        let kind = if executed.is_some() {
            RecoveryKind::DualControlAdminRecovery
        } else {
            RecoveryKind::AccountRecovery
        };
        let auth_method = kind.auth_method();
        let families = revoke_refresh_families(&mut tx, sub, kind.as_str()).await?;
        let passkeys = delete_passkeys(&mut tx, sub).await?;
        let session_version: i64 = sqlx::query_scalar(
            "UPDATE subjects SET session_version = session_version + 1 WHERE sub = $1 \
             RETURNING session_version",
        )
        .bind(sub)
        .fetch_one(&mut *tx)
        .await?;
        let locked_until: OffsetDateTime = sqlx::query_scalar(
            "INSERT INTO recovery_cooldowns \
                 (cooldown_id, realm_id, sub, reason, approver_subs, locked_until) \
             VALUES ($1, app_realm_id(), $2, $3, $4, now() + make_interval(hours => $5)) \
             RETURNING locked_until",
        )
        .bind(Uuid::now_v7())
        .bind(sub)
        .bind(kind.as_str())
        .bind(approvers)
        .bind(i32::from(self.cooldown_hours))
        .fetch_one(&mut *tx)
        .await?;

        let mut completed = json!({
            "kind": kind.as_str(),
            "locked_until": locked_until.unix_timestamp(),
        });
        if let Some((request_id, executor_sub)) = executed {
            completed["hitl_request_id"] = json!(request_id);
            completed["executor_sub"] = json!(executor_sub);
            completed["approver_subs"] = json!(approvers);
        }
        let allow = AuditOutcome::Allow;
        audit::record(
            &mut tx,
            sub,
            auth_method,
            "recovery.complete",
            allow,
            completed,
        )
        .await?;
        // Picked up by the notifier; carries no code, address or other personal data.
        let alert = json!({
            "kind": kind.as_str(),
            "channels": ["device", "email"],
            "refresh_families_revoked": families,
            "passkeys_removed": passkeys,
            "locked_until": locked_until.unix_timestamp(),
        });
        let event = "recovery.security_alert_emitted";
        audit::record(&mut tx, sub, auth_method, event, allow, alert).await?;
        let (re_enrollment_token, re_enrollment_expires_at) =
            self.re_enrollment_key
                .issue(realm, sub, session_version, OffsetDateTime::now_utc());
        let receipt = match kind {
            RecoveryKind::AccountRecovery => RecoveryReceipt::SelfService {
                sub,
                kind,
                locked_until,
                re_enrollment_token,
                re_enrollment_expires_at,
            },
            RecoveryKind::DualControlAdminRecovery => {
                let delivery = self
                    .delivery
                    .as_ref()
                    .ok_or(Error::ReEnrollmentDeliveryUnavailable)?;
                let message = ReEnrollmentMessage {
                    realm,
                    sub,
                    token: &re_enrollment_token,
                    expires_at: re_enrollment_expires_at,
                };
                let delivery_id = delivery
                    .enqueue(&mut tx, message)
                    .await
                    .ok_or(Error::ReEnrollmentDeliveryUnavailable)?;
                RecoveryReceipt::Admin {
                    delivery_id,
                    re_enrollment_expires_at,
                }
            }
        };
        tx.commit().await?;
        Ok(receipt)
    }
}

/// Permissions of each of `subs` that is an active subject of the realm, from its live
/// memberships in active tenants. The memberships and tenants read are locked `FOR SHARE`:
/// until `conn`'s transaction ends, none of them can be revoked or suspended.
///
/// `conn` must be an all-tenants transaction of `rustsso_realm_admin`.
async fn operator_permissions(
    conn: &mut PgConnection,
    subs: &[Uuid],
) -> Result<BTreeMap<Uuid, Vec<Permission>>, Error> {
    let rows: Vec<(Uuid, Vec<String>)> = sqlx::query_as(
        "SELECT m.sub, m.permissions FROM tenant_memberships m \
         JOIN tenants t ON t.tenant_id = m.tenant_id AND t.status = 'active' \
         JOIN subjects s ON s.sub = m.sub AND s.status = 'active' \
         WHERE m.sub = ANY($1) AND m.revoked_at IS NULL \
         FOR SHARE OF m, t",
    )
    .bind(subs)
    .fetch_all(conn)
    .await?;
    let mut authority: BTreeMap<Uuid, Vec<Permission>> = BTreeMap::new();
    for (sub, permissions) in rows {
        let granted = permissions
            .iter()
            .filter_map(|p| Permission::new(p.as_str()).ok());
        authority.entry(sub).or_default().extend(granted);
    }
    Ok(authority)
}

fn holds(authority: &BTreeMap<Uuid, Vec<Permission>>, sub: Uuid, permission: &str) -> bool {
    let Ok(wanted) = Permission::new(permission) else {
        return false;
    };
    authority
        .get(&sub)
        .is_some_and(|granted| granted.iter().any(|p| p.covers(&wanted)))
}

/// The `diff_sha256` an `admin_recovery` approval request must carry to authorise the
/// recovery of `target_sub` in `realm`. Whoever files the request computes it the same way.
///
/// # Panics
///
/// Never: the digest is always 64 lowercase hex digits.
#[must_use]
pub fn admin_recovery_diff(realm: &str, target_sub: Uuid) -> Sha256Hex {
    let digest = sha256(format!("admin_recovery\n{realm}\n{target_sub}").as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    Sha256Hex::new(&hex).expect("64 lowercase hex digits")
}

/// `action_kind, requested_by, diff_sha256, status, approved_by_subs, expires_at`.
type ApprovalRow = (String, String, String, String, Vec<Uuid>, OffsetDateTime);

/// Checks a stored approval against the recovery about to run, as of `now`, and returns the
/// approvers that count: distinct, in `qualified`, and not the target, who cannot approve
/// their own recovery.
fn authorize_admin_recovery(
    row: ApprovalRow,
    now: OffsetDateTime,
    request_id: Uuid,
    realm: &str,
    target_sub: Uuid,
    qualified: &BTreeSet<Uuid>,
) -> Result<Vec<Uuid>, &'static str> {
    let (action_kind, requested_by, diff_sha256, status, approved_by_subs, expires_at) = row;
    if action_kind != "admin_recovery" {
        return Err("approval is for another kind of action");
    }
    let status = match status.as_str() {
        "approved" => HitlStatus::Approved,
        "pending" => HitlStatus::Pending,
        "rejected" => HitlStatus::Rejected,
        "expired" => HitlStatus::Expired,
        _ => HitlStatus::Executed,
    };
    let approvers: BTreeSet<Uuid> = approved_by_subs
        .into_iter()
        .filter(|sub| *sub != target_sub && qualified.contains(sub))
        .collect();
    let request = HitlApprovalRequest {
        request_id,
        action_kind: HitlActionKind::AdminRecovery,
        requested_by,
        diff_sha256: Sha256Hex::new(&diff_sha256).map_err(|_| "approval has no valid digest")?,
        status,
        approved_by_subs: approvers,
        expires_at,
    };
    request
        .authorize_execution(now, &admin_recovery_diff(realm, target_sub))
        .map_err(|err| match err {
            HitlError::NotApproved => "request is not in the approved state",
            HitlError::Expired => "approval has expired",
            HitlError::InsufficientApprovals => {
                "two distinct, active, authorised approvers other than the subject are required"
            }
            HitlError::DiffMismatch => "approval covers a different recovery",
        })?;
    Ok(request.approved_by_subs.into_iter().collect())
}

async fn self_recovery_allowed(conn: &mut PgConnection, realm: &str) -> Result<(), Error> {
    let policy: Option<(bool, bool)> = sqlx::query_as(
        "SELECT kind = 'workforce_admin', allow_self_recovery FROM realms WHERE realm_id = $1",
    )
    .bind(realm)
    .fetch_optional(conn)
    .await?;
    match policy {
        None => Err(Error::RealmNotFound),
        Some((true, _)) => Err(Error::AdminSelfRecoveryForbidden),
        Some((false, false)) => Err(Error::SelfRecoveryDisabled),
        Some((false, true)) => Ok(()),
    }
}

/// Commits an audit event for a refused recovery of `sub`. Nothing else was written in `tx`.
async fn deny(
    mut tx: RealmTx,
    sub: Uuid,
    auth_method: &str,
    reason: &'static str,
) -> Result<(), Error> {
    audit::record(
        &mut tx,
        sub,
        auth_method,
        "recovery.complete",
        AuditOutcome::Deny,
        json!({ "reason": reason }),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// A new code: 80 random bits as four groups of five lowercase hex digits.
fn generate_code(rng: &SystemRandom) -> Result<String, Error> {
    let mut bytes = [0_u8; CODE_BYTES];
    rng.fill(&mut bytes).map_err(|_| Error::Random)?;
    let mut code = String::with_capacity(CODE_BYTES * 2 + 3);
    let nibbles = bytes.iter().flat_map(|byte| [byte >> 4, byte & 0x0f]);
    for (index, nibble) in nibbles.enumerate() {
        if index > 0 && index % 5 == 0 {
            code.push('-');
        }
        code.push(char::from_digit(u32::from(nibble), 16).expect("a nibble is below 16"));
    }
    Ok(code)
}

/// SHA-256 of the code as typed: separators and case do not matter.
fn code_hash(code: &str) -> [u8; 32] {
    let normalized: String = code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    *TokenHash::of(normalized.as_bytes()).as_bytes()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use aws_lc_rs::rand::SystemRandom;
    use sqlx::postgres::PgPoolOptions;
    use sso_crypto::SecretBytes;
    use time::{Duration, OffsetDateTime};
    use uuid::Uuid;

    use super::{
        ApprovalRow, RECOVERY_CODE_COUNT, RecoveryService, admin_recovery_diff,
        authorize_admin_recovery, code_hash, generate_code,
    };
    use crate::{
        EnrollmentAuthority, Error, ReEnrollmentKey, ReEnrollmentMessage, RecoveryKind,
        RecoveryReceipt,
    };

    const NOW: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;
    const REQUEST: Uuid = Uuid::from_u128(100);
    const TARGET: Uuid = Uuid::from_u128(1);
    const ALICE: Uuid = Uuid::from_u128(2);
    const BOB: Uuid = Uuid::from_u128(3);
    const CAROL: Uuid = Uuid::from_u128(4);

    #[test]
    fn recovery_secrets_are_redacted_in_debug_output() {
        let key = ReEnrollmentKey::new(&SecretBytes::new(vec![7; 32])).unwrap();
        let (token, expires_at) = key.issue("ecosystem", TARGET, 2, NOW);
        let receipt = RecoveryReceipt::SelfService {
            sub: TARGET,
            kind: RecoveryKind::AccountRecovery,
            locked_until: NOW + Duration::hours(24),
            re_enrollment_token: token.clone(),
            re_enrollment_expires_at: expires_at,
        };
        let message = ReEnrollmentMessage {
            realm: "ecosystem",
            sub: TARGET,
            token: &token,
            expires_at,
        };
        let authority = EnrollmentAuthority::ReEnrollmentToken(token.clone());
        let values: [&dyn std::fmt::Debug; 4] = [&key, &receipt, &message, &authority];
        for value in values {
            for text in [format!("{value:?}"), format!("{value:#?}")] {
                assert!(text.contains("[REDACTED]"));
                assert!(!text.contains(&token));
            }
        }
    }

    fn approval(approvers: &[Uuid]) -> ApprovalRow {
        (
            "admin_recovery".into(),
            "admin:helpdesk".into(),
            admin_recovery_diff("admin", TARGET).as_str().to_owned(),
            "approved".into(),
            approvers.to_vec(),
            NOW + Duration::minutes(10),
        )
    }

    /// Everybody is an active, authorised operator unless a test says otherwise.
    fn authorize(row: ApprovalRow) -> Result<Vec<Uuid>, &'static str> {
        authorize_as_of(row, NOW, &[TARGET, ALICE, BOB, CAROL])
    }

    fn authorize_as_of(
        row: ApprovalRow,
        now: OffsetDateTime,
        qualified: &[Uuid],
    ) -> Result<Vec<Uuid>, &'static str> {
        let qualified: BTreeSet<Uuid> = qualified.iter().copied().collect();
        authorize_admin_recovery(row, now, REQUEST, "admin", TARGET, &qualified)
    }

    const INSUFFICIENT: Result<Vec<Uuid>, &str> =
        Err("two distinct, active, authorised approvers other than the subject are required");

    #[test]
    fn recovery_codes_are_random_and_grouped() {
        let rng = SystemRandom::new();
        let codes: BTreeSet<String> = (0..RECOVERY_CODE_COUNT * 10)
            .map(|_| generate_code(&rng).unwrap())
            .collect();
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT * 10, "no code repeats");
        for code in &codes {
            assert_eq!(code.len(), 23, "{code}");
            assert!(code.split('-').all(|group| group.len() == 5), "{code}");
            assert!(
                code.chars()
                    .all(|c| c == '-' || c.is_ascii_digit() || ('a'..='f').contains(&c)),
                "{code}"
            );
        }
    }

    #[test]
    fn a_code_is_hashed_as_typed_regardless_of_separators_and_case() {
        let stored = code_hash("0a1b2-c3d4e-5f607-18293");
        assert_eq!(stored, code_hash(" 0A1B2C3D4E5F60718293\n"));
        assert_eq!(stored, code_hash("0a1b 2c3d 4e5f 6071 8293"));
        assert_ne!(stored, code_hash("0a1b2-c3d4e-5f607-18294"));
        assert_eq!(
            stored,
            sso_crypto::hash::sha256(b"0a1b2c3d4e5f60718293"),
            "the stored form is a plain SHA-256"
        );
    }

    #[tokio::test]
    async fn the_cooldown_must_be_24_to_72_hours() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .unwrap();
        let key = ReEnrollmentKey::new(&SecretBytes::new(vec![7; 32])).unwrap();
        let new = |hours| RecoveryService::new(pool.clone(), pool.clone(), hours, key.clone());
        for hours in [24, 48, 72] {
            assert!(new(hours).is_ok(), "{hours}");
        }
        for hours in [0, 1, 23, 73, 255] {
            assert!(
                matches!(new(hours), Err(Error::InvalidConfig(_))),
                "{hours}"
            );
        }
    }

    // SEC-12: two distinct approvers, neither of them the subject being recovered.
    #[test]
    fn admin_recovery_needs_two_distinct_approvers_other_than_the_target() {
        assert_eq!(authorize(approval(&[ALICE, BOB])), Ok(vec![ALICE, BOB]));
        assert_eq!(
            authorize(approval(&[BOB, ALICE, BOB, TARGET])),
            Ok(vec![ALICE, BOB]),
            "the recorded approvers are distinct and exclude the target"
        );
        for approvers in [
            &[][..],
            &[ALICE],
            &[ALICE, ALICE],
            &[ALICE, TARGET],
            &[TARGET, TARGET],
        ] {
            assert_eq!(
                authorize(approval(approvers)),
                INSUFFICIENT,
                "{approvers:?}"
            );
        }
    }

    // SEC-12: an approver who is not an active, authorised operator of the realm is ignored.
    #[test]
    fn approvers_who_are_not_qualified_do_not_count() {
        let row = || approval(&[ALICE, BOB, CAROL]);
        assert_eq!(authorize_as_of(row(), NOW, &[ALICE]), INSUFFICIENT);
        assert_eq!(authorize_as_of(row(), NOW, &[]), INSUFFICIENT);
        assert_eq!(authorize_as_of(row(), NOW, &[TARGET, CAROL]), INSUFFICIENT);
        assert_eq!(
            authorize_as_of(row(), NOW, &[BOB, CAROL]),
            Ok(vec![BOB, CAROL]),
            "the unqualified approver is left out of the record"
        );
    }

    #[test]
    fn admin_recovery_approval_must_be_live_and_bound_to_the_target() {
        for status in ["pending", "rejected", "expired", "executed", "unknown"] {
            let mut row = approval(&[ALICE, BOB]);
            row.3 = status.into();
            assert_eq!(
                authorize(row),
                Err("request is not in the approved state"),
                "{status}"
            );
        }

        // Expiry is judged at the time handed in, to the second.
        let everybody = [ALICE, BOB];
        let last_second = NOW + Duration::minutes(10) - Duration::seconds(1);
        assert!(authorize_as_of(approval(&everybody), last_second, &everybody).is_ok());
        for late in [Duration::minutes(10), Duration::hours(1)] {
            assert_eq!(
                authorize_as_of(approval(&everybody), NOW + late, &everybody),
                Err("approval has expired")
            );
        }

        let mut other_kind = approval(&[ALICE, BOB]);
        other_kind.0 = "bulk_revoke".into();
        assert_eq!(
            authorize(other_kind),
            Err("approval is for another kind of action")
        );

        for other_diff in [
            admin_recovery_diff("admin", ALICE),
            admin_recovery_diff("ecosystem", TARGET),
        ] {
            let mut row = approval(&[ALICE, BOB]);
            row.2 = other_diff.as_str().to_owned();
            assert_eq!(authorize(row), Err("approval covers a different recovery"));
        }
    }
}
