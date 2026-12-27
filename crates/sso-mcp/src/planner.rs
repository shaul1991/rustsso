//! What an AI agent may do with the configuration: compare, plan and file a change for human
//! approval. Nothing here applies anything.

use serde::Serialize;
use serde_json::json;
use sqlx::PgPool;
use sso_domain::{Principal, contains_secret};
use sso_policy::{Change, PolicyEvaluator, plan};
use sso_storage::{AuditOutcome, RealmTx, begin_realm_tx};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::authority::{audit, caller_label, caller_subs, require_admin_realm};
use crate::change::{PlannedChange, plan_gated, read_applied};
use crate::{AllowedRoots, Error};

/// Longest an approval request may stay open, in seconds (24 hours).
pub const MAX_APPROVAL_TTL_SEC: u32 = 24 * 60 * 60;

const MAX_SOURCE_REF_LEN: usize = 200;

/// Result of comparing a bundle with the applied configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DriftReport {
    /// `true` when the bundle differs from what was last applied.
    pub drift: bool,
    /// Fingerprint of the bundle.
    pub desired_config_sha256: String,
    /// Fingerprint of the latest applied snapshot, if anything was ever applied.
    pub applied_config_sha256: Option<String>,
    /// That snapshot.
    pub applied_snapshot_id: Option<Uuid>,
    /// What differs, by resource.
    pub changes: Vec<Change>,
}

/// A change filed for approval. It is `pending`; only people can take it further.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProposedChange {
    /// The `hitl_approval_requests` row.
    pub request_id: Uuid,
    /// Always `pending`.
    pub status: &'static str,
    /// When the request stops being approvable and executable.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// The change the approvers are asked about.
    #[serde(flatten)]
    pub change: PlannedChange,
}

/// Drift detection, planning and change proposals, for callers of the workforce admin realm.
///
/// `pool` should be connected as `rustsso_app`: that is all this type needs, and it leaves a
/// process serving AI agents without any credential that could approve or apply a change.
#[derive(Debug, Clone)]
pub struct ConfigPlanner {
    pool: PgPool,
    roots: AllowedRoots,
    evaluator: PolicyEvaluator,
    approval_ttl_sec: u32,
}

impl ConfigPlanner {
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] unless `approval_ttl_sec` is within
    /// 1..=[`MAX_APPROVAL_TTL_SEC`].
    pub fn new(
        pool: PgPool,
        roots: AllowedRoots,
        evaluator: PolicyEvaluator,
        approval_ttl_sec: u32,
    ) -> Result<Self, Error> {
        if !(1..=MAX_APPROVAL_TTL_SEC).contains(&approval_ttl_sec) {
            return Err(Error::InvalidArgument(
                "the approval lifetime must be between one second and 24 hours",
            ));
        }
        Ok(Self {
            pool,
            roots,
            evaluator,
            approval_ttl_sec,
        })
    }

    /// The deployment's guardrails, for documents that are not in a bundle directory.
    pub(crate) fn evaluator(&self) -> &PolicyEvaluator {
        &self.evaluator
    }

    /// Compares the bundle in `bundle_dir` with the latest applied snapshot. Read-only.
    ///
    /// # Errors
    ///
    /// [`Error::PathNotAllowed`], [`Error::Forbidden`] outside the admin realm,
    /// [`Error::Config`] if the bundle does not load.
    pub async fn detect_drift(
        &self,
        caller: &Principal,
        bundle_dir: &str,
    ) -> Result<DriftReport, Error> {
        let bundle = self.roots.read_bundle(bundle_dir)?.parse()?;
        let mut tx = self.begin_read_only(caller).await?;
        let applied = read_applied(&mut tx).await?;
        let plan = plan(&applied.fingerprints, &bundle)?;
        Ok(DriftReport {
            drift: !plan.is_empty(),
            desired_config_sha256: plan.config_sha256,
            applied_config_sha256: applied.config_sha256,
            applied_snapshot_id: applied.snapshot_id,
            changes: plan.changes,
        })
    }

    /// Evaluates the bundle in `bundle_dir` and plans it against the applied configuration.
    /// Read-only.
    ///
    /// # Errors
    ///
    /// As [`Self::detect_drift`], and [`Error::PolicyDenied`] if any rule denies.
    pub async fn plan_config(
        &self,
        caller: &Principal,
        bundle_dir: &str,
    ) -> Result<PlannedChange, Error> {
        let snapshot = self.roots.read_bundle(bundle_dir)?;
        let bundle = snapshot.parse()?;
        let mut tx = self.begin_read_only(caller).await?;
        let applied = read_applied(&mut tx).await?;
        let now = db_now(&mut tx).await?;
        plan_gated(&applied, &snapshot, &bundle, &self.evaluator, now)
    }

    /// Files the change that applying `bundle_dir` would make as a `pending` approval
    /// request, and returns its id. `source_ref` names where the bundle came from (a Git ref).
    ///
    /// The caller may be an AI agent. The request records every identity behind the caller,
    /// none of which can approve it later.
    ///
    /// # Errors
    ///
    /// As [`Self::plan_config`]: a bundle that any rule denies is not filed.
    /// [`Error::NoChanges`] if there is nothing to apply; [`Error::Forbidden`] for a read-only
    /// impersonation session.
    pub async fn propose_change(
        &self,
        caller: &Principal,
        bundle_dir: &str,
        source_ref: &str,
    ) -> Result<ProposedChange, Error> {
        if caller.imp_ro {
            return Err(Error::Forbidden(
                "a read-only impersonation session cannot file a change",
            ));
        }
        if source_ref.trim().is_empty()
            || source_ref.len() > MAX_SOURCE_REF_LEN
            || contains_secret(source_ref)
        {
            return Err(Error::InvalidArgument(
                "source_ref must be a short reference without credentials",
            ));
        }
        let snapshot = self.roots.read_bundle(bundle_dir)?;
        let bundle = snapshot.parse()?;
        let mut tx = begin_realm_tx(&self.pool, caller.realm.as_str()).await?;
        require_admin_realm(&mut tx).await?;
        let applied = read_applied(&mut tx).await?;
        let now = db_now(&mut tx).await?;
        let change = match plan_gated(&applied, &snapshot, &bundle, &self.evaluator, now) {
            Ok(change) => change,
            Err(err) => {
                if let Error::PolicyDenied { rule_ids, .. } = &err {
                    let metadata = json!({ "source_ref": source_ref, "rule_ids": rule_ids });
                    let outcome = AuditOutcome::Deny;
                    audit(
                        &mut tx,
                        caller,
                        "hitl.change_proposal_denied",
                        outcome,
                        metadata,
                    )
                    .await?;
                    tx.commit().await?;
                }
                return Err(err);
            }
        };
        if change.plan.is_empty() {
            return Err(Error::NoChanges);
        }

        let request_id = Uuid::now_v7();
        let requester_subs: Vec<String> = caller_subs(caller)
            .iter()
            .map(ToString::to_string)
            .collect();
        let target_summary = json!({
            "source_ref": source_ref,
            "config_sha256": change.plan.config_sha256,
            "raw_manifest_sha256": change.raw_manifest_sha256,
            "changes": change.plan.changes,
            "required_approvals": change.required_approvals,
            "requester_subs": requester_subs,
        });
        let expires_at: OffsetDateTime = sqlx::query_scalar(
            "INSERT INTO hitl_approval_requests \
                 (request_id, realm_id, action_kind, requested_by, target_summary, diff_sha256, \
                  status, expires_at) \
             VALUES ($1, app_realm_id(), 'policy_apply', $2, $3, $4, 'pending', \
                     clock_timestamp() + make_interval(secs => $5)) \
             RETURNING expires_at",
        )
        .bind(request_id)
        .bind(caller_label(caller))
        .bind(&target_summary)
        .bind(&change.diff_sha256)
        .bind(f64::from(self.approval_ttl_sec))
        .fetch_one(&mut *tx)
        .await?;
        let metadata = json!({
            "request_id": request_id,
            "diff_sha256": change.diff_sha256,
            "source_ref": source_ref,
            "change_count": change.plan.changes.len(),
        });
        audit(
            &mut tx,
            caller,
            "hitl.change_proposed",
            AuditOutcome::Allow,
            metadata,
        )
        .await?;
        tx.commit().await?;
        Ok(ProposedChange {
            request_id,
            status: "pending",
            expires_at,
            change,
        })
    }

    async fn begin_read_only(&self, caller: &Principal) -> Result<RealmTx, Error> {
        let mut tx = begin_realm_tx(&self.pool, caller.realm.as_str()).await?;
        // The database refuses any write this transaction might attempt.
        sqlx::query("SET TRANSACTION READ ONLY")
            .execute(&mut *tx)
            .await?;
        require_admin_realm(&mut tx).await?;
        Ok(tx)
    }
}

/// The database clock, read inside the transaction (its own `now()` is its start time).
pub(crate) async fn db_now(conn: &mut sqlx::PgConnection) -> Result<OffsetDateTime, Error> {
    Ok(sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(conn)
        .await?)
}
