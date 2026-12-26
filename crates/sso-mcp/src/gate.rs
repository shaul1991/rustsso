//! The human side of a configuration change (`SEC-24`): approving a filed request and
//! executing an approved one, bound to the exact change by its `diff_sha256`.

use std::collections::BTreeSet;
use std::future::Future;

use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use sso_crypto::hash::constant_time_eq;
use sso_domain::{
    HitlActionKind, HitlApprovalRequest, HitlError, HitlStatus, Principal, Sha256Hex,
};
use sso_policy::{ConfigBundle, Plan, PolicyEvaluator};
use sso_storage::{AuditOutcome, RealmTx, begin_realm_all_tenants_tx, begin_realm_tx};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::authority::{
    Operators, PERMISSION_POLICY_APPLY_APPROVE, PERMISSION_POLICY_APPLY_EXECUTE, audit,
    caller_label, lock_subjects, require_admin_realm, require_direct_human,
};
use crate::change::{PlannedChange, fingerprints_json, plan_gated, read_applied};
use crate::planner::db_now;
use crate::{AllowedRoots, Error};

/// `pg_advisory_xact_lock` key that serialises executions: each one plans against the applied
/// state the previous one left. ASCII "rsso-cfg".
const APPLY_LOCK_KEY: i64 = 0x7273_736f_2d63_6667;

/// Writes an approved change to the live configuration tables.
///
/// [`HitlGateService::execute_approved_change`] calls this inside its transaction, after the
/// approval was consumed and before the snapshot and the audit event are written. Use `conn`
/// and nothing else: whatever is written through it commits or rolls back with the approval.
pub trait ChangeApplier: Sync {
    /// Applies `plan`, which was computed for `bundle`.
    ///
    /// # Errors
    ///
    /// A message for the operator. The execution is rolled back and the approval stays usable.
    fn apply(
        &self,
        conn: &mut PgConnection,
        bundle: &ConfigBundle,
        plan: &Plan,
    ) -> impl Future<Output = Result<(), String>> + Send;
}

/// An approval that was recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApprovalReceipt {
    /// The approved request.
    pub request_id: Uuid,
    /// The digest the approver confirmed.
    pub diff_sha256: String,
    /// Everybody who approved so far.
    pub approved_by_subs: Vec<Uuid>,
}

/// A change that was executed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExecutedChange {
    /// The consumed request.
    pub request_id: Uuid,
    /// The `reconcile_snapshots` row that now describes the applied configuration.
    pub snapshot_id: Uuid,
    /// Fingerprint of the applied bundle.
    pub config_sha256: String,
    /// Digest of the executed change, equal to the approved one.
    pub diff_sha256: String,
    /// The approvers the execution was authorised by.
    pub approved_by_subs: Vec<Uuid>,
}

/// The `admin_sessions` row an executor acts in, and how fresh its user verification must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutorSession {
    /// `admin_sessions.session_id`.
    pub session_id: Uuid,
    /// Oldest `uv_verified_at` accepted, counted back from the database clock.
    pub max_uv_age: Duration,
}

/// Whether the session `$1` of the subject `$2` was verified within `$3` seconds; no row
/// unless it is live by the database clock. Session and subject stay locked.
const LIVE_SESSION: &str = "SELECT a.uv_verified_at >= clock_timestamp() - make_interval(secs => $3) \
     FROM admin_sessions a JOIN subjects s ON s.realm_id = a.realm_id AND s.sub = a.sub \
     WHERE a.realm_id = app_realm_id() AND a.session_id = $1 AND a.sub = $2 \
       AND a.revoked_at IS NULL AND a.expires_at > clock_timestamp() \
       AND s.status = 'active' AND s.session_version = a.session_version \
     FOR SHARE OF a, s";

/// Passes if `executor` may execute at this instant: its session, if one is given, is live
/// and freshly verified, and it is an active person (`SEC-24`) holding
/// [`PERMISSION_POLICY_APPLY_EXECUTE`]. Every statement sees what was committed before it.
async fn authorize_executor(
    tx: &mut RealmTx,
    executor: &Principal,
    session: Option<ExecutorSession>,
) -> Result<(), Error> {
    if let Some(session) = session {
        let fresh: Option<bool> = sqlx::query_scalar(LIVE_SESSION)
            .bind(session.session_id)
            .bind(executor.sub)
            .bind(session.max_uv_age.as_seconds_f64())
            .fetch_optional(&mut **tx)
            .await?;
        if !fresh.ok_or(Error::SessionEnded)? {
            return Err(Error::StepUpRequired);
        }
    }
    let operators = Operators::load(tx, &BTreeSet::from([executor.sub])).await?;
    if operators.holds(executor.sub, PERMISSION_POLICY_APPLY_EXECUTE) {
        Ok(())
    } else {
        Err(Error::Forbidden("the executor lacks the permission"))
    }
}

/// `action_kind, diff_sha256, status, approved_by_subs, expires_at, target_summary`.
type RequestRow = (String, String, String, Vec<Uuid>, OffsetDateTime, Value);

const SELECT_REQUEST_FOR_UPDATE: &str = "SELECT action_kind, diff_sha256, status, approved_by_subs, expires_at, target_summary \
     FROM hitl_approval_requests \
     WHERE realm_id = app_realm_id() AND request_id = $1 FOR UPDATE";

/// Approval and execution of configuration changes.
///
/// `realm_admin_pool` must be connected as `rustsso_realm_admin`. `apply_pool` must be
/// connected as the role that applies configuration: a member of `rustsso_realm_admin` that
/// may also insert into `reconcile_snapshots` (the migration owner, or a role granted exactly
/// that). Neither belongs in a process that serves AI agents; see `ConfigPlanner`.
#[derive(Debug, Clone)]
pub struct HitlGateService {
    realm_admin_pool: PgPool,
    apply_pool: PgPool,
    roots: AllowedRoots,
    evaluator: PolicyEvaluator,
}

impl HitlGateService {
    #[must_use]
    pub fn new(
        realm_admin_pool: PgPool,
        apply_pool: PgPool,
        roots: AllowedRoots,
        evaluator: PolicyEvaluator,
    ) -> Self {
        Self {
            realm_admin_pool,
            apply_pool,
            roots,
            evaluator,
        }
    }

    /// Records `approver`'s approval of `request_id`.
    ///
    /// All of this must hold:
    ///
    /// - `approver` is a person acting for themselves: no `act` chain, no read-only
    ///   impersonation, a passkey or OIDC session, an active subject of the workforce admin
    ///   realm that is not a registered non-human identity;
    /// - it holds [`PERMISSION_POLICY_APPLY_APPROVE`] in a live membership of an active tenant;
    /// - it is none of the identities that filed the request, and has not approved it before;
    /// - the request is a `policy_apply` request of the realm, `pending` or `approved`, and
    ///   unexpired by the database clock;
    /// - `expected_diff_sha256`, the digest the approver was shown, equals the stored one.
    ///
    /// The approver's subject row, memberships and tenants are locked `FOR SHARE` and the
    /// request `FOR UPDATE` in one transaction, which also writes the audit event.
    ///
    /// # Errors
    ///
    /// [`Error::Forbidden`] (403) for a caller that may not approve, which every AI agent,
    /// service and impersonation is; [`Error::RequestNotFound`]; [`Error::Refused`] if the
    /// request, its state or the digest does not allow it.
    pub async fn approve_request(
        &self,
        approver: &Principal,
        request_id: Uuid,
        expected_diff_sha256: &str,
    ) -> Result<ApprovalReceipt, Error> {
        let realm = approver.realm.as_str();
        if let Err(err) = require_direct_human(approver) {
            let pool = &self.realm_admin_pool;
            return Err(deny_early(pool, approver, "hitl.approval_denied", request_id, err).await);
        }
        let expected = Sha256Hex::new(expected_diff_sha256)
            .map_err(|_| Error::InvalidArgument("expected_diff_sha256 must be a SHA-256 digest"))?;

        let mut tx = begin_realm_all_tenants_tx(&self.realm_admin_pool, realm).await?;
        require_admin_realm(&mut tx).await?;
        let involved = BTreeSet::from([approver.sub]);
        lock_subjects(&mut tx, &involved).await?;
        let operators = Operators::load(&mut tx, &involved).await?;
        let row: Option<RequestRow> = sqlx::query_as(SELECT_REQUEST_FOR_UPDATE)
            .bind(request_id)
            .fetch_optional(&mut *tx)
            .await?;
        let now = db_now(&mut tx).await?;

        let judged = judge_approval(row, approver.sub, &operators, &expected, now);
        if let Err(err) = judged {
            return Err(deny(tx, approver, "hitl.approval_denied", request_id, err).await);
        }
        // The transition carries its own conditions, judged at the instant it runs.
        let approved_by_subs: Option<Vec<Uuid>> = sqlx::query_scalar(
            "UPDATE hitl_approval_requests \
             SET status = 'approved', approved_by_subs = array_append(approved_by_subs, $2) \
             WHERE realm_id = app_realm_id() AND request_id = $1 \
               AND status IN ('pending', 'approved') AND expires_at > clock_timestamp() \
               AND NOT ($2 = ANY(approved_by_subs)) \
             RETURNING approved_by_subs",
        )
        .bind(request_id)
        .bind(approver.sub)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(approved_by_subs) = approved_by_subs else {
            let err = Error::Refused("approval has expired");
            return Err(deny(tx, approver, "hitl.approval_denied", request_id, err).await);
        };
        let metadata = json!({
            "request_id": request_id,
            "diff_sha256": expected.as_str(),
            "approved_by_subs": approved_by_subs,
        });
        let outcome = AuditOutcome::Allow;
        audit(
            &mut tx,
            approver,
            "hitl.request_approved",
            outcome,
            metadata,
        )
        .await?;
        tx.commit().await?;
        Ok(ApprovalReceipt {
            request_id,
            diff_sha256: expected.as_str().to_owned(),
            approved_by_subs,
        })
    }

    /// Executes the approved request `request_id` by applying the bundle in
    /// `actual_bundle_dir`, once.
    ///
    /// One transaction on the apply pool, serialised with every other execution, does all of
    /// this. It locks the subject rows of the executor and the approvers, their memberships
    /// and tenants (`FOR SHARE`) and the request (`FOR UPDATE`), then requires that
    ///
    /// 1. the request is `approved` and unexpired by `clock_timestamp()`;
    /// 2. the bundle, read once from `actual_bundle_dir` into memory, passes every policy
    ///    again, and the digest of its raw bytes and of its plan against the applied
    ///    configuration equals the approved `diff_sha256` (compared in constant time), so a
    ///    bundle edited after the approval by as little as one byte, or an approval that
    ///    predates another applied change, is refused with [`Error::DiffMismatch`];
    /// 3. enough approvers count: distinct, still active people of the realm holding
    ///    [`PERMISSION_POLICY_APPLY_APPROVE`], none of them a requester. Two for a plan that
    ///    deletes a resource or changes a realm, one otherwise;
    /// 4. the request moves from `approved` to `executed` in a statement that itself requires
    ///    it to be approved and unexpired, so it runs at most once;
    ///
    /// and then runs `applier`, records the applied `reconcile_snapshots` row and writes the
    /// `hitl.change_executed` audit event. If any of that fails, including the audit event,
    /// nothing is applied.
    ///
    /// The executor must be a person acting for themselves who holds
    /// [`PERMISSION_POLICY_APPLY_EXECUTE`]. That is judged once the request is locked, and
    /// again after everything was written: what changed while this waited for a lock counts.
    ///
    /// # Errors
    ///
    /// [`Error::Forbidden`], [`Error::PathNotAllowed`], [`Error::RequestNotFound`],
    /// [`Error::PolicyDenied`], [`Error::Refused`], [`Error::Apply`].
    pub async fn execute_approved_change<A: ChangeApplier>(
        &self,
        executor: &Principal,
        request_id: Uuid,
        actual_bundle_dir: &str,
        applier: &A,
    ) -> Result<ExecutedChange, Error> {
        let dir = actual_bundle_dir;
        self.execute(executor, None, request_id, dir, applier).await
    }

    /// [`Self::execute_approved_change`] for an `executor` that acts in `session`: each time
    /// the executor is judged, that session must be live and its user verification recent.
    ///
    /// # Errors
    ///
    /// The same, and [`Error::SessionEnded`] or [`Error::StepUpRequired`].
    pub async fn execute_approved_change_in_session<A: ChangeApplier>(
        &self,
        executor: &Principal,
        session: ExecutorSession,
        request_id: Uuid,
        actual_bundle_dir: &str,
        applier: &A,
    ) -> Result<ExecutedChange, Error> {
        let (session, dir) = (Some(session), actual_bundle_dir);
        self.execute(executor, session, request_id, dir, applier)
            .await
    }

    async fn execute<A: ChangeApplier>(
        &self,
        executor: &Principal,
        session: Option<ExecutorSession>,
        request_id: Uuid,
        actual_bundle_dir: &str,
        applier: &A,
    ) -> Result<ExecutedChange, Error> {
        const DENIED: &str = "hitl.change_execution_denied";
        let realm = executor.realm.as_str();
        if let Err(err) = require_direct_human(executor) {
            return Err(deny_early(&self.apply_pool, executor, DENIED, request_id, err).await);
        }
        // The one read of the bundle. What is verified below and what is applied are these
        // bytes; the directory is not opened again.
        let snapshot = self.roots.read_bundle(actual_bundle_dir)?;
        let bundle = snapshot.parse()?;

        let mut tx = begin_realm_all_tenants_tx(&self.apply_pool, realm).await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(APPLY_LOCK_KEY)
            .execute(&mut *tx)
            .await?;
        require_admin_realm(&mut tx).await?;
        // Read without a lock, only to learn whose rows to lock; compared again below.
        let named: Option<Vec<Uuid>> = sqlx::query_scalar(
            "SELECT approved_by_subs FROM hitl_approval_requests \
             WHERE realm_id = app_realm_id() AND request_id = $1",
        )
        .bind(request_id)
        .fetch_optional(&mut *tx)
        .await?;
        let mut involved: BTreeSet<Uuid> = named.into_iter().flatten().collect();
        involved.insert(executor.sub);
        lock_subjects(&mut tx, &involved).await?;
        let row: Option<RequestRow> = sqlx::query_as(SELECT_REQUEST_FOR_UPDATE)
            .bind(request_id)
            .fetch_optional(&mut *tx)
            .await?;
        // Only now: the lock may have been long in coming.
        let now = db_now(&mut tx).await?;
        let operators = Operators::load(&mut tx, &involved).await?;
        if let Err(err) = authorize_executor(&mut tx, executor, session).await {
            return Err(deny(tx, executor, DENIED, request_id, err).await);
        }
        let current = read_applied(&mut tx).await?;
        let judged = match row {
            None => Err(Error::RequestNotFound),
            // An approver added since the first read holds no lock here and cannot count.
            Some(row) if !row.3.iter().all(|sub| involved.contains(sub)) => Err(Error::Refused(
                "the approval changed while it was being executed",
            )),
            Some(row) => plan_gated(&current, &snapshot, &bundle, &self.evaluator, now)
                .and_then(|change| judge_execution(row, request_id, &operators, change, now)),
        };
        let (change, approvers, source_ref) = match judged {
            Ok(authorised) => authorised,
            Err(err) => return Err(deny(tx, executor, DENIED, request_id, err).await),
        };

        let consumed = sqlx::query(
            "UPDATE hitl_approval_requests SET status = 'executed' \
             WHERE realm_id = app_realm_id() AND request_id = $1 \
               AND status = 'approved' AND expires_at > clock_timestamp()",
        )
        .bind(request_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if consumed != 1 {
            let err = Error::Refused("approval has expired");
            return Err(deny(tx, executor, DENIED, request_id, err).await);
        }

        applier
            .apply(&mut tx, &bundle, &change.plan)
            .await
            .map_err(Error::Apply)?;

        let executed = record_execution(
            &mut tx,
            executor,
            request_id,
            &bundle,
            change,
            approvers,
            &source_ref,
        )
        .await?;
        // The applier waits for the rows it writes, too.
        if let Err(err) = authorize_executor(&mut tx, executor, session).await {
            tx.rollback().await?;
            return Err(deny_early(&self.apply_pool, executor, DENIED, request_id, err).await);
        }
        tx.commit().await?;
        Ok(executed)
    }
}

/// Writes the applied snapshot and the `hitl.change_executed` audit event.
async fn record_execution(
    conn: &mut PgConnection,
    executor: &Principal,
    request_id: Uuid,
    bundle: &ConfigBundle,
    change: PlannedChange,
    approvers: BTreeSet<Uuid>,
    source_ref: &str,
) -> Result<ExecutedChange, Error> {
    let snapshot_id = Uuid::now_v7();
    let approved_by_subs: Vec<Uuid> = approvers.into_iter().collect();
    let app_realms: serde_json::Map<String, Value> = bundle
        .apps
        .iter()
        .map(|(id, app)| (id.clone(), Value::from(app.realm.as_str())))
        .collect();
    let summary = json!({
        "request_id": request_id,
        "diff_sha256": change.diff_sha256,
        "raw_manifest_sha256": change.raw_manifest_sha256,
        "changes": change.plan.changes,
        "approved_by_subs": approved_by_subs,
        "fingerprints": fingerprints_json(&bundle.fingerprints()?),
        // The realm each applied app lives in: a later deletion has no declaration to read
        // it from, and `PgChangeApplier` deletes in that realm only.
        "app_realms": app_realms,
        // What the next change of an app compares its live row with; see `PgChangeApplier`.
        "apps": bundle.apps,
    });
    sqlx::query(
        "INSERT INTO reconcile_snapshots \
             (snapshot_id, source_ref, config_sha256, status, summary, applied_by, applied_at) \
         VALUES ($1, $2, $3, 'applied', $4, $5, clock_timestamp())",
    )
    .bind(snapshot_id)
    .bind(source_ref)
    .bind(&change.plan.config_sha256)
    .bind(&summary)
    .bind(caller_label(executor))
    .execute(&mut *conn)
    .await?;
    let metadata = json!({
        "request_id": request_id,
        "snapshot_id": snapshot_id,
        "diff_sha256": change.diff_sha256,
        "config_sha256": change.plan.config_sha256,
        "approved_by_subs": approved_by_subs,
        "change_count": change.plan.changes.len(),
    });
    let outcome = AuditOutcome::Allow;
    audit(
        &mut *conn,
        executor,
        "hitl.change_executed",
        outcome,
        metadata,
    )
    .await?;
    Ok(ExecutedChange {
        request_id,
        snapshot_id,
        config_sha256: change.plan.config_sha256,
        diff_sha256: change.diff_sha256,
        approved_by_subs,
    })
}

/// Records why `caller` was refused, commits (which also releases every lock `tx` holds) and
/// hands the reason back. A refusal changes nothing, so failing to record it does not turn it
/// into anything else: the caller still gets `err`.
async fn deny(
    mut tx: RealmTx,
    caller: &Principal,
    event_type: &str,
    request_id: Uuid,
    err: Error,
) -> Error {
    let metadata = json!({ "request_id": request_id, "reason": err.to_string() });
    if audit(&mut tx, caller, event_type, AuditOutcome::Deny, metadata)
        .await
        .is_ok()
    {
        let _ = tx.commit().await;
    }
    err
}

/// [`deny`] for a caller refused before any transaction was open. The refusal stands whether
/// or not the database can be reached.
async fn deny_early(
    pool: &PgPool,
    caller: &Principal,
    event_type: &str,
    request_id: Uuid,
    err: Error,
) -> Error {
    match begin_realm_tx(pool, caller.realm.as_str()).await {
        Ok(tx) => deny(tx, caller, event_type, request_id, err).await,
        Err(_) => err,
    }
}

pub(crate) fn requester_subs(target_summary: &Value) -> Option<BTreeSet<Uuid>> {
    target_summary
        .get("requester_subs")?
        .as_array()?
        .iter()
        .map(|sub| sub.as_str()?.parse().ok())
        .collect()
}

pub(crate) fn digests_equal(a: &str, b: &str) -> bool {
    constant_time_eq(a.as_bytes(), b.as_bytes())
}

/// Whether `approver` may add its approval to the stored request, as of `now`.
fn judge_approval(
    row: Option<RequestRow>,
    approver: Uuid,
    operators: &Operators,
    expected: &Sha256Hex,
    now: OffsetDateTime,
) -> Result<(), Error> {
    if !operators.holds(approver, PERMISSION_POLICY_APPLY_APPROVE) {
        return Err(Error::Forbidden(
            "the approver is not an active operator holding the permission",
        ));
    }
    let Some((kind, diff_sha256, status, approved_by_subs, expires_at, target_summary)) = row
    else {
        return Err(Error::RequestNotFound);
    };
    if kind != "policy_apply" {
        return Err(Error::Refused("not a configuration change request"));
    }
    if status != "pending" && status != "approved" {
        return Err(Error::Refused("the request is no longer open"));
    }
    if now >= expires_at {
        return Err(Error::Refused("approval has expired"));
    }
    // A request whose requesters cannot be read excludes nobody, so it is not approvable.
    let Some(requesters) = requester_subs(&target_summary) else {
        return Err(Error::Refused("the request does not name its requesters"));
    };
    if requesters.contains(&approver) {
        return Err(Error::Forbidden(
            "a requester cannot approve its own request",
        ));
    }
    if approved_by_subs.contains(&approver) {
        return Err(Error::Refused("already approved by this approver"));
    }
    if !digests_equal(&diff_sha256, expected.as_str()) {
        return Err(Error::Refused(
            "the change shown to the approver is not the change that was requested",
        ));
    }
    Ok(())
}

/// Whether the stored request authorises executing `change`, as of `now`. Returns the change,
/// the approvers that count and the request's `source_ref`.
fn judge_execution(
    row: RequestRow,
    request_id: Uuid,
    operators: &Operators,
    change: PlannedChange,
    now: OffsetDateTime,
) -> Result<(PlannedChange, BTreeSet<Uuid>, String), Error> {
    let (kind, diff_sha256, status, approved_by_subs, expires_at, target_summary) = row;
    if kind != "policy_apply" {
        return Err(Error::Refused("not a configuration change request"));
    }
    if status != "approved" {
        return Err(Error::Refused("request is not in the approved state"));
    }
    if now >= expires_at {
        return Err(Error::Refused("approval has expired"));
    }
    if !digests_equal(&diff_sha256, &change.diff_sha256) {
        return Err(Error::DiffMismatch);
    }
    let requesters = requester_subs(&target_summary)
        .ok_or(Error::Refused("the request does not name its requesters"))?;
    let source_ref = target_summary
        .get("source_ref")
        .and_then(Value::as_str)
        .filter(|source_ref| !source_ref.is_empty())
        .ok_or(Error::Refused("the request does not name its source"))?
        .to_owned();
    let approvers: BTreeSet<Uuid> = approved_by_subs
        .into_iter()
        .filter(|sub| !requesters.contains(sub))
        .filter(|sub| operators.holds(*sub, PERMISSION_POLICY_APPLY_APPROVE))
        .collect();
    if approvers.len() < change.required_approvals {
        return Err(Error::Refused("not enough distinct approvers"));
    }

    // The domain invariant, over the approvers that count.
    let stored = Sha256Hex::new(&diff_sha256)
        .map_err(|_| Error::Refused("the stored digest is malformed"))?;
    let executing = Sha256Hex::new(&change.diff_sha256)
        .map_err(|_| Error::Refused("the stored digest is malformed"))?;
    let request = HitlApprovalRequest {
        request_id,
        action_kind: HitlActionKind::PolicyApply,
        requested_by: String::new(),
        diff_sha256: stored,
        status: HitlStatus::Approved,
        approved_by_subs: approvers.clone(),
        expires_at,
    };
    request
        .authorize_execution(now, &executing)
        .map_err(|err| match err {
            HitlError::DiffMismatch => Error::DiffMismatch,
            HitlError::NotApproved => Error::Refused("request is not in the approved state"),
            HitlError::Expired => Error::Refused("approval has expired"),
            HitlError::InsufficientApprovals => Error::Refused("not enough distinct approvers"),
        })?;
    Ok((change, approvers, source_ref))
}

#[cfg(test)]
mod tests {
    use time::Duration;

    use super::*;
    use crate::change::diff_sha256;

    const T0: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;

    fn row(status: &str, approvers: &[u128], requester: u128, diff: &str) -> RequestRow {
        (
            "policy_apply".into(),
            diff.into(),
            status.into(),
            approvers.iter().copied().map(Uuid::from_u128).collect(),
            T0 + Duration::minutes(10),
            json!({
                "source_ref": "git:abc",
                "requester_subs": [Uuid::from_u128(requester).to_string()],
            }),
        )
    }

    #[test]
    fn requesters_must_be_readable() {
        let subs = requester_subs(&row("pending", &[], 7, "").5).unwrap();
        assert_eq!(subs, BTreeSet::from([Uuid::from_u128(7)]));
        for bad in [
            json!({}),
            json!({ "requester_subs": "x" }),
            json!({ "requester_subs": ["not-a-uuid"] }),
            json!({ "requester_subs": [1] }),
        ] {
            assert_eq!(requester_subs(&bad), None, "{bad}");
        }
    }

    // SEC-24: without an operator holding the permission nothing is approvable, whatever
    // the request says.
    #[test]
    fn an_approver_without_authority_is_forbidden_before_the_request_is_looked_at() {
        let diff = "a".repeat(64);
        let expected = Sha256Hex::new(&diff).unwrap();
        let err = judge_approval(
            Some(row("pending", &[], 7, &diff)),
            Uuid::from_u128(1),
            &Operators::default(),
            &expected,
            T0,
        )
        .unwrap_err();
        assert_eq!(err.status_code(), 403);
    }

    #[test]
    fn execution_without_qualified_approvers_is_refused() {
        let plan = Plan {
            config_sha256: "c".repeat(64),
            changes: Vec::new(),
        };
        let digest = diff_sha256(&plan, "m").as_str().to_owned();
        let change = PlannedChange {
            plan,
            raw_manifest_sha256: "m".into(),
            diff_sha256: digest.clone(),
            required_approvals: 1,
        };
        // Approver 1 is recorded but holds no permission according to `Operators`.
        let stored = row("approved", &[1], 7, &digest);
        let err =
            judge_execution(stored, Uuid::nil(), &Operators::default(), change, T0).unwrap_err();
        assert!(matches!(
            err,
            Error::Refused("not enough distinct approvers")
        ));
    }
}
